/**
 * v2.0.0 行为测试：只记录「用户指令 + 最终回复」。
 * 用例全部来自 真实 agent 流量。
 */
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("./plugin.js", import.meta.url), "utf8");
// 宿主提供了 utils.sha256；测试里用简单实现替代
const mockSha = (str) => {
  let h = 0;
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) | 0;
  return "mock" + Math.abs(h).toString(16).padStart(8, "0");
};
const build = new Function("utils", source.replace(/^export\s+/gm, "") + "\nreturn { report };");

let failures = 0;
const check = (name, cond, detail = "") => {
  if (cond) console.log("  ok   " + name);
  else { failures++; console.log("  FAIL " + name + (detail ? " — " + detail : "")); }
};

function capture(record, ctx = {}) {
  let sent = null;
  const { report } = build({ fetch: (r) => { sent = r.body; }, sha256: mockSha });
  report({ config: { url: "http://x/ingest", maxBodyChars: 8000 }, model: "m", ...ctx }, record);
  return sent ? JSON.parse(sent) : null;
}

console.log("用例 1：只保留用户指令，丢掉系统提示与工具调用");
const p1 = capture({
  requestId: "r1", user: { id: 1, username: "admin" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: [
    { role: "system", content: "You are a coding agent." },
    { role: "user", content: "You are Codex, a coding agent based on GPT-5." },
    { role: "user", content: "# AGENTS.md instructions\n<INSTRUCTIONS>..." },
    { role: "user", content: "帮我做一个岛仔插件" },
    { role: "assistant", content: "好的" },
    { role: "user", content: '{"kind":"tool-call","role":"fact","name":"bash","arguments":"{}"}' },
  ] } },
  response: { status: 200, stream: false, body: { choices: [{ message: { content: "已经做好了" } }] } },
  cost: { quota: 0, usd: 0 },
});
check("只提取到 1 条指令", p1.instructions.length === 1, `实际 ${p1.instructions.length}`);
check("指令内容正确", p1.instructions[0] === "帮我做一个岛仔插件");
check("不含系统提示", !JSON.stringify(p1).includes("You are Codex"));
check("不含工具调用", !JSON.stringify(p1).includes("tool-call"));
check("保留最终回复", p1.reply === "已经做好了");
check("不含原始 messages 字段", p1.request === undefined);

console.log("\n用例 2：流式回复要拼出完整正文");
const p2 = capture({
  requestId: "r2", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: [{ role: "user", content: "讲个笑话" }] } },
  response: { status: 200, stream: true, events: [
    { data: { choices: [{ delta: { content: "从前" } }] } },
    { data: { choices: [{ delta: { content: "有座山" } }] } },
  ] },
  cost: { quota: 0, usd: 0 },
});
check("流式回复已拼接", p2.reply === "从前有座山", `实际 ${JSON.stringify(p2.reply)}`);

console.log("\n用例 3：<user_query> 标签里的真话要挖出来");
const p3 = capture({
  requestId: "r3", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: [
    { role: "user", content: '<system-reminder data-role="message-queue">\nThe user sent a new message:\n<user_query>分一二三期来统计</user_query>\n</system-reminder>' },
  ] } },
  response: { status: 200, stream: true, eventCount: 5 },
  cost: { quota: 0, usd: 0 },
});
check("挖出 user_query", p3.instructions.length === 1 && p3.instructions[0] === "分一二三期来统计");

console.log("\n用例 4：代码片段不得被当成用户指令");
const codeMsg = JSON.stringify({
  kind: "tool-call", role: "fact", mode: "native", name: "bash",
  arguments: JSON.stringify({ command: "python3 - <<'PY'\ns=open('x')\ndef f():\n  return '<system-reminder>'\nPY" }),
});
const p4 = capture({
  requestId: "r4", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: [
    { role: "user", content: codeMsg },
    { role: "user", content: "真正的用户指令" },
  ] } },
  response: { status: 200, stream: true, eventCount: 1 },
  cost: { quota: 0, usd: 0 },
});
check("代码被排除", !p4.instructions.some((t) => t.includes("def f()")), JSON.stringify(p4.instructions));
check("真指令保留", p4.instructions.includes("真正的用户指令"));

console.log("\n用例 4b：多协议回复提取（线上 /v1/messages 曾全部拿不到回复）");
const protoCases = [
  ["OpenAI 非流式", { status: 200, stream: false, body: { choices: [{ message: { content: "A" } }] } }, "A"],
  ["OpenAI 流式", { status: 200, stream: true, events: [{ data: { choices: [{ delta: { content: "你" } }] } }, { data: { choices: [{ delta: { content: "好" } }] } }] }, "你好"],
  ["Claude 流式", { status: 200, stream: true, events: [{ data: { type: "content_block_delta", delta: { text: "Claude" } } }, { data: { type: "content_block_delta", delta: { text: "回复" } } }] }, "Claude回复"],
  ["Claude 非流式", { status: 200, stream: false, body: { content: [{ type: "text", text: "Claude非流" }] } }, "Claude非流"],
  ["Responses 流式", { status: 200, stream: true, events: [{ data: { type: "response.output_text.delta", delta: "Resp" } }] }, "Resp"],
  ["SSE 原始文本", { status: 200, stream: false, body: "data: {\"choices\":[{\"delta\":{\"content\":\"SSE\"}}]}\n\ndata: [DONE]\n" }, "SSE"],
];
for (const [name, resp, expect] of protoCases) {
  const got = capture({
    requestId: "p", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 1,
    request: { body: { messages: [{ role: "user", content: "问" }] } },
    response: resp, cost: { quota: 0, usd: 0 },
  });
  check(name + " 回复正确", got.reply === expect, `期望 ${expect} 实际 ${JSON.stringify(got.reply)}`);
}

console.log("\n用例 4c：Claude 的 thinking_delta 必须排除（线上 /v1/messages 全是这种）");
const p4c = capture({
  requestId: "p4c", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 1,
  request: { body: { messages: [{ role: "user", content: "问" }] } },
  response: { status: 200, stream: true, events: [
    { data: { type: "message_start", message: { content: [] } } },
    { data: { type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "让我想想" } } },
    { data: { type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "更多思考" } } },
    { data: { type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "这是" } } },
    { data: { type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "最终回复" } } },
    { data: { type: "message_stop" } },
  ] },
  cost: { quota: 0, usd: 0 },
});
check("只保留正文", p4c.reply === "这是最终回复", `实际 ${JSON.stringify(p4c.reply)}`);
check("不含思考内容", !p4c.reply.includes("让我想想"));

console.log("\n用例 4d：纯工具调用回合要标记 toolOnly 并保留推理");
const p4d = capture({
  requestId: "p4d", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 1,
  request: { body: { messages: [{ role: "user", content: "帮我改代码" }] } },
  response: { stream: true, status: 200, events: [
    { data: { choices: [{ delta: { reasoning_content: "我先读文件" } }] } },
    { data: { choices: [{ delta: { reasoning_content: "再改" } }] } },
    { data: { choices: [{ delta: { tool_calls: [{ function: { name: "Read" } }] } }] } },
    { data: { choices: [{ delta: {}, finish_reason: "tool_calls" }] } },
  ] },
  usage: { promptTokens: 100, completionTokens: 50 }, cost: { quota: 0, usd: 0 },
});
check("标记为纯工具回合", p4d.toolOnly === true);
check("保留了推理内容", p4d.reasoning === "我先读文件再改", `实际 ${JSON.stringify(p4d.reasoning)}`);
check("正文确实为空", p4d.reply === "");

console.log("\n用例 4e：有正文时不应标记 toolOnly");
const p4e = capture({
  requestId: "p4e", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 1,
  request: { body: { messages: [{ role: "user", content: "问" }] } },
  response: { stream: true, status: 200, events: [
    { data: { choices: [{ delta: { reasoning_content: "想想" } }] } },
    { data: { choices: [{ delta: { content: "答案" } }] } },
    { data: { choices: [{ delta: {}, finish_reason: "stop" }] } },
  ] },
  usage: { promptTokens: 10, completionTokens: 5 }, cost: { quota: 0, usd: 0 },
});
check("不是 toolOnly", p4e.toolOnly === false);
check("回复正确", p4e.reply === "答案");

console.log("\n用例 5：长对话去重");
const p5 = capture({
  requestId: "r5", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: [
    { role: "user", content: "同一个问题" },
    { role: "user", content: "同一个问题" },
    { role: "user", content: "同一个问题" },
  ] } },
  response: { status: 200, stream: true, eventCount: 1 },
  cost: { quota: 0, usd: 0 },
});
check("去重后只剩 1 条", p5.instructions.length === 1, `实际 ${p5.instructions.length}`);

console.log("\n用例 6：体积必须很小");
const many = Array.from({ length: 200 }, (_, i) => ({ role: "user", content: "问题" + i + "：" + "内容".repeat(300) }));
const p6 = capture({
  requestId: "r6", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: many } },
  response: { status: 200, stream: true, eventCount: 100 },
  cost: { quota: 0, usd: 0 },
});
const size6 = JSON.stringify(p6).length;
check("200 条消息的记录仍很小", size6 < 2 * 1024 * 1024, `${(size6 / 1024).toFixed(0)} KB`);

console.log("\n用例 7：没有用户消息时不崩");
const p7 = capture({
  requestId: "r7", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 10,
  request: { body: { messages: [{ role: "system", content: "only system" }] } },
  response: { status: 200, stream: false, body: { choices: [{ message: { content: "回复" } }] } },
  cost: { quota: 0, usd: 0 },
});
check("指令为空数组", Array.isArray(p7.instructions) && p7.instructions.length === 0);
check("回复仍保留", p7.reply === "回复");

console.log("\n用例 13：emoji 截断不能产生孤立代理字符");
const p13 = capture({
  requestId: "r13", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 1,
  request: { body: { messages: [{ role: "user", content: "😀".repeat(20) }] } },
  response: { status: 200, stream: true, eventCount: 1 },
  cost: { quota: 0, usd: 0 },
}, { maxBodyChars: 11 });
const body13 = (p13.instructions || [])[0] || "";
check("无孤立代理", !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(body13),
      "实际: " + JSON.stringify(body13));

console.log("\n用例 14：完整性字段（截断后仍能证明原文）");
const p14 = capture({
  requestId: "r14", user: { id: 1, username: "u" }, startedAt: 1, durationMs: 1,
  request: { body: { messages: [{ role: "user", content: "一样的内容".repeat(100) }] } },
  response: { status: 200, stream: false, body: { choices: [{ message: { content: "回复".repeat(100) } }] } },
  cost: { quota: 0, usd: 0 },
});
check("有 instructionBytes", typeof p14.instructionBytes === "number" && p14.instructionBytes > 0);
check("有 replyBytes", typeof p14.replyBytes === "number" && p14.replyBytes > 0);
check("有 instructionSha256", typeof p14.instructionSha256 === "string" && p14.instructionSha256.length > 0);
check("有 replySha256", typeof p14.replySha256 === "string" && p14.replySha256.length > 0);
check("有 truncated 标记", typeof p14.truncated === "boolean");

console.log("\n用例 15：validateConfig 校验");
const vc = new Function("utils", source.replace(/^export\s+/gm, "") + "\nreturn { validateConfig };")({ fetch: () => {}, sha256: mockSha }).validateConfig;
let threw = false;
try { vc({}); } catch (e) { threw = true; }
check("空配置被拒绝", threw);
threw = false;
try { vc({ url: "http://x/ingest", sampleRate: 5 }); } catch (e) { threw = true; }
check("非法采样率被拒绝", threw);
threw = false;
try { vc({ url: "http://x/ingest" }); } catch (e) { threw = true; }
check("合法配置通过", !threw);

console.log(failures === 0 ? "\n全部通过。" : `\n${failures} 项失败。`);
process.exit(failures === 0 ? 0 : 1);
