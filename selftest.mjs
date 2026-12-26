/*
 * 插件自测：不启动 new-api，直接把仿真 record 喂给 report()，
 * 校验 payload 结构、体积上限、配置校验和截断行为。
 *
 * 运行：
 *   node selftest.mjs
 */
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("./plugin.js", import.meta.url), "utf8");

// 把 ESM 源码包成可求值的函数，注入一个假的 utils
const mockSha = (str) => {
  let h = 0;
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) | 0;
  return "mock" + Math.abs(h).toString(16).padStart(8, "0");
};
const build = new Function(
  "utils",
  source.replace(/^export\s+/gm, "") + "\nreturn { meta, report, validateConfig };"
);

const sent = [];
const utils = {
  sha256: mockSha,
  fetch(request) {
    if (typeof request.body !== "string") throw new Error("body must be a string");
    if (new TextEncoder().encode(request.body).length > 1024 * 1024) {
      throw new Error("body exceeds 1 MiB");
    }
    sent.push(request);
    return { status: 200, body: { ok: true } };
  },
};
const { meta, report, validateConfig } = build(utils);

const bytes = (s) => new TextEncoder().encode(s).length;
let failures = 0;
const check = (name, cond, detail = "") => {
  if (cond) console.log("  ok   " + name);
  else { failures++; console.log("  FAIL " + name + (detail ? " — " + detail : "")); }
};

// ---------------------------------------------------------------- 用例 1
console.log("用例 1：提取用户指令与最终回复");
report(
  { config: { url: "http://127.0.0.1:8899/ingest" }, model: "deepseek-chat" },
  {
    requestId: "req-abc123",
    user: { id: 7, username: "alice" },
    token: { id: 12, name: "prod-key" },
    startedAt: 1764735000000,
    durationMs: 1830,
    firstResponseMs: 420,
    request: {
      body: {
        model: "deepseek-chat",
        messages: [
          { role: "system", content: "你是一个严谨的助理。" },
          { role: "user", content: "new-api 的审计日志和用量日志有什么区别" },
        ],
      },
    },
    response: {
      status: 200,
      contentType: "application/json",
      stream: false,
      bytes: 812,
      body: {
        id: "chatcmpl-1",
        choices: [{ index: 0, message: { role: "assistant", content: "用量日志记配额，审计日志记操作。" } }],
        usage: { prompt_tokens: 128, completion_tokens: 64 },
      },
    },
    usage: { promptTokens: 128, completionTokens: 64 },
    cost: { quota: 5000, usd: 0.01 },
  }
);
check("发出了 1 条记录", sent.length === 1);
if (sent[0]) {
  const payload = JSON.parse(sent[0].body);
  check("method 是 POST", sent[0].method === "POST");
  check("URL 正确", sent[0].url === "http://127.0.0.1:8899/ingest");
  check("带 Content-Type", sent[0].headers["Content-Type"] === "application/json");
  check("无 token 时不带 X-Audit-Token", !("X-Audit-Token" in sent[0].headers));
  check("用户名保留", payload.user.username === "alice");
  check("模型保留", payload.model === "deepseek-chat");
  check("指令提取正确", Array.isArray(payload.instructions) && payload.instructions.length === 1,
        `实际 ${JSON.stringify(payload.instructions)}`);
  check("指令内容正确", payload.instructions[0] === "new-api 的审计日志和用量日志有什么区别");
  check("不含 system 提示", !JSON.stringify(payload).includes("你是一个严谨的助理"));
  check("回复保留", payload.reply === "用量日志记配额，审计日志记操作。");
  check("用量保留", payload.usage.promptTokens === 128);
  check("费用保留", payload.cost.usd === 0.01);
  check("完整性字段存在", typeof payload.instructionSha256 === "string"
        && typeof payload.replySha256 === "string"
        && typeof payload.instructionBytes === "number");
  check("体积小于 1 MiB", bytes(sent[0].body) < 1024 * 1024);
}

// ---------------------------------------------------------------- 用例 2
console.log("用例 2：配置了 token 与空 request");
sent.length = 0;
report(
  { config: { url: "http://127.0.0.1:8899/ingest", token: "s3cret" }, model: "gpt-4o" },
  { requestId: "r2", startedAt: Date.now(), durationMs: 10, request: null, response: null,
    usage: null, cost: { quota: 0, usd: 0 } }
);
check("带上 X-Audit-Token", sent[0] && sent[0].headers["X-Audit-Token"] === "s3cret");
check("空 request/response 不崩", sent.length === 1);

// ---------------------------------------------------------------- 用例 3/4
console.log("用例 3：采样率 0 应当完全跳过");
sent.length = 0;
report({ config: { url: "http://x/ingest", sampleRate: 0 }, model: "m" },
       { requestId: "r3", startedAt: Date.now(), durationMs: 1 });
check("采样率 0 不发送", sent.length === 0);

console.log("用例 4：没配 url 时静默跳过");
sent.length = 0;
report({ config: {}, model: "m" }, { requestId: "r4", startedAt: Date.now(), durationMs: 1 });
check("无 url 不发送", sent.length === 0);

// ---------------------------------------------------------------- 用例 5
console.log("用例 5：超长内容必须被裁到 1 MiB 以内");
sent.length = 0;
const huge = "汉".repeat(400000);           // 约 1.2 MB 的 UTF-8
report(
  { config: { url: "http://127.0.0.1:8899/ingest", sampleRate: 1, maxBodyChars: 8000 },
    model: "deepseek-chat" },
  {
    requestId: "req-huge",
    user: { id: 1, username: "bob" },
    startedAt: 1764735000000,
    durationMs: 900,
    request: { body: { model: "deepseek-chat", messages: [{ role: "user", content: huge }] } },
    response: { status: 200, contentType: "application/json", stream: false, bytes: 100,
                body: { choices: [{ message: { role: "assistant", content: huge } }] } },
    usage: { promptTokens: 300000, completionTokens: 1000 },
    cost: { quota: 100, usd: 0.0002 },
  }
);
check("超长记录仍然发出（而非抛错）", sent.length === 1);
if (sent[0]) {
  const size = bytes(sent[0].body);
  check("体积 ≤ 900 KB", size <= 900 * 1024, `实际 ${size} 字节`);
  check("体积 < 1 MiB 硬上限", size < 1024 * 1024);
  const payload = JSON.parse(sent[0].body);
  check("元数据仍在", payload.requestId === "req-huge" && payload.user.username === "bob");
  const instr = (payload.instructions || [])[0] || "";
  check("指令被截断并标注", instr.includes("…[截断]") && instr.length <= 8100,
        `长度 ${instr.length}`);
  check("截断时保留原始字节数", typeof payload.instructionBytes === "number"
        && payload.instructionBytes > 100000);
}

// ---------------------------------------------------------------- 用例 6
console.log("用例 6：流式响应仍提取到最终回复");
sent.length = 0;
report(
  { config: { url: "http://127.0.0.1:8899/ingest", maxBodyChars: 100 },
    model: "deepseek-chat" },
  {
    requestId: "req-stream",
    user: { id: 2, username: "carol" },
    startedAt: Date.now(), durationMs: 5000,
    request: { body: { model: "deepseek-chat", stream: true, messages: [{ role: "user", content: "hi" }] } },
    response: { status: 200, contentType: "text/event-stream", stream: true, bytes: 20480,
                events: Array.from({ length: 120 }, (_, i) => ({ data: { choices: [{ delta: { content: "字" } }] } })) },
    usage: { promptTokens: 10, completionTokens: 120 },
    cost: { quota: 1, usd: 0.000002 },
  }
);
check("流式记录发出", sent.length === 1);
if (sent[0]) {
  const payload = JSON.parse(sent[0].body);
  check("指令提取到", payload.instructions.length === 1 && payload.instructions[0] === "hi");
  check("回复提取到", typeof payload.reply === "string" && payload.reply.length > 0);
  check("不携带原始 events 数组", !Array.isArray(payload.response?.events)
        && !Array.isArray(payload.events));
  check("体积可控", bytes(sent[0].body) < 200000);
}

// ---------------------------------------------------------------- 用例 7
console.log("用例 7：失败请求要带上错误");
sent.length = 0;
report(
  { config: { url: "http://127.0.0.1:8899/ingest" }, model: "deepseek-chat" },
  {
    requestId: "req-err",
    user: { id: 3, username: "dave" },
    startedAt: Date.now(), durationMs: 230,
    request: { body: { model: "deepseek-chat", messages: [{ role: "user", content: "x" }] } },
    response: { status: 429, contentType: "application/json", stream: false, bytes: 90,
                body: { error: { message: "rate limited" } } },
    cost: { quota: 0, usd: 0 },
    error: { status: 429, code: "rate_limit", type: "new_api_error", message: "上游限流" },
  }
);
check("错误请求发出", sent.length === 1);
if (sent[0]) {
  const payload = JSON.parse(sent[0].body);
  check("错误字段完整", payload.error.status === 429 && payload.error.message === "上游限流");
}

// ---------------------------------------------------------------- 用例 8
console.log("用例 8：manifest 基本约束");
check("apiVersion 为 1", meta.apiVersion === 1);
check("key 合法", /^[a-z0-9_-]+$/.test(meta.key));
check("version 是 semver", /^\d+\.\d+\.\d+$/.test(meta.version));
check("name 带 en", typeof meta.name.en === "string");
check("有 configSchema", meta.configSchema && meta.configSchema.type === "object");
check("url 字段是 url 格式", meta.configSchema.properties.url.format === "url");
check("key 长度 ≤ 30", meta.key.length <= 30);
check("声明了 optional", meta.optional === true);
check("带 samples", Array.isArray(meta.samples) && meta.samples.length > 0);

// ---------------------------------------------------------------- 用例 9
console.log("用例 9：validateConfig 配置校验");
let threw = false;
try { validateConfig({}); } catch (e) { threw = true; }
check("空配置被拒绝", threw);
threw = false;
try { validateConfig({ url: "127.0.0.1:8899/ingest" }); } catch (e) { threw = true; }
check("缺协议被拒绝", threw);
threw = false;
try { validateConfig({ url: "http://x/ingest", sampleRate: 2 }); } catch (e) { threw = true; }
check("采样率越界被拒绝", threw);
threw = false;
try { validateConfig({ url: "http://x/ingest", maxBodyChars: -5 }); } catch (e) { threw = true; }
check("负数被拒绝", threw);
threw = false;
try { validateConfig({ url: "http://x/ingest" }); } catch (e) { threw = true; }
check("合法配置通过", !threw);

console.log(failures === 0 ? "\n全部通过。" : `\n${failures} 项失败。`);
process.exit(failures === 0 ? 0 : 1);
