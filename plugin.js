/**
 * new-api 请求审计（report 钩子）
 * ---------------------------------------------------------------
 * 在每次请求完成、用量结算之后，把「用户指令 + 模型最终回复 + 用量 + 费用 + 错误」
 * POST 给一个自己跑着的查看服务。不落库、不改宿主代码。
 *
 * 安装方式（新版 new-api）：
 *   1) 管理后台 → 插件 → 已安装 → 上传插件 → 选本文件
 *   2) 管理后台 → 请求处理 → 添加 → 选「请求审计」
 *      用在哪里选「所有请求」，填上配置里的接收地址和访问令牌
 *
 * 注意：
 *   - report 是异步旁路，队列满了会丢记录，不能当合规证据链。
 *   - 记录里没有客户端 IP（宿主不提供），要看 IP 得另配。
 *   - utils.fetch 的 POST body 上限是 1 MiB，所以下面会主动瘦身。
 */

export const meta = {
  apiVersion: 1,
  key: "request-audit",
  name: { en: "Request audit", zh: "请求审计" },
  description: {
    en: "Records only the user instructions and the final reply of each request",
    zh: "只记录每个请求的用户指令与最终回复",
  },
  version: "2.3.0",
  author: { name: "self-hosted" },
  // 声明插件失败不影响请求本身（与 report 里 try/catch 吞异常一致）。
  // 宿主会把失败的实例跳过并记一条系统日志，而不是给客户端 500。
  optional: true,
  configSchema: {
    type: "object",
    properties: {
      url: {
        type: "string",
        format: "url",
        title: { en: "Collector URL", zh: "接收地址" },
        description: {
          en: "Where records are POSTed, for example http://192.168.1.10:8899/ingest",
          zh: "记录要 POST 到的地址，例如 http://192.168.1.10:8899/ingest",
        },
        examples: ["http://127.0.0.1:8899/ingest"],
        maxLength: 1024,
      },
      token: {
        type: "string",
        format: "password",
        title: { en: "Access token", zh: "访问令牌" },
        description: {
          en: "Optional. Sent as the X-Audit-Token header; leave empty when the collector accepts anyone.",
          zh: "可选。作为 X-Audit-Token 头发送；收集端不校验就留空。",
        },
        maxLength: 256,
      },
      sampleRate: {
        type: "number",
        title: { en: "Sample rate", zh: "采样比例" },
        description: {
          en: "Share of requests to record. 1 records every request; 0.1 records about one in ten.",
          zh: "记录多少比例的请求。1 = 全部，0.1 = 大约十分之一。",
        },
        default: 1,
        minimum: 0,
        maximum: 1,
      },
      maxBodyChars: {
        type: "number",
        title: { en: "Max characters per message", zh: "单条消息最大字符数" },
        description: {
          en: "Long messages are cut to this length before sending. 0 keeps them whole until the size limit hits.",
          zh: "过长的消息在发送前截断到这个长度。0 表示不预截，直到撞上体积上限。",
        },
        default: 8000,
        minimum: 0,
        maximum: 100000,
      },
    },
    required: ["url"],
  },
  // 管理后台的「试运行」会列出这些样例，方便验证插件是否正常工作
  samples: [
    {
      name: { en: "A short chat request", zh: "一个简短的对话请求" },
      lang: "zh",
      format: "openai",
      body: { model: "deepseek-chat", messages: [{ role: "user", content: "帮我看看这段代码有什么问题" }] },
    },
    {
      name: { en: "A short chat request", zh: "一个简短的对话请求" },
      lang: "en",
      format: "openai",
      body: { model: "gpt-4o-mini", messages: [{ role: "user", content: "What is in this request?" }] },
    },
  ],
};

// utils.fetch 的 POST body 硬上限是 1 MiB，留出 JSON 信封的余量。
const MAX_BYTES = 900000;

/** 按 UTF-8 字节数计算，中文字符不可能被算成 1 个字节。 */
function utf8Len(text) {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff) {
      // 代理对：一个补充平面字符算 4 字节，跳过低位代理
      bytes += 4;
      i++;
    } else bytes += 3;
  }
  return bytes;
}

function stringify(value) {
  return JSON.stringify(value);
}

function numberOr(value, fallback) {
  return typeof value === "number" && isFinite(value) ? value : fallback;
}

/** 消息数组里的纯文本，用来在瘦身时做长度裁剪。 */
function trimContent(content, maxChars) {
  if (maxChars <= 0) return content;
  if (typeof content === "string") {
    if (content.length <= maxChars) return content;
    const mark = "…[截断]";
    // 标记本身也占长度，必须算进预算，否则结果会超出 maxChars
    const keep = Math.max(0, maxChars - mark.length);
    return content.slice(0, keep) + mark;
  }
  if (Array.isArray(content)) {
    // 数组的总长度同样受上限约束。
    // 曾经这里对每个 part 单独截断，结果 7 个各 1700 字的 part
    // 每个都没超限，合起来 12343 字照样突破上限。
    let used = 0;
    const out = [];
    for (const part of content) {
      if (part && typeof part === "object" && typeof part.text === "string") {
        const remain = maxChars - used;
        if (remain <= 0) break;                  // 预算用完，后面的 part 直接丢弃
        const copy = {};
        for (const key in part) copy[key] = part[key];
        copy.text = trimContent(part.text, remain);
        used += copy.text.length;
        out.push(copy);
        continue;
      }
      out.push(part);
    }
    return out;
  }
  return content;
}

// 整体请求正文的字符预算。maxBodyChars 只管单条消息，
// 管不住「254 条历史消息」这种长对话，所以再加一层总量控制。
const MAX_REQUEST_CHARS_BUDGET = 120000;

/** 保留最近的消息（最近的对话最有参考价值），总字符数压到预算内。 */
function budgetMessages(messages, budget) {
  if (!Array.isArray(messages) || messages.length === 0) return messages;
  const kept = [];
  let used = 0;
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    const len = typeof m.content === "string" ? m.content.length
              : Array.isArray(m.content) ? JSON.stringify(m.content).length
              : 0;
    // system 提示词永远保留，体量小且说明上下文
    const isSystem = m.role === "system";
    if (!isSystem && used + len > budget && kept.length > 0) {
      continue;
    }
    kept.unshift(m);
    if (!isSystem) used += len;
  }
  return kept;
}

function trimRequest(request, maxChars) {
  if (!request || typeof request !== "object") return request;
  const body = request.body;
  if (!body || typeof body !== "object") return request;
  const copy = { body: {} };
  for (const key in body) copy.body[key] = body[key];
  if (Array.isArray(body.messages)) {
    // 先做总量预算裁剪，再逐条截断
    const originalCount = body.messages.length;
    copy.body.messages = budgetMessages(body.messages, MAX_REQUEST_CHARS_BUDGET).map((message) => {
      const next = {};
      for (const key in message) next[key] = message[key];
      if (next.content !== undefined) next.content = trimContent(next.content, maxChars);
      return next;
    });
    // 记下原始规模，便于判断「这条是不是被裁过的长对话」
    if (copy.body.messages.length < originalCount) {
      copy.body.messageCountOriginal = originalCount;
      copy.body.messagesTrimmed = true;
    }
  }
  for (const key of ["input", "prompt", "contents"]) {
    if (Array.isArray(body[key])) copy.body[key] = trimContent(body[key], maxChars);
    else if (typeof body[key] === "string") copy.body[key] = trimContent(body[key], maxChars);
  }
  return copy;
}

function trimResponse(response, maxChars) {
  if (!response || typeof response !== "object") return response;
  const copy = {};
  for (const key in response) {
    if (key === "events" && Array.isArray(response.events)) {
      // 流式响应只留事件条数，正文已经由裁剪后的 body 表达过了
      copy.eventCount = response.events.length;
      copy.truncated = true;
      continue;
    }
    if (key === "body" && response.body && typeof response.body === "object") {
      const body = response.body;
      const trimmed = {};
      for (const bodyKey in body) trimmed[bodyKey] = body[bodyKey];
      if (Array.isArray(body.choices)) {
        trimmed.choices = body.choices.map((choice) => {
          const next = {};
          for (const ck in choice) next[ck] = choice[ck];
          if (next.message && typeof next.message.content !== "undefined") {
            next.message = { role: next.message.role, content: trimContent(next.message.content, maxChars) };
          }
          if (next.delta && typeof next.delta.content !== "undefined") {
            next.delta = { content: trimContent(next.delta.content, maxChars) };
          }
          return next;
        });
      }
      if (typeof trimmed.output_text === "string") {
        trimmed.output_text = trimContent(trimmed.output_text, maxChars);
      }
      copy[key] = trimmed;
      continue;
    }
    if (key === "body" && typeof response.body === "string") {
      copy[key] = trimContent(response.body, maxChars);
      continue;
    }
    copy[key] = response[key];
  }
  return copy;
}

/**
 * 逐级瘦身，直到能塞进 utils.fetch 的请求体上限。
 * 顺序：原始 → 去掉流式事件 → 裁消息正文 → 丢弃响应体 → 丢弃请求体。
 */
function shrink(payload, maxBodyChars) {
  const stages = [
    // 第一段就同时裁剪请求和响应。
    // 这里曾经只裁响应，结果只要总大小没超过上限，请求正文就原样透传，
    // maxBodyChars 形同虚设（实测出现过单条消息 41KB）。
    // 另外先把流式事件折叠成 eventCount，事件数组与最终正文重复，白占体积。
    () => {
      const next = clone(payload);
      next.request = trimRequest(next.request, maxBodyChars);
      next.response = trimResponse(next.response, maxBodyChars);
      return next;
    },
    () => {
      const next = clone(payload);
      next.request = trimRequest(next.request, maxBodyChars);
      if (next.response) {
        next.response = { status: next.response.status, bytes: next.response.bytes, truncated: true };
      }
      next.degraded = "response dropped for size";
      return next;
    },
    () => {
      const next = clone(payload);
      const body = next.request && next.request.body;
      next.request = {
        body: body && typeof body === "object"
          ? { model: body.model, stream: body.stream, messageCount: Array.isArray(body.messages) ? body.messages.length : undefined }
          : null,
      };
      if (next.response) {
        next.response = { status: next.response.status, bytes: next.response.bytes, truncated: true };
      }
      next.degraded = "body dropped for size";
      return next;
    },
  ];

  let last = "";
  for (const stage of stages) {
    const candidate = stage();
    const text = stringify(candidate);
    last = text;
    if (utf8Len(text) <= MAX_BYTES) return text;
  }
  // 极端情况：连元数据都超了，只发最小的骨架
  return stringify({
    requestId: payload.requestId,
    startedAt: payload.startedAt,
    model: payload.model,
    degraded: "metadata only",
    error: payload.error
      ? { status: payload.error.status, message: trimContent(payload.error.message || "", 2000) }
      : null,
  });
}

function clone(value) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(clone);
  const copy = {};
  for (const key in value) copy[key] = clone(value[key]);
  return copy;
}

/**
 * 从「JSON 包装的提问」里抽出自然语言问题。
 *
 * 有些客户端把用户的问题包在 JSON 里发给模型，例如：
 *   {"question":"第140届第三期的物流集货，按渠道分开列出家数和占比，合计多少家",
 *    "sources":[{"description":"...","options":{...}}]}
 * 这时用户真正问的是 question 字段，不是整段 JSON。
 * 抽不到合适字段就返回 null，交回上层按普通文本处理。
 */
function extractJsonQuestion(text) {
  const stripped = String(text || "").trim();
  if (!stripped.startsWith("{")) return null;
  let obj;
  try {
    obj = JSON.parse(stripped);
  } catch (error) {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;

  // 只要 kind 是工具/上下文类的，就不是用户提问，交给上层丢弃
  const kind = String(obj.kind || "");
  if (kind === "tool-call" || kind === "tool-result" || kind === "tool_result" ||
      kind === "runtime-context" || kind === "skill-catalog" ||
      kind === "time-context" || kind === "user-context" ||
      kind === "additional-data" || kind === "message-queue") {
    return null;
  }

  for (const field of ["question", "query", "prompt", "text", "message",
                       "content", "instruction", "user_message", "input"]) {
    const value = obj[field];
    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
  }
  return null;
}

function isInjected(text) {
  const stripped = String(text || "").trim();
  if (!stripped) return true;

  // 这些标记出现在消息的任何位置都说明它不是用户原话：
  // agent 客户端会把系统上下文、后台任务通知塞进 role=user 的消息里。
  const lower = stripped.toLowerCase();
  const markers = [
    "<system-reminder", "system notification", "time sampled",
    "browser time zone", "elapsed since", "you are an ai agent",
    "you are codex", "you are claude", "you are chatgpt",
    "the user changed the approval policy",
    "<instructions>", "agents.md", "length name", "drwxr-xr-x",
    "stdout:", "stderr:", "<environment", "another language model started",
    "context usage is high", "mnemon runtime memory", "runtime memory snapshot",
    "search documents for substantial", "plugin rules:", "host rules:",
    "the following information describes", "a skill is a reusable set",
    "background job ", "finished [status:", "started in background",
    "shell: powershell", "shell: pwsh", "default cwd:",
    "[model changed:", "[system notification", "<current_time>",
    "user_info", "os version:", "ide theme:", "workspace folder:",
  ];
  if (markers.some((m) => lower.includes(m))) return true;

  // —— 以下几条曾经误杀真实指令，逐条收紧 ——

  // 转义特征：要求「整体都是转义文本」，而不是出现几次 \n。
  // 用户贴一段带换行的日志或 JSON 是很正常的。
  const escapeCount = (lower.match(/\\n/g) || []).length;
  const isMostlyEscaped = escapeCount >= 8 && escapeCount * 2 > stripped.length / 20;
  if (isMostlyEscaped) return true;

  // 代码特征：原来「命中 3 个代码关键词就当注入」，会把
  // 「帮我看看这个文件：import os / def main() / const x = 1，为什么报错」
  // 这种正常提问误杀。改为要求这些关键词**出现在行首**，
  // 也就是整段看起来是一段代码而不是在说话。
  // 注意：这里不能把关键字拼进长正则（含竖线分隔符时），插件的语法检查器
  // 会把它误判成模块导入语句而拒绝加载整个插件（踩过一次）。
  // 所以用关键字数组 + 逐行匹配。
  const codeKeywords = ["def ", "function ", "const ", "import ", "return ", "class ", "#include", "public ", "private "];
  let codeLineHits = 0;
  for (const line of stripped.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    for (const kw of codeKeywords) {
      if (t.startsWith(kw)) { codeLineHits++; break; }
    }
  }
  if (codeLineHits >= 6) return true;

  if (stripped.startsWith("environment")) return true;
  if (stripped.startsWith("[")) return true;
  if (stripped.startsWith("|") && !/[?？]|帮我|请|为什么|怎么/.test(stripped)) return true;
  if (stripped.startsWith("##") && !/[?？]|帮我|请|为什么|怎么/.test(stripped)) return true;
  if (stripped.startsWith("<") && !/[?？]|帮我|请|为什么|怎么/.test(stripped)) return true;
  if (/^image\s+"/i.test(stripped) || /^file\s+"/i.test(stripped)) return true;
  if (/^[0-9a-f]{32,}$/i.test(stripped)) return true;

  // 以 { 开头：只有当它确实是「纯 JSON、没有一句人话」时才算注入。
  // 用户贴 JSON 问「这里哪里错了」是常见操作。
  if (stripped.startsWith("{")) {
    const hasQuestion = /[?？]|帮我|请|为什么|怎么|哪里|错误|问题|不对/.test(stripped);
    if (!hasQuestion) {
      // 没有提问意图的纯 JSON，多半是工具参数或上下文
      return true;
    }
  }

  return false;
}

/** 把 content 拍平成纯文本（可能是字符串、数组、或结构化 JSON）。 */
function flattenText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts = [];
    for (const part of content) {
      if (typeof part === "string") parts.push(part);
      else if (part && typeof part === "object" && typeof part.text === "string") parts.push(part.text);
    }
    return parts.join("\n");
  }
  return "";
}

/** 从结构化包装里抠出用户真话：{"kind":"user-message","role":"user-instruction",...} */
function unwrapUserMessage(content) {
  if (typeof content !== "string") return null;
  let stripped = content.trim();
  if (!stripped.startsWith("{")) return null;

  // 有些客户端的 content 是被 JSON 字符串化过的一层，
  // 即 {"kind":"tool-call",...,"arguments":"{...}"} 里还嵌着转义内容。
  // 解析失败时尝试再解一次字符串。
  let obj = null;
  for (let attempt = 0; attempt < 2 && obj === null; attempt++) {
    try {
      obj = JSON.parse(stripped);
    } catch (error) {
      obj = null;
      break;
    }
    if (typeof obj === "string") {
      stripped = obj.trim();          // 解出的是字符串，再来一次
      obj = null;
      continue;
    }
  }
  if (!obj || typeof obj !== "object") return null;

  const kind = String(obj.kind || "");
  const role = String(obj.role || "");

  // 工具调用/结果：明确不是用户内容
  if (kind.startsWith("tool") || kind === "tool_call" || kind === "tool_result") return "";
  if (role === "fact" && obj.name) return "";      // {"role":"fact","name":"bash"} 是工具调用
  if (obj.arguments !== undefined && obj.name) return "";
  if (kind === "tool-schema" || kind === "tool_schema") return "";

  if (role.includes("user-instruction") || kind === "user-message") {
    return flattenText(obj.content) || flattenText(obj.text) || "";
  }

  // 其余结构化 JSON：只有在它明确是工具/上下文时才丢弃。
  // 用户贴一段 JSON 问「这里哪里错了」是常见操作，不能一律当注入。
  // 返回 null 表示「无法判断」，交回上层按普通文本处理。
  if (kind === "runtime-context" || kind === "skill-catalog" ||
      kind === "time-context" || kind === "user-context" ||
      kind === "additional-data" || kind === "message-queue") {
    return "";
  }
  return null;
}

/** 挖出 <user_query> / <user_input> 这类标签里的真话。 */
function extractTaggedQuery(text) {
  for (const tag of ["user_query", "user_input", "user_message"]) {
    const open = "<" + tag + ">";
    const close = "</" + tag + ">";
    if (text.includes(open)) {
      const start = text.indexOf(open) + open.length;
      const end = text.indexOf(close, start);
      if (end > start) {
        const inner = text.slice(start, end).trim();
        if (inner) return inner;
      }
    }
  }
  return "";
}

/**
 * 只保留用户真正说的话。
 * 中间的客户端系统提示、工具调用回填、思考过程全部丢弃。
 */
function extractUserInstructions(request, maxChars) {
  const body = (request && request.body) || {};
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const picked = [];

  for (const message of messages) {
    if (!message || typeof message !== "object") continue;
    const role = String(message.role || message.type || "").toLowerCase();
    if (role !== "user" && role !== "human") continue;

    const raw = flattenText(message.content);
    if (!raw.trim()) continue;

    // 顺序很重要：先判断是不是结构化消息（工具调用/系统回填），
    // 再考虑从文本里抽标签。反过来做的话，工具调用代码里出现的
    // "<user_query>" 字面量会被误当成用户说的话。

    // 1) 结构化 JSON 包装。
    //    注意：必须先判断「是不是结构化消息」，再做文本标记检查。
    //    否则工具调用里内嵌的代码（比如恰好含 <system-reminder 字面量）
    //    会绕过工具调用判定，被当成用户原话。
    const unwrapped = unwrapUserMessage(message.content);
    if (unwrapped !== null) {
      const inner = String(unwrapped || "").trim();
      if (!inner) continue;            // 空串表示明确不是用户内容

      // 抽出来的内容可能还套着 <user_query> 标签
      const taggedInner = extractTaggedQuery(inner);
      let candidate = (taggedInner || inner).trim();

      // 如果它本身还是 JSON（嵌套包装），继续解一层
      if (candidate.startsWith("{")) {
        const deeper = unwrapUserMessage(candidate);
        if (deeper !== null) {
          candidate = String(deeper || "").trim();
          if (!candidate) continue;    // 内层是工具调用，丢弃
        } else {
          // 解不开的 JSON（多半是工具参数），不算用户原话
          continue;
        }
      }

      if (candidate && !isInjected(candidate)) picked.push(candidate);
      continue;
    }

    // 2.5) JSON 包装的提问：取出 question/query 等字段里的人话
    const jsonQuestion = extractJsonQuestion(raw);
    if (jsonQuestion && !isInjected(jsonQuestion)) {
      picked.push(jsonQuestion);
      continue;
    }

    // 3) 普通文本：先看有没有 <user_query> 之类的标签，再看是否注入
    const tagged = extractTaggedQuery(raw);
    if (tagged && !isInjected(tagged)) {
      picked.push(tagged);
      continue;
    }
    if (!isInjected(raw)) picked.push(raw.trim());
  }

  // 去掉重复（长对话里同一条指令会重复出现）
  const seen = new Set();
  const unique = [];
  for (const text of picked) {
    const key = text.slice(0, 200);
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(text);
  }

  const instructions = [];
  for (const text of unique) {
    instructions.push(truncate(text, maxChars));
  }
  return instructions;
}

/** 从响应里取出最终回复的正文。 */
// extractFinalReply 会把沿途的推理内容收集到这里，由调用方取走并清空。
let REASONING_SINK = [];

/** 取出 reasoning_content / reasoning 之类的推理文本。 */
function collectReasoning(obj) {
  if (!obj || typeof obj !== "object") return "";
  const pieces = [];

  if (Array.isArray(obj.choices)) {
    for (const choice of obj.choices) {
      if (!choice || typeof choice !== "object") continue;
      const delta = choice.delta || {};
      const message = choice.message || {};
      for (const holder of [delta, message]) {
        if (typeof holder.reasoning_content === "string") pieces.push(holder.reasoning_content);
        if (typeof holder.reasoning === "string") pieces.push(holder.reasoning);
      }
    }
  }
  // Anthropic 的 thinking_delta
  if (obj.type === "content_block_delta" && obj.delta) {
    if (String(obj.delta.type || "") === "thinking_delta" && typeof obj.delta.thinking === "string") {
      pieces.push(obj.delta.thinking);
    }
  }
  return pieces.join("");
}

function extractFinalReply(response, maxChars) {
  if (!response || typeof response !== "object") return "";

  // 1) 非流式：body 里直接有内容
  const body = response.body;
  if (typeof body === "string") {
    const text = tryParseSSE(body);
    if (text) return truncate(text, maxChars);
    return truncate(body, maxChars);
  }
  if (body && typeof body === "object") {
    const text = textFromObject(body);
    if (text) return truncate(text, maxChars);
  }

  // 2) 流式：把 events 里的增量拼起来
  const collected = [];
  let eventCount = 0;
  const events = response.events;
  if (Array.isArray(events)) {
    for (const event of events) {
      eventCount++;
      const data = event && event.data;
      if (data === undefined || data === null) continue;
      // data 可能是已解析的对象，也可能是原始字符串
      if (typeof data === "string") {
        if (data === "[DONE]") continue;
        let parsed = null;
        try {
          parsed = JSON.parse(data);
        } catch (error) {
          continue;
        }
        const text = textFromObject(parsed);
        if (text) collected.push(text);
        continue;
      }
      const text = textFromObject(data);
      if (text) collected.push(text);
    }
  }

  const joined = collected.join("");
  if (joined.trim()) return truncate(joined, maxChars);

  return "";
}

/** 从各种协议的对象里取出文本增量/正文。 */
function textFromObject(obj) {
  if (!obj || typeof obj !== "object") return "";
  const pieces = [];

  // OpenAI Chat Completions（含流式 delta）
  if (Array.isArray(obj.choices)) {
    for (const choice of obj.choices) {
      if (!choice || typeof choice !== "object") continue;
      const delta = choice.delta || {};
      if (typeof delta.content === "string") pieces.push(delta.content);
      const message = choice.message || {};
      if (typeof message.content === "string") pieces.push(message.content);
    }
  }

  // 顺带收集推理内容（reasoning_content / reasoning），
  // 它不属于最终回复，但能说明「这一轮模型在想什么」。
  const reasoning = collectReasoning(obj);
  if (reasoning) REASONING_SINK.push(reasoning);

  // Anthropic Messages 流式
  if (typeof obj.type === "string") {
    if (obj.type === "content_block_delta" && obj.delta) {
      const deltaType = String(obj.delta.type || "");
      // text_delta 是正文；thinking_delta 是思考过程。
      // 用户只要最终回复，所以思考内容要排除（但记下它存在过）。
      if (typeof obj.delta.text === "string" && deltaType !== "thinking_delta") {
        pieces.push(obj.delta.text);
      } else if (typeof obj.delta.text === "string" && (deltaType === "" || deltaType === "text_delta")) {
        pieces.push(obj.delta.text);
      }
    }
    if (obj.type === "content_block_start" && obj.content_block) {
      const blockType = String(obj.content_block.type || "");
      if (typeof obj.content_block.text === "string" && blockType !== "thinking") {
        pieces.push(obj.content_block.text);
      }
    }
    // Responses API 流式
    if (obj.type === "response.output_text.delta" && typeof obj.delta === "string") {
      pieces.push(obj.delta);
    }
    // Responses API 的思考增量也排除
  }

  // 非流式 Anthropic
  if (Array.isArray(obj.content)) {
    for (const block of obj.content) {
      if (block && typeof block === "object" && typeof block.text === "string") pieces.push(block.text);
    }
  }

  // Responses API 非流式
  if (typeof obj.output_text === "string") pieces.push(obj.output_text);
  if (Array.isArray(obj.output)) {
    for (const item of obj.output) {
      if (item && typeof item === "object" && Array.isArray(item.content)) {
        for (const block of item.content) {
          if (block && typeof block.text === "string") pieces.push(block.text);
        }
      }
    }
  }

  // 通用兜底
  if (typeof obj.text === "string") pieces.push(obj.text);

  return pieces.join("");
}

/** body 是 SSE 原始文本时，逐行解析出数据再拼。 */
function tryParseSSE(text) {
  if (!text.includes("data:")) return "";
  const pieces = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("data:")) continue;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    try {
      const parsed = JSON.parse(payload);
      const piece = textFromObject(parsed);
      if (piece) pieces.push(piece);
    } catch (error) {
      // 忽略解析失败的行
    }
  }
  return pieces.join("");
}

/** 截断到 maxChars，标记本身也计入长度。 */
// 按「码点」安全地截断：不切断 UTF-16 代理对（emoji 会变成孤立代理字符）。
// 参考实现用 cutUTF8 按字节切，我们按字符数（配置项叫 maxBodyChars），
// 但同样要避免切断代理对，否则存进 JSON 的字符串是非法编码，
// 写文件后读取方可能解出乱码或替换符。
function safeSlice(text, maxChars) {
  if (maxChars <= 0) return "";
  if (text.length <= maxChars) return text;
  let end = maxChars;
  // 若截断点落在代理对的高位之后，回退一位保留完整字符
  const last = text.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return text.slice(0, end);
}

function truncate(text, maxChars) {
  if (!text) return "";
  if (maxChars <= 0 || text.length <= maxChars) return text;
  const mark = "…[截断]";
  // 标记本身也占字符数，必须算进预算
  const keep = Math.max(0, maxChars - mark.length);
  return safeSlice(text, keep) + mark;
}

/** 判断响应里到底有没有任何可展示内容。 */
function isEmptyResponse(response) {
  if (!response || typeof response !== "object") return true;
  if (response.body !== undefined && response.body !== null) return false;
  const events = response.events;
  if (Array.isArray(events) && events.length > 0) return false;
  return true;
}

/** 比较两条指令列表是否内容一致（截断前后）。 */
function instrChanged(full, kept) {
  if (full.length !== kept.length) return true;
  for (let i = 0; i < full.length; i++) {
    if (full[i] !== kept[i]) return true;
  }
  return false;
}

function buildPayload(ctx, record, maxChars) {
  // 先拿完整（未截断）的指令和回复，用于算原始长度与哈希；
  // 截断只用于最终存储，这样即使内容被截断也能证明原文是什么。
  // maxChars=0 表示不截断，这里传一个足够大的值获取完整文本。
  const fullInstructions = extractUserInstructions(record.request, 0);
  const instructions = extractUserInstructions(record.request, maxChars);

  // fullReply 只为算哈希/长度，它会顺带往 REASONING_SINK 塞一份推理；
  // 紧接着清空，让后面取截断版回复时重新收集，避免 reasoning 重复。
  REASONING_SINK = [];
  const fullReply = extractFinalReply(record.response, 0);
  REASONING_SINK = [];
  const reply = extractFinalReply(record.response, maxChars);

  const origInstructionText = fullInstructions.join("\n");
  const origReplyText = fullReply;

  // 模型「想过但没说」的内容。多数情况下为空；
  // 纯工具调用回合里它是唯一有信息量的东西，单独留一小段便于排查。
  let reasoning = REASONING_SINK.join("");
  if (reasoning) reasoning = truncate(reasoning, Math.min(maxChars, 2000));

  // 这一轮模型是否只调用了工具、没有文字回答
  const responseObj = record.response || {};
  const onlyTools = !reply && (Boolean(reasoning) || !isEmptyResponse(responseObj));
  return {
    requestId: record.requestId,
    model: ctx.model || null,
    upstreamModel: ctx.upstreamModel || null,
    group: ctx.group || null,
    channel: ctx.channel || null,
    path: ctx.path || null,
    user: record.user || null,
    token: record.token || null,
    startedAt: record.startedAt,
    durationMs: record.durationMs,
    firstResponseMs: typeof record.firstResponseMs === "number" ? record.firstResponseMs : null,
    // 只保留用户指令（可能有多条：长对话里用户插过话）
    instructions: instructions,
    // 最终回复正文
    reply: reply,
    // 完整性元数据：内容被截断时仍能证明原始内容。
    // 参考实现（visduo 的插件）也是这样做的，避免「截断后原文身份丢失」。
    instructionBytes: utf8Len(origInstructionText),
    replyBytes: utf8Len(origReplyText),
    instructionSha256: origInstructionText ? utils.sha256(origInstructionText) : null,
    replySha256: origReplyText ? utils.sha256(origReplyText) : null,
    truncated: instructions.length !== fullInstructions.length ||
      instrChanged(fullInstructions, instructions) ||
      reply !== fullReply,
    // 推理内容（通常不看，排障时有用）
    reasoning: reasoning || null,
    // 这一轮是否只有工具调用、没有文字回答
    toolOnly: onlyTools,
    usage: record.usage || null,
    cost: record.cost || null,
    error: record.error
      ? { status: record.error.status, code: record.error.code, type: record.error.type, message: record.error.message }
      : null,
    receivedBy: "new-api request-audit plugin",
  };
}

/**
 * 最后的体积兜底：把每条指令/回复再对半砍，仍然只保留这两个字段。
 * 走到这里说明单条内容本身就极长，而不是消息条数多。
 */
function shrinkBody(bodyText, maxChars) {
  let payload;
  try {
    payload = JSON.parse(bodyText);
  } catch (error) {
    return bodyText.slice(0, MAX_BYTES);
  }

  // 逐级瘦身，并明确标出丢了什么——参考实现用 response_omitted /
  // body_omitted 说明丢弃阶段，排查时能区分「原始就没有」和「被我们截了」。
  let limit = maxChars || 8000;
  for (let round = 0; round < 6; round++) {
    limit = Math.floor(limit / 2);
    payload.instructions = (payload.instructions || []).map((t) => truncate(t, limit));
    payload.reply = truncate(payload.reply || "", limit);
    payload.truncated = true;
    const attempt = JSON.stringify(payload);
    if (utf8Len(attempt) <= MAX_BYTES) return attempt;
  }

  // 还是超：先丢回复正文，再丢指令正文（与参考实现一致的取舍顺序）
  payload.reply = "";
  payload.replyOmitted = true;
  payload.truncated = true;
  let attempt = JSON.stringify(payload);
  if (utf8Len(attempt) <= MAX_BYTES) return attempt;

  payload.instructions = [];
  payload.instructionsOmitted = true;
  payload.truncated = true;
  attempt = JSON.stringify(payload);
  if (utf8Len(attempt) <= MAX_BYTES) return attempt;

  // 极端情况：连元数据都超，只留骨架
  return JSON.stringify({
    requestId: payload.requestId,
    startedAt: payload.startedAt,
    model: payload.model,
    truncated: true,
    instructionsOmitted: true,
    replyOmitted: true,
  });
}

/**
 * 保存实例时调用：校验 schema 表达不了的约束。
 * 之前只在 report 里 `if (!url) return`，地址填错了不会报错、
 * 数据悄悄丢；这里让管理员在保存那一刻就看到问题。
 */
export function validateConfig(config) {
  const cfg = config || {};

  const url = typeof cfg.url === "string" ? cfg.url.trim() : "";
  if (!url) throw new Error("Ingest URL is required");
  if (!/^https?:\/\//i.test(url)) throw new Error("Ingest URL must start with http:// or https://");
  if (url.length > 1024) throw new Error("Ingest URL is too long");

  if (cfg.token !== undefined && cfg.token !== null && typeof cfg.token !== "string") {
    throw new Error("Access token must be a string");
  }
  if (typeof cfg.token === "string" && cfg.token.length > 256) {
    throw new Error("Access token is too long");
  }

  const rate = cfg.sampleRate;
  if (rate !== undefined && (typeof rate !== "number" || !isFinite(rate) || rate < 0 || rate > 1)) {
    throw new Error("Sample rate must be between 0 and 1");
  }

  const chars = cfg.maxBodyChars;
  if (chars !== undefined && (typeof chars !== "number" || !isFinite(chars) || chars < 0)) {
    throw new Error("Max characters must be 0 or a positive number");
  }
}

export function report(ctx, record) {
  const config = ctx.config || {};
  const url = typeof config.url === "string" ? config.url.trim() : "";
  if (!url) return;                       // 没配地址就当没启用，不报错

  const rate = numberOr(config.sampleRate, 1);
  if (rate <= 0) return;
  if (rate < 1 && Math.random() >= rate) return;

  const maxBodyChars = numberOr(config.maxBodyChars, 8000);

  // 新版只保留「用户指令 + 最终回复」，payload 天然很小（通常几 KB），
  // 不再需要原先那套多级 shrink 降级链。这里只做最后的体积兜底，
  // 防止极端长对话突破 utils.fetch 的 1 MiB 请求体上限。
  let body = JSON.stringify(buildPayload(ctx, record, maxBodyChars));
  if (utf8Len(body) > MAX_BYTES) {
    body = shrinkBody(body, maxBodyChars);
  }

  const headers = { "Content-Type": "application/json" };
  if (typeof config.token === "string" && config.token) {
    headers["X-Audit-Token"] = config.token;
  }

  try {
    utils.fetch({ url, method: "POST", headers, body });
  } catch (error) {
    // 收集端挂了不该影响转发；report 的异常本来也不会改变请求结果，
    // 这里吞掉是为了不按请求刷系统日志。
  }
}
