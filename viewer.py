#!/usr/bin/env python3
"""
new-api 请求审计 —— 极简本地查看器。

用途：接收 new-api 请求插件 report 钩子推来的记录，落成本地 JSONL 文件，
     保留最近 N 天（默认 3 天），既可以用网页翻看，也可以直接 tail 日志。

特点：
  * 只用 Python 标准库，不需要数据库、不需要装包。
  * 一天一个文件：data/YYYY-MM-DD.jsonl，过期文件直接删掉。
  * 每来一条记录就往 stdout 打一行人类可读摘要，可以 tail 着看。
  * 默认只监听 127.0.0.1，不对外暴露。

用法：
  python3 viewer.py                      # 127.0.0.1:8899，保留 3 天
  python3 viewer.py --port 9000          # 换端口
  python3 viewer.py --bind 0.0.0.0       # 允许外部访问（谨慎）
  python3 viewer.py --keep-days 3        # 保留天数
  python3 viewer.py --log-file audit.log # 同时写一份日志文件
  python3 viewer.py --quiet              # 不打记录行，只报错
  AUDIT_TOKEN=xxx python3 viewer.py      # 要求推送携带 token
"""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")

KEEP_DAYS = 3
# 推送令牌：只用于 /ingest（插件推记录过来时校验），不是查看器的登录密码。
TOKEN = os.environ.get("AUDIT_TOKEN", "").strip()

# ---- 查看器登录 ----
# 查看器所有页面和 /api/* 都要求先登录。凭据来自环境变量（systemd 从
# /etc/newapi-audit.env 注入）：
#   AUDIT_USER=admin
#   AUDIT_PASSWORD_HASH=pbkdf2_sha256$...   （推荐，python3 viewer.py --hash-password 生成）
#   AUDIT_PASSWORD=明文密码                 （也可以，启动时在内存里转成哈希）
#   AUDIT_SESSION_HOURS=12                  （登录有效期，默认 12 小时）
AUTH_USER = "admin"
AUTH_PASSWORD_HASH = ""
AUTH_SESSION_HOURS = 12.0
SESSION_COOKIE = "audit_session"
PBKDF2_ITERATIONS = 200000

_auth_lock = threading.Lock()
# token -> {"user": str, "expires": float(epoch seconds)}
_sessions = {}
# 登录失败限速：ip -> [失败时间戳...]
_login_failures = {}
LOGIN_MAX_FAILURES = 8
LOGIN_WINDOW_SECONDS = 600
LOGIN_LOCK_SECONDS = 600


def hash_password(password, salt=None, iterations=PBKDF2_ITERATIONS):
    """把明文密码转成可存进 env 文件的哈希串。"""
    if salt is None:
        salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (iterations, salt.hex(), derived.hex())


def verify_password(password, stored):
    """校验明文密码是否匹配 pbkdf2_sha256$iter$salt$hash。"""
    try:
        algo, iter_text, salt_hex, hash_hex = str(stored).split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_text)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False
    derived = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def load_auth_config():
    """从环境变量读取登录配置（启动时调用；测试也可以直接调用）。"""
    global AUTH_USER, AUTH_PASSWORD_HASH, AUTH_SESSION_HOURS
    AUTH_USER = (os.environ.get("AUDIT_USER") or "admin").strip() or "admin"
    stored = (os.environ.get("AUDIT_PASSWORD_HASH") or "").strip()
    plain = os.environ.get("AUDIT_PASSWORD") or ""
    if not stored and plain:
        stored = hash_password(plain)
    AUTH_PASSWORD_HASH = stored
    try:
        hours = float(os.environ.get("AUDIT_SESSION_HOURS") or "12")
        if hours <= 0:
            hours = 12.0
    except ValueError:
        hours = 12.0
    AUTH_SESSION_HOURS = hours


def auth_enabled():
    return bool(AUTH_PASSWORD_HASH)


def create_session(user):
    """登录成功后签发一个随机会话令牌，存在内存里（重启即失效）。"""
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _auth_lock:
        # 顺手清掉过期会话，避免长期运行内存里堆积
        expired = [k for k, v in _sessions.items() if v["expires"] <= now]
        for k in expired:
            _sessions.pop(k, None)
        _sessions[token] = {"user": user, "expires": now + AUTH_SESSION_HOURS * 3600}
    return token


def lookup_session(token):
    """校验会话令牌，返回用户名；无效或过期返回 None。"""
    if not token:
        return None
    now = time.time()
    with _auth_lock:
        info = _sessions.get(token)
        if not info:
            return None
        if info["expires"] <= now:
            _sessions.pop(token, None)
            return None
        # 滑动续期：活跃访问时自动延长
        info["expires"] = now + AUTH_SESSION_HOURS * 3600
        return info["user"]


def destroy_session(token):
    if token:
        with _auth_lock:
            _sessions.pop(token, None)


def login_rate_limited(ip):
    """同一 IP 连续失败太多次就暂时锁住，防止暴力猜密码。"""
    now = time.time()
    with _auth_lock:
        stamps = [t for t in _login_failures.get(ip, [])
                  if now - t < max(LOGIN_WINDOW_SECONDS, LOGIN_LOCK_SECONDS)]
        _login_failures[ip] = stamps
        if len(stamps) >= LOGIN_MAX_FAILURES:
            if now - stamps[-1] < LOGIN_LOCK_SECONDS:
                return True
            _login_failures[ip] = []
    return False


def note_login_failure(ip):
    with _auth_lock:
        _login_failures.setdefault(ip, []).append(time.time())


def clear_login_failures(ip):
    with _auth_lock:
        _login_failures.pop(ip, None)


load_auth_config()

# 单条记录上限（插件侧已按 1 MiB 的 fetch 限制截断，这里再兜一层）
# 单条记录入库上限（超了只存元数据）
MAX_RECORD_BYTES = 512 * 1024
# 每天总预算：超过就只存摘要，防止把磁盘写满影响生产 new-api。
DAILY_BUDGET_BYTES = 512 * 1024 * 1024      # 512 MB/天
# 磁盘低于这个值就拒绝新记录，绝不允许把根分区写满。
DISK_MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024   # 2 GB

_write_lock = threading.Lock()

# 运行期计数：用来回答「到底有没有连通」这个最常见的问题
_stats_lock = threading.Lock()
_stats = {
    "received": 0,          # 成功落盘的记录数
    "rejected": 0,          # 解析失败 / 超限 / 无权限
    "lastAt": None,         # 最后一条记录的时间（毫秒）
    "lastUser": None,
    "lastModel": None,
    "startedAt": int(time.time() * 1000),
}


def bump_received(record):
    with _stats_lock:
        _stats["received"] += 1
        _stats["lastAt"] = int(time.time() * 1000)
        _stats["lastUser"] = (record.get("user") or {}).get("username")
        _stats["lastModel"] = record.get("model")


def bump_rejected():
    with _stats_lock:
        _stats["rejected"] += 1


def health_snapshot():
    with _stats_lock:
        snap = dict(_stats)
    today = datetime.date.today().isoformat()
    stored_today = 0
    path = day_path(today)
    if os.path.isfile(path):
        try:
            with open(path, "rb") as fh:
                stored_today = sum(1 for line in fh if line.strip())
        except OSError:
            stored_today = -1
    snap.update({
        "ok": True,
        "keep_days": KEEP_DAYS,
        "today": today,
        "stored_today": stored_today,
        "data_dir": DATA_DIR,
        "uptime_seconds": int(time.time() - snap["startedAt"] / 1000),
    })
    return snap


# 人类可读日志（stdout + 可选文件），与数据文件分开
_log_lock = threading.Lock()
_log_fh = None
_quiet = False


def log(message):
    """写一行带时间戳的运维日志。始终 flush，保证 tail 能立刻看到。

    退出过程中后台清理线程可能仍在调用本函数，而日志文件已经关闭；
    此时必须安静地忽略，不能让 ValueError 冒出去把退出码变成 1
    （systemd 会把非 0 退出当成失败，即使这是正常的终止）。
    """
    if _quiet and not message.startswith("!"):
        return
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = "%s  %s" % (stamp, message)
    with _log_lock:
        # stdout 在 systemd 停止服务时会被关闭，写它会抛 ValueError。
        # 文件对象被关闭后 .closed 为 True，先判断一次可以少走异常路径；
        # 但仍要 try/except，因为关闭可能发生在判断之后。
        try:
            stream = sys.stdout
            if stream is not None and not stream.closed:
                stream.write(line + "\n")
                stream.flush()
        except (OSError, ValueError, AttributeError):
            pass
        if _log_fh is not None:
            try:
                _log_fh.write(line + "\n")
                _log_fh.flush()
            # ValueError: 文件已关闭（退出竞态），忽略即可
            except (OSError, ValueError):
                pass


def format_usd(usd):
    """把金额格式化成日志里的一列。

    固定 4 位小数会把极小金额（2.2e-05）显示成 $0.0000，
    看起来像没计费，所以按量级自适应。
    """
    if not isinstance(usd, (int, float)):
        return "-"
    if usd == 0:
        return "$0"
    abs_value = abs(usd)
    if abs_value >= 1:
        return "$%.4f" % usd
    if abs_value >= 0.0001:
        return "$%.6f" % usd
    return "$%.2e" % usd


def shorten(text, width):
    text = " ".join(str(text or "").split())
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)] + "…"


def request_preview(record):
    """从记录里抠出最能说明「他在问什么」的那段文本。"""
    body = (record.get("request") or {}).get("body") or {}
    for key in ("messages", "input", "contents"):
        items = body.get(key)
        if isinstance(items, list) and items:
            for item in reversed(items):
                if not isinstance(item, dict):
                    continue
                role = item.get("role") or item.get("type")
                content = item.get("content", item.get("parts"))
                if role in ("user", "human") or role is None:
                    text = flatten_content(content)
                    if text:
                        return text
            return flatten_content(items[-1])
    for key in ("prompt", "input"):
        value = body.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, list):
            return flatten_content(value)
    return ""


def flatten_content(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                text = part.get("text") or part.get("content")
                if isinstance(text, str):
                    parts.append(text)
        return " ".join(parts)
    return ""


def describe(record):
    user = (record.get("user") or {}).get("username") or "-"
    model = record.get("model") or "-"
    usage = record.get("usage") or {}
    tokens = (usage.get("promptTokens") or 0) + (usage.get("completionTokens") or 0)
    cost = record.get("cost") or {}
    usd = cost.get("usd")
    duration = record.get("durationMs") or 0
    error = record.get("error")
    status = str(error.get("status")) if error else "200"
    flag = "!" if error else " "
    return "%s %-10s %-22s %3s %6.1fs %6s %9s  %s" % (
        flag,
        shorten(user, 10),
        shorten(model, 22),
        status,
        duration / 1000.0,
        ("%dtk" % tokens) if tokens else "-",
        format_usd(usd),
        shorten(request_preview(record), 60),
    )


# ---------------------------------------------------------------- 存储 ----------

def day_path(day):
    return os.path.join(DATA_DIR, day + ".jsonl")


def prune_old_files(keep_days=None):
    """删掉超过保留天数的日文件。

    注意：不能用 `keep_days=KEEP_DAYS` 作默认值——Python 的默认参数在
    函数定义（import 时）就固定了，而 --keep-days 是在 main() 里才改的
    全局变量。之前因此一直按默认的 3 天删文件，传 --keep-days 7 不生效。
    所以这里用 None，调用时再读当前的 KEEP_DAYS。
    """
    if keep_days is None:
        keep_days = KEEP_DAYS
    keep_days = max(1, int(keep_days))

    os.makedirs(DATA_DIR, exist_ok=True)
    cutoff = datetime.date.today() - datetime.timedelta(days=keep_days - 1)
    removed = []
    for name in os.listdir(DATA_DIR):
        if not name.endswith(".jsonl"):
            continue
        day = name[: -len(".jsonl")]
        try:
            parsed = datetime.date.fromisoformat(day)
        except ValueError:
            continue
        if parsed < cutoff:
            try:
                os.remove(os.path.join(DATA_DIR, name))
                removed.append(name)
            except OSError:
                pass

    if removed:
        # 索引里还留着已删文件的记录，会导致点开详情 404。
        # 删完文件后立刻让索引失效，下次请求重建。
        invalidate_index()
    return removed


def cleanup_loop(stop_event, interval=3600):
    """没有请求时也要清理过期文件：每小时跑一次。"""
    while not stop_event.wait(interval):
        try:
            removed = prune_old_files()
            if removed:
                log("清理过期文件: %s" % ", ".join(removed))
        except Exception as exc:                      # 清理失败不该拖垮服务
            log("!过期清理失败: %s" % exc)


def day_bytes(day):
    """今天已写多少字节。"""
    path = day_path(day)
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def disk_free_bytes():
    try:
        st = os.statvfs(DATA_DIR)
        return st.f_bavail * st.f_frsize
    except (OSError, AttributeError):
        return float("inf")


def strip_body(record, reason):
    """只保留元数据，丢掉两个最占空间的字段。"""
    out = dict(record)
    out["request"] = None
    out["response"] = None
    out["truncated_by_viewer"] = reason
    return out


def append_record(record):
    """写入一条记录，带三层体积保护。

    生产 new-api 和本服务在同一个根分区上，写满磁盘会连累生产实例，
    所以这里的预算检查是硬约束，宁可丢内容也不能把盘写满。
    """
    prune_old_files()
    day = datetime.date.today().isoformat()

    # 保护 1：磁盘余量。低于阈值时只存摘要，余量再低就完全拒收。
    free = disk_free_bytes()
    if free < DISK_MIN_FREE_BYTES:
        record = strip_body(record, "磁盘空间不足，仅存元数据")
        if free < DISK_MIN_FREE_BYTES // 2:
            raise OSError("磁盘可用空间仅 %.0f MB，拒绝写入" % (free / 1024 / 1024))

    # 保护 2：单条上限。
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
        record = strip_body(record, "单条超过 %d KB" % (MAX_RECORD_BYTES // 1024))
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))

    # 保护 3：当日总量预算。超了只记元数据，保证一天不会失控。
    if day_bytes(day) + len(line.encode("utf-8")) > DAILY_BUDGET_BYTES:
        record = strip_body(record, "当日已超 %d MB 预算" % (DAILY_BUDGET_BYTES // 1024 // 1024))
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))

    with _write_lock:
        with open(day_path(day), "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.write("\n")
    append_to_index(record, day)


def iter_raw_lines():
    """按时间从旧到新逐行产出 (day, lineno, 原始字节串)。

    只读不解析，让调用方决定要不要 json.loads——列表页大多数时候
    只关心元数据，解析整个 300KB 的 body 是极大浪费。
    """
    prune_old_files()
    if not os.path.isdir(DATA_DIR):
        return
    for name in sorted(os.listdir(DATA_DIR)):
        if not name.endswith(".jsonl"):
            continue
        path = os.path.join(DATA_DIR, name)
        day = name[: -len(".jsonl")]
        try:
            with open(path, "rb") as fh:
                for lineno, raw in enumerate(fh):
                    raw = raw.strip()
                    if not raw:
                        continue
                    yield day, lineno, raw
        except OSError:
            continue


def build_summary(record):
    """列表页需要的最小信息。绝不包含 request/response 正文。"""
    user = record.get("user") or {}
    usage = record.get("usage") or {}
    cost = record.get("cost") or {}
    error = record.get("error")
    body = (record.get("request") or {}).get("body") or {}
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    # 新版插件（>= 2.0.0）直接给出 instructions / reply，无需再解析 messages
    instructions = record.get("instructions")
    if not isinstance(instructions, list):
        instructions = None
    return {
        "_id": record.get("_id"),
        "requestId": record.get("requestId"),
        "model": record.get("model"),
        "upstreamModel": record.get("upstreamModel"),
        "username": user.get("username"),
        "tokenName": (record.get("token") or {}).get("name"),
        "startedAt": record.get("startedAt"),
        "durationMs": record.get("durationMs"),
        "firstResponseMs": record.get("firstResponseMs"),
        "promptTokens": usage.get("promptTokens"),
        "completionTokens": usage.get("completionTokens"),
        "usd": cost.get("usd"),
        "status": error.get("status") if error else 200,
        "errorMessage": error.get("message") if error else None,
        "messageCount": len(messages) if messages else (len(instructions) if instructions else 0),
        "stream": bool((record.get("response") or {}).get("stream")),
        "truncated": record.get("truncated_by_viewer"),
        "instructionCount": len(instructions) if instructions else 0,
        "hasReply": bool(record.get("reply")),
        # 请求摘要：新版直接用 instructions[0]，旧版回退到解析 messages
        "preview": preview_of(record, 200),
    }


def preview_of(record, width=200):
    """取摘要：优先用新版的 instructions 字段。"""
    instructions = record.get("instructions")
    if isinstance(instructions, list) and instructions:
        # 第一条就是最初诉求，最像「这个人想干什么」。
        # 不要挑最短的：后续追加的小指令（"再加个快捷键"）会抢占摘要位置。
        for text in instructions:
            if isinstance(text, str) and text.strip():
                return shorten(text, width)
    return preview_text(record, width)


# 短于这个长度的消息不作为摘要候选（"A"/"ok"/"继续" 没有信息量）
MIN_PREVIEW_CHARS = 4


def preview_text(record, width=200):
    """挑一条最能代表「这个人到底问了什么」的消息作为摘要。

    踩过的坑：
      * 取最后一条 user 消息 —— agent 场景下末条常是巨大的 system-reminder，
        或者工具输出回填（ls 结果、文件列表），看着像内容其实不是提问。
      * 按「像自然语言」打分 —— 工具输出同样能拿高分。
    最终策略：**优先第一条 user 消息**，它通常是用户最初的诉求；
    只在它明显是系统注入（<system-reminder>、ENVIRONMENT 之类）时才往后找。
    """
    body = (record.get("request") or {}).get("body") or {}
    users = []

    for key in ("messages", "input", "contents"):
        items = body.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                role = item.get("role") or item.get("type")
                text = flatten_content(item.get("content", item.get("parts")))
                if text and role in ("user", "human"):
                    users.append(text)
            elif isinstance(item, str):
                users.append(item)
        if users:
            break

    for key in ("prompt", "input"):
        value = body.get(key)
        if isinstance(value, str):
            users.append(value)
        elif isinstance(value, list):
            text = flatten_content(value)
            if text:
                users.append(text)

    if not users:
        return ""

    # 在所有 user 消息里挑最像「用户原话」的一条。
    # 经验规律（来自真实 agent 流量）：
    #   * 真正的提问通常很短（"读根目录readme并接手项目商旅迁移"，19 字）
    #   * 系统注入、工具回填、skill 目录通常很长，或以 { < 开头
    # 所以：先排除注入，再在剩下的里挑最短的；都很长就退回第一条。
    # 把所有 user 消息拆成可展示文本。
    # 顺序：先挖 <user_query>（系统包装里的真话），再剥 JSON 包装，
    # 最后才判断是否注入 —— 否则会漏掉被包起来的用户原话。
    cleaned = []
    for text in users:
        stripped = text.strip()

        # 1) system-reminder 里嵌的 <user_query>
        query = extract_user_query(stripped)
        if query and not is_injected_raw(query):
            cleaned.append(query)
            continue

        # 2) JSON 包装：unwrap_structured 返回 "" 表示「确认是工具调用/
        #    非用户内容」，返回 None 表示「不是结构化包装」。
        #    必须用 is not None 区分，否则空串会掉进第 3 步把原文当人话。
        if stripped.startswith("{"):
            inner = unwrap_structured(stripped)
            if inner is None:
                pass                      # 解析失败，按普通文本处理
            elif inner:
                cleaned.append(inner)
                continue
            else:
                continue                  # 明确不是用户内容，跳过

        # 3) 本来就是普通文本
        if not is_injected_raw(stripped):
            cleaned.append(stripped)

    # 太短的消息（"A"、"ok"、"继续"）不是有意义的摘要，
    # 有别的选择时优先挑有信息量的那条。
    all_texts = [t for t in cleaned if t]
    cleaned = [t for t in all_texts if len(t.strip()) >= MIN_PREVIEW_CHARS]
    if cleaned:
        # 用户原话通常最短；系统注入的大段上下文都被前面过滤掉了
        best = min(cleaned, key=len)
        return shorten(best, width)
    if all_texts:
        # 全都太短（"A"/"ok"），退回第一条，总比空白强
        return shorten(all_texts[0], width)

    # 全是系统注入：agent 类客户端常见，诚实标注
    reply = response_preview(record, width)
    if reply:
        return shorten("[回复] " + reply, width)
    if (record.get("response") or {}).get("stream"):
        return "(agent 请求：全部为系统上下文，无用户原话；详见详情)"
    return shorten(users[0], width) if users else ""


def response_preview(record, width=200):
    """从响应里取一段可读文本，作为请求摘要的后备。"""
    response = record.get("response") or {}
    body = response.get("body")
    if isinstance(body, str):
        return body.strip()
    if isinstance(body, dict):
        try:
            choices = body.get("choices") or []
            if choices:
                message = choices[0].get("message") or {}
                text = flatten_content(message.get("content"))
                if text:
                    return text.strip()
            text = body.get("output_text")
            if isinstance(text, str):
                return text.strip()
        except (AttributeError, IndexError, TypeError):
            pass
    return ""





def extract_user_query(text):
    """从 system-reminder 之类的包装里挖出用户真说的话。

    agent 客户端把用户的真实输入包在标签里，已知有几种写法：
      <user_query>...</user_query>
      <user_input>...</user_input>
      <user_message>...</user_message>
    也会出现在这类说明后面：
      The user sent a new message while you were working: ...
    这层不挖出来的话，这类记录就只剩一句「全部为系统上下文」。
    """
    for tag in ("user_query", "user_input", "user_message"):
        opening = "<" + tag + ">"
        closing = "</" + tag + ">"
        if opening in text:
            start = text.find(opening) + len(opening)
            end = text.find(closing, start)
            if end > start:
                inner = text[start:end].strip()
                if inner:
                    return inner
    return ""


def is_injected(text):
    """判断这段文本是不是系统/工具注入，而非用户诉求。

    关键教训：不能因为文本以 { 开头就当注入。
    agent 客户端常把用户真实指令包成
      {"kind": "user-message", "role": "user-instruction", "text": "..."}
    这种结构里装的就是人话，必须先把内容抽出来再判断。
    """
    stripped = text.strip()
    if not stripped:
        return True

    # 先尝试拆开结构化包装，取里面真正的文本
    inner = unwrap_structured(stripped)
    if inner is not None:
        return is_injected_raw(inner)

    return is_injected_raw(stripped)


def unwrap_structured(text):
    """从 agent 的结构化消息里抽出真正的人话，抽不出返回 None。"""
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None

    kind = str(obj.get("kind") or "")
    role = str(obj.get("role") or "")

    # 工具调用/结果：确实不是人话
    if kind in ("tool-call", "tool-result", "tool_result"):
        return ""

    # 用户指令类：把人话抽出来
    if "user-instruction" in role or kind == "user-message":
        for key in ("text", "content", "message", "value"):
            value = obj.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            # content 常是 [{"type": "text", "text": "..."}] 这种数组
            if isinstance(value, list):
                parts = []
                for item in value:
                    if isinstance(item, str):
                        parts.append(item)
                    elif isinstance(item, dict):
                        piece = item.get("text") or item.get("content")
                        if isinstance(piece, str):
                            parts.append(piece)
                joined = " ".join(parts).strip()
                if joined:
                    return joined
            if isinstance(value, dict):
                text_value = value.get("text")
                if isinstance(text_value, str) and text_value.strip():
                    return text_value.strip()
        return ""

    # 其余结构化内容（runtime-context / skill-catalog / time-context）视为注入
    return ""


def is_injected_raw(stripped):
    """对已经剥掉包装的纯文本做最终判定。"""
    if not stripped:
        return True
    head = stripped[:600].lower()

    markers = (
        "<system-reminder", "system notification", "time sampled",
        "browser time zone", "elapsed since", "you are an ai agent",
        "the user changed the approval policy", "<user_query>",
        "length name", "drwxr-xr-x", "stdout:", "stderr:",
    )
    if any(marker in head for marker in markers):
        return True

    if head.startswith("environment"):
        return True
    if stripped.startswith("|") or stripped.startswith("##"):
        return True
    if stripped.startswith(("<", "[")):
        return True
    return False


SESSION_GAP_MS = 2 * 60 * 60 * 1000     # 超过 2 小时视为新会话


def instruction_fingerprint(record):
    """指令序列的指纹（索引里已算好，不再解析全文）。"""
    fp = record.get("fp")
    if isinstance(fp, list):
        return tuple(fp)
    return ()


def session_key(record):
    return (
        str(record.get("username") or ""),
        record.get("tokenName") or "",
    )


def group_sessions(records):
    """把记录按会话归并，返回从旧到新的会话列表。

    归并规则（按时间顺序扫描）：
      1. 有指令指纹 -> 与「同用户 + 间隔不超过 SESSION_GAP_MS +
         指令序列互为前缀」的会话合并；
      2. 无指令指纹（很多是工具循环里的补充调用）-> 归入该用户
         最近的、仍在活跃窗口内的会话；没有则归入「无指令」组；
      3. 既无指令又无回复的记录直接跳过（单独成会话会产生大量噪声）。

    为什么要有第 2 条：agent 客户端除了带完整历史的对话请求，
    还会发一些不带指令的补充请求（比如跑工具后的续写）。它们
    本质属于正在进行的那个会话，按指纹匹配会全部落空、各自
    独立成一条，列表就被切得支离破碎。
    """
    sessions = []
    records = [
        r for r in records
        if (r.get("insCount") or r.get("hasReply"))
    ]

    for record in sorted(records, key=lambda r: r.get("startedAt") or 0):
        key = session_key(record)
        fp = instruction_fingerprint(record)
        started = record.get("startedAt") or 0

        match = None

        if fp:
            # 规则 1：按指令指纹前缀匹配
            for session in sessions:
                if session["key"] != key:
                    continue
                if started - session["lastStarted"] > SESSION_GAP_MS:
                    continue
                prev = session["fingerprint"]
                n = min(len(prev), len(fp))
                if n == 0:
                    continue
                if prev[:n] == fp[:n]:
                    match = session
                    break

        else:
            # 规则 2：无指令指纹 -> 并入该用户最近的活跃会话
            newest = None
            for session in sessions:
                if session["key"] != key:
                    continue
                if started - session["lastStarted"] > SESSION_GAP_MS:
                    continue
                if newest is None or session["lastStarted"] > newest["lastStarted"]:
                    newest = session
            match = newest

        if match is None:
            sessions.append({
                "key": key,
                "fingerprint": fp,
                "records": [record],
                "firstStarted": started,
                "lastStarted": started,
            })
        else:
            match["records"].append(record)
            match["lastStarted"] = started
            if len(fp) >= len(match["fingerprint"]):
                match["fingerprint"] = fp
    return sessions


def summarize_session(session, index, with_detail=False):
    """把一组同会话记录压成一个列表条目。

    默认只输出列表页需要的字段，全部来自轻量索引，不读原文件。
    with_detail=True 时才回原文件取完整指令和回复（详情页用）。
    """
    records = session["records"]
    latest = records[-1]

    total_usd = 0.0
    total_prompt = total_completion = 0
    total_cache = total_cache_write = 0
    for r in records:
        value = r.get("usd")
        if isinstance(value, (int, float)):
            total_usd += value
        total_prompt += r.get("promptTokens") or 0
        total_completion += r.get("completionTokens") or 0
        total_cache += r.get("cacheTokens") or 0
        total_cache_write += r.get("cacheCreationTokens") or 0

    error_count = sum(1 for r in records if r.get("hasError"))
    tool_only = sum(1 for r in records if r.get("toolOnly"))
    has_reply = any(r.get("hasReply") for r in records)

    # 预览：优先用第一条有内容的，其次用最后一条有内容的
    preview = ""
    for r in records:
        if r.get("preview"):
            preview = r["preview"]
            break
    if not preview:
        for r in reversed(records):
            if r.get("preview"):
                preview = r["preview"]
                break

    reply_preview = ""
    for r in reversed(records):
        if r.get("replyPreview"):
            reply_preview = r["replyPreview"]
            break

    instruction_count = max((r.get("insCount") or 0) for r in records) if records else 0

    summary = {
        "seq": index,
        "kind": "session",
        "sessionKey": "%s|%s|%d" % (session["key"][0], session["key"][1], session["firstStarted"]),
        "username": session["key"][0],
        "tokenName": latest.get("tokenName"),
        "model": latest.get("model"),
        "requestCount": len(records),
        "instructionCount": instruction_count,
        "startedAt": session["firstStarted"],
        "lastAt": session["lastStarted"],
        "durationMs": sum(r.get("durationMs") or 0 for r in records),
        "promptTokens": total_prompt,
        "completionTokens": total_completion,
        # 缓存 token 单独给出：它是输入的一部分，但 new-api 的
        # promptTokens 不含它，所以不能简单相加当「总输入」展示。
        "cacheTokens": total_cache,
        "cacheCreationTokens": total_cache_write,
        "inputTokens": total_prompt + total_cache + total_cache_write,
        "usd": total_usd,
        "errorCount": error_count,
        "toolOnlyCount": tool_only,
        "hasReply": has_reply,
        "preview": preview,
        "replyPreview": reply_preview,
        "recordIds": [
            {"id": r.get("_id"), "startedAt": r.get("startedAt") or 0,
             "instructionCount": r.get("insCount") or 0,
             "hasReply": bool(r.get("hasReply")),
             "toolOnly": bool(r.get("toolOnly")),
             "durationMs": r.get("durationMs"),
             "usd": r.get("usd")}
            for r in records
        ],
    }

    if with_detail:
        summary["instructions"] = []
        summary["reply"] = ""
        # 详情：按 _id 逐个回原文件读（只读本会话涉及的几条）
        seen = set()
        for r in records:
            full = read_record(r.get("_id") or "")
            if not full:
                continue
            for text in full.get("instructions") or []:
                if not isinstance(text, str) or not text.strip():
                    continue
                marker = _text_key(text)
                if marker in seen:
                    continue
                seen.add(marker)
                summary["instructions"].append(text)
            reply = full.get("reply")
            if reply:
                summary["reply"] = reply
        summary["instructionCount"] = len(summary["instructions"])
        if summary["instructions"]:
            summary["preview"] = shorten(summary["instructions"][0], 200)
        if summary["reply"]:
            summary["replyPreview"] = shorten(summary["reply"], 160)

    return summary


# 索引缓存：(文件路径, 大小, mtime) -> 解析好的轻量记录
# 避免每次列表请求都重新解析 300MB 数据。
_index_lock = threading.Lock()
_index_cache = {"signature": None, "records": None, "dayCounts": None}


def _data_signature():
    """所有数据文件的 (名字, 大小, mtime) 组成的签名。"""
    if not os.path.isdir(DATA_DIR):
        return ()
    parts = []
    for name in sorted(os.listdir(DATA_DIR)):
        if not name.endswith(".jsonl"):
            continue
        path = os.path.join(DATA_DIR, name)
        try:
            stat = os.stat(path)
        except OSError:
            continue
        parts.append((name, stat.st_size, int(stat.st_mtime)))
    return tuple(parts)


def _text_key(text):
    """单条指令的身份标识：全文哈希。

    与 _fingerprint（会话指纹，只用前 64 字）分工不同：
    这里是判断「详情里的这条指令是不是之前见过的那条」。很多业务的
    指令是「固定模板 + 变量」，开头 64/80 字完全相同、真正的区别在
    后面（不同候选人的简历、不同工单），只比前缀会把同一会话里的
    几十条指令误合并成一条。全文哈希不存全文，不影响索引体积。
    """
    return hashlib.sha1(str(text).strip().encode("utf-8", "ignore")).hexdigest()[:16]


def _fingerprint(instructions):
    """指令序列的「会话指纹」，只用于会话归并。

    这里刻意只用每条指令的前 64 个字符做哈希——同一段对话里，
    指令往往是「固定模板 + 变量」（例如 HR 招聘指令开头 64 字都一样，
    后面才是不同候选人简历）。用前缀恰好能把这类批量调用归到
    同一段会话里，这正是我们想要的会话边界。

    注意：它**不是**指令身份。详情里判断「是不是一条新指令」要用
    全文哈希（_text_key），否则同一会话里的多条指令会被误合并成一条。
    """
    out = []
    for text in instructions:
        if not isinstance(text, str):
            continue
        head = text.strip()[:64]
        out.append(hashlib.sha1(head.encode("utf-8", "ignore")).hexdigest()[:10])
    return out


def _slim_record(record):
    """索引条目：只保留归并和列表展示必需的轻量字段。

    刻意不存 instructions / reply 的全文，只存：
      * 指纹（用于判定会话边界）
      * 预览（截断到 120 字符，用于列表展示）
    正文在打开详情时按 _id 回原文件读取，这样索引大小与正文长度无关。
    """
    instructions = record.get("instructions")
    legacy = not isinstance(instructions, list)
    if legacy:
        instructions = extract_legacy_instructions(record)
    instructions = instructions or []

    reply = record.get("reply") or (legacy_reply(record) if legacy else "")

    return {
        "_id": record.get("_id"),
        "fp": _fingerprint(instructions),
        "insCount": len(instructions),
        "preview": shorten(instructions[0], 120) if instructions else "",
        # 最新那条指令：agent 每轮重发全部历史，所以数组最后一项才是
        # 用户刚刚说的那句话。列表展示「最近指令」要用它。
        "lastPreview": shorten(instructions[-1], 120) if instructions else "",
        "replyPreview": shorten(reply, 120) if reply else "",
        "hasReply": bool(reply),
        "toolOnly": bool(record.get("toolOnly")),
        "legacy": legacy,
        "requestId": record.get("requestId"),
        "model": record.get("model"),
        "path": record.get("path"),
        "username": (record.get("user") or {}).get("username"),
        "tokenName": (record.get("token") or {}).get("name"),
        "startedAt": record.get("startedAt"),
        "durationMs": record.get("durationMs"),
        "usd": (record.get("cost") or {}).get("usd"),
        "promptTokens": (record.get("usage") or {}).get("promptTokens"),
        "completionTokens": (record.get("usage") or {}).get("completionTokens"),
        # 缓存 token 必须单独存：new-api 的 promptTokens 不含缓存部分，
        # 只看它会把输入量少算几百倍（实测 890 倍）。
        "cacheTokens": (record.get("usage") or {}).get("cacheTokens"),
        "cacheCreationTokens": (record.get("usage") or {}).get("cacheCreationTokens"),
        "hasError": bool(record.get("error")),
    }


# 索引必须放在 data 目录内：systemd 的 ProtectSystem=strict 只放开了 data 可写。
# 文件名不以 .jsonl 结尾，prune_old_files 不会碰它。
INDEX_CACHE_PATH = os.path.join(DATA_DIR, ".index-cache.json")
# 索引格式版本。改了索引里存的字段语义（比如指纹算法）就 +1，
# 让旧的 .index-cache.json 自动作废、下次请求重建。
INDEX_VERSION = 3


def _read_index_file():
    """读磁盘索引缓存，返回 (signature, records) 或 (None, None)。

    版本不一致（例如旧指纹算法生成的缓存）直接当作没有缓存，
    让调用方重新解析，避免用旧指纹继续算错会话。
    """
    try:
        with open(INDEX_CACHE_PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if payload.get("version") != INDEX_VERSION:
            return None, None
        signature = tuple(tuple(x) for x in payload.get("signature") or [])
        return signature, payload.get("records")
    except (OSError, ValueError, TypeError):
        return None, None


def _write_index_file(signature, records):
    tmp = INDEX_CACHE_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"version": INDEX_VERSION, "signature": signature,
                       "records": records}, fh,
                      ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, INDEX_CACHE_PATH)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass


def extract_legacy_instructions(record):
    """从旧格式记录的 messages 里提取用户指令（复用摘要的判定逻辑）。"""
    body = (record.get("request") or {}).get("body") or {}
    messages = body.get("messages")
    if not isinstance(messages, list):
        return []

    picked = []
    seen = set()
    for item in messages:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").lower()
        if role not in ("user", "human"):
            continue
        text = flatten_content(item.get("content", item.get("parts")))
        if not text or not text.strip():
            continue
        query = extract_user_query(text)
        candidate = query or text
        if is_injected(candidate):
            continue
        marker = _text_key(candidate)
        if marker in seen:
            continue
        seen.add(marker)
        picked.append(candidate)
    return picked


def legacy_reply(record):
    """旧格式记录的最终回复。"""
    return response_preview(record, 4000) or ""


def _index_matches_files(records, signature):
    """索引里只应包含当前仍存在的日文件所对应的天。

    保留期清理删掉旧日文件后，如果索引里还留着那些天的记录，
    列表会继续列出它们，但点开详情/原文时会 404（文件已不在），
    界面上表现为「打不开」或「没有用户指令」。这里做一次一致性校验，
    不一致就强制重建索引，让索引自己长回来。
    """
    if records is None:
        return False
    days_on_disk = {entry[0][: -len(".jsonl")] for entry in signature}
    for rec in records:
        rid = rec.get("_id") or ""
        day = rid.split(":", 1)[0]
        if day and day not in days_on_disk:
            return False
    return True


def load_index():
    """加载（或复用）数据索引。数据没变就不重新解析。

    三级缓存：内存 → 磁盘 → 全量解析。
    冷启动时如果数据没变，直接读磁盘索引，避免每次重启都花几秒重扫。
    """
    signature = _data_signature()
    with _index_lock:
        if (_index_cache["signature"] == signature
                and _index_cache["records"] is not None
                and _index_matches_files(_index_cache["records"], signature)):
            return _index_cache["records"]

    # 磁盘缓存命中？（同样要校验索引天数与现存文件一致）
    cached_sig, cached_records = _read_index_file()
    if (cached_sig == signature and cached_records is not None
            and _index_matches_files(cached_records, signature)):
        with _index_lock:
            _index_cache["signature"] = signature
            _index_cache["records"] = cached_records
        return cached_records

    records = []
    for day, lineno, raw in iter_raw_lines():
        try:
            record = json.loads(raw)
        except ValueError:
            continue
        record["_id"] = "%s:%d" % (day, lineno)
        records.append(_slim_record(record))

    # iter_raw_lines() 会顺手清理过期文件，之前算的 signature 可能已过时；
    # 用重建完成后的真实文件状态作为签名，避免下一次请求又判定不一致。
    signature = _data_signature()
    with _index_lock:
        _index_cache["signature"] = signature
        _index_cache["records"] = records
        _index_cache["dayCounts"] = None
        _index_cache["dirty"] = 0
    _write_index_file(signature, records)
    return records


def append_to_index(record, day):
    """把一条新记录追加进内存索引，避免全量重建。

    只更新内存缓存；磁盘缓存的签名随后会与真实文件不一致，
    下次冷启动时会自动重建一次。这样热路径（持续收记录）不需要
    反复重扫 300MB 的历史数据。
    """
    with _index_lock:
        records = _index_cache["records"]
        if records is None:
            return                       # 还没建过索引，下次请求会全量建
        # 行号必须精确：详情页按 (日期, 行号) 回原文件读取。
        # 记录刚被追加到文件末尾，行号 = 该文件当前行数 - 1。
        # 用索引里当天的条目数推算，避免扫整个文件。
        counts = _index_cache.get("dayCounts")
        if not isinstance(counts, dict):
            counts = {}
            for item in records:
                rid = item.get("_id") or ""
                if isinstance(rid, str) and ":" in rid:
                    d = rid.split(":", 1)[0]
                    counts[d] = counts.get(d, 0) + 1
            _index_cache["dayCounts"] = counts
        lineno = counts.get(day, 0)
        counts[day] = lineno + 1
        slim = _slim_record(dict(record, _id="%s:%d" % (day, lineno)))
        records.append(slim)
        # 记录追加后的新签名，避免下次请求又判定为「数据变了」而全量重建。
        _index_cache["signature"] = _data_signature()
        _index_cache["dirty"] = _index_cache.get("dirty", 0) + 1
        # 有新记录，会话列表需重算
        _session_cache["signature"] = None
        _session_cache["sessions"] = None

    # 每 200 条刷一次盘：既避免每条都写文件，也不至于重启后丢太多。
    if _index_cache.get("dirty", 0) >= 200:
        flush_index()


def flush_index():
    """把内存索引刷到磁盘，便于重启后直接复用。"""
    with _index_lock:
        records = _index_cache["records"]
        if records is None:
            return
        signature = _data_signature()
        _index_cache["signature"] = signature
        _index_cache["dirty"] = 0
        _write_index_file(signature, records)


def invalidate_index():
    with _index_lock:
        _index_cache["signature"] = None
        _index_cache["records"] = None
    _session_cache["signature"] = None
    _session_cache["sessions"] = None


def collect_records(query="", user="", model="", status=""):
    """按条件从索引里筛选记录，返回从旧到新的列表。"""
    needle = query.strip().lower()
    records = load_index()
    out = []

    for record in records:
        if user:
            uname = str(record.get("username") or "")
            if user.lower() not in uname.lower():
                continue
        if model:
            if model.lower() not in str(record.get("model") or "").lower():
                continue
        has_error = record.get("hasError")
        if status == "error" and not has_error:
            continue
        if status == "ok" and has_error:
            continue
        if needle:
            blob = " ".join([
                str(record.get("username") or ""),
                str(record.get("model") or ""),
                str(record.get("preview") or ""),
                str(record.get("replyPreview") or ""),
                str(record.get("requestId") or ""),
            ]).lower()
            if needle not in blob and not record_contains(record, needle):
                continue
        out.append(record)
    return out


def record_contains(record, needle):
    """在原始记录里做全文匹配。

    逐条 read_record 会反复打开同一个文件（上万条时几十秒），
    改为按天缓存整天的命中集合，一次遍历得出全部结果。
    """
    rid = record.get("_id") or ""
    day = rid.split(":", 1)[0] if ":" in rid else ""
    key = (day, needle)
    hits = _day_needle_cache.get(key)
    if hits is None:
        hits = _scan_day(day, needle)
        # 只保留最近 8 个查询，避免无限增长
        if len(_day_needle_cache) >= 8:
            _day_needle_cache.clear()
        _day_needle_cache[key] = hits
    return rid in hits


# 以「天 + 关键词」为键的命中集合缓存，避免重复扫文件
_day_needle_cache = {}
_day_needle_lock = threading.Lock()


def _scan_day(day, needle):
    """一次扫完某天的文件，返回包含关键词的 _id 集合。"""
    hits = set()
    path = day_path(day)
    if not os.path.isfile(path):
        return hits
    try:
        with open(path, "rb") as fh:
            for lineno, raw in enumerate(fh):
                if not raw.strip():
                    continue
                lowered = raw.lower()
                if needle.encode("utf-8") in lowered:
                    hits.add("%s:%d" % (day, lineno))
    except OSError:
        return hits
    return hits


# 会话归并结果缓存：无筛选时的结果按索引签名复用。
# 归并本身是 O(n)，每次翻页都重算是 280ms 的主要来源。
_session_cache = {"signature": None, "sessions": None}
_session_cache_lock = threading.Lock()


# 会话归并结果的最小复用时间。数据持续写入时，如果每条新记录都立刻
# 重建会话列表，翻页就会一直卡在几百毫秒。这里允许复用最多 5 秒。
SESSION_CACHE_TTL_MS = 5000


def cached_sessions():
    """无筛选条件下的会话列表（带缓存）。

    除了数据签名，还看时间窗口：写入频繁时签名一直在变，
    但重建代价是几百毫秒，5 秒内复用上一份结果是合理的取舍。
    """
    now_ms = int(time.time() * 1000)
    with _session_cache_lock:
        cached = _session_cache["sessions"]
        built_at = _session_cache.get("builtAt") or 0
        if cached is not None and now_ms - built_at < SESSION_CACHE_TTL_MS:
            return cached

    records = load_index()
    sessions = group_sessions(records)
    sessions.sort(key=lambda s: s["lastStarted"], reverse=True)

    with _session_cache_lock:
        _session_cache["signature"] = _data_signature()
        _session_cache["sessions"] = sessions
        _session_cache["builtAt"] = int(time.time() * 1000)
    return sessions


def group_users(records):
    """按「用户 × 会话」聚合，每个用户的每段对话各占一行。

    先按用户分桶，桶内再用 group_sessions 按对话指纹切分。
    这样列表里同一个用户会出现多次——每段对话一行，
    谁最后活跃谁排前面。
    """
    buckets = {}
    for record in records:
        if not (record.get("insCount") or record.get("hasReply")):
            continue
        name = str(record.get("username") or "(匿名)")
        buckets.setdefault(name, []).append(record)

    result = []
    for name, bucket in buckets.items():
        for session in group_sessions(bucket):
            session["username"] = name
            session["totalRequestsOfUser"] = len(bucket)
            result.append(session)

    result.sort(key=lambda x: x["lastStarted"], reverse=True)
    return result


def summarize_user(entry, index):
    """把「某用户的某段会话」压成列表条目（只读索引，不碰原文件）。"""
    records = entry["records"]
    latest = records[-1]
    username = entry.get("username") or "(匿名)"

    total_usd = 0.0
    total_prompt = total_completion = 0
    total_cache = total_cache_write = 0
    for r in records:
        value = r.get("usd")
        if isinstance(value, (int, float)):
            total_usd += value
        total_prompt += r.get("promptTokens") or 0
        total_completion += r.get("completionTokens") or 0
        total_cache += r.get("cacheTokens") or 0
        total_cache_write += r.get("cacheCreationTokens") or 0

    newest = max(records, key=lambda r: r.get("startedAt") or 0)
    # 最近指令：按时间倒序找第一条有 lastPreview 的
    preview = ""
    for r in sorted(records, key=lambda r: r.get("startedAt") or 0, reverse=True):
        if r.get("lastPreview"):
            preview = r["lastPreview"]
            break
    if not preview:
        for r in sorted(records, key=lambda r: r.get("startedAt") or 0, reverse=True):
            if r.get("preview"):
                preview = r["preview"]
                break

    reply_preview = ""
    for r in sorted(records, key=lambda r: r.get("startedAt") or 0, reverse=True):
        if r.get("replyPreview"):
            reply_preview = r["replyPreview"]
            break

    models = []
    for r in records:
        model = r.get("model")
        if model and model not in models:
            models.append(model)

    tokens = set()
    for r in records:
        token = r.get("tokenName")
        if token:
            tokens.add(token)

    return {
        "seq": index,
        "kind": "user",
        # 会话键 = 用户名 + 该会话最早一条请求的时间戳，同一用户不同会话不冲突
        "userKey": "%s|%d" % (username, entry.get("firstStarted") or 0),
        "username": username,
        "sessionStart": entry.get("firstStarted") or 0,
        "sessionEnd": entry.get("lastStarted") or 0,
        "userTotalRequests": entry.get("totalRequestsOfUser") or len(records),
        "tokenName": newest.get("tokenName"),
        "model": newest.get("model"),
        "models": models[:6],
        "tokenNames": sorted(tokens)[:6],
        "requestCount": len(records),
        "startedAt": entry["firstStarted"],
        "lastAt": entry["lastStarted"],
        "durationMs": sum(r.get("durationMs") or 0 for r in records),
        "promptTokens": total_prompt,
        "completionTokens": total_completion,
        # 缓存 token 单独给出：它是输入的一部分，但 new-api 的
        # promptTokens 不含它，所以不能简单相加当「总输入」展示。
        "cacheTokens": total_cache,
        "cacheCreationTokens": total_cache_write,
        "inputTokens": total_prompt + total_cache + total_cache_write,
        "usd": total_usd,
        "errorCount": sum(1 for r in records if r.get("hasError")),
        "toolOnlyCount": sum(1 for r in records if r.get("toolOnly")),
        "hasReply": any(r.get("hasReply") for r in records),
        "preview": preview,
        "replyPreview": reply_preview,
        "recordIds": [
            {"id": r.get("_id"), "startedAt": r.get("startedAt") or 0,
             "model": r.get("model"),
             "instructionCount": r.get("insCount") or 0,
             "hasReply": bool(r.get("hasReply")),
             "toolOnly": bool(r.get("toolOnly")),
             "durationMs": r.get("durationMs"),
             "usd": r.get("usd")}
            for r in sorted(records, key=lambda r: r.get("startedAt") or 0, reverse=True)
        ],
    }


# 插件侧已过滤过一遍注入内容，这里再挡一层客户端自己塞进 user 消息的
# 元指令。它们不是用户说的话，只是恰好出现在 role=user 里。
VIEWER_NOISE_PREFIXES = (
    "update the session title",
    "mnemon view tools",
    "mnemon runtime memory snapshot",
    "search documents for substantial",
    "please continue with the conversation",
    "the user sent a new message",
    "you are performing a context checkpoint",
    "this is an automatically generated checkpoint",
    "attached image(s) from tool result",
)


def is_viewer_noise(text):
    """是否是客户端元指令（详情页要隐藏）。"""
    if not isinstance(text, str):
        return True
    stripped = text.strip()
    if not stripped:
        return True
    head = stripped[:160].lower()
    return any(head.startswith(p) for p in VIEWER_NOISE_PREFIXES)


def clean_instructions(raw):
    """过滤掉空值和客户端元指令，返回纯用户指令列表。"""
    out = []
    for text in raw or []:
        if not isinstance(text, str) or not text.strip():
            continue
        if is_viewer_noise(text):
            continue
        out.append(text)
    return out


DETAIL_DEFAULT_PER_PAGE = 20


def load_user_detail(session_key, limit=400, record_ids=None,
                     group_page=1, groups_per_page=DETAIL_DEFAULT_PER_PAGE):
    """读取某用户某段会话，把「指令」和「它引发的请求」归组。

    session_key 形如 "admin|1797269340000"（用户名 + 会话起始毫秒）。

    record_ids：列表页传进来的该会话包含的记录 _id。
    搜索时列表是「过滤后的记录集」，会话边界可能和全量不一致，
    直接按 firstStarted 去全量里找会 404；所以有 record_ids 时
    以它为准，只用这些记录重建这一段会话。

    归组逻辑：agent 每轮都重发完整历史，所以按时间正序遍历请求时，
    指令数组里「之前没见过的项」就是用户新说的话；一条请求如果没有
    带来新指令，说明它只是 agent 在跑工具循环，归入当前最新那条指令。

    分页：详情页的指令组可能很多（实测单会话 160+ 组），一次性全渲染
    又卡又难翻。这里按「时间从新到旧」给指令组排序后分页，只返回
    当前页的组；总组数、当前页、每页条数放在 groupPage 里。
    group_page=0 表示不分页（返回全部，兼容旧调用）。
    """
    username, _, start_text = session_key.partition("|")
    try:
        start_ms = int(start_text or 0)
    except ValueError:
        start_ms = 0

    bucket = [r for r in load_index()
              if str(r.get("username") or "(匿名)") == username]
    if not bucket:
        return None

    if record_ids:
        # 列表页给了明确的记录集合：以它为准，不再靠时间戳猜
        wanted = set(record_ids)
        picked_records = [r for r in bucket if r.get("_id") in wanted]
        if not picked_records:
            return None
        target = {
            "key": (username, ""),
            "records": picked_records,
            "firstStarted": min((r.get("startedAt") or 0) for r in picked_records),
            "lastStarted": max((r.get("startedAt") or 0) for r in picked_records),
        }
    else:
        target = None
        for session in group_sessions(bucket):
            if (session.get("firstStarted") or 0) == start_ms:
                target = session
                break
        if target is None:
            return None

    records = sorted(target["records"],
                     key=lambda r: r.get("startedAt") or 0, reverse=True)
    total = len(records)
    picked = records[:limit]

    full_map = read_records_batch([r.get("_id") or "" for r in picked])

    # 按时间正序遍历，为每条指令建立一组，再把它的请求收进来。
    #
    # 判定「这条请求带了新指令」不能只看数组长度：agent 重发历史时
    # 可能删掉或替换某些消息（长度反而变短），只看长度会漏掉新指令。
    # 真正可靠的判据是「末尾出现了之前没见过的指令」。
    groups = []
    seen = set()
    for r in reversed(picked):          # 时间正序
        rid = r.get("_id") or ""
        full = full_map.get(rid) or {}
        raw = clean_instructions(full.get("instructions"))

        req = {
            "id": rid,
            "startedAt": r.get("startedAt") or 0,
            "model": r.get("model"),
            "durationMs": r.get("durationMs"),
            "usd": r.get("usd"),
            "instructionCount": r.get("insCount") or 0,
            "hasReply": bool(r.get("hasReply")),
            "toolOnly": bool(r.get("toolOnly")),
            "reply": (full.get("reply") or "")[:4000],
            # 这条请求自己携带的指令身份（全文哈希）。
            # 用于判定「同一指令被重复请求」：组内多条请求的 instrKey 相同
            # 且等于组头指令的 key，就是同一条指令重复调了多次。
            "instrKey": _text_key(raw[-1]) if raw else "",
            # 每次请求的输入 token（新 + 缓存）。agent 的工具循环虽然
            # 指令文本相同，但每轮都会带上前一轮的工具结果，输入 token
            # 会一直增长——那不是重复提交。只有「指令相同 且 输入 token
            # 也相同」才是真正把同一条请求重发了一遍。
            "promptTokens": r.get("promptTokens") or 0,
            "cacheTokens": r.get("cacheTokens") or 0,
        }

        # 从数组末尾往前找「没见过」的指令：这些就是本轮新增的话。
        # 判重用全文哈希：只比前 80 个字符的话，共享同一段开头的不同
        # 指令（比如「你是一名资深HR……根据【简历信息】与【职位描述】」）
        # 会被当成同一条，140 多次请求就只剩一组指令了。
        fresh = []
        for text in reversed(raw):
            marker = _text_key(text)
            if marker in seen:
                break                    # 往前都是历史，到此为止
            seen.add(marker)
            fresh.append(text)
        fresh.reverse()                   # 保持它们之间的先后顺序

        # 一条请求可能一次带来多条「没见过」的指令：这种情况只发生在
        # 会话最开头——这条请求把窗口之前的历史指令也一起带过来了。
        # 其中只有最后一条是「这次请求对应的指令」，前面的都是更早说的，
        # 它们的请求不在保留窗口内，标成 carried 让界面折叠显示。
        for idx, text in enumerate(fresh):
            groups.append({
                "instruction": text,
                "requests": [],
                "firstAt": req["startedAt"],
                "lastAt": req["startedAt"],
                "reply": "",
                "carried": idx < len(fresh) - 1,
            })
        if not groups:
            groups.append({
                "instruction": "（无用户指令）",
                "requests": [],
                "firstAt": req["startedAt"],
                "lastAt": req["startedAt"],
                "reply": "",
            })

        # 这条请求归属「它带来新指令的那一组」；没带来新指令就归当前组
        current = groups[-1]
        current["requests"].append(req)
        current["lastAt"] = req["startedAt"]
        if req["reply"] and not current["reply"]:
            current["reply"] = req["reply"]

    # 每个组内按时间倒序（最近的在上面），组之间也倒序
    for g in groups:
        g["requests"].reverse()
        g["requestCount"] = len(g["requests"])
        g["toolOnlyCount"] = sum(1 for x in g["requests"] if x["toolOnly"])
        g["usd"] = sum(x["usd"] for x in g["requests"] if isinstance(x["usd"], (int, float)))
        g["durationMs"] = sum(x["durationMs"] or 0 for x in g["requests"])

        # ---- 重复请求检测 ----
        # 判据：「指令完全相同」且「这次请求的输入 token 也完全相同」。
        #
        # 为什么还要看输入 token：agent 的工具循环里，每轮都会把上一轮的
        # 工具结果带进上下文，指令文本虽然还是那一条，但 prompt/cache
        # token 每轮都在增长（实测 admin 一条指令 314 次、syt 167 次），
        # 那是正常的工具调用轮次，不是重复请求。真正被客户端重复提交的
        # 请求（jindie 的 HR 审核）两次的输入 token 一个不差地相等。
        #
        #   * 与组头指令不同的请求（组内混入的其他简历/岗位）不算重复；
        #   * carried 组没有请求，自然没有重复；
        #   * 输入 token 全为 0（老记录没记 usage）时不做判断，避免误报。
        title_key = _text_key(g["instruction"]) if g.get("instruction") else ""

        def _input_sig(item):
            return (item.get("promptTokens") or 0, item.get("cacheTokens") or 0)

        same = [x for x in g["requests"] if title_key and x.get("instrKey") == title_key]
        clusters = {}
        for item in same:
            sig = _input_sig(item)
            if sig == (0, 0):
                continue                      # 没有用量数据，无从判断是否同一输入
            clusters.setdefault(sig, []).append(item)
        best = max(clusters.values(), key=len) if clusters else []
        if len(best) > 1:
            g["duplicateCount"] = len(best)
            g["duplicateIds"] = [x["id"] for x in best]
        else:
            g["duplicateCount"] = 0
            g["duplicateIds"] = []
    groups.reverse()

    # seq 编号必须在分页「之前」算好：它是这条指令在整个会话里的序号
    # （最新的为最大），跨页要保持稳定，不能每页都从 1 重新数。
    total_groups = len(groups)
    for idx, g in enumerate(groups):
        g["seq"] = total_groups - idx

    instructions = [g["instruction"] for g in groups if g["instruction"] != "（无用户指令）"]
    for g in groups:
        g["carriedCount"] = 1 if g.get("carried") else 0
    replies = [g["reply"] for g in groups if g["reply"]]

    # ---- 分页：只把当前页的指令组发给前端 ----
    # group_page=0 -> 不分页（兼容旧调用）
    per_page = max(1, int(groups_per_page or DETAIL_DEFAULT_PER_PAGE))
    if group_page and int(group_page) > 0:
        pages = max(1, (total_groups + per_page - 1) // per_page)
        page = min(max(1, int(group_page)), pages)
        start = (page - 1) * per_page
        page_groups = groups[start:start + per_page]
    else:
        page = 1
        pages = 1
        per_page = max(1, total_groups)
        page_groups = groups

    entry = dict(target)
    entry["username"] = username
    entry["totalRequestsOfUser"] = len(bucket)
    summary = summarize_user(entry, 0)
    summary["groups"] = page_groups
    summary["instructions"] = instructions
    summary["reply"] = replies[-1] if replies else ""
    summary["replyCount"] = len(replies)
    summary["instructionCount"] = len(instructions)
    summary["loadedRequests"] = len(picked)
    summary["totalRequests"] = total
    summary["truncated"] = total > len(picked)
    # 详情页分页信息（指令组为粒度）
    summary["groupPage"] = page
    summary["groupPages"] = pages
    summary["groupsPerPage"] = per_page
    summary["totalGroups"] = total_groups
    return summary


def find_latest_session_key(username):
    """返回该用户最近一段会话的键（兼容旧接口的 name 参数）。"""
    bucket = [r for r in load_index()
              if str(r.get("username") or "(匿名)") == username]
    if not bucket:
        return None
    sessions = group_sessions(bucket)
    if not sessions:
        return None
    newest = max(sessions, key=lambda x: x.get("lastStarted") or 0)
    return "%s|%d" % (username, newest.get("firstStarted") or 0)


def list_users(query="", user="", model="", status="", page=1, per_page=20):
    """用户列表，按最后活跃倒序分页。"""
    if not (query or user or model or status):
        records = load_index()
    else:
        records = collect_records(query=query, user=user, model=model, status=status)

    entries = group_users(records)
    total = len(entries)
    per_page = max(1, min(200, per_page))
    page = max(1, page)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    start = (page - 1) * per_page

    page_entries = entries[start:start + per_page]
    summaries = [
        summarize_user(entry, start + offset + 1)
        for offset, entry in enumerate(page_entries)
    ]

    return {
        "users": summaries,
        "totalUsers": total,
        "totalRecords": len(records),
        "page": page,
        "perPage": per_page,
        "pages": pages,
    }


def list_sessions(query="", user="", model="", status="", page=1, per_page=20):
    """合并后的会话列表，按时间倒序分页。"""
    if not (query or user or model or status):
        sessions = cached_sessions()
        total_records = len(load_index())
    else:
        records = collect_records(query=query, user=user, model=model, status=status)
        sessions = group_sessions(records)
        sessions.sort(key=lambda s: s["lastStarted"], reverse=True)
        total_records = len(records)

    total = len(sessions)
    per_page = max(1, min(200, per_page))
    page = max(1, page)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    start = (page - 1) * per_page

    # 只为当前页的会话生成摘要：全量摘要在上万会话时是主要耗时来源。
    page_sessions = sessions[start:start + per_page]
    summaries = [
        summarize_session(session, start + offset + 1)
        for offset, session in enumerate(page_sessions)
    ]

    return {
        "sessions": summaries,
        "totalSessions": total,
        "totalRecords": total_records,
        "page": page,
        "perPage": per_page,
        "pages": pages,
    }


def find_session(session_key):
    """按会话键取出详情。

    只对命中的那一个会话做详情解析（回读原文件），不逐个解析所有会话。
    """
    records = collect_records()
    sessions = group_sessions(records)
    sessions.sort(key=lambda x: x["lastStarted"], reverse=True)
    for index, session in enumerate(sessions, 1):
        key = "%s|%s|%d" % (session["key"][0], session["key"][1], session["firstStarted"])
        if key == session_key:
            return summarize_session(session, index, with_detail=True)
    return None


def count_records():
    """快速统计保留窗口内的记录数，只数行不解析。"""
    total = 0
    for _day, _lineno, _raw in iter_raw_lines():
        total += 1
    return total


def read_record(rec_id):
    if ":" not in rec_id:
        return None
    day, _, lineno = rec_id.partition(":")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) or not lineno.isdigit():
        return None
    path = day_path(day)
    if not os.path.isfile(path):
        return None
    target = int(lineno)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for idx, raw in enumerate(fh):
                if idx < target:
                    continue
                if idx > target:
                    break
                try:
                    rec = json.loads(raw)
                except ValueError:
                    return None
                rec["_id"] = rec_id
                return rec
    except OSError:
        return None
    return None


def read_records_batch(rec_ids):
    """一次扫文件取出多条记录。

    详情页要展示某个用户的全部指令，逐条 read_record 会反复打开
    同一个文件（上千条时非常慢）。这里按天分组后每份文件只读一遍。
    """
    wanted = {}
    for rid in rec_ids:
        if not isinstance(rid, str) or ":" not in rid:
            continue
        day, _, lineno = rid.partition(":")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) or not lineno.isdigit():
            continue
        wanted.setdefault(day, set()).add(int(lineno))

    result = {}
    for day, linenos in wanted.items():
        if not linenos:
            continue
        path = day_path(day)
        if not os.path.isfile(path):
            continue
        last = max(linenos)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for idx, raw in enumerate(fh):
                    if idx > last:
                        break
                    if idx not in linenos:
                        continue
                    try:
                        rec = json.loads(raw)
                    except ValueError:
                        continue
                    rid = "%s:%d" % (day, idx)
                    rec["_id"] = rid
                    result[rid] = rec
        except OSError:
            continue
    return result


# ---------------------------------------------------------------- 网页 ----------

PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>new-api 请求审计</title>
<style>
  :root{
    --bg:#0f1115; --panel:#171a21; --line:#262b36; --ink:#e6e9ef; --dim:#8b93a3;
    --accent:#6ba6ff; --danger:#ff6b6b; --ok:#3ecf8e; --warn:#f0b429;
    --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  }
  @media (prefers-color-scheme: light){
    :root{--bg:#f6f7f9;--panel:#fff;--line:#e3e6ec;--ink:#1a1d23;--dim:#69707d;--accent:#2563eb;--warn:#b45309;}
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);
       font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}
  header{position:sticky;top:0;z-index:5;background:var(--bg);
         border-bottom:1px solid var(--line);padding:14px 20px}
  h1{margin:0 0 10px;font-size:16px;font-weight:650;letter-spacing:-.01em}
  h1 span{color:var(--dim);font-weight:400;font-size:13px;margin-left:8px}
  .bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  input,select,button{font:inherit;color:var(--ink);background:var(--panel);
        border:1px solid var(--line);border-radius:8px;padding:7px 10px}
  input:focus,select:focus{outline:2px solid var(--accent);outline-offset:-1px}
  input[type=search]{flex:1;min-width:180px}
  button{cursor:pointer}
  button:hover{border-color:var(--accent)}
  button:disabled{opacity:.4;cursor:default;border-color:var(--line)}
  main{padding:14px 20px 90px}
  .me{color:var(--dim);font-size:12.5px;padding:0 2px 0 6px;white-space:nowrap}
  .me::before{content:"👤 ";font-size:12px}
  .me:empty{display:none}

  .toolbar{display:flex;justify-content:space-between;align-items:center;
           flex-wrap:wrap;gap:10px;margin:6px 0 12px}
  .count{color:var(--dim);font-size:12.5px}
  .count b{color:var(--ink);font-weight:600}
  .pager{display:flex;gap:6px;align-items:center}
  .pager .info{color:var(--dim);font-size:12.5px;padding:0 6px;white-space:nowrap}

  .list{display:flex;flex-direction:column;gap:10px}
  .item{background:var(--panel);border:1px solid var(--line);border-radius:11px;
        padding:12px 14px;cursor:pointer;transition:border-color .12s}
  .item:hover{border-color:var(--accent)}
  .row1{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
  .seq{flex:none;min-width:2.2em;color:var(--dim);font-family:var(--mono);
       font-size:12px;font-variant-numeric:tabular-nums;text-align:right}
  .who{font-weight:600;color:var(--ink)}
  .mdl{font-family:var(--mono);font-size:12px;color:var(--dim)}
  .meta{color:var(--dim);font-size:12px;font-variant-numeric:tabular-nums;
        margin-left:auto;display:flex;gap:12px;flex-wrap:wrap}
  .pv{margin:7px 0 0 2.6em;color:var(--ink);font-size:13px;line-height:1.55}
  .rp{margin:4px 0 0 2.6em;color:var(--dim);font-size:12.5px;line-height:1.5}
  .rp b{color:var(--dim);font-weight:500}
  .tags{margin:8px 0 0 2.6em;display:flex;gap:6px;flex-wrap:wrap}
  .pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11.5px;
        border:1px solid var(--line);color:var(--dim);white-space:nowrap}
  .pill.acc{border-color:var(--accent);color:var(--accent)}
  .pill.err{border-color:var(--danger);color:var(--danger)}
  .pill.warn{border-color:var(--warn);color:var(--warn)}
  /* 重复请求提示：暖色胶囊，一眼和普通统计 pill 区分开 */
  .pill.dup{border-color:var(--warn);color:var(--warn);
            background:rgba(240,180,41,.12);font-weight:600;cursor:help}
  .empty{color:var(--dim);text-align:center;padding:60px 0}

  #ov{position:fixed;inset:0;background:rgba(0,0,0,.55);display:none;
      align-items:flex-start;justify-content:center;padding:36px 20px;overflow:auto;z-index:20}
  #ov.on{display:flex}
  .dlg{background:var(--panel);border:1px solid var(--line);border-radius:14px;
       width:min(960px,100%);padding:22px 24px 26px;position:relative}
  .dlg h2{margin:0 0 4px;font-size:16px}
  .dlg .sub{color:var(--dim);font-size:12.5px;margin-bottom:16px}
  .x{position:absolute;top:14px;right:16px;border:none;background:none;
     font-size:22px;line-height:1;color:var(--dim);padding:4px 8px}
  .x:hover{color:var(--ink)}
  .kv{display:grid;grid-template-columns:110px 1fr;gap:4px 14px;margin:0 0 18px;font-size:13px}
  .kv dt{color:var(--dim)} .kv dd{margin:0}
  .sec{margin:20px 0 8px;color:var(--dim);font-size:12px;letter-spacing:.04em;
       text-transform:uppercase;display:flex;gap:10px;align-items:center}
  pre{background:var(--bg);border:1px solid var(--line);border-radius:9px;
      padding:12px;overflow:auto;max-height:420px;margin:0;
      font-family:var(--mono);font-size:12.5px;white-space:pre-wrap;word-break:break-word}
  .msg{background:var(--bg);border:1px solid var(--line);border-radius:9px;
       padding:10px 12px;margin-bottom:8px}
  .msg b{display:block;color:var(--dim);font-size:11.5px;font-weight:600;
         text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px}
  .msg pre{border:none;padding:0;background:none;max-height:300px}
  .msg.tool{border-left:3px solid var(--accent);opacity:.85}
  .msg.tool pre{max-height:180px;font-size:12px}
  .msg.muted{opacity:.55}
  .msg.muted pre{max-height:120px;font-size:12px}

  .pv b{color:var(--dim);font-weight:500}
  .sess{color:var(--dim);font-size:12px;font-variant-numeric:tabular-nums;
        border-left:1px solid var(--line);padding-left:9px}
  .rp b{color:var(--dim);font-weight:500}
  .group{margin-bottom:14px}
  .group.carried{opacity:.6}
  .group.carried .msg.ins pre{max-height:110px}
  .ghead{display:flex;gap:8px;align-items:center;flex-wrap:wrap;
         margin-bottom:6px;font-size:12px;color:var(--dim)}
  .gseq{font-weight:650;color:var(--ink);font-size:13px}
  .gtime{font-family:var(--mono);font-variant-numeric:tabular-nums}
  .msg.ins{border-left:3px solid var(--accent)}
  .msg.ins pre{max-height:260px}
  .dlgbar{display:flex;justify-content:flex-end;margin:-6px 0 14px;gap:8px;flex-wrap:wrap;align-items:center}
  .dlgbar button{padding:4px 12px;border-radius:99px;font-size:12.5px}
  .dlgbar button.on{border-color:var(--accent);color:var(--accent);background:rgba(107,166,255,.12)}
  /* 指令组分页条：顶部（dlgbar 里）和底部（d-body 末尾）各一份 */
  .pg{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
  .pg.top{margin-right:auto}
  .pg.bottom{margin:22px 0 4px;justify-content:center;padding-top:14px;border-top:1px solid var(--line)}
  .pg button{padding:4px 10px;border-radius:8px;font-size:12.5px;min-width:32px;text-align:center}
  .pg .pg-num{font-variant-numeric:tabular-nums}
  .pg .pg-num.cur{border-color:var(--accent);color:var(--accent);background:rgba(107,166,255,.14);font-weight:650}
  .pg .pg-nav{padding:4px 11px}
  .pg .pg-ell{color:var(--dim);padding:0 2px;user-select:none}
  .pg .pg-info{color:var(--dim);font-size:12px;margin-left:8px;white-space:nowrap}
  .reqbox{margin:6px 0 0 0;border:1px solid var(--line);border-radius:8px;
          background:var(--bg)}
  .reqbox>summary{cursor:pointer;padding:6px 11px;font-size:12px;color:var(--dim);
                  user-select:none;list-style:none}
  .reqbox>summary::-webkit-details-marker{display:none}
  .reqbox>summary::before{content:"▸ ";color:var(--dim)}
  .reqbox[open]>summary::before{content:"▾ "}
  .reqbox>summary:hover{color:var(--ink)}
  .reqbox .reqlist{margin:0;padding:0 6px 6px}
  .reqmore{padding:4px 10px;font-size:12px;color:var(--dim)}
  .reqlist{margin:0 0 8px}
  .reqrow{display:flex;gap:10px;align-items:baseline;padding:6px 10px;
          border-radius:7px;cursor:pointer;font-size:12.5px}
  .reqrow:hover{background:rgba(107,166,255,.1)}
  .reqrow .n{color:var(--dim);font-family:var(--mono);min-width:2em;text-align:right}
  .reqrow .t{color:var(--dim);font-family:var(--mono)}
  .reqrow .d{color:var(--dim);font-variant-numeric:tabular-nums}
</style>
</head>
<body>
<header>
  <h1>new-api 请求审计 <span id="meta"></span></h1>
  <div class="bar">
    <input id="q" type="search" placeholder="全文搜索：指令内容、回复、用户名…">
    <input id="user" placeholder="用户" style="width:110px">
    <input id="model" placeholder="模型" style="width:130px">
    <select id="status">
      <option value="">全部</option>
      <option value="ok">仅成功</option>
      <option value="error">仅失败</option>
    </select>
    <select id="perPage">
      <option value="10">每页 10</option>
      <option value="20" selected>每页 20</option>
      <option value="50">每页 50</option>
      <option value="100">每页 100</option>
    </select>
    <button id="refresh">刷新</button>
    <span class="me" id="me" title="当前登录用户"></span>
    <button id="logout" title="退出登录">退出</button>
  </div>
</header>
<main>
  <div class="toolbar">
    <div class="count" id="count"></div>
    <div class="pager">
      <button id="prev">上一页</button>
      <span class="info" id="pageInfo"></span>
      <button id="next">下一页</button>
    </div>
  </div>
  <div class="list" id="list"></div>
  <div class="empty" id="empty" style="display:none">暂无记录</div>
</main>

<div id="ov"><div class="dlg">
  <button class="x" id="close">×</button>
  <h2 id="d-title"></h2>
  <div class="sub" id="d-sub"></div>
  <div class="dlgbar" id="d-bar"></div>
  <div id="d-body"></div>
</div></div>

<script>
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

// 登录态靠 HttpOnly Cookie（浏览器自动带上，不在 URL/JS 里出现）。
// 若 URL 带了 ?token=（给脚本/curl 用），仍然作为推送令牌一并带上。
const TOKEN = new URLSearchParams(location.search).get('token') || '';
function api(path){
  const sep = path.includes('?') ? '&' : '?';
  const url = TOKEN ? path + sep + 'token=' + encodeURIComponent(TOKEN) : path;
  return fetch(url, {credentials: 'same-origin'}).then(res => {
    // 会话过期或未登录：跳回登录页，登录后回到当前地址
    if(res.status === 401){
      const here = location.pathname + location.search;
      location.href = '/login?next=' + encodeURIComponent(here);
      return new Promise(() => {});      // 保持 pending，让调用方不再继续渲染
    }
    return res;
  });
}

async function loadMe(){
  try{
    const res = await fetch('/api/me', {credentials: 'same-origin'});
    if(!res.ok) return;
    const me = await res.json();
    const el = $('#me');
    if(el && me.user){
      el.textContent = me.user;
      el.title = '当前登录用户';
    }
  }catch(e){ /* 忽略 */ }
}

let state = { page: 1, perPage: 20, pages: 1 };

function fmtTime(ms){
  if(!ms) return '';
  const d = new Date(ms);
  const p = n => String(n).padStart(2,'0');
  return `${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function fmtTimeFull(ms){
  if(!ms) return '';
  const d = new Date(ms);
  const p = n => String(n).padStart(2,'0');
  return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function fmtNum(n){
  if(n == null) return '';
  if(n >= 1000000) return (n/1000000).toFixed(1)+'M';
  return n >= 1000 ? (n/1000).toFixed(1)+'k' : String(n);
}
function fmtDur(ms){
  if(ms == null) return '';
  return ms >= 1000 ? (ms/1000).toFixed(1)+'s' : ms+'ms';
}
// 费用格式化：固定 4 位小数会把极小的金额（2.2e-05）显示成 $0.0000，
// 看起来像没计费。所以按量级自适应：小的给足有效位，大的保持 4 位。
function fmtUsd(v){
  const n = Number(v);
  if(!isFinite(n)) return '-';
  if(n === 0) return '$0';
  const abs = Math.abs(n);
  if(abs >= 1) return '$' + n.toFixed(4);
  if(abs >= 0.0001) return '$' + n.toFixed(6);
  // 小于 0.0001：用科学计数法，避免显示成 0
  return '$' + n.toExponential(2);
}
function fmtRange(a, b){
  if(!a) return '';
  const da = new Date(a), db = new Date(b || a);
  const sameDay = da.toDateString() === db.toDateString();
  if(sameDay) return `${fmtTime(a)} ~ ${String(db.getHours()).padStart(2,'0')}:${String(db.getMinutes()).padStart(2,'0')}`;
  return `${fmtTime(a)} ~ ${fmtTime(b)}`;
}

async function load(){
  const p = new URLSearchParams({
    q: $('#q').value, user: $('#user').value, model: $('#model').value,
    status: $('#status').value, page: String(state.page), per_page: String(state.perPage),
  });
  const res = await api('/api/users?' + p);
  const data = await res.json();
  state.pages = data.pages;
  state.page = data.page;

  $('#count').innerHTML =
    `共 <b>${data.totalUsers}</b> 段会话（${data.totalRecords} 次请求）　保留 ${data.keep_days} 天`;
  $('#pageInfo').textContent = `第 ${data.page} / ${data.pages} 页`;
  $('#prev').disabled = data.page <= 1;
  $('#next').disabled = data.page >= data.pages;

  const items = data.users.map(u => {
    const tags = [];
    tags.push(`<span class="pill acc">${u.requestCount} 次请求</span>`);
    if(u.models && u.models.length > 1) tags.push(`<span class="pill">${u.models.length} 种模型</span>`);
    if(u.tokenNames && u.tokenNames.length > 1) tags.push(`<span class="pill">${u.tokenNames.length} 个令牌</span>`);
    if(u.errorCount) tags.push(`<span class="pill err">${u.errorCount} 次失败</span>`);
    if(u.toolOnlyCount) tags.push(`<span class="pill">${u.toolOnlyCount} 次纯工具</span>`);
    const replyLine = u.replyPreview
      ? `<div class="rp"><b>最近回复</b> ${esc(u.replyPreview)}</div>`
      : '';
    const span = fmtRange(u.startedAt, u.lastAt);
    const ridList = (u.recordIds || []).map(r => r.id).filter(Boolean);
    return `<div class="item" data-key="${esc(u.userKey)}" data-ids="${esc(ridList.join(','))}">
      <div class="row1">
        <span class="seq">#${u.seq}</span>
        <span class="who">${esc(u.username)}</span>
        <span class="sess" title="这段会话的时间范围">${span}</span>
        <span class="meta">
          <span title="输入 ${fmtNum(u.inputTokens||0)}（其中缓存 ${fmtNum(u.cacheTokens||0)}）/ 输出 ${fmtNum(u.completionTokens||0)}">${fmtNum((u.inputTokens||0)+(u.completionTokens||0))} tk</span>
          <span>${fmtUsd(u.usd)}</span>
        </span>
      </div>
      <div class="pv"><b>最近指令</b> ${esc(u.preview || '(无指令)')}</div>
      ${replyLine}
      ${tags.length ? `<div class="tags">${tags.join('')}</div>` : ''}
    </div>`;
  }).join('');

  $('#list').innerHTML = items;
  $('#empty').style.display = data.users.length ? 'none' : 'block';
  document.querySelectorAll('.item').forEach(el => {
    const ids = (el.dataset.ids || '').split(',').filter(Boolean);
    el.addEventListener('click', () => openUser(el.dataset.key, ids));
  });
}

let lastUser = null;
let lastIds = null;
let lastPage = 1;
// 详情页「隐藏无回复的请求」开关（默认关）。
// 每条指令下会列出它引发的所有请求，其中不少是只调工具、模型没输出
// 文字的轮次；把它们折叠掉，剩下的就是「问-答」的对应关系。
let hideNoReply = false;
// 记住用户手动展开/折叠过的时间线（按 gseq 标识），重绘后恢复，
// 否则点一下开关所有「时间线」都会回到默认的折叠状态。
let openBoxes = new Set();

async function openUser(name, ids, page){
  lastUser = name;
  lastIds = ids || null;
  lastPage = (page && page > 0) ? page : 1;
  const q = '/api/user?key=' + encodeURIComponent(name)
          + (lastIds && lastIds.length ? '&ids=' + encodeURIComponent(lastIds.join(',')) : '')
          + '&page=' + lastPage;
  const res = await api(q);
  if(!res.ok){ alert('用户不存在'); return; }
  const u = await res.json();

  $('#d-title').textContent = u.username;
  $('#d-sub').textContent =
    `${fmtRange(u.startedAt, u.lastAt)}　${u.requestCount} 次请求` +
    (u.userTotalRequests && u.userTotalRequests > u.requestCount
      ? `（该用户共 ${u.userTotalRequests} 次）` : '') +
    (u.truncated ? `　仅加载最近 ${u.loadedRequests} 次` : '');

  const kv = [
    ['会话开始', fmtTimeFull(u.startedAt)],
    ['会话结束', fmtTimeFull(u.lastAt)],
    ['本段请求', `${u.requestCount} 次`],
    ['该用户全部', `${u.userTotalRequests || u.requestCount} 次请求`],
    ['用户指令', `${u.instructionCount} 条（去重后）`],
    ['累计耗时', fmtDur(u.durationMs)],
    ['累计用量', `输入 ${fmtNum(u.inputTokens)}（新 ${fmtNum(u.promptTokens)} + 缓存 ${fmtNum(u.cacheTokens)}）/ 输出 ${fmtNum(u.completionTokens)}`],
    ['累计费用', fmtUsd(u.usd)],
    ['使用模型', (u.models || []).join('、') || '—'],
    ['令牌', (u.tokenNames || []).join('、') || '—'],
    ['失败次数', String(u.errorCount || 0)],
  ].map(([k,v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');

  const groups = u.groups || [];
  const totalGroups = u.totalGroups != null ? u.totalGroups : groups.length;
  const totalReqs = u.loadedRequests != null ? u.loadedRequests
    : groups.reduce((n, g) => n + g.requestCount, 0);
  const curPage = u.groupPage || 1;
  const totalPages = u.groupPages || 1;
  const perPage = u.groupsPerPage || groups.length || 1;

  // 指令组分页条：首尾页码 + 当前页附近的页码 + 上一页/下一页
  const pagerHtml = (cls) => {
    if(totalPages <= 1) return '';
    const want = new Set([1, totalPages]);
    for(let n = curPage - 2; n <= curPage + 2; n++){
      if(n >= 1 && n <= totalPages) want.add(n);
    }
    const sorted = Array.from(want).sort((a, b) => a - b);
    const pieces = [];
    let lastN = 0;
    sorted.forEach(n => {
      if(lastN && n - lastN > 1) pieces.push('<span class="pg-ell">…</span>');
      pieces.push(`<button type="button" class="pg-num${n === curPage ? ' cur' : ''}" data-pg="${n}">${n}</button>`);
      lastN = n;
    });
    return `<div class="pg ${cls || ''}">
      <button type="button" class="pg-nav" data-pg="${curPage - 1}" ${curPage <= 1 ? 'disabled' : ''}>‹ 上一页</button>
      ${pieces.join('')}
      <button type="button" class="pg-nav" data-pg="${curPage + 1}" ${curPage >= totalPages ? 'disabled' : ''}>下一页 ›</button>
      <span class="pg-info">第 ${curPage} / ${totalPages} 页 · 共 ${totalGroups} 条指令</span>
    </div>`;
  };

  const reqRows = (g) => {
    // 「隐藏无回复」：只留下模型有文字回复的请求（有回复/纯工具都在
    // 无回复范围内——纯工具就是没有文字回复的那种）。
    const visible = hideNoReply ? g.requests.filter(r => r.hasReply) : g.requests;
    const html = visible.slice(0, 60).map((r, i) =>
      `<div class="reqrow" data-rid="${esc(r.id)}" title="点开看这次请求的完整内容">
         <span class="n">${i+1}</span>
         <span class="t">${fmtTime(r.startedAt)}</span>
         <span class="d">${esc((r.model||'').replace(/^.*\//,''))}</span>
         <span class="d">${fmtDur(r.durationMs)}</span>
         <span class="d">${r.hasReply ? '有回复' : (r.toolOnly ? '纯工具' : '无回复')}</span>
         <span class="d">${fmtUsd(r.usd)}</span>
       </div>`).join('');
    const more = visible.length > 60
      ? `<div class="reqmore">… 还有 ${visible.length - 60} 次请求</div>` : '';
    if(hideNoReply && g.requests.length !== visible.length){
      // 让用户知道这里被折叠了多少条
      return html + more +
        `<div class="reqmore">已隐藏 ${g.requests.length - visible.length} 条无回复的请求</div>`;
    }
    return html + more;
  };

  // 每条指令 + 它引发的请求，打包在一起
  const blocks = groups.map((g, i) => {
    // seq 由后端按全会话统一编号（最新的最大），分页后仍保持连续
    const seq = (g.seq != null) ? g.seq : (totalGroups - i);
    // 会话开头被一并带过来的历史指令：它们的请求不在保留窗口内，
    // 只显示一行，不展开请求列表。
    if(g.carried){
      return `<div class="group carried">
        <div class="ghead">
          <span class="gseq">指令 ${seq}</span>
          <span class="gtime">${fmtTime(g.firstAt)}</span>
          <span class="pill">窗口前的指令</span>
        </div>
        <div class="msg ins"><pre>${esc(g.instruction)}</pre></div>
      </div>`;
    }
    // 重复请求提示：组内有 X 条请求，指令和输入 token 都与这条一模一样，
    // 说明客户端把同一份请求重复提交了 X 次（不是 agent 的工具循环——
    // 后者每轮会带新的工具结果，输入 token 会变）。
    const dupPill = g.duplicateCount > 1
      ? `<span class="pill dup" title="有 ${g.duplicateCount} 条请求的指令和输入 token 与这条完全相同，是重复提交的请求">有相同重复的 ${g.duplicateCount} 个请求</span>`
      : '';
    const head = `
      <div class="ghead">
        <span class="gseq">指令 ${seq}</span>
        <span class="gtime">${fmtTime(g.firstAt)}${g.requestCount > 1 ? ' ~ ' + fmtTime(g.lastAt) : ''}</span>
        <span class="pill acc">${g.requestCount} 次请求</span>
        ${g.toolOnlyCount ? `<span class="pill">${g.toolOnlyCount} 次纯工具</span>` : ''}
        <span class="pill">${fmtUsd(g.usd)}</span>
        ${dupPill}
      </div>`;
    const ins = `<div class="msg ins"><pre>${esc(g.instruction)}</pre></div>`;
    // 隐藏无回复时，摘要里的次数也按可见条数算，避免和列表对不上
    const shownCount = hideNoReply
      ? g.requests.filter(r => r.hasReply).length
      : g.requestCount;
    const hiddenCount = g.requestCount - shownCount;
    const summaryText = hideNoReply && hiddenCount > 0
      ? `这 ${shownCount} 次请求的时间线（已隐藏 ${hiddenCount} 条无回复）`
      : `这 ${g.requestCount} 次请求的时间线`;
    const boxKey = 'ins-' + seq;
    // 记录过用户手动操作的以用户为准；没记录过才用「<=3 次默认展开」
    const isOpen = openBoxes.has(boxKey) ||
      (!openBoxes.has('closed:' + boxKey) && g.requestCount <= 3);
    const reqList = `
      <details class="reqbox" data-box="${esc(boxKey)}" ${isOpen ? 'open' : ''}>
        <summary>${summaryText}</summary>
        <div class="reqlist">${reqRows(g)}</div>
      </details>`;
    return `<div class="group">${head}${ins}${reqList}</div>`;
  }).join('');

  // 详情页顶部操作区：分页 + 隐藏无回复的请求条目
  $('#d-bar').innerHTML = `${pagerHtml('top')}<button id="hideNoReply" class="${hideNoReply ? 'on' : ''}">
      ${hideNoReply ? '✓ ' : ''}隐藏无回复的请求
    </button>`;
  document.querySelector('#hideNoReply').addEventListener('click', () => {
    hideNoReply = !hideNoReply;
    openUser(name, ids, lastPage);
  });

  const rangeText = totalGroups
    ? `本页第 ${(curPage - 1) * perPage + 1}–${Math.min(curPage * perPage, totalGroups)} 条`
    : '';
  $('#d-body').innerHTML = `
    <dl class="kv">${kv}</dl>
    <div class="sec">用户指令与对应请求（共 ${totalGroups} 条指令 / ${totalReqs} 次请求）${rangeText ? '　·　' + rangeText : ''}</div>
    ${blocks || '<div class="msg muted"><pre>(无)</pre></div>'}
    ${pagerHtml('bottom')}
  `;

  // 分页按钮：切页，保持当前会话与「隐藏无回复」状态
  document.querySelectorAll('#d-bar .pg button[data-pg], #d-body .pg button[data-pg]').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const target = Number(btn.dataset.pg);
      if(!target || target === curPage || target < 1 || target > totalPages) return;
      openUser(name, ids, target);
    });
  });
  // 切页后回到弹窗顶部
  const ov = $('#ov');
  if(ov) ov.scrollTop = 0;

  document.querySelectorAll('.reqbox').forEach(el => {
    el.addEventListener('toggle', () => {
      const key = el.dataset.box;
      if (el.open) { openBoxes.add(key); openBoxes.delete('closed:' + key); }
      else { openBoxes.delete(key); openBoxes.add('closed:' + key); }
    });
  });
  document.querySelectorAll('.reqrow').forEach(el =>
    el.addEventListener('click', (e) => {
      e.stopPropagation();
      openRecord(el.dataset.rid, name);
    }));
  $('#ov').classList.add('on');
}

async function openRecord(rid, backToUser){
  $('#d-bar').innerHTML = '';        // 记录详情页不需要会话级按钮
  const res = await api('/api/record?id=' + encodeURIComponent(rid));
  if(!res.ok){ alert('记录不存在'); return; }
  const r = await res.json();
  const backTarget = backToUser || lastUser;

  // 只显示这次请求的模型最终回复。
  // 指令已经在会话页展示过了，推理过程和工具调用不是用户关心的内容。
  const reply = (r.reply || '').trim();
  const isToolOnly = !reply;

  const kv = [
    ['时间', fmtTimeFull(r.startedAt)],
    ['耗时', fmtDur(r.durationMs) + (r.firstResponseMs != null ? `（首字 ${fmtDur(r.firstResponseMs)}）` : '')],
    ['状态', r.error ? `${r.error.status} ${r.error.message || ''}` : '成功'],
    ['模型', r.model || '—'],
    ['用量', r.usage
      ? `输入 ${fmtNum((r.usage.promptTokens||0)+(r.usage.cacheTokens||0)+(r.usage.cacheCreationTokens||0))}（新 ${r.usage.promptTokens ?? 0} + 缓存 ${fmtNum(r.usage.cacheTokens||0)}）/ 输出 ${r.usage.completionTokens ?? 0}`
      : '—'],
    ['费用', r.cost ? fmtUsd(r.cost.usd) : '—'],
    ['requestId', r.requestId || '—'],
  ].map(([k,v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');

  const replyBlock = isToolOnly
    ? `<div class="msg muted"><b>模型回复</b><pre>(这一次请求模型没有输出文字，只调用了工具)</pre></div>`
    : `<div class="msg"><b>模型回复</b><pre>${esc(reply)}</pre></div>`;

  $('#d-body').innerHTML = `
    <dl class="kv">${kv}</dl>
    <div class="sec">这次请求的模型回复</div>
    ${replyBlock}
    <div class="sec"><button class="back" style="padding:4px 10px">← 返回会话</button></div>
  `;
  const backBtn = document.querySelector('.back');
  if(backBtn){
    backBtn.addEventListener('click', () => {
      // 回到刚才那段会话的同一页（lastIds / lastPage 在 openUser 里记录）
      if(lastUser) openUser(lastUser, lastIds, lastPage);
      else if(backTarget) openUser(backTarget);
    });
  }
}

$('#close').onclick = () => $('#ov').classList.remove('on');
$('#ov').onclick = e => { if(e.target.id === 'ov') $('#ov').classList.remove('on'); };
document.addEventListener('keydown', e => { if(e.key === 'Escape') $('#ov').classList.remove('on'); });
$('#refresh').onclick = () => { state.page = 1; load(); };
$('#logout').onclick = async () => {
  try{ await fetch('/api/logout', {method: 'POST', credentials: 'same-origin'}); }catch(e){}
  location.href = '/login';
};
$('#prev').onclick = () => { if(state.page > 1){ state.page--; load(); } };
$('#next').onclick = () => { if(state.page < state.pages){ state.page++; load(); } };
$('#perPage').onchange = e => { state.perPage = Number(e.target.value); state.page = 1; load(); };

let timer;
['q','user','model','status'].forEach(id => {
  const el = $('#' + id);
  el.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => { state.page = 1; load(); }, 300);
  });
  el.addEventListener('change', () => { state.page = 1; load(); });
});
loadMe();
load();
</script>
</body>
</html>
"""


LOGIN_PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · new-api 请求审计</title>
<style>
  :root{
    --bg:#0f1115; --panel:#171a21; --line:#262b36; --ink:#e6e9ef; --dim:#8b93a3;
    --accent:#6ba6ff; --danger:#ff6b6b;
  }
  @media (prefers-color-scheme: light){
    :root{--bg:#f6f7f9;--panel:#fff;--line:#e3e6ec;--ink:#1a1d23;--dim:#69707d;--accent:#2563eb;}
  }
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;background:var(--bg);color:var(--ink);
       font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;
       display:flex;align-items:center;justify-content:center;padding:24px}
  .card{width:100%;max-width:380px;background:var(--panel);border:1px solid var(--line);
        border-radius:14px;padding:28px 26px 24px;box-shadow:0 12px 40px rgba(0,0,0,.18)}
  .brand{display:flex;align-items:center;gap:10px;margin-bottom:4px}
  .dot{width:10px;height:10px;border-radius:50%;background:var(--accent);
       box-shadow:0 0 0 4px rgba(107,166,255,.18)}
  h1{margin:0;font-size:17px;font-weight:650;letter-spacing:-.01em}
  .sub{color:var(--dim);font-size:12.5px;margin:2px 0 22px}
  label{display:block;font-size:12.5px;color:var(--dim);margin:14px 0 6px}
  input{width:100%;font:inherit;color:var(--ink);background:var(--bg);
        border:1px solid var(--line);border-radius:9px;padding:10px 12px}
  input:focus{outline:2px solid var(--accent);outline-offset:-1px;border-color:transparent}
  button{width:100%;margin-top:20px;font:inherit;font-weight:600;color:#0b1220;
         background:var(--accent);border:none;border-radius:9px;padding:10px 12px;cursor:pointer}
  button:hover{filter:brightness(1.07)}
  button:disabled{opacity:.6;cursor:default;filter:none}
  .err{margin-top:14px;color:var(--danger);font-size:13px;min-height:20px;text-align:center}
  .foot{margin-top:18px;color:var(--dim);font-size:12px;text-align:center}
</style>
</head>
<body>
<form class="card" id="form" autocomplete="on">
  <div class="brand"><span class="dot"></span><h1>new-api 请求审计</h1></div>
  <div class="sub">请登录后查看审计记录</div>
  <label for="username">用户名</label>
  <input id="username" name="username" type="text" autocomplete="username" autofocus required>
  <label for="password">密码</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button id="submit" type="submit">登 录</button>
  <div class="err" id="err"></div>
  <div class="foot">审计数据含敏感内容，仅限授权人员访问</div>
</form>
<script>
const $ = s => document.querySelector(s);
const form = $('#form'), err = $('#err'), btn = $('#submit');
// 保留登录前的目标地址（仅站内相对路径），登录成功后跳回去
const next = (() => {
  const n = new URLSearchParams(location.search).get('next') || '';
  return /^\/(?!\/)/.test(n) && !n.startsWith('/login') ? n : '/';
})();
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  err.textContent = '';
  btn.disabled = true;
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username: $('#username').value.trim(), password: $('#password').value}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      err.textContent = data.error === 'too_many_attempts'
        ? '失败次数过多，请稍后再试'
        : (data.error === 'invalid_credentials' ? '用户名或密码不正确' : '登录失败，请重试');
      btn.disabled = false;
      $('#password').select();
      return;
    }
    location.href = next;
  } catch (ex) {
    err.textContent = '无法连接服务器，请稍后再试';
    btn.disabled = false;
  }
});
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "newapi-audit/1.0"

    def log_message(self, fmt, *args):          # 安静一点，只记错误
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        payload = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), extra=extra)

    # ---- 推送鉴权：只用于 /ingest，看的是 AUDIT_TOKEN ----
    def _ingest_authorized(self):
        if not TOKEN:
            return True
        given = self.headers.get("X-Audit-Token", "")
        if not given:
            given = (parse_qs(urlparse(self.path).query).get("token") or [""])[0]
        # compare_digest 对含非 ASCII 的 str 会抛 TypeError，统一按 UTF-8 字节比较
        return hmac.compare_digest(given.encode("utf-8"), TOKEN.encode("utf-8"))

    # ---- 查看器鉴权：看的是登录会话 Cookie ----
    def _session_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return ""
        try:
            jar = SimpleCookie()
            jar.load(raw)
            morsel = jar.get(SESSION_COOKIE)
            return morsel.value if morsel else ""
        except Exception:
            return ""

    def _viewer_user(self):
        """返回已登录用户名；未登录返回 None。"""
        return lookup_session(self._session_token())

    def _client_ip(self):
        # 服务在 0.0.0.0 上监听，可能前面有反代。这里只用直连地址做限速键，
        # 不信任 X-Forwarded-For（会被伪造绕过限速）。
        return self.client_address[0] if self.client_address else "?"

    def _wants_html(self):
        """浏览器导航（Accept 含 text/html）才返回页面；API 请求仍回 JSON。"""
        accept = self.headers.get("Accept", "")
        return "text/html" in accept

    def _redirect(self, location, extra=None):
        headers = {"Location": location}
        if extra:
            headers.update(extra)
        payload = b""
        self.send_response(302)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()

    def _set_session_cookie(self, token, max_age):
        cookie = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (
            SESSION_COOKIE, token, int(max_age))
        return {"Set-Cookie": cookie}

    def _clear_session_cookie(self):
        return {"Set-Cookie": "%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" % SESSION_COOKIE}

    def _read_json_body(self, limit=65536):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > limit:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def do_GET(self):
        path = urlparse(self.path).path

        # /health：给 docker/监控做连通性探测。未登录时只回最小存活信息，
        # 不泄露记录数、路径等细节；登录后返回完整快照。
        if path == "/health":
            if self._viewer_user() is not None:
                return self._json(200, health_snapshot())
            return self._json(200, {"ok": True})

        if path == "/login":
            if self._viewer_user() is not None:
                return self._redirect("/")
            return self._send(200, LOGIN_PAGE, "text/html; charset=utf-8")

        if path == "/logout":
            destroy_session(self._session_token())
            return self._redirect("/login", self._clear_session_cookie())

        if path in ("/", "/index.html"):
            if self._viewer_user() is None:
                if self._wants_html():
                    next_q = self.path if self.path not in ("/", "/index.html") else ""
                    target = "/login" + ("?next=" + quote(next_q) if next_q else "")
                    return self._redirect(target)
                return self._json(401, {"error": "login_required"})
            return self._send(200, PAGE, "text/html; charset=utf-8")

        if path.startswith("/api/"):
            if self._viewer_user() is None:
                return self._json(401, {"error": "login_required"})
            if path == "/api/me":
                return self._json(200, {"user": self._viewer_user(), "auth": True})
            # 其余情况由下面各路由处理
        else:
            return self._json(404, {"error": "not found"})

        if path == "/api/records":
            qs = parse_qs(urlparse(self.path).query)
            get = lambda k: (qs.get(k) or [""])[0]
            try:
                page = max(1, int(get("page") or 1))
            except ValueError:
                page = 1
            try:
                per_page = max(1, min(200, int(get("per_page") or 20)))
            except ValueError:
                per_page = 20
            result = list_sessions(
                query=get("q"), user=get("user"), model=get("model"),
                status=get("status"), page=page, per_page=per_page,
            )
            result["keep_days"] = KEEP_DAYS
            return self._json(200, result)

        if path == "/api/users":
            qs = parse_qs(urlparse(self.path).query)
            get = lambda k: (qs.get(k) or [""])[0]
            try:
                page = max(1, int(get("page") or 1))
            except ValueError:
                page = 1
            try:
                per_page = max(1, min(200, int(get("per_page") or 20)))
            except ValueError:
                per_page = 20
            result = list_users(
                query=get("q"), user=get("user"), model=get("model"),
                status=get("status"), page=page, per_page=per_page,
            )
            result["keep_days"] = KEEP_DAYS
            return self._json(200, result)

        if path == "/api/user":
            qs = parse_qs(urlparse(self.path).query)
            # key = "用户名|会话起始毫秒"，定位某用户的某段会话
            key = (qs.get("key") or [""])[0]
            if not key:
                # 兼容旧的 name 参数：退化为该用户最近的一段会话
                name = (qs.get("name") or [""])[0]
                latest = find_latest_session_key(name)
                if latest is None:
                    return self._json(404, {"error": "not found"})
                key = latest
            try:
                limit = max(1, min(2000, int((qs.get("limit") or ["400"])[0])))
            except ValueError:
                limit = 400
            # 列表页传 ids 时以它为准，避免搜索过滤后边界不一致导致 404
            raw_ids = (qs.get("ids") or [""])[0]
            ids = [x for x in raw_ids.split(",") if x] if raw_ids else None

            # 指令组分页：page 从 1 开始；不传 page 时默认第 1 页，
            # 每页 20 组（一把全渲染上百组会卡）。传 page=0 表示不分页。
            try:
                group_page = int((qs.get("page") or ["1"])[0])
            except ValueError:
                group_page = 1
            try:
                groups_per_page = int((qs.get("per_page") or [DETAIL_DEFAULT_PER_PAGE])[0])
            except ValueError:
                groups_per_page = DETAIL_DEFAULT_PER_PAGE
            groups_per_page = max(1, min(200, groups_per_page))

            detail = load_user_detail(key, limit=limit, record_ids=ids,
                                      group_page=group_page,
                                      groups_per_page=groups_per_page)
            if detail is None:
                return self._json(404, {"error": "not found"})
            return self._json(200, detail)

        if path == "/api/session":
            sid = (parse_qs(urlparse(self.path).query).get("id") or [""])[0]
            session = find_session(sid)
            if session is None:
                return self._json(404, {"error": "not found"})
            return self._json(200, session)

        if path == "/api/record":
            rec_id = (parse_qs(urlparse(self.path).query).get("id") or [""])[0]
            rec = read_record(rec_id)
            if rec is None:
                return self._json(404, {"error": "not found"})
            return self._json(200, rec)

        return self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path

        # ---- 登录 ----
        if path == "/api/login":
            ip = self._client_ip()
            if login_rate_limited(ip):
                return self._json(429, {"error": "too_many_attempts"})
            data = self._read_json_body()
            if data is None:
                note_login_failure(ip)
                return self._json(400, {"error": "bad request"})
            username = str(data.get("username") or "").strip()
            password = str(data.get("password") or "")
            # 用户名不存在也照常做一次哈希，避免用响应时间区分用户是否存在
            # 按字节做等时比较：直接传 str 遇到中文会抛 TypeError
            user_ok = hmac.compare_digest(username.encode("utf-8"), AUTH_USER.encode("utf-8"))
            pass_ok = verify_password(password, AUTH_PASSWORD_HASH) if AUTH_PASSWORD_HASH else False
            if not (user_ok and pass_ok):
                note_login_failure(ip)
                log("!查看器登录失败：user=%r from %s" % (username, ip))
                return self._json(401, {"error": "invalid_credentials"})
            clear_login_failures(ip)
            token = create_session(AUTH_USER)
            log("查看器登录成功：user=%s from %s" % (AUTH_USER, ip))
            return self._json(200, {"user": AUTH_USER},
                              extra=self._set_session_cookie(token, AUTH_SESSION_HOURS * 3600))

        # ---- 退出（POST 形式，带 CSRF 防护意义；GET /logout 也支持）----
        if path == "/api/logout":
            destroy_session(self._session_token())
            return self._json(200, {"ok": True}, extra=self._clear_session_cookie())

        # ---- 推送（只认 AUDIT_TOKEN，不走登录会话）----
        if path != "/ingest":
            return self._json(404, {"error": "not found"})
        if not self._ingest_authorized():
            bump_rejected()
            log("!推送被拒：令牌不匹配（检查插件配置里的访问令牌）")
            return self._json(401, {"error": "unauthorized"})

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._json(400, {"error": "bad content-length"})
        if length <= 0 or length > MAX_RECORD_BYTES:
            return self._json(413, {"error": "record too large"})

        raw = self.rfile.read(length)
        try:
            record = json.loads(raw)
        except ValueError:
            bump_rejected()
            log("!收到无法解析的 JSON（%d 字节），已丢弃" % length)
            return self._json(400, {"error": "invalid json"})
        if not isinstance(record, dict):
            bump_rejected()
            log("!收到的记录不是对象，已丢弃")
            return self._json(400, {"error": "record must be an object"})

        record.setdefault("receivedAt", int(time.time() * 1000))
        try:
            append_record(record)
        except OSError as exc:
            log("!写盘失败: %s" % exc)
            return self._json(500, {"error": "write failed: %s" % exc})
        bump_received(record)
        if not _quiet:
            log(describe(record))
        return self._json(200, {"ok": True})


def detect_bind_addresses(explicit):
    """决定要监听哪些地址。

    auto 模式的目标：既保证本机回环可用，又让 docker 容器能推过来。
    docker 默认桥接网络里的容器，看到的宿主机地址是网桥网关（通常 172.17.0.1），
    而不是 127.0.0.1。这里先读 `ip route` 的默认路由网关，
    再回退到 docker0 接口上的地址，确认后才加进监听列表。
    """
    if explicit not in ("auto", ""):
        if explicit in ("all", "0.0.0.0", "::"):
            return ["0.0.0.0"]
        # 支持 "127.0.0.1,172.20.0.1" 这种显式多地址，
        # 用于 systemd 里写死、完全不依赖运行时探测的场景。
        wanted = [item.strip() for item in explicit.split(",") if item.strip()]
        return wanted or ["127.0.0.1"]

    addresses = ["127.0.0.1"]

    # 只监听 docker 自己的网桥地址，绝不监听服务器的默认路由网关：
    # 那是整台机器的内网入口，把审计端口挂上去等于暴露给所有内网主机。
    for candidate in docker_bridge_addresses():
        if candidate not in addresses:
            addresses.append(candidate)

    return addresses


def find_ip_command():
    """找一个可用的 ip 命令。

    系统服务以普通用户运行时 PATH 往往不含 /sbin，
    所以这里按绝对路径逐个试，而不是依赖 PATH。
    """
    candidate = shutil.which("ip")
    if candidate:
        return candidate
    for path in ("/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip"):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def docker_bridge_addresses():
    """列出本机 docker 网桥的 IP。

    两个来源，按可靠性排序：
      1) 问 docker 自己：`docker network inspect` 的 IPAM Gateway，
         这是最准的，不依赖接口命名，也不受 compose 项目名影响。
      2) 从 `ip addr` 里找 docker0 / br-* 接口，
         用于 docker 命令不可用的情形（比如非 root 用户）。
    两种都只收 docker 自己的网桥，物理网卡和默认网关一律不要。
    """
    found = []

    # ---- 来源 1：问 docker ----
    if shutil.which("docker"):
        try:
            names = subprocess.run(["docker", "network", "ls", "--format", "{{.Name}}"],
                                   capture_output=True, text=True, timeout=5)
            for net in names.stdout.split():
                detail = subprocess.run(
                    ["docker", "network", "inspect", net,
                     "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"],
                    capture_output=True, text=True, timeout=5)
                for token in detail.stdout.split():
                    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", token) and token not in found:
                        found.append(token)
        except (OSError, subprocess.SubprocessError):
            pass

    if found:
        return found

    # ---- 来源 2：从 ip addr 找网桥接口 ----
    ip_bin = find_ip_command()
    if not ip_bin:
        return found
    try:
        out = subprocess.run([ip_bin, "-4", "-o", "addr", "show"],
                             capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return found

    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[1].rstrip(":")
        if not (name == "docker0" or name.startswith("br-") or name == "docker_gwbridge"):
            continue
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if match and match.group(1) not in found:
            found.append(match.group(1))
    return found


def make_server(addresses, port):
    """在多个地址上监听同一个端口。返回 (servers, errors)。"""
    servers, errors = [], []
    for address in addresses:
        try:
            srv = ThreadingHTTPServer((address, port), Handler)
            srv.daemon_threads = True
            servers.append((address, srv))
        except OSError as exc:
            errors.append((address, exc))
    return servers, errors


def main():
    global KEEP_DAYS, _log_fh, _quiet
    parser = argparse.ArgumentParser(description="new-api 请求审计本地查看器")
    parser.add_argument("--bind", default="auto",
                        help="auto（默认，自动探测 docker 网关并同时监听回环）、"
                             "127.0.0.1（仅本机）、0.0.0.0（全部网卡）、或具体 IP")
    parser.add_argument("--port", type=int, default=8899)
    parser.add_argument("--keep-days", type=int, default=3)
    parser.add_argument("--log-file", default="", help="额外把运维日志写到这个文件")
    parser.add_argument("--quiet", action="store_true", help="不打印每条记录，只报错")
    parser.add_argument("--hash-password", metavar="PASSWORD", default=None,
                        help="生成可写入 AUDIT_PASSWORD_HASH 的密码哈希后退出（不启动服务）")
    args = parser.parse_args()

    if args.hash_password is not None:
        print(hash_password(args.hash_password))
        return 0

    KEEP_DAYS = max(1, args.keep_days)
    _quiet = args.quiet
    if args.log_file:
        _log_fh = open(args.log_file, "a", encoding="utf-8", buffering=1)

    # 查看器必须登录才能访问。没配密码时拒绝启动，而不是悄悄裸奔
    # （尤其现在要监听 0.0.0.0，未认证的审计数据等于公开）。
    load_auth_config()
    if not AUTH_PASSWORD_HASH:
        sys.stderr.write(
            "启动失败：未设置查看器登录密码。\n"
            "  生成哈希：python3 viewer.py --hash-password '你的密码'\n"
            "  写入 /etc/newapi-audit.env：\n"
            "    AUDIT_USER=admin\n"
            "    AUDIT_PASSWORD_HASH=<上面生成的值>\n"
            "  并在 systemd 里加 EnvironmentFile=/etc/newapi-audit.env\n")
        return 1

    os.makedirs(DATA_DIR, exist_ok=True)
    removed = prune_old_files()

    addresses = detect_bind_addresses(args.bind)
    servers, errors = make_server(addresses, args.port)

    if not servers:
        exc = errors[0][1] if errors else OSError("无法监听")
        errno = getattr(exc, "errno", None)
        if errno in (48, 98):
            hint = ("\n端口 %d 已被占用。可能已经有一个实例在跑：\n"
                    "  ss -lntp | grep :%d\n"
                    "  systemctl stop newapi-audit   或  pkill -f viewer.py\n"
                    "或者换个端口：python3 viewer.py --port 8900") % (args.port, args.port)
        elif errno in (13, 1):
            hint = "\n绑定 %s 需要更高权限（1024 以下端口要 root）。换个大端口试试。" % addresses
        elif errno == 99:
            hint = ("\n地址不可用：%s\n本机可能没有这个地址。用 --bind 0.0.0.0 或具体 IP。"
                    % ", ".join(a for a, _ in errors))
        else:
            hint = ""
        sys.stderr.write("启动失败: %s%s\n" % (exc, hint))
        return 1

    # 部分地址失败（比如探测到的 docker 网关不存在）不致命，但要明确告知
    for address, exc in errors:
        log("!无法监听 %s：%s（其余地址照常服务）" % (address, exc))

    stop_event = threading.Event()
    threading.Thread(target=cleanup_loop, args=(stop_event,), daemon=True).start()

    log("new-api 请求审计查看器已启动")
    log("  数据目录 : %s" % DATA_DIR)
    for address, _ in servers:
        label = "本机" if address == "127.0.0.1" else "docker/局域网"
        log("  推送地址 : http://%s:%d/ingest   (%s)" % (address, args.port, label))
    log("  查看页面 : http://127.0.0.1:%d/" % args.port)
    log("  保留天数 : %d" % KEEP_DAYS)
    if TOKEN:
        log("  推送令牌 : 已启用（AUDIT_TOKEN）")
    log("  查看器登录 : 已启用（AUDIT_USER=%s，会话 %g 小时）" % (AUTH_USER, AUTH_SESSION_HOURS))
    if removed:
        log("  已清理   : %s" % ", ".join(removed))
    log("收到记录会在这里逐条打印；Ctrl+C 停止。")

    def shutdown(signum, frame):
        log("收到退出信号，正在停止…")
        stop_event.set()
        for _, srv in servers:
            threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    threads = []
    for address, srv in servers:
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        threads.append(th)

    try:
        while any(th.is_alive() for th in threads):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        # 顺序很重要：先让后台清理线程退出，再关日志文件，
        # 否则清理线程可能在文件关闭后仍调用 log()。
        stop_event.set()
        for _, srv in servers:
            try:
                srv.server_close()
            except OSError:
                pass
        time.sleep(0.2)                     # 给清理线程一个退出的窗口
        flush_index()                       # 退出前把索引刷盘，下次启动免重建
        log("已停止。")                      # 在关文件之前写最后一行
        if _log_fh is not None:
            try:
                _log_fh.close()
            except (OSError, ValueError):
                pass
    # 直接退出，绕过解释器收尾：退出阶段 stdio 可能已被 systemd 关闭，
    # 任何后台线程残留的写操作都会把退出码变成 1，让 systemctl restart
    # 被记为失败。os._exit 不做缓冲刷新、不跑 atexit，正是这里想要的。
    sys.stdout = None
    sys.stderr = None
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
