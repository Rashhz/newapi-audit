#!/usr/bin/env python3
"""查看器登录认证的回归测试。

起一个临时 HTTP 服务（随机端口），用标准库 urllib 走完整的
「未登录 → 登录 → 带 Cookie 访问 → 退出」流程。
"""
import http.cookiejar
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import viewer

failures = []


def check(name, cond, detail=""):
    if cond:
        print("  ok   " + name)
    else:
        failures.append(name)
        print("  FAIL " + name + ((" — " + str(detail)) if detail else ""))


# 用临时数据目录，别把测试记录写进真实 data/
_tmp_data = tempfile.mkdtemp(prefix="audit-test-")
viewer.DATA_DIR = _tmp_data
viewer.INDEX_CACHE_PATH = os.path.join(_tmp_data, ".index-cache.json")
viewer._index_cache = {"signature": None, "records": None, "dayCounts": None}
viewer._session_cache = {"signature": None, "sessions": None}
viewer.KEEP_DAYS = 7

# 配置测试用的登录凭据
viewer.AUTH_USER = "admin"
viewer.AUTH_PASSWORD_HASH = viewer.hash_password("TestPass123")
viewer.AUTH_SESSION_HOURS = 12
viewer.TOKEN = "pushtoken"
viewer.clear_login_failures("127.0.0.1")

server = ThreadingHTTPServer(("127.0.0.1", 0), viewer.Handler)
server.daemon_threads = True
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % port


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get(path, opener=None, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    op = opener or urllib.request.build_opener(NoRedirect)
    try:
        with op.open(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8", "replace")


def post_json(path, obj, opener=None, headers=None):
    body = json.dumps(obj).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers or {})
    req = urllib.request.Request(BASE + path, data=body, headers=hdrs, method="POST")
    op = opener or urllib.request.build_opener(NoRedirect)
    try:
        with op.open(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8", "replace")


print("用例 1：未登录时访问被拦截")
code, hdrs, body = get("/", headers={"Accept": "text/html"})
check("首页（浏览器）302 跳登录页", code == 302 and "/login" in hdrs.get("Location", ""), f"{code} {hdrs.get('Location')}")
code, _, body = get("/", headers={"Accept": "application/json"})
check("首页（非浏览器）401", code == 401, code)
for path in ("/api/users", "/api/user?key=x", "/api/record?id=x", "/api/me"):
    code, _, body = get(path)
    check(f"{path} 未登录 401", code == 401 and "login_required" in body, f"{code} {body[:50]}")
code, _, body = get("/login")
check("登录页可访问", code == 200 and "请输入密码" not in body and "password" in body, code)
code, _, body = get("/health")
check("未登录 /health 只回存活", code == 200 and json.loads(body) == {"ok": True}, body)
code, _, body = get("/?token=pushtoken")
check("URL 里的推送令牌不能当登录态", code == 401, code)

print("用例 2：错误凭据")
code, _, body = post_json("/api/login", {"username": "admin", "password": "wrong"})
check("错误密码 401", code == 401 and "invalid_credentials" in body, f"{code} {body}")
code, _, body = post_json("/api/login", {"username": "nobody", "password": "TestPass123"})
check("错误用户名 401", code == 401, f"{code} {body}")
# 非 ASCII 用户名：hmac.compare_digest 对 str 会抛 TypeError，必须按字节比较
code, _, body = post_json("/api/login", {"username": "管理员", "password": "TestPass123"})
check("中文用户名 401（不是 500）", code == 401 and "invalid_credentials" in body, f"{code} {body[:60]}")
code, _, body = post_json("/api/login", {"username": "admin", "password": "密码密码密码"})
check("中文密码 401（不是 500）", code == 401, f"{code} {body[:60]}")
viewer.clear_login_failures("127.0.0.1")

print("用例 3：正确登录 → Cookie 会话")
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar))
code, hdrs, body = post_json("/api/login", {"username": "admin", "password": "TestPass123"}, opener=opener)
check("登录 200", code == 200 and json.loads(body).get("user") == "admin", f"{code} {body}")
set_cookie = hdrs.get("Set-Cookie", "")
check("Set-Cookie 带 HttpOnly", "HttpOnly" in set_cookie, set_cookie)
check("Set-Cookie 带 SameSite=Lax", "SameSite=Lax" in set_cookie, set_cookie)
check("Set-Cookie 带 Max-Age", "Max-Age=" in set_cookie, set_cookie)
check("会话 Cookie 不暴露在响应体", "audit_session" not in body, body[:80])

code, _, body = get("/api/users?per_page=2", opener=opener)
check("带 Cookie 访问 /api/users 200", code == 200, f"{code} {body[:80]}")
code, _, body = get("/api/me", opener=opener)
check("/api/me 返回登录用户", code == 200 and json.loads(body).get("user") == "admin", body)
code, _, body = get("/", headers={"Accept": "text/html"}, opener=opener)
check("带 Cookie 首页 200 且含退出按钮", code == 200 and 'id="logout"' in body, code)
code, _, body = get("/health", opener=opener)
check("登录后 /health 返回完整快照", code == 200 and json.loads(body).get("ok") and "keep_days" in json.loads(body), body[:100])
code, hdrs, body = get("/login", opener=opener)
check("已登录访问 /login 跳回首页", code == 302 and hdrs.get("Location") == "/", f"{code} {hdrs.get('Location')}")

print("用例 4：伪造 / 退出")
code, _, _ = get("/api/users", headers={"Cookie": "audit_session=forgedtoken123"})
check("伪造 Cookie 401", code == 401, code)
code, _, _ = post_json("/api/logout", {}, opener=opener)
check("退出 200", code == 200, code)
code, _, _ = get("/api/users", opener=opener)
check("退出后同一 Cookie 401", code == 401, code)

print("用例 5：推送接口只认推送令牌")
code, _, body = post_json("/ingest", {"requestId": "t1", "model": "m", "user": {"username": "u"}})
check("无令牌推送 401", code == 401, f"{code} {body[:60]}")
code, _, body = post_json("/ingest", {"requestId": "t2", "model": "m", "user": {"username": "u"}}, headers={"X-Audit-Token": "bad"})
check("错误令牌推送 401", code == 401, f"{code} {body[:60]}")
code, _, body = post_json("/ingest", {"requestId": "t3", "model": "m", "user": {"username": "u"}}, headers={"X-Audit-Token": "pushtoken"})
check("正确令牌推送 200", code == 200 and json.loads(body).get("ok") is True, f"{code} {body[:80]}")
# 登录 Cookie 不应该能用于推送（推送只认 token）
jar2 = http.cookiejar.CookieJar()
op2 = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar2))
post_json("/api/login", {"username": "admin", "password": "TestPass123"}, opener=op2)
code, _, body = post_json("/ingest", {"requestId": "t4", "model": "m", "user": {"username": "u"}}, opener=op2)
check("登录 Cookie 不能用于 /ingest", code == 401, f"{code} {body[:60]}")

print("用例 6：登录失败限速")
viewer.clear_login_failures("127.0.0.1")
codes = []
for _ in range(viewer.LOGIN_MAX_FAILURES + 1):
    c, _, _ = post_json("/api/login", {"username": "admin", "password": "bad"})
    codes.append(c)
check("前 N 次失败 401", all(c == 401 for c in codes[:-1]), codes)
check("第 N+1 次 429", codes[-1] == 429, codes)
code, _, body = post_json("/api/login", {"username": "admin", "password": "TestPass123"})
check("限速期间正确密码也 429", code == 429, f"{code} {body[:60]}")
viewer.clear_login_failures("127.0.0.1")

server.shutdown()
server.server_close()
shutil.rmtree(_tmp_data, ignore_errors=True)
print("\n全部通过。" if not failures else "\n%d 项失败: %s" % (len(failures), failures))
sys.exit(0 if not failures else 1)
