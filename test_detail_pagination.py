#!/usr/bin/env python3
"""详情页「指令组分页」回归测试。

验证 load_user_detail 的分页行为：
  * 默认每页 20 组，按时间从新到旧
  * seq 编号跨页连续、稳定（最新为最大）
  * 页边界、越界页、page=0（不分页）
  * 总请求数（loadedRequests/totalRequests）不受分页影响
"""
import datetime
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import viewer

failures = []


def check(name, cond, detail=""):
    if cond:
        print("  ok   " + name)
    else:
        failures.append(name)
        print("  FAIL " + name + ((" — " + str(detail)) if detail else ""))


tmp = tempfile.mkdtemp(prefix="audit-pg-")
viewer.DATA_DIR = tmp
viewer.INDEX_CACHE_PATH = os.path.join(tmp, ".index-cache.json")
viewer._index_cache = {"signature": None, "records": None, "dayCounts": None}
viewer._session_cache = {"signature": None, "sessions": None}

N = 45  # 45 条不同指令 -> 3 页（20/20/5）
today = datetime.date.today().isoformat()
base = 1798400000000
recs = []
for i in range(N):
    recs.append({
        "requestId": "r%d" % i,
        "model": "qwen",
        "user": {"id": 1, "username": "alice"},
        "token": {"id": 1, "name": "t1"},
        "path": "/v1/chat/completions",
        "startedAt": base + i * 60000,        # 每分钟一条，属于同一段会话（前缀指纹相同）
        "durationMs": 100,
        "instructions": ["这是第 %d 条指令，请帮我分析一下这个岗位的匹配度" % i],
        "reply": "第 %d 条回复" % i,
        "toolOnly": False,
        "usage": {"promptTokens": 10, "completionTokens": 5},
        "cost": {"quota": 1, "usd": 0.001},
    })
path = os.path.join(tmp, today + ".jsonl")
with open(path, "w", encoding="utf-8") as fh:
    for r in recs:
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")

idx = viewer.load_index()
ids = [r["_id"] for r in idx]
# 取第一条指令的会话 key
key = "alice|%d" % base

print("用例 1：默认分页（每页 20，从新到旧）")
d = viewer.load_user_detail(key, record_ids=ids)
check("totalGroups = 45", d["totalGroups"] == 45, d["totalGroups"])
check("instructionCount = 45", d["instructionCount"] == 45, d["instructionCount"])
check("groupPages = 3", d["groupPages"] == 3, d["groupPages"])
check("groupPage = 1", d["groupPage"] == 1, d["groupPage"])
check("groupsPerPage = 20", d["groupsPerPage"] == 20, d["groupsPerPage"])
check("本页 20 组", len(d["groups"]) == 20, len(d["groups"]))
check("本页第一条是最新的指令", d["groups"][0]["instruction"].startswith("这是第 44 条指令"), d["groups"][0]["instruction"][:20])
check("本页最后一条是第 25 条", d["groups"][-1]["instruction"].startswith("这是第 25 条指令"), d["groups"][-1]["instruction"][:20])
check("seq 连续 45..26", [g["seq"] for g in d["groups"]] == list(range(45, 25, -1)), [g["seq"] for g in d["groups"]][:3])

print("用例 2：第 2 页与第 3 页")
d2 = viewer.load_user_detail(key, record_ids=ids, group_page=2)
check("第 2 页 20 组", len(d2["groups"]) == 20, len(d2["groups"]))
check("seq 连续 25..6", [g["seq"] for g in d2["groups"]] == list(range(25, 5, -1)))
check("第 2 页第一条是第 24 条", d2["groups"][0]["instruction"].startswith("这是第 24 条指令"), d2["groups"][0]["instruction"][:20])
d3 = viewer.load_user_detail(key, record_ids=ids, group_page=3)
check("第 3 页 5 组", len(d3["groups"]) == 5, len(d3["groups"]))
check("seq 连续 5..1", [g["seq"] for g in d3["groups"]] == [5, 4, 3, 2, 1])
check("第 3 页最后一条是最旧的", d3["groups"][-1]["instruction"].startswith("这是第 0 条指令"), d3["groups"][-1]["instruction"][:20])

print("用例 3：越界页与非法页被夹住")
d99 = viewer.load_user_detail(key, record_ids=ids, group_page=99)
check("page=99 夹到最后一页", d99["groupPage"] == 3 and len(d99["groups"]) == 5, f"{d99['groupPage']}/{len(d99['groups'])}")

print("用例 4：page=0 不分页（兼容旧调用）")
d0 = viewer.load_user_detail(key, record_ids=ids, group_page=0)
check("返回全部 45 组", len(d0["groups"]) == 45, len(d0["groups"]))
check("groupPages = 1", d0["groupPages"] == 1, d0["groupPages"])
check("seq 仍为 45..1", [g["seq"] for g in d0["groups"]] == list(range(45, 0, -1)))

print("用例 5：总数不受分页影响")
check("每页的 loadedRequests 都是 45", [x["loadedRequests"] for x in (d, d2, d3, d0)] == [45, 45, 45, 45])
check("requestCount 都是 45", [x["requestCount"] for x in (d, d2, d3, d0)] == [45, 45, 45, 45])
check("truncated=False", all(not x["truncated"] for x in (d, d2, d3, d0)))

print("用例 6：跨页不重不漏")
all_seq = []
for page in (1, 2, 3):
    dx = viewer.load_user_detail(key, record_ids=ids, group_page=page)
    all_seq += [g["seq"] for g in dx["groups"]]
check("三页合起来正好 45 个不同 seq", sorted(all_seq) == list(range(1, 46)), len(all_seq))

print("用例 7：自定义每页条数")
d5 = viewer.load_user_detail(key, record_ids=ids, group_page=2, groups_per_page=5)
check("per_page=5 时第 2 页（第 6~10 条）", len(d5["groups"]) == 5 and d5["groups"][0]["seq"] == 40, f"{len(d5['groups'])} {d5['groups'][0]['seq']}")
check("per_page=5 时共 9 页", d5["groupPages"] == 9, d5["groupPages"])

print("用例 8：请求归属不受分页影响")
total_in_page = sum(g["requestCount"] for g in d0["groups"])
check("全量时请求数合计 45", total_in_page == 45, total_in_page)

shutil.rmtree(tmp, ignore_errors=True)
print("\n全部通过。" if not failures else "\n%d 项失败: %s" % (len(failures), failures))
sys.exit(0 if not failures else 1)
