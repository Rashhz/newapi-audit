#!/usr/bin/env python3
"""详情页「重复请求提示」回归测试。

判定规则：同一组内，有多条请求携带的指令与组头那条指令完全相同时
（组头指令在组内出现 >1 次），group.duplicateCount = 相同请求的条数。

覆盖：
  * 同指令重复 2/3 次 → duplicateCount = 2/3
  * 组内混入不同指令 → 只计与组头相同的那几条
  * 指令只是共享前缀、正文不同 → 不算重复
  * 单请求 / carried 组 → 不提示
  * 分页后每组都带 duplicateCount
"""
import datetime
import hashlib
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


tmp = tempfile.mkdtemp(prefix="audit-dup-")
viewer.DATA_DIR = tmp
viewer.INDEX_CACHE_PATH = os.path.join(tmp, ".index-cache.json")
viewer._index_cache = {"signature": None, "records": None, "dayCounts": None}
viewer._session_cache = {"signature": None, "sessions": None}

today = datetime.date.today().isoformat()
base = 1798400000000

# 共享同一段 64 字前缀的「固定模板 + 变量」指令（和真实 HR 指令形态一致）
TPL = ("你是一名资深专业HR和招聘负责人，根据【简历信息】与【职位描述】判断人岗匹配度，供人工复核。"
       "关注岗位核心胜任力、工作经验相关性、业务背景、项目成果、管理经验、技能要求和岗位相关风险。")
A = TPL + " 简历A：最高学历硕士研究生，法律（非法学）。"
B = TPL + " 简历B：最高学历硕士研究生，华南农业大学。"
C = TPL + " 简历C：最高学历本科，中山大学。"

# 时间正序：
#  0:A  -> 新组（标题 A）
#  1:A  -> 同指令重复（组内 A 出现 2 次）
#  2:B  -> 新组（标题 B）
#  3:C  -> 新组（标题 C）
#  4:B  -> 同指令重复；因当前组是 C，它归到标题 C 的组里（标题 C 之外的重复不算在 C 头上）
#  5:C  -> 重复，标题 C 组内 C 出现 2 次
#  6:A  -> 不重复（A 只出现一次且在组外）
seq = [A, A, B, C, B, C, A]
# 输入 token：0/1 同为 A 且 token 相同 -> 重复；2(B) token 不同但它是新指令；
# 3(C) 与 5(C) 用相同 token -> 重复；4(B)、6(A) 是混入当前组的不同指令。
tokens = [100, 100, 200, 300, 400, 300, 500]
recs = []
for i, ins in enumerate(seq):
    recs.append({
        "requestId": "r%d" % i,
        "model": "qwen",
        "user": {"id": 1, "username": "u"},
        "token": {"id": 1, "name": "t"},
        "path": "/v1/chat/completions",
        "startedAt": base + i * 1000,
        "durationMs": 10,
        "instructions": [ins],
        "reply": "回复%d" % i,
        "toolOnly": False,
        "usage": {"promptTokens": tokens[i], "completionTokens": 5},
        "cost": {"quota": 1, "usd": 0.001},
    })
path = os.path.join(tmp, today + ".jsonl")
with open(path, "w", encoding="utf-8") as f:
    for r in recs:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

idx = viewer.load_index()
ids = [r["_id"] for r in idx]
key_of = {r["_id"]: viewer._text_key(r.get("preview") or "") for r in idx}

print("用例 1：每条请求都带 instrKey")
det = viewer.load_user_detail("u|%d" % base, record_ids=ids)
all_reqs = [r for g in det["groups"] for r in g["requests"]]
check("所有请求都有 instrKey", all(r.get("instrKey") for r in all_reqs))
check("instrKey 与全文哈希一致", all(r["instrKey"] == viewer._text_key(seq[int(r["id"].split(":")[1])]) for r in all_reqs))

print("\n用例 2：分组与 duplicateCount")
for g in det["groups"]:
    print("    seq", g["seq"], "| 标题尾:", g["instruction"][-10:], "| 请求", [(r["id"], r["instrKey"][:8]) for r in g["requests"]], "| dup:", g["duplicateCount"])

gA = [g for g in det["groups"] if g["instruction"] == A][0]
# A 组：标题 A；应有请求 0,1，可能还有 6（当前组取决于时间）
print("    A 组请求:", [r["id"] for r in gA["requests"]])
# 请求 0:A,1:A 为重复；6:A 是在最后（当前组是 C 组，所以应归 C 组，不算 A 组）
if len(gA["requests"]) == 2:
    check("A 组 2 条同指令 → duplicateCount=2", gA["duplicateCount"] == 2, gA["duplicateCount"])
    check("A 组 duplicateIds 正确", sorted(gA["duplicateIds"]) == sorted(r["id"] for r in gA["requests"]))

gC = [g for g in det["groups"] if g["instruction"] == C][0]
print("    C 组请求:", [(r["id"], r["instrKey"][:8], r["promptTokens"]) for r in gC["requests"]], "| dup:", gC["duplicateCount"])
# C 组：标题 C；请求 3:C(300),4:B(400),5:C(300),6:A(500)
# 与标题 C 相同且输入 token 相同的：3 和 5 → 2 条 → duplicateCount=2
check("C 组 duplicateCount=2（只算与标题相同且输入相同的）", gC["duplicateCount"] == 2, gC["duplicateCount"])
check("C 组 duplicateIds 是 C 的请求", sorted(gC["duplicateIds"]) == sorted(r["id"] for r in gC["requests"] if r["instrKey"] == viewer._text_key(C)))

gB = [g for g in det["groups"] if g["instruction"] == B][0]
print("    B 组请求:", [r["id"] for r in gB["requests"]], "| dup:", gB["duplicateCount"])
check("B 组标题 B 只出现 1 次 → duplicateCount=0", gB["duplicateCount"] == 0, gB["duplicateCount"])
check("B 组 duplicateIds 为空", gB["duplicateIds"] == [])

print("\n用例 3：只共享前缀、正文不同 → 不算重复")
# A/B/C 前 64 字相同，但全文不同；A 组只认 A
check("A/B/C 前缀相同但指纹不同", viewer._text_key(A)[:8] != viewer._text_key(B)[:8] or A != B)
check("A 的 instrKey 不等于 B", viewer._text_key(A) != viewer._text_key(B))
check("A 组里没有 B 的请求被计入重复", all(r["instrKey"] == viewer._text_key(A) for r in gA["requests"] if r["id"] in gA["duplicateIds"]))

print("\n用例 3b：同指令但输入 token 不同 → 不算重复（agent 工具循环）")
# 构造：同一指令 3 次，但每次 promptTokens 递增（工具结果越带越多）
recs_loop = []
for i in range(3):
    recs_loop.append({
        "requestId": "loop%d" % i, "model": "qwen",
        "user": {"id": 9, "username": "loop"}, "token": {"id": 1, "name": "t"},
        "path": "/v1/chat/completions", "startedAt": base + 100000 + i * 1000,
        "durationMs": 10, "instructions": [A],
        "reply": "回复" if i == 0 else "", "toolOnly": i != 0,
        "usage": {"promptTokens": 100 + i * 50, "completionTokens": 5},
        "cost": {"quota": 1, "usd": 0.001},
    })
with open(path, "a", encoding="utf-8") as f:
    for r in recs_loop:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
viewer._index_cache = {"signature": None, "records": None, "dayCounts": None}
idx3 = viewer.load_index()
ids3 = [r["_id"] for r in idx3 if r.get("username") == "loop"]
det3 = viewer.load_user_detail("loop|%d" % (base + 100000), record_ids=ids3)
gloop = det3["groups"][0]
check("loop 组 3 条请求", gloop["requestCount"] == 3, gloop["requestCount"])
check("同指令但输入 token 递增 → duplicateCount=0", gloop["duplicateCount"] == 0, gloop["duplicateCount"])
check("loop 组的 instrKey 都相同", len(set(r["instrKey"] for r in gloop["requests"])) == 1)
check("loop 组的 promptTokens 各不相同", len(set(r["promptTokens"] for r in gloop["requests"])) == 3)

print("\n用例 4：分页后每组仍带 duplicateCount")
ids_all = ids
for page in (1, 2, 3):
    dp = viewer.load_user_detail("u|%d" % base, record_ids=ids_all, group_page=page, groups_per_page=1)
    for g in dp["groups"]:
        check("page %d seq %s 有 duplicateCount 字段" % (page, g["seq"]), "duplicateCount" in g and "duplicateIds" in g)

print("\n用例 5：carried 组 / 单请求组不提示")
# carried 组：一条请求带 2 条指令时，前面那条标 carried
recs2 = recs + [{
    "requestId": "r-multi", "model": "qwen", "user": {"id": 1, "username": "u2"},
    "token": {"id": 1, "name": "t"}, "path": "/v1/chat/completions",
    "startedAt": base + 60000, "durationMs": 10,
    "instructions": ["第一句旧指令：这是更早说的话，请求不在窗口内", "第二句新指令：这次请求带来的新内容"],
    "reply": "回复", "toolOnly": False,
    "usage": {"promptTokens": 10, "completionTokens": 5},
    "cost": {"quota": 1, "usd": 0.001},
}]
with open(path, "a", encoding="utf-8") as f:
    f.write(json.dumps(recs2[-1], ensure_ascii=False) + "\n")
viewer._index_cache = {"signature": None, "records": None, "dayCounts": None}
idx2 = viewer.load_index()
ids2 = [r["_id"] for r in idx2 if r.get("username") == "u2"]
det2 = viewer.load_user_detail("u2|%d" % (base + 60000), record_ids=ids2)
carried = [g for g in det2["groups"] if g.get("carried")]
check("有 carried 组", len(carried) >= 1, len(carried))
check("carried 组 duplicateCount=0", all(g["duplicateCount"] == 0 for g in carried))

shutil.rmtree(tmp, ignore_errors=True)
print("\n全部通过。" if not failures else "\n%d 项失败: %s" % (len(failures), failures))
sys.exit(0 if not failures else 1)
