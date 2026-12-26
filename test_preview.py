#!/usr/bin/env python3
"""preview 提取的回归测试。

这些用例来自 真实 agent 流量，每一条都对应一次
「摘要显示成 ENVIRONMENT / 系统上下文」的线上问题。
"""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import viewer

failures = []


def check(name, actual, expected_contains):
    ok = expected_contains in actual
    print(("  ok   " if ok else "  FAIL ") + name)
    if not ok:
        print("        期望包含: %r" % expected_contains)
        print("        实际得到: %r" % actual)
        failures.append(name)


def rec(messages):
    return {"request": {"body": {"messages": messages}}}


print("用例 1：普通对话，第一条就是用户原话")
check("取第一条 user", viewer.preview_text(rec([
    {"role": "system", "content": "你是助理"},
    {"role": "user", "content": "帮我解释一下审计日志"},
    {"role": "assistant", "content": "好的"},
]), 100), "帮我解释一下审计日志")

print("用例 2：JSON 包装的 user-instruction（content 是数组）")
payload = json.dumps({
    "kind": "user-message", "role": "user-instruction",
    "source": {"kind": "user"},
    "content": [{"type": "text", "text": "你把要改的这两个文件再发我一遍"}],
}, ensure_ascii=False)
check("从 JSON 里抽出人话", viewer.preview_text(rec([
    {"role": "user", "content": payload},
]), 100), "你把要改的这两个文件再发我一遍")

print("用例 3：system-reminder 里的 <user_query>")
reminder = ('<system-reminder data-role="message-queue">\n'
            'The user sent a new message while you were working:\n'
            '<current_time>Thursday</current_time>\n'
            '<user_query>分一二三期来统计</user_query>\n'
            'Address this before completing your current task.\n'
            '</system-reminder>')
check("挖出 user_query", viewer.preview_text(rec([
    {"role": "user", "content": reminder},
]), 100), "分一二三期来统计")

print("用例 4：<user_input> 标签")
input_msg = ('<system-reminder>Shell: powershell5</system-reminder>\n'
             '<user_input>\n把要改的代码都在这给我写出来显示出来，方便我看\n</user_input>\n'
             '<system-reminder>Context usage is high</system-reminder>')
check("挖出 user_input", viewer.preview_text(rec([
    {"role": "user", "content": input_msg},
]), 100), "把要改的代码都在这给我写出来显示出来")

print("用例 5：全是系统上下文时应诚实标注")
pure = ('<system-reminder data-role="user-context">\n<user_info>\n'
        'OS Version: win32\nShell: bash\n</user_info>\n</system-reminder>')
out = viewer.preview_text({"request": {"body": {"messages": [
    {"role": "user", "content": pure},
]}}, "response": {"stream": True}}, 100)
check("全注入时给出说明", out, "系统上下文")

print("用例 6：prefer 短的那条（用户原话通常短，系统上下文长）")
long_ctx = "<system-reminder>" + ("很长的上下文" * 200) + "</system-reminder>"
check("跳过长上下文", viewer.preview_text(rec([
    {"role": "user", "content": long_ctx},
    {"role": "user", "content": "读根目录readme并接手项目商旅迁移"},
]), 100), "读根目录readme并接手项目商旅迁移")

print("用例 7：工具输出不应被当成人话")
tool_out = "Stdout: total 12\ndrwxr-xr-x 1 86138 197609 0 Nov 6 09:58 ."
check("排除工具输出", viewer.preview_text({"request": {"body": {"messages": [
    {"role": "user", "content": tool_out},
    {"role": "user", "content": "按这个方案动手开发吧"},
]}}, "response": {"stream": True}}, 100), "按这个方案动手开发吧")

print("用例 8：没有 messages 时不崩")
check("空记录返回空串", viewer.preview_text({}, 100), "")
check("request 为 None 不崩", viewer.preview_text({"request": None}, 100), "")

print("用例 9：单字母/超短消息不作摘要（线上出现过 preview 只显示 \"A\"）")
check("跳过 A 挑有内容的", viewer.preview_text(rec([
    {"role": "user", "content": "A"},
    {"role": "user", "content": "现在暂时看起来没问题了，把迁移经验写到新官网迁移"},
]), 100), "迁移经验")

print("用例 10：tool-call JSON 不能被当成人话（unwrap 返回空串的坑）")
toolcall = json.dumps({
    "kind": "tool-call", "role": "fact", "mode": "native",
    "name": "read", "arguments": "{}",
}, ensure_ascii=False)
check("tool-call 被排除", viewer.preview_text({"request": {"body": {"messages": [
    {"role": "user", "content": toolcall},
    {"role": "user", "content": "这三个页面不要跟cf有关"},
]}}, "response": {"stream": True}}, 100), "这三个页面不要跟cf有关")

print("用例 11：全是超短消息时退回第一条，至少不为空")
out = viewer.preview_text(rec([{"role": "user", "content": "A"}]), 100)
check("退回原始内容", out, "A")

print()
if failures:
    print("%d 项失败: %s" % (len(failures), ", ".join(failures)))
    sys.exit(1)
print("全部通过。")
