#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""目标分解器：纯函数将 --goal 文本拆成 1-5 条可核验结果。

确定性、无 I/O、不调用模型；空输入返回 []。
"""

import re

MAX_OUTCOMES = 5
MIN_CLAUSE_CHARS = 2

# 列举分隔符
# 连接词分支置于字符类分支之后。
_SPLIT_RE = re.compile(
    r"[、；;\n]+|，(?=\S)|,(?=\S)|(?:并且|并|以及|同时|还要|还需)"
)

# 过程性子句过滤（先剥填充前缀，再匹配核心动作词）
# 匹配「对 <任意专名> 做/进行/实施/展开」
_FILLER_PREFIX_RE = re.compile(
    r"^(?:对|给|针对)\s*\S{1,20}?\s*(?:做|进行|实施|展开)\s*"
    r"|^(?:对|给|针对)?\s*(?:目标|靶机|靶场|系统|网站|应用|该站|本站)?\s*"
    r"(?:做|进行|实施|展开)?\s*"
)
_PROCESS_CORE_RE = re.compile(
    r"^(信息收集|侦察|端点扫描|目录扫描|端口扫描|资产测绘|指纹识别|"
    r"漏洞分析|漏洞验证|渗透测试|安全测试|web\s*安全测试|"
    r"测试|扫描|枚举|探测|验证)(工作|过程)?$",
    re.IGNORECASE,
)
# 纯约束/禁止语句属于操作边界，不计为目标。
_NEGATIVE_RE = re.compile(r"^(不要|不得|不允许|严禁|禁止|别|不可以|勿)")


def _is_process_only(clause):
    c = clause.strip().strip("。.!！，,")
    core = _FILLER_PREFIX_RE.sub("", c).strip()
    return bool(_PROCESS_CORE_RE.fullmatch(core or c))


def _is_constraint_only(clause):
    return bool(_NEGATIVE_RE.match(clause.strip()))


# 可选分类标签（仅用于展示）
_VULNCLASS_HINTS = (
    ("sql注入", "sqli"), ("sql injection", "sqli"), ("注入", "sqli"),
    ("xss", "xss"), ("跨站脚本", "xss"),
    ("ssrf", "ssrf"),
    ("越权", "idor"), ("未授权访问", "idor"), ("权限绕过", "idor"),
    ("idor", "idor"), ("未校验归属", "idor"), ("校验归属", "idor"),
    ("他人文档", "idor"), ("他人数据", "idor"), ("水平越权", "idor"),
    ("文件上传", "file_upload"),
    ("任意文件读取", "path_traversal"), ("路径穿越", "path_traversal"),
    ("目录遍历", "path_traversal"), ("读文件", "path_traversal"),
    ("命令注入", "rce"), ("远程代码执行", "rce"), ("rce", "rce"),
    ("反序列化", "deserialization"),
    ("csrf", "csrf"),
    ("ssti", "ssti"), ("模板注入", "ssti"),
    ("信息泄露", "info_disclosure"), ("敏感信息", "info_disclosure"),
    ("拒绝服务", "dos"),
    ("弱密码", "weak_auth"), ("认证绕过", "auth_bypass"),
    ("admin", "auth_bypass"), ("提权", "auth_bypass"),
)


def _vulnclass_of(text):
    low = re.sub(r"\s+", "", (text or "").lower())
    for kw, tag in _VULNCLASS_HINTS:
        if kw.replace(" ", "") in low:
            return tag
    return None


def decompose(goal_text):
    """将 goal 原文拆分为最多 MAX_OUTCOMES 条结果条目：[{"text": str, "vulnclass": str|None}]。

    过滤过程性与约束性子句并去重；未拆出任何子句时回退为整句。
    """
    if not isinstance(goal_text, str):
        return []
    raw = goal_text.strip()
    if not raw:
        return []

    pieces = [p.strip(" \u3000") for p in _SPLIT_RE.split(raw)]
    pieces = [p for p in pieces if len(p) >= MIN_CLAUSE_CHARS]

    seen = set()
    outcomes = []
    for p in pieces:
        if _is_process_only(p) or _is_constraint_only(p):
            continue
        key = p.lower()
        if key in seen:
            continue
        seen.add(key)
        outcomes.append({"text": p, "vulnclass": _vulnclass_of(p)})
        if len(outcomes) >= MAX_OUTCOMES:
            break

    # 仅在未拆出任何子句时回退整句；全部被过滤为过程/约束词时返回 []。
    if not outcomes and not pieces:
        outcomes = [{"text": raw, "vulnclass": _vulnclass_of(raw)}]

    return outcomes


# 无可核验性的泛目标黑名单
_VAGUE_OUTCOMES = {
    "找出可复现的问题", "找出可复现的安全问题", "找问题", "找漏洞",
    "发现问题", "覆盖所有入口", "全面测试", "看看有没有漏洞",
}


def is_vague(outcomes):
    """判断拆解结果是否过于宽泛（0 条、单条无分类且命中泛词表或长度 ≤ 6）。"""
    outs = outcomes or []
    if not outs:
        return True
    if len(outs) > 1:
        return False
    o = outs[0]
    if o.get("vulnclass"):
        return False
    text = str(o.get("text") or "").strip()
    return text in _VAGUE_OUTCOMES or len(text) <= 6


def render_prompt_block(outcomes):
    """将 decompose() 结果渲染为系统消息文本块；空列表返回空串。"""
    if not outcomes:
        return ""
    lines = [
        "",
        "## 本次作业目标核验清单",
        "",
        "以下是从 `--goal` 拆出的**可核验结果**（规则拆分，不是模型判断——"
        "如果这份清单拆得明显不对，仍以上面「目标说明」原话为准，"
        "不要因为这份清单而忽略原话，也不要被它限制住、只盯着清单上写的类别）：",
        "",
    ]
    for i, o in enumerate(outcomes, 1):
        tag = "（疑似类别：%s）" % o["vulnclass"] if o.get("vulnclass") else ""
        lines.append("%d. %s%s" % (i, o["text"], tag))
    lines += [
        "",
        "**收尾要求（写最终报告时必须做）**：对上面每一条，在报告里明确写出其状态——"
        "`已达成` / `部分达成` / `未达成` / `未尝试`，并指出支撑该状态的证据"
        "（审计序号 `audit#N`，或说明为什么没有/不适用）。",
        "**未达成的条目必须显式写出来，不能略过不提**——"
        "沉默等于把「还没测到」伪装成「没问题」。",
        "",
    ]
    return "\n".join(lines)


# 收尾规则核验

_STOPWORDS = {
    "的", "了", "和", "与", "及", "在", "对", "做", "出", "是", "有", "没有",
    "一个", "测试", "安全", "目标", "问题", "请", "找出", "确认", "验证",
    "排查", "检查", "看看", "看", "下", "上", "中", "里", "不要", "不",
    "web", "可复现", "覆盖", "所有", "入口",
}


def _content_words(text):
    toks = re.split(r"[^\w\u4e00-\u9fff]+", text or "")
    return {t.lower() for t in toks if len(t) >= 2 and t.lower() not in _STOPWORDS}


def _row_text(row):
    f = row.get("finding") or {}
    parts = (row.get("technique"), row.get("title"), row.get("target"),
             f.get("title"), f.get("technique"), f.get("target"))
    return " ".join(str(x) for x in parts if x)


def _matches(outcome, row):
    """判断 outcome 与 finding 是否匹配：先比类别，未命中则回退词面匹配。"""
    rt = _row_text(row)
    vc = outcome.get("vulnclass")
    if vc and _vulnclass_of(rt) == vc:
        return True
    words = _content_words(outcome.get("text"))
    if not words:
        # 无关键词且类别未命中时交由人工确认
        return True
    low = rt.lower()
    return any(w in low for w in words)


# 状态区分：met / evidence_insufficient（已试未证实）/ refuted / not_attempted。
_STATUS_BY_VERDICT = {
    "accept": "met",
    "evidence_insufficient": "attempted_unconfirmed",
    "refuted": "not_met",
    "reject": "not_met",
}
_VERDICT_PRIORITY = ("accept", "evidence_insufficient", "refuted", "reject")


def check_outcomes(outcomes, rows):
    """基于审计验证后的 finding 判定结果，为每条 outcome 关联状态与证据指针（词面匹配）。"""
    out = []
    for o in outcomes or []:
        matched = [r for r in (rows or []) if _matches(o, r)]
        status, evidence = "not_attempted", None
        for key in _VERDICT_PRIORITY:
            hit = next((r for r in matched if r.get("verdict") == key), None)
            if hit:
                status = _STATUS_BY_VERDICT[key]
                evidence = hit.get("basis")
                break
        out.append({"text": o.get("text"), "vulnclass": o.get("vulnclass"),
                    "status": status, "evidence": evidence,
                    "n_matched": len(matched)})
    return out


_STATUS_LABEL = {
    "met": "✅ 已达成",
    "attempted_unconfirmed": "⚠️ 试过但未证实",
    "not_met": "❌ 已排除",
    "not_attempted": "❓ 未尝试",
}


def render_goal_check_section(results):
    """将 check_outcomes() 结果渲染为 Markdown 小节。"""
    if not results:
        return ""
    lines = [
        "", "---", "",
        "## 目标核验（规则核对，不是模型自称）", "",
        "> 本节由 `mvp/goals.py` 据审计日志里的证据链判定结果自动生成，"
        "不采信模型在正文里对目标达成情况的自我表述 —— 按字面/类别匹配"
        "到的 finding 的 accept/insufficient/refuted/reject 判定来定状态。",
        "> 词面匹配没有语义理解：判成「未达成/未尝试」的，可能是真的没做，"
        "也可能是用了不同措辞 —— 当提示看，别当结论。",
        "",
        "| # | 目标 | 状态 | 依据 |",
        "|---|---|---|---|",
    ]
    for i, r in enumerate(results, 1):
        ev = r.get("evidence") or "（本次没有找到相关调用）"
        lines.append("| %d | %s | %s | %s |" % (
            i, str(r["text"])[:60], _STATUS_LABEL.get(r["status"], r["status"]),
            str(ev)[:90]))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    import sys
    text = " ".join(sys.argv[1:]) or "对目标做 Web 安全测试，找出可复现的问题"
    outs = decompose(text)
    print("输入: %s" % text)
    print("拆出 %d 条:" % len(outs))
    for n, o in enumerate(outs, 1):
        print("  %d. %s%s" % (n, o["text"],
                              ("  [%s]" % o["vulnclass"]) if o["vulnclass"] else ""))
