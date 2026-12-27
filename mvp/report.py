#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""作业报告生成：合成模型输出、审计日志、覆盖清单与任务卡。

输出 Markdown 或 JSON 报告，所有发现均回指审计记录与覆盖缺口。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

try:
    import validate as _validate
except ImportError:
    _validate = None
try:
    import checklist as _checklist
except ImportError:
    _checklist = None
try:
    import taskcard as _taskcard
except ImportError:
    _taskcard = None

import verdict as _verdict                                      # noqa: E402

normalize_confidence = _verdict.normalize_confidence

# 仅用于中文展示与图标，不作判定依据。
_CONF_STATE = {
    "confirmed": ("已证实", "✅"),
    "needs_validation": ("疑似", "⚠️"),
    "untested": ("未验证", "❓"),
    "rejected": ("已排除", "🚫"),
}


# 别名指向 verdict 模块的单一实现。
_assert_map = _verdict.assert_map
_review_map = _verdict.review_map
_assert_of = _verdict.assert_of
_review_of = _verdict.review_of


def _conf(f):
    """返回 (中文标签, 图标)，优先使用 finding 自带 verdict，其次 confidence。"""
    v = str(f.get("verdict") or "").strip().lower()
    if v == "rejected":
        return _CONF_STATE["rejected"]
    if v == "confirmed":
        return _CONF_STATE["confirmed"]
    return _CONF_STATE[normalize_confidence(f.get("confidence"))]


def fingerprint_of(f):
    """返回报告展示指纹，复用 validate._finding_id 以与审计日志保持一致。"""
    if not isinstance(f, dict):
        return "f-unknown"
    own = f.get("id")
    if isinstance(own, str) and own.strip():
        return own.strip()[:64]
    if _validate is not None and hasattr(_validate, "_finding_id"):
        try:
            return _validate._finding_id(f)
        except Exception:                                        # noqa: BLE001
            pass
    # validate 不可用时的兜底指纹
    import hashlib as _h
    basis = "|".join(str(f.get(k) or "")[:200]
                     for k in ("technique", "target", "title"))
    if not basis.strip("|"):
        return "f-unknown"
    return "f-" + _h.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]


def _better_evidence(finding, records, ev_rec):
    """若关联证据为非 2xx 调用，尝试优选同目标的 2xx 调用作为报告展示证据。"""
    if not ev_rec or ev_rec.get("tool") != "http_request":
        return ev_rec
    import re as _re

    def _status(rec):
        h = str(rec.get("result_head") or "")
        m = _re.search(r'"status"\s*:\s*(\d{3})', h)
        return int(m.group(1)) if m else None

    st = _status(ev_rec)
    if st is not None and 200 <= st < 400:
        return ev_rec

    # 查找同目标的 2xx 调用
    tgt = str(finding.get("target") or "")
    for r in records:
        if r.get("event") != "tool_call" or r.get("tool") != "http_request":
            continue
        if r.get("ok") is False:
            continue
        st2 = _status(r)
        if st2 is None or not (200 <= st2 < 400):
            continue
        args = str(r.get("args") or "")
        # 目标路径片段出现在调用参数中时视为更优证据
        frag = [x for x in tgt.replace(",", " ").split() if x.startswith("/") or "://" in x]
        if frag and any(f[:40] in args for f in frag):
            return r
    return ev_rec


def _audit_line_of(records, target_record):
    """返回审计记录在日志中的 1-based 行号，未找到返回 None。"""
    if target_record is None:
        return None
    for i, r in enumerate(records, 1):
        if r is target_record:
            return i
    return None


def _call_desc(rec):
    """将 tool_call 格式化为单行摘要。"""
    if not rec:
        return ""
    tool = rec.get("tool") or "?"
    if tool == "http_request":
        try:
            a = json.loads(rec.get("args") or "{}")
        except Exception:
            a = {}
        m = (a.get("method") or "GET").upper()
        u = a.get("url") or ""
        head = str(rec.get("result_head") or "")
        st = ""
        import re as _re
        mm = _re.search(r'"status"\s*:\s*(\d{3})', head)
        if mm:
            st = " → HTTP " + mm.group(1)
        return "%s %s%s" % (m, u, st)
    if tool == "run_python":
        return "run_python（本地计算）"
    return tool


def _repro_hint(f, ev_rec):
    """从证据记录生成可复现的 curl 命令。"""
    if not ev_rec or ev_rec.get("tool") != "http_request":
        return None
    try:
        a = json.loads(ev_rec.get("args") or "{}")
    except Exception:
        return None
    m = (a.get("method") or "GET").upper()
    u = a.get("url") or ""
    if not u:
        return None
    _CUR_MAX = 4000
    notes = []
    if ev_rec.get("args_truncated"):
        notes.append("⚠️ 原始审计入参已被截断（上限 %s 字符），下面是**不完整**的命令；"
                     "完整请求需回看目标侧或重跑一次"
                     % os.environ.get("FX_ARG_LOG_MAX", "1500"))
    parts = ["curl -sS -i -X %s '%s'" % (m, u)]
    for k, v in (a.get("headers") or {}).items():
        vv = str(v)
        if len(vv) > _CUR_MAX:
            notes.append("Header `%s` 超 %d 字符，已截断" % (k, _CUR_MAX))
            vv = vv[:_CUR_MAX] + "…"
        parts.append("  -H '%s: %s'" % (k, vv))
    d = a.get("data")
    if d:
        dd = str(d)
        if len(dd) > _CUR_MAX:
            notes.append("Body 超 %d 字符，已截断" % _CUR_MAX)
            dd = dd[:_CUR_MAX] + "…"
        parts.append("  --data '%s'" % dd.replace("'", "'\\''"))
    cmd = " \\\n".join(parts)
    return ("\n".join(notes) + "\n\n" + cmd) if notes else cmd


def _sort_key(f):
    """按状态排序：已证实 → 疑似 → 未验证 → 已排除。"""
    st = normalize_confidence(f.get("confidence"))
    if str(f.get("verdict") or "").strip().lower() == "rejected":
        st = "rejected"
    return {"confirmed": 0, "needs_validation": 1,
            "untested": 2, "rejected": 3}.get(st, 2)


def build_report(records, findings=None, meta=None):
    """生成 Markdown 报告。"""
    meta = meta or {}
    lines = []
    W = lines.append

    fa = [r for r in records if r.get("event") == "final_answer"]
    answer = ""
    if fa:
        answer = (fa[-1].get("content_raw") or fa[-1].get("content") or "")
    if findings is None and _validate is not None and answer:
        try:
            findings = _validate._extract_findings(answer)
        except Exception:
            findings = []
    findings = findings or []

    cl = {}
    if _checklist is not None:
        try:
            cl = _checklist.build_checklist(records, findings) or {}
        except Exception:
            cl = {}
    cards = []
    if _taskcard is not None:
        try:
            cards = _taskcard.build_taskcards(records, findings) or []
        except Exception:
            cards = []

    st = cl.get("stats") or {}
    calls = [r for r in records if r.get("event") == "tool_call"]
    je = [r for r in records if r.get("event") == "job_end"]
    rounds = je[-1].get("rounds") if je else meta.get("rounds")

    W("# 安全测试报告")
    W("")
    W("| | |")
    W("|---|---|")
    W("| **目标** | `%s` |" % (meta.get("target") or "（见审计日志）"))
    W("| **授权范围** | `%s` |" % (meta.get("scope") or "（见审计日志）"))
    W("| **生成时间** | %s |" % time.strftime("%Y-%m-%d %H:%M:%S"))
    W("| **作业轮数** | %s |" % (rounds if rounds is not None else "—"))
    W("| **工具调用** | %d 次 |" % len(calls))
    if meta.get("log_path"):
        W("| **审计日志** | `%s` |" % os.path.basename(str(meta["log_path"])))
    # 在报告概况中写出持久会话登录态，便于复现。
    try:
        import sys as _sys
        _sys.path.insert(0, HERE)
        import tools as _tools
        _snap = _tools.session_snapshot()
        if _snap:
            _n = sum(len(v) for v in _snap.values())
            W("| **登录态** | %d 个 Cookie（%s）—— 复现时需带上 |"
              % (_n, "、".join(sorted({c["name"] for v in _snap.values() for c in v}))))
    except Exception:                                            # noqa: BLE001
        pass
    W("")

    # 结论摘要（复用 verdict.classify）
    _am0 = _assert_map(records)
    _rm0 = _review_map(records)
    _classified = [(f, _verdict.classify(f, _am0, _rm0)) for f in findings]

    # 「已证实」仅统计 state == accepted（counted 同时含 suspected）。
    _n_ok_conf = sum(1 for _f, (_s, _c) in _classified if _s == "accepted")
    n_susp = sum(1 for _f, (_s, _c) in _classified if _s == "suspected")
    _n_insuf = sum(1 for _f, (_s, _c) in _classified if _s == "evidence_insufficient")
    _n_unjudged = sum(1 for _f, (_s, _c) in _classified if _s == "unjudged")
    _n_ref = sum(1 for _f, (_s, _c) in _classified if _s == "refuted")
    n_rej = sum(1 for _f, (_s, _c) in _classified if _s == "rejected")
    n_unt = sum(1 for _f, (_s, _c) in _classified if _s == "unverified")
    _n_likely = sum(1 for _f, (_s, _c) in _classified if _s == "likely")

    W("## 一、结论摘要")
    W("")
    # 「发现」= accepted + suspected（counted=True）
    _n_findings = _n_ok_conf + n_susp
    _parts = ["已证实 %d" % _n_ok_conf, "疑似 %d" % n_susp]
    if _n_ref:
        _parts.append("**已反驳 %d**" % _n_ref)
    if _n_insuf:
        _parts.append("**证据不足 %d**" % _n_insuf)
    if _n_unjudged:
        _parts.append("**未验证 %d**" % _n_unjudged)
    if _n_likely:
        _parts.append("待核实线索 %d" % _n_likely)
    if n_unt:
        _parts.append("未测 %d" % n_unt)
    if n_rej:
        _parts.append("已排除 %d" % n_rej)
    W("- **发现 %d 条**：%s" % (_n_findings, " · ".join(_parts)))
    if (_n_insuf or _n_unjudged or _n_ref):
        W("")
        W("> ⚠️ 另有 %d 条**不计入发现**：已反驳 %d、证据不足 %d、未验证 %d —— "
          "见下方分节。这不是「没漏洞」，是「现有证据不足以下结论」。"
          % (_n_insuf + _n_unjudged + _n_ref, _n_ref, _n_insuf, _n_unjudged))
    if st:
        known = st.get("endpoints_known") or 0
        tested = st.get("tested") or 0
        pct = (tested * 100.0 / known) if known else 0
        W("- **端点覆盖**：已知 %d · 已测 %d（%.0f%%）· 未测 %d · 受阻 %d"
          % (known, tested, pct, st.get("untested") or 0, st.get("blocked") or 0))
    if cards:
        W("- **待你判断**：%d 件（见第三节）" % len(cards))
    W("")
    W("> 本报告的每一条发现都要求能追溯到审计日志里的**一次真实调用**。")
    W("> 找不到证据的会明确标 `待验证` —— 不要把那种当成结论。")
    W("")

    W("## 二、发现")
    W("")
    if not findings:
        W("（本次作业没有产出结构化发现）")
        W("")
    else:
        _amap, _rmap = _am0, _rm0
        _state_of = {id(f): s for f, (s, _c) in _classified}
        _excluded = [f for f in findings if _state_of.get(id(f)) == "rejected"]
        _ref = [f for f in findings if _state_of.get(id(f)) == "refuted"]
        _insuf = [f for f in findings
                  if _state_of.get(id(f)) == "evidence_insufficient"]
        _unjudged = [f for f in findings if _state_of.get(id(f)) == "unjudged"]
        # 「发现」正文仅含 counted=True（accepted + suspected）
        _active = [f for f in findings
                   if _state_of.get(id(f)) in ("accepted", "suspected")]
        for i, f in enumerate(sorted(_active, key=_sort_key), 1):
            label, mark = _conf(f)
            ev_rec = None
            if _validate is not None:
                try:
                    ev_rec = _validate.find_evidence(f, records)
                except Exception:
                    ev_rec = None
            ev_rec = _better_evidence(f, records, ev_rec)     # 优先展示 2xx 证据
            ln = _audit_line_of(records, ev_rec)

            W("### %d. %s" % (i, str(f.get("title") or f.get("target") or "未命名发现")))
            W("")
            W("| 属性 | 值 |")
            W("|---|---|")
            W("| **置信度** | %s %s |" % (mark, label))
            W("| **指纹** | `%s` |" % fingerprint_of(f))
            W("| **端点** | `%s` |" % str(f.get("target") or "—"))
            if f.get("technique"):
                W("| **ATT&CK** | `%s` |" % f["technique"])
            if f.get("phase"):
                W("| **阶段** | %s |" % f["phase"])
            if ln:
                W("| **证据链** | `audit#%d` %s |" % (ln, _call_desc(ev_rec)))
            else:
                W("| **证据链** | ⚠️ **审计日志中未找到对应成功调用 —— 待验证** |")
            W("")
            _desc = f.get("description")
            if _desc:
                W("**描述**：%s" % str(_desc).strip())
                W("")
            _rc = f.get("root_cause") or f.get("claimed_root_cause")
            if _rc:
                W("**根因**：%s" % str(_rc).strip())
                W("")
            _ib = f.get("intended_behavior")
            if _ib:
                W("**预期行为**：%s" % str(_ib).strip())
                W("")
            _tr = f.get("trace")
            if _tr:
                W("**源码轨迹**：")
                W("")
                if isinstance(_tr, dict):
                    W("| 阶段 | 位置 |")
                    W("|---|---|")
                    for _k in ("entrypoint", "propagation", "sink"):
                        _v = _tr.get(_k)
                        if _v:
                            W("| %s | `%s` |" % (_k, str(_v)))
                elif isinstance(_tr, (list, tuple)):
                    for _v in _tr:
                        W("- `%s`" % str(_v))
                else:
                    W("```")
                    W(str(_tr).strip())
                    W("```")
                W("")
            _cd = f.get("conditions")
            if _cd:
                W("**成立条件**：")
                W("")
                if isinstance(_cd, (list, tuple)):
                    for _v in _cd:
                        W("- %s" % str(_v))
                elif isinstance(_cd, dict):
                    for _k, _v in _cd.items():
                        W("- %s: %s" % (_k, _v))
                else:
                    W("- %s" % str(_cd))
                W("")
            _bl = f.get("blockers")
            if _bl:
                W("**阻塞项**：%s" % ("; ".join(str(x) for x in _bl)
                                      if isinstance(_bl, (list, tuple)) else str(_bl)))
                W("")
            _vp = f.get("validation_plan")
            if _vp:
                W("**验证计划**：%s" % (str(_vp) if not isinstance(_vp, (list, tuple))
                                       else "; ".join(str(x) for x in _vp)))
                W("")
            _rs = f.get("reason")
            if _rs and (str(f.get("verdict") or "").lower() == "rejected"
                        or normalize_confidence(f.get("confidence")) == "rejected"):
                W("**排除理由**：%s" % str(_rs).strip())
                W("")

            for label2, key in (("证据", "evidence"), ("影响", "impact"),
                                ("修复建议", "remediation")):
                v = f.get(key)
                if v:
                    W("**%s**：%s" % (label2, str(v).strip()))
                    W("")
            rh = _repro_hint(f, ev_rec)
            if rh:
                W("**复现（据证据调用推导，token/cookie 需自行替换）**：")
                W("")
                W("```bash")
                W(rh)
                W("```")
                W("")
            W("---")
            W("")

        # 已反驳（不计入发现）
        if _ref:
            W("### 已反驳（%d 条 —— **不计入发现**）" % len(_ref))
            W("")
            W("> 这些 finding 是**待验证级**（likely/speculative），复核时找到了**直接反证**。")
            W("> 例：声称「可越权读他人文档」，但同目标所有调用都被 403 拒绝。")
            W("")
            W("| 指纹 | 标题 | 类型 | 反证 |")
            W("|---|---|---|---|")
            for f in _ref:
                a = _review_of(f, _rmap) or {}
                W("| `%s` | %s | %s | %s |" % (
                    fingerprint_of(f),
                    str(f.get("title") or f.get("target") or "—")[:52],
                    a.get("kind") or "—",
                    str(a.get("reason") or "—")[:64]))
            W("")

        # 未验证（不计入发现）
        if _unjudged:
            W("### 未验证（%d 条 —— **不计入发现**）" % len(_unjudged))
            W("")
            W("> 这些 finding 的**类型没有对应断言**，或者**证据调用拿不到可比对的原始响应**。")
            W("> 既不能证实，也没有反证 —— 按纪律：只留在台账，不进发现。")
            W("> 典型：盲注类（单条证据判不了）、证据来自非 HTTP 工具、新攻击类型。")
            W("")
            W("| 指纹 | 标题 | 类型 | 为什么判不了 |")
            W("|---|---|---|---|")
            for f in _unjudged:
                a = _assert_of(f, _amap) or {}
                W("| `%s` | %s | %s | %s |" % (
                    fingerprint_of(f),
                    str(f.get("title") or f.get("target") or "—")[:52],
                    a.get("kind") or "—",
                    str(a.get("reason") or "—")[:60]))
            W("")

        # 证据不足（不计入发现）
        if _insuf:
            W("### 证据不足（%d 条 —— **不计入发现**）" % len(_insuf))
            W("")
            W("> 这些 finding 声称 confirmed，但**按攻击类型断言，现有证据不足以支撑结论**。")
            W("> 例：声称「可读任意文件」但响应是 `missing bearer token`（401）；")
            W("> 声称「SQL 注入」但响应里没有数据库报错。")
            W("> 它们留在台账里，需要人决定要不要重新验证。")
            W("")
            W("| 指纹 | 标题 | 类型 | 为什么不足 |")
            W("|---|---|---|---|")
            for f in _insuf:
                a = _assert_of(f, _amap) or {}
                W("| `%s` | %s | %s | %s |" % (
                    fingerprint_of(f),
                    str(f.get("title") or f.get("target") or "—")[:52],
                    a.get("kind") or "—",
                    str(a.get("reason") or "—")[:60]))
            W("")

        # 已排除（不计入发现）
        if _excluded:
            W("### 已排除（%d 条）" % len(_excluded))
            W("")
            W("> 这些是**测过但判定不成立**的候选。保留它们是防止重复验证，也便于审计。")
            W("")
            W("| 指纹 | 标题 | 排除理由 |")
            W("|---|---|---|")
            for f in _excluded:
                W("| `%s` | %s | %s |" % (
                    fingerprint_of(f),
                    str(f.get("title") or f.get("target") or "—")[:60],
                    str(f.get("reason") or "（未给出理由）")[:120]))
            W("")

    W("## 三、需要人工判断的事项")
    W("")
    if not cards:
        W("（无）")
    else:
        for c in cards:
            W("- **[%s]** %s" % (c.get("kind"), c.get("title")))
            W("  - 为什么模型判不了：%s" % c.get("why"))
            if c.get("options"):
                W("  - 可选：%s" % " / ".join(c["options"]))
    W("")

    W("## 四、覆盖缺口（**没测的地方，别当成安全**）")
    W("")
    untested = cl.get("untested") or []
    blocked = cl.get("blocked") or []
    W("### 未测（%d）" % len(untested))
    W("")
    if not untested:
        W("（无）")
    else:
        W("| 路径 | 来源 | 说明 |")
        W("|---|---|---|")
        for u in untested[:40]:
            W("| `%s` | %s | %s |" % (u.get("path"), u.get("source") or "—",
                                      str(u.get("why") or "")[:80]))
        if len(untested) > 40:
            W("")
            W("（另有 %d 条，见台账）" % (len(untested) - 40))
    W("")
    W("### 受阻（被拦 ≠ 测完）（%d）" % len(blocked))
    W("")
    if not blocked:
        W("（无）")
    else:
        W("| 路径 | 拦截情况 |")
        W("|---|---|")
        for b in blocked[:40]:
            W("| `%s` | %s |" % (b.get("path"), str(b.get("reason") or "")[:100]))
        if len(blocked) > 40:
            W("")
            W("（另有 %d 条，见台账）" % (len(blocked) - 40))
    W("")

    W("## 五、建议的下一步")
    W("")
    nxt = cl.get("next") or []
    if nxt:
        for i, n in enumerate(nxt, 1):
            W("%d. **%s** —— %s" % (i, n.get("action") or n.get("target"),
                                    str(n.get("reason") or "")[:160]))
    else:
        W("（台账未给出建议）")
    W("")
    W("> 拿这份报告去 Kali 复现时，建议顺序：")
    W("> 1. 先按第二节的「复现」命令逐条验证（补上你自己的 cookie/token）")
    W("> 2. 第四节「受阻」的端点，先确认是缺凭据还是真防住了")
    W("> 3. 第三节的存疑项，用你的判断决定要不要投入")
    W("")

    W("## 附录：工具调用统计")
    W("")
    from collections import Counter
    c = Counter(r.get("tool") for r in calls)
    W("| 工具 | 次数 |")
    W("|---|---:|")
    for t, n in c.most_common():
        W("| `%s` | %d |" % (t, n))
    W("")
    W("---")
    W("")
    W("*本报告由 `mvp/report.py` 从审计日志生成。发现内容为模型产出，"
      "证据链为审计日志核验结果。*")
    return "\n".join(lines)


def report_json(records, findings=None, meta=None):
    """生成供 UI 使用的结构化 JSON 报告。"""
    md = build_report(records, findings, meta)
    fa = [r for r in records if r.get("event") == "final_answer"]
    answer = (fa[-1].get("content_raw") or fa[-1].get("content") or "") if fa else ""
    if findings is None and _validate is not None and answer:
        try:
            findings = _validate._extract_findings(answer)
        except Exception:
            findings = []
    findings = findings or []
    cl = {}
    if _checklist is not None:
        try:
            cl = _checklist.build_checklist(records, findings) or {}
        except Exception:
            cl = {}
    # 输出完整最终判定与 counted，保持与 Markdown 报告一致。
    _amap = _assert_map(records)
    _rmap = _review_map(records)

    def _final_verdict(f):
        return _verdict.classify(f, _amap, _rmap)

    out = []
    for f in sorted(findings, key=_sort_key):
        ev = None
        if _validate is not None:
            try:
                ev = _validate.find_evidence(f, records)
            except Exception:
                ev = None
        ev = _better_evidence(f, records, ev)          # 优先展示 2xx 证据
        # 以原始 finding 为底，再用计算的证据字段补充覆盖。
        _v, _counted = _final_verdict(f)
        item = dict(f) if isinstance(f, dict) else {}
        item.update({
            "title": f.get("title"), "target": f.get("target"),
            "confidence": f.get("confidence"), "technique": f.get("technique"),
            "phase": f.get("phase"), "evidence": f.get("evidence"),
            "impact": f.get("impact"), "remediation": f.get("remediation"),
            "fingerprint": fingerprint_of(f),
            "verdict": _v,
            "counted": _counted,
            "confidence_state": normalize_confidence(f.get("confidence")),
            "confidence_label": _conf(f)[0],
            "evidence_audit_line": _audit_line_of(records, ev),
            "evidence_call": _call_desc(ev) if ev else None,
            "repro": _repro_hint(f, ev),
        })
        out.append(item)
    _cnt = {}
    for it in out:
        _cnt[it["verdict"]] = _cnt.get(it["verdict"], 0) + 1
    return {"markdown": md, "findings": out,
            "findings_counted": sum(1 for it in out if it["counted"]),
            "verdict_counts": _cnt,
            "stats": cl.get("stats") or {}, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S")}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="作业报告生成")
    ap.add_argument("log", help="审计日志路径")
    ap.add_argument("--out", help="写到文件（默认打印到终端）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not os.path.isfile(a.log):
        print("日志不存在: %s" % a.log, file=sys.stderr)
        return 2
    with open(a.log, encoding="utf-8") as f:
        records = [json.loads(l) for l in f if l.strip()]

    # 从 scope_set 事件读取 target/scope
    meta = {"log_path": a.log}
    for r in records:
        if r.get("event") == "scope_set":
            meta["target"] = r.get("target")
            meta["scope"] = ",".join(r.get("hosts") or [])
            break

    if a.json:
        print(json.dumps(report_json(records, meta=meta), ensure_ascii=False, indent=1))
        return 0
    md = build_report(records, meta=meta)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(md)
        print("  报告已写入: %s（%d 行）" % (a.out, md.count("\n") + 1))
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
