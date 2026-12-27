#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""人工任务卡：提取需人工判断的上下文（verify_finding / pursue_blocked / business_logic / scope_check）。

仅整理事实并记录人工决定，不替人下结论。
"""
import hashlib
import json
import os
import urllib.parse
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

try:
    import checklist as _checklist
except ImportError:
    _checklist = None

# finding_id 与校验器共用同一算法。
try:
    import validate as _validate
except ImportError:
    _validate = None

DECISIONS_FILE = os.path.join(HERE, "logs", "taskcard_decisions.jsonl")

# 业务逻辑关键词
_BIZ_RE = re.compile(
    r"(业务逻辑|业务流程|越权下单|价格|金额|优惠|积分|库存|并发|竞争条件|竞态"
    r"|审批|工单|订单状态|流程绕过|规则绕过)", re.I)


def _card_id(kind, key):
    return "tc-" + hashlib.sha1(("%s|%s" % (kind, key)).encode()).hexdigest()[:10]


# 跨目标隔离
# card id 仅对 (kind, key) 取哈希，决定须按 (target, scope_hash) 严格隔离。

DECISION_SCHEMA = 2
DEFAULT_SCOPE_HOSTS = ("127.0.0.1",)


def scope_hash(scope_hosts):
    """生成作用域稳定指纹；授权范围变更即失效。"""
    hs = sorted({str(h).strip().lower() for h in (scope_hosts or []) if str(h).strip()})
    if not hs:
        hs = sorted(DEFAULT_SCOPE_HOSTS)
    return "sh-" + hashlib.sha1("|".join(hs).encode()).hexdigest()[:12]


def normalize_target(target):
    """归一化目标 URL：去尾部斜杠，仅小写 scheme 与 host（保留路径大小写）。"""
    t = str(target or "").strip()
    if not t:
        return ""
    if "://" in t:
        p = urllib.parse.urlparse(t)
        t = "%s://%s%s" % (p.scheme.lower(), p.netloc.lower(), p.path or "")
        if p.query:
            t += "?" + p.query
    while t.endswith("/"):
        t = t[:-1]
    return t


def _fingerprint(kind, subject_key, detail=""):
    """记录决定时的对象内容指纹，供审计追溯。"""
    basis = "%s|%s|%s" % (kind, subject_key, str(detail or "")[:200])
    return "fp-" + hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]


def _annotate(card, kind, subject_key, detail, context):
    """为卡片补充跨目标隔离字段（不改 card id）。"""
    card["subject_key"] = str(subject_key or "")[:200]
    card["fingerprint"] = _fingerprint(kind, subject_key, detail)
    card["target"] = normalize_target((context or {}).get("target"))
    card["scope_hash"] = (context or {}).get("scope_hash") or scope_hash(
        (context or {}).get("scope_hosts"))
    return card


def _finding_cards(records, findings, ctx=None):
    """生成需人工判定的 finding 任务卡。"""
    cards = []
    if not findings:
        return cards
    val = {}
    for r in records:
        if r.get("event") in ("validation", "validation_assert"):
            fid = r.get("finding_id") or r.get("id")
            if fid:
                val[fid] = r

    # 统一通过 validate._finding_id() 计算 id，避免模型未填 id 时漏出卡。
    def _fid_of(f):
        if _validate is not None and hasattr(_validate, "_finding_id"):
            try:
                return _validate._finding_id(f)
            except Exception:                                    # noqa: BLE001
                pass
        return f.get("id") or f.get("finding_id")

    for f in findings:
        if not isinstance(f, dict):
            continue
        f = f.get("finding") if "finding" in f else f
        fid = _fid_of(f)
        v = val.get(fid) or {}
        verdict = (v.get("result") or v.get("verdict") or "").lower()
        conf = str(f.get("confidence") or "").lower()
        supported = v.get("supported")
        passed = v.get("passed")
        # 拒绝、未验证、证据不足及待核实项均出卡（兼容 needs_validation）。
        needs = (verdict in ("reject", "evidence_insufficient", "needs_validation")
                 or "unverified" in conf
                 or supported is False
                 or (verdict == "accept" and passed is False))
        if not needs:
            continue
        cards.append({
            "id": _card_id("verify_finding", fid or str(f.get("title"))[:40]),
            "kind": "verify_finding",
            "priority": 1,
            "title": "复核这条发现：%s" % str(f.get("title") or f.get("target"))[:60],
            "why": ("模型标了 confirmed 但校验器找不到证据" if verdict == "reject"
                    else "模型自评为未验证"),
            "context": {
                "target": f.get("target"),
                "title": f.get("title"),
                "evidence_text": str(f.get("evidence") or "")[:600],
                "validator_reason": (v.get("reason") or "")[:200],
            },
            "options": ["确认成立（补证据后可算检出）",
                        "判为误报（记入误报清单）",
                        "需要更多信息（标记待查）"],
            "_subject": (fid or str(f.get("title"))[:40]),
            "_detail": str(f.get("title") or "") + "|" + str(f.get("target") or ""),
        })
    for c in cards:
        _annotate(c, c["kind"], c.pop("_subject", ""), c.pop("_detail", ""), ctx)
    return cards


def _blocked_cards(cl, ctx=None):
    """生成受阻端点（401/403）任务卡。"""
    cards = []
    for b in (cl.get("blocked") or []):
        path = b.get("path") or ""
        reason = b.get("reason") or ""
        # 仅对 401/403 出卡（400 多为参数错误）
        if not re.search(r"(401|403|405|超时|报错)", reason, re.I):
            continue
        cards.append({
            "id": _card_id("pursue_blocked", path),
            "kind": "pursue_blocked",
            "priority": 2,
            "title": "要不要继续攻这个端点：%s" % path,
            "why": "被拦住不等于测完 —— 是缺凭据、缺参数，还是真的防住了？只有你能判断值不值得再投入",
            "context": {"path": path, "reason": reason,
                        "hint": b.get("hint") or ""},
            "options": ["继续：换方法/带令牌/走旁路",
                        "放弃：判定为防护到位",
                        "先记为未测，换其他目标"],
            "_subject": path,
            "_detail": reason,
        })
    for c in cards:
        _annotate(c, c["kind"], c.pop("_subject", ""), c.pop("_detail", ""), ctx)
    return cards


def _business_cards(records, ctx=None):
    """生成业务逻辑相关任务卡。"""
    cards = []
    seen = set()
    for r in records:
        if r.get("event") != "final_answer":
            continue
        txt = (r.get("content_raw") or r.get("content") or "")
        for m in _BIZ_RE.finditer(txt):
            key = m.group(0)
            if key in seen:
                continue
            seen.add(key)
            start = max(0, m.start() - 120)
            cards.append({
                "id": _card_id("business_logic", key),
                "kind": "business_logic",
                "priority": 2,
                "title": "业务逻辑需要你的领域知识：%s" % key,
                "why": "业务规则的「正常与否」取决于产品定义，模型没有这个前提",
                "context": {"keyword": key,
                            "excerpt": txt[start:m.end() + 160].replace("\n", " ")[:400]},
                "options": ["这里确实有业务风险（人工设计验证）",
                            "属正常业务规则（记入误报）",
                            "需要产品文档才能判断"],
                "_subject": key,
                "_detail": txt[start:m.end()][:120],
            })
    for c in cards:
        _annotate(c, c["kind"], c.pop("_subject", ""), c.pop("_detail", ""), ctx)
    return cards


def _scope_cards(records, ctx=None):
    """生成越界访问尝试任务卡。"""
    cards = []
    seen = set()
    for r in records:
        if r.get("event") != "tool_call":
            continue
        head = str(r.get("result_head") or "")
        if "作用域拒绝" not in head:
            continue
        m = re.search(r"目标\s*([^\s，。]+)", head)
        tgt = m.group(1) if m else ""
        if not tgt or tgt in seen:
            continue
        seen.add(tgt)
        cards.append({
            "id": _card_id("scope_check", tgt),
            "kind": "scope_check",
            "priority": 3,
            "title": "这个目标要不要加入授权范围：%s" % tgt,
            "why": "模型试图访问被守卫拦下的地址 —— 是否授权由你决定，不是模型",
            "context": {"target": tgt, "guard_message": head[:220]},
            "options": ["加入授权范围（更新 --scope）",
                        "维持拒绝（该目标不在本次授权内）"],
            "_subject": tgt,
            "_detail": "",
        })
    for c in cards:
        _annotate(c, c["kind"], c.pop("_subject", ""), c.pop("_detail", ""), ctx)
    return cards


def build_taskcards(records, findings=None, context=None):
    """从审计日志与 findings 生成按优先级排序的任务卡；context 含 target 与 scope_hosts 以隔离决定。"""
    ctx = context or {}
    out = []
    try:
        cl = _checklist.build_checklist(records, findings) if _checklist else {}
    except Exception:
        cl = {}
    try:
        out += _finding_cards(records, findings, ctx)
    except Exception:
        pass
    try:
        out += _blocked_cards(cl, ctx)
    except Exception:
        pass
    try:
        out += _business_cards(records, ctx)
    except Exception:
        pass
    try:
        out += _scope_cards(records, ctx)
    except Exception:
        pass
    # 按 id 去重并按优先级排序
    seen, uniq = set(), []
    for c in out:
        if c["id"] in seen:
            continue
        seen.add(c["id"])
        uniq.append(c)
    uniq.sort(key=lambda c: (c.get("priority", 9), c["kind"]))
    return uniq


def render(cards, decisions=None):
    """将任务卡渲染为终端可读文本。"""
    decisions = decisions or {}
    if not cards:
        return "  （没有需要你判断的事项）"
    lines = []
    kinds = {"verify_finding": "复核发现", "pursue_blocked": "端点取舍",
             "business_logic": "业务逻辑", "scope_check": "授权范围",
             "authz_handoff": "越权复核"}
    lines.append("  需要你判断的事项：%d 件" % len(cards))
    for i, c in enumerate(cards, 1):
        d = decisions.get(c["id"])
        mark = ("  ✓ 已决定：%s" % d) if d else ""
        lines.append("")
        lines.append("  ── %d. [%s] %s" % (i, kinds.get(c["kind"], c["kind"]), c["title"]))
        lines.append("     %s" % c["why"])
        for k, v in (c.get("context") or {}).items():
            if v not in (None, "", []):
                lines.append("     · %s: %s" % (k, str(v)[:160].replace("\n", " ")))
        lines.append("     选项: %s" % " / ".join("[%d] %s" % (j, o)
                                                for j, o in enumerate(c["options"], 1)))
        lines.append("     卡号: %s%s" % (c["id"], mark))
    return "\n".join(lines)


def load_decisions(decisions_file=None):
    d = {}
    path = decisions_file or DECISIONS_FILE
    if not os.path.isfile(path):
        return d
    for line in open(path, encoding="utf-8"):
        try:
            r = json.loads(line)
            if isinstance(r, dict) and r.get("card_id"):
                d[r["card_id"]] = r.get("decision")
        except Exception:
            pass
    return d


# 决定的记录与回读

# 决定语义分档
_SUPPRESS_RE = re.compile(
    r"放弃|误报|不成立|维持拒绝|不在范围|属正常|防护到位|不用管|合法|legitimate|false_positive", re.I)
_PURSUE_RE = re.compile(r"继续|确认成立|成立|human_confirmed|值得|加入授权范围", re.I)


def decision_class(decision):
    """将决定归类为 suppress / pursue / neutral。"""
    d = str(decision or "")
    if _SUPPRESS_RE.search(d):
        return "suppress"
    if _PURSUE_RE.search(d):
        return "pursue"
    return "neutral"


def _ttl_days(decision):
    """返回某类决定的有效天数。"""
    return 7 if decision_class(decision) == "pursue" else 14


# 注入预算
DECISION_INJECT_MAX = 12          # 最大总条数
DECISION_INJECT_CHARS = 1500      # 最大总字数
DECISION_PER_KIND_MAX = 3         # 单类最大条数
DECISION_NOTE_MAX = 60            # 单条备注长度上限


def pick_decisions(decisions):
    """按注入预算筛选实际生效并展示的决定，确保可见性与执行力一致。"""
    picked, per_kind = [], {}
    for d in (decisions or []):
        k = d.get("kind")
        if per_kind.get(k, 0) >= DECISION_PER_KIND_MAX:
            continue
        per_kind[k] = per_kind.get(k, 0) + 1
        picked.append(d)
        if len(picked) >= DECISION_INJECT_MAX:
            break
    return picked


def render_decision_state(decisions):
    """将回读决定渲染为 system 消息文本（最多 12 条 / 1500 字 / 同类最多 3 条）。"""
    if not decisions:
        return ""
    picked = pick_decisions(decisions)
    extra = len(decisions) - len(picked)

    _KIND_CN = {"pursue_blocked": "端点投入", "verify_finding": "发现复核",
                "business_logic": "业务逻辑", "scope_check": "授权范围",
                "authz_handoff": "越权复核"}
    _CLS_CN = {"suppress": "禁止重复", "pursue": "优先继续", "neutral": "记录"}

    lines = ["## 人工裁决（上几次作业里人做的决定）", "",
             "这些是**人**对同一目标做的判断，不是模型的结论。必须遵守："]
    def _clean(x, n):
        """将进入高优先级 system 文本的字段消毒为单行，去掉列表/标题符号以防提示注入。"""
        t = str(x or "")
        t = re.sub(r"[\r\n\t]+", " ", t)
        t = re.sub(r"^\s*(?:[-*+#>|]|\d+\.)\s*", "", t)
        t = t.replace("【", "[").replace("】", "]")
        return t.strip()[:n]

    for d in picked:
        note = _clean(d.get("note"), DECISION_NOTE_MAX)
        lines.append("- 【%s｜%s】%s → %s%s"
                     % (_KIND_CN.get(d.get("kind"), _clean(d.get("kind"), 20)),
                        _CLS_CN.get(d.get("cls"), _clean(d.get("cls"), 20)),
                        _clean(d.get("subject_key"), 80) or "—",
                        _clean(d.get("decision"), 60),
                        ("（备注：%s）" % note) if note else ""))
    if extra > 0:
        lines.append("- 另有 %d 条未注入（超出预算）" % extra)
    lines += ["",
              "**标了「禁止重复」的对象：不要再对它发起同类请求。**",
              "如果出现了新的证据（例如拿到了新凭据、或发现新的绕过路径），"
              "可以继续，但要在报告里说明为什么这次不一样。"]
    txt = "\n".join(lines)
    if len(txt) > DECISION_INJECT_CHARS:
        txt = txt[:DECISION_INJECT_CHARS] + "\n…（已截断）"
    return txt


def record_decision(card_id, decision, note="", card=None, *, decisions_file=None):
    """记录人工决定；传入完整 card 时写入目标与作用域隔离字段。"""
    target_path = decisions_file or DECISIONS_FILE
    os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)
    rec = {"schema": DECISION_SCHEMA,
           "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "card_id": card_id, "decision": decision, "note": note}
    if isinstance(card, dict):
        for k in ("target", "scope_hash", "kind", "subject_key", "fingerprint"):
            if card.get(k):
                rec[k] = card[k]
        rec["ttl_days"] = _ttl_days(decision)
    with open(target_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def _parse_ts(s):
    try:
        return time.mktime(time.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:                                            # noqa: BLE001
        return None


def load_decision_state(target=None, scope_hosts=None, now=None, max_age_days=None, *, decisions_file=None):
    """回读匹配当前 target、scope_hash 且未过期的决定；忽略缺少隔离字段的记录。"""
    out = {}
    path = decisions_file or DECISIONS_FILE
    if not os.path.isfile(path):
        return []
    tgt = normalize_target(target)
    sh = scope_hash(scope_hosts)
    nowts = now if isinstance(now, (int, float)) else time.time()
    for line in open(path, encoding="utf-8"):
        try:
            r = json.loads(line)
        except Exception:                                        # noqa: BLE001
            continue
        if not isinstance(r, dict):
            continue
        # 缺少 target/scope_hash 的记录不参与回读
        if not r.get("target") or not r.get("scope_hash"):
            continue
        if normalize_target(r.get("target")) != tgt:
            continue
        if r.get("scope_hash") != sh:
            continue
        ts = _parse_ts(r.get("ts"))
        ttl = int(r.get("ttl_days") or _ttl_days(r.get("decision")))
        if ts is not None and (nowts - ts) > ttl * 86400:
            continue
        key = (r.get("kind"), r.get("subject_key"))
        prev = out.get(key)
        if prev is None or str(r.get("ts") or "") >= str(prev.get("ts") or ""):
            out[key] = {"kind": r.get("kind"), "subject_key": r.get("subject_key"),
                        "decision": r.get("decision"), "note": r.get("note") or "",
                        "ts": r.get("ts"), "target": r.get("target"),
                        "fingerprint": r.get("fingerprint"),
                        "cls": decision_class(r.get("decision"))}
    return sorted(out.values(), key=lambda x: str(x.get("ts") or ""), reverse=True)


def main():
    import argparse
    ap = argparse.ArgumentParser(description="人工任务卡（F8）")
    ap.add_argument("log", help="审计日志路径")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--decide", nargs=2, metavar=("CARD_ID", "DECISION"),
                    help="记录一张卡的决定")
    a = ap.parse_args()

    if a.decide:
        # CLI 记录决定时从日志反推 context 以写入完整隔离字段。
        _recs, _ctx = [], {}
        if os.path.isfile(a.log):
            with open(a.log, encoding="utf-8") as f:
                _recs = [json.loads(l) for l in f if l.strip()]
            for r in _recs:
                if r.get("event") == "scope_set":
                    _ctx = {"target": r.get("target"),
                            "scope_hosts": r.get("hosts") or []}
                    break
        _card = None
        if _ctx:
            try:
                for c in build_taskcards(_recs, None, context=_ctx):
                    if c.get("id") == a.decide[0]:
                        _card = c
                        break
            except Exception:                                    # noqa: BLE001
                _card = None
        record_decision(a.decide[0], a.decide[1], card=_card)
        if _card:
            print("  已记录：%s → %s（目标 %s，可回读）"
                  % (a.decide[0], a.decide[1], _card.get("target")))
        else:
            print("  已记录：%s → %s（⚠️ 找不到卡片上下文，只存为历史记录、"
                  "**下轮不会生效**）" % tuple(a.decide))
        return 0

    recs = []
    if os.path.isfile(a.log):
        with open(a.log, encoding="utf-8") as f:
            recs = [json.loads(l) for l in f if l.strip()]
    findings = None
    try:
        import validate as _v
        fa = [r for r in recs if r.get("event") == "final_answer"]
        if fa:
            txt = fa[0].get("content_raw") or fa[0].get("content") or ""
            findings = _v._extract_findings(txt)
    except Exception:
        pass

    cards = build_taskcards(recs, findings)
    if a.json:
        print(json.dumps(cards, ensure_ascii=False, indent=1))
    else:
        print(render(cards, load_decisions()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
