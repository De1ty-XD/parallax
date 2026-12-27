#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""finding 最终判定单一出口（classify）。
状态：accepted / suspected / likely / rejected / refuted / evidence_insufficient / unjudged / unverified。
counted=True 仅表示计入报告「发现」段（accepted 与无校验事件日志的 suspected）。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

try:
    import validate as _validate
except ImportError:                                               # pragma: no cover
    _validate = None


# 置信度归一
_CONF_ALIASES = {
    # 已证实
    "confirmed": "confirmed", "verified": "confirmed", "true_positive": "confirmed",
    # 疑似（含 likely/speculative）
    "likely": "needs_validation", "suspected": "needs_validation",
    "probable": "needs_validation", "speculative": "needs_validation",
    "possible": "needs_validation", "needs_validation": "needs_validation",
    # 未验证
    "unverified": "untested", "untested": "untested",
    "unknown": "untested", "pending": "untested",
    # 已排除
    "rejected": "rejected", "false_positive": "rejected",
    "excluded": "rejected", "refuted": "rejected",
}

# 复合值关键词匹配优先级
_CONF_SCAN = ("confirmed", "verified", "rejected", "false_positive", "likely",
              "speculative", "suspected", "possible", "probable",
              "unverified", "untested", "unknown")


def normalize_confidence(raw):
    """将各类置信度写法归一化为 confirmed / needs_validation / untested / rejected。"""
    if not isinstance(raw, str):
        return "untested"
    low = raw.strip().lower()
    if not low:
        return "untested"
    if low in _CONF_ALIASES:
        return _CONF_ALIASES[low]
    for kw in _CONF_SCAN:
        if kw in low:
            return _CONF_ALIASES[kw]
    return "untested"


def finding_id(finding):
    """计算 finding_id：优先 validate._finding_id，不可用时回退自带 id 字段。"""
    if not isinstance(finding, dict):
        return None
    if _validate is not None and hasattr(_validate, "_finding_id"):
        try:
            return _validate._finding_id(finding)
        except Exception:                                        # noqa: BLE001
            pass
    own = finding.get("id")
    return own.strip() if isinstance(own, str) and own.strip() else None


def assert_map(records):
    """将审计中的 validation_assert 事件映射为 {finding_id: record}。"""
    out = {}
    for r in records or ():
        if not isinstance(r, dict) or r.get("event") != "validation_assert":
            continue
        fid = r.get("finding_id")
        if fid:
            out[fid] = r
    return out


def review_map(records):
    """将审计中的 validation_review 事件映射为 {finding_id: record}。"""
    out = {}
    for r in records or ():
        if not isinstance(r, dict) or r.get("event") != "validation_review":
            continue
        fid = r.get("finding_id")
        if fid:
            out[fid] = r
    return out


def assert_of(finding, amap):
    fid = finding_id(finding)
    return amap.get(fid) if (amap and fid) else None


def review_of(finding, rmap):
    fid = finding_id(finding)
    return rmap.get(fid) if (rmap and fid) else None


def classify(finding, amap, rmap):
    """返回 (state, counted)；counted 仅表示是否计入报告「发现」段。"""
    a = assert_of(finding, amap)
    rv = review_of(finding, rmap)

    # 结构化五档优先于审计事件；T2 归为 likely 线索，不计入发现。
    tier = str(finding.get("tier") or "") if isinstance(finding, dict) else ""
    if tier == "T2":
        return "likely", False
    if tier == "T3":
        # validation_review 反证优先于 T3。
        if rv is not None and str(rv.get("outcome") or "") == "refuted":
            return "refuted", False
        return "accepted", True

    # 无校验事件时回退模型自报 confidence。
    if a is None and rv is None:
        conf = normalize_confidence(finding.get("confidence"))
        if str(finding.get("verdict") or "").lower() == "rejected" or conf == "rejected":
            return "rejected", False
        if conf == "confirmed":
            return "accepted", True
        if conf == "needs_validation":
            # 无校验事件日志中的疑似项保持独立状态 suspected（counted=True）。
            return "suspected", True
        return "unverified", False

    # validation_review 结论优先于正向断言。
    if rv is not None:
        if (rv or {}).get("outcome") == "refuted":
            return "refuted", False
        return "evidence_insufficient", False

    if a is None:
        return "unverified", False
    if a.get("supported") is False:
        return "unjudged", False

    v = str(a.get("verdict") or "")
    if v in ("needs_validation", "evidence_insufficient"):
        return "evidence_insufficient", False
    if v == "refuted":
        return "refuted", False
    if v == "reject":
        return "rejected", False
    if v == "accept":
        # supported 非严格 True（内部异常）时归为 unjudged，不判 accepted。
        if a.get("supported") is not True:
            return "unjudged", False
        if a.get("passed") is False:
            return "evidence_insufficient", False
        return "accepted", True
    return "unjudged", False          # 未知状态保守不计入发现


if __name__ == "__main__":
    import json
    def _f(conf, **kw):
        d = {"technique": "T1190", "target": "/x", "title": "t", "confidence": conf}
        d.update(kw)
        return d
    cases = [
        ("legacy confirmed", _f("confirmed"), {}, {}, "accepted", True),
        ("legacy likely", _f("likely"), {}, {}, "suspected", True),
        ("legacy untested", _f("untested"), {}, {}, "unverified", False),
        ("legacy rejected", _f("rejected"), {}, {}, "rejected", False),
    ]
    fails = []
    for name, f, am, rm, want_s, want_c in cases:
        s, c = classify(f, am, rm)
        ok = (s == want_s and c == want_c)
        print("  %s %-22s → %-22s counted=%s" % ("✅" if ok else "❌", name, s, c))
        if not ok:
            fails.append(name)
    print("\n全部通过" if not fails else "\n%d 项失败" % len(fails))
    sys.exit(1 if fails else 0)
