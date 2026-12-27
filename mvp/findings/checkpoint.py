"""作业中途的发现落账（纯观察，不修改模型消息）。
仅写入 suspected（reported 由 finalize 正式落账写入），不额外调模型，
按稳定 key（technique + target + 参数名）去重。
"""

import json
import re

# 支持 mvp.findings.checkpoint 和项目现有的 findings.checkpoint 两种导入方式。
# 只有直接执行本文件时才补模块搜索路径；正常 import 不改全局路径、不碰文件系统。
if __name__ == "__main__" and not __package__:
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from .. import validate
    from . import ledger
except ImportError:
    import validate
    from findings import ledger


_CN_PARAM_RE = re.compile(
    r"([0-9A-Za-z_.\-\[\]一-鿿]+)\s*参数")
_QUERY_PARAM_RE = re.compile(
    r"(?:[?&]|^)\s*([A-Za-z_][A-Za-z0-9_.\-\[\]]*)\s*=", re.M)
_NAMED_PARAM_RE = re.compile(
    r"\b(?:param(?:eter)?|location)\s*[:=]?\s*"
    r"([A-Za-z_][A-Za-z0-9_.\-\[\]]*)", re.I)


def _normalize_part(value) -> str:
    """去掉标点、空白并转小写；Unicode 字母和数字保留。"""
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _as_text(value) -> str:
    """把 evidence 等结构转成可扫描文本，不让畸形值中断 checkpoint。"""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        try:
            return str(value)
        except Exception:
            return ""


def stable_key(finding: dict) -> str | None:
    """返回归一化的 ``technique|target|param``；三个部分都空时返回 None。

    参数名从 target/title/evidence 的「xxx 参数」、查询串和 parameter/location
    表述中提取；也读取结构化 finding 里直接给出的同名字段。
    """
    if not isinstance(finding, dict):
        raise ValueError("finding 必须是字典")

    technique = _normalize_part(finding.get("technique") or "")
    target = _normalize_part(finding.get("target") or "")
    params = set()

    # title 仅提供参数名而不整体参与 key，避免改写标题生成重复发现。
    for value in (finding.get("target"), finding.get("title"),
                  finding.get("evidence")):
        text = _as_text(value)
        for pattern in (_CN_PARAM_RE, _QUERY_PARAM_RE, _NAMED_PARAM_RE):
            params.update(match for match in pattern.findall(text) if match)

    for name in ("parameter", "param", "location"):
        value = finding.get(name)
        if isinstance(value, str):
            params.add(value)
        elif isinstance(value, (list, tuple)):
            params.update(item for item in value if isinstance(item, str))

    # 先归一化再集合去重，避免大小写差异产生重复参数项。
    normalized_params = sorted({_normalize_part(item) for item in params
                                if _normalize_part(item)})
    if not technique and not target and not normalized_params:
        return None
    return technique + "|" + target + "|" + ",".join(normalized_params)


def checkpoint_findings(log_path, round_no, content, *, audit_mod=None) -> dict:
    """从一轮模型输出里抽 finding 并尽力落账，只写 suspected，绝不抛业务异常。

    返回 {"found": int, "recorded": int, "skipped": int, "reason": str}。
    recorded 统计成功调用 record 的数量，包含被 record 幂等吸收的重复项。
    """
    result = {"found": 0, "recorded": 0, "skipped": 0, "reason": ""}
    errors = 0
    last_error = ""
    try:
        try:
            # 与 finalize 共用同一 finding 提取器。
            findings = validate._extract_findings(content)
            result["found"] = len(findings)
            for finding in findings:
                try:
                    if (not isinstance(finding, dict) or
                            not (finding.get("title") or finding.get("target"))):
                        result["skipped"] += 1
                        continue
                    key = stable_key(finding)
                    if key is None:
                        result["skipped"] += 1
                        continue
                    # 不做证据判定或状态流转；record 初始状态固定为 suspected。
                    ledger.record(log_path, finding, stable_key=key)
                    result["recorded"] += 1
                except Exception as exc:
                    # 单条坏 finding 或写盘失败不能毁掉整轮作业，其余发现仍继续。
                    result["skipped"] += 1
                    errors += 1
                    last_error = type(exc).__name__
        except Exception as exc:
            result["reason"] = "提取失败: " + type(exc).__name__

        if not result["reason"]:
            if errors:
                result["reason"] = "%d 条落账失败: %s" % (errors, last_error)
            elif not result["found"]:
                result["reason"] = "没有可提取的 finding"
            else:
                result["reason"] = "ok"
    except Exception as exc:
        # 兜底捕获统计异常，返回业务失败。
        result["reason"] = "checkpoint 失败: " + type(exc).__name__
    finally:
        if audit_mod is not None:
            try:
                audit_mod.log("checkpoint_findings", round=round_no,
                              found=result["found"], recorded=result["recorded"],
                              skipped=result["skipped"], reason=result["reason"])
            except Exception:
                # 审计是旁路，不能因审计写盘失败反过来影响主循环。
                pass
    return result


def checkpoint_summary(log_path) -> dict:
    """返回各状态条数；recoverable 是所有尚未 reported、崩溃后可补交的记录。"""
    records = ledger.all_records(log_path)
    summary = {"suspected": 0, "verified": 0, "reported": 0, "recoverable": 0}
    for item in records:
        state = item.get("state")
        if state in ("suspected", "verified", "reported"):
            summary[state] += 1
        if state != "reported":
            summary["recoverable"] += 1
    return summary


if __name__ == "__main__":
    import tempfile

    class _Audit:
        def __init__(self):
            self.events = []

        def log(self, event, **fields):
            self.events.append((event, fields))

    with tempfile.TemporaryDirectory() as tmp:
        import os

        log = os.path.join(tmp, "logs", "run.jsonl")
        finding = {
            "title": "ID 参数 SQL 注入",
            "target": "https://Demo.test/search?id=1",
            "technique": "T1059",
            "confidence": "confirmed",
            "evidence": {"note": "?id=1"},
            "note": "完整原文",
        }
        changed_title = dict(finding, title="id 参数，SQL 注入！")
        assert stable_key(finding) == stable_key(changed_title)
        assert stable_key({"title": "普通标题"}) is None

        content = json.dumps(finding, ensure_ascii=False)
        audit = _Audit()
        for _ in range(3):
            result = checkpoint_findings(log, 1, content, audit_mod=audit)
            assert result["found"] == 1 and result["recorded"] == 1
        records = ledger.all_records(log)
        assert len(records) == 1
        assert records[0]["state"] == "suspected"
        assert records[0]["finding"] == finding
        assert checkpoint_summary(log) == {
            "suspected": 1, "verified": 0, "reported": 0, "recoverable": 1}

        for bad_content in (None, "", "{bad json", 123, [], b"\xff"):
            assert isinstance(checkpoint_findings(
                log, 2, bad_content, audit_mod=audit), dict)
        assert len(audit.events) == 9

        fid = records[0]["fid"]
        assert ledger.transition(log, fid, "verified")["ok"]
        assert checkpoint_summary(log)["recoverable"] == 1
        assert ledger.transition(log, fid, "reported")["ok"]
        assert checkpoint_summary(log) == {
            "suspected": 0, "verified": 0, "reported": 1, "recoverable": 0}
