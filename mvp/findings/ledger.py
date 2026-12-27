"""按运行日志分文件的发现账本；导入时不创建目录或文件。"""

import hashlib
import json
import os
import re
import time

STATES = ("suspected", "verified", "reported")


def ledger_path(log_path: str) -> str:
    """把日志路径映射到 logs/findings 子目录中的同名 JSONL 文件。"""
    try:
        path = os.fspath(log_path)
    except TypeError as exc:
        raise ValueError("log_path 必须是 .jsonl 文件路径") from exc
    if not isinstance(path, str) or not path.endswith(".jsonl"):
        raise ValueError("log_path 必须是 .jsonl 文件路径")
    name = os.path.basename(path)
    if name[:-len(".jsonl")] in ("", ".", ".."):
        raise ValueError("log_path 的文件名无效")
    # 独立子目录，避免扫描 logs/*.jsonl 的组件误读发现账本。
    return os.path.join(os.path.dirname(path), "findings", name)


def _read_records(path) -> list:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except FileNotFoundError:
        return []
    records = []
    for lineno, line in enumerate(lines, 1):
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            # 遇到坏行拒绝后续写入，避免静默丢记录。
            raise ValueError(f"账本第 {lineno} 行不是合法 JSON") from exc
        if not isinstance(record, dict):
            raise ValueError(f"账本第 {lineno} 行不是 JSON 对象")
        records.append(record)
    return records


def _normalized(value) -> str:
    # fid 忽略大小写和空白差异以稳定幂等。
    return re.sub(r"\s+", " ", value.strip().lower())


def _atomic_write(path, records) -> None:
    payload = "".join(
        json.dumps(record, ensure_ascii=False) + "\n" for record in records)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        handle.write(payload)
    os.replace(tmp_path, path)


def record(log_path, finding: dict, *, stable_key=None) -> str:
    """幂等追加一条 suspected 发现；stable_key 缺省时回退 title|target 算法。"""
    path = ledger_path(log_path)
    if not isinstance(finding, dict):
        raise ValueError("finding 必须是字典")
    if stable_key is not None and (
            not isinstance(stable_key, str) or not stable_key.strip()):
        raise ValueError("stable_key 必须是非空字符串或 None")
    title = finding.get("title", "") or ""
    target = finding.get("target", "") or ""
    note = finding.get("note", "") or ""
    if not all(isinstance(value, str) for value in (title, target, note)):
        raise ValueError("title、target、note 必须是字符串")
    normalized_title, normalized_target = _normalized(title), _normalized(target)
    if not normalized_title and not normalized_target:
        raise ValueError("finding 至少需要非空 title 或 target")
    # 提供 stable_key 时使用业务稳定键，否则回退 title|target。
    raw = (_normalized(stable_key) if stable_key is not None
           else normalized_title + "|" + normalized_target)
    fid = "fd-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    records = _read_records(path)
    if any(item.get("fid") == fid for item in records):
        return fid
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    item = {"ts": now, "fid": fid, "state": "suspected", "title": title,
            "target": target, "note": note, "finding": finding,
            "hist": [{"ts": now, "to": "suspected"}]}
    # 首条记录保留完整 finding 原文。
    # 仅此写入点创建目录；路径计算、读取与 import 无副作用。
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    return fid


def transition(log_path, fid, to_status, note="") -> dict:
    """执行相邻状态的单向流转；非法流转返回 ok=False，坏 JSON 则拒绝写。"""
    path = ledger_path(log_path)
    if not isinstance(fid, str) or not fid.strip():
        raise ValueError("fid 必须是非空字符串")
    if not isinstance(to_status, str) or not isinstance(note, str):
        raise ValueError("to_status 和 note 必须是字符串")
    if to_status not in STATES:
        return {"ok": False, "reason": "unknown status"}

    # 先完整解析再改写，防止坏行在写入 tmp 前被忽略。
    records = _read_records(path)
    item = next((entry for entry in records if entry.get("fid") == fid), None)
    if item is None:
        return {"ok": False, "reason": "unknown fid"}
    old_status = item.get("state")
    if (old_status not in STATES or
            STATES.index(to_status) != STATES.index(old_status) + 1):
        return {"ok": False, "reason": f"illegal transition: {old_status} -> {to_status}"}

    hist = item.setdefault("hist", [])
    if not isinstance(hist, list):
        raise ValueError("账本 hist 字段不是列表")
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    item["state"] = to_status
    if note:
        item["note"] = note
    hist.append({"ts": now, "to": to_status})
    # 整体原子重写，避免增量改行导致截断或错位。
    _atomic_write(path, records)
    return {"ok": True, "fid": fid, "from": old_status,
            "to": to_status, "record": item}


def pending(log_path) -> list:
    """返回所有尚未 reported 的发现；账本不存在时返回空列表。"""
    path = ledger_path(log_path)
    return [item for item in _read_records(path) if item.get("state") != "reported"]


def all_records(log_path) -> list:
    """返回账本全部记录，供调试和报告使用；不存在时返回空列表。"""
    return _read_records(ledger_path(log_path))


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "logs", "run.jsonl")
        path = ledger_path(log)
        assert os.path.basename(os.path.dirname(path)) == "findings"
        finding = {"title": "SQLi", "target": "demo", "note": "first"}
        fid = record(log, finding)
        assert record(log, finding) == fid
        assert len(all_records(log)) == 1
        assert all_records(log)[0]["finding"] == finding
        # 兼容无 stable_key 的 title|target fid。
        legacy_raw = _normalized(finding["title"]) + "|" + _normalized(finding["target"])
        assert fid == "fd-" + hashlib.sha1(legacy_raw.encode("utf-8")).hexdigest()[:12]
        assert not transition(log, fid, "reported")["ok"]
        assert transition(log, fid, "verified", "confirmed")["ok"]
        assert len(pending(log)) == 1
        assert transition(log, fid, "reported")["ok"]
        assert pending(log) == []
        assert not transition(log, fid, "verified")["ok"]

        stable_log = os.path.join(tmp, "logs", "stable.jsonl")
        stable_finding = dict(finding, technique="T1059", evidence={"call": 7})
        stable_fid = record(stable_log, stable_finding, stable_key="T1059|Demo|id")
        assert record(stable_log, dict(stable_finding, title="改写"),
                      stable_key="t1059 | demo | id") == stable_fid
        assert len(all_records(stable_log)) == 1
        assert all_records(stable_log)[0]["finding"] == stable_finding
        for bad_key in ("", "   ", 123):
            try:
                record(stable_log, stable_finding, stable_key=bad_key)
                raise AssertionError("空或非字符串 stable_key 应报错")
            except ValueError:
                pass

        bad_log = os.path.join(tmp, "logs", "bad.jsonl")
        bad_fid = record(bad_log, {"title": "bad"})
        bad_path = ledger_path(bad_log)
        with open(bad_path, "a", encoding="utf-8") as handle:
            handle.write("not json\n")
        with open(bad_path, "rb") as handle:
            before = handle.read()
        try:
            transition(bad_log, bad_fid, "verified")
            raise AssertionError("坏 JSON 应拒绝重写")
        except ValueError:
            pass
        with open(bad_path, "rb") as handle:
            assert handle.read() == before
        try:
            ledger_path("run.log")
            raise AssertionError("非 .jsonl 应报错")
        except ValueError:
            pass
