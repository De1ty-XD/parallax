#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""engagement 数据层的 Finding 持久化（导入时无 I/O）。
fid 复用 checkpoint.stable_key() 与 ledger 哈希算法；
status（账本轴）与 verdict（真实性轴）物理分离互不读写，evidence_ref 只存审计日志指针。
"""

import hashlib
import json
import os
import re
import time

if __name__ == "__main__" and not __package__:                   # noqa: SIM108
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from . import db as db_mod
except ImportError:
    import db as db_mod

# 兼容包内相对导入与顶层 findings 导入（直接运行或 PYTHONPATH=mvp）。
try:
    from ..findings import checkpoint as checkpoint_mod
    from ..findings import ledger as ledger_mod
except ImportError:
    from findings import checkpoint as checkpoint_mod
    from findings import ledger as ledger_mod

# 复用 ledger.STATES 保持账本状态单一定义。
STATUSES = ledger_mod.STATES
# 真实性轴与 validate.py 判定结果对齐。
VERDICTS = ("verified", "suspected", "insufficient",
            "needs_validation", "refuted", "unverified")
SEVERITIES = ("info", "low", "medium", "high", "critical")

# 仅匹配 log:<basename>#L<n>[-<m>]，禁止路径分隔符防穿越。
_EVIDENCE_RE = re.compile(
    r"^log:(?P<basename>[^#/\\]+)#L(?P<start>\d+)(?:-(?P<end>\d+))?$")


def fid_for(finding: dict) -> str:
    """计算与 ledger / checkpoint 一致的去重 fid。
    优先使用 checkpoint.stable_key(finding)，为空时回退归一化 title|target。
    """
    if not isinstance(finding, dict):
        raise ValueError("finding must be a dict")
    key = checkpoint_mod.stable_key(finding)
    if key is not None:
        raw = ledger_mod._normalized(key)
    else:
        title = finding.get("title", "") or ""
        target = finding.get("target", "") or ""
        if not isinstance(title, str) or not isinstance(target, str):
            raise ValueError("finding['title']/finding['target'] must be strings")
        raw = ledger_mod._normalized(title) + "|" + ledger_mod._normalized(target)
    return "fd-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def upsert(log_path, finding: dict, *, job_id, asset_id=None, status="suspected",
           verdict=None, evidence_ref, note=None, db=None) -> str:
    """按 fid_for(finding) 插入或撞库更新发现，返回 fid。
    evidence_ref 若非 None 须指向 log_path 对应日志；status 仅前进（允许跳级），verdict 仅在显式非 None 时覆盖。
    """
    try:
        path = os.fspath(log_path)
    except TypeError as exc:
        raise ValueError("log_path must be a path") from exc
    if not isinstance(path, str) or not path.strip():
        raise ValueError("log_path must be a non-empty string")
    if not isinstance(finding, dict):
        raise ValueError("finding must be a dict")
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")
    if asset_id is not None and not isinstance(asset_id, str):
        raise ValueError("asset_id must be a string or None")
    if status not in STATUSES:
        raise ValueError("status must be one of %s" % (STATUSES,))
    if verdict is not None and verdict not in VERDICTS:
        raise ValueError("verdict must be one of %s or None" % (VERDICTS,))
    if note is not None and not isinstance(note, str):
        raise ValueError("note must be a string or None")
    # 缺真实证据指针时保留 None，避免伪造 #L1。
    if evidence_ref is not None:
        if not isinstance(evidence_ref, str) or not evidence_ref.strip():
            raise ValueError("evidence_ref must be a non-empty string or None")
        evidence_ref = evidence_ref.strip()
        match = _EVIDENCE_RE.match(evidence_ref)
    else:
        match = None
    if evidence_ref is not None and not match:
        raise ValueError(
            "evidence_ref must look like 'log:<basename>#L<line>' or "
            "'log:<basename>#L<start>-<end>', got %r" % (evidence_ref,))
    expected_basename = os.path.basename(path)
    if match is not None and match.group("basename") != expected_basename:
        raise ValueError(
            "evidence_ref 指向 %r，但 log_path 的文件名是 %r —— 指针必须"
            "指向这次调用自己的审计日志"
            % (match.group("basename"), expected_basename))

    title = finding.get("title") or ""
    target = finding.get("target") or None
    severity = finding.get("severity")
    if not isinstance(title, str):
        raise ValueError("finding['title'] must be a string")
    if target is not None and not isinstance(target, str):
        raise ValueError("finding['target'] must be a string or None")
    if severity is not None and severity not in SEVERITIES:
        raise ValueError("finding['severity'] must be one of %s or None" % (SEVERITIES,))
    if not title.strip() and not (target and target.strip()):
        raise ValueError("finding 至少需要非空 title 或 target")

    fid = fid_for(finding)
    now = time.strftime("%Y-%m-%dT%H:%M:%S")

    conn, owned = db_mod._open(db)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO finding
                    (fid, job_id, asset_id, title, target, severity, status, verdict,
                     evidence_ref, note, first_seen, last_seen, seen_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(fid) DO UPDATE SET
                    job_id       = excluded.job_id,
                    asset_id     = excluded.asset_id,
                    title        = excluded.title,
                    target       = excluded.target,
                    severity     = excluded.severity,
                    evidence_ref = excluded.evidence_ref,
                    note         = excluded.note,
                    last_seen    = excluded.last_seen,
                    seen_count   = seen_count + 1,
                    verdict      = COALESCE(excluded.verdict, verdict),
                    status       = CASE
                                     WHEN status = 'reported' THEN 'reported'
                                     WHEN status = 'verified'
                                          AND excluded.status != 'reported' THEN 'verified'
                                     ELSE excluded.status
                                   END
                """,
                (fid, job_id, asset_id, title, target, severity, status, verdict,
                 evidence_ref, note, now, now),
            )
        return fid
    finally:
        if owned:
            conn.close()


def set_status(fid, status, *, db=None) -> dict:
    """严格单步推进账本状态（suspected → verified → reported），同状态幂等，非法状态或跳级/回退返回 ok=False。"""
    if status not in STATUSES:
        return {"ok": False, "reason": "unknown status"}
    conn, owned = db_mod._open(db)
    try:
        row = conn.execute("SELECT status FROM finding WHERE fid = ?", (fid,)).fetchone()
        if row is None:
            return {"ok": False, "reason": "unknown fid"}
        old_status = row["status"]
        old_idx, new_idx = STATUSES.index(old_status), STATUSES.index(status)
        if new_idx == old_idx:
            return {"ok": True, "fid": fid, "from": old_status, "to": status,
                    "changed": False}
        if new_idx != old_idx + 1:
            return {"ok": False,
                    "reason": "illegal transition: %s -> %s" % (old_status, status)}
        with conn:
            conn.execute(
                "UPDATE finding SET status = ?, last_seen = ? WHERE fid = ?",
                (status, time.strftime("%Y-%m-%dT%H:%M:%S"), fid),
            )
        return {"ok": True, "fid": fid, "from": old_status, "to": status,
                "changed": True}
    finally:
        if owned:
            conn.close()


def set_verdict(fid, verdict, *, db=None) -> dict:
    """设置真实性轴 verdict（无顺序限制）；与 set_status() 互不读写对方的列。"""
    if verdict not in VERDICTS:
        return {"ok": False, "reason": "unknown verdict"}
    conn, owned = db_mod._open(db)
    try:
        row = conn.execute("SELECT fid FROM finding WHERE fid = ?", (fid,)).fetchone()
        if row is None:
            return {"ok": False, "reason": "unknown fid"}
        with conn:
            conn.execute(
                "UPDATE finding SET verdict = ?, last_seen = ? WHERE fid = ?",
                (verdict, time.strftime("%Y-%m-%dT%H:%M:%S"), fid),
            )
        return {"ok": True, "fid": fid, "verdict": verdict}
    finally:
        if owned:
            conn.close()


def get(fid, db=None):
    if not isinstance(fid, str) or not fid.strip():
        raise ValueError("fid must be a non-empty string")
    conn, owned = db_mod._open(db)
    try:
        row = conn.execute("SELECT * FROM finding WHERE fid = ?", (fid,)).fetchone()
        return None if row is None else dict(row)
    finally:
        if owned:
            conn.close()


def list_for_job(job_id, limit=200, db=None, status=None):
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")
    if status is not None and status not in STATUSES:
        raise ValueError("status must be one of %s or None" % (STATUSES,))
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        if status is None:
            rows = conn.execute(
                "SELECT * FROM finding WHERE job_id = ? "
                "ORDER BY last_seen DESC LIMIT ?",
                (job_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM finding WHERE job_id = ? AND status = ? "
                "ORDER BY last_seen DESC LIMIT ?",
                (job_id, status, limit),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        if owned:
            conn.close()


def list_for_asset(asset_id, limit=200, db=None):
    if not isinstance(asset_id, str) or not asset_id.strip():
        raise ValueError("asset_id must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        rows = conn.execute(
            "SELECT * FROM finding WHERE asset_id = ? ORDER BY last_seen DESC LIMIT ?",
            (asset_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        if owned:
            conn.close()


def recent(limit=50, db=None):
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        rows = conn.execute(
            "SELECT * FROM finding ORDER BY last_seen DESC, fid DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        if owned:
            conn.close()


def stats(db=None):
    """按 status / verdict 计数，加总数。verdict 为 NULL 的行不计入 by_verdict。"""
    conn, owned = db_mod._open(db)
    try:
        result = {
            "by_status": {s: 0 for s in STATUSES},
            "by_verdict": {v: 0 for v in VERDICTS},
            "total": 0,
        }
        for row in conn.execute(
                "SELECT status, COUNT(*) AS n FROM finding GROUP BY status"):
            if row["status"] in result["by_status"]:
                result["by_status"][row["status"]] = row["n"]
        for row in conn.execute(
                "SELECT verdict, COUNT(*) AS n FROM finding "
                "WHERE verdict IS NOT NULL GROUP BY verdict"):
            if row["verdict"] in result["by_verdict"]:
                result["by_verdict"][row["verdict"]] = row["n"]
        result["total"] = sum(result["by_status"].values())
        return result
    finally:
        if owned:
            conn.close()


def resolve_evidence(log_dir, evidence_ref) -> dict:
    """将 evidence_ref 解析回审计日志中的对应行/段（只读，永不抛异常）。"""
    try:
        if evidence_ref is None:
            return {"ok": False,
                    "reason": "no evidence pointer recorded（这条 finding 没有真实证据指针）"}
        if not isinstance(evidence_ref, str) or not evidence_ref.strip():
            return {"ok": False, "reason": "evidence_ref must be a non-empty string"}
        match = _EVIDENCE_RE.match(evidence_ref.strip())
        if not match:
            return {"ok": False,
                    "reason": "malformed evidence_ref: %r" % (evidence_ref,)}
        # 二次 basename 防护，杜绝路径穿越。
        basename = os.path.basename(match.group("basename"))
        if not basename or basename in (".", ".."):
            return {"ok": False, "reason": "invalid basename in evidence_ref"}
        start = int(match.group("start"))
        end = int(match.group("end")) if match.group("end") else start
        if start < 1 or end < start:
            return {"ok": False, "reason": "invalid line range in evidence_ref"}

        try:
            log_dir_path = os.fspath(log_dir)
        except TypeError:
            return {"ok": False, "reason": "log_dir must be a path"}
        path = os.path.join(log_dir_path, basename)

        if not os.path.isfile(path):
            return {"ok": False, "reason": "log file not found", "path": path}
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError as exc:
            return {"ok": False, "reason": "could not read log file: %s" % (exc,),
                    "path": path}

        total = len(lines)
        if start > total:
            return {"ok": False, "path": path,
                    "reason": "line %d out of range (file has %d lines)"
                              % (start, total)}

        entries = []
        for lineno in range(start, min(end, total) + 1):
            raw = lines[lineno - 1]
            try:
                parsed = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                entries.append({"line": lineno, "ok": False,
                                "reason": "invalid JSON on line %d: %s"
                                          % (lineno, exc)})
                continue
            entries.append({"line": lineno, "ok": True, "record": parsed})

        if end == start:
            only = entries[0]
            result = {"ok": only["ok"], "path": path, "line": start}
            if only["ok"]:
                result["record"] = only["record"]
            else:
                result["reason"] = only["reason"]
            return result

        return {"ok": all(e["ok"] for e in entries), "path": path,
                "start": start, "end": min(end, total), "lines": entries,
                "truncated": end > total}
    except Exception as exc:                       # 兜底捕获，不向上抛异常
        return {"ok": False,
                "reason": "resolve_evidence internal error: %s: %s"
                          % (type(exc).__name__, exc)}


if __name__ == "__main__":
    import tempfile

    ran = []

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "e.db"))
        log = os.path.join(tmp, "run.jsonl")
        log_lines = [
            json.dumps({"ts": "2026-01-01T00:00:00", "event": "tool_call",
                        "tool": "http_probe", "ok": True,
                        "args": {"url": "http://10.0.0.5:8093/admin"}},
                       ensure_ascii=False),
            "not json at all",
            json.dumps({"ts": "2026-01-01T00:00:01", "event": "job_start"},
                       ensure_ascii=False),
        ]
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("\n".join(log_lines) + "\n")

        finding = {
            "title": "ID 参数 SQL 注入",
            "target": "https://Demo.test/search?id=1",
            "technique": "T1059",
            "confidence": "confirmed",
            "severity": "high",
            "evidence": {"note": "?id=1"},
            "note": "完整原文",
        }

        changed_title = dict(finding, title="id 参数，SQL 注入！")
        fid1, fid2 = fid_for(finding), fid_for(changed_title)
        assert fid1 == fid2, (fid1, fid2)
        ran.append("1. fid_for 对标题标点变化稳定")
        print("OK:", ran[-1])

        stable_log = os.path.join(tmp, "stable.jsonl")
        key = checkpoint_mod.stable_key(finding)
        assert key is not None
        ledger_fid = ledger_mod.record(stable_log, finding, stable_key=key)
        assert fid_for(finding) == ledger_fid, (fid_for(finding), ledger_fid)

        plain_finding = {"title": "普通标题", "note": "x"}
        assert checkpoint_mod.stable_key(plain_finding) is None
        plain_log = os.path.join(tmp, "plain.jsonl")
        plain_fid = ledger_mod.record(plain_log, plain_finding)   # 无 stable_key 时的回退算法
        assert fid_for(plain_finding) == plain_fid, (fid_for(plain_finding), plain_fid)
        ran.append("2. fid_for 与 ledger.record() 两条路径（有/无 stable_key）算法一致")
        print("OK:", ran[-1])

        ev_ref = "log:run.jsonl#L1"
        fid = upsert(log, finding, job_id="job-aaa", evidence_ref=ev_ref,
                     verdict="unverified", db=conn)
        assert fid == fid1
        row1 = get(fid, db=conn)
        assert row1["seen_count"] == 1 and row1["status"] == "suspected"
        upsert(log, finding, job_id="job-aaa", evidence_ref=ev_ref, db=conn)
        row2 = get(fid, db=conn)
        assert row2["seen_count"] == 2, row2
        assert row2["first_seen"] == row1["first_seen"]
        assert row2["status"] == "suspected"
        assert row2["verdict"] == "unverified"
        ran.append("3. upsert 幂等累加 seen_count，保留 first_seen/status/verdict")
        print("OK:", ran[-1])

        r_same = set_status(fid, "suspected", db=conn)
        assert r_same == {"ok": True, "fid": fid, "from": "suspected",
                          "to": "suspected", "changed": False}
        r_skip = set_status(fid, "reported", db=conn)
        assert r_skip["ok"] is False, r_skip
        r_fwd = set_status(fid, "verified", db=conn)
        assert r_fwd["ok"] is True and r_fwd["changed"] is True
        r_back = set_status(fid, "suspected", db=conn)
        assert r_back["ok"] is False, r_back
        r_fwd2 = set_status(fid, "reported", db=conn)
        assert r_fwd2["ok"] is True
        r_back2 = set_status(fid, "verified", db=conn)
        assert r_back2["ok"] is False, r_back2
        assert get(fid, db=conn)["status"] == "reported"
        ran.append("4. set_status 前进 ok，后退/跳级拒绝，同状态幂等")
        print("OK:", ran[-1])

        before_status = get(fid, db=conn)["status"]
        sv = set_verdict(fid, "refuted", db=conn)
        assert sv["ok"] is True
        after = get(fid, db=conn)
        assert after["verdict"] == "refuted"
        assert after["status"] == before_status == "reported"
        ran.append("5. set_verdict 改变 verdict 时 status 完全不受影响")
        print("OK:", ran[-1])

        final = get(fid, db=conn)
        assert final["status"] == "reported" and final["verdict"] == "refuted"
        ran.append("6. verdict=refuted 与 status=reported 可以共存")
        print("OK:", ran[-1])

        long_body = "X" * 5000 + "RESPONSE_BODY_SECRET_TOKEN"
        finding2 = {"title": "另一个发现", "target": "http://host2/x",
                    "technique": "T1190", "evidence": {"body": long_body}}
        fid3 = upsert(log, finding2, job_id="job-bbb",
                      evidence_ref="log:run.jsonl#L1",
                      note="short note only", db=conn)
        row3 = get(fid3, db=conn)
        dumped = json.dumps(row3, ensure_ascii=False)
        assert "RESPONSE_BODY_SECRET_TOKEN" not in dumped, "证据原文泄漏进了存储"
        assert long_body not in dumped
        ran.append("7. evidence_ref 是指针，finding 行不含证据原文（即使 finding 带长 body）")
        print("OK:", ran[-1])

        good = resolve_evidence(tmp, "log:run.jsonl#L1")
        assert good["ok"] is True and good["record"]["event"] == "tool_call"
        bad_line = resolve_evidence(tmp, "log:run.jsonl#L2")
        assert bad_line["ok"] is False and "JSON" in bad_line["reason"]
        missing_file = resolve_evidence(tmp, "log:nope.jsonl#L1")
        assert missing_file["ok"] is False and "not found" in missing_file["reason"]
        out_of_range = resolve_evidence(tmp, "log:run.jsonl#L999")
        assert out_of_range["ok"] is False and "out of range" in out_of_range["reason"]
        malformed = resolve_evidence(tmp, "not-a-ref")
        assert malformed["ok"] is False
        traversal = resolve_evidence(tmp, "log:../secret#L1")
        assert traversal["ok"] is False
        for bad_input in (None, 123, "", [], {}):
            r = resolve_evidence(tmp, bad_input)
            assert isinstance(r, dict) and r["ok"] is False, r
        multi = resolve_evidence(tmp, "log:run.jsonl#L1-3")
        assert multi["ok"] is False
        assert multi["lines"][0]["ok"] is True and multi["lines"][1]["ok"] is False
        ran.append("8. resolve_evidence 结构化处理缺文件/越界/坏JSON/路径穿越，不抛异常")
        print("OK:", ran[-1])

        fid4 = upsert(log, {"title": "三号发现", "target": "http://host3/y"},
                      job_id="job-ccc", asset_id="ast-zzz",
                      evidence_ref="log:run.jsonl#L1", db=conn)
        assert len(list_for_asset("ast-zzz", db=conn)) == 1
        assert len(list_for_job("job-aaa", db=conn)) == 1
        assert len(list_for_job("job-aaa", status="reported", db=conn)) == 1
        assert len(list_for_job("job-aaa", status="suspected", db=conn)) == 0
        assert len(recent(db=conn)) == 3
        s = stats(db=conn)
        assert s["total"] == 3
        assert s["by_status"]["reported"] == 1
        assert s["by_verdict"]["refuted"] == 1

        conn.close()

    import subprocess
    import sys

    with tempfile.TemporaryDirectory() as tmp:
        would_be_db = os.path.join(tmp, "nope.db")
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env = dict(os.environ)
        env["FX_ENGAGEMENT_DB"] = would_be_db
        env["PYTHONPATH"] = os.path.join(repo_root, "mvp")
        proc = subprocess.run(
            [sys.executable, "-c", "import engagement.findings"],
            cwd=repo_root, env=env, capture_output=True, text=True,
        )
        assert proc.returncode == 0, "import 失败: %s" % proc.stderr
        assert not os.path.exists(would_be_db), "import 创建了库文件"
    ran.append("10. import 无副作用")
    print("OK:", ran[-1])

    print("findings.py 自测: %d 项通过" % len(ran))
