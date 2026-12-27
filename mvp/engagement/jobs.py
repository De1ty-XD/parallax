#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""engagement 数据层的 Job CRUD（导入时无 I/O）。
以审计日志路径（log_path）索引每次作业的元数据，不读写日志内容。
"""

import hashlib
import json
import os
import time

if __name__ == "__main__" and not __package__:                   # noqa: SIM108
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from . import db as db_mod
except ImportError:
    import db as db_mod

_OUTCOMES = ("running", "done", "failed", "timeout", "aborted")


def job_id_for(log_path: str) -> str:
    """确定性 id："job-" + sha1(abspath(log_path))[:12]。

    归一化成绝对路径，意味着同一份日志用 "logs/x.jsonl" 从两个不同 cwd
    引用时，仍然映射到同一个 job。
    """
    try:
        path = os.fspath(log_path)
    except TypeError as exc:
        raise ValueError("log_path must be a path") from exc
    if not isinstance(path, str) or not path.strip():
        raise ValueError("log_path must be a non-empty string")
    normalized = os.path.abspath(path)
    return "job-" + hashlib.sha1(normalized.encode("utf-8")).hexdigest()[:12]


def _row(row) -> dict:
    data = dict(row)
    data["scope"] = json.loads(data["scope"]) if data.get("scope") else []
    return data


def upsert(run_dir_or_log: str, *, target, scope=None, goal=None,
           started_at=None, db=None) -> str:
    """按 log_path 插入或更新作业行，返回 job id。
    参数 run_dir_or_log 仅按审计日志路径索引；重复调用仅刷新 target/scope/goal。
    """
    try:
        log_path = os.fspath(run_dir_or_log)
    except TypeError as exc:
        raise ValueError("run_dir_or_log must be a path") from exc
    if not isinstance(log_path, str) or not log_path.strip():
        raise ValueError("run_dir_or_log must be a non-empty string")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    if scope is not None and not isinstance(scope, (list, tuple)):
        raise ValueError("scope must be a list of hosts or None")
    if goal is not None and not isinstance(goal, str):
        raise ValueError("goal must be a string or None")

    log_path = os.path.abspath(log_path)
    job_id = job_id_for(log_path)
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    started = started_at or now
    scope_json = json.dumps(list(scope) if scope else [], ensure_ascii=False)

    conn, owned = db_mod._open(db)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO job
                    (id, target, scope, goal, started_at, outcome, log_path, created_at)
                VALUES (?, ?, ?, ?, ?, 'running', ?, ?)
                ON CONFLICT(log_path) DO UPDATE SET
                    target = excluded.target,
                    scope = excluded.scope,
                    goal = excluded.goal
                """,
                (job_id, target, scope_json, goal, started, log_path, now),
            )
        return job_id
    finally:
        if owned:
            conn.close()


def finish(log_path, *, outcome, ended_at=None, rounds=None, db=None) -> dict:
    """写 ended_at + outcome（可选 rounds）。返回带 ok=True 的行 dict；
    未知 log_path 返回 {"ok": False, "reason": ...}。
    """
    if outcome not in _OUTCOMES:
        raise ValueError("outcome must be one of %s" % (_OUTCOMES,))
    if rounds is not None and (not isinstance(rounds, int)
                               or isinstance(rounds, bool) or rounds < 0):
        raise ValueError("rounds must be a non-negative int or None")
    try:
        path = os.path.abspath(os.fspath(log_path))
    except TypeError as exc:
        raise ValueError("log_path must be a path") from exc

    conn, owned = db_mod._open(db)
    try:
        existing = conn.execute(
            "SELECT 1 FROM job WHERE log_path = ?", (path,)).fetchone()
        if existing is None:
            return {"ok": False, "reason": "unknown log_path"}
        ended = ended_at or time.strftime("%Y-%m-%dT%H:%M:%S")
        with conn:
            conn.execute(
                """UPDATE job SET outcome = ?, ended_at = ?,
                   rounds = COALESCE(?, rounds) WHERE log_path = ?""",
                (outcome, ended, rounds, path),
            )
        row = conn.execute("SELECT * FROM job WHERE log_path = ?", (path,)).fetchone()
        result = _row(row)
        result["ok"] = True
        return result
    finally:
        if owned:
            conn.close()


def get(log_path, db=None):
    """返回这个 log_path 的作业行，从没 upsert 过则返回 None。"""
    try:
        path = os.path.abspath(os.fspath(log_path))
    except TypeError as exc:
        raise ValueError("log_path must be a path") from exc
    conn, owned = db_mod._open(db)
    try:
        row = conn.execute("SELECT * FROM job WHERE log_path = ?", (path,)).fetchone()
        return None if row is None else _row(row)
    finally:
        if owned:
            conn.close()


def recent(limit=20, db=None):
    """最近开始的作业，新的在前。"""
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        rows = conn.execute(
            "SELECT * FROM job ORDER BY started_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row(row) for row in rows]
    finally:
        if owned:
            conn.close()


def for_target(target, limit=20, db=None):
    """这个 target（精确匹配）跑过的作业，新的在前。"""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        rows = conn.execute(
            "SELECT * FROM job WHERE target = ? "
            "ORDER BY started_at DESC, id DESC LIMIT ?",
            (target, limit),
        ).fetchall()
        return [_row(row) for row in rows]
    finally:
        if owned:
            conn.close()


if __name__ == "__main__":
    import tempfile

    ran = []

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "e.db"))
        log = os.path.join(tmp, "run1.jsonl")

        id1 = upsert(log, target="10.0.0.5", scope=["10.0.0.5"], goal="recon", db=conn)
        id2 = upsert(log, target="10.0.0.5", scope=["10.0.0.5", "10.0.0.6"], db=conn)
        assert id1 == id2 == job_id_for(log)
        rows = conn.execute("SELECT COUNT(*) FROM job").fetchone()[0]
        assert rows == 1, "期望 1 行，得到 %d" % rows
        row = get(log, db=conn)
        assert row["scope"] == ["10.0.0.5", "10.0.0.6"]
        assert row["outcome"] == "running"
        ran.append("2. upsert 按 log_path 幂等")
        print("OK:", ran[-1])

        result = finish(log, outcome="done", rounds=7, db=conn)
        assert result["ok"] is True
        assert result["outcome"] == "done" and result["rounds"] == 7
        assert result["ended_at"]
        missing = finish(os.path.join(tmp, "nope.jsonl"), outcome="failed", db=conn)
        assert missing == {"ok": False, "reason": "unknown log_path"}
        ran.append("3. finish() 写 outcome/ended_at；未知路径 → ok:False")
        print("OK:", ran[-1])

        log2 = os.path.join(tmp, "run2.jsonl")
        upsert(log2, target="10.0.0.5", db=conn)
        assert len(for_target("10.0.0.5", db=conn)) == 2
        assert len(recent(db=conn)) == 2
        assert recent(limit=1, db=conn)[0]["log_path"] in (
            os.path.abspath(log), os.path.abspath(log2))

        conn.close()

    print("jobs.py 自测: %d 项通过" % len(ran))
