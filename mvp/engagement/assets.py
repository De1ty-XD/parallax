#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""engagement 数据层的 Asset upsert 与查询（导入时无 I/O）。
以归一化 identity 跨作业去重 host / endpoint / credential / technology；
只存身份与元数据，不存证据原文，credential 落库前剥离口令。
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

ASSET_TYPES = ("host", "endpoint", "credential", "technology")
_STATES = ("observed", "confirmed")


def _cut_before_any(text: str, markers) -> str:
    """在最早出现的标记处截断。"""
    cut = len(text)
    for marker in markers:
        pos = text.find(marker)
        if pos != -1:
            cut = min(cut, pos)
    return text[:cut]


def _strip_scheme(text: str) -> str:
    """去掉 "http://" 这类前缀。只做这一件事，不引 urllib。"""
    idx = text.find("://")
    if idx != -1 and all(c.isalnum() or c in "+-." for c in text[:idx]):
        return text[idx + len("://"):]
    return text


def normalize(type_: str, value: str) -> str:
    """构造资产去重 identity（host / endpoint / credential / technology）。
    credential 永不含口令；未知类型或空值抛 ValueError。
    """
    if type_ not in ASSET_TYPES:
        raise ValueError("unknown asset type: %r" % (type_,))
    if not isinstance(value, str) or not value.strip():
        raise ValueError("value must be a non-empty string")
    value = value.strip()

    if type_ == "host":
        stripped = _strip_scheme(value)
        stripped = _cut_before_any(stripped, ("/", "?", "#"))
        if not stripped:
            raise ValueError("host value has no host part")
        return "host:" + stripped.lower()

    if type_ == "endpoint":
        stripped = _strip_scheme(value)
        stripped = _cut_before_any(stripped, ("?", "#"))
        if not stripped:
            raise ValueError("endpoint value has no host/path part")
        return "endpoint:" + stripped.lower()

    if type_ == "credential":
        # 仅保留用户名；口令不落库。
        username = value.split(":", 1)[0].strip()
        if not username:
            raise ValueError("credential value is missing a username")
        return "credential:" + username.lower()

    return "technology:" + value.lower()


def _identity_to_id(identity: str) -> str:
    return "ast-" + hashlib.sha1(identity.encode("utf-8")).hexdigest()[:12]


def upsert(type_, value, *, state="observed", job_id=None, at=None, db=None) -> str:
    """插入新资产或按 (type, identity) 撞库更新，返回 asset id。
    state 仅由 observed 单向升至 confirmed，first_seen/first_job_id 保持不变。
    """
    if state not in _STATES:
        raise ValueError("state must be one of %s" % (_STATES,))
    if job_id is not None and not isinstance(job_id, str):
        raise ValueError("job_id must be a string or None")
    identity = normalize(type_, value)
    # credential 的 value 同样只保留用户名，防止明文口令落库。
    if type_ == "credential":
        value = value.split(":", 1)[0].strip()
    asset_id = _identity_to_id(identity)
    now = at or time.strftime("%Y-%m-%dT%H:%M:%S")

    conn, owned = db_mod._open(db)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO asset
                    (id, type, identity, value, state, first_seen, last_seen,
                     first_job_id, last_job_id, seen_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(type, identity) DO UPDATE SET
                    value = excluded.value,
                    last_seen = excluded.last_seen,
                    last_job_id = excluded.last_job_id,
                    seen_count = seen_count + 1,
                    state = CASE WHEN state = 'confirmed'
                                 THEN 'confirmed' ELSE excluded.state END
                """,
                (asset_id, type_, identity, value, state, now, now, job_id, job_id),
            )
        return asset_id
    finally:
        if owned:
            conn.close()


def get(asset_id, db=None):
    if not isinstance(asset_id, str) or not asset_id.strip():
        raise ValueError("asset_id must be a non-empty string")
    conn, owned = db_mod._open(db)
    try:
        row = conn.execute("SELECT * FROM asset WHERE id = ?", (asset_id,)).fetchone()
        return None if row is None else dict(row)
    finally:
        if owned:
            conn.close()


def list_by_type(type_, limit=50, state=None, db=None):
    if type_ not in ASSET_TYPES:
        raise ValueError("unknown asset type: %r" % (type_,))
    if state is not None and state not in _STATES:
        raise ValueError("state must be one of %s or None" % (_STATES,))
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        if state is None:
            rows = conn.execute(
                "SELECT * FROM asset WHERE type = ? ORDER BY last_seen DESC LIMIT ?",
                (type_, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM asset WHERE type = ? AND state = ? "
                "ORDER BY last_seen DESC LIMIT ?",
                (type_, state, limit),
            ).fetchall()
        return [dict(row) for row in rows]
    finally:
        if owned:
            conn.close()


def seen_in_job(job_id, limit=100, db=None):
    """查询 first_job_id 或 last_job_id 为该作业的资产。
    仅记录首尾两次 job_id，不包含中间作业的完整成员历史。
    """
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        rows = conn.execute(
            """SELECT * FROM asset WHERE first_job_id = ? OR last_job_id = ?
               ORDER BY last_seen DESC LIMIT ?""",
            (job_id, job_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        if owned:
            conn.close()


def known(identity, db=None):
    """按归一化 identity 查资产（比如 normalize() 的返回值）。"""
    if not isinstance(identity, str) or not identity.strip():
        raise ValueError("identity must be a non-empty string")
    conn, owned = db_mod._open(db)
    try:
        row = conn.execute("SELECT * FROM asset WHERE identity = ?",
                           (identity,)).fetchone()
        return None if row is None else dict(row)
    finally:
        if owned:
            conn.close()


def stats(db=None):
    """按 type / state 计数，加一个总数。"""
    conn, owned = db_mod._open(db)
    try:
        result = {
            "by_type": {t: 0 for t in ASSET_TYPES},
            "by_state": {s: 0 for s in _STATES},
            "total": 0,
        }
        for row in conn.execute("SELECT type, COUNT(*) AS n FROM asset GROUP BY type"):
            if row["type"] in result["by_type"]:
                result["by_type"][row["type"]] = row["n"]
        for row in conn.execute("SELECT state, COUNT(*) AS n FROM asset GROUP BY state"):
            if row["state"] in result["by_state"]:
                result["by_state"][row["state"]] = row["n"]
        result["total"] = sum(result["by_type"].values())
        return result
    finally:
        if owned:
            conn.close()


if __name__ == "__main__":
    import tempfile

    ran = []

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "e.db"))

        id1 = upsert("host", "http://127.0.0.1:8093/admin", job_id="job-aaa",
                     at="2026-01-01T00:00:00", db=conn)
        id2 = upsert("host", "127.0.0.1:8093", job_id="job-bbb",
                     at="2026-01-02T00:00:00", db=conn)
        assert id1 == id2
        row = get(id1, db=conn)
        assert row["seen_count"] == 2, row
        assert row["first_seen"] == "2026-01-01T00:00:00"
        assert row["last_seen"] == "2026-01-02T00:00:00"
        assert row["first_job_id"] == "job-aaa" and row["last_job_id"] == "job-bbb"
        ran.append("4. upsert 累加 seen_count/更新 last_seen，保留 first_seen/first_job_id")
        print("OK:", ran[-1])

        upsert("host", "127.0.0.1:8093", state="confirmed", db=conn)
        assert get(id1, db=conn)["state"] == "confirmed"
        upsert("host", "127.0.0.1:8093", state="observed", db=conn)
        assert get(id1, db=conn)["state"] == "confirmed"
        ran.append("5. state 永不降级（confirmed 保持 confirmed）")
        print("OK:", ran[-1])

        cred_identity = normalize("credential", "admin:S3cretPW!")
        assert cred_identity == "credential:admin", cred_identity
        assert "s3cretpw" not in cred_identity.lower()
        upsert("credential", "admin:S3cretPW!", db=conn)
        stored = known("credential:admin", db=conn)
        assert stored is not None
        # 确保存储记录的任意字段均不含口令。
        assert "s3cretpw" not in json.dumps(stored, ensure_ascii=False).lower(), \
            "口令泄漏进了存储: %r" % (stored,)
        ran.append("6. credential identity 去掉口令（且库里没有明文口令）")
        print("OK:", ran[-1])

        for args in (("bogus", "x"), ("host", ""), ("host", "   ")):
            try:
                normalize(*args)
                raise AssertionError("期望 ValueError: %r" % (args,))
            except ValueError:
                pass
        ran.append("7. normalize() 对未知类型 / 空值抛 ValueError")
        print("OK:", ran[-1])

        found = known("host:127.0.0.1:8093", db=conn)
        assert found is not None and found["id"] == id1
        assert known("host:does-not-exist", db=conn) is None
        ran.append("8. known() 按 identity 查到 / 缺席返回 None")
        print("OK:", ran[-1])

        assert normalize("endpoint", "https://EX.com:8080/A/b?x=1#frag") \
            == "endpoint:ex.com:8080/a/b"
        assert normalize("technology", "Nginx:1.18.0") == "technology:nginx:1.18.0"

        s = stats(db=conn)
        assert s["total"] == 2
        assert s["by_type"]["host"] == 1 and s["by_type"]["credential"] == 1

        conn.close()

    print("assets.py 自测: %d 项通过" % len(ran))
