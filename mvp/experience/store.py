"""经验条目的持久化与召回闸门；本模块导入时不创建数据库。"""

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone

DB_PATH: str = os.environ.get("FX_EXP_DB", "mvp/experience/experience.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exp (
  id             TEXT PRIMARY KEY,
  title          TEXT NOT NULL,
  summary        TEXT NOT NULL,
  status         TEXT NOT NULL,
  technique      TEXT,
  target_kind    TEXT,
  preconditions  TEXT,
  fingerprint    TEXT NOT NULL,
  source         TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  verified_at    TEXT,
  verified_by    TEXT,
  reject_reason  TEXT,
  UNIQUE(fingerprint)
);
CREATE TABLE IF NOT EXISTS exp_evidence (
  exp_id  TEXT NOT NULL,
  seq     INTEGER NOT NULL,
  kind    TEXT NOT NULL,
  body    TEXT NOT NULL,
  PRIMARY KEY (exp_id, seq)
);
"""
_STATUSES = {"candidate", "verified", "rejected"}
_EVIDENCE_KINDS = {"audit_ref", "http_snippet", "command", "note"}
_NORMALIZE_RE = re.compile(r"[\W_]+")


def connect(db=None) -> sqlite3.Connection:
    """建库建表（幂等），返回设置了 sqlite3.Row 的连接。"""
    if isinstance(db, sqlite3.Connection):
        conn = db
    else:
        try:
            path = os.fspath(DB_PATH if db is None else db)
        except TypeError as exc:
            raise ValueError("db 必须是路径或 sqlite3.Connection") from exc
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def _open(db):
    if isinstance(db, sqlite3.Connection):
        return db, False
    return connect(db), True


def _prepare_evidence(evidence):
    if evidence is None:
        return []
    if not isinstance(evidence, list):
        raise ValueError("evidence 必须是字典列表或 None")
    prepared = []
    for item in evidence:
        if not isinstance(item, dict):
            raise ValueError("每条 evidence 必须是字典")
        kind, body = item.get("kind"), item.get("body")
        if kind not in _EVIDENCE_KINDS or not isinstance(body, str):
            raise ValueError("evidence 的 kind 或 body 无效")
        # 按 UTF-8 截断至 8KB 字节上限。
        body = body.encode("utf-8")[:8192].decode("utf-8", errors="ignore")
        prepared.append((kind, body))
    return prepared


def _row_dict(row):
    return {
        "id": row["id"], "title": row["title"], "summary": row["summary"],
        "status": row["status"], "technique": row["technique"],
        "target_kind": row["target_kind"],
        "preconditions": json.loads(row["preconditions"] or "[]"),
        "source": row["source"], "created_at": row["created_at"],
        "verified_at": row["verified_at"], "verified_by": row["verified_by"],
        "reject_reason": row["reject_reason"],
        "evidence_count": row["evidence_count"],
    }


def add(title, summary, *, status="candidate", technique=None, target_kind=None,
        preconditions=None, evidence=None, source="agent", db=None) -> str:
    """写入一条经验并返回 id；指纹冲突时返回已有条目的 id。"""
    if not isinstance(title, str) or not title.strip():
        raise ValueError("title 必须是非空字符串")
    if not isinstance(summary, str) or not summary.strip():
        raise ValueError("summary 必须是非空字符串")
    if status not in _STATUSES or source not in {"agent", "human"}:
        raise ValueError("status 或 source 无效")
    # 仅允许创建 candidate；verified/rejected 只能由 verify()/reject() 产生。
    if status != "candidate":
        raise ValueError(
            "add() 只能创建 candidate；verified/rejected 必须经 "
            "experience.verify.verify()/reject() 产生（闸门不可绕过）")
    for name, value in (("technique", technique), ("target_kind", target_kind)):
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{name} 必须是字符串或 None")
    if preconditions is not None and not isinstance(preconditions, list):
        raise ValueError("preconditions 必须是列表或 None")
    evidence_rows = _prepare_evidence(evidence)
    normalized_title = _NORMALIZE_RE.sub("", title.lower())
    normalized_summary = _NORMALIZE_RE.sub("", summary.lower())
    raw = f"{normalized_title}|{normalized_summary}|{technique or ''}"
    fingerprint = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]
    exp_id = "exp-" + hashlib.sha1(fingerprint.encode("utf-8")).hexdigest()[:12]
    conn, owned = _open(db)
    try:
        try:
            with conn:
                conn.execute(
                    """INSERT INTO exp
                    (id, title, summary, status, technique, target_kind,
                     preconditions, fingerprint, source, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (exp_id, title, summary, status, technique, target_kind,
                     json.dumps(preconditions or [], ensure_ascii=False),
                     fingerprint, source, datetime.now(timezone.utc).isoformat()),
                )
                for seq, (kind, body) in enumerate(evidence_rows):
                    conn.execute(
                        "INSERT INTO exp_evidence (exp_id, seq, kind, body) VALUES (?, ?, ?, ?)",
                        (exp_id, seq, kind, body),
                    )
            return exp_id
        except sqlite3.IntegrityError:
            # 去重仅捕获指纹冲突，不吞掉其他数据库异常。
            row = conn.execute("SELECT id FROM exp WHERE fingerprint = ?", (fingerprint,)).fetchone()
            if row is None:
                raise
            return row["id"]
    finally:
        if owned:
            conn.close()


def get(exp_id, db=None) -> dict | None:
    """按 id 返回经验元数据及证据数量，不返回证据正文。"""
    if not isinstance(exp_id, str) or not exp_id.strip():
        raise ValueError("exp_id 必须是非空字符串")
    conn, owned = _open(db)
    try:
        row = conn.execute(
            """SELECT e.*, (SELECT COUNT(*) FROM exp_evidence x
               WHERE x.exp_id = e.id) AS evidence_count FROM exp e WHERE e.id = ?""",
            (exp_id,),
        ).fetchone()
        return None if row is None else _row_dict(row)
    finally:
        if owned:
            conn.close()


def read_evidence(exp_id, db=None) -> list[dict]:
    """按 seq 升序返回一条经验的证据正文。"""
    if not isinstance(exp_id, str) or not exp_id.strip():
        raise ValueError("exp_id 必须是非空字符串")
    conn, owned = _open(db)
    try:
        rows = conn.execute(
            "SELECT seq, kind, body FROM exp_evidence WHERE exp_id = ? ORDER BY seq ASC",
            (exp_id,),
        ).fetchall()
        return [{"seq": row["seq"], "kind": row["kind"], "body": row["body"]} for row in rows]
    finally:
        if owned:
            conn.close()


def ready(include_rejected=False, db=None) -> list[dict]:
    """返回可召回的经验；正常路径只返回 verified，且绝不包含证据正文。"""
    conn, owned = _open(db)
    try:
        where = "IN ('verified', 'rejected')" if include_rejected else "= 'verified'"
        rows = conn.execute(
            f"""SELECT e.id, e.title, e.summary, e.technique, e.target_kind,
                e.preconditions, e.status, (SELECT COUNT(*) FROM exp_evidence x
                WHERE x.exp_id = e.id) AS evidence_count FROM exp e
                WHERE e.status {where} ORDER BY e.created_at DESC, e.id DESC"""
        ).fetchall()
        result = []
        for row in rows:
            item = {key: row[key] for key in
                    ("id", "title", "summary", "technique", "target_kind")}
            item["preconditions"] = json.loads(row["preconditions"] or "[]")
            item["evidence_count"] = row["evidence_count"]
            # 在存储层执行 verified 闸门，约束所有调用方。
            item["recallable_as_playbook"] = row["status"] == "verified"
            result.append(item)
        return result
    finally:
        if owned:
            conn.close()


def stats(db=None) -> dict:
    """返回三种状态的条目数及全库证据数。"""
    conn, owned = _open(db)
    try:
        result = {"candidate": 0, "verified": 0, "rejected": 0, "evidence": 0}
        for row in conn.execute("SELECT status, COUNT(*) AS n FROM exp GROUP BY status"):
            if row["status"] in result:
                result[row["status"]] = row["n"]
        result["evidence"] = conn.execute("SELECT COUNT(*) FROM exp_evidence").fetchone()[0]
        return result
    finally:
        if owned:
            conn.close()


if __name__ == "__main__":
    from mvp.experience.verify import _selftest
    _selftest()
