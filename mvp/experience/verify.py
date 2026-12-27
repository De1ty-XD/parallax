"""候选经验的规则验证、驳回与人工审核队列。"""

import json
import re
from datetime import datetime, timezone

from . import store

_HTTP_STATUS_RE = re.compile(r"\b[1-5]\d{2}\b")
_PATH_RE = re.compile(r"/[A-Za-z0-9_\-./]{2,}")
_COMMAND_RE = re.compile(r"\b(?:curl|sqlmap|nuclei|ffuf|python)\b", re.IGNORECASE)
_QUALIFYING_EVIDENCE = ("audit_ref", "http_snippet", "command")


def verify(exp_id, *, by="auto:rule", evidence=None, db=None) -> dict:
    """规则全部满足时把 candidate 置为 verified；失败只返回原因。"""
    if not isinstance(exp_id, str) or not exp_id.strip():
        raise ValueError("exp_id 必须是非空字符串")
    if not isinstance(by, str) or not by.strip():
        raise ValueError("by 必须是非空字符串")
    extra_evidence = store._prepare_evidence(evidence)
    conn, owned = store._open(db)
    try:
        row = conn.execute("SELECT * FROM exp WHERE id = ?", (exp_id,)).fetchone()
        if row is None:
            raise ValueError("经验条目不存在")
        # verify 幂等：已处于 verified 状态时直接返回成功。
        if row["status"] == "verified":
            return {"ok": True, "status": "verified", "reason": "已经是 verified（幂等）"}
        if row["status"] != "candidate":
            return {"ok": False, "status": row["status"],
                    "reason": "status=%s 不能验证（只有 candidate 可验；rejected 要先人工恢复）"
                              % row["status"]}
        with conn:
            # 调用方可补交证据；即使规则未通过，也只增加证据，不改变状态。
            if extra_evidence:
                next_seq = conn.execute(
                    "SELECT COALESCE(MAX(seq), -1) + 1 FROM exp_evidence WHERE exp_id = ?",
                    (exp_id,),
                ).fetchone()[0]
                for offset, (kind, body) in enumerate(extra_evidence):
                    conn.execute(
                        "INSERT INTO exp_evidence (exp_id, seq, kind, body) VALUES (?, ?, ?, ?)",
                        (exp_id, next_seq + offset, kind, body),
                    )
            reasons = []
            qualified = conn.execute(
                """SELECT 1 FROM exp_evidence WHERE exp_id = ?
                   AND kind IN (?, ?, ?) LIMIT 1""",
                (exp_id, *_QUALIFYING_EVIDENCE),
            ).fetchone()
            if qualified is None:
                reasons.append("缺少 audit_ref、http_snippet 或 command 证据")
            summary = row["summary"]
            if not any(pattern.search(summary) for pattern in
                       (_HTTP_STATUS_RE, _PATH_RE, _COMMAND_RE)):
                reasons.append("summary 缺少 HTTP 状态码、路径或命令")
            preconditions = json.loads(row["preconditions"] or "[]")
            if not (row["target_kind"] and row["target_kind"].strip()) and not preconditions:
                reasons.append("target_kind 和 preconditions 均为空")
            # 规则未通过时返回失败原因，不抛异常也不改置为 rejected。
            if reasons:
                return {"ok": False, "status": "candidate", "reason": "；".join(reasons)}
            conn.execute(
                """UPDATE exp SET status = 'verified', verified_at = ?, verified_by = ?,
                   reject_reason = NULL WHERE id = ? AND status = 'candidate'""",
                (datetime.now(timezone.utc).isoformat(), by, exp_id),
            )
            return {"ok": True, "status": "verified", "reason": ""}
    finally:
        if owned:
            conn.close()


def reject(exp_id, *, reason, by="human", db=None) -> dict:
    """驳回 candidate 或 verified；记录保留在库中，但不进入正常召回。"""
    if not isinstance(exp_id, str) or not exp_id.strip():
        raise ValueError("exp_id 必须是非空字符串")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason 必须是非空字符串")
    if not isinstance(by, str) or not by.strip():
        raise ValueError("by 必须是非空字符串")
    reason = reason[:300]
    conn, owned = store._open(db)
    try:
        row = conn.execute("SELECT status FROM exp WHERE id = ?", (exp_id,)).fetchone()
        if row is None:
            raise ValueError("经验条目不存在")
        if row["status"] not in {"candidate", "verified"}:
            return {"ok": False, "status": row["status"], "reason": "条目已经是 rejected"}
        with conn:
            conn.execute(
                "UPDATE exp SET status = 'rejected', reject_reason = ?, verified_by = ? WHERE id = ?",
                (reason, by, exp_id),
            )
        return {"ok": True, "status": "rejected", "reason": reason}
    finally:
        if owned:
            conn.close()


def needs_review(limit=20, db=None) -> list[dict]:
    """按创建时间倒序返回待审核 candidate，不返回证据正文。"""
    if type(limit) is not int or limit < 0:
        raise ValueError("limit 必须是非负整数")
    conn, owned = store._open(db)
    try:
        rows = conn.execute(
            """SELECT e.*, (SELECT COUNT(*) FROM exp_evidence x
               WHERE x.exp_id = e.id) AS evidence_count FROM exp e
               WHERE e.status = 'candidate' ORDER BY e.created_at DESC, e.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [store._row_dict(row) for row in rows]
    finally:
        if owned:
            conn.close()


def _selftest():
    conn = store.connect(":memory:")
    store.connect(conn)
    exp_id = store.add(
        "测试经验", "GET /admin 返回 200；curl 可复现", technique="web",
        target_kind="http", preconditions=["可访问目标"],
        evidence=[{"kind": "audit_ref", "body": "audit-1"}], db=conn,
    )
    row = store.get(exp_id, db=conn)
    assert row["id"] == exp_id and row["title"] == "测试经验"
    assert row["summary"] == "GET /admin 返回 200；curl 可复现"
    assert row["status"] == "candidate" and row["technique"] == "web"
    assert row["target_kind"] == "http" and row["preconditions"] == ["可访问目标"]
    assert row["source"] == "agent" and isinstance(row["created_at"], str)
    assert row["verified_at"] is None and row["verified_by"] is None
    assert row["reject_reason"] is None and row["evidence_count"] == 1
    assert store.add("测试经验", "GET /admin 返回 200；curl 可复现",
                     technique="web", db=conn) == exp_id
    assert store.ready(db=conn) == []
    result = verify(exp_id, db=conn)
    assert result["ok"] and store.ready(db=conn)[0]["recallable_as_playbook"] is True
    bad_id = store.add("待复核", "没有可复现要素",
                       evidence=[{"kind": "note", "body": "仅备注"}], db=conn)
    result = verify(bad_id, db=conn)
    assert not result["ok"] and result["status"] == "candidate"
    assert store.get(bad_id, db=conn)["status"] == "candidate"
    assert reject(exp_id, reason="已推翻", db=conn)["ok"]
    assert store.ready(db=conn) == []
    rejected = store.ready(include_rejected=True, db=conn)
    assert rejected[0]["id"] == exp_id and rejected[0]["recallable_as_playbook"] is False
    for item in rejected + needs_review(db=conn):
        assert "body" not in item and "evidence" not in item and "evidence_count" in item
    assert store.stats(db=conn) == {"candidate": 1, "verified": 0, "rejected": 1, "evidence": 2}
    conn.close()


if __name__ == "__main__":
    _selftest()
