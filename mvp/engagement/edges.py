#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""engagement 数据层的 Edge 持久化（导入时无 I/O）。
只记录两个节点（asset.id / finding.id）之间的有向关系，不存证据原文。
"""

import os
import time

if __name__ == "__main__" and not __package__:                   # noqa: SIM108
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from . import db as db_mod
except ImportError:
    import db as db_mod

RELS = ("has_finding", "has_endpoint", "resolves_to", "exposes")


def link(src_id, dst_id, rel, *, job_id=None, db=None) -> bool:
    """幂等插入有向边；已存在 (src_id, dst_id, rel) 时保持不变并返回 False。
    首次记录的 job_id 不会被后续调用覆盖。
    """
    if not isinstance(src_id, str) or not src_id.strip():
        raise ValueError("src_id must be a non-empty string")
    if not isinstance(dst_id, str) or not dst_id.strip():
        raise ValueError("dst_id must be a non-empty string")
    if rel not in RELS:
        raise ValueError("unknown rel: %r" % (rel,))
    if job_id is not None and not isinstance(job_id, str):
        raise ValueError("job_id must be a string or None")
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    conn, owned = db_mod._open(db)
    try:
        with conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO edge (src_id, dst_id, rel, job_id, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (src_id, dst_id, rel, job_id, now),
            )
        return cur.rowcount == 1
    finally:
        if owned:
            conn.close()


def unlink(src_id, dst_id, rel, db=None) -> bool:
    """删除一条边。返回 True 表示真的删掉了一行；边本来就不存在则返回 False。"""
    if rel not in RELS:
        raise ValueError("unknown rel: %r" % (rel,))
    conn, owned = db_mod._open(db)
    try:
        with conn:
            cur = conn.execute(
                "DELETE FROM edge WHERE src_id = ? AND dst_id = ? AND rel = ?",
                (src_id, dst_id, rel),
            )
        return cur.rowcount > 0
    finally:
        if owned:
            conn.close()


def neighbors(node_id, rel=None, direction="out", limit=200, db=None):
    """查询 node_id 的邻居边（direction: out / in / both；both 各侧最多 limit 条）。"""
    if direction not in ("out", "in", "both"):
        raise ValueError("direction must be 'out', 'in', or 'both'")
    if rel is not None and rel not in RELS:
        raise ValueError("unknown rel: %r" % (rel,))
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        queries = []
        if direction in ("out", "both"):
            queries.append("src_id")
        if direction in ("in", "both"):
            queries.append("dst_id")
        rows = []
        for column in queries:
            if rel is None:
                sql = ("SELECT * FROM edge WHERE %s = ? "
                       "ORDER BY created_at DESC LIMIT ?" % column)
                params = (node_id, limit)
            else:
                sql = ("SELECT * FROM edge WHERE %s = ? AND rel = ? "
                       "ORDER BY created_at DESC LIMIT ?" % column)
                params = (node_id, rel, limit)
            rows.extend(conn.execute(sql, params).fetchall())
        return [dict(r) for r in rows][:limit]
    finally:
        if owned:
            conn.close()


def for_job(job_id, limit=500, db=None):
    """这个作业创建过的边（按 edge.job_id 过滤，不是按节点过滤）。"""
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative int")
    conn, owned = db_mod._open(db)
    try:
        rows = conn.execute(
            "SELECT * FROM edge WHERE job_id = ? ORDER BY created_at DESC LIMIT ?",
            (job_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        if owned:
            conn.close()


def stats(db=None):
    """按 rel 计数，加一个总数。"""
    conn, owned = db_mod._open(db)
    try:
        result = {"by_rel": {r: 0 for r in RELS}, "total": 0}
        for row in conn.execute("SELECT rel, COUNT(*) AS n FROM edge GROUP BY rel"):
            result["by_rel"][row["rel"]] = row["n"]
        result["total"] = sum(result["by_rel"].values())
        return result
    finally:
        if owned:
            conn.close()


def path_exists(src_id, dst_id, rel, max_depth=3, db=None) -> bool:
    """BFS 检查从 src_id 沿同一种 rel 在 max_depth 跳内能否到达 dst_id；相等时返回 True。"""
    if rel not in RELS:
        raise ValueError("unknown rel: %r" % (rel,))
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 1:
        raise ValueError("max_depth must be a positive int")
    if src_id == dst_id:
        return True
    conn, owned = db_mod._open(db)
    try:
        visited = {src_id}
        frontier = {src_id}
        for _ in range(max_depth):
            if not frontier:
                break
            placeholders = ",".join("?" * len(frontier))
            rows = conn.execute(
                "SELECT dst_id FROM edge WHERE rel = ? AND src_id IN (%s)"
                % placeholders,
                (rel, *frontier),
            ).fetchall()
            next_hop = {row["dst_id"] for row in rows}
            if dst_id in next_hop:
                return True
            frontier = next_hop - visited
            visited |= next_hop
        return False
    finally:
        if owned:
            conn.close()


if __name__ == "__main__":
    import tempfile

    ran = []

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "e.db"))

        created1 = link("ast-aaa", "fd-bbb", "has_finding", job_id="job-1", db=conn)
        assert created1 is True
        created2 = link("ast-aaa", "fd-bbb", "has_finding", job_id="job-2", db=conn)
        assert created2 is False
        n_rows = conn.execute("SELECT COUNT(*) FROM edge").fetchone()[0]
        assert n_rows == 1, n_rows

        out_n = neighbors("ast-aaa", rel="has_finding", direction="out", db=conn)
        assert len(out_n) == 1 and out_n[0]["dst_id"] == "fd-bbb"
        in_n = neighbors("fd-bbb", rel="has_finding", direction="in", db=conn)
        assert len(in_n) == 1 and in_n[0]["src_id"] == "ast-aaa"
        both_n = neighbors("ast-aaa", rel="has_finding", direction="both", db=conn)
        assert len(both_n) == 1

        link("ast-aaa", "ast-ddd", "resolves_to", db=conn)
        link("ast-ddd", "ast-eee", "resolves_to", db=conn)
        assert path_exists("ast-aaa", "ast-eee", "resolves_to", max_depth=2, db=conn) is True
        assert path_exists("ast-aaa", "ast-eee", "resolves_to", max_depth=1, db=conn) is False
        assert path_exists("ast-aaa", "ast-zzz", "resolves_to", max_depth=3, db=conn) is False
        assert path_exists("ast-aaa", "ast-aaa", "resolves_to", max_depth=1, db=conn) is True
        # 不同 rel 不能混用跳步
        assert path_exists("ast-aaa", "fd-bbb", "resolves_to", max_depth=3, db=conn) is False
        ran.append("9. link 幂等 + neighbors 双向(+both) + path_exists 多跳/同 rel 约束")
        print("OK:", ran[-1])

        assert unlink("ast-aaa", "fd-bbb", "has_finding", db=conn) is True
        assert unlink("ast-aaa", "fd-bbb", "has_finding", db=conn) is False
        assert neighbors("ast-aaa", rel="has_finding", direction="out", db=conn) == []
        ran.append("unlink 删除存在的边 / 对已删除的边再删返回 False")
        print("OK:", ran[-1])

        assert for_job("job-1", db=conn) == [], "job-1 的边已被 unlink，应为空"
        link("ast-eee", "ast-fff", "resolves_to", job_id="job-3", db=conn)
        assert len(for_job("job-3", db=conn)) == 1, for_job("job-3", db=conn)
        s = stats(db=conn)
        assert s["total"] == 3, s
        assert s["by_rel"]["resolves_to"] == 3
        assert s["by_rel"]["has_finding"] == 0

        try:
            link("a", "b", "bogus_rel", db=conn)
            raise AssertionError("期望 ValueError")
        except ValueError:
            pass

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
            [sys.executable, "-c", "import engagement.edges"],
            cwd=repo_root, env=env, capture_output=True, text=True,
        )
        assert proc.returncode == 0, "import 失败: %s" % proc.stderr
        assert not os.path.exists(would_be_db), "import 创建了库文件"
    ran.append("10. import 无副作用")
    print("OK:", ran[-1])

    print("edges.py 自测: %d 项通过" % len(ran))
