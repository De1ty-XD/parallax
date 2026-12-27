#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""engagement 数据层的共享连接与幂等 schema（job / asset / finding / edge）。
导入时无 I/O；首次 connect() 时按 CREATE TABLE IF NOT EXISTS 懒创建。
"""

import os
import sqlite3

# 环境变量允许指向临时库；默认锚定模块目录，避免受进程 cwd 影响。
_HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH: str = (os.environ.get("FX_ENGAGEMENT_DB")
                or os.path.join(_HERE, "engagement.db"))

_SCHEMA = """
CREATE TABLE IF NOT EXISTS job (
  id           TEXT PRIMARY KEY,      -- "job-" + sha1(log_path)[:12]  (stable, derived from log path)
  target       TEXT NOT NULL,
  scope        TEXT,                  -- JSON array of scope hosts
  goal         TEXT,
  started_at   TEXT NOT NULL,         -- ISO8601 local, same format as the rest of the project
  ended_at     TEXT,
  outcome      TEXT,                  -- running | done | failed | timeout | aborted
  rounds       INTEGER,
  log_path     TEXT NOT NULL UNIQUE,
  created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset (
  id           TEXT PRIMARY KEY,      -- "ast-" + sha1(identity)[:12]
  type         TEXT NOT NULL,         -- host | endpoint | credential | technology
  identity     TEXT NOT NULL,         -- normalized dedup key, e.g. "host:127.0.0.1:8093"
  value        TEXT NOT NULL,         -- human-facing value
  state        TEXT NOT NULL,         -- observed | confirmed
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  first_job_id TEXT,                  -- FK -> job.id
  last_job_id  TEXT,
  seen_count   INTEGER NOT NULL DEFAULT 1,
  UNIQUE(type, identity)
);
CREATE INDEX IF NOT EXISTS idx_asset_first_job ON asset(first_job_id);

-- ════════════════════════════════════════════════════════════════════════
-- 第 2 步：finding + edge
-- ════════════════════════════════════════════════════════════════════════
--
-- ★ finding.status 和 finding.verdict 是两根**正交**的轴，故意不合并成一个枚举：
--
--     status  —— "我们有没有交付它"（账本轴）
--                 suspected -> verified -> reported，只能前进。
--                 延续 mvp/findings/ledger.py 原有状态机，字面值也一致。
--
--     verdict —— "它是不是真的"（真实性轴）
--                 verified / suspected / insufficient / needs_validation /
--                 refuted / unverified，**没有顺序**，可以来回改。
--                 这是 mvp/validate.py 的证据链判定落点。
--
--   一条 finding 完全可能 verdict='refuted' 同时 status='reported' ——
--   它被怀疑过、证据不足，但依然写进了报告的"已排除"章节。
--   这是真实工作流里会出现的组合，不是矛盾状态。
--   合并成单一 9 值枚举会把"交付进度"和"真实性结论"焊死：以后任何一轴单独
--   演化（比如 validate.py 多一种 verdict）都得重设计整条状态机。
CREATE TABLE IF NOT EXISTS finding (
  fid          TEXT PRIMARY KEY,   -- "fd-" + sha1(...)[:12]；算法与 findings/ledger.py 一致
  job_id       TEXT NOT NULL,
  asset_id     TEXT,               -- nullable FK -> asset.id
  title        TEXT NOT NULL,
  target       TEXT,
  severity     TEXT,               -- info|low|medium|high|critical
  status       TEXT NOT NULL,      -- suspected|verified|reported   ← 账本轴
  verdict      TEXT,               -- verified|suspected|insufficient|needs_validation|refuted|unverified  ← 真实性轴
  -- ★ 允许 NULL：**假指针比没指针更糟**。
  --   一条 finding 如果没有真实的审计行可指（比如纯推理出来的"疑似"），
  --   就应该诚实地留 NULL，而不是塞个 #L1 让它看起来可验证。
  evidence_ref TEXT,               -- "log:<basename>#L<line>" 或 NULL（无证据指针）
  note         TEXT,
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  seen_count   INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_finding_job    ON finding(job_id);
CREATE INDEX IF NOT EXISTS idx_finding_asset  ON finding(asset_id);
CREATE INDEX IF NOT EXISTS idx_finding_status ON finding(status);

-- edge：节点之间的有向关系（src/dst 是 asset.id 或 finding.id 之类的节点 id）。
-- 同样只存指针式的关联信息，证据原文绝不会出现在这张表里。
CREATE TABLE IF NOT EXISTS edge (
  src_id     TEXT NOT NULL,
  dst_id     TEXT NOT NULL,
  rel        TEXT NOT NULL,
  job_id     TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (src_id, dst_id, rel)
);
CREATE INDEX IF NOT EXISTS idx_edge_dst ON edge(dst_id, rel);
"""


def connect(db=None) -> sqlite3.Connection:
    """打开 engagement 库并幂等初始化 schema。
    db 可为 None（使用 DB_PATH）、路径字符串（含 ':memory:'）或已有 Connection。
    启用 WAL、busy_timeout=5000 与 synchronous=NORMAL 以支持跨进程并发读写。
    """
    if isinstance(db, sqlite3.Connection):
        conn = db
    else:
        try:
            path = os.fspath(DB_PATH if db is None else db)
        except TypeError as exc:
            raise ValueError("db must be a path or sqlite3.Connection") from exc
        if path != ":memory:":
            directory = os.path.dirname(os.path.abspath(path))
            os.makedirs(directory, exist_ok=True)
        conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    # 每次连接重设 WAL，确保跨进程并发读写安全。
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    init(conn)
    return conn


def init(conn: sqlite3.Connection) -> None:
    """建 job/asset/finding/edge 表和索引（已存在则跳过，不碰已有数据）。"""
    conn.executescript(_SCHEMA)


def _open(db):
    """统一处理 db=None | 路径 | Connection；返回 (conn, owned)，仅 owned=True 时由调用方关闭。"""
    if isinstance(db, sqlite3.Connection):
        return db, False
    return connect(db), True


if __name__ == "__main__":
    import subprocess
    import sys
    import tempfile

    ran = []

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "sub", "engagement.db")
        assert not os.path.exists(path)
        conn1 = connect(path)
        assert os.path.exists(path), "connect() 必须创建文件"
        mode1 = conn1.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode1.lower() == "wal", "期望 wal，得到 %r" % (mode1,)
        conn2 = connect(path)
        mode2 = conn2.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode2.lower() == "wal", "期望 wal，得到 %r" % (mode2,)
        init(conn1)
        init(conn2)
        tables = {row["name"] for row in conn1.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"job", "asset", "finding", "edge"} <= tables, tables
        conn1.close()
        conn2.close()
    ran.append("1. connect() 幂等 + WAL 生效 + 四张表齐全")
    print("OK:", ran[-1])

    # 已有 job/asset 表的库叠加新 schema 时不丢失数据
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "legacy.db")
        legacy_conn = sqlite3.connect(path)
        legacy_conn.executescript("""
            CREATE TABLE job (
              id TEXT PRIMARY KEY, target TEXT NOT NULL, scope TEXT, goal TEXT,
              started_at TEXT NOT NULL, ended_at TEXT, outcome TEXT, rounds INTEGER,
              log_path TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL
            );
            CREATE TABLE asset (
              id TEXT PRIMARY KEY, type TEXT NOT NULL, identity TEXT NOT NULL,
              value TEXT NOT NULL, state TEXT NOT NULL, first_seen TEXT NOT NULL,
              last_seen TEXT NOT NULL, first_job_id TEXT, last_job_id TEXT,
              seen_count INTEGER NOT NULL DEFAULT 1, UNIQUE(type, identity)
            );
        """)
        legacy_conn.execute(
            "INSERT INTO job (id, target, started_at, outcome, log_path, created_at) "
            "VALUES ('job-x', 'legacy-target', '2026-01-01T00:00:00', 'running', "
            "'/tmp/legacy.jsonl', '2026-01-01T00:00:00')")
        legacy_conn.commit()
        legacy_conn.close()

        conn = connect(path)
        tables = {row["name"] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"job", "asset", "finding", "edge"} <= tables, tables
        row = conn.execute("SELECT * FROM job WHERE id = 'job-x'").fetchone()
        assert row is not None and row["target"] == "legacy-target", \
            "旧库的数据必须原样保留"
        conn.execute("INSERT INTO finding (fid, job_id, title, status, "
                     "evidence_ref, first_seen, last_seen) VALUES "
                     "('fd-x', 'job-x', 't', 'suspected', 'log:a.jsonl#L1', "
                     "'2026-01-01T00:00:00', '2026-01-01T00:00:00')")
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0] == 1
        conn.close()
    ran.append("迁移：旧库（仅 job+asset）叠加新 schema 不丢数据，finding/edge 补齐且可写")
    print("OK:", ran[-1])

    # 子进程验证 import 无建库副作用。
    with tempfile.TemporaryDirectory() as tmp:
        would_be_db = os.path.join(tmp, "should_not_exist.db")
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env = dict(os.environ)
        env["FX_ENGAGEMENT_DB"] = would_be_db
        env["PYTHONPATH"] = os.path.join(repo_root, "mvp")
        proc = subprocess.run(
            [sys.executable, "-c",
             "import engagement, engagement.db, engagement.jobs, engagement.assets, "
             "engagement.findings, engagement.edges"],
            cwd=repo_root, env=env, capture_output=True, text=True,
        )
        assert proc.returncode == 0, "import 失败: %s" % proc.stderr
        assert not os.path.exists(would_be_db), "import 创建了库文件"
    ran.append("9. import 无副作用（含第 2 步的 findings/edges）")
    print("OK:", ran[-1])

    print("db.py 自测: %d 项通过" % len(ran))
