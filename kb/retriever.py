#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""混合检索模块（BM25 + 向量 + RRF 融合）。

对外接口：
    retrieve(query: str, k: int = 8, mode: str = "hybrid") -> list[dict]
    返回 [{"chunk_id", "source", "title", "body", "score"}]，body 合计不超过 BODY_BUDGET 字符，
    超限的最后一条截断并标注 "truncated": True。

数据文件：kb/kb.sqlite、kb/vectors.npy（L2 归一 float32）、kb/vector_index.json。
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT_KB = os.path.join(os.path.dirname(os.path.dirname(HERE)), "kb")


def _kb_file(name: str) -> str:
    env_dir = os.environ.get("PARALLAX_KB_DIR")
    if env_dir:
        return os.path.join(os.path.abspath(env_dir), name)
    local = os.path.join(HERE, name)
    parent = os.path.join(_PARENT_KB, name)
    if not os.path.exists(local) and os.path.exists(parent):
        return parent
    return local


DB_PATH = _kb_file("kb.sqlite")
VECTORS_PATH = _kb_file("vectors.npy")
INDEX_PATH = _kb_file("vector_index.json")

EMBED_BASE = os.environ.get("EMBED_BASE", "http://127.0.0.1:11435")
EMBED_MODEL = "bge-m3"
EMBED_DIM = 1024

BODY_BUDGET = 4000          # retrieve() 返回的 body 合计字符上限
CAND_N = 50                 # 每路召回的候选数，供 RRF 融合
RRF_K = 60                  # RRF 平滑常数（标准值）
EMBED_TIMEOUT = 120
EMBED_RETRIES = 3

_TOKEN_RE = re.compile(r"[0-9A-Za-z_一-鿿]+")


def chunk_embed_text(title: str | None, body: str) -> str:
    """chunk 侧 embedding 文本的唯一定义。改动 = 全部向量作废。"""
    t = (title or "").strip()
    return f"{t}\n\n{body}" if t else body


# ══════════════════════════════════════════════════════════════════
# embedding HTTP 客户端（urllib，无第三方依赖）
# ══════════════════════════════════════════════════════════════════
def embed(texts, timeout: int = EMBED_TIMEOUT) -> list[list[float]]:
    """POST /v1/embeddings。texts 为 str 或 list[str]，返回与输入同序的向量列表。"""
    single = isinstance(texts, str)
    payload = {"model": EMBED_MODEL, "input": [texts] if single else list(texts),
               "encoding_format": "float"}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    last_err = None
    for attempt in range(EMBED_RETRIES):
        req = urllib.request.Request(
            f"{EMBED_BASE}/v1/embeddings", data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = json.loads(r.read().decode("utf-8"))
            vecs = [d["embedding"] for d in sorted(body["data"], key=lambda d: d.get("index", 0))]
            if len(vecs) != len(payload["input"]):
                raise RuntimeError(f"返回条数 {len(vecs)} != 输入 {len(payload['input'])}")
            return vecs
        except (urllib.error.URLError, OSError, RuntimeError, KeyError, json.JSONDecodeError) as e:
            last_err = e
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"/v1/embeddings 重试 {EMBED_RETRIES} 次仍失败: {last_err}")


# ══════════════════════════════════════════════════════════════════
# 懒加载资源：向量矩阵 / chunk_id 顺序 / chunk 元数据 / sqlite 连接
# ══════════════════════════════════════════════════════════════════
_STATE: dict = {}


def _load() -> None:
    if _STATE:
        return
    if not os.path.exists(VECTORS_PATH) or not os.path.exists(INDEX_PATH):
        raise RuntimeError(f"向量文件缺失，先运行 kb/build_vectors.py（{VECTORS_PATH}）")
    with open(INDEX_PATH, encoding="utf-8") as fh:
        index = json.load(fh)
    ids = index["chunk_ids"]
    vecs = np.load(VECTORS_PATH)                     # float32 (N, dim)，已 L2 归一
    if vecs.shape != (len(ids), index.get("dim", EMBED_DIM)):
        raise RuntimeError(f"vectors.npy 形状 {vecs.shape} 与 index 不符（{len(ids)} ids）")
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    meta = {}
    for cid, source, title, body in conn.execute(
            "SELECT chunk_id, source, title, body FROM chunk"):
        meta[cid] = (source, title or "", body)
    _STATE.update(ids=ids, id2row={c: i for i, c in enumerate(ids)},
                  vecs=vecs, conn=conn, meta=meta)


# ══════════════════════════════════════════════════════════════════
# ① BM25 —— SQLite FTS5（unicode61）。中文不命中属预期（语料为英文，
#    且 unicode61 不做中文分词），中文语义由向量路承担。
# ══════════════════════════════════════════════════════════════════
def _fts_query(query: str) -> str | None:
    """query → FTS5 MATCH 表达式：抽取 token，双引号包裹，OR 连接。"""
    toks = _TOKEN_RE.findall(query)[:16]
    if not toks:
        return None
    return " OR ".join('"' + t.replace('"', '""') + '"' for t in toks)


def bm25_rank(query: str, n: int = CAND_N) -> list[str]:
    """返回按 BM25 升分排列的 chunk_id 列表（最多 n 条）。无 token 时返回 []。"""
    _load()
    mq = _fts_query(query)
    if mq is None:
        return []
    rows = _STATE["conn"].execute(
        "SELECT chunk_id, bm25(chunk_fts, 0.0, 2.0, 1.0) AS r"
        " FROM chunk_fts WHERE chunk_fts MATCH ? ORDER BY r LIMIT ?",
        (mq, n)).fetchall()
    return [r[0] for r in rows]


# ══════════════════════════════════════════════════════════════════
# ② 向量 —— :11435 embedding + numpy 暴力余弦（矩阵已归一，点积=余弦）
# ══════════════════════════════════════════════════════════════════
def vector_rank(query: str, n: int = CAND_N) -> list[str]:
    _load()
    qv = np.asarray(embed(query)[0], dtype=np.float32)
    qv /= (np.linalg.norm(qv) or 1.0)
    sims = _STATE["vecs"] @ qv
    n = min(n, len(sims))
    top = np.argpartition(-sims, n - 1)[:n]
    top = top[np.argsort(-sims[top])]
    return [_STATE["ids"][i] for i in top]


# ══════════════════════════════════════════════════════════════════
# ③ 融合 —— RRF（Reciprocal Rank Fusion）
# ══════════════════════════════════════════════════════════════════
def rrf_fuse(*rank_lists: list[str], k_rrf: int = RRF_K) -> list[tuple[str, float]]:
    """多个 ranked 列表 → [(chunk_id, rrf_score)] 按分数降序。"""
    scores: dict[str, float] = {}
    for lst in rank_lists:
        for rank, cid in enumerate(lst):
            scores[cid] = scores.get(cid, 0.0) + 1.0 / (k_rrf + rank + 1)
    return sorted(scores.items(), key=lambda kv: -kv[1])


# ══════════════════════════════════════════════════════════════════
# 对外接口：retrieve()
# ══════════════════════════════════════════════════════════════════
def retrieve(query: str, k: int = 8, mode: str = "hybrid") -> list[dict]:
    """按指定模式（hybrid / vector / bm25）执行检索并按字符预算装配结果。"""
    _load()
    if mode == "vector":
        fused = [(cid, 1.0 / (RRF_K + i + 1)) for i, cid in enumerate(vector_rank(query))]
    elif mode == "bm25":
        fused = [(cid, 1.0 / (RRF_K + i + 1)) for i, cid in enumerate(bm25_rank(query))]
    else:
        fused = rrf_fuse(bm25_rank(query), vector_rank(query))

    meta = _STATE["meta"]
    out, used = [], 0
    for cid, score in fused:
        if len(out) >= k or used >= BODY_BUDGET:
            break
        m = meta.get(cid)
        if m is None:
            continue
        source, title, body = m
        remaining = BODY_BUDGET - used
        item = {"chunk_id": cid, "source": source, "title": title,
                "body": body, "score": round(score, 6)}
        if len(body) > remaining:                   # 最后一条超限：截断并标注
            item["body"] = body[:remaining]
            item["truncated"] = True
        used += len(item["body"])
        out.append(item)
    return out


def body_total(items: list[dict]) -> int:
    return sum(len(it["body"]) for it in items)
