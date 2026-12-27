#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""重建 chunk_fts 并向量化全部 chunk，写入 kb/vectors.npy 与 kb/vector_index.json。

支持断点续跑（进度保存在 kb/.vectors_partial.npz），全部完成后原子替换目标文件。

用法：
  python kb/build_vectors.py              # 重建 FTS 并向量化
  python kb/build_vectors.py --fts-only   # 仅重建 chunk_fts
  python kb/build_vectors.py --status     # 查看进度
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from retriever import (DB_PATH, INDEX_PATH, VECTORS_PATH, EMBED_DIM,  # noqa: E402
                       chunk_embed_text, embed)

HERE = os.path.dirname(os.path.abspath(__file__))
PARTIAL_PATH = os.path.join(HERE, ".vectors_partial.npz")
BATCH = 32


def rebuild_fts(db_path: str) -> int:
    """在单事务中重建 chunk_fts，使其与 chunk 表对齐。"""
    conn = sqlite3.connect(db_path)
    try:
        n_chunk = conn.execute("SELECT COUNT(*) FROM chunk").fetchone()[0]
        with conn:                                   # 单个短事务
            conn.execute("DELETE FROM chunk_fts")
            conn.execute(
                "INSERT INTO chunk_fts (chunk_id, title, body)"
                " SELECT chunk_id, title, body FROM chunk")
        n_fts = conn.execute("SELECT COUNT(*) FROM chunk_fts").fetchone()[0]
    finally:
        conn.close()
    if n_fts != n_chunk:
        raise RuntimeError(f"chunk_fts 重建后行数 {n_fts} != chunk {n_chunk}")
    return n_fts


def load_partial():
    """→ (done_ids: list[str], done_vecs: list[np.ndarray])"""
    if not os.path.exists(PARTIAL_PATH):
        return [], []
    z = np.load(PARTIAL_PATH, allow_pickle=False)
    return list(z["ids"]), [v for v in z["vecs"]]


def save_partial(ids, vecs) -> None:
    np.savez(PARTIAL_PATH, ids=np.asarray(ids), vecs=np.asarray(vecs, dtype=np.float32))


def vectorize(db_path: str, batch: int = BATCH) -> dict:
    """向量化全部 chunk 并原子写入 vectors.npy 与 vector_index.json。"""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        chunks = conn.execute(
            "SELECT chunk_id, title, body FROM chunk ORDER BY chunk_id").fetchall()
    finally:
        conn.close()
    total = len(chunks)

    done_ids, done_vecs = load_partial()
    done_set = set(done_ids)
    if done_ids:
        print(f"  断点续跑：已完成 {len(done_ids)}/{total}")
    todo = [(cid, t, b) for cid, t, b in chunks if cid not in done_set]

    t0 = time.time()
    n_req = 0
    for off in range(0, len(todo), batch):
        part = todo[off:off + batch]
        texts = [chunk_embed_text(t, b) for _cid, t, b in part]
        vecs = embed(texts)
        n_req += 1
        for (cid, _t, _b), v in zip(part, vecs):
            if len(v) != EMBED_DIM:
                raise RuntimeError(f"{cid} 维度 {len(v)} != {EMBED_DIM}")
            done_ids.append(cid)
            done_vecs.append(np.asarray(v, dtype=np.float32))
        done_now = total - len(todo) + off + len(part)
        if done_now % 512 < batch or done_now == total:
            dt = time.time() - t0
            print(f"  {done_now}/{total}  ({dt:.0f}s, {done_now / max(dt, 1e-9):.0f} chunk/s)")
        save_partial(done_ids, done_vecs)            # 每批落盘，随时可断

    # 按 chunk_id 排序对齐（与读库顺序一致），原子写正式文件
    order = sorted(range(len(done_ids)), key=lambda i: done_ids[i])
    ids = [done_ids[i] for i in order]
    mat = np.stack([done_vecs[i] for i in order]).astype(np.float32)
    assert [c[0] for c in chunks] == ids, "chunk_id 集合与 chunk 表不一致"
    tmp_npy = VECTORS_PATH + ".tmp"
    with open(tmp_npy, "wb") as fh:                # 传文件句柄，避免 np.save 自动加 .npy 后缀
        np.save(fh, mat)
    os.replace(tmp_npy, VECTORS_PATH)
    index = {"model": "bge-m3", "dim": EMBED_DIM, "count": len(ids),
             "text_format": "chunk_embed_text(title, body) = title + '\\n\\n' + body",
             "normalized": "L2 (server --embd-normalize 2)", "chunk_ids": ids}
    tmp_json = INDEX_PATH + ".tmp"
    with open(tmp_json, "w", encoding="utf-8") as fh:
        json.dump(index, fh, ensure_ascii=False)
    os.replace(tmp_json, INDEX_PATH)
    os.unlink(PARTIAL_PATH)
    return {"count": len(ids), "dim": EMBED_DIM, "requests": n_req,
            "seconds": round(time.time() - t0, 1)}


def status() -> None:
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    try:
        n_chunk = conn.execute("SELECT COUNT(*) FROM chunk").fetchone()[0]
        n_fts = conn.execute("SELECT COUNT(*) FROM chunk_fts").fetchone()[0]
    finally:
        conn.close()
    print(f"chunk     : {n_chunk}")
    print(f"chunk_fts : {n_fts}")
    ids, _ = load_partial()
    print(f"partial   : {len(ids)}")
    if os.path.exists(VECTORS_PATH) and os.path.exists(INDEX_PATH):
        idx = json.load(open(INDEX_PATH, encoding="utf-8"))
        print(f"vectors   : {idx['count']} x {idx['dim']}  ({VECTORS_PATH})")
    else:
        print("vectors   : 未生成")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="WP-05a：重建 chunk_fts + 向量化全部 chunk")
    ap.add_argument("--db", default=DB_PATH)
    ap.add_argument("--fts-only", action="store_true", help="只重建 chunk_fts")
    ap.add_argument("--status", action="store_true", help="只打印进度")
    args = ap.parse_args(argv)

    if args.status:
        status()
        return 0

    print(f"① 重建 chunk_fts（{args.db}）...")
    n = rebuild_fts(args.db)
    print(f"  chunk_fts = {n} 行，与 chunk 对齐 ✓")
    if args.fts_only:
        return 0

    print(f"② 向量化全部 chunk（batch={BATCH}，:11435）...")
    st = vectorize(args.db)
    print(f"  vectors.npy = {st['count']} x {st['dim']}，{st['seconds']}s")
    print("③ 已写 kb/vectors.npy + kb/vector_index.json ✓")
    return 0


if __name__ == "__main__":
    sys.exit(main())
