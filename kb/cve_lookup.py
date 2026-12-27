#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cve_lookup — CVE 库查询接口。

提供 `lookup_product(name, version)`、`lookup_cve(cve_id)` 与 `lookup_exploits(cve_id)`。
索引将候选缩小到产品级，版本范围比较在应用层完成；默认过滤
`vulnerable=1 AND requires_context=0`，并合并 ExploitDB 与 CISA KEV 信号。
"""
import os
import re
import sqlite3

def _default_cve_db():
    env_dir = os.environ.get("PARALLAX_KB_DIR")
    if env_dir:
        return os.path.join(os.path.abspath(env_dir), "cve.sqlite")
    here = os.path.dirname(os.path.abspath(__file__))
    local = os.path.join(here, "cve.sqlite")
    parent = os.path.join(os.path.dirname(os.path.dirname(here)), "kb", "cve.sqlite")
    if not os.path.exists(local) and os.path.exists(parent):
        return parent
    return local


DB_DEFAULT = _default_cve_db()


# ── 版本比较 ────────────────────────────────────────────────────────
_NUM_RE = re.compile(r"(\d+)")


def _keys(v):
    """把版本串切成可比较的元组：'1.18.0' → (1,18,0)；'1.18.0-rc1' → (1,18,0,-1)"""
    if not v or v == "*":
        return None
    v = v.strip().lower()
    pre = 0
    # 先截断预发布后缀再提取数字，避免预发布版排在正式版之后
    m = re.search(r"(rc|beta|alpha|dev|pre)", v)
    if m:
        pre = -1                      # 预发布版排在正式版前
        v = v[:m.start()]
    nums = _NUM_RE.findall(v)
    if not nums:
        return None
    return tuple(int(x) for x in nums[:4]) + (pre,)


def _vercmp(a, b):
    """-1 / 0 / 1。任一方无法解析 → None（调用方按"不确定"处理）。"""
    ka, kb = _keys(a), _keys(b)
    if ka is None or kb is None:
        return None
    n = max(len(ka), len(kb))
    ka = ka + (0,) * (n - len(ka))
    kb = kb + (0,) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def version_in_range(version, exact, s_incl, s_excl, e_incl, e_excl):
    """判断 version 是否落在某条 cpeMatch 的范围内。

    返回 True / False / None（None = 版本串无法解析，需人工确认）。
    """
    if exact and exact != "*":
        c = _vercmp(version, exact)
        if c is None:
            return None
        return c == 0

    if not any([s_incl, s_excl, e_incl, e_excl]):
        return None                    # 通配版本，无法判定

    for bound, want, label in ((s_incl, 1, "startIncluding"), (s_excl, 1, "startExcluding"),
                               (e_incl, -1, "endIncluding"), (e_excl, -1, "endExcluding")):
        if not bound:
            continue
        c = _vercmp(version, bound)
        if c is None:
            return None
        if label == "startIncluding" and c < 0:
            return False
        if label == "startExcluding" and c <= 0:
            return False
        if label == "endIncluding" and c > 0:
            return False
        if label == "endExcluding" and c >= 0:
            return False
    return True


# ── 查询 ────────────────────────────────────────────────────────────
def _connect(db=None):
    path = db or DB_DEFAULT
    if not os.path.exists(path):
        raise FileNotFoundError("CVE 库不存在：%s（先跑 kb/build_cve.py）" % path)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


# ExploitDB 查询辅助（相关表缺失时退化为空结果）
_EDB_SELECT = ("e.id, e.type, e.platform, e.date_published, e.file_path,"
               " e.author, e.verified, e.description, e.codes")


def _has_table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (name,)).fetchone() is not None


def _edb_entries(conn, cve_id, limit=None):
    """CVE → ExploitDB 条目列表（Row）。桥表缺失时退化到 exploit_db.cve_id。"""
    if _has_table(conn, "exploit_db_cve"):
        sql = ("SELECT %s FROM exploit_db_cve m JOIN exploit_db e ON e.id=m.edb_id"
               " WHERE m.cve_id=? ORDER BY CAST(e.id AS INTEGER) DESC" % _EDB_SELECT)
        params = [cve_id]
    elif _has_table(conn, "exploit_db"):
        sql = ("SELECT %s FROM exploit_db e WHERE e.cve_id=?"
               " ORDER BY CAST(e.id AS INTEGER) DESC" % _EDB_SELECT)
        params = [cve_id]
    else:
        return []
    if limit:
        sql += " LIMIT ?"
        params.append(int(limit))
    return conn.execute(sql, params).fetchall()


def _edb_ids_map(conn, cve_ids, cap=3):
    """一次查出多个 CVE 的 EDB-ID（产品查询避免 N+1）。返回 {cve_id: [id,...]}。"""
    ids = [c["id"] if isinstance(c, sqlite3.Row) else c for c in cve_ids]
    ids = [c for c in ids if c]
    if not ids:
        return {}
    ph = ",".join("?" * len(ids))
    if _has_table(conn, "exploit_db_cve"):
        rows = conn.execute(
            "SELECT m.cve_id, m.edb_id FROM exploit_db_cve m WHERE m.cve_id IN (%s)"
            " ORDER BY CAST(m.edb_id AS INTEGER) DESC" % ph, ids)
    elif _has_table(conn, "exploit_db"):
        rows = conn.execute(
            "SELECT cve_id, id AS edb_id FROM exploit_db WHERE cve_id IN (%s)"
            " ORDER BY CAST(id AS INTEGER) DESC" % ph, ids)
    else:
        return {}
    out = {}
    for r in rows:
        lst = out.setdefault(r["cve_id"], [])
        if len(lst) < cap:
            lst.append(r["edb_id"])
    return out


def resolve_product(conn, name):
    """产品名 → 候选 (vendor, product) 列表。先查别名表，再退化为同名匹配。"""
    name = (name or "").strip().lower()
    if not name:
        return []
    out = []
    for r in conn.execute(
            "SELECT vendor, product FROM product_alias WHERE alias=? ORDER BY confidence DESC",
            (name,)):
        out.append((r["vendor"], r["product"]))
    # 别名没有时，按 product 名直接找（覆盖绝大多数 CPE）
    for r in conn.execute(
            "SELECT DISTINCT vendor, product FROM cve_cpe "
            "WHERE product=? AND vulnerable=1 LIMIT 10", (name,)):
        cand = (r["vendor"], r["product"])
        if cand not in out:
            out.append(cand)
    return out


def lookup_product(name, version, limit=20, db=None, include_context=False):
    """产品 + 版本 → CVE 列表。

    返回 {"query":..., "candidates":[...], "count":N, "cves":[...]}，
    结果按匹配确定性、利用可用性（KEV / PoC）、CVSS 分数排序。
    """
    conn = _connect(db)
    try:
        cands = resolve_product(conn, name)
        if not cands:
            return {"query": {"product": name, "version": version},
                    "candidates": [], "count": 0, "cves": [],
                    "note": "产品名未在库中找到（可能需要往 product_alias 加别名）"}

        where = ["vulnerable=1"]
        params = []
        if not include_context:
            where.append("requires_context=0")
        pairs = " OR ".join(["(vendor=? AND product=?)"] * len(cands))
        for v, p in cands:
            params.extend([v, p])

        rows = conn.execute(
            "SELECT cve_id, criteria, version, version_start_including,"
            " version_start_excluding, version_end_including, version_end_excluding"
            " FROM cve_cpe WHERE %s AND (%s)" % (" AND ".join(where), pairs),
            params).fetchall()

        hit = {}          # cve_id → (matched_criterion, confidence)
        for r in rows:
            ok = version_in_range(version, r["version"], r["version_start_including"],
                                  r["version_start_excluding"], r["version_end_including"],
                                  r["version_end_excluding"])
            if ok is False:
                continue
            conf = "exact" if r["version"] not in (None, "", "*") else (
                "range" if ok else "unknown")
            prev = hit.get(r["cve_id"])
            # 同一条 CVE 有多条 cpeMatch 时，取更强的证据
            if prev is None or (prev[1] == "unknown" and conf != "unknown"):
                hit[r["cve_id"]] = (r["criteria"], conf)

        if not hit:
            return {"query": {"product": name, "version": version},
                    "candidates": cands, "count": 0, "cves": []}

        ids = list(hit)
        ph = ",".join("?" * len(ids))
        edb_map = _edb_ids_map(conn, ids)          # 一次批量查，避免 N+1
        cves = []
        # 按匹配确定性 -> 利用可用性 -> CVSS 降序排序后再截断
        _fetch = list(conn.execute(
                "SELECT id, cvss_score, cvss_version, cvss31_severity, description,"
                " published, exploit_count, cwe_ids, kev FROM cve WHERE id IN (%s)" % ph,
                ids))
        _conf_rank = {"exact": 0, "range": 1, "unknown": 2}

        def _sort_key(row):
            _c = hit[row["id"]][1]
            _eids = edb_map.get(row["id"], [])
            _kev = bool(row["kev"])
            _has_poc = bool(_eids) or bool(row["exploit_count"])
            return (_conf_rank.get(_c, 3),          # ① 匹配更确定的在前
                    0 if _kev else (1 if _has_poc else 2),  # ② KEV > 有 PoC > 都没有
                    -(row["cvss_score"] or 0),      # ③ 同档里再按 CVSS
                    row["id"])

        _fetch.sort(key=_sort_key)
        for r in _fetch[:max(1, min(int(limit), 100))]:
            m = hit[r["id"]]
            eids = edb_map.get(r["id"], [])
            nvd_tag = bool(r["exploit_count"])
            cves.append({
                "id": r["id"],
                "cvss_score": r["cvss_score"],
                "cvss_version": r["cvss_version"],
                "severity": r["cvss31_severity"],
                "description": (r["description"] or "")[:300],
                "published": r["published"],
                "cwe_ids": r["cwe_ids"],
                "has_public_exploit": nvd_tag,
                "kev": bool(r["kev"]),
                "exploit_db_ids": eids,
                "has_exploit_code": nvd_tag or bool(eids),
                "matched_criterion": m[0],
                "match_confidence": m[1],
            })
        # match_confidence == 'unknown' 表示版本信息不足，未确定适用性
        _n_unknown = sum(1 for x in cves if x["match_confidence"] == "unknown")
        _note = None
        if _n_unknown:
            _note = ("其中 %d 条适用性未判定（match=unknown，版本信息不足）—— "
                     "不要把 unknown 当成确定受影响，需人工确认版本" % _n_unknown)
        return {"query": {"product": name, "version": version},
                "candidates": cands, "count": len(hit),
                **({"note": _note} if _note else {}),
                "cves": cves}
    finally:
        conn.close()


def lookup_cve(cve_id, db=None):
    """CVE 号 → 详情 + 受影响产品 + 可利用性信号。

    增加字段：kev / kev_date / exploit_db（最多 10 条 {id,type,platform,date,path}）。
    """
    conn = _connect(db)
    try:
        r = conn.execute("SELECT * FROM cve WHERE id=?", (cve_id.upper(),)).fetchone()
        if not r:
            return {"error": "未找到 %s（可能不在库覆盖的年份内）" % cve_id}
        products = []
        for p in conn.execute(
                "SELECT DISTINCT vendor, product, version, version_start_including,"
                " version_start_excluding, version_end_including, version_end_excluding"
                " FROM cve_cpe WHERE cve_id=? AND vulnerable=1 LIMIT 40", (r["id"],)):
            rng = []
            if p["version"] not in (None, "", "*"):
                rng.append("=" + p["version"])
            for k, lab in (("version_start_including", ">="), ("version_start_excluding", ">"),
                           ("version_end_including", "<="), ("version_end_excluding", "<")):
                if p[k]:
                    rng.append(lab + p[k])
            products.append(("%s:%s %s" % (p["vendor"], p["product"],
                                            " ".join(rng))).strip())
        refs = [dict(x) for x in conn.execute(
            "SELECT url, tags, is_exploit FROM cve_ref WHERE cve_id=? ORDER BY is_exploit DESC LIMIT 15",
            (r["id"],))]
        exploit_db = [{"id": e["id"], "type": e["type"], "platform": e["platform"],
                       "date": e["date_published"], "path": e["file_path"]}
                      for e in _edb_entries(conn, r["id"], 10)]
        return {
            "id": r["id"],
            "cvss_score": r["cvss_score"], "cvss_version": r["cvss_version"],
            "severity": r["cvss31_severity"], "vector": r["cvss31_vector"],
            "published": r["published"], "last_modified": r["last_modified"],
            "status": r["vuln_status"], "cwe_ids": r["cwe_ids"],
            "description": r["description"],
            "affected_products": products,
            "refs_count": r["refs_count"], "exploit_count": r["exploit_count"],
            "kev": bool(r["kev"]), "kev_date": r["kev_date"],
            "exploit_db": exploit_db,
            "refs": refs,
        }
    finally:
        conn.close()


def lookup_exploits(cve_id, db=None):
    """CVE 号 → 该 CVE 的**全部** ExploitDB 条目（独立函数，不限 10 条）。

    返回 {"cve_id":..., "count":N, "exploits":[{id,type,platform,date_published,
          author,file_path,verified,description,codes}, ...]}
    没有 EDB 条目、或库未装 exploit_db 表时返回 count=0 的空列表，不抛异常。
    """
    cid = (cve_id or "").strip().upper()
    conn = _connect(db)
    try:
        if not cid.startswith("CVE-"):
            return {"cve_id": cid, "count": 0, "exploits": [],
                    "note": "需要 CVE 编号（如 CVE-2021-44228）"}
        rows = _edb_entries(conn, cid)
        exploits = [{
            "id": e["id"], "type": e["type"], "platform": e["platform"],
            "date_published": e["date_published"], "author": e["author"],
            "file_path": e["file_path"], "verified": e["verified"],
            "description": e["description"], "codes": e["codes"],
        } for e in rows]
        return {"cve_id": cid, "count": len(exploits), "exploits": exploits}
    finally:
        conn.close()


# ── CLI ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    db = os.environ.get("CVE_DB")
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(0)
    q = sys.argv[1]
    if q.upper().startswith("CVE-"):
        print(json_dump(lookup_cve(q, db)) if False else lookup_cve(q, db))
    else:
        ver = sys.argv[2] if len(sys.argv) > 2 else ""
        r = lookup_product(q, ver, db=db)
        print("  候选厂商:", r["candidates"])
        print("  命中 %d 条" % r["count"])
        for c in r["cves"]:
            print("    %-16s %5s %-8s %-8s %s" % (
                c["id"], c["cvss_score"], c["severity"], c["match_confidence"],
                c["description"][:56]))
