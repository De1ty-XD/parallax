#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_cve — 从 NVD JSON feed 构建 kb/cve.sqlite（仅依赖标准库）。

要点：
- 默认查询过滤 `vulnerable=1 AND requires_context=0`，避免非漏洞平台 CPE 与 AND 节点误报；
- 版本边界原样存储，范围比较在应用层完成；
- `product_alias` 维护常见厂商/产品别名（如 `nginx -> f5:nginx`）。

用法：
    python3 kb/build_cve.py --years 2024 --db kb/cve.sqlite
    python3 kb/build_cve.py --years 2016-2025 --db kb/cve.sqlite
    python3 kb/build_cve.py --years recent --db kb/cve.sqlite
    python3 kb/build_cve.py --verify-only --db kb/cve.sqlite
"""
import argparse
import gzip
import io
import json
import os
import sqlite3
import sys
import time
import urllib.request

FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%s.json.gz"
UA = {"User-Agent": "local-cve-builder/1.0 (personal use)"}

DDL = """
CREATE TABLE IF NOT EXISTS cve (
  id                TEXT PRIMARY KEY,
  published         TEXT, published_ts      INTEGER,
  last_modified     TEXT, last_modified_ts  INTEGER,
  vuln_status       TEXT, source_identifier TEXT, description TEXT,
  cvss31_score      REAL, cvss31_severity   TEXT, cvss31_vector TEXT,
  cvss40_score      REAL, cvss40_severity   TEXT,
  cvss30_score      REAL, cvss2_score       REAL,
  cvss_score        REAL, cvss_version      TEXT,
  cwe_ids           TEXT,
  refs_count        INTEGER, exploit_count  INTEGER,
  kev               INTEGER DEFAULT 0, kev_date TEXT,
  ingested_at       TEXT, feed TEXT
);
CREATE TABLE IF NOT EXISTS cve_cpe (
  id INTEGER PRIMARY KEY, cve_id TEXT NOT NULL,
  config_id INTEGER, node_id INTEGER, node_operator TEXT, negate INTEGER,
  vulnerable INTEGER NOT NULL, criteria TEXT NOT NULL,
  part TEXT, vendor TEXT, product TEXT, version TEXT,
  update_ TEXT, edition TEXT, language_ TEXT, sw_edition TEXT,
  target_sw TEXT, target_hw TEXT, other_ TEXT,
  version_start_including TEXT, version_start_excluding TEXT,
  version_end_including   TEXT, version_end_excluding   TEXT,
  match_criteria_id TEXT, requires_context INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cve_ref (
  cve_id TEXT NOT NULL, url TEXT NOT NULL, source TEXT, tags TEXT,
  is_exploit INTEGER DEFAULT 0, source_id TEXT, title TEXT,
  published TEXT, verified INTEGER,
  PRIMARY KEY (cve_id, url)
);
CREATE TABLE IF NOT EXISTS cve_technique (
  cve_id TEXT NOT NULL, technique_id TEXT NOT NULL,
  source TEXT NOT NULL, confidence REAL,
  PRIMARY KEY (cve_id, technique_id, source)
);
CREATE TABLE IF NOT EXISTS product_alias (
  alias TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
  source TEXT, confidence REAL,
  PRIMARY KEY (alias, vendor, product)
);
CREATE TABLE IF NOT EXISTS feed_state (
  feed TEXT PRIMARY KEY, last_modified TEXT, fetched_at TEXT,
  sha256 TEXT, record_count INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cve_score    ON cve(cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cve_modified ON cve(last_modified_ts);
CREATE INDEX IF NOT EXISTS idx_cpe_lookup   ON cve_cpe(vendor, product, version);
CREATE INDEX IF NOT EXISTS idx_cpe_cve      ON cve_cpe(cve_id);
CREATE INDEX IF NOT EXISTS idx_cpe_sub      ON cve_cpe(vendor, product);
CREATE INDEX IF NOT EXISTS idx_ref_cve      ON cve_ref(cve_id);
CREATE INDEX IF NOT EXISTS idx_ref_exploit  ON cve_ref(cve_id) WHERE is_exploit = 1;
CREATE INDEX IF NOT EXISTS idx_ct_tech      ON cve_technique(technique_id);
CREATE INDEX IF NOT EXISTS idx_alias        ON product_alias(alias);
"""

# 常见 CPE 厂商/产品别名
SEED_ALIASES = [
    ("nginx", "f5", "nginx", "nvd-migration", 0.95),
    ("nginx", "nginx", "nginx", "historical", 0.80),
    ("apache", "apache", "http_server", "common", 0.90),
    ("httpd", "apache", "http_server", "common", 0.90),
    ("log4j", "apache", "log4j", "common", 0.90),
    ("log4j2", "apache", "log4j", "common", 0.85),
    ("spring", "vmware", "spring_framework", "common", 0.85),
    ("spring", "pivotal_software", "spring_framework", "historical", 0.70),
    ("tomcat", "apache", "tomcat", "common", 0.90),
    ("struts", "apache", "struts", "common", 0.90),
    ("wordpress", "wordpress", "wordpress", "common", 0.95),
    ("django", "djangoproject", "django", "common", 0.95),
    ("flask", "pallets", "flask", "common", 0.85),
    ("express", "expressjs", "express", "common", 0.85),
    ("jquery", "jquery", "jquery", "common", 0.95),
    ("openssl", "openssl", "openssl", "common", 0.95),
    ("openssh", "openbsd", "openssh", "common", 0.95),
    ("postgresql", "postgresql", "postgresql", "common", 0.95),
    ("mysql", "oracle", "mysql", "common", 0.90),
    ("redis", "redis", "redis", "common", 0.95),
    ("elasticsearch", "elastic", "elasticsearch", "common", 0.95),
    ("jenkins", "jenkins", "jenkins", "common", 0.95),
    ("gitlab", "gitlab", "gitlab", "common", 0.95),
    ("grafana", "grafana", "grafana", "common", 0.95),
    ("kubernetes", "kubernetes", "kubernetes", "common", 0.95),
]

EXPLOIT_TAGS = {"exploit", "third party advisory", "vendor advisory"}
CVSS_ORDER = ["cvss31", "cvss40", "cvss30", "cvss2"]     # 回退优先级


# ── 小工具 ──────────────────────────────────────────────────────────
def _iso_ts(s):
    """将 ISO 时间串转为 epoch 秒；解析失败返回 None。"""
    if not s:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return int(time.mktime(time.strptime(s[:26], fmt)))
        except (ValueError, TypeError):
            continue
    return None


def _split_cpe(criteria):
    """cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other"""
    if not criteria or not criteria.startswith("cpe:2.3:"):
        return None
    f = criteria.split(":")
    if len(f) < 13:
        return None
    v = f[2:]
    return {
        "part": v[0], "vendor": v[1], "product": v[2], "version": v[3],
        "update": v[4], "edition": v[5], "language": v[6], "sw_edition": v[7],
        "target_sw": v[8], "target_hw": v[9], "other": v[10],
    }


def _pick_cvss(metrics):
    """返回 (score, version, 各版本原始分)。按 3.1 > 4.0 > 3.0 > 2.0 回退。"""
    got = {"cvss31": None, "cvss40": None, "cvss30": None, "cvss2": None}
    m = metrics or {}
    for key, out in (("cvssMetricV31", "cvss31"), ("cvssMetricV40", "cvss40"),
                     ("cvssMetricV30", "cvss30"), ("cvssMetricV2", "cvss2")):
        arr = m.get(key) or []
        if not arr:
            continue
        d = (arr[0] or {}).get("cvssData") or {}
        if d.get("baseScore") is not None:
            got[out] = d
    for ver in CVSS_ORDER:
        d = got[ver]
        if d and d.get("baseScore") is not None:
            sev = d.get("baseSeverity") or (got[ver] or {}).get("baseSeverity")
            vec = d.get("vectorString")
            return float(d["baseScore"]), ver, sev, vec, got
    return None, None, None, None, got


def _parse_record(item):
    """一条 NVD 记录 → (cve_row, cpe_rows, ref_rows)。"""
    c = (item or {}).get("cve") or {}
    cid = c.get("id")
    if not cid:
        return None, [], []

    desc = ""
    for d in c.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value") or ""
            break

    score, ver, sev, vec, got = _pick_cvss(c.get("metrics"))
    cwe = sorted({w.get("value") for wk in (c.get("weaknesses") or [])
                  for w in (wk.get("description") or [])
                  if (w.get("value") or "").startswith("CWE-")})

    # 保留 config/node/operator 结构与四个版本边界
    cpe_rows = []
    for ci, conf in enumerate(c.get("configurations") or []):
        for ni, node in enumerate(conf.get("nodes") or []):
            op = node.get("operator")
            neg = 1 if node.get("negate") else 0
            # AND 或 negate 节点需多条件同时满足，标记为 requires_context
            req = 1 if (op or "").upper() == "AND" or neg else 0
            for mc in node.get("cpeMatch") or []:
                parts = _split_cpe(mc.get("criteria"))
                if not parts:
                    continue
                cpe_rows.append((
                    cid, ci, ni, op, neg,
                    1 if mc.get("vulnerable") else 0,
                    mc.get("criteria"),
                    parts["part"], parts["vendor"], parts["product"], parts["version"],
                    parts["update"], parts["edition"], parts["language"],
                    parts["sw_edition"], parts["target_sw"], parts["target_hw"], parts["other"],
                    mc.get("versionStartIncluding"), mc.get("versionStartExcluding"),
                    mc.get("versionEndIncluding"), mc.get("versionEndExcluding"),
                    mc.get("matchCriteriaId"), req,
                ))

    ref_rows, exploit_n = [], 0
    for r in c.get("references") or []:
        tags = [t.lower() for t in (r.get("tags") or [])]
        is_ex = 1 if "exploit" in tags else 0
        exploit_n += is_ex
        ref_rows.append((cid, r.get("url") or "", r.get("source"),
                         ",".join(tags), is_ex, None, None, None, None))

    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    row = (
        cid, c.get("published"), _iso_ts(c.get("published")),
        c.get("lastModified"), _iso_ts(c.get("lastModified")),
        c.get("vulnStatus"), c.get("sourceIdentifier"), desc,
        (got["cvss31"] or {}).get("baseScore"), (got["cvss31"] or {}).get("baseSeverity"),
        (got["cvss31"] or {}).get("vectorString"),
        (got["cvss40"] or {}).get("baseScore"), (got["cvss40"] or {}).get("baseSeverity"),
        (got["cvss30"] or {}).get("baseScore"), (got["cvss2"] or {}).get("baseScore"),
        score, ver, ",".join(cwe),
        len(ref_rows), exploit_n, 0, None, now, None,
    )
    return row, cpe_rows, ref_rows


# 下载与建库
def fetch_year(year, cache_dir):
    """下载并解压某年的 feed，返回 (json_text, raw_bytes)。有缓存则复用。"""
    os.makedirs(cache_dir, exist_ok=True)
    gz = os.path.join(cache_dir, "nvdcve-2.0-%s.json.gz" % year)
    if str(year) in ("recent", "modified"):
        # 增量源每次重下，避免复用旧缓存
        try:
            os.remove(gz)
        except OSError:
            pass
    if not os.path.exists(gz) or os.path.getsize(gz) < 1024:
        url = FEED_URL % year
        print("  下载 %s …" % url, flush=True)
        t0 = time.time()
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=180) as r, open(gz, "wb") as f:
            raw = r.read()
            f.write(raw)
        print("    完成 %.1f MB，用时 %.1fs" % (len(raw) / 1e6, time.time() - t0), flush=True)
    raw = open(gz, "rb").read()
    return gzip.decompress(raw).decode("utf-8", "replace"), raw


def build(db_path, years, cache_dir, keep_all_status=False):
    conn = sqlite3.connect(db_path)
    conn.executescript(DDL)
    conn.executemany("INSERT OR REPLACE INTO product_alias VALUES (?,?,?,?,?)",
                     SEED_ALIASES)
    conn.commit()

    total_cve = total_cpe = total_ref = 0
    skipped_rejected = 0
    for y in years:
        t0 = time.time()
        try:
            text, raw = fetch_year(y, cache_dir)
        except Exception as e:
            print("  ⚠️ %s 下载失败：%s" % (y, e), flush=True)
            continue
        print("  解析 %s（%.1f MB 解压）…" % (y, len(text) / 1e6), flush=True)
        data = json.loads(text)
        items = data.get("vulnerabilities") or []

        cve_rows, cpe_rows, ref_rows = [], [], []
        for it in items:
            row, cpes, refs = _parse_record(it)
            if not row:
                continue
            # 跳过已拒绝的 CVE
            if not keep_all_status and (row[5] or "").lower() == "rejected":
                skipped_rejected += 1
                continue
            cve_rows.append(row[:-1] + (y,))
            cpe_rows.extend(cpes)
            ref_rows.extend(refs)

        conn.executemany(
            "INSERT OR REPLACE INTO cve VALUES (%s)" % ",".join("?" * 24), cve_rows)
        conn.executemany(
            "INSERT OR REPLACE INTO cve_cpe (cve_id, config_id, node_id, node_operator,"
            " negate, vulnerable, criteria, part, vendor, product, version, update_,"
            " edition, language_, sw_edition, target_sw, target_hw, other_,"
            " version_start_including, version_start_excluding, version_end_including,"
            " version_end_excluding, match_criteria_id, requires_context)"
            " VALUES (%s)" % ",".join("?" * 24), cpe_rows)
        conn.executemany(
            "INSERT OR REPLACE INTO cve_ref VALUES (%s)" % ",".join("?" * 9), ref_rows)
        conn.execute("INSERT OR REPLACE INTO feed_state VALUES (?,?,?,?,?)",
                     (str(y), data.get("timestamp"), time.strftime("%Y-%m-%dT%H:%M:%S"),
                      None, len(cve_rows)))
        conn.commit()

        total_cve += len(cve_rows); total_cpe += len(cpe_rows); total_ref += len(ref_rows)
        print("    %s: %d CVE / %d CPE / %d refs，%.1fs"
              % (y, len(cve_rows), len(cpe_rows), len(ref_rows), time.time() - t0), flush=True)
        del data, items, cve_rows, cpe_rows, ref_rows, text

    conn.execute("ANALYZE")
    conn.commit()
    conn.close()
    print("\n  合计 %d CVE / %d CPE / %d refs（跳过 Rejected %d 条）"
          % (total_cve, total_cpe, total_ref, skipped_rejected))


def main():
    ap = argparse.ArgumentParser(description="NVD CVE 库构建器")
    ap.add_argument("--years", default="2024", help="如 2024 或 2016-2025")
    ap.add_argument("--db", default="kb/cve.sqlite")
    ap.add_argument("--cache", default="/tmp/nvd_cache")
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()

    if a.verify_only:
        verify(a.db)
        return

    ys = a.years
    if ys == "recent":
        # recent 源覆盖近期新增/修订 CVE
        years = ["recent"]
    elif "-" in ys:
        s, e = ys.split("-")
        years = list(range(int(s), int(e) + 1))
    else:
        years = [int(x) for x in ys.split(",")]

    print("═" * 70)
    print("  构建 CVE 库：%d 年（%s）→ %s" % (len(years), a.years, a.db))
    print("═" * 70, flush=True)
    build(a.db, years, a.cache)
    if os.path.getsize(a.db) > 0:
        print("  DB 体积：%.1f MB" % (os.path.getsize(a.db) / 1e6))


def verify(db_path):
    """库体检：表行数 / 别名 / 抽样查询。"""
    if not os.path.exists(db_path):
        print("  ❌ 库不存在：%s" % db_path)
        return
    conn = sqlite3.connect(db_path)
    print("  DB: %s（%.1f MB）" % (db_path, os.path.getsize(db_path) / 1e6))
    for t in ("cve", "cve_cpe", "cve_ref", "product_alias", "feed_state"):
        try:
            n = conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
            print("    %-16s %8d" % (t, n))
        except sqlite3.Error as e:
            print("    %-16s  ❌ %s" % (t, e))
    try:
        n = conn.execute("SELECT COUNT(*) FROM cve_cpe WHERE vulnerable=1 AND requires_context=0").fetchone()[0]
        print("    可用 CPE 行（vulnerable=1 AND requires_context=0）: %d" % n)
    except sqlite3.Error:
        pass
    for cid in ("CVE-2021-44228", "CVE-2021-23017"):
        r = conn.execute("SELECT id,cvss_score,cvss_version,description FROM cve WHERE id=?", (cid,)).fetchone()
        if r:
            print("    %s  cvss=%s(%s)  %s…" % (r[0], r[1], r[2], (r[3] or "")[:60]))
    conn.close()


if __name__ == "__main__":
    sys.exit(main())
