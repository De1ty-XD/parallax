#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
update_all — 按顺序更新 NVD CVE、ExploitDB 与 CISA KEV 数据。

必须先运行 build_cve.py，再运行 build_exploits.py 回填 kev 字段
（build_cve 使用 INSERT OR REPLACE 会重置 kev / kev_date）。

用法：
    python3 kb/update_all.py              # 日常增量
    python3 kb/update_all.py --full       # 全量重建十年
    python3 kb/update_all.py --check      # 仅查看现状
    python3 kb/update_all.py --cron       # 静默模式（仅出错时输出）
"""
import argparse
import os
import sqlite3
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
DB = os.path.join(ROOT, "kb", "cve.sqlite")


def run(cmd, label, quiet=False):
    """跑一步，返回 (ok, 耗时秒)。"""
    t0 = time.time()
    if not quiet:
        print("\n▶ %s" % label)
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=3600)
    except subprocess.TimeoutExpired:
        print("  ❌ 超时")
        return False, time.time() - t0
    dt = time.time() - t0
    if p.returncode != 0:
        print("  ❌ 失败（rc=%d）" % p.returncode)
        tail = ((p.stderr or "") + (p.stdout or "")).strip().splitlines()[-6:]
        for line in tail:
            print("     " + line[:160])
        return False, dt
    if not quiet:
        # 只回显关键行，避免刷屏
        for line in (p.stdout or "").splitlines():
            ls = line.strip()
            if any(k in ls for k in ("合计", "DB 体积", "行数", "kev", "KEV", "映射", "缓存",
                                     "exploit_db", "完成", "通过")):
                print("  " + ls[:150])
    return True, dt


def stats():
    """读库现状。库不存在则返回 None。"""
    if not os.path.exists(DB):
        return None
    try:
        c = sqlite3.connect(DB)
        d = {"size_mb": os.path.getsize(DB) / 1e6}
        for t in ("cve", "cve_cpe", "cve_ref", "exploit_db", "exploit_db_cve",
                  "product_alias", "feed_state"):
            try:
                d[t] = c.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
            except sqlite3.Error:
                d[t] = None
        try:
            d["kev"] = c.execute("SELECT COUNT(*) FROM cve WHERE kev=1").fetchone()[0]
        except sqlite3.Error:
            d["kev"] = None
        row = c.execute("SELECT MAX(published) FROM cve").fetchone()
        d["latest_published"] = row[0] if row else None
        c.close()
        return d
    except Exception:
        return None


def show(d, quiet=False):
    if not d:
        print("  （库不存在）")
        return
    if quiet:
        return
    print("  库体积        : %.1f MB" % d["size_mb"])
    print("  CVE           : %s" % (f"{d['cve']:,}" if d["cve"] else "—"))
    print("  CPE           : %s" % (f"{d['cve_cpe']:,}" if d["cve_cpe"] else "—"))
    print("  exploit-db    : %s" % (f"{d['exploit_db']:,}" if d.get("exploit_db") else "未接入"))
    print("  KEV（库内）   : %s" % (f"{d['kev']:,}" if d.get("kev") else "未接入"))
    print("  最新发布日    : %s" % (d.get("latest_published") or "—"))


def main():
    ap = argparse.ArgumentParser(description="一键更新 CVE / exploit-db / KEV")
    ap.add_argument("--full", action="store_true", help="全量重建十年（默认只做近期增量）")
    ap.add_argument("--check", action="store_true", help="只看现状，不下载")
    ap.add_argument("--cron", action="store_true", help="静默模式（只在出错时输出）")
    ap.add_argument("--years", default="2016-2025", help="--full 时的年份范围")
    a = ap.parse_args()
    q = a.cron

    if not q:
        print("═" * 70)
        print("  一键更新  ·  %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        print("═" * 70)

    before = stats()
    if not q:
        print("\n【更新前】")
        show(before, q)

    if a.check:
        return 0

    steps = []
    if a.full:
        steps.append(([PY, "kb/build_cve.py", "--years", a.years], "CVE 全量重建（%s）" % a.years))
    else:
        steps.append(([PY, "kb/build_cve.py", "--years", "recent"],
                      "CVE 增量（NVD recent 源，近 8 天）"))
    # 须在 build_cve 之后运行以回填 kev 字段
    steps.append(([PY, "kb/build_exploits.py", "--refresh"],
                  "exploit-db 刷新 + KEV 回填"))

    results = []
    t0 = time.time()
    for cmd, label in steps:
        ok, dt = run(cmd, label, quiet=q)
        results.append((label, ok, dt))

    after = stats()
    total = time.time() - t0

    if q:
        bad = [r for r in results if not r[1]]
        if bad:
            print("[update_all] 失败: %s" % ", ".join(r[0] for r in bad))
            return 1
        return 0

    print("\n【结果】")
    for label, ok, dt in results:
        print("  %s %-40s %6.1fs" % ("✅" if ok else "❌", label[:40], dt))
    print("  " + "─" * 58)
    print("  总计 %.1fs" % total)

    if before and after:
        print("\n【变化】")
        for k, name in (("cve", "CVE"), ("cve_cpe", "CPE"),
                        ("exploit_db", "exploit-db"), ("kev", "KEV")):
            b, af = before.get(k), after.get(k)
            if b is None or af is None:
                continue
            delta = af - b
            print("  %-12s %s → %s  (%+d)" % (name, f"{b:,}", f"{af:,}", delta))

    print("\n【更新后】")
    show(after)

    ok_all = all(r[1] for r in results)
    print("\n" + "═" * 70)
    print("  %s" % ("✅ 更新完成" if ok_all else "❌ 有步骤失败，见上"))
    print("═" * 70)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
