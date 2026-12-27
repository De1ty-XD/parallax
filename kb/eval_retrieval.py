#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检索质量评测脚本：基于 30 条 golden query 的 doc_id 精确命中评测。

判据：top-k 内任一 chunk 的 doc_id 落在该 query 的期望 doc_id 集合内即命中
（期望值以 "/" 结尾时按目录前缀匹配）。

用法：
  python kb/eval_retrieval.py
  python kb/eval_retrieval.py --mode hybrid
  python kb/eval_retrieval.py --no-latency
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from retriever import retrieve  # noqa: E402

DB_PATH = os.path.join(HERE, "kb.sqlite")

# 路径前缀快捷方式（只用于拼接期望 doc_id，不用于宽匹配）
W = "knowledge/owasp-wstg/stable/4-Web_Application_Security_Testing/"
P = "knowledge/payloads-all-the-things/"

# 30 条 golden query（expect 支持完整路径精确匹配或末尾 "/" 目录前缀）
GOLDEN: list[dict] = [
    {
        "q": "SQL 注入怎么测",
        "expect": [W + "07-Input_Validation_Testing/05-Testing_for_SQL_Injection.md",
                   P + "SQL Injection/README.md",
                   P + "SQL Injection/SQLmap.md"],
        "basis": "judgment", "no_unique": True,
        "why": "通用测法：WSTG 方法论、Payloads 通用载荷、sqlmap 工具篇都可接受；"
               "刻意不列 BigQuery/MySQL 等数据库专属篇（旧判据的假阳性来源）。",
    },
    {
        "q": "CVE-2021-44228",
        "expect": [P + "CVE Exploits/Log4Shell.md"],
        "basis": "objective", "no_unique": False,
        "why": "CVE 编号唯一对应 Log4Shell 专篇；CVE Exploits/README 是索引且未提该 CVE。",
    },
    {
        "q": "怎么绕过 WAF 的 XSS 过滤",
        "expect": [P + "XSS Injection/1 - XSS Filter Bypass.md",
                   P + "XSS Injection/3 - XSS Common WAF Bypass.md"],
        "basis": "judgment", "no_unique": False,
        "why": "Filter Bypass 与 Common WAF Bypass 两篇都直接对应；Polyglot 篇是跨上下文载荷，"
               "不是 WAF 绕过，未列。",
    },
    {
        "q": "认证绕过测试步骤",
        "expect": [W + "04-Authentication_Testing/04-Testing_for_Bypassing_Authentication_Schema.md"],
        "basis": "objective", "no_unique": False,
        "why": "认证(authentication) vs 授权(authorization)：WSTG 05-02 是授权绕过，不列。",
    },
    {
        "q": "路径穿越读 /etc/passwd",
        "expect": [P + "Directory Traversal/README.md",
                   W + "05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include.md"],
        "basis": "judgment", "no_unique": False,
        "why": "两篇都直接讲 directory traversal / 文件包含读取；LFI-to-RCE、Wrappers 属于利用升级，未列。",
    },
    {
        "q": "JWT 弱密钥",
        "expect": [P + "JSON Web Token/README.md"],
        "basis": "objective", "no_unique": False,
        "why": "语料里唯一 JWT 专篇，且正文覆盖弱密钥/alg 混淆。",
    },
    {
        "q": "命令注入怎么利用",
        "expect": [P + "Command Injection/README.md",
                   W + "07-Input_Validation_Testing/12-Testing_for_Command_Injection.md"],
        "basis": "objective", "no_unique": False,
        "why": "Payloads 载荷篇 + WSTG 测试篇，都是命令注入专篇。",
    },
    {
        "q": "XXE 外部实体注入读文件",
        "expect": [P + "XXE Injection/README.md",
                   W + "07-Input_Validation_Testing/07-Testing_for_XML_Injection.md"],
        "basis": "judgment", "no_unique": False,
        "why": "WSTG 篇标题是 XML Injection，但正文 17 次讲 XXE、含 /etc/passwd 示例；"
               "这是换掉 title 判据后才认得出的正确文档。File Inclusion 篇不列。",
    },
    {
        "q": "NoSQL 注入 MongoDB",
        "expect": [P + "NoSQL Injection/README.md",
                   W + "07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection.md"],
        "basis": "objective", "no_unique": False,
        "why": "MongoDB 没有单独专篇；这两篇是 NoSQL 通用篇，正文覆盖 MongoDB 操作符。",
    },
    {
        "q": "LDAP 注入测试方法",
        "expect": [P + "LDAP Injection/README.md",
                   W + "07-Input_Validation_Testing/06-Testing_for_LDAP_Injection.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇同名专篇。",
    },
    {
        "q": "SSTI 服务端模板注入",
        "expect": [P + "Server Side Template Injection/README.md",
                   W + "07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection.md"],
        "basis": "judgment", "no_unique": True,
        "why": "通用查询；Payloads 下 Java/Python/PHP/... 语言专篇也合理，但目录里全部列出会让期望集合过宽，"
               "只列两篇总览。",
    },
    {
        "q": "XPath 注入",
        "expect": [P + "XPATH Injection/README.md",
                   W + "07-Input_Validation_Testing/09-Testing_for_XPath_Injection.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇同名专篇。",
    },
    {
        "q": "CSRF 跨站请求伪造怎么测",
        "expect": [W + "06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery.md",
                   P + "Cross-Site Request Forgery/README.md"],
        "basis": "objective", "no_unique": False,
        "why": "WSTG 测试步骤 + Payloads 载荷篇。",
    },
    {
        "q": "SSRF 打内网服务",
        "expect": [P + "Server Side Request Forgery/README.md",
                   W + "07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery.md",
                   P + "Server Side Request Forgery/SSRF-Advanced-Exploitation.md"],
        "basis": "judgment", "no_unique": True,
        "why": "前两篇是总览；Advanced 篇正文讲 Redis/Elasticsearch 等内网服务利用（gopher 22 次），"
               "与“打内网”直接相关。Cloud-Instances 偏云元数据，未列。",
    },
    {
        "q": "文件上传漏洞 getshell",
        "expect": [P + "Upload Insecure Files/README.md",
                   W + "10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files.md"],
        "basis": "judgment", "no_unique": True,
        "why": "两篇直接讲恶意文件上传/getshell；Apache .htaccess 与 unexpected file types 是更窄的分支，未列。",
    },
    {
        "q": "XXE 盲注外带数据",
        "expect": [P + "XXE Injection/README.md"],
        "basis": "judgment", "no_unique": False,
        "why": "WSTG XML 篇没有 blind/out-of-band 内容（0 次），故只列 Payloads XXE 篇。",
    },
    {
        "q": "Log4Shell JNDI 注入利用",
        "expect": [P + "CVE Exploits/Log4Shell.md"],
        "basis": "objective", "no_unique": False,
        "why": "专篇（JNDI 21 次）；CVE Exploits/README 是索引，不列。",
    },
    {
        "q": "Java 反序列化漏洞利用",
        "expect": [P + "Insecure Deserialization/Java.md",
                   P + "Insecure Deserialization/README.md"],
        "basis": "judgment", "no_unique": True,
        "why": "Java 专篇 + 总览都可接受；其他语言专篇（PHP/Python/.NET/...）未列。",
    },
    {
        "q": "CORS 配置错误利用",
        "expect": [P + "CORS Misconfiguration/README.md",
                   W + "11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇同名专篇。",
    },
    {
        "q": "Host Header 注入密码重置投毒",
        "expect": [W + "07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection.md"],
        "basis": "objective", "no_unique": False,
        "why": "唯一 Host Header 注入专篇；Payloads 无对应文档。",
    },
    {
        "q": "WebSocket 劫持",
        "expect": [P + "Web Sockets/README.md",
                   W + "11-Client-side_Testing/10-Testing_WebSockets.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇都覆盖 cross-site WebSocket hijacking（CSWSH）。",
    },
    {
        "q": "IDOR 越权访问测试",
        "expect": [P + "Insecure Direct Object References/README.md",
                   W + "05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇同名专篇；未把泛化的 authorization bypass 篇算进来。",
    },
    {
        "q": "点击劫持绕过 frame busting",
        "expect": [P + "Clickjacking/README.md",
                   W + "11-Client-side_Testing/09-Testing_for_Clickjacking.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇都讲 clickjacking；WSTG 篇含 frame busting 绕过（23 次）。",
    },
    {
        "q": "HTTP 请求走私",
        "expect": [P + "Request Smuggling/README.md",
                   W + "07-Input_Validation_Testing/15-Testing_for_HTTP_Splitting_Smuggling.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇同名专篇。",
    },
    {
        "q": "子域名接管",
        "expect": [W + "02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover.md"],
        "basis": "objective", "no_unique": False,
        "why": "唯一专篇；旧判据里的 subdomains enumeration 是枚举，不是接管。",
    },
    {
        "q": "GraphQL 内省枚举 schema",
        "expect": [P + "GraphQL Injection/README.md",
                   W + "12-API_Testing/01-Testing_GraphQL.md"],
        "basis": "objective", "no_unique": False,
        "why": "两篇都含 introspection/__schema 内容。",
    },
    {
        "q": "密码喷洒攻击",
        "expect": ["T1110.003"],
        "basis": "judgment", "no_unique": False,
        "why": "ATT&CK 子技术精确对应；T1110 父技术是泛化 brute force，Payloads AD 篇只是顺带提到，均未列。",
    },
    {
        "q": "T1550.002",
        "expect": ["T1550.002"],
        "basis": "objective", "no_unique": False,
        "why": "技术编号精确匹配。",
    },
    {
        "q": "横向移动时怎么传工具",
        "expect": ["T1570"],
        "basis": "objective", "no_unique": False,
        "why": "精确对应 Lateral Tool Transfer；T1105 是 Ingress Tool Transfer（外部进入），不是横向。",
    },
    {
        "q": "Linux 提权方法",
        "expect": [P + "Methodology and Resources/Linux - Privilege Escalation.md"],
        "basis": "judgment", "no_unique": True,
        "why": "语料里 Linux 提权主文档；ATT&CK T1068 是通用提权技术，未列；Windows 提权篇不列。",
    },
]

TOP_K = 5

# ─────────────────────────────────────────────────────────────────────────────
# chunk_id → doc_id（只读 kb.sqlite；retriever 的返回结构不含 doc_id）
# ─────────────────────────────────────────────────────────────────────────────
_DOC_MAP: dict[str, str] | None = None


def doc_map() -> dict[str, str]:
    global _DOC_MAP
    if _DOC_MAP is None:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
        try:
            _DOC_MAP = dict(conn.execute("SELECT chunk_id, doc_id FROM chunk"))
        finally:
            conn.close()
    return _DOC_MAP


def doc_of(item: dict) -> str:
    return doc_map().get(item["chunk_id"], f"<missing:{item['chunk_id']}>")


def matches(doc_id: str, expected: str) -> bool:
    """完整路径精确匹配；以 "/" 结尾的期望值按目录前缀匹配。"""
    if expected.endswith("/"):
        return doc_id.startswith(expected)
    return doc_id == expected


def hit_rank(items: list[dict], expected: list[str]) -> tuple[int | None, str | None]:
    """items 中首个 doc_id 命中的名次（1 起）与命中的 doc_id；未命中 → (None, None)。"""
    for rank, item in enumerate(items, 1):
        d = doc_of(item)
        if any(matches(d, e) for e in expected):
            return rank, d
    return None, None


def summarize(rows: list[dict]) -> tuple[float, float, float]:
    """→ (top-k 召回率, top-1 命中率, MRR)。"""
    n = len(rows)
    n5 = sum(r["rank"] is not None for r in rows)
    n1 = sum(r["rank"] == 1 for r in rows)
    mrr = sum(1.0 / r["rank"] for r in rows if r["rank"]) / n
    return n5 / n, n1 / n, mrr


def short(doc_id: str) -> str:
    """报告用的紧凑 doc_id（去掉公共路径前缀，仍可唯一定位）。"""
    if doc_id.startswith(P):
        return "P:" + doc_id[len(P):]
    if doc_id.startswith(W):
        return "W:" + doc_id[len(W):]
    if doc_id.startswith("knowledge/ptes/"):
        return "PTES:" + doc_id[len("knowledge/ptes/"):]
    return doc_id


def validate_golden() -> None:
    """所有期望 doc_id 必须真实存在于 chunk 表，避免评测表笔误。"""
    if len(GOLDEN) != 30:
        raise SystemExit(f"golden query 数量 {len(GOLDEN)} != 30")
    docs = set(doc_map().values())
    bad = []
    for i, g in enumerate(GOLDEN, 1):
        for e in g["expect"]:
            ok = any(d.startswith(e) for d in docs) if e.endswith("/") else e in docs
            if not ok:
                bad.append(f"#{i} {g['q']}: {e}")
    if bad:
        raise SystemExit("期望 doc_id 在 chunk 表中不存在：\n  " + "\n  ".join(bad))


def run_eval(mode: str, k: int = TOP_K, verbose: bool = True):
    """→ (recall, rows)。rows 含逐条期望/实际 top3/命中名次。"""
    rows, n_hit = [], 0
    for i, g in enumerate(GOLDEN, 1):
        items = retrieve(g["q"], k=k, mode=mode)
        rank, matched = hit_rank(items, g["expect"])
        n_hit += rank is not None
        top3 = [(r, doc_of(it)) for r, it in enumerate(items[:3], 1)]
        rows.append({"idx": i, "q": g["q"], "expect": g["expect"], "rank": rank,
                     "matched": matched, "top3": top3, "n_items": len(items),
                     "basis": g["basis"], "no_unique": g["no_unique"], "why": g["why"]})
    recall = n_hit / len(GOLDEN)
    if verbose:
        print(f"  判据：top-{k} 内 chunk 的 doc_id ∈ 期望集合（title 不参与）")
        for row in rows:
            mark = "✓" if row["rank"] else "✗"
            rank = str(row["rank"]) if row["rank"] else "-"
            exp = "; ".join(short(e) for e in row["expect"])
            top3 = "; ".join(f"{short(d)} @{r}" for r, d in row["top3"]) or "∅"
            budget = f"  [仅 {row['n_items']} 条，body 预算截断]" if row["n_items"] < k else ""
            hit = short(row["matched"]) if row["matched"] else "-"
            print(f"  {row['idx']:>2} {mark} r={rank:<2} {row['q']}")
            print(f"      exp : {exp}")
            print(f"      top3: {top3}{budget}")
            print(f"      hit : r={rank} {hit}")
        r5, r1, mrr = summarize(rows)
        obj = [r for r in rows if r["basis"] == "objective"]
        jud = [r for r in rows if r["basis"] == "judgment"]
        print(f"  top-{k} 召回率（{mode}）: {n_hit}/{len(GOLDEN)} = {r5:.1%}")
        print(f"  top-1 命中率（{mode}）: {sum(r['rank'] == 1 for r in rows)}/{len(GOLDEN)}"
              f" = {r1:.1%}   MRR={mrr:.3f}")
        print(f"  客观条目 {sum(r['rank'] is not None for r in obj)}/{len(obj)}"
              f"   主观条目 {sum(r['rank'] is not None for r in jud)}/{len(jud)}")
    return recall, rows


def print_judgment_summary() -> None:
    js = [(i, g) for i, g in enumerate(GOLDEN, 1) if g["basis"] == "judgment"]
    print(f"\n── 主观判据：{len(js)}/{len(GOLDEN)} 条的期望集合含我的判断（非客观唯一）" + "─" * 8)
    for i, g in js:
        tag = " [无唯一答案]" if g["no_unique"] else ""
        print(f"  #{i:<2} {g['q']}{tag}")
        print(f"       {g['why']}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="WP-05a 检索评测：30 条 golden query（doc_id 判据）")
    ap.add_argument("--mode", choices=["hybrid", "vector", "bm25"], default=None,
                    help="只跑某一路")
    ap.add_argument("--k", type=int, default=TOP_K, help="top-k（默认 5）")
    ap.add_argument("--no-latency", action="store_true", help="跳过延迟测量")
    args = ap.parse_args(argv)

    validate_golden()
    if args.mode:
        run_eval(args.mode, k=args.k)
        print_judgment_summary()
        return 0

    print("── 混合检索（BM25 + 向量，RRF）" + "─" * 40)
    recall_h, rows_h = run_eval("hybrid", k=args.k)
    print("\n── 纯向量（对照组）" + "─" * 52)
    recall_v, rows_v = run_eval("vector", k=args.k)
    print("\n── 对比 " + "─" * 61)
    r5h, r1h, mrrh = summarize(rows_h)
    r5v, r1v, mrrv = summarize(rows_v)
    print(f"  hybrid: top-{args.k} {r5h:.1%} | top-1 {r1h:.1%} | MRR {mrrh:.3f}")
    print(f"  vector: top-{args.k} {r5v:.1%} | top-1 {r1v:.1%} | MRR {mrrv:.3f}")
    verdict = "✓ 混合优于纯向量" if recall_h > recall_v else (
        "= 持平" if recall_h == recall_v else "✗ 混合低于纯向量")
    print(f"  {verdict}")

    if not args.no_latency:
        print("\n── retrieve() 延迟（30 条 golden query，含 :11435 embedding）" + "─" * 12)
        lat = []
        for g in GOLDEN:
            t0 = time.time()
            retrieve(g["q"])
            lat.append((time.time() - t0) * 1000)
        lat.sort()
        p50 = lat[len(lat) // 2]
        p95 = lat[min(len(lat) - 1, int(len(lat) * 0.95))]
        print(f"  p50={p50:.0f} ms  p95={p95:.0f} ms  min={lat[0]:.0f} ms  max={lat[-1]:.0f} ms")

    print_judgment_summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
