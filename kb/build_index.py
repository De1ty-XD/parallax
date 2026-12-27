#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 ATT&CK / LOLBAS / GTFOBins 及工具注册表构建 kb/kb.sqlite。

写入 attack_technique / attack_mitigation / attack_mitigation_map /
lolbas / lolbas_technique / gtfobins / tools 表，不修改 chunk 与 chunk_fts。
所有行按自然键排序后写入，保证重跑结果确定一致。

用法：
  python3 kb/build_index.py
  python3 kb/build_index.py --db /tmp/x.sqlite
  python3 kb/build_index.py --stats
  python3 kb/build_index.py --print-schema
  python3 kb/build_index.py --no-alias
"""
from __future__ import annotations

import argparse
import ast
import datetime as _dt
import hashlib
import json
import os
import sqlite3
import sys
import tempfile

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("需要 PyYAML：python3 -m pip install pyyaml\n")
    raise

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

ATTACK_JSON = os.path.join(ROOT, "knowledge", "attack-stix", "enterprise-attack.json")
LOLBAS_ROOT = os.path.join(ROOT, "knowledge", "lolbas")
LOLBAS_YML = os.path.join(LOLBAS_ROOT, "yml")
GTFOBINS_ROOT = os.path.join(ROOT, "knowledge", "gtfobins")
GTFOBINS_DIR = os.path.join(GTFOBINS_ROOT, "_gtfobins")
TOOLS_PY = os.path.join(ROOT, "mvp", "tools.py")
DEFAULT_DB = os.path.join(HERE, "kb.sqlite")

# SQLite DDL 定义（使用 IF NOT EXISTS 保证幂等）
DDL_STATEMENTS: list[tuple[str, str]] = [
    ("attack_technique", """CREATE TABLE IF NOT EXISTS attack_technique (
  id          TEXT PRIMARY KEY,   -- 'T1190' 或 'T1190.001'
  name        TEXT NOT NULL,
  is_subtech  INTEGER NOT NULL,   -- 0=顶级 1=子技术
  parent_id   TEXT,               -- 子技术的父 ID，顶级为 NULL
  tactics     TEXT,               -- JSON 数组字符串 ["stealth","execution"]
  platforms   TEXT,               -- JSON 数组字符串
  description TEXT,
  created     TEXT,               -- ISO8601
  modified    TEXT,               -- ISO8601
  url         TEXT
)"""),
    ("idx_tech_parent", "CREATE INDEX IF NOT EXISTS idx_tech_parent ON attack_technique(parent_id)"),
    ("attack_mitigation", """CREATE TABLE IF NOT EXISTS attack_mitigation (
  id          TEXT PRIMARY KEY,   -- 'M1013'
  name        TEXT,
  description TEXT
)"""),
    ("attack_mitigation_map", """CREATE TABLE IF NOT EXISTS attack_mitigation_map (
  technique_id  TEXT NOT NULL,
  mitigation_id TEXT NOT NULL,
  PRIMARY KEY (technique_id, mitigation_id)
)"""),
    ("lolbas", """CREATE TABLE IF NOT EXISTS lolbas (
  rowid_      INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,      -- 'GfxDownloadWrapper.exe'
  mitre_id    TEXT,               -- 'T1105'，可能为空
  command     TEXT,               -- 完整命令行（含占位符）
  description TEXT,
  usecase     TEXT,
  category    TEXT,               -- Download / Execute ...
  privileges  TEXT,               -- User / Administrator / SYSTEM
  os          TEXT,
  paths       TEXT,               -- JSON 数组字符串
  created     TEXT,
  source_file TEXT                -- 相对 knowledge/lolbas 的路径
)"""),
    ("idx_lolbas_mitre", "CREATE INDEX IF NOT EXISTS idx_lolbas_mitre ON lolbas(mitre_id)"),
    ("idx_lolbas_name", "CREATE INDEX IF NOT EXISTS idx_lolbas_name  ON lolbas(name)"),
    # 多值 mitre_id 的规范化关联表
    ("lolbas_technique", """CREATE TABLE IF NOT EXISTS lolbas_technique (
  lolbas_rowid INTEGER NOT NULL,   -- 指向 lolbas.rowid_
  technique_id TEXT    NOT NULL,   -- 'T1105'（单值）
  PRIMARY KEY (lolbas_rowid, technique_id)
)"""),
    ("idx_lolbas_tech_tid", "CREATE INDEX IF NOT EXISTS idx_lolbas_tech_tid ON lolbas_technique(technique_id)"),
    ("gtfobins", """CREATE TABLE IF NOT EXISTS gtfobins (
  rowid_   INTEGER PRIMARY KEY AUTOINCREMENT,
  name     TEXT NOT NULL,         -- '7z'
  function TEXT,                  -- shell / upload / download / suid / sudo ...
  code     TEXT,                  -- 利用命令
  context  TEXT,                  -- 前置条件说明
  source   TEXT
)"""),
    ("idx_gtfobins_name", "CREATE INDEX IF NOT EXISTS idx_gtfobins_name ON gtfobins(name)"),
    ("idx_gtfobins_func", "CREATE INDEX IF NOT EXISTS idx_gtfobins_func ON gtfobins(function)"),
    ("tools", """CREATE TABLE IF NOT EXISTS tools (
  name     TEXT PRIMARY KEY,      -- 'http_request'
  category TEXT,                  -- recon / test / browser
  template TEXT,                  -- 命令模板（Python 工具留空）
  params   TEXT,                  -- JSON: OpenAI parameters schema
  meta     TEXT                   -- JSON: {scope,destructive,rate_limit,techniques[]}
)"""),
    ("chunk", """CREATE TABLE IF NOT EXISTS chunk (
  chunk_id     TEXT PRIMARY KEY,  -- 稳定哈希，重跑不变
  doc_id       TEXT NOT NULL,     -- 来源文档标识
  source       TEXT NOT NULL,     -- wstg|payloads|ptes|attack-desc
  title        TEXT,
  body         TEXT NOT NULL,
  last_updated TEXT,              -- ISO8601，用于检索降权
  license      TEXT,              -- MIT|GPL-3.0|CC-BY-NC|none
  doc_type     TEXT,              -- methodology|payload|reference
  ord          INTEGER            -- 文档内顺序，用于相邻 chunk 合并
)"""),
    ("idx_chunk_source", "CREATE INDEX IF NOT EXISTS idx_chunk_source ON chunk(source)"),
    ("idx_chunk_doc", "CREATE INDEX IF NOT EXISTS idx_chunk_doc    ON chunk(doc_id, ord)"),
    ("chunk_fts", """CREATE VIRTUAL TABLE IF NOT EXISTS chunk_fts USING fts5(
  chunk_id UNINDEXED, title, body,
  tokenize='unicode61 remove_diacritics 2'
)"""),
]

# 本脚本负责写入的表（不动 chunk / chunk_fts）
OWNED_TABLES = ("attack_technique", "attack_mitigation", "attack_mitigation_map",
                "lolbas", "gtfobins", "tools",
                  "lolbas_technique",
                 )

SCHEMA_META_TABLE = "kb_schema_meta"


# ══════════════════════════════════════════════════════════════════
# 小工具
# ══════════════════════════════════════════════════════════════════
def jdump(v) -> str | None:
    """将序列序列化为 JSON 数组字符串。"""
    if v is None:
        return None
    return json.dumps(list(v), ensure_ascii=False)


def iso(v) -> str | None:
    """任意时间值 → ISO8601 字符串。"""
    if v is None:
        return None
    if isinstance(v, _dt.datetime):
        return v.isoformat()
    if isinstance(v, _dt.date):
        return v.isoformat()
    return str(v)


def utc_from_mtime(path: str) -> str | None:
    """返回文件 mtime 的 ISO8601 UTC 字符串。"""
    try:
        ts = os.path.getmtime(path)
    except OSError:
        return None
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).replace(microsecond=0).isoformat()


def rel(path: str, base: str) -> str:
    return os.path.relpath(path, base).replace(os.sep, "/")


def norm_text(v) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s or None


# ══════════════════════════════════════════════════════════════════
# ① ATT&CK
# ══════════════════════════════════════════════════════════════════
def _ext_id(obj, prefix: str) -> str | None:
    """取 mitre-attack 外部编号（T#### / T####.### / M####）。"""
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack":
            eid = (r.get("external_id") or "").strip()
            if eid.startswith(prefix):
                return eid
    return None


def _ext_url(obj, ext_id: str) -> str | None:
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack" and (r.get("external_id") or "").strip() == ext_id:
            return r.get("url")
    return None


def build_attack(stats: dict):
    """→ (technique_rows, mitigation_rows, map_rows)"""
    with open(ATTACK_JSON, encoding="utf-8") as fh:
        bundle = json.load(fh)
    objs = bundle.get("objects") or []
    stats["attack_objects"] = len(objs)

    patterns = [o for o in objs if o.get("type") == "attack-pattern"]
    revoked = [o for o in patterns if o.get("revoked")]
    deprecated = [o for o in patterns if not o.get("revoked") and o.get("x_mitre_deprecated")]
    stats["attack_pattern_revoked"] = len(revoked)
    stats["attack_pattern_deprecated"] = len(deprecated)
    live = [o for o in patterns if not o.get("revoked") and not o.get("x_mitre_deprecated")]

    tech_rows, stix2id = [], {}
    for o in live:
        tid = _ext_id(o, "T")
        if not tid:
            stats.setdefault("attack_skipped_no_id", []).append(o.get("name"))
            continue
        stix2id[o["id"]] = tid
        phases = [p.get("phase_name") for p in (o.get("kill_chain_phases") or [])
                  if p.get("phase_name")]
        is_sub = 1 if o.get("x_mitre_is_subtechnique") else 0
        parent = None
        if is_sub:
            parent = norm_text(o.get("x_mitre_parent")) or (tid.split(".")[0] if "." in tid else None)
        elif "." in tid:
            is_sub, parent = 1, tid.split(".")[0]
        tech_rows.append((
            tid,
            o.get("name"),
            is_sub,
            parent,
            jdump(dict.fromkeys(phases)),          # 去重且保序
            jdump(dict.fromkeys(o.get("x_mitre_platforms") or [])),
            norm_text(o.get("description")),
            iso(o.get("created")),
            iso(o.get("modified")),
            _ext_url(o, tid),
        ))
    tech_rows.sort(key=lambda r: r[0])

    coa = [o for o in objs if o.get("type") == "course-of-action"]
    stats["attack_coa_total"] = len(coa)
    stats["attack_coa_deprecated"] = sum(1 for o in coa if o.get("x_mitre_deprecated"))
    mit_rows = []
    for o in coa:
        mid = _ext_id(o, "M") or norm_text(o.get("external_id"))
        if not mid:
            sid = str(o.get("id") or "")
            mid = sid.split("--")[-1] if "--" in sid else sid
            stats.setdefault("attack_coa_no_extid", []).append(o.get("name"))
        mit_rows.append((mid, norm_text(o.get("name")), norm_text(o.get("description"))))
    mit_rows.sort(key=lambda r: r[0])

    rels = [o for o in objs
            if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates"
            and not o.get("revoked")]
    stats["attack_mitigates_rels"] = len(rels)
    live_mit_ids = {r[0] for r in mit_rows}
    raw_pairs = set()
    for r in rels:
        tid = stix2id.get(r.get("target_ref"))
        mid = stix2id.get(r.get("source_ref"))
        if tid and mid is None:
            src = next((o for o in coa if o["id"] == r.get("source_ref")), None)
            mid = _ext_id(src, "M") if src is not None else None
        if tid and mid:
            raw_pairs.add((tid, mid))
    # 只保留两端都在表内的映射，保证引用完整性
    map_rows = sorted(p for p in raw_pairs if p[1] in live_mit_ids)
    stats["attack_map_dropped"] = len(raw_pairs) - len(map_rows)
    return tech_rows, mit_rows, map_rows


# LOLBAS：每个二进制聚合为一行，全部命令写入 command 列
LOLBAS_CMD_SEP = " ;; "


def _cmd_entry(cmd: dict) -> str:
    """一条 Command → '命令 [Category | T#### | Privileges | OS]'"""
    tags = [norm_text(cmd.get("Category")), norm_text(cmd.get("MitreID")),
            norm_text(cmd.get("Privileges"))]
    os_ = norm_text(cmd.get("OperatingSystem"))
    if os_:
        tags.append(os_)
    tail = " | ".join(t for t in tags if t)
    command = norm_text(cmd.get("Command")) or ""
    return f"{command} [{tail}]" if tail else command


def _join_uniq(values) -> str | None:
    seen = list(dict.fromkeys(v for v in values if v))
    return ", ".join(seen) or None


def build_lolbas(stats: dict):
    files, parse_errors = [], []
    for dp, _dns, fns in os.walk(LOLBAS_YML):
        for fn in fns:
            if fn.endswith(".yml"):
                files.append(os.path.join(dp, fn))
    files.sort()
    stats["lolbas_files"] = len(files)

    per_binary: dict[str, dict] = {}
    order = []
    n_cmds_total = 0
    for path in files:
        src_rel = "yml/" + rel(path, LOLBAS_YML)
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except Exception as exc:                                  # noqa: BLE001
            parse_errors.append((src_rel, f"{type(exc).__name__}: {exc}"))
            continue
        if not isinstance(doc, dict):
            parse_errors.append((src_rel, f"顶层不是 mapping（{type(doc).__name__}）"))
            continue
        name = norm_text(doc.get("Name")) or os.path.splitext(os.path.basename(path))[0]
        cmds = doc.get("Commands")
        if not isinstance(cmds, list) or not cmds:
            parse_errors.append((src_rel, "Commands 缺失或非列表"))
            continue
        bucket = per_binary.get(name)
        if bucket is None:
            bucket = per_binary[name] = {
                "name": name,
                "created": iso(doc.get("Created")) or utc_from_mtime(path),
                "sources": [], "paths": [], "cmd_entries": [],
                "mitre": [], "cats": [], "privs": [], "oses": [],
                "descs": [], "usecases": [],
            }
            order.append(name)
        bucket["sources"].append(src_rel)
        for p in (doc.get("Full_Path") or []):
            if isinstance(p, dict) and p.get("Path"):
                bucket["paths"].append(p["Path"])
        for i, cmd in enumerate(cmds, 1):
            if not isinstance(cmd, dict):
                parse_errors.append((src_rel, f"Commands[{i}] 非 mapping"))
                continue
            n_cmds_total += 1
            bucket["cmd_entries"].append(_cmd_entry(cmd))
            bucket["mitre"].append(norm_text(cmd.get("MitreID")))
            bucket["cats"].append(norm_text(cmd.get("Category")))
            bucket["privs"].append(norm_text(cmd.get("Privileges")))
            bucket["oses"].append(norm_text(cmd.get("OperatingSystem")))
            bucket["descs"].append(norm_text(cmd.get("Description")))
            bucket["usecases"].append(norm_text(cmd.get("Usecase")))

    rows = []
    for name in order:
        b = per_binary[name]
        rows.append((
            b["name"],
            _join_uniq(b["mitre"]),
            LOLBAS_CMD_SEP.join(b["cmd_entries"]),
            _join_uniq(b["descs"]),
            _join_uniq(b["usecases"]),
            _join_uniq(b["cats"]),
            _join_uniq(b["privs"]),
            _join_uniq(b["oses"]),
            jdump(dict.fromkeys(b["paths"])),
            b["created"],
            ", ".join(b["sources"]),
        ))
    rows.sort(key=lambda r: (r[0], r[10]))
    stats["lolbas_commands"] = n_cmds_total
    stats["lolbas_parse_errors"] = parse_errors
    return rows


# ══════════════════════════════════════════════════════════════════
# ③ GTFOBins：front matter 的 functions.<fn>[] → 一行/代码块
#    文件形如 knowledge/gtfobins/_gtfobins/<name>，内容是 Jekyll front matter：
#      ---
#      functions:
#        file-read:
#        - code: |-
#            cat /path/to/input-file
#          contexts:
#            sudo:
#            unprivileged:
#      ...
#    另有 alias: <other> 的纯别名文件（无 functions）。
# ══════════════════════════════════════════════════════════════════
def _ctx_to_str(ctx) -> str | None:
    """contexts: 可能是 list、dict（键=context，值=额外说明）、或 None。"""
    parts = []
    if isinstance(ctx, dict):
        for k, v in ctx.items():
            if isinstance(v, dict):
                sub = ",".join(f"{a}={b}" for a, b in v.items() if b)
                parts.append(f"{k}({sub})" if sub else str(k))
            elif v in (None, True, ""):
                parts.append(str(k))
            else:
                parts.append(f"{k}({v})")
    elif isinstance(ctx, (list, tuple)):
        parts = [str(x) for x in ctx if x]
    elif ctx:
        parts = [str(ctx)]
    return ",".join(parts) or None


def _parse_front_matter(text: str):
    """返回 (yaml_dict 或 None, 错误说明)。文件不是标准 front matter 时容错处理。"""
    body = text
    if text.startswith("---"):
        chunks = text.split("---", 2)
        if len(chunks) >= 2:
            body = chunks[1]
    try:
        doc = yaml.safe_load(body)
    except Exception as exc:                                      # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"
    return doc, None


def build_gtfobins(stats: dict, with_alias: bool = True):
    rows, files, odd = [], [], []
    entries = sorted(os.listdir(GTFOBINS_DIR))
    for fn in entries:
        p = os.path.join(GTFOBINS_DIR, fn)
        if os.path.isfile(p):
            files.append(p)
    stats["gtfobins_files"] = len(entries)
    stats["gtfobins_regular_files"] = len(files)

    n_alias_only = n_inherit = 0
    for path in files:
        name = os.path.basename(path)
        src = "_gtfobins/" + name
        try:
            text = open(path, encoding="utf-8").read()
        except Exception as exc:                                  # noqa: BLE001
            odd.append((src, f"读取失败: {type(exc).__name__}: {exc}"))
            continue
        doc, err = _parse_front_matter(text)
        if err:
            odd.append((src, f"YAML 解析失败: {err}"))
            doc = None
        if doc is None and not err:
            odd.append((src, "front matter 为空"))
        if not isinstance(doc, dict):
            doc = {}

        funcs = doc.get("functions")
        if not isinstance(funcs, dict) or not funcs:
            alias = norm_text(doc.get("alias"))
            comment = norm_text(doc.get("comment"))
            if alias and with_alias:
                n_alias_only += 1
                ctx = f"alias of {alias}"
                if comment:
                    ctx += f"; {comment}"
                rows.append((name, "alias", alias, ctx, src))
            elif not alias:
                odd.append((src, "既无 functions 也无 alias"))
            continue

        for fn_name, lst in funcs.items():
            if lst is None:
                continue
            if not isinstance(lst, list):
                odd.append((src, f"functions.{fn_name} 不是列表（{type(lst).__name__}）"))
                continue
            for entry in lst:
                if not isinstance(entry, dict):
                    odd.append((src, f"functions.{fn_name} 元素非 mapping"))
                    continue
                code = norm_text(entry.get("code"))
                if code is None:
                    odd.append((src, f"functions.{fn_name} 条目缺 code"))
                    continue
                ctx_bits = []
                frm = norm_text(entry.get("from"))
                if frm:
                    n_inherit += 1
                    ctx_bits.append(f"inherit from {frm}")
                c = _ctx_to_str(entry.get("contexts"))
                if c:
                    ctx_bits.append(c)
                for flag in ("binary", "blind", "tty", "version"):
                    v = entry.get(flag)
                    if v not in (None, True, "", False):
                        ctx_bits.append(f"{flag}={v}")
                    elif v is False:
                        ctx_bits.append(f"{flag}=false")
                cm = norm_text(entry.get("comment"))
                if cm:
                    ctx_bits.append(cm)
                rows.append((name, str(fn_name), code, "; ".join(ctx_bits) or None, src))

    rows.sort(key=lambda r: (r[0], r[1] or "", r[2] or "", r[4]))
    stats["gtfobins_alias_entries"] = n_alias_only
    stats["gtfobins_inherit_entries"] = n_inherit
    stats["gtfobins_anomalies"] = odd
    return rows


# 工具元数据映射（对应 mvp/tools.py 中的工具名）
CATEGORY_MAP = {
    "check_tls":     ("test", "Python 实现（ssl + socket，无外部命令）",
                      "逐版本握手探测 + 读证书 + 查 HSTS；只读",
                      ["T1040", "T1557"]),
    "run_login_probe": ("test", "Python 实现（requests POST）",
                        "**硬上限 20 次 / 1 次每秒 / 锁定即停** —— 授权测试与撞库的界线",
                        ["T1110"]),
    "extract_tokens": ("test", "Python 实现（HTML 解析）",
                       "只读：抓页面提表单结构 / CSRF token / 隐藏字段",
                       ["T1190"]),
    "check_graphql": ("test", "Python 实现（requests POST introspection）",
                      "只发查询不发 mutation；探 introspection 与 GET 可用性",
                      ["T1190"]),
    "check_jwt":     ("test", "Python 实现（base64 + hmac，本地计算）",
                      "alg:none / 弱 HS 密钥 / 过期 / 敏感声明；不发明文请求",
                      ["T1550", "T1134"]),
    "check_open_redirect": ("test", "Python 实现（requests GET，canary 用 .invalid）",
                            "只读：往常见跳转参数塞不可解析域名，看是否 302 过去",
                            ["T1566"]),
    "check_host_header": ("test", "Python 实现（requests 伪造 Host）",
                          "只读：伪造 Host 看是否被回显（密码重置投毒的前置条件）",
                          ["T1557"]),
    "check_methods": ("test", "Python 实现（OPTIONS + TRACE）",
                      "**故意不探 PUT/DELETE/PATCH** —— 那些有破坏性",
                      ["T1190"]),
    "check_ssti":    ("test", "Python 实现（requests GET，纯算术 payload）",
                      "同语法两组乘积交叉确认；只读，不调方法不执行命令",
                      ["T1190"]),
    "check_error_handling": ("test", "Python 实现（requests，畸形 GET 参数）",
                             "9 类栈回溯指纹（python/java/php/dotnet/ruby/node/sql/debug/path）；只读",
                             ["T1592"]),
    "check_session_token": ("test", "Python 实现（requests 取样 Set-Cookie）",
                            "长度/字符集/香农熵/序列性/轮换；只读，不登录",
                            ["T1539"]),
    "check_unauth_access": ("test", "Python 实现（带会话 vs 摘掉会话对比）",
                            "**OWASP A01**；前置条件是已登录，否则判断无意义；只读 GET",
                            ["T1078"]),
    "run_dnsx":      ("recon", "dnsx（~/go/bin）",
                      "子域存活验证：subfinder 只发现不验证，先过 dnsx 再测",
                      ["T1590", "T1018"]),
    "exp_recall":    ("know",  "Python 实现（查 mvp/experience/experience.db）",
                      "只召回 verified；只搜标题+摘要，不返回证据正文",
                      ["T1592"]),
    "exp_record":    ("know",  "Python 实现（写 mvp/experience/experience.db）",
                      "写入的是 candidate，要过闸门才会被召回", ["T1592"]),
    "exp_read_evidence": ("know", "Python 实现（按需展开证据）",
                          "只有拿到 exp_id 才读，避免撑爆上下文", ["T1592"]),
    "http_request":  ("test",  "HTTP 请求（Python/requests 实现，无外部命令模板）",
                      "单次请求，受作用域守卫", ["T1190", "T1595"]),
    "run_httpx":     ("recon", "httpx -json -silent -no-color -timeout 8 -title -tech-detect "
                               "-status-code -u {target}",
                      "批量探测，最多 50 目标", ["T1595.002", "T1590"]),
    "run_subfinder": ("recon", "subfinder -d {domain} -silent -timeout 30",
                      "被动子域枚举，只读", ["T1596.001"]),
    "run_nuclei":    ("test",  "nuclei -u {target} -jsonl -silent -no-color -severity "
                               "medium,high,critical -timeout 8 -retries 1 -disable-update-check",
                      "模板扫描，只返回 medium 及以上", ["T1595.002", "T1190"]),
}


def _literal(node):
    """AST 常量 → Python 值；不支持的一律 None（不抛）。"""
    try:
        return ast.literal_eval(node)
    except Exception:                                             # noqa: BLE001
        return None


def build_tools(stats: dict):
    """构建 tools 表；优先运行时 import mvp/tools.py，失败时回退 AST 解析。"""
    specs = handlers = None
    try:
        import importlib.util as _ilu
        _mp = os.path.dirname(TOOLS_PY)
        if _mp not in sys.path:
            sys.path.insert(0, _mp)
        os.environ.setdefault("FX_ALLOW_EXEC", "1")
        _spec = _ilu.spec_from_file_location("_bi_tools", TOOLS_PY)
        _mod = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        specs = list(_mod.TOOL_SPECS)
        handlers = list(_mod.HANDLERS.keys())
        stats["tools_source"] = "runtime-import"
    except Exception as _e:                                   # noqa: BLE001
        stats["tools_source"] = "ast-fallback: %s" % type(_e).__name__
    if specs is None:
        src = open(TOOLS_PY, encoding="utf-8").read()
        tree = ast.parse(src, filename=TOOLS_PY)
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id == "TOOL_SPECS":
                        specs = _literal(node.value)
                    if isinstance(t, ast.Name) and t.id == "HANDLERS":
                        val = node.value
                        if isinstance(val, ast.Dict):
                            handlers = [_literal(k) for k in val.keys]
    if specs is None:
        raise RuntimeError(f"未能从 {TOOLS_PY} 解析出 TOOL_SPECS")
    stats["tools_specs_found"] = len(specs)
    stats["tools_handlers_found"] = len(handlers or [])
    if handlers is not None:
        stats["tools_handlers_match"] = sorted(h for h in handlers if h) == \
            sorted(s["function"]["name"] for s in specs)

    rows = []
    for spec in specs:
        f = spec.get("function") or {}
        name = f.get("name")
        if not name:
            continue
        cat, template, note, techniques = CATEGORY_MAP.get(name, ("test", "", "", []))
        meta = {
            "scope": "in-scope-only",
            "destructive": False,
            "rate_limit": None,
            "techniques": techniques,
            "note": note,
            "source": "mvp/tools.py",
        }
        rows.append((name, cat, template, json.dumps(f.get("parameters") or {}, ensure_ascii=False),
                     json.dumps(meta, ensure_ascii=False, sort_keys=True)))
    rows.sort(key=lambda r: r[0])
    return rows


# ══════════════════════════════════════════════════════════════════
# 建库
# ══════════════════════════════════════════════════════════════════
def create_schema(conn: sqlite3.Connection) -> None:
    for _name, stmt in DDL_STATEMENTS:
        conn.execute(stmt)


def _normalize_ddl(stmt: str) -> str:
    """去掉 IF NOT EXISTS，便于规范化比对 DDL。"""
    return stmt.replace(" IF NOT EXISTS", "")


def _table_columns(ddl: str) -> list[tuple[str, str]]:
    """从 CREATE TABLE 语句里抽 (列名, 类型)。跳过表级约束。"""
    start, out = ddl.index("("), []
    depth, buf = 0, ""
    for ch in ddl[start:]:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        if depth == 1:
            buf += ch
    for raw in buf.split("\n"):
        line = raw.split("--")[0].strip().rstrip(",").strip()
        if not line:
            continue
        toks = line.split()
        if toks[0].upper() in ("PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT"):
            continue
        out.append((toks[0], toks[1].upper() if len(toks) > 1 else ""))
    return out


CANONICAL_SCHEMA = {
    name: _table_columns(stmt) for name, stmt in DDL_STATEMENTS if stmt.startswith("CREATE TABLE")
}


# DDL 契约自检
def _extract_md_ddl() -> list[tuple[str, str]]:
    md = os.path.join(ROOT, "档案", "PROJECT.md")
    text = open(md, encoding="utf-8").read()
    marker = "### 2.1"
    sect = text[text.index(marker):]
    sect = sect[sect.index("```sql") + len("```sql"):]
    block = sect[:sect.index("```")]
    out = []
    for stmt in block.split(";"):
        body = "\n".join(ln for ln in stmt.splitlines()
                         if ln.strip() and not ln.strip().startswith("--")).strip()
        if not body:
            continue
        toks = body.split()
        upper = [t.upper() for t in toks]
        if "VIRTUAL" in upper[:3]:                     # CREATE VIRTUAL TABLE x USING ...
            name = toks[upper.index("VIRTUAL") + 2]
        elif upper[0] == "CREATE" and upper[1] in ("TABLE", "INDEX"):
            name = toks[2]
        else:
            name = toks[-1]
        out.append((name, body))
    return out


def contract_selfcheck() -> tuple[bool, list[str]]:
    """只比较语句骨架（去注释 / 折叠空白 / 去 IF NOT EXISTS），逐字校验列名列类型。"""
    def canon(s: str) -> str:
        s = "\n".join(ln.split("--")[0] for ln in s.splitlines())
        s = " ".join(s.split()).replace(" IF NOT EXISTS", "")
        return s.rstrip(";").strip()

    want = {name: canon(stmt) for name, stmt in _extract_md_ddl()}
    have = {name: canon(stmt) for name, stmt in DDL_STATEMENTS}
    problems = []
    for name, w in want.items():
        if name not in have:
            problems.append(f"缺失对象: {name}")
        elif have[name] != w:
            problems.append(f"{name} 与 §2.1 不一致:\n  PROJECT.md: {w}\n  build_index: {have[name]}")
    for name in have:
        if name not in want:
            problems.append(f"多出对象（§2.1 未定义）: {name}")
    return (not problems), problems


def insert_all(conn: sqlite3.Connection, data: dict) -> None:
    tech = data["attack_technique"]
    conn.executemany(
        "INSERT OR REPLACE INTO attack_technique"
        " (id,name,is_subtech,parent_id,tactics,platforms,description,created,modified,url)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)", tech)
    conn.executemany("INSERT OR REPLACE INTO attack_mitigation (id,name,description) VALUES (?,?,?)",
                     data["attack_mitigation"])
    conn.executemany("INSERT OR REPLACE INTO attack_mitigation_map (technique_id,mitigation_id)"
                     " VALUES (?,?)", data["attack_mitigation_map"])
    conn.executemany(
        "INSERT INTO lolbas (rowid_,name,mitre_id,command,description,usecase,category,"
        "privileges,os,paths,created,source_file) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [(i,) + r for i, r in enumerate(data["lolbas"], 1)])
    # 拆分逗号分隔的 mitre_id，写入规范化关联表
    links = []
    for i, r in enumerate(data["lolbas"], 1):
        raw = r[1] or ""            # mitre_id 在第 2 列
        for tid in {t.strip() for t in raw.split(",") if t.strip()}:
            links.append((i, tid))
    conn.executemany(
        "INSERT OR REPLACE INTO lolbas_technique (lolbas_rowid,technique_id) VALUES (?,?)", links)
    conn.executemany(
        "INSERT INTO gtfobins (rowid_,name,function,code,context,source) VALUES (?,?,?,?,?,?)",
        [(i,) + r for i, r in enumerate(data["gtfobins"], 1)])
    conn.executemany("INSERT OR REPLACE INTO tools (name,category,template,params,meta)"
                     " VALUES (?,?,?,?,?)", data["tools"])
    # 保存规范化 DDL，供外部校验比对
    conn.execute(f"CREATE TABLE IF NOT EXISTS {SCHEMA_META_TABLE}"
                 " (obj TEXT PRIMARY KEY, ddl TEXT NOT NULL)")
    conn.executemany(f"INSERT OR REPLACE INTO {SCHEMA_META_TABLE} (obj,ddl) VALUES (?,?)",
                     [(name, _normalize_ddl(stmt)) for name, stmt in DDL_STATEMENTS])
    conn.execute(f"INSERT OR REPLACE INTO {SCHEMA_META_TABLE} (obj,ddl) VALUES (?,?)",
                 ("content_fingerprint", content_fingerprint(conn)))


def content_fingerprint(conn: sqlite3.Connection) -> str:
    """计算本脚本维护的 7 张表的确定性内容 sha256 指纹。"""
    h = hashlib.sha256()
    for tbl in OWNED_TABLES:
        cols = [c[0] for c in CANONICAL_SCHEMA[tbl]]
        h.update(f"# {tbl}\n".encode())
        q = f'SELECT {",".join(cols)} FROM "{tbl}" ORDER BY {",".join(cols)}'
        for row in conn.execute(q):
            h.update(json.dumps([None if v is None else str(v) for v in row],
                                ensure_ascii=False).encode())
            h.update(b"\n")
    return h.hexdigest()


def build(db_path: str, stats: dict, with_alias: bool = True) -> dict:
    tech, mit, mmap = build_attack(stats)
    lol = build_lolbas(stats)
    gtb = build_gtfobins(stats, with_alias=with_alias)
    tls = build_tools(stats)
    data = {"attack_technique": tech, "attack_mitigation": mit, "attack_mitigation_map": mmap,
            "lolbas": lol, "gtfobins": gtb, "tools": tls}

    tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(db_path) or ".",
                                        prefix=".kb-build-", suffix=".sqlite")
    os.close(tmp_fd)
    try:
        conn = sqlite3.connect(tmp_path)
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA foreign_keys=OFF")
            create_schema(conn)
            with conn:
                insert_all(conn, data)
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            stats["integrity_check"] = integrity
            counts = {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                      for t in OWNED_TABLES}
            for t in ("chunk", "chunk_fts"):
                counts[t] = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            stats["counts"] = counts
            stats["content_fingerprint"] = content_fingerprint(conn)
            conn.execute("VACUUM")
        finally:
            conn.close()
        os.replace(tmp_path, db_path)          # 原子替换
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return stats


# ══════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════
def print_report(stats: dict, db_path: str) -> None:
    c = stats.get("counts", {})
    print("═" * 68)
    print(f"kb.sqlite  {db_path}  ({os.path.getsize(db_path) / 1024:.0f} KB)")
    print("═" * 68)
    print(f"ATT&CK 对象 {stats.get('attack_objects')} | attack-pattern 存活 "
          f"{stats.get('counts', {}).get('attack_technique')}"
          f"（revoked {stats.get('attack_pattern_revoked')} / deprecated "
          f"{stats.get('attack_pattern_deprecated')} 已排除）")
    print(f"LOLBAS 文件 {stats.get('lolbas_files')} / Command {stats.get('lolbas_commands')} 条"
          f" → 行 {c.get('lolbas')}（一二进制一行，命令聚合在 command 列）")
    print(f"GTFOBins 文件 {stats.get('gtfobins_files')} → 代码块行 {c.get('gtfobins')}"
          f"（别名条目 {stats.get('gtfobins_alias_entries')}，inherit 条目 "
          f"{stats.get('gtfobins_inherit_entries')}）")
    print(f"工具注册表 {c.get('tools')}（tools.py TOOL_SPECS="
          f"{stats.get('tools_specs_found')}，HANDLERS 一致="
          f"{stats.get('tools_handlers_match')}）")
    print("-" * 68)
    print("表行数：")
    for t in OWNED_TABLES:
        print(f"  {t:24s} {c.get(t):>6d}")
    print(f"  {'chunk (WP-05 写入)':24s} {c.get('chunk'):>6d}")
    print(f"  {'chunk_fts (WP-05 写入)':24s} {c.get('chunk_fts'):>6d}")
    print("-" * 68)
    print(f"PRAGMA integrity_check = {stats.get('integrity_check')}")
    print(f"内容指纹 sha256 = {stats.get('content_fingerprint')}")
    for key, label in (("lolbas_parse_errors", "LOLBAS 解析异常"),
                       ("gtfobins_anomalies", "GTFOBins 异常条目")):
        items = stats.get(key) or []
        if items:
            print(f"⚠️  {label} {len(items)} 条：")
            for src, why in items[:10]:
                print(f"      {src}: {why}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="WP-02：从 ATT&CK/LOLBAS/GTFOBins 建 kb.sqlite")
    ap.add_argument("--db", default=DEFAULT_DB, help=f"输出路径（默认 {DEFAULT_DB}）")
    ap.add_argument("--stats", action="store_true", help="只打印统计")
    ap.add_argument("--print-schema", action="store_true", help="打印实际 DDL 后退出")
    ap.add_argument("--self-check", action="store_true",
                    help="把本文件的 DDL 与 PROJECT.md §2.1 逐字比对后退出")
    ap.add_argument("--no-alias", action="store_true", help="GTFOBins 别名条目不建行")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    if args.self_check:
        ok, problems = contract_selfcheck()
        if ok:
            print("✓ DDL 与 PROJECT.md §2.1 逐字一致（表名/列名/类型/索引名）")
            return 0
        print("✗ DDL 契约不一致：")
        for p in problems:
            print("   -", p)
        return 1

    if args.print_schema:
        for name, stmt in DDL_STATEMENTS:
            print(f"-- {name}")
            print(_normalize_ddl(stmt) + ";")
            print()
        return 0

    for label, path in (("ATT&CK", ATTACK_JSON), ("LOLBAS", LOLBAS_YML),
                        ("GTFOBins", GTFOBINS_DIR), ("tools.py", TOOLS_PY)):
        if not os.path.exists(path):
            print(f"✗ 数据源缺失 {label}: {path}", file=sys.stderr)
            return 2

    stats: dict = {}
    try:
        build(args.db, stats, with_alias=not args.no_alias)
    except Exception as exc:                                      # noqa: BLE001
        print(f"✗ 建库失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if not args.quiet or args.stats:
        print_report(stats, args.db)
    ok = (stats.get("integrity_check") == "ok"
          and not (stats.get("lolbas_parse_errors") or stats.get("gtfobins_anomalies")))
    print("✓ 建库完成" if ok else "⚠️ 建库完成但有异常（见上）")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
