#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""知识库查询工具（kb_lookup）与经验库工具（exp_recall / exp_record）。

全部以 mode=ro 只读打开 kb.sqlite；LOLBAS 经 lolbas_technique 关联表查询（mitre_id 为多值串，禁止等值匹配）。
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path

# 输出预算与校验常量
MAX_JSON_CHARS = 1200          # 返回值序列化上限
DESC_CAP = 600                 # description 截断长度
MAX_PER_CLASS = 5              # 每类二进制上限
ITEM_CAP = 120                 # 单条命令初始截断长度

_TECH_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_MAX_ID_LEN = 16               # 合法编号最大长度

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_DEFAULT_DB = _ROOT / "kb" / "kb.sqlite"


def db_path() -> str:
    """Return knowledge base sqlite path with env and parent-workspace fallback."""
    explicit = os.environ.get("KB_SQLITE")
    if explicit:
        return explicit
    kb_dir = os.environ.get("PARALLAX_KB_DIR")
    if kb_dir:
        return str(Path(kb_dir) / "kb.sqlite")
    if not _DEFAULT_DB.is_file():
        parent_db = _ROOT.parent / "kb" / "kb.sqlite"
        if parent_db.is_file():
            return str(parent_db)
    return str(_DEFAULT_DB)


# ATT&CK 技术编号到 GTFOBins 功能类别的静态映射
_GTFOBINS_FUNCTIONS: dict[str, tuple[str, ...]] = {
    # 执行 / 命令解释器
    "T1059":       ("shell", "command"),
    "T1059.004":   ("shell", "command"),        # Unix Shell
    "T1059.006":   ("shell", "command"),        # Python
    "T1053":       ("command",),                # Scheduled Task/Job
    "T1053.003":   ("command",),                # Cron
    "T1053.006":   ("command",),                # Systemd Timers
    "T1546":       ("command",),                # Event Triggered Execution
    "T1543":       ("command",),                # Create or Modify System Process
    "T1543.002":   ("command",),                # Systemd Service
    "T1136":       ("command",),                # Create Account
    "T1136.001":   ("command",),                # Local Account
    # 传输（下载/上传/外传/隧道）
    "T1105":       ("download", "upload"),      # Ingress Tool Transfer
    "T1041":       ("upload",),                 # Exfiltration Over C2 Channel
    "T1048":       ("upload", "download"),      # Exfil Over Alternative Protocol
    "T1048.003":   ("upload", "download"),      # Exfil Over Unencrypted Non-C2
    "T1567":       ("upload", "download"),      # Exfiltration Over Web Service
    "T1071":       ("reverse-shell", "bind-shell"),
    "T1095":       ("reverse-shell", "bind-shell"),
    "T1571":       ("reverse-shell", "bind-shell"),
    # 提权 / 劫持
    "T1548":       ("privilege-escalation",),   # Abuse Elevation Control Mechanism
    "T1548.001":   ("privilege-escalation",),   # Setuid and Setgid
    "T1548.003":   ("privilege-escalation",),   # Sudo and Sudo Caching
    "T1574":       ("library-load",),           # Hijack Execution Flow
    "T1574.006":   ("library-load",),           # Dynamic Linker Hijacking
    "T1014":       ("library-load",),           # Rootkit
    "T1611":       ("privilege-escalation",),   # Escape to Host
    # 读取 / 收集 / 破坏
    "T1005":       ("file-read",),              # Data from Local System
    "T1083":       ("file-read",),              # File and Directory Discovery
    "T1552":       ("file-read",),              # Unsecured Credentials
    "T1552.001":   ("file-read",),              # Credentials In Files
    "T1119":       ("file-read", "command"),    # Automated Collection
    "T1560.001":   ("file-read",),              # Archive via Utility
    "T1070":       ("command", "file-write"),   # Indicator Removal
    "T1070.003":   ("command", "file-write"),   # Clear Command History
    "T1070.004":   ("command", "file-write"),   # File Deletion
    "T1222":       ("file-write", "command"),   # File and Directory Permissions Mod
    "T1222.002":   ("file-write", "command"),   # Linux and Mac Permissions
    # 远程服务
    "T1021":       ("shell",),                  # Remote Services
    "T1021.004":   ("shell",),                  # SSH
}


# 工具定义（OpenAI function-calling 格式）
KB_TOOL_SPECS: list[dict] = [
    {"type": "function", "function": {
        "name": "kb_lookup",
        "description": "按 ATT&CK 技术编号精确查表，返回名称、战术、平台、描述、缓解措施，"
                       "以及可用的系统二进制（LOLBAS/GTFOBins）。"
                       "当你需要确认某个技术的准确定义或找就地取材方案时用它。",
        "parameters": {
            "type": "object",
            "properties": {
                "technique_id": {"type": "string", "description": "如 T1190 或 T1055.011"}
            },
            "required": ["technique_id"]
        }
    }},
    # 经验库工具仅访问 verified 状态条目（candidate / rejected 不会召回）。
    {"type": "function", "function": {
        "name": "exp_recall",
        "description": "召回**已验证**的实战经验（只搜标题+摘要，默认 5 条）。"
                       "返回的是「别人踩过的坑 + 怎么处理的」，不是知识库原文。"
                       "开工前、或卡住时用它：先看有没有现成的打法。",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "关键词，如 越权 / JWT / 文件读取"},
            "limit": {"type": "integer", "description": "最多几条，默认 5，上限 10"}
        }, "required": ["query"]}
    }},
    {"type": "function", "function": {
        "name": "exp_record",
        "description": "把**这次作业里学到的东西**记成一条候选经验（candidate）。"
                       "只有在真的验证过（有证据、知道适用前提）时才记。"
                       "写进去后要经过人工/规则复核才会变成可召回的打法。",
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string", "description": "一句话：遇到过什么问题"},
            "summary": {"type": "string", "description": "前提 / 动作 / 结果，2-3 句"},
            "technique": {"type": "string", "description": "ATT&CK 编号，可空"},
            "target_kind": {"type": "string", "description": "web / api / login …，可空"},
            "preconditions": {"type": "array", "items": {"type": "string"},
                              "description": "适用前提，可空"}
        }, "required": ["title", "summary"]}
    }},
    {"type": "function", "function": {
        "name": "exp_read_evidence",
        "description": "按 id 取某条经验的证据原文（召回时不返回正文，避免撑爆上下文）。",
        "parameters": {"type": "object", "properties": {
            "exp_id": {"type": "string", "description": "exp-xxxxx"}
        }, "required": ["exp_id"]}
    }},
]


def _size(obj) -> int:
    """计算序列化长度（取 ensure_ascii=False/True 较大值）。"""
    return max(len(json.dumps(obj, ensure_ascii=False)),
               len(json.dumps(obj, ensure_ascii=True)))


def _clip(value, cap: int) -> str:
    """将文本截断至 cap 字符以内（含省略号）。"""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    if cap <= 0:
        return ""
    if len(value) <= cap:
        return value
    return value[:cap - 1] + "…"


def _json_list(raw) -> list[str]:
    """解析 tactics / platforms JSON 数组字符串，坏数据返回 []。"""
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        val = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(val, list):
        return []
    return [str(x) for x in val if isinstance(x, (str, int, float))]


def _echo(raw: str, cap: int = 40) -> str:
    """去除控制字符并截断回显的非法输入。"""
    s = "".join(ch if ch.isprintable() else "?" for ch in str(raw))
    return s if len(s) <= cap else s[:cap] + "…"


def _dedupe(rows, key) -> list:
    """按 key 去重并保持原序。"""
    seen, out = set(), []
    for r in rows:
        k = key(r)
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


# 参数化只读查询
def _connect(path: str) -> sqlite3.Connection:
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _q_technique(conn, tid: str):
    return conn.execute(
        "SELECT id, name, is_subtech, parent_id, tactics, platforms, description "
        "FROM attack_technique WHERE id = ?", (tid,)).fetchone()


def _q_mitigations(conn, tid: str):
    return conn.execute(
        "SELECT m.id AS id, m.name AS name "
        "FROM attack_mitigation_map mp JOIN attack_mitigation m ON m.id = mp.mitigation_id "
        "WHERE mp.technique_id = ? ORDER BY m.id", (tid,)).fetchall()


def _q_lolbas(conn, tid: str):
    """经 lolbas_technique 关联表查询（mitre_id 为逗号多值串，禁等值查询）。"""
    rows = conn.execute(
        "SELECT l.name AS name, l.command AS command, l.category AS category "
        "FROM lolbas l JOIN lolbas_technique t ON t.lolbas_rowid = l.rowid_ "
        "WHERE t.technique_id = ? "
        "ORDER BY l.name COLLATE NOCASE, l.rowid_", (tid,)).fetchall()
    return _dedupe(rows, lambda r: (r["name"] or "").lower())


def _q_gtfobins(conn, tid: str):
    funcs = _GTFOBINS_FUNCTIONS.get(tid)
    if not funcs:
        return []
    holes = ",".join("?" * len(funcs))
    rows = conn.execute(
        f"SELECT name, function, code FROM gtfobins WHERE function IN ({holes}) "
        "ORDER BY function, name COLLATE NOCASE", tuple(funcs)).fetchall()
    return _dedupe(rows, lambda r: ((r["name"] or "").lower(), r["function"]))


# 结果组装与 1200 字符预算裁剪
# (描述上限, 单条命令上限, 每类二进制条数, 缓解措施条数)
_LADDER: tuple[tuple[int, int, int, int], ...] = (
    (DESC_CAP, ITEM_CAP, MAX_PER_CLASS, 8),
    (DESC_CAP, ITEM_CAP, MAX_PER_CLASS, 5),
    (DESC_CAP, 100, MAX_PER_CLASS, 4),
    (500, 100, MAX_PER_CLASS, 4),
    (450, 100, 4, 3),
    (400, 90, 4, 3),
    (350, 80, 4, 2),
    (300, 80, 3, 2),
    (250, 80, 3, 2),
    (200, 80, 3, 1),
    (200, 60, 2, 1),
    (150, 60, 2, 1),
    (120, 60, 2, 0),
    (100, 50, 2, 0),
    (80, 40, 1, 0),
    (60, 30, 1, 0),
    (40, 20, 1, 0),
)


def _assemble(t, mits, lolbas, gtfobins, desc_cap, item_cap, bin_cap, mit_cap) -> dict:
    return {
        "id": t["id"],
        "name": _clip(t["name"], 60),
        "is_subtech": bool(t["is_subtech"]),
        "parent": t["parent_id"],
        "tactics": _json_list(t["tactics"]),
        "platforms": _json_list(t["platforms"]),
        "description": _clip(t["description"], desc_cap),
        "mitigations": [{"id": m["id"], "name": _clip(m["name"], 60)}
                        for m in mits[:mit_cap]],
        "binaries": {
            "lolbas": [{"name": _clip(r["name"], 40),
                        "command": _clip(r["command"], item_cap),
                        "category": _clip(r["category"], 30)}
                       for r in lolbas[:bin_cap]],
            "gtfobins": [{"name": _clip(r["name"], 40),
                          "function": r["function"],
                          "code": _clip(r["code"], item_cap)}
                         for r in gtfobins[:bin_cap]],
        },
    }


# 预算抬高顺序：二进制方案 > 命令完整度 > 描述 > 缓解措施
_KNOBS: tuple[tuple[str, tuple[int, ...]], ...] = (
    ("bin_cap", (MAX_PER_CLASS, 4, 3, 2, 1)),
    ("item_cap", (ITEM_CAP, 100, 90, 80, 60, 50, 40, 30, 20)),
    ("desc_cap", (DESC_CAP, 500, 450, 400, 350, 300, 250, 200, 150, 120, 100, 80, 60, 40)),
    ("mit_cap", (8, 6, 5, 4, 3, 2, 1)),
)
_KEYS = ("desc_cap", "item_cap", "bin_cap", "mit_cap")


def _fit(t, mits, lolbas, gtfobins) -> dict:
    """粗阶梯取锚点后按优先级逐项抬高字段预算，恒保证结果不超过 1200 字符。"""
    def build(profile: dict) -> dict:
        return _assemble(t, mits, lolbas, gtfobins,
                         profile["desc_cap"], profile["item_cap"],
                         profile["bin_cap"], profile["mit_cap"])

    cur, best = None, None
    for profile in _LADDER:
        cand = dict(zip(_KEYS, profile))
        out = build(cand)
        if _size(out) <= MAX_JSON_CHARS:
            cur, best = cand, out
            break
    if best is None:                        # 兜底仅保留身份字段
        cur = dict(zip(_KEYS, (0, 0, 0, 0)))
        best = build(cur)

    for name, steps in _KNOBS:
        for value in steps:                 # 从大到小选取首个装得下的档位
            if value <= cur[name]:
                continue
            trial = dict(cur)
            trial[name] = value
            out = build(trial)
            if _size(out) <= MAX_JSON_CHARS:
                cur, best = trial, out
                break
    return best


def _validate(args):
    """校验技术编号，返回 (technique_id, None) 或 (None, 错误信息)。"""
    if not isinstance(args, dict):
        return None, "参数必须是对象"
    if "technique_id" not in args:
        return None, "缺少参数: technique_id"
    raw = args.get("technique_id")
    if not isinstance(raw, str):
        return None, "technique_id 必须是字符串"
    tid = raw.strip()                       # 仅去首尾空白，不做大小写折叠
    if not tid:
        return None, "technique_id 不得为空"
    if len(tid) > _MAX_ID_LEN or not _TECH_ID_RE.match(tid):
        return None, f"技术编号格式不合法: {_echo(raw)}（须为大写 T + 4 位数字，如 T1190）"
    return tid, None


def kb_lookup(args: dict) -> dict:
    """按技术编号查询详情与可用系统二进制，异常转为 error 字段。"""
    try:
        tid, err = _validate(args)
        if err:
            return {"error": err}

        path = db_path()
        if not os.path.exists(path):
            return {"error": f"知识库不存在: {path}"}

        conn = None
        try:
            conn = _connect(path)
            t = _q_technique(conn, tid)
            if t is None:
                return {"error": f"技术编号不存在: {tid}"}
            mits = _q_mitigations(conn, tid)
            lolbas = _q_lolbas(conn, tid)
            gtfobins = _q_gtfobins(conn, tid)
        finally:
            if conn is not None:
                conn.close()

        return _fit(t, mits, lolbas, gtfobins)
    except Exception as e:                  # 兜底不向外抛异常
        return {"error": f"{type(e).__name__}: {str(e)[:120]}"}


# 经验库工具
def _exp_mods():
    """延迟导入经验库模块；不可用时不注册相关工具。"""
    import experience.store as store
    import experience.verify as verifier
    return store, verifier


def exp_recall(args: dict) -> dict:
    """仅在已验证（verified）经验中检索 title 与 summary，不返回证据正文。"""
    try:
        q = str(args.get("query") or "").strip().lower()
        if not q:
            return {"error": "query 必填"}
        try:
            lim = max(1, min(int(args.get("limit") or 5), 10))
        except (TypeError, ValueError):
            lim = 5
        store, _ = _exp_mods()
        rows = store.ready()
        hits = []
        for r in rows:
            blob = (str(r.get("title") or "") + " " + str(r.get("summary") or "")).lower()
            if q in blob:
                hits.append({k: r.get(k) for k in
                             ("id", "title", "summary", "technique",
                              "target_kind", "preconditions", "evidence_count")})
            if len(hits) >= lim:
                break
        return {"query": q, "count": len(hits), "experiences": hits,
                **({} if hits else {"note": "经验库里还没有匹配的已验证经验"})}
    except Exception as e:                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}


def exp_record(args: dict) -> dict:
    """写入一条 candidate 经验（需经验证后才可召回）。"""
    try:
        title = str(args.get("title") or "").strip()
        summary = str(args.get("summary") or "").strip()
        if not title or not summary:
            return {"error": "title 和 summary 都必填"}
        pre = args.get("preconditions")
        store, _ = _exp_mods()
        eid = store.add(
            title[:120], summary[:500],
            technique=(str(args.get("technique") or "").strip() or None),
            target_kind=(str(args.get("target_kind") or "").strip() or None),
            preconditions=[str(x)[:120] for x in pre] if isinstance(pre, list) else None,
            source="agent")
        return {"id": eid, "status": "candidate",
                "note": "已记为候选；通过复核后才会被 exp_recall 召回"}
    except Exception as e:                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}


def exp_read_evidence(args: dict) -> dict:
    try:
        eid = str(args.get("exp_id") or "").strip()
        if not eid:
            return {"error": "exp_id 必填"}
        store, _ = _exp_mods()
        return {"exp_id": eid, "evidence": store.read_evidence(eid)}
    except Exception as e:                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}


KB_HANDLERS: dict = {"kb_lookup": kb_lookup,
                     "exp_recall": exp_recall,
                     "exp_record": exp_record,
                     "exp_read_evidence": exp_read_evidence}
