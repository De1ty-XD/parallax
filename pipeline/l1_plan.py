#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L1 计划层：模型主导语义规划与确定性结构保底。

1. build_endpoint_dossier：构建压缩端点档案，分配短编号 E001..En 并关联同族父只读端点。
2. _llm_plan_chunks：模型分块规划并仅输出 E001..En 引用，防止 URL/方法幻觉。
3. run：还原真实 URL 与 request_contract、发射站点级被动任务、补充表驱动结构底线并分层配额落盘。
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import socket
import sys
import time
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth, budget, contracts, evidence_assert, l0_recon, resource_graph, state  # noqa: E402
import parsers as _parsers  # noqa: E402
try:
    import js_analysis as _jsa  # noqa: E402
except ImportError:
    _jsa = None

def _env_on(name: str, default: str = "1") -> bool:
    return os.environ.get(name, default).strip() != "0"

def _env_int(name: str, default: int, *, lo: int | None = None, hi: int | None = None) -> int:
    try:
        val = int(str(os.environ.get(name, str(default)) or str(default)).strip())
    except ValueError:
        val = default
    if lo is not None:
        val = max(lo, val)
    return min(hi, val) if hi is not None else val

DEFAULT_TOP_N = int(os.environ.get("FX_L1_TOP_N", "0")) or None
TOP_N_MIN, TOP_N_MAX = 60, 200
L1_MAX_OUTPUT = int(os.environ.get("FX_L1_MAX_OUTPUT", "4096"))
L1_CHUNK_SIZE = max(1, int(os.environ.get("FX_L1_CHUNK_SIZE", "15")))
L1_RETRY_MIN_REMAINING_SEC = 5.0

l1_time_cap_enabled = budget.l1_time_cap_enabled
compute_l1_soft_cap_sec = budget.compute_l1_soft_cap_sec
_ID_SEG_RE, _STATIC_EXT_RE = contracts.ID_SEG_RE, contracts.STATIC_EXT_RE
_WRITE_METHODS, _HTTP_METHODS = contracts.WRITE_METHODS, contracts.HTTP_METHODS

ATTACK_SPECS = {
    "sqli": {"label": "SQL 注入", "kind": "sqli", "tier": 1, "order_phase": 2, "primitive": "param_differential"},
    "xss": {"label": "XSS（跨站脚本）", "kind": "xss", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "cmdi": {"label": "命令注入", "kind": "cmdi", "tier": 1, "order_phase": 2, "primitive": "param_differential"},
    "ssti": {"label": "服务端模板注入", "kind": "ssti", "tier": 1, "order_phase": 2, "primitive": "param_differential"},
    "upload": {"label": "文件上传", "kind": "upload", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "xxe": {"label": "XXE（XML 外部实体）", "kind": "xxe", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "ssrf": {"label": "SSRF（服务端请求伪造）", "kind": "ssrf", "tier": 1, "order_phase": 2, "primitive": "param_differential"},
    "path_traversal": {"label": "路径穿越", "kind": "file_read", "tier": 1, "order_phase": 2, "primitive": "param_differential"},
    "lfi": {"label": "本地文件包含", "kind": "file_read", "tier": 1, "order_phase": 2, "primitive": "param_differential"},
    "unauth_access": {"label": "未授权访问", "kind": "unauth_access", "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay"},
    "idor": {"label": "水平/对象越权（IDOR）", "kind": "idor", "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay"},
    "func_authz": {"label": "垂直功能越权", "kind": "func_authz", "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay"},
    "auth_bypass": {"label": "认证绕过 / 默认凭据", "kind": "auth_bypass", "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay"},
    "jwt_alg_none": {"label": "JWT alg=none 算法绕过", "kind": "jwt_alg_none", "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay"},
    "weak_reset_token": {"label": "弱密码重置令牌", "kind": "weak_reset_token", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "stale_session": {"label": "撤销/登出后旧会话重放", "kind": "stale_session", "tier": 1, "order_phase": 3, "primitive": "multi_actor_replay"},
    "csrf": {"label": "跨站请求伪造（CSRF）", "kind": "csrf", "tier": 2, "order_phase": 2, "primitive": "state_snapshot_diff"},
    "mass_assignment": {"label": "批量赋值（Mass Assignment）", "kind": "mass_assignment", "tier": 2, "order_phase": 2, "primitive": "state_snapshot_diff"},
    "state_change": {
        "label": "业务状态变更 / 幂等 / 职责分离",
        "kind": ("unknown" if os.environ.get("FX_ASSERT_STATE_CHANGE", "1") == "0" else "state_change"),
        "tier": 2, "order_phase": 2, "primitive": "state_snapshot_diff",
    },
    "config_disclosure": {"label": "配置/版本信息泄露", "kind": "config", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "credential_in_asset": {"label": "静态资源内嵌凭据", "kind": "credential_in_asset", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "token_storage": {"label": "前端 Web Storage 明文存储会话令牌", "kind": "token_storage", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "sensitive_file": {"label": "敏感/备份文件暴露", "kind": "sensitive_file", "tier": 1, "order_phase": 1, "primitive": "passive_http_audit"},
    "dir_listing": {"label": "目录列表未授权", "kind": "dir_listing", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "cors": {"label": "CORS 跨域配置缺陷", "kind": "cors", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "missing_headers": {"label": "安全响应头缺失/弱配置", "kind": "missing_headers", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "cookie_flags": {"label": "会话 Cookie 安全属性缺失", "kind": "cookie_flags", "tier": 2, "order_phase": 2, "primitive": "passive_http_audit"},
    "verbose_error": {"label": "详细报错/堆栈信息泄露", "kind": "verbose_error", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "graphql": {"label": "GraphQL 未授权内省与批量查询", "kind": "graphql", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "type_confusion": {"label": "JSON 参数污染与类型混淆", "kind": "type_confusion", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "oauth_redirect": {"label": "OAuth redirect_uri 校验缺陷", "kind": "oauth_redirect", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "proto_pollution": {"label": "JSON 原型属性合并缺陷", "kind": "proto_pollution", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
    "deserialization": {"label": "不安全反序列化暴露面", "kind": "deserialization", "tier": 2, "order_phase": 2, "primitive": "param_differential"},
}
ATTACK_LABELS = {k: v["label"] for k, v in ATTACK_SPECS.items()}
ATTACK_TO_KIND = {k: v["kind"] for k, v in ATTACK_SPECS.items()}

_ID_QUERY_KEYS = frozenset({"id", "uid", "user", "user_id", "userid", "account", "account_id", "item", "item_id", "doc", "doc_id", "record", "record_id", "order", "order_id"})
_SEARCH_QUERY_KEYS = frozenset({"q", "query", "search", "keyword", "filter", "term", "name"})
_SSRF_PARAMS = ("url", "redirect", "callback", "webhook", "target", "uri", "next", "return", "dest")
_PATH_PARAMS = ("name", "file", "path", "template", "filename", "filepath")
_CMDI_PARAMS = ("host", "ip", "cmd", "command")
_SSTI_PARAMS = ("to", "email", "preview", "template", "tpl")
_CSRF_TOKEN_PARAMS = frozenset({"csrf", "csrf_token", "_csrf", "xsrf", "_token", "authenticity_token"})
_FORM_AUTH_PARAMS = frozenset({"username", "user", "login", "email", "password", "passwd", "pass", "pwd", "token", "secret", "otp", "auth"})
_DEFAULT_HOME_PATHS = frozenset({"/", "/index.php", "/index.html", "/index.htm", "/index.aspx", "/index.jsp", "/default.aspx"})
_DEFAULT_INDEX_DOCS = frozenset({"index.php", "index.html", "index.htm", "index.asp", "index.aspx", "index.jsp"})
_SERIALIZED_CONTENT_TYPES = frozenset({"application/octet-stream", "application/x-java-serialized-object", "application/x-php-serialized", "application/yaml", "text/yaml", "application/x-yaml"})
_SERIALIZED_PARAM_NAMES = frozenset({"serialized", "pickle", "marshal", "javaserial", "viewstate", "__viewstate", "yaml_payload", "raw_object"})
_TECH_PRIORITY_ATTACKS = frozenset({"sqli", "lfi", "path_traversal", "ssti", "cmdi", "xxe", "auth_bypass"})
_VERSION_SIBLING_ATTACKS = frozenset({"unauth_access", "idor", "func_authz", "sqli", "mass_assignment", "jwt_alg_none"})
_TENANT_DEDUP_QUERY_KEYS = frozenset(evidence_assert._TENANT_KEYS) | frozenset({"team_id", "org_id"})

MAX_ALG_NONE_SITE_TASKS = _env_int("FX_MAX_ALG_NONE_TASKS", 18, lo=1)
MAX_PER_TEMPLATE_ATTACK = _env_int("FX_L1_TEMPLATE_CAP_LIMIT", 2, lo=1)
MAX_ANON_UNAUTH_TIER1, MAX_ANON_BYPASS_TIER1 = 24, 12

_L1_LINK_ASSET_SKIP_RE = re.compile(r"\.(?:css|png|jpg|jpeg|gif|ico|svg|webp|woff2?|ttf|eot|js|mjs|map)\Z", re.I)
_ORGANIC_REF_ASSET_RE = re.compile(r"\.(?:m?js|map|json|ya?ml|wsdl|xsd)\Z", re.I)
_STATIC_DOC_EXT_RE = re.compile(r"\.(?:html?|txt|md|rst|xml|pdf|csv)\Z", re.I)
_SENSITIVE_EXT_RE = re.compile(r"\.(?:zip|tar|gz|tgz|bz2|7z|rar|bak|backup|old|orig|sql|sqlite|db|env|pem|key|log|ini|conf|yml|yaml)\Z", re.I)
_ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:admin|manage|internal|debug|ops|console|staff|superuser)(?:/|$)", re.I)
_EXPORT_PATH_RE = re.compile(r"(?:^|/)(?:export|exports|download|downloads|dump|dumps|backup|backups|report|reports)(?:/|$)", re.I)
_STORAGE_HINT_RE = re.compile(r"(?:^|/)(?:feedback|comments?|reviews?|messages?|posts?|notes?|guestbooks?|threads?|discussions?)(?:/|$)", re.I)
_AUTH_PATH_RE = re.compile(r"(?:^|/)(?:login|logon|signin|token|oauth|auth|session|jwt)(?:/|$)", re.I)
_LOGIN_ENDPOINT_HINT_RE = re.compile(r"(?:^|[/?&=_.-])(?:login|logon|signin|sign_in|dologin|authenticate)(?:$|[/?&=_.-])", re.I)
_NON_BYPASS_AUTH_LEAF_RE = re.compile(r"(?:^|/)(?:register|signup|logout|signout)(?:/|\Z)", re.I)
_RESET_PATH_RE = re.compile(r"(?:^|/)(?:reset(?:[-_]?password)?|forgot(?:[-_]?password)?|recover|password[-_]?reset)(?:/|$)", re.I)
_REVOKE_PATH_RE = re.compile(r"(?:^|/)(?:logout|signout|revoke|invalidate|deauthorize|suspend|demote)(?:/|$)", re.I)
_PROFILE_PATH_RE = re.compile(r"(?:^|/)(?:profile|account|user|me|settings|preferences|register|signup)(?:/|$)", re.I)
_CONFIG_PATH_RE = re.compile(r"(?:^|/)(?:healthz?|readyz|livez|status|metrics|version|buildinfo|info|actuator|env|config|debug|robots\.txt|sitemap\.xml|\.well-known)(?:/|$)", re.I)
_RUNTIME_SECRET_CONFIG_PATH_RE = re.compile(r"(?:^|/)(?:config|configuration|env|actuator(?:/env|/configprops)?|settings)(?:\.json)?(?:/|\Z)", re.I)
_PREVIEW_PATH_RE = re.compile(r"(?:^|/)(?:preview|render|template|view|display)(?:/|$)", re.I)
_IMPORT_XML_RE = re.compile(r"(?:^|/)(?:import|xml|soap|parse|feed|rss)(?:/|$)", re.I)
_FILE_READ_PATH_RE = re.compile(r"(?:^|/)(?:files?|download|downloads|attachments?|restore|snapshot|recovery)(?:/|$)", re.I)
_SENSITIVE_COLLECTION_RE = re.compile(r"^/(?:api(?:/v\d+(?:\.\d+)*)?|rest)/(?:users|accounts|members|customers|profiles|tenants|secrets|credentials|tokens)\b", re.I)
_API_VERSION_PREFIX_RE = re.compile(r"^/(api)/v\d+(?:\.\d+)*/(.+)$", re.I)
_API_VER_SEG_RE = re.compile(r"\Av\d+(?:\.\d+)*\Z", re.I)
_OBSERVED_BY_RE = re.compile(r"身份=([A-Za-z0-9_.\-@]+)")
_GRAPHQL_PATH_RE = re.compile(r"(?:^|/)(?:graphql|gql)(?:/|\Z)", re.I)
_OAUTH_AUTHZ_PATH_RE = re.compile(r"(?:^|/)(?:oauth2?|connect|sso)/authorize(?:[-_][a-z0-9]+)?(?:/|\Z)", re.I)
_ASSOC_IDP_AUTHZ_PATH_RE = re.compile(r"(?:^|/)(?:oauth2?|connect|sso)/authorize|protocol/openid-connect/auth", re.I)
_NOSQL_POST_PATH_RE = re.compile(r"(?:^|/)(?:login|signin|auth|token|verify|filter|search|query|catalog|items|products|graphql|gql)(?:/|\Z)", re.I)
_NOSQL_GET_PATH_RE = re.compile(r"(?:^|/)(?:catalog|search|filter|query|items|products|users|orders)(?:/|\Z)", re.I)
_GENERIC_AUTH_GATE_TEXT_RE = re.compile(
    r"(?:logged\s+in\s+as\b|current\s+role\b|regular\s+user\b|guest\s+(?:user|mode|account)\b|"
    r"not\s+(?:an?\s+)?admin(?:istrator)?\b|admin(?:istrator)?\s+(?:only|access|privileges?|required)\b|"
    r"access\s+denied\b|permission\s+denied\b|unauthorized\s+access\b|仅限管理员|权限不足|未授权访问)", re.I,
)
_GENERIC_AUTH_DENY_LOGIN_RE = re.compile(r"(?:login\s+required\b|please\s+(?:log\s*in|sign\s*in)\b|请先登录)", re.I)

_L1_SYSTEM_PROMPT = (
    "你是 Web 安全测试规划器（L1）。你的任务是根据压缩后的端点档案（每条带短编号 E001..En），"
    "从攻击者与业务逻辑审计视角，为需要测试的端点规划高价值的测试任务。\n"
    "可用攻击类型（只能从以下选择）：\n"
    "  sqli, xss, cmdi, ssti, upload, xxe, ssrf, path_traversal, unauth_access, idor, func_authz,\n"
    "  auth_bypass, jwt_alg_none, weak_reset_token, stale_session, csrf, mass_assignment,\n"
    "  state_change, config_disclosure, credential_in_asset, token_storage, sensitive_file, dir_listing,\n"
    "  cors, missing_headers, cookie_flags, verbose_error, graphql, type_confusion, oauth_redirect,\n"
    "  proto_pollution, deserialization\n"
    "可用执行原语（primitive）：\n"
    "  multi_actor_replay, state_snapshot_diff, param_differential, passive_http_audit\n"
    "关键规划规则：\n"
    "1. 禁止输出任何 URL 或 HTTP 方法，必须通过短编号 ep（如 \"E007\"）引用端点！\n"
    "2. 带 ?uid=/?id=/?user= 的读接口优先规划 idor（兼顾 sqli）；集合/导出接口优先 unauth_access + idor。\n"
    "3. 带管理/内部语义的端点除 unauth_access 外，有已登录低权用户时补充 func_authz。\n"
    "4. Cookie 会话下的写表单/改邮箱/改密码接口注意规划 csrf；用户资料/账号创建更新接口规划 mass_assignment。\n"
    "5. 评论/留言/发帖写接口规划存储型 xss，若存在对应的展示页请填写 readback_ep（如 \"E003\"）。\n"
    "6. 即使写接口因未认证（401/403）暂未观测到请求体字段，也必须结合路径动作语义并列规划技术测试"
    "（如网络连通/系统诊断动作规划 cmdi、检索/登录接口规划 sqli、模板/渲染预览规划 ssti+xss、回调/抓取规划 ssrf、导入/解析规划 xxe）。\n"
    "7. 状态变更子动作规划 state_change，若存在父资源 GET 端点请填 readback_ep，并基于父端点的真实 keys 给出 "
    "invariant_spec（例如 {\"kind\":\"idempotent_repeat\",\"watch_fields\":[\"entries\"]} 或 "
    "{\"kind\":\"sod_self_action\",\"watch_fields\":[\"state\"]} 或 "
    "{\"kind\":\"protected_field_immutable\",\"watch_fields\":[\"amount\"]}）。\n"
    "8. 结合端点档案中的页面可见摘要（ui）、表单字段标签（labels）、同源关联资源（links）与响应 Cookie 名（cookies）："
    "对表现为访问门控/角色校验的页面规划 auth_bypass；对语义涉及系统命令、文件权限/属性检查、主机/网络诊断或外部工具调用的输入参数，"
    "同时并列规划 cmdi 与 path_traversal（两者不互斥）；对声明接收或关联 XML 示例/Schema 的写/上传入口规划 xxe（无参静态 GET 页面不规划 xxe）。\n"
    "9. 只输出一个合法 JSON 数组，不要输出围栏或解释文字：\n"
    "[{\"ep\":\"E001\",\"plans\":[{\"attack\":\"idor\",\"priority\":1,\"primitive\":\"multi_actor_replay\","
    "\"focus_params\":[\"uid\"],\"readback_ep\":null,\"invariant_spec\":null,\"hypothesis\":\"一句话依据\"}]}]"
)

def subpath_focus_first_enabled() -> bool:
    return _env_on("FX_SUBPATH_FOCUS_FIRST")

def _safe_json_loads(raw, default=None):
    if not isinstance(raw, str):
        return raw if raw is not None else default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default

def _read_json_file(path: str, default=None):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:                                             # noqa: BLE001
        return default

def _stable_id(method, url, attack, suffix=""):
    raw = f"{method}|{url}|{attack}|{suffix}" if suffix else f"{method}|{url}|{attack}"
    return "t-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]

def _mk_raw_task(method: str, url: str, attack: str, priority: int, reason: str, source: str, *, primitive: str | None = None, **extra) -> dict:
    return {
        "task_id": _stable_id(method, url, attack), "endpoint": url, "method": method, "attack": attack,
        "primitive": primitive or ATTACK_SPECS[attack]["primitive"], "priority": priority,
        "reason": reason, "source": source, "status": "pending", **extra,
    }

def _adaptive_top_n(n_endpoints):
    return max(TOP_N_MIN, min(TOP_N_MAX, n_endpoints * 2))

def _effective_method(ep):
    method = str(ep.get("method") or "GET").upper()
    if ep.get("status") == 404:
        note = str(ep.get("note") or "")
        if (m2 := re.search(r"\b(POST|PUT|PATCH|DELETE)\b", note)) and m2.group(1) != "GET":
            return m2.group(1), False
        return ("POST", False) if ("路由转储" in note and "POST" in note) else (method, True)
    return method, False

def _l1_redact_text(text):
    return str(_parsers._redact(str(auth.redact(text) or "")) or "").strip() if isinstance(text, str) and text else ""

def _extract_set_cookie_names(resp_headers):
    if not isinstance(resp_headers, dict):
        return []
    out: list[str] = []
    for hk, hv in resp_headers.items():
        if not isinstance(hk, str) or hk.strip().lower() != "set-cookie":
            continue
        for raw in (hv if isinstance(hv, (list, tuple)) else [hv]):
            if isinstance(raw, str) and "=" in (first := raw.split(";", 1)[0]):
                if (clean := contracts.sanitize_param_names([first.split("=", 1)[0].strip()], max_items=1)) and clean[0] not in out:
                    out.append(clean[0])
                    if len(out) >= 6:
                        return out
    return out

def _parse_pathscan_hits_from_head(rh_raw, rh_obj):
    out = []
    if isinstance(hits := (rh_obj.get("hits") if isinstance(rh_obj, dict) else None), dict):
        for st_text, rows in hits.items():
            st_str = str(st_text or "").strip()
            st_num = 500 if st_str == "5xx-confirmed" else (int(st_str) if st_str.isdigit() else None)
            if st_num is None or not isinstance(rows, list):
                continue
            for row in rows:
                if isinstance(row, (list, tuple)) and row and isinstance(row[0], str):
                    out.append((row[0], st_num, row[1] if (len(row) >= 2 and isinstance(row[1], int) and not isinstance(row[1], bool)) else None))
                elif isinstance(row, dict) and isinstance(row.get("path"), str):
                    raw_l = row.get("length")
                    out.append((row["path"], st_num, raw_l if (isinstance(raw_l, int) and not isinstance(raw_l, bool)) else None))
    if not out and isinstance(rh_raw, str) and rh_raw:
        starts = [(m.start(), int(m.group(1))) for m in re.finditer(r'"(\d{3})"\s*:\s*\[', rh_raw)]
        pair_re = re.compile(r'\["([^"]+)"\s*,\s*(\d+)\]')
        for idx, (pos, st_num) in enumerate(starts):
            end = starts[idx + 1][0] if (idx + 1) < len(starts) else len(rh_raw)
            out.extend((m.group(1), st_num, int(m.group(2))) for m in pair_re.finditer(rh_raw, pos, end))
    return out

def _new_l0_shadow_slot():
    return {
        "actor_statuses": {}, "json_keys": set(), "completeness": "absent", "page_text": "",
        "norm_body_sig": "", "norm_body_len": None, "resp_len": None, "from_pathscan": False, "form_labels": {}, "cookie_names": set(),
    }

def _build_l0_shadow_signals(rundir):
    """从已有 l0-*.jsonl 只读提取按 (origin, method, path) 聚合的状态、完整度、响应长度、pathscan 来源、JSON 键及页面摘要。"""
    logs_dir = os.path.join(rundir, "logs")
    if not os.path.isdir(logs_dir):
        return {}
    out = {}
    for fn in sorted(os.listdir(logs_dir)):
        if not (fn.startswith("l0-") and fn.endswith(".jsonl")):
            continue
        try:
            with open(os.path.join(logs_dir, fn), encoding="utf-8") as fh:
                for raw in fh:
                    if not raw.strip() or not isinstance(rec := _safe_json_loads(raw), dict):
                        continue
                    if rec.get("event") != "tool_call" or rec.get("ok") is not True:
                        continue
                    tool_name, rh_raw = rec.get("tool"), (rec.get("result_head") or "")
                    rh = parsed_rh if isinstance(parsed_rh := _safe_json_loads(rh_raw, {}), dict) else {}
                    if tool_name == "run_pathscan":
                        raw_args = rec.get("args") if "args" in rec else rec.get("arguments")
                        args_obj = parsed_a if isinstance(parsed_a := _safe_json_loads(raw_args, {}), dict) else {}
                        ps_origin = contracts.url_origin(str(args_obj.get("base_url") or rec.get("url") or "").strip()) or ""
                        ps_actor = str(rec.get("observed_by") or rec.get("identity_used") or "unknown")
                        for hit_p, hit_st, hit_len in _parse_pathscan_hits_from_head(rh_raw, rh):
                            if norm_p := contracts.url_path(hit_p):
                                slot = out.setdefault((ps_origin, "GET", norm_p), _new_l0_shadow_slot())
                                slot["from_pathscan"] = True
                                slot["actor_statuses"].setdefault(ps_actor, set()).add(hit_st)
                                if isinstance(hit_len, int) and not isinstance(hit_len, bool) and hit_len > 0 and slot["resp_len"] is None:
                                    slot["resp_len"] = hit_len
                        continue
                    if tool_name != "http_request" or (m := str(rec.get("method") or "GET").upper()) not in _HTTP_METHODS:
                        continue
                    rec_url = rec.get("url") or ""
                    u_origin, path = contracts.url_origin(rec_url) or "", contracts.url_path(rec_url)
                    note_s = str(rec.get("note") or "")
                    is_ps_note = ("预扫" in note_s) or ("pathscan" in note_s.lower())
                    st = rh.get("status")
                    if not isinstance(st, int) or isinstance(st, bool):
                        if is_ps_note:
                            out.setdefault((u_origin, m, path), _new_l0_shadow_slot())["from_pathscan"] = True
                        continue
                    slot = out.setdefault((u_origin, m, path), _new_l0_shadow_slot())
                    if is_ps_note:
                        slot["from_pathscan"] = True
                    if isinstance(raw_rlen := rh.get("length"), int) and not isinstance(raw_rlen, bool) and raw_rlen > 0 and slot["resp_len"] is None:
                        slot["resp_len"] = raw_rlen
                    actor = str(rec.get("observed_by") or rec.get("identity_used") or rh.get("identity_used") or "unknown")
                    slot["actor_statuses"].setdefault(actor, set()).add(st)
                    if rh.get("content_complete") or rh.get("parent_list_complete"):
                        slot["completeness"] = "projected"
                    elif "body" in rh and rh["body"] is not None and not rh.get("truncated") and not rec.get("response_truncated"):
                        slot["completeness"] = "full"
                    elif (rh.get("body_truncated") or rh.get("truncated") or rec.get("response_truncated")) and slot["completeness"] == "absent":
                        slot["completeness"] = "truncated"
                    b = rh.get("body") or rh.get("body_head")
                    if isinstance(b, str) and b.strip().startswith(("{", "[")):
                        jv = _safe_json_loads(b)
                        if isinstance(jv, dict):
                            slot["json_keys"].update(str(k) for k in jv.keys())
                        elif isinstance(jv, list) and jv and isinstance(jv[0], dict):
                            slot["json_keys"].update(str(k) for k in jv[0].keys())
                    if isinstance(rows := rh.get("parent_list_rows"), list) and rows and isinstance(rows[0], dict):
                        slot["json_keys"].update(str(k) for k in rows[0].keys())
                    if (200 <= st < 300) or st in (401, 403):
                        ct = str(rh.get("content_type") or "").split(";", 1)[0].strip().lower()
                        raw_body = (rec["evidence_body"] if isinstance(rec.get("evidence_body"), str) and rec["evidence_body"] else "") or (b if isinstance(b, str) else "")
                        if raw_body and slot.get("norm_body_len") is None:
                            norm_raw = re.sub(r"\s+", " ", raw_body).strip()
                            slot["norm_body_len"] = len(norm_raw.encode("utf-8"))
                            if not slot.get("norm_body_sig"):
                                slot["norm_body_sig"] = _l1_redact_text(norm_raw[:240])
                        if raw_body and (("html" in ct) or (not ct and raw_body.lstrip().startswith("<"))):
                            if not slot["page_text"]:
                                slot["page_text"] = contracts.extract_html_visible_summary(raw_body, max_chars=180, redact_fn=_l1_redact_text)
                            if not slot["form_labels"] and "<" in raw_body:
                                slot["form_labels"] = contracts.extract_html_form_labels(raw_body, max_fields=6, max_label_chars=64, redact_fn=_l1_redact_text)
                        slot["cookie_names"].update(_extract_set_cookie_names(rec.get("resp_headers")))
        except OSError:
            continue
    for slot in out.values():
        slot["actor_statuses"] = {a: sorted(s) for a, s in sorted(slot["actor_statuses"].items())}
        slot["json_keys"] = sorted(slot["json_keys"])
        slot["cookie_names"] = sorted(slot["cookie_names"])[:6]
    return out

build_l0_observations = _build_l0_shadow_signals

def extract_observation_features(ep, *, l0_obs=None):
    """依据通用观察结构提取排序特征与 feature_refs。"""
    url = str(ep.get("url") or ep.get("endpoint") or "")
    ep_origin, path, method = contracts.url_origin(url) or "", contracts.url_path(url), str(ep.get("method") or "GET").upper()
    obs = None
    if isinstance(l0_obs, dict):
        obs = l0_obs if any(k in l0_obs for k in ("actor_statuses", "json_keys", "completeness")) else (
            l0_obs.get((ep_origin, method, path)) or l0_obs.get((method, path)) or l0_obs.get(path)
        )
    q_p, b_p, p_p, raw_p = (contracts.sanitize_param_names(ep.get(k) or (), max_items=32) for k in ("query_params", "body_params", "path_params", "params"))
    gql_ep = ep.get("graphql_op") if isinstance(ep.get("graphql_op"), dict) else {}
    leaf_p = contracts.body_leaf_param_names(ep.get("body_leaf_pointers") or gql_ep.get("leaf_pointers") or [], max_items=32)
    url_q = contracts.sanitize_param_names(contracts.extract_named_query_keys(sp.query), max_items=32) if (sp := contracts._safe_urlsplit(url)) is not None else []
    all_params = list(dict.fromkeys(raw_p + q_p + b_p + p_p + url_q + leaf_p))

    has_id, trail_id, subres_after_id = bool(contracts.id_positions(path)), contracts.trailing_id(path), bool(contracts.segment_after_id(path))
    is_static, is_root, is_write = bool(contracts.STATIC_EXT_RE.search(path)), (path == "/"), (method in _WRITE_METHODS)
    ct = str(ep.get("content_type") or "").lower()
    media = "json" if ("json" in ct or ep.get("json_like")) else ("xml" if "xml" in ct else ("html" if "html" in ct else ("other" if ct else "unknown")))

    actor_statuses = (obs or {}).get("actor_statuses") or ep.get("l0_actor_statuses") or {}
    json_keys = (obs or {}).get("json_keys") or ep.get("l0_response_json_keys") or []
    comp = (obs or {}).get("completeness") or ep.get("l0_completeness") or ("unknown" if ep.get("status") is None else "partial")
    flat_statuses = {st for sts in actor_statuses.values() for st in (sts if isinstance(sts, (list, set, tuple)) else [sts])}
    if isinstance(ep.get("status"), int):
        flat_statuses.add(ep["status"])
    actors_200 = sum(1 for sts in actor_statuses.values() if 200 in (sts if isinstance(sts, (list, set, tuple)) else [sts]))
    has_200 = 200 in flat_statuses or any(200 <= s < 300 for s in flat_statuses)
    has_deny, has_5xx = bool(flat_statuses & {401, 403}), any(s >= 500 for s in flat_statuses)
    js_sig = ep.get("js_signals") if isinstance(ep.get("js_signals"), dict) else {}
    has_js_creds, has_js_storage, has_js_internal, has_file_input = bool(js_sig.get("has_credentials")), bool(js_sig.get("storage_keys")), bool(js_sig.get("internal_routes_count")), bool(ep.get("has_file_input"))

    f_refs = [f"method:{method}", f"media:{media}", f"completeness:{comp}"] + [
        tag for cond, tag in (
            (bool(all_params), f"params:any({len(all_params)})"), (has_id, "path:id_segment"),
            (subres_after_id, "path:subresource_after_id"), (is_static, "path:static_asset"),
            (has_js_creds, "js:credentials"), (has_js_storage, "js:client_storage"),
            (has_js_internal, "js:internal_routes"), (has_file_input, "form:file_upload"),
        ) if cond
    ]
    if has_200 and has_deny:
        f_refs.append("actor_boundary:200_vs_deny")
    elif actors_200 >= 2:
        f_refs.append("actor_boundary:multi_actor_200")
    elif has_deny:
        f_refs.append("actor_boundary:auth_gated")

    score = (2.2 if is_write else 0.0) + ((2.5 + (0.5 if len(all_params) > 1 else 0.0)) if all_params else 0.0)
    score += (1.8 if has_id else 0.0) + (0.8 if (trail_id or subres_after_id) else 0.0)
    score += 2.6 if (has_200 and has_deny) else (1.4 if actors_200 >= 2 else (1.0 if has_deny else 0.0))
    score += (0.9 + (0.5 if len(json_keys) >= 2 else 0.0)) if media == "json" else (0.8 if (media in ("xml", "html") and not is_root and not is_static) else 0.0)
    score += (2.0 if has_5xx else 0.0) + (1.5 if ep.get("source") == "discovered" else 0.0)
    score += (4.5 if has_js_creds else 0.0) + (2.5 if has_js_storage else 0.0) + (1.5 if has_js_internal else 0.0) + (2.0 if has_file_input else 0.0)
    if is_static and not all_params and not _SENSITIVE_EXT_RE.search(path) and not (has_js_creds or has_js_storage or has_js_internal):
        score -= 3.0
    if is_root and not all_params:
        score -= 1.0
    return {"method": method, "score": round(score, 4), "feature_refs": f_refs, "actor_statuses": actor_statuses, "json_keys": list(json_keys), "all_params": all_params, "has_5xx": has_5xx, "media": media}

def _build_l0_provenance_index(rundir, endpoints=None):
    batch, line_ranges = os.path.abspath(rundir), l0_recon._json_array_line_ranges(os.path.join(rundir, state.FILES["l0"]))
    index = {}
    for idx, ep in enumerate(state.read(rundir, "l0") or [] if endpoints is None else endpoints):
        if isinstance(ep, dict) and (full_url := str(ep.get("url") or "")):
            source_ref = ("l0_endpoints.json#L%d-L%d" % line_ranges[idx][:2]) if idx < len(line_ranges) else ("l0_endpoints.json#[%d]" % idx)
            index.setdefault((batch, l0_recon._normalize_origin(full_url), str(ep.get("method") or "GET").upper(), full_url), []).append((ep, source_ref))
    return index

def _extract_observed_by(ep):
    if isinstance(ep, dict):
        for k in ("observed_by", "identity"):
            if isinstance(val := ep.get(k), str) and val.strip():
                return val.strip()
        if m := _OBSERVED_BY_RE.search(str(ep.get("note") or "")):
            return m.group(1)
    return None

def _select_query_param(full_url):
    if (sp := contracts._safe_urlsplit(full_url or "")) is None or not sp.query:
        return None, None
    pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=False)
    return next(((k, v.strip()) for k, v in pairs if k.lower() in l0_recon._TENANT_CLAIM_KEYS and v.strip()), None) or next(((k, v.strip()) for k, v in pairs if v.strip()), (None, None))

def resolve_task_provenance(rundir, method, url, *, l0_index=None, auth_tenants=None, auth_data=None):
    if not rundir or not url:
        return None
    full_url, meth = str(url), str(method or "GET").upper()
    origin = l0_recon._normalize_origin(full_url)
    l0_index = _build_l0_provenance_index(rundir) if l0_index is None else l0_index
    if not (matches := l0_index.get((os.path.abspath(rundir), origin, meth, full_url)) or []):
        return None
    if auth_tenants is None or auth_data is None:
        loaded_tenants, loaded_auth = l0_recon.load_account_tenants(rundir, origin=origin)
        auth_tenants = loaded_tenants if auth_tenants is None else auth_tenants
        auth_data = loaded_auth if auth_data is None else auth_data
    elif origin and isinstance(auth_data, dict):
        auth_tenants = {k: v for k, v in auth_tenants.items() if not v.get("origin") or v.get("origin") == origin}

    chosen_ep = chosen_ref = chosen_obs = None
    for ep, sref in matches:
        obs = _extract_observed_by(ep)
        if chosen_ep is None or (obs and not chosen_obs) or (ep.get("status") == 200 and chosen_ep.get("status") != 200):
            chosen_ep, chosen_ref, chosen_obs = ep, sref, obs
    param, value = _select_query_param(full_url)
    if param is None and not chosen_obs:
        return None
    acct = (auth_tenants or {}).get(chosen_obs) if chosen_obs else None
    prov = {"param": param, "value": value, "observed_by": chosen_obs, "source_ref": chosen_ref, "source_identity_team": acct.get("team") if isinstance(acct, dict) else None}
    if chosen_ep.get("from_log"):
        prov["from_log"] = chosen_ep["from_log"]
    if isinstance(acct, dict):
        if team_ref := (acct.get("echo_ref") or acct.get("source_ref")):
            prov["source_identity_team_ref"] = team_ref
        for src_k, dst_k in (("claims_ref", "source_identity_claims_ref"), ("cross_check", "source_identity_cross_check")):
            if acct.get(src_k):
                prov[dst_k] = acct[src_k]
    return prov

def _apply_dossier_drops(dossier, by_code, by_method_url, drop_codes: dict[str, str]):
    """统一压缩折叠后的 dossier 并安全重映射 parent_get_code / display_get_code。"""
    if not drop_codes:
        return dossier, by_code, by_method_url
    kept, new_by_code, new_by_mu = [], {}, {}
    for it in dossier:
        if not isinstance(it, dict) or it.get("code") in drop_codes:
            continue
        for ref_k in ("parent_get_code", "display_get_code"):
            if (rc_val := it.get(ref_k)) in drop_codes:
                it[ref_k] = drop_codes[rc_val] if drop_codes[rc_val] != it["code"] else None
        kept.append(it)
        new_by_code[it["code"]], new_by_mu[(it["method"], it["url"])] = it, it
    return kept, new_by_code, new_by_mu

def _fold_query_enum_candidates(dedup_values):
    """折叠纯分页/排序类 GET 查询枚举，严格保护插件路由分派参数与对象/租户 ID 键（wp207）。"""
    if not _env_on("FX_L1_FOLD_QUERY_ENUMS"):
        return dedup_values
    preserve_q_keys = set(_ID_QUERY_KEYS) | set(evidence_assert._TENANT_KEYS) | set(l0_recon._ENUM_FOLD_PRESERVE_QUERY_KEYS)
    folded, enum_clusters = [], {}
    for row in dedup_values:
        ep, url, method, path, feat = row
        raw_q = urllib.parse.urlsplit(url).query
        if method not in ("GET", "VIEW") or not raw_q:
            folded.append(row)
            continue
        q_pairs = urllib.parse.parse_qsl(raw_q, keep_blank_values=True)
        dispatch_sig = tuple(sorted((qk.lower(), qv) for qk, qv in q_pairs if l0_recon.is_route_dispatch_query_pair(qk, qv)))
        other_keys = tuple(sorted({qk.lower() for qk, qv in q_pairs if not l0_recon.is_route_dispatch_query_pair(qk, qv)}))
        if not other_keys or any(ok in preserve_q_keys or ok.endswith("_id") for ok in other_keys):
            folded.append(row)
            continue
        ckey = (contracts.url_origin(url) or "", method, path, dispatch_sig, other_keys, _extract_observed_by(ep) or "")
        row_rank = (0 if ep.get("status") == 200 else 1, -feat["score"], len(url), url)
        if (prev := enum_clusters.get(ckey)) is None or row_rank < prev[0]:
            enum_clusters[ckey] = (row_rank, row)
    folded.extend(pair[1] for pair in enum_clusters.values())
    return folded

def _contracts_equivalent_for_alias(rc_a: dict, rc_b: dict) -> bool:
    return (
        all(set(rc_a.get(k) or ()) == set(rc_b.get(k) or ()) for k in ("query_params", "body_params", "file_fields"))
        and bool(rc_a.get("has_file_input")) == bool(rc_b.get("has_file_input"))
        and dict(rc_a.get("form_defaults") or {}) == dict(rc_b.get("form_defaults") or {})
    )

def _dedup_default_index_aliases(dossier, by_code, by_method_url, *, obs_map: dict):
    """在确认同目录 `/` 与 `/index.php` 状态码、合同及归一化正文指纹一致时折叠至规范目录端点（wp151）。"""
    if len(dossier) < 2:
        return dossier, by_code, by_method_url
    plain_items: dict[tuple[str, str, str], dict] = {}
    for it in dossier:
        orig, sp = it.get("origin") or "", urllib.parse.urlsplit(str(it.get("url") or ""))
        if orig and not sp.query and not sp.fragment:
            plain_items.setdefault((orig, it["method"], it["path"]), it)

    def _obs_len(it_obj, obs_obj):
        raw_l = obs_obj.get("norm_body_len")
        if not isinstance(raw_l, int) or isinstance(raw_l, bool):
            raw_l = it_obj["ep"].get("length")
        return raw_l if (isinstance(raw_l, int) and not isinstance(raw_l, bool)) else None

    verified_dir_pairs: set[tuple[str, str, str]] = set()
    for (orig, meth, path), idx_it in plain_items.items():
        if meth != "GET" or not path.startswith("/") or path.endswith("/") or os.path.basename(path).lower() not in _DEFAULT_INDEX_DOCS:
            continue
        parent = os.path.dirname(path).rstrip("/")
        dir_p = (parent + "/") if parent else "/"
        if (dir_it := plain_items.get((orig, "GET", dir_p))) is None:
            continue
        st_d, st_i = dir_it.get("status"), idx_it.get("status")
        if not (isinstance(st_d, int) and not isinstance(st_d, bool) and st_d == st_i) or bool(dir_it["ep"].get("is_autoindex")) != bool(idx_it["ep"].get("is_autoindex")):
            continue
        if not _contracts_equivalent_for_alias(dir_it["contract"], idx_it["contract"]) or dir_it["feat"].get("json_keys") != idx_it["feat"].get("json_keys"):
            continue
        obs_d = ob if isinstance(obs_map, dict) and isinstance(ob := obs_map.get((orig, "GET", dir_p)), dict) else {}
        obs_i = ob if isinstance(obs_map, dict) and isinstance(ob := obs_map.get((orig, "GET", path)), dict) else {}
        ptext_d = str((dir_it.get("page_ctx") or {}).get("page_text") or obs_d.get("norm_body_sig") or "").strip()
        ptext_i = str((idx_it.get("page_ctx") or {}).get("page_text") or obs_i.get("norm_body_sig") or "").strip()
        if not (ptext_d and ptext_i) or ptext_d != ptext_i:
            continue
        len_d, len_i = _obs_len(dir_it, obs_d), _obs_len(idx_it, obs_i)
        if isinstance(len_d, int) and len_d > 0 and isinstance(len_i, int) and len_i > 0 and abs(len_d - len_i) > 16:
            continue
        verified_dir_pairs.add((orig, dir_p, path))

    drop_codes: dict[str, str] = {}
    for orig, dir_p, idx_p in sorted(verified_dir_pairs):
        for meth in {m for (o_k, m, p_k) in plain_items if o_k == orig and p_k == idx_p and (orig, m, dir_p) in plain_items}:
            canon_it, dup_it = plain_items[(orig, meth, dir_p)], plain_items[(orig, meth, idx_p)]
            if canon_it.get("status") != dup_it.get("status") or not _contracts_equivalent_for_alias(canon_it["contract"], dup_it["contract"]):
                continue
            if meth != "GET" and isinstance(obs_map, dict):
                obs_cd, obs_ci = obs_map.get((orig, meth, dir_p)), obs_map.get((orig, meth, idx_p))
                if isinstance(obs_cd, dict) and isinstance(obs_ci, dict):
                    sig_cd, sig_ci = str(obs_cd.get("norm_body_sig") or "").strip(), str(obs_ci.get("norm_body_sig") or "").strip()
                    if (sig_cd or sig_ci) and sig_cd != sig_ci:
                        continue
                    lcd, lci = obs_cd.get("norm_body_len"), obs_ci.get("norm_body_len")
                    if isinstance(lcd, int) and isinstance(lci, int) and abs(lcd - lci) > 16:
                        continue
            c_ctx = canon_it.get("page_ctx") if isinstance(canon_it.get("page_ctx"), dict) else {}
            d_ctx = dup_it.get("page_ctx") if isinstance(dup_it.get("page_ctx"), dict) else {}
            for lk_key in ("linked_refs", "cookie_names"):
                c_ctx[lk_key] = list(dict.fromkeys(list(c_ctx.get(lk_key) or []) + list(d_ctx.get(lk_key) or [])))[:4]
            if not c_ctx.get("form_labels") and d_ctx.get("form_labels"):
                c_ctx["form_labels"] = dict(d_ctx["form_labels"])
            drop_codes[dup_it["code"]] = canon_it["code"]
    return _apply_dossier_drops(dossier, by_code, by_method_url, drop_codes)

def _is_pathscan_noise_candidate(item: dict, obs: dict) -> tuple[bool, int | None, int | None]:
    """判定端点是否为纯词表盲扫命中且无有机引用/参数/多角色分化的只读候选。"""
    if not isinstance(item, dict) or item.get("method") != "GET" or not (path := str(item.get("path") or "")) or path == "/" or path.endswith("/"):
        return False, None, None
    ep = item.get("ep") if isinstance(item.get("ep"), dict) else {}
    rc = item.get("contract") if isinstance(item.get("contract"), dict) else {}
    feat = item.get("feat") if isinstance(item.get("feat"), dict) else {}
    if ep.get("is_autoindex") or ep.get("has_file_input") or ep.get("form_page") or ep.get("dynamic_sources"):
        return False, None, None
    if rc.get("has_file_input") or rc.get("query_params") or rc.get("body_params") or rc.get("path_params") or feat.get("all_params"):
        return False, None, None
    if (sp := contracts._safe_urlsplit(str(item.get("url") or ""))) is None or sp.query or sp.fragment:
        return False, None, None
    if (decl := str(ep.get("declared_path") or "").strip()) and not decl.lower().startswith(("http://", "https://", "ws://", "wss://")):
        return False, None, None
    if (ep_from := str(ep.get("from") or "").strip()) and _ORGANIC_REF_ASSET_RE.search(contracts.url_path(ep_from)):
        return False, None, None
    note_s = str(ep.get("note") or "")
    if not (obs.get("from_pathscan") or str(ep.get("source") or "").strip().lower() == "pathscan" or "预扫" in note_s or "pathscan" in note_s.lower()):
        return False, None, None

    actor_sts = feat.get("actor_statuses") if isinstance(feat.get("actor_statuses"), dict) else {}
    flat_sts = {st_v for sts in actor_sts.values() for st_v in (sts if isinstance(sts, (list, tuple, set)) else (sts,)) if isinstance(st_v, int) and not isinstance(st_v, bool)}
    if isinstance(item_st := item.get("status"), int) and not isinstance(item_st, bool):
        flat_sts.add(item_st)
    if len(flat_sts) != 1:
        return False, None, None
    resp_len = next((cand for cand in (obs.get("resp_len"), obs.get("norm_body_len"), ep.get("length"), ep.get("content_length")) if isinstance(cand, int) and not isinstance(cand, bool) and cand > 0), None)
    return (True, next(iter(flat_sts)), resp_len) if resp_len is not None else (False, None, None)

def _select_pathscan_cluster_reps(cluster_items: list[dict], keep_n: int) -> list[dict]:
    if len(cluster_items) <= keep_n:
        return list(cluster_items)
    chosen = [cluster_items[0]]
    if keep_n >= 2:
        first_sens = "sensitive_ext" in (cluster_items[0].get("tags") or ())
        if diff := next((c for c in cluster_items[1:] if ("sensitive_ext" in (c.get("tags") or ())) != first_sens), None):
            chosen.append(diff)
    for cand in cluster_items[1:]:
        if len(chosen) >= keep_n:
            break
        if cand not in chosen:
            chosen.append(cand)
    return chosen

def _fold_homogeneous_pathscan_noise(dossier, by_code, by_method_url, *, obs_map: dict):
    """按「同源 + 同父目录 + 同状态码 + 同 JSON 顶层键 + ±5% 响应长度 / 静态文档子目录簇」折叠同构 pathscan 噪声（wp184, wp199）。"""
    min_group = _env_int("FX_L1_PATHSCAN_FOLD_MIN_GROUP", 4, lo=3)
    keep_n = _env_int("FX_L1_PATHSCAN_FOLD_KEEP", 2, lo=1, hi=4)
    if not isinstance(dossier, list) or len(dossier) < max(min_group, keep_n + 1):
        return dossier, by_code, by_method_url
    safe_obs = obs_map if isinstance(obs_map, dict) else {}

    buckets: dict[tuple, list[tuple[int, dict, int]]] = {}
    for idx, it in enumerate(dossier):
        if not isinstance(it, dict):
            continue
        orig, path = str(it.get("origin") or ""), str(it.get("path") or "")
        obs = safe_obs.get((orig, "GET", path))
        obs = obs if isinstance(obs, dict) else (safe_obs.get(("GET", path)) if isinstance(safe_obs.get(("GET", path)), dict) else {})
        ok_cand, st_num, rlen = _is_pathscan_noise_candidate(it, obs)
        if ok_cand and st_num is not None and rlen is not None:
            jkeys = tuple(str(k) for k in ((it.get("feat") or {}).get("json_keys") or ()))
            buckets.setdefault((orig, "GET", os.path.dirname(path.rstrip("/")) or "/", st_num, jkeys), []).append((idx, it, rlen))
    if not buckets:
        return dossier, by_code, by_method_url

    drop_codes: dict[str, str] = {}
    folded_groups = 0

    def _record_cluster(items_ordered: list[dict], cap_keep: int) -> None:
        nonlocal folded_groups
        reps = _select_pathscan_cluster_reps(items_ordered, cap_keep)
        if len(reps) >= len(items_ordered):
            return
        rep_codes, canon = {r["code"] for r in reps}, reps[0]
        canon["folded_siblings"] = int(canon.get("folded_siblings") or 0) + (len(items_ordered) - len(reps))
        folded_groups += 1
        for cand in items_ordered:
            if cand["code"] not in rep_codes:
                drop_codes[cand["code"]] = canon["code"]

    for rows in buckets.values():
        if len(rows) < min_group:
            continue
        clusters: list[list[tuple[int, dict, int]]] = []
        for idx, it, rlen in sorted(rows, key=lambda x: (x[2], x[0])):
            if (hit_cl := next((cl for cl in clusters if (rlen - cl[0][2]) <= max(2, int(round((cl[0][2] + rlen) * 0.05)))), None)) is not None:
                hit_cl.append((idx, it, rlen))
            else:
                clusters.append([(idx, it, rlen)])
        for cl in clusters:
            if len(cl) >= min_group:
                _record_cluster([it for _i, it, _l in sorted(cl, key=lambda x: x[0])], keep_n)

    if _env_on("FX_L1_FOLD_STATIC_DIR_CLUSTER"):
        for (_orig_b, method_b, parent_dir, st_num, jkeys), rows in buckets.items():
            if method_b != "GET" or parent_dir == "/" or st_num != 200 or jkeys != () or _ADMIN_PATH_RE.search(parent_dir) or parent_dir.lower().startswith("/api"):
                continue
            rem_items = [
                it for _idx, it, _rl in sorted(rows, key=lambda x: x[0])
                if it["code"] not in drop_codes
                and (_STATIC_DOC_EXT_RE.search(p_s := str(it.get("path") or "")) or os.path.basename(p_s.rstrip("/")).startswith(".") or _SENSITIVE_EXT_RE.search(p_s))
                and not ((it.get("contract") or {}).get("query_params") or (it.get("contract") or {}).get("body_params"))
            ]
            if len(rem_items) >= 6:
                _record_cluster(rem_items, 3)

    if drop_codes:
        print(f"  ℹ️ L1 同前缀同签名 pathscan 噪声折叠：{folded_groups} 组共折叠 {len(drop_codes)} 个冗余壳端点（每组保留 <={keep_n} 个代表）")
    return _apply_dossier_drops(dossier, by_code, by_method_url, drop_codes)

def build_endpoint_dossier(
    rundir, endpoints, *, l0_obs=None, auth_cap=None, headers_data=None,
    rg_data=None, allow_stateful_create=False,
):
    """构建压缩端点档案卡片，分配稳定短编号 E001..En 与同族父 GET 关联。"""
    explicit_non_get_paths: set[tuple[str, str]] = set()
    for _ep in endpoints or ():
        if isinstance(_ep, dict) and (_u := str(_ep.get("url") or "").strip()) and not ((_ep.get("template") and _ep.get("status") is None) or contracts.has_placeholders(_u)):
            _m, _sk = _effective_method(_ep)
            if not _sk and _m in _WRITE_METHODS and _ep.get("status") not in (404, 405):
                explicit_non_get_paths.add((contracts.url_origin(_u) or "", contracts.url_path(_u)))

    cleaned, filter_catchall = [], _env_on("FX_L0_FILTER_CATCHALL_GUESSES")
    for ep in endpoints or ():
        if not isinstance(ep, dict) or not (url := str(ep.get("url") or "").strip()):
            continue
        method, skip = _effective_method(ep)
        if skip:
            continue
        if contracts.has_placeholders(url):
            bound_rg = resource_graph.resolve_consumer_binding(rg_data, {"endpoint": url, "method": method}) if isinstance(rg_data, dict) else None
            if bound_rg and bound_rg.get("object_id") and not contracts.has_placeholders(bound_url := resource_graph.bind_url_placeholder(url, str(bound_rg["object_id"]))):
                url, ep = bound_url, dict(ep, url=bound_url, template=False, _rg_bound=bound_rg)
            if contracts.has_placeholders(url):
                rn_ph = resource_graph._resource_family_from_path(url) if isinstance(rg_data, dict) else ""
                if allow_stateful_create and rn_ph and resource_graph.get_producer_for_resource(rg_data, rn_ph) is not None:
                    ep = dict(ep, _rg_needs_binding=rn_ph)
                else:
                    continue
        elif ep.get("template") and ep.get("status") is None:
            continue
        path, st = contracts.url_path(url), ep.get("status")
        if method == "GET" and st == 405 and (contracts.url_origin(url) or "", path) in explicit_non_get_paths:
            continue
        has_q = bool(urllib.parse.urlsplit(url).query)
        if (
            filter_catchall and ep.get("catchall_non2xx") is True and isinstance(st, int) and not isinstance(st, bool) and st >= 400
            and not ep.get("js_signals") and method == "GET" and not (has_q or ep.get("params") or ep.get("query_params") or ep.get("body_params"))
            and (contracts.STATIC_EXT_RE.search(path) or path.lower() in ("/robots.txt", "/sitemap.xml"))
        ):
            continue
        if contracts.STATIC_EXT_RE.search(path) and not _SENSITIVE_EXT_RE.search(path) and not path.lower().endswith((".js", ".mjs", ".map")) and not has_q and not ep.get("params"):
            continue
        cleaned.append((ep, url, method, path, extract_observation_features(dict(ep, method=method), l0_obs=l0_obs)))

    seen = {}
    for row in cleaned:
        if (k := (row[2], row[1])) not in seen or (row[0].get("status") == 200 and seen[k][0].get("status") != 200):
            seen[k] = row

    ordered = sorted(_fold_query_enum_candidates(list(seen.values())), key=lambda x: (-x[4]["score"], x[3], x[2], x[1]))
    dossier, by_code, by_method_url, get_by_path = [], {}, {}, {}
    for idx, (ep, url, method, path, feat) in enumerate(ordered, 1):
        code, rc, origin = f"E{idx:03d}", contracts.build_request_contract(ep, method=method), contracts.url_origin(url) or ""
        tags = list(feat["feature_refs"])
        if any(k.lower() in _ID_QUERY_KEYS for k in rc["query_params"]):
            tags.append("id_query")
        if _SENSITIVE_EXT_RE.search(path):
            tags.append("sensitive_ext")
        if path.endswith("/") or ep.get("is_autoindex"):
            tags.append("dir_like")
        item = {"code": code, "ep": ep, "url": url, "origin": origin, "path": path, "method": method, "status": ep.get("status"), "contract": rc, "feat": feat, "tags": tags, "parent_get_code": None, "display_get_code": None}
        if method in _WRITE_METHODS and _endpoint_csrf_applicable(item, auth_cap) and not any(k.lower() in _CSRF_TOKEN_PARAMS for k in rc["body_params"] + rc["query_params"]):
            tags.append("cookie_write_no_csrf")
        dossier.append(item)
        by_code[code], by_method_url[(method, url)] = item, item
        if method in ("GET", "VIEW") and origin and (origin, path) not in get_by_path:
            get_by_path[(origin, path)] = item

    html_pages_by_origin: dict[str, list[dict]] = {}
    for g in dossier:
        if g["method"] in ("GET", "VIEW") and g["origin"] and (g["feat"]["media"] != "json" or g["method"] == "VIEW") and not contracts.STATIC_EXT_RE.search(g["path"]):
            html_pages_by_origin.setdefault(g["origin"], []).append(g)

    for item in dossier:
        if not (item_origin := item.get("origin") or (contracts.url_origin(item["url"]) or "")):
            continue
        segs = [s for s in item["path"].split("/") if s]
        cands = (["/" + "/".join(segs[:-1])] if len(segs) >= 2 else [])
        if len(segs) >= 3 and contracts.ID_SEG_RE.match(segs[-2]):
            cands.append("/" + "/".join(segs[:-2]))
        if segs and item["method"] in _WRITE_METHODS:
            cands.append("/" + "/".join(segs))
        item["parent_get_code"] = next((pg["code"] for cp in cands if (pg := get_by_path.get((item_origin, cp))) and pg["code"] != item["code"]), None)
        if item["method"] in _WRITE_METHODS:
            fp_url = item["ep"].get("form_page")
            if isinstance(fp_url, str) and fp_url and contracts.url_origin(fp_url) == item_origin and (fp_pg := get_by_path.get((item_origin, contracts.url_path(fp_url)))) and fp_pg["code"] != item["code"]:
                item["display_get_code"] = fp_pg["code"]
            if item["display_get_code"] is None and item["parent_get_code"] and (pg_obj := by_code.get(item["parent_get_code"])) and (pg_obj["feat"]["media"] != "json" or pg_obj["method"] == "VIEW"):
                item["display_get_code"] = pg_obj["code"]
            if item["display_get_code"] is None:
                item_ids = {s for s in segs if contracts.looks_like_object_id(s)}
                leaf_seg = next((s.lower() for s in reversed(segs) if not contracts.looks_like_object_id(s)), "")
                for hp in html_pages_by_origin.get(item_origin, ()):
                    if hp["code"] != item["code"] and (h_segs := [s for s in hp["path"].split("/") if s]):
                        if (item_ids and (item_ids & {s for s in h_segs if contracts.looks_like_object_id(s)})) or (leaf_seg and len(leaf_seg) >= 3 and h_segs[-1].lower() == leaf_seg):
                            item["display_get_code"] = hp["code"]
                            if item_ids:
                                break

    same_origin_links: dict[tuple[str, str], list] = {}
    for ep in endpoints or ():
        if not isinstance(ep, dict):
            continue
        ep_u, ep_from, st = str(ep.get("url") or "").strip(), str(ep.get("from") or "").strip(), ep.get("status")
        if not ep_u or not ep_from or contracts.has_placeholders(ep_u) or (isinstance(st, int) and not isinstance(st, bool) and st == 404):
            continue
        ep_orig, from_orig, ep_p, from_p = contracts.url_origin(ep_u) or "", contracts.url_origin(ep_from) or "", contracts.url_path(ep_u), contracts.url_path(ep_from)
        if not ep_orig or ep_orig != from_orig or not ep_p or ep_p == from_p or _L1_LINK_ASSET_SKIP_RE.search(ep_p):
            continue
        ct_l, ep_pl = str(ep.get("content_type") or "").split(";", 1)[0].strip().lower(), ep_p.lower()
        m_tag = "xml" if ("xml" in ct_l or ep_pl.endswith((".xml", ".xsd", ".wsdl"))) else ("json" if ("json" in ct_l or ep_pl.endswith(".json")) else ("text" if (ct_l.startswith("text/plain") or ep_pl.endswith(".txt")) else ("" if ("html" in ct_l or not ct_l) else ct_l.split("/", 1)[-1][:16])))
        if not m_tag:
            continue
        decl_p = str(ep.get("declared_path") or "").strip()
        entry = (0 if (decl_p and not decl_p.lower().startswith(("http://", "https://"))) else 1, f"{ep_p}({m_tag})")
        if entry not in (bucket := same_origin_links.setdefault((from_orig, from_p), [])):
            bucket.append(entry)
    same_origin_links = {k: list(dict.fromkeys(r_s for _prio, r_s in sorted(v)))[:4] for k, v in same_origin_links.items()}

    hdr_cookie_origin = (contracts.url_origin(str(headers_data.get("base") or "")) or "") if isinstance(headers_data, dict) else ""
    hdr_cookie_names: list[str] = []
    if isinstance(headers_data, dict):
        for ptr in (headers_data.get("set_cookie_pointers") or ()):
            if isinstance(ptr, dict):
                for raw_cn in (list(ptr["cookie_names"]) if isinstance(ptr.get("cookie_names"), list) else []) + [ptr[k] for k in ("cookie_name", "name") if ptr.get(k)]:
                    if (clean_cn := contracts.sanitize_param_names([str(raw_cn or "").strip()], max_items=1)) and clean_cn[0] not in hdr_cookie_names and len(hdr_cookie_names) < 6:
                        hdr_cookie_names.append(clean_cn[0])

    obs_map = l0_obs if isinstance(l0_obs, dict) else {}
    for item in dossier:
        item_origin, item_path, item_method = item.get("origin") or "", item.get("path") or "/", item.get("method") or "GET"
        ep_obj = item.get("ep") if isinstance(item.get("ep"), dict) else {}
        obs_cands, link_paths = [(item_origin, item_method, item_path)], [item_path]
        if isinstance(fp_u := ep_obj.get("form_page"), str) and fp_u.strip() and item_origin and contracts.url_origin(fp_u) == item_origin and (fp_p := contracts.url_path(fp_u)):
            obs_cands.append((item_origin, "GET", fp_p))
            if fp_p not in link_paths:
                link_paths.append(fp_p)
        for ref_k in ("display_get_code", "parent_get_code"):
            if isinstance(ref_it := (by_code.get(item.get(ref_k)) if item.get(ref_k) else None), dict) and ref_it.get("origin") == item_origin and (rp := ref_it.get("path") or ""):
                obs_cands.append((item_origin, "GET", rp))
                if item_method in _WRITE_METHODS and rp not in link_paths:
                    link_paths.append(rp)
        if item_method in _WRITE_METHODS:
            obs_cands.append((item_origin, "GET", item_path))

        page_text, norm_body_sig, form_labels, cookie_names = "", "", {}, []
        for ok in obs_cands:
            if not isinstance(ob := obs_map.get(ok), dict):
                continue
            page_text = page_text or (ob["page_text"].strip() if isinstance(ob.get("page_text"), str) else "")
            norm_body_sig = norm_body_sig or (ob["norm_body_sig"].strip() if isinstance(ob.get("norm_body_sig"), str) else "")
            form_labels = form_labels or (dict(ob["form_labels"]) if isinstance(ob.get("form_labels"), dict) and ob["form_labels"] else {})
            for cn in (ob.get("cookie_names") or ()):
                if isinstance(cn, str) and cn and cn not in cookie_names and len(cookie_names) < 4:
                    cookie_names.append(cn)
        if not cookie_names and hdr_cookie_names and item_path in _DEFAULT_HOME_PATHS and (not hdr_cookie_origin or hdr_cookie_origin == item_origin):
            cookie_names = hdr_cookie_names[:4]

        rc_params = list(item["contract"].get("query_params") or ()) + list(item["contract"].get("body_params") or ())
        form_labels = (({k: form_labels[k] for k in rc_params if k in form_labels} or form_labels) if (form_labels and rc_params) else {})
        linked_refs = list(dict.fromkeys(lr for lp in link_paths for lr in same_origin_links.get((item_origin, lp), ())))[:4] if item_origin else []
        item["page_ctx"] = {"page_text": page_text, "norm_body_sig": norm_body_sig, "form_labels": dict(list(form_labels.items())[:4]), "linked_refs": linked_refs, "cookie_names": cookie_names[:4]}

    if _env_on("FX_L1_DEDUP_INDEX_ALIAS"):
        dossier, by_code, by_method_url = _dedup_default_index_aliases(dossier, by_code, by_method_url, obs_map=obs_map)
    if _env_on("FX_L1_FOLD_PATHSCAN_NOISE"):
        dossier, by_code, by_method_url = _fold_homogeneous_pathscan_noise(dossier, by_code, by_method_url, obs_map=obs_map)
    return dossier, by_code, by_method_url

def _format_dossier_card(item):
    feat, rc = item["feat"], item["contract"]
    actors = ",".join(f"{a}:{','.join(str(x) for x in sts)}" for a, sts in sorted(feat["actor_statuses"].items())[:4]) or (f"obs:{item['status']}" if item["status"] is not None else "")
    parent_s = f" parent_get={item['parent_get_code']}" if item.get("parent_get_code") else ""
    tags_s = ",".join(t for t in item["tags"] if not t.startswith(("method:", "completeness:")))[:120]
    card = f"[{item['code']}] {item['method']} {item['path']} | actors={{{actors}}} | q=[{','.join(rc['query_params'][:6])}] body=[{','.join(rc['body_params'][:6])}] | media={feat['media']} keys=[{','.join(feat['json_keys'][:8])}]{parent_s} | tags=[{tags_s}]"
    if _env_on("FX_L1_PAGE_CONTEXT") and isinstance(pctx := item.get("page_ctx"), dict):
        extras = []
        if isinstance(flbls := pctx.get("form_labels"), dict) and (pairs := [f"{k}:{json.dumps(str(v)[:64], ensure_ascii=False)}" for k, v in list(flbls.items())[:4] if isinstance(k, str) and v]):
            extras.append("labels={" + ", ".join(pairs) + "}")
        if isinstance(lrefs := pctx.get("linked_refs"), list) and (ls := [str(x) for x in lrefs[:4] if isinstance(x, str) and x]):
            extras.append("links=[" + ",".join(ls) + "]")
        if isinstance(cnames := pctx.get("cookie_names"), list) and (cs := [str(x) for x in cnames[:4] if isinstance(x, str) and x]):
            extras.append("cookies=[" + ",".join(cs) + "]")
        if isinstance(ptext := pctx.get("page_text"), str) and ptext.strip():
            extras.append("ui=" + json.dumps(ptext.strip()[:180], ensure_ascii=False))
        if extras:
            card += " | " + " | ".join(extras)
    return card

def _local_model_reachable():
    import agent
    if getattr(agent, "_EXTERNAL_API", False):
        return True
    try:
        sp = urllib.parse.urlsplit(getattr(agent, "LLAMA", "http://127.0.0.1:11434"))
        with socket.socket() as sock:
            sock.settimeout(0.35)
            return sock.connect_ex((sp.hostname or "127.0.0.1", sp.port or (443 if sp.scheme == "https" else 11434))) == 0
    except Exception:                                             # noqa: BLE001
        return False

def _extract_json_array_with_meta(raw_text):
    txt = str(raw_text or "").strip()
    if "<think>" in txt.lower():
        txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.S | re.I).strip()
    if txt.startswith("```"):
        txt = re.sub(r"\s*```$", "", re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", txt)).strip()
    if not txt:
        return None, False
    for cand in (txt, txt[s:e + 1] if ((s := txt.find("[")) != -1 and (e := txt.rfind("]")) > s) else ""):
        if cand and isinstance(obj := _safe_json_loads(cand), list):
            return obj, False
    if (s := txt.find("[")) != -1:
        decoder, pos, n, recovered = json.JSONDecoder(), s + 1, len(txt), []
        while pos < n:
            while pos < n and txt[pos] in " \t\r\n,":
                pos += 1
            if pos >= n or txt[pos] == "]":
                break
            try:
                elem, next_pos = decoder.raw_decode(txt, pos)
            except ValueError:
                break
            if next_pos <= pos:
                break
            if isinstance(elem, dict) and isinstance(elem.get("ep"), str) and isinstance(elem.get("plans"), list):
                recovered.append(elem)
            pos = next_pos
        if recovered:
            return recovered, True
    return None, False

def _extract_json_array(raw_text):
    return _extract_json_array_with_meta(raw_text)[0]

def _cluster_dossier_for_llm(dossier):
    group_max_score: dict[str, float] = {}
    valid = [it for it in (dossier or ()) if isinstance(it, dict)]
    for it in valid:
        seg0 = str(it.get("path") or "").strip("/").split("/")[0].lower() if str(it.get("path") or "").strip("/") else ""
        sc = float((it.get("feat") or {}).get("score") or 0.0) if isinstance(it.get("feat"), dict) else 0.0
        group_max_score[seg0] = max(group_max_score.get(seg0, sc), sc)
    return sorted(valid, key=lambda x: (
        -group_max_score.get(s0 := (str(x.get("path") or "").strip("/").split("/")[0].lower() if str(x.get("path") or "").strip("/") else ""), 0.0),
        s0, -float((x.get("feat") or {}).get("score") or 0.0), str(x.get("path") or ""), str(x.get("method") or ""),
    ))

class _L1SoftCapReached(TimeoutError):
    """内部控制异常：标识 L1 模型规划在发起请求前已达软上限。"""

def _llm_plan_chunks(
    dossier, auth_cap, *, chunk_size=None, call_model_fn=None,
    soft_cap_sec=None, clock=None, return_meta: bool = False,
):
    """分块调用模型主导语义规划；离线/关闭/失败或达到软上限时将未覆盖分片无缝交由确定性 _floor_plan 兜底。"""
    clk = clock if callable(clock) else time.monotonic
    t_start = float(clk())
    has_cap = soft_cap_sec is not None and not isinstance(soft_cap_sec, bool) and math.isfinite(float(soft_cap_sec)) and float(soft_cap_sec) >= 0.0
    cap_val = float(soft_cap_sec) if has_cap else None
    deadline = (t_start + cap_val) if cap_val is not None else None
    meta_out = {"soft_cap_sec": cap_val, "soft_braked": False, "chunks_total": 0, "chunks_completed": 0, "timed_out_chunks": 0, "timed_out_codes": set(), "elapsed_sec": 0.0}

    def _finish(items_list):
        meta_out["elapsed_sec"] = round(max(0.0, float(clk()) - t_start), 4)
        res = items_list if items_list else None
        return (res, meta_out) if return_meta else res

    if not dossier or (os.environ.get("FX_L1_NO_LLM") == "1" and call_model_fn is None):
        return _finish(None)
    if call_model_fn is None and not _local_model_reachable():
        print("  ℹ️ L1 模型服务未在线，自动回退至 Harness 结构底线规划")
        return _finish(None)

    import agent
    if call_model_fn is None:
        def _default_call(messages):
            req_timeout = req_attempts = None
            if deadline is not None:
                if (rem_s := deadline - float(clk())) <= 0.25:
                    raise _L1SoftCapReached("l1_soft_cap_reached")
                req_timeout, req_attempts = max(2, int(math.ceil(min(float(agent._default_llm_timeout()), rem_s)))), 1
            saved_out = agent.MAX_OUTPUT
            if L1_MAX_OUTPUT > agent.MAX_OUTPUT:
                agent.MAX_OUTPUT = L1_MAX_OUTPUT
            try:
                msg, _dt, _tim = agent.call_model(messages, None, timeout=req_timeout, max_attempts=req_attempts)
                return (msg.get("content") or "").strip() if isinstance(msg, dict) else ""
            finally:
                agent.MAX_OUTPUT = saved_out
        call_model_fn = _default_call

    llm_dossier = dossier
    if _env_on("FX_L1_SLIM_LLM_DOSSIER") and isinstance(dossier, list) and len(dossier) > 30:
        slim_cand = [
            it for it in dossier if isinstance(it, dict) and not (
                it.get("method") == "GET"
                and not ((rc := (it.get("contract") if isinstance(it.get("contract"), dict) else {})).get("query_params") or rc.get("body_params") or rc.get("path_params") or rc.get("has_file_input") or ((ep := (it.get("ep") if isinstance(it.get("ep"), dict) else {})).get("form_page")))
                and (
                    (st := it.get("status")) in (404, 410)
                    or (ep.get("catchall_non2xx") is True and isinstance(st, int) and not isinstance(st, bool) and st >= 400)
                    or (contracts.STATIC_EXT_RE.search(str(it.get("path") or "")) and "sensitive_ext" not in (it.get("tags") or ()))
                )
            )
        ]
        if slim_cand:
            llm_dossier = slim_cand

    eff_chunk_size = max(1, int(chunk_size if chunk_size is not None else L1_CHUNK_SIZE))
    clustered = _cluster_dossier_for_llm(llm_dossier)
    chunks = [clustered[i:i + eff_chunk_size] for i in range(0, len(clustered), eff_chunk_size)]
    meta_out["chunks_total"] = len(chunks)
    safe_cap = auth_cap if isinstance(auth_cap, dict) else {}
    auth_summary = f"认证模式={safe_cap.get('mode')}, 已验证身份={safe_cap.get('verified_identities') or []}, has_jwt={bool(safe_cap.get('has_jwt'))}, has_cookie={bool(safe_cap.get('has_cookie_session'))}"

    def _can_retry() -> bool:
        return deadline is None or (deadline - float(clk())) >= L1_RETRY_MIN_REMAINING_SEC

    def _mark_timed_out(items_iter) -> None:
        meta_out["soft_braked"] = True
        meta_out["timed_out_codes"].update(it["code"] for it in items_iter if isinstance(it, dict) and it.get("code"))

    def _plan_subchunk(sub_items):
        cards = "\n".join(_format_dossier_card(it) for it in sub_items)
        messages = [{"role": "system", "content": _L1_SYSTEM_PROMPT}, {"role": "user", "content": f"目标认证上下文：{auth_summary}\n\n端点档案（共 {len(sub_items)} 条）：\n{cards}"}]
        try:
            raw = call_model_fn(messages)
        except _L1SoftCapReached:
            return None, False, True
        except Exception as exc:                                  # noqa: BLE001
            hit_cap = bool(deadline is not None and (isinstance(exc, (socket.timeout, TimeoutError)) or float(clk()) >= deadline))
            if not hit_cap:
                print(f"  ⚠️ L1 模型规划分块失败（{type(exc).__name__}），保留已得结果并由 Harness 补底")
            return None, False, hit_cap
        parsed, was_truncated = _extract_json_array_with_meta(raw)
        return ([x for x in parsed if isinstance(x, dict)], was_truncated, False) if parsed else (None, False, False)

    all_items = []
    for chunk_idx, chunk in enumerate(chunks):
        pre_exceeded = deadline is not None and float(clk()) >= deadline
        got, was_truncated, hit_cap = (None, False, True) if pre_exceeded else _plan_subchunk(chunk)
        if hit_cap:
            rem_chunks = chunks[chunk_idx:]
            meta_out["timed_out_chunks"] = len(rem_chunks)
            _mark_timed_out(it for ch in rem_chunks for it in ch)
            print(f"  ⏱️ L1 模型规划达到耗时软上限（{float(clk()) - t_start:.1f}s / <={cap_val:.1f}s），已完成 {meta_out['chunks_completed']}/{len(chunks)} 个分片，剩余 {len(rem_chunks)} 个分片自动回退确定性 _floor_plan")
            break
        if got is not None:
            meta_out["chunks_completed"] += 1
            all_items.extend(got)
            if was_truncated:
                covered = {str(x.get("ep") or "").strip().upper() for x in got if isinstance(x, dict)}
                if len(uncovered := [it for it in chunk if it["code"] not in covered]) >= 2:
                    tail_got, _, tail_cap = _plan_subchunk(uncovered) if _can_retry() else (None, False, True)
                    if tail_got:
                        all_items.extend(tail_got)
                    elif tail_cap:
                        _mark_timed_out(uncovered)
        elif len(chunk) >= 4:
            if not _can_retry():
                _mark_timed_out(chunk)
                continue
            mid, any_half_ok = len(chunk) // 2, False
            for half in (chunk[:mid], chunk[mid:]):
                half_got, _, half_cap = _plan_subchunk(half) if _can_retry() else (None, False, True)
                if half_got:
                    all_items.extend(half_got)
                    any_half_ok = True
                elif half_cap:
                    _mark_timed_out(half)
            if any_half_ok:
                meta_out["chunks_completed"] += 1
    return _finish(all_items)

def _has_unprotected_cookie_session(auth_cap):
    cap = auth_cap if isinstance(auth_cap, dict) else {}
    if not cap.get("has_cookie_session"):
        return False
    if "unprotected_cookie_session" in cap:
        return bool(cap.get("unprotected_cookie_session"))
    attrs = cap.get("cookie_attrs")
    return any(str(c.get("samesite") or "").strip().lower() not in ("strict", "lax") for c in attrs if isinstance(c, dict)) if (isinstance(attrs, list) and attrs) else True

def _endpoint_csrf_applicable(item, auth_cap):
    if not _has_unprotected_cookie_session(auth_cap):
        return False
    cap = auth_cap if isinstance(auth_cap, dict) else {}
    if cap.get("has_jwt"):
        ep = item.get("ep") if isinstance(item.get("ep"), dict) else {}
        ct = str((item.get("contract") or {}).get("content_type") or ep.get("content_type") or "").lower()
        if (cap.get("bearer_only_identities") or ()) and "json" in ct and not ep.get("cookie_session"):
            return False
    return True

def _is_unsafe_l1_active_probe_url(method: str, url: str, *, attack: str | None = None) -> bool:
    """回滚受控：注销 URL（除显式 stale_session）与破坏性删除/重置链接默认禁止派生主动探针任务。"""
    if not auth.destructive_probe_guard_enabled() or not (u := str(url or "").strip()):
        return False
    atk = str(attack or "").strip().lower()
    if auth.is_logout_url(u):
        return atk != "stale_session"
    return os.environ.get("FX_L1_ALLOW_DESTRUCTIVE_GET", "0").strip() != "1" and atk != "state_change" and auth.is_destructive_action_url(u, method=str(method or "GET").strip().upper())

_FLOOR_PARAM_SUBSTR_RULES: tuple[tuple[str, int, tuple[str, ...], str], ...] = (
    ("ssrf", 1, _SSRF_PARAMS, "含 URL/回调特征"),
    ("cmdi", 1, _CMDI_PARAMS, "含主机/命令特征"),
    ("path_traversal", 2, _PATH_PARAMS, "含文件/路径特征"),
    ("ssti", 2, _SSTI_PARAMS, "含模板/邮件渲染特征"),
)
_FLOOR_SIMPLE_PATH_RULES: tuple[tuple[re.Pattern[str], str, int, str], ...] = (
    (_SENSITIVE_EXT_RE, "sensitive_file", 1, "路径带敏感/备份文件扩展名，检查是否存在未授权暴露"),
    (_EXPORT_PATH_RE, "unauth_access", 1, "导出/下载类接口优先验证未授权访问"),
    (_ADMIN_PATH_RE, "unauth_access", 1, "管理/内部路径验证未授权访问"),
    (_RESET_PATH_RE, "weak_reset_token", 2, "密码重置入口验证令牌强度与可预测性"),
    (_PREVIEW_PATH_RE, "ssti", 2, "渲染/预览入口检查服务端模板注入"),
    (_PREVIEW_PATH_RE, "xss", 2, "渲染/预览入口检查反射/DOM XSS"),
    (_IMPORT_XML_RE, "xxe", 2, "解析/导入入口检查 XXE"),
    (_FILE_READ_PATH_RE, "path_traversal", 2, "文件/下载/恢复路径检查路径穿越读取"),
)

def _index_rw_read_samples(dossier) -> tuple[dict[tuple[str, str], list], dict[tuple[str, str], list]]:
    """D10: 预索引同源 GET 读模型 JSON 键集合/样本，供同路径或同资源族写接口计算 rw_privilege_diff。"""
    by_path: dict[tuple[str, str], list] = {}
    by_fam: dict[tuple[str, str], list] = {}
    for rit in dossier:
        if not isinstance(rit, dict) or rit.get("method") not in ("GET", "VIEW") or not (rorig := str(rit.get("origin") or "")):
            continue
        rep, rpath = (rit.get("ep") if isinstance(rit.get("ep"), dict) else {}), str(rit.get("path") or "")
        samples = [sv for sk in ("l0_response_sample", "response_sample", "response_body") if isinstance(sv := rep.get(sk), (dict, str)) and sv]
        if rkeys := [str(k).strip() for k in (rep.get("l0_response_json_keys") or ()) if isinstance(k, str) and str(k).strip()]:
            synth = {
                rk: (
                    False if ((rkl := rk.lower()).startswith(("is_", "can_", "has_")) or rkl in ("admin", "verified", "staff", "superuser"))
                    else ("user" if ("role" in rkl or rkl in ("tier", "plan", "account_type", "user_type", "privilege")) else 1)
                )
                for rk in rkeys[:32]
            }
            samples.append(synth)
        if samples:
            by_path.setdefault((rorig, rpath), []).extend(samples[:2])
            if rfam := resource_graph._resource_family_from_path(rpath):
                by_fam.setdefault((rorig, rfam), []).extend(samples[:2])
    return by_path, by_fam

def _is_post_auth_business_form(item: dict, path: str) -> bool:
    if not _env_on("FX_L1_SUPPRESS_POST_AUTH_FORM_BYPASS"):
        return False
    obs_actor = _extract_observed_by(item.get("ep"))
    if not (isinstance(obs_actor, str) and obs_actor.strip() and obs_actor.strip().lower() != "anonymous"):
        return False
    actor_sts = ((item.get("feat") or {}).get("actor_statuses") or {}) if isinstance(item.get("feat"), dict) else {}
    anon_sts = actor_sts.get("anonymous") if isinstance(actor_sts, dict) and isinstance(actor_sts.get("anonymous"), (list, tuple, set)) else ()
    if any(isinstance(s, int) and not isinstance(s, bool) and 200 <= s < 300 for s in anon_sts):
        return False
    ep_url = str((item.get("ep") or {}).get("url") or path) if isinstance(item.get("ep"), dict) else str(path)
    path_and_q = ((sp.path or path) + (f"?{sp.query}" if sp.query else "")) if (sp := contracts._safe_urlsplit(ep_url)) is not None else str(path)
    return not _AUTH_PATH_RE.search(path) and not _LOGIN_ENDPOINT_HINT_RE.search(path_and_q)

def _apply_blackboard_and_d0_floor(
    item: dict, bb_cur: dict, *, add_fn, stateless_anon: bool, id_pos, json_like: bool,
    file_fields_low: set[str], non_sess_cks, origins_with_auth_deny: set[str],
    origin_public_nonhome_count: dict[str, int], ab_home_seen: set[str], ab_nonhome_seen: set[str],
) -> None:
    """同源黑板与 D0 画像驱动的确定性保底（状态 Cookie / 门控页 auth_bypass、D0 反射/二元簇、XML 骨架 xxe）。"""
    path, method, status = item["path"], item["method"], item["status"]
    item_orig = str(item.get("origin") or contracts.url_origin(str(item.get("url") or "")) or "")
    norm_p = path.rstrip("/") or "/"
    is_home_p = norm_p.lower() in _DEFAULT_HOME_PATHS
    p_ctx = item.get("page_ctx") if isinstance(item.get("page_ctx"), dict) else {}
    ctx_cookies = [
        s for cn in (p_ctx.get("cookie_names") or ())
        if isinstance(cn, str) and (s := cn.strip()) and s.lower() not in state._OPAQUE_FRAMEWORK_COOKIE_NAMES
        and s.lower() not in non_sess_cks and not state._SESSION_LIKE_COOKIE_RE.search(s)
    ]
    bb_state_cks = [c for c in (bb_cur.get("state_cookies") or ()) if isinstance(c, dict) and c.get("name") and str(c["name"]).strip().lower() not in non_sess_cks]
    has_state_ck = bool((ctx_cookies and not item["ep"].get("form_page")) or (bb_state_cks and is_home_p))
    ptext_s = str(p_ctx.get("page_text") or "").strip()
    gate_txt = ptext_s or (str(p_ctx.get("norm_body_sig") or item["ep"].get("page_text") or item["ep"].get("body_head") or "").strip() if (is_home_p and json_like) else "")
    is_role_gate = bool(
        method == "GET" and stateless_anon and not item["ep"].get("form_page") and (
            (not json_like and ptext_s and ((status in (200, None) and _GENERIC_AUTH_GATE_TEXT_RE.search(ptext_s)) or (is_home_p and status in (401, 403) and (_GENERIC_AUTH_GATE_TEXT_RE.search(ptext_s) or _GENERIC_AUTH_DENY_LOGIN_RE.search(ptext_s)))))
            or (is_home_p and json_like and gate_txt and (_GENERIC_AUTH_GATE_TEXT_RE.search(gate_txt) or _GENERIC_AUTH_DENY_LOGIN_RE.search(gate_txt)))
        )
    )
    has_home_auth = bool(
        is_home_p and method == "GET" and stateless_anon and not id_pos and not item["ep"].get("form_page")
        and (status in (200, 401, 403) or item["feat"].get("media") in ("html", "json"))
        and (bool(bb_cur.get("auth_headers")) or (status == 200 and item_orig in origins_with_auth_deny and origin_public_nonhome_count.get(item_orig, 0) == 0))
    )
    if method == "GET" and stateless_anon and not id_pos:
        if is_home_p and (has_state_ck or is_role_gate or has_home_auth) and (not item_orig or item_orig not in ab_home_seen):
            if item_orig:
                ab_home_seen.add(item_orig)
            add_fn(item, "auth_bypass", 1, "首页下发非会话状态 Cookie、同源检出鉴权头线索或呈现门控语义，保底核验认证与客户端状态绕过")
        elif not is_home_p and (has_state_ck or is_role_gate) and (not item_orig or item_orig not in ab_nonhome_seen):
            if item_orig:
                ab_nonhome_seen.add(item_orig)
            add_fn(item, "auth_bypass", 1, "端点下发非会话状态 Cookie 或页面呈现角色/未授权门控语义，保底核验认证与客户端状态绕过")

    cf_map = bb_cur.get("carrier_fingerprints") if isinstance(bb_cur.get("carrier_fingerprints"), dict) else {}
    if isinstance(cf := cf_map.get(f"{method}|{norm_p}"), dict):
        refl_p = [str(x) for x in (cf.get("reflects") or ()) if isinstance(x, str) and x]
        arith_p = [str(x) for x in (cf.get("arithmetic_eval_params") or ()) if isinstance(x, str) and x]
        bimod_p = [str(x) for x in (cf.get("bimodal_params") or ()) if isinstance(x, str) and x]
        err_k = [str(x) for x in (cf.get("error_kinds") or ()) if isinstance(x, str) and x]
        if (refl_p or arith_p) and method != "DELETE":
            add_fn(item, "xss", 1, "D0 测绘确认参数存在页面文本反射，保底核验反射型 XSS", focus_params=refl_p or arith_p, tier=1)
            add_fn(item, "ssti", 1, "D0 测绘确认参数存在页面文本反射/求值，联动保底核验服务端模板注入", focus_params=arith_p or refl_p, tier=1)
        if bimod_p or ("sql_error" in err_k):
            tested_p = [str(x) for x in (cf.get("tested_params") or ()) if isinstance(x, str) and x]
            add_fn(item, "sqli", 1, "D0 测绘检出稳定二元响应簇或 SQL 语法报错特征，保底核验 SQL 注入", focus_params=bimod_p or tested_p)

    if method == "POST" and bb_cur.get("xml_skeletons") and not (item["ep"].get("has_file_input") or item["contract"].get("has_file_input") or file_fields_low):
        add_fn(item, "xxe", 1, "同源黑板已观测到合法业务 XML 骨架，保底核验 POST 接口 XML 实体解析", tier=1)

def _structural_floor(dossier, auth_cap, *, has_cred=False, rundir=None):
    """表驱动结构信号保底规则，兜底模型漏测或离线模式。"""
    plans, by_ep_atk, planned_codes = [], {}, set()
    has_cors_plan = False
    cap = auth_cap if isinstance(auth_cap, dict) else {}
    multi_actor, stateless_anon = (cap.get("mode") == "verified_multi_actor"), (cap.get("mode") == "stateless_or_none")
    modern_on, bb_floor_on = _env_on("FX_MODERN_WEB_PRIMITIVES"), _env_on("FX_L1_BLACKBOARD_FLOOR")
    bb_by_origin: dict[str, dict] = {}
    non_sess_cks = auth._non_session_cookie_names()
    ab_home_seen, ab_nonhome_seen, origins_with_auth_deny = set(), set(), set()
    origin_public_nonhome_count: dict[str, int] = {}

    for d_it in dossier:
        if not isinstance(d_it, dict) or not (d_orig := str(d_it.get("origin") or contracts.url_origin(str(d_it.get("url") or "")) or "")):
            continue
        d_path, d_st = str(d_it.get("path") or "/"), d_it.get("status")
        if contracts.STATIC_EXT_RE.search(d_path) or os.path.basename(d_path.rstrip("/")).startswith("."):
            continue
        d_frefs = ((d_it.get("feat") or {}).get("feature_refs") or ()) if isinstance(d_it.get("feat"), dict) else ()
        if d_st in (401, 403) or "actor_boundary:auth_gated" in d_frefs or "actor_boundary:200_vs_deny" in d_frefs:
            origins_with_auth_deny.add(d_orig)
        if (d_path.rstrip("/") or "/").lower() not in _DEFAULT_HOME_PATHS and d_st == 200:
            origin_public_nonhome_count[d_orig] = origin_public_nonhome_count.get(d_orig, 0) + 1

    def _origin_bb(orig: str) -> dict:
        if not bb_floor_on or not orig or not rundir or not state.site_blackboard_enabled():
            return {}
        if orig not in bb_by_origin:
            try:
                bb_by_origin[orig] = state.get_origin_blackboard(rundir, orig)
            except Exception:                                     # noqa: BLE001
                bb_by_origin[orig] = {}
        return bb_by_origin[orig]

    def add(item, attack, priority, reason, *, focus_params=None, readback_code=None, invariant_spec=None, requires_auth=None, tier=None, rw_privilege_diff=None):
        nonlocal has_cors_plan
        if isinstance(item.get("ep"), dict) and item["ep"].get("catchall_non2xx") is True and priority < 3:
            priority, tier = 3, (2 if (tier is not None and tier < 2) else tier)
        has_cors_plan = has_cors_plan or (attack == "cors")
        planned_codes.add(item["code"])
        if (prev := by_ep_atk.get(key := (item["code"], attack))) is not None:
            if priority < prev["priority"]:
                prev["priority"], prev["reason"] = priority, reason
            if requires_auth is True:
                prev["requires_auth"] = True
            if tier is not None and (prev.get("tier") is None or tier < prev["tier"]):
                prev["tier"] = tier
            if focus_params:
                prev["focus_params"] = list(dict.fromkeys(prev["focus_params"] + list(focus_params)))
            if readback_code and not prev.get("readback_code"):
                prev["readback_code"] = readback_code
            if rw_privilege_diff and not prev.get("rw_privilege_diff"):
                prev["rw_privilege_diff"] = list(rw_privilege_diff)
            return
        entry = {
            "ep_code": item["code"], "attack": attack, "priority": priority, "reason": reason, "source": "floor",
            "focus_params": list(focus_params or ()), "readback_code": readback_code, "invariant_spec": invariant_spec,
            "requires_auth": requires_auth, **({"tier": tier} if tier is not None else {}),
            **({"rw_privilege_diff": list(rw_privilege_diff)} if rw_privilege_diff else {}),
        }
        by_ep_atk[key] = entry
        plans.append(entry)

    read_samples_by_path, read_samples_by_fam = _index_rw_read_samples(dossier)
    cors_api_seeded, deser_seeded_by_origin = 0, {}

    for item in dossier:
        path, method, status, rc, ep = item["path"], item["method"], item["status"], item["contract"], item["ep"]
        if _is_unsafe_l1_active_probe_url(method, item.get("url") or ""):
            continue
        q_params, b_params = rc["query_params"], rc["body_params"]
        if ep.get("associated_idp_origin"):
            if _env_on("FX_OIDC_ASSOCIATED_IDP") and modern_on and method == "GET" and (_ASSOC_IDP_AUTHZ_PATH_RE.search(path) or bool(ep.get("oidc_code_challenge_methods")) or any(k.lower() in ("redirect_uri", "redirect_url") for k in (q_params or ()))):
                add(item, "oauth_redirect", 2, "授权关联 IdP 端点核验 redirect_uri / state / PKCE 状态机", tier=2)
            continue

        file_fields_low = {str(ff).strip().lower() for ff in (list(rc.get("file_fields") or ()) + list(ep.get("file_fields") or ())) if isinstance(ff, str) and str(ff).strip()}
        leaf_b = [p for p in contracts.body_leaf_param_names(rc.get("body_leaf_pointers") or ((rc.get("graphql_op") or {}).get("leaf_pointers") or ())) if p.lower() not in file_fields_low]
        scalar_b_params = list(dict.fromkeys([p for p in b_params if p.lower() not in file_fields_low] + leaf_b))
        all_params = list(dict.fromkeys(q_params + scalar_b_params + rc["path_params"]))
        q_low, all_low = {p.lower(): p for p in q_params}, {p.lower(): p for p in all_params}
        auth_form_hits = [orig for low, orig in all_low.items() if low in _FORM_AUTH_PARAMS]
        id_pos = contracts.id_positions(path) or ([idx for idx, s in enumerate([x for x in path.split("/") if x]) if contracts.has_placeholders(s)] if contracts.has_placeholders(path) else [])
        after_id = contracts.segment_after_id(path)
        json_like = item["feat"]["media"] == "json" or bool(ep.get("_rg_needs_binding") or ep.get("_rg_bound"))
        is_static, is_hidden_dotfile = bool(contracts.STATIC_EXT_RE.search(path)), os.path.basename(path.rstrip("/")).startswith(".")
        rb_code = item.get("display_get_code") or item.get("parent_get_code")

        for rx, atk, prio, desc in _FLOOR_SIMPLE_PATH_RULES:
            if rx.search(path):
                add(item, atk, prio, desc)
        if method == "GET" and (path.endswith("/") or ep.get("is_autoindex")):
            add(item, "dir_listing", 2, "路径呈目录特征，检查是否开启目录列表")
        js_sig = ep.get("js_signals") if isinstance(ep.get("js_signals"), dict) else {}
        if method == "GET" and not bool(_jsa is not None and _jsa.is_vendor_js_asset(path)):
            if path.lower().endswith((".js", ".mjs", ".map")):
                if js_sig.get("has_credentials"):
                    add(item, "credential_in_asset", 1, f"L0 静态 JS 分析检出硬编码凭据信号（{'/'.join(js_sig.get('credential_kinds') or ('credential',))[:60]}），优先核验凭据有效性")
                else:
                    add(item, "credential_in_asset", 2, "静态脚本资源可能包含硬编码凭据")
            if js_sig.get("storage_keys"):
                add(item, "token_storage", 1, f"L0 静态 JS 分析检出前端本地存储敏感键（{'/'.join(js_sig.get('storage_keys') or ())[:60]}），核验前端会话令牌存储风险")
        if method in ("GET", "VIEW") and urllib.parse.urlsplit(str(item.get("url") or "")).fragment and not is_static:
            add(item, "xss", 1, "URL 含客户端 #fragment 哈希路由/参数，优先检查 DOM XSS")

        for atk, prio, kw_tup, desc in _FLOOR_PARAM_SUBSTR_RULES:
            if hits := [p for p in all_params if any(k in p.lower() for k in kw_tup)]:
                add(item, atk, prio, f"参数 {'/'.join(hits)} {desc}", focus_params=hits)
        id_q_hits = [orig for low, orig in q_low.items() if low in _ID_QUERY_KEYS or low.endswith("_id")]
        tenant_q_hits = [orig for low, orig in q_low.items() if low in evidence_assert._TENANT_KEYS]
        search_hits = [orig for low, orig in all_low.items() if low in _SEARCH_QUERY_KEYS]
        if id_q_hits:
            add(item, "idor", 1, f"查询参数 {'/'.join(id_q_hits)} 指向对象标识，优先验证跨用户/匿名越权", focus_params=id_q_hits)
        if method == "GET" and tenant_q_hits and (multi_actor or has_cred) and not is_static:
            add(item, "idor", 1, f"只读查询参数 {'/'.join(tenant_q_hits)} 含租户/组织选择器，验证跨租户访问控制", focus_params=tenant_q_hits, requires_auth=True)
        if search_hits:
            add(item, "sqli", 1, f"查询参数 {'/'.join(search_hits)} 含检索/过滤语义", focus_params=search_hits)
            if method != "DELETE":
                add(item, "xss", 2, f"查询参数 {'/'.join(search_hits)} 可能在响应中被反射回显", focus_params=search_hits)

        if _EXPORT_PATH_RE.search(path) and (multi_actor or id_pos or id_q_hits or (not stateless_anon and q_params)):
            add(item, "idor", 2, "导出/下载类接口验证跨对象/跨租户范围隔离")
        if _ADMIN_PATH_RE.search(path) and not stateless_anon and (not _env_on("FX_L1_SUPPRESS_SINGLE_ADMIN_FUNC_AUTHZ") or multi_actor or cap.get("has_non_admin_actor", True)):
            add(item, "func_authz", 1, "管理/内部路径验证普通登录角色垂直越权")
        if _AUTH_PATH_RE.search(path) and not _NON_BYPASS_AUTH_LEAF_RE.search(path) and (method in _WRITE_METHODS or status in (401, 403) or bool(auth_form_hits)):
            add(item, "auth_bypass", 1, "认证入口验证弱凭据/默认口令/认证绕过")
        if _CONFIG_PATH_RE.search(path):
            cfg_p1 = bool(_RUNTIME_SECRET_CONFIG_PATH_RE.search(path) and method == "GET" and status in (None, 200))
            add(item, "config_disclosure", (1 if cfg_p1 else 2), "运行时配置/环境变量接口优先核验敏感凭据与连接串暴露" if cfg_p1 else "配置/健康检查/元数据路径检查敏感信息泄露")
        if "xml" in str(rc.get("content_type") or "").lower() or ep.get("accepts_xml") is True or rc.get("accepts_xml") is True:
            add(item, "xxe", 1, "端点协议或 HTML accept 属性声明接受 XML 输入，优先检查 XXE")
        if _FILE_READ_PATH_RE.search(path) and id_pos and (multi_actor or has_cred):
            add(item, "idor", 1, "带对象 ID 的文件/附件读取路径并列验证跨主体/跨租户访问控制", requires_auth=True)
        if method != "DELETE" and _STORAGE_HINT_RE.search(path) and not is_hidden_dotfile and not (method == "GET" and status == 403 and not all_params):
            add(item, "xss", 2, "存储内容交互入口检查存储型 XSS", readback_code=rb_code)
        if id_pos and not is_static and (json_like or status in (200, 401, 403)):
            add(item, "idor", 1, "路径含对象 ID 段，验证跨用户/跨租户/匿名访问控制")

        if method in _WRITE_METHODS:
            if ep.get("has_file_input") or rc.get("has_file_input"):
                add(item, "upload", 1, "文件上传表单检查受控文本样本上传与同源回读")
            if scalar_b_params:
                add(item, "sqli", 1, "写请求表单/请求体参数可能进入数据库查询，优先检查 SQL 注入", focus_params=scalar_b_params)
                if auth_form_hits and not _is_post_auth_business_form(item, path):
                    add(item, "auth_bypass", 1, f"写表单含认证/校验语义字段 {'/'.join(auth_form_hits[:4])}，并列验证认证绕过", focus_params=auth_form_hits)
                if method != "DELETE":
                    add(item, "xss", 3, "写请求参数可能被持久化并回显", focus_params=scalar_b_params, readback_code=rb_code)
            if _endpoint_csrf_applicable(item, auth_cap) and not any(k.lower() in _CSRF_TOKEN_PARAMS for k in all_params):
                add(item, "csrf", 2, "Cookie 会话写接口未观测到 CSRF 防护参数")
            orig_rw, fam_rw = str(item.get("origin") or ""), resource_graph._resource_family_from_path(path)
            rw_samples = list(read_samples_by_path.get((orig_rw, path), ())) or (list(read_samples_by_fam.get((orig_rw, fam_rw), ())) if fam_rw else [])
            rw_diffs = contracts.compute_read_write_privilege_diff(rw_samples, rc) if rw_samples else []
            if _PROFILE_PATH_RE.search(path) or rw_diffs:
                add(item, "mass_assignment", (1 if rw_diffs else 2), "读写 Schema 差分检出未声明特权字段批量赋值风险" if rw_diffs else "资料/账号写接口检查特权字段批量赋值（如 role/is_admin）", readback_code=item.get("parent_get_code"), rw_privilege_diff=(rw_diffs[:6] if rw_diffs else None))
            if after_id and not contracts.ID_SEG_RE.match(after_id):
                add(item, "state_change", 2, f"对象动作段 {after_id} 检查状态机流转或幂等不变量", readback_code=item.get("parent_get_code"), invariant_spec={"kind": "status_transition_or_repeat", "action": after_id}, requires_auth=True)
            elif method in ("PUT", "PATCH", "DELETE") and id_pos and not is_static:
                add(item, "state_change", 2, f"REST 对象变更接口（{method} 含对象 ID 段）核验跨主体修改/删除访问控制", readback_code=item.get("parent_get_code"), invariant_spec={"kind": "status_transition_or_repeat", "action": method.lower()}, requires_auth=True)
            if item["code"] not in planned_codes:
                add(item, "sqli", 3, "写接口尚未观测到请求体字段，保底探查输入处理与注入点")
        elif method in ("GET", "HEAD", "OPTIONS") and _PROFILE_PATH_RE.search(path):
            add(item, "cors", 2, "账号资料只读接口检查 CORS 策略")
        elif modern_on and method in ("GET", "HEAD", "OPTIONS") and json_like and path.lower().startswith("/api/") and cors_api_seeded < 1 and not has_cors_plan:
            add(item, "cors", 3, "同源代表性 JSON API 只读接口检查凭据反射 CORS 策略", tier=2)
            cors_api_seeded += 1

        if modern_on:
            if _GRAPHQL_PATH_RE.search(path) or rc.get("graphql_op"):
                add(item, "graphql", 2, "GraphQL 端点核验未授权 Schema 内省与批量查询配置")
            if method == "GET" and (_OAUTH_AUTHZ_PATH_RE.search(path) or bool(ep.get("oidc_code_challenge_methods")) or any(k.lower() in ("redirect_uri", "redirect_url") for k in all_params)):
                add(item, "oauth_redirect", 2, "授权跳转端点核验 redirect_uri 外部域名白名单校验")
            if method in ("POST", "PUT") and ("json" in str(rc.get("content_type") or "").lower() or json_like):
                skel = rc.get("body_skeleton")
                has_gql_vars = (isinstance(skel, dict) and isinstance(skel.get("variables"), dict) and bool(skel["variables"])) or any(isinstance(g, dict) and isinstance((g.get("body_skeleton") or {}).get("variables"), dict) and bool(g["body_skeleton"]["variables"]) for g in (rc.get("graphql_ops") or ()))
                if (scalar_b_params and (auth_form_hits or _NOSQL_POST_PATH_RE.search(path))) or has_gql_vars:
                    add(item, "type_confusion", (1 if has_gql_vars else 2), "JSON 认证/查询接口核验非字符串类型混淆与 NoSQL 运算符注入", focus_params=(scalar_b_params[:4] or None))
                if not _PROFILE_PATH_RE.search(path) and (scalar_b_params or json_like):
                    add(item, "proto_pollution", 3, "JSON 对象合并接口无害核验原型属性继承隔离")
            if method == "GET" and q_params and not is_static and (json_like or _NOSQL_GET_PATH_RE.search(path)) and sum(1 for p in plans if p.get("attack") == "type_confusion" and p.get("method") == "GET") < 4:
                add(item, "type_confusion", 2, "GET 查询参数核验 NoSQL 下标运算符注入（如 field[$ne]）", focus_params=q_params[:3])
            ct_base = str(rc.get("content_type") or ep.get("content_type") or "").split(";", 1)[0].strip().lower()
            deser_hits = [orig for low, orig in all_low.items() if low in _SERIALIZED_PARAM_NAMES]
            if (method in _WRITE_METHODS or bool(q_params)) and not is_static and (ct_base in _SERIALIZED_CONTENT_TYPES or bool(deser_hits)):
                orig_k = str(item.get("origin") or contracts.url_origin(str(item.get("url") or "")) or "_default")
                if deser_seeded_by_origin.get(orig_k, 0) < 2 and (item["code"], "deserialization") not in by_ep_atk:
                    add(item, "deserialization", 2, "序列化媒体类型或载荷参数特征核验反序列化输入暴露面", focus_params=(deser_hits or None))
                    deser_seeded_by_origin[orig_k] = deser_seeded_by_origin.get(orig_k, 0) + 1

        if method == "GET" and not id_pos and json_like and path != "/":
            if (status in (401, 403) or "actor_boundary:200_vs_deny" in item["feat"]["feature_refs"] or _SENSITIVE_COLLECTION_RE.search(path)) and (item["code"], "unauth_access") not in by_ep_atk:
                add(item, "unauth_access", 2, "受保护或敏感集合 JSON 接口验证未授权读取敏感数据")
            if status in (401, 403) and (multi_actor or has_cred):
                add(item, "idor", 3, "受认证保护端点验证低权限会话越权读取")
        if status in (401, 403) and item["code"] not in planned_codes:
            add(item, "unauth_access", 3, "拒绝响应确认访问控制边界与绕过可能")
            if multi_actor:
                add(item, "idor", 3, "需用低权限会话对照验证对象隔离")
        if bb_floor_on and not is_static and not is_hidden_dotfile:
            _apply_blackboard_and_d0_floor(
                item, _origin_bb(str(item.get("origin") or contracts.url_origin(str(item.get("url") or "")) or "")),
                add_fn=add, stateless_anon=stateless_anon, id_pos=id_pos, json_like=json_like, file_fields_low=file_fields_low,
                non_sess_cks=non_sess_cks, origins_with_auth_deny=origins_with_auth_deny,
                origin_public_nonhome_count=origin_public_nonhome_count, ab_home_seen=ab_home_seen, ab_nonhome_seen=ab_nonhome_seen,
            )
    return plans

_floor_plan = _structural_floor

def _tasks_from_headers(rundir, endpoints):
    hdr = _read_json_file(os.path.join(rundir, "l0_headers.json"))
    if not isinstance(hdr, dict):
        return []
    base = str(hdr.get("base") or "") or (str(endpoints[0].get("url") or "").split("/api")[0] if endpoints else "")
    if not base:
        return []
    root_url, tasks = base.rstrip("/") + "/", []
    if hdr.get("missing_or_weak"):
        tasks.append(_mk_raw_task("GET", root_url, "missing_headers", 2, "L0 响应头审计发现缺失/弱配置：%s" % "、".join(hdr["missing_or_weak"][:6]), "headers", primitive="passive_http_audit"))
    if hdr.get("set_cookie_pointers") or hdr.get("weak_cookies") or hdr.get("set_cookies"):
        weak = [str(n) for p in (hdr.get("set_cookie_pointers") or ()) if isinstance(p, dict) for n in (p.get("cookie_names") or ()) if n]
        if not weak:
            weak = hdr.get("weak_cookies") or [c.get("name") for c in (hdr.get("set_cookies") or ()) if isinstance(c, dict) and c.get("name")]
        weak = list(dict.fromkeys(str(x) for x in weak if x))
        tasks.append(_mk_raw_task("GET", root_url, "cookie_flags", 2, "L0 检测到 Set-Cookie 安全属性待核验：%s" % ("、".join(weak[:4]) if weak else "原始签发记录"), "headers", primitive="passive_http_audit"))
    return tasks

def _tasks_from_discovered(rundir, top_n):
    return [
        _mk_raw_task("GET", url, "sensitive_file" if _SENSITIVE_EXT_RE.search(contracts.url_path(url)) else "unauth_access", 1, "L2 在上级目录发现的新子路径", "discovered")
        for url in (state.read(rundir, "l2_discovered") or [])[:top_n]
    ]

def _endpoint_template_cap_key(task: dict) -> tuple | None:
    if not isinstance(task, dict) or task.get("source") in ("headers", "site_passive") or not (raw_url := str(task.get("endpoint") or "").strip()):
        return None
    if (sp := contracts._safe_urlsplit(raw_url)) is None:
        return None
    raw_path = sp.path or "/"
    segs, id_pos = [s for s in raw_path.split("/") if s], set(contracts.id_positions(raw_path))
    if not segs or not id_pos:
        return None
    norm_segs = [("{id}" if idx in id_pos else s.lower()) for idx, s in enumerate(segs)]
    q_keys = tuple(sorted({k.lower() for k, _ in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if k}))
    return (contracts.url_origin(raw_url) or "", "/" + "/".join(norm_segs), q_keys, str(task.get("method") or "GET").upper(), str(task.get("attack") or "").strip().lower())

def _jwt_route_family_key(path: str) -> str:
    segs = [s.strip().lower() for s in str(path or "").split("?", 1)[0].split("#", 1)[0].split("/") if s.strip()]
    if not segs:
        return "/"
    kept, biz_count = [], 0
    for seg in segs:
        if (not kept and seg == "api") or ((not kept or kept == ["api"]) and _API_VER_SEG_RE.match(seg)):
            kept.append(seg)
            continue
        if contracts.looks_like_object_id(seg) or contracts.has_placeholders(seg):
            if biz_count == 0:
                kept.append("{id}")
            break
        kept.append(seg)
        biz_count += 1
        if biz_count >= 2:
            break
    return "/".join(kept) or "/"

def _jwt_alg_none_family_key(url: str) -> tuple[str, str]:
    return (contracts.url_origin(url) or "", _jwt_route_family_key(contracts.url_path(url)))

def _site_passive_tasks(rundir, endpoints, dossier, auth_cap, headers_data, *, target_origin=None):
    """纯 Harness 确定性站点级被动与认证生命周期任务发射器。"""
    tasks = list(_tasks_from_headers(rundir, endpoints))
    cap = auth_cap if isinstance(auth_cap, dict) else {}
    want_origin = contracts.url_origin(target_origin) if target_origin else None

    site_has_jwt = bool(cap.get("has_jwt")) or any(
        bool(re.search(r"(?:^|/)(?:\.well-known/(?:jwks\.json|openid-configuration|oauth-authorization-server)|jwks\.json)(?:\Z)", d["path"], re.I))
        or "oidc_discovery" in (d.get("ep", {}).get("dynamic_sources") or ())
        for d in dossier if not want_origin or d["origin"] == want_origin
    )
    if site_has_jwt:
        def _jwt_eligible(d, *, fallback=False):
            if (want_origin and d["origin"] != want_origin) or contracts.STATIC_EXT_RE.search(d["path"]) or contracts.has_placeholders(d["url"]):
                return False
            return (d["method"] == "GET" and bool(_ADMIN_PATH_RE.search(d["path"]))) if fallback else (d["status"] in (401, 403) and (d["method"] in ("GET", "HEAD") or (d["method"] == "POST" and bool(contracts.JWT_POST_VERIFY_PATH_RE.search(d["path"])))))

        alg_pool = [d for d in dossier if _jwt_eligible(d)] or [d for d in dossier if _jwt_eligible(d, fallback=True)]
        best_by_fam: dict[tuple[str, str], tuple[tuple, dict]] = {}
        for d in alg_pool:
            fam_key = _jwt_alg_none_family_key(d["url"])
            actor_sts = d["feat"].get("actor_statuses")
            has_403_gate = d["status"] == 403 or (isinstance(actor_sts, dict) and any(isinstance(sts, (list, tuple, set, frozenset)) and 403 in sts for act, sts in actor_sts.items() if act not in ("anonymous", "unknown")))
            rank = (0 if has_403_gate else 1, 0 if d["feat"].get("media") != "html" else 1, 0 if (contracts.id_positions(d["path"]) or d["contract"]["query_params"]) else 1, 0 if d["method"] == "GET" else 1)
            if fam_key not in best_by_fam or rank < best_by_fam[fam_key][0]:
                best_by_fam[fam_key] = (rank, d)
        for rep_rank, rep in sorted(best_by_fam.values(), key=lambda x: x[0])[:MAX_ALG_NONE_SITE_TASKS]:
            tasks.append(_mk_raw_task(
                rep["method"], rep["url"], "jwt_alg_none", 1,
                "站点使用 Bearer JWT 认证，按路由族验证受保护端点是否接受 alg:none 无签名令牌", "site_passive",
                primitive="multi_actor_replay", obs_score=float(rep["feat"].get("score") or 0.0), _alg_rank=rep_rank, request_contract=dict(rep["contract"]),
            ))

    if cap.get("mode") != "stateless_or_none" and (revoke_ep := next((d for d in dossier if _REVOKE_PATH_RE.search(d["path"]) and d["method"] in _HTTP_METHODS), None)) is not None:
        tasks.append(_mk_raw_task(
            revoke_ep["method"], revoke_ep["url"], "stale_session", 2,
            "站点存在会话注销/撤销入口，需固定令牌验证撤销后旧会话是否失效", "site_passive",
            primitive="multi_actor_replay", requires_auth=True, pin_session=True, request_contract=dict(revoke_ep["contract"]),
        ))

    max_ve = _env_int("FX_MAX_VERBOSE_ERROR_TASKS", 4, lo=1)
    err_candidates, seen_err_mu = [], set()

    def _push_err_ep(d_item):
        if d_item is None or len(err_candidates) >= max_ve or (want_origin and d_item["origin"] != want_origin):
            return
        if not (contracts.STATIC_EXT_RE.search(d_item["path"]) or contracts.has_placeholders(d_item["url"]) or _is_unsafe_l1_active_probe_url(d_item["method"], d_item["url"], attack="verbose_error")):
            if (mu := (d_item["method"], d_item["url"])) not in seen_err_mu:
                seen_err_mu.add(mu)
                err_candidates.append(d_item)

    _push_err_ep(next((d for d in dossier if d["feat"]["has_5xx"]), None))
    seen_id_fams: set[str] = set()
    for d in sorted((d for d in dossier if d["method"] == "GET" and contracts.id_positions(d["path"]) and not contracts.STATIC_EXT_RE.search(d["path"]) and not contracts.has_placeholders(d["url"])), key=lambda x: (0 if x["status"] == 200 else 1, x["path"])):
        if len(seen_id_fams) >= 2 or len(err_candidates) >= max_ve:
            break
        if (fam := _jwt_route_family_key(d["path"])) not in seen_id_fams:
            seen_id_fams.add(fam)
            _push_err_ep(d)
    if len(err_candidates) < max_ve:
        _push_err_ep(next((d for d in dossier if d["contract"]["query_params"] or d["contract"]["body_params"]), None))

    for err_ep in err_candidates:
        tasks.append(_mk_raw_task(
            err_ep["method"], err_ep["url"], "verbose_error", 3,
            "使用畸形参数或路径段类型不匹配输入探查端点是否泄露内部堆栈/SQL/配置错误细节", "site_passive",
            primitive="param_differential", request_contract=dict(err_ep["contract"]),
        ))
    return tasks

def _assign_task_ranking_fields(task, *, ep=None, l0_obs=None):
    attack, source = str(task.get("attack") or ""), str(task.get("source") or "")
    spec = ATTACK_SPECS.get(attack, {})
    if task.get("obs_score") is None:
        task["obs_score"] = float(extract_observation_features(dict(ep, method=task.get("method")), l0_obs=l0_obs).get("score") or 0.0) if ep is not None else 0.0
    if task.get("order_phase") is None:
        task["order_phase"] = int(spec.get("order_phase", 2))
    if task.get("tier") is None:
        ep_js = ep.get("js_signals") if isinstance(ep, dict) and isinstance(ep.get("js_signals"), dict) else {}
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        if (attack == "credential_in_asset" and (ep_js.get("has_credentials") or ep_js.get("storage_keys"))) or (attack == "token_storage" and ep_js.get("storage_keys")):
            task["tier"], task["order_phase"] = 1, 1
        elif attack == "config_disclosure" and _RUNTIME_SECRET_CONFIG_PATH_RE.search(contracts.url_path(str(task.get("endpoint") or ""))) and int(task.get("priority") or 2) == 1:
            task["tier"], task["order_phase"] = 1, 1
        elif attack == "xxe" and (
            (isinstance(ep, dict) and ep.get("accepts_xml") is True) or "xml" in str(rc.get("content_type") or "").lower() or rc.get("accepts_xml") is True
            or (source == "llm_plan" and str(task.get("method") or "").upper() in _WRITE_METHODS and ((isinstance(ep, dict) and ep.get("has_file_input") is True) or rc.get("has_file_input") is True))
        ):
            task["tier"], task["order_phase"] = 1, 2
        else:
            task["tier"] = int(spec.get("tier", 1 if source in ("llm_plan", "discovered", "site_passive") else 2))
    if not task.get("primitive") and spec.get("primitive"):
        task["primitive"] = spec["primitive"]
    return task

def _query_dedup_key(url, *, attack=None):
    s = str(url or "").strip()
    if (sp := contracts._safe_urlsplit(s)) is None:
        return (s, ())
    base = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    if not sp.query:
        return (base, ())
    keep_tenant_val = str(attack or "").strip().lower() == "idor"
    pairs = [
        (k, v.strip().lower()) if (keep_tenant_val and k.lower() in _TENANT_DEDUP_QUERY_KEYS)
        else ((k.lower(), v.strip()) if l0_recon.is_route_dispatch_query_pair(k, v) else (k, ""))
        for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
    ]
    return (base, tuple(sorted(pairs)))

def _build_task_from_plan(rundir, item, plan_entry, by_code, *, l0_index, auth_tenants, auth_data, l0_obs):
    attack = str(plan_entry.get("attack") or "").strip().lower()
    if attack not in ATTACK_SPECS:
        return None
    spec, url, method = ATTACK_SPECS[attack], item["url"], item["method"]
    if _is_unsafe_l1_active_probe_url(method, url, attack=attack) or (attack == "dir_listing" and method != "GET"):
        return None
    if attack == "jwt_alg_none" and (
        (method not in ("GET", "HEAD") and not (method == "POST" and contracts.JWT_POST_VERIFY_PATH_RE.search(item["path"])))
        or contracts.STATIC_EXT_RE.search(item["path"]) or contracts.has_placeholders(url)
    ):
        return None
    if attack == "xxe" and method in ("GET", "HEAD", "OPTIONS"):
        rc_ep = item.get("contract") if isinstance(item.get("contract"), dict) else {}
        if not (rc_ep.get("query_params") or rc_ep.get("body_params") or rc_ep.get("has_file_input") or item["ep"].get("has_file_input")):
            return None

    try:
        pr = max(1, min(5, int(plan_entry.get("priority") or 2)))
    except (TypeError, ValueError):
        pr = 2
    primitive = str(plan_entry.get("primitive") or spec["primitive"])
    if primitive not in ("multi_actor_replay", "state_snapshot_diff", "param_differential", "passive_http_audit") or (attack == "csrf" and primitive == "passive_http_audit") or (spec.get("primitive") == "param_differential" and primitive == "multi_actor_replay"):
        primitive = spec["primitive"]

    url_origin = contracts.url_origin(url)
    readback_url = next((
        by_code[cc]["url"]
        for cc in (plan_entry.get("readback_code") or plan_entry.get("readback_ep"), item.get("display_get_code") if attack == "xss" else None, item.get("parent_get_code"))
        if isinstance(cc, str) and cc in by_code and url_origin and contracts.url_origin(by_code[cc]["url"]) == url_origin
    ), None)

    req_contract = {k: (dict(v) if isinstance(v, dict) else (list(v) if isinstance(v, list) else v)) for k, v in item["contract"].items()}
    task = _mk_raw_task(method, url, attack, pr, str(plan_entry.get("hypothesis") or plan_entry.get("reason") or spec["label"])[:180], str(plan_entry.get("source") or "llm_plan"), primitive=primitive, request_contract=req_contract)
    if focus_params := contracts.sanitize_param_names(plan_entry.get("focus_params") or ()):
        task["focus_params"] = focus_params
    if attack == "mass_assignment" and isinstance(rw_diff := plan_entry.get("rw_privilege_diff"), list) and rw_diff:
        task["rw_privilege_diff"] = list(rw_diff)[:6]
    if isinstance(b_rg := item["ep"].get("_rg_bound"), dict):
        task["resource_family"], task["bound_object_id"] = b_rg.get("resource") or "", b_rg.get("object_id") or ""
        if b_rg.get("owner_identity"):
            task["bound_owner_identity"] = b_rg["owner_identity"]
    elif item["ep"].get("_rg_needs_binding"):
        task["needs_resource_binding"], task["resource_family"] = True, str(item["ep"]["_rg_needs_binding"])
    if attack == "oauth_redirect" and isinstance(item["ep"].get("oidc_code_challenge_methods"), list):
        task["oidc_code_challenge_methods"] = list(item["ep"]["oidc_code_challenge_methods"])
    if item["ep"].get("anonymous") is True or item["ep"].get("associated_idp_origin"):
        task["anonymous"] = True
    if item["ep"].get("associated_idp_origin"):
        task["associated_idp_origin"] = str(item["ep"]["associated_idp_origin"])
    if readback_url:
        task["readback_url"], task["support_endpoints"] = readback_url, [readback_url]

    if isinstance(inv_spec := plan_entry.get("invariant_spec"), dict) and inv_spec.get("kind"):
        norm_inv = dict(inv_spec)
        if attack == "state_change" and norm_inv.get("kind") == "generic_state_diff":
            norm_inv["kind"] = "status_transition_or_repeat"
        task["invariant_spec"] = norm_inv
        if attack == "state_change":
            task["invariant"] = dict(norm_inv)
    elif attack == "state_change":
        task["invariant"] = {"kind": "status_transition_or_repeat"}

    if plan_entry.get("requires_auth") is True or attack in ("state_change", "stale_session"):
        task["requires_auth"] = True
    if attack == "stale_session":
        task["pin_session"] = True
    if prov := resolve_task_provenance(rundir, method, url, l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data):
        task["l0_provenance"] = prov
    if plan_entry.get("source") == "floor" and isinstance(plan_entry.get("tier"), int) and not isinstance(plan_entry.get("tier"), bool):
        task["tier"] = max(1, int(plan_entry["tier"]))
    _assign_task_ranking_fields(task, ep=item["ep"], l0_obs=l0_obs)
    if isinstance(item.get("ep"), dict) and item["ep"].get("catchall_non2xx") is True:
        task["priority"] = max(int(task.get("priority") or 3), 3)
        task["tier"], task["order_phase"] = max(int(task.get("tier") or 2), 2), max(int(task.get("order_phase") or 3), 3)
    return task

def _api_version_family(url):
    s = str(url or "").strip()
    if not (origin := contracts.url_origin(s)) or (sp := contracts._safe_urlsplit(s)) is None:
        return None
    path = (sp.path or "/").rstrip("/") or "/"
    canon = f"/{m.group(1).lower()}/{m.group(2)}" if (m := _API_VERSION_PREFIX_RE.match(path)) else ("/api/" + path[5:] if path.lower().startswith("/api/") else "")
    return (origin, canon.lower(), sp.query) if canon else None

def _expand_api_version_siblings(rundir, candidate_tasks, dossier, by_code, *, l0_index, auth_tenants, auth_data, l0_obs):
    """同源 API 版本路径别名存在时，将已规划的关键测试任务联动同步到版本兄弟端点。"""
    by_family = {}
    for item in dossier:
        if (fam := _api_version_family(item["url"])) is not None:
            by_family.setdefault((item["method"], fam), []).append(item)
    if not any(len(v) > 1 for v in by_family.values()):
        return
    existing = {(_query_dedup_key(t.get("endpoint"), attack=t.get("attack")), t.get("method"), t.get("attack")) for t in candidate_tasks if isinstance(t, dict)}
    alg_none_fams = {_jwt_alg_none_family_key(t.get("endpoint")) for t in candidate_tasks if isinstance(t, dict) and str(t.get("attack") or "").strip().lower() == "jwt_alg_none"}
    additions = []
    for t in list(candidate_tasks):
        if not isinstance(t, dict) or (atk := str(t.get("attack") or "").strip().lower()) not in _VERSION_SIBLING_ATTACKS:
            continue
        method, fam = str(t.get("method") or "GET").upper(), _api_version_family(t.get("endpoint"))
        if fam is None or len(siblings := (by_family.get((method, fam)) or ())) <= 1:
            continue
        for sib in siblings:
            if sib["url"] == t.get("endpoint"):
                continue
            if atk == "jwt_alg_none":
                if method not in ("GET", "HEAD") or len(alg_none_fams) >= MAX_ALG_NONE_SITE_TASKS:
                    break
                if _jwt_alg_none_family_key(sib["url"]) in alg_none_fams or (sib["status"] not in (401, 403) and not _ADMIN_PATH_RE.search(sib["path"])) or contracts.STATIC_EXT_RE.search(sib["path"]) or contracts.has_placeholders(sib["url"]):
                    continue
            if (dedup_k := (_query_dedup_key(sib["url"], attack=atk), method, atk)) in existing:
                continue
            existing.add(dedup_k)
            src_tag = "llm_plan" if t.get("source") == "llm_plan" else ("site_passive" if t.get("source") == "site_passive" else "floor")
            cloned = _build_task_from_plan(
                rundir, sib,
                {"attack": atk, "priority": t.get("priority", 2), "primitive": t.get("primitive"), "focus_params": list(t.get("focus_params") or ()),
                 "requires_auth": t.get("requires_auth"), "reason": f"同源 API 版本路径别名联动（同步自 {contracts.url_path(t.get('endpoint'))}）", "source": src_tag},
                by_code, l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data, l0_obs=l0_obs,
            )
            if cloned is not None:
                if atk == "jwt_alg_none":
                    alg_none_fams.add(_jwt_alg_none_family_key(sib["url"]))
                additions.append(cloned)
    candidate_tasks.extend(additions)

def _resolve_subpath_focus(meta_target):
    if not isinstance(meta_target, str) or not meta_target.strip() or not (target_origin := contracts.url_origin(meta_target)):
        return None, None
    tp_norm = contracts.url_path(meta_target).rstrip("/") or "/"
    return (None, None) if tp_norm.lower() in _DEFAULT_HOME_PATHS else (target_origin, tp_norm)

def _in_subpath_tree(path_s, tp_norm: str) -> bool:
    pn = str(path_s or "/").rstrip("/") or "/"
    return pn == tp_norm or pn.startswith(tp_norm + "/")

def _focus_dossier_for_llm(dossier, meta_target):
    if not subpath_focus_first_enabled() or not _env_on("FX_L1_TARGET_AFFINITY") or not isinstance(dossier, list) or not dossier:
        return dossier
    target_origin, tp_norm = _resolve_subpath_focus(meta_target)
    if not target_origin:
        return dossier
    focus_items = [
        item for item in dossier
        if isinstance(item, dict) and contracts.url_origin(str(item.get("url") or "")) == target_origin and (
            _in_subpath_tree(item.get("path"), tp_norm)
            or (isinstance(fp := ((item.get("ep") or {}).get("form_page") if isinstance(item.get("ep"), dict) else None), str) and fp and contracts.url_origin(fp) == target_origin and _in_subpath_tree(contracts.url_path(fp), tp_norm))
        )
    ]
    return focus_items if 0 < len(focus_items) < len(dossier) else dossier

def _apply_target_subpath_affinity(candidate_tasks, meta_target, dossier):
    if not _env_on("FX_L1_TARGET_AFFINITY"):
        return
    target_origin, tp_norm = _resolve_subpath_focus(meta_target)
    if not target_origin:
        return
    focus_direct_paths = {
        (item.get("path") or "/").rstrip("/") or "/"
        for item in (dossier or ())
        if isinstance(item, dict) and isinstance(ep := item.get("ep"), dict) and isinstance(fp := ep.get("form_page"), str) and fp and contracts.url_origin(fp) == target_origin and _in_subpath_tree(contracts.url_path(fp), tp_norm)
    }
    for t in candidate_tasks or ():
        if isinstance(t, dict):
            t_path = contracts.url_path(str(t.get("endpoint") or "")).rstrip("/") or "/"
            if (_in_subpath_tree(t_path, tp_norm) or t_path in focus_direct_paths) and isinstance(rb := t.get("readback_url"), str) and rb and contracts.url_origin(rb) == target_origin:
                focus_direct_paths.add(contracts.url_path(rb).rstrip("/") or "/")
    for t in candidate_tasks or ():
        if isinstance(t, dict):
            t_url = str(t.get("endpoint") or "")
            t_path = contracts.url_path(t_url).rstrip("/") or "/"
            if contracts.url_origin(t_url) == target_origin and (_in_subpath_tree(t_path, tp_norm) or t_path in focus_direct_paths):
                t["obs_score"], t["target_affinity"] = float(t.get("obs_score") or 0.0) + 25.0, "focus"
            else:
                t["tier"], t["order_phase"], t["target_affinity"] = max(int(t.get("tier") or 2), 2), max(int(t.get("order_phase") or 2), 3), "sibling"

def _normalize_stateless_candidates(candidate_tasks, auth_cap, eff_profile):
    """无已捕获多身份匿名场景下：剔除裸根无载体幻觉 IDOR 并抑制无对象依据泛化 IDOR 抢跑技术漏洞。"""
    if (auth_cap or {}).get("mode") != "stateless_or_none":
        return candidate_tasks
    if _env_on("FX_L1_BLACKBOARD_FLOOR"):
        ab_roots = {
            (contracts.url_origin(str(t.get("endpoint") or "")) or "", str(t.get("method") or "GET").upper())
            for t in (candidate_tasks or ())
            if isinstance(t, dict) and str(t.get("attack") or "").strip().lower() == "auth_bypass" and (contracts.url_path(str(t.get("endpoint") or "")).rstrip("/") or "/") == "/"
        }
        if ab_roots:
            candidate_tasks = [
                t for t in (candidate_tasks or ()) if isinstance(t, dict) and not (
                    str(t.get("attack") or "").strip().lower() == "idor" and t.get("source") == "llm_plan"
                    and (contracts.url_path(str(t.get("endpoint") or "")).rstrip("/") or "/") == "/"
                    and (contracts.url_origin(str(t.get("endpoint") or "")) or "", str(t.get("method") or "GET").upper()) in ab_roots
                    and not ((rc := (t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {})).get("query_params") or rc.get("body_params") or rc.get("path_params") or urllib.parse.urlsplit(str(t.get("endpoint") or "")).query)
                )
            ]

    ep_has_tech = {contracts.url_path(t.get("endpoint") or "") for t in (candidate_tasks or ()) if isinstance(t, dict) and str(t.get("attack") or "").strip().lower() in _TECH_PRIORITY_ATTACKS}
    for t in candidate_tasks or ():
        if isinstance(t, dict) and str(t.get("attack") or "").strip().lower() == "idor":
            t_path = contracts.url_path(t.get("endpoint") or "")
            rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
            if not any(str(k).lower() in _ID_QUERY_KEYS or str(k).lower().endswith("_id") for k in (rc.get("query_params") or ())) and not contracts.id_positions(t_path):
                t["tier"], t["order_phase"] = max(int(t.get("tier") or 2), 2), max(int(t.get("order_phase") or 2), 3)
            elif eff_profile == "ctf" and t_path in ep_has_tech:
                t["order_phase"] = max(int(t.get("order_phase") or 2), 3)
    return candidate_tasks

def _resolve_l1_soft_cap_for_run(rundir, meta, *, time_budget_sec=None, budget_policy=None, clock=None):
    if budget_policy is not None and getattr(budget_policy, "enabled", False):
        bp_clock = getattr(budget_policy, "_clock", None)
        eff_clock = clock if callable(clock) else (bp_clock if callable(bp_clock) else time.monotonic)
        return compute_l1_soft_cap_sec(getattr(budget_policy, "budget_sec", None), elapsed_sec=(budget_policy.elapsed() if hasattr(budget_policy, "elapsed") else 0.0)), eff_clock
    eff_clock = clock if callable(clock) else time.monotonic
    if time_budget_sec is not None:
        return compute_l1_soft_cap_sec(budget.parse_budget_seconds(time_budget_sec, unit="seconds", source="time_budget_sec"), elapsed_sec=0.0), eff_clock
    meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    try:
        total_b = budget.resolve_budget_seconds(meta_cfg.get("time_budget_sec"))
    except ValueError:
        total_b = None
    prior_el = 0.0
    if total_b is not None and isinstance(ckpt := state.read(rundir, "checkpoint"), dict):
        if isinstance(raw_el := ckpt.get("elapsed_sec"), (int, float)) and not isinstance(raw_el, bool) and math.isfinite(float(raw_el)):
            prior_el = max(0.0, float(raw_el))
    return compute_l1_soft_cap_sec(total_b, elapsed_sec=prior_el), eff_clock

def _prio_obs_key(t: dict) -> tuple[int, float, str]:
    return (int(t.get("priority", 9)), -float(t.get("obs_score", 0.0)), str(t.get("task_id") or ""))

def _dedup_and_cap_candidates(candidate_tasks, *, eff_profile: str, origin, auth_cap, by_mu: dict) -> dict:
    """统一执行去重、CTF 文件读取合并、jwt_alg_none 路由族封顶及大规模无状态 SPA 匿名家族折叠（wp161）。"""
    best = {}
    for t in candidate_tasks:
        dedup_method = "GET" if (t["method"] == "VIEW" and t["attack"] != "xss") else t["method"]
        k = (_query_dedup_key(t["endpoint"], attack=t["attack"]), dedup_method, t["attack"])
        if (prev := best.get(k)) is None:
            best[k] = t
            continue
        t_pref = t.get("source") == "site_passive" if t.get("attack") == "jwt_alg_none" else ((t.get("method") == "GET" and prev.get("method") == "VIEW" and t.get("attack") != "xss") or t.get("source") in ("llm_plan", "discovered"))
        p_pref = prev.get("source") == "site_passive" if prev.get("attack") == "jwt_alg_none" else ((prev.get("method") == "GET" and t.get("method") == "VIEW" and prev.get("attack") != "xss") or prev.get("source") in ("llm_plan", "discovered"))
        if (budget.task_sort_key(t)[:4], 0 if t_pref else 1) < (budget.task_sort_key(prev)[:4], 0 if p_pref else 1):
            best[k] = t

    if eff_profile == "ctf":
        for ep_dk, m_dk, _ in [k for k in list(best.keys()) if k[2] == "lfi"]:
            if (pt_k := (ep_dk, m_dk, "path_traversal")) in best:
                t_lfi, t_pt = best[(ep_dk, m_dk, "lfi")], best[pt_k]
                merged_fp = list(dict.fromkeys(list(t_lfi.get("focus_params") or ()) + list(t_pt.get("focus_params") or ())))
                keep_t, drop_k = (t_pt, (ep_dk, m_dk, "lfi")) if (budget.task_sort_key(t_pt)[:4], 1) < (budget.task_sort_key(t_lfi)[:4], 0) else (t_lfi, pt_k)
                if merged_fp:
                    keep_t["focus_params"] = merged_fp
                best.pop(drop_k, None)

    want_alg_origin = contracts.url_origin(origin) if origin else None
    if alg_entries := [(k, t) for k, t in best.items() if t.get("attack") == "jwt_alg_none"]:
        for k, _ in alg_entries:
            best.pop(k, None)
        alg_by_fam: dict[tuple[str, str], tuple[tuple, tuple, dict]] = {}
        for k, t in alg_entries:
            if want_alg_origin and contracts.url_origin(t.get("endpoint")) != want_alg_origin:
                continue
            fam_k, raw_ar = _jwt_alg_none_family_key(t.get("endpoint")), t.get("_alg_rank")
            rank = (0 if t.get("source") == "site_passive" else 1, tuple(raw_ar) if isinstance(raw_ar, (list, tuple)) and raw_ar else (9,), budget.task_sort_key(t))
            if fam_k not in alg_by_fam or rank < alg_by_fam[fam_k][0]:
                alg_by_fam[fam_k] = (rank, k, t)
        for _, k, t in sorted(alg_by_fam.values(), key=lambda x: x[0])[:MAX_ALG_NONE_SITE_TASKS]:
            best[k] = t

    if _env_on("FX_L1_ANON_FAMILY_CAP") and (auth_cap or {}).get("mode") == "stateless_or_none" and len(best) > 60:
        def _anon_rank(t_obj: dict) -> tuple:
            raw_ep = str(t_obj.get("endpoint") or "")
            t_path = contracts.url_path(raw_ep)
            has_high_path = bool(_ADMIN_PATH_RE.search(t_path) or _EXPORT_PATH_RE.search(t_path) or _AUTH_PATH_RE.search(t_path) or (t_obj.get("attack") == "auth_bypass" and (t_path.rstrip("/") or "/").lower() in _DEFAULT_HOME_PATHS))
            rc = t_obj.get("request_contract") if isinstance(t_obj.get("request_contract"), dict) else {}
            has_carrier = bool(t_obj.get("focus_params") or rc.get("query_params") or rc.get("body_params") or rc.get("path_params") or urllib.parse.urlsplit(raw_ep).query)
            d_it = by_mu.get((t_obj.get("method"), raw_ep)) or by_mu.get((t_obj.get("method"), raw_ep.split("#", 1)[0]))
            d_frefs = ((d_it.get("feat") or {}).get("feature_refs") or ()) if (isinstance(d_it, dict) and isinstance(d_it.get("feat"), dict)) else ()
            has_auth_b = bool((isinstance(d_it, dict) and d_it.get("status") in (401, 403)) or "actor_boundary:200_vs_deny" in d_frefs or "actor_boundary:auth_gated" in d_frefs)
            return (0 if (has_high_path or has_auth_b or has_carrier) else 1, 0 if has_high_path else 1, 0 if has_carrier else 1, 0 if has_auth_b else 1, budget.task_sort_key(t_obj))

        for atk_name, site_cap in (("unauth_access", MAX_ANON_UNAUTH_TIER1), ("auth_bypass", MAX_ANON_BYPASS_TIER1)):
            by_fam: dict[tuple[str, str], list[dict]] = {}
            for t in best.values():
                if not isinstance(t, dict) or t.get("attack") != atk_name:
                    continue
                try:
                    tr_num = int(t["tier"]) if t.get("tier") is not None else 2
                except (TypeError, ValueError):
                    tr_num = 2
                if tr_num == 1:
                    by_fam.setdefault((contracts.url_origin(t.get("endpoint")) or "", _jwt_route_family_key(contracts.url_path(t.get("endpoint")))), []).append(t)
            if not by_fam:
                continue
            fam_reps, to_demote = [], []
            for fam_items in by_fam.values():
                fam_items.sort(key=_anon_rank)
                fam_reps.append(fam_items[0])
                to_demote.extend(fam_items[1:])
            fam_reps.sort(key=_anon_rank)
            for t in to_demote + fam_reps[site_cap:]:
                t["tier"], t["order_phase"] = max(int(t.get("tier") or 2), 2), max(int(t.get("order_phase") or 2), 3)
    return best

def _schedule_quota_and_closure(best: dict, *, top_n: int, auth_cap, auth_tenants, rg: dict, allow_sc: bool) -> list[dict]:
    """统一执行单端点双轨配额、模板多 ID 限流（wp196）、Wave-1 公平上限（wp190）、Phase-2 家族轮询（wp195）及 RG 闭包保活（wp175/wp176）。"""
    by_ep_authz: dict[tuple[str, str], int] = {}
    by_ep_tech: dict[tuple[str, str], int] = {}
    by_ep_total: dict[tuple[str, str], int] = {}
    by_tpl: dict[tuple, int] = {}

    def _ep_quota_allows(t_obj: dict, ep_k: tuple[str, str]) -> bool:
        if t_obj.get("source") in ("headers", "site_passive"):
            return True
        rc_q = t_obj.get("request_contract") if isinstance(t_obj.get("request_contract"), dict) else {}
        gql_bonus = 1 if (rc_q.get("graphql_op") or rc_q.get("graphql_ops") or _GRAPHQL_PATH_RE.search(contracts.url_path(ep_k[0]))) else 0
        if by_ep_total.get(ep_k, 0) >= 4 + gql_bonus:
            return False
        return (by_ep_authz.get(ep_k, 0) < 2) if int(t_obj.get("order_phase") or 2) == 1 else (by_ep_tech.get(ep_k, 0) < 3 + gql_bonus)

    def _consume_ep_quota(t_obj: dict, ep_k: tuple[str, str]) -> None:
        if t_obj.get("source") not in ("headers", "site_passive"):
            by_ep_total[ep_k] = by_ep_total.get(ep_k, 0) + 1
            target_map = by_ep_authz if int(t_obj.get("order_phase") or 2) == 1 else by_ep_tech
            target_map[ep_k] = target_map.get(ep_k, 0) + 1

    sorted_best = sorted(best.values(), key=budget.task_sort_key)
    tier2_pool = sum(1 for t in sorted_best if int(t.get("tier") or 2) >= 2)
    tier1_primary_cap = max(1, top_n - (min(tier2_pool, min(12, top_n // 5)) if tier2_pool > 0 else 0))
    is_stateless, anon_tpl_single_on = ((auth_cap or {}).get("mode") == "stateless_or_none"), _env_on("FX_L1_ANON_TEMPLATE_SINGLE_REP")

    tasks, deferred_tier1, deferred_by_tpl, tier1_selected = [], [], [], 0
    for t in sorted_best:
        ep_key = ((t.get("endpoint") or "").split("#", 1)[0], t.get("method") or "GET")
        if not _ep_quota_allows(t, ep_key):
            continue
        is_t1 = int(t.get("tier") or 2) <= 1
        if is_t1 and tier1_selected >= tier1_primary_cap:
            deferred_tier1.append(t)
            continue
        if (tpl_key := _endpoint_template_cap_key(t)) is not None:
            anon_single = is_stateless and int(t.get("order_phase") or 2) == 1 and anon_tpl_single_on
            eff_tpl_cap = 1 if anon_single else (max(MAX_PER_TEMPLATE_ATTACK, 3) if (len(auth_tenants) >= 2 and t.get("method") in _WRITE_METHODS and t.get("attack") == "xss") else MAX_PER_TEMPLATE_ATTACK)
            if by_tpl.get(tpl_key, 0) >= eff_tpl_cap:
                deferred_by_tpl.append(t)
                continue
            by_tpl[tpl_key] = by_tpl.get(tpl_key, 0) + 1
        _consume_ep_quota(t, ep_key)
        tier1_selected += (1 if is_t1 else 0)
        tasks.append(t)
        if len(tasks) >= top_n:
            break

    if len(tasks) < top_n and (deferred_tier1 or deferred_by_tpl):
        deferred_tpl_ids = {id(x) for x in deferred_by_tpl}
        for t in deferred_tier1 + deferred_by_tpl:
            if len(tasks) >= top_n:
                break
            ep_key = ((t.get("endpoint") or "").split("#", 1)[0], t.get("method") or "GET")
            if _ep_quota_allows(t, ep_key):
                if id(t) in deferred_tpl_ids and is_stateless and int(t.get("order_phase") or 2) == 1 and anon_tpl_single_on:
                    t["order_phase"] = max(int(t.get("order_phase") or 2), 2)
                _consume_ep_quota(t, ep_key)
                tasks.append(t)
        tasks.sort(key=budget.task_sort_key)

    if (p1_cap := _env_int("FX_L1_PHASE1_FAIR_CAP", 12)) > 0:
        p1_active = [t for t in tasks if isinstance(t, dict) and int(t.get("tier") or 2) == 1 and int(t.get("order_phase") or 2) == 1 and str(t.get("primitive") or "") != "passive_http_audit" and str(t.get("source") or "") not in ("headers", "site_passive")]
        if len(p1_active) > p1_cap:
            for surplus_t in sorted(p1_active, key=_prio_obs_key)[p1_cap:]:
                surplus_t["order_phase"] = 2
            tasks.sort(key=budget.task_sort_key)

    if _env_on("FX_L1_PHASE2_FAMILY_RR"):
        p2_t1_fams = {str(t.get("attack") or "").strip().lower() for t in tasks if isinstance(t, dict) and int(t.get("tier") or 2) == 1 and int(t.get("order_phase") or 2) == 2 and str(t.get("primitive") or "") != "passive_http_audit"}
        for pfam in ("xxe", "graphql", "mass_assignment", "oauth_redirect", "deserialization"):
            if pfam not in p2_t1_fams and (cands := [t for t in tasks if isinstance(t, dict) and str(t.get("attack") or "").strip().lower() == pfam and int(t.get("tier") or 2) == 2 and int(t.get("order_phase") or 2) == 2 and int(t.get("priority", 9)) <= 2 and str(t.get("primitive") or "") != "passive_http_audit"]):
                min(cands, key=_prio_obs_key)["tier"] = 1
        p2_by_fam: dict[str, list[dict]] = {}
        for t in tasks:
            if isinstance(t, dict) and int(t.get("tier") or 2) == 1 and int(t.get("order_phase") or 2) == 2 and str(t.get("primitive") or "") != "passive_http_audit":
                p2_by_fam.setdefault(str(t.get("attack") or "").strip().lower(), []).append(t)
        if len(p2_by_fam) >= 2:
            for fam_list in p2_by_fam.values():
                for f_idx, ft in enumerate(sorted(fam_list, key=_prio_obs_key)):
                    ft["rr_wave"] = f_idx // 2
            tasks.sort(key=budget.task_sort_key)

    for t in tasks:
        t.pop("_alg_rank", None)

    rg_resources = rg.get("resources") if isinstance(rg, dict) and isinstance(rg.get("resources"), dict) else {}

    def _tag_rg_family(t_obj: dict) -> str:
        rn = str(t_obj.get("resource_family") or resource_graph._resource_family_from_path(str(t_obj.get("endpoint") or "")) or "")
        if rn and rn in rg_resources and not t_obj.get("resource_family"):
            t_obj["resource_family"] = rn
        return rn

    kept_tasks, active_consumer_fams, selected_tids = [], set(), set()
    for t in tasks:
        ep_u, rn = str(t.get("endpoint") or ""), _tag_rg_family(t)
        if not contracts.has_placeholders(ep_u):
            kept_tasks.append(t)
            selected_tids.add(str(t.get("task_id") or ""))
            if rn and str(t.get("method") or "GET").upper() != "POST":
                active_consumer_fams.add(rn)
        elif (bound := resource_graph.resolve_consumer_binding(rg, t)) and bound.get("object_id"):
            t["endpoint"] = resource_graph.bind_url_placeholder(ep_u, str(bound["object_id"]))
            t["resource_family"], t["bound_object_id"] = bound.get("resource") or rn, bound.get("object_id") or ""
            if bound.get("owner_identity"):
                t["bound_owner_identity"] = bound["owner_identity"]
            t.pop("needs_resource_binding", None)
            kept_tasks.append(t)
            selected_tids.add(str(t.get("task_id") or ""))
            active_consumer_fams.add(str(t["resource_family"]))
        elif allow_sc and rn and resource_graph.get_producer_for_resource(rg, rn) is not None:
            t["needs_resource_binding"], t["resource_family"] = True, rn
            kept_tasks.append(t)
            selected_tids.add(str(t.get("task_id") or ""))
            active_consumer_fams.add(rn)
    tasks = kept_tasks

    if budget.closure_prune_enabled() and top_n and active_consumer_fams:
        rescued_fams: set[str] = set()
        for cand_t in sorted_best:
            if str(cand_t.get("task_id") or "") not in selected_tids and str(cand_t.get("method") or "").upper() == "POST":
                if (cand_rn := _tag_rg_family(cand_t)) in active_consumer_fams and cand_rn not in rescued_fams:
                    cand_t.pop("_alg_rank", None)
                    tasks.append(cand_t)
                    rescued_fams.add(cand_rn)
        if len(tasks) > top_n:
            tasks, _ = budget.apply_closure_preserving_budget(tasks, rg, max_tasks=top_n)
    return tasks

def run(rundir, *, top_n=None, call_model_fn=None, time_budget_sec=None, budget_policy=None, clock=None):
    if top_n is None:
        top_n = DEFAULT_TOP_N
    endpoints = state.read(rundir, "l0")
    if endpoints is None:
        raise state.LayerError("l0_endpoints.json 不存在——请先跑 `l0`")
    if top_n is None:
        top_n = _adaptive_top_n(len(endpoints))

    l0_index = _build_l0_provenance_index(rundir, endpoints)
    auth_tenants, auth_data = l0_recon.load_account_tenants(rundir)
    l0_obs = _build_l0_shadow_signals(rundir)
    raw_meta = state.read(rundir, "meta")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    origin = auth._origin(meta.get("target") or "") if meta.get("target") else None
    auth_cap = auth.auth_capability_summary(auth_data, origin=origin)
    headers_data = hdr if isinstance(hdr := _read_json_file(os.path.join(rundir, "l0_headers.json"), {}), dict) else {}

    rg_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    rg_ids = _read_json_file(os.path.join(rundir, "l0_ids.json"))
    try:
        rg_bb = state.get_origin_blackboard(rundir, origin) if origin else None
    except Exception:                                             # noqa: BLE001
        rg_bb = None
    rg = resource_graph.build_resource_graph(endpoints, l0_ids=rg_ids, blackboard=rg_bb, existing_graph=resource_graph.load_resource_graph(rundir))
    resource_graph.save_resource_graph(rundir, rg)
    allow_sc = resource_graph.stateful_create_enabled(rg_cfg)

    dossier, by_code, by_mu = build_endpoint_dossier(rundir, endpoints, l0_obs=l0_obs, auth_cap=auth_cap, headers_data=headers_data, rg_data=rg, allow_stateful_create=allow_sc)
    soft_cap_sec, eff_clock = _resolve_l1_soft_cap_for_run(rundir, meta, time_budget_sec=time_budget_sec, budget_policy=budget_policy, clock=clock)
    llm_raw, llm_meta = _llm_plan_chunks(_focus_dossier_for_llm(dossier, meta.get("target") or ""), auth_cap, call_model_fn=call_model_fn, soft_cap_sec=soft_cap_sec, clock=eff_clock, return_meta=True)

    build_kw = {"l0_index": l0_index, "auth_tenants": auth_tenants, "auth_data": auth_data, "l0_obs": l0_obs}
    candidate_tasks, covered_codes = [], set()
    for block in (llm_raw or ()):
        if not isinstance(block, dict) or (code := str(block.get("ep") or "").strip().upper()) not in by_code:
            continue
        item = by_code[code]
        for p in (block.get("plans") or ()):
            if not isinstance(p, dict):
                continue
            if str(p.get("attack") or "").strip().lower() == "func_authz" and _env_on("FX_L1_SUPPRESS_SINGLE_ADMIN_FUNC_AUTHZ") and (auth_cap or {}).get("mode") != "verified_multi_actor" and (auth_cap or {}).get("has_non_admin_actor") is False:
                p = dict(p, attack="unauth_access")
            if (t := _build_task_from_plan(rundir, item, dict(p, source="llm_plan"), by_code, **build_kw)) is not None:
                candidate_tasks.append(t)
                covered_codes.add(code)

    has_cred = any(str(f.get("attack")) in ("auth_bypass", "unauth_access") and (f.get("outputs") or {}) for f in (state.read(rundir, "l2_findings") or []) if isinstance(f, dict))
    for fp in _floor_plan(dossier, auth_cap, has_cred=has_cred, rundir=rundir):
        if (item := by_code.get(fp["ep_code"])) and (t := _build_task_from_plan(rundir, item, fp, by_code, **build_kw)) is not None:
            candidate_tasks.append(t)
            covered_codes.add(item["code"])

    for to_code in sorted((llm_meta or {}).get("timed_out_codes") or ()):
        if to_code not in covered_codes and isinstance(item := by_code.get(to_code), dict) and (q_params := list((item.get("contract") or {}).get("query_params") or ())):
            if (t_fb := _build_task_from_plan(rundir, item, {"attack": "sqli", "priority": 3, "source": "floor", "focus_params": q_params[:3], "reason": "L1 软刹超时分片带参端点确定性参数差分回退保底"}, by_code, **build_kw)) is not None:
                candidate_tasks.append(t_fb)
                covered_codes.add(to_code)

    for extra_t in _site_passive_tasks(rundir, endpoints, dossier, auth_cap, headers_data, target_origin=origin) + _tasks_from_discovered(rundir, top_n):
        _assign_task_ranking_fields(extra_t, l0_obs=l0_obs)
        candidate_tasks.append(extra_t)

    _expand_api_version_siblings(rundir, candidate_tasks, dossier, by_code, **build_kw)
    eff_profile = str(rg_cfg.get("profile") or "blackbox").strip().lower()
    candidate_tasks = _normalize_stateless_candidates(candidate_tasks, auth_cap, eff_profile)
    _apply_target_subpath_affinity(candidate_tasks, meta.get("target") or "", dossier)

    best = _dedup_and_cap_candidates(candidate_tasks, eff_profile=eff_profile, origin=origin, auth_cap=auth_cap, by_mu=by_mu)
    tasks = _schedule_quota_and_closure(best, top_n=top_n, auth_cap=auth_cap, auth_tenants=auth_tenants, rg=rg, allow_sc=allow_sc)
    state.write(rundir, "l1", tasks)
    return tasks
