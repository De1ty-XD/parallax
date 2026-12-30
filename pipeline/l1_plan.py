#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L1 计划层：模型主导语义规划与确定性结构保底。

1. build_endpoint_dossier：构建压缩端点档案，分配短编号 E001..En 并关联同族父只读端点。
2. _llm_plan_chunks：模型分块规划并仅输出 E001..En 引用，防止 URL/方法幻觉。
3. _validate_and_merge_plan：还原真实 URL 与 request_contract、发射站点级被动任务、补充结构底线并排序落盘。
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

import auth             # noqa: E402
import budget           # noqa: E402
import contracts        # noqa: E402
import evidence_assert  # noqa: E402
import l0_recon         # noqa: E402
import parsers as _parsers  # noqa: E402
import resource_graph   # noqa: E402
import state            # noqa: E402
try:
    import js_analysis as _jsa  # noqa: E402
except ImportError:
    _jsa = None

DEFAULT_TOP_N = int(os.environ.get("FX_L1_TOP_N", "0")) or None
TOP_N_MIN, TOP_N_MAX = 60, 200
L1_MAX_OUTPUT = int(os.environ.get("FX_L1_MAX_OUTPUT", "4096"))
L1_CHUNK_SIZE = max(1, int(os.environ.get("FX_L1_CHUNK_SIZE", "15")))
L1_RETRY_MIN_REMAINING_SEC = 5.0

l1_time_cap_enabled = budget.l1_time_cap_enabled
compute_l1_soft_cap_sec = budget.compute_l1_soft_cap_sec

# 兼容导出
_ID_SEG_RE = contracts.ID_SEG_RE
_STATIC_EXT_RE = contracts.STATIC_EXT_RE

# 通用 Web 攻击词汇表
ATTACK_SPECS = {
    "sqli": {
        "label": "SQL 注入", "kind": "sqli",
        "tier": 1, "order_phase": 2, "primitive": "param_differential",
    },
    "xss": {
        "label": "XSS（跨站脚本）", "kind": "xss",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "cmdi": {
        "label": "命令注入", "kind": "cmdi",
        "tier": 1, "order_phase": 2, "primitive": "param_differential",
    },
    "ssti": {
        "label": "服务端模板注入", "kind": "ssti",
        "tier": 1, "order_phase": 2, "primitive": "param_differential",
    },
    "upload": {
        "label": "文件上传", "kind": "upload",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "xxe": {
        "label": "XXE（XML 外部实体）", "kind": "xxe",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "ssrf": {
        "label": "SSRF（服务端请求伪造）", "kind": "ssrf",
        "tier": 1, "order_phase": 2, "primitive": "param_differential",
    },
    "path_traversal": {
        "label": "路径穿越", "kind": "file_read",
        "tier": 1, "order_phase": 2, "primitive": "param_differential",
    },
    "lfi": {
        "label": "本地文件包含", "kind": "file_read",
        "tier": 1, "order_phase": 2, "primitive": "param_differential",
    },
    "unauth_access": {
        "label": "未授权访问", "kind": "unauth_access",
        "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay",
    },
    "idor": {
        "label": "水平/对象越权（IDOR）", "kind": "idor",
        "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay",
    },
    "func_authz": {
        "label": "垂直功能越权", "kind": "func_authz",
        "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay",
    },
    "auth_bypass": {
        "label": "认证绕过 / 默认凭据", "kind": "auth_bypass",
        "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay",
    },
    "jwt_alg_none": {
        "label": "JWT alg=none 算法绕过", "kind": "jwt_alg_none",
        "tier": 1, "order_phase": 1, "primitive": "multi_actor_replay",
    },
    "weak_reset_token": {
        "label": "弱密码重置令牌", "kind": "weak_reset_token",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "stale_session": {
        "label": "撤销/登出后旧会话重放", "kind": "stale_session",
        "tier": 1, "order_phase": 3, "primitive": "multi_actor_replay",
    },
    "csrf": {
        "label": "跨站请求伪造（CSRF）", "kind": "csrf",
        "tier": 2, "order_phase": 2, "primitive": "state_snapshot_diff",
    },
    "mass_assignment": {
        "label": "批量赋值（Mass Assignment）", "kind": "mass_assignment",
        "tier": 2, "order_phase": 2, "primitive": "state_snapshot_diff",
    },
    "state_change": {
        "label": "业务状态变更 / 幂等 / 职责分离",
        "kind": ("unknown" if os.environ.get("FX_ASSERT_STATE_CHANGE", "1") == "0" else "state_change"),
        "tier": 2, "order_phase": 2, "primitive": "state_snapshot_diff",
    },
    "config_disclosure": {
        "label": "配置/版本信息泄露", "kind": "config",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "credential_in_asset": {
        "label": "静态资源内嵌凭据", "kind": "credential_in_asset",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "token_storage": {
        "label": "前端 Web Storage 明文存储会话令牌", "kind": "token_storage",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "sensitive_file": {
        "label": "敏感/备份文件暴露", "kind": "sensitive_file",
        "tier": 1, "order_phase": 1, "primitive": "passive_http_audit",
    },
    "dir_listing": {
        "label": "目录列表未授权", "kind": "dir_listing",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "cors": {
        "label": "CORS 跨域配置缺陷", "kind": "cors",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "missing_headers": {
        "label": "安全响应头缺失/弱配置", "kind": "missing_headers",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "cookie_flags": {
        "label": "会话 Cookie 安全属性缺失", "kind": "cookie_flags",
        "tier": 2, "order_phase": 2, "primitive": "passive_http_audit",
    },
    "verbose_error": {
        "label": "详细报错/堆栈信息泄露", "kind": "verbose_error",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "graphql": {
        "label": "GraphQL 未授权内省与批量查询", "kind": "graphql",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "type_confusion": {
        "label": "JSON 参数污染与类型混淆", "kind": "type_confusion",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "oauth_redirect": {
        "label": "OAuth redirect_uri 校验缺陷", "kind": "oauth_redirect",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "proto_pollution": {
        "label": "JSON 原型属性合并缺陷", "kind": "proto_pollution",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
    "deserialization": {
        "label": "不安全反序列化暴露面", "kind": "deserialization",
        "tier": 2, "order_phase": 2, "primitive": "param_differential",
    },
}

ATTACK_LABELS = {k: v["label"] for k, v in ATTACK_SPECS.items()}
ATTACK_TO_KIND = {k: v["kind"] for k, v in ATTACK_SPECS.items()}

_WRITE_METHODS = contracts.WRITE_METHODS
_HTTP_METHODS = contracts.HTTP_METHODS

# 通用结构信号词表（用于结构底线与参数分诊）
_ID_QUERY_KEYS = frozenset({
    "id", "uid", "user", "user_id", "userid", "account", "account_id",
    "item", "item_id", "doc", "doc_id", "record", "record_id", "order", "order_id",
})
_SEARCH_QUERY_KEYS = frozenset({"q", "query", "search", "keyword", "filter", "term", "name"})
_SSRF_PARAMS = ("url", "redirect", "callback", "webhook", "target", "uri", "next", "return", "dest")
_PATH_PARAMS = ("name", "file", "path", "template", "filename", "filepath")
_CMDI_PARAMS = ("host", "ip", "cmd", "command")
_SSTI_PARAMS = ("to", "email", "preview", "template", "tpl")
_CSRF_TOKEN_PARAMS = frozenset({"csrf", "csrf_token", "_csrf", "xsrf", "_token", "authenticity_token"})
_FORM_AUTH_PARAMS = frozenset({
    "username", "user", "login", "email", "password", "passwd", "pass", "pwd",
    "token", "secret", "otp", "auth",
})
_DEFAULT_HOME_PATHS = frozenset({
    "/", "/index.php", "/index.html", "/index.htm", "/index.aspx", "/index.jsp", "/default.aspx",
})
_SERIALIZED_CONTENT_TYPES = frozenset({
    "application/octet-stream",
    "application/x-java-serialized-object",
    "application/x-php-serialized",
    "application/yaml",
    "text/yaml",
    "application/x-yaml",
})
_SERIALIZED_PARAM_NAMES = frozenset({
    "serialized", "pickle", "marshal", "javaserial",
    "viewstate", "__viewstate", "yaml_payload", "raw_object",
})
_TECH_PRIORITY_ATTACKS = frozenset({"sqli", "lfi", "path_traversal", "ssti", "cmdi", "xxe", "auth_bypass"})


def l1_target_affinity_enabled() -> bool:
    """回滚开关：是否启用 meta.target 子路径亲和度梯队加权（FX_L1_TARGET_AFFINITY=0 关闭）。"""
    return os.environ.get("FX_L1_TARGET_AFFINITY", "1").strip() != "0"


def subpath_focus_first_enabled() -> bool:
    """回滚开关：指定子路径目标时是否启用焦点优先闭环（L1 仅对焦点子树调 LLM，L2/L2.5 先焦点后兄弟）。"""
    return os.environ.get("FX_SUBPATH_FOCUS_FIRST", "1").strip() != "0"


def l1_page_context_enabled() -> bool:
    """回滚开关：是否在 L1 端点档案透传通用 HTML 页面摘要、表单标签与同源关联链接（FX_L1_PAGE_CONTEXT=0 关闭）。"""
    return os.environ.get("FX_L1_PAGE_CONTEXT", "1").strip() != "0"


_L1_LINK_ASSET_SKIP_RE = re.compile(
    r"\.(?:css|png|jpg|jpeg|gif|ico|svg|webp|woff2?|ttf|eot|js|mjs|map)\Z",
    re.I,
)

_SENSITIVE_EXT_RE = re.compile(
    r"\.(?:zip|tar|gz|tgz|bz2|7z|rar|bak|backup|old|orig|sql|sqlite|db|env|pem|key|log|ini|conf|yml|yaml)\Z",
    re.I,
)
_ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:admin|manage|internal|debug|ops|console|staff|superuser)(?:/|$)", re.I)
_EXPORT_PATH_RE = re.compile(r"(?:^|/)(?:export|exports|download|downloads|dump|dumps|backup|backups|report|reports)(?:/|$)", re.I)
_STORAGE_HINT_RE = re.compile(r"(?:^|/)(?:feedback|comments?|reviews?|messages?|posts?|notes?|guestbooks?|threads?|discussions?)(?:/|$)", re.I)
_AUTH_PATH_RE = re.compile(r"(?:^|/)(?:login|logon|signin|token|oauth|auth|session|jwt)(?:/|$)", re.I)
_NON_BYPASS_AUTH_LEAF_RE = re.compile(
    r"(?:^|/)(?:register|signup|logout|signout|csrf[^/]*|oidc-client)(?:/|\Z)",
    re.I,
)
_RESET_PATH_RE = re.compile(r"(?:^|/)(?:reset(?:[-_]?password)?|forgot(?:[-_]?password)?|recover|password[-_]?reset)(?:/|$)", re.I)
_REVOKE_PATH_RE = re.compile(r"(?:^|/)(?:logout|signout|revoke|invalidate|deauthorize|suspend|demote)(?:/|$)", re.I)
_PROFILE_PATH_RE = re.compile(r"(?:^|/)(?:profile|account|user|me|settings|preferences|register|signup)(?:/|$)", re.I)
_CONFIG_PATH_RE = re.compile(
    r"(?:^|/)(?:healthz?|readyz|livez|status|metrics|version|buildinfo|info|actuator|env|config|debug|robots\.txt|sitemap\.xml|\.well-known)(?:/|$)",
    re.I,
)
_RUNTIME_SECRET_CONFIG_PATH_RE = re.compile(
    r"(?:^|/)(?:config|configuration|env|actuator(?:/env|/configprops)?|settings)(?:\.json)?(?:/|\Z)",
    re.I,
)
_PREVIEW_PATH_RE = re.compile(r"(?:^|/)(?:preview|render|template|view|display)(?:/|$)", re.I)
_IMPORT_XML_RE = re.compile(r"(?:^|/)(?:import|xml|soap|parse|feed|rss)(?:/|$)", re.I)
_FILE_READ_PATH_RE = re.compile(r"(?:^|/)(?:files?|download|downloads|attachments?|restore|snapshot|recovery)(?:/|$)", re.I)
_SENSITIVE_COLLECTION_RE = re.compile(
    r"^/(?:api(?:/v\d+(?:\.\d+)*)?|rest)/(?:users|accounts|members|customers|profiles|tenants|secrets|credentials|tokens)\b",
    re.I,
)
_API_VERSION_PREFIX_RE = re.compile(r"^/(api)/v\d+(?:\.\d+)*/(.+)$", re.I)
_OBSERVED_BY_RE = re.compile(r"身份=([A-Za-z0-9_.\-@]+)")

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


def _stable_id(method, url, attack, suffix=""):
    raw = f"{method}|{url}|{attack}|{suffix}" if suffix else f"{method}|{url}|{attack}"
    return "t-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


def _adaptive_top_n(n_endpoints):
    return max(TOP_N_MIN, min(TOP_N_MAX, n_endpoints * 2))


def _effective_method(ep):
    method = str(ep.get("method") or "GET").upper()
    if ep.get("status") == 404:
        note = str(ep.get("note") or "")
        m2 = re.search(r"\b(POST|PUT|PATCH|DELETE)\b", note)
        if m2 and m2.group(1) != "GET":
            return m2.group(1), False
        if "路由转储" in note and "POST" in note:
            return "POST", False
        return method, True
    return method, False


def _l1_redact_text(text):
    if not isinstance(text, str) or not text:
        return ""
    return str(_parsers._redact(str(auth.redact(text) or "")) or "").strip()


def _extract_set_cookie_names(resp_headers):
    """仅提取响应头 Set-Cookie 的键名（不含值），类型非法时安全忽略。"""
    if not isinstance(resp_headers, dict):
        return []
    out = []
    for hk, hv in resp_headers.items():
        if not isinstance(hk, str) or hk.strip().lower() != "set-cookie":
            continue
        vals = hv if isinstance(hv, (list, tuple)) else [hv]
        for raw in vals:
            if not isinstance(raw, str):
                continue
            first = raw.split(";", 1)[0]
            if "=" not in first:
                continue
            cname = first.split("=", 1)[0].strip()
            clean = contracts.sanitize_param_names([cname], max_items=1)
            if clean and clean[0] not in out:
                out.append(clean[0])
                if len(out) >= 6:
                    return out
    return out


def _parse_pathscan_hits_from_head(rh_raw, rh_obj):
    """从 run_pathscan 的 result_head（完整 JSON 或截断前缀）提取 [(path, status, length), ...]。"""
    out = []
    hits = rh_obj.get("hits") if isinstance(rh_obj, dict) else None
    if isinstance(hits, dict):
        for st_text, rows in hits.items():
            st_str = str(st_text or "").strip()
            st_num = 500 if st_str == "5xx-confirmed" else (int(st_str) if st_str.isdigit() else None)
            if st_num is None or not isinstance(rows, list):
                continue
            for row in rows:
                if isinstance(row, (list, tuple)) and row and isinstance(row[0], str):
                    rlen = row[1] if (len(row) >= 2 and isinstance(row[1], int) and not isinstance(row[1], bool)) else None
                    out.append((row[0], st_num, rlen))
                elif isinstance(row, dict) and isinstance(row.get("path"), str):
                    raw_l = row.get("length")
                    rlen = raw_l if (isinstance(raw_l, int) and not isinstance(raw_l, bool)) else None
                    out.append((row["path"], st_num, rlen))
    if not out and isinstance(rh_raw, str) and rh_raw:
        seg_re = re.compile(r'"(\d{3})"\s*:\s*\[')
        pair_re = re.compile(r'\["([^"]+)"\s*,\s*(\d+)\]')
        starts = [(m.start(), int(m.group(1))) for m in seg_re.finditer(rh_raw)]
        for idx, (pos, st_num) in enumerate(starts):
            end = starts[idx + 1][0] if (idx + 1) < len(starts) else len(rh_raw)
            for m in pair_re.finditer(rh_raw, pos, end):
                out.append((m.group(1), st_num, int(m.group(2))))
    return out


def _new_l0_shadow_slot():
    return {
        "actor_statuses": {},
        "json_keys": set(),
        "completeness": "absent",
        "page_text": "",
        "norm_body_sig": "",
        "norm_body_len": None,
        "resp_len": None,
        "from_pathscan": False,
        "form_labels": {},
        "cookie_names": set(),
    }


def _build_l0_shadow_signals(rundir):
    """从已有 l0-*.jsonl 只读提取按 (origin, method, path) 聚合的状态、完整度、响应长度、pathscan 来源、JSON 键及通用页面摘要。"""
    logs_dir = os.path.join(rundir, "logs")
    if not os.path.isdir(logs_dir):
        return {}
    out = {}
    for fn in sorted(os.listdir(logs_dir)):
        if not (fn.startswith("l0-") and fn.endswith(".jsonl")):
            continue
        p = os.path.join(logs_dir, fn)
        try:
            with open(p, encoding="utf-8") as fh:
                for raw in fh:
                    if not raw.strip():
                        continue
                    try:
                        rec = json.loads(raw)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if rec.get("event") != "tool_call" or rec.get("ok") is not True:
                        continue
                    tool_name = rec.get("tool")
                    rh_raw = rec.get("result_head") or ""
                    try:
                        rh = json.loads(rh_raw) if isinstance(rh_raw, str) else rh_raw
                    except (ValueError, TypeError):
                        rh = {}
                    if not isinstance(rh, dict):
                        rh = {}
                    if tool_name == "run_pathscan":
                        raw_args = rec.get("args") if "args" in rec else rec.get("arguments")
                        if isinstance(raw_args, str):
                            try:
                                args_obj = json.loads(raw_args)
                            except (ValueError, TypeError):
                                args_obj = {}
                        else:
                            args_obj = raw_args
                        if not isinstance(args_obj, dict):
                            args_obj = {}
                        base_u = str(args_obj.get("base_url") or rec.get("url") or "").strip()
                        ps_origin = contracts.url_origin(base_u) or ""
                        ps_actor = str(rec.get("observed_by") or rec.get("identity_used") or "unknown")
                        for hit_p, hit_st, hit_len in _parse_pathscan_hits_from_head(rh_raw, rh):
                            norm_p = contracts.url_path(hit_p)
                            if not norm_p:
                                continue
                            slot = out.setdefault((ps_origin, "GET", norm_p), _new_l0_shadow_slot())
                            slot["from_pathscan"] = True
                            slot["actor_statuses"].setdefault(ps_actor, set()).add(hit_st)
                            if isinstance(hit_len, int) and not isinstance(hit_len, bool) and hit_len > 0 and slot["resp_len"] is None:
                                slot["resp_len"] = hit_len
                        continue
                    if tool_name != "http_request":
                        continue
                    m = str(rec.get("method") or "GET").upper()
                    if m not in _HTTP_METHODS:
                        continue
                    rec_url = rec.get("url") or ""
                    u_origin = contracts.url_origin(rec_url) or ""
                    path = contracts.url_path(rec_url)
                    note_s = str(rec.get("note") or "")
                    is_ps_note = ("预扫" in note_s) or ("pathscan" in note_s.lower())
                    st = rh.get("status")
                    if not isinstance(st, int) or isinstance(st, bool):
                        if is_ps_note:
                            slot = out.setdefault((u_origin, m, path), _new_l0_shadow_slot())
                            slot["from_pathscan"] = True
                        continue
                    slot = out.setdefault((u_origin, m, path), _new_l0_shadow_slot())
                    if is_ps_note:
                        slot["from_pathscan"] = True
                    raw_rlen = rh.get("length")
                    if isinstance(raw_rlen, int) and not isinstance(raw_rlen, bool) and raw_rlen > 0 and slot["resp_len"] is None:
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
                        try:
                            jv = json.loads(b)
                            if isinstance(jv, dict):
                                slot["json_keys"].update(str(k) for k in jv.keys())
                            elif isinstance(jv, list) and jv and isinstance(jv[0], dict):
                                slot["json_keys"].update(str(k) for k in jv[0].keys())
                        except ValueError:
                            pass
                    if isinstance(rh.get("parent_list_rows"), list) and rh["parent_list_rows"] and isinstance(rh["parent_list_rows"][0], dict):
                        slot["json_keys"].update(str(k) for k in rh["parent_list_rows"][0].keys())
                    if (200 <= st < 300) or st in (401, 403):
                        ct = str(rh.get("content_type") or "").split(";", 1)[0].strip().lower()
                        ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
                        raw_body = ev_body or (b if isinstance(b, str) else "")
                        if raw_body and slot.get("norm_body_len") is None:
                            norm_raw = re.sub(r"\s+", " ", raw_body).strip()
                            slot["norm_body_len"] = len(norm_raw.encode("utf-8"))
                            if not slot.get("norm_body_sig"):
                                slot["norm_body_sig"] = _l1_redact_text(norm_raw[:240])
                        is_html_body = ("html" in ct) or (not ct and bool(raw_body) and raw_body.lstrip().startswith("<"))
                        if is_html_body and raw_body:
                            if not slot["page_text"]:
                                slot["page_text"] = contracts.extract_html_visible_summary(
                                    raw_body, max_chars=180, redact_fn=_l1_redact_text,
                                )
                            if not slot["form_labels"] and "<" in raw_body:
                                slot["form_labels"] = contracts.extract_html_form_labels(
                                    raw_body, max_fields=6, max_label_chars=64, redact_fn=_l1_redact_text,
                                )
                        for cn in _extract_set_cookie_names(rec.get("resp_headers")):
                            slot["cookie_names"].add(cn)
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
    ep_origin = contracts.url_origin(url) or ""
    path = contracts.url_path(url)
    method = str(ep.get("method") or "GET").upper()

    obs = None
    if isinstance(l0_obs, dict):
        if any(k in l0_obs for k in ("actor_statuses", "json_keys", "completeness")):
            obs = l0_obs
        else:
            obs = l0_obs.get((ep_origin, method, path)) or l0_obs.get((method, path)) or l0_obs.get(path)

    q_params = contracts.sanitize_param_names(ep.get("query_params") or (), max_items=32)
    b_params = contracts.sanitize_param_names(ep.get("body_params") or (), max_items=32)
    p_params = contracts.sanitize_param_names(ep.get("path_params") or (), max_items=32)
    raw_params = contracts.sanitize_param_names(ep.get("params") or (), max_items=32)
    _gql_ep = ep.get("graphql_op") if isinstance(ep.get("graphql_op"), dict) else {}
    _leaf_ptrs = ep.get("body_leaf_pointers") or _gql_ep.get("leaf_pointers") or []
    leaf_params = contracts.body_leaf_param_names(_leaf_ptrs, max_items=32)
    try:
        url_q = contracts.sanitize_param_names(
            contracts.extract_named_query_keys(urllib.parse.urlsplit(url).query),
            max_items=32,
        )
    except ValueError:
        url_q = []
    all_params = list(dict.fromkeys(raw_params + q_params + b_params + p_params + url_q + leaf_params))

    id_pos = contracts.id_positions(path)
    has_id = bool(id_pos)
    trail_id = contracts.trailing_id(path)
    subres_after_id = bool(contracts.segment_after_id(path))
    is_static = bool(contracts.STATIC_EXT_RE.search(path))
    is_root = (path == "/")
    is_write = method in _WRITE_METHODS

    ct = str(ep.get("content_type") or "").lower()
    json_like = bool(ep.get("json_like"))
    media = "json" if ("json" in ct or json_like) else ("xml" if "xml" in ct else ("html" if "html" in ct else ("other" if ct else "unknown")))

    actor_statuses = (obs or {}).get("actor_statuses") or ep.get("l0_actor_statuses") or {}
    json_keys = (obs or {}).get("json_keys") or ep.get("l0_response_json_keys") or []
    comp = (obs or {}).get("completeness") or ep.get("l0_completeness") or ("unknown" if ep.get("status") is None else "partial")

    flat_statuses = {st for sts in actor_statuses.values() for st in (sts if isinstance(sts, (list, set, tuple)) else [sts])}
    if isinstance(ep.get("status"), int):
        flat_statuses.add(ep["status"])
    actors_200 = sum(1 for sts in actor_statuses.values() if 200 in (sts if isinstance(sts, (list, set, tuple)) else [sts]))
    has_200 = 200 in flat_statuses or any(200 <= s < 300 for s in flat_statuses)
    has_deny = bool(flat_statuses & {401, 403})
    has_5xx = any(s >= 500 for s in flat_statuses)

    js_sig = ep.get("js_signals") if isinstance(ep.get("js_signals"), dict) else {}
    has_js_creds = bool(js_sig.get("has_credentials"))
    has_js_storage = bool(js_sig.get("storage_keys"))
    has_js_internal = bool(js_sig.get("internal_routes_count"))
    has_file_input = bool(ep.get("has_file_input"))

    f_refs = [f"method:{method}", f"media:{media}", f"completeness:{comp}"]
    if all_params:
        f_refs.append(f"params:any({len(all_params)})")
    if has_id:
        f_refs.append("path:id_segment")
    if subres_after_id:
        f_refs.append("path:subresource_after_id")
    if is_static:
        f_refs.append("path:static_asset")
    if has_js_creds:
        f_refs.append("js:credentials")
    if has_js_storage:
        f_refs.append("js:client_storage")
    if has_js_internal:
        f_refs.append("js:internal_routes")
    if has_file_input:
        f_refs.append("form:file_upload")
    if has_200 and has_deny:
        f_refs.append("actor_boundary:200_vs_deny")
    elif actors_200 >= 2:
        f_refs.append("actor_boundary:multi_actor_200")
    elif has_deny:
        f_refs.append("actor_boundary:auth_gated")

    score = 0.0
    if is_write:
        score += 2.2
    if all_params:
        score += 2.5 + (0.5 if len(all_params) > 1 else 0.0)
    if has_id:
        score += 1.8
    if trail_id or subres_after_id:
        score += 0.8
    if has_200 and has_deny:
        score += 2.6
    elif actors_200 >= 2:
        score += 1.4
    elif has_deny:
        score += 1.0
    if media == "json":
        score += 0.9 + (0.5 if len(json_keys) >= 2 else 0.0)
    elif media in ("xml", "html") and not is_root and not is_static:
        score += 0.8
    if has_5xx:
        score += 2.0
    if ep.get("source") == "discovered":
        score += 1.5
    if has_js_creds:
        score += 4.5
    if has_js_storage:
        score += 2.5
    if has_js_internal:
        score += 1.5
    if has_file_input:
        score += 2.0
    if is_static and not all_params and not _SENSITIVE_EXT_RE.search(path) and not (has_js_creds or has_js_storage or has_js_internal):
        score -= 3.0
    if is_root and not all_params:
        score -= 1.0

    return {
        "method": method,
        "score": round(score, 4),
        "feature_refs": f_refs,
        "actor_statuses": actor_statuses,
        "json_keys": list(json_keys),
        "all_params": all_params,
        "has_5xx": has_5xx,
        "media": media,
    }


def _build_l0_provenance_index(rundir, endpoints=None):
    batch = os.path.abspath(rundir)
    ep_path = os.path.join(rundir, state.FILES["l0"])
    line_ranges = l0_recon._json_array_line_ranges(ep_path)
    if endpoints is None:
        endpoints = state.read(rundir, "l0") or []
    index = {}
    for idx, ep in enumerate(endpoints):
        if not isinstance(ep, dict):
            continue
        full_url = str(ep.get("url") or "")
        if not full_url:
            continue
        origin = l0_recon._normalize_origin(full_url)
        method = str(ep.get("method") or "GET").upper()
        if idx < len(line_ranges):
            s_line, e_line, _, _ = line_ranges[idx]
            source_ref = "l0_endpoints.json#L%d-L%d" % (s_line, e_line)
        else:
            source_ref = "l0_endpoints.json#[%d]" % idx
        index.setdefault((batch, origin, method, full_url), []).append((ep, source_ref))
    return index


def _extract_observed_by(ep):
    if isinstance(ep, dict):
        for k in ("observed_by", "identity"):
            val = ep.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()
        m = _OBSERVED_BY_RE.search(str(ep.get("note") or ""))
        if m:
            return m.group(1)
    return None


def _select_query_param(full_url):
    try:
        query = urllib.parse.urlsplit(full_url or "").query
    except ValueError:
        return None, None
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=False)
    if not pairs:
        return None, None
    for k, v in pairs:
        if k.lower() in l0_recon._TENANT_CLAIM_KEYS and v.strip():
            return k, v.strip()
    for k, v in pairs:
        if v.strip():
            return k, v.strip()
    return None, None


def resolve_task_provenance(rundir, method, url, *, l0_index=None, auth_tenants=None, auth_data=None):
    if not rundir or not url:
        return None
    full_url = str(url)
    origin = l0_recon._normalize_origin(full_url)
    meth = str(method or "GET").upper()
    if l0_index is None:
        l0_index = _build_l0_provenance_index(rundir)
    matches = l0_index.get((os.path.abspath(rundir), origin, meth, full_url)) or []
    if not matches:
        return None
    if auth_tenants is None or auth_data is None:
        loaded_tenants, loaded_auth = l0_recon.load_account_tenants(rundir, origin=origin)
        if auth_tenants is None:
            auth_tenants = loaded_tenants
        if auth_data is None:
            auth_data = loaded_auth
    elif origin and isinstance(auth_data, dict):
        auth_tenants = {k: v for k, v in auth_tenants.items() if not v.get("origin") or v.get("origin") == origin}

    chosen_ep, chosen_ref, chosen_obs = None, None, None
    for ep, sref in matches:
        obs = _extract_observed_by(ep)
        if chosen_ep is None or (obs and not chosen_obs) or (ep.get("status") == 200 and chosen_ep.get("status") != 200):
            chosen_ep, chosen_ref, chosen_obs = ep, sref, obs

    param, value = _select_query_param(full_url)
    if param is None and not chosen_obs:
        return None

    acct = (auth_tenants or {}).get(chosen_obs) if chosen_obs else None
    prov = {
        "param": param,
        "value": value,
        "observed_by": chosen_obs,
        "source_ref": chosen_ref,
        "source_identity_team": acct.get("team") if isinstance(acct, dict) else None,
    }
    if chosen_ep.get("from_log"):
        prov["from_log"] = chosen_ep["from_log"]
    if isinstance(acct, dict):
        if acct.get("echo_ref"):
            prov["source_identity_team_ref"] = acct["echo_ref"]
        elif acct.get("source_ref"):
            prov["source_identity_team_ref"] = acct["source_ref"]
        if acct.get("claims_ref"):
            prov["source_identity_claims_ref"] = acct["claims_ref"]
        if acct.get("cross_check"):
            prov["source_identity_cross_check"] = acct["cross_check"]
    return prov


def build_endpoint_dossier(rundir, endpoints, *, l0_obs=None, auth_cap=None, headers_data=None):
    """构建压缩端点档案卡片，分配稳定短编号 E001..En 与同族父 GET 关联。"""
    dossier = []
    by_code = {}
    by_method_url = {}
    get_by_path = {}

    explicit_non_get_paths: set[tuple[str, str]] = set()
    for _ep in endpoints or ():
        if not isinstance(_ep, dict):
            continue
        _u = str(_ep.get("url") or "").strip()
        if not _u or (_ep.get("template") and _ep.get("status") is None) or contracts.has_placeholders(_u):
            continue
        _m, _sk = _effective_method(_ep)
        if not _sk and _m in _WRITE_METHODS and _ep.get("status") not in (404, 405):
            explicit_non_get_paths.add((contracts.url_origin(_u) or "", contracts.url_path(_u)))

    cleaned = []
    for ep in endpoints or ():
        if not isinstance(ep, dict):
            continue
        url = str(ep.get("url") or "").strip()
        if not url or (ep.get("template") and ep.get("status") is None) or contracts.has_placeholders(url):
            continue
        method, skip = _effective_method(ep)
        if skip:
            continue
        path = contracts.url_path(url)
        if method == "GET" and ep.get("status") == 405 and (contracts.url_origin(url) or "", path) in explicit_non_get_paths:
            continue
        if contracts.STATIC_EXT_RE.search(path) and not _SENSITIVE_EXT_RE.search(path) and not path.lower().endswith((".js", ".mjs", ".map")):
            if not urllib.parse.urlsplit(url).query and not ep.get("params"):
                continue
        feat = extract_observation_features(dict(ep, method=method), l0_obs=l0_obs)
        cleaned.append((ep, url, method, path, feat))

    seen = {}
    for ep, url, method, path, feat in cleaned:
        k = (method, url)
        if k not in seen or (ep.get("status") == 200 and seen[k][0].get("status") != 200):
            seen[k] = (ep, url, method, path, feat)

    ordered = sorted(seen.values(), key=lambda x: (-x[4]["score"], x[3], x[2], x[1]))
    for idx, (ep, url, method, path, feat) in enumerate(ordered, 1):
        code = f"E{idx:03d}"
        rc = contracts.build_request_contract(ep, method=method)
        tags = list(feat["feature_refs"])
        if any(k.lower() in _ID_QUERY_KEYS for k in rc["query_params"]):
            tags.append("id_query")
        if _SENSITIVE_EXT_RE.search(path):
            tags.append("sensitive_ext")
        if path.endswith("/") or ep.get("is_autoindex"):
            tags.append("dir_like")
        origin = contracts.url_origin(url) or ""
        item = {
            "code": code,
            "ep": ep,
            "url": url,
            "origin": origin,
            "path": path,
            "method": method,
            "status": ep.get("status"),
            "contract": rc,
            "feat": feat,
            "tags": tags,
            "parent_get_code": None,
            "display_get_code": None,
        }
        if method in _WRITE_METHODS and _endpoint_csrf_applicable(item, auth_cap):
            if not any(k.lower() in _CSRF_TOKEN_PARAMS for k in rc["body_params"] + rc["query_params"]):
                tags.append("cookie_write_no_csrf")
        dossier.append(item)
        by_code[code] = item
        by_method_url[(method, url)] = item
        if method in ("GET", "VIEW") and origin and (origin, path) not in get_by_path:
            get_by_path[(origin, path)] = item

    # 关联同源父 GET 端点与同源 HTML 展示页（供状态回读与存储型 XSS 回读，严禁跨源串配）
    html_pages_by_origin = {}
    for g in dossier:
        if g["method"] in ("GET", "VIEW") and g["origin"] and (g["feat"]["media"] != "json" or g["method"] == "VIEW"):
            if not contracts.STATIC_EXT_RE.search(g["path"]):
                html_pages_by_origin.setdefault(g["origin"], []).append(g)

    for item in dossier:
        segs = [s for s in item["path"].split("/") if s]
        cands = []
        if len(segs) >= 2:
            cands.append("/" + "/".join(segs[:-1]))
        if len(segs) >= 3 and contracts.ID_SEG_RE.match(segs[-2]):
            cands.append("/" + "/".join(segs[:-2]))
        if len(segs) >= 1 and item["method"] in _WRITE_METHODS:
            cands.append("/" + "/".join(segs))
        item_origin = item.get("origin") or (contracts.url_origin(item["url"]) or "")
        if not item_origin:
            continue
        for cp in cands:
            pg = get_by_path.get((item_origin, cp))
            if pg and pg["code"] != item["code"]:
                item["parent_get_code"] = pg["code"]
                break
        if item["method"] in _WRITE_METHODS:
            # 1) 优先匹配表单来源页（L0 采集的 form_page）
            fp_url = item["ep"].get("form_page")
            if isinstance(fp_url, str) and fp_url and contracts.url_origin(fp_url) == item_origin:
                fp_pg = get_by_path.get((item_origin, contracts.url_path(fp_url)))
                if fp_pg and fp_pg["code"] != item["code"]:
                    item["display_get_code"] = fp_pg["code"]
            # 2) 若父 GET 本身是非 JSON HTML 页，直接复用
            if item["display_get_code"] is None and item["parent_get_code"]:
                pg_obj = by_code.get(item["parent_get_code"])
                if pg_obj and (pg_obj["feat"]["media"] != "json" or pg_obj["method"] == "VIEW"):
                    item["display_get_code"] = pg_obj["code"]
            # 3) 跨前缀匹配同源 HTML 展示页（共享对象 ID 段，或共享末段资源名如 /api/v2/feedback ↔ /feedback）
            if item["display_get_code"] is None:
                item_ids = {s for s in segs if contracts.looks_like_object_id(s)}
                leaf_seg = next((s.lower() for s in reversed(segs) if not contracts.looks_like_object_id(s)), "")
                best_html = None
                for hp in html_pages_by_origin.get(item_origin, ()):
                    if hp["code"] == item["code"]:
                        continue
                    h_segs = [s for s in hp["path"].split("/") if s]
                    if not h_segs:
                        continue
                    h_ids = {s for s in h_segs if contracts.looks_like_object_id(s)}
                    if item_ids and (item_ids & h_ids):
                        best_html = hp
                        break
                    if leaf_seg and len(leaf_seg) >= 3 and h_segs[-1].lower() == leaf_seg:
                        best_html = hp
                if best_html is not None:
                    item["display_get_code"] = best_html["code"]

    # 构建同源页面直接关联资源索引（利用 L0 已采集的 ep["from"]，纯拓扑关系、零路径词表）
    same_origin_links: dict[tuple[str, str], list[str]] = {}
    for ep in endpoints or ():
        if not isinstance(ep, dict):
            continue
        ep_u = str(ep.get("url") or "").strip()
        ep_from = str(ep.get("from") or "").strip()
        if not ep_u or not ep_from or contracts.has_placeholders(ep_u):
            continue
        st = ep.get("status")
        if isinstance(st, int) and not isinstance(st, bool) and st == 404:
            continue
        ep_orig = contracts.url_origin(ep_u) or ""
        from_orig = contracts.url_origin(ep_from) or ""
        if not ep_orig or ep_orig != from_orig:
            continue
        ep_p = contracts.url_path(ep_u)
        from_p = contracts.url_path(ep_from)
        if not ep_p or ep_p == from_p or _L1_LINK_ASSET_SKIP_RE.search(ep_p):
            continue
        decl_p = str(ep.get("declared_path") or "").strip()
        is_in_page_ref = bool(decl_p) and not decl_p.lower().startswith(("http://", "https://"))
        ct_l = str(ep.get("content_type") or "").split(";", 1)[0].strip().lower()
        if "xml" in ct_l or ep_p.lower().endswith((".xml", ".xsd", ".wsdl")):
            m_tag = "xml"
        elif "json" in ct_l or ep_p.lower().endswith(".json"):
            m_tag = "json"
        elif ct_l.startswith("text/plain") or ep_p.lower().endswith(".txt"):
            m_tag = "text"
        elif "html" in ct_l:
            continue
        elif ct_l:
            m_tag = ct_l.split("/", 1)[-1][:16]
        else:
            continue
        ref_s = f"{ep_p}({m_tag})"
        bucket = same_origin_links.setdefault((from_orig, from_p), [])
        entry = (0 if is_in_page_ref else 1, ref_s)
        if entry not in bucket:
            bucket.append(entry)
    for k_lk in same_origin_links:
        dedup_links: list[str] = []
        for _prio, r_s in sorted(same_origin_links[k_lk]):
            if r_s not in dedup_links:
                dedup_links.append(r_s)
                if len(dedup_links) >= 4:
                    break
        same_origin_links[k_lk] = dedup_links

    # 从 l0_headers.json 提取同源 Set-Cookie 键名（仅名称，不含原值）
    hdr_cookie_origin = ""
    hdr_cookie_names: list[str] = []
    if isinstance(headers_data, dict):
        hdr_cookie_origin = contracts.url_origin(str(headers_data.get("base") or "")) or ""
        for ptr in (headers_data.get("set_cookie_pointers") or ()):
            if not isinstance(ptr, dict):
                continue
            raw_cns = []
            if isinstance(ptr.get("cookie_names"), list):
                raw_cns.extend(ptr["cookie_names"])
            for sk in ("cookie_name", "name"):
                if ptr.get(sk):
                    raw_cns.append(ptr[sk])
            for raw_cn in raw_cns:
                clean_cn = contracts.sanitize_param_names([str(raw_cn or "").strip()], max_items=1)
                if clean_cn and clean_cn[0] not in hdr_cookie_names and len(hdr_cookie_names) < 6:
                    hdr_cookie_names.append(clean_cn[0])

    # 为每个 dossier 条目挂载只读通用页面上下文（ui / labels / links / cookies），绝不跨 origin 串配
    obs_map = l0_obs if isinstance(l0_obs, dict) else {}
    for item in dossier:
        item_origin = item.get("origin") or ""
        item_path = item.get("path") or "/"
        item_method = item.get("method") or "GET"
        ep_obj = item.get("ep") if isinstance(item.get("ep"), dict) else {}

        obs_cands = [(item_origin, item_method, item_path)]
        link_paths = [item_path]
        fp_u = ep_obj.get("form_page")
        if isinstance(fp_u, str) and fp_u.strip() and item_origin and contracts.url_origin(fp_u) == item_origin:
            fp_p = contracts.url_path(fp_u)
            if fp_p:
                obs_cands.append((item_origin, "GET", fp_p))
                if fp_p not in link_paths:
                    link_paths.append(fp_p)
        for ref_k in ("display_get_code", "parent_get_code"):
            ref_code = item.get(ref_k)
            ref_it = by_code.get(ref_code) if ref_code else None
            if isinstance(ref_it, dict) and ref_it.get("origin") == item_origin:
                rp = ref_it.get("path") or ""
                if rp:
                    obs_cands.append((item_origin, "GET", rp))
                    if item_method in _WRITE_METHODS and rp not in link_paths:
                        link_paths.append(rp)
        if item_method in _WRITE_METHODS:
            obs_cands.append((item_origin, "GET", item_path))

        page_text = ""
        norm_body_sig = ""
        form_labels: dict[str, str] = {}
        cookie_names: list[str] = []
        for ok in obs_cands:
            ob = obs_map.get(ok)
            if not isinstance(ob, dict):
                continue
            if not page_text and isinstance(ob.get("page_text"), str) and ob["page_text"].strip():
                page_text = ob["page_text"].strip()
            if not norm_body_sig and isinstance(ob.get("norm_body_sig"), str) and ob["norm_body_sig"].strip():
                norm_body_sig = ob["norm_body_sig"].strip()
            if not form_labels and isinstance(ob.get("form_labels"), dict) and ob["form_labels"]:
                form_labels = dict(ob["form_labels"])
            for cn in (ob.get("cookie_names") or ()):
                if isinstance(cn, str) and cn and cn not in cookie_names and len(cookie_names) < 4:
                    cookie_names.append(cn)

        if not cookie_names and hdr_cookie_names and item_path in _DEFAULT_HOME_PATHS:
            if not hdr_cookie_origin or hdr_cookie_origin == item_origin:
                cookie_names = hdr_cookie_names[:4]

        rc_params = list(item["contract"].get("query_params") or ()) + list(item["contract"].get("body_params") or ())
        if form_labels and rc_params:
            matched_lbls = {k: form_labels[k] for k in rc_params if k in form_labels}
            if matched_lbls:
                form_labels = matched_lbls
        elif not rc_params:
            form_labels = {}

        linked_refs: list[str] = []
        if item_origin:
            for lp in link_paths:
                for lr in same_origin_links.get((item_origin, lp), ()):
                    if lr not in linked_refs and len(linked_refs) < 4:
                        linked_refs.append(lr)

        item["page_ctx"] = {
            "page_text": page_text,
            "norm_body_sig": norm_body_sig,
            "form_labels": dict(list(form_labels.items())[:4]),
            "linked_refs": linked_refs,
            "cookie_names": cookie_names[:4],
        }

    if l1_dedup_index_alias_enabled():
        dossier, by_code, by_method_url = _dedup_default_index_aliases(
            dossier, by_code, by_method_url, obs_map=obs_map,
        )
    if l1_fold_pathscan_noise_enabled():
        dossier, by_code, by_method_url = _fold_homogeneous_pathscan_noise(
            dossier, by_code, by_method_url, obs_map=obs_map,
        )

    return dossier, by_code, by_method_url


_DEFAULT_INDEX_DOCS = frozenset({
    "index.php", "index.html", "index.htm", "index.asp", "index.aspx", "index.jsp",
})
_ORGANIC_REF_ASSET_RE = re.compile(r"\.(?:m?js|map|json|ya?ml|wsdl|xsd)\Z", re.I)


def l1_dedup_index_alias_enabled() -> bool:
    """回滚开关：是否折叠同目录默认文档等价别名（如 / 与 /index.php），FX_L1_DEDUP_INDEX_ALIAS=0 关闭。"""
    return os.environ.get("FX_L1_DEDUP_INDEX_ALIAS", "1").strip() != "0"


def l1_fold_pathscan_noise_enabled() -> bool:
    """回滚开关：是否按「同父目录 + 同状态码 + ±5% 响应长度」折叠同构 pathscan 错误壳页（FX_L1_FOLD_PATHSCAN_NOISE=0 关闭）。"""
    return os.environ.get("FX_L1_FOLD_PATHSCAN_NOISE", "1").strip() != "0"


def _pathscan_fold_min_group() -> int:
    raw = os.environ.get("FX_L1_PATHSCAN_FOLD_MIN_GROUP", "4").strip()
    try:
        return max(3, int(raw))
    except ValueError:
        return 4


def _pathscan_fold_keep() -> int:
    raw = os.environ.get("FX_L1_PATHSCAN_FOLD_KEEP", "2").strip()
    try:
        return max(1, min(4, int(raw)))
    except ValueError:
        return 2


def l1_blackboard_floor_enabled() -> bool:
    """回滚开关：是否启用基于同源黑板与 D0 画像的 L1 结构保底（FX_L1_BLACKBOARD_FLOOR=0 关闭）。"""
    return os.environ.get("FX_L1_BLACKBOARD_FLOOR", "1").strip() != "0"


_GENERIC_AUTH_GATE_TEXT_RE = re.compile(
    r"(?:logged\s+in\s+as\b|current\s+role\b|regular\s+user\b|guest\s+(?:user|mode|account)\b|"
    r"not\s+(?:an?\s+)?admin(?:istrator)?\b|admin(?:istrator)?\s+(?:only|access|privileges?|required)\b|"
    r"access\s+denied\b|permission\s+denied\b|unauthorized\s+access\b|仅限管理员|权限不足|未授权访问)",
    re.I,
)
_GENERIC_AUTH_DENY_LOGIN_RE = re.compile(
    r"(?:login\s+required\b|please\s+(?:log\s*in|sign\s*in)\b|请先登录)",
    re.I,
)


def _index_alias_parent_dir(path: str) -> str | None:
    p = str(path or "").strip()
    if not p.startswith("/") or p.endswith("/"):
        return None
    base = os.path.basename(p).lower()
    if base not in _DEFAULT_INDEX_DOCS:
        return None
    parent = os.path.dirname(p).rstrip("/")
    return (parent + "/") if parent else "/"


def _contracts_equivalent_for_alias(rc_a: dict, rc_b: dict) -> bool:
    return (
        set(rc_a.get("query_params") or ()) == set(rc_b.get("query_params") or ())
        and set(rc_a.get("body_params") or ()) == set(rc_b.get("body_params") or ())
        and set(rc_a.get("file_fields") or ()) == set(rc_b.get("file_fields") or ())
        and bool(rc_a.get("has_file_input")) == bool(rc_b.get("has_file_input"))
        and dict(rc_a.get("form_defaults") or {}) == dict(rc_b.get("form_defaults") or {})
    )


def _dedup_default_index_aliases(dossier, by_code, by_method_url, *, obs_map: dict):
    """在确认同目录 `/` 与 `/index.php`（或 `index.html`）状态码、合同及归一化正文指纹一致时折叠至规范目录端点。"""
    if len(dossier) < 2:
        return dossier, by_code, by_method_url
    plain_items: dict[tuple[str, str, str], dict] = {}
    for it in dossier:
        orig = it.get("origin") or ""
        _sp = urllib.parse.urlsplit(str(it.get("url") or ""))
        if not orig or _sp.query or _sp.fragment:
            continue
        key = (orig, it["method"], it["path"])
        if key not in plain_items:
            plain_items[key] = it

    verified_dir_pairs: set[tuple[str, str, str]] = set()
    for (orig, meth, path), idx_it in plain_items.items():
        if meth != "GET":
            continue
        dir_p = _index_alias_parent_dir(path)
        if not dir_p:
            continue
        dir_it = plain_items.get((orig, "GET", dir_p))
        if dir_it is None:
            continue
        st_d, st_i = dir_it.get("status"), idx_it.get("status")
        if not (isinstance(st_d, int) and not isinstance(st_d, bool) and st_d == st_i):
            continue
        if bool(dir_it["ep"].get("is_autoindex")) != bool(idx_it["ep"].get("is_autoindex")):
            continue
        if not _contracts_equivalent_for_alias(dir_it["contract"], idx_it["contract"]):
            continue
        if dir_it["feat"].get("json_keys") != idx_it["feat"].get("json_keys"):
            continue
        obs_d = obs_map.get((orig, "GET", dir_p)) if isinstance(obs_map, dict) else None
        obs_i = obs_map.get((orig, "GET", path)) if isinstance(obs_map, dict) else None
        obs_d = obs_d if isinstance(obs_d, dict) else {}
        obs_i = obs_i if isinstance(obs_i, dict) else {}

        ptext_d = str((dir_it.get("page_ctx") or {}).get("page_text") or obs_d.get("norm_body_sig") or "").strip()
        ptext_i = str((idx_it.get("page_ctx") or {}).get("page_text") or obs_i.get("norm_body_sig") or "").strip()
        len_d = obs_d.get("norm_body_len")
        if not isinstance(len_d, int) or isinstance(len_d, bool):
            raw_ld = dir_it["ep"].get("length")
            len_d = raw_ld if isinstance(raw_ld, int) and not isinstance(raw_ld, bool) else None
        len_i = obs_i.get("norm_body_len")
        if not isinstance(len_i, int) or isinstance(len_i, bool):
            raw_li = idx_it["ep"].get("length")
            len_i = raw_li if isinstance(raw_li, int) and not isinstance(raw_li, bool) else None

        has_text_pair = bool(ptext_d and ptext_i)
        has_len_pair = (isinstance(len_d, int) and len_d > 0 and isinstance(len_i, int) and len_i > 0)
        # 严禁在缺少正文摘要/签名比对时仅凭 pathscan 的响应长度相近盲折端点
        if not has_text_pair or ptext_d != ptext_i:
            continue
        if has_len_pair and abs(len_d - len_i) > 16:
            continue
        verified_dir_pairs.add((orig, dir_p, path))

    if not verified_dir_pairs:
        return dossier, by_code, by_method_url

    drop_codes: dict[str, str] = {}
    for orig, dir_p, idx_p in sorted(verified_dir_pairs):
        methods_present = {
            meth for (o_k, meth, p_k) in plain_items
            if o_k == orig and p_k == idx_p and (orig, meth, dir_p) in plain_items
        }
        for meth in methods_present:
            canon_it = plain_items[(orig, meth, dir_p)]
            dup_it = plain_items[(orig, meth, idx_p)]
            if canon_it.get("status") != dup_it.get("status"):
                continue
            if not _contracts_equivalent_for_alias(canon_it["contract"], dup_it["contract"]):
                continue
            if meth != "GET":
                obs_cd = obs_map.get((orig, meth, dir_p)) if isinstance(obs_map, dict) else None
                obs_ci = obs_map.get((orig, meth, idx_p)) if isinstance(obs_map, dict) else None
                if isinstance(obs_cd, dict) and isinstance(obs_ci, dict):
                    sig_cd = str(obs_cd.get("norm_body_sig") or "").strip()
                    sig_ci = str(obs_ci.get("norm_body_sig") or "").strip()
                    if (sig_cd or sig_ci) and sig_cd != sig_ci:
                        continue
                    lcd, lci = obs_cd.get("norm_body_len"), obs_ci.get("norm_body_len")
                    if isinstance(lcd, int) and isinstance(lci, int) and abs(lcd - lci) > 16:
                        continue
            c_ctx = canon_it.get("page_ctx") if isinstance(canon_it.get("page_ctx"), dict) else {}
            d_ctx = dup_it.get("page_ctx") if isinstance(dup_it.get("page_ctx"), dict) else {}
            for lk_key, lim in (("linked_refs", 4), ("cookie_names", 4)):
                merged_l = list(c_ctx.get(lk_key) or [])
                for v_l in (d_ctx.get(lk_key) or ()):
                    if v_l not in merged_l and len(merged_l) < lim:
                        merged_l.append(v_l)
                c_ctx[lk_key] = merged_l
            if not c_ctx.get("form_labels") and d_ctx.get("form_labels"):
                c_ctx["form_labels"] = dict(d_ctx["form_labels"])
            drop_codes[dup_it["code"]] = canon_it["code"]

    if not drop_codes:
        return dossier, by_code, by_method_url

    kept_dossier = []
    new_by_code = {}
    new_by_method_url = {}
    for it in dossier:
        if it["code"] in drop_codes:
            continue
        for ref_k in ("parent_get_code", "display_get_code"):
            rc_val = it.get(ref_k)
            if rc_val in drop_codes:
                mapped = drop_codes[rc_val]
                it[ref_k] = mapped if mapped != it["code"] else None
        kept_dossier.append(it)
        new_by_code[it["code"]] = it
        new_by_method_url[(it["method"], it["url"])] = it
    return kept_dossier, new_by_code, new_by_method_url


def _resolve_item_resp_len(item: dict, obs: dict) -> int | None:
    for cand in (
        obs.get("resp_len"),
        obs.get("norm_body_len"),
        (item.get("ep") or {}).get("length") if isinstance(item.get("ep"), dict) else None,
        (item.get("ep") or {}).get("content_length") if isinstance(item.get("ep"), dict) else None,
    ):
        if isinstance(cand, int) and not isinstance(cand, bool) and cand > 0:
            return cand
    return None


def _is_pathscan_noise_candidate(item: dict, obs: dict) -> tuple[bool, int | None, int | None]:
    """判定端点是否为纯词表盲扫命中且无有机引用/参数/多角色分化的只读候选。"""
    if not isinstance(item, dict) or item.get("method") != "GET":
        return False, None, None
    path = str(item.get("path") or "")
    if not path or path == "/" or path.endswith("/"):
        return False, None, None
    ep = item.get("ep") if isinstance(item.get("ep"), dict) else {}
    if ep.get("is_autoindex") or ep.get("has_file_input") or ep.get("form_page") or ep.get("dynamic_sources"):
        return False, None, None
    rc = item.get("contract") if isinstance(item.get("contract"), dict) else {}
    if rc.get("has_file_input") or rc.get("query_params") or rc.get("body_params") or rc.get("path_params"):
        return False, None, None
    feat = item.get("feat") if isinstance(item.get("feat"), dict) else {}
    if feat.get("all_params"):
        return False, None, None
    raw_url = str(item.get("url") or "")
    try:
        sp = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return False, None, None
    if sp.query or sp.fragment:
        return False, None, None

    # 有机引用保护：来自页面/路由表提取的相对路径，或来自 JS/OpenAPI/契约资产的路由绝不参与噪声折叠
    decl = str(ep.get("declared_path") or "").strip()
    if decl and not decl.lower().startswith(("http://", "https://", "ws://", "wss://")):
        return False, None, None
    ep_from = str(ep.get("from") or "").strip()
    from_path = contracts.url_path(ep_from) if ep_from else ""
    if from_path and _ORGANIC_REF_ASSET_RE.search(from_path):
        return False, None, None

    note_s = str(ep.get("note") or "")
    is_ps = bool(
        obs.get("from_pathscan")
        or str(ep.get("source") or "").strip().lower() == "pathscan"
        or ("预扫" in note_s)
        or ("pathscan" in note_s.lower())
    )
    if not is_ps:
        return False, None, None

    # 跨身份状态分化保护（例如匿名 401 但已登录身份 200 的真实受保护 API 绝不折叠）
    actor_sts = feat.get("actor_statuses") if isinstance(feat.get("actor_statuses"), dict) else {}
    flat_sts = set()
    for sts in actor_sts.values():
        for st_v in (sts if isinstance(sts, (list, tuple, set)) else (sts,)):
            if isinstance(st_v, int) and not isinstance(st_v, bool):
                flat_sts.add(st_v)
    item_st = item.get("status")
    if isinstance(item_st, int) and not isinstance(item_st, bool):
        flat_sts.add(item_st)
    if len(flat_sts) != 1:
        return False, None, None
    only_status = next(iter(flat_sts))

    resp_len = _resolve_item_resp_len(item, obs)
    if resp_len is None:
        return False, None, None
    return True, only_status, resp_len


def _select_pathscan_cluster_reps(cluster_items: list[dict], keep_n: int) -> list[dict]:
    """按原 dossier 高分序保留 1..keep_n 个代表；若簇内同时含敏感扩展名与普通路径则优先各保 1 个。"""
    if len(cluster_items) <= keep_n:
        return list(cluster_items)
    chosen = [cluster_items[0]]
    if keep_n >= 2:
        first_is_sens = "sensitive_ext" in (cluster_items[0].get("tags") or ())
        for cand in cluster_items[1:]:
            cand_is_sens = "sensitive_ext" in (cand.get("tags") or ())
            if cand_is_sens != first_is_sens:
                chosen.append(cand)
                break
    for cand in cluster_items[1:]:
        if len(chosen) >= keep_n:
            break
        if cand not in chosen:
            chosen.append(cand)
    return chosen


def _fold_homogeneous_pathscan_noise(dossier, by_code, by_method_url, *, obs_map: dict):
    """按「同源 + 同父目录 + 同状态码 + 同 JSON 顶层键 + ±5% 响应长度」折叠同构 pathscan 错误壳页。"""
    min_group = _pathscan_fold_min_group()
    keep_n = _pathscan_fold_keep()
    if not isinstance(dossier, list) or len(dossier) < max(min_group, keep_n + 1):
        return dossier, by_code, by_method_url
    safe_obs_map = obs_map if isinstance(obs_map, dict) else {}

    buckets: dict[tuple, list[tuple[int, dict, int]]] = {}
    for idx, it in enumerate(dossier):
        if not isinstance(it, dict):
            continue
        orig = str(it.get("origin") or "")
        path = str(it.get("path") or "")
        obs = safe_obs_map.get((orig, "GET", path))
        if not isinstance(obs, dict):
            obs = safe_obs_map.get(("GET", path))
        if not isinstance(obs, dict):
            obs = {}
        ok_cand, st_num, rlen = _is_pathscan_noise_candidate(it, obs)
        if not ok_cand or st_num is None or rlen is None:
            continue
        parent_dir = os.path.dirname(path.rstrip("/")) or "/"
        feat = it.get("feat") if isinstance(it.get("feat"), dict) else {}
        jkeys = tuple(str(k) for k in (feat.get("json_keys") or ()))
        bkey = (orig, "GET", parent_dir, st_num, jkeys)
        buckets.setdefault(bkey, []).append((idx, it, rlen))

    if not buckets:
        return dossier, by_code, by_method_url

    drop_codes: dict[str, str] = {}
    folded_groups = 0
    for _bkey, rows in buckets.items():
        if len(rows) < min_group:
            continue
        # 按响应长度升序做有界中心 ±5% 区间聚类（簇首最小长度固定，区间半宽 <= 中心长度的 5%，杜绝链式漂移）
        clusters: list[list[tuple[int, dict, int]]] = []
        for idx, it, rlen in sorted(rows, key=lambda x: (x[2], x[0])):
            placed = False
            for cl in clusters:
                min_len = cl[0][2]
                max_span = max(2, int(round((min_len + rlen) * 0.05)))
                if (rlen - min_len) <= max_span:
                    cl.append((idx, it, rlen))
                    placed = True
                    break
            if not placed:
                clusters.append([(idx, it, rlen)])

        for cl in clusters:
            if len(cl) < min_group:
                continue
            # 恢复 dossier 原始优先级顺序挑选代表
            cl_ordered = [it for _idx, it, _rl in sorted(cl, key=lambda x: x[0])]
            reps = _select_pathscan_cluster_reps(cl_ordered, keep_n)
            if len(reps) >= len(cl_ordered):
                continue
            rep_codes = {r["code"] for r in reps}
            canon_rep = reps[0]
            folded_cnt = len(cl_ordered) - len(reps)
            canon_rep["folded_siblings"] = int(canon_rep.get("folded_siblings") or 0) + folded_cnt
            folded_groups += 1
            for cand in cl_ordered:
                if cand["code"] not in rep_codes:
                    drop_codes[cand["code"]] = canon_rep["code"]

    if os.environ.get("FX_L1_FOLD_STATIC_DIR_CLUSTER", "1").strip() != "0":
        for _bkey, rows in buckets.items():
            _orig_b, _method_b, _parent_dir, _st_num, _jkeys = _bkey
            if _method_b != "GET" or _parent_dir == "/" or _st_num != 200 or _jkeys != ():
                continue
            rem_items = [it for _idx, it, _rl in sorted(rows, key=lambda x: x[0]) if it["code"] not in drop_codes]
            if len(rem_items) < 6:
                continue
            reps = _select_pathscan_cluster_reps(rem_items, 3)
            if len(reps) >= len(rem_items):
                continue
            rep_codes = {r["code"] for r in reps}
            canon_rep = reps[0]
            canon_rep["folded_siblings"] = int(canon_rep.get("folded_siblings") or 0) + (len(rem_items) - len(reps))
            folded_groups += 1
            for cand in rem_items:
                if cand["code"] not in rep_codes:
                    drop_codes[cand["code"]] = canon_rep["code"]

    if not drop_codes:
        return dossier, by_code, by_method_url

    print(
        f"  ℹ️ L1 同前缀同签名 pathscan 噪声折叠：{folded_groups} 组共折叠 {len(drop_codes)} 个冗余壳端点"
        f"（每组保留 <={keep_n} 个代表）"
    )
    kept_dossier = []
    new_by_code = {}
    new_by_method_url = {}
    for it in dossier:
        if not isinstance(it, dict) or it.get("code") in drop_codes:
            continue
        for ref_k in ("parent_get_code", "display_get_code"):
            rc_val = it.get(ref_k)
            if rc_val in drop_codes:
                mapped = drop_codes[rc_val]
                it[ref_k] = mapped if mapped != it["code"] else None
        kept_dossier.append(it)
        new_by_code[it["code"]] = it
        new_by_method_url[(it["method"], it["url"])] = it
    return kept_dossier, new_by_code, new_by_method_url


def _format_dossier_card(item):
    feat = item["feat"]
    rc = item["contract"]
    actors = ",".join(f"{a}:{','.join(str(x) for x in sts)}" for a, sts in sorted(feat["actor_statuses"].items())[:4])
    if not actors and item["status"] is not None:
        actors = f"obs:{item['status']}"
    q_s = ",".join(rc["query_params"][:6])
    b_s = ",".join(rc["body_params"][:6])
    keys_s = ",".join(feat["json_keys"][:8])
    parent_s = f" parent_get={item['parent_get_code']}" if item.get("parent_get_code") else ""
    tags_s = ",".join(t for t in item["tags"] if not t.startswith("method:") and not t.startswith("completeness:"))[:120]
    rel = item["path"]
    card = (
        f"[{item['code']}] {item['method']} {rel} | actors={{{actors}}} | "
        f"q=[{q_s}] body=[{b_s}] | media={feat['media']} keys=[{keys_s}]{parent_s} | tags=[{tags_s}]"
    )
    if l1_page_context_enabled():
        pctx = item.get("page_ctx") if isinstance(item.get("page_ctx"), dict) else {}
        extras = []
        flbls = pctx.get("form_labels") if isinstance(pctx.get("form_labels"), dict) else {}
        if flbls:
            pairs = [
                f"{k}:{json.dumps(str(v)[:64], ensure_ascii=False)}"
                for k, v in list(flbls.items())[:4]
                if isinstance(k, str) and v
            ]
            if pairs:
                extras.append("labels={" + ", ".join(pairs) + "}")
        lrefs = pctx.get("linked_refs") if isinstance(pctx.get("linked_refs"), list) else []
        if lrefs:
            extras.append("links=[" + ",".join(str(x) for x in lrefs[:4] if isinstance(x, str) and x) + "]")
        cnames = pctx.get("cookie_names") if isinstance(pctx.get("cookie_names"), list) else []
        if cnames:
            extras.append("cookies=[" + ",".join(str(x) for x in cnames[:4] if isinstance(x, str) and x) + "]")
        ptext = pctx.get("page_text") if isinstance(pctx.get("page_text"), str) else ""
        if ptext.strip():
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
        host = sp.hostname or "127.0.0.1"
        port = sp.port or (443 if sp.scheme == "https" else 11434)
        sock = socket.socket()
        sock.settimeout(0.35)
        try:
            return sock.connect_ex((host, port)) == 0
        finally:
            sock.close()
    except Exception:                                             # noqa: BLE001
        return False


def _extract_json_array_with_meta(raw_text):
    txt = str(raw_text or "").strip()
    if not txt:
        return None, False
    if "<think>" in txt.lower():
        txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.S | re.I).strip()
        if not txt:
            return None, False
    if txt.startswith("```"):
        txt = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt).strip()
    try:
        obj = json.loads(txt)
        return (obj, False) if isinstance(obj, list) else (None, False)
    except ValueError:
        pass
    s = txt.find("[")
    e = txt.rfind("]")
    if s != -1 and e > s:
        try:
            obj = json.loads(txt[s:e + 1])
            return (obj, False) if isinstance(obj, list) else (None, False)
        except ValueError:
            pass
    # 输出在末尾被 max_tokens 截断时，仅提取外层数组中已完整闭合的顶层 dict（绝不修补或捏造半截对象）
    if s != -1:
        decoder = json.JSONDecoder()
        pos = s + 1
        n = len(txt)
        recovered = []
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
    parsed, _truncated = _extract_json_array_with_meta(raw_text)
    return parsed


def _cluster_dossier_for_llm(dossier):
    """按路径首段同框聚类（便于模型关联同族 GET/POST readback_ep），并按路由族最高观测分降序排块，确保软刹前优先规划核心业务 API。"""
    group_max_score: dict[str, float] = {}
    for it in dossier or ():
        if not isinstance(it, dict):
            continue
        p_str = str(it.get("path") or "").strip("/")
        seg0 = p_str.split("/")[0].lower() if p_str else ""
        feat = it.get("feat") if isinstance(it.get("feat"), dict) else {}
        sc = float(feat.get("score") or 0.0)
        prev = group_max_score.get(seg0)
        if prev is None or sc > prev:
            group_max_score[seg0] = sc

    def _sort_key(x):
        if not isinstance(x, dict):
            return (0.0, "", 0.0, "", "")
        p_str = str(x.get("path") or "").strip("/")
        seg0 = p_str.split("/")[0].lower() if p_str else ""
        feat = x.get("feat") if isinstance(x.get("feat"), dict) else {}
        sc = float(feat.get("score") or 0.0)
        return (-group_max_score.get(seg0, 0.0), seg0, -sc, str(x.get("path") or ""), str(x.get("method") or ""))

    return sorted([it for it in (dossier or ()) if isinstance(it, dict)], key=_sort_key)


class _L1SoftCapReached(TimeoutError):
    """内部控制异常：标识 L1 模型规划在发起请求前已达软上限。"""


def _llm_plan_chunks(
    dossier,
    auth_cap,
    *,
    chunk_size=None,
    call_model_fn=None,
    soft_cap_sec=None,
    clock=None,
    return_meta: bool = False,
):
    """分块调用模型主导语义规划；离线/关闭/失败或达到软上限时将未覆盖分片无缝交由确定性 _floor_plan 兜底。"""
    clk = clock if callable(clock) else time.monotonic
    t_start = float(clk())
    has_cap = (
        soft_cap_sec is not None
        and not isinstance(soft_cap_sec, bool)
        and math.isfinite(float(soft_cap_sec))
        and float(soft_cap_sec) >= 0.0
    )
    cap_val = float(soft_cap_sec) if has_cap else None
    deadline = (t_start + cap_val) if cap_val is not None else None
    meta_out = {
        "soft_cap_sec": cap_val,
        "soft_braked": False,
        "chunks_total": 0,
        "chunks_completed": 0,
        "timed_out_chunks": 0,
        "timed_out_codes": set(),
        "elapsed_sec": 0.0,
    }

    def _finish(items_list):
        meta_out["elapsed_sec"] = round(max(0.0, float(clk()) - t_start), 4)
        res = items_list if items_list else None
        return (res, meta_out) if return_meta else res

    if not dossier:
        return _finish(None)
    if os.environ.get("FX_L1_NO_LLM") == "1" and call_model_fn is None:
        return _finish(None)
    if call_model_fn is None and not _local_model_reachable():
        print("  ℹ️ L1 模型服务未在线，自动回退至 Harness 结构底线规划")
        return _finish(None)

    eff_chunk_size = max(1, int(chunk_size if chunk_size is not None else L1_CHUNK_SIZE))
    import agent
    if call_model_fn is None:
        def _default_call(messages):
            req_timeout = None
            req_attempts = None
            if deadline is not None:
                rem_s = deadline - float(clk())
                if rem_s <= 0.25:
                    raise _L1SoftCapReached("l1_soft_cap_reached")
                req_timeout = max(2, int(math.ceil(min(float(agent._default_llm_timeout()), rem_s))))
                if rem_s <= 45.0:
                    req_attempts = 1
            saved_out = agent.MAX_OUTPUT
            if L1_MAX_OUTPUT > agent.MAX_OUTPUT:
                agent.MAX_OUTPUT = L1_MAX_OUTPUT
            try:
                msg, _dt, _tim = agent.call_model(
                    messages, None, timeout=req_timeout, max_attempts=req_attempts,
                )
                return (msg.get("content") or "").strip() if isinstance(msg, dict) else ""
            finally:
                agent.MAX_OUTPUT = saved_out
        call_model_fn = _default_call

    llm_dossier = dossier
    if (
        os.environ.get("FX_L1_SLIM_LLM_DOSSIER", "1").strip() != "0"
        and isinstance(dossier, list)
        and len(dossier) > 30
    ):
        slim_cand = []
        for it in dossier:
            if not isinstance(it, dict):
                continue
            rc = it.get("contract") if isinstance(it.get("contract"), dict) else {}
            ep = it.get("ep") if isinstance(it.get("ep"), dict) else {}
            tags = it.get("tags") or ()
            is_plain_get = (
                it.get("method") == "GET"
                and not rc.get("query_params")
                and not rc.get("body_params")
                and not rc.get("path_params")
                and not rc.get("has_file_input")
                and not ep.get("form_page")
            )
            if is_plain_get and (
                it.get("status") in (404, 410)
                or (contracts.STATIC_EXT_RE.search(str(it.get("path") or "")) and "sensitive_ext" not in tags)
            ):
                continue
            slim_cand.append(it)
        if slim_cand:
            llm_dossier = slim_cand
    clustered = _cluster_dossier_for_llm(llm_dossier)
    chunks = [clustered[i:i + eff_chunk_size] for i in range(0, len(clustered), eff_chunk_size)]
    meta_out["chunks_total"] = len(chunks)
    safe_cap_dict = auth_cap if isinstance(auth_cap, dict) else {}
    auth_summary = (
        f"认证模式={safe_cap_dict.get('mode')}, 已验证身份={safe_cap_dict.get('verified_identities') or []}, "
        f"has_jwt={bool(safe_cap_dict.get('has_jwt'))}, has_cookie={bool(safe_cap_dict.get('has_cookie_session'))}"
    )

    def _can_retry_subchunk() -> bool:
        if deadline is None:
            return True
        return (deadline - float(clk())) >= L1_RETRY_MIN_REMAINING_SEC

    def _plan_subchunk(sub_items):
        cards = "\n".join(_format_dossier_card(it) for it in sub_items)
        user_msg = f"目标认证上下文：{auth_summary}\n\n端点档案（共 {len(sub_items)} 条）：\n{cards}"
        messages = [
            {"role": "system", "content": _L1_SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ]
        try:
            raw = call_model_fn(messages)
        except _L1SoftCapReached:
            return None, False, True
        except Exception as exc:                                  # noqa: BLE001
            hit_cap = bool(
                deadline is not None
                and (isinstance(exc, (socket.timeout, TimeoutError)) or float(clk()) >= deadline)
            )
            if not hit_cap:
                print(f"  ⚠️ L1 模型规划分块失败（{type(exc).__name__}），保留已得结果并由 Harness 补底")
            return None, False, hit_cap
        parsed, was_truncated = _extract_json_array_with_meta(raw)
        if parsed:
            return [x for x in parsed if isinstance(x, dict)], was_truncated, False
        return None, False, False

    all_items = []
    for chunk_idx, chunk in enumerate(chunks):
        if deadline is not None and float(clk()) >= deadline:
            rem_chunks = chunks[chunk_idx:]
            meta_out["soft_braked"] = True
            meta_out["timed_out_chunks"] = len(rem_chunks)
            meta_out["timed_out_codes"].update(
                it["code"] for ch in rem_chunks for it in ch if isinstance(it, dict) and it.get("code")
            )
            print(
                f"  ⏱️ L1 模型规划达到耗时软上限（{float(clk()) - t_start:.1f}s / <={cap_val:.1f}s），"
                f"已完成 {meta_out['chunks_completed']}/{len(chunks)} 个分片，"
                f"剩余 {len(rem_chunks)} 个分片（{len(meta_out['timed_out_codes'])} 个端点）自动回退确定性 _floor_plan"
            )
            break

        got, was_truncated, hit_cap = _plan_subchunk(chunk)
        if hit_cap:
            rem_chunks = chunks[chunk_idx:]
            meta_out["soft_braked"] = True
            meta_out["timed_out_chunks"] = len(rem_chunks)
            meta_out["timed_out_codes"].update(
                it["code"] for ch in rem_chunks for it in ch if isinstance(it, dict) and it.get("code")
            )
            print(
                f"  ⏱️ L1 模型规划分片触发耗时软上限（{float(clk()) - t_start:.1f}s / <={cap_val:.1f}s），"
                f"已完成 {meta_out['chunks_completed']}/{len(chunks)} 个分片，"
                f"当前及剩余 {len(rem_chunks)} 个分片（{len(meta_out['timed_out_codes'])} 个端点）自动回退确定性 _floor_plan"
            )
            break

        if got is not None:
            meta_out["chunks_completed"] += 1
            all_items.extend(got)
            # 仅在确实发生 JSON 尾部截断时，对未覆盖尾部补做一次小分块规划（软刹临近时直接交由 _floor_plan）
            if was_truncated:
                covered_codes = {str(x.get("ep") or "").strip().upper() for x in got if isinstance(x, dict)}
                uncovered = [it for it in chunk if it["code"] not in covered_codes]
                if len(uncovered) >= 2:
                    if _can_retry_subchunk():
                        tail_got, _, tail_cap = _plan_subchunk(uncovered)
                        if tail_got:
                            all_items.extend(tail_got)
                        elif tail_cap:
                            meta_out["soft_braked"] = True
                            meta_out["timed_out_codes"].update(it["code"] for it in uncovered)
                    else:
                        meta_out["soft_braked"] = True
                        meta_out["timed_out_codes"].update(it["code"] for it in uncovered)
        elif len(chunk) >= 4:
            if not _can_retry_subchunk():
                meta_out["soft_braked"] = True
                meta_out["timed_out_codes"].update(it["code"] for it in chunk if isinstance(it, dict) and it.get("code"))
                continue
            # 整块 JSON 解析失败且预算充裕时二分重试一次，避免单块输出异常静默吞掉整批端点
            mid = len(chunk) // 2
            any_half_ok = False
            for half in (chunk[:mid], chunk[mid:]):
                if not _can_retry_subchunk():
                    meta_out["soft_braked"] = True
                    meta_out["timed_out_codes"].update(it["code"] for it in half if isinstance(it, dict) and it.get("code"))
                    continue
                half_got, _, half_cap = _plan_subchunk(half)
                if half_got:
                    all_items.extend(half_got)
                    any_half_ok = True
                elif half_cap:
                    meta_out["soft_braked"] = True
                    meta_out["timed_out_codes"].update(it["code"] for it in half if isinstance(it, dict) and it.get("code"))
            if any_half_ok:
                meta_out["chunks_completed"] += 1
    return _finish(all_items)


def _has_unprotected_cookie_session(auth_cap):
    """仅当源站存在未受 SameSite=Strict/Lax 保护的 Cookie 会话时才触发默认 CSRF 规划。"""
    cap = auth_cap if isinstance(auth_cap, dict) else {}
    if not cap.get("has_cookie_session"):
        return False
    if "unprotected_cookie_session" in cap:
        return bool(cap.get("unprotected_cookie_session"))
    attrs = cap.get("cookie_attrs")
    if isinstance(attrs, list) and attrs:
        return any(
            str(c.get("samesite") or "").strip().lower() not in ("strict", "lax")
            for c in attrs
            if isinstance(c, dict)
        )
    return True


def _endpoint_csrf_applicable(item, auth_cap):
    """仅在该写条目自身适用未受保护 Cookie 会话时生成 CSRF 任务，避免给无状态 Bearer 接口批量造任务。"""
    if not _has_unprotected_cookie_session(auth_cap):
        return False
    cap = auth_cap if isinstance(auth_cap, dict) else {}
    if cap.get("has_jwt"):
        ep = item.get("ep") if isinstance(item.get("ep"), dict) else {}
        ct = str(
            (item.get("contract") or {}).get("content_type")
            or ep.get("content_type")
            or ""
        ).lower()
        # 混合站点中若存在仅 Bearer 认证的账号且该条目是纯 JSON API（未观测到 Cookie 依赖），不盲目造 CSRF 任务。
        bearer_only = cap.get("bearer_only_identities") or ()
        if bearer_only and "json" in ct and not ep.get("cookie_session"):
            return False
    return True


def _structural_floor(dossier, auth_cap, *, has_cred=False, rundir=None):
    """纯结构信号保底规则，兜底模型漏测或离线模式。"""
    plans = []
    by_ep_atk = {}
    multi_actor = (auth_cap or {}).get("mode") == "verified_multi_actor"
    has_cookie = bool((auth_cap or {}).get("has_cookie_session"))
    bb_floor_on = l1_blackboard_floor_enabled()
    bb_by_origin: dict[str, dict] = {}
    non_sess_cks = auth._non_session_cookie_names()
    ab_floor_nonhome_origins: set[str] = set()
    ab_floor_home_origins: set[str] = set()
    origins_with_auth_deny: set[str] = set()
    origin_public_nonhome_count: dict[str, int] = {}
    for d_it in dossier:
        if not isinstance(d_it, dict):
            continue
        d_orig = str(d_it.get("origin") or contracts.url_origin(str(d_it.get("url") or "")) or "")
        if not d_orig:
            continue
        d_path = str(d_it.get("path") or "/")
        d_base = os.path.basename(d_path.rstrip("/")).lower()
        if contracts.STATIC_EXT_RE.search(d_path) or d_base.startswith("."):
            continue
        d_norm_p = d_path.rstrip("/") or "/"
        d_st = d_it.get("status")
        d_frefs = ((d_it.get("feat") or {}).get("feature_refs") or ()) if isinstance(d_it.get("feat"), dict) else ()
        if d_st in (401, 403) or "actor_boundary:auth_gated" in d_frefs or "actor_boundary:200_vs_deny" in d_frefs:
            origins_with_auth_deny.add(d_orig)
        if d_norm_p.lower() not in _DEFAULT_HOME_PATHS and d_st == 200:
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

    def add(item, attack, priority, reason, *, focus_params=None, readback_code=None, invariant_spec=None, requires_auth=None, tier=None):
        key = (item["code"], attack)
        prev = by_ep_atk.get(key)
        if prev is not None:
            if priority < prev["priority"]:
                prev["priority"] = priority
                prev["reason"] = reason
            if requires_auth is True:
                prev["requires_auth"] = True
            if tier is not None and (prev.get("tier") is None or tier < prev["tier"]):
                prev["tier"] = tier
            if focus_params:
                prev["focus_params"] = list(dict.fromkeys(prev["focus_params"] + list(focus_params)))
            if readback_code and not prev.get("readback_code"):
                prev["readback_code"] = readback_code
            return
        entry = {
            "ep_code": item["code"],
            "attack": attack,
            "priority": priority,
            "reason": reason,
            "source": "floor",
            "focus_params": list(focus_params or ()),
            "readback_code": readback_code,
            "invariant_spec": invariant_spec,
            "requires_auth": requires_auth,
            **({"tier": tier} if tier is not None else {}),
        }
        by_ep_atk[key] = entry
        plans.append(entry)

    cors_api_seeded = 0
    deser_seeded_by_origin: dict[str, int] = {}
    for item in dossier:
        path = item["path"]
        method = item["method"]
        rc = item["contract"]
        q_params = rc["query_params"]
        b_params = rc["body_params"]
        if item["ep"].get("associated_idp_origin"):
            if (
                os.environ.get("FX_OIDC_ASSOCIATED_IDP", "1").strip() != "0"
                and os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0"
                and method == "GET"
                and (
                    re.search(r"(?:^|/)(?:oauth2?|connect|sso)/authorize|protocol/openid-connect/auth", path, re.I)
                    or bool(item["ep"].get("oidc_code_challenge_methods"))
                    or any(k.lower() in ("redirect_uri", "redirect_url") for k in (q_params or ()))
                )
            ):
                add(item, "oauth_redirect", 2, "授权关联 IdP 端点核验 redirect_uri / state / PKCE 状态机", tier=2)
            continue
        file_fields_low = {
            str(ff).strip().lower()
            for ff in (list(rc.get("file_fields") or ()) + list(item["ep"].get("file_fields") or ()))
            if isinstance(ff, str) and str(ff).strip()
        }
        leaf_b_params = [
            p for p in contracts.body_leaf_param_names(
                rc.get("body_leaf_pointers") or ((rc.get("graphql_op") or {}).get("leaf_pointers") or ())
            )
            if p.lower() not in file_fields_low
        ]
        scalar_b_params = list(dict.fromkeys(
            [p for p in b_params if p.lower() not in file_fields_low] + leaf_b_params
        ))
        all_params = list(dict.fromkeys(q_params + scalar_b_params + rc["path_params"]))
        q_low = {p.lower(): p for p in q_params}
        all_low = {p.lower(): p for p in all_params}
        id_pos = contracts.id_positions(path)
        after_id = contracts.segment_after_id(path)
        status = item["status"]
        json_like = item["feat"]["media"] == "json"

        # 1. 敏感/备份文件与目录列表（dir_listing 严格限定 GET）
        if _SENSITIVE_EXT_RE.search(path):
            add(item, "sensitive_file", 1, "路径带敏感/备份文件扩展名，检查是否存在未授权暴露")
        if method == "GET" and (path.endswith("/") or item["ep"].get("is_autoindex")):
            add(item, "dir_listing", 2, "路径呈目录特征，检查是否开启目录列表")
        js_sig = item["ep"].get("js_signals") if isinstance(item["ep"].get("js_signals"), dict) else {}
        _is_vendor_js = bool(_jsa is not None and _jsa.is_vendor_js_asset(path))
        if path.lower().endswith((".js", ".mjs", ".map")) and method == "GET" and not _is_vendor_js:
            if js_sig.get("has_credentials"):
                kinds_s = "/".join(js_sig.get("credential_kinds") or ("credential",))[:60]
                add(item, "credential_in_asset", 1,
                    f"L0 静态 JS 分析检出硬编码凭据信号（{kinds_s}），优先核验凭据有效性")
            else:
                add(item, "credential_in_asset", 2, "静态脚本资源可能包含硬编码凭据")
        if method == "GET" and js_sig.get("storage_keys") and not _is_vendor_js:
            sk_s = "/".join(js_sig.get("storage_keys") or ())[:60]
            add(item, "token_storage", 1,
                f"L0 静态 JS 分析检出前端本地存储敏感键（{sk_s}），核验前端会话令牌存储风险")
        url_frag = urllib.parse.urlsplit(str(item.get("url") or "")).fragment
        if method in ("GET", "VIEW") and url_frag and not contracts.STATIC_EXT_RE.search(path):
            add(item, "xss", 1, "URL 含客户端 #fragment 哈希路由/参数，优先检查 DOM XSS")

        # 2. 参数驱动技术漏洞
        ssrf_hits = [p for p in all_params if any(k == p.lower() or k in p.lower() for k in _SSRF_PARAMS)]
        if ssrf_hits:
            add(item, "ssrf", 1, f"参数 {'/'.join(ssrf_hits)} 含 URL/回调特征", focus_params=ssrf_hits)

        cmdi_hits = [p for p in all_params if any(k == p.lower() or k in p.lower() for k in _CMDI_PARAMS)]
        if cmdi_hits:
            add(item, "cmdi", 1, f"参数 {'/'.join(cmdi_hits)} 含主机/命令特征", focus_params=cmdi_hits)

        path_hits = [p for p in all_params if any(k == p.lower() or k in p.lower() for k in _PATH_PARAMS)]
        if path_hits:
            add(item, "path_traversal", 2, f"参数 {'/'.join(path_hits)} 含文件/路径特征", focus_params=path_hits)

        ssti_hits = [p for p in all_params if any(k == p.lower() or k in p.lower() for k in _SSTI_PARAMS)]
        if ssti_hits:
            add(item, "ssti", 2, f"参数 {'/'.join(ssti_hits)} 含模板/邮件渲染特征", focus_params=ssti_hits)

        # 3. 查询参数 ID vs 租户选择器 vs 搜索词分流（解决 /profile?uid= 误判为 sqli、漏掉 idor 及跨租户只读参数重放）
        id_q_hits = [orig for low, orig in q_low.items() if low in _ID_QUERY_KEYS or low.endswith("_id")]
        tenant_q_hits = [orig for low, orig in q_low.items() if low in evidence_assert._TENANT_KEYS]
        search_hits = [orig for low, orig in all_low.items() if low in _SEARCH_QUERY_KEYS]
        if id_q_hits:
            add(item, "idor", 1, f"查询参数 {'/'.join(id_q_hits)} 指向对象标识，优先验证跨用户/匿名越权", focus_params=id_q_hits)
        if method == "GET" and tenant_q_hits and (multi_actor or has_cred) and not contracts.STATIC_EXT_RE.search(path):
            add(item, "idor", 1,
                f"只读查询参数 {'/'.join(tenant_q_hits)} 含租户/组织选择器，验证跨租户访问控制",
                focus_params=tenant_q_hits, requires_auth=True)
        if search_hits:
            add(item, "sqli", 1, f"查询参数 {'/'.join(search_hits)} 含检索/过滤语义", focus_params=search_hits)
            if method != "DELETE":
                add(item, "xss", 2, f"查询参数 {'/'.join(search_hits)} 可能在响应中被反射回显", focus_params=search_hits)

        # 4. 导出/集合/管理端点语义
        stateless_anon = (auth_cap or {}).get("mode") == "stateless_or_none"
        if _EXPORT_PATH_RE.search(path):
            add(item, "unauth_access", 1, "导出/下载类接口优先验证未授权访问")
            if multi_actor or id_pos or id_q_hits or (not stateless_anon and q_params):
                add(item, "idor", 2, "导出/下载类接口验证跨对象/跨租户范围隔离")
        if _ADMIN_PATH_RE.search(path):
            add(item, "unauth_access", 1, "管理/内部路径验证未授权访问")
            if (auth_cap or {}).get("mode") != "stateless_or_none":
                add(item, "func_authz", 1, "管理/内部路径验证普通登录角色垂直越权")
        if _AUTH_PATH_RE.search(path) and not _NON_BYPASS_AUTH_LEAF_RE.search(path):
            if method in _WRITE_METHODS or status in (401, 403) or any(k in _FORM_AUTH_PARAMS for k in all_low):
                add(item, "auth_bypass", 1, "认证入口验证弱凭据/默认口令/认证绕过")
        if _RESET_PATH_RE.search(path):
            add(item, "weak_reset_token", 2, "密码重置入口验证令牌强度与可预测性")
        if _CONFIG_PATH_RE.search(path):
            if _RUNTIME_SECRET_CONFIG_PATH_RE.search(path) and method == "GET" and status in (None, 200):
                add(item, "config_disclosure", 1, "运行时配置/环境变量接口优先核验敏感凭据与连接串暴露")
            else:
                add(item, "config_disclosure", 2, "配置/健康检查/元数据路径检查敏感信息泄露")
        if _PREVIEW_PATH_RE.search(path):
            add(item, "ssti", 2, "渲染/预览入口检查服务端模板注入")
            add(item, "xss", 2, "渲染/预览入口检查反射/DOM XSS")
        if _IMPORT_XML_RE.search(path):
            add(item, "xxe", 2, "解析/导入入口检查 XXE")
        if (
            "xml" in str(rc.get("content_type") or "").lower()
            or item["ep"].get("accepts_xml") is True
            or rc.get("accepts_xml") is True
        ):
            add(item, "xxe", 1, "端点协议或 HTML accept 属性声明接受 XML 输入，优先检查 XXE")
        if _FILE_READ_PATH_RE.search(path):
            add(item, "path_traversal", 2, "文件/下载/恢复路径检查路径穿越读取")
            # 带对象 ID 的附件/文件内容读取端点在多主体/多租户环境下并列规划 idor。
            if id_pos and (multi_actor or has_cred):
                add(item, "idor", 1, "带对象 ID 的文件/附件读取路径并列验证跨主体/跨租户访问控制", requires_auth=True)
        _base_name = os.path.basename(path.rstrip("/")).lower()
        _is_hidden_dotfile = _base_name.startswith(".")
        if (
            method != "DELETE"
            and _STORAGE_HINT_RE.search(path)
            and not _is_hidden_dotfile
            and not (method == "GET" and status == 403 and not all_params)
        ):
            add(item, "xss", 2, "存储内容交互入口检查存储型 XSS",
                readback_code=item.get("display_get_code") or item.get("parent_get_code"))

        # 5. 对象 ID 路径段
        if id_pos and not contracts.STATIC_EXT_RE.search(path) and (json_like or status in (200, 401, 403)):
            add(item, "idor", 1, "路径含对象 ID 段，验证跨用户/跨租户/匿名访问控制")

        # 6. 写接口：POST body、文件上传、CSRF、Mass Assignment、State Change
        if method in _WRITE_METHODS:
            if item["ep"].get("has_file_input") or rc.get("has_file_input"):
                add(item, "upload", 1, "文件上传表单检查受控文本样本上传与同源回读")
            if scalar_b_params:
                add(item, "sqli", 1, "写请求表单/请求体参数可能进入数据库查询，优先检查 SQL 注入", focus_params=scalar_b_params)
                auth_form_hits = [orig for low, orig in all_low.items() if low in _FORM_AUTH_PARAMS]
                if auth_form_hits:
                    add(item, "auth_bypass", 1,
                        f"写表单含认证/校验语义字段 {'/'.join(auth_form_hits[:4])}，并列验证认证绕过",
                        focus_params=auth_form_hits)
                if method != "DELETE":
                    add(item, "xss", 3, "写请求参数可能被持久化并回显", focus_params=scalar_b_params,
                        readback_code=item.get("display_get_code") or item.get("parent_get_code"))
            if _endpoint_csrf_applicable(item, auth_cap) and not any(k.lower() in _CSRF_TOKEN_PARAMS for k in all_params):
                add(item, "csrf", 2, "Cookie 会话写接口未观测到 CSRF 防护参数")
            if _PROFILE_PATH_RE.search(path):
                add(item, "mass_assignment", 2, "资料/账号写接口检查特权字段批量赋值（如 role/is_admin）",
                    readback_code=item.get("parent_get_code"))
            if after_id and not contracts.ID_SEG_RE.match(after_id):
                add(item, "state_change", 2, f"对象动作段 {after_id} 检查状态机流转或幂等不变量",
                    readback_code=item.get("parent_get_code"),
                    invariant_spec={"kind": "status_transition_or_repeat", "action": after_id},
                    requires_auth=True)
            elif method in ("PUT", "PATCH", "DELETE") and id_pos and not contracts.STATIC_EXT_RE.search(path):
                add(item, "state_change", 2,
                    f"REST 对象变更接口（{method} 含对象 ID 段）核验跨主体修改/删除访问控制",
                    readback_code=item.get("parent_get_code"),
                    invariant_spec={"kind": "status_transition_or_repeat", "action": method.lower()},
                    requires_auth=True)
            if not any(p["ep_code"] == item["code"] for p in plans):
                add(item, "sqli", 3, "写接口尚未观测到请求体字段，保底探查输入处理与注入点")
        elif method in ("GET", "HEAD", "OPTIONS") and _PROFILE_PATH_RE.search(path):
            add(item, "cors", 2, "账号资料只读接口检查 CORS 策略")
        elif (
            os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0"
            and method in ("GET", "HEAD", "OPTIONS")
            and json_like
            and path.lower().startswith("/api/")
            and cors_api_seeded < 1
            and not any(p["attack"] == "cors" for p in plans)
        ):
            add(item, "cors", 3, "同源代表性 JSON API 只读接口检查凭据反射 CORS 策略", tier=2)
            cors_api_seeded += 1

        if os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0":
            if re.search(r"(?:^|/)(?:graphql|gql)(?:/|\Z)", path, re.I) or item["contract"].get("graphql_op"):
                add(item, "graphql", 2, "GraphQL 端点核验未授权 Schema 内省与批量查询配置")
            if method == "GET" and (
                re.search(r"(?:^|/)(?:oauth2?|connect|sso)/authorize(?:[-_][a-z0-9]+)?(?:/|\Z)", path, re.I)
                or bool(item["ep"].get("oidc_code_challenge_methods"))
                or any(k.lower() in ("redirect_uri", "redirect_url") for k in all_params)
            ):
                add(item, "oauth_redirect", 2, "授权跳转端点核验 redirect_uri 外部域名白名单校验")
            if method in ("POST", "PUT") and ("json" in str(item["contract"].get("content_type") or "").lower() or json_like):
                _has_gql_vars = isinstance(item["contract"].get("body_skeleton"), dict) and isinstance(item["contract"]["body_skeleton"].get("variables"), dict) and bool(item["contract"]["body_skeleton"]["variables"])
                _is_nosql_cand = (
                    (scalar_b_params and (auth_form_hits or re.search(r"(?:^|/)(?:login|signin|auth|token|verify|filter|search|query|catalog|items|products|graphql|gql)(?:/|\Z)", path, re.I)))
                    or _has_gql_vars
                )
                if _is_nosql_cand:
                    add(item, "type_confusion", 2, "JSON 认证/查询接口核验非字符串类型混淆与 NoSQL 运算符注入", focus_params=(scalar_b_params[:4] if scalar_b_params else None))
                if not _PROFILE_PATH_RE.search(path) and method in ("POST", "PUT", "PATCH") and (scalar_b_params or json_like):
                    add(item, "proto_pollution", 3, "JSON 对象合并接口无害核验原型属性继承隔离")
            if method == "GET" and q_params and not contracts.STATIC_EXT_RE.search(path) and (
                json_like or re.search(r"(?:^|/)(?:catalog|search|filter|query|items|products|users|orders)(?:/|\Z)", path, re.I)
            ):
                _orig_tc = str(item.get("origin") or contracts.url_origin(str(item.get("url") or "")) or "_default")
                _get_tc_cnt = sum(1 for p in plans if p.get("attack") == "type_confusion" and p.get("method") == "GET")
                if _get_tc_cnt < 4:
                    add(item, "type_confusion", 2, "GET 查询参数核验 NoSQL 下标运算符注入（如 field[$ne]）", focus_params=q_params[:3])
            _ct_base = str(
                item["contract"].get("content_type") or item["ep"].get("content_type") or ""
            ).split(";", 1)[0].strip().lower()
            _deser_p_hits = [orig for low, orig in all_low.items() if low in _SERIALIZED_PARAM_NAMES]
            if (
                (method in _WRITE_METHODS or bool(q_params))
                and not contracts.STATIC_EXT_RE.search(path)
                and (_ct_base in _SERIALIZED_CONTENT_TYPES or bool(_deser_p_hits))
            ):
                _orig_k = str(item.get("origin") or contracts.url_origin(str(item.get("url") or "")) or "_default")
                if deser_seeded_by_origin.get(_orig_k, 0) < 2 and (item["code"], "deserialization") not in by_ep_atk:
                    add(
                        item, "deserialization", 2,
                        "序列化媒体类型或载荷参数特征核验反序列化输入暴露面",
                        focus_params=(_deser_p_hits or None),
                    )
                    deser_seeded_by_origin[_orig_k] = deser_seeded_by_origin.get(_orig_k, 0) + 1

        # 仅受认证边界保护或显式命中敏感集合路径语义的 API 端点排 unauth_access。
        if method == "GET" and not id_pos and json_like and path != "/":
            has_auth_boundary = (
                status in (401, 403)
                or "actor_boundary:200_vs_deny" in item["feat"]["feature_refs"]
            )
            is_sensitive_collection = bool(_SENSITIVE_COLLECTION_RE.search(path))
            if (has_auth_boundary or is_sensitive_collection) and not any(
                p["ep_code"] == item["code"] and p["attack"] == "unauth_access" for p in plans
            ):
                add(item, "unauth_access", 2, "受保护或敏感集合 JSON 接口验证未授权读取敏感数据")
            if status in (401, 403) and (multi_actor or has_cred):
                add(item, "idor", 3, "受认证保护端点验证低权限会话越权读取")

        # 8. 401/403 无任何候选时的兜底
        if status in (401, 403) and not any(p["ep_code"] == item["code"] for p in plans):
            add(item, "unauth_access", 3, "拒绝响应确认访问控制边界与绕过可能")
            if multi_actor:
                add(item, "idor", 3, "需用低权限会话对照验证对象隔离")

        # 9. 同源黑板与 D0 画像驱动的确定性结构保底（状态 Cookie / 门控页 auth_bypass、反射点 xss+ssti、二元簇 sqli、XML 骨架 xxe）
        if bb_floor_on and not contracts.STATIC_EXT_RE.search(path) and not _is_hidden_dotfile:
            item_orig = str(item.get("origin") or contracts.url_origin(str(item.get("url") or "")) or "")
            bb_cur = _origin_bb(item_orig)
            norm_p = path.rstrip("/") or "/"
            is_home_p = norm_p.lower() in _DEFAULT_HOME_PATHS
            p_ctx = item.get("page_ctx") if isinstance(item.get("page_ctx"), dict) else {}
            ctx_cookies = [
                str(cn).strip()
                for cn in (p_ctx.get("cookie_names") or ())
                if isinstance(cn, str)
                and str(cn).strip()
                and str(cn).strip().lower() not in state._OPAQUE_FRAMEWORK_COOKIE_NAMES
                and str(cn).strip().lower() not in non_sess_cks
                and not state._SESSION_LIKE_COOKIE_RE.search(str(cn).strip())
            ]
            bb_state_cks = [
                c for c in (bb_cur.get("state_cookies") or ())
                if isinstance(c, dict)
                and c.get("name")
                and str(c.get("name") or "").strip().lower() not in non_sess_cks
            ]
            has_state_ck_signal = bool(
                (ctx_cookies and not item["ep"].get("form_page"))
                or (bb_state_cks and is_home_p)
            )
            ptext_s = str(p_ctx.get("page_text") or "").strip()
            home_gate_text = ptext_s
            if not home_gate_text and is_home_p and json_like:
                home_gate_text = str(
                    p_ctx.get("norm_body_sig")
                    or item["ep"].get("page_text")
                    or item["ep"].get("body_head")
                    or ""
                ).strip()
            is_role_gate = bool(
                method == "GET"
                and stateless_anon
                and not item["ep"].get("form_page")
                and (
                    (
                        not json_like
                        and ptext_s
                        and (
                            ((status == 200 or status is None) and _GENERIC_AUTH_GATE_TEXT_RE.search(ptext_s))
                            or (
                                is_home_p
                                and status in (401, 403)
                                and (_GENERIC_AUTH_GATE_TEXT_RE.search(ptext_s) or _GENERIC_AUTH_DENY_LOGIN_RE.search(ptext_s))
                            )
                        )
                    )
                    or (
                        is_home_p
                        and json_like
                        and home_gate_text
                        and (_GENERIC_AUTH_GATE_TEXT_RE.search(home_gate_text) or _GENERIC_AUTH_DENY_LOGIN_RE.search(home_gate_text))
                    )
                )
            )
            home_valid_resp = bool(
                status in (200, 401, 403)
                or item["feat"].get("media") in ("html", "json")
            )
            has_home_auth_signal = bool(
                is_home_p
                and method == "GET"
                and stateless_anon
                and not id_pos
                and not item["ep"].get("form_page")
                and home_valid_resp
                and (
                    bool(bb_cur.get("auth_headers"))
                    or (
                        status == 200
                        and item_orig in origins_with_auth_deny
                        and origin_public_nonhome_count.get(item_orig, 0) == 0
                    )
                )
            )
            if method == "GET" and stateless_anon and not id_pos:
                if is_home_p:
                    if (has_state_ck_signal or is_role_gate or has_home_auth_signal) and (
                        not item_orig or item_orig not in ab_floor_home_origins
                    ):
                        if item_orig:
                            ab_floor_home_origins.add(item_orig)
                        add(item, "auth_bypass", 1,
                            "首页下发非会话状态 Cookie、同源检出鉴权头线索或呈现门控语义，保底核验认证与客户端状态绕过")
                elif (has_state_ck_signal or is_role_gate) and (
                    not item_orig or item_orig not in ab_floor_nonhome_origins
                ):
                    if item_orig:
                        ab_floor_nonhome_origins.add(item_orig)
                    add(item, "auth_bypass", 1,
                        "端点下发非会话状态 Cookie 或页面呈现角色/未授权门控语义，保底核验认证与客户端状态绕过")

            cf_map = bb_cur.get("carrier_fingerprints") if isinstance(bb_cur.get("carrier_fingerprints"), dict) else {}
            cf = cf_map.get(f"{method}|{norm_p}")
            if isinstance(cf, dict):
                refl_p = [str(x) for x in (cf.get("reflects") or ()) if isinstance(x, str) and x]
                arith_p = [str(x) for x in (cf.get("arithmetic_eval_params") or ()) if isinstance(x, str) and x]
                bimod_p = [str(x) for x in (cf.get("bimodal_params") or ()) if isinstance(x, str) and x]
                err_k = [str(x) for x in (cf.get("error_kinds") or ()) if isinstance(x, str) and x]
                if (refl_p or arith_p) and method != "DELETE":
                    add(item, "xss", 1, "D0 测绘确认参数存在页面文本反射，保底核验反射型 XSS",
                        focus_params=refl_p or arith_p, tier=1)
                    add(item, "ssti", 1,
                        "D0 测绘确认参数存在页面文本反射/求值，联动保底核验服务端模板注入",
                        focus_params=arith_p or refl_p, tier=1)
                if bimod_p or ("sql_error" in err_k):
                    add(item, "sqli", 1,
                        "D0 测绘检出稳定二元响应簇或 SQL 语法报错特征，保底核验 SQL 注入",
                        focus_params=bimod_p or [str(x) for x in (cf.get("tested_params") or ()) if isinstance(x, str) and x])

            if (
                method == "POST"
                and bb_cur.get("xml_skeletons")
                and not (item["ep"].get("has_file_input") or rc.get("has_file_input") or file_fields_low)
            ):
                add(item, "xxe", 1,
                    "同源黑板已观测到合法业务 XML 骨架，保底核验 POST 接口 XML 实体解析",
                    tier=1)

    return plans


_floor_plan = _structural_floor


def _tasks_from_headers(rundir, endpoints):
    path = os.path.join(rundir, "l0_headers.json")
    try:
        hdr = json.load(open(path, encoding="utf-8")) if os.path.isfile(path) else None
    except Exception:                                             # noqa: BLE001
        hdr = None
    if not isinstance(hdr, dict):
        return []
    base = str(hdr.get("base") or "")
    if not base and endpoints:
        base = str(endpoints[0].get("url") or "").split("/api")[0]
    if not base:
        return []
    root_url = base.rstrip("/") + "/"
    tasks = []
    if hdr.get("missing_or_weak"):
        tasks.append({
            "task_id": _stable_id("GET", root_url, "missing_headers"),
            "endpoint": root_url,
            "method": "GET",
            "attack": "missing_headers",
            "primitive": "passive_http_audit",
            "priority": 2,
            "reason": "L0 响应头审计发现缺失/弱配置：%s" % "、".join(hdr["missing_or_weak"][:6]),
            "source": "headers",
            "status": "pending",
        })
    if hdr.get("set_cookie_pointers") or hdr.get("weak_cookies") or hdr.get("set_cookies"):
        weak = []
        for p in (hdr.get("set_cookie_pointers") or ()):
            if isinstance(p, dict):
                weak.extend(str(n) for n in (p.get("cookie_names") or ()) if n)
        if not weak:
            weak = hdr.get("weak_cookies") or [
                c.get("name") for c in (hdr.get("set_cookies") or ())
                if isinstance(c, dict) and c.get("name")
            ]
        weak = list(dict.fromkeys(str(x) for x in weak if x))
        tasks.append({
            "task_id": _stable_id("GET", root_url, "cookie_flags"),
            "endpoint": root_url,
            "method": "GET",
            "attack": "cookie_flags",
            "primitive": "passive_http_audit",
            "priority": 2,
            "reason": "L0 检测到 Set-Cookie 安全属性待核验：%s" % ("、".join(weak[:4]) if weak else "原始签发记录"),
            "source": "headers",
            "status": "pending",
        })
    return tasks


def _tasks_from_discovered(rundir, top_n):
    paths = state.read(rundir, "l2_discovered") or []
    out = []
    for url in paths:
        attack = "sensitive_file" if _SENSITIVE_EXT_RE.search(contracts.url_path(url)) else "unauth_access"
        out.append({
            "task_id": _stable_id("GET", url, attack),
            "endpoint": url,
            "method": "GET",
            "attack": attack,
            "primitive": ATTACK_SPECS[attack]["primitive"],
            "priority": 1,
            "reason": "L2 在上级目录发现的新子路径",
            "source": "discovered",
            "status": "pending",
        })
        if len(out) >= top_n:
            break
    return out


MAX_ALG_NONE_SITE_TASKS = max(1, int(os.environ.get("FX_MAX_ALG_NONE_TASKS", "18")))
MAX_PER_TEMPLATE_ATTACK = max(1, int(os.environ.get("FX_L1_TEMPLATE_CAP_LIMIT", "2")))
MAX_ANON_UNAUTH_TIER1 = 24
MAX_ANON_BYPASS_TIER1 = 12


def l1_anon_family_cap_enabled() -> bool:
    """回滚开关：是否在大规模无登录 SPA 下按路由前缀族折叠匿名 unauth_access / auth_bypass 的 Tier-1 配额（FX_L1_ANON_FAMILY_CAP=0 关闭）。"""
    return os.environ.get("FX_L1_ANON_FAMILY_CAP", "1").strip() != "0"


def _endpoint_template_cap_key(task: dict) -> tuple | None:
    """对含具体对象 ID 路径段的任务提取归一化路由模板键（复用 contracts.id_positions 单一真相源）。"""
    if not isinstance(task, dict):
        return None
    if task.get("source") in ("headers", "site_passive"):
        return None
    raw_url = str(task.get("endpoint") or "").strip()
    if not raw_url:
        return None
    origin = contracts.url_origin(raw_url) or ""
    try:
        sp = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return None
    raw_path = sp.path or "/"
    segs = [s for s in raw_path.split("/") if s]
    id_pos = set(contracts.id_positions(raw_path))
    if not segs or not id_pos:
        return None
    norm_segs = [("{id}" if idx in id_pos else s.lower()) for idx, s in enumerate(segs)]
    q_keys = tuple(sorted({k.lower() for k, _ in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if k}))
    method = str(task.get("method") or "GET").upper()
    attack = str(task.get("attack") or "").strip().lower()
    return (origin, "/" + "/".join(norm_segs), q_keys, method, attack)


_API_VER_SEG_RE = re.compile(r"\Av\d+(?:\.\d+)*\Z", re.I)


def _jwt_route_family_key(path: str) -> str:
    """提取与靶场无关的路由前缀族键：
    剥离首尾 '/' 后跳过 'api' 与版本号段 'v\\d+'，取最多 2 个非对象 ID 业务段（遇到对象 ID 段即停，使同集合多 ID 折叠为 1 族，而不同子资源独立成族）。
    """
    clean = str(path or "").split("?", 1)[0].split("#", 1)[0]
    segs = [s.strip().lower() for s in clean.split("/") if s.strip()]
    if not segs:
        return "/"
    kept = []
    biz_count = 0
    for seg in segs:
        if not kept and seg == "api":
            kept.append(seg)
            continue
        if (not kept or kept == ["api"]) and _API_VER_SEG_RE.match(seg):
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

    # 1. JWT alg=none / 高级密钥链按路由前缀族有界多代表独立立项（全站硬上限 MAX_ALG_NONE_SITE_TASKS）
    _site_has_jwt_surface = bool(cap.get("has_jwt")) or any(
        bool(re.search(r"(?:^|/)(?:\.well-known/(?:jwks\.json|openid-configuration|oauth-authorization-server)|jwks\.json)(?:\Z)", d["path"], re.I))
        or "oidc_discovery" in (d.get("ep", {}).get("dynamic_sources") or ())
        for d in dossier
        if not want_origin or d["origin"] == want_origin
    )
    if _site_has_jwt_surface:
        alg_pool = [
            d for d in dossier
            if d["method"] in ("GET", "HEAD")
            and d["status"] in (401, 403)
            and (not want_origin or d["origin"] == want_origin)
            and not contracts.STATIC_EXT_RE.search(d["path"])
            and not contracts.has_placeholders(d["url"])
        ]
        if not alg_pool:
            alg_pool = [
                d for d in dossier
                if d["method"] == "GET"
                and _ADMIN_PATH_RE.search(d["path"])
                and (not want_origin or d["origin"] == want_origin)
                and not contracts.STATIC_EXT_RE.search(d["path"])
                and not contracts.has_placeholders(d["url"])
            ]
        best_by_fam = {}
        fam_order = []
        for d in alg_pool:
            fam_key = _jwt_alg_none_family_key(d["url"])
            actor_sts_map = d["feat"].get("actor_statuses")
            has_403_gate = (
                d["status"] == 403
                or (
                    isinstance(actor_sts_map, dict)
                    and any(
                        isinstance(sts, (list, tuple, set, frozenset)) and 403 in sts
                        for act, sts in actor_sts_map.items()
                        if act not in ("anonymous", "unknown")
                    )
                )
            )
            is_html_media = (d["feat"].get("media") == "html")
            rank = (
                0 if has_403_gate else 1,
                0 if not is_html_media else 1,
                0 if (contracts.id_positions(d["path"]) or d["contract"]["query_params"]) else 1,
                0 if d["method"] == "GET" else 1,
            )
            prev = best_by_fam.get(fam_key)
            if prev is None:
                fam_order.append(fam_key)
                best_by_fam[fam_key] = (rank, d)
            elif rank < prev[0]:
                best_by_fam[fam_key] = (rank, d)
        fam_order.sort(key=lambda fk: best_by_fam[fk][0])
        for fam_key in fam_order[:MAX_ALG_NONE_SITE_TASKS]:
            rep_rank, rep = best_by_fam[fam_key]
            tasks.append({
                "task_id": _stable_id(rep["method"], rep["url"], "jwt_alg_none"),
                "endpoint": rep["url"],
                "method": rep["method"],
                "attack": "jwt_alg_none",
                "primitive": "multi_actor_replay",
                "priority": 1,
                "obs_score": float(rep["feat"].get("score") or 0.0),
                "_alg_rank": rep_rank,
                "reason": "站点使用 Bearer JWT 认证，按路由族验证受保护端点是否接受 alg:none 无签名令牌",
                "source": "site_passive",
                "status": "pending",
                "request_contract": dict(rep["contract"]),
            })

    # 2. 撤销/注销后旧会话重放
    if (auth_cap or {}).get("mode") != "stateless_or_none":
        revoke_ep = next((d for d in dossier if _REVOKE_PATH_RE.search(d["path"]) and d["method"] in _HTTP_METHODS), None)
        if revoke_ep is not None:
            tasks.append({
                "task_id": _stable_id(revoke_ep["method"], revoke_ep["url"], "stale_session"),
                "endpoint": revoke_ep["url"],
                "method": revoke_ep["method"],
                "attack": "stale_session",
                "primitive": "multi_actor_replay",
                "priority": 2,
                "requires_auth": True,
                "pin_session": True,
                "reason": "站点存在会话注销/撤销入口，需固定令牌验证撤销后旧会话是否失效",
                "source": "site_passive",
                "status": "pending",
                "request_contract": dict(revoke_ep["contract"]),
            })

    # 3. 详细报错信息泄露（有界多代表：5xx 历史优先 + 不同路由族路径 ID 参数类型探查 + 查询/表单参数代表）
    max_ve = max(1, int(os.environ.get("FX_MAX_VERBOSE_ERROR_TASKS", "4")))
    err_candidates = []
    seen_err_mu = set()

    def _push_err_ep(d_item):
        if d_item is None or len(err_candidates) >= max_ve:
            return
        if want_origin and d_item["origin"] != want_origin:
            return
        if contracts.STATIC_EXT_RE.search(d_item["path"]) or contracts.has_placeholders(d_item["url"]):
            return
        mu = (d_item["method"], d_item["url"])
        if mu in seen_err_mu:
            return
        seen_err_mu.add(mu)
        err_candidates.append(d_item)

    for d in dossier:
        if d["feat"]["has_5xx"]:
            _push_err_ep(d)
            break

    seen_id_fams = set()
    id_get_pool = sorted(
        (
            d for d in dossier
            if d["method"] == "GET"
            and contracts.id_positions(d["path"])
            and not contracts.STATIC_EXT_RE.search(d["path"])
            and not contracts.has_placeholders(d["url"])
        ),
        key=lambda x: (0 if x["status"] == 200 else 1, x["path"]),
    )
    for d in id_get_pool:
        if len(seen_id_fams) >= 2 or len(err_candidates) >= max_ve:
            break
        fam = _jwt_route_family_key(d["path"])
        if fam in seen_id_fams:
            continue
        seen_id_fams.add(fam)
        _push_err_ep(d)

    for d in dossier:
        if len(err_candidates) >= max_ve:
            break
        if d["contract"]["query_params"] or d["contract"]["body_params"]:
            _push_err_ep(d)
            break

    for err_ep in err_candidates:
        tasks.append({
            "task_id": _stable_id(err_ep["method"], err_ep["url"], "verbose_error"),
            "endpoint": err_ep["url"],
            "method": err_ep["method"],
            "attack": "verbose_error",
            "primitive": "param_differential",
            "priority": 3,
            "reason": "使用畸形参数或路径段类型不匹配输入探查端点是否泄露内部堆栈/SQL/配置错误细节",
            "source": "site_passive",
            "status": "pending",
            "request_contract": dict(err_ep["contract"]),
        })

    return tasks


def _assign_task_ranking_fields(task, *, ep=None, l0_obs=None):
    attack = str(task.get("attack") or "")
    spec = ATTACK_SPECS.get(attack, {})
    source = str(task.get("source") or "")
    if task.get("obs_score") is None:
        if ep is not None:
            feat = extract_observation_features(dict(ep, method=task.get("method")), l0_obs=l0_obs)
            task["obs_score"] = float(feat.get("score") or 0.0)
        else:
            task["obs_score"] = 0.0
    if task.get("order_phase") is None:
        task["order_phase"] = int(spec.get("order_phase", 2))
    if task.get("tier") is None:
        ep_js = (ep.get("js_signals") if isinstance(ep, dict) and isinstance(ep.get("js_signals"), dict) else {})
        if (
            (attack == "credential_in_asset" and (ep_js.get("has_credentials") or ep_js.get("storage_keys")))
            or (attack == "token_storage" and ep_js.get("storage_keys"))
        ):
            task["tier"] = 1
            task["order_phase"] = 1
        elif (
            attack == "config_disclosure"
            and _RUNTIME_SECRET_CONFIG_PATH_RE.search(contracts.url_path(str(task.get("endpoint") or "")))
            and int(task.get("priority") or 2) == 1
        ):
            task["tier"] = 1
            task["order_phase"] = 1
        elif (
            attack == "xxe"
            and (
                (isinstance(ep, dict) and ep.get("accepts_xml") is True)
                or (isinstance(task.get("request_contract"), dict) and (
                    "xml" in str(task["request_contract"].get("content_type") or "").lower()
                    or task["request_contract"].get("accepts_xml") is True
                ))
                or (
                    source == "llm_plan"
                    and str(task.get("method") or "").upper() in _WRITE_METHODS
                    and (
                        (isinstance(ep, dict) and ep.get("has_file_input") is True)
                        or (isinstance(task.get("request_contract"), dict) and task["request_contract"].get("has_file_input") is True)
                    )
                )
            )
        ):
            task["tier"] = 1
            task["order_phase"] = 2
        elif source in ("llm_plan", "discovered", "site_passive"):
            task["tier"] = int(spec.get("tier", 1))
        else:
            task["tier"] = int(spec.get("tier", 2))
    if not task.get("primitive") and spec.get("primitive"):
        task["primitive"] = spec["primitive"]
    return task


_TENANT_DEDUP_QUERY_KEYS = frozenset(evidence_assert._TENANT_KEYS) | frozenset({"team_id", "org_id"})


def _query_dedup_key(url, *, attack=None):
    s = str(url or "").strip()
    try:
        sp = urllib.parse.urlsplit(s)
    except ValueError:
        return (s, ())
    base = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    if not sp.query:
        return (base, ())
    keep_tenant_val = str(attack or "").strip().lower() == "idor"
    pairs = []
    for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
        if keep_tenant_val and k.lower() in _TENANT_DEDUP_QUERY_KEYS:
            pairs.append((k, v.strip().lower()))
        else:
            pairs.append((k, ""))
    return (base, tuple(sorted(pairs)))


def _build_task_from_plan(rundir, item, plan_entry, by_code, *, l0_index, auth_tenants, auth_data, l0_obs):
    attack = str(plan_entry.get("attack") or "").strip().lower()
    if attack not in ATTACK_SPECS:
        return None
    spec = ATTACK_SPECS[attack]
    url = item["url"]
    method = item["method"]
    if attack == "dir_listing" and method != "GET":
        return None
    if attack == "jwt_alg_none" and (
        method not in ("GET", "HEAD")
        or contracts.STATIC_EXT_RE.search(item["path"])
        or contracts.has_placeholders(url)
    ):
        return None
    if attack == "xxe" and method in ("GET", "HEAD", "OPTIONS"):
        rc_ep = item.get("contract") if isinstance(item.get("contract"), dict) else {}
        if not (
            rc_ep.get("query_params")
            or rc_ep.get("body_params")
            or rc_ep.get("has_file_input")
            or item["ep"].get("has_file_input")
        ):
            return None
    try:
        pr = max(1, min(5, int(plan_entry.get("priority") or 2)))
    except (TypeError, ValueError):
        pr = 2
    primitive = str(plan_entry.get("primitive") or spec["primitive"])
    if primitive not in ("multi_actor_replay", "state_snapshot_diff", "param_differential", "passive_http_audit"):
        primitive = spec["primitive"]
    if attack == "csrf" and primitive == "passive_http_audit":
        primitive = spec["primitive"]
    if spec.get("primitive") == "param_differential" and primitive == "multi_actor_replay":
        primitive = spec["primitive"]

    focus_params = contracts.sanitize_param_names(plan_entry.get("focus_params") or ())
    readback_ep_code = plan_entry.get("readback_code") or plan_entry.get("readback_ep")
    readback_url = None
    url_origin = contracts.url_origin(url)
    if isinstance(readback_ep_code, str) and readback_ep_code in by_code:
        cand_url = by_code[readback_ep_code]["url"]
        if url_origin and contracts.url_origin(cand_url) == url_origin:
            readback_url = cand_url
    if readback_url is None and attack == "xss" and item.get("display_get_code") and item["display_get_code"] in by_code:
        cand_url = by_code[item["display_get_code"]]["url"]
        if url_origin and contracts.url_origin(cand_url) == url_origin:
            readback_url = cand_url
    if readback_url is None and item.get("parent_get_code") and item["parent_get_code"] in by_code:
        cand_url = by_code[item["parent_get_code"]]["url"]
        if url_origin and contracts.url_origin(cand_url) == url_origin:
            readback_url = cand_url

    task = {
        "task_id": _stable_id(method, url, attack),
        "endpoint": url,
        "method": method,
        "attack": attack,
        "primitive": primitive,
        "priority": pr,
        "reason": str(plan_entry.get("hypothesis") or plan_entry.get("reason") or spec["label"])[:180],
        "source": str(plan_entry.get("source") or "llm_plan"),
        "status": "pending",
        "request_contract": {
            k: (dict(v) if isinstance(v, dict) else (list(v) if isinstance(v, list) else v))
            for k, v in item["contract"].items()
        },
    }
    if focus_params:
        task["focus_params"] = focus_params
    if attack == "oauth_redirect" and isinstance(item["ep"].get("oidc_code_challenge_methods"), list):
        task["oidc_code_challenge_methods"] = list(item["ep"]["oidc_code_challenge_methods"])
    if item["ep"].get("anonymous") is True or item["ep"].get("associated_idp_origin"):
        task["anonymous"] = True
    if item["ep"].get("associated_idp_origin"):
        task["associated_idp_origin"] = str(item["ep"]["associated_idp_origin"])
    if readback_url:
        task["readback_url"] = readback_url
        task["support_endpoints"] = [readback_url]
    inv_spec = plan_entry.get("invariant_spec")
    if isinstance(inv_spec, dict) and inv_spec.get("kind"):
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

    prov = resolve_task_provenance(
        rundir, method, url,
        l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data,
    )
    if prov:
        task["l0_provenance"] = prov
    if (
        plan_entry.get("source") == "floor"
        and isinstance(plan_entry.get("tier"), int)
        and not isinstance(plan_entry.get("tier"), bool)
    ):
        task["tier"] = max(1, int(plan_entry["tier"]))
    _assign_task_ranking_fields(task, ep=item["ep"], l0_obs=l0_obs)
    return task


_VERSION_SIBLING_ATTACKS = frozenset({
    "unauth_access", "idor", "func_authz", "sqli", "mass_assignment", "jwt_alg_none",
})


def _api_version_family(url):
    """将同源 API 版本别名（如 /api/v1/users 与 /api/users）归一为同一逻辑族键。"""
    s = str(url or "").strip()
    origin = contracts.url_origin(s)
    if not origin:
        return None
    try:
        sp = urllib.parse.urlsplit(s)
    except ValueError:
        return None
    path = (sp.path or "/").rstrip("/") or "/"
    m = _API_VERSION_PREFIX_RE.match(path)
    if m:
        canon = f"/{m.group(1).lower()}/{m.group(2)}"
    elif path.lower().startswith("/api/"):
        canon = "/api/" + path[5:]
    else:
        return None
    return (origin, canon.lower(), sp.query)


def _expand_api_version_siblings(rundir, candidate_tasks, dossier, by_code, *,
                                 l0_index, auth_tenants, auth_data, l0_obs):
    """同源 API 版本路径别名存在时，将已规划的关键测试任务联动同步到版本兄弟端点。"""
    by_family = {}
    for item in dossier:
        fam = _api_version_family(item["url"])
        if fam is not None:
            by_family.setdefault((item["method"], fam), []).append(item)
    if not any(len(v) > 1 for v in by_family.values()):
        return
    existing = {
        (_query_dedup_key(t.get("endpoint"), attack=t.get("attack")), t.get("method"), t.get("attack"))
        for t in candidate_tasks
        if isinstance(t, dict)
    }
    alg_none_fams = {
        _jwt_alg_none_family_key(t.get("endpoint"))
        for t in candidate_tasks
        if isinstance(t, dict) and str(t.get("attack") or "").strip().lower() == "jwt_alg_none"
    }
    additions = []
    for t in list(candidate_tasks):
        if not isinstance(t, dict):
            continue
        atk = str(t.get("attack") or "").strip().lower()
        if atk not in _VERSION_SIBLING_ATTACKS:
            continue
        method = str(t.get("method") or "GET").upper()
        fam = _api_version_family(t.get("endpoint"))
        if fam is None:
            continue
        siblings = by_family.get((method, fam)) or ()
        if len(siblings) <= 1:
            continue
        for sib in siblings:
            if sib["url"] == t.get("endpoint"):
                continue
            if atk == "jwt_alg_none":
                if method not in ("GET", "HEAD"):
                    continue
                if len(alg_none_fams) >= MAX_ALG_NONE_SITE_TASKS:
                    break
                sib_fam = _jwt_alg_none_family_key(sib["url"])
                if sib_fam in alg_none_fams:
                    continue
                if sib["status"] not in (401, 403) and not _ADMIN_PATH_RE.search(sib["path"]):
                    continue
                if contracts.STATIC_EXT_RE.search(sib["path"]) or contracts.has_placeholders(sib["url"]):
                    continue
            dedup_k = (_query_dedup_key(sib["url"], attack=atk), method, atk)
            if dedup_k in existing:
                continue
            existing.add(dedup_k)
            cloned = _build_task_from_plan(
                rundir, sib,
                {
                    "attack": atk,
                    "priority": t.get("priority", 2),
                    "primitive": t.get("primitive"),
                    "focus_params": list(t.get("focus_params") or ()),
                    "requires_auth": t.get("requires_auth"),
                    "reason": f"同源 API 版本路径别名联动（同步自 {contracts.url_path(t.get('endpoint'))}）",
                    "source": "llm_plan" if t.get("source") == "llm_plan" else ("site_passive" if t.get("source") == "site_passive" else "floor"),
                },
                by_code,
                l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data, l0_obs=l0_obs,
            )
            if cloned is not None:
                if atk == "jwt_alg_none":
                    alg_none_fams.add(_jwt_alg_none_family_key(sib["url"]))
                additions.append(cloned)
    candidate_tasks.extend(additions)


def _focus_dossier_for_llm(dossier, meta_target):
    """指定非根子路径目标时，仅把焦点子树（含其表单提交端点）送入 L1 LLM 分块规划；兄弟分支由确定性底线覆盖。"""
    if not subpath_focus_first_enabled() or not l1_target_affinity_enabled():
        return dossier
    if not isinstance(dossier, list) or not dossier:
        return dossier
    if not isinstance(meta_target, str) or not meta_target.strip():
        return dossier
    target_origin = contracts.url_origin(meta_target)
    if not target_origin:
        return dossier
    tp_norm = contracts.url_path(meta_target).rstrip("/") or "/"
    if tp_norm.lower() in _DEFAULT_HOME_PATHS:
        return dossier

    def _in_focus_tree(path_s):
        pn = (str(path_s or "/").rstrip("/") or "/")
        return pn == tp_norm or pn.startswith(tp_norm + "/")

    focus_items = []
    for item in dossier:
        if not isinstance(item, dict):
            continue
        item_url = str(item.get("url") or "")
        if contracts.url_origin(item_url) != target_origin:
            continue
        if _in_focus_tree(item.get("path")):
            focus_items.append(item)
            continue
        ep = item.get("ep") if isinstance(item.get("ep"), dict) else {}
        fp = ep.get("form_page")
        if isinstance(fp, str) and fp and contracts.url_origin(fp) == target_origin:
            if _in_focus_tree(contracts.url_path(fp)):
                focus_items.append(item)
    if 0 < len(focus_items) < len(dossier):
        return focus_items
    return dossier


def _apply_target_subpath_affinity(candidate_tasks, meta_target, dossier):
    """按 meta.target 子路径亲和度分层排序：焦点子树内任务优先，同源跨分支兄弟端点下调梯队。"""
    if not l1_target_affinity_enabled():
        return
    if not isinstance(meta_target, str) or not meta_target.strip():
        return
    target_origin = contracts.url_origin(meta_target)
    if not target_origin:
        return
    tp_norm = contracts.url_path(meta_target).rstrip("/") or "/"
    if tp_norm.lower() in _DEFAULT_HOME_PATHS:
        return

    def _in_focus_tree(path_s):
        pn = (str(path_s or "/").rstrip("/") or "/")
        return pn == tp_norm or pn.startswith(tp_norm + "/")

    focus_direct_paths = set()
    for item in dossier or ():
        if not isinstance(item, dict):
            continue
        ep = item.get("ep") if isinstance(item.get("ep"), dict) else {}
        fp = ep.get("form_page")
        if isinstance(fp, str) and fp and contracts.url_origin(fp) == target_origin:
            if _in_focus_tree(contracts.url_path(fp)):
                focus_direct_paths.add((item.get("path") or "/").rstrip("/") or "/")

    for t in candidate_tasks or ():
        if not isinstance(t, dict):
            continue
        t_url = str(t.get("endpoint") or "")
        t_path = contracts.url_path(t_url).rstrip("/") or "/"
        if _in_focus_tree(t_path) or t_path in focus_direct_paths:
            rb = t.get("readback_url")
            if isinstance(rb, str) and rb and contracts.url_origin(rb) == target_origin:
                focus_direct_paths.add(contracts.url_path(rb).rstrip("/") or "/")

    for t in candidate_tasks or ():
        if not isinstance(t, dict):
            continue
        t_url = str(t.get("endpoint") or "")
        t_path = contracts.url_path(t_url).rstrip("/") or "/"
        if contracts.url_origin(t_url) == target_origin and (_in_focus_tree(t_path) or t_path in focus_direct_paths):
            t["obs_score"] = float(t.get("obs_score") or 0.0) + 25.0
            t["target_affinity"] = "focus"
        else:
            t["tier"] = max(int(t.get("tier") or 2), 2)
            t["order_phase"] = max(int(t.get("order_phase") or 2), 3)
            t["target_affinity"] = "sibling"


def _apply_stateless_idor_demotion(candidate_tasks, auth_cap, eff_profile):
    """无多主体/已捕获会话的匿名环境下，抑制无依据泛化 IDOR 抢跑同端点技术漏洞。"""
    if (auth_cap or {}).get("mode") != "stateless_or_none":
        return
    ep_has_tech = set()
    for t in candidate_tasks or ():
        if not isinstance(t, dict):
            continue
        if str(t.get("attack") or "").strip().lower() in _TECH_PRIORITY_ATTACKS:
            ep_has_tech.add(contracts.url_path(t.get("endpoint") or ""))
    for t in candidate_tasks or ():
        if not isinstance(t, dict):
            continue
        if str(t.get("attack") or "").strip().lower() != "idor":
            continue
        t_path = contracts.url_path(t.get("endpoint") or "")
        rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
        q_keys = [str(k).lower() for k in (rc.get("query_params") or ())]
        has_id_q = any(k in _ID_QUERY_KEYS or k.endswith("_id") for k in q_keys)
        has_real_id = bool(contracts.id_positions(t_path))
        if not has_id_q and not has_real_id:
            t["tier"] = max(int(t.get("tier") or 2), 2)
            t["order_phase"] = max(int(t.get("order_phase") or 2), 3)
        elif eff_profile == "ctf" and t_path in ep_has_tech:
            t["order_phase"] = max(int(t.get("order_phase") or 2), 3)


def _prune_bare_root_stateless_idor(candidate_tasks, auth_cap):
    """无已捕获多身份的匿名场景下，若裸根路径 / 已排 auth_bypass 且无任何对象 ID/查询/请求体参数，剔除模型幻觉出的无载体 idor。"""
    if not l1_blackboard_floor_enabled():
        return candidate_tasks
    if (auth_cap or {}).get("mode") != "stateless_or_none":
        return candidate_tasks
    auth_bypass_roots = {
        (contracts.url_origin(str(t.get("endpoint") or "")) or "", str(t.get("method") or "GET").upper())
        for t in (candidate_tasks or ())
        if isinstance(t, dict)
        and str(t.get("attack") or "").strip().lower() == "auth_bypass"
        and (contracts.url_path(str(t.get("endpoint") or "")).rstrip("/") or "/") == "/"
    }
    if not auth_bypass_roots:
        return candidate_tasks
    kept = []
    for t in (candidate_tasks or ()):
        if not isinstance(t, dict):
            continue
        if (
            str(t.get("attack") or "").strip().lower() == "idor"
            and t.get("source") == "llm_plan"
            and (contracts.url_path(str(t.get("endpoint") or "")).rstrip("/") or "/") == "/"
        ):
            orig_m = (contracts.url_origin(str(t.get("endpoint") or "")) or "", str(t.get("method") or "GET").upper())
            rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
            has_any_param = bool(
                rc.get("query_params")
                or rc.get("body_params")
                or rc.get("path_params")
                or urllib.parse.urlsplit(str(t.get("endpoint") or "")).query
            )
            if orig_m in auth_bypass_roots and not has_any_param:
                continue
        kept.append(t)
    return kept


def _resolve_l1_soft_cap_for_run(rundir, meta, *, time_budget_sec=None, budget_policy=None, clock=None):
    """统一解析 L1 运行期软上限秒数与计时器（支持 budget_policy / 显式入参 / meta.config / 环境变量）。"""
    if budget_policy is not None and getattr(budget_policy, "enabled", False):
        bp_clock = getattr(budget_policy, "_clock", None)
        eff_clock = clock if callable(clock) else (bp_clock if callable(bp_clock) else time.monotonic)
        total_b = getattr(budget_policy, "budget_sec", None)
        prior_el = budget_policy.elapsed() if hasattr(budget_policy, "elapsed") else 0.0
        return compute_l1_soft_cap_sec(total_b, elapsed_sec=prior_el), eff_clock

    eff_clock = clock if callable(clock) else time.monotonic
    if time_budget_sec is not None:
        total_b = budget.parse_budget_seconds(time_budget_sec, unit="seconds", source="time_budget_sec")
        return compute_l1_soft_cap_sec(total_b, elapsed_sec=0.0), eff_clock

    meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    raw_tb = meta_cfg.get("time_budget_sec")
    try:
        total_b = budget.resolve_budget_seconds(raw_tb)
    except ValueError:
        total_b = None
    prior_el = 0.0
    if total_b is not None:
        ckpt = state.read(rundir, "checkpoint")
        if isinstance(ckpt, dict):
            raw_el = ckpt.get("elapsed_sec")
            if isinstance(raw_el, (int, float)) and not isinstance(raw_el, bool) and math.isfinite(float(raw_el)):
                prior_el = max(0.0, float(raw_el))
    return compute_l1_soft_cap_sec(total_b, elapsed_sec=prior_el), eff_clock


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

    hdr_path = os.path.join(rundir, "l0_headers.json")
    try:
        headers_data = json.load(open(hdr_path, encoding="utf-8")) if os.path.isfile(hdr_path) else {}
    except Exception:                                             # noqa: BLE001
        headers_data = {}

    dossier, by_code, _by_mu = build_endpoint_dossier(
        rundir, endpoints, l0_obs=l0_obs, auth_cap=auth_cap, headers_data=headers_data,
    )

    soft_cap_sec, eff_clock = _resolve_l1_soft_cap_for_run(
        rundir, meta, time_budget_sec=time_budget_sec, budget_policy=budget_policy, clock=clock,
    )

    # 1. 模型主导语义规划（带 <= min(120s, 0.25 * time_budget) 软刹；超时分片自动回退下方确定性 _floor_plan）
    llm_dossier = _focus_dossier_for_llm(dossier, meta.get("target") or "")
    llm_raw, llm_meta = _llm_plan_chunks(
        llm_dossier,
        auth_cap,
        call_model_fn=call_model_fn,
        soft_cap_sec=soft_cap_sec,
        clock=eff_clock,
        return_meta=True,
    )
    candidate_tasks = []
    covered_codes: set[str] = set()
    if llm_raw:
        for block in llm_raw:
            if not isinstance(block, dict):
                continue
            code = str(block.get("ep") or "").strip().upper()
            if code not in by_code:
                continue  # 幻觉编号硬过滤
            item = by_code[code]
            for p in (block.get("plans") or ()):
                if not isinstance(p, dict):
                    continue
                t = _build_task_from_plan(
                    rundir, item, dict(p, source="llm_plan"), by_code,
                    l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data, l0_obs=l0_obs,
                )
                if t is not None:
                    candidate_tasks.append(t)
                    covered_codes.add(code)

    has_cred = any(
        str(f.get("attack")) in ("auth_bypass", "unauth_access") and (f.get("outputs") or {})
        for f in (state.read(rundir, "l2_findings") or [])
        if isinstance(f, dict)
    )

    # 2. 确定性 Harness 结构底线（补齐模型漏点、离线兜底及软刹超时分片自动回退）
    for fp in _floor_plan(dossier, auth_cap, has_cred=has_cred, rundir=rundir):
        item = by_code.get(fp["ep_code"])
        if not item:
            continue
        t = _build_task_from_plan(
            rundir, item, fp, by_code,
            l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data, l0_obs=l0_obs,
        )
        if t is not None:
            candidate_tasks.append(t)
            covered_codes.add(item["code"])

    # 对因软刹跳过且带查询参数但未命中特定参数词表的只读端点，补充确定性参数差分探查，杜绝超时分片漏掉带参入口
    timed_out_codes = (llm_meta or {}).get("timed_out_codes") or ()
    for to_code in sorted(timed_out_codes):
        if to_code in covered_codes:
            continue
        item = by_code.get(to_code)
        if not isinstance(item, dict):
            continue
        q_params = list((item.get("contract") or {}).get("query_params") or ())
        if q_params:
            t_fb = _build_task_from_plan(
                rundir,
                item,
                {
                    "attack": "sqli",
                    "priority": 3,
                    "source": "floor",
                    "focus_params": q_params[:3],
                    "reason": "L1 软刹超时分片带参端点确定性参数差分回退保底",
                },
                by_code,
                l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data, l0_obs=l0_obs,
            )
            if t_fb is not None:
                candidate_tasks.append(t_fb)
                covered_codes.add(to_code)

    # 3. 站点级被动任务 + L2 新发现路径回流
    for st_task in _site_passive_tasks(rundir, endpoints, dossier, auth_cap, headers_data, target_origin=origin):
        _assign_task_ranking_fields(st_task, l0_obs=l0_obs)
        candidate_tasks.append(st_task)

    for disc_task in _tasks_from_discovered(rundir, top_n):
        _assign_task_ranking_fields(disc_task, l0_obs=l0_obs)
        candidate_tasks.append(disc_task)

    # 3.5 同源 API 版本路径别名联动（如 /api/X ↔ /api/v1/X），避免只排旧/无版本别名漏掉规范版本路径
    _expand_api_version_siblings(
        rundir, candidate_tasks, dossier, by_code,
        l0_index=l0_index, auth_tenants=auth_tenants, auth_data=auth_data, l0_obs=l0_obs,
    )

    # 3.6 目标子路径亲和度分层 + 匿名单主体泛化 IDOR 降梯队与无载体裸根幻觉剔除
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    eff_profile = str(meta_cfg.get("profile") or "blackbox").strip().lower()
    candidate_tasks = _prune_bare_root_stateless_idor(candidate_tasks, auth_cap)
    _apply_stateless_idor_demotion(candidate_tasks, auth_cap, eff_profile)
    _apply_target_subpath_affinity(candidate_tasks, meta.get("target") or "", dossier)

    # 4. 去重（同端点同攻击优先保留模型语义规划/高优先级任务；VIEW#fragment 在非 XSS 下归一到 GET）
    best = {}
    for t in candidate_tasks:
        dedup_method = "GET" if (t["method"] == "VIEW" and t["attack"] != "xss") else t["method"]
        k = (_query_dedup_key(t["endpoint"], attack=t["attack"]), dedup_method, t["attack"])
        prev = best.get(k)
        if prev is None:
            best[k] = t
            continue
        t_pref = (
            t.get("source") == "site_passive"
            if t.get("attack") == "jwt_alg_none"
            else (
                (t.get("method") == "GET" and prev.get("method") == "VIEW" and t.get("attack") != "xss")
                or t.get("source") in ("llm_plan", "discovered")
            )
        )
        p_pref = (
            prev.get("source") == "site_passive"
            if prev.get("attack") == "jwt_alg_none"
            else (
                (prev.get("method") == "GET" and t.get("method") == "VIEW" and prev.get("attack") != "xss")
                or prev.get("source") in ("llm_plan", "discovered")
            )
        )
        t_rank = (budget.task_sort_key(t)[:4], 0 if t_pref else 1)
        p_rank = (budget.task_sort_key(prev)[:4], 0 if p_pref else 1)
        if t_rank < p_rank:
            best[k] = t

    # 4.2 --profile ctf 下同端点同方法并列排出的 lfi 与 path_traversal 合并去重（底层共用同一文件读取处理器与判据）
    if eff_profile == "ctf":
        lfi_keys = [k for k in list(best.keys()) if k[2] == "lfi"]
        for ep_dk, m_dk, _ in lfi_keys:
            pt_k = (ep_dk, m_dk, "path_traversal")
            if pt_k not in best:
                continue
            t_lfi = best[(ep_dk, m_dk, "lfi")]
            t_pt = best[pt_k]
            merged_fp = list(dict.fromkeys(list(t_lfi.get("focus_params") or ()) + list(t_pt.get("focus_params") or ())))
            if (budget.task_sort_key(t_pt)[:4], 1) < (budget.task_sort_key(t_lfi)[:4], 0):
                if merged_fp:
                    t_pt["focus_params"] = merged_fp
                best.pop((ep_dk, m_dk, "lfi"), None)
            else:
                if merged_fp:
                    t_lfi["focus_params"] = merged_fp
                best.pop(pt_k, None)

    # 4.5 jwt_alg_none 全站按同源路由族单一代表去重并硬封顶 MAX_ALG_NONE_SITE_TASKS（防 LLM/兄弟扩展穿透配额）
    want_alg_origin = contracts.url_origin(origin) if origin else None
    alg_entries = [(k, t) for k, t in best.items() if t.get("attack") == "jwt_alg_none"]
    if alg_entries:
        for k, _t in alg_entries:
            best.pop(k, None)
        alg_by_fam = {}
        alg_fam_order = []
        for k, t in alg_entries:
            if want_alg_origin and contracts.url_origin(t.get("endpoint")) != want_alg_origin:
                continue
            fam_k = _jwt_alg_none_family_key(t.get("endpoint"))
            raw_alg_rank = t.get("_alg_rank")
            alg_rank_tup = (
                tuple(raw_alg_rank)
                if isinstance(raw_alg_rank, (list, tuple)) and raw_alg_rank
                else (9,)
            )
            rank = (
                0 if t.get("source") == "site_passive" else 1,
                alg_rank_tup,
                budget.task_sort_key(t),
            )
            prev_fam = alg_by_fam.get(fam_k)
            if prev_fam is None:
                alg_fam_order.append(fam_k)
                alg_by_fam[fam_k] = (rank, k, t)
            elif rank < prev_fam[0]:
                alg_by_fam[fam_k] = (rank, k, t)
        alg_fam_order.sort(key=lambda fk: alg_by_fam[fk][0])
        for fk in alg_fam_order[:MAX_ALG_NONE_SITE_TASKS]:
            _r, k, t = alg_by_fam[fk]
            best[k] = t

    # 4.6 大规模 SPA 匿名环境（stateless_or_none 且候选 > 60）下按同源路由前缀族折叠 unauth_access / auth_bypass 的 Tier-1 占槽（不丢弃，超额降为 Tier-2 Phase-3）
    if (
        l1_anon_family_cap_enabled()
        and (auth_cap or {}).get("mode") == "stateless_or_none"
        and len(best) > 60
    ):
        def _anon_cap_rank(t_obj: dict) -> tuple:
            raw_ep = str(t_obj.get("endpoint") or "")
            t_path = contracts.url_path(raw_ep)
            norm_p = t_path.rstrip("/") or "/"
            has_high_path = bool(
                _ADMIN_PATH_RE.search(t_path)
                or _EXPORT_PATH_RE.search(t_path)
                or _AUTH_PATH_RE.search(t_path)
                or (t_obj.get("attack") == "auth_bypass" and norm_p.lower() in _DEFAULT_HOME_PATHS)
            )
            rc = t_obj.get("request_contract") if isinstance(t_obj.get("request_contract"), dict) else {}
            has_carrier = bool(
                t_obj.get("focus_params")
                or rc.get("query_params")
                or rc.get("body_params")
                or rc.get("path_params")
                or urllib.parse.urlsplit(raw_ep).query
            )
            d_it = _by_mu.get((t_obj.get("method"), raw_ep)) or _by_mu.get((t_obj.get("method"), raw_ep.split("#", 1)[0]))
            d_st = d_it.get("status") if isinstance(d_it, dict) else None
            d_frefs = ((d_it.get("feat") or {}).get("feature_refs") or ()) if (isinstance(d_it, dict) and isinstance(d_it.get("feat"), dict)) else ()
            has_auth_boundary = bool(
                d_st in (401, 403)
                or "actor_boundary:200_vs_deny" in d_frefs
                or "actor_boundary:auth_gated" in d_frefs
            )
            return (
                0 if (has_high_path or has_auth_boundary or has_carrier) else 1,
                0 if has_high_path else 1,
                0 if has_carrier else 1,
                0 if has_auth_boundary else 1,
                budget.task_sort_key(t_obj),
            )

        for atk_name, site_cap in (
            ("unauth_access", MAX_ANON_UNAUTH_TIER1),
            ("auth_bypass", MAX_ANON_BYPASS_TIER1),
        ):
            tier1_pool = []
            for t in best.values():
                if not isinstance(t, dict) or t.get("attack") != atk_name:
                    continue
                raw_tr = t.get("tier")
                try:
                    tr_num = int(raw_tr) if raw_tr is not None else 2
                except (TypeError, ValueError):
                    tr_num = 2
                if tr_num == 1:
                    tier1_pool.append(t)
            if not tier1_pool:
                continue
            by_fam: dict[tuple[str, str], list[dict]] = {}
            for t in tier1_pool:
                fam_k = (
                    contracts.url_origin(t.get("endpoint")) or "",
                    _jwt_route_family_key(contracts.url_path(t.get("endpoint"))),
                )
                by_fam.setdefault(fam_k, []).append(t)
            fam_reps = []
            to_demote = []
            for fam_items in by_fam.values():
                fam_items.sort(key=_anon_cap_rank)
                fam_reps.append(fam_items[0])
                to_demote.extend(fam_items[1:])
            fam_reps.sort(key=_anon_cap_rank)
            to_demote.extend(fam_reps[site_cap:])
            for t in to_demote:
                t["tier"] = max(int(t.get("tier") or 2), 2)
                t["order_phase"] = max(int(t.get("order_phase") or 2), 3)

    # 5. 单端点分轨配额保护与同模板多对象 ID 限流（site_passive/headers 不占单端点主动槽位；预算富余时回填同模板次优实例）
    MAX_AUTHZ_PER_EP = 2
    MAX_TECH_PER_EP = 3
    MAX_TOTAL_PER_EP = 4

    by_ep_authz: dict[tuple[str, str], int] = {}
    by_ep_tech: dict[tuple[str, str], int] = {}
    by_ep_total: dict[tuple[str, str], int] = {}
    by_tpl: dict[tuple, int] = {}
    deferred_by_tpl: list[dict] = []
    tasks = []

    def _ep_quota_allows(t_obj: dict, ep_k: tuple[str, str]) -> bool:
        if t_obj.get("source") in ("headers", "site_passive"):
            return True
        tot = by_ep_total.get(ep_k, 0)
        if tot >= MAX_TOTAL_PER_EP:
            return False
        is_authz_phase = int(t_obj.get("order_phase") or 2) == 1
        if is_authz_phase:
            return by_ep_authz.get(ep_k, 0) < MAX_AUTHZ_PER_EP
        return by_ep_tech.get(ep_k, 0) < MAX_TECH_PER_EP

    def _consume_ep_quota(t_obj: dict, ep_k: tuple[str, str]) -> None:
        if t_obj.get("source") in ("headers", "site_passive"):
            return
        by_ep_total[ep_k] = by_ep_total.get(ep_k, 0) + 1
        if int(t_obj.get("order_phase") or 2) == 1:
            by_ep_authz[ep_k] = by_ep_authz.get(ep_k, 0) + 1
        else:
            by_ep_tech[ep_k] = by_ep_tech.get(ep_k, 0) + 1

    sorted_best = sorted(best.values(), key=budget.task_sort_key)
    # 预留有界 Tier>=2 技术与客户端安全配额（最高 20% top_n），防止大站点 Tier-1 满额时 100% 饿死 XSS/CSRF/Upload
    tier2_pool_size = sum(1 for t in sorted_best if int(t.get("tier") or 2) >= 2)
    tier2_reserve = min(tier2_pool_size, max(12, top_n // 5)) if tier2_pool_size > 0 else 0
    tier1_primary_cap = max(1, top_n - tier2_reserve)
    tier1_selected = 0
    deferred_tier1: list[dict] = []

    for t in sorted_best:
        ep_key = ((t.get("endpoint") or "").split("#", 1)[0], t.get("method") or "GET")
        if not _ep_quota_allows(t, ep_key):
            continue
        is_t1 = int(t.get("tier") or 2) <= 1
        if is_t1 and tier1_selected >= tier1_primary_cap:
            deferred_tier1.append(t)
            continue
        tpl_key = _endpoint_template_cap_key(t)
        anon_single_tpl = (
            (auth_cap or {}).get("mode") == "stateless_or_none"
            and int(t.get("order_phase") or 2) == 1
            and os.environ.get("FX_L1_ANON_TEMPLATE_SINGLE_REP", "1").strip() != "0"
        )
        if tpl_key is not None:
            eff_tpl_cap = (
                1
                if anon_single_tpl
                else (
                    max(MAX_PER_TEMPLATE_ATTACK, 3)
                    if (len(auth_tenants) >= 2 and t.get("method") in _WRITE_METHODS and t.get("attack") == "xss")
                    else MAX_PER_TEMPLATE_ATTACK
                )
            )
            t_cnt = by_tpl.get(tpl_key, 0)
            if t_cnt >= eff_tpl_cap:
                deferred_by_tpl.append(t)
                continue
            by_tpl[tpl_key] = t_cnt + 1
        _consume_ep_quota(t, ep_key)
        if is_t1:
            tier1_selected += 1
        tasks.append(t)
        if len(tasks) >= top_n:
            break

    if len(tasks) < top_n and (deferred_tier1 or deferred_by_tpl):
        _deferred_tpl_ids = {id(x) for x in deferred_by_tpl}
        for t in (deferred_tier1 + deferred_by_tpl):
            if len(tasks) >= top_n:
                break
            ep_key = ((t.get("endpoint") or "").split("#", 1)[0], t.get("method") or "GET")
            if not _ep_quota_allows(t, ep_key):
                continue
            if (
                id(t) in _deferred_tpl_ids
                and (auth_cap or {}).get("mode") == "stateless_or_none"
                and int(t.get("order_phase") or 2) == 1
                and os.environ.get("FX_L1_ANON_TEMPLATE_SINGLE_REP", "1").strip() != "0"
            ):
                t["order_phase"] = max(int(t.get("order_phase") or 2), 2)
            _consume_ep_quota(t, ep_key)
            tasks.append(t)
        tasks.sort(key=budget.task_sort_key)

    _p1_cap_raw = str(os.environ.get("FX_L1_PHASE1_FAIR_CAP", "12") or "12").strip()
    try:
        _p1_cap = int(_p1_cap_raw)
    except ValueError:
        _p1_cap = 12
    if _p1_cap > 0:
        _p1_active = [
            t for t in tasks
            if isinstance(t, dict)
            and int(t.get("tier") or 2) == 1
            and int(t.get("order_phase") or 2) == 1
            and str(t.get("primitive") or "") != "passive_http_audit"
            and str(t.get("source") or "") not in ("headers", "site_passive")
        ]
        if len(_p1_active) > _p1_cap:
            _p1_active.sort(key=lambda t: (
                int(t.get("priority", 9)),
                -float(t.get("obs_score", 0.0)),
                str(t.get("task_id") or ""),
            ))
            for _surplus_t in _p1_active[_p1_cap:]:
                _surplus_t["order_phase"] = 2
            tasks.sort(key=budget.task_sort_key)

    if os.environ.get("FX_L1_PHASE2_FAMILY_RR", "1").strip() != "0":
        _promo_families = ("xxe", "graphql", "mass_assignment", "oauth_redirect", "deserialization")
        _p2_t1_fams = {
            str(t.get("attack") or "").strip().lower()
            for t in tasks
            if isinstance(t, dict)
            and int(t.get("tier") or 2) == 1
            and int(t.get("order_phase") or 2) == 2
            and str(t.get("primitive") or "") != "passive_http_audit"
        }
        for _pfam in _promo_families:
            if _pfam in _p2_t1_fams:
                continue
            _cands = [
                t for t in tasks
                if isinstance(t, dict)
                and str(t.get("attack") or "").strip().lower() == _pfam
                and int(t.get("tier") or 2) == 2
                and int(t.get("order_phase") or 2) == 2
                and int(t.get("priority", 9)) <= 2
                and str(t.get("primitive") or "") != "passive_http_audit"
            ]
            if _cands:
                _cands.sort(key=lambda t: (
                    int(t.get("priority", 9)),
                    -float(t.get("obs_score", 0.0)),
                    str(t.get("task_id") or ""),
                ))
                _cands[0]["tier"] = 1
        _p2_by_fam: dict[str, list[dict]] = {}
        for _t in tasks:
            if (
                isinstance(_t, dict)
                and int(_t.get("tier") or 2) == 1
                and int(_t.get("order_phase") or 2) == 2
                and str(_t.get("primitive") or "") != "passive_http_audit"
            ):
                _atk_k = str(_t.get("attack") or "").strip().lower()
                _p2_by_fam.setdefault(_atk_k, []).append(_t)
        if len(_p2_by_fam) >= 2:
            for _fam_list in _p2_by_fam.values():
                _fam_list.sort(key=lambda t: (
                    int(t.get("priority", 9)),
                    -float(t.get("obs_score", 0.0)),
                    str(t.get("task_id") or ""),
                ))
                for _f_idx, _ft in enumerate(_fam_list):
                    _ft["rr_wave"] = _f_idx // 2
            tasks.sort(key=budget.task_sort_key)

    for t in tasks:
        t.pop("_alg_rank", None)

    # 构建并落盘有状态 API Producer -> Consumer 依赖图（0o600）
    _rg_meta = state.read(rundir, "meta")
    _rg_cfg = _rg_meta.get("config") if isinstance(_rg_meta, dict) and isinstance(_rg_meta.get("config"), dict) else {}
    _rg_ids = None
    _ids_path = os.path.join(rundir, "l0_ids.json")
    if os.path.isfile(_ids_path):
        try:
            with open(_ids_path, encoding="utf-8") as _idf:
                _rg_ids = json.load(_idf)
        except (OSError, ValueError, TypeError):
            _rg_ids = None
    _rg_bb = None
    try:
        _tgt_orig = contracts.url_origin(str((_rg_meta or {}).get("target") or ""))
        if _tgt_orig:
            _rg_bb = state.get_origin_blackboard(rundir, _tgt_orig)
    except Exception:                                             # noqa: BLE001
        _rg_bb = None
    _rg_existing = resource_graph.load_resource_graph(rundir)
    _rg = resource_graph.build_resource_graph(
        endpoints,
        l0_ids=_rg_ids,
        blackboard=_rg_bb,
        existing_graph=_rg_existing,
    )
    resource_graph.save_resource_graph(rundir, _rg)
    _allow_sc = resource_graph.stateful_create_enabled(_rg_cfg)

    kept_tasks = []
    for t in tasks:
        ep_u = str(t.get("endpoint") or "")
        if not contracts.has_placeholders(ep_u):
            kept_tasks.append(t)
            continue
        bound = resource_graph.resolve_consumer_binding(_rg, t)
        if bound and bound.get("object_id"):
            t["endpoint"] = resource_graph.bind_url_placeholder(ep_u, str(bound["object_id"]))
            t["resource_family"] = bound.get("resource") or ""
            t["bound_object_id"] = bound.get("object_id") or ""
            if bound.get("owner_identity"):
                t["bound_owner_identity"] = bound["owner_identity"]
            kept_tasks.append(t)
            continue
        rn = resource_graph._resource_family_from_path(ep_u)
        if _allow_sc and rn and resource_graph.get_producer_for_resource(_rg, rn) is not None:
            t["needs_resource_binding"] = True
            t["resource_family"] = rn
            kept_tasks.append(t)
    tasks = kept_tasks
    if budget.closure_prune_enabled() and top_n and len(tasks) > top_n:
        tasks, _dropped_closure = budget.apply_closure_preserving_budget(tasks, _rg, max_tasks=top_n)
    state.write(rundir, "l1", tasks)
    return tasks
