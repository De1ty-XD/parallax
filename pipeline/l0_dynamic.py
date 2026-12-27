#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L0 动态流量补盲（Playwright SPA 只读测绘 + Burp MCP / 离线 XML/HAR 流量导入）。

约束：
1. Playwright 默认 auto（检出 SPA 挂载壳或显式开启时启动，FX_L0_BROWSER_RECON=0 硬关闭）；Burp 导入默认关闭。
2. 统一过 tools.check_scope、过滤静态资源、仅保留参数与头名元数据，零原始正文与秘密落盘，写方法仅记契约不发送。
3. 外部依赖不可用时记录原因并回退静态分析。
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser

_HERE = os.path.dirname(os.path.abspath(__file__))
_MVP = os.path.join(os.path.dirname(_HERE), "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth  # noqa: E402
import burp_mcp  # noqa: E402
import contracts  # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402

SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "VIEW"})
_ALL_METHODS = SAFE_HTTP_METHODS | frozenset({"POST", "PUT", "PATCH", "DELETE"})
_STATIC_EXTS = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp",
)
_SCRIPT_EXTS = (".js", ".mjs")
_HTTP_REQ_LINE_RE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)\s+(\S+)\s+HTTP/\d\.\d\s*$", re.I)
_HTTP_RESP_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")
_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "id_token", "jwt", "api_key", "apikey",
    "key", "secret", "password", "passwd", "auth", "authorization",
    "session", "session_id", "sid", "cookie", "sig", "signature",
    "refresh_token", "client_secret", "access_key", "credential", "x_api_key",
})
_SENSITIVE_QUERY_NAMES = {key.replace("_", "") for key in _SENSITIVE_QUERY_KEYS}
_FORM_PAIR_RE = re.compile(r"[A-Za-z0-9_.%+~-]+=[^&\s]*")
_SAFE_WRITE_STUB_BODY = '{"status":"ok","code":0,"data":{}}'
_SAFE_STORAGE_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_STORAGE_PREFIX_RE = re.compile(r"^(?:local|session)Storage:", re.I)
_JS_STORAGE_CALL_RE = re.compile(
    r"""\b(?:local|session)Storage\s*\.\s*(?:getItem|setItem|removeItem)\(\s*["']([^"'\n]{1,80})["']"""
)
_DEFAULT_STORAGE_TOKEN_KEYS = ("token", "access_token", "jwt", "auth_token", "id_token")


def safe_write_stub_enabled() -> bool:
    """回滚开关：非安全写请求拦截后是否向浏览器渲染层返回本地零外发空成功 JSON（FX_L0_SAFE_WRITE_STUB=0 回退 route.abort）。"""
    return os.environ.get("FX_L0_SAFE_WRITE_STUB", "1").strip() != "0"


def unauth_shell_mock_enabled() -> bool:
    """可选开关：匿名无凭据态下是否启用轻量前端撑壳模式（默认关闭，仅 FX_L0_UNAUTH_SHELL_MOCK=1 开启）。"""
    return os.environ.get("FX_L0_UNAUTH_SHELL_MOCK", "0").strip() == "1"


def _redact_url(url):
    """对 URL 查询串里的敏感凭据参数脱敏，保留键名与非敏感查询值。"""
    text = str(url or "")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return auth.redact(text)
    pairs = []
    netloc = parts.netloc.rsplit("@", 1)[-1]
    changed = netloc != parts.netloc
    for chunk in parts.query.split("&"):
        if "=" in chunk:
            rk, rv = chunk.split("=", 1)
            dk = re.sub(r"[_-]", "", urllib.parse.unquote_plus(rk).strip().lower())
            if dk in _SENSITIVE_QUERY_NAMES and rv:
                pairs.append(f"{rk}=<redacted>")
                changed = True
            else:
                pairs.append(chunk)
        else:
            pairs.append(chunk)
    red = (urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "&".join(pairs), parts.fragment))
           if changed else text)
    return auth.redact(red)


def burp_import_enabled(meta=None, override=None):
    """默认关闭：仅 override=True、meta.config.import_burp=True 或 FX_L0_IMPORT_BURP=='1' 时启用。"""
    if override is not None:
        return bool(override)
    cfg = (meta or {}).get("config") or {}
    if cfg.get("import_burp"):
        return True
    return os.environ.get("FX_L0_IMPORT_BURP") == "1"


def browser_recon_enabled(meta=None, override=None):
    """显式启用检查：override=True、meta.config.browser_recon=True 或 FX_L0_BROWSER_RECON=='1' 时为 True。"""
    if override is not None:
        return bool(override)
    cfg = (meta or {}).get("config") if isinstance(meta, dict) else {}
    cfg = cfg if isinstance(cfg, dict) else {}
    if cfg.get("no_browser_recon"):
        return False
    if cfg.get("browser_recon"):
        return True
    return os.environ.get("FX_L0_BROWSER_RECON") == "1"


_SPA_MOUNT_SHELL_RE = re.compile(
    r"(?:<(?:div|main)\b[^>]{0,120}?\bid\s*=\s*[\"\'](?:root|app|__next|__nuxt|spa-root)[\"\'][^>]*>\s*</(?:div|main)>"
    r"|<(?:app-root|router-outlet)\b"
    r"|\b(?:data-reactroot|ng-version|data-v-app)\b"
    r"|\bwindow\.__(?:NEXT_DATA|NUXT)__\b"
    r"|<script\b[^>]{0,160}?\btype\s*=\s*[\"\']module[\"\'][^>]{0,160}?\bsrc\s*=)",
    re.I,
)


def detect_spa_shell(crawl: dict | None) -> tuple[bool, str]:
    """基于静态 L0 已采集的 HTML 正文与同源脚本清单判定目标是否为前端渲染 SPA 挂载壳。"""
    if not isinstance(crawl, dict):
        return False, "empty_crawl"
    scripts = [s for s in (crawl.get("scripts") or ()) if isinstance(s, dict) and s.get("url")]
    bodies = crawl.get("bodies") if isinstance(crawl.get("bodies"), dict) else {}
    forms = crawl.get("forms") if isinstance(crawl.get("forms"), list) else []
    if not bodies:
        return False, "no_html_bodies"

    for _u, raw_html in list(bodies.items())[:8]:
        if not isinstance(raw_html, str) or not raw_html:
            continue
        sample = raw_html[:32768]
        if _SPA_MOUNT_SHELL_RE.search(sample) and (scripts or "<script" in sample.lower()):
            return True, "spa_mount_with_bundle"
    if len(scripts) >= 2 and not forms:
        first_html = next((v for v in bodies.values() if isinstance(v, str) and v), "")
        if 0 < len(first_html) <= 4096 and "<a " not in first_html.lower():
            return True, "minimal_html_multi_bundle"
    return False, "static_html"


def should_run_browser_recon(meta=None, override=None, *, crawl=None) -> tuple[bool, str]:
    """自适应/显式决策 Playwright 启用状态：兼容 FX_L0_BROWSER_RECON=0 硬关、=1 强开与默认 auto SPA 触发。"""
    if override is False:
        return False, "explicit_override_off"
    if override is True:
        return True, "explicit_override"
    cfg = (meta or {}).get("config") if isinstance(meta, dict) else {}
    cfg = cfg if isinstance(cfg, dict) else {}
    if cfg.get("no_browser_recon"):
        return False, "cli_no_browser_recon"
    env_raw = os.environ.get("FX_L0_BROWSER_RECON")
    if env_raw is not None and env_raw.strip().lower() in ("0", "false", "off", "no"):
        return False, "env_disabled"
    if cfg.get("browser_recon"):
        return True, "meta_browser_recon"
    if env_raw is not None and env_raw.strip().lower() in ("1", "true", "on", "yes"):
        return True, "env_forced"
    is_spa, why = detect_spa_shell(crawl)
    if is_spa:
        return True, f"auto_spa:{why}"
    return False, "static_sufficient"


def burp_file_path(meta=None, override_path=None) -> str:
    if isinstance(override_path, str) and override_path.strip():
        return override_path.strip()
    cfg = (meta or {}).get("config") if isinstance(meta, dict) else {}
    cfg = cfg if isinstance(cfg, dict) else {}
    p = cfg.get("burp_file") or os.environ.get("FX_L0_BURP_FILE") or ""
    return str(p).strip() if isinstance(p, str) else ""


@dataclass
class TrafficRecord:
    method: str
    url: str
    status: int | None = None
    content_type: str = ""
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)
    resource_type: str = ""
    source_kind: str = ""
    observed_by: str = "anonymous"
    json_like: bool = False
    is_websocket: bool = False
    from_url: str = ""
    request_content_type: str = ""
    param_types: dict[str, str] = field(default_factory=dict)
    header_params: list[str] = field(default_factory=list)
    file_fields: list[str] = field(default_factory=list)
    has_file_input: bool = False
    graphql_op: dict | None = None
    body_skeleton: dict | list | None = None
    body_leaf_pointers: list[str] = field(default_factory=list)
    unverified_shell_probe: bool = False


def _origin_tuple(url):
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
        scheme = parts.scheme.lower()
        if scheme == "ws":
            scheme = "http"
        elif scheme == "wss":
            scheme = "https"
        if scheme not in ("http", "https") or not parts.hostname:
            return None
        port = parts.port or (443 if scheme == "https" else 80)
        return scheme, parts.hostname.lower(), port
    except ValueError:
        return None


def _same_origin(url_a, url_b):
    oa = _origin_tuple(url_a)
    return oa is not None and oa == _origin_tuple(url_b)


def _scope_url_for_check(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() == "ws":
        return urllib.parse.urlunsplit(("http",) + parts[1:])
    if parts.scheme.lower() == "wss":
        return urllib.parse.urlunsplit(("https",) + parts[1:])
    return url


def _websocket_url(url):
    parts = urllib.parse.urlsplit(url)
    scheme = {"http": "ws", "https": "wss"}.get(parts.scheme)
    return urllib.parse.urlunsplit((scheme,) + parts[1:]) if scheme else url


def _json_val_type(val) -> str:
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return "string"


_GQL_QUERY_OP_RE = re.compile(r"^\s*(query|mutation)\b(?:\s+([A-Za-z_][A-Za-z0-9_]{0,63}))?", re.I)
_GQL_SHORTHAND_FIELD_RE = re.compile(r"^\s*\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\b")


def parse_body_schema(raw_body, content_type="") -> dict:
    """提取请求体参数键名、JSON 字段类型、文件域与 GraphQL 操作元数据，绝不保留任何原始字段值。"""
    schema = {
        "body_params": [],
        "param_types": {},
        "file_fields": [],
        "has_file_input": False,
        "request_content_type": "",
        "graphql_op": None,
        "body_skeleton": None,
        "body_leaf_pointers": [],
    }
    media_type = (content_type or "").partition(";")[0].strip().lower()
    if media_type and re.fullmatch(r"[a-z0-9.+_-]+/[a-z0-9.+_-]+", media_type):
        schema["request_content_type"] = media_type
    if not raw_body:
        return schema
    if isinstance(raw_body, bytes):
        raw_text = raw_body.decode("utf-8", errors="replace")
    elif isinstance(raw_body, (dict, list)):
        raw_text = json.dumps(raw_body)
    else:
        raw_text = str(raw_body)
    stripped = raw_text.strip()
    if not stripped:
        return schema

    if media_type == "application/json" or media_type.endswith("+json") or (
            not media_type and stripped.startswith(("{", "["))):
        try:
            data = json.loads(stripped)
        except ValueError:
            return schema
        if not schema["request_content_type"]:
            schema["request_content_type"] = "application/json"
        rows = data if isinstance(data, list) else [data]
        keys: list[str] = []
        ptypes: dict[str, str] = {}
        built_skeleton = contracts.build_body_skeleton(data, preserve_graphql_query=True)
        for row in rows[:8]:
            if not isinstance(row, dict):
                continue
            for k, v in row.items():
                if not isinstance(k, str) or not k:
                    continue
                keys.append(k)
                if k not in ptypes and v is not None:
                    ptypes[k] = _json_val_type(v)
            q_txt = row.get("query")
            if schema["graphql_op"] is None and isinstance(q_txt, str) and q_txt.strip():
                op_kind, op_name = "query", ""
                m_op = _GQL_QUERY_OP_RE.match(q_txt)
                if m_op:
                    op_kind = m_op.group(1).lower()
                    op_name = m_op.group(2) or ""
                if not op_name:
                    inner = re.sub(r"^\s*(?:query|mutation)\b[^{]*", "", q_txt, count=1, flags=re.I)
                    m_sh = _GQL_SHORTHAND_FIELD_RE.match(inner)
                    if m_sh and not m_sh.group(1).startswith("__"):
                        op_name = m_sh.group(1)
                var_types: dict[str, str] = {}
                vars_skeleton = None
                if isinstance(row.get("variables"), dict):
                    vars_skeleton = contracts.build_body_skeleton(row["variables"])
                    for vk, vv in row["variables"].items():
                        if isinstance(vk, str) and vk:
                            keys.append(vk)
                            var_types[vk] = _json_val_type(vv)
                            ptypes.setdefault(vk, var_types[vk])
                if op_name:
                    schema["graphql_op"] = contracts.sanitize_graphql_op({
                        "kind": op_kind,
                        "name": op_name,
                        "args": var_types,
                        "query": q_txt,
                        "variables_skeleton": vars_skeleton if isinstance(vars_skeleton, dict) else {},
                        **({"body_skeleton": built_skeleton} if isinstance(built_skeleton, (dict, list)) else {}),
                    })
        schema["body_params"] = list(dict.fromkeys(keys))
        schema["param_types"] = contracts.sanitize_param_types(ptypes)
        if isinstance(built_skeleton, (dict, list)):
            schema["body_skeleton"] = built_skeleton
            schema["body_leaf_pointers"] = contracts.extract_leaf_pointers(built_skeleton)
        return schema

    if media_type == "multipart/form-data":
        if "\r" in content_type or "\n" in content_type:
            return schema
        header = f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
        body = raw_body if isinstance(raw_body, bytes) else raw_text.encode("utf-8")
        try:
            parsed = BytesParser(policy=policy.default).parsebytes(header + body)
        except Exception:                                         # noqa: BLE001
            return schema
        names: list[str] = []
        f_fields: list[str] = []
        for part in parsed.iter_parts():
            if part.get_content_disposition() != "form-data":
                continue
            name = part.get_param("name", header="content-disposition")
            if not name:
                continue
            names.append(name)
            if part.get_filename() is not None:
                f_fields.append(name)
        schema["body_params"] = list(dict.fromkeys(names))
        schema["file_fields"] = list(dict.fromkeys(f_fields))
        schema["has_file_input"] = bool(f_fields)
        schema["request_content_type"] = "multipart/form-data"
        text_fields = [n for n in dict.fromkeys(names) if n not in set(f_fields)]
        if text_fields:
            flat_sk = {n: "1" for n in text_fields[:24]}
            schema["body_skeleton"] = flat_sk
            schema["body_leaf_pointers"] = contracts.extract_leaf_pointers(flat_sk)
        return schema

    if media_type == "application/x-www-form-urlencoded" or (
            not media_type and all(_FORM_PAIR_RE.fullmatch(part) for part in stripped.split("&"))):
        names = [key for chunk in stripped.split("&") if "=" in chunk
                 for key, _ in urllib.parse.parse_qsl(chunk, keep_blank_values=True) if key]
        schema["body_params"] = list(dict.fromkeys(names))
        if not schema["request_content_type"] and names:
            schema["request_content_type"] = "application/x-www-form-urlencoded"
        if names:
            flat_sk = {n: "1" for n in list(dict.fromkeys(names))[:24]}
            schema["body_skeleton"] = flat_sk
            schema["body_leaf_pointers"] = contracts.extract_leaf_pointers(flat_sk)
        return schema
    if "xml" in media_type or (not media_type and stripped.startswith("<") and stripped.endswith(">")):
        if not schema["request_content_type"]:
            schema["request_content_type"] = media_type or "application/xml"
    return schema


def parse_body_param_names(raw_body, content_type=""):
    """仅提取请求体字段键名，绝不保留参数值。"""
    if not raw_body:
        return []
    media_type = (content_type or "").partition(";")[0].strip().lower()
    if isinstance(raw_body, bytes):
        raw_text = raw_body.decode("utf-8", errors="replace")
    elif isinstance(raw_body, (dict, list)):
        raw_text = json.dumps(raw_body)
    else:
        raw_text = str(raw_body)
    stripped = raw_text.strip()
    if not stripped:
        return []
    if media_type == "application/json" or media_type.endswith("+json") or (
            not media_type and stripped.startswith(("{", "["))):
        try:
            data = json.loads(stripped)
        except ValueError:
            return []
        rows = data if isinstance(data, list) else [data]
        return list(dict.fromkeys(key for row in rows if isinstance(row, dict) for key in row if key))
    if media_type == "multipart/form-data":
        if "\r" in content_type or "\n" in content_type:
            return []
        header = f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
        body = raw_body if isinstance(raw_body, bytes) else raw_text.encode("utf-8")
        parsed = BytesParser(policy=policy.default).parsebytes(header + body)
        return list(dict.fromkeys(
            name for part in parsed.iter_parts()
            if part.get_content_disposition() == "form-data"
            and (name := part.get_param("name", header="content-disposition"))
        ))
    if media_type == "application/x-www-form-urlencoded" or (
            not media_type and all(_FORM_PAIR_RE.fullmatch(part) for part in stripped.split("&"))):
        names = [key for chunk in stripped.split("&") if "=" in chunk
                 for key, _ in urllib.parse.parse_qsl(chunk, keep_blank_values=True) if key]
        return list(dict.fromkeys(names))
    return []


def _extract_raw_http_block(raw_text, *, is_websocket=False, base_url=""):
    """解析单个原始 HTTP 请求/响应文本或 JSON 条目，只抽取结构元数据（零响应正文与秘密）。"""
    if isinstance(raw_text, dict):
        explicit_method = raw_text.get("method")
        method = str(explicit_method or "GET").upper()
        url = str(raw_text.get("url") or raw_text.get("uri") or raw_text.get("path") or "")
        req_text = str(raw_text.get("request") or raw_text.get("rawRequest") or "")
        resp_text = str(raw_text.get("response") or raw_text.get("rawResponse") or "")
        status = raw_text.get("status") or raw_text.get("statusCode") or raw_text.get("status_code")
        ctype = str(raw_text.get("content_type") or raw_text.get("contentType") or raw_text.get("mimeType") or "")
        req_ctype = str(raw_text.get("request_content_type") or raw_text.get("requestContentType") or "")
        body_raw = raw_text.get("request_body") or raw_text.get("body") or ""
        parsed_names = []
        parsed_rec = None
        if req_text and (not url or not body_raw or not explicit_method):
            parsed_rec = _extract_raw_http_block(req_text, is_websocket=is_websocket, base_url=base_url)
            if parsed_rec:
                if not url:
                    url = parsed_rec.url
                if not explicit_method:
                    method = parsed_rec.method
                parsed_names = parsed_rec.body_params
        if resp_text and (status is None or not ctype):
            for line in resp_text.splitlines():
                rm = _HTTP_RESP_LINE_RE.match(line.strip())
                if rm and status is None:
                    status = int(rm.group(1))
                elif line.lower().startswith("content-type:") and not ctype:
                    ctype = line.split(":", 1)[1].strip()
        if not url:
            return None
        if url.startswith("/") and base_url:
            url = urllib.parse.urljoin(base_url.rstrip("/") + "/", url)
        ws = bool(is_websocket or url.lower().startswith(("ws://", "wss://")) or raw_text.get("is_websocket"))
        if ws:
            url = _websocket_url(url)
        if method not in _ALL_METHODS:
            method = "GET"
        q_names = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True) if k]
        explicit_names = raw_text.get("body_params")
        b_names = ([name for name in explicit_names if isinstance(name, str) and name]
                   if isinstance(explicit_names, list) else [])
        b_schema = parse_body_schema(body_raw, req_ctype)
        if parsed_rec is not None:
            if not b_schema["request_content_type"] and parsed_rec.request_content_type:
                b_schema["request_content_type"] = parsed_rec.request_content_type
            if not b_schema["param_types"] and parsed_rec.param_types:
                b_schema["param_types"] = dict(parsed_rec.param_types)
            if not b_schema["file_fields"] and parsed_rec.file_fields:
                b_schema["file_fields"] = list(parsed_rec.file_fields)
                b_schema["has_file_input"] = bool(parsed_rec.has_file_input or parsed_rec.file_fields)
            if b_schema["graphql_op"] is None and parsed_rec.graphql_op is not None:
                b_schema["graphql_op"] = dict(parsed_rec.graphql_op)
            if not isinstance(b_schema.get("body_skeleton"), (dict, list)) and isinstance(parsed_rec.body_skeleton, (dict, list)):
                b_schema["body_skeleton"] = parsed_rec.body_skeleton
                b_schema["body_leaf_pointers"] = list(parsed_rec.body_leaf_pointers or [])
        b_names = b_names or parsed_names or b_schema["body_params"] or parse_body_param_names(body_raw, req_ctype)
        raw_hdrs = raw_text.get("headers") if isinstance(raw_text.get("headers"), (dict, list)) else []
        h_names = contracts.sanitize_header_names(
            list(raw_hdrs if isinstance(raw_hdrs, list) else raw_hdrs.keys())
            + (list(parsed_rec.header_params) if parsed_rec is not None else [])
        )
        st_int = int(status) if isinstance(status, (int, str)) and str(status).isdigit() else None
        return TrafficRecord(
            method=method,
            url=_redact_url(url),
            status=None if method not in SAFE_HTTP_METHODS else st_int,
            content_type=ctype.split(";", 1)[0].strip(),
            query_params=list(dict.fromkeys(q_names)),
            body_params=list(dict.fromkeys(b_names)),
            resource_type="websocket" if ws else str(raw_text.get("resource_type") or "xhr"),
            source_kind=str(raw_text.get("source_kind") or "burp_mcp"),
            json_like=("json" in ctype.lower() or "json" in b_schema["request_content_type"]),
            is_websocket=ws,
            request_content_type=b_schema["request_content_type"],
            param_types=b_schema["param_types"],
            header_params=h_names,
            file_fields=b_schema["file_fields"],
            has_file_input=b_schema["has_file_input"],
            graphql_op=b_schema["graphql_op"],
            body_skeleton=b_schema.get("body_skeleton"),
            body_leaf_pointers=list(b_schema.get("body_leaf_pointers") or []),
        )

    text = str(raw_text or "")
    lines = text.splitlines()
    if not lines:
        return None
    method, req_target, host = "GET", "", ""
    req_ctype = ""
    req_hdr_names: list[str] = []
    status = None
    resp_ctype = ""
    body_lines = []
    in_body = False
    saw_req = False
    for line in lines:
        sline = line.strip()
        if not saw_req:
            m = _HTTP_REQ_LINE_RE.match(sline)
            if m:
                method, req_target = m.group(1).upper(), m.group(2)
                saw_req = True
                continue
        if saw_req and not in_body:
            rm = _HTTP_RESP_LINE_RE.match(sline)
            if rm and status is None:
                status = int(rm.group(1))
                in_body = False
                continue
            if not sline:
                in_body = True
                continue
            if ":" in line:
                hk, hv = line.split(":", 1)
                hkl = hk.strip().lower()
                if status is None:
                    req_hdr_names.append(hk.strip())
                if hkl == "host":
                    host = hv.strip()
                elif hkl == "content-type" and status is None:
                    req_ctype = hv.strip()
                elif hkl == "content-type" and status is not None:
                    resp_ctype = hv.strip()
        elif in_body and status is None:
            rm = _HTTP_RESP_LINE_RE.match(sline)
            if rm:
                status = int(rm.group(1))
                in_body = False
            else:
                body_lines.append(line)

    if not req_target:
        return None
    if req_target.startswith(("http://", "https://", "ws://", "wss://")):
        full_url = req_target
    elif host:
        base_scheme = urllib.parse.urlsplit(base_url).scheme or ("wss" if is_websocket else "http")
        if is_websocket and base_scheme in ("http", "https"):
            base_scheme = "ws" if base_scheme == "http" else "wss"
        full_url = f"{base_scheme}://{host}{req_target if req_target.startswith('/') else '/' + req_target}"
    elif base_url:
        full_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", req_target)
    else:
        return None
    if is_websocket:
        full_url = _websocket_url(full_url)
    joined_body = "\n".join(body_lines)
    b_schema = parse_body_schema(joined_body, req_ctype)
    b_names = b_schema["body_params"] or parse_body_param_names(joined_body, req_ctype)
    q_names = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(full_url).query, keep_blank_values=True) if k]
    ws = bool(is_websocket or full_url.lower().startswith(("ws://", "wss://")))
    return TrafficRecord(
        method=method,
        url=_redact_url(full_url),
        status=None if method not in SAFE_HTTP_METHODS else status,
        content_type=resp_ctype.split(";", 1)[0].strip(),
        query_params=list(dict.fromkeys(q_names)),
        body_params=list(dict.fromkeys(b_names)),
        resource_type="websocket" if ws else "xhr",
        source_kind="burp_mcp",
        json_like=("json" in resp_ctype.lower() or "json" in b_schema["request_content_type"]),
        is_websocket=ws,
        request_content_type=b_schema["request_content_type"],
        param_types=b_schema["param_types"],
        header_params=contracts.sanitize_header_names(req_hdr_names),
        file_fields=b_schema["file_fields"],
        has_file_input=b_schema["has_file_input"],
        graphql_op=b_schema["graphql_op"],
        body_skeleton=b_schema.get("body_skeleton"),
        body_leaf_pointers=list(b_schema.get("body_leaf_pointers") or []),
    )


def parse_burp_history_text(raw_text, *, is_websocket=False, base_url=""):
    """兼容解析 Burp MCP 返回的 JSON 数组 / 对象 / NDJSON / 原始 HTTP 报文文本。"""
    text = str(raw_text or "").strip()
    if not text:
        return []
    records = []
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if parsed is not None:
        items = []
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, dict):
            for k in ("items", "history", "messages", "results", "entries", "data"):
                if isinstance(parsed.get(k), list):
                    items = parsed[k]
                    break
            else:
                items = [parsed]
        for item in items:
            rec = _extract_raw_http_block(item, is_websocket=is_websocket, base_url=base_url)
            if rec is not None:
                records.append(rec)
        return records

    ndjson_hits = []
    for line in text.splitlines():
        sl = line.strip()
        if not sl.startswith("{"):
            ndjson_hits = []
            break
        try:
            obj = json.loads(sl)
        except ValueError:
            ndjson_hits = []
            break
        rec = _extract_raw_http_block(obj, is_websocket=is_websocket, base_url=base_url)
        if rec is not None:
            ndjson_hits.append(rec)
    if ndjson_hits:
        return ndjson_hits

    blocks, cur = [], []
    for line in text.splitlines():
        if _HTTP_REQ_LINE_RE.match(line.strip()) and cur:
            blocks.append("\n".join(cur))
            cur = [line]
        else:
            cur.append(line)
    if cur:
        blocks.append("\n".join(cur))
    for blk in blocks:
        rec = _extract_raw_http_block(blk, is_websocket=is_websocket, base_url=base_url)
        if rec is not None:
            records.append(rec)
    return records


_XML_UNSAFE_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)


def _parse_har_entries(har_doc: dict, *, base_url: str = "", max_items: int = 500) -> list[TrafficRecord]:
    log_obj = har_doc.get("log") if isinstance(har_doc, dict) else None
    entries = log_obj.get("entries") if isinstance(log_obj, dict) else None
    if not isinstance(entries, list):
        return []
    out: list[TrafficRecord] = []
    for ent in entries[:max_items]:
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
        resp = ent.get("response") if isinstance(ent.get("response"), dict) else {}
        raw_url = str(req.get("url") or "").strip()
        if not raw_url:
            continue
        if raw_url.startswith("/") and base_url:
            raw_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", raw_url)
        method = str(req.get("method") or "GET").strip().upper()
        if method not in _ALL_METHODS:
            method = "GET"
        ws = raw_url.lower().startswith(("ws://", "wss://"))
        if ws:
            raw_url = _websocket_url(raw_url)
        req_hdrs = [
            str(h.get("name") or "")
            for h in (req.get("headers") if isinstance(req.get("headers"), list) else ())
            if isinstance(h, dict) and h.get("name")
        ]
        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        req_ct = str(post_data.get("mimeType") or "")
        if not req_ct:
            for h in (req.get("headers") if isinstance(req.get("headers"), list) else ()):
                if isinstance(h, dict) and str(h.get("name") or "").lower() == "content-type":
                    req_ct = str(h.get("value") or "")
                    break
        b_schema = parse_body_schema(post_data.get("text") or "", req_ct)
        if not b_schema["body_params"] and isinstance(post_data.get("params"), list):
            pnames = []
            fnames = []
            for p in post_data["params"]:
                if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"]:
                    pnames.append(p["name"])
                    if p.get("fileName"):
                        fnames.append(p["name"])
            b_schema["body_params"] = list(dict.fromkeys(pnames))
            b_schema["file_fields"] = list(dict.fromkeys(fnames))
            b_schema["has_file_input"] = bool(fnames)
            text_ps = [p for p in dict.fromkeys(pnames) if p not in set(fnames)]
            if text_ps and not isinstance(b_schema.get("body_skeleton"), (dict, list)):
                flat_sk = {p: "1" for p in text_ps[:24]}
                b_schema["body_skeleton"] = flat_sk
                b_schema["body_leaf_pointers"] = contracts.extract_leaf_pointers(flat_sk)
        q_names = [
            str(q.get("name"))
            for q in (req.get("queryString") if isinstance(req.get("queryString"), list) else ())
            if isinstance(q, dict) and isinstance(q.get("name"), str) and q["name"]
        ]
        q_names.extend(
            k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(raw_url).query, keep_blank_values=True) if k
        )
        st = resp.get("status")
        st_int = int(st) if isinstance(st, int) and st > 0 else None
        resp_content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        resp_ct = str(resp_content.get("mimeType") or "").split(";", 1)[0].strip()
        out.append(TrafficRecord(
            method=method,
            url=_redact_url(raw_url),
            status=None if method not in SAFE_HTTP_METHODS else st_int,
            content_type=resp_ct,
            query_params=list(dict.fromkeys(q_names)),
            body_params=list(dict.fromkeys(b_schema["body_params"])),
            resource_type="websocket" if ws else "xhr",
            source_kind="burp_file",
            json_like=("json" in resp_ct.lower() or "json" in b_schema["request_content_type"]),
            is_websocket=ws,
            request_content_type=b_schema["request_content_type"],
            param_types=b_schema["param_types"],
            header_params=contracts.sanitize_header_names(req_hdrs),
            file_fields=b_schema["file_fields"],
            has_file_input=b_schema["has_file_input"],
            graphql_op=b_schema["graphql_op"],
            body_skeleton=b_schema.get("body_skeleton"),
            body_leaf_pointers=list(b_schema.get("body_leaf_pointers") or []),
        ))
    return out


def _parse_burp_xml_text(xml_text: str, *, base_url: str = "", max_items: int = 500) -> list[TrafficRecord]:
    if _XML_UNSAFE_DTD_RE.search(xml_text):
        raise ValueError("unsafe_xml_entity_rejected")
    root = ET.fromstring(xml_text)
    items = root.findall(".//item") if root.tag.lower() != "item" else [root]
    out: list[TrafficRecord] = []
    for item in items[:max_items]:
        u_el = item.find("url")
        m_el = item.find("method")
        st_el = item.find("status")
        mime_el = item.find("mimetype")
        req_el = item.find("request")
        resp_el = item.find("response")

        req_raw = ""
        if req_el is not None and req_el.text:
            if str(req_el.attrib.get("base64") or "").lower() == "true":
                try:
                    req_raw = base64.b64decode(req_el.text.strip(), validate=False).decode("utf-8", errors="replace")
                except Exception:                                 # noqa: BLE001
                    req_raw = ""
            else:
                req_raw = req_el.text

        resp_hdr_head = ""
        if resp_el is not None and resp_el.text:
            if str(resp_el.attrib.get("base64") or "").lower() == "true":
                try:
                    # 仅解码响应头部前 2KB 获取状态行与 Content-Type，绝不保留完整响应正文
                    resp_hdr_head = base64.b64decode(resp_el.text.strip()[:2732], validate=False).decode("utf-8", errors="replace")
                except Exception:                                 # noqa: BLE001
                    resp_hdr_head = ""
            else:
                resp_hdr_head = resp_el.text[:2048]
        if resp_hdr_head:
            resp_hdr_head = resp_hdr_head.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]

        rec_dict = {
            "url": (u_el.text or "").strip() if u_el is not None and u_el.text else "",
            "method": (m_el.text or "").strip() if m_el is not None and m_el.text else "",
            "status": (st_el.text or "").strip() if st_el is not None and st_el.text else None,
            "content_type": (mime_el.text or "").strip() if mime_el is not None and mime_el.text else "",
            "request": req_raw,
            "response": resp_hdr_head,
            "source_kind": "burp_file",
        }
        rec = _extract_raw_http_block(rec_dict, base_url=base_url)
        if rec is not None:
            rec.source_kind = "burp_file"
            out.append(rec)
    return out


def import_burp_file(file_path, base, *, max_items=500):
    """从离线导出的 Burp Suite XML / W3C HAR / JSON / NDJSON / 原始 HTTP 文件只读导入流量元数据。"""
    p = str(file_path or "").strip()
    if not p or not os.path.isfile(p):
        return [], {"status": "skipped", "reason": "burp_file_not_found"}
    try:
        size = os.path.getsize(p)
        if size > 25 * 1024 * 1024:
            return [], {"status": "skipped", "reason": "burp_file_too_large"}
        with open(p, encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()
        stripped = raw_text.lstrip()
        if not stripped:
            return [], {"status": "ok", "raw_count": 0}
        if stripped.startswith("<"):
            recs = _parse_burp_xml_text(stripped, base_url=base, max_items=max_items)
            return recs, {"status": "ok", "format": "burp_xml", "raw_count": len(recs)}
        if stripped.startswith("{"):
            try:
                jdoc = json.loads(stripped)
            except ValueError:
                jdoc = None
            if isinstance(jdoc, dict) and isinstance(jdoc.get("log"), dict) and isinstance(jdoc["log"].get("entries"), list):
                recs = _parse_har_entries(jdoc, base_url=base, max_items=max_items)
                return recs, {"status": "ok", "format": "har", "raw_count": len(recs)}
        recs = parse_burp_history_text(stripped, base_url=base)[:max_items]
        for r in recs:
            r.source_kind = "burp_file"
        return recs, {"status": "ok", "format": "burp_text_or_json", "raw_count": len(recs)}
    except Exception as exc:                                      # noqa: BLE001
        return [], {"status": "skipped", "reason": f"{type(exc).__name__}: {auth.redact(str(exc))}"}


def import_burp_history(base, *, mcp_url=None, max_items=200, client=None):
    """通过 Burp MCP 只读导入目标相关 HTTP 与 WebSocket 历史；不可达时返回 skipped 状态。"""
    host = urllib.parse.urlsplit(str(base or "")).hostname or ""
    if not host:
        return [], {"status": "skipped", "reason": "invalid base host"}
    regex = re.escape(host)
    try:
        mcp = client or burp_mcp.BurpMcp(url=mcp_url)
        raw_http = mcp.http_history(count=max_items, regex=regex)
        records = parse_burp_history_text(raw_http, is_websocket=False, base_url=base)
        try:
            raw_ws = mcp.websocket_history(count=max_items, regex=regex)
            records.extend(parse_burp_history_text(raw_ws, is_websocket=True, base_url=base))
        except burp_mcp.BurpMcpError:
            pass
        return records, {"status": "ok", "raw_count": len(records)}
    except (burp_mcp.BurpMcpError, Exception) as exc:              # noqa: BLE001
        return [], {"status": "skipped", "reason": f"{type(exc).__name__}: {auth.redact(str(exc))}"}


def _extract_session_bearer_token(sess: dict | None, safe_headers: dict[str, str]) -> str:
    """从已验证身份 session 或归一化请求头提取有效 Bearer/JWT 令牌（排除空串与 <redacted>）。"""
    if isinstance(sess, dict):
        for key in ("bearer", "token"):
            raw = sess.get(key)
            if isinstance(raw, str):
                tok = raw.strip()
                if tok and tok != "<redacted>" and not any(ch in tok for ch in ("\x00", "\r", "\n")):
                    return tok
    auth_hdr = (safe_headers or {}).get("authorization")
    if isinstance(auth_hdr, str) and auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok and tok != "<redacted>" and not any(ch in tok for ch in ("\x00", "\r", "\n")):
            return tok
    return ""


def _normalize_storage_key(raw_key: object) -> str:
    if not isinstance(raw_key, str):
        return ""
    cleaned = _STORAGE_PREFIX_RE.sub("", raw_key.strip())
    return cleaned if _SAFE_STORAGE_KEY_RE.fullmatch(cleaned) else ""


def _collect_storage_injection_keys(
    storage_keys: list[str] | tuple[str, ...] | None = None,
    *,
    crawl: dict | None = None,
    base_url: str = "",
) -> tuple[list[str], set[str]]:
    """合并显式传入与同源 crawl 中的安全存储键名，并拼接标准令牌键名（去重封顶 12 个）。"""
    site_keys: list[str] = []

    def _add(cand: object) -> None:
        nk = _normalize_storage_key(cand)
        if nk and nk not in site_keys:
            site_keys.append(nk)

    if isinstance(storage_keys, (list, tuple, set)):
        for item in storage_keys:
            _add(item)

    if isinstance(crawl, dict):
        raw_st = crawl.get("storage_keys")
        if isinstance(raw_st, (list, tuple, set)):
            for item in raw_st:
                _add(item)
        sb_map = crawl.get("script_bodies")
        if isinstance(sb_map, dict):
            for s_url, s_body in sb_map.items():
                if isinstance(s_body, str) and (not base_url or _same_origin(s_url, base_url)):
                    for m in _JS_STORAGE_CALL_RE.finditer(s_body):
                        _add(m.group(1))
        raw_inl = crawl.get("inline_scripts")
        if isinstance(raw_inl, (list, tuple, set)):
            for inl in raw_inl:
                if isinstance(inl, str) and inl:
                    for m in _JS_STORAGE_CALL_RE.finditer(inl):
                        _add(m.group(1))
        b_map = crawl.get("bodies")
        if isinstance(b_map, dict):
            for p_url, p_body in b_map.items():
                if isinstance(p_body, str) and (not base_url or _same_origin(p_url, base_url)):
                    for m in _JS_STORAGE_CALL_RE.finditer(p_body):
                        _add(m.group(1))

    merged = list(dict.fromkeys(site_keys + list(_DEFAULT_STORAGE_TOKEN_KEYS)))[:12]
    synthetic_only = set(merged) - set(site_keys)
    return merged, synthetic_only


def browser_form_bootstrap_enabled() -> bool:
    """回滚开关：FX_L0_BROWSER_FORM_BOOTSTRAP=0 关闭认证态 SPA 按需原生表单登录自举。"""
    return os.environ.get("FX_L0_BROWSER_FORM_BOOTSTRAP", "1").strip() != "0"


def _redact_skeleton_values(obj):
    if isinstance(obj, dict):
        return {k: _redact_skeleton_values(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_skeleton_values(v) for v in obj[:4]]
    return "<redacted>"


_BS_SECRET_RESP_KEYS = frozenset({
    "token", "access_token", "id_token", "refresh_token", "jwt",
    "secret", "api_key", "apikey", "session", "session_token", "auth_token",
})


def _remember_response_secrets(raw_body) -> None:
    if not raw_body:
        return
    try:
        data = json.loads(raw_body.decode("utf-8", errors="ignore") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body))
    except Exception:                                             # noqa: BLE001
        return
    if not isinstance(data, dict):
        return
    stack = [(data, 0)]
    while stack:
        cur, depth = stack.pop()
        if not isinstance(cur, dict) or depth > 2:
            continue
        for k, v in cur.items():
            kl = str(k).strip().lower()
            if isinstance(v, str) and len(v) >= 8 and kl in _BS_SECRET_RESP_KEYS:
                auth._remember({"bearer": v})
            elif isinstance(v, dict) and depth < 2:
                stack.append((v, depth + 1))


def capture_playwright_recon(base, seed_urls=None, *, session=None, observed_by="anonymous",
                             breaker=None, scope_check=None, max_pages=8, max_requests=120,
                             page_timeout_ms=6000, settle_ms=800, total_timeout_s=25,
                             crawl=None, storage_keys: list[str] | None = None,
                             auth_bootstrap: dict | None = None):
    """无头 Chromium 只读 SPA 测绘：严格同源、受控只读 UI 交互、拦断全部写方法且仅记录方法与参数契约。"""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:                                      # noqa: BLE001
        return [], {"status": "skipped", "degraded": True, "reason": f"playwright unavailable: {type(exc).__name__}"}

    import tools as _tools
    scope_fn = scope_check or _tools.check_scope
    base_url = str(base or "").rstrip("/") + "/"
    base_origin = auth._origin(base_url)
    seeds = []
    for s in (seed_urls or [base_url]):
        if isinstance(s, str) and s.strip():
            resolved = urllib.parse.urljoin(base_url, s.strip())
            if _same_origin(resolved, base_url):
                seeds.append(resolved)
    if not seeds:
        seeds = [base_url]

    captured = []
    seen_pages = set()
    page_queue = list(dict.fromkeys(seeds))
    safe_requests = 0
    blocked_cross_origin = 0
    aborted_writes = 0
    current_page_url = [base_url]
    started = time.monotonic()
    write_stub_on = safe_write_stub_enabled()
    has_active_session = isinstance(session, dict) and bool(session)
    shell_mock_active = (
        unauth_shell_mock_enabled()
        and not has_active_session
        and (observed_by or "anonymous") == "anonymous"
    )
    shell_mock_triggered = [False]
    sse_seen_counts: dict[str, int] = {}
    synthetic_storage_keys: set[str] = set()

    # 按需认证态表单登录自举参数校验（严格同源 + 内存中脱敏保护）
    bs_cfg = None
    if (
        browser_form_bootstrap_enabled()
        and has_active_session
        and base_origin
        and isinstance(auth_bootstrap, dict)
    ):
        raw_lu = str(auth_bootstrap.get("login_url") or "").strip()
        raw_user = auth_bootstrap.get("username")
        raw_pw = auth_bootstrap.get("password")
        if raw_lu and isinstance(raw_user, str) and raw_user and isinstance(raw_pw, str) and raw_pw:
            try:
                resolved_lu = urllib.parse.urljoin(base_url, raw_lu)
                if _same_origin(resolved_lu, base_url):
                    scope_fn(_scope_url_for_check(resolved_lu))
                    bs_cfg = {
                        "origin": auth._origin(resolved_lu),
                        "path": urllib.parse.urlsplit(resolved_lu).path.rstrip("/").lower() or "/",
                        "username": raw_user,
                        "password": raw_pw,
                        "username_field": str(auth_bootstrap.get("username_field") or "").strip(),
                        "password_field": str(auth_bootstrap.get("password_field") or "password").strip(),
                    }
                    auth._remember({"password": raw_pw})
            except Exception:                                     # noqa: BLE001
                bs_cfg = None
    bootstrap_window = [False]
    bootstrap_used = [False]
    bootstrap_attempted = [False]
    bootstrap_succeeded = [False]

    runtime = browser = context = None
    try:
        runtime = sync_playwright().start()
        browser = runtime.chromium.launch(headless=True)
        sess = session if isinstance(session, dict) else {}
        safe_headers = {
            str(k).lower(): v for k, v in (sess.get("headers") or {}).items()
            if isinstance(v, str) and v and v != "<redacted>"
        }
        bearer_tok = _extract_session_bearer_token(sess, safe_headers) if has_active_session else ""
        if bearer_tok:
            auth._remember({"bearer": bearer_tok})
            if isinstance(sess.get("bearer"), str) and sess.get("bearer").strip() and "authorization" not in safe_headers:
                safe_headers["authorization"] = f"Bearer {bearer_tok}"

        context = browser.new_context(
            service_workers="block",
            ignore_https_errors=True,
        )
        cookies = [
            {k: v for k, v in c.items() if k in ("name", "value", "domain", "path", "secure", "expires") and v is not None}
            for c in (sess.get("cookies") or ()) if isinstance(c, dict)
        ]
        if cookies:
            context.add_cookies(cookies)

        if bearer_tok and base_origin:
            inj_keys, synthetic_storage_keys = _collect_storage_injection_keys(
                storage_keys, crawl=crawl, base_url=base_url,
            )
            if inj_keys:
                init_cfg_json = json.dumps(
                    {"origin": base_origin, "keys": inj_keys, "token": bearer_tok},
                    ensure_ascii=False,
                ).replace("</", "<\\/")
                context.add_init_script(
                    f"""(() => {{
                        try {{
                            const cfg = {init_cfg_json};
                            if (window.location && window.location.origin === cfg.origin) {{
                                for (const k of cfg.keys) {{
                                    try {{ window.localStorage.setItem(k, cfg.token); }} catch (_) {{}}
                                    try {{ window.sessionStorage.setItem(k, cfg.token); }} catch (_) {{}}
                                }}
                            }}
                        }} catch (_) {{}}
                    }})();"""
                )

        if shell_mock_active and base_origin:
            shell_origin_json = json.dumps(base_origin, ensure_ascii=False).replace("</", "<\\/")
            context.add_init_script(
                f"""(() => {{
                    try {{
                        const expectedOrigin = {shell_origin_json};
                        if (!window.location || window.location.origin !== expectedOrigin) return;
                        const kickRe = /(?:^|\\/|#\\/?)(?:login|signin|sign-in)(?:[/?#]|$)/i;
                        for (const fnName of ["pushState", "replaceState"]) {{
                            const orig = window.history && window.history[fnName];
                            if (typeof orig !== "function") continue;
                            window.history[fnName] = function(state, title, url) {{
                                try {{
                                    if (url != null) {{
                                        const target = String(url);
                                        const cur = String(window.location.pathname || "") + String(window.location.hash || "");
                                        if (kickRe.test(target) && !kickRe.test(cur)) {{
                                            return;
                                        }}
                                    }}
                                }} catch (_) {{}}
                                return orig.apply(this, arguments);
                            }};
                        }}
                    }} catch (_) {{}}
                }})();"""
            )

        def in_scope(url):
            nonlocal blocked_cross_origin
            try:
                if _same_origin(url, base_url):
                    scope_fn(_scope_url_for_check(url))
                    return True
            except Exception:                                     # noqa: BLE001
                pass
            blocked_cross_origin += 1
            return False

        def on_route(route):
            nonlocal safe_requests, aborted_writes
            req = route.request
            req_url = req.url
            method = (req.method or "GET").upper()
            if not in_scope(req_url):
                route.abort()
                return

            ext = os.path.splitext(urllib.parse.urlsplit(req_url).path)[1].lower()
            if ext in _STATIC_EXTS:
                route.abort()
                return

            req_hdrs = req.headers if isinstance(req.headers, dict) else {}
            if method not in SAFE_HTTP_METHODS:
                req_path_norm = urllib.parse.urlsplit(req_url).path.rstrip("/").lower() or "/"
                if (
                    bs_cfg is not None
                    and bootstrap_window[0]
                    and not bootstrap_used[0]
                    and method == "POST"
                    and auth._origin(req_url) == bs_cfg["origin"]
                    and req_path_norm == bs_cfg["path"]
                ):
                    bootstrap_used[0] = True
                    ctype = req_hdrs.get("content-type") or ""
                    b_schema = parse_body_schema(req.post_data_buffer, ctype)
                    b_params = b_schema["body_params"] or parse_body_param_names(req.post_data_buffer, ctype)
                    red_skel = _redact_skeleton_values(b_schema.get("body_skeleton")) if b_schema.get("body_skeleton") is not None else None
                    q_params = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(req_url).query, keep_blank_values=True) if k]
                    resp_bs = None
                    bs_status = None
                    bs_ctype = ""
                    try:
                        resp_bs = route.fetch(max_redirects=0, timeout=page_timeout_ms)
                        bs_status = resp_bs.status
                        bs_ctype = (resp_bs.headers.get("content-type") or "").split(";", 1)[0].strip()
                        try:
                            _remember_response_secrets(resp_bs.body())
                        except Exception:                         # noqa: BLE001
                            pass
                        route.fulfill(response=resp_bs)
                    except Exception:                             # noqa: BLE001
                        route.abort()
                    finally:
                        if resp_bs is not None:
                            resp_bs.dispose()
                    captured.append(TrafficRecord(
                        method=method,
                        url=_redact_url(req_url),
                        status=bs_status,
                        content_type=bs_ctype,
                        query_params=list(dict.fromkeys(q_params)),
                        body_params=b_params,
                        resource_type=str(req.resource_type or "fetch"),
                        source_kind="playwright_recon",
                        observed_by=observed_by,
                        json_like=("json" in ctype.lower() or "json" in b_schema["request_content_type"]),
                        from_url=current_page_url[0],
                        request_content_type=b_schema["request_content_type"],
                        param_types=b_schema["param_types"],
                        header_params=contracts.sanitize_header_names(req_hdrs),
                        body_skeleton=red_skel,
                        body_leaf_pointers=contracts.extract_leaf_pointers(red_skel) if isinstance(red_skel, dict) else [],
                        unverified_shell_probe=False,
                    ))
                    return
                aborted_writes += 1
                ctype = req_hdrs.get("content-type") or ""
                b_schema = parse_body_schema(req.post_data_buffer, ctype)
                b_params = b_schema["body_params"] or parse_body_param_names(req.post_data_buffer, ctype)
                q_params = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(req_url).query, keep_blank_values=True) if k]
                captured.append(TrafficRecord(
                    method=method,
                    url=_redact_url(req_url),
                    status=None,
                    query_params=list(dict.fromkeys(q_params)),
                    body_params=b_params,
                    resource_type=str(req.resource_type or "xhr"),
                    source_kind="playwright_recon",
                    observed_by=observed_by,
                    json_like=("json" in ctype.lower() or "json" in b_schema["request_content_type"]),
                    from_url=current_page_url[0],
                    request_content_type=b_schema["request_content_type"],
                    param_types=b_schema["param_types"],
                    header_params=contracts.sanitize_header_names(req_hdrs),
                    file_fields=b_schema["file_fields"],
                    has_file_input=b_schema["has_file_input"],
                    graphql_op=b_schema["graphql_op"],
                    body_skeleton=b_schema.get("body_skeleton"),
                    body_leaf_pointers=list(b_schema.get("body_leaf_pointers") or []),
                    unverified_shell_probe=bool(shell_mock_triggered[0]),
                ))
                if write_stub_on:
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=_SAFE_WRITE_STUB_BODY,
                    )
                else:
                    route.abort()
                return

            accept_hdr = next(
                (str(v) for k, v in req_hdrs.items() if str(k).lower() == "accept" and isinstance(v, str)),
                "",
            )
            if "text/event-stream" in accept_hdr.lower():
                red_sse = _redact_url(req_url)
                if sse_seen_counts.get(red_sse, 0) < 2:
                    sse_seen_counts[red_sse] = sse_seen_counts.get(red_sse, 0) + 1
                    q_params = [
                        k for k, _ in urllib.parse.parse_qsl(
                            urllib.parse.urlsplit(req_url).query, keep_blank_values=True
                        ) if k
                    ]
                    captured.append(TrafficRecord(
                        method=method,
                        url=red_sse,
                        status=200,
                        content_type="text/event-stream",
                        query_params=list(dict.fromkeys(q_params)),
                        resource_type=str(req.resource_type or "fetch"),
                        source_kind="playwright_recon",
                        observed_by=observed_by,
                        json_like=False,
                        from_url=current_page_url[0],
                        header_params=contracts.sanitize_header_names(req_hdrs),
                        unverified_shell_probe=bool(shell_mock_triggered[0]),
                    ))
                route.fulfill(status=200, content_type="text/event-stream", body="")
                return

            if safe_requests >= max_requests:
                route.abort()
                return
            surv_route = _rate_breaker.current_run_guard()
            if surv_route is not None and surv_route.is_exhausted(req_url):
                route.abort()
                return
            lease = breaker.acquire(req_url) if breaker else None
            if breaker and lease is None:
                route.abort()
                return
            safe_requests += 1
            response = None
            try:
                # Browser redirects may skip the route callback. Send one checked
                # request and suppress automatic navigation from its response.
                req_all_hdrs = req.all_headers()
                merged_hdrs = {**req_all_hdrs, **safe_headers}
                if bootstrap_used[0]:
                    for _ak, _av in req_all_hdrs.items():
                        if str(_ak).lower() == "authorization" and _av:
                            merged_hdrs["authorization"] = _av
                            break
                response = route.fetch(headers=merged_hdrs,
                                       max_redirects=0, timeout=page_timeout_ms)
                if lease is not None:
                    breaker.record_response(lease, response.status, response.headers)
                    lease = None
                if surv_route is not None and req.resource_type != "document":
                    surv_route.record_response(req_url, response.status, response.headers, "")
                ctype = (response.headers.get("content-type") or "").split(";", 1)[0].strip()
                q_params = [k for k, _ in urllib.parse.parse_qsl(
                    urllib.parse.urlsplit(req_url).query, keep_blank_values=True) if k]
                r_type = str(req.resource_type or "fetch")
                captured.append(TrafficRecord(
                    method=method,
                    url=_redact_url(req_url),
                    status=response.status,
                    content_type=ctype,
                    query_params=list(dict.fromkeys(q_params)),
                    resource_type="script" if ext in _SCRIPT_EXTS else r_type,
                    source_kind="playwright_recon",
                    observed_by=observed_by,
                    json_like=("json" in ctype.lower()),
                    from_url=current_page_url[0],
                    header_params=contracts.sanitize_header_names(req_all_hdrs),
                    unverified_shell_probe=bool(shell_mock_triggered[0]),
                ))
                should_mock_shell_api = (
                    shell_mock_active
                    and r_type.lower() in ("xhr", "fetch")
                    and ext not in _SCRIPT_EXTS
                    and (response.status == 401 or (response.status == 403 and "json" in ctype.lower()))
                )
                if should_mock_shell_api:
                    shell_mock_triggered[0] = True
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=_SAFE_WRITE_STUB_BODY,
                    )
                elif 300 <= response.status < 400:
                    redirect_headers = {k: v for k, v in response.headers.items() if k.lower() != "location"}
                    route.fulfill(response=response, headers=redirect_headers)
                else:
                    route.fulfill(response=response)
            except Exception:                                     # noqa: BLE001
                route.abort()
            finally:
                if lease is not None:
                    breaker.release_if_unsettled(lease)
                if response is not None:
                    response.dispose()

        def on_ws(ws):
            # Record the intention locally. Connecting would let application
            # code send frames that can change server state.
            if in_scope(ws.url):
                captured.append(TrafficRecord(
                    method="GET", url=_redact_url(ws.url), resource_type="websocket",
                    source_kind="playwright_recon", observed_by=observed_by,
                    is_websocket=True, from_url=current_page_url[0],
                    unverified_shell_probe=bool(shell_mock_triggered[0]),
                ))
            ws.close(code=1008, reason="Read-only capture")

        context.route("**/*", on_route)
        context.route_web_socket("**/*", on_ws)
        page = context.new_page()
        page.set_default_timeout(page_timeout_ms)
        page.on("dialog", lambda d: d.dismiss())

        visited = 0
        ui_clicks = 0
        click_settle_ms = min(350, max(50, int(settle_ms or 0)))
        click_timeout_ms = min(800, max(250, int((page_timeout_ms or 2000) // 5)))
        while page_queue and visited < max_pages and (time.monotonic() - started) < total_timeout_s:
            target_url = page_queue.pop(0)
            if target_url in seen_pages:
                continue
            surv_guard = _rate_breaker.current_run_guard()
            if surv_guard is not None and surv_guard.is_exhausted(target_url):
                continue
            seen_pages.add(target_url)
            visited += 1
            current_page_url[0] = target_url
            try:
                if surv_guard is not None:
                    try:
                        with surv_guard.acquire_slot(target_url):
                            nav_resp = page.goto(target_url, wait_until="domcontentloaded", timeout=page_timeout_ms)
                    except _rate_breaker.RateLimitCircuitOpen:
                        continue
                else:
                    nav_resp = page.goto(target_url, wait_until="domcontentloaded", timeout=page_timeout_ms)
                page.wait_for_timeout(settle_ms)
                if surv_guard is not None and nav_resp is not None:
                    try:
                        nav_html = (page.content() or "")[:8192]
                    except Exception:                             # noqa: BLE001
                        nav_html = ""
                    sg_act = surv_guard.record_response(
                        target_url, nav_resp.status, nav_resp.headers, nav_html,
                    )
                    if nav_resp.status == 200 and sg_act is None and observed_by == "anonymous" and not session:
                        surv_guard.register_clean_baseline(
                            target_url, nav_resp.status, nav_resp.headers, nav_html,
                        )

                # 按需认证态 SPA 原生表单登录自举（仅首跳仍停留在登录视图时最多尝试 1 次，零凭据落盘）
                if bs_cfg is not None and not bootstrap_attempted[0] and visited == 1:
                    try:
                        login_view = page.evaluate(
                            """() => {
                                const pathHash = String(window.location.pathname || '') + String(window.location.hash || '');
                                const isLoginUrl = /(?:^|\\/|#\\/?)(?:login|signin|sign-in|auth)(?:[/?#]|$)/i.test(pathHash);
                                const pwInputs = Array.from(document.querySelectorAll('input[type="password"]'));
                                const hasVisiblePw = pwInputs.some(el => {
                                    if (el.disabled || el.hidden) return false;
                                    const st = window.getComputedStyle(el);
                                    if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
                                    const r = el.getBoundingClientRect();
                                    return r && r.width > 0 && r.height > 0;
                                });
                                return {isLoginUrl, hasVisiblePw};
                            }"""
                        )
                    except Exception:                             # noqa: BLE001
                        login_view = None
                    if isinstance(login_view, dict) and (login_view.get("isLoginUrl") or login_view.get("hasVisiblePw")):
                        bootstrap_attempted[0] = True
                        try:
                            tagged = page.evaluate(
                                """(hints) => {
                                    document.querySelectorAll('[data-parallax-bs]').forEach(e => e.removeAttribute('data-parallax-bs'));
                                    const vis = (el) => {
                                        if (!el || el.disabled || el.hidden) return false;
                                        const st = window.getComputedStyle(el);
                                        if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
                                        const r = el.getBoundingClientRect();
                                        return r && r.width > 0 && r.height > 0;
                                    };
                                    const pwList = Array.from(document.querySelectorAll('input[type="password"]')).filter(vis);
                                    if (!pwList.length) return {ok: false};
                                    const pw = pwList[0];
                                    const scope = pw.closest('form') || document;
                                    const allInputs = Array.from(scope.querySelectorAll('input')).filter(vis);
                                    let user = null;
                                    const uField = String((hints && hints.username_field) || '').toLowerCase();
                                    if (uField) {
                                        user = allInputs.find(el =>
                                            el !== pw && (
                                                (el.getAttribute('name') || '').toLowerCase() === uField
                                                || (el.id || '').toLowerCase() === uField
                                            )
                                        ) || null;
                                    }
                                    if (!user) {
                                        user = allInputs.find(el => {
                                            if (el === pw) return false;
                                            const t = (el.getAttribute('type') || 'text').toLowerCase();
                                            const nm = (el.getAttribute('name') || '').toLowerCase();
                                            const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
                                            const ph = (el.getAttribute('placeholder') || '').toLowerCase();
                                            return t === 'email' || ac.includes('user') || ac.includes('email')
                                                || nm.includes('email') || nm.includes('user') || nm.includes('login')
                                                || ph.includes('email') || ph.includes('user');
                                        }) || allInputs.find(el => {
                                            if (el === pw) return false;
                                            const t = (el.getAttribute('type') || 'text').toLowerCase();
                                            return t === 'text' || t === 'email' || t === 'tel';
                                        }) || null;
                                    }
                                    if (!user) return {ok: false};
                                    user.setAttribute('data-parallax-bs', 'user');
                                    pw.setAttribute('data-parallax-bs', 'pw');
                                    const btns = Array.from(scope.querySelectorAll('button, input[type="submit"]')).filter(vis);
                                    let btn = btns.find(b => (b.getAttribute('type') || '').toLowerCase() === 'submit')
                                        || btns.find(b => /log\\s*in|sign\\s*in|submit|continue|enter/i.test((b.innerText || b.value || b.getAttribute('aria-label') || '')))
                                        || null;
                                    if (btn) btn.setAttribute('data-parallax-bs', 'submit');
                                    return {ok: true, hasBtn: Boolean(btn)};
                                }""",
                                {"username_field": bs_cfg["username_field"], "password_field": bs_cfg["password_field"]},
                            )
                            if isinstance(tagged, dict) and tagged.get("ok"):
                                pre_bs_url = page.url
                                page.locator('[data-parallax-bs="user"]').first.fill(bs_cfg["username"], timeout=page_timeout_ms)
                                page.locator('[data-parallax-bs="pw"]').first.fill(bs_cfg["password"], timeout=page_timeout_ms)
                                bootstrap_window[0] = True
                                try:
                                    if tagged.get("hasBtn"):
                                        page.locator('[data-parallax-bs="submit"]').first.click(timeout=page_timeout_ms)
                                    else:
                                        page.locator('[data-parallax-bs="pw"]').first.press("Enter", timeout=page_timeout_ms)
                                    page.wait_for_timeout(max(settle_ms, 900))
                                finally:
                                    bootstrap_window[0] = False
                                post_bs_url = page.url
                                if _same_origin(post_bs_url, base_url):
                                    current_page_url[0] = post_bs_url
                                    target_url = post_bs_url
                                    if post_bs_url != pre_bs_url and post_bs_url not in seen_pages:
                                        seen_pages.add(post_bs_url)
                                still_has_pw = page.evaluate(
                                    """() => Array.from(document.querySelectorAll('input[type="password"]')).some(el => {
                                        if (el.disabled || el.hidden) return false;
                                        const st = window.getComputedStyle(el);
                                        if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
                                        const r = el.getBoundingClientRect();
                                        return r && r.width > 0 && r.height > 0;
                                    })"""
                                )
                                if bootstrap_used[0] and (post_bs_url != pre_bs_url or not still_has_pw):
                                    bootstrap_succeeded[0] = True
                        except Exception:                         # noqa: BLE001
                            bootstrap_window[0] = False
                        finally:
                            bootstrap_window[0] = False
                            try:
                                page.evaluate(
                                    "() => document.querySelectorAll('[data-parallax-bs]').forEach(e => e.removeAttribute('data-parallax-bs'))"
                                )
                            except Exception:                     # noqa: BLE001
                                pass

                # 受控只读 SPA 导航/Tab 异步逐点交互（排除 submit 与破坏性按钮，所有写网络请求由 on_route 零外发拦截）
                try:
                    cand_indices = page.evaluate(
                        """() => {
                            document.querySelectorAll('[data-parallax-click-idx]').forEach(e => e.removeAttribute('data-parallax-click-idx'));
                            const unsafe = /\\b(delete|remove|destroy|drop|logout|sign\\s*out|reset|purge|pay|buy|checkout|transfer)\\b/i;
                            const sel = '[role="tab"], [routerlink], [data-route], nav a[href^="#"], a[href^="#/"], button:not([type="submit"]), a[role="button"]';
                            const els = Array.from(document.querySelectorAll(sel));
                            const out = [];
                            for (const el of els) {
                                if (out.length >= 6) break;
                                if (el.disabled || el.hidden || el.getAttribute('aria-disabled') === 'true') continue;
                                const st = window.getComputedStyle(el);
                                if (!st || st.display === 'none' || st.visibility === 'hidden') continue;
                                const rect = el.getBoundingClientRect();
                                if (!rect || rect.width <= 0 || rect.height <= 0) continue;
                                const txt = [
                                    el.innerText || el.textContent || '',
                                    el.getAttribute('aria-label') || '',
                                    el.getAttribute('title') || '',
                                    el.id || '',
                                    el.getAttribute('name') || '',
                                    el.getAttribute('data-route') || '',
                                    el.getAttribute('routerlink') || '',
                                    el.getAttribute('href') || ''
                                ].join(' ').trim();
                                if (unsafe.test(txt)) continue;
                                if (el.tagName === 'BUTTON' && el.closest('form') && (el.getAttribute('type') || '').toLowerCase() !== 'button') continue;
                                if (el.tagName === 'A' && el.getAttribute('href')) {
                                    try {
                                        const resolved = new URL(el.getAttribute('href'), window.location.href);
                                        if (resolved.origin !== window.location.origin) continue;
                                    } catch (_) { continue; }
                                }
                                const idx = out.length;
                                el.setAttribute('data-parallax-click-idx', String(idx));
                                out.push(idx);
                            }
                            return out;
                        }"""
                    )
                    if isinstance(cand_indices, list):
                        for raw_idx in cand_indices[:6]:
                            if (time.monotonic() - started) >= total_timeout_s:
                                break
                            if not isinstance(raw_idx, int) or isinstance(raw_idx, bool):
                                continue
                            try:
                                page.locator(f'[data-parallax-click-idx="{raw_idx}"]').first.click(timeout=click_timeout_ms)
                                ui_clicks += 1
                                page.wait_for_timeout(click_settle_ms)
                                cur_u = page.url
                                if (
                                    isinstance(cur_u, str)
                                    and cur_u
                                    and cur_u != target_url
                                    and _same_origin(cur_u, base_url)
                                    and cur_u not in seen_pages
                                    and cur_u not in page_queue
                                    and len(seen_pages) + len(page_queue) < max_pages * 3
                                ):
                                    page_queue.append(cur_u)
                            except Exception:                     # noqa: BLE001
                                continue
                        try:
                            page.evaluate(
                                "() => document.querySelectorAll('[data-parallax-click-idx]').forEach(e => e.removeAttribute('data-parallax-click-idx'))"
                            )
                        except Exception:                         # noqa: BLE001
                            pass
                except Exception:                                 # noqa: BLE001
                    pass

                snap = page.evaluate(
                    """() => {
                        const links = Array.from(document.querySelectorAll('a[href], script[src], [routerlink], [data-route]')).map(el => ({
                            tag: el.tagName.toLowerCase(),
                            ref: el.getAttribute('href') || el.getAttribute('src') || el.getAttribute('routerlink') || el.getAttribute('data-route') || ''
                        }));
                        const forms = Array.from(document.querySelectorAll('form')).slice(0, 12).map(f => ({
                            action: f.getAttribute('action') || '',
                            method: (f.getAttribute('method') || 'GET').toUpperCase(),
                            enctype: f.getAttribute('enctype') || '',
                            fields: Array.from(f.querySelectorAll('input[name], textarea[name], select[name]')).map(i => ({
                                name: i.getAttribute('name') || '',
                                type: (i.getAttribute('type') || '').toLowerCase()
                            }))
                        }));
                        let lsKeys = [], ssKeys = [];
                        try { lsKeys = Object.keys(window.localStorage || {}).slice(0, 16); } catch (_) {}
                        try { ssKeys = Object.keys(window.sessionStorage || {}).slice(0, 16); } catch (_) {}
                        return {links, forms, lsKeys, ssKeys};
                    }"""
                )
                links = (snap or {}).get("links") if isinstance(snap, dict) else []
                for item in links or ():
                    ref = (item or {}).get("ref") or ""
                    if not ref:
                        continue
                    nxt = urllib.parse.urljoin(target_url, ref)
                    if not _same_origin(nxt, base_url):
                        continue
                    ext = os.path.splitext(urllib.parse.urlsplit(nxt).path)[1].lower()
                    tag = (item or {}).get("tag") or ""
                    if tag != "script" and ext not in _STATIC_EXTS and ext not in _SCRIPT_EXTS:
                        if nxt not in seen_pages and nxt not in page_queue and len(seen_pages) + len(page_queue) < max_pages * 3:
                            page_queue.append(nxt)

                # 将水合后 DOM 渲染出的动态表单转为零值契约记录并同步回填 crawl
                dom_forms = (snap or {}).get("forms") if isinstance(snap, dict) else []
                for df in dom_forms or ():
                    if not isinstance(df, dict):
                        continue
                    f_act = urllib.parse.urljoin(target_url, str(df.get("action") or "") or target_url)
                    if not in_scope(f_act):
                        continue
                    f_meth = str(df.get("method") or "GET").upper()
                    if f_meth not in _ALL_METHODS:
                        f_meth = "GET"
                    f_names = []
                    f_files = []
                    for fld in (df.get("fields") or ()):
                        if isinstance(fld, dict) and isinstance(fld.get("name"), str) and fld["name"].strip():
                            fn = fld["name"].strip()
                            f_names.append(fn)
                            if fld.get("type") == "file":
                                f_files.append(fn)
                    if not f_names:
                        continue
                    f_enc = str(df.get("enctype") or "").strip().lower()
                    req_ct = "multipart/form-data" if (f_files or "multipart" in f_enc) else (
                        "application/x-www-form-urlencoded" if f_meth in contracts.WRITE_METHODS else ""
                    )
                    _dom_text_fields = [n for n in dict.fromkeys(f_names) if n not in set(f_files)]
                    _dom_skel = {n: "1" for n in _dom_text_fields[:24]} if _dom_text_fields else None
                    captured.append(TrafficRecord(
                        method=f_meth,
                        url=_redact_url(f_act),
                        status=None if f_meth not in SAFE_HTTP_METHODS else 200,
                        query_params=list(dict.fromkeys(f_names)) if f_meth in SAFE_HTTP_METHODS else [],
                        body_params=list(dict.fromkeys(f_names)) if f_meth not in SAFE_HTTP_METHODS else [],
                        resource_type="dom_form",
                        source_kind="playwright_recon",
                        observed_by=observed_by,
                        from_url=target_url,
                        request_content_type=req_ct,
                        file_fields=list(dict.fromkeys(f_files)),
                        has_file_input=bool(f_files),
                        body_skeleton=_dom_skel,
                        body_leaf_pointers=contracts.extract_leaf_pointers(_dom_skel) if _dom_skel else [],
                        unverified_shell_probe=bool(shell_mock_triggered[0]),
                    ))
                    if isinstance(crawl, dict):
                        crawl.setdefault("forms", []).append({
                            "url": _redact_url(f_act),
                            "method": f_meth,
                            "fields": list(dict.fromkeys(f_names)),
                            "file_fields": list(dict.fromkeys(f_files)),
                        })
                if isinstance(crawl, dict) and isinstance(snap, dict):
                    ls_k = [
                        str(k)[:64] for k in (snap.get("lsKeys") or ())
                        if isinstance(k, str) and k and k not in synthetic_storage_keys
                    ]
                    ss_k = [
                        str(k)[:64] for k in (snap.get("ssKeys") or ())
                        if isinstance(k, str) and k and k not in synthetic_storage_keys
                    ]
                    if ls_k or ss_k:
                        lines_js = []
                        if not isinstance(crawl.get("storage_keys"), list):
                            crawl["storage_keys"] = []
                        st_bucket = crawl["storage_keys"]
                        for k in ls_k:
                            nk = _normalize_storage_key(k)
                            if nk and nk not in st_bucket:
                                st_bucket.append(nk)
                            ck = re.sub(r"[^A-Za-z0-9_.:-]", "", k)
                            if ck:
                                lines_js.append(f"localStorage.getItem('{ck}');")
                        for k in ss_k:
                            nk = _normalize_storage_key(k)
                            if nk and nk not in st_bucket:
                                st_bucket.append(nk)
                            ck = re.sub(r"[^A-Za-z0-9_.:-]", "", k)
                            if ck:
                                lines_js.append(f"sessionStorage.getItem('{ck}');")
                        if lines_js:
                            if not isinstance(crawl.get("inline_scripts"), list):
                                crawl["inline_scripts"] = []
                            crawl["inline_scripts"].append("\n".join(lines_js))
            except Exception:                                     # noqa: BLE001
                continue

        meta_out = {
            "status": "ok",
            "pages_visited": visited,
            "ui_clicks": ui_clicks,
            "captured": len(captured),
            "aborted_writes": aborted_writes,
            "blocked_cross_origin": blocked_cross_origin,
        }
        if shell_mock_triggered[0]:
            meta_out["shell_mock_triggered"] = True
        if bootstrap_attempted[0]:
            meta_out["auth_bootstrap_attempted"] = True
            meta_out["auth_bootstrap_used"] = bool(bootstrap_used[0])
            meta_out["auth_bootstrap_succeeded"] = bool(bootstrap_succeeded[0])
        return captured, meta_out
    except Exception as exc:                                      # noqa: BLE001
        return [], {"status": "skipped", "degraded": True, "reason": f"{type(exc).__name__}: {auth.redact(str(exc))}"}
    finally:
        for obj, closer in ((context, "close"), (browser, "close"), (runtime, "stop")):
            if obj is not None:
                try:
                    getattr(obj, closer)()
                except Exception:                                 # noqa: BLE001
                    pass


def ingest_traffic_records(records, base, write_rec, *, crawl=None, scope_check=None):
    """统一清洗、跨源去重、脱敏并将动态捕获写入 L0 审计日志（脚本同步回流 crawl['scripts']）。"""
    import tools as _tools
    scope_fn = scope_check or _tools.check_scope
    base_url = str(base or "").rstrip("/") + "/"
    dedup = {}
    stats = {"accepted": 0, "skipped_out_of_scope": 0, "skipped_static": 0, "scripts_queued": 0}

    for rec in records or ():
        if not isinstance(rec, TrafficRecord):
            continue
        raw_url = str(rec.url or "").strip()
        if not raw_url:
            continue
        full_url = urllib.parse.urljoin(base_url, raw_url) if raw_url.startswith("/") else raw_url
        try:
            if rec.is_websocket:
                full_url = _websocket_url(full_url)
            scope_fn(_scope_url_for_check(full_url))
        except Exception:                                         # noqa: BLE001
            stats["skipped_out_of_scope"] += 1
            continue
        ext = os.path.splitext(urllib.parse.urlsplit(full_url).path)[1].lower()
        if ext in _STATIC_EXTS and not rec.is_websocket:
            stats["skipped_static"] += 1
            continue

        redacted_url = _redact_url(full_url)
        method = (rec.method or "GET").upper()
        parts = urllib.parse.urlsplit(redacted_url)
        norm_url = urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, parts.fragment))
        key = (method, norm_url)

        q_params = list(dict.fromkeys(
            list(rec.query_params or ()) + [k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k]
        ))
        b_params = list(dict.fromkeys(rec.body_params or ()))
        slot = dedup.get(key)
        if slot is None:
            slot = {
                "method": method,
                "url": redacted_url,
                "status": None if method not in SAFE_HTTP_METHODS else rec.status,
                "content_type": rec.content_type or "",
                "request_content_type": rec.request_content_type or "",
                "json_like": bool(rec.json_like),
                "query_params": q_params,
                "body_params": b_params,
                "param_types": contracts.sanitize_param_types(rec.param_types),
                "header_params": contracts.sanitize_header_names(rec.header_params),
                "file_fields": contracts.sanitize_param_names(rec.file_fields, max_items=8),
                "has_file_input": bool(rec.has_file_input or rec.file_fields),
                "graphql_op": contracts.sanitize_graphql_op(rec.graphql_op),
                "body_skeleton": (
                    contracts.sanitize_body_skeleton(rec.body_skeleton)
                    if isinstance(rec.body_skeleton, (dict, list)) else None
                ),
                "body_leaf_pointers": [],
                "sources": [],
                "observed_by": rec.observed_by or "anonymous",
                "is_websocket": bool(rec.is_websocket),
                "is_script": ext in _SCRIPT_EXTS or rec.resource_type == "script",
                "from_url": _redact_url(rec.from_url or base.rstrip("/")),
                "unverified_shell_probe": bool(rec.unverified_shell_probe),
            }
            if isinstance(slot.get("body_skeleton"), (dict, list)):
                slot["body_leaf_pointers"] = (
                    contracts.extract_leaf_pointers(slot["body_skeleton"])
                    if not (rec.body_leaf_pointers and rec.body_skeleton)
                    else list(contracts.extract_leaf_pointers(slot["body_skeleton"]))
                )
            dedup[key] = slot
        else:
            slot["query_params"] = list(dict.fromkeys(slot["query_params"] + q_params))
            slot["body_params"] = list(dict.fromkeys(slot["body_params"] + b_params))
            slot["header_params"] = contracts.sanitize_header_names(
                list(slot["header_params"]) + list(rec.header_params or ())
            )
            slot["file_fields"] = contracts.sanitize_param_names(
                list(slot["file_fields"]) + list(rec.file_fields or ()), max_items=8,
            )
            slot["has_file_input"] = bool(slot["has_file_input"] or rec.has_file_input or slot["file_fields"])
            for pk, pv in contracts.sanitize_param_types(rec.param_types).items():
                slot["param_types"].setdefault(pk, pv)
            if slot["graphql_op"] is None and rec.graphql_op:
                slot["graphql_op"] = contracts.sanitize_graphql_op(rec.graphql_op)
            if not isinstance(slot.get("body_skeleton"), (dict, list)) and isinstance(rec.body_skeleton, (dict, list)):
                slot["body_skeleton"] = contracts.sanitize_body_skeleton(rec.body_skeleton)
                if isinstance(slot.get("body_skeleton"), (dict, list)):
                    slot["body_leaf_pointers"] = contracts.extract_leaf_pointers(slot["body_skeleton"])
            slot["json_like"] = bool(slot["json_like"] or rec.json_like)
            if not slot["content_type"] and rec.content_type:
                slot["content_type"] = rec.content_type
            if not slot["request_content_type"] and rec.request_content_type:
                slot["request_content_type"] = rec.request_content_type
            if method in SAFE_HTTP_METHODS and slot["status"] is None and rec.status is not None:
                slot["status"] = rec.status
            slot["unverified_shell_probe"] = bool(slot["unverified_shell_probe"] and rec.unverified_shell_probe)
        if rec.source_kind and rec.source_kind not in slot["sources"]:
            slot["sources"].append(rec.source_kind)

    emitted = []
    for (_m, _u), slot in dedup.items():
        stats["accepted"] += 1
        src_tag = "+".join(slot["sources"]) or "dynamic"
        if slot["is_script"] and crawl is not None and _same_origin(slot["url"], base_url):
            scripts = crawl.setdefault("scripts", [])
            if not any(isinstance(s, dict) and s.get("url") == slot["url"] for s in scripts):
                dpath = urllib.parse.urlsplit(slot["url"]).path
                scripts.append({"url": slot["url"], "declared_path": dpath, "from": slot["from_url"]})
                stats["scripts_queued"] += 1
        fields = {
            "method": slot["method"],
            "query_params": slot["query_params"],
            "body_params": slot["body_params"],
            "content_type": slot["content_type"],
            "json_like": slot["json_like"],
            "dynamic_sources": list(slot["sources"]),
        }
        if slot["request_content_type"]:
            fields["request_content_type"] = slot["request_content_type"]
            if "xml" in slot["request_content_type"] and slot["method"] in contracts.WRITE_METHODS:
                fields["accepts_xml"] = True
        if slot["param_types"]:
            fields["param_types"] = dict(slot["param_types"])
        if slot["header_params"]:
            fields["header_params"] = list(slot["header_params"])
        if slot["file_fields"]:
            fields["file_fields"] = list(slot["file_fields"])
        if slot["has_file_input"]:
            fields["has_file_input"] = True
        if slot["graphql_op"] is not None:
            fields["graphql_op"] = dict(slot["graphql_op"])
        if isinstance(slot.get("body_skeleton"), (dict, list)):
            fields["body_skeleton"] = dict(slot["body_skeleton"]) if isinstance(slot["body_skeleton"], dict) else list(slot["body_skeleton"])
            if slot.get("body_leaf_pointers"):
                fields["body_leaf_pointers"] = list(slot["body_leaf_pointers"])
        if slot["observed_by"] and slot["observed_by"] != "anonymous":
            fields["observed_by"] = slot["observed_by"]
        if slot.get("unverified_shell_probe") is True:
            fields["unverified_shell_probe"] = True
        if slot["method"] not in SAFE_HTTP_METHODS:
            note = "写方法待 L2 执行 %s · 动态来源=%s" % (slot["url"], src_tag)
            status = None
        elif slot["is_websocket"]:
            status = slot["status"]
            label = "WebSocket 连接尝试" if status is None else "WebSocket 历史观测"
            note = "%s · 动态来源=%s" % (label, src_tag)
        else:
            note = "动态流量捕获 · 来源=%s" % src_tag
            status = slot["status"]
        write_rec(slot["url"], status, 0, note, **fields)
        emit_item = {
            "method": slot["method"],
            "url": slot["url"],
            "status": status,
            "sources": list(slot["sources"]),
            "body_params": list(slot["body_params"]),
            "query_params": list(slot["query_params"]),
        }
        if slot.get("unverified_shell_probe") is True:
            emit_item["unverified_shell_probe"] = True
        emitted.append(emit_item)
    return emitted, stats
