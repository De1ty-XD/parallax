#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L0 动态流量补盲（Playwright SPA 只读测绘 + Burp MCP / 离线 XML/HAR 流量导入）。"""
from __future__ import annotations

import base64, json, os, re, sys, time, urllib.parse, xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser

for _p in (os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth, burp_mcp, contracts, rate_breaker as _rate_breaker  # noqa: E402

SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "VIEW"})
_ALL_METHODS = SAFE_HTTP_METHODS | contracts.WRITE_METHODS
_STATIC_EXTS = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp")
_SCRIPT_EXTS = (".js", ".mjs")
_HTTP_REQ_LINE_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)\s+(\S+)\s+HTTP/\d\.\d\s*$", re.I)
_HTTP_RESP_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")
_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "id_token", "jwt", "api_key", "apikey", "key", "secret", "password", "passwd", "auth",
    "authorization", "session", "session_id", "sid", "cookie", "sig", "signature", "refresh_token", "client_secret",
    "access_key", "credential", "x_api_key",
})
_SENSITIVE_QUERY_NAMES = {k.replace("_", "") for k in _SENSITIVE_QUERY_KEYS}
_FORM_PAIR_RE = re.compile(r"[A-Za-z0-9_.%+~-]+=[^&\s]*")
_SAFE_WRITE_STUB_BODY = '{"status":"ok","code":0,"data":{}}'
_SAFE_STORAGE_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_STORAGE_PREFIX_RE = re.compile(r"^(?:local|session)Storage:", re.I)
_JS_STORAGE_CALL_RE = re.compile(r"""\b(?:local|session)Storage\s*\.\s*(?:getItem|setItem|removeItem)\(\s*["']([^"'\n]{1,80})["']""")
_DEFAULT_STORAGE_TOKEN_KEYS = ("token", "access_token", "jwt", "auth_token", "id_token")
_SPA_MOUNT_SHELL_RE = re.compile(
    r"(?:<(?:div|main)\b[^>]{0,120}?\bid\s*=\s*[\"\'](?:root|app|__next|__nuxt|spa-root)[\"\'][^>]*>\s*</(?:div|main)>"
    r"|<(?:app-root|router-outlet)\b|\b(?:data-reactroot|ng-version|data-v-app)\b|\bwindow\.__(?:NEXT_DATA|NUXT)__\b"
    r"|<script\b[^>]{0,160}?\btype\s*=\s*[\"\']module[\"\'][^>]{0,160}?\bsrc\s*=)",
    re.I,
)
_GQL_QUERY_OP_RE = re.compile(r"^\s*(query|mutation)\b(?:\s+([A-Za-z_][A-Za-z0-9_]{0,63}))?", re.I)
_GQL_SHORTHAND_FIELD_RE = re.compile(r"^\s*\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\b")
_XML_UNSAFE_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)
_BS_SECRET_RESP_KEYS = frozenset({
    "token", "access_token", "id_token", "refresh_token", "jwt", "secret", "api_key", "apikey", "session", "session_token", "auth_token",
})

def safe_write_stub_enabled() -> bool:
    return os.environ.get("FX_L0_SAFE_WRITE_STUB", "1").strip() != "0"

def unauth_shell_mock_enabled() -> bool:
    return os.environ.get("FX_L0_UNAUTH_SHELL_MOCK", "0").strip() == "1"

def browser_form_bootstrap_enabled() -> bool:
    return os.environ.get("FX_L0_BROWSER_FORM_BOOTSTRAP", "1").strip() != "0"

def burp_import_enabled(meta=None, override=None):
    if override is not None:
        return bool(override)
    cfg = (meta or {}).get("config") if isinstance(meta, dict) else {}
    return bool((isinstance(cfg, dict) and cfg.get("import_burp")) or os.environ.get("FX_L0_IMPORT_BURP") == "1")

def burp_file_path(meta=None, override_path=None) -> str:
    if isinstance(override_path, str) and override_path.strip():
        return override_path.strip()
    cfg = (meta or {}).get("config") if isinstance(meta, dict) else {}
    p = (cfg.get("burp_file") if isinstance(cfg, dict) else None) or os.environ.get("FX_L0_BURP_FILE") or ""
    return p.strip() if isinstance(p, str) else ""

def _redact_url(url):
    text = str(url or "")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return auth.redact(text)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    changed, pairs = (netloc != parts.netloc), []
    for chunk in parts.query.split("&"):
        if "=" in chunk:
            rk, rv = chunk.split("=", 1)
            if rv and re.sub(r"[_-]", "", urllib.parse.unquote_plus(rk).strip().lower()) in _SENSITIVE_QUERY_NAMES:
                pairs.append(f"{rk}=<redacted>")
                changed = True
                continue
        pairs.append(chunk)
    return auth.redact(urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "&".join(pairs), parts.fragment)) if changed else text)

def detect_spa_shell(crawl: dict | None) -> tuple[bool, str]:
    if not isinstance(crawl, dict):
        return False, "empty_crawl"
    scripts = [s for s in (crawl.get("scripts") or ()) if isinstance(s, dict) and s.get("url")]
    bodies = crawl.get("bodies") if isinstance(crawl.get("bodies"), dict) else {}
    forms = crawl.get("forms") if isinstance(crawl.get("forms"), list) else []
    if not bodies:
        return False, "no_html_bodies"
    for raw_html in list(bodies.values())[:8]:
        if isinstance(raw_html, str) and raw_html and _SPA_MOUNT_SHELL_RE.search(sample := raw_html[:32768]):
            if scripts or "<script" in sample.lower():
                return True, "spa_mount_with_bundle"
    if len(scripts) >= 2 and not forms:
        first_html = next((v for v in bodies.values() if isinstance(v, str) and v), "")
        if 0 < len(first_html) <= 4096 and "<a " not in first_html.lower():
            return True, "minimal_html_multi_bundle"
    return False, "static_html"

def should_run_browser_recon(meta=None, override=None, *, crawl=None) -> tuple[bool, str]:
    if override is not None:
        return (True, "explicit_override") if override else (False, "explicit_override_off")
    cfg = (meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {})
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
    return (True, f"auto_spa:{why}") if is_spa else (False, "static_sufficient")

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

def _scope_url_for_check(url):
    parts = urllib.parse.urlsplit(str(url or ""))
    low = parts.scheme.lower()
    return urllib.parse.urlunsplit(({"ws": "http", "wss": "https"}[low],) + parts[1:]) if low in ("ws", "wss") else url

def _websocket_url(url):
    parts = urllib.parse.urlsplit(str(url or ""))
    scheme = {"http": "ws", "https": "wss"}.get(parts.scheme.lower())
    return urllib.parse.urlunsplit((scheme,) + parts[1:]) if scheme else url

def _url_origin(url) -> str | None:
    try:
        return contracts.url_origin(_scope_url_for_check(str(url or "")))
    except ValueError:
        return None

def _same_origin(url_a, url_b) -> bool:
    oa = _url_origin(url_a)
    return bool(oa and oa == _url_origin(url_b))

def _query_keys(url: str) -> list[str]:
    return [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True) if k]

def _json_val_type(val) -> str:
    if isinstance(val, bool):
        return "boolean"
    return "integer" if isinstance(val, int) else ("number" if isinstance(val, float) else ("array" if isinstance(val, list) else ("object" if isinstance(val, dict) else "string")))

def parse_body_schema(raw_body, content_type="") -> dict:
    """提取请求体参数键名、JSON 字段类型、文件域与 GraphQL 操作元数据，绝不保留任何原始字段值。"""
    schema = {
        "body_params": [], "param_types": {}, "file_fields": [], "has_file_input": False,
        "request_content_type": "", "graphql_op": None, "body_skeleton": None, "body_leaf_pointers": [],
    }
    media_type = (content_type or "").partition(";")[0].strip().lower()
    if media_type and re.fullmatch(r"[a-z0-9.+_-]+/[a-z0-9.+_-]+", media_type):
        schema["request_content_type"] = media_type
    if not raw_body:
        return schema
    raw_text = (
        raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, bytes)
        else (json.dumps(raw_body) if isinstance(raw_body, (dict, list)) else str(raw_body))
    )
    if not (stripped := raw_text.strip()):
        return schema

    if media_type == "application/json" or media_type.endswith("+json") or (not media_type and stripped.startswith(("{", "["))):
        try:
            data = json.loads(stripped)
        except ValueError:
            return schema
        schema["request_content_type"] = schema["request_content_type"] or "application/json"
        keys, ptypes, built_skeleton = [], {}, contracts.build_body_skeleton(data, preserve_graphql_query=True)
        for row in (data if isinstance(data, list) else [data])[:8]:
            if not isinstance(row, dict):
                continue
            for k, v in row.items():
                if isinstance(k, str) and k:
                    keys.append(k)
                    if k not in ptypes and v is not None:
                        ptypes[k] = _json_val_type(v)
            if schema["graphql_op"] is None and isinstance(q_txt := row.get("query"), str) and q_txt.strip():
                m_op = _GQL_QUERY_OP_RE.match(q_txt)
                op_kind, op_name = (m_op.group(1).lower(), m_op.group(2) or "") if m_op else ("query", "")
                if not op_name:
                    m_sh = _GQL_SHORTHAND_FIELD_RE.match(re.sub(r"^\s*(?:query|mutation)\b[^{]*", "", q_txt, count=1, flags=re.I))
                    if m_sh and not m_sh.group(1).startswith("__"):
                        op_name = m_sh.group(1)
                var_types, vars_skel = {}, None
                if isinstance(row.get("variables"), dict):
                    vars_skel = contracts.build_body_skeleton(row["variables"])
                    for vk, vv in row["variables"].items():
                        if isinstance(vk, str) and vk:
                            keys.append(vk)
                            var_types[vk] = _json_val_type(vv)
                            ptypes.setdefault(vk, var_types[vk])
                if op_name:
                    schema["graphql_op"] = contracts.sanitize_graphql_op({
                        "kind": op_kind, "name": op_name, "args": var_types, "query": q_txt,
                        "variables_skeleton": vars_skel if isinstance(vars_skel, dict) else {},
                        **({"body_skeleton": built_skeleton} if isinstance(built_skeleton, (dict, list)) else {}),
                    })
        schema.update(body_params=list(dict.fromkeys(keys)), param_types=contracts.sanitize_param_types(ptypes))
        if isinstance(built_skeleton, (dict, list)):
            schema.update(body_skeleton=built_skeleton, body_leaf_pointers=contracts.extract_leaf_pointers(built_skeleton))
        return schema

    if media_type == "multipart/form-data":
        if "\r" in content_type or "\n" in content_type:
            return schema
        raw_bytes = raw_body if isinstance(raw_body, bytes) else raw_text.encode("utf-8")
        try:
            parsed = BytesParser(policy=policy.default).parsebytes(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8") + raw_bytes)
        except Exception:                                         # noqa: BLE001
            return schema
        names, f_fields = [], []
        for part in parsed.iter_parts():
            if part.get_content_disposition() == "form-data" and (name := part.get_param("name", header="content-disposition")):
                names.append(name)
                if part.get_filename() is not None:
                    f_fields.append(name)
        schema.update(body_params=list(dict.fromkeys(names)), file_fields=list(dict.fromkeys(f_fields)),
                      has_file_input=bool(f_fields), request_content_type="multipart/form-data")
        if text_fields := [n for n in dict.fromkeys(names) if n not in set(f_fields)]:
            flat_sk = {n: "1" for n in text_fields[:24]}
            schema.update(body_skeleton=flat_sk, body_leaf_pointers=contracts.extract_leaf_pointers(flat_sk))
        return schema

    if media_type == "application/x-www-form-urlencoded" or (not media_type and all(_FORM_PAIR_RE.fullmatch(p) for p in stripped.split("&"))):
        uniq = list(dict.fromkeys(k for c in stripped.split("&") if "=" in c for k, _ in urllib.parse.parse_qsl(c, keep_blank_values=True) if k))
        schema["body_params"] = uniq
        if uniq:
            flat_sk = {n: "1" for n in uniq[:24]}
            schema.update(request_content_type=schema["request_content_type"] or "application/x-www-form-urlencoded",
                          body_skeleton=flat_sk, body_leaf_pointers=contracts.extract_leaf_pointers(flat_sk))
        return schema

    if "xml" in media_type or (not media_type and stripped.startswith("<") and stripped.endswith(">")):
        schema["request_content_type"] = schema["request_content_type"] or media_type or "application/xml"
    return schema

def parse_body_param_names(raw_body, content_type=""):
    return parse_body_schema(raw_body, content_type)["body_params"]

def _make_record(method: str, raw_url: str, *, base_url: str = "", status=None, resp_ctype: str = "",
                 b_schema: dict | None = None, body_params: list[str] | None = None, extra_query_params: list[str] | None = None,
                 headers=None, is_websocket: bool = False, resource_type: str = "xhr", source_kind: str = "burp_mcp",
                 observed_by: str = "anonymous", from_url: str = "", json_like: bool = False,
                 unverified_shell_probe: bool = False) -> TrafficRecord | None:
    if not (url := str(raw_url or "").strip()):
        return None
    if url.startswith("/") and base_url:
        url = urllib.parse.urljoin(base_url.rstrip("/") + "/", url)
    ws = bool(is_websocket or url.lower().startswith(("ws://", "wss://")))
    url = _websocket_url(url) if ws else url
    m = str(method or "GET").strip().upper()
    m = m if m in _ALL_METHODS else "GET"
    st_int = int(status) if isinstance(status, (int, str)) and not isinstance(status, bool) and str(status).isdigit() and int(status) > 0 else None
    ctype = str(resp_ctype or "").split(";", 1)[0].strip()
    bs = b_schema if isinstance(b_schema, dict) else {}
    req_ct = str(bs.get("request_content_type") or "")
    b_names = body_params if body_params is not None else list(bs.get("body_params") or ())
    skel = bs.get("body_skeleton")
    return TrafficRecord(
        method=m, url=_redact_url(url), status=None if m not in SAFE_HTTP_METHODS else st_int, content_type=ctype,
        query_params=list(dict.fromkeys(list(extra_query_params or ()) + _query_keys(url))),
        body_params=list(dict.fromkeys(b_names)), resource_type="websocket" if ws else str(resource_type or "xhr"),
        source_kind=source_kind, observed_by=observed_by,
        json_like=bool(json_like or "json" in ctype.lower() or "json" in req_ct.lower()),
        is_websocket=ws, from_url=from_url, request_content_type=req_ct, param_types=dict(bs.get("param_types") or {}),
        header_params=contracts.sanitize_header_names(headers or ()), file_fields=list(bs.get("file_fields") or ()),
        has_file_input=bool(bs.get("has_file_input") or bs.get("file_fields")), graphql_op=bs.get("graphql_op"),
        body_skeleton=skel, body_leaf_pointers=list(bs.get("body_leaf_pointers") or ()) if isinstance(skel, (dict, list)) else [],
        unverified_shell_probe=unverified_shell_probe,
    )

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
        parsed_rec = _extract_raw_http_block(req_text, is_websocket=is_websocket, base_url=base_url) if req_text and (not url or not body_raw or not explicit_method) else None
        if parsed_rec is not None:
            url = url or parsed_rec.url
            method = method if explicit_method else parsed_rec.method
        if resp_text and (status is None or not ctype):
            for line in resp_text.splitlines():
                if status is None and (rm := _HTTP_RESP_LINE_RE.match(line.strip())):
                    status = int(rm.group(1))
                elif not ctype and line.lower().startswith("content-type:"):
                    ctype = line.split(":", 1)[1].strip()
        b_schema = parse_body_schema(body_raw, req_ctype)
        if parsed_rec is not None:
            b_schema["request_content_type"] = b_schema["request_content_type"] or parsed_rec.request_content_type
            b_schema["param_types"] = b_schema["param_types"] or dict(parsed_rec.param_types)
            if not b_schema["file_fields"] and parsed_rec.file_fields:
                b_schema.update(file_fields=list(parsed_rec.file_fields), has_file_input=bool(parsed_rec.has_file_input or parsed_rec.file_fields))
            if b_schema["graphql_op"] is None and parsed_rec.graphql_op is not None:
                b_schema["graphql_op"] = dict(parsed_rec.graphql_op)
            if not isinstance(b_schema.get("body_skeleton"), (dict, list)) and isinstance(parsed_rec.body_skeleton, (dict, list)):
                b_schema.update(body_skeleton=parsed_rec.body_skeleton, body_leaf_pointers=list(parsed_rec.body_leaf_pointers or []))
        exp_b = raw_text.get("body_params")
        b_names = [n for n in exp_b if isinstance(n, str) and n] if isinstance(exp_b, list) and exp_b else ((parsed_rec.body_params if parsed_rec else []) or b_schema["body_params"])
        raw_hdrs = raw_text.get("headers") if isinstance(raw_text.get("headers"), (dict, list)) else []
        hdr_list = list(raw_hdrs if isinstance(raw_hdrs, list) else raw_hdrs.keys()) + (list(parsed_rec.header_params) if parsed_rec else [])
        return _make_record(
            method, url, base_url=base_url, status=status, resp_ctype=ctype, b_schema=b_schema, body_params=b_names,
            headers=hdr_list, is_websocket=bool(is_websocket or raw_text.get("is_websocket")),
            resource_type=str(raw_text.get("resource_type") or "xhr"), source_kind=str(raw_text.get("source_kind") or "burp_mcp"),
        )

    lines = str(raw_text or "").splitlines()
    if not lines:
        return None
    method, req_target, host, req_ctype, resp_ctype = "GET", "", "", "", ""
    req_hdr_names, body_lines, status, in_body, saw_req = [], [], None, False, False
    for line in lines:
        sline = line.strip()
        if not saw_req:
            if m := _HTTP_REQ_LINE_RE.match(sline):
                method, req_target, saw_req = m.group(1).upper(), m.group(2), True
            continue
        if not in_body:
            if status is None and (rm := _HTTP_RESP_LINE_RE.match(sline)):
                status, in_body = int(rm.group(1)), False
            elif not sline:
                in_body = True
            elif ":" in line:
                hk, hv = line.split(":", 1)
                hkl = hk.strip().lower()
                if status is None:
                    req_hdr_names.append(hk.strip())
                if hkl == "host":
                    host = hv.strip()
                elif hkl == "content-type":
                    req_ctype, resp_ctype = (hv.strip(), resp_ctype) if status is None else (req_ctype, hv.strip())
        elif status is None:
            if rm := _HTTP_RESP_LINE_RE.match(sline):
                status, in_body = int(rm.group(1)), False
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
    return _make_record(
        method, full_url, status=status, resp_ctype=resp_ctype, b_schema=parse_body_schema("\n".join(body_lines), req_ctype),
        headers=req_hdr_names, is_websocket=bool(is_websocket), source_kind="burp_mcp",
    )

def parse_burp_history_text(raw_text, *, is_websocket=False, base_url=""):
    """兼容解析 Burp MCP 返回的 JSON 数组 / 对象 / NDJSON / 原始 HTTP 报文文本。"""
    if not (text := str(raw_text or "").strip()):
        return []
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if parsed is not None:
        items = parsed if isinstance(parsed, list) else (
            next((parsed[k] for k in ("items", "history", "messages", "results", "entries", "data") if isinstance(parsed.get(k), list)), [parsed])
            if isinstance(parsed, dict) else []
        )
        return [r for item in items if (r := _extract_raw_http_block(item, is_websocket=is_websocket, base_url=base_url)) is not None]

    ndjson_hits = []
    for line in text.splitlines():
        if not (sl := line.strip()).startswith("{"):
            ndjson_hits = []
            break
        try:
            obj = json.loads(sl)
        except ValueError:
            ndjson_hits = []
            break
        if (rec := _extract_raw_http_block(obj, is_websocket=is_websocket, base_url=base_url)) is not None:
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
    return [r for blk in blocks if (r := _extract_raw_http_block(blk, is_websocket=is_websocket, base_url=base_url)) is not None]

def _parse_har_entries(har_doc: dict, *, base_url: str = "", max_items: int = 500) -> list[TrafficRecord]:
    entries = ((har_doc.get("log") or {}).get("entries") if isinstance(har_doc, dict) and isinstance(har_doc.get("log"), dict) else None)
    if not isinstance(entries, list):
        return []
    out: list[TrafficRecord] = []
    for ent in entries[:max_items]:
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
        resp = ent.get("response") if isinstance(ent.get("response"), dict) else {}
        hdr_rows = req.get("headers") if isinstance(req.get("headers"), list) else ()
        req_hdrs = [str(h["name"]) for h in hdr_rows if isinstance(h, dict) and h.get("name")]
        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        req_ct = str(post_data.get("mimeType") or next((h.get("value") or "" for h in hdr_rows if isinstance(h, dict) and str(h.get("name") or "").lower() == "content-type"), ""))
        b_schema = parse_body_schema(post_data.get("text") or "", req_ct)
        if not b_schema["body_params"] and isinstance(post_data.get("params"), list):
            pnames = [p["name"] for p in post_data["params"] if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"]]
            fnames = [p["name"] for p in post_data["params"] if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"] and p.get("fileName")]
            b_schema.update(body_params=list(dict.fromkeys(pnames)), file_fields=list(dict.fromkeys(fnames)), has_file_input=bool(fnames))
            if (text_ps := [p for p in dict.fromkeys(pnames) if p not in set(fnames)]) and not isinstance(b_schema.get("body_skeleton"), (dict, list)):
                flat_sk = {p: "1" for p in text_ps[:24]}
                b_schema.update(body_skeleton=flat_sk, body_leaf_pointers=contracts.extract_leaf_pointers(flat_sk))
        q_extra = [q["name"] for q in (req.get("queryString") if isinstance(req.get("queryString"), list) else ()) if isinstance(q, dict) and isinstance(q.get("name"), str) and q["name"]]
        resp_content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        if (rec := _make_record(
            str(req.get("method") or "GET"), str(req.get("url") or ""), base_url=base_url,
            status=resp.get("status") if isinstance(resp.get("status"), int) else None,
            resp_ctype=str(resp_content.get("mimeType") or ""), b_schema=b_schema,
            extra_query_params=q_extra, headers=req_hdrs, source_kind="burp_file",
        )) is not None:
            out.append(rec)
    return out

def _decode_xml_payload(el, *, head_limit: int = 0) -> str:
    if el is None or not el.text:
        return ""
    if str(el.attrib.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(el.text.strip()[:2732] if head_limit else el.text.strip(), validate=False).decode("utf-8", errors="replace")
        except Exception:                                         # noqa: BLE001
            return ""
    return el.text[:head_limit] if head_limit else el.text

def _parse_burp_xml_text(xml_text: str, *, base_url: str = "", max_items: int = 500) -> list[TrafficRecord]:
    if _XML_UNSAFE_DTD_RE.search(xml_text):
        raise ValueError("unsafe_xml_entity_rejected")
    root = ET.fromstring(xml_text)
    out: list[TrafficRecord] = []
    for item in (root.findall(".//item") if root.tag.lower() != "item" else [root])[:max_items]:
        resp_head = _decode_xml_payload(item.find("response"), head_limit=2048)
        rec = _extract_raw_http_block({
            "url": (item.findtext("url") or "").strip(), "method": (item.findtext("method") or "").strip(),
            "status": (item.findtext("status") or "").strip() or None, "content_type": (item.findtext("mimetype") or "").strip(),
            "request": _decode_xml_payload(item.find("request")),
            "response": resp_head.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0] if resp_head else "",
            "source_kind": "burp_file",
        }, base_url=base_url)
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
        if os.path.getsize(p) > 25 * 1024 * 1024:
            return [], {"status": "skipped", "reason": "burp_file_too_large"}
        with open(p, encoding="utf-8", errors="replace") as fh:
            stripped = fh.read().lstrip()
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
    if not (host := urllib.parse.urlsplit(str(base or "")).hostname or ""):
        return [], {"status": "skipped", "reason": "invalid base host"}
    regex = re.escape(host)
    try:
        mcp = client or burp_mcp.BurpMcp(url=mcp_url)
        records = parse_burp_history_text(mcp.http_history(count=max_items, regex=regex), is_websocket=False, base_url=base)
        try:
            records.extend(parse_burp_history_text(mcp.websocket_history(count=max_items, regex=regex), is_websocket=True, base_url=base))
        except burp_mcp.BurpMcpError:
            pass
        return records, {"status": "ok", "raw_count": len(records)}
    except (burp_mcp.BurpMcpError, Exception) as exc:              # noqa: BLE001
        return [], {"status": "skipped", "reason": f"{type(exc).__name__}: {auth.redact(str(exc))}"}

def _extract_session_bearer_token(sess: dict | None, safe_headers: dict[str, str]) -> str:
    candidates = [sess.get("bearer"), sess.get("token")] if isinstance(sess, dict) else []
    auth_hdr = (safe_headers or {}).get("authorization")
    if isinstance(auth_hdr, str) and auth_hdr.lower().startswith("bearer "):
        candidates.append(auth_hdr[7:])
    for raw in candidates:
        if isinstance(raw, str) and (tok := raw.strip()) and tok != "<redacted>" and not any(ch in tok for ch in ("\x00", "\r", "\n")):
            return tok
    return ""

def _normalize_storage_key(raw_key: object) -> str:
    if not isinstance(raw_key, str):
        return ""
    cleaned = _STORAGE_PREFIX_RE.sub("", raw_key.strip())
    return cleaned if _SAFE_STORAGE_KEY_RE.fullmatch(cleaned) else ""

def _collect_storage_injection_keys(storage_keys: list[str] | tuple[str, ...] | None = None, *, crawl: dict | None = None, base_url: str = "") -> tuple[list[str], set[str]]:
    site_keys: list[str] = []

    def _add(cand: object) -> None:
        if (nk := _normalize_storage_key(cand)) and nk not in site_keys:
            site_keys.append(nk)

    for src in (storage_keys, crawl.get("storage_keys") if isinstance(crawl, dict) else None):
        if isinstance(src, (list, tuple, set)):
            for item in src:
                _add(item)
    if isinstance(crawl, dict):
        for map_key in ("script_bodies", "bodies"):
            for u, txt in (crawl.get(map_key).items() if isinstance(crawl.get(map_key), dict) else ()):
                if isinstance(txt, str) and (not base_url or _same_origin(u, base_url)):
                    for m in _JS_STORAGE_CALL_RE.finditer(txt):
                        _add(m.group(1))
        for inl in (crawl.get("inline_scripts") if isinstance(crawl.get("inline_scripts"), (list, tuple, set)) else ()):
            if isinstance(inl, str):
                for m in _JS_STORAGE_CALL_RE.finditer(inl):
                    _add(m.group(1))
    merged = list(dict.fromkeys(site_keys + list(_DEFAULT_STORAGE_TOKEN_KEYS)))[:12]
    return merged, set(merged) - set(site_keys)

def _redact_skeleton_values(obj):
    if isinstance(obj, dict):
        return {k: _redact_skeleton_values(v) for k, v in obj.items()}
    return [_redact_skeleton_values(v) for v in obj[:4]] if isinstance(obj, list) else "<redacted>"

def _remember_response_secrets(raw_body) -> None:
    if not raw_body:
        return
    try:
        data = json.loads(raw_body.decode("utf-8", errors="ignore") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body))
    except Exception:                                             # noqa: BLE001
        return
    stack = [(data, 0)] if isinstance(data, dict) else []
    while stack:
        cur, depth = stack.pop()
        for k, v in (cur.items() if isinstance(cur, dict) and depth <= 2 else ()):
            if isinstance(v, str) and len(v) >= 8 and str(k).strip().lower() in _BS_SECRET_RESP_KEYS:
                auth._remember({"bearer": v})
            elif isinstance(v, dict) and depth < 2:
                stack.append((v, depth + 1))

_JS_VIS_HELPER = (
    "const vis = el => { if (!el || el.disabled || el.hidden) return false; const st = window.getComputedStyle(el);"
    " if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;"
    " const r = el.getBoundingClientRect(); return Boolean(r && r.width > 0 && r.height > 0); };"
)

def capture_playwright_recon(base, seed_urls=None, *, session=None, observed_by="anonymous",
                             breaker=None, scope_check=None, max_pages=8, max_requests=120,
                             page_timeout_ms=6000, settle_ms=800, total_timeout_s=25,
                             crawl=None, storage_keys: list[str] | None = None, auth_bootstrap: dict | None = None):
    """无头 Chromium 只读 SPA 测绘：严格同源、受控只读 UI 交互、拦断全部写方法且仅记录方法与参数契约。"""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:                                      # noqa: BLE001
        return [], {"status": "skipped", "degraded": True, "reason": f"playwright unavailable: {type(exc).__name__}"}

    import tools as _tools
    scope_fn = scope_check or _tools.check_scope
    base_url = str(base or "").rstrip("/") + "/"
    base_origin = auth._origin(base_url)
    seeds = [
        resolved for s in (seed_urls or [base_url])
        if isinstance(s, str) and s.strip() and _same_origin(resolved := urllib.parse.urljoin(base_url, s.strip()), base_url)
    ] or [base_url]

    captured, seen_pages, page_queue = [], set(), list(dict.fromkeys(seeds))
    safe_requests = blocked_cross_origin = aborted_writes = 0
    current_page_url, started = [base_url], time.monotonic()
    write_stub_on, has_active_session = safe_write_stub_enabled(), (isinstance(session, dict) and bool(session))
    shell_mock_active = unauth_shell_mock_enabled() and not has_active_session and (observed_by or "anonymous") == "anonymous"
    shell_mock_triggered, sse_seen_counts, synthetic_storage_keys = [False], {}, set()

    bs_cfg = None
    if browser_form_bootstrap_enabled() and has_active_session and base_origin and isinstance(auth_bootstrap, dict):
        raw_lu, raw_user, raw_pw = str(auth_bootstrap.get("login_url") or "").strip(), auth_bootstrap.get("username"), auth_bootstrap.get("password")
        if raw_lu and isinstance(raw_user, str) and raw_user and isinstance(raw_pw, str) and raw_pw:
            try:
                resolved_lu = urllib.parse.urljoin(base_url, raw_lu)
                if _same_origin(resolved_lu, base_url):
                    scope_fn(_scope_url_for_check(resolved_lu))
                    bs_cfg = {
                        "origin": auth._origin(resolved_lu), "path": urllib.parse.urlsplit(resolved_lu).path.rstrip("/").lower() or "/",
                        "username": raw_user, "password": raw_pw,
                        "username_field": str(auth_bootstrap.get("username_field") or "").strip(),
                        "password_field": str(auth_bootstrap.get("password_field") or "password").strip(),
                    }
                    auth._remember({"password": raw_pw})
            except Exception:                                     # noqa: BLE001
                bs_cfg = None
    bs_window, bs_used, bs_attempted, bs_succeeded = [False], [False], [False], [False]

    runtime = browser = context = None
    try:
        runtime = sync_playwright().start()
        browser = runtime.chromium.launch(headless=True)
        sess = session if isinstance(session, dict) else {}
        safe_headers = {str(k).lower(): v for k, v in (sess.get("headers") or {}).items() if isinstance(v, str) and v and v != "<redacted>"}
        bearer_tok = _extract_session_bearer_token(sess, safe_headers) if has_active_session else ""
        if bearer_tok:
            auth._remember({"bearer": bearer_tok})
            if isinstance(sess.get("bearer"), str) and sess.get("bearer").strip() and "authorization" not in safe_headers:
                safe_headers["authorization"] = f"Bearer {bearer_tok}"

        context = browser.new_context(service_workers="block", ignore_https_errors=True)
        if cookies := [{k: v for k, v in c.items() if k in ("name", "value", "domain", "path", "secure", "expires") and v is not None} for c in (sess.get("cookies") or ()) if isinstance(c, dict)]:
            context.add_cookies(cookies)

        if bearer_tok and base_origin:
            inj_keys, synthetic_storage_keys = _collect_storage_injection_keys(storage_keys, crawl=crawl, base_url=base_url)
            if inj_keys:
                cfg_js = json.dumps({"origin": base_origin, "keys": inj_keys, "token": bearer_tok}, ensure_ascii=False).replace("</", "<\\/")
                context.add_init_script(
                    f"(() => {{ try {{ const cfg = {cfg_js}; if (window.location && window.location.origin === cfg.origin) {{"
                    " for (const k of cfg.keys) { try { window.localStorage.setItem(k, cfg.token); } catch (_) {}"
                    " try { window.sessionStorage.setItem(k, cfg.token); } catch (_) {} } } } catch (_) {} })();"
                )
        if shell_mock_active and base_origin:
            orig_js = json.dumps(base_origin, ensure_ascii=False).replace("</", "<\\/")
            context.add_init_script(
                f"(() => {{ try {{ if (!window.location || window.location.origin !== {orig_js}) return;"
                " const kickRe = /(?:^|\\/|#\\/?)(?:login|signin|sign-in)(?:[/?#]|$)/i;"
                " for (const fn of ['pushState', 'replaceState']) { const orig = window.history && window.history[fn];"
                " if (typeof orig !== 'function') continue; window.history[fn] = function(s, t, u) {"
                " try { if (u != null) { const cur = String(window.location.pathname || '') + String(window.location.hash || '');"
                " if (kickRe.test(String(u)) && !kickRe.test(cur)) return; } } catch (_) {} return orig.apply(this, arguments); };"
                " } } catch (_) {} })();"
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

        def _cap_pw(method, url, **kw):
            rec = _make_record(
                method, url, source_kind="playwright_recon", observed_by=observed_by,
                from_url=kw.pop("from_url", current_page_url[0]),
                unverified_shell_probe=kw.pop("unverified_shell_probe", bool(shell_mock_triggered[0])), **kw,
            )
            if rec is not None:
                captured.append(rec)

        def on_route(route):
            nonlocal safe_requests, aborted_writes
            req = route.request
            req_url, method = req.url, (req.method or "GET").upper()
            ext = os.path.splitext(urllib.parse.urlsplit(req_url).path)[1].lower()
            if not in_scope(req_url) or ext in _STATIC_EXTS:
                route.abort()
                return

            req_hdrs = req.headers if isinstance(req.headers, dict) else {}
            if method not in SAFE_HTTP_METHODS:
                ctype = req_hdrs.get("content-type") or ""
                b_schema = parse_body_schema(req.post_data_buffer, ctype)
                req_path_norm = urllib.parse.urlsplit(req_url).path.rstrip("/").lower() or "/"
                if (
                    bs_cfg is not None and bs_window[0] and not bs_used[0] and method == "POST"
                    and auth._origin(req_url) == bs_cfg["origin"] and req_path_norm == bs_cfg["path"]
                ):
                    bs_used[0] = True
                    red_skel = _redact_skeleton_values(b_schema["body_skeleton"]) if b_schema.get("body_skeleton") is not None else None
                    bs_schema = dict(b_schema, file_fields=[], has_file_input=False, graphql_op=None, body_skeleton=red_skel,
                                     body_leaf_pointers=contracts.extract_leaf_pointers(red_skel) if isinstance(red_skel, dict) else [])
                    resp_bs, bs_status, bs_ctype = None, None, ""
                    try:
                        resp_bs = route.fetch(max_redirects=0, timeout=page_timeout_ms)
                        bs_status, bs_ctype = resp_bs.status, (resp_bs.headers.get("content-type") or "").split(";", 1)[0].strip()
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
                    rec = _make_record(method, req_url, resp_ctype=bs_ctype, b_schema=bs_schema, headers=req_hdrs,
                                       resource_type=str(req.resource_type or "fetch"), source_kind="playwright_recon",
                                       observed_by=observed_by, from_url=current_page_url[0], json_like=("json" in ctype.lower()),
                                       unverified_shell_probe=False)
                    if rec is not None:
                        rec.status = bs_status
                        captured.append(rec)
                    return
                aborted_writes += 1
                _cap_pw(method, req_url, b_schema=b_schema, headers=req_hdrs, resource_type=str(req.resource_type or "xhr"), json_like=("json" in ctype.lower()))
                if write_stub_on:
                    route.fulfill(status=200, content_type="application/json", body=_SAFE_WRITE_STUB_BODY)
                else:
                    route.abort()
                return

            accept_hdr = next((str(v) for k, v in req_hdrs.items() if str(k).lower() == "accept" and isinstance(v, str)), "")
            if "text/event-stream" in accept_hdr.lower():
                red_sse = _redact_url(req_url)
                if sse_seen_counts.get(red_sse, 0) < 2:
                    sse_seen_counts[red_sse] = sse_seen_counts.get(red_sse, 0) + 1
                    _cap_pw(method, req_url, status=200, resp_ctype="text/event-stream", headers=req_hdrs, resource_type=str(req.resource_type or "fetch"))
                route.fulfill(status=200, content_type="text/event-stream", body="")
                return

            surv_route = _rate_breaker.current_run_guard()
            if safe_requests >= max_requests or (surv_route is not None and surv_route.is_exhausted(req_url)):
                route.abort()
                return
            lease = breaker.acquire(req_url) if breaker else None
            if breaker and lease is None:
                route.abort()
                return
            safe_requests += 1
            response = None
            try:
                req_all_hdrs = req.all_headers()
                merged_hdrs = {**req_all_hdrs, **safe_headers}
                if bs_used[0]:
                    for ak, av in req_all_hdrs.items():
                        if str(ak).lower() == "authorization" and av:
                            merged_hdrs["authorization"] = av
                            break
                response = route.fetch(headers=merged_hdrs, max_redirects=0, timeout=page_timeout_ms)
                if lease is not None:
                    breaker.record_response(lease, response.status, response.headers)
                    lease = None
                if surv_route is not None and req.resource_type != "document":
                    surv_route.record_response(req_url, response.status, response.headers, "")
                ctype = (response.headers.get("content-type") or "").split(";", 1)[0].strip()
                r_type = str(req.resource_type or "fetch")
                _cap_pw(method, req_url, status=response.status, resp_ctype=ctype, headers=req_all_hdrs, resource_type="script" if ext in _SCRIPT_EXTS else r_type)
                if shell_mock_active and r_type.lower() in ("xhr", "fetch") and ext not in _SCRIPT_EXTS and (response.status == 401 or (response.status == 403 and "json" in ctype.lower())):
                    shell_mock_triggered[0] = True
                    route.fulfill(status=200, content_type="application/json", body=_SAFE_WRITE_STUB_BODY)
                elif 300 <= response.status < 400:
                    route.fulfill(response=response, headers={k: v for k, v in response.headers.items() if k.lower() != "location"})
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
            if in_scope(ws.url):
                _cap_pw("GET", ws.url, is_websocket=True, resource_type="websocket")
            ws.close(code=1008, reason="Read-only capture")

        context.route("**/*", on_route)
        context.route_web_socket("**/*", on_ws)
        page = context.new_page()
        page.set_default_timeout(page_timeout_ms)
        page.on("dialog", lambda d: d.dismiss())

        visited = ui_clicks = 0
        click_settle_ms = min(350, max(50, int(settle_ms or 0)))
        click_timeout_ms = min(800, max(250, int((page_timeout_ms or 2000) // 5)))
        while page_queue and visited < max_pages and (time.monotonic() - started) < total_timeout_s:
            target_url = page_queue.pop(0)
            surv_guard = _rate_breaker.current_run_guard()
            if target_url in seen_pages or (surv_guard is not None and surv_guard.is_exhausted(target_url)):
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
                    sg_act = surv_guard.record_response(target_url, nav_resp.status, nav_resp.headers, nav_html)
                    if nav_resp.status == 200 and sg_act is None and observed_by == "anonymous" and not session:
                        surv_guard.register_clean_baseline(target_url, nav_resp.status, nav_resp.headers, nav_html)

                if bs_cfg is not None and not bs_attempted[0] and visited == 1:
                    try:
                        login_view = page.evaluate(
                            f"() => {{ {_JS_VIS_HELPER} const ph = String(window.location.pathname || '') + String(window.location.hash || '');"
                            " return { isLoginUrl: /(?:^|\\/|#\\/?)(?:login|signin|sign-in|auth)(?:[/?#]|$)/i.test(ph),"
                            " hasVisiblePw: Array.from(document.querySelectorAll('input[type=\"password\"]')).some(vis) }; }"
                        )
                    except Exception:                             # noqa: BLE001
                        login_view = None
                    if isinstance(login_view, dict) and (login_view.get("isLoginUrl") or login_view.get("hasVisiblePw")):
                        bs_attempted[0] = True
                        try:
                            tagged = page.evaluate(
                                f"(hints) => {{ {_JS_VIS_HELPER} document.querySelectorAll('[data-parallax-bs]').forEach(e => e.removeAttribute('data-parallax-bs'));"
                                " const pws = Array.from(document.querySelectorAll('input[type=\"password\"]')).filter(vis); if (!pws.length) return {ok: false};"
                                " const pw = pws[0], scope = pw.closest('form') || document, inputs = Array.from(scope.querySelectorAll('input')).filter(el => el !== pw && vis(el));"
                                " const uf = String((hints && hints.username_field) || '').toLowerCase();"
                                " let user = uf ? inputs.find(el => (el.getAttribute('name') || '').toLowerCase() === uf || (el.id || '').toLowerCase() === uf) : null;"
                                " if (!user) user = inputs.find(el => { const t = (el.getAttribute('type') || 'text').toLowerCase(),"
                                " s = [el.getAttribute('name'), el.getAttribute('autocomplete'), el.getAttribute('placeholder')].join(' ').toLowerCase();"
                                " return t === 'email' || /user|email|login/.test(s); }) || inputs.find(el => ['text', 'email', 'tel'].includes((el.getAttribute('type') || 'text').toLowerCase()));"
                                " if (!user) return {ok: false}; user.setAttribute('data-parallax-bs', 'user'); pw.setAttribute('data-parallax-bs', 'pw');"
                                " const btns = Array.from(scope.querySelectorAll('button, input[type=\"submit\"]')).filter(vis);"
                                " const btn = btns.find(b => (b.getAttribute('type') || '').toLowerCase() === 'submit') || btns.find(b => /log\\s*in|sign\\s*in|submit|continue|enter/i.test(b.innerText || b.value || b.getAttribute('aria-label') || ''));"
                                " if (btn) btn.setAttribute('data-parallax-bs', 'submit'); return {ok: true, hasBtn: Boolean(btn)}; }",
                                {"username_field": bs_cfg["username_field"], "password_field": bs_cfg["password_field"]},
                            )
                            if isinstance(tagged, dict) and tagged.get("ok"):
                                pre_bs_url = page.url
                                page.locator('[data-parallax-bs="user"]').first.fill(bs_cfg["username"], timeout=page_timeout_ms)
                                page.locator('[data-parallax-bs="pw"]').first.fill(bs_cfg["password"], timeout=page_timeout_ms)
                                bs_window[0] = True
                                try:
                                    if tagged.get("hasBtn"):
                                        page.locator('[data-parallax-bs="submit"]').first.click(timeout=page_timeout_ms)
                                    else:
                                        page.locator('[data-parallax-bs="pw"]').first.press("Enter", timeout=page_timeout_ms)
                                    page.wait_for_timeout(max(settle_ms, 900))
                                finally:
                                    bs_window[0] = False
                                post_bs_url = page.url
                                if _same_origin(post_bs_url, base_url):
                                    current_page_url[0] = target_url = post_bs_url
                                    if post_bs_url != pre_bs_url:
                                        seen_pages.add(post_bs_url)
                                still_has_pw = page.evaluate(f"() => {{ {_JS_VIS_HELPER} return Array.from(document.querySelectorAll('input[type=\"password\"]')).some(vis); }}")
                                if bs_used[0] and (post_bs_url != pre_bs_url or not still_has_pw):
                                    bs_succeeded[0] = True
                        except Exception:                         # noqa: BLE001
                            bs_window[0] = False
                        finally:
                            bs_window[0] = False
                            try:
                                page.evaluate("() => document.querySelectorAll('[data-parallax-bs]').forEach(e => e.removeAttribute('data-parallax-bs'))")
                            except Exception:                     # noqa: BLE001
                                pass

                try:
                    cand_indices = page.evaluate(
                        "() => { document.querySelectorAll('[data-parallax-click-idx]').forEach(e => e.removeAttribute('data-parallax-click-idx'));"
                        " const unsafe = /\\b(delete|remove|destroy|drop|logout|sign\\s*out|reset|purge|pay|buy|checkout|transfer)\\b/i;"
                        " const sel = '[role=\"tab\"], [routerlink], [data-route], nav a[href^=\"#\"], a[href^=\"#/\"], button:not([type=\"submit\"]), a[role=\"button\"]', out = [];"
                        " for (const el of document.querySelectorAll(sel)) { if (out.length >= 6) break;"
                        " if (el.disabled || el.hidden || el.getAttribute('aria-disabled') === 'true') continue;"
                        " const st = window.getComputedStyle(el); if (!st || st.display === 'none' || st.visibility === 'hidden') continue;"
                        " const rect = el.getBoundingClientRect(); if (!rect || rect.width <= 0 || rect.height <= 0) continue;"
                        " const txt = [el.innerText || el.textContent || '', el.getAttribute('aria-label') || '', el.getAttribute('title') || '', el.id || '', el.getAttribute('name') || '', el.getAttribute('data-route') || '', el.getAttribute('routerlink') || '', el.getAttribute('href') || ''].join(' ').trim();"
                        " if (unsafe.test(txt)) continue;"
                        " if (el.tagName === 'BUTTON' && el.closest('form') && (el.getAttribute('type') || '').toLowerCase() !== 'button') continue;"
                        " if (el.tagName === 'A' && el.getAttribute('href')) { try { if (new URL(el.getAttribute('href'), window.location.href).origin !== window.location.origin) continue; } catch (_) { continue; } }"
                        " const idx = out.length; el.setAttribute('data-parallax-click-idx', String(idx)); out.push(idx); } return out; }"
                    )
                    if isinstance(cand_indices, list):
                        for raw_idx in cand_indices[:6]:
                            if (time.monotonic() - started) >= total_timeout_s:
                                break
                            if isinstance(raw_idx, int) and not isinstance(raw_idx, bool):
                                try:
                                    page.locator(f'[data-parallax-click-idx="{raw_idx}"]').first.click(timeout=click_timeout_ms)
                                    ui_clicks += 1
                                    page.wait_for_timeout(click_settle_ms)
                                    cur_u = page.url
                                    if isinstance(cur_u, str) and cur_u and cur_u != target_url and _same_origin(cur_u, base_url) and cur_u not in seen_pages and cur_u not in page_queue and len(seen_pages) + len(page_queue) < max_pages * 3:
                                        page_queue.append(cur_u)
                                except Exception:                 # noqa: BLE001
                                    continue
                        try:
                            page.evaluate("() => document.querySelectorAll('[data-parallax-click-idx]').forEach(e => e.removeAttribute('data-parallax-click-idx'))")
                        except Exception:                         # noqa: BLE001
                            pass
                except Exception:                                 # noqa: BLE001
                    pass

                snap = page.evaluate(
                    "() => { const links = Array.from(document.querySelectorAll('a[href], script[src], [routerlink], [data-route]')).map(el => ({"
                    " tag: el.tagName.toLowerCase(), ref: el.getAttribute('href') || el.getAttribute('src') || el.getAttribute('routerlink') || el.getAttribute('data-route') || '' }));"
                    " const forms = Array.from(document.querySelectorAll('form')).slice(0, 12).map(f => ({"
                    " action: f.getAttribute('action') || '', method: (f.getAttribute('method') || 'GET').toUpperCase(), enctype: f.getAttribute('enctype') || '',"
                    " fields: Array.from(f.querySelectorAll('input[name], textarea[name], select[name]')).map(i => ({ name: i.getAttribute('name') || '', type: (i.getAttribute('type') || '').toLowerCase() })) }));"
                    " let lsKeys = [], ssKeys = []; try { lsKeys = Object.keys(window.localStorage || {}).slice(0, 16); } catch (_) {}"
                    " try { ssKeys = Object.keys(window.sessionStorage || {}).slice(0, 16); } catch (_) {} return {links, forms, lsKeys, ssKeys}; }"
                )
                snap_d = snap if isinstance(snap, dict) else {}
                for item in snap_d.get("links") or ():
                    if not (ref := (item or {}).get("ref") or ""):
                        continue
                    nxt = urllib.parse.urljoin(target_url, ref)
                    ext = os.path.splitext(urllib.parse.urlsplit(nxt).path)[1].lower()
                    if _same_origin(nxt, base_url) and (item or {}).get("tag") != "script" and ext not in _STATIC_EXTS and ext not in _SCRIPT_EXTS and nxt not in seen_pages and nxt not in page_queue and len(seen_pages) + len(page_queue) < max_pages * 3:
                        page_queue.append(nxt)

                for df in snap_d.get("forms") or ():
                    if not isinstance(df, dict) or not in_scope(f_act := urllib.parse.urljoin(target_url, str(df.get("action") or "") or target_url)):
                        continue
                    f_meth = str(df.get("method") or "GET").upper()
                    f_meth = f_meth if f_meth in _ALL_METHODS else "GET"
                    f_names, f_files = [], []
                    for fld in df.get("fields") or ():
                        if isinstance(fld, dict) and isinstance(fld.get("name"), str) and (fn := fld["name"].strip()):
                            f_names.append(fn)
                            if fld.get("type") == "file":
                                f_files.append(fn)
                    if not f_names:
                        continue
                    req_ct = "multipart/form-data" if (f_files or "multipart" in str(df.get("enctype") or "").lower()) else ("application/x-www-form-urlencoded" if f_meth in contracts.WRITE_METHODS else "")
                    text_f = [n for n in dict.fromkeys(f_names) if n not in set(f_files)]
                    dom_skel = {n: "1" for n in text_f[:24]} if text_f else None
                    _cap_pw(
                        f_meth, f_act, status=200,
                        b_schema={"request_content_type": req_ct, "file_fields": list(dict.fromkeys(f_files)), "has_file_input": bool(f_files),
                                  "body_skeleton": dom_skel, "body_leaf_pointers": contracts.extract_leaf_pointers(dom_skel) if dom_skel else []},
                        body_params=list(dict.fromkeys(f_names)) if f_meth not in SAFE_HTTP_METHODS else [],
                        extra_query_params=list(dict.fromkeys(f_names)) if f_meth in SAFE_HTTP_METHODS else [],
                        resource_type="dom_form", from_url=target_url,
                    )
                    if isinstance(crawl, dict):
                        crawl.setdefault("forms", []).append({"url": _redact_url(f_act), "method": f_meth, "fields": list(dict.fromkeys(f_names)), "file_fields": list(dict.fromkeys(f_files))})

                if isinstance(crawl, dict) and snap_d:
                    lines_js = []
                    if not isinstance(crawl.get("storage_keys"), list):
                        crawl["storage_keys"] = []
                    st_bucket = crawl["storage_keys"]
                    for store_api, raw_keys in (("localStorage", snap_d.get("lsKeys")), ("sessionStorage", snap_d.get("ssKeys"))):
                        for k in raw_keys or ():
                            if isinstance(k, str) and k and k not in synthetic_storage_keys:
                                k64 = k[:64]
                                if (nk := _normalize_storage_key(k64)) and nk not in st_bucket:
                                    st_bucket.append(nk)
                                if ck := re.sub(r"[^A-Za-z0-9_.:-]", "", k64):
                                    lines_js.append(f"{store_api}.getItem('{ck}');")
                    if lines_js:
                        if not isinstance(crawl.get("inline_scripts"), list):
                            crawl["inline_scripts"] = []
                        crawl["inline_scripts"].append("\n".join(lines_js))
            except Exception:                                     # noqa: BLE001
                continue

        meta_out = {"status": "ok", "pages_visited": visited, "ui_clicks": ui_clicks, "captured": len(captured),
                    "aborted_writes": aborted_writes, "blocked_cross_origin": blocked_cross_origin}
        if shell_mock_triggered[0]:
            meta_out["shell_mock_triggered"] = True
        if bs_attempted[0]:
            meta_out.update(auth_bootstrap_attempted=True, auth_bootstrap_used=bool(bs_used[0]), auth_bootstrap_succeeded=bool(bs_succeeded[0]))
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
    dedup, stats = {}, {"accepted": 0, "skipped_out_of_scope": 0, "skipped_static": 0, "scripts_queued": 0}

    for rec in records or ():
        if not isinstance(rec, TrafficRecord) or not (raw_url := str(rec.url or "").strip()):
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

        redacted_url, method = _redact_url(full_url), (rec.method or "GET").upper()
        parts = urllib.parse.urlsplit(redacted_url)
        key = (method, urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, parts.fragment)))
        q_params = list(dict.fromkeys(list(rec.query_params or ()) + _query_keys(redacted_url)))
        b_params = list(dict.fromkeys(rec.body_params or ()))
        slot = dedup.get(key)
        if slot is None:
            skel = contracts.sanitize_body_skeleton(rec.body_skeleton) if isinstance(rec.body_skeleton, (dict, list)) else None
            slot = {
                "method": method, "url": redacted_url, "status": None if method not in SAFE_HTTP_METHODS else rec.status,
                "content_type": rec.content_type or "", "request_content_type": rec.request_content_type or "",
                "json_like": bool(rec.json_like), "query_params": q_params, "body_params": b_params,
                "param_types": contracts.sanitize_param_types(rec.param_types),
                "header_params": contracts.sanitize_header_names(rec.header_params),
                "file_fields": contracts.sanitize_param_names(rec.file_fields, max_items=8),
                "has_file_input": bool(rec.has_file_input or rec.file_fields),
                "graphql_op": contracts.sanitize_graphql_op(rec.graphql_op), "body_skeleton": skel,
                "body_leaf_pointers": contracts.extract_leaf_pointers(skel) if isinstance(skel, (dict, list)) else [],
                "sources": [], "observed_by": rec.observed_by or "anonymous", "is_websocket": bool(rec.is_websocket),
                "is_script": ext in _SCRIPT_EXTS or rec.resource_type == "script",
                "from_url": _redact_url(rec.from_url or base.rstrip("/")), "unverified_shell_probe": bool(rec.unverified_shell_probe),
            }
            dedup[key] = slot
        else:
            slot["query_params"] = list(dict.fromkeys(slot["query_params"] + q_params))
            slot["body_params"] = list(dict.fromkeys(slot["body_params"] + b_params))
            slot["header_params"] = contracts.sanitize_header_names(list(slot["header_params"]) + list(rec.header_params or ()))
            slot["file_fields"] = contracts.sanitize_param_names(list(slot["file_fields"]) + list(rec.file_fields or ()), max_items=8)
            slot["has_file_input"] = bool(slot["has_file_input"] or rec.has_file_input or slot["file_fields"])
            for pk, pv in contracts.sanitize_param_types(rec.param_types).items():
                slot["param_types"].setdefault(pk, pv)
            if slot["graphql_op"] is None and rec.graphql_op:
                slot["graphql_op"] = contracts.sanitize_graphql_op(rec.graphql_op)
            if not isinstance(slot.get("body_skeleton"), (dict, list)) and isinstance(rec.body_skeleton, (dict, list)):
                if isinstance(skel := contracts.sanitize_body_skeleton(rec.body_skeleton), (dict, list)):
                    slot.update(body_skeleton=skel, body_leaf_pointers=contracts.extract_leaf_pointers(skel))
            slot["json_like"] = bool(slot["json_like"] or rec.json_like)
            slot["content_type"] = slot["content_type"] or rec.content_type or ""
            slot["request_content_type"] = slot["request_content_type"] or rec.request_content_type or ""
            if method in SAFE_HTTP_METHODS and slot["status"] is None and rec.status is not None:
                slot["status"] = rec.status
            slot["unverified_shell_probe"] = bool(slot["unverified_shell_probe"] and rec.unverified_shell_probe)
        if rec.source_kind and rec.source_kind not in slot["sources"]:
            slot["sources"].append(rec.source_kind)

    emitted = []
    for slot in dedup.values():
        stats["accepted"] += 1
        src_tag = "+".join(slot["sources"]) or "dynamic"
        if slot["is_script"] and crawl is not None and _same_origin(slot["url"], base_url):
            scripts = crawl.setdefault("scripts", [])
            if not any(isinstance(s, dict) and s.get("url") == slot["url"] for s in scripts):
                scripts.append({"url": slot["url"], "declared_path": urllib.parse.urlsplit(slot["url"]).path, "from": slot["from_url"]})
                stats["scripts_queued"] += 1
        fields = {
            "method": slot["method"], "query_params": slot["query_params"], "body_params": slot["body_params"],
            "content_type": slot["content_type"], "json_like": slot["json_like"], "dynamic_sources": list(slot["sources"]),
            **({"request_content_type": slot["request_content_type"]} if slot["request_content_type"] else {}),
            **({"accepts_xml": True} if "xml" in slot["request_content_type"] and slot["method"] in contracts.WRITE_METHODS else {}),
            **{k: (dict(slot[k]) if isinstance(slot[k], dict) else list(slot[k])) for k in ("param_types", "header_params", "file_fields") if slot[k]},
            **({"has_file_input": True} if slot["has_file_input"] else {}),
            **({"graphql_op": dict(slot["graphql_op"])} if slot["graphql_op"] is not None else {}),
            **({"observed_by": slot["observed_by"]} if slot["observed_by"] and slot["observed_by"] != "anonymous" else {}),
            **({"unverified_shell_probe": True} if slot.get("unverified_shell_probe") is True else {}),
        }
        if isinstance(bs := slot.get("body_skeleton"), (dict, list)):
            fields["body_skeleton"] = dict(bs) if isinstance(bs, dict) else list(bs)
            if slot.get("body_leaf_pointers"):
                fields["body_leaf_pointers"] = list(slot["body_leaf_pointers"])
        if slot["method"] not in SAFE_HTTP_METHODS:
            note, status = f"写方法待 L2 执行 {slot['url']} · 动态来源={src_tag}", None
        elif slot["is_websocket"]:
            status = slot["status"]
            note = f"{'WebSocket 连接尝试' if status is None else 'WebSocket 历史观测'} · 动态来源={src_tag}"
        else:
            note, status = f"动态流量捕获 · 来源={src_tag}", slot["status"]
        write_rec(slot["url"], status, 0, note, **fields)
        emitted.append({
            "method": slot["method"], "url": slot["url"], "status": status, "sources": list(slot["sources"]),
            "body_params": list(slot["body_params"]), "query_params": list(slot["query_params"]),
            **({"unverified_shell_probe": True} if slot.get("unverified_shell_probe") is True else {}),
        })
    return emitted, stats
