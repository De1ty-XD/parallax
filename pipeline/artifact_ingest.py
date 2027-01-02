#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""黑盒暴露产物解析与入库管线（同源零信任、有界 $ref<=4、0o600 秘密/黑板分流）。"""
from __future__ import annotations

import base64, hashlib, json, os, re, struct, sys, threading, urllib.parse, zlib

_HERE = os.path.dirname(os.path.abspath(__file__))
_MVP = os.path.join(os.path.dirname(_HERE), "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import contracts  # noqa: E402

try:
    import js_analysis as _jsa
except ImportError:
    _jsa = None

MAX_ARTIFACT_BYTES, MAX_OPENAPI_DOC_BYTES = 524_288, 2_097_152
MAX_OPENAPI_ENDPOINTS, MAX_GRAPHQL_OPS, MAX_REF_DEPTH = 96, 48, 4
GIT_MAX_REQUESTS, GIT_MAX_FILE_BYTES, GIT_MAX_TOTAL_DECOMPRESSED_BYTES = 24, 262_144, 524_288
GIT_MAX_DECOMPRESS_RATIO, GIT_MAX_INDEX_ENTRIES = 20.0, 4096
_GIT_PRIORITY_PATH_RE = re.compile(r"(?:^|/)(?:config|settings?|routes?|router|controllers?|api|admin|auth|security|internal|app|server|main)\b", re.I)
_INGESTED_GIT_REPOS_LOCK = threading.Lock()
_INGESTED_GIT_REPOS: set[tuple[str, str]] = set()
GIT_SOURCE_EXT_RE = re.compile(
    r"(?:\.pyw?|\.[mc]?js|\.jsx|\.tsx?|\.p(?:hp|html)|\.go|\.java|\.kts?|\.rb|\.rs|\.cs|\.lua|\.p[lm]|\.sql"
    r"|\.ya?ml|\.json|\.toml|\.ini|\.cfg|\.conf|\.properties|\.xml|\.sh|\.bash|\.vue|\.svelte|\.env(?:\.[A-Za-z0-9_-]+)?)$",
    re.I,
)
GIT_ENV_FILE_RE = re.compile(r"(?:^|/)\.env(?:\.[A-Za-z0-9_-]+)?$", re.I)
GIT_VENDOR_PATH_RE = re.compile(
    r"(?:^|/)(?:node_modules|bower_components|jspm_packages|web_modules|vendors?|third_party|3rdparty|external|site-packages|dist/vendor|__pycache__)(?:/|$)"
    r"|(?:\.min\.(?:js|css)|\.(?:map|lock))$|(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Cargo\.lock)$",
    re.I,
)
_GIT_HEAD_REF_RE = re.compile(r"(?m)^\s*ref:\s*refs/[A-Za-z0-9._/-]+\s*$")
_PRESERVED_EXPLICIT_KINDS = ("credential_pair", "private_key", "cookie_token")
_ALLOWED_DERIVED_KINDS = (
    "jwt_secret", "bearer_jwt", "reset_token", "session_cookie", "cookie_token",
    "api_key", "credential_pair", "private_key", "credential", "secret",
)
_OPENAPI_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")
_GRAPHQL_BUILTIN_SCALARS = frozenset({"String", "Int", "Float", "Boolean", "ID"})
_VENDOR_SOURCEMAP_RE = re.compile(
    r"(?:^|/)(?:node_modules|bower_components|webpack|polyfills?|vendor|dist/vendor|zone\.js|core-js|rxjs|@angular|@vue|react-dom|vue(?:\.runtime)?|jquery)(?:/|\.|$)",
    re.I,
)
_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_ENV_LINE_RE = re.compile(
    r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,63})\s*=\s*"
    r"(?:\"([^\r\n\"]{1,240})\"|'([^\r\n']{1,240})'|([^\s#\r\n]{1,240}))\s*(?:#.*)?$"
)
_SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:jwt[_-]?secret|secret[_-]?key|token[_-]?secret|app[_-]?secret|app[_-]?key|signing[_-]?key|"
    r"api[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|cookie[_-]?token|session[_-]?cookie|"
    r"db[_-]?pass(?:word)?|database[_-]?url|redis[_-]?url|mongo(?:db)?[_-]?uri|"
    r"encryption[_-]?key|hmac[_-]?key|master[_-]?key|admin[_-]?pass(?:word)?|bearer[_-]?token)"
)
_CODE_KV_ASSIGN_RE = re.compile(
    r"(?i)(?:[\$@]?\b(?P<name>[A-Za-z_][A-Za-z0-9_]{1,63})\b|[\"\'](?P<qname>[A-Za-z_][A-Za-z0-9_.-]{1,63})[\"\'])\s*"
    r"(?:=|:=|:|=>)\s*[\"\'](?P<val>[^\"\'\r\n]{2,220})[\"\']"
)
_INFRA_CRED_TOKENS = frozenset({
    "db", "database", "mysql", "mariadb", "pg", "postgres", "postgresql", "redis", "mongo", "mongodb",
    "smtp", "mail", "mailer", "imap", "pop3", "amqp", "rabbitmq", "kafka", "elastic", "elasticsearch", "ftp", "ssh", "ldap",
})
_CRED_USER_SUFFIXES = frozenset({"user", "username", "email", "login", "account", "acct"})
_CRED_PASS_SUFFIXES = frozenset({"pass", "password", "passwd", "pwd"})
_CRED_PLACEHOLDER_VALS = frozenset({
    "true", "false", "null", "none", "undefined", "<redacted>", "changeme", "password",
    "your_password", "your_username", "example", "submit", "login", "signin", "register", "reset", "cancel",
})
_CONN_URI_RE = re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://[^\s\"\'<>]{8,220}", re.I)
_GIT_CRED_URL_RE = re.compile(r"\bhttps?://([A-Za-z0-9_.-]{1,64}):([^@\s\"\'/]{4,160})@[A-Za-z0-9_.-]+(?::\d+)?/[^\s\"\']*", re.I)
_PEM_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{32,4096}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_DECORATOR_METHODS_ROUTE_RE = re.compile(r"@(?:app|bp|blueprint|api|router)\s*\.\s*route\s*\(\s*[\"\'](/[^\"\'\s]{1,140})[\"\'](?:[^)\r\n]{0,160}?methods\s*=\s*\[([^\]]{1,80})\])?", re.I)
_VERB_ROUTE_RE = re.compile(r"(?:@(?:app|bp|router|api)|(?:app|router|r|mux|e|group))\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"\'](/[^\"\'\s]{1,140})[\"\']", re.I)
_SPRING_MAPPING_RE = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?[\"\'](/[^\"\'\s]{1,140})[\"\']", re.I)
_GO_HANDLE_RE = re.compile(r"\b(?:HandleFunc|Handle)\s*\(\s*[\"\'](?:(GET|POST|PUT|PATCH|DELETE)\s+)?(/[^\"\'\s]{1,140})[\"\']")
_DJANGO_PATH_RE = re.compile(r"\b(?:re_)?path\s*\(\s*[\"\'](?:\^)?([A-Za-z0-9_./<>:-]{2,120})[\"\']\s*,")
_PHP_URI_ROUTE_RE = re.compile(
    r"(?:\$_SERVER\s*\[\s*[\"\']REQUEST_URI[\"\']\s*\][^\r\n;]{0,80}?[\"\'](/[A-Za-z0-9_./-]{2,120})[\"\']|[\"\'](/[A-Za-z0-9_/-]{1,80}\.php(?:\?[A-Za-z0-9_=&-]+)?)[\"\'])",
    re.I,
)
_ROLE_LIST_RE = re.compile(
    r"(?i)(?:\b(?:[A-Za-z0-9_]*_)?(?:roles?|tiers?|privileges?)\b\s*(?:in\b|=|:|==|===)\s*[\[\(\{]([^\]\)\}\r\n]{2,180})[\]\)\}]"
    r"|\bin_array\s*\(\s*[^,\r\n]{0,36}?(?:role|tier|priv)[A-Za-z0-9_\'\"\[\]\$-]*\s*,\s*\[([^\]\r\n]{2,180})\]\s*(?:,[^)\r\n]{1,20})?\))"
)
_ROLE_CMP_RE = re.compile(r"(?i)(?:\b(?:[A-Za-z0-9_]*_)?role\b|[\"\']role[\"\']\s*\]|\.\s*role\b)\s*(?:==|===|!=|!==|\bin\b)\s*[\"\']([A-Za-z][A-Za-z0-9_:-]{1,31})[\"\']")
_ROLE_STOPWORDS = frozenset({
    "true", "false", "null", "none", "undefined", "string", "number", "object", "boolean",
    "error", "required", "missing", "invalid", "default", "value", "name", "type", "json", "text", "html", "post", "get",
})
_CODE_HEADER_READ_RE = re.compile(r"(?:headers?(?:\.get)?\s*[\(\[]\s*[\"\']([A-Za-z][A-Za-z0-9-]{2,47})[\"\']\s*[\)\]]|\$_SERVER\s*\[\s*[\"\']HTTP_([A-Z0-9_]{3,47})[\"\']\s*\])", re.I)
_FILTER_REGEX_RE = re.compile(
    r"(?:\bpreg_match\s*\(\s*[\"\'](/[^\"\'\r\n]{2,100}/[A-Za-z]*)[\"\']|\bre\.(?:search|match|compile|sub)\s*\(\s*r?[\"\']([^\"\'\r\n]{2,100})[\"\']"
    r"|\b(?:blacklist|blocklist|forbidden|banned|waf_rules?|filter_chars?)\s*=\s*(\[[^\]\r\n]{2,120}\]))",
    re.I,
)
_SRC_PARAM_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']\s*\]"
    r"|\b(?:req\.query|req\.body|request\.args|request\.form|request\.json)\s*"
    r"(?:\.\s*([A-Za-z_][A-Za-z0-9_]{0,47})|\[\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']\s*\]|\.\s*get\s*\(\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']))"
)
_PATH_PLACEHOLDER_EXTRACT_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]{0,47})\}|<(?:\w+:)?([A-Za-z_][A-Za-z0-9_.-]{0,47})>|:([A-Za-z_][A-Za-z0-9_-]{0,47})")
_SWAGGER_EMBED_KEY_PATTERNS = (
    re.compile(r"""(?:\b(?:var|let|const)\s+|window\s*\.\s*)?\b__redoc_state\s*=\s*\{"""),
    re.compile(r"""(?:(?:["'])swaggerDoc(?:["'])|(?<![A-Za-z0-9_$])swaggerDoc)\s*:\s*\{"""),
    re.compile(r"""(?:(?:["'])spec(?:["'])|(?<![A-Za-z0-9_$])spec)\s*:\s*\{"""),
    re.compile(r"""(?:\b(?:var|let|const)\s+)?\b(?:swaggerDoc|swaggerSpec|spec)\s*=\s*\{"""),
    re.compile(r"""(?:(?:["'])swaggerSpec(?:["'])|(?<![A-Za-z0-9_$])swaggerSpec)\s*:\s*\{"""),
)

def artifact_ingest_enabled() -> bool:
    return os.environ.get("FX_ARTIFACT_INGEST", "1").strip() != "0"

def git_object_ingest_enabled() -> bool:
    return os.environ.get("FX_GIT_OBJECT_INGEST", "1").strip() != "0"

def graphql_blind_schema_enabled() -> bool:
    return os.environ.get("FX_GRAPHQL_BLIND_SCHEMA", "1").strip() != "0"

def _extract_balanced_json_object(text: str, start: int, *, max_span: int = MAX_OPENAPI_DOC_BYTES) -> str:
    if not isinstance(text, str) or start < 0 or start >= len(text) or text[start] != "{":
        return ""
    depth, in_str, esc = 0, False, False
    for i in range(start, min(len(text), start + max(1, int(max_span)))):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in ("{", "}"):
            depth += 1 if ch == "{" else -1
            if depth == 0:
                return text[start:i + 1]
    return ""

def _is_openapi_dict(d) -> bool:
    return isinstance(d, dict) and bool(d.get("openapi") or d.get("swagger")) and isinstance(d.get("paths"), dict)

def _unwrap_openapi_candidate(obj) -> dict | None:
    if not isinstance(obj, dict):
        return None
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    return next((c for c in (obj, obj.get("data"), spec.get("data"), spec) if _is_openapi_dict(c)), None)

def _extract_embedded_swagger_doc(raw_text: str) -> dict | None:
    if not isinstance(raw_text, str) or not raw_text:
        return None
    capped = raw_text[:MAX_OPENAPI_DOC_BYTES]
    guard = r"SwaggerUIBundle|swagger-ui|swaggerDoc|SwaggerUI|__redoc_state|Redoc\.init"
    if not re.search(guard, capped[:131_072], re.I) and not re.search(guard, capped[-262_144:], re.I):
        return None
    attempts = 0
    for pat in _SWAGGER_EMBED_KEY_PATTERNS:
        seen_starts: set[int] = set()
        for m in pat.finditer(capped):
            if attempts >= 16:
                return None
            if (obj_start := m.end() - 1) in seen_starts:
                continue
            seen_starts.add(obj_start)
            attempts += 1
            if not (obj_text := _extract_balanced_json_object(capped, obj_start, max_span=MAX_OPENAPI_DOC_BYTES)) or len(obj_text) > MAX_OPENAPI_DOC_BYTES:
                continue
            try:
                if (unwrapped := _unwrap_openapi_candidate(json.loads(obj_text))) is not None:
                    return unwrapped
            except (ValueError, TypeError):
                continue
    return None

def _parse_minimal_openapi_yaml(text: str) -> dict | None:
    out: dict = {"paths": {}}
    in_paths = in_params = False
    paths_indent, path_indent, method_indent, params_indent = 0, -1, -1, -1
    cur_path = cur_method = ""
    for raw_ln in text.splitlines()[:4000]:
        if not raw_ln.strip() or raw_ln.lstrip().startswith("#"):
            continue
        indent, s = len(raw_ln) - len(raw_ln.lstrip(" ")), raw_ln.strip()
        if indent == 0 and ":" in s:
            k, _, v = s.partition(":")
            kl, vs = k.strip().lower(), v.strip().strip("\"'")
            if kl in ("openapi", "swagger", "basepath"):
                out["basePath" if kl == "basepath" else kl], in_paths = vs, False
            elif kl == "paths":
                in_paths, paths_indent, cur_path, cur_method = True, 0, "", ""
            else:
                in_paths = False
            continue
        if not in_paths:
            continue
        if s.startswith("/") and s.endswith(":") and indent > paths_indent and (path_indent < 0 or indent == path_indent):
            path_indent, cur_path, cur_method, in_params = indent, s[:-1].strip().strip("\"'"), "", False
            out["paths"].setdefault(cur_path, {})
        elif cur_path and indent > path_indent:
            if s.endswith(":") and s[:-1].strip().lower() in _OPENAPI_METHODS and (method_indent < 0 or indent == method_indent or indent == path_indent + 2):
                method_indent, cur_method, in_params = indent, s[:-1].strip().lower(), False
                out["paths"][cur_path].setdefault(cur_method, {"parameters": []})
            elif cur_method and indent > method_indent:
                if s == "parameters:":
                    in_params, params_indent = True, indent
                elif in_params:
                    if indent <= params_indent:
                        in_params = False
                    elif m_name := re.match(r"^(?:-\s*)?name\s*:\s*[\"\']?([A-Za-z0-9_.\-\[\]]+)[\"\']?$", s):
                        out["paths"][cur_path][cur_method]["parameters"].append({"name": m_name.group(1), "in": "query", "schema": {"type": "string"}})
                    elif s.startswith("in:") and out["paths"][cur_path][cur_method]["parameters"]:
                        out["paths"][cur_path][cur_method]["parameters"][-1]["in"] = s.partition(":")[2].strip().strip("\"'").lower()
                    elif s.startswith("type:") and out["paths"][cur_path][cur_method]["parameters"]:
                        out["paths"][cur_path][cur_method]["parameters"][-1]["schema"] = {"type": s.partition(":")[2].strip().strip("\"'").lower()}
    return out if (out.get("openapi") or out.get("swagger")) and out["paths"] else None

def _try_parse_structured_doc(raw_text: str) -> dict | None:
    if not isinstance(raw_text, str) or not (stripped := raw_text[:MAX_OPENAPI_DOC_BYTES].strip()):
        return None
    if stripped.startswith("{"):
        try:
            return obj if isinstance(obj := json.loads(stripped), dict) else None
        except ValueError:
            return None
    if re.search(r"(?m)^\s*(?:openapi|swagger)\s*:\s*[\"\']?[23]\.", stripped):
        try:
            import yaml  # type: ignore[import-not-found]
            if isinstance(parsed_yaml := yaml.safe_load(stripped), dict):
                return parsed_yaml
        except Exception:                                         # noqa: BLE001
            pass
        if isinstance(minimal_doc := _parse_minimal_openapi_yaml(stripped), dict):
            return minimal_doc
    return embedded if isinstance(embedded := _extract_embedded_swagger_doc(stripped), dict) else None

def _resolve_openapi_ref(doc: dict, node, *, depth: int = 0, seen: frozenset[str] = frozenset()):
    if not isinstance(node, dict) or depth > MAX_REF_DEPTH:
        return node if isinstance(node, dict) else {}
    if not isinstance(ref := node.get("$ref"), str) or not ref.startswith("#/"):
        return node
    if ref in seen:
        return {}
    cur = doc
    for seg in ref[2:].split("/"):
        if not (isinstance(cur, dict) and (key := contracts.json_pointer_unescape(seg)) in cur):
            return {}
        cur = cur[key]
    return _resolve_openapi_ref(doc, cur, depth=depth + 1, seen=seen | {ref}) if isinstance(cur, dict) else {}

def _openapi_schema_type(schema: dict) -> str:
    if not isinstance(schema, dict):
        return ""
    raw_t = next((x for x in schema["type"] if isinstance(x, str) and x != "null"), "") if isinstance(schema.get("type"), list) else schema.get("type")
    if (t := str(raw_t or "").strip().lower()) in contracts.ALLOWED_PARAM_TYPES:
        return t
    return "object" if isinstance(schema.get("properties"), dict) else ("array" if isinstance(schema.get("items"), dict) else "")

def _raw_default_or_enum(schema: dict):
    if not isinstance(schema, dict):
        return None
    raw_def = schema.get("default")
    return schema["enum"][0] if (raw_def is None and isinstance(schema.get("enum"), list) and schema["enum"]) else raw_def

def _scalar_default_str(schema: dict) -> str:
    if isinstance(raw_def := _raw_default_or_enum(schema), (str, int, float, bool)):
        s_def = ("true" if raw_def is True else ("false" if raw_def is False else str(raw_def))).strip()
        return s_def if (s_def and len(s_def) <= 64) else ""
    return ""

def _schema_type_default(schema: dict):
    t, raw_def = _openapi_schema_type(schema), _raw_default_or_enum(schema)
    if t == "integer":
        return raw_def if isinstance(raw_def, int) and not isinstance(raw_def, bool) and abs(raw_def) <= 1_000_000 else 1
    if t == "number":
        return float(raw_def) if isinstance(raw_def, (int, float)) and not isinstance(raw_def, bool) and abs(float(raw_def)) <= 1_000_000 else 1.0
    if t == "boolean":
        return raw_def if isinstance(raw_def, bool) else True
    return [] if t == "array" else ({} if t == "object" else "1")

def _pick_dict_example(obj: dict, doc: dict | None = None, *, depth: int = 0) -> dict | None:
    if not isinstance(obj, dict) or depth > MAX_REF_DEPTH:
        return None
    if isinstance(raw_ex := obj.get("example"), dict) and raw_ex:
        return raw_ex
    raw_exs = obj.get("examples")
    if isinstance(raw_exs, list):
        return next((it for it in raw_exs[:4] if isinstance(it, dict) and it), None)
    if isinstance(raw_exs, dict):
        for item in list(raw_exs.values())[:4]:
            resolved = _resolve_openapi_ref(doc, item, depth=depth + 1) if isinstance(doc, dict) else item
            if isinstance(resolved, dict) and isinstance(val := resolved.get("value"), dict) and val:
                return val
    return None

def _example_value_to_pseudo_schema(val, *, depth: int = 0) -> dict:
    if isinstance(val, bool):
        return {"type": "boolean"}
    if isinstance(val, int):
        return {"type": "integer"}
    if isinstance(val, float):
        return {"type": "number"}
    if isinstance(val, dict):
        return {"type": "object"} if depth >= 4 else {"type": "object", "properties": _example_object_to_pseudo_properties(val, depth=depth + 1)}
    if isinstance(val, list):
        return {"type": "array", "items": _example_value_to_pseudo_schema(val[0], depth=depth + 1) if (val and depth < 4) else {"type": "string"}}
    return {"type": "string"}

def _example_object_to_pseudo_properties(raw_example: dict, *, depth: int = 0) -> dict[str, dict]:
    if not isinstance(raw_example, dict) or depth > 4:
        return {}
    return {k: _example_value_to_pseudo_schema(v, depth=depth) for k, v in list(raw_example.items())[:24] if isinstance(k, str) and k.strip()}

def _is_file_schema(prop: dict) -> bool:
    return isinstance(prop, dict) and (str(prop.get("format") or "").strip().lower() == "binary" or str(prop.get("type") or "").lower() == "file")

def _merged_schema_properties(doc: dict, schema: dict, *, depth: int = 0) -> dict:
    merged = dict(schema["properties"]) if isinstance(schema.get("properties"), dict) else {}
    for comb_key in ("allOf", "oneOf", "anyOf"):
        for sub in (schema.get(comb_key) if isinstance(schema.get(comb_key), list) else ())[:4]:
            rsub = _resolve_openapi_ref(doc, sub, depth=depth + 1)
            if isinstance(rsub, dict) and isinstance(rsub.get("properties"), dict):
                for k, v in rsub["properties"].items():
                    merged.setdefault(k, v)
    if not merged and isinstance(ex_obj := _pick_dict_example(schema, doc, depth=depth), dict) and ex_obj:
        merged.update(_example_object_to_pseudo_properties(ex_obj, depth=depth))
    return merged

def _extract_schema_info(doc: dict, raw_schema, *, depth: int = 0):
    schema = _resolve_openapi_ref(doc, raw_schema, depth=depth)
    if not isinstance(schema, dict) or depth > MAX_REF_DEPTH or _is_file_schema(schema):
        return [], {}, {}, [], None
    b_params, p_types, f_defs, file_fields = [], {}, {}, []
    merged_props, stype = _merged_schema_properties(doc, schema, depth=depth), _openapi_schema_type(schema)
    if merged_props or stype == "object":
        skel = {}
        for prop_name, raw_prop in list(merged_props.items())[:24]:
            if not (clean := contracts.sanitize_param_names([prop_name], max_items=1)):
                continue
            pname, prop = clean[0], _resolve_openapi_ref(doc, raw_prop, depth=depth + 1)
            if not isinstance(prop, dict):
                b_params.append(pname)
                skel[pname] = "1"
            elif _is_file_schema(prop):
                file_fields.append(pname)
            else:
                b_params.append(pname)
                if ptype := _openapi_schema_type(prop):
                    p_types[pname] = ptype
                if s_def := _scalar_default_str(prop):
                    f_defs[pname] = s_def
                if ptype in ("object", "array"):
                    _, _, _, _, child = _extract_schema_info(doc, prop, depth=depth + 1)
                    skel[pname] = child if child is not None else ([] if ptype == "array" else {})
                else:
                    skel[pname] = _schema_type_default(prop)
        return b_params, p_types, f_defs, file_fields, (skel if (skel or stype == "object") else None)
    if stype == "array":
        _, _, _, _, child = _extract_schema_info(doc, schema["items"], depth=depth + 1) if isinstance(schema.get("items"), dict) else ([], {}, {}, [], None)
        return [], {}, {}, [], ([child] if child is not None else [])
    return [], {}, {}, [], _schema_type_default(schema)

def parse_openapi_document(body: str, base_url: str) -> list[dict]:
    """解析 OpenAPI 3.x / Swagger 2.0 规范文档，输出严格同源、带字段类型的 L0 端点字典列表。"""
    target_origin = contracts.url_origin(base_url)
    if not target_origin or not isinstance(body, str) or not _is_openapi_dict(doc := _try_parse_structured_doc(body)):
        return []

    prefix_path = ""
    if isinstance(doc.get("basePath"), str) and doc["basePath"].strip().startswith("/"):
        prefix_path = doc["basePath"].strip().rstrip("/")
    elif isinstance(doc.get("servers"), list) and doc["servers"] and isinstance(srv0 := doc["servers"][0], dict) and isinstance(srv0.get("url"), str):
        su = srv0["url"].strip()
        if su.startswith(("http://", "https://")) and contracts.url_origin(su) == target_origin:
            prefix_path = contracts.url_path(su).rstrip("/")
        elif su.startswith("/"):
            prefix_path = su.rstrip("/")

    global_sec_headers: list[str] = []
    sec_defs = doc.get("securityDefinitions") if isinstance(doc.get("securityDefinitions"), dict) else (
        doc["components"].get("securitySchemes") if isinstance(doc.get("components"), dict) else None
    )
    for s_item in (sec_defs.values() if isinstance(sec_defs, dict) else ()):
        if isinstance(s_item, dict):
            st = str(s_item.get("type") or "").strip().lower()
            if st == "apikey" and str(s_item.get("in") or "").strip().lower() == "header" and (hname := str(s_item.get("name") or "").strip()):
                global_sec_headers.append(hname)
            elif st in ("http", "oauth2") and str(s_item.get("scheme") or "").lower() == "bearer":
                global_sec_headers.append("Authorization")

    out: list[dict] = []
    for raw_path, path_item in doc["paths"].items():
        if len(out) >= MAX_OPENAPI_ENDPOINTS:
            break
        if not isinstance(raw_path, str) or not raw_path.startswith("/") or not isinstance(path_item, dict):
            continue
        full_path = (prefix_path + raw_path) if (prefix_path and not raw_path.startswith(prefix_path + "/")) else raw_path
        full_url = target_origin.rstrip("/") + (full_path if full_path.startswith("/") else "/" + full_path)
        if contracts.url_origin(full_url) != target_origin:
            continue

        shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        path_placeholders = [g for m in _PATH_PLACEHOLDER_EXTRACT_RE.finditer(full_path) if (g := next((x for x in m.groups() if x), ""))]
        for m_low in _OPENAPI_METHODS:
            if len(out) >= MAX_OPENAPI_ENDPOINTS:
                break
            if not isinstance(op := path_item.get(m_low), dict):
                continue
            method = m_low.upper()
            q_params, b_params, p_params = [], [], list(path_placeholders)
            h_params = list(global_sec_headers) if (op.get("security") is not None or doc.get("security")) else []
            p_types, f_defs, file_fields, req_ct, body_skeleton = {}, {}, [], "", None

            def _ingest_body_schema(schema_node):
                nonlocal body_skeleton
                sb, st, sd, sf, sk_body = _extract_schema_info(doc, schema_node)
                b_params.extend(sb)
                p_types.update(st)
                f_defs.update(sd)
                file_fields.extend(sf)
                if isinstance(sk_body, (dict, list)) and sk_body:
                    body_skeleton = sk_body

            for raw_p in list(shared_params) + list(op.get("parameters") if isinstance(op.get("parameters"), list) else ()):
                if not isinstance(p_obj := _resolve_openapi_ref(doc, raw_p), dict):
                    continue
                loc = str(p_obj.get("in") or "").strip().lower()
                if loc == "body" and isinstance(p_obj.get("schema"), dict):
                    _ingest_body_schema(p_obj["schema"])
                    if not req_ct:
                        consumes = op.get("consumes") or doc.get("consumes")
                        req_ct = consumes[0].split(";")[0].strip().lower() if (isinstance(consumes, list) and consumes and isinstance(consumes[0], str)) else "application/json"
                    continue
                if loc == "header":
                    if isinstance(p_obj.get("name"), str):
                        h_params.append(p_obj["name"])
                    continue
                if not (pname_list := contracts.sanitize_param_names([p_obj.get("name")], max_items=1)):
                    continue
                pname, p_schema = pname_list[0], (_resolve_openapi_ref(doc, p_obj["schema"]) if isinstance(p_obj.get("schema"), dict) else p_obj)
                if loc == "query":
                    q_params.append(pname)
                elif loc == "path":
                    p_params.append(pname)
                elif loc == "formdata":
                    if str(p_obj.get("type") or "").lower() == "file" or _is_file_schema(p_schema):
                        file_fields.append(pname)
                        req_ct = "multipart/form-data"
                    else:
                        b_params.append(pname)
                        req_ct = req_ct or "application/x-www-form-urlencoded"
                if ptype := _openapi_schema_type(p_schema):
                    p_types[pname] = ptype
                if s_def := _scalar_default_str(p_schema):
                    f_defs[pname] = s_def

            req_body = _resolve_openapi_ref(doc, op.get("requestBody"))
            if isinstance(req_body, dict) and isinstance(content_map := req_body.get("content"), dict):
                preferred = ("application/json", "application/x-www-form-urlencoded", "multipart/form-data", "application/xml", "text/xml")
                chosen_ct = next((c for c in preferred if c in content_map), "") or next((ck.split(";")[0].strip().lower() for ck in content_map if isinstance(ck, str) and ck.strip()), "")
                if chosen_ct:
                    media_obj = content_map.get(chosen_ct)
                    if not isinstance(media_obj, dict):
                        media_obj = next((v for k, v in content_map.items() if isinstance(k, str) and k.lower().startswith(chosen_ct) and isinstance(v, dict)), {})
                    req_ct = chosen_ct.split(";")[0].strip().lower()
                    if isinstance(media_obj, dict):
                        eff_schema = media_obj.get("schema") if isinstance(media_obj.get("schema"), dict) else None
                        media_ex = _pick_dict_example(media_obj, doc)
                        if eff_schema is None and isinstance(media_ex, dict) and media_ex:
                            eff_schema = {"type": "object", "example": media_ex}
                        elif isinstance(eff_schema, dict) and isinstance(media_ex, dict) and media_ex:
                            r_eff = _resolve_openapi_ref(doc, eff_schema)
                            if isinstance(r_eff, dict) and not isinstance(r_eff.get("properties"), dict) and _pick_dict_example(r_eff, doc) is None:
                                eff_schema = dict(r_eff, example=media_ex)
                        if isinstance(eff_schema, dict):
                            _ingest_body_schema(eff_schema)

            is_xml, is_write = ("xml" in req_ct), (method in contracts.WRITE_METHODS)
            entry = {
                "url": full_url, "declared_path": full_path, "method": method,
                "query_params": contracts.sanitize_param_names(q_params),
                "body_params": contracts.sanitize_param_names(b_params) if is_write else [],
                "path_params": contracts.sanitize_param_names(p_params), "request_content_type": req_ct,
                "param_types": contracts.sanitize_param_types(p_types),
                "header_params": contracts.sanitize_header_names(h_params),
                "form_defaults": contracts._sanitize_contract_form_defaults(f_defs),
                "file_fields": contracts.sanitize_param_names(file_fields, max_items=8) if is_write else [],
                "has_file_input": bool(file_fields and is_write), "accepts_xml": bool(is_xml and is_write),
                "json_like": ("json" in req_ct) or not is_xml, "template": bool(_PATH_PLACEHOLDER_EXTRACT_RE.search(full_path)),
                "dynamic_sources": ["openapi"], "note": f"OpenAPI 契约解析（{method} {full_path}）",
            }
            if is_write and isinstance(body_skeleton, (dict, list)) and body_skeleton:
                entry.update(body_skeleton=body_skeleton, body_leaf_pointers=contracts.extract_leaf_pointers(body_skeleton))
            out.append(entry)
    return out

_GQL_TYPE_MAP = {"List": "array", "Int": "integer", "Float": "number", "Boolean": "boolean"}
_GQL_SCALAR_SKELETON = {"Int": 1, "Float": 1.0, "Boolean": True}
_GQL_DID_YOU_MEAN_RE = re.compile(r"""Did you mean\s+([^?\r\n]{1,320})\?""", re.I)
_GQL_QUOTED_IDENT_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]{1,63})"')
_GQL_SUBFIELD_RE = re.compile(r"""Field\s+"([A-Za-z_][A-Za-z0-9_]{1,63})"\s+of\s+type\s+"([^"]{1,64})"\s+must\s+have\s+a\s+selection\s+of\s+subfields""", re.I)
_GQL_BLIND_ROOT_SEEDS = ("userx", "usersx", "mex", "accountx", "orderx", "itemx", "searchx", "configx", "adminx", "productx", "walletx", "reviewx")

def _unwrap_gql_type(type_obj) -> tuple[str, str]:
    cur, is_list = type_obj, False
    for _ in range(6):
        if not isinstance(cur, dict):
            break
        kind, name = str(cur.get("kind") or "").upper(), cur.get("name")
        is_list = is_list or (kind == "LIST")
        if isinstance(name, str) and name:
            return ("List" if is_list else name), kind
        cur = cur.get("ofType")
    return ("List" if is_list else "String"), "SCALAR"

def _gql_to_contract_type(gql_type_name: str, gql_kind: str) -> str:
    return _GQL_TYPE_MAP.get(gql_type_name) or ("object" if gql_kind == "INPUT_OBJECT" else "string")

def _format_gql_type_node(type_obj, *, depth: int = 0) -> str:
    if not isinstance(type_obj, dict) or depth > 8:
        return "String"
    kind = str(type_obj.get("kind") or "").upper()
    if kind == "NON_NULL":
        inner = _format_gql_type_node(type_obj.get("ofType"), depth=depth + 1)
        return inner if inner.endswith("!") else f"{inner}!"
    if kind == "LIST":
        return f"[{_format_gql_type_node(type_obj.get('ofType'), depth=depth + 1)}]"
    name = str(type_obj.get("name") or "").strip()
    return name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) else "String"

def _gql_skeleton_for_type(type_obj, types_by_name: dict, *, depth: int = 0):
    if not isinstance(type_obj, dict) or depth > 4:
        return "1"
    kind = str(type_obj.get("kind") or "").upper()
    if kind == "NON_NULL":
        return _gql_skeleton_for_type(type_obj.get("ofType"), types_by_name, depth=depth + 1)
    if kind == "LIST":
        return [child] if (child := _gql_skeleton_for_type(type_obj.get("ofType"), types_by_name, depth=depth + 1)) is not None else []
    name = str(type_obj.get("name") or "").strip()
    if kind == "SCALAR":
        return _GQL_SCALAR_SKELETON.get(name, "1")
    tdef = types_by_name.get(name) if name else None
    if isinstance(tdef, dict) and str(tdef.get("kind") or "").upper() == "INPUT_OBJECT":
        return {
            fc[0]: _gql_skeleton_for_type(fld.get("type"), types_by_name, depth=depth + 1)
            for fld in (tdef.get("inputFields") if isinstance(tdef.get("inputFields"), list) else ())[:16]
            if isinstance(fld, dict) and (fc := contracts.sanitize_param_names([fld.get("name")], max_items=1))
        }
    return "1"

def parse_graphql_introspection(body: str, endpoint_url: str) -> list[dict]:
    """解析 GraphQL __schema 内省响应，生成带 graphql_op 与参数类型的端点契约列表。"""
    if not contracts.url_origin(endpoint_url) or not isinstance(body, str) or not (stripped := body[:MAX_ARTIFACT_BYTES].strip()).startswith("{"):
        return []
    try:
        payload = json.loads(stripped)
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    schema = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        return []

    q_name = ((schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else "") or "Query"
    m_name = ((schema.get("mutationType") or {}).get("name") if isinstance(schema.get("mutationType"), dict) else "") or ""
    types_by_name = {t["name"]: t for t in schema["types"] if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]}
    out, ep_path = [], contracts.url_path(endpoint_url)

    for op_kind, root_name in (("query", q_name), ("mutation", m_name)):
        if not isinstance(fields := (types_by_name.get(root_name) or {}).get("fields") if root_name else None, list):
            continue
        for fld in fields:
            if len(out) >= MAX_GRAPHQL_OPS:
                break
            if not isinstance(fld, dict) or not (fname := str(fld.get("name") or "").strip()) or fname.startswith("__"):
                continue
            arg_types, arg_names, arg_decls, vars_skel = {}, [], [], {}
            for arg in (fld.get("args") if isinstance(fld.get("args"), list) else ()):
                if not isinstance(arg, dict) or not (ac := contracts.sanitize_param_names([arg.get("name")], max_items=1)):
                    continue
                aname = ac[0]
                g_tname, g_kind = _unwrap_gql_type(arg.get("type"))
                arg_names.append(aname)
                arg_types[aname] = _gql_to_contract_type(g_tname, g_kind)
                arg_decls.append((aname, _format_gql_type_node(arg.get("type"))))
                vars_skel[aname] = _gql_skeleton_for_type(arg.get("type"), types_by_name)
                if g_kind == "INPUT_OBJECT" and isinstance(in_fields := (types_by_name.get(g_tname) or {}).get("inputFields"), list):
                    for inf in in_fields[:8]:
                        if isinstance(inf, dict) and (sc := contracts.sanitize_param_names([inf.get("name")], max_items=1)) and sc[0] not in arg_types:
                            arg_names.append(sc[0])
                            arg_types[sc[0]] = _gql_to_contract_type(*_unwrap_gql_type(inf.get("type")))

            all_b = contracts.sanitize_param_names(["query", "variables"] + arg_names)
            var_decl, arg_call = ", ".join(f"${an}: {at}" for an, at in arg_decls), ", ".join(f"{an}: ${an}" for an, _ in arg_decls)
            q_tmpl = f"{op_kind} {fname}{f'({var_decl})' if var_decl else ''} {{ {fname}{f'({arg_call})' if arg_call else ''} {{ __typename }} }}"
            gql_op = contracts.sanitize_graphql_op({"kind": op_kind, "name": fname, "args": arg_types, "query": q_tmpl, "variables_skeleton": vars_skel})
            entry_g = {
                "url": endpoint_url, "declared_path": ep_path, "method": "POST", "query_params": [],
                "body_params": all_b, "path_params": [], "request_content_type": "application/json",
                "param_types": contracts.sanitize_param_types({"query": "string", "variables": "object", **arg_types}, allowed_names=all_b),
                "json_like": True, "graphql_op": gql_op, "dynamic_sources": ["graphql_introspection"],
                "note": f"GraphQL 内省操作契约（{op_kind} {fname}）",
            }
            if isinstance(gql_op, dict) and isinstance(gql_skel := gql_op.get("body_skeleton"), (dict, list)) and gql_skel:
                entry_g.update(body_skeleton=gql_skel, body_leaf_pointers=contracts.extract_leaf_pointers(gql_skel))
            out.append(entry_g)
    return out

def _iter_gql_error_messages(body: str):
    if not isinstance(body, str) or not body.strip().startswith("{"):
        return
    try:
        doc = json.loads(body[:MAX_ARTIFACT_BYTES])
    except (ValueError, TypeError):
        return
    for err in (doc.get("errors") if isinstance(doc, dict) and isinstance(doc.get("errors"), list) else ()):
        if isinstance(msg := (err.get("message") if isinstance(err, dict) else (err if isinstance(err, str) else "")), str) and msg:
            yield msg

def extract_graphql_field_suggestions(body: str) -> list[str]:
    found, seen = [], set()
    for msg in _iter_gql_error_messages(body):
        for dm in _GQL_DID_YOU_MEAN_RE.finditer(msg):
            for qm in _GQL_QUOTED_IDENT_RE.finditer(dm.group(1)):
                if not (name := qm.group(1)).startswith("__") and name not in seen:
                    seen.add(name)
                    found.append(name)
                    if len(found) >= 48:
                        return found
    return found

def extract_graphql_subfield_prompts(body: str) -> list[tuple[str, str]]:
    out, seen = [], set()
    for msg in _iter_gql_error_messages(body):
        for m in _GQL_SUBFIELD_RE.finditer(msg):
            if m.group(1) not in seen:
                seen.add(m.group(1))
                out.append((m.group(1), m.group(2)))
    return out

def probe_graphql_blind_schema(endpoint_url: str, request_fn, *, max_probes: int = 10) -> list[dict]:
    """D09: 内省禁用时的 GraphQL 盲 Schema 轻量重构（硬封顶 <= 10 次探测）。"""
    if not graphql_blind_schema_enabled() or not callable(request_fn) or not contracts.url_origin(endpoint_url):
        return []
    budget = min(10, max(1, int(max_probes or 10)))
    probes_used, discovered, seen_fields, subfield_map, ep_path = 0, [], set(), {}, contracts.url_path(endpoint_url)

    def _send_gql(query_str: str) -> str:
        nonlocal probes_used
        if probes_used >= budget:
            return ""
        probes_used += 1
        try:
            r = request_fn("POST", endpoint_url, headers={"Content-Type": "application/json"},
                           data=json.dumps({"query": query_str}).encode("utf-8"), timeout=6, allow_redirects=False)
            return getattr(r, "text", "") or ""
        except Exception:                                         # noqa: BLE001
            return ""

    for batch in (_GQL_BLIND_ROOT_SEEDS[:6], _GQL_BLIND_ROOT_SEEDS[6:]):
        if probes_used < budget:
            for name in extract_graphql_field_suggestions(_send_gql("{ " + " ".join(batch) + " }")):
                if name not in seen_fields:
                    seen_fields.add(name)
                    discovered.append(name)

    for fname in discovered[:max(0, budget - probes_used)]:
        if probes_used >= budget:
            break
        txt = _send_gql(f"{{ {fname} {{ __par_probe }} }}")
        if sugs := extract_graphql_field_suggestions(txt):
            subfield_map[fname] = sugs[:8]
        else:
            for sf, _ in extract_graphql_subfield_prompts(txt):
                if sf not in seen_fields:
                    seen_fields.add(sf)
                    discovered.append(sf)

    out: list[dict] = []
    for fname in discovered[:MAX_GRAPHQL_OPS]:
        q_tmpl = f"query {fname} {{ {fname} {{ {' '.join((subfield_map.get(fname) or [])[:4]) or '__typename'} }} }}"
        if gql_op := contracts.sanitize_graphql_op({"kind": "query", "name": fname, "args": {}, "query": q_tmpl, "variables_skeleton": {}}):
            skel = {"query": q_tmpl}
            out.append({
                "url": endpoint_url, "declared_path": ep_path, "method": "POST", "query_params": [],
                "body_params": ["query", "variables"], "path_params": [], "request_content_type": "application/json",
                "param_types": {"query": "string", "variables": "object"}, "json_like": True, "graphql_op": gql_op,
                "body_skeleton": skel, "body_leaf_pointers": contracts.extract_leaf_pointers(skel),
                "dynamic_sources": ["graphql_blind_schema"], "note": f"GraphQL 盲 Schema 建议推断（{fname}）",
            })
    return out

def extract_sourcemap_app_sources(raw_map_text: str, *, max_total_chars: int = 240_000) -> dict:
    empty = {"app_source_paths": [], "joined_app_content": "", "skipped_vendor_count": 0}
    if not isinstance(raw_map_text, str) or not raw_map_text.lstrip().startswith("{"):
        return empty
    try:
        mobj = json.loads(raw_map_text)
    except (ValueError, TypeError):
        return empty
    if not isinstance(mobj, dict):
        return empty

    raw_sources = mobj.get("sources") if isinstance(mobj.get("sources"), list) else []
    raw_contents = mobj.get("sourcesContent") if isinstance(mobj.get("sourcesContent"), list) else []
    app_paths, app_chunks, vendor_chunks, skipped_vendor, total_chars = [], [], [], 0, 0
    for idx in range(min(max(len(raw_sources), len(raw_contents)), 4000)):
        spath = str(raw_sources[idx] if idx < len(raw_sources) and isinstance(raw_sources[idx], str) else "").strip()
        scontent = raw_contents[idx] if idx < len(raw_contents) and isinstance(raw_contents[idx], str) else ""
        clean_path = re.sub(r"^(?:webpack:///+|vite:///+|ng:///+|\./+)+", "", spath)
        if clean_path and _VENDOR_SOURCEMAP_RE.search(clean_path):
            skipped_vendor += 1
            if scontent and len(vendor_chunks) < 4:
                vendor_chunks.append(scontent[:16_000])
            continue
        if clean_path and len(app_paths) < 64:
            app_paths.append(clean_path[:160])
        if scontent and total_chars < max_total_chars:
            take = scontent[:max(0, max_total_chars - total_chars)]
            app_chunks.append(take)
            total_chars += len(take)

    return {
        "app_source_paths": list(dict.fromkeys(app_paths)),
        "joined_app_content": ("\n".join(app_chunks) if app_chunks else "\n".join(vendor_chunks))[:max_total_chars],
        "skipped_vendor_count": skipped_vendor,
    }

def _decode_b64_printable_segments(text: str, *, limit: int = 6) -> list[str]:
    if not isinstance(text, str) or len(text) < 24:
        return []
    out, seen = [], set()
    for idx, m in enumerate(_B64_CHUNK_RE.finditer(text[:MAX_ARTIFACT_BYTES])):
        if idx >= limit:
            break
        tok = m.group(0)
        if tok in seen or (pad := (-len(tok)) % 4) == 3:
            continue
        seen.add(tok)
        try:
            raw = base64.b64decode(tok + ("=" * pad), validate=False)
        except Exception:                                         # noqa: BLE001
            continue
        decoded = raw.decode("utf-8", "ignore").strip() if raw else ""
        if len(decoded) >= 12 and sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / len(decoded) >= 0.80:
            out.append(decoded[:131_072])
    return out

def _classify_app_cred_key(raw_key: str) -> tuple[str, str] | None:
    if not isinstance(raw_key, str) or not raw_key.strip():
        return None
    toks = [t for t in re.split(r"[_.\-]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_key.strip()).lower()) if t]
    if not toks or any(t in _INFRA_CRED_TOKENS for t in toks):
        return None
    prefix, tail = "_".join(toks[:-1]), toks[-1]
    return (prefix, "user") if tail in _CRED_USER_SUFFIXES else ((prefix, "pass") if tail in _CRED_PASS_SUFFIXES else None)

def _valid_cred_pair_component(val: str, *, role: str) -> bool:
    if not isinstance(val, str) or not (vs := val.strip()) or vs.lower() in _CRED_PLACEHOLDER_VALS:
        return False
    if any(tok in vs for tok in ("${", "{{", "\r", "\n", "\x00")) or vs.startswith(("/", "./", "../", "http://", "https://")):
        return False
    import state as _state
    if role == "user":
        return not (_state._is_ip_literal(vs) or vs.lower() == "localhost") and 1 <= len(vs) <= 80 and not any(ch.isspace() for ch in vs) and "<" not in vs
    return not _state.is_derived_placeholder_value(vs) and 4 <= len(vs) <= 240

def _pair_kv_credentials(kv_rows: list[tuple[str, str]]) -> list[tuple[str, str]]:
    users_by_p, passes_by_p, p_order = {}, {}, []
    for raw_k, raw_v in kv_rows:
        if (classified := _classify_app_cred_key(raw_k)) is not None and _valid_cred_pair_component(vs := str(raw_v or "").strip(), role=classified[1]):
            pref, role = classified
            if pref not in p_order:
                p_order.append(pref)
            bucket = (users_by_p if role == "user" else passes_by_p).setdefault(pref, [])
            if vs not in bucket:
                bucket.append(vs)
    pairs, seen = [], set()
    for pref in p_order:
        u_list, p_list = users_by_p.get(pref) or [], passes_by_p.get(pref) or []
        if u_list and p_list and not (pref == "" and (len(u_list) != 1 or len(p_list) != 1)) and (cand := (u_list[0], p_list[0])) not in seen:
            seen.add(cand)
            pairs.append(cand)
    return pairs

def extract_leaked_facts(body: str, *, source_url: str = "", target_origin: str = "", decode_base64: bool = False) -> dict:
    """从黑盒获取的配置/源码/JS/备份片段提取同源秘密、隐藏路由、角色枚举、鉴权头与过滤规则。"""
    result = {"secrets": [], "routes": [], "role_enums": [], "auth_headers": [], "filter_clues": [], "observed_params": []}
    if not isinstance(body, str) or not body.strip():
        return result
    norm_origin, capped = contracts.url_origin(target_origin or source_url), body[:MAX_ARTIFACT_BYTES]
    segments = [capped] + (_decode_b64_printable_segments(capped) if decode_base64 else [])
    seen_secrets, seen_routes, roles, headers_raw, params_raw, filter_clues = set(), set(), [], [], [], []

    def _push_secret(name: str, val: str, explicit_kind: str = "", *, meta: dict | None = None) -> None:
        ns, vs, ek = str(name or "").strip()[:80], str(val or "").strip(), str(explicit_kind or "").strip()
        if not ns or not (4 <= len(vs) <= 4096) or (sig := (ek, ns, vs)) in seen_secrets or len(result["secrets"]) >= 24:
            return
        seen_secrets.add(sig)
        result["secrets"].append({"name": ns, "value": vs, "kind": ek, **({"meta": dict(meta)} if isinstance(meta, dict) and meta else {})})

    def _push_route(method: str, raw_path: str, *, req_ct: str = "", q_params=(), b_params=()) -> None:
        if not norm_origin or len(result["routes"]) >= 32 or not (p := str(raw_path or "").strip()):
            return
        if p.startswith(("http://", "https://")):
            if contracts.url_origin(p) != norm_origin:
                return
            sp0 = urllib.parse.urlsplit(p)
            p = sp0.path + (f"?{sp0.query}" if sp0.query else "")
        elif not p.startswith("/"):
            p = "/" + p.lstrip("^").rstrip("$")
        if len(p) > 160 or any(ch.isspace() for ch in p):
            return
        sp = urllib.parse.urlsplit(p)
        clean_path = sp.path or "/"
        if contracts.STATIC_EXT_RE.search(clean_path):
            return
        m_up = m_cand if (m_cand := str(method or "GET").strip().upper()) in contracts.HTTP_METHODS else "GET"
        full_u = norm_origin.rstrip("/") + clean_path + (f"?{sp.query}" if sp.query else "")
        if (m_up, full_u) not in seen_routes:
            seen_routes.add((m_up, full_u))
            result["routes"].append({
                "url": full_u, "declared_path": clean_path, "method": m_up, "request_content_type": str(req_ct or ""),
                "query_params": contracts.sanitize_param_names(list(q_params or ()) + contracts.extract_named_query_keys(sp.query)),
                "body_params": contracts.sanitize_param_names(b_params) if m_up in contracts.WRITE_METHODS else [],
            })

    for seg in segments:
        env_kvs = [(em.group(1), em.group(2) or em.group(3) or em.group(4) or "") for em in _ENV_LINE_RE.finditer(seg)]
        code_kvs = [(cm.group("name") or cm.group("qname") or "", cm.group("val") or "") for cm in _CODE_KV_ASSIGN_RE.finditer(seg)]
        for kvs in (env_kvs, code_kvs):
            for u_val, p_val in _pair_kv_credentials(kvs):
                _push_secret(u_val, p_val, "credential_pair", meta={"username": u_val})
        for ek, ev in env_kvs:
            if _SECRET_KEY_NAME_RE.search(ek):
                _push_secret(ek, ev, "cookie_token" if re.search(r"(?i)cookie[_-]?token", ek) else "")
            elif ev.startswith(("/", "http://", "https://")) and norm_origin:
                _push_route("GET", ev)
        for ck, cv in code_kvs:
            if len(cv) >= 4 and _SECRET_KEY_NAME_RE.search(ck):
                _push_secret(ck, cv, "cookie_token" if re.search(r"(?i)cookie[_-]?token", ck) else "")
        for um in _CONN_URI_RE.finditer(seg):
            _push_secret("connection_string", um.group(0), "secret")
        for gm in _GIT_CRED_URL_RE.finditer(seg):
            gu, gp = str(gm.group(1) or "").strip(), str(gm.group(2) or "").strip()
            if _valid_cred_pair_component(gu, role="user") and _valid_cred_pair_component(gp, role="pass"):
                _push_secret(gu, gp, "credential_pair", meta={"username": gu})
        for pm in _PEM_KEY_RE.finditer(seg):
            _push_secret("private_key", pm.group(0), "private_key")
        if _jsa is not None and any(w in seg for w in ("function", "const ", "axios", "fetch(", "window.")):
            try:
                js_res = _jsa._analyze_js(seg[:200_000], file_hint=source_url)
                if isinstance(js_res, dict):
                    for jc in js_res.get("credentials") or ():
                        if not isinstance(jc, dict) or not (jval := str(jc.get("value") or jc.get("password") or "")):
                            continue
                        jkind, jname = str(jc.get("kind") or ""), str(jc.get("username") or jc.get("kind") or "js_secret")
                        if jkind in ("username_password", "service_key_pair") and isinstance(jc.get("username"), str) and _valid_cred_pair_component(jc["username"], role="user") and _valid_cred_pair_component(jval, role="pass"):
                            ju = jc["username"].strip()
                            _push_secret(ju, jval, "credential_pair", meta={"username": ju})
                        else:
                            _push_secret(jname, jval, "private_key" if jkind == "private_key" else jkind)
                    for jr in js_res.get("routes") or ():
                        if isinstance(jr, dict) and jr.get("path"):
                            _push_route(str(jr.get("method") or "GET"), str(jr["path"]), req_ct=str(jr.get("content_type") or ""), b_params=(jr.get("body_params") or ()))
            except Exception:                                     # noqa: BLE001
                pass

        for dm in _DECORATOR_METHODS_ROUTE_RE.finditer(seg):
            for vb in (re.findall(r"(GET|POST|PUT|PATCH|DELETE)", dm.group(2) or "", re.I) or ["GET"])[:3]:
                _push_route(vb, dm.group(1))
        for vm in _VERB_ROUTE_RE.finditer(seg):
            _push_route(vm.group(1), vm.group(2))
        for sm in _SPRING_MAPPING_RE.finditer(seg):
            _push_route("GET" if sm.group(1).upper() == "REQUEST" else sm.group(1).upper(), sm.group(2))
        for gm in _GO_HANDLE_RE.finditer(seg):
            _push_route(gm.group(1) or "GET", gm.group(2))
        for djm in _DJANGO_PATH_RE.finditer(seg):
            if (raw_dp := djm.group(1).strip("/")) and ("/" in raw_dp or raw_dp.startswith(("api", "internal", "admin", "v1", "v2"))):
                _push_route("GET", "/" + raw_dp)
        for phm in _PHP_URI_ROUTE_RE.finditer(seg):
            _push_route("GET", phm.group(1) or phm.group(2) or "")

        for rlm in _ROLE_LIST_RE.finditer(seg):
            roles.extend(t for t in re.findall(r"[\"\']([A-Za-z][A-Za-z0-9_:-]{1,31})[\"\']", rlm.group(1) or rlm.group(2) or "") if t.lower() not in _ROLE_STOPWORDS)
        roles.extend(rcm.group(1) for rcm in _ROLE_CMP_RE.finditer(seg) if rcm.group(1).lower() not in _ROLE_STOPWORDS)
        for hm in _CODE_HEADER_READ_RE.finditer(seg):
            if hname := (hm.group(1) or "-".join(p.capitalize() for p in str(hm.group(2) or "").strip("_").split("_") if p)):
                headers_raw.append(hname)
        for fm in _FILTER_REGEX_RE.finditer(seg):
            if (pat := (fm.group(1) or fm.group(2) or fm.group(3) or "").strip()) and len(filter_clues) < 8:
                filter_clues.append({"kind": "input_filter", "detail": pat[:96]})
        params_raw.extend(p for pm in _SRC_PARAM_RE.finditer(seg) if (p := (pm.group(1) or pm.group(2) or pm.group(3) or pm.group(4))))

    result.update(role_enums=list(dict.fromkeys(roles))[:16], auth_headers=contracts.sanitize_header_names(headers_raw, max_items=12),
                  observed_params=contracts.sanitize_param_names(params_raw, max_items=32), filter_clues=filter_clues)
    return result

def parse_git_index(raw: bytes | bytearray | memoryview) -> list[dict]:
    """纯 Python 解析 .git/index（v2/v3 二进制条目）；畸形/不支持的版本 fail-closed 返回空列表。"""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        return []
    data = bytes(raw)
    if len(data) < 12 or data[:4] != b"DIRC":
        return []
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3) or count == 0 or count > GIT_MAX_INDEX_ENTRIES or count * 64 > len(data) - 12:
        return []
    out, offset = [], 12
    for _ in range(count):
        if offset + 62 > len(data):
            return []
        mode, size = struct.unpack(">I", data[offset + 24:offset + 28])[0], struct.unpack(">I", data[offset + 36:offset + 40])[0]
        oid, flags = data[offset + 40:offset + 60].hex(), struct.unpack(">H", data[offset + 60:offset + 62])[0]
        extended = bool(flags & 0x4000)
        hdr_len = 64 if extended else 62
        if (extended and version < 3) or offset + hdr_len > len(data):
            return []
        name_len, name_start = flags & 0x0FFF, offset + hdr_len
        if name_len == 0x0FFF:
            if (nul_at := data.find(b"\x00", name_start, min(len(data), name_start + 4096))) < 0:
                return []
            path_bytes, path_end = data[name_start:nul_at], nul_at + 1
        else:
            if (path_end := name_start + name_len) > len(data):
                return []
            path_bytes = data[name_start:path_end]
        entry_end = offset + (((hdr_len + len(path_bytes) + 8) // 8) * 8)
        if entry_end > len(data) or path_end > entry_end or any(data[path_end:entry_end]):
            return []
        if path_bytes and b"\x00" not in path_bytes:
            try:
                if path := path_bytes.decode("utf-8"):
                    out.append({"path": path, "oid": oid, "mode": mode, "size": size})
            except UnicodeDecodeError:
                pass
        offset = entry_end
    return out

def _parse_git_object_header(raw: bytes) -> tuple[str, bytes] | None:
    if not isinstance(raw, bytes) or not (0 < (nul_at := raw.find(b"\x00")) <= 64):
        return None
    parts = raw[:nul_at].split(b" ")
    if len(parts) != 2 or parts[0] not in (b"blob", b"tree", b"commit", b"tag") or not parts[1].isdigit() or len(parts[1]) > 12:
        return None
    content = raw[nul_at + 1:]
    return (parts[0].decode("ascii"), content) if int(parts[1]) == len(content) else None

def decompress_git_object(compressed: bytes | bytearray | memoryview, *, expected_oid: str = "",
                          max_bytes: int = GIT_MAX_TOTAL_DECOMPRESSED_BYTES, max_ratio: float = GIT_MAX_DECOMPRESS_RATIO) -> tuple[str, bytes] | None:
    if not isinstance(compressed, (bytes, bytearray, memoryview)) or max_bytes <= 0 or max_ratio <= 0:
        return None
    raw = bytes(compressed)
    if not raw or (hard_limit := min(int(max_bytes), int(len(raw) * float(max_ratio)))) <= 0:
        return None
    try:
        dobj = zlib.decompressobj()
        out = dobj.decompress(raw, hard_limit + 1)
    except zlib.error:
        return None
    if len(out) > hard_limit or not dobj.eof or dobj.unconsumed_tail or dobj.unused_data or (parsed := _parse_git_object_header(out)) is None:
        return None
    want = str(expected_oid or "").strip().lower()
    return None if (len(want) == 40 and hashlib.sha1(out).hexdigest() != want) else parsed

def _derive_git_repo_root(source_url: str, target_origin: str) -> tuple[str, str] | None:
    if not isinstance(source_url, str) or not isinstance(target_origin, str):
        return None
    norm_target, norm_source = contracts.url_origin(target_origin), contracts.url_origin(source_url)
    if not norm_target or norm_source != norm_target:
        return None
    try:
        path = urllib.parse.urlsplit(source_url).path or ""
    except ValueError:
        return None
    low = path.lower()
    if low.endswith("/.git/head"):
        prefix, kind = path[:-len("/.git/head")], "head"
    elif low.endswith("/.git/index"):
        prefix, kind = path[:-len("/.git/index")], "index"
    else:
        return None
    if "\\" in prefix or "%2e" in prefix.lower() or "%2f" in prefix.lower() or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in prefix) or (prefix and not prefix.startswith("/")) or any(seg in (".", "..") for seg in prefix.split("/") if seg):
        return None
    repo_url = norm_target.rstrip("/") + prefix.rstrip("/") + "/.git"
    return (repo_url, kind) if contracts.url_origin(repo_url) == norm_target else None

def _git_trigger_kind(body: str, source_url: str) -> str:
    if not isinstance(body, str) or not isinstance(source_url, str):
        return ""
    try:
        low = (urllib.parse.urlsplit(source_url).path or "").lower()
    except ValueError:
        return ""
    if low.endswith("/.git/head") and _GIT_HEAD_REF_RE.search(body[:4096]):
        return "head"
    return "index" if (low.endswith("/.git/index") and body.lstrip("\ufeff")[:4] == "DIRC") else ""

def _default_git_http_fetcher(url: str, max_bytes: int) -> tuple[int | None, bytes]:
    resp = None
    try:
        import tools as _tools
        _tools.check_scope(url)
        limit = max(1, int(max_bytes or GIT_MAX_FILE_BYTES))
        resp = _tools._request_for("GET", url, anonymous=True, timeout=8, allow_redirects=False, stream=True)
        status = getattr(resp, "status_code", None)
        if (clen := (getattr(resp, "headers", None) or {}).get("Content-Length")) is not None:
            try:
                if int(str(clen).strip()) > limit:
                    return status, b""
            except (TypeError, ValueError):
                pass
        if callable(iter_fn := getattr(resp, "iter_content", None)):
            chunks, total = [], 0
            for chunk in iter_fn(chunk_size=65536):
                if chunk:
                    b_chunk = bytes(chunk) if isinstance(chunk, (bytes, bytearray)) else str(chunk).encode("latin-1", "ignore")
                    total += len(b_chunk)
                    if total > limit:
                        return status, b""
                    chunks.append(b_chunk)
            return status, b"".join(chunks)
        raw = getattr(resp, "content", None)
        raw_b = bytes(raw) if isinstance(raw, (bytes, bytearray)) else (txt.encode("latin-1", "ignore") if isinstance(txt := getattr(resp, "text", "") or "", str) else b"")
        return (status, b"") if len(raw_b) > limit else (status, raw_b)
    except Exception:                                             # noqa: BLE001
        return None, b""
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:                                     # noqa: BLE001
                pass

def _empty_summary(enabled: bool) -> dict:
    return {"enabled": bool(enabled), "openapi_endpoints": [], "graphql_endpoints": [], "routes": [],
            "role_enums": [], "auth_headers": [], "observed_params": [], "filter_clues": [],
            "secrets_recorded": 0, "derived_records": []}

def _persist_ingested_summary(rundir: str | None, norm_target: str, summary: dict, secrets: list, *, source_ref: str = "", source_task_id: str = "") -> None:
    if not rundir or not isinstance(rundir, str) or not isinstance(summary, dict):
        return
    import state as _state
    src_ref_s = str(source_ref or "")[:200]
    for sec in secrets or ():
        if not isinstance(sec, dict) or not (val := str(sec.get("value") or "").strip()) or not (name := str(sec.get("name") or "").strip()) or _state.is_derived_placeholder_value(val):
            continue
        exp_k = str(sec.get("kind") or "").strip().lower()
        kind = exp_k if exp_k in _PRESERVED_EXPLICIT_KINDS else (_state.classify_derived_artifact_kind(name, val) or exp_k or "secret")
        art_payload = {"kind": kind if kind in _ALLOWED_DERIVED_KINDS else "secret", "name": name[:80], "value": val,
                       "origin": norm_target, "source_ref": src_ref_s, "source_task_id": str(source_task_id or "")[:64],
                       **({"meta": dict(sec["meta"])} if isinstance(sec.get("meta"), dict) and sec["meta"] else {})}
        try:
            rec = _state.record_derived_artifact(rundir, art_payload, target_origin=norm_target)
            summary["secrets_recorded"] = int(summary.get("secrets_recorded") or 0) + 1
            summary.setdefault("derived_records", []).append(rec)
        except Exception:                                         # noqa: BLE001
            continue

    all_routes = [
        {"url": str(r["url"]), "method": str(r.get("method") or "GET").upper(), "request_content_type": str(r.get("request_content_type") or ""),
         "query_params": list(r.get("query_params") or ()), "body_params": list(r.get("body_params") or ()), "path_params": list(r.get("path_params") or ()),
         "param_types": dict(r.get("param_types") or {}), "file_fields": list(r.get("file_fields") or ()),
         "has_file_input": bool(r.get("has_file_input") or r.get("file_fields")),
         "graphql_op": r.get("graphql_op") if isinstance(r.get("graphql_op"), dict) else None,
         "body_skeleton": r.get("body_skeleton"), "body_leaf_pointers": list(r.get("body_leaf_pointers") or ()), "source_ref": src_ref_s}
        for r in list(summary.get("routes") or ()) + list(summary.get("openapi_endpoints") or ())[:16] + list(summary.get("graphql_endpoints") or ())[:16]
        if isinstance(r, dict) and r.get("url")
    ]
    clues_with_ref = [{"kind": c["kind"], "detail": c["detail"], "source_ref": src_ref_s} for c in (summary.get("filter_clues") or ()) if isinstance(c, dict) and c.get("kind") and c.get("detail")]
    if any((summary.get("role_enums"), summary.get("auth_headers"), all_routes, summary.get("observed_params"), clues_with_ref)):
        _state.update_site_blackboard(rundir, norm_target, {
            "role_enums": summary.get("role_enums") or [], "auth_headers": summary.get("auth_headers") or [],
            "discovered_routes": all_routes, "observed_params": summary.get("observed_params") or [], "structural_clues": clues_with_ref,
        })
    if get_urls := [r["url"] for r in all_routes if r.get("method") == "GET" and not contracts.has_placeholders(r["url"]) and contracts.url_origin(r["url"]) == norm_target][:24]:
        try:
            _state.update(rundir, "l2_discovered", lambda cur, _u=get_urls: sorted({str(x) for x in (cur or ()) if isinstance(x, str) and x} | set(_u)), default=[])
        except Exception:                                         # noqa: BLE001
            pass

def ingest_git_exposed_repo(source_url: str, *, target_origin: str, http_fetcher=None, rundir: str | None = None,
                            source_ref: str = "", source_task_id: str = "", max_requests: int = GIT_MAX_REQUESTS) -> dict:
    """黑盒纯内存 .git 索引/对象还原：有界 HTTP GET -> 内存索引解析 -> zlib 安全解压 -> extract_leaked_facts。"""
    summary = _empty_summary(artifact_ingest_enabled() and git_object_ingest_enabled())
    meta = summary["git_ingest"] = {
        "trigger": "", "requests_made": 0, "index_entries": 0, "candidate_files": 0, "objects_fetched": 0,
        "objects_fetch_failed": 0, "objects_rejected": 0, "files_restored": [], "restored_bytes": 0, "skipped_reason": "",
    }
    if not summary["enabled"]:
        meta["skipped_reason"] = "disabled"
        return summary
    norm_target = contracts.url_origin(target_origin)
    if (derived := _derive_git_repo_root(source_url, norm_target)) is None:
        meta["skipped_reason"] = "cross_origin_or_invalid_source"
        return summary
    repo_url, meta["trigger"] = derived
    rundir_key = (os.path.abspath(rundir.strip()), repo_url) if isinstance(rundir, str) and rundir.strip() else None
    if rundir_key is not None:
        with _INGESTED_GIT_REPOS_LOCK:
            if rundir_key in _INGESTED_GIT_REPOS:
                meta["skipped_reason"] = "already_ingested_for_rundir"
                return summary
    fetcher = http_fetcher if callable(http_fetcher) else _default_git_http_fetcher
    budget = max(1, min(GIT_MAX_REQUESTS, int(max_requests) if isinstance(max_requests, int) and not isinstance(max_requests, bool) else GIT_MAX_REQUESTS))

    def _fetch_bounded(url: str) -> bytes | None:
        if contracts.url_origin(url) != norm_target or meta["requests_made"] >= budget:
            return None
        meta["requests_made"] += 1
        try:
            res = fetcher(url, GIT_MAX_FILE_BYTES)
        except Exception:                                         # noqa: BLE001
            return None
        status, raw = (res[0], res[1] if len(res) == 2 else res[2]) if isinstance(res, tuple) and len(res) >= 2 else (None, None)
        if isinstance(status, bool) or status != 200:
            return None
        data = bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else (raw.encode("latin-1", "ignore") if isinstance(raw, str) else b"")
        return data if (0 < len(data) <= GIT_MAX_FILE_BYTES) else None

    if not (index_raw := _fetch_bounded(repo_url + "/index")) or index_raw[:4] != b"DIRC":
        meta["skipped_reason"] = "git_index_unavailable_or_invalid"
        return summary
    entries = parse_git_index(index_raw)
    meta["index_entries"] = len(entries)
    if not entries:
        meta["skipped_reason"] = "invalid_or_empty_git_index"
        return summary

    candidates, seen_oids = [], set()
    for ent in entries:
        path, oid, mode = str(ent.get("path") or ""), str(ent.get("oid") or "").lower(), ent.get("mode")
        if (
            not path or len(oid) != 40 or any(ch not in "0123456789abcdef" for ch in oid) or oid in seen_oids
            or (isinstance(mode, int) and (mode & 0o170000) != 0o100000)
            or path.startswith("/") or "\\" in path or any(seg in (".", "..") for seg in path.split("/"))
            or GIT_VENDOR_PATH_RE.search(path) or not (GIT_ENV_FILE_RE.search(path) or GIT_SOURCE_EXT_RE.search(path))
            or (isinstance(ent.get("size"), int) and ent["size"] > GIT_MAX_TOTAL_DECOMPRESSED_BYTES)
        ):
            continue
        seen_oids.add(oid)
        candidates.append(ent)
    candidates.sort(key=lambda it: (0 if GIT_ENV_FILE_RE.search(p := str(it.get("path") or "")) else (1 if _GIT_PRIORITY_PATH_RE.search(p) else 2), p))
    meta["candidate_files"] = len(candidates)

    source_texts, restored_total = [], 0
    for ent in candidates:
        if meta["requests_made"] >= budget or restored_total >= GIT_MAX_TOTAL_DECOMPRESSED_BYTES:
            break
        oid = str(ent["oid"]).lower()
        if not (compressed := _fetch_bounded(f"{repo_url}/objects/{oid[:2]}/{oid[2:]}")):
            meta["objects_fetch_failed"] += 1
            continue
        meta["objects_fetched"] += 1
        parsed = decompress_git_object(compressed, expected_oid=oid, max_bytes=GIT_MAX_TOTAL_DECOMPRESSED_BYTES - restored_total, max_ratio=GIT_MAX_DECOMPRESS_RATIO)
        if parsed is None or parsed[0] != "blob" or not (content := parsed[1]) or b"\x00" in content:
            meta["objects_rejected"] += 1
            continue
        text = content.decode("utf-8", errors="replace")
        if not text or sum(1 for ch in text[:8192] if ch.isprintable() or ch in "\r\n\t") / max(1, len(text[:8192])) < 0.75:
            meta["objects_rejected"] += 1
            continue
        restored_total += len(content)
        meta["restored_bytes"] = restored_total
        if len(meta["files_restored"]) < 64:
            meta["files_restored"].append(str(ent.get("path") or ""))
        source_texts.append(text)

    if not source_texts:
        meta["skipped_reason"] = "no_restorable_business_source_objects"
        return summary
    if rundir_key is not None:
        with _INGESTED_GIT_REPOS_LOCK:
            _INGESTED_GIT_REPOS.add(rundir_key)
    facts = extract_leaked_facts("\n".join(source_texts)[:MAX_ARTIFACT_BYTES], source_url=source_url, target_origin=norm_target, decode_base64=False)
    for k in ("routes", "role_enums", "auth_headers", "observed_params", "filter_clues"):
        summary[k] = facts[k]
    _persist_ingested_summary(rundir, norm_target, summary, facts["secrets"], source_ref=source_ref or f"git:{repo_url}", source_task_id=source_task_id)
    return summary

def _merge_ingested_summary(dst: dict, src: dict) -> None:
    if not isinstance(dst, dict) or not isinstance(src, dict):
        return
    for key in ("openapi_endpoints", "graphql_endpoints"):
        cur = dst.get(key) if isinstance(dst.get(key), list) else []
        seen = {(e.get("method"), e.get("url")) for e in cur if isinstance(e, dict)}
        for item in src.get(key) or ():
            if isinstance(item, dict) and (sig := (item.get("method"), item.get("url"))) not in seen:
                seen.add(sig)
                cur.append(item)
        dst[key] = cur
    for key in ("routes", "filter_clues", "role_enums", "auth_headers", "observed_params"):
        cur = dst.get(key) if isinstance(dst.get(key), list) else []
        seen_s = {json.dumps(x, sort_keys=True, ensure_ascii=False, default=str) for x in cur}
        for item in src.get(key) or ():
            if (sig_s := json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)) not in seen_s:
                seen_s.add(sig_s)
                cur.append(item)
        dst[key] = cur
    dst["secrets_recorded"] = int(dst.get("secrets_recorded") or 0) + int(src.get("secrets_recorded") or 0)
    cur_recs = dst.get("derived_records") if isinstance(dst.get("derived_records"), list) else []
    seen_rec = {(r.get("kind"), r.get("name"), r.get("fingerprint")) for r in cur_recs if isinstance(r, dict)}
    for rec in src.get("derived_records") or ():
        if isinstance(rec, dict) and (rsig := (rec.get("kind"), rec.get("name"), rec.get("fingerprint"))) not in seen_rec:
            seen_rec.add(rsig)
            cur_recs.append(rec)
    dst["derived_records"] = cur_recs

def ingest_leaked_artifact(body: str, *, source_url: str, target_origin: str, rundir: str | None = None,
                           source_ref: str = "", source_task_id: str = "", decode_base64: bool = False, http_fetcher=None) -> dict:
    """单一真相源入库：解析同源黑盒响应产物并按安全边界分流写入 derived_artifacts / site_blackboard / l2_discovered。"""
    summary = _empty_summary(artifact_ingest_enabled())
    if not summary["enabled"] or not isinstance(body, str) or not body.strip():
        return summary
    norm_target = contracts.url_origin(target_origin)
    if not norm_target or (contracts.url_origin(source_url) if source_url else norm_target) != norm_target:
        summary["skipped_reason"] = "cross_origin_or_invalid_target"
        return summary

    openapi_eps = parse_openapi_document(body, norm_target)
    graphql_eps = parse_graphql_introspection(body, source_url or f"{norm_target}/graphql") if not openapi_eps else []
    facts = extract_leaked_facts(body, source_url=source_url, target_origin=norm_target, decode_base64=bool(decode_base64))
    summary.update(openapi_endpoints=openapi_eps, graphql_endpoints=graphql_eps, routes=facts["routes"],
                   role_enums=facts["role_enums"], auth_headers=facts["auth_headers"],
                   observed_params=facts["observed_params"], filter_clues=facts["filter_clues"])
    for ep in openapi_eps + graphql_eps:
        for h in ep.get("header_params") or ():
            if h not in summary["auth_headers"] and len(summary["auth_headers"]) < 12:
                summary["auth_headers"].append(h)
        for pk in ("query_params", "body_params"):
            for pn in ep.get(pk) or ():
                if pn not in summary["observed_params"] and len(summary["observed_params"]) < 48:
                    summary["observed_params"].append(pn)

    _persist_ingested_summary(rundir, norm_target, summary, facts["secrets"], source_ref=source_ref, source_task_id=source_task_id)
    if _git_trigger_kind(body, source_url) and artifact_ingest_enabled() and git_object_ingest_enabled():
        git_sum = ingest_git_exposed_repo(source_url, target_origin=norm_target, http_fetcher=http_fetcher,
                                          rundir=rundir if isinstance(rundir, str) else None, source_ref=source_ref, source_task_id=source_task_id)
        if isinstance(git_sum, dict):
            summary["git_ingest"] = git_sum.get("git_ingest") if isinstance(git_sum.get("git_ingest"), dict) else {}
            _merge_ingested_summary(summary, git_sum)
    return summary
