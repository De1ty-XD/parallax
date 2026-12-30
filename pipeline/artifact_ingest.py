#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""黑盒暴露产物解析与入库管线。

边界：
1. 纯黑盒：仅消费 HTTP 真实取得的同源响应正文（OpenAPI/Swagger、GraphQL 内省、.js/.js.map、配置/泄露片段）。
2. 有界零信任：JSON/YAML 结果显式校验 dict/list，$ref 递归深度 <= 4 且带环检测，单条异常隔离。
3. 秘密与结构分流：明文秘密仅写入 0o600 derived_artifacts.json 并登记脱敏；角色枚举/鉴权头/路由/过滤规则脱敏写入 0o600 site_blackboard.json。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import sys
import threading
import urllib.parse
import zlib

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

MAX_ARTIFACT_BYTES = 524_288
MAX_OPENAPI_DOC_BYTES = 2_097_152
MAX_OPENAPI_ENDPOINTS = 96
MAX_GRAPHQL_OPS = 48
MAX_REF_DEPTH = 4

# .git 索引/对象纯内存还原边界（FX_GIT_OBJECT_INGEST 可关闭）
GIT_MAX_REQUESTS = 24
GIT_MAX_FILE_BYTES = 262_144
GIT_MAX_TOTAL_DECOMPRESSED_BYTES = 524_288
GIT_MAX_DECOMPRESS_RATIO = 20.0
GIT_MAX_INDEX_ENTRIES = 4096
_GIT_PRIORITY_PATH_RE = re.compile(
    r"(?:^|/)(?:config|settings?|routes?|router|controllers?|api|admin|auth|security|internal|app|server|main)\b",
    re.I,
)
_INGESTED_GIT_REPOS_LOCK = threading.Lock()
_INGESTED_GIT_REPOS: set[tuple[str, str]] = set()

GIT_SOURCE_EXT_RE = re.compile(
    r"(?:\.py|\.pyw|\.js|\.mjs|\.cjs|\.jsx|\.ts|\.tsx|\.php|\.phtml|\.go|\.java|"
    r"\.kt|\.kts|\.rb|\.rs|\.cs|\.lua|\.pl|\.pm|\.sql|\.ya?ml|\.json|\.toml|"
    r"\.ini|\.cfg|\.conf|\.properties|\.xml|\.sh|\.bash|\.vue|\.svelte|"
    r"\.env(?:\.[A-Za-z0-9_-]+)?)$",
    re.I,
)
GIT_ENV_FILE_RE = re.compile(r"(?:^|/)\.env(?:\.[A-Za-z0-9_-]+)?$", re.I)
GIT_VENDOR_PATH_RE = re.compile(
    r"(?:^|/)(?:node_modules|bower_components|jspm_packages|web_modules|vendor|vendors|"
    r"third_party|3rdparty|external|site-packages|dist/vendor|__pycache__)(?:/|$)"
    r"|(?:\.min\.(?:js|css)|\.(?:map|lock))$"
    r"|(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Cargo\.lock)$",
    re.I,
)
_GIT_HEAD_REF_RE = re.compile(r"(?m)^\s*ref:\s*refs/[A-Za-z0-9._/-]+\s*$")

_PRESERVED_EXPLICIT_KINDS = ("credential_pair", "private_key", "cookie_token")
_ALLOWED_DERIVED_KINDS = (
    "jwt_secret", "bearer_jwt", "reset_token", "session_cookie",
    "cookie_token", "api_key", "credential_pair", "private_key",
    "credential", "secret",
)

_OPENAPI_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")
_GRAPHQL_BUILTIN_SCALARS = frozenset({"String", "Int", "Float", "Boolean", "ID"})
_VENDOR_SOURCEMAP_RE = re.compile(
    r"(?:^|/)(?:node_modules|bower_components|webpack|polyfills?|vendor|dist/vendor|"
    r"zone\.js|core-js|rxjs|@angular|@vue|react-dom|vue(?:\.runtime)?|jquery)(?:/|\.|$)",
    re.I,
)
_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

# 泄露源码/配置通用提取正则
_ENV_LINE_RE = re.compile(
    r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,63})\s*=\s*"
    r"(?:\"([^\r\n\"]{1,240})\"|'([^\r\n']{1,240})'|([^\s#\r\n]{1,240}))\s*(?:#.*)?$"
)
_SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:jwt[_-]?secret|secret[_-]?key|token[_-]?secret|app[_-]?secret|app[_-]?key|signing[_-]?key|"
    r"api[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"cookie[_-]?token|session[_-]?cookie|"
    r"db[_-]?pass(?:word)?|database[_-]?url|redis[_-]?url|mongo(?:db)?[_-]?uri|"
    r"encryption[_-]?key|hmac[_-]?key|master[_-]?key|admin[_-]?pass(?:word)?|bearer[_-]?token)"
)
_CODE_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:[\$@]?\b(?P<name>[A-Za-z_][A-Za-z0-9_]{1,63})\b|"
    r"[\"\'](?P<qname>[A-Za-z_][A-Za-z0-9_.-]{1,63})[\"\'])\s*"
    r"(?:=|:=|:|=>)\s*[\"\'](?P<val>[^\"\'\r\n]{4,220})[\"\']"
)
_CODE_KV_ASSIGN_RE = re.compile(
    r"(?i)(?:[\$@]?\b(?P<name>[A-Za-z_][A-Za-z0-9_]{1,63})\b|"
    r"[\"\'](?P<qname>[A-Za-z_][A-Za-z0-9_.-]{1,63})[\"\'])\s*"
    r"(?:=|:=|:|=>)\s*[\"\'](?P<val>[^\"\'\r\n]{2,220})[\"\']"
)
_INFRA_CRED_TOKENS = frozenset({
    "db", "database", "mysql", "mariadb", "pg", "postgres", "postgresql",
    "redis", "mongo", "mongodb", "smtp", "mail", "mailer", "imap", "pop3",
    "amqp", "rabbitmq", "kafka", "elastic", "elasticsearch", "ftp", "ssh", "ldap",
})
_CRED_USER_SUFFIXES = frozenset({"user", "username", "email", "login", "account", "acct"})
_CRED_PASS_SUFFIXES = frozenset({"pass", "password", "passwd", "pwd"})
_CRED_PLACEHOLDER_VALS = frozenset({
    "true", "false", "null", "none", "undefined", "<redacted>",
    "changeme", "password", "your_password", "your_username", "example",
    "submit", "login", "signin", "register", "reset", "cancel",
})
_CONN_URI_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://"
    r"[^\s\"\'<>]{8,220}",
    re.I,
)
_GIT_CRED_URL_RE = re.compile(
    r"\bhttps?://([A-Za-z0-9_.-]{1,64}):([^@\s\"\'/]{4,160})@[A-Za-z0-9_.-]+(?::\d+)?/[^\s\"\']*",
    re.I,
)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{32,4096}?"
    r"-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
)

# 服务端路由声明（Flask/FastAPI/Express/Spring/Go/Django/PHP）
_DECORATOR_METHODS_ROUTE_RE = re.compile(
    r"@(?:app|bp|blueprint|api|router)\s*\.\s*route\s*\(\s*[\"\'](/[^\"\'\s]{1,140})[\"\']"
    r"(?:[^)\r\n]{0,160}?methods\s*=\s*\[([^\]]{1,80})\])?",
    re.I,
)
_VERB_ROUTE_RE = re.compile(
    r"(?:@(?:app|bp|router|api)|(?:app|router|r|mux|e|group))\s*\.\s*"
    r"(get|post|put|patch|delete)\s*\(\s*[\"\'](/[^\"\'\s]{1,140})[\"\']",
    re.I,
)
_SPRING_MAPPING_RE = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?"
    r"[\"\'](/[^\"\'\s]{1,140})[\"\']",
    re.I,
)
_GO_HANDLE_RE = re.compile(
    r"\b(?:HandleFunc|Handle)\s*\(\s*[\"\'](?:(GET|POST|PUT|PATCH|DELETE)\s+)?(/[^\"\'\s]{1,140})[\"\']",
)
_DJANGO_PATH_RE = re.compile(
    r"\b(?:re_)?path\s*\(\s*[\"\'](?:\^)?([A-Za-z0-9_./<>:-]{2,120})[\"\']\s*,",
)
_PHP_URI_ROUTE_RE = re.compile(
    r"(?:\$_SERVER\s*\[\s*[\"\']REQUEST_URI[\"\']\s*\][^\r\n;]{0,80}?[\"\'](/[A-Za-z0-9_./-]{2,120})[\"\']"
    r"|[\"\'](/[A-Za-z0-9_/-]{1,80}\.php(?:\?[A-Za-z0-9_=&-]+)?)[\"\'])",
    re.I,
)

# 角色枚举、自定义鉴权头、输入过滤规则、源码参数
_ROLE_LIST_RE = re.compile(
    r"(?i)(?:\b(?:[A-Za-z0-9_]*_)?(?:roles?|tiers?|privileges?)\b\s*(?:in\b|=|:|==|===)\s*[\[\(\{]([^\]\)\}\r\n]{2,180})[\]\)\}]"
    r"|\bin_array\s*\(\s*[^,\r\n]{0,36}?(?:role|tier|priv)[A-Za-z0-9_\'\"\[\]\$-]*\s*,\s*\[([^\]\r\n]{2,180})\]\s*(?:,[^)\r\n]{1,20})?\))"
)
_ROLE_CMP_RE = re.compile(
    r"(?i)(?:\b(?:[A-Za-z0-9_]*_)?role\b|[\"\']role[\"\']\s*\]|\.\s*role\b)\s*(?:==|===|!=|!==|\bin\b)\s*"
    r"[\"\']([A-Za-z][A-Za-z0-9_:-]{1,31})[\"\']"
)
_ROLE_STOPWORDS = frozenset({
    "true", "false", "null", "none", "undefined", "string", "number", "object",
    "boolean", "error", "required", "missing", "invalid", "default", "value",
    "name", "type", "json", "text", "html", "post", "get",
})
_CODE_HEADER_READ_RE = re.compile(
    r"(?:headers?(?:\.get)?\s*[\(\[]\s*[\"\']([A-Za-z][A-Za-z0-9-]{2,47})[\"\']\s*[\)\]]"
    r"|\$_SERVER\s*\[\s*[\"\']HTTP_([A-Z0-9_]{3,47})[\"\']\s*\])",
    re.I,
)
_FILTER_REGEX_RE = re.compile(
    r"(?:\bpreg_match\s*\(\s*[\"\'](/[^\"\'\r\n]{2,100}/[A-Za-z]*)[\"\']"
    r"|\bre\.(?:search|match|compile|sub)\s*\(\s*r?[\"\']([^\"\'\r\n]{2,100})[\"\']"
    r"|\b(?:blacklist|blocklist|forbidden|banned|waf_rules?|filter_chars?)\s*=\s*(\[[^\]\r\n]{2,120}\]))",
    re.I,
)
_SRC_PARAM_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']\s*\]"
    r"|\b(?:req\.query|req\.body|request\.args|request\.form|request\.json)\s*"
    r"(?:\.\s*([A-Za-z_][A-Za-z0-9_]{0,47})|\[\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']\s*\]"
    r"|\.\s*get\s*\(\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']))"
)
_PATH_PLACEHOLDER_EXTRACT_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]{0,47})\}|<(?:\w+:)?([A-Za-z_][A-Za-z0-9_.-]{0,47})>|:([A-Za-z_][A-Za-z0-9_-]{0,47})")


def artifact_ingest_enabled() -> bool:
    return os.environ.get("FX_ARTIFACT_INGEST", "1").strip() != "0"


def git_object_ingest_enabled() -> bool:
    """回滚开关：FX_GIT_OBJECT_INGEST=0 时关闭纯内存 .git 索引/对象还原。"""
    return os.environ.get("FX_GIT_OBJECT_INGEST", "1").strip() != "0"


def _extract_balanced_json_object(text: str, start: int, *, max_span: int = MAX_OPENAPI_DOC_BYTES) -> str:
    """从 text[start] == '{' 起做双引号感知的花括号配对，失败返回空串。"""
    if not isinstance(text, str) or start < 0 or start >= len(text) or text[start] != "{":
        return ""
    depth = 0
    in_str = False
    esc = False
    end = min(len(text), start + max(1, int(max_span)))
    for i in range(start, end):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return ""


_SWAGGER_EMBED_KEY_PATTERNS = (
    re.compile(r"""(?:\b(?:var|let|const)\s+|window\s*\.\s*)?\b__redoc_state\s*=\s*\{"""),
    re.compile(r"""(?:(?:["'])swaggerDoc(?:["'])|(?<![A-Za-z0-9_$])swaggerDoc)\s*:\s*\{"""),
    re.compile(r"""(?:(?:["'])spec(?:["'])|(?<![A-Za-z0-9_$])spec)\s*:\s*\{"""),
    re.compile(r"""(?:\b(?:var|let|const)\s+)?\b(?:swaggerDoc|swaggerSpec|spec)\s*=\s*\{"""),
    re.compile(r"""(?:(?:["'])swaggerSpec(?:["'])|(?<![A-Za-z0-9_$])swaggerSpec)\s*:\s*\{"""),
)


def _unwrap_openapi_candidate(obj) -> dict | None:
    """从 SwaggerUIBundle / __redoc_state 等外层容器对象中提取真实的 OpenAPI/Swagger 规范字典。"""
    if not isinstance(obj, dict):
        return None
    if (obj.get("openapi") or obj.get("swagger")) and isinstance(obj.get("paths"), dict):
        return obj
    data = obj.get("data")
    if isinstance(data, dict) and (data.get("openapi") or data.get("swagger")) and isinstance(data.get("paths"), dict):
        return data
    spec = obj.get("spec")
    if isinstance(spec, dict):
        sdata = spec.get("data")
        if isinstance(sdata, dict) and (sdata.get("openapi") or sdata.get("swagger")) and isinstance(sdata.get("paths"), dict):
            return sdata
        if (spec.get("openapi") or spec.get("swagger")) and isinstance(spec.get("paths"), dict):
            return spec
    return None


def _extract_embedded_swagger_doc(raw_text: str) -> dict | None:
    """从 swagger-ui-init.js / SwaggerUIBundle / ReDoc 内联脚本中括号配对提取 OpenAPI 对象。"""
    if not isinstance(raw_text, str) or not raw_text:
        return None
    capped = raw_text[:MAX_OPENAPI_DOC_BYTES]
    _guard = r"SwaggerUIBundle|swagger-ui|swaggerDoc|SwaggerUI|__redoc_state|Redoc\.init"
    if not re.search(_guard, capped[:131_072], re.I) and not re.search(_guard, capped[-262_144:], re.I):
        return None
    attempts = 0
    for pat in _SWAGGER_EMBED_KEY_PATTERNS:
        seen_starts: set[int] = set()
        for m in pat.finditer(capped):
            if attempts >= 16:
                return None
            obj_start = m.end() - 1
            if obj_start in seen_starts:
                continue
            seen_starts.add(obj_start)
            attempts += 1
            obj_text = _extract_balanced_json_object(capped, obj_start, max_span=MAX_OPENAPI_DOC_BYTES)
            if not obj_text or len(obj_text) > MAX_OPENAPI_DOC_BYTES:
                continue
            try:
                obj = json.loads(obj_text)
            except (ValueError, TypeError):
                continue
            unwrapped = _unwrap_openapi_candidate(obj)
            if unwrapped is not None:
                return unwrapped
    return None


def _try_parse_structured_doc(raw_text: str) -> dict | None:
    if not isinstance(raw_text, str):
        return None
    stripped = raw_text[:MAX_OPENAPI_DOC_BYTES].strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            return obj if isinstance(obj, dict) else None
        except ValueError:
            return None
    if re.search(r"(?m)^\s*(?:openapi|swagger)\s*:\s*[\"\']?[23]\.", stripped):
        parsed_yaml = None
        try:
            import yaml  # type: ignore[import-not-found]
            parsed_yaml = yaml.safe_load(stripped)
        except Exception:                                         # noqa: BLE001
            pass
        if isinstance(parsed_yaml, dict):
            return parsed_yaml
        minimal_doc = _parse_minimal_openapi_yaml(stripped)
        if isinstance(minimal_doc, dict):
            return minimal_doc
    embedded_doc = _extract_embedded_swagger_doc(stripped)
    if isinstance(embedded_doc, dict):
        return embedded_doc
    return None


def _parse_minimal_openapi_yaml(text: str) -> dict | None:
    """无 PyYAML 时的轻量缩进 OpenAPI YAML 兜底提取（仅解析 openapi/swagger、paths、method 与参数名）。"""
    out: dict = {"paths": {}}
    in_paths = False
    paths_indent = 0
    cur_path = ""
    path_indent = -1
    cur_method = ""
    method_indent = -1
    in_params = False
    params_indent = -1

    for raw_ln in text.splitlines()[:4000]:
        if not raw_ln.strip() or raw_ln.lstrip().startswith("#"):
            continue
        indent = len(raw_ln) - len(raw_ln.lstrip(" "))
        s = raw_ln.strip()
        if indent == 0 and ":" in s:
            k, _, v = s.partition(":")
            kl = k.strip().lower()
            vs = v.strip().strip("\"'")
            if kl in ("openapi", "swagger"):
                out[kl] = vs
                in_paths = False
                continue
            if kl == "basepath":
                out["basePath"] = vs
                in_paths = False
                continue
            if kl == "paths":
                in_paths = True
                paths_indent = 0
                cur_path = ""
                cur_method = ""
                continue
            in_paths = False
        if not in_paths:
            continue
        if s.startswith("/") and s.endswith(":") and (path_indent < 0 or indent == path_indent):
            if indent <= paths_indent:
                continue
            path_indent = indent
            cur_path = s[:-1].strip().strip("\"'")
            out["paths"].setdefault(cur_path, {})
            cur_method = ""
            in_params = False
            continue
        if cur_path and indent > path_indent:
            if s.endswith(":") and s[:-1].strip().lower() in _OPENAPI_METHODS and (
                method_indent < 0 or indent == method_indent or indent == path_indent + 2
            ):
                method_indent = indent
                cur_method = s[:-1].strip().lower()
                out["paths"][cur_path].setdefault(cur_method, {"parameters": []})
                in_params = False
                continue
            if cur_method and indent > method_indent:
                if s == "parameters:":
                    in_params = True
                    params_indent = indent
                    continue
                if in_params and indent <= params_indent:
                    in_params = False
                if in_params:
                    m_name = re.match(r"^(?:-\s*)?name\s*:\s*[\"\']?([A-Za-z0-9_.\-\[\]]+)[\"\']?$", s)
                    if m_name:
                        out["paths"][cur_path][cur_method]["parameters"].append(
                            {"name": m_name.group(1), "in": "query", "schema": {"type": "string"}}
                        )
                    elif s.startswith("in:") and out["paths"][cur_path][cur_method]["parameters"]:
                        loc = s.partition(":")[2].strip().strip("\"'").lower()
                        out["paths"][cur_path][cur_method]["parameters"][-1]["in"] = loc
                    elif s.startswith("type:") and out["paths"][cur_path][cur_method]["parameters"]:
                        tp = s.partition(":")[2].strip().strip("\"'").lower()
                        out["paths"][cur_path][cur_method]["parameters"][-1]["schema"] = {"type": tp}
    return out if (out.get("openapi") or out.get("swagger")) and out["paths"] else None


def _resolve_openapi_ref(doc: dict, node, *, depth: int = 0, seen: frozenset[str] = frozenset()):
    if not isinstance(node, dict) or depth > MAX_REF_DEPTH:
        return node if isinstance(node, dict) else {}
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return node
    if ref in seen:
        return {}
    cur = doc
    for seg in ref[2:].split("/"):
        key = seg.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return {}
    if not isinstance(cur, dict):
        return {}
    return _resolve_openapi_ref(doc, cur, depth=depth + 1, seen=seen | {ref})


def _openapi_schema_type(schema: dict) -> str:
    if not isinstance(schema, dict):
        return ""
    raw_t = schema.get("type")
    if isinstance(raw_t, list):
        raw_t = next((x for x in raw_t if isinstance(x, str) and x != "null"), "")
    t = str(raw_t or "").strip().lower()
    if t in contracts.ALLOWED_PARAM_TYPES:
        return t
    if isinstance(schema.get("properties"), dict):
        return "object"
    if isinstance(schema.get("items"), dict):
        return "array"
    return ""


def _schema_type_default(schema: dict):
    t = _openapi_schema_type(schema)
    raw_def = schema.get("default") if isinstance(schema, dict) else None
    if raw_def is None and isinstance(schema, dict) and isinstance(schema.get("enum"), list) and schema["enum"]:
        raw_def = schema["enum"][0]
    if t == "integer":
        if isinstance(raw_def, int) and not isinstance(raw_def, bool) and abs(raw_def) <= 1_000_000:
            return raw_def
        return 1
    if t == "number":
        if isinstance(raw_def, (int, float)) and not isinstance(raw_def, bool) and abs(float(raw_def)) <= 1_000_000:
            return float(raw_def)
        return 1.0
    if t == "boolean":
        return raw_def if isinstance(raw_def, bool) else True
    if t == "array":
        return []
    if t == "object":
        return {}
    return "1"


def _pick_dict_example(obj: dict, doc: dict | None = None, *, depth: int = 0) -> dict | None:
    """从 schema 或 media object 提取首个非空 dict 示例对象（不复制标量值）。"""
    if not isinstance(obj, dict) or depth > MAX_REF_DEPTH:
        return None
    raw_ex = obj.get("example")
    if isinstance(raw_ex, dict) and raw_ex:
        return raw_ex
    raw_exs = obj.get("examples")
    if isinstance(raw_exs, list):
        for item in raw_exs[:4]:
            if isinstance(item, dict) and item:
                return item
    elif isinstance(raw_exs, dict):
        for item in list(raw_exs.values())[:4]:
            resolved = _resolve_openapi_ref(doc, item, depth=depth + 1) if isinstance(doc, dict) else item
            if isinstance(resolved, dict):
                val = resolved.get("value")
                if isinstance(val, dict) and val:
                    return val
    return None


def _example_value_to_pseudo_schema(val, *, depth: int = 0) -> dict:
    """将示例值映射为仅含类型的 JSON Schema 片段，绝不保留原始示例值或秘密。"""
    if isinstance(val, bool):
        return {"type": "boolean"}
    if isinstance(val, int):
        return {"type": "integer"}
    if isinstance(val, float):
        return {"type": "number"}
    if isinstance(val, dict):
        if depth >= 4:
            return {"type": "object"}
        return {"type": "object", "properties": _example_object_to_pseudo_properties(val, depth=depth + 1)}
    if isinstance(val, list):
        if val and depth < 4:
            return {"type": "array", "items": _example_value_to_pseudo_schema(val[0], depth=depth + 1)}
        return {"type": "array", "items": {"type": "string"}}
    return {"type": "string"}


def _example_object_to_pseudo_properties(raw_example: dict, *, depth: int = 0) -> dict[str, dict]:
    """将示例对象键名转为零秘密、仅含类型的伪 properties 字典。"""
    if not isinstance(raw_example, dict) or depth > 4:
        return {}
    pseudo: dict[str, dict] = {}
    for k, v in list(raw_example.items())[:24]:
        if not isinstance(k, str) or not k.strip():
            continue
        pseudo[k] = _example_value_to_pseudo_schema(v, depth=depth)
    return pseudo


def _extract_schema_skeleton(doc: dict, raw_schema, *, depth: int = 0):
    """从 OpenAPI/JSON Schema 构造脱敏类型骨架，返回 (body_skeleton, body_leaf_pointers)。"""
    if depth > MAX_REF_DEPTH or depth > 5:
        return None, []
    schema = _resolve_openapi_ref(doc, raw_schema, depth=depth)
    if not isinstance(schema, dict):
        return None, []
    fmt = str(schema.get("format") or "").strip().lower()
    if fmt == "binary" or str(schema.get("type") or "").lower() == "file":
        return None, []
    merged_props = {}
    if isinstance(schema.get("properties"), dict):
        merged_props.update(schema["properties"])
    for comb_key in ("allOf", "oneOf", "anyOf"):
        comb = schema.get(comb_key)
        if isinstance(comb, list):
            for sub in comb[:4]:
                resolved_sub = _resolve_openapi_ref(doc, sub, depth=depth + 1)
                if isinstance(resolved_sub, dict) and isinstance(resolved_sub.get("properties"), dict):
                    for k, v in resolved_sub["properties"].items():
                        merged_props.setdefault(k, v)
    if not merged_props:
        ex_obj = _pick_dict_example(schema, doc, depth=depth)
        if isinstance(ex_obj, dict) and ex_obj:
            merged_props.update(_example_object_to_pseudo_properties(ex_obj, depth=depth))
    if merged_props or _openapi_schema_type(schema) == "object":
        out = {}
        for prop_name, raw_prop in list(merged_props.items())[:24]:
            clean = contracts.sanitize_param_names([prop_name], max_items=1)
            if not clean:
                continue
            pname = clean[0]
            prop = _resolve_openapi_ref(doc, raw_prop, depth=depth + 1)
            if not isinstance(prop, dict):
                out[pname] = "1"
                continue
            pfmt = str(prop.get("format") or "").strip().lower()
            if pfmt == "binary" or str(prop.get("type") or "").lower() == "file":
                continue
            ptype = _openapi_schema_type(prop)
            if ptype in ("object", "array"):
                child, _ = _extract_schema_skeleton(doc, prop, depth=depth + 1)
                if child is not None:
                    out[pname] = child
                elif ptype == "array":
                    out[pname] = []
                else:
                    out[pname] = {}
            else:
                out[pname] = _schema_type_default(prop)
        if out or _openapi_schema_type(schema) == "object":
            return out, contracts.extract_leaf_pointers(out)
        return None, []
    if _openapi_schema_type(schema) == "array":
        items = schema.get("items")
        if isinstance(items, dict):
            child, _ = _extract_schema_skeleton(doc, items, depth=depth + 1)
            arr = [child] if child is not None else []
        else:
            arr = []
        return arr, contracts.extract_leaf_pointers(arr)
    return _schema_type_default(schema), contracts.extract_leaf_pointers(_schema_type_default(schema))


def _extract_schema_fields(doc: dict, raw_schema, *, depth: int = 0) -> tuple[list[str], dict[str, str], dict[str, str], list[str]]:
    """从 OpenAPI 请求体 schema 提取 (body_params, param_types, form_defaults, file_fields)。"""
    schema = _resolve_openapi_ref(doc, raw_schema, depth=depth)
    if not isinstance(schema, dict) or depth > MAX_REF_DEPTH:
        return [], {}, {}, []
    b_params: list[str] = []
    p_types: dict[str, str] = {}
    f_defs: dict[str, str] = {}
    file_fields: list[str] = []

    merged_props: dict = {}
    if isinstance(schema.get("properties"), dict):
        merged_props.update(schema["properties"])
    for comb_key in ("allOf", "oneOf", "anyOf"):
        comb = schema.get(comb_key)
        if isinstance(comb, list):
            for sub in comb[:4]:
                resolved_sub = _resolve_openapi_ref(doc, sub, depth=depth + 1)
                if isinstance(resolved_sub, dict) and isinstance(resolved_sub.get("properties"), dict):
                    for k, v in resolved_sub["properties"].items():
                        merged_props.setdefault(k, v)
    if not merged_props:
        ex_obj = _pick_dict_example(schema, doc, depth=depth)
        if isinstance(ex_obj, dict) and ex_obj:
            merged_props.update(_example_object_to_pseudo_properties(ex_obj, depth=depth))

    for prop_name, raw_prop in list(merged_props.items())[:24]:
        clean = contracts.sanitize_param_names([prop_name], max_items=1)
        if not clean:
            continue
        pname = clean[0]
        prop = _resolve_openapi_ref(doc, raw_prop, depth=depth + 1)
        if not isinstance(prop, dict):
            b_params.append(pname)
            continue
        fmt = str(prop.get("format") or "").strip().lower()
        ptype = _openapi_schema_type(prop)
        if fmt == "binary" or str(prop.get("type") or "").lower() == "file":
            file_fields.append(pname)
            continue
        b_params.append(pname)
        if ptype:
            p_types[pname] = ptype
        raw_def = prop.get("default")
        if raw_def is None and isinstance(prop.get("enum"), list) and prop["enum"]:
            raw_def = prop["enum"][0]
        if isinstance(raw_def, (str, int, float, bool)):
            s_def = ("true" if raw_def is True else ("false" if raw_def is False else str(raw_def))).strip()
            if s_def and len(s_def) <= 64:
                f_defs[pname] = s_def
    return b_params, p_types, f_defs, file_fields


def parse_openapi_document(body: str, base_url: str) -> list[dict]:
    """解析 OpenAPI 3.x / Swagger 2.0 规范文档，输出严格同源、带字段类型的 L0 端点字典列表。"""
    target_origin = contracts.url_origin(base_url)
    if not target_origin or not isinstance(body, str):
        return []
    doc = _try_parse_structured_doc(body)
    if not isinstance(doc, dict):
        return []
    if not (doc.get("openapi") or doc.get("swagger")) or not isinstance(doc.get("paths"), dict):
        return []

    # 解析同源路径前缀（servers[0].url 或 Swagger 2.0 basePath；跨源 server URL 只取 path，绝不切异源）
    prefix_path = ""
    if isinstance(doc.get("basePath"), str) and doc["basePath"].strip():
        bp = doc["basePath"].strip()
        if bp.startswith("/"):
            prefix_path = bp.rstrip("/")
    elif isinstance(doc.get("servers"), list) and doc["servers"]:
        srv0 = doc["servers"][0]
        if isinstance(srv0, dict) and isinstance(srv0.get("url"), str):
            su = srv0["url"].strip()
            if su.startswith(("http://", "https://")):
                if contracts.url_origin(su) == target_origin:
                    prefix_path = contracts.url_path(su).rstrip("/")
            elif su.startswith("/"):
                prefix_path = su.rstrip("/")

    # 提取全局 securitySchemes 中的自定义 header 名（仅记头名，零秘密）
    global_sec_headers: list[str] = []
    sec_defs = doc.get("securityDefinitions")
    if not isinstance(sec_defs, dict):
        comps = doc.get("components")
        sec_defs = comps.get("securitySchemes") if isinstance(comps, dict) else None
    if isinstance(sec_defs, dict):
        for s_item in sec_defs.values():
            if not isinstance(s_item, dict):
                continue
            st = str(s_item.get("type") or "").strip().lower()
            if st == "apikey" and str(s_item.get("in") or "").strip().lower() == "header":
                hname = str(s_item.get("name") or "").strip()
                if hname:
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
        path_placeholders = [
            next((g for g in m.groups() if g), "")
            for m in _PATH_PLACEHOLDER_EXTRACT_RE.finditer(full_path)
        ]

        for m_low in _OPENAPI_METHODS:
            if len(out) >= MAX_OPENAPI_ENDPOINTS:
                break
            op = path_item.get(m_low)
            if not isinstance(op, dict):
                continue
            method = m_low.upper()
            q_params: list[str] = []
            b_params: list[str] = []
            p_params: list[str] = [p for p in path_placeholders if p]
            h_params: list[str] = list(global_sec_headers) if (op.get("security") is not None or doc.get("security")) else []
            p_types: dict[str, str] = {}
            f_defs: dict[str, str] = {}
            file_fields: list[str] = []
            req_ct = ""
            body_skeleton = None
            body_leaf_pointers = []

            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            for raw_p in list(shared_params) + list(op_params):
                p_obj = _resolve_openapi_ref(doc, raw_p)
                if not isinstance(p_obj, dict):
                    continue
                loc = str(p_obj.get("in") or "").strip().lower()
                pname_list = contracts.sanitize_param_names([p_obj.get("name")], max_items=1)
                if loc == "body" and isinstance(p_obj.get("schema"), dict):
                    sb, st, sd, sf = _extract_schema_fields(doc, p_obj["schema"])
                    b_params.extend(sb)
                    p_types.update(st)
                    f_defs.update(sd)
                    file_fields.extend(sf)
                    sk_body, sk_ptrs = _extract_schema_skeleton(doc, p_obj["schema"])
                    if isinstance(sk_body, (dict, list)) and sk_body:
                        body_skeleton, body_leaf_pointers = sk_body, sk_ptrs
                    if not req_ct:
                        consumes = op.get("consumes") or doc.get("consumes")
                        if isinstance(consumes, list) and consumes and isinstance(consumes[0], str):
                            req_ct = consumes[0].split(";")[0].strip().lower()
                        else:
                            req_ct = "application/json"
                    continue
                if not pname_list and loc != "header":
                    continue
                p_schema = _resolve_openapi_ref(doc, p_obj.get("schema")) if isinstance(p_obj.get("schema"), dict) else p_obj
                ptype = _openapi_schema_type(p_schema)
                if loc == "header":
                    if isinstance(p_obj.get("name"), str):
                        h_params.append(p_obj["name"])
                    continue
                pname = pname_list[0]
                if loc == "query":
                    q_params.append(pname)
                elif loc == "path":
                    p_params.append(pname)
                elif loc == "formdata":
                    if str(p_obj.get("type") or "").lower() == "file" or str(p_schema.get("format") or "").lower() == "binary":
                        file_fields.append(pname)
                        req_ct = "multipart/form-data"
                    else:
                        b_params.append(pname)
                        if not req_ct:
                            req_ct = "application/x-www-form-urlencoded"
                if ptype:
                    p_types[pname] = ptype
                raw_def = p_schema.get("default") if isinstance(p_schema, dict) else None
                if raw_def is None and isinstance(p_schema, dict) and isinstance(p_schema.get("enum"), list) and p_schema["enum"]:
                    raw_def = p_schema["enum"][0]
                if isinstance(raw_def, (str, int, float, bool)):
                    s_def = ("true" if raw_def is True else ("false" if raw_def is False else str(raw_def))).strip()
                    if s_def and len(s_def) <= 64:
                        f_defs[pname] = s_def

            req_body = _resolve_openapi_ref(doc, op.get("requestBody"))
            if isinstance(req_body, dict) and isinstance(req_body.get("content"), dict):
                content_map = req_body["content"]
                preferred_cts = (
                    "application/json",
                    "application/x-www-form-urlencoded",
                    "multipart/form-data",
                    "application/xml",
                    "text/xml",
                )
                chosen_ct = next((c for c in preferred_cts if c in content_map), "")
                if not chosen_ct:
                    for ck in content_map:
                        if isinstance(ck, str) and ck.strip():
                            chosen_ct = ck.split(";")[0].strip().lower()
                            break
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
                            resolved_eff = _resolve_openapi_ref(doc, eff_schema)
                            if (
                                isinstance(resolved_eff, dict)
                                and not isinstance(resolved_eff.get("properties"), dict)
                                and _pick_dict_example(resolved_eff, doc) is None
                            ):
                                eff_schema = dict(resolved_eff)
                                eff_schema["example"] = media_ex
                        if isinstance(eff_schema, dict):
                            sb, st, sd, sf = _extract_schema_fields(doc, eff_schema)
                            b_params.extend(sb)
                            p_types.update(st)
                            f_defs.update(sd)
                            file_fields.extend(sf)
                            sk_body, sk_ptrs = _extract_schema_skeleton(doc, eff_schema)
                            if isinstance(sk_body, (dict, list)) and sk_body:
                                body_skeleton, body_leaf_pointers = sk_body, sk_ptrs

            is_xml = "xml" in req_ct
            has_template = bool(_PATH_PLACEHOLDER_EXTRACT_RE.search(full_path))
            entry = {
                "url": full_url,
                "declared_path": full_path,
                "method": method,
                "query_params": contracts.sanitize_param_names(q_params),
                "body_params": contracts.sanitize_param_names(b_params) if method in contracts.WRITE_METHODS else [],
                "path_params": contracts.sanitize_param_names(p_params),
                "request_content_type": req_ct,
                "param_types": contracts.sanitize_param_types(p_types),
                "header_params": contracts.sanitize_header_names(h_params),
                "form_defaults": contracts._sanitize_contract_form_defaults(f_defs),
                "file_fields": contracts.sanitize_param_names(file_fields, max_items=8) if method in contracts.WRITE_METHODS else [],
                "has_file_input": bool(file_fields) and method in contracts.WRITE_METHODS,
                "accepts_xml": bool(is_xml and method in contracts.WRITE_METHODS),
                "json_like": ("json" in req_ct) or not is_xml,
                "template": has_template,
                "dynamic_sources": ["openapi"],
                "note": f"OpenAPI 契约解析（{method} {full_path}）",
            }
            if method in contracts.WRITE_METHODS and isinstance(body_skeleton, (dict, list)) and body_skeleton:
                entry["body_skeleton"] = body_skeleton
                entry["body_leaf_pointers"] = contracts.extract_leaf_pointers(body_skeleton)
            out.append(entry)
    return out


def _unwrap_gql_type(type_obj) -> tuple[str, str]:
    """解包 GraphQL NON_NULL / LIST 类型包装，返回 (base_type_name, base_kind)。"""
    cur = type_obj
    is_list = False
    for _ in range(6):
        if not isinstance(cur, dict):
            break
        kind = str(cur.get("kind") or "").upper()
        name = cur.get("name")
        if kind == "LIST":
            is_list = True
        if isinstance(name, str) and name:
            return ("List" if is_list else name), kind
        cur = cur.get("ofType")
    return ("List" if is_list else "String"), "SCALAR"


def _gql_to_contract_type(gql_type_name: str, gql_kind: str) -> str:
    if gql_type_name == "List":
        return "array"
    if gql_type_name == "Int":
        return "integer"
    if gql_type_name == "Float":
        return "number"
    if gql_type_name == "Boolean":
        return "boolean"
    if gql_kind == "INPUT_OBJECT":
        return "object"
    return "string"


def _format_gql_type_node(type_obj, *, depth: int = 0) -> str:
    if not isinstance(type_obj, dict) or depth > 8:
        return "String"
    kind = str(type_obj.get("kind") or "").upper()
    if kind == "NON_NULL":
        inner = _format_gql_type_node(type_obj.get("ofType"), depth=depth + 1)
        return inner + ("" if inner.endswith("!") else "!")
    if kind == "LIST":
        return "[" + _format_gql_type_node(type_obj.get("ofType"), depth=depth + 1) + "]"
    name = str(type_obj.get("name") or "").strip()
    return name if name and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) else "String"


def _gql_skeleton_for_type(type_obj, types_by_name: dict, *, depth: int = 0):
    if not isinstance(type_obj, dict) or depth > 4:
        return "1"
    kind = str(type_obj.get("kind") or "").upper()
    if kind == "NON_NULL":
        return _gql_skeleton_for_type(type_obj.get("ofType"), types_by_name, depth=depth + 1)
    if kind == "LIST":
        child = _gql_skeleton_for_type(type_obj.get("ofType"), types_by_name, depth=depth + 1)
        return [child] if child is not None else []
    name = str(type_obj.get("name") or "").strip()
    base_kind = kind
    if base_kind == "SCALAR":
        if name == "Int":
            return 1
        if name == "Float":
            return 1.0
        if name == "Boolean":
            return True
        return "1"
    if name and name in types_by_name:
        tdef = types_by_name.get(name)
        if isinstance(tdef, dict) and str(tdef.get("kind") or "").upper() == "INPUT_OBJECT":
            out = {}
            for fld in (tdef.get("inputFields") if isinstance(tdef.get("inputFields"), list) else ())[:16]:
                if not isinstance(fld, dict):
                    continue
                fclean = contracts.sanitize_param_names([fld.get("name")], max_items=1)
                if fclean:
                    out[fclean[0]] = _gql_skeleton_for_type(fld.get("type"), types_by_name, depth=depth + 1)
            return out
    return "1"


def parse_graphql_introspection(body: str, endpoint_url: str) -> list[dict]:
    """解析 GraphQL __schema 内省响应，生成带 graphql_op 与参数类型的端点契约列表。"""
    target_origin = contracts.url_origin(endpoint_url)
    if not target_origin or not isinstance(body, str):
        return []
    stripped = body[:MAX_ARTIFACT_BYTES].strip()
    if not stripped.startswith("{"):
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

    q_type_name = ((schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else "") or "Query"
    m_type_name = ((schema.get("mutationType") or {}).get("name") if isinstance(schema.get("mutationType"), dict) else "") or ""

    types_by_name: dict[str, dict] = {}
    for t in schema["types"]:
        if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]:
            types_by_name[t["name"]] = t

    out: list[dict] = []
    ep_path = contracts.url_path(endpoint_url)
    for op_kind, root_name in (("query", q_type_name), ("mutation", m_type_name)):
        if not root_name or root_name not in types_by_name:
            continue
        root_type = types_by_name[root_name]
        fields = root_type.get("fields")
        if not isinstance(fields, list):
            continue
        for fld in fields:
            if len(out) >= MAX_GRAPHQL_OPS:
                break
            if not isinstance(fld, dict):
                continue
            fname = str(fld.get("name") or "").strip()
            if not fname or fname.startswith("__"):
                continue
            arg_types: dict[str, str] = {}
            arg_names: list[str] = []
            arg_type_decls: list[tuple[str, str]] = []
            variables_skeleton: dict = {}
            for arg in (fld.get("args") if isinstance(fld.get("args"), list) else ()):
                if not isinstance(arg, dict):
                    continue
                aname_clean = contracts.sanitize_param_names([arg.get("name")], max_items=1)
                if not aname_clean:
                    continue
                aname = aname_clean[0]
                g_tname, g_kind = _unwrap_gql_type(arg.get("type"))
                ctype = _gql_to_contract_type(g_tname, g_kind)
                arg_names.append(aname)
                arg_types[aname] = ctype
                arg_type_decls.append((aname, _format_gql_type_node(arg.get("type"))))
                variables_skeleton[aname] = _gql_skeleton_for_type(arg.get("type"), types_by_name)
                if g_kind == "INPUT_OBJECT" and g_tname in types_by_name:
                    in_fields = types_by_name[g_tname].get("inputFields")
                    if isinstance(in_fields, list):
                        for inf in in_fields[:8]:
                            if not isinstance(inf, dict):
                                continue
                            sub_clean = contracts.sanitize_param_names([inf.get("name")], max_items=1)
                            if sub_clean and sub_clean[0] not in arg_types:
                                st_name, st_kind = _unwrap_gql_type(inf.get("type"))
                                arg_names.append(sub_clean[0])
                                arg_types[sub_clean[0]] = _gql_to_contract_type(st_name, st_kind)

            all_body_params = contracts.sanitize_param_names(["query", "variables"] + arg_names)
            p_types = {"query": "string", "variables": "object", **arg_types}
            var_decl_s = ", ".join(f"${an}: {at}" for an, at in arg_type_decls)
            arg_call_s = ", ".join(f"{an}: ${an}" for an, _at in arg_type_decls)
            op_head = f"{op_kind} {fname}" + (f"({var_decl_s})" if var_decl_s else "")
            call = f"{fname}" + (f"({arg_call_s})" if arg_call_s else "")
            query_tmpl = f"{op_head} {{ {call} {{ __typename }} }}"
            gql_op = contracts.sanitize_graphql_op({
                "kind": op_kind,
                "name": fname,
                "args": arg_types,
                "query": query_tmpl,
                "variables_skeleton": variables_skeleton,
            })
            gql_body_skeleton = gql_op.get("body_skeleton") if isinstance(gql_op, dict) else None
            entry_g = {
                "url": endpoint_url,
                "declared_path": ep_path,
                "method": "POST",
                "query_params": [],
                "body_params": all_body_params,
                "path_params": [],
                "request_content_type": "application/json",
                "param_types": contracts.sanitize_param_types(p_types, allowed_names=all_body_params),
                "json_like": True,
                "graphql_op": gql_op,
                "dynamic_sources": ["graphql_introspection"],
                "note": f"GraphQL 内省操作契约（{op_kind} {fname}）",
            }
            if isinstance(gql_body_skeleton, (dict, list)) and gql_body_skeleton:
                entry_g["body_skeleton"] = gql_body_skeleton
                entry_g["body_leaf_pointers"] = contracts.extract_leaf_pointers(gql_body_skeleton)
            out.append(entry_g)
    return out


def graphql_blind_schema_enabled() -> bool:
    """回滚开关：FX_GRAPHQL_BLIND_SCHEMA=0 关闭 GraphQL 盲 Schema 建议推断。"""
    return os.environ.get("FX_GRAPHQL_BLIND_SCHEMA", "1").strip() != "0"


_GQL_DID_YOU_MEAN_RE = re.compile(r"""Did you mean\s+([^?\r\n]{1,320})\?""", re.I)
_GQL_QUOTED_IDENT_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]{1,63})"')
_GQL_SUBFIELD_RE = re.compile(
    r"""Field\s+"([A-Za-z_][A-Za-z0-9_]{1,63})"\s+of\s+type\s+"([^"]{1,64})"\s+must\s+have\s+a\s+selection\s+of\s+subfields""",
    re.I,
)
_GQL_BLIND_ROOT_SEEDS = (
    "userx", "usersx", "mex", "accountx", "orderx", "itemx",
    "searchx", "configx", "adminx", "productx", "walletx", "reviewx",
)


def extract_graphql_field_suggestions(body: str) -> list[str]:
    """D09: 从 GraphQL 报错 JSON 的 'Did you mean ...?' 提示中提取业务字段候选（Clairvoyance 思路）。"""
    if not isinstance(body, str) or not body.strip().startswith("{"):
        return []
    try:
        doc = json.loads(body[:MAX_ARTIFACT_BYTES])
    except (ValueError, TypeError):
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("errors"), list):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for err in doc["errors"]:
        msg = err.get("message") if isinstance(err, dict) else (err if isinstance(err, str) else "")
        if not isinstance(msg, str) or not msg:
            continue
        for dm in _GQL_DID_YOU_MEAN_RE.finditer(msg):
            for qm in _GQL_QUOTED_IDENT_RE.finditer(dm.group(1)):
                name = qm.group(1)
                if name.startswith("__") or name in seen:
                    continue
                seen.add(name)
                found.append(name)
                if len(found) >= 48:
                    return found
    return found


def extract_graphql_subfield_prompts(body: str) -> list[tuple[str, str]]:
    """D09: 从 'Field "X" of type "Y" must have a selection of subfields' 提取对象字段与类型名。"""
    if not isinstance(body, str) or not body.strip().startswith("{"):
        return []
    try:
        doc = json.loads(body[:MAX_ARTIFACT_BYTES])
    except (ValueError, TypeError):
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("errors"), list):
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for err in doc["errors"]:
        msg = err.get("message") if isinstance(err, dict) else ""
        if not isinstance(msg, str):
            continue
        for m in _GQL_SUBFIELD_RE.finditer(msg):
            fname, tname = m.group(1), m.group(2)
            if fname not in seen:
                seen.add(fname)
                out.append((fname, tname))
    return out


def probe_graphql_blind_schema(
    endpoint_url: str,
    request_fn,
    *,
    max_probes: int = 10,
) -> list[dict]:
    """D09: 内省禁用时的 GraphQL 盲 Schema 轻量重构（硬封顶 <= 10 次探测）。"""
    if not graphql_blind_schema_enabled() or not callable(request_fn):
        return []
    target_origin = contracts.url_origin(endpoint_url)
    if not target_origin:
        return []
    budget = min(10, max(1, int(max_probes or 10)))
    probes_used = 0
    discovered_fields: list[str] = []
    seen_fields: set[str] = set()
    subfield_map: dict[str, list[str]] = {}
    ep_path = contracts.url_path(endpoint_url)

    def _send_gql(query_str: str) -> str:
        nonlocal probes_used
        if probes_used >= budget:
            return ""
        probes_used += 1
        try:
            r = request_fn(
                "POST", endpoint_url,
                headers={"Content-Type": "application/json"},
                data=json.dumps({"query": query_str}).encode("utf-8"),
                timeout=6, allow_redirects=False,
            )
            return getattr(r, "text", "") or ""
        except Exception:                                         # noqa: BLE001
            return ""

    # 第 1 批：拼写微扰根字段探测，单次请求尽量触发多条 Did you mean
    seed_batches = [_GQL_BLIND_ROOT_SEEDS[:6], _GQL_BLIND_ROOT_SEEDS[6:]]
    for batch in seed_batches:
        if probes_used >= budget:
            break
        q_s = "{ " + " ".join(batch) + " }"
        txt = _send_gql(q_s)
        for name in extract_graphql_field_suggestions(txt):
            if name not in seen_fields:
                seen_fields.add(name)
                discovered_fields.append(name)

    # 第 2 批：对已发现字段探测对象子字段（消耗剩余预算，总次数严控 <= 10）
    for fname in discovered_fields[: max(0, budget - probes_used)]:
        if probes_used >= budget:
            break
        txt = _send_gql(f"{{ {fname} {{ __par_probe }} }}")
        sugs = extract_graphql_field_suggestions(txt)
        if sugs:
            subfield_map[fname] = sugs[:8]
        else:
            for sf, _st in extract_graphql_subfield_prompts(txt):
                if sf not in seen_fields:
                    seen_fields.add(sf)
                    discovered_fields.append(sf)

    out: list[dict] = []
    for fname in discovered_fields[:MAX_GRAPHQL_OPS]:
        sfs = subfield_map.get(fname) or []
        sel = (" ".join(sfs[:4]) if sfs else "__typename")
        q_tmpl = f"query {fname} {{ {fname} {{ {sel} }} }}"
        gql_op = contracts.sanitize_graphql_op({
            "kind": "query",
            "name": fname,
            "args": {},
            "query": q_tmpl,
            "variables_skeleton": {},
        })
        if not gql_op:
            continue
        skel = {"query": q_tmpl}
        out.append({
            "url": endpoint_url,
            "declared_path": ep_path,
            "method": "POST",
            "query_params": [],
            "body_params": ["query", "variables"],
            "path_params": [],
            "request_content_type": "application/json",
            "param_types": {"query": "string", "variables": "object"},
            "json_like": True,
            "graphql_op": gql_op,
            "body_skeleton": skel,
            "body_leaf_pointers": contracts.extract_leaf_pointers(skel),
            "dynamic_sources": ["graphql_blind_schema"],
            "note": f"GraphQL 盲 Schema 建议推断（{fname}）",
        })
    return out


def extract_sourcemap_app_sources(raw_map_text: str, *, max_total_chars: int = 240_000) -> dict:
    """解析 .js.map，优先剔除 node_modules/vendor 依赖代码，保留业务源码路径与正文防截断。"""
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
    app_paths: list[str] = []
    app_chunks: list[str] = []
    vendor_chunks: list[str] = []
    skipped_vendor = 0
    total_chars = 0

    max_len = max(len(raw_sources), len(raw_contents))
    for idx in range(min(max_len, 4000)):
        spath = str(raw_sources[idx] if idx < len(raw_sources) and isinstance(raw_sources[idx], str) else "").strip()
        scontent = raw_contents[idx] if idx < len(raw_contents) and isinstance(raw_contents[idx], str) else ""
        clean_path = re.sub(r"^(?:webpack:///+|vite:///+|ng:///+|\./+)+", "", spath)
        is_vendor = bool(clean_path and _VENDOR_SOURCEMAP_RE.search(clean_path))
        if is_vendor:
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

    if not app_chunks and vendor_chunks:
        joined = "\n".join(vendor_chunks)[:max_total_chars]
    else:
        joined = "\n".join(app_chunks)[:max_total_chars]
    return {
        "app_source_paths": list(dict.fromkeys(app_paths)),
        "joined_app_content": joined,
        "skipped_vendor_count": skipped_vendor,
    }


def _decode_b64_printable_segments(text: str, *, limit: int = 6) -> list[str]:
    if not isinstance(text, str) or len(text) < 24:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for idx, m in enumerate(_B64_CHUNK_RE.finditer(text[:MAX_ARTIFACT_BYTES])):
        if idx >= limit:
            break
        tok = m.group(0)
        if tok in seen:
            continue
        seen.add(tok)
        pad = (-len(tok)) % 4
        if pad == 3:
            continue
        try:
            raw = base64.b64decode(tok + ("=" * pad), validate=False)
        except Exception:                                         # noqa: BLE001
            continue
        if not raw:
            continue
        decoded = raw.decode("utf-8", "ignore").strip()
        if len(decoded) < 12:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(decoded)) >= 0.80:
            out.append(decoded[:131_072])
    return out


def _normalize_server_header_name(php_http_key: str) -> str:
    parts = [p.capitalize() for p in str(php_http_key or "").strip("_").split("_") if p]
    return "-".join(parts)


def _classify_app_cred_key(raw_key: str) -> tuple[str, str] | None:
    """将配置/源码赋值键名拆分为 (前缀, 'user'|'pass')；基础设施连接凭据一律排除。"""
    if not isinstance(raw_key, str) or not raw_key.strip():
        return None
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_key.strip())
    toks = [t for t in re.split(r"[_.\-]+", snake.lower()) if t]
    if not toks or any(t in _INFRA_CRED_TOKENS for t in toks):
        return None
    tail = toks[-1]
    prefix = "_".join(toks[:-1])
    if tail in _CRED_USER_SUFFIXES:
        return prefix, "user"
    if tail in _CRED_PASS_SUFFIXES:
        return prefix, "pass"
    return None


def _valid_cred_pair_component(val: str, *, role: str) -> bool:
    if not isinstance(val, str):
        return False
    vs = val.strip()
    if not vs or vs.lower() in _CRED_PLACEHOLDER_VALS:
        return False
    if any(tok in vs for tok in ("${", "{{", "\r", "\n", "\x00")):
        return False
    if vs.startswith(("/", "./", "../", "http://", "https://")):
        return False
    import state as _state
    if role == "user":
        if _state._is_ip_literal(vs) or vs.lower() == "localhost":
            return False
        return 1 <= len(vs) <= 80 and not any(ch.isspace() for ch in vs) and "<" not in vs
    if _state.is_derived_placeholder_value(vs):
        return False
    return 4 <= len(vs) <= 240


def _pair_kv_credentials(kv_rows: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """从同一配置/代码片段的键值对中配对应用账号与口令（支持同前缀与唯一裸 USER/PASS）。"""
    users_by_prefix: dict[str, list[str]] = {}
    passes_by_prefix: dict[str, list[str]] = {}
    prefix_order: list[str] = []
    for raw_k, raw_v in kv_rows:
        classified = _classify_app_cred_key(raw_k)
        if classified is None:
            continue
        pref, role = classified
        vs = str(raw_v or "").strip()
        if not _valid_cred_pair_component(vs, role=role):
            continue
        if pref not in prefix_order:
            prefix_order.append(pref)
        bucket = users_by_prefix.setdefault(pref, []) if role == "user" else passes_by_prefix.setdefault(pref, [])
        if vs not in bucket:
            bucket.append(vs)

    pairs: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for pref in prefix_order:
        u_list = users_by_prefix.get(pref) or []
        p_list = passes_by_prefix.get(pref) or []
        if not u_list or not p_list:
            continue
        if pref == "" and (len(u_list) != 1 or len(p_list) != 1):
            continue
        cand = (u_list[0], p_list[0])
        if cand not in seen_pairs:
            seen_pairs.add(cand)
            pairs.append(cand)
    return pairs


def extract_leaked_facts(
    body: str,
    *,
    source_url: str = "",
    target_origin: str = "",
    decode_base64: bool = False,
) -> dict:
    """从黑盒获取的配置/源码/JS/备份片段提取同源秘密、隐藏路由、角色枚举、鉴权头与过滤规则。"""
    result = {
        "secrets": [],
        "routes": [],
        "role_enums": [],
        "auth_headers": [],
        "filter_clues": [],
        "observed_params": [],
    }
    if not isinstance(body, str) or not body.strip():
        return result
    norm_origin = contracts.url_origin(target_origin or source_url)
    capped = body[:MAX_ARTIFACT_BYTES]
    segments = [capped] + (_decode_b64_printable_segments(capped) if decode_base64 else [])

    seen_secrets: set[tuple[str, str, str]] = set()
    seen_routes: set[tuple[str, str]] = set()
    roles: list[str] = []
    headers_raw: list[str] = []
    params_raw: list[str] = []
    filter_clues: list[dict] = []

    def _push_secret(name: str, val: str, explicit_kind: str = "", *, meta: dict | None = None) -> None:
        ns = str(name or "").strip()[:80]
        vs = str(val or "").strip()
        ek = str(explicit_kind or "").strip()
        if not ns or not vs or len(vs) < 4 or len(vs) > 4096:
            return
        sig = (ek, ns, vs)
        if sig in seen_secrets or len(result["secrets"]) >= 24:
            return
        seen_secrets.add(sig)
        entry: dict = {"name": ns, "value": vs, "kind": ek}
        if isinstance(meta, dict) and meta:
            entry["meta"] = dict(meta)
        result["secrets"].append(entry)

    def _push_route(method: str, raw_path: str, *, req_ct: str = "", q_params=(), b_params=()) -> None:
        if not norm_origin or len(result["routes"]) >= 32:
            return
        p = str(raw_path or "").strip()
        if not p:
            return
        if p.startswith(("http://", "https://")):
            if contracts.url_origin(p) != norm_origin:
                return
            sp = urllib.parse.urlsplit(p)
            p = sp.path + (("?" + sp.query) if sp.query else "")
        elif not p.startswith("/"):
            p = "/" + p.lstrip("^").rstrip("$")
        if len(p) > 160 or any(ch.isspace() for ch in p):
            return
        sp = urllib.parse.urlsplit(p)
        clean_path = sp.path or "/"
        if contracts.STATIC_EXT_RE.search(clean_path):
            return
        m_up = str(method or "GET").strip().upper()
        if m_up not in contracts.HTTP_METHODS:
            m_up = "GET"
        full_u = norm_origin.rstrip("/") + clean_path + (("?" + sp.query) if sp.query else "")
        sig = (m_up, full_u)
        if sig in seen_routes:
            return
        seen_routes.add(sig)
        q_keys = list(q_params or ()) + contracts.extract_named_query_keys(sp.query)
        result["routes"].append({
            "url": full_u,
            "declared_path": clean_path,
            "method": m_up,
            "request_content_type": str(req_ct or ""),
            "query_params": contracts.sanitize_param_names(q_keys),
            "body_params": contracts.sanitize_param_names(b_params) if m_up in contracts.WRITE_METHODS else [],
        })

    for seg in segments:
        # 秘密提取（配置/代码赋值账密/连接串/凭据 URL/PEM 私钥/JS 凭据）
        env_kvs: list[tuple[str, str]] = []
        for em in _ENV_LINE_RE.finditer(seg):
            ek = em.group(1)
            ev = em.group(2) or em.group(3) or em.group(4) or ""
            env_kvs.append((ek, ev))
        for u_val, p_val in _pair_kv_credentials(env_kvs):
            _push_secret(u_val, p_val, "credential_pair", meta={"username": u_val})
        code_kvs: list[tuple[str, str]] = []
        for ckm in _CODE_KV_ASSIGN_RE.finditer(seg):
            ck_name = ckm.group("name") or ckm.group("qname") or ""
            ck_val = ckm.group("val") or ""
            code_kvs.append((ck_name, ck_val))
        for u_val, p_val in _pair_kv_credentials(code_kvs):
            _push_secret(u_val, p_val, "credential_pair", meta={"username": u_val})

        for ek, ev in env_kvs:
            if _SECRET_KEY_NAME_RE.search(ek):
                ek_kind = "cookie_token" if re.search(r"(?i)cookie[_-]?token", ek) else ""
                _push_secret(ek, ev, ek_kind)
            elif ev.startswith(("/", "http://", "https://")) and norm_origin:
                _push_route("GET", ev)
        for cm in _CODE_SECRET_ASSIGN_RE.finditer(seg):
            ck = cm.group("name") or cm.group("qname") or ""
            cv = cm.group("val") or ""
            if _SECRET_KEY_NAME_RE.search(ck):
                ck_kind = "cookie_token" if re.search(r"(?i)cookie[_-]?token", ck) else ""
                _push_secret(ck, cv, ck_kind)
        for um in _CONN_URI_RE.finditer(seg):
            _push_secret("connection_string", um.group(0), "secret")
        for gm in _GIT_CRED_URL_RE.finditer(seg):
            g_user = str(gm.group(1) or "").strip()
            g_pass = str(gm.group(2) or "").strip()
            if (
                _valid_cred_pair_component(g_user, role="user")
                and _valid_cred_pair_component(g_pass, role="pass")
            ):
                _push_secret(g_user, g_pass, "credential_pair", meta={"username": g_user})
        for pm in _PEM_KEY_RE.finditer(seg):
            _push_secret("private_key", pm.group(0), "private_key")
        if _jsa is not None and ("function" in seg or "const " in seg or "axios" in seg or "fetch(" in seg or "window." in seg):
            try:
                js_res = _jsa._analyze_js(seg[:200_000], file_hint=source_url)
                if isinstance(js_res, dict):
                    for jc in (js_res.get("credentials") or ()):
                        if not isinstance(jc, dict):
                            continue
                        jkind = str(jc.get("kind") or "")
                        jval = str(jc.get("value") or jc.get("password") or "")
                        jname = str(jc.get("username") or jkind or "js_secret")
                        if jval:
                            if (
                                jkind in ("username_password", "service_key_pair")
                                and isinstance(jc.get("username"), str)
                                and _valid_cred_pair_component(jc["username"], role="user")
                                and _valid_cred_pair_component(jval, role="pass")
                            ):
                                ju = jc["username"].strip()
                                _push_secret(ju, jval, "credential_pair", meta={"username": ju})
                            elif jkind == "private_key":
                                _push_secret(jname, jval, "private_key")
                            else:
                                _push_secret(jname, jval, jkind)
                    for jr in (js_res.get("routes") or ()):
                        if isinstance(jr, dict) and jr.get("path"):
                            _push_route(
                                str(jr.get("method") or "GET"),
                                str(jr["path"]),
                                req_ct=str(jr.get("content_type") or ""),
                                b_params=(jr.get("body_params") or ()),
                            )
            except Exception:                                     # noqa: BLE001
                pass

        # 隐藏后端路由提取
        for dm in _DECORATOR_METHODS_ROUTE_RE.finditer(seg):
            rpath, rmethods = dm.group(1), dm.group(2) or ""
            verbs = re.findall(r"(GET|POST|PUT|PATCH|DELETE)", rmethods, re.I) or ["GET"]
            for vb in verbs[:3]:
                _push_route(vb, rpath)
        for vm in _VERB_ROUTE_RE.finditer(seg):
            _push_route(vm.group(1), vm.group(2))
        for sm in _SPRING_MAPPING_RE.finditer(seg):
            kind = sm.group(1).upper()
            vb = "GET" if kind == "REQUEST" else kind
            _push_route(vb, sm.group(2))
        for gm in _GO_HANDLE_RE.finditer(seg):
            _push_route(gm.group(1) or "GET", gm.group(2))
        for djm in _DJANGO_PATH_RE.finditer(seg):
            raw_dp = djm.group(1).strip("/")
            if raw_dp and ("/" in raw_dp or raw_dp.startswith(("api", "internal", "admin", "v1", "v2"))):
                _push_route("GET", "/" + raw_dp)
        for phm in _PHP_URI_ROUTE_RE.finditer(seg):
            _push_route("GET", phm.group(1) or phm.group(2) or "")

        # 角色枚举、鉴权头、输入过滤规则、请求参数名
        for rlm in _ROLE_LIST_RE.finditer(seg):
            raw_list_str = rlm.group(1) or rlm.group(2) or ""
            for tok in re.findall(r"[\"\']([A-Za-z][A-Za-z0-9_:-]{1,31})[\"\']", raw_list_str):
                if tok.lower() not in _ROLE_STOPWORDS:
                    roles.append(tok)
        for rcm in _ROLE_CMP_RE.finditer(seg):
            tok = rcm.group(1)
            if tok.lower() not in _ROLE_STOPWORDS:
                roles.append(tok)
        for hm in _CODE_HEADER_READ_RE.finditer(seg):
            hname = hm.group(1) or _normalize_server_header_name(hm.group(2) or "")
            if hname:
                headers_raw.append(hname)
        for fm in _FILTER_REGEX_RE.finditer(seg):
            pat = (fm.group(1) or fm.group(2) or fm.group(3) or "").strip()
            if pat and len(filter_clues) < 8:
                filter_clues.append({"kind": "input_filter", "detail": pat[:96]})
        for pm in _SRC_PARAM_RE.finditer(seg):
            pname = pm.group(1) or pm.group(2) or pm.group(3) or pm.group(4)
            if pname:
                params_raw.append(pname)

    result["role_enums"] = list(dict.fromkeys(roles))[:16]
    result["auth_headers"] = contracts.sanitize_header_names(headers_raw, max_items=12)
    result["observed_params"] = contracts.sanitize_param_names(params_raw, max_items=32)
    result["filter_clues"] = filter_clues
    return result


def parse_git_index(raw: bytes | bytearray | memoryview) -> list[dict]:
    """纯 Python 解析 .git/index（v2/v3 二进制条目）；畸形/不支持的版本 fail-closed 返回空列表。"""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        return []
    data = bytes(raw)
    if len(data) < 12 or data[:4] != b"DIRC":
        return []
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3) or count > GIT_MAX_INDEX_ENTRIES:
        return []
    if count == 0:
        return []
    if count * 64 > len(data) - 12:
        return []
    out: list[dict] = []
    offset = 12
    for _ in range(count):
        if offset + 62 > len(data):
            return []
        mode = struct.unpack(">I", data[offset + 24:offset + 28])[0]
        size = struct.unpack(">I", data[offset + 36:offset + 40])[0]
        oid = data[offset + 40:offset + 60].hex()
        flags = struct.unpack(">H", data[offset + 60:offset + 62])[0]
        extended = bool(flags & 0x4000)
        if extended and version < 3:
            return []
        hdr_len = 64 if extended else 62
        if offset + hdr_len > len(data):
            return []
        name_len = flags & 0x0FFF
        name_start = offset + hdr_len
        if name_len == 0x0FFF:
            nul_at = data.find(b"\x00", name_start, min(len(data), name_start + 4096))
            if nul_at < 0:
                return []
            path_bytes = data[name_start:nul_at]
            path_end = nul_at + 1
        else:
            path_end = name_start + name_len
            if path_end > len(data):
                return []
            path_bytes = data[name_start:path_end]
        entry_len = ((hdr_len + len(path_bytes) + 1 + 7) // 8) * 8
        entry_end = offset + entry_len
        if entry_end > len(data) or path_end > entry_end:
            return []
        if any(data[path_end:entry_end]):
            return []
        if path_bytes and b"\x00" not in path_bytes:
            try:
                path = path_bytes.decode("utf-8")
            except UnicodeDecodeError:
                path = ""
            if path:
                out.append({"path": path, "oid": oid, "mode": mode, "size": size})
        offset = entry_end
    return out


def _parse_git_object_header(raw: bytes) -> tuple[str, bytes] | None:
    if not isinstance(raw, bytes) or not raw:
        return None
    nul_at = raw.find(b"\x00")
    if nul_at <= 0 or nul_at > 64:
        return None
    header = raw[:nul_at]
    parts = header.split(b" ")
    if len(parts) != 2 or parts[0] not in (b"blob", b"tree", b"commit", b"tag"):
        return None
    size_part = parts[1]
    if not size_part or not size_part.isdigit() or len(size_part) > 12:
        return None
    try:
        declared = int(size_part)
    except ValueError:
        return None
    content = raw[nul_at + 1:]
    if declared != len(content):
        return None
    return parts[0].decode("ascii"), content


def decompress_git_object(
    compressed: bytes | bytearray | memoryview,
    *,
    expected_oid: str = "",
    max_bytes: int = GIT_MAX_TOTAL_DECOMPRESSED_BYTES,
    max_ratio: float = GIT_MAX_DECOMPRESS_RATIO,
) -> tuple[str, bytes] | None:
    """内存级安全解压单个 git 松散对象：限制膨胀比/输出上限/流完整性/SHA-1 校验。"""
    if not isinstance(compressed, (bytes, bytearray, memoryview)):
        return None
    raw = bytes(compressed)
    if not raw or max_bytes <= 0 or max_ratio <= 0:
        return None
    hard_limit = min(int(max_bytes), int(len(raw) * float(max_ratio)))
    if hard_limit <= 0:
        return None
    try:
        dobj = zlib.decompressobj()
        out = dobj.decompress(raw, hard_limit + 1)
    except zlib.error:
        return None
    if len(out) > hard_limit or not dobj.eof or dobj.unconsumed_tail or dobj.unused_data:
        return None
    parsed = _parse_git_object_header(out)
    if parsed is None:
        return None
    if expected_oid:
        want = str(expected_oid).strip().lower()
        if len(want) == 40 and hashlib.sha1(out).hexdigest() != want:
            return None
    return parsed


def _derive_git_repo_root(source_url: str, target_origin: str) -> tuple[str, str] | None:
    """从已确认可达的 .git/HEAD 或 .git/index URL 推导严格同源 repo/.git 根地址。"""
    if not isinstance(source_url, str) or not isinstance(target_origin, str):
        return None
    norm_target = contracts.url_origin(target_origin)
    norm_source = contracts.url_origin(source_url)
    if not norm_target or not norm_source or norm_source != norm_target:
        return None
    try:
        path = urllib.parse.urlsplit(source_url).path or ""
    except ValueError:
        return None
    low = path.lower()
    if low.endswith("/.git/head"):
        prefix = path[:-len("/.git/head")]
        kind = "head"
    elif low.endswith("/.git/index"):
        prefix = path[:-len("/.git/index")]
        kind = "index"
    else:
        return None
    if ("\\" in prefix or "%2e" in prefix.lower() or "%2f" in prefix.lower()
            or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in prefix)):
        return None
    if prefix and not prefix.startswith("/"):
        return None
    if any(seg in (".", "..") for seg in prefix.split("/") if seg):
        return None
    repo_url = norm_target.rstrip("/") + prefix.rstrip("/") + "/.git"
    if contracts.url_origin(repo_url) != norm_target:
        return None
    return repo_url, kind


def _git_trigger_kind(body: str, source_url: str) -> str:
    """识别 L0/L2 已通过 HTTP 确认可达的 .git/HEAD（ref: refs/...）或 .git/index（DIRC）证据。"""
    if not isinstance(body, str) or not isinstance(source_url, str):
        return ""
    try:
        path = urllib.parse.urlsplit(source_url).path or ""
    except ValueError:
        return ""
    low = path.lower()
    if low.endswith("/.git/head"):
        return "head" if _GIT_HEAD_REF_RE.search(body[:4096]) else ""
    if low.endswith("/.git/index"):
        return "index" if body.lstrip("\ufeff")[:4] == "DIRC" else ""
    return ""


def _default_git_http_fetcher(url: str, max_bytes: int) -> tuple[int | None, bytes]:
    """L2 兜底二进制流式有界只读抓取（stream=True 逐块限长防大响应占满内存，复用 scope 与生存护栏）。"""
    resp = None
    try:
        import tools as _tools
        _tools.check_scope(url)
        limit = max(1, int(max_bytes or GIT_MAX_FILE_BYTES))
        resp = _tools._request_for(
            "GET", url, anonymous=True, timeout=8, allow_redirects=False, stream=True,
        )
        status = getattr(resp, "status_code", None)
        clen_hdr = (getattr(resp, "headers", None) or {}).get("Content-Length")
        if clen_hdr is not None:
            try:
                if int(str(clen_hdr).strip()) > limit:
                    return status, b""
            except (TypeError, ValueError):
                pass
        iter_fn = getattr(resp, "iter_content", None)
        if callable(iter_fn):
            chunks: list[bytes] = []
            total = 0
            for chunk in iter_fn(chunk_size=65536):
                if not chunk:
                    continue
                b_chunk = chunk if isinstance(chunk, (bytes, bytearray)) else str(chunk).encode("latin-1", "ignore")
                total += len(b_chunk)
                if total > limit:
                    return status, b""
                chunks.append(bytes(b_chunk))
            return status, b"".join(chunks)
        raw = getattr(resp, "content", None)
        if not isinstance(raw, (bytes, bytearray)):
            txt = getattr(resp, "text", "") or ""
            raw = txt.encode("latin-1", "ignore") if isinstance(txt, str) else b""
        raw = bytes(raw)
        if len(raw) > limit:
            return status, b""
        return status, raw
    except Exception:                                             # noqa: BLE001
        return None, b""
    finally:
        try:
            if resp is not None:
                resp.close()
        except Exception:                                         # noqa: BLE001
            pass


def _persist_ingested_summary(
    rundir: str | None,
    norm_target: str,
    summary: dict,
    secrets: list,
    *,
    source_ref: str = "",
    source_task_id: str = "",
) -> None:
    """同一安全边界落盘：秘密进 0o600 derived_artifacts，结构事实进 0o600 site_blackboard。"""
    if not rundir or not isinstance(rundir, str) or not isinstance(summary, dict):
        return
    import state as _state

    for sec in secrets or ():
        if not isinstance(sec, dict):
            continue
        val = str(sec.get("value") or "").strip()
        name = str(sec.get("name") or "").strip()
        if not val or not name or _state.is_derived_placeholder_value(val):
            continue
        explicit_kind = str(sec.get("kind") or "").strip().lower()
        if explicit_kind in _PRESERVED_EXPLICIT_KINDS:
            kind = explicit_kind
        else:
            kind = _state.classify_derived_artifact_kind(name, val) or explicit_kind or "secret"
        if kind not in _ALLOWED_DERIVED_KINDS:
            kind = "secret"
        art_payload: dict = {
            "kind": kind,
            "name": name[:80],
            "value": val,
            "origin": norm_target,
            "source_ref": str(source_ref or "")[:200],
            "source_task_id": str(source_task_id or "")[:64],
        }
        if isinstance(sec.get("meta"), dict) and sec["meta"]:
            art_payload["meta"] = dict(sec["meta"])
        try:
            rec = _state.record_derived_artifact(
                rundir,
                art_payload,
                target_origin=norm_target,
            )
            summary["secrets_recorded"] = int(summary.get("secrets_recorded") or 0) + 1
            summary.setdefault("derived_records", []).append(rec)
        except Exception:                                         # noqa: BLE001
            continue

    all_routes = []
    for r in (
        list(summary.get("routes") or ())
        + list(summary.get("openapi_endpoints") or ())[:16]
        + list(summary.get("graphql_endpoints") or ())[:16]
    ):
        if isinstance(r, dict) and r.get("url"):
            all_routes.append({
                "url": str(r["url"]),
                "method": str(r.get("method") or "GET").upper(),
                "request_content_type": str(r.get("request_content_type") or ""),
                "query_params": list(r.get("query_params") or ()),
                "body_params": list(r.get("body_params") or ()),
                "path_params": list(r.get("path_params") or ()),
                "param_types": dict(r.get("param_types") or {}),
                "file_fields": list(r.get("file_fields") or ()),
                "has_file_input": bool(r.get("has_file_input") or r.get("file_fields")),
                "graphql_op": r.get("graphql_op") if isinstance(r.get("graphql_op"), dict) else None,
                "body_skeleton": r.get("body_skeleton"),
                "body_leaf_pointers": list(r.get("body_leaf_pointers") or ()),
                "source_ref": str(source_ref or "")[:200],
            })
    clues_with_ref = [
        {"kind": c["kind"], "detail": c["detail"], "source_ref": str(source_ref or "")[:200]}
        for c in (summary.get("filter_clues") or ())
        if isinstance(c, dict) and c.get("kind") and c.get("detail")
    ]
    if any((
        summary.get("role_enums"),
        summary.get("auth_headers"),
        all_routes,
        summary.get("observed_params"),
        clues_with_ref,
    )):
        _state.update_site_blackboard(
            rundir,
            norm_target,
            {
                "role_enums": summary.get("role_enums") or [],
                "auth_headers": summary.get("auth_headers") or [],
                "discovered_routes": all_routes,
                "observed_params": summary.get("observed_params") or [],
                "structural_clues": clues_with_ref,
            },
        )

    get_urls = [
        r["url"] for r in all_routes
        if r.get("method") == "GET"
        and not contracts.has_placeholders(r["url"])
        and contracts.url_origin(r["url"]) == norm_target
    ][:24]
    if get_urls:
        try:
            _state.update(
                rundir,
                "l2_discovered",
                lambda cur, _u=get_urls: sorted(
                    {str(x) for x in (cur or ()) if isinstance(x, str) and x} | set(_u)
                ),
                default=[],
            )
        except Exception:                                         # noqa: BLE001
            pass


def ingest_git_exposed_repo(
    source_url: str,
    *,
    target_origin: str,
    http_fetcher=None,
    rundir: str | None = None,
    source_ref: str = "",
    source_task_id: str = "",
    max_requests: int = GIT_MAX_REQUESTS,
) -> dict:
    """黑盒纯内存 .git 索引/对象还原：有界 HTTP GET -> 内存索引解析 -> zlib 安全解压 -> extract_leaked_facts。"""
    summary: dict = {
        "enabled": bool(artifact_ingest_enabled() and git_object_ingest_enabled()),
        "openapi_endpoints": [],
        "graphql_endpoints": [],
        "routes": [],
        "role_enums": [],
        "auth_headers": [],
        "observed_params": [],
        "filter_clues": [],
        "secrets_recorded": 0,
        "derived_records": [],
        "git_ingest": {
            "trigger": "",
            "requests_made": 0,
            "index_entries": 0,
            "candidate_files": 0,
            "objects_fetched": 0,
            "objects_fetch_failed": 0,
            "objects_rejected": 0,
            "files_restored": [],
            "restored_bytes": 0,
            "skipped_reason": "",
        },
    }
    meta = summary["git_ingest"]
    if not summary["enabled"]:
        meta["skipped_reason"] = "disabled"
        return summary
    norm_target = contracts.url_origin(target_origin)
    derived = _derive_git_repo_root(source_url, norm_target)
    if derived is None:
        meta["skipped_reason"] = "cross_origin_or_invalid_source"
        return summary
    repo_url, trigger = derived
    meta["trigger"] = trigger
    rundir_key = None
    if isinstance(rundir, str) and rundir.strip():
        rundir_key = (os.path.abspath(rundir.strip()), repo_url)
        with _INGESTED_GIT_REPOS_LOCK:
            if rundir_key in _INGESTED_GIT_REPOS:
                meta["skipped_reason"] = "already_ingested_for_rundir"
                return summary
    fetcher = http_fetcher if callable(http_fetcher) else _default_git_http_fetcher
    budget = int(max_requests) if isinstance(max_requests, int) and not isinstance(max_requests, bool) else GIT_MAX_REQUESTS
    budget = max(1, min(GIT_MAX_REQUESTS, budget))

    def _fetch_bounded(url: str) -> bytes | None:
        if contracts.url_origin(url) != norm_target:
            return None
        if meta["requests_made"] >= budget:
            return None
        meta["requests_made"] += 1
        try:
            result = fetcher(url, GIT_MAX_FILE_BYTES)
        except Exception:                                         # noqa: BLE001
            return None
        status, raw = None, None
        if isinstance(result, tuple):
            if len(result) == 2:
                status, raw = result
            elif len(result) >= 3:
                status = result[0]
                raw = result[2]
        if isinstance(status, bool) or not isinstance(status, int) or status != 200:
            return None
        if isinstance(raw, (bytes, bytearray, memoryview)):
            data = bytes(raw)
        elif isinstance(raw, str):
            data = raw.encode("latin-1", "ignore")
        else:
            return None
        if not data or len(data) > GIT_MAX_FILE_BYTES:
            return None
        return data

    index_raw = _fetch_bounded(repo_url + "/index")
    if not index_raw or index_raw[:4] != b"DIRC":
        meta["skipped_reason"] = "git_index_unavailable_or_invalid"
        return summary
    entries = parse_git_index(index_raw)
    meta["index_entries"] = len(entries)
    if not entries:
        meta["skipped_reason"] = "invalid_or_empty_git_index"
        return summary

    candidates: list[dict] = []
    seen_oids: set[str] = set()
    for ent in entries:
        path = str(ent.get("path") or "")
        oid = str(ent.get("oid") or "").lower()
        mode = ent.get("mode")
        if not path or len(oid) != 40 or any(ch not in "0123456789abcdef" for ch in oid):
            continue
        if isinstance(mode, int) and (mode & 0o170000) != 0o100000:
            continue
        segs = path.split("/")
        if path.startswith("/") or "\\" in path or any(seg in (".", "..") for seg in segs):
            continue
        if GIT_VENDOR_PATH_RE.search(path):
            continue
        if not (GIT_ENV_FILE_RE.search(path) or GIT_SOURCE_EXT_RE.search(path)):
            continue
        if isinstance(ent.get("size"), int) and ent["size"] > GIT_MAX_TOTAL_DECOMPRESSED_BYTES:
            continue
        if oid in seen_oids:
            continue
        seen_oids.add(oid)
        candidates.append(ent)
    candidates.sort(
        key=lambda item: (
            0 if GIT_ENV_FILE_RE.search(str(item.get("path") or ""))
            else (1 if _GIT_PRIORITY_PATH_RE.search(str(item.get("path") or "")) else 2),
            str(item.get("path") or ""),
        )
    )
    meta["candidate_files"] = len(candidates)

    source_texts: list[str] = []
    restored_total = 0
    for ent in candidates:
        if meta["requests_made"] >= budget or restored_total >= GIT_MAX_TOTAL_DECOMPRESSED_BYTES:
            break
        oid = str(ent["oid"]).lower()
        obj_url = f"{repo_url}/objects/{oid[:2]}/{oid[2:]}"
        compressed = _fetch_bounded(obj_url)
        if not compressed:
            meta["objects_fetch_failed"] += 1
            continue
        meta["objects_fetched"] += 1
        remaining = GIT_MAX_TOTAL_DECOMPRESSED_BYTES - restored_total
        parsed = decompress_git_object(
            compressed,
            expected_oid=oid,
            max_bytes=remaining,
            max_ratio=GIT_MAX_DECOMPRESS_RATIO,
        )
        if parsed is None or parsed[0] != "blob":
            meta["objects_rejected"] += 1
            continue
        content = parsed[1]
        if not content or b"\x00" in content:
            meta["objects_rejected"] += 1
            continue
        text = content.decode("utf-8", errors="replace")
        printable = sum(1 for ch in text[:8192] if ch.isprintable() or ch in "\r\n\t")
        if not text or printable / max(1, len(text[:8192])) < 0.75:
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
    joined = "\n".join(source_texts)[:MAX_ARTIFACT_BYTES]
    facts = extract_leaked_facts(
        joined,
        source_url=source_url,
        target_origin=norm_target,
        decode_base64=False,
    )
    summary["routes"] = facts["routes"]
    summary["role_enums"] = facts["role_enums"]
    summary["auth_headers"] = facts["auth_headers"]
    summary["observed_params"] = facts["observed_params"]
    summary["filter_clues"] = facts["filter_clues"]
    _persist_ingested_summary(
        rundir,
        norm_target,
        summary,
        facts["secrets"],
        source_ref=source_ref or f"git:{repo_url}",
        source_task_id=source_task_id,
    )
    return summary


def _merge_ingested_summary(dst: dict, src: dict) -> None:
    """合并 git 等子采集摘要到主摘要，保持去重与字段透传。"""
    if not isinstance(dst, dict) or not isinstance(src, dict):
        return
    for key in ("openapi_endpoints", "graphql_endpoints"):
        cur_list = dst.get(key) if isinstance(dst.get(key), list) else []
        seen = {
            (e.get("method"), e.get("url"))
            for e in cur_list if isinstance(e, dict)
        }
        for item in src.get(key) or ():
            if not isinstance(item, dict):
                continue
            sig = (item.get("method"), item.get("url"))
            if sig not in seen:
                seen.add(sig)
                cur_list.append(item)
        dst[key] = cur_list
    for key in ("routes", "filter_clues", "role_enums", "auth_headers", "observed_params"):
        cur_list = dst.get(key) if isinstance(dst.get(key), list) else []
        seen_sigs = {json.dumps(x, sort_keys=True, ensure_ascii=False, default=str) for x in cur_list}
        for item in src.get(key) or ():
            sig = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                cur_list.append(item)
        dst[key] = cur_list
    dst["secrets_recorded"] = int(dst.get("secrets_recorded") or 0) + int(src.get("secrets_recorded") or 0)
    cur_recs = dst.get("derived_records") if isinstance(dst.get("derived_records"), list) else []
    seen_rec = {
        (r.get("kind"), r.get("name"), r.get("fingerprint"))
        for r in cur_recs if isinstance(r, dict)
    }
    for rec in src.get("derived_records") or ():
        if not isinstance(rec, dict):
            continue
        sig = (rec.get("kind"), rec.get("name"), rec.get("fingerprint"))
        if sig not in seen_rec:
            seen_rec.add(sig)
            cur_recs.append(rec)
    dst["derived_records"] = cur_recs


def ingest_leaked_artifact(
    body: str,
    *,
    source_url: str,
    target_origin: str,
    rundir: str | None = None,
    source_ref: str = "",
    source_task_id: str = "",
    decode_base64: bool = False,
    http_fetcher=None,
) -> dict:
    """单一真相源入库：解析同源黑盒响应产物并按安全边界分流写入 derived_artifacts / site_blackboard / l2_discovered。"""
    summary = {
        "enabled": artifact_ingest_enabled(),
        "openapi_endpoints": [],
        "graphql_endpoints": [],
        "routes": [],
        "role_enums": [],
        "auth_headers": [],
        "observed_params": [],
        "filter_clues": [],
        "secrets_recorded": 0,
        "derived_records": [],
    }
    if not summary["enabled"] or not isinstance(body, str) or not body.strip():
        return summary
    norm_target = contracts.url_origin(target_origin)
    norm_source = contracts.url_origin(source_url) if source_url else norm_target
    if not norm_target or norm_source != norm_target:
        summary["skipped_reason"] = "cross_origin_or_invalid_target"
        return summary

    openapi_eps = parse_openapi_document(body, norm_target)
    graphql_eps = parse_graphql_introspection(body, source_url or (norm_target + "/graphql")) if not openapi_eps else []
    facts = extract_leaked_facts(
        body,
        source_url=source_url,
        target_origin=norm_target,
        decode_base64=bool(decode_base64),
    )

    summary["openapi_endpoints"] = openapi_eps
    summary["graphql_endpoints"] = graphql_eps
    summary["routes"] = facts["routes"]
    summary["role_enums"] = facts["role_enums"]
    summary["auth_headers"] = facts["auth_headers"]
    summary["observed_params"] = facts["observed_params"]
    summary["filter_clues"] = facts["filter_clues"]

    for ep in openapi_eps + graphql_eps:
        for h in (ep.get("header_params") or ()):
            if h not in summary["auth_headers"] and len(summary["auth_headers"]) < 12:
                summary["auth_headers"].append(h)
        for pk in ("query_params", "body_params"):
            for pn in (ep.get(pk) or ()):
                if pn not in summary["observed_params"] and len(summary["observed_params"]) < 48:
                    summary["observed_params"].append(pn)

    _persist_ingested_summary(
        rundir,
        norm_target,
        summary,
        facts["secrets"],
        source_ref=source_ref,
        source_task_id=source_task_id,
    )

    if (_git_trigger_kind(body, source_url) and artifact_ingest_enabled()
            and git_object_ingest_enabled()):
        git_sum = ingest_git_exposed_repo(
            source_url,
            target_origin=norm_target,
            http_fetcher=http_fetcher,
            rundir=rundir if isinstance(rundir, str) else None,
            source_ref=source_ref,
            source_task_id=source_task_id,
        )
        if isinstance(git_sum, dict):
            summary["git_ingest"] = git_sum.get("git_ingest") if isinstance(git_sum.get("git_ingest"), dict) else {}
            _merge_ingested_summary(summary, git_sum)

    return summary
