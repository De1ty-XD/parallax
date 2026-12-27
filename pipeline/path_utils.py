#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通用纯标准库路径归一与文本/JSON 值路径提取工具（不依赖 eval/）。"""
import os
import re
import sys
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import contracts  # noqa: E402

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_NUM_RE = re.compile(r"^\d+$")
_TPL_RE = re.compile(r"^[<{:\[]([A-Za-z_][A-Za-z0-9_]*)[>}\]]$")
_PATH_RE = re.compile(
    r"(?<![\w/<])(?:/(?:<[A-Za-z_][A-Za-z0-9_]*>|[A-Za-z0-9_\-.{}:%]+))+|(?<![\w/<])/(?![A-Za-z0-9_\-.{}:%<>/])"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>)\\]*")
_XML_NS_ATTR_RE = re.compile(
    r"""\b(?:xmlns(?::[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.-]+:(?:schemaLocation|noNamespaceSchemaLocation))"""
    r"""\s*=\s*(?:"[^"]*"|'[^']*')""",
    re.I,
)


def canonical_path(raw) -> str:
    """把任意写法归一成可比较的规范路径。抽不出路径返回 ""。"""
    if not isinstance(raw, str):
        return ""
    s = raw.strip().strip("\"'`,;()[]")
    if not s:
        return ""
    if "://" in s:
        try:
            s = urllib.parse.urlparse(s).path or "/"
        except Exception:
            return ""
    s = s.split("#", 1)[0].split("?", 1)[0]
    if not s.startswith("/"):
        return ""
    segs = []
    for seg in s.split("/"):
        if seg == "":
            continue
        if _NUM_RE.match(seg) or _UUID_RE.match(seg):
            segs.append("<id>")
            continue
        m = _TPL_RE.match(seg)
        if m:
            segs.append("<id>")
            continue
        if seg.startswith(":") and len(seg) > 1:
            segs.append("<id>")
            continue
        segs.append(seg.lower())
    return "/" + "/".join(segs)


def paths_from_value(value, limit=24, *, allowed_origin=None):
    """从一个字段值里抽出全部规范路径（剥离 XML 命名空间/Schema 声明；设置 allowed_origin 时忽略跨源 URL）。"""
    found = []
    if isinstance(value, (list, tuple)):
        for v in value[:limit]:
            found.extend(paths_from_value(v, limit, allowed_origin=allowed_origin))
        return found
    if isinstance(value, dict):
        for v in list(value.values())[:limit]:
            found.extend(paths_from_value(v, limit, allowed_origin=allowed_origin))
        return found
    if not isinstance(value, str):
        return found
    has_origin_filter = allowed_origin is not None
    want_origin = contracts.url_origin(str(allowed_origin)) if has_origin_filter else None
    text = _XML_NS_ATTR_RE.sub(" ", value[:4000])
    for u in _URL_RE.findall(text):
        if has_origin_filter and (not want_origin or contracts.url_origin(u) != want_origin):
            continue
        c = canonical_path(u)
        if c:
            found.append(c)
    stripped = _URL_RE.sub(" ", text)
    for m in _PATH_RE.findall(stripped):
        c = canonical_path(m)
        if c:
            found.append(c)
    out, seen = [], set()
    for c in found:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out
