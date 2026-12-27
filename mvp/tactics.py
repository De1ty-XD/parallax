#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端点路径与方法到探测/绕过提示的规则映射（纯字符串匹配，无网络副作用）。
因上游端点身份已剥离查询串，本模块仅基于路径片段与 HTTP 方法匹配；
每条端点至多返回首条命中提示。
"""
from __future__ import annotations

import re

# (路径正则, 方法集合或 None, 提示文本)，按顺序命中即返回。
_RULES = (
    # 命令注入：诊断/执行/维护语义端点（restore 常通过 shell 调用外部工具）。
    (re.compile(r"/(ping|diagnos|exec|run|cmd|command|restore)([/_-]|$)", re.I), None,
     "疑似可执行端点 → 试 ; id 看是否回显 uid=… 输出"),

    # SSRF：服务端代取外部资源；render/preview/thumbnail 亦按此提示（具备断言支持）。
    (re.compile(r"/(fetch|proxy|webhook|callback|import|convert|render"
                r"|preview|thumbnail|screenshot|avatar|ssrf)([/_-]|$)", re.I), None,
     "疑似服务端代取资源 → 试 file:///etc/passwd 或 169.254.169.254 元数据"),

    # 任意文件读取 / 路径穿越。
    (re.compile(r"/(file|download|export|attachment|static|asset|log)s?([/_-]|$)",
                re.I), None,
     "疑似文件读取端点 → 试 ../../../../etc/passwd 路径穿越"),

    # 认证绕过：管理/内部语义路径。
    (re.compile(r"/(admin|internal|debug|manage(ment)?|private|staff|console)([/_-]|$)",
                re.I), None,
     "疑似管理端点 → 去凭据直接试，看是否仍 200 带数据"),

    # 回显型端点：同时提示 XSS 与 SQLi。
    (re.compile(r"/(search|query|comment|message|review|feedback|post|profile"
                r"|chat|note)s?([/_-]|$)", re.I), None,
     "疑似回显端点 → 试单引号看报错，再试 <script> 看是否回显"),

    # IDOR：纯字母资源名 + 数字 ID 末尾；仅对 GET 生效（写操作本就携带目标 ID）。
    (re.compile(r"/[a-zA-Z_-]+/\d+$"), {"GET"},
     "带数字 ID → 换个 ID 测，看是否越权读到他人资源"),
)


def probe_hint(method, path):
    """给一个 (method, path) 返回一句探测提示，没有可靠信号就返回 ""。

    只读路径文本 —— 不读查询串（`build_checklist` 在归一化端点身份时已经
    剥掉了，这层压根看不到）、不读请求体、不读响应。

    纯字符串匹配，没有网络调用、没有副作用，在渲染循环里调用多少次都行。

    `method` 传空字符串 / None 表示"不确定是哪个方法" —— 这时只有
    `methods=None`（不限方法）的规则生效，带方法限制的规则（目前只有 IDOR）
    直接跳过，**不猜**。
    """
    if not isinstance(path, str) or not path:
        return ""
    m = (method or "").strip().upper()
    for pat, methods, hint in _RULES:
        if methods is not None and m not in methods:
            continue
        if pat.search(path):
            return hint
    return ""


# 绕过清单：对 401/405 受阻路径给出请求头/方法覆盖建议（不用于 403 业务鉴权或 500 服务端错误）。
_BYPASS_RULES = (
    # (状态码集合, 路径正则（None=不挑路径形状）, 绕过提示)
    ({401}, None,
     "401 的先试 X-Forwarded-For: 127.0.0.1 或换低权 token"),
    ({405}, None,
     "405 的先试 X-HTTP-Method-Override"),
)


def probe_bypass(status, path, method=None, confirmed=False):
    """给一个"被拦"的 (status, path) 返回一句绕过提示。

    status 不是 401/405 就返回 ""。`method` 与 `confirmed` 保留签名兼容。
    永不抛异常：status 转不成 int、path 不是字符串，都按"没有信号"处理。
    """
    try:
        status = int(status)
    except (TypeError, ValueError):
        return ""
    if status not in (401, 405):
        return ""
    if not isinstance(path, str):
        path = ""
    for statuses, pat, hint in _BYPASS_RULES:
        if status not in statuses:
            continue
        if pat is not None and not pat.search(path):
            continue
        chosen = (hint[1] if confirmed else hint[0]) if isinstance(hint, tuple) else hint
        return chosen.replace("{path}", path) if "{path}" in chosen else chosen
    return ""


def probe_bypass_any(status, paths, preferred=None):
    """同一状态码往往同时拦住好几个端点；上屏要的是"每个状态码最多一行"。

    依次对 paths 里每条路径调用 probe_bypass，返回第一条非空命中。
    一条都不命中就返回 ""（例如 403 纯鉴权拦截没有可信通用手法，保持沉默）。
    """
    if not isinstance(paths, (list, tuple)):
        return ""
    for p in paths:
        if not isinstance(p, str) or not p:
            continue
        hint = probe_bypass(status, p)
        if hint:
            return hint
    return ""


if __name__ == "__main__":                                        # pragma: no cover
    # 快速自检
    _CASES = [
        ("GET", "/api/v2/fetch", "服务端代取资源"),
        ("GET", "/api/v2/ping", "可执行端点"),
        ("GET", "/api/v2/admin/audit", "管理端点"),
        ("GET", "/api/v2/export", "文件读取端点"),
        ("GET", "/api/v2/search", "回显端点"),
        ("GET", "/api/v2/users/7", "带数字 ID"),
        ("PUT", "/api/v2/users/7", ""),
        ("GET", "/api/v2/docs", ""),
        ("GET", "/api/v2/health", ""),
        ("", "/api/v2/fetch", "服务端代取资源"),
        ("GET", "", ""),
        ("GET", None, ""),
    ]
    _fail = 0
    for method, path, expect in _CASES:
        got = probe_hint(method, path)
        ok = (expect in got) if expect else (got == "")
        print(("  ✅" if ok else "  ❌"), repr(method), repr(path), "→", got or "(无)")
        _fail += 0 if ok else 1
    # 绕过清单自检
    _BYPASS_CASES = [
        (401, "/api/users/1", "X-Forwarded-For"),
        (405, "/x", "Method-Override"),
        (200, "/files/x.bak", ""),
        (500, "/files/x.bak", ""),
        (403, "/files/x.bak", ""),
        (403, "/api/users/25", ""),
    ]
    for status, path, expect in _BYPASS_CASES:
        got = probe_bypass(status, path)
        ok = (expect in got) if expect else (got == "")
        print(("  \u2705" if ok else "  \u274c"), status, repr(path), "\u2192", got or "(\u65e0)")
        _fail += 0 if ok else 1

    print("\n全部通过" if not _fail else "\n%d 项失败" % _fail)
    raise SystemExit(1 if _fail else 0)
