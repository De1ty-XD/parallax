#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通用的请求、比较与结果汇总工具。

这里只负责发送请求、保留原始响应和执行调用方指定的比较；
不决定发送什么内容，也不判断结果意味着什么。
"""
import fcntl
import json
import os
import re
import time


AUDIT_HEAD_LIMIT = 2000


def _empty_result():
    """生成尚未获得响应时的统一结果结构。"""
    return {
        "ok": False,
        "error": None,
        "status": None,
        "headers": {},
        "body": "",
        "elapsed_ms": 0,
        "request": {"method": "", "url": "", "body": None},
    }


def _audit(result, path, *, return_line=False, tool="http_request", event="tool_call", extra=None):
    """把一次请求或观测追加进 jsonl 审计流（格式与 mvp/agent.py 的 tool_call 一致）。

    只供 harness 自己发的请求或观测使用；模型跑的请求由 agent 自己记。
    """
    if not path:
        return None
    try:
        req = result.get("request") or {}
        body = str(result.get("body") or "")
        ok_val = bool(result.get("ok")) and (
            result.get("status") is not None
            or event != "tool_call"
            or tool != "http_request"
        )
        rec = {
            "event": event,
            "ts": time.time(),
            "round": 0,
            "tool": tool,
            "args": json.dumps({"method": req.get("method"),
                                "url": req.get("url"),
                                "body": req.get("body")},
                               ensure_ascii=False)[:8000],
            "args_truncated": False,
            "method": req.get("method"),
            "url": req.get("url"),
            "seconds": round((result.get("elapsed_ms") or 0) / 1000.0, 3),
            "ok": ok_val,
            "result_head": body[:AUDIT_HEAD_LIMIT],
            "response_truncated": len(body) > AUDIT_HEAD_LIMIT,
            "source": "harness",
        }
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        if return_line:
            rec.update(identity_used=result.get("identity_used"), status=result.get("status"))
        if isinstance(extra, dict):
            for k, v in extra.items():
                if v is not None and k not in rec:
                    rec[k] = v
        with open(path, "a+b" if return_line else "ab") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            line = None
            if return_line:
                fh.seek(0)
                line = 1
                previous = b""
                for previous in fh:
                    line += 1
                if previous and not previous.endswith(b"\n"):
                    fh.write(b"\n")
            fh.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
            fh.flush()
        return line
    except Exception:                                             # noqa: BLE001
        return None


def read_state(audit_path, url, *, identity=None, json_pointer_root="/", return_line=False):
    """经共享请求入口读取并审计；根 / 保留正文，其他 pointer 选取子树。

    identity 为已配置会话的 identity_id；省略时沿用当前执行身份。
    失败保留 HTTP 状态，无响应时状态为 None。
    """
    result = _empty_result()
    result["request"].update(method="GET", url=url)
    if identity is not None:
        result["identity_used"] = identity
    body = None
    try:
        import tools  # noqa: PLC0415
        from evidence_assert import _json_pointer  # noqa: PLC0415

        response = tools._request_for("GET", url, identity=identity,
                                      timeout=10, allow_redirects=False)
        result.update(
            ok=True,
            status=response.status_code,
            body=response.text,
            headers=dict(response.headers),
            identity_used=getattr(response, "identity_used", identity) or identity,
        )
        if 200 <= response.status_code < 300:
            parsed = json.loads(response.text)
            body = (response.text if json_pointer_root == "/" else
                    json.dumps(_json_pointer(parsed, json_pointer_root), ensure_ascii=False))
    except Exception as exc:                                     # noqa: BLE001
        result["error"] = str(exc)
    line_no = _audit(result, audit_path, return_line=return_line)
    if return_line:
        return body, result["status"], line_no
    return body, result["status"]


# 预检产生的 primary_failure 值；全部表示无法评估，不是漏洞发现。
PREFLIGHT_BLOCKERS = (
    "route_not_found", "method_not_allowed", "auth_unavailable",
    "no_assertion_for_kind", "no_ownership_field", "no_readback_surface",
    "no_baseline", "baseline_unavailable_for_write_method",
    # state_change 使用独立预检（不要求同路径 GET）
    "state_change_missing_identity", "state_change_missing_invariant",
)


def baseline_field_blocker(kind, baseline, owner_re, *, write_readback=False):
    """只检查断言所需的输入条件，沿用原断言的属主字段正则。"""
    body = str(baseline.get("body") or "")
    status = baseline.get("status")
    if kind == "idor":
        # 仅认响应正文里的租户/属主字段；仅靠 query 指定租户无法判定记录归属。
        if not (owner_re.search(body) or re.search(
                r'"(?:team|team_id|tenant|tenant_id|org|organization|'
                r'workspace|department|created_by|sub)"\s*:', body, re.I)):
            return "no_ownership_field"
    if kind == "xss":
        headers = baseline.get("headers") or {}
        html = "html" in str(headers.get("content-type", "")).lower()
        html = html or bool(re.search(r"<(?:!doctype\s+html|html|head|body)\b", body, re.I))
        if not html and not write_readback:
            return "no_readback_surface"
    if kind == "sqli" and not (isinstance(status, int) and 200 <= status < 300):
        return "no_baseline"
    return None
