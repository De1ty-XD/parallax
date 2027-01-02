#!/usr/bin/env python3
"""通用的请求、审计记录与基线输入条件检查工具。"""
import fcntl
import json
import os
import re
import time

AUDIT_HEAD_LIMIT = 2000
PREFLIGHT_BLOCKERS = (
    "route_not_found", "method_not_allowed", "auth_unavailable", "no_assertion_for_kind",
    "no_ownership_field", "no_readback_surface", "no_baseline", "baseline_unavailable_for_write_method",
    "state_change_missing_identity", "state_change_missing_invariant",
)

def _empty_result():
    return {"ok": False, "error": None, "status": None, "headers": {},
            "body": "", "elapsed_ms": 0, "request": {"method": "", "url": "", "body": None}}

def _audit(result, path, *, return_line=False, tool="http_request", event="tool_call", extra=None):
    """将 harness 请求或观测追加进 jsonl 审计流（格式与 mvp/agent.py 的 tool_call 一致）。"""
    if not path:
        return None
    try:
        req = result.get("request") or {}
        body = str(result.get("body") or "")
        ok_val = bool(result.get("ok")) and (result.get("status") is not None or event != "tool_call" or tool != "http_request")
        args_s = json.dumps({"method": req.get("method"), "url": req.get("url"), "body": req.get("body")}, ensure_ascii=False)[:8000]
        rec = {
            "event": event, "ts": time.time(), "round": 0, "tool": tool, "args": args_s, "args_truncated": False,
            "method": req.get("method"), "url": req.get("url"), "seconds": round((result.get("elapsed_ms") or 0) / 1000.0, 3),
            "ok": ok_val, "result_head": body[:AUDIT_HEAD_LIMIT], "response_truncated": len(body) > AUDIT_HEAD_LIMIT, "source": "harness",
        }
        if d := os.path.dirname(path):
            os.makedirs(d, exist_ok=True)
        if return_line:
            rec.update(identity_used=result.get("identity_used"), status=result.get("status"))
        if isinstance(extra, dict):
            rec.update({k: v for k, v in extra.items() if v is not None and k not in rec})
        with open(path, "a+b" if return_line else "ab") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            line = None
            if return_line:
                fh.seek(0)
                line, previous = 1, b""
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
    """经共享请求入口读取并审计；根 / 保留正文，其他 pointer 选取子树。"""
    result = _empty_result()
    result["request"].update(method="GET", url=url)
    if identity is not None:
        result["identity_used"] = identity
    body = None
    try:
        import tools
        from evidence_assert import _json_pointer
        resp = tools._request_for("GET", url, identity=identity, timeout=10, allow_redirects=False)
        result.update(ok=True, status=resp.status_code, body=resp.text, headers=dict(resp.headers),
                      identity_used=getattr(resp, "identity_used", identity) or identity)
        if 200 <= resp.status_code < 300:
            parsed = json.loads(resp.text)
            body = resp.text if json_pointer_root == "/" else json.dumps(_json_pointer(parsed, json_pointer_root), ensure_ascii=False)
    except Exception as exc:                                     # noqa: BLE001
        result["error"] = str(exc)
    line_no = _audit(result, audit_path, return_line=return_line)
    return (body, result["status"], line_no) if return_line else (body, result["status"])

def baseline_field_blocker(kind, baseline, owner_re, *, write_readback=False):
    """检查断言所需的基线输入条件，沿用原断言的属主字段正则。"""
    body, status = str(baseline.get("body") or ""), baseline.get("status")
    if kind == "idor" and not (
        owner_re.search(body)
        or re.search(r'"(?:team|team_id|tenant|tenant_id|org|organization|workspace|department|created_by|sub)"\s*:', body, re.I)
    ):
        return "no_ownership_field"
    if kind == "xss":
        ct = str((baseline.get("headers") or {}).get("content-type", "")).lower()
        if not ("html" in ct or bool(re.search(r"<(?:!doctype\s+html|html|head|body)\b", body, re.I))) and not write_readback:
            return "no_readback_surface"
    if kind == "sqli" and not (isinstance(status, int) and 200 <= status < 300):
        return "no_baseline"
    return None
