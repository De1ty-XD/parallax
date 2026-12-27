#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""将 engagement 数据层接入 agent 主流程的旁路接线层。
覆盖 begin_job / sync_assets / record_findings / end_job 四处；任何失败仅告警不中断作业。
"""

import json
import os
import re

_WARNED = set()


def _warn(where, exc):
    """同一处只警告一次 —— 避免作业里刷几十行同样的错。"""
    key = where
    if key in _WARNED:
        return
    _WARNED.add(key)
    print("  ⚠️ engagement.%s 失败（%s）—— 不影响作业" % (where, type(exc).__name__))


def _host_of(target, recs=None):
    """从 target 或审计日志里取主机（含端口）。"""
    try:
        import urllib.parse
        u = urllib.parse.urlparse(str(target or ""))
        if u.netloc:
            return u.netloc.lower()
    except Exception:                                            # noqa: BLE001
        pass
    return ""


def begin_job(log_path, target, scope_hosts=None, goal="", started_at=None):
    """建/更新这次作业的 job 行。返回 job_id，失败返回 None。"""
    try:
        from engagement import jobs as J
        return J.upsert(log_path, target=str(target or "")[:500],
                        scope=[str(h)[:120] for h in (scope_hosts or [])][:50],
                        goal=str(goal or "")[:800], started_at=started_at)
    except Exception as e:                                       # noqa: BLE001
        _warn("begin_job", e)
        return None


def end_job(log_path, outcome="done", rounds=None):
    """写作业结局。返回是否成功。"""
    try:
        from engagement import jobs as J
        r = J.finish(log_path, outcome=outcome, rounds=rounds)
        return bool(r.get("ok"))
    except Exception as e:                                       # noqa: BLE001
        _warn("end_job", e)
        return False


def _extract_technologies(recs):
    """从 http_request 的 result_head 提取技术栈（Name/version → Name:version，或纯产品名）。"""
    out = set()
    for r in recs or []:
        if r.get("event") != "tool_call" or r.get("tool") != "http_request":
            continue
        head = r.get("result_head") or ""
        if not head:
            continue
        # result_head 可能因截断非合法 JSON，先尝试 JSON 解析再正则兜底。
        vals = {}
        try:
            obj = json.loads(head) if isinstance(head, str) else head
        except Exception:                                        # noqa: BLE001
            obj = None
        if isinstance(obj, dict):
            for key in ("server", "powered_by"):
                vals[key] = str(obj.get(key) or "")
        else:
            for key in ("server", "powered_by"):
                # 闭合引号设为可选，兼容被截断的键值串。
                mm = re.search(r'"%s"\s*:\s*"([^"]*)"?' % key, str(head))
                vals[key] = mm.group(1) if mm else ""
        for key in ("server", "powered_by"):
            val = vals.get(key, "").strip()
            if not val:
                continue
            for chunk in val.split(","):
                for token in chunk.split():
                    token = token.strip()
                    if not token or "/" not in token:
                        # 保留形如产品名的纯标识
                        if 2 <= len(token) <= 40 and token[0].isalpha() \
                                and not token.startswith("http"):
                            out.add(token[:60])
                        continue
                    name, _, ver = token.partition("/")
                    if not name or not name[0].isalpha():
                        continue
                    ver = ver.strip()[:20]
                    out.add(("%s:%s" % (name, ver)) if ver else name)
    return out


def _extract_credentials(recs):
    """从 run_login_probe 记录提取可用用户名；口令不进入本层或数据库。"""
    out = set()
    for r in recs or []:
        if r.get("event") != "tool_call" or r.get("tool") != "run_login_probe":
            continue
        head = r.get("result_head") or ""
        if not head:
            continue
        # result_head 可能截断，JSON 失败时正则兜底
        user, has_found = "", False
        try:
            obj = json.loads(head) if isinstance(head, str) else head
        except Exception:                                        # noqa: BLE001
            obj = None
        if isinstance(obj, dict):
            user = str(obj.get("username") or "").strip()
            has_found = bool(obj.get("found"))
        else:
            mu = re.search(r'"username"\s*:\s*"([^"]*)"', str(head))
            user = mu.group(1).strip() if mu else ""
            # 兼容被截断的数组片段
            has_found = bool(re.search(r'"found"\s*:\s*\[\s*"', str(head)))
        if user and has_found:
            # 仅传用户名，丢弃口令
            out.add(user.split(":", 1)[0].strip()[:80])
    return out


def _extract_subfinder_hosts(recs):
    """从 `run_subfinder` 的记录里提子域。state 用 observed（找到 ≠ 活着）。"""
    out = set()
    for r in recs or []:
        if r.get("event") != "tool_call" or r.get("tool") != "run_subfinder":
            continue
        head = r.get("result_head") or ""
        if not head:
            continue
        # result_head 可能截断，JSON 失败时正则兜底
        try:
            obj = json.loads(head) if isinstance(head, str) else head
        except Exception:                                        # noqa: BLE001
            obj = None
        vals = []
        if isinstance(obj, dict):
            vals = [str(x) for x in (obj.get("subdomains") or [])]
        else:
            vals = re.findall(r'"([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})"',
                              str(head))
        for v in vals:
            v = v.strip().lower().strip('.')
            if v and "." in v and 3 <= len(v) <= 253:
                out.add(v)
    return out


def _extract_dnsx_hosts(recs):
    """从 `run_dnsx` 的记录里提**能解析**的主机。state 用 confirmed（真解析出来了）。"""
    out = set()
    for r in recs or []:
        if r.get("event") != "tool_call" or r.get("tool") != "run_dnsx":
            continue
        head = r.get("result_head") or ""
        if not head:
            continue
        try:
            obj = json.loads(head) if isinstance(head, str) else head
        except Exception:                                        # noqa: BLE001
            obj = None
        vals = []
        if isinstance(obj, dict):
            vals = [str((x or {}).get("host") or "") for x in (obj.get("resolved") or [])]
        else:
            vals = re.findall(r'"host"\s*:\s*"([^"]+)"', str(head))
        for v in vals:
            v = v.strip().lower().strip('.')
            if v and "." in v and 3 <= len(v) <= 253:
                out.add(v)
    return out


def sync_assets(log_path, target, recs=None, job_id=None):
    """复用 checklist 解析审计日志派生资产（host / endpoint / tech / subfinder / dnsx / credential）并落库。"""
    try:
        from engagement import assets as A
        from engagement import jobs as J

        if job_id is None:
            try:
                job_id = J.job_id_for(log_path)
            except Exception:                                    # noqa: BLE001
                job_id = None

        if recs is None:
            recs = []
            if log_path and os.path.exists(log_path):
                import json
                with open(log_path, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            recs.append(json.loads(line))
                        except Exception:                        # noqa: BLE001
                            continue

        host = _host_of(target, recs)
        n = 0
        if host:
            A.upsert("host", host, job_id=job_id)
            n += 1

        try:
            import checklist
            c = checklist.build_checklist(recs)
        except Exception:                                        # noqa: BLE001
            c = {}

        paths = set()
        for item in (c.get("tested") or []):
            p = item.get("path") if isinstance(item, dict) else None
            if p:
                paths.add(str(p))
        for item in (c.get("untested") or []):
            p = item.get("path") if isinstance(item, dict) else None
            if p:
                paths.add(str(p))
        for item in (c.get("blocked") or []):
            p = item.get("path") if isinstance(item, dict) else None
            if p:
                paths.add(str(p))

        for p in list(paths)[:400]:
            if not host:
                continue
            # endpoint identity 格式为 <host><path>
            A.upsert("endpoint", host + ("/" + p.lstrip("/")), job_id=job_id)
            n += 1

        for tech in _extract_technologies(recs):
            try:
                A.upsert("technology", tech, job_id=job_id)
                n += 1
            except Exception:                                    # noqa: BLE001
                continue
        # subfinder 记 observed，dnsx 解析成功记 confirmed。
        for sd in _extract_subfinder_hosts(recs):
            try:
                A.upsert("host", sd, job_id=job_id, state="observed")
                n += 1
            except Exception:                                    # noqa: BLE001
                continue
        for dh in _extract_dnsx_hosts(recs):
            try:
                A.upsert("host", dh, job_id=job_id, state="confirmed")
                n += 1
            except Exception:                                    # noqa: BLE001
                continue
        for user in _extract_credentials(recs):
            try:
                # 登录成功视为已确认凭据
                A.upsert("credential", user, state="confirmed", job_id=job_id)
                n += 1
            except Exception:                                    # noqa: BLE001
                continue
        return n
    except Exception as e:                                       # noqa: BLE001
        _warn("sync_assets", e)
        return 0


def _line_of_nth_record(log_path, n):
    """将第 n 条非空记录换算为 1 基文件行号，避免空行导致 audit#N 与真实行号偏移。"""
    try:
        cnt = 0
        with open(log_path, encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                cnt += 1
                if cnt >= n:
                    return lineno
    except Exception:                                            # noqa: BLE001
        pass
    return 1


def record_findings(log_path, rows, job_id=None, verdict_of=None, target=None):
    """将 finding 列表落库并关联 asset→finding 边；evidence_ref 仅存真实日志行号指针。"""
    try:
        import re as _re

        from engagement import assets as A
        from engagement import edges as E
        from engagement import findings as F
        from engagement import jobs as J
        if not rows:
            return 0
        if job_id is None:
            try:
                job_id = J.job_id_for(log_path)
            except Exception:                                    # noqa: BLE001
                job_id = None
        if not job_id:
            return 0

        basename = os.path.basename(str(log_path))
        n = 0
        for r in rows:
            f = r.get("finding") or {}
            if not f:
                continue
            # 从 basis 的 "audit#N ..." 提取记录序号 N
            m = _re.search(r"audit#(\d+)", str(r.get("basis") or ""))
            if m:
                line = _line_of_nth_record(log_path, int(m.group(1)))
                ev = "log:%s#L%d" % (basename, line)
            else:
                # 无 audit#N 时传 None，避免伪造 #L1。
                ev = None

            verdict = None
            if callable(verdict_of):
                verdict = verdict_of(r)

            # 先算 asset_id 再写 finding；两者不共享事务，F.upsert 失败可能残留资产更新。
            # finding.target 常为相对路径，需用作业 target 补全 host。
            ast_id = None
            try:
                tgt = str(f.get("target") or "").strip()
                if tgt:
                    host = _host_of(tgt)
                    if not host:
                        host = _host_of(target)
                    if host:
                        full = host + "/" + tgt.lstrip("/") \
                            if not tgt.lower().startswith(("http://", "https://")) else tgt
                        ast_id = A.upsert("endpoint", full, job_id=job_id,
                                          state="confirmed")
            except Exception:                                    # noqa: BLE001
                ast_id = None

            try:
                fid = F.upsert(
                    log_path, f, job_id=job_id, asset_id=ast_id,
                    status="reported" if r.get("verdict") == "accept" else "suspected",
                    verdict=verdict, evidence_ref=ev,
                    note=(str(r.get("reason") or "")[:200] or None))
            except Exception:                                    # noqa: BLE001
                continue
            n += 1

            if ast_id:
                try:
                    E.link(ast_id, fid, "has_finding", job_id=job_id)
                except Exception:                                # noqa: BLE001
                    pass
        return n
    except Exception as e:                                       # noqa: BLE001
        _warn("record_findings", e)
        return 0


def snapshot(log_path=None, target=None):
    """给调用方（之后的 UI / CLI）用的只读汇总。永不抛。"""
    try:
        from engagement import assets as A
        from engagement import jobs as J
        out = {"job": None, "assets": A.stats()}
        if log_path:
            out["job"] = J.get(log_path)
        if target:
            out["jobs_for_target"] = J.for_target(target, limit=10)
        return out
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}
