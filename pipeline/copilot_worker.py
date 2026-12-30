#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""红队副驾驶后台影子验证通道（Autorize 式三向影子越权对账 + 写接口单次人工开火权 + 低噪 safe_proof）。

设计要点：
- 毫秒级骨架去重：按 (method, norm_endpoint_key, actor_fingerprint) 去重，重复浏览不重复发包；
- Autorize 式三向影子重放升级为结构化归属断言：GET/HEAD 在 <=2 req/s 低速预算下自动用池中另一身份
  与匿名态重放，携带 X-Parallax-Shadow 防自环头，命中的越权观察 10 秒内幂等推送至 authz_review_queue.json；
- 写接口默认 0 自动重放：POST/PUT/PATCH/DELETE 敏感写操作仅登记 pending_write_approval 复核卡，
  必须经操作者显式执行 approve_write_probe(rundir, card_id) 才对该单接口放行 1 组受控跨身份对照；
- 复用 100% 合法伴随骨架调用 safe_proof 探测，命中 B 档 T3 立即落盘 l2_findings.json 并增量刷新 report.md。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
import requests

try:
    from . import auth, authz_queue, contracts, copilot_ingest, deep_verify, l2_primitives, l4_review, l5_report, resource_graph, state
except ImportError:
    import auth
    import authz_queue
    import contracts
    import copilot_ingest
    import deep_verify
    import l2_primitives
    import l4_review
    import l5_report
    import resource_graph
    import state

import evidence_assert  # noqa: E402
import guard            # noqa: E402
import rate_breaker     # noqa: E402

SHADOW_RATE_LIMIT_RPS = 2.0
_MIN_SHADOW_INTERVAL = 1.0 / SHADOW_RATE_LIMIT_RPS


def _load_copilot_state(rundir: str) -> dict:
    doc = state.read(rundir, "copilot_state")
    if not isinstance(doc, dict):
        doc = {}
    doc.setdefault("schema", 1)
    doc.setdefault("cursor_seq", 0)
    doc.setdefault("seen_keys", [])
    doc.setdefault("pending_write_templates", {})
    doc.setdefault("shadow_requests", 0)
    doc.setdefault("cards_pushed", 0)
    doc.setdefault("t3_found", 0)
    return doc


def _save_copilot_state(rundir: str, doc: dict) -> None:
    if len(doc.get("seen_keys") or ()) > 2048:
        doc["seen_keys"] = list(doc["seen_keys"])[-2048:]
    state.write(rundir, "copilot_state", doc)


def _dedup_key_for_event(ev: dict) -> str:
    meth = str(ev.get("method") or "GET").upper()
    norm_ep = str(ev.get("norm_endpoint_key") or "")
    actor = str(ev.get("actor_fingerprint") or "anonymous")
    skel = ev.get("body_skeleton")
    param_keys = sorted(skel.keys()) if isinstance(skel, dict) else []
    q_url = str(ev.get("url") or "")
    q_keys = sorted(contracts.extract_named_query_keys(urllib.parse.urlsplit(q_url).query))
    raw = json.dumps([meth, norm_ep, actor, param_keys, q_keys], ensure_ascii=False)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _make_shadow_headers(ident_rec: dict, extra: dict | None = None) -> dict:
    hdrs: dict = {}
    sess = ident_rec.get("session") if isinstance(ident_rec.get("session"), dict) else ident_rec
    try:
        m_hdrs, m_cks = auth.materialise(sess)
    except Exception:                                             # noqa: BLE001
        m_hdrs, m_cks = {}, []
    if isinstance(m_hdrs, dict):
        hdrs.update(m_hdrs)
    if m_cks and not any(str(k).lower() == "cookie" for k in hdrs):
        ck_s = "; ".join(
            f"{c['name']}={c['value']}"
            for c in m_cks
            if isinstance(c, dict) and c.get("name") and c.get("value") is not None
        )
        if ck_s:
            hdrs["Cookie"] = ck_s
    if isinstance(extra, dict):
        hdrs.update(extra)
    hdrs[copilot_ingest.SHADOW_HEADER] = "1"
    return hdrs


def _safe_body_digest(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", errors="ignore")).hexdigest()[:16]


def _is_meaningful_2xx(status: int, body: str, content_type: str = "") -> bool:
    if not (200 <= int(status or 0) < 300):
        return False
    s = str(body or "").strip()
    if not s:
        return False
    usable, _ = evidence_assert.auth_content_usable(s, content_type)
    return bool(usable)


def _push_copilot_card(rundir: str, card: dict) -> dict:
    """幂等将副驾驶产出的越权/待授权写卡片合入 authz_review_queue.json 并刷新 authz_review_cards.md。"""
    cid = str(card.get("card_id") or "")
    if not cid:
        fp = hashlib.sha1(
            f"{card.get('kind')}|{card.get('method')}|{card.get('target')}".encode("utf-8")
        ).hexdigest()[:12]
        cid = f"cp-{fp}"
        card["card_id"] = cid
    meta = state.read(rundir, "meta") or {}
    card.setdefault("scope_hash", authz_queue.scope_hash(meta.get("scope") or []))
    card.setdefault("created_at", state.now())
    card.setdefault("queue_state", "needs_confirm")

    def _mutate(cur):
        rows = list(cur) if isinstance(cur, list) else []
        for idx, existing in enumerate(rows):
            if isinstance(existing, dict) and existing.get("card_id") == cid:
                # 保留已有人工裁决
                if isinstance(existing.get("human_decision"), dict) and existing["human_decision"].get("verdict"):
                    return rows
                merged = dict(existing)
                merged.update(card)
                rows[idx] = merged
                return rows
        rows.append(card)
        return rows

    all_rows = state.update(rundir, "authz_queue", _mutate, default=[])
    try:
        state.write_authz_cards(rundir, authz_queue.render_cards_markdown(all_rows))
    except Exception:                                             # noqa: BLE001
        pass
    return card


def _audit_copilot_event(rundir: str, event_name: str, fields: dict) -> str:
    lp = os.path.join(rundir, "logs", "copilot.jsonl")
    rec = {"ts": state.now(), "event": event_name, **(fields or {})}
    try:
        ref, _ln = state.append_jsonl_with_ref(rundir, lp, rec)
        return ref
    except Exception:                                             # noqa: BLE001
        return ""


class CopilotWorker:
    """后台消费 live_traffic.jsonl，执行低速影子越权对账、写模板登记与低噪 safe_proof 探测。"""

    def __init__(self, rundir: str, target_origin: str, scope_hosts: list[str], *,
                 scope_ports: list[int] | None = None, rps: float = SHADOW_RATE_LIMIT_RPS):
        self.rundir = rundir
        self.target_origin = contracts.url_origin(target_origin) or target_origin.rstrip("/")
        self.scope_hosts = list(scope_hosts or [])
        self.scope_ports = list(scope_ports) if scope_ports else None
        self._min_interval = 1.0 / max(0.2, float(rps or SHADOW_RATE_LIMIT_RPS))
        self._last_req_ts = 0.0
        self._lock = threading.Lock()

    def _in_scope(self, url: str) -> bool:
        try:
            ok, _ = guard.check_scope_url(
                url,
                scope_hosts=self.scope_hosts,
                scope_ports=self.scope_ports,
            )
            return bool(ok)
        except Exception:                                         # noqa: BLE001
            return False

    def _paced_request(self, method: str, url: str, **kw):
        if not self._in_scope(url):
            raise ValueError(f"copilot shadow request blocked out-of-scope: {url}")
        cur_g = rate_breaker.current_run_guard()
        if cur_g is not None and hasattr(cur_g, "is_human_challenge_paused"):
            if cur_g.is_human_challenge_paused(url):
                return None
        with self._lock:
            now_m = time.monotonic()
            wait = self._min_interval - (now_m - self._last_req_ts)
            if wait > 0:
                time.sleep(min(wait, 2.0))
            self._last_req_ts = time.monotonic()
        hdrs = dict(kw.pop("headers", None) or {})
        hdrs[copilot_ingest.SHADOW_HEADER] = "1"
        kw.setdefault("timeout", 10)
        kw.setdefault("verify", False)
        kw.setdefault("allow_redirects", False)
        resp = requests.request(method, url, headers=hdrs, **kw)
        if cur_g is not None:
            cur_g.record_response(url, resp.status_code, dict(resp.headers or {}), (resp.text or "")[:8192])
        return resp

    def _load_origin_identities(self) -> list[dict]:
        try:
            ctx = auth.load(self.rundir)
        except Exception:                                         # noqa: BLE001
            return []
        if not isinstance(ctx, dict):
            return []
        out = []
        for it in (ctx.get("identities") or ()):
            if not isinstance(it, dict) or not it.get("identity_id"):
                continue
            io = contracts.url_origin(str(it.get("origin") or ctx.get("origin") or ""))
            if io == self.target_origin:
                out.append(it)
        return out

    def _run_shadow_get_authz(self, ev: dict, cstate: dict) -> dict | None:
        url = str(ev.get("url") or "")
        orig_actor_id = str(ev.get("actor_fingerprint") or "anonymous")
        if orig_actor_id == "anonymous" or not self._in_scope(url):
            return None
        idents = self._load_origin_identities()
        actor_a = next((i for i in idents if i.get("identity_id") == orig_actor_id), None)
        others = [i for i in idents if i.get("identity_id") != orig_actor_id]
        if actor_a is None or not others:
            return None
        # 优先选择不同租户或低权角色对照
        actor_b = others[0]
        try:
            resp_a = self._paced_request("GET", url, headers=_make_shadow_headers(actor_a))
            resp_b = self._paced_request("GET", url, headers=_make_shadow_headers(actor_b))
            resp_anon = self._paced_request("GET", url, headers={})
        except Exception:                                         # noqa: BLE001
            return None
        if resp_a is None or resp_b is None or resp_anon is None:
            return None
        cstate["shadow_requests"] = int(cstate.get("shadow_requests") or 0) + 3

        ct_a = resp_a.headers.get("Content-Type", "")
        ct_b = resp_b.headers.get("Content-Type", "")
        if not _is_meaningful_2xx(resp_a.status_code, resp_a.text or "", ct_a):
            return None
        if not _is_meaningful_2xx(resp_b.status_code, resp_b.text or "", ct_b):
            return None
        # 若匿名也 200 且正文与 A 完全一致，则属公开接口不推越权卡
        if resp_anon.status_code == 200 and _safe_body_digest(resp_anon.text or "") == _safe_body_digest(resp_a.text or ""):
            return None
        dig_a = _safe_body_digest(resp_a.text or "")
        dig_b = _safe_body_digest(resp_b.text or "")
        text_a = resp_a.text or ""
        text_b = resp_b.text or ""
        path_s = contracts.url_path(url)
        is_func_path = bool(re.search(r"/(?:admin|internal|manage|export|audit|users)\b", path_s, re.I))
        ext_ids = [str(x) for x in (ev.get("extracted_ids") or ()) if str(x).strip()]
        q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=False)
        for qk, qv in q_pairs:
            qkl = str(qk or "").strip().lower()
            qvs = str(qv or "").strip()
            if qvs and (qkl in ("id", "uid", "uuid", "object_id") or qkl.endswith("_id")):
                if qvs not in ext_ids:
                    ext_ids.append(qvs)
        has_ids = bool(ext_ids) or is_func_path
        if not has_ids and dig_a != dig_b:
            return None
        # 防误报收紧：若 URL 指向明确对象 ID 且 A/B 响应不同，校验 B 响应是否真的含目标对象 ID 或 Actor A 标识
        if ext_ids and dig_a != dig_b and not is_func_path:
            actor_a_sub = str(((actor_a.get("claims") or {}).get("sub") if isinstance(actor_a.get("claims"), dict) else "") or "").strip()
            b_has_target_obj = any(
                (re.search(rf"(?<![A-Za-z0-9]){re.escape(oid)}(?![A-Za-z0-9])", text_a) is not None)
                and (re.search(rf"(?<![A-Za-z0-9]){re.escape(oid)}(?![A-Za-z0-9])", text_b) is not None)
                for oid in ext_ids
            )
            b_has_a_sub = bool(actor_a_sub and len(actor_a_sub) >= 3 and actor_a_sub in text_b and actor_a_sub not in str(actor_b.get("identity_id") or ""))
            if not b_has_target_obj and not b_has_a_sub:
                return None

        ev_ref = _audit_copilot_event(self.rundir, "copilot_shadow_authz", {
            "url": url,
            "actor_a": actor_a["identity_id"],
            "status_a": resp_a.status_code,
            "actor_b": actor_b["identity_id"],
            "status_b": resp_b.status_code,
            "anon_status": resp_anon.status_code,
            "same_digest": dig_a == dig_b,
        })
        diff_summary = (
            f"A[{actor_a['identity_id']}]=HTTP {resp_a.status_code}/{len(resp_a.text or '')}B | "
            f"B[{actor_b['identity_id']}]=HTTP {resp_b.status_code}/{len(resp_b.text or '')}B | "
            f"匿名=HTTP {resp_anon.status_code}/{len(resp_anon.text or '')}B"
        )
        card = {
            "kind": "idor" if ev.get("extracted_ids") else "func_authz",
            "method": "GET",
            "target": url,
            "status": "cross_actor_observed",
            "priority": 10 if dig_a == dig_b else 18,
            "source": "copilot_shadow_authz",
            "summary": f"副驾驶影子对账发现跨身份访问差异：{diff_summary}",
            "evidence_ref": ev_ref,
            "three_way_diff": {
                "actor_a": {"identity": actor_a["identity_id"], "status": resp_a.status_code, "body_digest": dig_a, "body_preview": str(auth.redact((resp_a.text or "")[:300]))},
                "actor_b": {"identity": actor_b["identity_id"], "status": resp_b.status_code, "body_digest": dig_b, "body_preview": str(auth.redact((resp_b.text or "")[:300]))},
                "anonymous": {"identity": "anonymous", "status": resp_anon.status_code, "body_digest": _safe_body_digest(resp_anon.text or "")},
                "diff_summary": diff_summary,
            },
        }
        pushed = _push_copilot_card(self.rundir, card)
        cstate["cards_pushed"] = int(cstate.get("cards_pushed") or 0) + 1
        return pushed

    def _register_write_approval_card(self, ev: dict, cstate: dict) -> dict | None:
        url = str(ev.get("url") or "")
        meth = str(ev.get("method") or "POST").upper()
        if not self._in_scope(url):
            return None
        fp = hashlib.sha1(f"write|{meth}|{ev.get('norm_endpoint_key') or url}".encode("utf-8")).hexdigest()[:12]
        cid = f"cpw-{fp}"
        tpl_rec = {
            "card_id": cid,
            "method": meth,
            "url": url,
            "actor_fingerprint": str(ev.get("actor_fingerprint") or "anonymous"),
            "req_content_type": str(ev.get("req_content_type") or "application/json"),
            "body_skeleton": ev.get("body_skeleton"),
            "approved": False,
            "used": False,
        }
        cstate.setdefault("pending_write_templates", {})[cid] = tpl_rec
        ev_ref = _audit_copilot_event(self.rundir, "copilot_write_template_captured", {
            "card_id": cid, "method": meth, "url": url,
        })
        card = {
            "card_id": cid,
            "kind": "state_change",
            "method": meth,
            "target": url,
            "status": "write_probe_disabled",
            "queue_state": "pending_write_approval",
            "priority": 14,
            "source": "copilot_write_approval",
            "summary": f"已捕获真实写接口模板 {meth} {url}（默认 0 自动重放；执行 `--approve-probe {cid}` 放行 1 次受控对照）",
            "evidence_ref": ev_ref,
        }
        pushed = _push_copilot_card(self.rundir, card)
        cstate["cards_pushed"] = int(cstate.get("cards_pushed") or 0) + 1
        return pushed

    def _run_shadow_safe_proof(self, ev: dict, cstate: dict) -> int:
        """复用伴随流量真实骨架执行低噪 safe_proof 技术验证，命中 B 档 T3 立即入库刷新报告。"""
        url = str(ev.get("url") or "")
        meth = str(ev.get("method") or "GET").upper()
        if not url or not self._in_scope(url):
            return 0
        sp = urllib.parse.urlsplit(url)
        q_keys = contracts.extract_named_query_keys(sp.query)
        skel = ev.get("body_skeleton")
        req_ct = str(ev.get("req_content_type") or "").lower()
        is_readonly_post = (
            meth == "POST"
            and isinstance(skel, (dict, list))
            and bool(re.search(r"/(?:graphql|search|query|filter|lookup)\b", sp.path, re.I))
        )
        if meth not in ("GET", "HEAD") and not is_readonly_post:
            return 0
        if not q_keys and not is_readonly_post:
            return 0
        orig_actor_id = str(ev.get("actor_fingerprint") or "anonymous")
        idents = self._load_origin_identities()
        actor_rec = next((i for i in idents if i.get("identity_id") == orig_actor_id), None)
        base_hdrs = _make_shadow_headers(actor_rec) if actor_rec else {copilot_ingest.SHADOW_HEADER: "1"}

        def _req_fn(m, u, headers=None, **kw):
            mh = dict(base_hdrs)
            if isinstance(headers, dict):
                mh.update(headers)
            return self._paced_request(m, u, headers=mh, **kw)

        def _iso_fn(m, u, headers=None, **kw):
            return self._paced_request(m, u, headers=headers or {}, **kw)

        def _audit_fn(rd, **kw):
            ref = _audit_copilot_event(self.rundir, "copilot_safe_proof", {
                "method": kw.get("method"), "url": kw.get("url"), "status": kw.get("status"),
            })
            return ref, 1, os.path.join(self.rundir, "logs", "copilot.jsonl")

        def _mk_att(t, m, u, b, st, txt, ok, why, source="copilot_safe_proof", identity_used=""):
            return {
                "task_id": t.get("task_id"), "method": m, "url": u, "status": st,
                "ok": bool(ok), "reason": str(why or ""), "source": source,
                "identity_used": identity_used or orig_actor_id,
            }

        def _attach(att, ev_ref="", ev_refs=None, log_path="", audit_line=0):
            if isinstance(att, dict):
                att["evidence_ref"] = ev_ref
                att["evidence_refs"] = list(ev_refs or [])
                att["log_path"] = log_path
                att["audit_line"] = audit_line
            return att

        rc = {"content_type": req_ct, "query_params": q_keys}
        if isinstance(skel, (dict, list)):
            rc["body_skeleton"] = skel
        runtime = {
            "rundir": self.rundir,
            "profile": "blackbox",
            "request_fn": _req_fn,
            "isolated_request_fn": _iso_fn,
            "audit_fn": _audit_fn,
            "harness_attempt_fn": _mk_att,
            "attach_audit_fn": _attach,
            "auth_context": {"origin": self.target_origin, "identities": idents},
            "allow_state_probe": False,
        }
        attacks = ("sqli", "ssti") if meth in ("GET", "HEAD") else ("sqli",)
        found_cnt = 0
        for atk in attacks:
            tid = "cp-" + hashlib.sha1(f"{atk}|{meth}|{url}".encode("utf-8")).hexdigest()[:10]
            task = {
                "task_id": tid,
                "attack": atk,
                "method": meth,
                "endpoint": url,
                "request_contract": rc,
                "focus_params": list(q_keys[:6]),
            }
            atts: list[dict] = []
            try:
                fnd = deep_verify.run_deep_verify(task, [], runtime, attempts_out=atts)
            except Exception:                                     # noqa: BLE001
                fnd = None
            if (
                isinstance(fnd, dict)
                and fnd.get("assert_passed") is True
                and fnd.get("tier") != evidence_assert.TIER_T2
            ):
                def _append_f(cur, _f=fnd):
                    rows = list(cur) if isinstance(cur, list) else []
                    fid = _f.get("task_id")
                    if not any(isinstance(x, dict) and x.get("task_id") == fid and x.get("attack") == _f.get("attack") for x in rows):
                        rows.append(_f)
                    return rows

                def _append_a(cur, _as=atts):
                    rows = list(cur) if isinstance(cur, list) else []
                    rows.extend(a for a in _as if isinstance(a, dict))
                    return rows

                state.update(self.rundir, "l2_findings", _append_f, default=[])
                if atts:
                    state.update(self.rundir, "l2_attempts", _append_a, default=[])
                cstate["t3_found"] = int(cstate.get("t3_found") or 0) + 1
                found_cnt += 1
                try:
                    l4_review.run(self.rundir, interactive=False)
                    l5_report.run(self.rundir)
                except Exception:                                 # noqa: BLE001
                    pass
                break
        return found_cnt

    def process_pending(self, *, max_events: int = 50) -> dict:
        cstate = _load_copilot_state(self.rundir)
        events = state.read_live_traffic_after(self.rundir, after_seq=int(cstate.get("cursor_seq") or 0), limit=max_events)
        if not events:
            return {"processed": 0, "cards_pushed": 0, "write_cards": 0, "t3_found": 0}
        seen = set(cstate.get("seen_keys") or [])
        processed = 0
        cards_new = 0
        write_cards = 0
        t3_new = 0
        for ev in events:
            seq = state.safe_nonneg_int(ev.get("seq"), 0)
            if seq > int(cstate.get("cursor_seq") or 0):
                cstate["cursor_seq"] = seq
            if ev.get("human_challenge_pending") is True:
                continue
            dk = _dedup_key_for_event(ev)
            if dk in seen:
                continue
            seen.add(dk)
            cstate.setdefault("seen_keys", []).append(dk)
            processed += 1
            meth = str(ev.get("method") or "GET").upper()
            if meth in ("GET", "HEAD"):
                if self._run_shadow_get_authz(ev, cstate) is not None:
                    cards_new += 1
                t3_new += self._run_shadow_safe_proof(ev, cstate)
            elif meth in contracts.WRITE_METHODS:
                if self._register_write_approval_card(ev, cstate) is not None:
                    cards_new += 1
                    write_cards += 1
                t3_new += self._run_shadow_safe_proof(ev, cstate)
        _save_copilot_state(self.rundir, cstate)
        return {"processed": processed, "cards_pushed": cards_new, "write_cards": write_cards, "t3_found": t3_new}


def approve_write_probe(rundir: str, card_id: str) -> dict:
    """单次人工开火权：仅对指定 card_id 放行 1 组受控跨身份重放并留存完整审计（用完即失效）。"""
    cid = str(card_id or "").strip()
    if not cid:
        raise state.LayerError("缺少 --approve-probe <card_id>")
    cstate = _load_copilot_state(rundir)
    tpl_map = cstate.get("pending_write_templates") if isinstance(cstate.get("pending_write_templates"), dict) else {}
    tpl = tpl_map.get(cid)
    if not isinstance(tpl, dict):
        raise state.LayerError(f"未找到待授权写模板卡片：{cid}")
    if tpl.get("used") is True:
        raise state.LayerError(f"写授权卡片 {cid} 的单次开火配额已消耗，拒绝重复放行")

    meta = state.read(rundir, "meta") or {}
    target_url = str(tpl.get("url") or "")
    method = str(tpl.get("method") or "POST").upper()
    scope_hosts = list(meta.get("scope") or [])
    mcfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope_ports = mcfg.get("scope_ports") or None
    ok_sc, sc_why = guard.check_scope_url(target_url, scope_hosts=scope_hosts, scope_ports=scope_ports)
    if not ok_sc:
        raise state.LayerError(f"单次写授权被作用域守卫拒绝：{sc_why}")

    worker = CopilotWorker(rundir, str(meta.get("target") or target_url), scope_hosts, scope_ports=scope_ports)
    idents = worker._load_origin_identities()
    orig_actor = str(tpl.get("actor_fingerprint") or "")
    other_actor = next((i for i in idents if i.get("identity_id") != orig_actor), None)
    probe_actor = other_actor or (idents[0] if idents else None)
    hdrs = _make_shadow_headers(probe_actor) if probe_actor else {copilot_ingest.SHADOW_HEADER: "1"}
    hdrs = auth.ensure_fresh_idempotency_headers(hdrs)
    skel = tpl.get("body_skeleton")
    send_kw: dict = {"headers": hdrs}
    if isinstance(skel, (dict, list)):
        send_kw["json"] = skel

    # 单次消耗先标记并落盘，防并发双发
    tpl["approved"] = True
    tpl["used"] = True
    tpl["approved_at"] = state.now()
    tpl_map[cid] = tpl
    cstate["pending_write_templates"] = tpl_map
    _save_copilot_state(rundir, cstate)

    try:
        resp = worker._paced_request(method, target_url, **send_kw)
        st = resp.status_code if resp is not None else None
        b_prev = str(auth.redact((resp.text or "")[:300])) if resp is not None else ""
    except Exception as exc:                                      # noqa: BLE001
        st = None
        b_prev = f"error:{type(exc).__name__}"

    ev_ref = _audit_copilot_event(rundir, "human_write_probe_approved", {
        "card_id": cid,
        "method": method,
        "url": target_url,
        "probe_actor": (probe_actor or {}).get("identity_id") if isinstance(probe_actor, dict) else "anonymous",
        "status": st,
        "single_shot_consumed": True,
    })

    def _update_card(cur):
        rows = list(cur) if isinstance(cur, list) else []
        for idx, c in enumerate(rows):
            if isinstance(c, dict) and c.get("card_id") == cid:
                nc = dict(c)
                nc["queue_state"] = "needs_confirm"
                nc["status"] = "cross_actor_observed" if (isinstance(st, int) and 200 <= st < 300) else "insufficient_evidence"
                nc["summary"] = f"已执行单次人工授权重放 {method} {target_url}（actor={(probe_actor or {}).get('identity_id', 'anonymous')} → HTTP {st}）"
                nc["probe_result"] = {"status": st, "body_preview": b_prev, "evidence_ref": ev_ref}
                rows[idx] = nc
                break
        return rows

    updated_rows = state.update(rundir, "authz_queue", _update_card, default=[])
    try:
        state.write_authz_cards(rundir, authz_queue.render_cards_markdown(updated_rows))
        l5_report.run(rundir)
    except Exception:                                             # noqa: BLE001
        pass
    return {"card_id": cid, "method": method, "url": target_url, "status": st, "evidence_ref": ev_ref, "consumed": True}
