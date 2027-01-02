#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""红队副驾驶后台影子验证通道（Autorize 式三向影子越权对账 + 写接口单次人工开火权 + 低噪 safe_proof）。"""
from __future__ import annotations

import hashlib, json, os, re, threading, time, urllib.parse
import requests

try:
    from . import auth, authz_queue, contracts, copilot_ingest, deep_verify, l4_review, l5_report, state
except ImportError:
    import auth, authz_queue, contracts, copilot_ingest, deep_verify, l4_review, l5_report, state  # type: ignore[no-redef]

import evidence_assert, guard, rate_breaker  # noqa: E402

SHADOW_RATE_LIMIT_RPS = 2.0
_MIN_SHADOW_INTERVAL = 1.0 / SHADOW_RATE_LIMIT_RPS
_FUNC_PATH_RE = re.compile(r"/(?:admin|internal|manage|export|audit|users)\b", re.I)
_READONLY_POST_RE = re.compile(r"/(?:graphql|search|query|filter|lookup)\b", re.I)

def _load_copilot_state(rundir: str) -> dict:
    raw = state.read(rundir, "copilot_state")
    defaults = {"schema": 1, "cursor_seq": 0, "seen_keys": [], "pending_write_templates": {}, "shadow_requests": 0, "cards_pushed": 0, "t3_found": 0}
    return {**defaults, **(raw if isinstance(raw, dict) else {})}

def _save_copilot_state(rundir: str, doc: dict) -> None:
    if len(doc.get("seen_keys") or ()) > 2048:
        doc["seen_keys"] = list(doc["seen_keys"])[-2048:]
    state.write(rundir, "copilot_state", doc)

def _dedup_key_for_event(ev: dict) -> str:
    skel = ev.get("body_skeleton")
    param_keys = sorted(skel.keys()) if isinstance(skel, dict) else []
    q_keys = sorted(contracts.extract_named_query_keys(urllib.parse.urlsplit(str(ev.get("url") or "")).query))
    raw = json.dumps([str(ev.get("method") or "GET").upper(), str(ev.get("norm_endpoint_key") or ""), str(ev.get("actor_fingerprint") or "anonymous"), param_keys, q_keys], ensure_ascii=False)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

def _make_shadow_headers(ident_rec: dict | None, extra: dict | None = None) -> dict:
    hdrs: dict = {}
    if isinstance(ident_rec, dict):
        sess = ident_rec.get("session") if isinstance(ident_rec.get("session"), dict) else ident_rec
        try:
            m_hdrs, m_cks = auth.materialise(sess)
        except Exception:                                         # noqa: BLE001
            m_hdrs, m_cks = {}, []
        if isinstance(m_hdrs, dict):
            hdrs.update(m_hdrs)
        if m_cks and not any(str(k).lower() == "cookie" for k in hdrs):
            if ck_s := "; ".join(f"{c['name']}={c['value']}" for c in m_cks if isinstance(c, dict) and c.get("name") and c.get("value") is not None):
                hdrs["Cookie"] = ck_s
    if isinstance(extra, dict):
        hdrs.update(extra)
    hdrs[copilot_ingest.SHADOW_HEADER] = "1"
    return hdrs

def _safe_body_digest(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", errors="ignore")).hexdigest()[:16]

def _is_meaningful_2xx(status: int, body: str, content_type: str = "") -> bool:
    return bool(200 <= int(status or 0) < 300 and (s := str(body or "").strip()) and evidence_assert.auth_content_usable(s, content_type)[0])

def _is_blocked_destructive(url: str, method: str) -> bool:
    return bool(auth.destructive_probe_guard_enabled() and (auth.is_logout_url(url) or auth.is_destructive_action_url(url, method=method)))

def _sync_cards_md(rundir: str, rows) -> None:
    try:
        state.write_authz_cards(rundir, authz_queue.render_cards_markdown(rows))
    except Exception:                                             # noqa: BLE001
        pass

def _push_copilot_card(rundir: str, card: dict) -> dict:
    cid = str(card.get("card_id") or "") or ("cp-" + hashlib.sha1(f"{card.get('kind')}|{card.get('method')}|{card.get('target')}".encode("utf-8")).hexdigest()[:12])
    card["card_id"] = cid
    meta = state.read(rundir, "meta")
    card.setdefault("scope_hash", authz_queue.scope_hash((meta.get("scope") if isinstance(meta, dict) else None) or []))
    card.setdefault("created_at", state.now())
    card.setdefault("queue_state", "needs_confirm")

    def _mutate(cur):
        rows = list(cur) if isinstance(cur, list) else []
        for idx, existing in enumerate(rows):
            if isinstance(existing, dict) and existing.get("card_id") == cid:
                if not (isinstance(existing.get("human_decision"), dict) and existing["human_decision"].get("verdict")):
                    rows[idx] = {**existing, **card}
                return rows
        return [*rows, card]

    _sync_cards_md(rundir, state.update(rundir, "authz_queue", _mutate, default=[]))
    return card

def _audit_copilot_event(rundir: str, event_name: str, fields: dict) -> str:
    try:
        return state.append_jsonl_with_ref(rundir, os.path.join(rundir, "logs", "copilot.jsonl"), {"ts": state.now(), "event": event_name, **(fields or {})})[0]
    except Exception:                                             # noqa: BLE001
        return ""


class CopilotWorker:
    """后台消费 live_traffic.jsonl，执行低速影子越权对账、写模板登记与低噪 safe_proof 探测。"""

    def __init__(self, rundir: str, target_origin: str, scope_hosts: list[str], *, scope_ports: list[int] | None = None, rps: float = SHADOW_RATE_LIMIT_RPS):
        self.rundir = rundir
        self.target_origin = contracts.url_origin(target_origin) or target_origin.rstrip("/")
        self.scope_hosts = list(scope_hosts or [])
        self.scope_ports = list(scope_ports) if scope_ports else None
        self._min_interval = 1.0 / max(0.2, float(rps or SHADOW_RATE_LIMIT_RPS))
        self._last_req_ts = 0.0
        self._lock = threading.Lock()

    def _in_scope(self, url: str) -> bool:
        try:
            return bool(guard.check_scope_url(url, scope_hosts=self.scope_hosts, scope_ports=self.scope_ports)[0])
        except Exception:                                         # noqa: BLE001
            return False

    def _paced_request(self, method: str, url: str, **kw):
        if not self._in_scope(url):
            raise ValueError(f"copilot shadow request blocked out-of-scope: {url}")
        cur_g = rate_breaker.current_run_guard()
        if cur_g is not None and hasattr(cur_g, "is_human_challenge_paused") and cur_g.is_human_challenge_paused(url):
            return None
        with self._lock:
            if (wait := self._min_interval - (time.monotonic() - self._last_req_ts)) > 0:
                time.sleep(min(wait, 2.0))
            self._last_req_ts = time.monotonic()
        hdrs = {**(kw.pop("headers", None) or {}), copilot_ingest.SHADOW_HEADER: "1"}
        for k, v in (("timeout", 10), ("verify", False), ("allow_redirects", False)):
            kw.setdefault(k, v)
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
        return [it for it in (ctx.get("identities") or ()) if isinstance(it, dict) and it.get("identity_id") and contracts.url_origin(str(it.get("origin") or ctx.get("origin") or "")) == self.target_origin]

    def _run_shadow_get_authz(self, ev: dict, cstate: dict) -> dict | None:
        url, orig_actor_id = str(ev.get("url") or ""), str(ev.get("actor_fingerprint") or "anonymous")
        if orig_actor_id == "anonymous" or not self._in_scope(url) or _is_blocked_destructive(url, "GET"):
            return None
        idents = self._load_origin_identities()
        actor_a = next((i for i in idents if i.get("identity_id") == orig_actor_id), None)
        others = [i for i in idents if i.get("identity_id") != orig_actor_id]
        if actor_a is None or not others:
            return None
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

        text_a, text_b, text_n = resp_a.text or "", resp_b.text or "", resp_anon.text or ""
        if not (_is_meaningful_2xx(resp_a.status_code, text_a, resp_a.headers.get("Content-Type", "")) and _is_meaningful_2xx(resp_b.status_code, text_b, resp_b.headers.get("Content-Type", ""))):
            return None
        dig_a, dig_b, dig_n = _safe_body_digest(text_a), _safe_body_digest(text_b), _safe_body_digest(text_n)
        if resp_anon.status_code == 200 and dig_n == dig_a:
            return None

        is_func_path = bool(_FUNC_PATH_RE.search(contracts.url_path(url)))
        ext_ids = [str(x) for x in (ev.get("extracted_ids") or ()) if str(x).strip()]
        for qk, qv in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=False):
            qkl, qvs = str(qk or "").strip().lower(), str(qv or "").strip()
            if qvs and (qkl in ("id", "uid", "uuid", "object_id") or qkl.endswith("_id")) and qvs not in ext_ids:
                ext_ids.append(qvs)
        if not (ext_ids or is_func_path) and dig_a != dig_b:
            return None
        if ext_ids and dig_a != dig_b and not is_func_path:
            sub_a = str((actor_a.get("claims").get("sub") if isinstance(actor_a.get("claims"), dict) else "") or "").strip()
            b_has_obj = any(re.search(rf"(?<![A-Za-z0-9]){re.escape(oid)}(?![A-Za-z0-9])", text_a) and re.search(rf"(?<![A-Za-z0-9]){re.escape(oid)}(?![A-Za-z0-9])", text_b) for oid in ext_ids)
            b_has_sub = bool(sub_a and len(sub_a) >= 3 and sub_a in text_b and sub_a not in str(actor_b.get("identity_id") or ""))
            if not (b_has_obj or b_has_sub):
                return None

        ev_ref = _audit_copilot_event(self.rundir, "copilot_shadow_authz", {
            "url": url, "actor_a": actor_a["identity_id"], "status_a": resp_a.status_code,
            "actor_b": actor_b["identity_id"], "status_b": resp_b.status_code, "anon_status": resp_anon.status_code, "same_digest": dig_a == dig_b,
        })
        diff_summary = f"A[{actor_a['identity_id']}]=HTTP {resp_a.status_code}/{len(text_a)}B | B[{actor_b['identity_id']}]=HTTP {resp_b.status_code}/{len(text_b)}B | 匿名=HTTP {resp_anon.status_code}/{len(text_n)}B"
        pushed = _push_copilot_card(self.rundir, {
            "kind": "idor" if ev.get("extracted_ids") else "func_authz", "method": "GET", "target": url,
            "status": "cross_actor_observed", "priority": 10 if dig_a == dig_b else 18, "source": "copilot_shadow_authz",
            "summary": f"副驾驶影子对账发现跨身份访问差异：{diff_summary}", "evidence_ref": ev_ref,
            "three_way_diff": {
                "actor_a": {"identity": actor_a["identity_id"], "status": resp_a.status_code, "body_digest": dig_a, "body_preview": auth.redact_slice(text_a, 300, remember=False)},
                "actor_b": {"identity": actor_b["identity_id"], "status": resp_b.status_code, "body_digest": dig_b, "body_preview": auth.redact_slice(text_b, 300, remember=False)},
                "anonymous": {"identity": "anonymous", "status": resp_anon.status_code, "body_digest": dig_n}, "diff_summary": diff_summary,
            },
        })
        cstate["cards_pushed"] = int(cstate.get("cards_pushed") or 0) + 1
        return pushed

    def _register_write_approval_card(self, ev: dict, cstate: dict) -> dict | None:
        url, meth = str(ev.get("url") or ""), str(ev.get("method") or "POST").upper()
        if not self._in_scope(url):
            return None
        cid = "cpw-" + hashlib.sha1(f"write|{meth}|{ev.get('norm_endpoint_key') or url}".encode("utf-8")).hexdigest()[:12]
        cstate.setdefault("pending_write_templates", {})[cid] = {
            "card_id": cid, "method": meth, "url": url, "actor_fingerprint": str(ev.get("actor_fingerprint") or "anonymous"),
            "req_content_type": str(ev.get("req_content_type") or "application/json"), "body_skeleton": ev.get("body_skeleton"), "approved": False, "used": False,
        }
        ev_ref = _audit_copilot_event(self.rundir, "copilot_write_template_captured", {"card_id": cid, "method": meth, "url": url})
        pushed = _push_copilot_card(self.rundir, {
            "card_id": cid, "kind": "state_change", "method": meth, "target": url, "status": "write_probe_disabled",
            "queue_state": "pending_write_approval", "priority": 14, "source": "copilot_write_approval",
            "summary": f"已捕获真实写接口模板 {meth} {url}（默认 0 自动重放；执行 `--approve-probe {cid}` 放行 1 次受控对照）", "evidence_ref": ev_ref,
        })
        cstate["cards_pushed"] = int(cstate.get("cards_pushed") or 0) + 1
        return pushed

    def _run_shadow_safe_proof(self, ev: dict, cstate: dict) -> int:
        url, meth = str(ev.get("url") or ""), str(ev.get("method") or "GET").upper()
        if not url or not self._in_scope(url) or _is_blocked_destructive(url, meth):
            return 0
        sp = urllib.parse.urlsplit(url)
        q_keys, skel = contracts.extract_named_query_keys(sp.query), ev.get("body_skeleton")
        is_ro_post = meth == "POST" and isinstance(skel, (dict, list)) and bool(_READONLY_POST_RE.search(sp.path))
        if (meth not in ("GET", "HEAD") and not is_ro_post) or (not q_keys and not is_ro_post):
            return 0

        orig_actor_id = str(ev.get("actor_fingerprint") or "anonymous")
        idents = self._load_origin_identities()
        base_hdrs = _make_shadow_headers(next((i for i in idents if i.get("identity_id") == orig_actor_id), None))
        log_file = os.path.join(self.rundir, "logs", "copilot.jsonl")

        def _attach(att, ev_ref="", ev_refs=None, log_path="", audit_line=0):
            if isinstance(att, dict):
                att.update(evidence_ref=ev_ref, evidence_refs=list(ev_refs or []), log_path=log_path, audit_line=audit_line)
            return att

        rc = {"content_type": str(ev.get("req_content_type") or "").lower(), "query_params": q_keys, **({"body_skeleton": skel} if isinstance(skel, (dict, list)) else {})}
        runtime = {
            "rundir": self.rundir, "profile": "blackbox",
            "request_fn": lambda m, u, headers=None, **kw: self._paced_request(m, u, headers={**base_hdrs, **(headers if isinstance(headers, dict) else {})}, **kw),
            "isolated_request_fn": lambda m, u, headers=None, **kw: self._paced_request(m, u, headers=headers or {}, **kw),
            "audit_fn": lambda rd, **kw: (_audit_copilot_event(self.rundir, "copilot_safe_proof", {"method": kw.get("method"), "url": kw.get("url"), "status": kw.get("status")}), 1, log_file),
            "harness_attempt_fn": lambda t, m, u, b, st, txt, ok, why, source="copilot_safe_proof", identity_used="": {"task_id": t.get("task_id"), "method": m, "url": u, "status": st, "ok": bool(ok), "reason": str(why or ""), "source": source, "identity_used": identity_used or orig_actor_id},
            "attach_audit_fn": _attach, "auth_context": {"origin": self.target_origin, "identities": idents}, "allow_state_probe": False,
        }
        for atk in (("sqli", "ssti") if meth in ("GET", "HEAD") else ("sqli",)):
            tid = "cp-" + hashlib.sha1(f"{atk}|{meth}|{url}".encode("utf-8")).hexdigest()[:10]
            atts: list[dict] = []
            try:
                fnd = deep_verify.run_deep_verify({"task_id": tid, "attack": atk, "method": meth, "endpoint": url, "request_contract": rc, "focus_params": list(q_keys[:6])}, [], runtime, attempts_out=atts)
            except Exception:                                     # noqa: BLE001
                fnd = None
            if isinstance(fnd, dict) and fnd.get("assert_passed") is True and fnd.get("tier") != evidence_assert.TIER_T2:
                red_f, red_atts = auth.redact(fnd), [auth.redact(a) for a in atts if isinstance(a, dict)]
                state.update(self.rundir, "l2_findings", lambda cur, _f=red_f: (list(cur) if isinstance(cur, list) else []) + ([] if any(isinstance(x, dict) and x.get("task_id") == _f.get("task_id") and x.get("attack") == _f.get("attack") for x in (cur or ())) else [_f]), default=[])
                if red_atts:
                    state.update(self.rundir, "l2_attempts", lambda cur, _as=red_atts: (list(cur) if isinstance(cur, list) else []) + _as, default=[])
                cstate["t3_found"] = int(cstate.get("t3_found") or 0) + 1
                try:
                    l4_review.run(self.rundir, interactive=False)
                    l5_report.run(self.rundir)
                except Exception:                                 # noqa: BLE001
                    pass
                return 1
        return 0

    def process_pending(self, *, max_events: int = 50) -> dict:
        cstate = _load_copilot_state(self.rundir)
        events = state.read_live_traffic_after(self.rundir, after_seq=int(cstate.get("cursor_seq") or 0), limit=max_events)
        if not events:
            return {"processed": 0, "cards_pushed": 0, "write_cards": 0, "t3_found": 0}
        seen = set(cstate.get("seen_keys") or [])
        processed = cards_new = write_cards = t3_new = 0
        for ev in events:
            if (seq := state.safe_nonneg_int(ev.get("seq"), 0)) > int(cstate.get("cursor_seq") or 0):
                cstate["cursor_seq"] = seq
            if ev.get("human_challenge_pending") is True or (dk := _dedup_key_for_event(ev)) in seen:
                continue
            seen.add(dk)
            cstate.setdefault("seen_keys", []).append(dk)
            processed += 1
            meth = str(ev.get("method") or "GET").upper()
            if meth in ("GET", "HEAD"):
                cards_new += int(self._run_shadow_get_authz(ev, cstate) is not None)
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
    if not (cid := str(card_id or "").strip()):
        raise state.LayerError("缺少 --approve-probe <card_id>")
    cstate = _load_copilot_state(rundir)
    tpl_map = cstate.get("pending_write_templates") if isinstance(cstate.get("pending_write_templates"), dict) else {}
    if not isinstance(tpl := tpl_map.get(cid), dict):
        raise state.LayerError(f"未找到待授权写模板卡片：{cid}")
    if tpl.get("used") is True:
        raise state.LayerError(f"写授权卡片 {cid} 的单次开火配额已消耗，拒绝重复放行")

    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    target_url, method = str(tpl.get("url") or ""), str(tpl.get("method") or "POST").upper()
    scope_hosts = list(meta.get("scope") or [])
    scope_ports = (meta.get("config").get("scope_ports") if isinstance(meta.get("config"), dict) else None) or None
    ok_sc, sc_why = guard.check_scope_url(target_url, scope_hosts=scope_hosts, scope_ports=scope_ports)
    if not ok_sc:
        raise state.LayerError(f"单次写授权被作用域守卫拒绝：{sc_why}")

    worker = CopilotWorker(rundir, str(meta.get("target") or target_url), scope_hosts, scope_ports=scope_ports)
    idents = worker._load_origin_identities()
    orig_actor = str(tpl.get("actor_fingerprint") or "")
    probe_actor = next((i for i in idents if i.get("identity_id") != orig_actor), None) or (idents[0] if idents else None)
    send_kw: dict = {"headers": auth.ensure_fresh_idempotency_headers(_make_shadow_headers(probe_actor)), **({"json": tpl["body_skeleton"]} if isinstance(tpl.get("body_skeleton"), (dict, list)) else {})}

    tpl.update(approved=True, used=True, approved_at=state.now())
    tpl_map[cid] = tpl
    cstate["pending_write_templates"] = tpl_map
    _save_copilot_state(rundir, cstate)

    try:
        resp = worker._paced_request(method, target_url, **send_kw)
        st, b_prev = (resp.status_code, auth.redact_slice(resp.text or "", 300, remember=False)) if resp is not None else (None, "")
    except Exception as exc:                                      # noqa: BLE001
        st, b_prev = None, f"error:{type(exc).__name__}"

    actor_name = (probe_actor.get("identity_id") if isinstance(probe_actor, dict) else None) or "anonymous"
    ev_ref = _audit_copilot_event(rundir, "human_write_probe_approved", {"card_id": cid, "method": method, "url": target_url, "probe_actor": actor_name, "status": st, "single_shot_consumed": True})
    updated = state.update(rundir, "authz_queue", lambda cur: [
        {**c, "queue_state": "needs_confirm", "status": "cross_actor_observed" if (isinstance(st, int) and 200 <= st < 300) else "insufficient_evidence",
         "summary": f"已执行单次人工授权重放 {method} {target_url}（actor={actor_name} → HTTP {st}）", "probe_result": {"status": st, "body_preview": b_prev, "evidence_ref": ev_ref}}
        if (isinstance(c, dict) and c.get("card_id") == cid) else c
        for c in (cur if isinstance(cur, list) else [])
    ], default=[])
    _sync_cards_md(rundir, updated)
    try:
        l5_report.run(rundir)
    except Exception:                                             # noqa: BLE001
        pass
    return {"card_id": cid, "method": method, "url": target_url, "status": st, "evidence_ref": ev_ref, "consumed": True}
