#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L5 报告层：确定性拼装最终报告，物理分开【已证实】（附证据指针）与【待验证】（假设与依据）。"""
import difflib, json, os, re, sys, urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import authz_queue, contracts, dedup, evidence_assert, parsers as _parsers, state  # noqa: E402
from l4_review import _attempts_by_task, _resolve_finding_evidence, classify_polarity, provenance_gate_mode  # noqa: E402

_ATTACK_TECHNIQUE = {
    "unauth_access": "T1190", "auth_bypass": "T1078", "func_authz": "T1078", "jwt_alg_none": "T1550.001",
    "weak_reset_token": "T1552", "stale_session": "T1550", "csrf": "T1185", "mass_assignment": "T1190",
    "sqli": "T1190", "xss": "T1059.007", "upload": "T1105", "cmdi": "T1059", "ssti": "T1190",
    "xxe": "T1190", "ssrf": "T1190", "idor": "T1078", "path_traversal": "T1005", "lfi": "T1005",
    "cors": "T1185", "sensitive_file": "T1552.001", "credential_in_asset": "T1552", "token_storage": "T1552",
    "cookie_flags": "T1539", "verbose_error": "T1592", "missing_headers": "T1592",
}
_ATTACK_IMPACT = {
    "idor": "跨租户或越权读取/操作他人业务对象，导致敏感业务数据泄露或未授权篡改。",
    "func_authz": "垂直功能权限校验缺失，低权限角色可直接调用管理或高权限操作接口。",
    "sqli": "数据库查询谓词可被外部输入控制，存在非授权数据读取与库表内容枚举风险。",
    "xss": "恶意脚本可持久化或在页面上下文执行，存在会话劫持与冒充受害者操作风险。",
    "state_change": "业务状态机流转不变量或职责分离约束失效，可触发越权审批、自审或非法状态变更。",
    "credential_in_asset": "静态资源暴露可用服务账号凭据，攻击者可直接换取受保护接口的有效会话。",
    "token_storage": "前端脚本将会话令牌明文持久化于 Web Storage 并直接注入认证请求头，任意同源脚本执行即可窃取会话凭据。",
    "auth_bypass": "认证或签名校验存在可绕过缺陷，未持有合法凭证即可冒充高权限身份访问。",
    "jwt_alg_none": "服务端接受无签名（alg=none）JWT 令牌，攻击者可任意伪造高权限身份。",
    "weak_reset_token": "密码重置令牌可预测或熵不足，攻击者可劫持他人账户密码重置流程。",
    "stale_session": "注销、撤销或降权后旧会话令牌仍可继续访问受保护接口。",
    "csrf": "写操作接口缺乏有效的跨站请求伪造防护，诱导受害者访问外部站点即可触发状态修改。",
    "mass_assignment": "未过滤请求体中的特权属性，普通用户可通过额外字段提升权限或篡改受限状态。",
    "unauth_access": "受保护接口未执行强制鉴权，匿名或低权限访问即可直接读取内部资源。",
    "ssti": "服务端模板引擎直接求值不可信输入，存在服务端信息泄露与代码执行风险。",
    "path_traversal": "文件系统路径约束被突破，可直接读取服务器上的受限文件或密钥材料。",
    "lfi": "文件包含路径约束被突破，可直接读取服务器上的受限文件或配置。",
    "xxe": "XML 解析器允许外部实体解析，存在本地敏感文件读取与内网探测风险。",
    "ssrf": "服务端可被诱导请求任意目标地址，存在内网服务探测与受限接口访问风险。",
    "cors": "跨域策略配置宽松，恶意页面可诱导受害者浏览器跨域读取受保护响应。",
    "missing_headers": "响应缺少关键浏览器安全防御头，会放大点击劫持或内容类型混淆风险。",
    "sensitive_file": "敏感文件、备份或环境配置直接暴露在 Web 路径下，可能导致凭据与源码泄露。",
    "cookie_flags": "会话 Cookie 缺少 HttpOnly/Secure/SameSite 安全属性，增大令牌窃取与 CSRF 风险。",
    "verbose_error": "异常请求触发堆栈追踪或详细调试信息输出，泄露内部路径、依赖与代码细节。",
    "upload": "文件上传入口接受受控样本并可从同源路径回读，需人工确认访问控制与可执行内容边界。",
}
_TECH_TEMPLATE_FOLD_ATTACKS = frozenset({"sqli", "xss", "cmdi", "ssti", "xxe", "ssrf", "path_traversal", "lfi", "upload", "csrf", "verbose_error"})
_HEADER_VERSION_FOLD_ATTACKS = frozenset({"missing_headers", "config_disclosure", "server_header"})
_HEADER_VERSION_FP_RE = re.compile(r"""(?i)(?<![A-Za-z0-9_\-])["']?(server|x-powered-by|x-aspnet-version|x-runtime)["']?\s*[:=]\s*["']?([A-Za-z][A-Za-z0-9_.+/\- ]{0,48}?\d[A-Za-z0-9_.+/\-]{0,24})""")
_TRIVIAL_STATUS_JSON_KEYS = frozenset({"status", "ok", "healthy", "health", "alive", "ready", "waf", "ping", "pong", "message", "msg", "code", "timestamp", "time", "uptime"})
_COMPACT_COLLECTION_SUMMARY_RE = re.compile(r"^\[[A-Za-z0-9_.\-]+\s*:\s*\d+\s*条\s*·\s*字段\b")
_JSON_KEY_TOKEN_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_.\-]{0,48})"\s*:')
_LEGACY_RULE_SUFFIX = re.compile(r"\s*[；;]?\s*授权依据\s*[：:]\s*(.*)$")
_COVERAGE_REASONS = {
    "state_change": {
        "state_change_probe_disabled": "主动写探针关闭（FX_ALLOW_STATE_CHANGE_PROBE=0）", "state_change_disabled": "断言关闭（FX_ASSERT_STATE_CHANGE=0）",
        "state_change_write_not_authorized": "任务未授权写入", "state_change_fixture_not_resettable": "任务缺少可复位夹具", "state_change_gate_skipped": "写入门禁拦截",
    },
    "browser_xss": {"browser_probe_unavailable": "浏览器不可用", "browser_observe_failed": "浏览器观测失败", "browser_preexisting_marker": "基线已有探针标记"},
}
_dedupe_str_list = state.dedupe_str_list

def include_info_findings(meta=None, *, include_info=None):
    if include_info is not None:
        return bool(include_info)
    if os.environ.get("FX_REPORT_INCLUDE_INFO", "0") == "1":
        return True
    return (meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}).get("include_info") is True

def _index_findings(findings_list) -> dict:
    fmap = {}
    for f in (findings_list or ()):
        if isinstance(f, dict):
            if f.get("task_id") is not None:
                fmap[f.get("task_id")] = f
            if f.get("finding_id"):
                fmap[f["finding_id"]] = f
    return fmap

def _finding_for(decision, findings):
    d, fmap = (decision if isinstance(decision, dict) else {}), (findings if isinstance(findings, dict) else {})
    return fmap.get(d.get("finding_id")) or fmap.get(d.get("task_id")) or {}

def _finding_req_method_url(f):
    fd = f if isinstance(f, dict) else {}
    req = fd.get("request") if isinstance(fd.get("request"), dict) else {}
    return dedup.finding_method(fd, default="GET"), (req.get("url") or fd.get("endpoint") or fd.get("target") or "")

def _finding_target_label(f):
    method, url = _finding_req_method_url(f)
    return f"{method} {url}".strip() if url else ""

def _endpoint_object_id_segments(url):
    try:
        path = urllib.parse.urlsplit(str(url or "")).path
    except ValueError:
        path = str(url or "")
    return {seg for seg in path.split("/") if seg and dedup._OBJECT_ID_SEG_RE.match(seg)}

def _reconcile_folded_title(title, kept_url, dropped_url):
    text = str(title or "")
    for oid in (sorted(_endpoint_object_id_segments(kept_url) - _endpoint_object_id_segments(dropped_url), key=len, reverse=True) if text else ()):
        if len(oid) >= 2:
            text = re.sub(rf"(?<![A-Za-z0-9_-]){re.escape(oid)}(?![A-Za-z0-9_-])", "{id}", text)
    return text

def _is_pure_header_version_finding(d, f) -> bool:
    assert_reason = str(f.get("assert_reason") or "").strip()
    if assert_reason:
        if "组件版本" in assert_reason:
            return False
        if str(f.get("attack") or d.get("attack") or "").strip().lower() in ("config_disclosure", "server_header") and not assert_reason.startswith("响应头版本信息泄露"):
            return False
    elif "组件版本" in str(f.get("title") or d.get("title") or ""):
        return False

    id_used = str(f.get("identity_used") or "").strip().lower()
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    req_hdrs = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    is_non_anon = bool((id_used and id_used != "anonymous") or any(isinstance(hk, str) and hk.strip().lower() in ("authorization", "cookie") and hv for hk, hv in req_hdrs.items()))

    resp_body = re.sub(r"^\d{3}\s*·\s*", "", str(f.get("response_body") or f.get("response_short") or "").strip(), count=1).strip()
    is_trivial_json = False
    if resp_body:
        if evidence_assert._has_sensitive_unauth_body(resp_body) or _COMPACT_COLLECTION_SUMMARY_RE.match(resp_body) or resp_body.startswith("["):
            return False
        if resp_body.startswith("{"):
            keys_low = {m.group(1).lower() for m in _JSON_KEY_TOKEN_RE.finditer(resp_body)}
            if keys_low and not keys_low.issubset(_TRIVIAL_STATUS_JSON_KEYS | {"missing", "weak", "present", "csp_frame_ancestors"}):
                return False
            is_trivial_json = bool(keys_low and keys_low.issubset(_TRIVIAL_STATUS_JSON_KEYS))
    elif (raw_ev := str(f.get("evidence") or "")) and evidence_assert._has_sensitive_unauth_body(raw_ev):
        return False
    return not (is_non_anon and not is_trivial_json)

def _header_version_fingerprint(d, f) -> tuple[tuple[str, str], ...]:
    if os.environ.get("FX_L5_FOLD_SAME_HEADER_VERSION", "1").strip() == "0" or str(f.get("attack") or d.get("attack") or "").strip().lower() not in _HEADER_VERSION_FOLD_ATTACKS or not _is_pure_header_version_finding(d, f):
        return ()
    chunks = []
    for src in (f, d):
        if isinstance(src, dict):
            chunks.extend(val for k in ("assert_reason", "model_evidence", "evidence", "response_short", "reason", "title") if isinstance(val := src.get(k), str) and val.strip())
            if isinstance(prop := src.get("proposition"), dict) and isinstance(prop.get("observed"), str) and prop["observed"].strip():
                chunks.append(prop["observed"])
    if not chunks:
        return ()
    return tuple(sorted({(m.group(1).strip().lower(), hv) for m in _HEADER_VERSION_FP_RE.finditer("\n".join(chunks)) if (hv := re.sub(r"\s+", " ", m.group(2).strip()).lower().rstrip(".,;"))}))

def _dedupe_with_audit(accepted, findings):
    """协同去重并产出审计记录，不改动 l2_findings / l4_decisions 原件。"""
    kept, buckets, l5_folded = [], {}, []

    def _entry_refs(d, f):
        return _dedupe_str_list([*(d.get("_resolved_refs") or []), *([d["_resolved_ref"]] if d.get("_resolved_ref") else []), *(f.get("evidence_refs") or []), *([f["evidence_ref"]] if isinstance(f.get("evidence_ref"), str) else []), *(f.get("merged_evidence_refs") or []), *(d.get("_l5_merged_evidence_refs") or [])])

    for d in accepted:
        tid, f = d.get("task_id"), (_finding_for(d, findings) if isinstance(findings, dict) else {})
        fid, f_raw_url = str(d.get("finding_id") or f.get("finding_id") or "").strip(), (f.get("endpoint") or f.get("target") or "")
        ep = dedup.normalize_dedup_endpoint(f_raw_url, generalize_numeric_id=True, generalize_object_id=True)
        method, attack = dedup.finding_method(f, default=""), str(f.get("attack") or "").strip().lower()
        sim_title, raw_key = dedup.strip_urls_for_title_sim(str(d.get("title") or f.get("title") or "")), dedup.l2_dedup_key(f)
        is_dom_xss = attack == "xss" and raw_key[3] == "dom" and method in ("GET", "VIEW") and (f.get("evidence_kind") == "browser_multi_step" or str(f.get("source") or "").startswith("harness:browser_dom"))
        bucket_method = "GET" if is_dom_xss else method
        norm_key, f_origin = (ep, bucket_method, attack, raw_key[3]), (contracts.url_origin(f_raw_url) or "")

        use_tech = os.environ.get("FX_L5_MERGE_TECH_TEMPLATE", "1").strip() != "0" and bool(f_origin) and attack in _TECH_TEMPLATE_FOLD_ATTACKS and "{id}" in ep
        hdr_fp = _header_version_fingerprint(d, f) if f_origin else ()
        use_hdr, verb_sig = bool(f_origin and hdr_fp), (str(f.get("assert_reason") or "").strip() if (f_origin and attack == "verbose_error") else "")
        use_verb = bool(f_origin and verb_sig)
        bucket_key = ("tech_template", f_origin, ep, bucket_method, attack, raw_key[3]) if use_tech else (("header_version", f_origin, hdr_fp) if use_hdr else (("verbose_error_sig", f_origin, verb_sig) if use_verb else (("finding_id", fid) if fid else ("endpoint", ep, bucket_method))))

        entry, tgt_label = dict(d), _finding_target_label(f)
        entry["_l5_merged_targets"] = _dedupe_str_list(([tgt_label] if tgt_label else []) + list(f.get("merged_targets") or []))
        if not fid and not ep:
            kept.append(entry)
            continue

        matched, match_reason, match_sim = None, "", 0.0
        for kept_entry, k_att, k_key, k_title, k_browser, k_fid in buckets.get(bucket_key, ()):
            if use_tech or use_hdr or use_verb:
                matched, match_sim = kept_entry, 1.0
                match_reason = ("same_finding_id" if (fid and k_fid == fid) else "same_tech_route_template") if use_tech else ("same_origin_header_version" if use_hdr else "same_origin_verbose_error")
                break
            if fid:
                if k_fid == fid:
                    matched, match_reason, match_sim = kept_entry, "same_finding_id", 1.0
                break
            if k_fid or not dedup.attacks_compatible_for_l5(attack, k_att) or (raw_key[3] and k_key[3] and raw_key[3] != k_key[3]) or ((is_dom_xss and k_key[2:] != ("xss", "dom")) or (k_browser and norm_key[2:] != ("xss", "dom"))):
                continue
            if attack and k_att and norm_key == k_key:
                matched, match_reason, match_sim = kept_entry, "same_normalized_key", 1.0
                break
            if sim_title and k_title and (sim := difflib.SequenceMatcher(None, sim_title, k_title).ratio()) >= 0.5:
                matched, match_reason, match_sim = kept_entry, "title_similarity", round(sim, 3)
                break

        if matched is not None:
            dropped_ids, kept_fid = _dedupe_str_list(list(f.get("merged_task_ids") or []) + list(entry.get("_l5_merged_task_ids") or [])), str(matched.get("finding_id") or "").strip()
            l5_folded.append({
                "dropped_task_id": tid, "kept_task_id": matched.get("task_id"), "reason": match_reason, "bucket": [ep, bucket_method], "similarity": match_sim, "dropped_attack": attack,
                **({"dropped_finding_id": fid} if fid else {}), **({"kept_finding_id": kept_fid} if kept_fid else {}), **({"dropped_merged_task_ids": dropped_ids} if dropped_ids else {}),
            })
            matched["_l5_merged_task_ids"] = [t for t in _dedupe_str_list(list(matched.get("_l5_merged_task_ids") or []) + [tid] + dropped_ids) if t != matched.get("task_id")]
            if mrefs := _dedupe_str_list(list(matched.get("_l5_merged_evidence_refs") or []) + _entry_refs(entry, f)):
                matched["_l5_merged_evidence_refs"] = mrefs
            if mtargets := _dedupe_str_list(list(matched.get("_l5_merged_targets") or []) + list(entry.get("_l5_merged_targets") or [])):
                matched["_l5_merged_targets"] = mtargets
            kept_f = _finding_for(matched, findings) if isinstance(findings, dict) else {}
            if matched.get("title"):
                matched["title"] = _reconcile_folded_title(matched["title"], kept_f.get("endpoint") or kept_f.get("target") or "", f_raw_url)
            continue

        kept.append(entry)
        buckets.setdefault(bucket_key, []).append((entry, attack, norm_key, sim_title, is_dom_xss, fid))
    return kept, l5_folded

def _dedupe(accepted, findings):
    """呈现层同端点去重包装（不修改底层 l2_findings / l4_decisions）。"""
    return _dedupe_with_audit(accepted, findings)[0]

def _report_polarity(decision, findings):
    finding = dict(_finding_for(decision, findings))
    finding["title"] = decision.get("title") or finding.get("title")
    return classify_polarity(finding)

def _review_mode(d):
    return d.get("review_mode") or ("auto" if "auto：" in str(d.get("note") or "") else "human")

def _is_isolated_item(decision, findings):
    if decision.get("decision") == "human_confirmed":
        return False
    _UNCONF = ("needs_confirm", "insufficient_evidence")
    if decision.get("review_state") in _UNCONF or decision.get("status") in _UNCONF or str(decision.get("tier") or decision.get("evidence_tier") or "") == "T2":
        return True
    f = _finding_for(decision, findings)
    if isinstance(f, dict) and (str(f.get("tier") or "") == "T2" or f.get("review_state") in _UNCONF or f.get("status") in _UNCONF):
        return True
    if evidence_assert.authz_force_human_enabled() and decision.get("decision") == "accept":
        explicit_lane = str(decision.get("authz_lane") or (f.get("authz_lane") if isinstance(f, dict) else "") or "").strip()
        lane = explicit_lane or (
            evidence_assert.classify_authz_lane(f.get("attack"), verdict={"tier": f.get("tier"), "proposition": f.get("proposition"), "reason": f.get("assert_reason")}, evidence_body=str(f.get("response_short") or f.get("model_evidence") or ""))
            if (_review_mode(decision) == "auto" and isinstance(f, dict) and f.get("attack")) else ""
        )
        if lane == evidence_assert.AUTHZ_LANE_A and (_review_mode(decision) == "auto" or explicit_lane == evidence_assert.AUTHZ_LANE_A):
            return True
    return False

def _partition_decisions(rundir, *, attempts_by_task=None, include_info=None):
    """结合隔离护栏、极性护栏与证据出处门禁对 L4 裁决分类（L5 纵深防御）。"""
    meta_doc = state.read(rundir, "meta") or {}
    meta_cfg = meta_doc.get("config") if isinstance(meta_doc, dict) and isinstance(meta_doc.get("config"), dict) else {}
    meta_prof = _parsers.normalize_profile(meta_cfg.get("profile") or _parsers.get_local_runtime_profile() or "blackbox")
    eff_include_info = include_info_findings(meta_doc, include_info=include_info)
    decisions, findings_list = (state.read(rundir, "l4") or []), (state.read(rundir, "l2_findings") or [])
    findings, gate_mode = _index_findings(findings_list), provenance_gate_mode()
    if attempts_by_task is None:
        attempts_by_task = _attempts_by_task(rundir)

    raw_accepted, human_confirmed, legitimate_rejected, info_advisories = [], [], [], []
    provenance_warnings, provenance_downgraded, downgraded_decisions = [], [], []
    seen_hc_cards, seen_legit_cards = set(), set()

    for d in decisions:
        if not isinstance(d, dict):
            continue
        dec_val, cid = d.get("decision"), d.get("card_id")
        if dec_val == "human_confirmed":
            if not (cid and cid in seen_hc_cards):
                human_confirmed.append(dict(d))
                if cid:
                    seen_hc_cards.add(cid)
            continue
        if dec_val in ("legitimate", "reject"):
            if not (cid and cid in seen_legit_cards):
                legitimate_rejected.append(dict(d))
                if cid:
                    seen_legit_cards.add(cid)
            continue
        if dec_val != "accept" or _is_isolated_item(d, findings) or not (d.get("polarity", "present") == "present" and d.get("status") not in ("rejected_negative", "polarity_unclear") and _report_polarity(d, findings) == "present"):
            continue

        f = _finding_for(d, findings)
        is_info = str(f.get("attack") or "").strip().lower() == "missing_headers" and not eff_include_info
        prov, entry = _resolve_finding_evidence(rundir, f, attempts_by_task), dict(d)
        if prov["ok"]:
            entry.update(_resolved_ref=prov["primary_ref"], _resolved_refs=prov["refs"], _provenance_ok=True, _provenance_status=prov["status"], _provenance_error="")
            (info_advisories if is_info else raw_accepted).append(entry)
            continue

        raw_ref = str(f.get("evidence_ref") or d.get("evidence_ref") or "")
        warn_rec = {"task_id": d.get("task_id"), "title": d.get("title") or f.get("title") or "", "status": prov["status"], "reason": prov["status"], "error": prov["error"], "raw_ref": raw_ref}
        if gate_mode == "strict":
            provenance_downgraded.append(warn_rec)
            downgraded_decisions.append({
                **entry, "decision": "needs_confirm", "status": prov["status"], "review_state": "needs_confirm", "reason": prov["status"], "origin": "provenance_guard",
                "provenance_ok": False, "provenance_status": prov["status"], "evidence_error": prov["error"], "note": f"L5 证据出处门禁拦截（strict）：{prov['status']} — {prov['error']}",
            })
        else:
            provenance_warnings.append(warn_rec)
            entry.update(_resolved_ref=raw_ref, _resolved_refs=_dedupe_str_list(list(f.get("evidence_refs") or d.get("evidence_refs") or []) + ([raw_ref] if raw_ref else [])), _provenance_ok=False, _provenance_status=prov["status"], _provenance_error=prov["error"])
            (info_advisories if is_info else raw_accepted).append(entry)

    queue_raw = state.read(rundir, "authz_queue")
    if queue_raw is None:
        try:
            queue = authz_queue.sync_queue(rundir) or []
        except Exception:                                         # noqa: BLE001
            queue = []
    else:
        queue = [c for c in queue_raw if isinstance(c, dict)] if isinstance(queue_raw, list) else []

    for card in queue:
        cid, hd = card.get("card_id"), (card.get("human_decision") if isinstance(card.get("human_decision"), dict) else {})
        verdict = hd.get("verdict") or card.get("queue_state")
        tids = card.get("task_ids") if isinstance(card.get("task_ids"), list) else []
        fids = card.get("finding_ids") if isinstance(card.get("finding_ids"), list) else []
        if verdict == "human_confirmed" and cid and cid not in seen_hc_cards:
            seen_hc_cards.add(cid)
            tgt = card.get("target") if isinstance(card.get("target"), dict) else {}
            obs = card.get("observed_facts") if isinstance(card.get("observed_facts"), dict) else {}
            ev_refs = card.get("evidence_refs") if isinstance(card.get("evidence_refs"), list) else []
            human_confirmed.append({
                "card_id": cid, "task_id": tids[0] if tids else None, "finding_id": fids[0] if fids else None, "attack": card.get("attack"),
                "title": f"[{card.get('attack') or 'authz'}] {tgt.get('method') or 'GET'} {tgt.get('resource_family') or tgt.get('url') or cid}",
                "decision": "human_confirmed", "review_mode": "human", "severity": hd.get("severity") or "high", "note": hd.get("note") or hd.get("label") or "",
                "actor": card.get("actor"), "target": tgt, "observed": obs.get("summary") or "", "evidence_ref": ev_refs[0] if ev_refs else "",
                "evidence_refs": ev_refs, "decided_at": hd.get("decided_at") or card.get("updated_at"),
            })
        elif verdict == "legitimate" and cid and cid not in seen_legit_cards:
            seen_legit_cards.add(cid)
            legitimate_rejected.append({"card_id": cid, "task_id": tids[0] if tids else None, "finding_id": fids[0] if fids else None, "decision": "legitimate", "review_mode": "human", "note": hd.get("note") or hd.get("label") or "", "decided_at": hd.get("decided_at") or card.get("updated_at")})

    ctf_flags, seen_flag_keys = [], set()
    if _parsers.is_ctf_profile(meta_prof):
        for f in findings_list:
            if isinstance(f, dict) and f.get("ctf_flag_matched") and (fkey := f.get("finding_id") or f.get("task_id") or f.get("endpoint")) not in seen_flag_keys:
                seen_flag_keys.add(fkey)
                ctf_flags.append({"task_id": f.get("task_id"), "finding_id": f.get("finding_id"), "endpoint": f.get("endpoint") or f.get("target"), "evidence_ref": f.get("evidence_ref")})

    kept, l5_folded = _dedupe_with_audit(raw_accepted, findings)
    return kept, findings, {
        "gate_mode": gate_mode, "l4_decisions": decisions, "provenance_warnings": provenance_warnings, "provenance_downgraded": provenance_downgraded,
        "downgraded_decisions": downgraded_decisions, "l5_folded": l5_folded, "info_advisories": info_advisories,
        "human_confirmed": human_confirmed, "legitimate_rejected": legitimate_rejected, "authz_queue": queue, "ctf_flags": ctf_flags,
    }

def _negative_section(rundir, *, decisions=None, findings=None):
    decs = (state.read(rundir, "l4") or []) if decisions is None else decisions
    fmap = _index_findings(state.read(rundir, "l2_findings")) if findings is None else findings
    negatives = sum(isinstance(d, dict) and (d.get("polarity") == "absent" or d.get("status") == "rejected_negative" or (d.get("decision") == "accept" and _report_polarity(d, fmap) == "absent")) for d in decs)
    return f"## 【负向结果】\n\n已记录负向结果：{negatives} 条（审定记录见 l4_decisions.json）。\n"

def _confirmed_json_blocks(rundir, *, partitioned=None):
    """把 L4 accept 的条目渲染成 ```json 围栏块，供 eval/score.py 提取。"""
    accepted, findings, _ = partitioned or _partition_decisions(rundir)
    if not accepted:
        return "（本次没有经人审确认的发现）\n"
    out = []
    for d in accepted:
        f = _finding_for(d, findings)
        method, url = _finding_req_method_url(f)
        is_secret = bool(f.get("contains_secret") or f.get("attack") == "credential_in_asset")
        ev_text = str(f.get("model_evidence") or f.get("evidence") or ("" if is_secret else f.get("response_short")) or f.get("assert_reason") or "")[:400]
        ev_ref, ev_refs = str(d.get("_resolved_ref") or f.get("evidence_ref") or ""), list(d.get("_resolved_refs") or f.get("evidence_refs") or [])
        merged_targets, atk_val = list(d.get("_l5_merged_targets") or []), str(f.get("attack") or "").strip().lower()
        block = {
            "phase": "Exploitation", "technique": _ATTACK_TECHNIQUE.get(f.get("attack"), "T1190"),
            "title": (d.get("title") or f.get("title") or "")[:200], "target": "%s %s" % (method, url),
            "evidence": ev_text, "confidence": "confirmed", "evidence_ref": ev_ref,
        }
        if atk_val:
            block["attack"] = atk_val
        if atk_val == "missing_headers":
            block["severity"] = "low"
        elif f.get("severity"):
            block["severity"] = str(f["severity"])
        if f.get("xss_subtype"):
            block["xss_subtype"] = str(f["xss_subtype"])
        if f.get("finding_id"):
            block["finding_id"] = f["finding_id"]
        if len(merged_targets) > 1:
            block["targets"] = merged_targets
        if len(ev_refs) > 1 or f.get("evidence_kind") == "browser_multi_step":
            block["evidence_refs"] = ev_refs
        out.extend(["```json", json.dumps(block, ensure_ascii=False, indent=2), "```", ""])
    return "\n".join(out)

def _excluded_explanations(f):
    parts = []
    if isinstance(sq := f.get("sqli_differential"), dict) and sq.get("param"):
        parts.append(f"已通过参数 `{sq['param']}` 的基线/真值/假值三发差分排除固定页面与随机响应噪声")
    if isinstance(sc := f.get("state_change_differential"), dict) and sc.get("read_url"):
        parts.append(f"已通过 `{sc['read_url']}` 动作前后读回与不变量（{(sc.get('invariant') or {}).get('kind') or 'invariant'}）校验排除未生效或前置既有状态")
    if f.get("evidence_kind") == "browser_multi_step":
        parts.append("已通过真实无头浏览器 DOM/脚本执行标记校验，排除仅原样回显或 HTML 转义误报")
    if isinstance(contrast := f.get("identity_contrast"), list) and len(contrast) >= 2:
        parts.append(f"已完成多身份对照（{' / '.join(str(x) for x in contrast)}），排除单一合法身份正常可见性")
    if f.get("attack") == "credential_in_asset":
        parts.append("已使用提取凭据完成真实登录端点认证校验，排除示例占位文本")
    if f.get("attack") == "missing_headers":
        audit = f.get("headers_audit")
        if not isinstance(audit, dict) or not audit:
            try:
                audit = json.loads(f.get("model_evidence") or "{}")
            except (ValueError, TypeError):
                audit = {}
        details = [f"{lbl} {'、'.join(names)}" for k, lbl in (("missing", "缺失"), ("weak", "弱配置")) if isinstance(vals := (audit.get(k) if isinstance(audit, dict) else None), list) and (names := _dedupe_str_list(v.get("header") if isinstance(v, dict) else v for v in vals))]
        parts.append("已直接检查当前端点响应头配置，排除静态猜测" + (f"（{'；'.join(details)}）" if details else ""))
    return "；".join(parts) if parts else "未记录额外对照实验"

def _collapse_ws(s):
    return " ".join(str(s or "").split())

def _observation_expected(f, prop):
    expected = prop.get("expected") if isinstance(prop.get("expected"), dict) else {}
    legacy_rule = _LEGACY_RULE_SUFFIX.search(_collapse_ws(f.get("assert_reason")))
    return dict(expected, rule=legacy_rule[1]) if (legacy_rule and not expected.get("rule")) else expected

def _observation_text(value, expected):
    text = _LEGACY_RULE_SUFFIX.sub("", _collapse_ws(value))
    for part in sorted(filter(None, (_collapse_ws(expected.get(k)) for k in ("rule", "rule_ref"))), key=len, reverse=True):
        text = text.replace(part, "")
    return text.strip(" ；;:,")

def _observed_behavior(f, is_secret):
    prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
    expected = _observation_expected(f, prop)
    ar = _observation_text(prop.get("observed"), expected) or _observation_text(f.get("assert_reason"), expected)
    rs = "（含凭据，已省略）" if is_secret else _observation_text(f.get("response_short"), expected)
    raw_desc = re.sub(r"\s*\[断言核验\].*$", "", str(f.get("model_evidence") or f.get("evidence") or ""), flags=re.S) if ar else str(f.get("model_evidence") or f.get("evidence") or "")
    desc = _observation_text(raw_desc, expected)
    if ar and desc.startswith(ar):
        desc = desc[len(ar):].lstrip(" ；;:,")
    desc = desc.removeprefix("visible text=").strip()
    if ar and desc.startswith("{"):
        try:
            json.loads(desc)
            desc = ""
        except ValueError:
            if re.match(r'^\{\s*"', desc):
                desc = ""
    bits = []
    for label, value, limit in (("", ar, 180), ("响应摘要：", rs, 160), ("细节：", desc, 200)):
        rendered = value[:limit]
        if value and not any(rendered in text[:lim] for _, text, lim in bits):
            bits = [bit for bit in bits if bit[1][:bit[2]] not in rendered]
            bits.append((label, value, limit))
    return "；".join(label + text[:limit] for label, text, limit in bits) or "—"

def _format_ref_chain(refs):
    parts, previous = [], None
    for ref in refs:
        match = re.fullmatch(r"(log:.+)#(L[1-9][0-9]*)", str(ref))
        path = match[1] if match else None
        parts.append(f"`{'#' + match[2] if (match and path == previous) else ref}`")
        previous = path
    return " -> ".join(parts)

def _format_expected(expected):
    if expected is None:
        return ""
    if isinstance(expected, str):
        return expected.strip()
    if not isinstance(expected, dict):
        return ""
    parts = [f"{lbl}：{expected[k]}" for k, lbl in (("decision", "预期决定"), ("rule", "规则"), ("rule_ref", "引用")) if expected.get(k)]
    attrs = [expected["attributes"]] if isinstance(expected.get("attributes"), str) else expected.get("attributes")
    reqs = expected.get("requirements") or expected.get("requirement")
    reqs = [reqs] if isinstance(reqs, str) else reqs
    if isinstance(attrs, list):
        if isinstance(reqs, list) and len(reqs) >= len(attrs):
            parts.extend([*(f"属性 {a}：{r}" for a, r in zip(attrs, reqs)), *(str(req) for req in reqs[len(attrs):])])
        elif attrs:
            parts.append("属性：" + "、".join(str(a) for a in attrs))
    if isinstance(scope := expected.get("scope"), dict) and scope.get("cookie"):
        parts.append(f"作用域：cookie={scope.get('cookie')}, domain={scope.get('domain') or 'host-only'}, path={scope.get('path') or '/'}, scheme={scope.get('scheme') or ''}")
    return "；".join(parts)

def _render_md_item(heading: str, fields: list[tuple[str, object]]) -> list[str]:
    return [heading, "", *(f"- {k}：{v}" for k, v in fields if v), ""]

def _confirmed_section(rundir, *, partitioned=None):
    accepted, findings, _ = partitioned or _partition_decisions(rundir)
    if not accepted:
        return "（本次没有经人审确认的发现）\n"
    lines = ["> 说明：审定方式为 `auto` 的条目由流水线机械放行，实际业务影响等级与边界例外待人工终审确认。", ""] if any(_review_mode(d) == "auto" for d in accepted) else []
    for i, d in enumerate(accepted, 1):
        f = _finding_for(d, findings)
        method, url = _finding_req_method_url(f)
        is_secret, attack = bool(f.get("contains_secret") or f.get("attack") == "credential_in_asset"), str(f.get("attack") or "").strip().lower()
        subject = f"`{method} {url or '—'}`" + (f"（身份 `{f['identity_used']}`）" if f.get("identity_used") else "")
        if len(merged_targets := list(d.get("_l5_merged_targets") or [])) > 1:
            subject += "（合并目标：" + ", ".join(f"`{t}`" for t in merged_targets) + "）"
        unknown_bits = [f"严重度：{d.get('severity') or '未定级'}", f"审定：{_review_mode(d)}"]
        if (d.get("_provenance_status") or d.get("provenance_status")) == "recovered_from_attempt":
            unknown_bits.append("证据已从同任务通过尝试恢复")
        if not d.get("_provenance_ok", True):
            unknown_bits.append(f"⚠️ 证据出处警告（{d.get('_provenance_status') or 'missing'}）：缺少可解析到本批次 logs/ 的日志行指针，建议按 strict 模式复核")

        ev_ref, ev_refs = str(d.get("_resolved_ref") or f.get("evidence_ref") or "").strip(), list(d.get("_resolved_refs") or f.get("evidence_refs") or [])
        ptr_text = _format_ref_chain(ev_refs) if (ev_refs and (not ev_ref or ev_ref in ev_refs)) else (f"`{ev_ref or '—'}`" + (f"（证据链：{_format_ref_chain(ev_refs)}）" if ev_refs else ""))
        if merged_tids := _dedupe_str_list(list(f.get("merged_task_ids") or []) + list(d.get("_l5_merged_task_ids") or [])):
            ptr_text += f"；合并同类任务：{', '.join(merged_tids)}"
        if extra_refs := [r for r in _dedupe_str_list(list(f.get("merged_evidence_refs") or []) + list(d.get("_l5_merged_evidence_refs") or [])) if r != ev_ref and r not in ev_refs]:
            ptr_text += f"（附带指针：{_format_ref_chain(extra_refs[:5])}" + (f" 等共 {len(extra_refs)} 条，完整记录见 l2_findings.json / l5_meta.json）" if len(extra_refs) > 5 else "）")

        exp_txt = _format_expected((f.get("proposition") or {}).get("expected") if isinstance(f.get("proposition"), dict) else None)
        note = d.get("note") if (d.get("note") and not re.fullmatch(r"auto：按 L2\.5 verdict=[A-Za-z0-9_.-]+ 机械决定(?:（出处=ok）)?", str(d["note"]))) else ""
        lines.extend(_render_md_item(f"### {i}. {d.get('title') or f.get('title') or '（无标题）'}", [
            ("受影响对象", subject), ("观察到的行为", _observed_behavior(f, is_secret)),
            ("业务影响", _ATTACK_IMPACT.get(attack, "受测端点未对关键安全边界执行有效约束，存在可复现的安全暴露风险。")),
            ("已排除的其他解释", _excluded_explanations(f)), ("未知部分与审定状态", "；".join(unknown_bits)),
            ("命题预期与依据", _collapse_ws(exp_txt)[:300] if exp_txt else ""), ("证据指针", ptr_text), ("备注", note),
        ]))
    return "\n".join(lines)

def _human_confirmed_section(human_confirmed, authz_cards, findings):
    if not (items := list(human_confirmed or [])):
        return ""
    card_by_id = {c["card_id"]: c for c in (authz_cards or []) if isinstance(c, dict) and c.get("card_id")}
    lines = ["## 【人工确认】", "", "> 说明：以下条目经人工依据业务权限规则拍板确认（`human_confirmed`），与自动确认分列统计。", ""]
    for i, d in enumerate(items, 1):
        cid, f = d.get("card_id"), _finding_for(d, findings)
        card = card_by_id.get(cid) if cid else None
        tgt = card.get("target") if isinstance(card, dict) and isinstance(card.get("target"), dict) else (d.get("target") if isinstance(d.get("target"), dict) else {})
        act = card.get("actor") if isinstance(card, dict) and isinstance(card.get("actor"), dict) else (d.get("actor") if isinstance(d.get("actor"), dict) else {})
        fm, fu = _finding_req_method_url(f)
        method, url = tgt.get("method") or fm or "GET", tgt.get("url") or tgt.get("resource_family") or fu or "—"
        refs = _dedupe_str_list([*(d.get("evidence_refs") or []), *([d["evidence_ref"]] if d.get("evidence_ref") else []), *((card.get("evidence_refs") or []) if isinstance(card, dict) else [])])
        observed = d.get("observed") or ((card.get("observed_facts") or {}).get("summary") if isinstance(card, dict) else "") or f.get("assert_reason") or "—"
        act_txt = (f"`{act['identity_id']}`" + (f"（角色：`{act.get('role')}`；租户：`{act.get('team')}`）" if (act.get("role") or act.get("team")) else "")) if act.get("identity_id") else ""
        lines.extend(_render_md_item(f"### H{i}. {d.get('title') or f.get('title') or f'人工确认越权 {cid or i}'}", [
            ("复核卡号", f"`{cid}`" if cid else ""), ("执行身份", act_txt), ("目标资源", f"`{method} {url}`"),
            ("观察事实", str(observed)[:300]), ("裁决状态", f"`human_confirmed`（严重度：{d.get('severity') or 'high'}；审定方式：human）"),
            ("人工备注", d.get("note")), ("证据指针", _format_ref_chain(refs) if refs else ""),
            ("一键复现", f"`{card['repro_curl']}`" if (isinstance(card, dict) and card.get("repro_curl")) else ""),
        ]))
    return "\n".join(lines)

def _pending_section(rundir, *, downgraded_decisions=None, authz_cards=None, findings=None, l4_decisions=None):
    fmap = findings if isinstance(findings, dict) else _index_findings(state.read(rundir, "l2_findings"))
    pending_cards = [c for c in (authz_cards or []) if isinstance(c, dict) and c.get("queue_state") not in ("human_confirmed", "legitimate")]
    pending_card_ids = {c["card_id"] for c in pending_cards if c.get("card_id")}
    raw_l4 = l4_decisions if isinstance(l4_decisions, list) else (state.read(rundir, "l4") or [])
    l4_decs = [d for d in raw_l4 if isinstance(d, dict) and d.get("decision") not in ("human_confirmed", "legitimate") and (d.get("decision") == "needs_confirm" or d.get("status") == "needs_confirm" or _is_isolated_item(d, fmap))]
    seen, merged = set(), []
    for d in l4_decs + list(downgraded_decisions or []):
        if d.get("source") == "authz_queue" and d.get("card_id") in pending_card_ids and not _finding_for(d, fmap):
            continue
        if (key := d.get("finding_id") or d.get("card_id") or f"task:{d.get('task_id')}") not in seen:
            seen.add(key)
            merged.append(d)
    if not merged and not pending_cards:
        return "（本次没有待验证的假设）\n"
    lines = []
    for i, d in enumerate(merged, 1):
        f = _finding_for(d, fmap)
        tier = str(d.get("tier") or f.get("tier") or "")
        fields = [("状态", d.get("review_state") or d.get("status") or "needs_confirm"), ("证据等级", tier)]
        if tier == "T2":
            method, url = _finding_req_method_url(f)
            prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
            target, expected = (prop.get("resource") or url), _observation_expected(f, prop)
            observed = next((t for v in (prop.get("observed"), f.get("assert_reason"), f.get("response_short")) if (t := _observation_text(v, expected))), "")
            exp_txt = _format_expected(prop.get("expected"))
            missing = [str(x) for x in (f.get("missing") or d.get("missing") or []) if str(x).strip()]
            refs = _dedupe_str_list([*(d.get("evidence_refs") or []), *([d["evidence_ref"]] if d.get("evidence_ref") else []), *(f.get("evidence_refs") or []), *([f["evidence_ref"]] if f.get("evidence_ref") else [])])
            fields.extend([("目标", f"`{method} {target}`" if target else ""), ("已观察到", observed[:300] if observed else ""), ("已知预期", _collapse_ws(exp_txt)[:300] if exp_txt else ""), ("仍缺", "；".join(missing)), ("证据指针", _format_ref_chain(refs) if refs else "")])
        fields.extend([("出处原因", d.get("evidence_error")), ("说明", d.get("note"))])
        lines.extend(_render_md_item(f"### P{i}. [待确认] {d.get('title') or f.get('title') or d.get('task_id') or '（未命名）'}", fields))
    if pending_cards:
        lines.extend(["### 越权人工复核卡（1 分钟拍板）", "", authz_queue.render_cards_markdown(pending_cards)])
    return "\n".join(lines)

def _info_advisory_section(rundir, *, info_advisories=None, findings=None):
    if not (items := list(info_advisories or [])):
        return ""
    fmap, lines = (findings if isinstance(findings, dict) else {}), ["## 【低危配置提示】", ""]
    for i, d in enumerate(items, 1):
        f = _finding_for(d, fmap)
        method, url = _finding_req_method_url(f)
        ev_ref, excluded, prov_ok = str(d.get("_resolved_ref") or f.get("evidence_ref") or "").strip(), _excluded_explanations(f), d.get("_provenance_ok", True)
        lines.extend(_render_md_item(f"### I{i}. {d.get('title') or f.get('title') or '（无标题）'}", [
            ("对象", f"`{method} {url or '—'}`"), ("核查明细", excluded if excluded != "未记录额外对照实验" else ""),
            ("证据出处", f"⚠️ 证据出处警告（{d.get('_provenance_status') or 'missing'}）：缺少可解析到本批次 logs/ 的日志行指针，建议按 strict 模式复核" if not prov_ok else ""),
            ("证据指针", f"`{ev_ref}`" if (prov_ok and ev_ref) else ""),
        ]))
    return "\n".join(lines)

def _coverage_limits(tasks, attempts_by_task):
    by_id, categories = {t["task_id"]: t for t in tasks if isinstance(t, dict) and isinstance(t.get("task_id"), str)}, {}
    for tid in by_id.keys() | attempts_by_task.keys():
        task = by_id.get(tid, {})
        for row in [task, *attempts_by_task.get(tid, [])]:
            for category, labels in _COVERAGE_REASONS.items():
                reason = next((row[k] for k in ("skip_reason", "assert_error", "stop_reason", "primary_failure", "error") if isinstance(row.get(k), str) and row[k] in labels), None)
                if not reason and category == "state_change" and row.get("source") == "harness:state_change_gate_skipped":
                    reason = "state_change_gate_skipped"
                if not reason:
                    continue
                group = categories.setdefault(category, {"tasks": set(), "endpoints": set(), "reasons": set()})
                group["tasks"].add(tid)
                group["reasons"].add(reason)
                req = row.get("request") if isinstance(row.get("request"), dict) else {}
                url = task.get("endpoint") or row.get("endpoint") or req.get("url") or row.get("url")
                method = str(task.get("method") or req.get("method") or row.get("method") or "").upper()
                if isinstance(url, str) and url and re.fullmatch("[A-Z]+", method):
                    try:
                        path = urllib.parse.urlsplit(url).path or "/"
                    except ValueError:
                        continue
                    if path.startswith("/"):
                        group["endpoints"].add(f"{method} {urllib.parse.quote(path, safe='/%:@-._~', errors='replace')}")
    return {name: {"task_count": len(g["tasks"]), "endpoints": sorted(g["endpoints"]), "reasons": sorted(g["reasons"])} for name, g in sorted(categories.items())}

def run(rundir, *, include_info=None):
    meta = state.read(rundir, "meta") or {}
    cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    profile = _parsers.normalize_profile(cfg.get("profile") or "blackbox")
    with _parsers.runtime_profile(profile, flag_regex=cfg.get("flag_regex")):
        return _run_report_inner(rundir, meta=meta, profile=profile, include_info=include_info)

def _run_report_inner(rundir, *, meta, profile, include_info=None):
    eff_include_info = include_info_findings(meta, include_info=include_info)
    ckpt = state.read(rundir, "checkpoint")
    elapsed_sec = ckpt.get("elapsed_sec") if isinstance(ckpt, dict) else None
    l1_tasks, attempts_by_task = (state.read(rundir, "l1") or []), _attempts_by_task(rundir)
    coverage = _coverage_limits(l1_tasks, attempts_by_task)
    partitioned = _partition_decisions(rundir, attempts_by_task=attempts_by_task, include_info=eff_include_info)
    accepted_list, _findings, pmeta = partitioned
    human_confirmed, legitimate_rejected = (pmeta.get("human_confirmed") or []), (pmeta.get("legitimate_rejected") or [])
    authz_cards, ctf_flags = (pmeta.get("authz_queue") or []), (pmeta.get("ctf_flags") or [])
    pending_cards = [c for c in authz_cards if isinstance(c, dict) and c.get("queue_state") not in ("human_confirmed", "legitimate")]
    info_sec = _info_advisory_section(rundir, info_advisories=pmeta.get("info_advisories"), findings=_findings)
    human_sec = _human_confirmed_section(human_confirmed, authz_cards, _findings)

    l4_raw = pmeta.get("l4_decisions") if isinstance(pmeta.get("l4_decisions"), list) else (state.read(rundir, "l4") or [])
    pending_l4_keys = {(d.get("card_id") or d.get("finding_id") or f"task:{d.get('task_id')}") for d in l4_raw if isinstance(d, dict) and d.get("decision") not in ("human_confirmed", "legitimate", "reject") and (d.get("decision") != "accept" or _is_isolated_item(d, _findings))} | {(d.get("card_id") or d.get("finding_id") or f"task:{d.get('task_id')}") for d in (pmeta.get("downgraded_decisions") or []) if isinstance(d, dict)}
    pending_total = len(pending_l4_keys | {c["card_id"] for c in pending_cards if c.get("card_id")})

    has_elapsed = isinstance(elapsed_sec, (int, float)) and not isinstance(elapsed_sec, bool)
    parts = [
        "# 测试报告", "", f"- 目标：{meta.get('target', '—')}", f"- 授权范围：{', '.join(meta.get('scope') or [])}",
        f"- 运行档位：{profile}", f"- 自动确认：{len(accepted_list)} 条", f"- 人工确认：{len(human_confirmed)} 条",
        f"- 未裁决（待人工复核）：{pending_total} 条（越权复核卡 {len(pending_cards)} 张）", f"- 合法 / 已拒绝：{len(legitimate_rejected)} 条",
        *([f"- 夺旗数（CTF）：{len(ctf_flags)} 个"] if (profile == "ctf" or ctf_flags) else []),
        *([f"- 总耗时：{float(elapsed_sec):.1f}s"] if has_elapsed else []),
        f"- T2 发布模式：{'开启' if os.environ.get('FX_ASSERT_EMIT_T2', '1') != '0' else '关闭'}（FX_ASSERT_EMIT_T2）", f"- 生成时间：{state.now()}", "",
        "## 【已证实】", "", "### 结构化（供机器读取）", "", _confirmed_json_blocks(rundir, partitioned=partitioned),
        "### 人读版本", "", _confirmed_section(rundir, partitioned=partitioned),
        *([human_sec] if human_sec else []), *([info_sec] if info_sec else []),
        "## 【待验证】", "", _pending_section(rundir, downgraded_decisions=pmeta["downgraded_decisions"], authz_cards=authz_cards, findings=_findings, l4_decisions=l4_raw),
        "", _negative_section(rundir, decisions=l4_raw, findings=_findings),
    ]
    if coverage:
        parts.extend(["", "## 【覆盖限制】", ""])
        for name, group in coverage.items():
            parts.append(f"- {name} {'本类未测' if name == 'state_change' else '探针失败涉及'} {group['task_count']} 个任务（{'、'.join(_COVERAGE_REASONS[name][r] for r in group['reasons'])}）。")
            if group["endpoints"]:
                parts.append("  人工复核目标：" + "、".join(f"`{ep}`" for ep in group["endpoints"]))
    try:
        import resource_graph as _rg_mod
        if _to_appendix := _rg_mod.format_test_objects_appendix(rundir):
            parts.extend(["", _to_appendix])
    except Exception:                                             # noqa: BLE001
        pass

    text = "\n".join(parts)
    state.write_report(rundir, text)
    info_list = pmeta.get("info_advisories") or []
    state.write(rundir, "l5_meta", {
        "generated_at": state.now(), "profile": profile, "auto_confirmed_count": len(accepted_list), "human_confirmed_count": len(human_confirmed),
        "pending_review_count": pending_total, "authz_queue_count": len(authz_cards), "authz_queue_pending_count": len(pending_cards),
        "legitimate_count": len(legitimate_rejected), **({"ctf_flags_count": len(ctf_flags)} if profile == "ctf" else {}),
        "elapsed_sec": round(float(elapsed_sec), 3) if has_elapsed else None,
        "human_confirmed_card_ids": [d["card_id"] for d in human_confirmed if d.get("card_id")],
        "untested_categories": coverage, "state_change_gate_skipped_count": coverage.get("state_change", {}).get("task_count", 0),
        "browser_probe_failures_count": coverage.get("browser_xss", {}).get("task_count", 0), "provenance_gate_mode": pmeta["gate_mode"],
        "confirmed_task_ids": [d["task_id"] for d in accepted_list if d.get("task_id") is not None],
        "include_info_findings": bool(eff_include_info), "info_advisory_count": len(info_list),
        "info_advisory_task_ids": [d["task_id"] for d in info_list if d.get("task_id") is not None],
        "l2_folded": [{"task_id": t.get("task_id"), "folded_into": t.get("finding_deduped_into"), "attack": t.get("attack"), "endpoint": t.get("endpoint")} for t in l1_tasks if isinstance(t, dict) and t.get("finding_deduped_into")],
        "l5_folded": pmeta["l5_folded"], "provenance_warnings": pmeta["provenance_warnings"], "provenance_downgraded": pmeta["provenance_downgraded"],
    })
    return text
