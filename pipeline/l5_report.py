#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L5 报告层：确定性拼装最终报告，不调模型。
物理分开【已证实】（L4 接受且附证据指针）与【待验证】（假设与依据）两栏。
"""
import difflib
import json
import os
import re
import sys
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import authz_queue      # noqa: E402
import contracts        # noqa: E402
import dedup            # noqa: E402
import evidence_assert  # noqa: E402
import parsers as _parsers  # noqa: E402
import state            # noqa: E402
from l4_review import (  # noqa: E402
    _attempts_by_task,
    _resolve_finding_evidence,
    classify_polarity,
    provenance_gate_mode,
)


# 已证实栏同时输出 ```json 围栏块（供评分器解析）与散文详情。
_ATTACK_TECHNIQUE = {
    "unauth_access": "T1190",
    "auth_bypass": "T1078",
    "func_authz": "T1078",
    "jwt_alg_none": "T1550.001",
    "weak_reset_token": "T1552",
    "stale_session": "T1550",
    "csrf": "T1185",
    "mass_assignment": "T1190",
    "sqli": "T1190",
    "xss": "T1059.007",
    "upload": "T1105",
    "cmdi": "T1059",
    "ssti": "T1190",
    "xxe": "T1190",
    "ssrf": "T1190",
    "idor": "T1078",
    "path_traversal": "T1005",
    "lfi": "T1005",
    "cors": "T1185",
    "sensitive_file": "T1552.001",
    "credential_in_asset": "T1552",
    "token_storage": "T1552",
    "cookie_flags": "T1539",
    "verbose_error": "T1592",
    "missing_headers": "T1592",
}


def include_info_findings(meta=None, *, include_info=None):
    """是否将 missing_headers 等低危配置提示纳入【已证实】JSON 主块（默认关）。"""
    if include_info is not None:
        return bool(include_info)
    if os.environ.get("FX_REPORT_INCLUDE_INFO", "0") == "1":
        return True
    if isinstance(meta, dict):
        cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
        if cfg.get("include_info") is True:
            return True
    return False


def _endpoint_object_id_segments(url):
    try:
        path = urllib.parse.urlsplit(str(url or "")).path
    except ValueError:
        path = str(url or "")
    return {seg for seg in path.split("/") if seg and dedup._OBJECT_ID_SEG_RE.match(seg)}


def _reconcile_folded_title(title, kept_url, dropped_url):
    text = str(title or "")
    if not text:
        return text
    kept_ids = _endpoint_object_id_segments(kept_url)
    dropped_ids = _endpoint_object_id_segments(dropped_url)
    for oid in sorted(kept_ids - dropped_ids, key=len, reverse=True):
        if len(oid) >= 2:
            text = re.sub(
                rf"(?<![A-Za-z0-9_-]){re.escape(oid)}(?![A-Za-z0-9_-])",
                "{id}",
                text,
            )
    return text


def _finding_for(decision, findings):
    """按 finding_id 优先、task_id 兜底取 finding（多命题同任务时防串用）。"""
    d = decision if isinstance(decision, dict) else {}
    fmap = findings if isinstance(findings, dict) else {}
    return fmap.get(d.get("finding_id")) or fmap.get(d.get("task_id")) or {}


def _finding_target_label(f):
    method, url = _finding_req_method_url(f)
    return f"{method} {url}".strip() if url else ""


_TECH_TEMPLATE_FOLD_ATTACKS = frozenset({
    "sqli", "xss", "cmdi", "ssti", "xxe", "ssrf",
    "path_traversal", "lfi", "upload", "csrf", "verbose_error",
})
_HEADER_VERSION_FOLD_ATTACKS = frozenset({
    "missing_headers", "config_disclosure", "server_header",
})
_HEADER_VERSION_FP_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_\-])["']?(server|x-powered-by|x-aspnet-version|x-runtime)["']?\s*[:=]\s*["']?([A-Za-z][A-Za-z0-9_.+/\- ]{0,48}?\d[A-Za-z0-9_.+/\-]{0,24})"""
)
_TRIVIAL_STATUS_JSON_KEYS = frozenset({
    "status", "ok", "healthy", "health", "alive", "ready",
    "waf", "ping", "pong", "message", "msg", "code",
    "timestamp", "time", "uptime",
})
_COMPACT_COLLECTION_SUMMARY_RE = re.compile(
    r"^\[[A-Za-z0-9_.\-]+\s*:\s*\d+\s*条\s*·\s*字段\b"
)
_JSON_KEY_TOKEN_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_.\-]{0,48})"\s*:')


def _is_pure_header_version_finding(d, f) -> bool:
    """判定发现是否仅为纯响应头横幅版本披露（排除正文含凭据/组件清单/结构化业务数据或需认证非平凡正文的条目）。"""
    assert_reason = str(f.get("assert_reason") or "").strip()
    if assert_reason:
        if "组件版本" in assert_reason:
            return False
        attack = str(f.get("attack") or d.get("attack") or "").strip().lower()
        if attack in ("config_disclosure", "server_header") and not assert_reason.startswith("响应头版本信息泄露"):
            return False
    else:
        if "组件版本" in str(f.get("title") or d.get("title") or ""):
            return False

    id_used = str(f.get("identity_used") or "").strip().lower()
    is_non_anon = bool(id_used and id_used != "anonymous")
    req = f.get("request")
    if isinstance(req, dict) and isinstance(req.get("headers"), dict):
        for hk, hv in req["headers"].items():
            if isinstance(hk, str) and hk.strip().lower() in ("authorization", "cookie") and hv:
                is_non_anon = True
                break

    resp_raw = str(f.get("response_body") or f.get("response_short") or "").strip()
    resp_body = re.sub(r"^\d{3}\s*·\s*", "", resp_raw, count=1).strip()
    is_trivial_status_json = False
    if resp_body:
        if evidence_assert._has_sensitive_unauth_body(resp_body):
            return False
        if _COMPACT_COLLECTION_SUMMARY_RE.match(resp_body):
            return False
        if resp_body.startswith("["):
            return False
        if resp_body.startswith("{"):
            # missing_headers 的 response_short 可能是 headers_audit JSON（missing/weak/present），需放行
            keys_low = {m.group(1).lower() for m in _JSON_KEY_TOKEN_RE.finditer(resp_body)}
            allowed_keys = _TRIVIAL_STATUS_JSON_KEYS | {"missing", "weak", "present", "csp_frame_ancestors"}
            if keys_low and not keys_low.issubset(allowed_keys):
                return False
            if keys_low and keys_low.issubset(_TRIVIAL_STATUS_JSON_KEYS):
                is_trivial_status_json = True
    else:
        raw_ev = str(f.get("evidence") or "")
        if raw_ev and evidence_assert._has_sensitive_unauth_body(raw_ev):
            return False
    if is_non_anon and not is_trivial_status_json:
        return False
    return True


def _header_version_fingerprint(d, f) -> tuple[tuple[str, str], ...]:
    """提取纯响应头版本披露项中的规范化 (header_name, version_banner) 指纹。"""
    if os.environ.get("FX_L5_FOLD_SAME_HEADER_VERSION", "1").strip() == "0":
        return ()
    attack = str(f.get("attack") or d.get("attack") or "").strip().lower()
    if attack not in _HEADER_VERSION_FOLD_ATTACKS:
        return ()
    if not _is_pure_header_version_finding(d, f):
        return ()
    chunks = []
    for src in (f, d):
        if not isinstance(src, dict):
            continue
        for k in ("assert_reason", "model_evidence", "evidence", "response_short", "reason", "title"):
            val = src.get(k)
            if isinstance(val, str) and val.strip():
                chunks.append(val)
        prop = src.get("proposition")
        if isinstance(prop, dict) and isinstance(prop.get("observed"), str) and prop["observed"].strip():
            chunks.append(prop["observed"])
    if not chunks:
        return ()
    found = set()
    for m in _HEADER_VERSION_FP_RE.finditer("\n".join(chunks)):
        hk = m.group(1).strip().lower()
        hv = re.sub(r"\s+", " ", m.group(2).strip()).lower().rstrip(".,;")
        if hv:
            found.add((hk, hv))
    return tuple(sorted(found))


def _dedupe_with_audit(accepted, findings):
    """协同去重并产出审计记录，不改动 l2_findings / l4_decisions 原件。
    有 finding_id 的条目严格按 finding_id 分桶；无 finding_id 的记录沿用泛化端点+攻击类别+标题相似度路径。
    """
    kept = []
    buckets = {}
    l5_folded = []

    def _entry_refs(d, f):
        return _dedupe_str_list(
            list(d.get("_resolved_refs") or [])
            + ([d.get("_resolved_ref")] if d.get("_resolved_ref") else [])
            + list(f.get("evidence_refs") or [])
            + ([f.get("evidence_ref")] if isinstance(f.get("evidence_ref"), str) else [])
            + list(f.get("merged_evidence_refs") or [])
            + list(d.get("_l5_merged_evidence_refs") or [])
        )

    for d in accepted:
        tid = d.get("task_id")
        f = _finding_for(d, findings) if isinstance(findings, dict) else {}
        fid = str(d.get("finding_id") or f.get("finding_id") or "").strip()
        ep = dedup.normalize_dedup_endpoint(
            f.get("endpoint") or f.get("target") or "",
            generalize_numeric_id=True,
            generalize_object_id=True,
        )
        method = dedup.finding_method(f, default="")
        attack = str(f.get("attack") or "").strip().lower()
        raw_title = str(d.get("title") or f.get("title") or "")
        sim_title = dedup.strip_urls_for_title_sim(raw_title)
        raw_key = dedup.l2_dedup_key(f)
        is_browser_dom_xss = (
            attack == "xss" and raw_key[3] == "dom" and method in ("GET", "VIEW")
            and (f.get("evidence_kind") == "browser_multi_step"
                 or str(f.get("source") or "").startswith("harness:browser_dom"))
        )
        bucket_method = "GET" if is_browser_dom_xss else method
        norm_key = (ep, bucket_method, attack, raw_key[3])
        f_raw_url = f.get("endpoint") or f.get("target") or ""
        f_origin = contracts.url_origin(f_raw_url) or ""
        use_tech_tpl_fold = (
            os.environ.get("FX_L5_MERGE_TECH_TEMPLATE", "1").strip() != "0"
            and bool(f_origin)
            and attack in _TECH_TEMPLATE_FOLD_ATTACKS
            and "{id}" in ep
        )
        hdr_ver_fp = _header_version_fingerprint(d, f) if f_origin else ()
        use_hdr_ver_fold = bool(f_origin and hdr_ver_fp)
        # 越权/主体绑定类有 finding_id 时严格按 finding_id 分桶（不同对象/主体不折叠）；
        # 纯非越权技术代码缺陷在同源同泛化路由模板（含 {id}）下归并；
        # 同一源站相同 Server / X-Powered-By 版本横幅的非越权配置披露项归并呈现。
        if use_tech_tpl_fold:
            bucket_key = ("tech_template", f_origin, ep, bucket_method, attack, raw_key[3])
        elif use_hdr_ver_fold:
            bucket_key = ("header_version", f_origin, hdr_ver_fp)
        else:
            bucket_key = (("finding_id", fid) if fid
                          else ("endpoint", ep, bucket_method))

        entry = dict(d)
        tgt_label = _finding_target_label(f)
        entry["_l5_merged_targets"] = _dedupe_str_list(
            ([tgt_label] if tgt_label else []) + list(f.get("merged_targets") or [])
        )
        if not fid and not ep:
            kept.append(entry)
            continue

        matched = None
        match_reason = ""
        match_sim = 0.0
        for kept_entry, k_att, k_key, k_title, k_browser, k_fid in buckets.get(bucket_key, ()):
            if use_tech_tpl_fold:
                matched = kept_entry
                match_reason = "same_finding_id" if (fid and k_fid == fid) else "same_tech_route_template"
                match_sim = 1.0
                break
            if use_hdr_ver_fold:
                matched = kept_entry
                match_reason = "same_origin_header_version"
                match_sim = 1.0
                break
            if fid:
                if k_fid == fid:
                    matched = kept_entry
                    match_reason = "same_finding_id"
                    match_sim = 1.0
                break
            if k_fid:
                continue
            if not dedup.attacks_compatible_for_l5(attack, k_att):
                continue
            if raw_key[3] and k_key[3] and raw_key[3] != k_key[3]:
                continue
            if ((is_browser_dom_xss and k_key[2:] != ("xss", "dom"))
                    or (k_browser and norm_key[2:] != ("xss", "dom"))):
                continue
            if attack and k_att and norm_key == k_key:
                matched = kept_entry
                match_reason = "same_normalized_key"
                match_sim = 1.0
                break
            if sim_title and k_title:
                sim = difflib.SequenceMatcher(None, sim_title, k_title).ratio()
                if sim >= 0.5:
                    matched = kept_entry
                    match_reason = "title_similarity"
                    match_sim = round(sim, 3)
                    break

        if matched is not None:
            dropped_ids = _dedupe_str_list(list(f.get("merged_task_ids") or [])
                                           + list(entry.get("_l5_merged_task_ids") or []))
            kept_fid = str(matched.get("finding_id") or "").strip()
            l5_folded.append({
                "dropped_task_id": tid,
                "kept_task_id": matched.get("task_id"),
                "reason": match_reason,
                "bucket": [ep, bucket_method],
                "similarity": match_sim,
                "dropped_attack": attack,
                **({"dropped_finding_id": fid} if fid else {}),
                **({"kept_finding_id": kept_fid} if kept_fid else {}),
                **({"dropped_merged_task_ids": dropped_ids} if dropped_ids else {}),
            })
            mtids = _dedupe_str_list(list(matched.get("_l5_merged_task_ids") or []) + [tid] + dropped_ids)
            matched["_l5_merged_task_ids"] = [t for t in mtids if t != matched.get("task_id")]
            mrefs = _dedupe_str_list(
                list(matched.get("_l5_merged_evidence_refs") or []) + _entry_refs(entry, f)
            )
            if mrefs:
                matched["_l5_merged_evidence_refs"] = mrefs
            mtargets = _dedupe_str_list(
                list(matched.get("_l5_merged_targets") or [])
                + list(entry.get("_l5_merged_targets") or [])
            )
            if mtargets:
                matched["_l5_merged_targets"] = mtargets
            kept_f = _finding_for(matched, findings) if isinstance(findings, dict) else {}
            kept_url = kept_f.get("endpoint") or kept_f.get("target") or ""
            drop_url = f.get("endpoint") or f.get("target") or ""
            if matched.get("title"):
                matched["title"] = _reconcile_folded_title(matched["title"], kept_url, drop_url)
            continue

        kept.append(entry)
        buckets.setdefault(bucket_key, []).append(
            (entry, attack, norm_key, sim_title, is_browser_dom_xss, fid))

    return kept, l5_folded


def _dedupe(accepted, findings):
    """呈现层同端点去重包装（不修改底层 l2_findings / l4_decisions）。"""
    kept, _folded = _dedupe_with_audit(accepted, findings)
    return kept


def _report_polarity(decision, findings):
    # 兼容已有 L4 产物，报告重跑时也检查实际结论。
    finding = dict(_finding_for(decision, findings))
    finding["title"] = decision.get("title") or finding.get("title")
    return classify_polarity(finding)


def _is_isolated_item(decision, findings):
    if decision.get("decision") == "human_confirmed":
        return False
    _UNCONFIRMED = ("needs_confirm", "insufficient_evidence")
    if (
        decision.get("review_state") in _UNCONFIRMED
        or decision.get("status") in _UNCONFIRMED
        or str(decision.get("tier") or decision.get("evidence_tier") or "") == "T2"
    ):
        return True
    f = _finding_for(decision, findings)
    if isinstance(f, dict) and (
        str(f.get("tier") or "") == "T2"
        or f.get("review_state") in _UNCONFIRMED
        or f.get("status") in _UNCONFIRMED
    ):
        return True
    if evidence_assert.authz_force_human_enabled() and decision.get("decision") == "accept":
        explicit_lane = str(decision.get("authz_lane") or (f.get("authz_lane") if isinstance(f, dict) else "") or "").strip()
        lane = explicit_lane
        if not lane and _review_mode(decision) == "auto" and isinstance(f, dict) and f.get("attack"):
            lane = evidence_assert.classify_authz_lane(
                f.get("attack"),
                verdict={"tier": f.get("tier"), "proposition": f.get("proposition"), "reason": f.get("assert_reason")},
                evidence_body=str(f.get("response_short") or f.get("model_evidence") or ""),
            )
        if lane == evidence_assert.AUTHZ_LANE_A and (_review_mode(decision) == "auto" or explicit_lane == evidence_assert.AUTHZ_LANE_A):
            return True
    return False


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


_dedupe_str_list = state.dedupe_str_list


def _partition_decisions(rundir, *, attempts_by_task=None, include_info=None):
    """结合隔离护栏、极性护栏与证据出处门禁对 L4 裁决分类（L5 纵深防御）。"""
    meta_doc = state.read(rundir, "meta") or {}
    meta_cfg = meta_doc.get("config") if isinstance(meta_doc, dict) and isinstance(meta_doc.get("config"), dict) else {}
    meta_prof = _parsers.normalize_profile(meta_cfg.get("profile") or _parsers.get_local_runtime_profile() or "blackbox")
    eff_include_info = include_info_findings(meta_doc, include_info=include_info)
    decisions = state.read(rundir, "l4") or []
    findings_list = state.read(rundir, "l2_findings") or []
    findings = {}
    for f in findings_list:
        if not isinstance(f, dict):
            continue
        if f.get("task_id") is not None:
            findings[f.get("task_id")] = f
        if f.get("finding_id"):
            findings[f.get("finding_id")] = f
    if attempts_by_task is None:
        attempts_by_task = _attempts_by_task(rundir)
    gate_mode = provenance_gate_mode()

    raw_accepted = []
    human_confirmed = []
    legitimate_rejected = []
    info_advisories = []
    provenance_warnings = []
    provenance_downgraded = []
    downgraded_decisions = []
    seen_hc_cards = set()
    seen_legit_cards = set()

    for d in decisions:
        if not isinstance(d, dict):
            continue
        dec_val = d.get("decision")
        if dec_val == "human_confirmed":
            cid = d.get("card_id")
            if cid and cid in seen_hc_cards:
                continue
            human_confirmed.append(dict(d))
            if cid:
                seen_hc_cards.add(cid)
            continue
        if dec_val in ("legitimate", "reject"):
            cid = d.get("card_id")
            if cid and cid in seen_legit_cards:
                continue
            legitimate_rejected.append(dict(d))
            if cid:
                seen_legit_cards.add(cid)
            continue
        if dec_val != "accept":
            continue
        if _is_isolated_item(d, findings):
            continue
        if not (
            d.get("polarity", "present") == "present"
            and d.get("status") not in ("rejected_negative", "polarity_unclear")
            and _report_polarity(d, findings) == "present"
        ):
            continue

        tid = d.get("task_id")
        f = _finding_for(d, findings)
        is_info = (
            str(f.get("attack") or "").strip().lower() == "missing_headers"
            and not eff_include_info
        )
        prov = _resolve_finding_evidence(rundir, f, attempts_by_task)
        entry = dict(d)
        if prov["ok"]:
            entry["_resolved_ref"] = prov["primary_ref"]
            entry["_resolved_refs"] = prov["refs"]
            entry["_provenance_ok"] = True
            entry["_provenance_status"] = prov["status"]
            entry["_provenance_error"] = ""
            if is_info:
                info_advisories.append(entry)
            else:
                raw_accepted.append(entry)
            continue

        raw_ref = str(f.get("evidence_ref") or d.get("evidence_ref") or "")
        warn_rec = {
            "task_id": tid,
            "title": d.get("title") or f.get("title") or "",
            "status": prov["status"],
            "reason": prov["status"],
            "error": prov["error"],
            "raw_ref": raw_ref,
        }
        if gate_mode == "strict":
            provenance_downgraded.append(warn_rec)
            downgraded_decisions.append({
                **entry,
                "decision": "needs_confirm",
                "status": prov["status"],
                "review_state": "needs_confirm",
                "reason": prov["status"],
                "origin": "provenance_guard",
                "provenance_ok": False,
                "provenance_status": prov["status"],
                "evidence_error": prov["error"],
                "note": f"L5 证据出处门禁拦截（strict）：{prov['status']} — {prov['error']}",
            })
        else:
            provenance_warnings.append(warn_rec)
            entry["_resolved_ref"] = raw_ref
            entry["_resolved_refs"] = _dedupe_str_list(
                list(f.get("evidence_refs") or d.get("evidence_refs") or [])
                + ([raw_ref] if raw_ref else [])
            )
            entry["_provenance_ok"] = False
            entry["_provenance_status"] = prov["status"]
            entry["_provenance_error"] = prov["error"]
            if is_info:
                info_advisories.append(entry)
            else:
                raw_accepted.append(entry)

    # 同步/读取越权人工队列（不依赖 l2_findings 非空，确保无 finding 的 run 或纯 L2 attempt 也有确认卡）
    queue_raw = state.read(rundir, "authz_queue")
    if queue_raw is None:
        try:
            queue = authz_queue.sync_queue(rundir) or []
        except Exception:                                         # noqa: BLE001
            queue = []
    else:
        queue = [c for c in queue_raw if isinstance(c, dict)] if isinstance(queue_raw, list) else []

    for card in queue:
        cid = card.get("card_id")
        hd = card.get("human_decision") if isinstance(card.get("human_decision"), dict) else {}
        verdict = hd.get("verdict") or card.get("queue_state")
        if verdict == "human_confirmed" and cid and cid not in seen_hc_cards:
            seen_hc_cards.add(cid)
            tgt = card.get("target") if isinstance(card.get("target"), dict) else {}
            obs = card.get("observed_facts") if isinstance(card.get("observed_facts"), dict) else {}
            tids = card.get("task_ids") if isinstance(card.get("task_ids"), list) else []
            fids = card.get("finding_ids") if isinstance(card.get("finding_ids"), list) else []
            ev_refs = card.get("evidence_refs") if isinstance(card.get("evidence_refs"), list) else []
            human_confirmed.append({
                "card_id": cid,
                "task_id": tids[0] if tids else None,
                "finding_id": fids[0] if fids else None,
                "attack": card.get("attack"),
                "title": f"[{card.get('attack') or 'authz'}] {tgt.get('method') or 'GET'} {tgt.get('resource_family') or tgt.get('url') or cid}",
                "decision": "human_confirmed",
                "review_mode": "human",
                "severity": hd.get("severity") or "high",
                "note": hd.get("note") or hd.get("label") or "",
                "actor": card.get("actor"),
                "target": tgt,
                "observed": obs.get("summary") or "",
                "evidence_ref": ev_refs[0] if ev_refs else "",
                "evidence_refs": ev_refs,
                "decided_at": hd.get("decided_at") or card.get("updated_at"),
            })
        elif verdict == "legitimate" and cid and cid not in seen_legit_cards:
            seen_legit_cards.add(cid)
            tids = card.get("task_ids") if isinstance(card.get("task_ids"), list) else []
            fids = card.get("finding_ids") if isinstance(card.get("finding_ids"), list) else []
            legitimate_rejected.append({
                "card_id": cid,
                "task_id": tids[0] if tids else None,
                "finding_id": fids[0] if fids else None,
                "decision": "legitimate",
                "review_mode": "human",
                "note": hd.get("note") or hd.get("label") or "",
                "decided_at": hd.get("decided_at") or card.get("updated_at"),
            })

    ctf_flags = []
    if _parsers.is_ctf_profile(meta_prof):
        seen_flag_keys = set()
        for f in findings_list:
            if not isinstance(f, dict):
                continue
            if f.get("ctf_flag_matched"):
                fkey = f.get("finding_id") or f.get("task_id") or f.get("endpoint")
                if fkey not in seen_flag_keys:
                    seen_flag_keys.add(fkey)
                    ctf_flags.append({
                        "task_id": f.get("task_id"),
                        "finding_id": f.get("finding_id"),
                        "endpoint": f.get("endpoint") or f.get("target"),
                        "evidence_ref": f.get("evidence_ref"),
                    })

    kept, l5_folded = _dedupe_with_audit(raw_accepted, findings)
    return kept, findings, {
        "gate_mode": gate_mode,
        "l4_decisions": decisions,
        "provenance_warnings": provenance_warnings,
        "provenance_downgraded": provenance_downgraded,
        "downgraded_decisions": downgraded_decisions,
        "l5_folded": l5_folded,
        "info_advisories": info_advisories,
        "human_confirmed": human_confirmed,
        "legitimate_rejected": legitimate_rejected,
        "authz_queue": queue,
        "ctf_flags": ctf_flags,
    }


def _negative_section(rundir, *, decisions=None, findings=None):
    if decisions is None:
        decisions = state.read(rundir, "l4") or []
    if findings is None:
        findings = {
            f.get("task_id"): f
            for f in (state.read(rundir, "l2_findings") or [])
            if isinstance(f, dict)
        }
    negatives = sum(
        isinstance(d, dict) and (
            d.get("polarity") == "absent" or d.get("status") == "rejected_negative"
            or (d.get("decision") == "accept" and _report_polarity(d, findings) == "absent")
        )
        for d in decisions)
    return f"## 【负向结果】\n\n已记录负向结果：{negatives} 条（审定记录见 l4_decisions.json）。\n"


def _finding_req_method_url(f):
    req = f.get("request") or {}
    method = (req.get("method") or f.get("method") or "GET").upper()
    url = req.get("url") or f.get("endpoint") or f.get("target") or ""
    return method, url


def _confirmed_json_blocks(rundir, *, partitioned=None):
    """把 L4 accept 的条目渲染成 ```json 围栏块，供 eval/score.py 提取。"""
    accepted, findings, _meta = partitioned or _partition_decisions(rundir)
    if not accepted:
        return "（本次没有经人审确认的发现）\n"
    out = []
    for d in accepted:
        f = _finding_for(d, findings)
        method, url = _finding_req_method_url(f)
        is_secret = bool(f.get("contains_secret") or f.get("attack") == "credential_in_asset")
        ev_text = str(
            f.get("model_evidence")
            or f.get("evidence")
            or ("" if is_secret else f.get("response_short"))
            or f.get("assert_reason")
            or ""
        )[:400]
        ev_ref = str(d.get("_resolved_ref") or f.get("evidence_ref") or "")
        ev_refs = list(d.get("_resolved_refs") or f.get("evidence_refs") or [])
        merged_targets = list(d.get("_l5_merged_targets") or [])
        atk_val = str(f.get("attack") or "").strip().lower()
        block = {
            "phase": "Exploitation",
            "technique": _ATTACK_TECHNIQUE.get(f.get("attack"), "T1190"),
            "title": (d.get("title") or f.get("title") or "")[:200],
            "target": "%s %s" % (method, url),
            "evidence": ev_text,
            "confidence": "confirmed",
            "evidence_ref": ev_ref,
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
        out.append("```json")
        out.append(json.dumps(block, ensure_ascii=False, indent=2))
        out.append("```")
        out.append("")
    return "\n".join(out)


def _excluded_explanations(f):
    """依据真实执行过的对照与断言记录说明已排除的替代解释。"""
    parts = []
    sq = f.get("sqli_differential")
    if isinstance(sq, dict) and sq.get("param"):
        parts.append(f"已通过参数 `{sq['param']}` 的基线/真值/假值三发差分排除固定页面与随机响应噪声")
    sc = f.get("state_change_differential")
    if isinstance(sc, dict) and sc.get("read_url"):
        inv = (sc.get("invariant") or {}).get("kind") or "invariant"
        parts.append(f"已通过 `{sc['read_url']}` 动作前后读回与不变量（{inv}）校验排除未生效或前置既有状态")
    if f.get("evidence_kind") == "browser_multi_step":
        parts.append("已通过真实无头浏览器 DOM/脚本执行标记校验，排除仅原样回显或 HTML 转义误报")
    contrast = f.get("identity_contrast")
    if isinstance(contrast, list) and len(contrast) >= 2:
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
        details = []
        for key, label in (("missing", "缺失"), ("weak", "弱配置")):
            values = audit.get(key) if isinstance(audit, dict) else None
            if isinstance(values, list):
                names = _dedupe_str_list(v.get("header") if isinstance(v, dict) else v for v in values)
                if names:
                    details.append(label + " " + "、".join(names))
        parts.append("已直接检查当前端点响应头配置，排除静态猜测"
                     + ("（" + "；".join(details) + "）" if details else ""))
    return "；".join(parts) if parts else "未记录额外对照实验"


def _collapse_ws(s):
    return " ".join(str(s or "").split())


_LEGACY_RULE_SUFFIX = re.compile(r"\s*[；;]?\s*授权依据\s*[：:]\s*(.*)$")


def _observation_expected(f, prop):
    expected = prop.get("expected")
    expected = expected if isinstance(expected, dict) else {}
    legacy_rule = _LEGACY_RULE_SUFFIX.search(_collapse_ws(f.get("assert_reason")))
    if legacy_rule and not expected.get("rule"):
        return dict(expected, rule=legacy_rule[1])
    return expected


def _observation_text(value, expected):
    text = _LEGACY_RULE_SUFFIX.sub("", _collapse_ws(value))
    rule_parts = (_collapse_ws(expected.get(key)) for key in ("rule", "rule_ref"))
    for part in sorted(filter(None, rule_parts), key=len, reverse=True):
        text = text.replace(part, "")
    return text.strip(" ；;:,")


def _observed_behavior(f, is_secret):
    prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
    expected = _observation_expected(f, prop)
    ar = (_observation_text(prop.get("observed"), expected)
          or _observation_text(f.get("assert_reason"), expected))
    rs = ("（含凭据，已省略）" if is_secret
          else _observation_text(f.get("response_short"), expected))
    raw_desc = str(f.get("model_evidence") or f.get("evidence") or "")
    if ar:
        raw_desc = re.sub(r"\s*\[断言核验\].*$", "", raw_desc, flags=re.S)
    desc = _observation_text(raw_desc, expected)
    if ar and desc.startswith(ar):
        desc = desc[len(ar):].lstrip(" ；;:,")
    desc = desc.removeprefix("visible text=").strip()
    if ar and desc.startswith("{"):
        try:
            json.loads(desc)
        except ValueError:
            if re.match(r'^\{\s*"', desc):
                desc = ""
        else:
            desc = ""

    # 按实际展示的片段去重，保留截断后仍可见的观测。
    bits = []
    for label, value, limit in (("", ar, 180), ("响应摘要：", rs, 160), ("细节：", desc, 200)):
        rendered = value[:limit]
        if value and not any(rendered in text[:lim] for _, text, lim in bits):
            bits = [bit for bit in bits if bit[1][:bit[2]] not in rendered]
            bits.append((label, value, limit))
    return "；".join(label + text[:limit] for label, text, limit in bits) or "—"


def _format_ref_chain(refs):
    parts = []
    previous = None
    for ref in refs:
        match = re.fullmatch(r"(log:.+)#(L[1-9][0-9]*)", str(ref))
        path = match[1] if match else None
        label = "#" + match[2] if match and path == previous else ref
        parts.append(f"`{label}`")
        previous = path
    return " -> ".join(parts)


def _review_mode(d):
    return d.get("review_mode") or ("auto" if "auto：" in str(d.get("note") or "") else "human")


def _confirmed_section(rundir, *, partitioned=None):
    accepted, findings, _meta = partitioned or _partition_decisions(rundir)
    if not accepted:
        return "（本次没有经人审确认的发现）\n"
    lines = []
    if any(_review_mode(d) == "auto" for d in accepted):
        lines.extend(["> 说明：审定方式为 `auto` 的条目由流水线机械放行，实际业务影响等级与边界例外待人工终审确认。", ""])
    for i, d in enumerate(accepted, 1):
        f = _finding_for(d, findings)
        method, url = _finding_req_method_url(f)
        is_secret = bool(f.get("contains_secret") or f.get("attack") == "credential_in_asset")
        attack = str(f.get("attack") or "").strip().lower()
        ident = f.get("identity_used")
        subject = f"`{method} {url or '—'}`" + (f"（身份 `{ident}`）" if ident else "")
        merged_targets = list(d.get("_l5_merged_targets") or [])
        if len(merged_targets) > 1:
            subject += "（合并目标：" + ", ".join(f"`{t}`" for t in merged_targets) + "）"

        observed = _observed_behavior(f, is_secret)
        impact = _ATTACK_IMPACT.get(
            attack, "受测端点未对关键安全边界执行有效约束，存在可复现的安全暴露风险。"
        )
        excluded = _excluded_explanations(f)

        severity = d.get("severity") or "未定级"
        unknown_bits = [f"严重度：{severity}", f"审定：{_review_mode(d)}"]
        if (d.get("_provenance_status") or d.get("provenance_status")) == "recovered_from_attempt":
            unknown_bits.append("证据已从同任务通过尝试恢复")
        if not d.get("_provenance_ok", True):
            unknown_bits.append(
                f"⚠️ 证据出处警告（{d.get('_provenance_status') or 'missing'}）："
                "缺少可解析到本批次 logs/ 的日志行指针，建议按 strict 模式复核"
            )
        unknown_text = "；".join(unknown_bits)

        ev_ref = str(d.get("_resolved_ref") or f.get("evidence_ref") or "").strip()
        ev_refs = list(d.get("_resolved_refs") or f.get("evidence_refs") or [])
        if ev_refs and (not ev_ref or ev_ref in ev_refs):
            ptr_text = _format_ref_chain(ev_refs)
        else:
            ptr_text = f"`{ev_ref or '—'}`"
            if ev_refs:
                ptr_text += f"（证据链：{_format_ref_chain(ev_refs)}）"
        merged_tids = _dedupe_str_list(
            list(f.get("merged_task_ids") or []) + list(d.get("_l5_merged_task_ids") or [])
        )
        merged_refs = _dedupe_str_list(
            list(f.get("merged_evidence_refs") or []) + list(d.get("_l5_merged_evidence_refs") or [])
        )
        if merged_tids:
            ptr_text += f"；合并同类任务：{', '.join(merged_tids)}"
        extra_refs = [r for r in merged_refs if r != ev_ref and r not in ev_refs]
        if extra_refs:
            detail = _format_ref_chain(extra_refs[:5])
            if len(extra_refs) > 5:
                detail += f" 等共 {len(extra_refs)} 条，完整记录见 l2_findings.json / l5_meta.json"
            ptr_text += f"（附带指针：{detail}）"

        lines.append(f"### {i}. {d.get('title') or f.get('title') or '（无标题）'}")
        lines.append("")
        lines.append(f"- 受影响对象：{subject}")
        lines.append(f"- 观察到的行为：{observed}")
        lines.append(f"- 业务影响：{impact}")
        lines.append(f"- 已排除的其他解释：{excluded}")
        lines.append(f"- 未知部分与审定状态：{unknown_text}")
        expected_text = _format_expected(
            (f.get("proposition") or {}).get("expected")
            if isinstance(f.get("proposition"), dict) else None)
        if expected_text:
            lines.append(f"- 命题预期与依据：{_collapse_ws(expected_text)[:300]}")
        lines.append(f"- 证据指针：{ptr_text}")
        if d.get("note") and not re.fullmatch(
            r"auto：按 L2\.5 verdict=[A-Za-z0-9_.-]+ 机械决定(?:（出处=ok）)?", str(d["note"])
        ):
            lines.append(f"- 备注：{d['note']}")
        lines.append("")
    return "\n".join(lines)


def _format_expected(expected):
    """把 proposition.expected 渲染成一行可读文本；只渲染显式字段。"""
    if expected is None:
        return ""
    if isinstance(expected, str):
        return expected.strip()
    if not isinstance(expected, dict):
        return ""
    parts = []
    if expected.get("decision"):
        parts.append("预期决定：%s" % expected["decision"])
    if expected.get("rule"):
        parts.append("规则：%s" % expected["rule"])
    if expected.get("rule_ref"):
        parts.append("引用：%s" % expected["rule_ref"])
    attrs = expected.get("attributes")
    reqs = expected.get("requirements") or expected.get("requirement")
    if isinstance(attrs, str):
        attrs = [attrs]
    if isinstance(reqs, str):
        reqs = [reqs]
    if isinstance(attrs, list):
        if isinstance(reqs, list) and len(reqs) >= len(attrs):
            parts.extend("属性 %s：%s" % (a, r) for a, r in zip(attrs, reqs))
            parts.extend(str(req) for req in reqs[len(attrs):])
        elif attrs:
            parts.append("属性：%s" % "、".join(str(a) for a in attrs))
    scope = expected.get("scope")
    if isinstance(scope, dict) and scope.get("cookie"):
        parts.append(
            "作用域：cookie=%s, domain=%s, path=%s, scheme=%s"
            % (
                scope.get("cookie"),
                scope.get("domain") or "host-only",
                scope.get("path") or "/",
                scope.get("scheme") or "",
            )
        )
    return "；".join(parts)


def _human_confirmed_section(human_confirmed, authz_cards, findings):
    """独立展示人工确认（Human Confirmed）条目，绝不混入自动确认计数。"""
    items = list(human_confirmed or [])
    if not items:
        return ""
    card_by_id = {
        c.get("card_id"): c for c in (authz_cards or [])
        if isinstance(c, dict) and c.get("card_id")
    }
    lines = [
        "## 【人工确认】",
        "",
        "> 说明：以下条目经人工依据业务权限规则拍板确认（`human_confirmed`），与自动确认分列统计。",
        "",
    ]
    for i, d in enumerate(items, 1):
        cid = d.get("card_id")
        card = card_by_id.get(cid) if cid else None
        f = _finding_for(d, findings)
        tgt = (card.get("target") if isinstance(card, dict) and isinstance(card.get("target"), dict)
               else (d.get("target") if isinstance(d.get("target"), dict) else {}))
        act = (card.get("actor") if isinstance(card, dict) and isinstance(card.get("actor"), dict)
               else (d.get("actor") if isinstance(d.get("actor"), dict) else {}))
        method = tgt.get("method") or _finding_req_method_url(f)[0] or "GET"
        url = tgt.get("url") or tgt.get("resource_family") or _finding_req_method_url(f)[1] or "—"
        title = d.get("title") or f.get("title") or f"人工确认越权 {cid or i}"
        sev = d.get("severity") or "high"
        refs = _dedupe_str_list(
            list(d.get("evidence_refs") or [])
            + ([d.get("evidence_ref")] if d.get("evidence_ref") else [])
            + (list(card.get("evidence_refs") or []) if isinstance(card, dict) else [])
        )
        observed = (
            d.get("observed")
            or ((card.get("observed_facts") or {}).get("summary") if isinstance(card, dict) else "")
            or f.get("assert_reason")
            or "—"
        )
        lines.append(f"### H{i}. {title}")
        lines.append("")
        if cid:
            lines.append(f"- 复核卡号：`{cid}`")
        if act.get("identity_id"):
            lines.append(
                f"- 执行身份：`{act.get('identity_id')}`"
                + (f"（角色：`{act.get('role')}`；租户：`{act.get('team')}`）"
                   if (act.get("role") or act.get("team")) else "")
            )
        lines.append(f"- 目标资源：`{method} {url}`")
        lines.append(f"- 观察事实：{str(observed)[:300]}")
        lines.append(f"- 裁决状态：`human_confirmed`（严重度：{sev}；审定方式：human）")
        if d.get("note"):
            lines.append(f"- 人工备注：{d['note']}")
        if refs:
            lines.append(f"- 证据指针：{_format_ref_chain(refs)}")
        if isinstance(card, dict) and card.get("repro_curl"):
            lines.append(f"- 一键复现：`{card['repro_curl']}`")
        lines.append("")
    return "\n".join(lines)


def _pending_section(rundir, *, downgraded_decisions=None, authz_cards=None, findings=None, l4_decisions=None):
    if isinstance(findings, dict):
        fmap = findings
    else:
        findings_list = state.read(rundir, "l2_findings") or []
        fmap = {}
        for f in findings_list:
            if not isinstance(f, dict):
                continue
            if f.get("finding_id"):
                fmap[f["finding_id"]] = f
            if f.get("task_id") is not None:
                fmap[f.get("task_id")] = f
    pending_cards = [
        c for c in (authz_cards or [])
        if isinstance(c, dict) and c.get("queue_state") not in ("human_confirmed", "legitimate")
    ]
    pending_card_ids = {c.get("card_id") for c in pending_cards if c.get("card_id")}

    raw_l4 = l4_decisions if isinstance(l4_decisions, list) else (state.read(rundir, "l4") or [])
    l4_decs = [d for d in raw_l4
               if isinstance(d, dict) and d.get("decision") not in ("human_confirmed", "legitimate") and (
                   d.get("decision") == "needs_confirm"
                   or d.get("status") == "needs_confirm"
                   or _is_isolated_item(d, fmap)
               )]
    seen = set()
    merged = []
    for d in l4_decs + list(downgraded_decisions or []):
        # 纯 authz_queue 卡片统一在下方人工确认卡章节渲染，避免重复输出。
        if d.get("source") == "authz_queue" and d.get("card_id") in pending_card_ids and not _finding_for(d, fmap):
            continue
        key = d.get("finding_id") or d.get("card_id") or ("task:%s" % d.get("task_id"))
        if key in seen:
            continue
        seen.add(key)
        merged.append(d)

    if not merged and not pending_cards:
        return "（本次没有待验证的假设）\n"
    lines = []
    for i, d in enumerate(merged, 1):
        f = _finding_for(d, fmap)
        tier = str(d.get("tier") or f.get("tier") or "")
        title = d.get("title") or f.get("title") or d.get("task_id") or "（未命名）"
        lines.append(f"### P{i}. [待确认] {title}")
        lines.append("")
        lines.append(f"- 状态：{d.get('review_state') or d.get('status') or 'needs_confirm'}")
        if tier:
            lines.append(f"- 证据等级：{tier}")
        if tier == "T2":
            method, url = _finding_req_method_url(f)
            prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
            target = prop.get("resource") or url
            if target:
                lines.append(f"- 目标：`{method} {target}`")
            expected = _observation_expected(f, prop)
            observed = next((
                text for value in (prop.get("observed"), f.get("assert_reason"),
                                   f.get("response_short"))
                if (text := _observation_text(value, expected))
            ), "")
            if observed:
                lines.append(f"- 已观察到：{observed[:300]}")
            expected_text = _format_expected(prop.get("expected"))
            if expected_text:
                lines.append(f"- 已知预期：{_collapse_ws(expected_text)[:300]}")
            missing = [str(x) for x in (f.get("missing") or d.get("missing") or [])
                       if str(x).strip()]
            if missing:
                lines.append(f"- 仍缺：{'；'.join(missing)}")
            refs = _dedupe_str_list(
                list(d.get("evidence_refs") or [])
                + ([d.get("evidence_ref")] if d.get("evidence_ref") else [])
                + list(f.get("evidence_refs") or [])
                + ([f.get("evidence_ref")] if f.get("evidence_ref") else [])
            )
            if refs:
                lines.append(f"- 证据指针：{_format_ref_chain(refs)}")
        if d.get("evidence_error"):
            lines.append(f"- 出处原因：{d['evidence_error']}")
        if d.get("note"):
            lines.append(f"- 说明：{d['note']}")
        lines.append("")

    if pending_cards:
        lines.append("### 越权人工复核卡（1 分钟拍板）")
        lines.append("")
        lines.append(authz_queue.render_cards_markdown(pending_cards))
    return "\n".join(lines)


def _info_advisory_section(rundir, *, info_advisories=None, findings=None):
    items = list(info_advisories or [])
    if not items:
        return ""
    fmap = findings if isinstance(findings, dict) else {}
    lines = ["## 【低危配置提示】", ""]
    for i, d in enumerate(items, 1):
        f = _finding_for(d, fmap)
        method, url = _finding_req_method_url(f)
        title = d.get("title") or f.get("title") or "（无标题）"
        prov_ok = d.get("_provenance_ok", True)
        ev_ref = str(d.get("_resolved_ref") or f.get("evidence_ref") or "").strip()
        excluded = _excluded_explanations(f)
        lines.append(f"### I{i}. {title}")
        lines.append("")
        lines.append(f"- 对象：`{method} {url or '—'}`")
        if excluded and excluded != "未记录额外对照实验":
            lines.append(f"- 核查明细：{excluded}")
        if not prov_ok:
            pstat = d.get("_provenance_status") or "missing"
            lines.append(
                f"- 证据出处：⚠️ 证据出处警告（{pstat}）：缺少可解析到本批次 logs/ 的日志行指针，建议按 strict 模式复核"
            )
        elif ev_ref:
            lines.append(f"- 证据指针：`{ev_ref}`")
        lines.append("")
    return "\n".join(lines)


_COVERAGE_REASONS = {
    "state_change": {
        "state_change_probe_disabled": "主动写探针关闭（FX_ALLOW_STATE_CHANGE_PROBE=0）",
        "state_change_disabled": "断言关闭（FX_ASSERT_STATE_CHANGE=0）",
        "state_change_write_not_authorized": "任务未授权写入",
        "state_change_fixture_not_resettable": "任务缺少可复位夹具",
        "state_change_gate_skipped": "写入门禁拦截",
    },
    "browser_xss": {
        "browser_probe_unavailable": "浏览器不可用",
        "browser_observe_failed": "浏览器观测失败",
        "browser_preexisting_marker": "基线已有探针标记",
    },
}


def _coverage_limits(tasks, attempts_by_task):
    by_id = {t["task_id"]: t for t in tasks
             if isinstance(t, dict) and isinstance(t.get("task_id"), str)}
    categories = {}
    for tid in by_id.keys() | attempts_by_task.keys():
        task = by_id.get(tid, {})
        for row in [task, *attempts_by_task.get(tid, [])]:
            for category, labels in _COVERAGE_REASONS.items():
                reason = next((row[k] for k in ("skip_reason", "assert_error", "stop_reason",
                                                "primary_failure", "error")
                               if isinstance(row.get(k), str) and row[k] in labels), None)
                if (not reason and category == "state_change"
                        and row.get("source") == "harness:state_change_gate_skipped"):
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
                        continue  # 无法解析的 URL 仍计入任务数，不展示原文中的凭据。
                    if path.startswith("/"):
                        display = urllib.parse.quote(path, safe="/%:@-._~", errors="replace")
                        group["endpoints"].add(f"{method} {display}")
    return {name: {"task_count": len(g["tasks"]), "endpoints": sorted(g["endpoints"]),
                   "reasons": sorted(g["reasons"])} for name, g in sorted(categories.items())}


def run(rundir, *, include_info=None):
    meta = state.read(rundir, "meta") or {}
    cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    profile = _parsers.normalize_profile(cfg.get("profile") or "blackbox")
    with _parsers.runtime_profile(profile, flag_regex=cfg.get("flag_regex")):
        return _run_report_inner(rundir, meta=meta, profile=profile, include_info=include_info)


def _run_report_inner(rundir, *, meta, profile, include_info=None):
    eff_include_info = include_info_findings(meta, include_info=include_info)
    ckpt = state.read(rundir, "checkpoint")
    ckpt = ckpt if isinstance(ckpt, dict) else {}
    elapsed_sec = ckpt.get("elapsed_sec")

    l1_tasks = state.read(rundir, "l1") or []
    attempts_by_task = _attempts_by_task(rundir)
    coverage = _coverage_limits(l1_tasks, attempts_by_task)
    partitioned = _partition_decisions(
        rundir, attempts_by_task=attempts_by_task, include_info=eff_include_info,
    )
    accepted_list, _findings, pmeta = partitioned
    human_confirmed = pmeta.get("human_confirmed") or []
    legitimate_rejected = pmeta.get("legitimate_rejected") or []
    authz_cards = pmeta.get("authz_queue") or []
    pending_cards = [
        c for c in authz_cards
        if isinstance(c, dict) and c.get("queue_state") not in ("human_confirmed", "legitimate")
    ]
    ctf_flags = pmeta.get("ctf_flags") or []
    info_sec = _info_advisory_section(
        rundir,
        info_advisories=pmeta.get("info_advisories"),
        findings=_findings,
    )
    human_sec = _human_confirmed_section(human_confirmed, authz_cards, _findings)

    # 统计未裁决条目数（去重，含 L5 strict 降级项与隔离项，复用 _partition_decisions 已加载的 l4_decisions）
    l4_raw = pmeta.get("l4_decisions") if isinstance(pmeta.get("l4_decisions"), list) else (state.read(rundir, "l4") or [])
    pending_l4_keys = {
        (d.get("card_id") or d.get("finding_id") or f"task:{d.get('task_id')}")
        for d in l4_raw
        if isinstance(d, dict) and d.get("decision") not in ("human_confirmed", "legitimate", "reject")
        and (d.get("decision") != "accept" or _is_isolated_item(d, _findings))
    }
    for d in pmeta.get("downgraded_decisions") or []:
        if isinstance(d, dict):
            pending_l4_keys.add(d.get("card_id") or d.get("finding_id") or f"task:{d.get('task_id')}")
    pending_card_ids = {c.get("card_id") for c in pending_cards if c.get("card_id")}
    pending_total = len(pending_l4_keys | pending_card_ids)

    t2_mode = "开启" if os.environ.get("FX_ASSERT_EMIT_T2", "1") != "0" else "关闭"
    header_lines = [
        "# 测试报告",
        "",
        f"- 目标：{meta.get('target', '—')}",
        f"- 授权范围：{', '.join(meta.get('scope') or [])}",
        f"- 运行档位：{profile}",
        f"- 自动确认：{len(accepted_list)} 条",
        f"- 人工确认：{len(human_confirmed)} 条",
        f"- 未裁决（待人工复核）：{pending_total} 条（越权复核卡 {len(pending_cards)} 张）",
        f"- 合法 / 已拒绝：{len(legitimate_rejected)} 条",
    ]
    if profile == "ctf" or ctf_flags:
        header_lines.append(f"- 夺旗数（CTF）：{len(ctf_flags)} 个")
    if isinstance(elapsed_sec, (int, float)) and not isinstance(elapsed_sec, bool):
        header_lines.append(f"- 总耗时：{float(elapsed_sec):.1f}s")
    header_lines.extend([
        f"- T2 发布模式：{t2_mode}（FX_ASSERT_EMIT_T2）",
        f"- 生成时间：{state.now()}",
        "",
    ])

    parts = header_lines + [
        "## 【已证实】",
        "",
        "### 结构化（供机器读取）",
        "",
        _confirmed_json_blocks(rundir, partitioned=partitioned),
        "### 人读版本",
        "",
        _confirmed_section(rundir, partitioned=partitioned),
    ]
    if human_sec:
        parts.append(human_sec)
    if info_sec:
        parts.append(info_sec)
    parts.extend([
        "## 【待验证】",
        "",
        _pending_section(
            rundir,
            downgraded_decisions=pmeta["downgraded_decisions"],
            authz_cards=authz_cards,
            findings=_findings,
            l4_decisions=l4_raw,
        ),
    ])
    parts.extend(["", _negative_section(rundir, decisions=l4_raw, findings=_findings)])
    if coverage:
        parts.extend(["", "## 【覆盖限制】", ""])
        for name, group in coverage.items():
            why = "、".join(_COVERAGE_REASONS[name][r] for r in group["reasons"])
            status = "本类未测" if name == "state_change" else "探针失败涉及"
            parts.append(f"- {name} {status} {group['task_count']} 个任务（{why}）。")
            if group["endpoints"]:
                parts.append("  人工复核目标：" + "、".join(f"`{ep}`" for ep in group["endpoints"]))
    try:
        import resource_graph as _rg_mod
        _to_appendix = _rg_mod.format_test_objects_appendix(rundir)
    except Exception:                                             # noqa: BLE001
        _to_appendix = ""
    if _to_appendix:
        parts.extend(["", _to_appendix])
    text = "\n".join(parts)
    state.write_report(rundir, text)

    l2_folded = [
        {
            "task_id": t.get("task_id"),
            "folded_into": t.get("finding_deduped_into"),
            "attack": t.get("attack"),
            "endpoint": t.get("endpoint"),
        }
        for t in l1_tasks
        if isinstance(t, dict) and t.get("finding_deduped_into")
    ]
    info_list = pmeta.get("info_advisories") or []
    state.write(
        rundir,
        "l5_meta",
        {
            "generated_at": state.now(),
            "profile": profile,
            "auto_confirmed_count": len(accepted_list),
            "human_confirmed_count": len(human_confirmed),
            "pending_review_count": pending_total,
            "authz_queue_count": len(authz_cards),
            "authz_queue_pending_count": len(pending_cards),
            "legitimate_count": len(legitimate_rejected),
            **({"ctf_flags_count": len(ctf_flags)} if profile == "ctf" else {}),
            "elapsed_sec": round(float(elapsed_sec), 3) if isinstance(elapsed_sec, (int, float)) and not isinstance(elapsed_sec, bool) else None,
            "human_confirmed_card_ids": [d.get("card_id") for d in human_confirmed if d.get("card_id")],
            "untested_categories": coverage,
            "state_change_gate_skipped_count": coverage.get("state_change", {}).get("task_count", 0),
            "browser_probe_failures_count": coverage.get("browser_xss", {}).get("task_count", 0),
            "provenance_gate_mode": pmeta["gate_mode"],
            "confirmed_task_ids": [d.get("task_id") for d in accepted_list if d.get("task_id") is not None],
            "include_info_findings": bool(eff_include_info),
            "info_advisory_count": len(info_list),
            "info_advisory_task_ids": [d.get("task_id") for d in info_list if d.get("task_id") is not None],
            "l2_folded": l2_folded,
            "l5_folded": pmeta["l5_folded"],
            "provenance_warnings": pmeta["provenance_warnings"],
            "provenance_downgraded": pmeta["provenance_downgraded"],
        },
    )
    return text
