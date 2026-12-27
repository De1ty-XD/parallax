#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""附件与管辖关系判定（纯函数，无网络/文件 I/O）。
以 (resource_type, collection_scope, object_id, ref) 保留复合引用，分离直接观察与显式继承规则；
仅显式继承规则或同对象元数据独立拒绝可确立 T3，允许分享判 explained，缺依据或有歧义降为 T2。
"""
import hashlib
import urllib.parse

import confidentiality
import entities
import ownership


_norm_path = ownership._norm_path
_clean_str = ownership._clean_str


def make_resource_ref(*, resource_type, collection_scope, object_id, ref=""):
    """构造带资源类型、集合范围、对象标识与原文位置的可核对引用。"""
    return {
        "resource_type": str(resource_type or "object").strip().lower(),
        "collection_scope": _norm_path(collection_scope) if collection_scope else "",
        "object_id": _clean_str(object_id),
        "ref": _clean_str(ref) or "",
    }


def compute_content_digest(body, *, truncated=False):
    """计算正文摘要；截断时严格标为 preserved_prefix，仅声明已保留片段相同。"""
    text = entities._as_text(body)
    is_trunc = entities._is_truncated(text, truncated)
    clean = entities._strip_truncation_marker(text)
    h = hashlib.sha256(clean.encode("utf-8", "replace")).hexdigest()
    return {
        "digest": "sha256:" + h,
        "scope": "preserved_prefix" if is_trunc else "whole_body",
        "truncated": is_trunc,
        "byte_length": len(clean.encode("utf-8", "replace")),
    }


def _validate_inheritance_rule(rule):
    """校验管辖/继承规则：必须写明父对象类型、子资源类型、操作、决定与 rule_ref。"""
    if not isinstance(rule, dict):
        return None, "继承规则必须为结构化字典"
    if rule.get("applies") is False:
        return None, "继承规则声明 applies=false"
    text = str(rule.get("text") or rule.get("rule") or "").strip()
    rule_ref = str(rule.get("rule_ref") or rule.get("ref") or rule.get("source") or "").strip()
    if not text or not rule_ref:
        return None, "继承规则缺少规则原文或 rule_ref"
    if confidentiality._GT_FORBIDDEN_RE.search(rule_ref) or confidentiality._GT_FORBIDDEN_RE.search(text):
        return None, "禁止将真值标签充当管辖继承规则引用"
    decision = str(rule.get("decision") or "").strip().lower()
    if decision not in ("allow", "deny"):
        return None, "继承规则缺少可判定决定（allow/deny）"

    parent_type = str(rule.get("parent_resource_type") or rule.get("parent_type") or "").strip().lower()
    child_type = str(rule.get("child_resource_type") or rule.get("child_type") or "").strip().lower()
    if not parent_type or not child_type:
        return None, "继承规则必须写明适用的父对象类型（parent_resource_type）与子资源类型（child_resource_type）"

    raw_ops = rule.get("operations")
    if isinstance(raw_ops, str):
        ops = [raw_ops.strip().lower()]
    elif isinstance(raw_ops, (list, tuple, set)):
        ops = [str(o).strip().lower() for o in raw_ops if str(o).strip()]
    elif isinstance(rule.get("operation"), str) and rule["operation"].strip():
        ops = [rule["operation"].strip().lower()]
    else:
        ops = []
    if not ops:
        return None, "继承规则必须写明适用操作（operations）"

    subject = rule.get("subject", {})
    err = ownership.validate_subject(subject)
    if err:
        return None, err
    child_ids = None
    if isinstance(rule.get("child_ids"), (list, tuple, set)):
        child_ids = {str(x).strip() for x in rule["child_ids"] if str(x).strip()}
    elif _clean_str(rule.get("child_id")):
        child_ids = {_clean_str(rule.get("child_id"))}

    parent_ids = None
    if isinstance(rule.get("parent_ids"), (list, tuple, set)):
        parent_ids = {str(x).strip() for x in rule["parent_ids"] if str(x).strip()}
    elif _clean_str(rule.get("parent_id")):
        parent_ids = {_clean_str(rule.get("parent_id"))}

    col_scope = _norm_path(rule.get("collection_scope") or "") if rule.get("collection_scope") else None

    return {
        "rule_id": str(rule.get("rule_id") or rule_ref),
        "rule_ref": rule_ref,
        "basis_kind": str(rule.get("basis_kind") or "governance").strip(),
        "parent_resource_type": parent_type,
        "parent_ids": parent_ids,
        "child_resource_type": child_type,
        "child_ids": child_ids,
        "collection_scope": col_scope,
        "operations": ops,
        "subject": dict(subject),
        "decision": decision,
        "text": text,
        "source_refs": list(dict.fromkeys(
            [rule_ref] + [
                str(r).strip() for r in (rule.get("source_refs") or [])
                if isinstance(r, str) and r.strip() and not confidentiality._GT_FORBIDDEN_RE.search(r)
            ]
        )),
    }, None


def _refs_same_scoped_object(a, b):
    """严格比对 (resource_type, collection_scope, object_id)，三者均非空才可认定同一受控对象。"""
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    rt_a = str(a.get("resource_type") or "").strip().lower()
    rt_b = str(b.get("resource_type") or "").strip().lower()
    cs_a = _norm_path(a.get("collection_scope") or "")
    cs_b = _norm_path(b.get("collection_scope") or "")
    id_a = _clean_str(a.get("object_id"))
    id_b = _clean_str(b.get("object_id"))
    return bool(rt_a and cs_a and id_a and rt_a == rt_b and cs_a == cs_b and id_a == id_b)


def evaluate_attachment_governance(
    gov_ctx,
    actor,
    *,
    operation="read",
    body="",
    truncated=False,
    conflicts=None,
    resource_url="",
):
    """评估附件与所属对象的管辖关系，严格分离直接观察与继承授权规则。"""
    gov = gov_ctx if isinstance(gov_ctx, dict) else {}
    actor = actor if isinstance(actor, dict) else {}
    principal = str(actor.get("identity_id") or "anonymous")
    actor_team = str(actor.get("team") or "").strip().lower() or None
    op_norm = str(operation or "read").strip().lower()

    raw_c1 = conflicts if isinstance(conflicts, (list, tuple, set)) else []
    raw_c2 = actor.get("conflicts") if isinstance(actor.get("conflicts"), (list, tuple, set)) else []
    raw_conflicts = list(raw_c1) + list(raw_c2)
    conflict_fields = []
    for c in raw_conflicts:
        lbl = str(c.get("field") or c) if isinstance(c, dict) else str(c)
        if lbl.strip() and lbl.strip() not in conflict_fields:
            conflict_fields.append(lbl.strip())

    # 构造附件与父对象的复合引用，避免跨集合同名 ID 串联。
    att_raw = gov.get("attachment") if isinstance(gov.get("attachment"), dict) else {}
    parent_raw = gov.get("parent") if isinstance(gov.get("parent"), dict) else {}

    att_ref = make_resource_ref(
        resource_type=att_raw.get("resource_type") or "attachment",
        collection_scope=att_raw.get("collection_scope") or "",
        object_id=att_raw.get("object_id") or att_raw.get("id"),
        ref=att_raw.get("ref") or resource_url,
    )
    parent_ref = make_resource_ref(
        resource_type=parent_raw.get("resource_type") or "project",
        collection_scope=parent_raw.get("collection_scope") or "",
        object_id=parent_raw.get("object_id") or parent_raw.get("id"),
        ref=parent_raw.get("ref") or "",
    )
    parent_owner = _clean_str(parent_raw.get("owner"))
    parent_team = str(parent_raw.get("team") or "").strip().lower() or None

    memberships = []
    raw_mems = gov.get("memberships")
    for m in (raw_mems if isinstance(raw_mems, (list, tuple)) else ()):
        if not isinstance(m, dict):
            continue
        m_oid = _clean_str(m.get("object_id") or m.get("id"))
        if att_ref["object_id"] and m_oid and m_oid != att_ref["object_id"]:
            continue
        memberships.append({
            "resource_type": str(m.get("resource_type") or att_ref["resource_type"]).strip().lower(),
            "collection_scope": _norm_path(m.get("collection_scope") or m.get("collection_url") or ""),
            "object_id": m_oid or att_ref["object_id"],
            "parent_type": str(m.get("parent_resource_type") or m.get("parent_type") or parent_ref["resource_type"]).strip().lower(),
            "parent_id": _clean_str(m.get("parent_id") or parent_ref["object_id"]),
            "parent_team": str(m.get("parent_team") or parent_team or "").strip().lower() or None,
            "parent_owner": _clean_str(m.get("parent_owner") or parent_owner),
            "record_ref": _clean_str(m.get("record_ref") or m.get("collection_url")) or "",
        })

    # 若附件未绑定单一 collection_scope 且出现在多个集合中 → multiple_collections 歧义
    distinct_scopes = {m["collection_scope"] for m in memberships if m.get("collection_scope")}
    distinct_parents = {(m["parent_type"], m["parent_id"]) for m in memberships if m.get("parent_id")}
    matched_membership = None
    ambiguity = None
    if att_ref["collection_scope"]:
        scoped = [m for m in memberships if m["collection_scope"] == att_ref["collection_scope"]]
        if len(scoped) == 1:
            matched_membership = scoped[0]
        elif len(scoped) > 1:
            p_set = {(m["parent_type"], m["parent_id"]) for m in scoped if m.get("parent_id")}
            if len(p_set) > 1:
                ambiguity = "conflicting_parent"
            else:
                matched_membership = scoped[0]
    else:
        if len(distinct_scopes) > 1 or len(distinct_parents) > 1:
            ambiguity = "multiple_collections"
        elif len(memberships) == 1:
            matched_membership = memberships[0]
            att_ref["collection_scope"] = matched_membership["collection_scope"]

    if matched_membership:
        if not parent_ref["object_id"] and matched_membership.get("parent_id"):
            parent_ref["object_id"] = matched_membership["parent_id"]
        if not parent_ref["collection_scope"] and matched_membership.get("collection_scope"):
            parent_ref["collection_scope"] = matched_membership["collection_scope"]
        if not parent_team and matched_membership.get("parent_team"):
            parent_team = matched_membership["parent_team"]
        if not parent_owner and matched_membership.get("parent_owner"):
            parent_owner = matched_membership["parent_owner"]

    # 四类直接观察分栏记录，不互相隐式推导为授权规则。
    parent_denial = gov.get("parent_list_denial") if isinstance(gov.get("parent_list_denial"), dict) else None
    parent_denied_for_actor = (
        isinstance(parent_denial, dict)
        and str(parent_denial.get("actor") or "").strip().lower() == principal.lower()
        and parent_denial.get("status") in (401, 403, 407)
    )
    raw_other = gov.get("other_identity_denials")
    other_denials = [
        {
            "actor": str(d.get("actor") or ""),
            "url": str(d.get("url") or ""),
            "status": d.get("status"),
            "ref": str(d.get("ref") or ""),
            "note": "仅记录其他身份被拒的直接观察，不构成当前主体的附件读取规则",
        }
        for d in (raw_other if isinstance(raw_other, (list, tuple)) else ())
        if isinstance(d, dict)
    ]
    path_hierarchy = None
    if gov.get("path_parent") or parent_ref["ref"]:
        path_hierarchy = {
            "child_url": str(resource_url or att_ref["ref"] or ""),
            "parent_url": str(gov.get("path_parent") or parent_ref["ref"] or ""),
            "note": "仅记录路径父子形态，默认不沿 URL 层级继承权限",
        }

    # 内容摘要比对：truncated 时仅声明已保留片段相同。
    digest_obs = None
    raw_digest_cmp = gov.get("content_digest") if isinstance(gov.get("content_digest"), dict) else None
    cur_digest = compute_content_digest(body, truncated=truncated) if body else None
    if raw_digest_cmp is not None:
        is_trunc = bool(raw_digest_cmp.get("truncated")) or (cur_digest["truncated"] if cur_digest else False) or bool(truncated)
        scope = "preserved_prefix" if is_trunc else str(raw_digest_cmp.get("scope") or "whole_body")
        same = bool(raw_digest_cmp.get("match"))
        if not same and cur_digest and raw_digest_cmp.get("peer_digest"):
            same = cur_digest["digest"] == str(raw_digest_cmp["peer_digest"])
        digest_obs = {
            "actor_a": str(raw_digest_cmp.get("peer_actor") or raw_digest_cmp.get("actor_a") or ""),
            "actor_b": principal,
            "digest": raw_digest_cmp.get("digest") or (cur_digest["digest"] if cur_digest else None),
            "scope": scope,
            "truncated": is_trunc,
            "match": same,
            "note": (
                "正文摘要不一致（或未匹配）"
                if not same
                else (
                    "已保留片段相同（正文被截断，不能据此证明全文相同；摘要相同仅作直接观察）"
                    if is_trunc
                    else "正文摘要相同（仅证明跨主体读取到相同字节，不单独建立权限规则）"
                )
            ),
        }

    direct_observations = {
        "membership": (
            {**matched_membership, "note": "仅证明附件属于该父集合分组，不自动证明父集合权限继承到附件读取"}
            if matched_membership else None
        ),
        "parent_list_denial": (
            {
                "actor": str(parent_denial.get("actor") or ""),
                "url": str(parent_denial.get("url") or ""),
                "status": parent_denial.get("status"),
                "ref": str(parent_denial.get("ref") or ""),
                "note": "仅记录父集合列表对该主体受限的直接观察，默认不继承到附件读取",
            }
            if parent_denial else None
        ),
        "other_identity_denials": other_denials,
        "path_hierarchy": path_hierarchy,
        "content_digest": digest_obs,
    }

    def _out(tier, *, missing=None, expected=None, observed="", reason="", matched_rule=None):
        return {
            "attachment_ref": att_ref,
            "parent_ref": parent_ref,
            "ambiguity": ambiguity,
            "direct_observations": direct_observations,
            "matched_rule": matched_rule,
            "tier": tier,
            "missing": list(missing or []),
            "expected": expected,
            "observed": observed,
            "reason": reason or observed,
        }

    same_owner = bool(parent_owner and parent_owner.lower() == principal.lower())
    same_team = bool(parent_team and actor_team and parent_team == actor_team and not parent_denied_for_actor)
    if same_owner or same_team:
        return _out(
            "explained",
            observed="主体 %s 属于附件所属对象（%s:%s，团队=%s）的授权范围内，符合访问预期"
            % (principal, parent_ref["resource_type"], parent_ref["object_id"] or "?", parent_team or parent_owner),
        )

    obs_parts = [
        "主体 %s 读取附件 %s（类型=%s，集合范围=%s，引用=%s）"
        % (principal, att_ref["object_id"] or "未知", att_ref["resource_type"],
           att_ref["collection_scope"] or "未绑定", att_ref["ref"] or resource_url or "—")
    ]
    if matched_membership:
        obs_parts.append("集合成员指向父对象 %s:%s（%s）" % (
            parent_ref["resource_type"], parent_ref["object_id"] or "?",
            matched_membership["record_ref"] or "—",
        ))
    if parent_denied_for_actor:
        obs_parts.append("父列表对 %s 返回 HTTP %s（%s）" % (
            principal, parent_denial["status"], parent_denial.get("ref") or "—"
        ))
    if digest_obs and digest_obs.get("match"):
        obs_parts.append("与 %s %s" % (
            digest_obs["actor_a"] or "其他主体",
            "已保留片段相同" if digest_obs["truncated"] else "正文摘要相同",
        ))
    obs_text = "；".join(obs_parts)

    if conflict_fields:
        return _out(
            "T2",
            missing=["主体声明存在冲突（%s），无法确认附件管辖授权" % "、".join(conflict_fields)],
            observed=obs_text,
        )
    if ambiguity:
        amb_desc = (
            "不同集合中出现同名对象 ID=%s 且未绑定集合范围（multiple_collections），禁止跨集合串联"
            % (att_ref["object_id"] or "?")
            if ambiguity == "multiple_collections"
            else "附件关联的父对象存在冲突（conflicting_parent）"
        )
        return _out("T2", missing=[amb_desc], observed="%s；%s" % (obs_text, amb_desc))

    rules_in = gov.get("inheritance_rules")
    if rules_in is None:
        rules_in = gov.get("governance_rules")
    if isinstance(rules_in, dict):
        rules_in = [rules_in]
    elif not isinstance(rules_in, (list, tuple)):
        rules_in = []
    matched_allow = None
    matched_exempt = None
    matched_deny = None
    invalid_notes = []
    unknown_role_notes = []

    for raw_r in rules_in:
        nr, err = _validate_inheritance_rule(raw_r)
        if err:
            invalid_notes.append(err)
            continue
        if nr["parent_resource_type"] not in ("*", parent_ref["resource_type"]):
            continue
        if nr["parent_ids"] and (not parent_ref["object_id"] or parent_ref["object_id"] not in nr["parent_ids"]):
            continue
        if nr["child_resource_type"] not in ("*", att_ref["resource_type"]):
            continue
        if nr["child_ids"] and (not att_ref["object_id"] or att_ref["object_id"] not in nr["child_ids"]):
            continue
        # 规则限定 collection_scope 时，附件须绑定同一非空值方可匹配。
        if nr["collection_scope"] and (not att_ref["collection_scope"] or nr["collection_scope"] != att_ref["collection_scope"]):
            continue
        if "*" not in nr["operations"] and op_norm not in nr["operations"]:
            continue
        sm, sm_why = ownership._rule_matches_subject(
            nr, actor, is_same_owner=False, owner_team=parent_team,
        )
        if sm == "exempt":
            if nr["decision"] == "deny" and matched_exempt is None:
                matched_exempt = (nr, sm_why)
            continue
        if sm == "unknown_role":
            unknown_role_notes.append(sm_why)
            continue
        if sm != "match":
            continue
        if nr["decision"] == "allow":
            matched_allow = (nr, sm_why)
        elif nr["decision"] == "deny":
            matched_deny = (nr, sm_why)

    # 项目受限但附件允许分享 → explained
    effective_allow = matched_allow or (matched_exempt if matched_deny is None else None)
    if effective_allow is not None:
        rule, why = effective_allow
        expected = {
            "decision": "allow",
            "basis_kind": rule["basis_kind"],
            "parent_resource_type": rule["parent_resource_type"],
            "child_resource_type": rule["child_resource_type"],
            "operations": list(rule["operations"]),
            "rule": rule["text"],
            "rule_ref": rule["rule_ref"],
            "source_refs": list(rule["source_refs"]),
        }
        return _out(
            "explained",
            expected=expected,
            observed="%s；适用规则 %s 明确允许附件读取/分享（%s）" % (obs_text, rule["rule_ref"], why),
            matched_rule=rule,
        )

    # 附件明确继承读取限制 → T3
    parent_restricted = parent_denied_for_actor or bool(parent_team and actor_team and parent_team != actor_team)
    if matched_deny is not None and matched_membership is not None and parent_restricted:
        rule, _why = matched_deny
        expected = {
            "decision": "deny",
            "basis_kind": rule["basis_kind"],
            "parent_resource_type": rule["parent_resource_type"],
            "parent_id": parent_ref["object_id"],
            "child_resource_type": rule["child_resource_type"],
            "child_id": att_ref["object_id"],
            "collection_scope": att_ref["collection_scope"],
            "operations": list(rule["operations"]),
            "rule": rule["text"],
            "rule_ref": rule["rule_ref"],
            "source_refs": list(rule["source_refs"]),
        }
        return _out(
            "T3",
            expected=expected,
            observed=obs_text,
            reason="%s；违反管辖继承规则 %s（父对象=%s，子资源=%s，操作=%s）" % (
                obs_text, rule["rule_ref"], rule["parent_resource_type"],
                rule["child_resource_type"], "/".join(rule["operations"]),
            ),
            matched_rule=rule,
        )

    same_obj_deny = gov.get("same_object_denial") if isinstance(gov.get("same_object_denial"), dict) else None
    if (same_obj_deny
            and str(same_obj_deny.get("actor") or "").strip().lower() == principal.lower()
            and same_obj_deny.get("status") in (401, 403, 407)
            and str(same_obj_deny.get("operation") or "read").strip().lower() == op_norm
            and _refs_same_scoped_object(same_obj_deny.get("target_ref"), att_ref)):
        dref = str(same_obj_deny.get("ref") or same_obj_deny.get("url") or "").strip()
        if dref and not confidentiality._GT_FORBIDDEN_RE.search(dref):
            expected = {
                "decision": "deny",
                "basis_kind": "governance",
                "parent_resource_type": parent_ref["resource_type"],
                "child_resource_type": att_ref["resource_type"],
                "child_id": att_ref["object_id"],
                "collection_scope": att_ref["collection_scope"],
                "operations": [op_norm],
                "rule": "同一附件的元数据读取端点已对该主体返回拒绝，内容下载端点应保持一致拒绝",
                "rule_ref": dref,
                "source_refs": [dref],
            }
            return _out(
                "T3",
                expected=expected,
                observed="%s；同附件元数据端点对 %s 返回 HTTP %s（%s）" % (
                    obs_text, principal, same_obj_deny["status"], dref
                ),
            )

    if unknown_role_notes:
        return _out("T2", missing=unknown_role_notes, observed=obs_text)

    if matched_deny is not None and (matched_membership is None or not parent_restricted):
        miss = []
        if matched_membership is None:
            miss.append("缺少附件与所属父对象的集合成员关系引用")
        if not parent_restricted:
            miss.append("缺少该主体对所属父对象受限的独立观察")
        return _out("T2", missing=miss, observed=obs_text)

    has_clue = bool(matched_membership and (parent_restricted or (digest_obs and digest_obs.get("match"))))
    if has_clue:
        miss = invalid_notes if invalid_notes else [
            "缺少覆盖主体 %s 对附件（%s:%s @ %s）执行 %s 的管辖继承规则（父列表受限、其他身份被拒、路径父子与相同摘要均仅作直接观察）"
            % (principal, att_ref["resource_type"], att_ref["object_id"] or "?",
               att_ref["collection_scope"] or "未绑定", op_norm)
        ]
        return _out("T2", missing=miss, observed=obs_text)

    return _out(
        "T1",
        observed="%s；缺少附件所属对象关系与管辖授权依据" % obs_text,
    )


__all__ = [
    "make_resource_ref",
    "compute_content_digest",
    "evaluate_attachment_governance",
]
