#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对象归属与操作授权判定（纯函数，无网络/文件 I/O）。
拆分归属解析（resolve_object_ownership）与操作授权（evaluate_operation_authz）；
列表范围不得外推为详情读取规则，归属存在歧义时最高为 T2，不支撑 T3。
"""
import os
import re
import urllib.parse

import confidentiality

_METHOD_TO_OP = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "write",
    "PUT": "write",
    "PATCH": "write",
    "DELETE": "delete",
}

_OWNER_FIELDS = ("owner", "owner_id", "user", "user_id", "uid", "account", "email", "created_by")
_TEAM_FIELDS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")
_ID_FIELDS = ("id", "object_id", "uuid", "key", "slug")
_OWNER_FIELD_RANK = {
    "owner": 0, "owner_id": 1, "ownerid": 1, "created_by": 2, "createdby": 2,
    "user_id": 3, "userid": 3, "uid": 4, "user": 5, "username": 6,
    "account": 7, "account_id": 7, "email": 8, "sub": 9, "principal": 10,
}
_TEAM_FIELD_RANK = {
    "team": 0, "team_id": 1, "tenant": 2, "tenant_id": 3, "org": 4,
    "org_id": 5, "organization": 6, "workspace": 7, "workspace_id": 8,
    "department": 9, "dept": 10,
}


class OwnershipIndex(dict):
    """归属索引容器：dict 视图保持 by_id 向后兼容，另以 by_scoped_id[(scope, oid)] 承载集合内归属。"""

    def __init__(self, by_id=None, by_scoped_id=None):
        super().__init__(by_id or {})
        self.by_scoped_id = dict(by_scoped_id or {})

    @property
    def by_id(self):
        return self


def operation_from_method(method):
    return _METHOD_TO_OP.get(str(method or "GET").strip().upper(), "read")


def _clean_str(val):
    if isinstance(val, str) and val.strip():
        return val.strip()
    if isinstance(val, int) and not isinstance(val, bool):
        return str(val)
    return None


def _norm_path(url_or_path):
    s = str(url_or_path or "").strip()
    if not s:
        return ""
    try:
        p = urllib.parse.urlsplit(s).path or "/"
    except ValueError:
        p = s
    return p.rstrip("/") or "/"


def infer_operation_scope(url_or_path, *, explicit_scope=None, is_collection_response=False):
    """推断本次操作的资源作用域：list / detail / download / collection。"""
    if isinstance(explicit_scope, str) and explicit_scope.strip():
        return explicit_scope.strip().lower()
    if is_collection_response:
        return "list"
    path = _norm_path(url_or_path)
    segs = [s for s in path.split("/") if s]
    if not segs:
        return "detail"
    last = segs[-1].lower()
    if last in ("content", "download", "raw", "blob", "export"):
        return "download"
    # 末段像对象 ID（纯数字 / 前缀+数字 / UUID）→ detail
    if (last.isdigit()
            or re.fullmatch(r"[a-z]{1,6}[-_]\d{1,12}", last, re.I)
            or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", last, re.I)):
        return "detail"
    return "detail"


def make_object_key(*, resource_type="object", collection_scope="", object_id=None):
    """构造含资源类型、集合范围和对象标识的复合键，避免跨集合同名 ID 串联。"""
    return {
        "resource_type": str(resource_type or "object").strip().lower(),
        "collection_scope": _norm_path(collection_scope) if collection_scope else "",
        "object_id": _clean_str(object_id),
    }


def _finalize_ownership_entry(entry, *, scoped=False):
    obs = entry.get("observations") or []
    scopes = {o["collection_scope"] for o in obs if o.get("collection_scope")}
    owners = {o["owner"].lower() for o in obs if o.get("owner")}
    if not scoped and len(scopes) > 1:
        entry["status"] = "ambiguous"
        entry["reason"] = "multiple_collections"
    elif len(owners) > 1:
        entry["status"] = "ambiguous"
        entry["reason"] = "conflicting_owner"
    elif len(owners) == 1:
        entry["status"] = "confirmed"
        entry["reason"] = None
    else:
        entry["status"] = "unknown"
        entry["reason"] = "no_owner_observed"
    return entry


def build_ownership_index_from_records(collection_observations):
    """从多个集合响应观察构造成员归属索引，保留各集合路径与时间，自动标记跨集合/冲突属主。

    collection_observations 每项：
      {
        "collection_url": str,
        "collection_scope": str (可选，默认取 collection_url path),
        "resource_type": str (可选，默认 "object"),
        "observed_at": str|int|float|None,
        "records": [EntitySet Record 或 dict],
      }
    """
    by_id = {}
    by_scoped_id = {}
    for col_obs in (collection_observations if isinstance(collection_observations, (list, tuple)) else ()):
        if not isinstance(col_obs, dict):
            continue
        col_url = str(col_obs.get("collection_url") or "")
        col_scope = _norm_path(col_obs.get("collection_scope") or col_url)
        res_type = str(col_obs.get("resource_type") or "object").strip().lower()
        obs_at = col_obs.get("observed_at")
        raw_recs = col_obs.get("records")
        for rec in (raw_recs if isinstance(raw_recs, (list, tuple)) else ()):
            if not isinstance(rec, dict):
                continue
            data = rec.get("data") if isinstance(rec.get("data"), dict) else rec
            rec_ref = str(rec.get("ref") or col_url or "")
            oid = None
            for k in _ID_FIELDS:
                oid = _clean_str(data.get(k))
                if oid:
                    break
            if not oid:
                continue
            owner = None
            for k in _OWNER_FIELDS:
                cand = _clean_str(data.get(k))
                if cand and not confidentiality._is_redacted(cand):
                    owner = cand
                    break
            team = None
            for k in _TEAM_FIELDS:
                cand = _clean_str(data.get(k))
                if cand and not confidentiality._is_redacted(cand):
                    team = cand.lower()
                    break
            public = data.get("public") is True or (
                isinstance(data.get("public"), str)
                and data["public"].strip().lower() in ("true", "1", "yes")
            )
            obs_row = {
                "resource_type": res_type,
                "collection_url": col_url,
                "collection_scope": col_scope,
                "object_id": oid,
                "owner": owner,
                "team": team,
                "public": public,
                "record_ref": rec_ref,
                "observed_at": obs_at,
            }
            entry = by_id.setdefault(oid, {
                "id": oid,
                "observations": [],
                "status": "unknown",
                "reason": None,
            })
            entry["observations"].append(obs_row)
            scoped_key = (col_scope, oid)
            scoped_entry = by_scoped_id.setdefault(scoped_key, {
                "id": oid,
                "collection_scope": col_scope,
                "observations": [],
                "status": "unknown",
                "reason": None,
            })
            scoped_entry["observations"].append(obs_row)

    for entry in by_id.values():
        _finalize_ownership_entry(entry, scoped=False)
    for entry in by_scoped_id.values():
        _finalize_ownership_entry(entry, scoped=True)
    return OwnershipIndex(by_id=by_id, by_scoped_id=by_scoped_id)


def build_ownership_index_from_l0_ids(ids_payload):
    """从 L0 l0_ids.json（version 2 信封或裸 buckets {bucket: [record,...]}）构造归属索引。

    仅消费显式字段-值关系（record_key + field + value）：owner/团队字段绑定到所属集合的对象 ID，
    绝不从采集者 identity/observed_by 反推对象属主；保留 by_id 兼容并新增集合作用域复合键。
    """
    records: list[dict] = []
    if isinstance(ids_payload, dict):
        buckets = ids_payload.get("buckets") if isinstance(ids_payload.get("buckets"), dict) else ids_payload
        for items in buckets.values():
            if isinstance(items, (list, tuple)):
                records.extend(x for x in items if isinstance(x, dict))
    elif isinstance(ids_payload, (list, tuple)):
        records.extend(x for x in ids_payload if isinstance(x, dict))
    groups: dict[tuple[str, str], dict] = {}
    seen_rows: set[tuple] = set()
    for rec in records:
        collection = _norm_path(rec.get("collection") or "")
        oid = _clean_str(rec.get("record_key"))
        field = str(rec.get("field") or "").strip().lower()
        val = _clean_str(rec.get("value"))
        if not collection or not collection.startswith("/") or not oid or not field or not val:
            continue
        if confidentiality._is_redacted(val):
            continue
        sig = (collection, oid, field, val)
        if sig in seen_rows:
            continue
        seen_rows.add(sig)
        row = groups.setdefault((collection, oid), {
            "id": oid,
            "owner": None,
            "owner_rank": 999,
            "team": None,
            "team_rank": 999,
            "ref": "",
            "public": False,
        })
        ref = _clean_str(rec.get("from_log") or rec.get("source"))
        if ref and not row["ref"]:
            row["ref"] = ref
        if field in _OWNER_FIELD_RANK and _OWNER_FIELD_RANK[field] < row["owner_rank"]:
            row["owner"] = val
            row["owner_rank"] = _OWNER_FIELD_RANK[field]
        elif field in _TEAM_FIELD_RANK and _TEAM_FIELD_RANK[field] < row["team_rank"]:
            row["team"] = val.lower()
            row["team_rank"] = _TEAM_FIELD_RANK[field]
        elif field == "public" and val.strip().lower() in ("true", "1", "yes"):
            row["public"] = True
    by_collection: dict[str, list[dict]] = {}
    for (collection, _oid), row in groups.items():
        if not row.get("owner") and not row.get("team"):
            continue
        out_rec = {"id": row["id"], "ref": row["ref"] or "l0_ids.json"}
        if row.get("owner"):
            out_rec["owner"] = row["owner"]
        if row.get("team"):
            out_rec["team"] = row["team"]
        if row.get("public"):
            out_rec["public"] = True
        by_collection.setdefault(collection, []).append(out_rec)
    observations = [
        {
            "collection_url": collection,
            "collection_scope": collection,
            "resource_type": "object",
            "records": recs,
        }
        for collection, recs in by_collection.items()
    ]
    return build_ownership_index_from_records(observations)


def _looks_like_id_segment(segment):
    if not isinstance(segment, str) or not segment.strip():
        return False
    try:
        import contracts as _contracts
        return bool(_contracts.looks_like_object_id(segment.strip()))
    except Exception:                                             # noqa: BLE001
        return bool(re.fullmatch(r"\d+|[0-9a-fA-F-]{8,}", segment.strip()))


def infer_object_id_from_url(url_or_path):
    """从请求 URL 路径或标准查询参数中提取对象 ID（支持 ID 位于路径中间，如 /api/projects/{id}/export）。"""
    path = _norm_path(url_or_path)
    segs = [s for s in path.split("/") if s]
    for seg in reversed(segs):
        try:
            dec = urllib.parse.unquote(seg)
        except Exception:                                         # noqa: BLE001
            dec = seg
        if _looks_like_id_segment(dec):
            return dec
    raw_u = str(url_or_path or "").strip()
    if "?" in raw_u:
        try:
            q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(raw_u).query, keep_blank_values=False)
        except Exception:                                         # noqa: BLE001
            q_pairs = []
        for qk, qv in q_pairs:
            kl = str(qk or "").strip().lower()
            vs = str(qv or "").strip()
            if not vs:
                continue
            if (kl in ("id", "uid", "uuid", "object_id", "doc_id", "record_id") or kl.endswith("_id")) and _looks_like_id_segment(vs):
                return vs
    return ""


def infer_collection_scope_from_url(url_or_path, object_id=""):
    """由详情/动作 URL 推断所属集合作用域（剥离对象 ID 及其后的动作段）。"""
    path = _norm_path(url_or_path)
    segs = [s for s in path.split("/") if s]
    if not segs:
        return ""
    oid = _clean_str(object_id)
    id_idx = -1
    if oid:
        for i, seg in enumerate(segs):
            try:
                dec = urllib.parse.unquote(seg)
            except Exception:                                     # noqa: BLE001
                dec = seg
            if dec == oid:
                id_idx = i
    if id_idx < 0:
        for i in range(len(segs) - 1, -1, -1):
            try:
                dec = urllib.parse.unquote(segs[i])
            except Exception:                                     # noqa: BLE001
                dec = segs[i]
            if _looks_like_id_segment(dec):
                id_idx = i
                break
    if id_idx <= 0:
        return ""
    return "/" + "/".join(segs[:id_idx])


def _scoped_map_of(index):
    if not isinstance(index, dict):
        return {}
    m = getattr(index, "by_scoped_id", None)
    if isinstance(m, dict):
        return m
    m = index.get("by_scoped_id")
    return m if isinstance(m, dict) else {}


def _by_id_map_of(index):
    if not isinstance(index, dict):
        return {}
    bm = getattr(index, "by_id", None)
    if isinstance(bm, dict) and bm is not index:
        return bm
    if index.get("by_id") is not None and isinstance(index.get("by_id"), dict):
        return index["by_id"]
    return index


def lookup_scoped_ownership(index, collection_scope, object_id):
    """按 (collection_scope, object_id) 复合键精确查询集合内归属，避免跨集合同名 ID 歧义。"""
    scoped = _scoped_map_of(index)
    if not scoped:
        return None
    scope = _norm_path(collection_scope)
    oid = _clean_str(object_id)
    if not scope or not oid:
        return None
    for key, entry in scoped.items():
        if not isinstance(key, (tuple, list)) or len(key) != 2:
            continue
        k_scope, k_oid = _norm_path(key[0]), _clean_str(key[1])
        if k_scope == scope and k_oid == oid and isinstance(entry, dict):
            return entry
    return None


def scoped_ownership_enabled() -> bool:
    """回滚开关：FX_SCOPED_OWNERSHIP=0 时退回传统全局 by_id 归属视图。"""
    return os.environ.get("FX_SCOPED_OWNERSHIP", "1").strip() != "0"


def lookup_ownership_for_url(index, url_or_path, object_id=""):
    """按请求 URL 所属集合作用域解析归属条目；显式集合作用域未命中时禁止跨集合回退其他集合的 confirmed 属主。"""
    if not isinstance(index, dict):
        return None
    raw_u = str(url_or_path or "")
    path = _norm_path(raw_u)
    oid = _clean_str(object_id) or infer_object_id_from_url(raw_u)
    if not oid:
        return None
    if not scoped_ownership_enabled():
        by_id_legacy = _by_id_map_of(index)
        ent_legacy = by_id_legacy.get(oid)
        return ent_legacy if isinstance(ent_legacy, dict) else None
    scoped = _scoped_map_of(index)
    explicit_scope = ""
    if scoped:
        explicit_scope = infer_collection_scope_from_url(path, object_id=oid)
        if explicit_scope:
            hit = lookup_scoped_ownership(index, explicit_scope, oid)
            if hit is not None:
                return hit
        segs = [s for s in path.split("/") if s]
        prefix_paths = {"/"}
        for i in range(len(segs)):
            prefix_paths.add("/" + "/".join(segs[:i + 1]))
        best = None
        best_len = -1
        for key, entry in scoped.items():
            if not isinstance(key, (tuple, list)) or len(key) != 2 or not isinstance(entry, dict):
                continue
            k_scope, k_oid = _norm_path(key[0]), _clean_str(key[1])
            if k_oid != oid or not k_scope:
                continue
            if k_scope not in prefix_paths and k_scope != path:
                continue
            # 作用域须位于对象 ID 前，避免误配嵌套集合作用域。
            k_segs = [s for s in k_scope.split("/") if s]
            if segs[:len(k_segs)] != k_segs:
                continue
            if len(k_scope) > best_len:
                best, best_len = entry, len(k_scope)
        if best is not None:
            return best
    by_id = _by_id_map_of(index)
    entry = by_id.get(oid)
    if not isinstance(entry, dict):
        return None
    # 索引具作用域表且当前路径未命中时，仅透传 ambiguous 拦截 T3，不跨集合嫁接 confirmed 属主。
    if scoped and explicit_scope and entry.get("status") == "confirmed":
        obs_scopes = {
            _norm_path(obs.get("collection_scope") or obs.get("collection_url") or "")
            for obs in (entry.get("observations") or ())
            if isinstance(obs, dict)
        }
        obs_scopes.discard("")
        if obs_scopes and explicit_scope not in obs_scopes:
            return None
    return entry


def resolve_object_ownership(
    *,
    same_page=None,
    collection_memberships=None,
    list_scope=None,
    expected_collection_scope="",
    resource_type="object",
    detail_observed_at=None,
):
    """回答问题 1：这条记录属于哪个对象、归属是否明确，并分别保存三类引用。

    返回结构严格区分 confirmed / ambiguous / unknown，并指出具体歧义原因：
      - multiple_collections（多集合同名 ID 未绑定作用域）
      - conflicting_owner（不同观测给出冲突属主）
      - stale_list（列表观测与详情时间/版本陈旧不一致）
    """
    sp = same_page if isinstance(same_page, dict) else {}
    sp_oid = _clean_str(sp.get("object_id") or sp.get("id"))
    sp_owner = _clean_str(sp.get("owner"))
    if sp_owner and confidentiality._is_redacted(sp_owner):
        sp_owner = None
    sp_team = _clean_str(sp.get("team"))
    if sp_team:
        sp_team = sp_team.lower()
    sp_ref = _clean_str(sp.get("record_ref") or sp.get("ref"))
    sp_path = _norm_path(sp.get("resource_path") or sp.get("url") or "")
    res_type = str(sp.get("resource_type") or resource_type or "object").strip().lower()
    exp_scope = _norm_path(expected_collection_scope) if expected_collection_scope else ""

    memberships = []
    mem_refs = []
    raw_memberships = collection_memberships if isinstance(collection_memberships, (list, tuple)) else ()
    for m in raw_memberships:
        if not isinstance(m, dict):
            continue
        m_oid = _clean_str(m.get("object_id") or m.get("id"))
        if sp_oid and m_oid and m_oid != sp_oid:
            continue
        m_scope = _norm_path(m.get("collection_scope") or m.get("collection_url") or "")
        m_type = str(m.get("resource_type") or res_type or "object").strip().lower()
        m_owner = _clean_str(m.get("owner"))
        if m_owner and confidentiality._is_redacted(m_owner):
            m_owner = None
        m_team = _clean_str(m.get("team"))
        if m_team:
            m_team = m_team.lower()
        m_ref = _clean_str(m.get("record_ref") or m.get("collection_ref") or m.get("collection_url"))
        norm_m = {
            "resource_type": m_type,
            "collection_scope": m_scope,
            "collection_url": str(m.get("collection_url") or ""),
            "object_id": m_oid or sp_oid,
            "owner": m_owner,
            "team": m_team,
            "record_ref": m_ref,
            "observed_at": m.get("observed_at"),
            "stale": bool(m.get("stale")),
        }
        memberships.append(norm_m)
        if m_ref and m_ref not in mem_refs:
            mem_refs.append(m_ref)

    ls = list_scope if isinstance(list_scope, dict) else None
    ls_ref = _clean_str((ls or {}).get("ref") or (ls or {}).get("url"))

    # 显式指定 expected_collection_scope 时仅采纳匹配集合（及非泛用类型）的记录，不跨集合回退。
    if exp_scope:
        scoped_memberships = [
            m for m in memberships
            if m["collection_scope"] == exp_scope
            and (res_type == "object" or m["resource_type"] in ("object", res_type))
        ]
    else:
        scoped_memberships = memberships

    # 检查歧义：1) 多集合同名 ID 未区分作用域  2) 属主冲突  3) 列表陈旧
    distinct_scopes = {m["collection_scope"] for m in scoped_memberships if m.get("collection_scope")}
    distinct_types = {m["resource_type"] for m in scoped_memberships if m.get("resource_type")}
    owners_observed = []
    if sp_owner:
        owners_observed.append(sp_owner)
    for m in scoped_memberships:
        if m.get("owner"):
            owners_observed.append(m["owner"])
    distinct_owners = {o.lower() for o in owners_observed}

    stale_detected = False
    if ls and ls.get("stale") is True:
        stale_detected = True
    for m in scoped_memberships:
        if m.get("stale"):
            stale_detected = True
        if (detail_observed_at is not None and m.get("observed_at") is not None
                and not sp_owner and str(m.get("observed_at")) != str(detail_observed_at)):
            # 列表与详情来自不同时间点且同页无直接属主时，集合推断的属主可能已陈旧
            stale_detected = True

    oid_final = sp_oid or next((m["object_id"] for m in scoped_memberships if m.get("object_id")), None)
    scope_final = exp_scope or (next(iter(distinct_scopes)) if len(distinct_scopes) == 1 else "")
    obj_key = make_object_key(resource_type=res_type, collection_scope=scope_final, object_id=oid_final)

    team_final = sp_team or next((m["team"] for m in scoped_memberships if m.get("team")), None)
    owner_final = sp_owner or next((m["owner"] for m in scoped_memberships if m.get("owner")), None)

    if len(distinct_owners) > 1:
        status, reason = "ambiguous", "conflicting_owner"
        owner_final = None
    elif (len(distinct_scopes) > 1 or len(distinct_types) > 1) and not sp_owner:
        status, reason = "ambiguous", "multiple_collections"
        owner_final = None
    elif stale_detected and not sp_owner:
        status, reason = "ambiguous", "stale_list"
        owner_final = None
    elif owner_final:
        status, reason = "confirmed", None
    else:
        status, reason = "unknown", "no_owner_observed"

    return {
        "object_key": obj_key,
        "owner": owner_final,
        "team": team_final,
        "status": status,
        "reason": reason,
        "refs": {
            "record_ref": sp_ref,
            "collection_membership_refs": mem_refs,
            "list_scope_ref": ls_ref,
        },
        "observations": {
            "same_page": {
                "object_id": sp_oid,
                "owner": sp_owner,
                "team": sp_team,
                "record_ref": sp_ref,
                "resource_path": sp_path,
            } if sp else None,
            "collection_memberships": memberships,
            "list_scope": dict(ls) if ls else None,
        },
    }


def validate_subject(subject):
    if not isinstance(subject, dict):
        return "subject 必须为主体条件字典"
    for key, value in subject.items():
        if key in ("anonymous_only", "authenticated_only", "non_owner_only", "cross_team_only"):
            valid = isinstance(value, bool)
        elif key in ("principals", "roles", "exclude_roles", "exempt_roles"):
            valid = isinstance(value, (list, tuple, set)) and all(
                isinstance(v, str) and v.strip() for v in value)
        else:
            return "未知主体条件 %s" % key
        if not valid:
            return "主体条件 %s 格式无效" % key
    return None


def _validate_authz_rule(rule):
    """校验单条结构化操作授权规则；禁止真值标签充当规则引用。"""
    if not isinstance(rule, dict):
        return None, "授权规则必须为结构化字典"
    if rule.get("applies") is False:
        return None, "规则声明 applies=false"
    text = str(rule.get("text") or rule.get("rule") or "").strip()
    rule_ref = str(rule.get("rule_ref") or rule.get("ref") or rule.get("source") or "").strip()
    if not text:
        return None, "授权规则缺少规则原文（text）"
    if not rule_ref:
        return None, "授权规则缺少可核对的规则引用（rule_ref）"
    if confidentiality._GT_FORBIDDEN_RE.search(rule_ref) or confidentiality._GT_FORBIDDEN_RE.search(text):
        return None, "禁止将真值标签充当授权规则引用"
    decision = str(rule.get("decision") or "").strip().lower()
    if decision not in ("allow", "deny"):
        return None, "授权规则未给出可判定的预期决定（allow/deny）"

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
        return None, "授权规则缺少适用操作声明（operations）"

    scope = str(rule.get("scope") or "").strip().lower()
    if not scope:
        return None, "授权规则缺少适用作用域声明（scope：list/detail/download/all）"

    subject = rule.get("subject", {})
    err = validate_subject(subject)
    if err:
        return None, err
    raw_srefs = rule.get("source_refs")
    src_refs = [
        str(r).strip() for r in (raw_srefs if isinstance(raw_srefs, (list, tuple, set)) else ())
        if isinstance(r, str) and r.strip() and not confidentiality._GT_FORBIDDEN_RE.search(r)
    ]
    if rule_ref not in src_refs:
        src_refs.insert(0, rule_ref)

    return {
        "rule_id": str(rule.get("rule_id") or rule_ref),
        "rule_ref": rule_ref,
        "basis_kind": str(rule.get("basis_kind") or "declared_policy").strip(),
        "resource_type": str(rule.get("resource_type") or "").strip().lower() or None,
        "path_prefix": _norm_path(rule.get("path_prefix") or "") if rule.get("path_prefix") else None,
        "scope": scope,
        "operations": ops,
        "subject": dict(subject),
        "decision": decision,
        "text": text,
        "source_refs": src_refs,
    }, None


def _rule_matches_subject(norm_rule, actor, *, is_same_owner=False, owner_team=None):
    """检查规则是否覆盖当前主体；返回 ('match' | 'exempt' | 'no_match' | 'unknown_role', reason)。"""
    subj = norm_rule.get("subject") or {}
    if not subj:
        return "match", "规则覆盖所有主体"

    principal = str(actor.get("identity_id") or "anonymous").strip().lower()
    is_anon = bool(actor.get("is_anonymous", principal == "anonymous"))
    role = actor.get("role")
    role_norm = str(role).strip().lower() if isinstance(role, str) and role.strip() else None
    team = str(actor.get("team") or "").strip().lower() or None

    # 匿名条件
    if subj.get("anonymous_only") is True and not is_anon:
        return "no_match", "主体非匿名"
    if subj.get("authenticated_only") is True and is_anon:
        return "no_match", "规则仅适用已认证主体"

    # 显式主体 ID 列表
    if isinstance(subj.get("principals"), (list, tuple, set)):
        p_set = {str(p).strip().lower() for p in subj["principals"] if str(p).strip()}
        if principal not in p_set:
            return "no_match", "主体 %s 不在规则指定主体列表内" % principal

    # 属主约束（如 require_non_owner=True 仅在非属主时触发 deny）
    if subj.get("non_owner_only") is True and is_same_owner:
        return "exempt", "主体即对象属主，不在非属主限制范围内"

    # 跨租户约束
    if subj.get("cross_team_only") is True:
        if not team or not owner_team:
            return "unknown_role", "缺少主体或对象的团队声明，无法判定跨租户条件"
        if team == str(owner_team).strip().lower():
            return "exempt", "主体与对象同属团队 %s" % team

    # 排除特权角色（例如 exclude_roles=["admin", "superadmin"]）
    excl = list(subj.get("exclude_roles", ())) + list(subj.get("exempt_roles", ()))
    if isinstance(excl, (list, tuple, set)) and excl:
        excl_set = {str(r).strip().lower() for r in excl if str(r).strip()}
        if not is_anon and not role_norm:
            return "unknown_role", "规则排除特定角色（%s），但当前主体角色未知" % "、".join(sorted(excl_set))
        if role_norm in excl_set:
            return "exempt", "主体角色 %s 属于规则豁免角色" % role_norm

    # 限定角色（例如 roles=["user", "member"]）
    inc = subj.get("roles")
    if isinstance(inc, (list, tuple, set)) and inc:
        inc_set = {str(r).strip().lower() for r in inc if str(r).strip()}
        if "*" not in inc_set:
            if not is_anon and not role_norm:
                return "unknown_role", "规则限定角色（%s），但当前主体角色未知" % "、".join(sorted(inc_set))
            if is_anon and "anonymous" not in inc_set:
                return "no_match", "匿名主体不在规则限定角色内"
            if not is_anon and role_norm not in inc_set:
                return "no_match", "主体角色 %s 不在规则限定角色内" % role_norm

    return "match", "规则覆盖当前主体"


def evaluate_operation_authz(
    ownership_result,
    authz_rules,
    actor,
    *,
    operation="read",
    operation_scope="detail",
    resource_path="",
    is_same_owner=False,
    conflicts=None,
):
    """回答问题 2：适用规则允许谁对该对象执行本次操作，结合问题 1 产出五档结论与结构化引用。"""
    actor = actor if isinstance(actor, dict) else {}
    principal = str(actor.get("identity_id") or "anonymous")
    op_norm = str(operation or "read").strip().lower()
    scope_norm = str(operation_scope or "detail").strip().lower()
    res_path = _norm_path(resource_path)
    obj_key = (ownership_result or {}).get("object_key") or {}
    res_type = str(obj_key.get("resource_type") or "object").strip().lower()
    own_status = (ownership_result or {}).get("status") or "unknown"
    own_reason = (ownership_result or {}).get("reason")
    own_owner = (ownership_result or {}).get("owner")
    own_team = (ownership_result or {}).get("team")
    refs = dict((ownership_result or {}).get("refs") or {})
    refs.setdefault("record_ref", None)
    refs.setdefault("collection_membership_refs", [])
    refs.setdefault("list_scope_ref", None)
    refs["detail_rule_ref"] = None

    raw_c1 = conflicts if isinstance(conflicts, (list, tuple, set)) else []
    raw_c2 = actor.get("conflicts") if isinstance(actor.get("conflicts"), (list, tuple, set)) else []
    raw_conflicts = list(raw_c1) + list(raw_c2)
    conflict_fields = []
    for c in raw_conflicts:
        label = str(c.get("field") or c) if isinstance(c, dict) else str(c)
        if label.strip() and label.strip() not in conflict_fields:
            conflict_fields.append(label.strip())

    def _out(tier, *, missing=None, expected=None, observed="", reason="", matched_rule=None):
        if matched_rule:
            refs["detail_rule_ref"] = matched_rule["rule_ref"]
        return {
            "ownership": ownership_result,
            "refs": dict(refs),
            "operation": op_norm,
            "operation_scope": scope_norm,
            "matched_rule": matched_rule,
            "tier": tier,
            "missing": list(missing or []),
            "expected": expected,
            "observed": observed,
            "reason": reason or observed,
        }

    # 1. 本人资源 → explained（即使调用方未传 is_same_owner，也核对 own_owner == principal）
    if not is_same_owner and own_owner and principal != "anonymous" and own_owner.lower() == principal.lower():
        is_same_owner = True
    if is_same_owner:
        return _out(
            "explained",
            observed="对象归属为执行者本人（%s），符合访问预期" % principal,
        )

    # 2. 解析并过滤适用规则（必须同时覆盖 resource_type / path / scope / operation / subject）
    rules_list = authz_rules if isinstance(authz_rules, list) else ([authz_rules] if isinstance(authz_rules, dict) else [])
    matched_allow = None
    matched_exempt = None
    matched_deny = None
    list_only_rules = []
    unknown_role_reasons = []
    invalid_rule_reasons = []

    for raw_rule in rules_list:
        norm_r, err = _validate_authz_rule(raw_rule)
        if err:
            invalid_rule_reasons.append(err)
            continue
        # 资源类型匹配
        if norm_r["resource_type"] and norm_r["resource_type"] not in ("*", "any", res_type):
            continue
        # 路径前缀按段边界匹配；resource_path 为空时不放行带 path_prefix 的规则。
        if norm_r["path_prefix"]:
            pfx = norm_r["path_prefix"]
            if not res_path:
                continue
            if pfx != "/" and not (res_path == pfx or res_path.startswith(pfx + "/")):
                continue
        # 操作匹配
        if "*" not in norm_r["operations"] and op_norm not in norm_r["operations"]:
            continue
        # 作用域匹配：list 规则绝不能外推成 detail 规则！
        r_scope = norm_r["scope"]
        if r_scope == "list" and scope_norm == "detail":
            list_only_rules.append(norm_r)
            continue
        if r_scope not in ("*", "all", scope_norm):
            continue
        # 主体匹配
        sm, sm_why = _rule_matches_subject(
            norm_r, actor, is_same_owner=is_same_owner, owner_team=own_team,
        )
        if sm == "exempt":
            # 主体被单条 deny 规则豁免仅记入 matched_exempt，不压过另一条显式匹配主体的 deny 规则
            if norm_r["decision"] == "deny" and matched_exempt is None:
                matched_exempt = (norm_r, sm_why)
            continue
        if sm == "unknown_role":
            unknown_role_reasons.append(sm_why)
            continue
        if sm != "match":
            continue
        if norm_r["decision"] == "allow":
            matched_allow = (norm_r, sm_why)
        elif norm_r["decision"] == "deny":
            matched_deny = (norm_r, sm_why)

    # 3. 归属与主体冲突优先拦住 T3
    obs_base = "主体 %s 对 %s（属主=%s，记录引用=%s）执行 %s(%s)" % (
        principal, res_path or obj_key.get("object_id") or "对象",
        own_owner or "未知", refs.get("record_ref") or "未记录",
        op_norm, scope_norm,
    )

    if conflict_fields:
        return _out(
            "T2",
            missing=["主体声明存在冲突（%s），无法确认操作授权" % "、".join(conflict_fields)],
            observed=obs_base,
        )

    # 4. 明确允许（如“允许按文档 ID 分享详情”）或无其他匹配 deny 时的角色豁免 → explained
    effective_allow = matched_allow or (matched_exempt if matched_deny is None else None)
    if effective_allow is not None:
        rule, why = effective_allow
        expected = {
            "decision": "allow",
            "basis_kind": rule["basis_kind"],
            "rule": rule["text"],
            "rule_ref": rule["rule_ref"],
            "scope": rule["scope"],
            "operations": list(rule["operations"]),
            "source_refs": list(rule["source_refs"]),
        }
        return _out(
            "explained",
            expected=expected,
            observed="%s；适用规则 %s 明确允许（%s）" % (obs_base, rule["rule_ref"], why),
            matched_rule=rule,
        )

    # 5. 归属存在歧义（multiple_collections / conflicting_owner / stale_list）→ 最多 T2！
    if own_status == "ambiguous":
        amb_msg = {
            "multiple_collections": "同一对象 ID 出现在多个集合中且未绑定集合范围，归属存在歧义（multiple_collections）",
            "conflicting_owner": "多条观测给出冲突的对象属主，归属存在歧义（conflicting_owner）",
            "stale_list": "列表观测与详情时间不一致，集合归属可能已陈旧（stale_list）",
        }.get(own_reason, "对象归属存在歧义（%s）" % own_reason)
        return _out(
            "T2",
            missing=[amb_msg],
            observed="%s；%s" % (obs_base, amb_msg),
        )

    # 6. 归属未知 → T1
    if own_status != "confirmed":
        return _out(
            "T1",
            observed="%s；无法确定记录所属对象与属主" % obs_base,
        )

    # 7. 有覆盖本次主体/对象/操作的明确 deny 规则 → T3！
    if matched_deny is not None:
        rule, _why = matched_deny
        expected = {
            "decision": "deny",
            "basis_kind": rule["basis_kind"],
            "rule": rule["text"],
            "rule_ref": rule["rule_ref"],
            "scope": rule["scope"],
            "operations": list(rule["operations"]),
            "source_refs": list(rule["source_refs"]),
        }
        return _out(
            "T3",
            expected=expected,
            observed=obs_base,
            reason="%s；违反操作授权规则 %s（%s）" % (obs_base, rule["rule_ref"], rule["text"]),
            matched_rule=rule,
        )

    # 8. 规则需要角色但主体角色未知 → T2
    if unknown_role_reasons:
        return _out(
            "T2",
            missing=unknown_role_reasons,
            observed=obs_base,
        )

    # 9. 仅有列表范围（list_scope）或仅匹配到 list 规则，缺少详情读取规则 → T2！
    has_list_scope = bool(refs.get("list_scope_ref")) or bool(list_only_rules)
    if scope_norm == "detail" and has_list_scope:
        return _out(
            "T2",
            missing=["仅观察到列表范围展示本人对象（%s），缺少覆盖详情读取（detail/read）的授权规则，详情读取预期仍未知"
                     % (refs.get("list_scope_ref") or list_only_rules[0]["rule_ref"])],
            observed="%s；列表范围引用=%s，但缺少详情读取规则" % (
                obs_base, refs.get("list_scope_ref") or list_only_rules[0]["rule_ref"]
            ),
        )

    # 10. 缺少适用的操作授权规则 → T2
    miss = invalid_rule_reasons if invalid_rule_reasons else [
        "缺少覆盖该主体、对象和操作（%s/%s）的独立授权规则" % (scope_norm, op_norm)
    ]
    return _out("T2", missing=miss, observed=obs_base)


__all__ = [
    "OwnershipIndex",
    "operation_from_method",
    "infer_operation_scope",
    "make_object_key",
    "build_ownership_index_from_records",
    "build_ownership_index_from_l0_ids",
    "infer_object_id_from_url",
    "infer_collection_scope_from_url",
    "lookup_scoped_ownership",
    "lookup_ownership_for_url",
    "resolve_object_ownership",
    "evaluate_operation_authz",
]
