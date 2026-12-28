#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""黑盒对象归属索引与集合作用域匹配（纯函数，无网络/文件 I/O）。"""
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
    "scoped_ownership_enabled",
    "lookup_ownership_for_url",
]
