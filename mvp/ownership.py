#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""黑盒对象归属索引与集合作用域匹配（纯函数，无网络/文件 I/O）。"""
import os, re, sys, urllib.parse
import confidentiality

_FALLBACK_OWNER_KEYS = ("owner", "owner_id", "user", "user_id", "uid", "account", "email", "created_by")
_FALLBACK_TEAM_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")
_ID_FIELDS = ("id", "object_id", "uuid", "key", "slug")
_OWNER_FIELD_RANK = {
    "owner": 0, "owner_id": 1, "ownerid": 1, "created_by": 2, "createdby": 2, "user_id": 3, "userid": 3,
    "uid": 4, "user": 5, "username": 6, "account": 7, "account_id": 7, "email": 8, "sub": 9, "principal": 10,
}
_TEAM_FIELD_RANK = {
    "team": 0, "team_id": 1, "tenant": 2, "tenant_id": 3, "org": 4, "org_id": 5,
    "organization": 6, "workspace": 7, "workspace_id": 8, "department": 9, "dept": 10,
}


def _shared_owner_team_keys():
    ea = sys.modules.get("evidence_assert") or sys.modules.get("mvp.evidence_assert")
    return getattr(ea, "_OWNER_KEYS", _FALLBACK_OWNER_KEYS), getattr(ea, "_TENANT_KEYS", _FALLBACK_TEAM_KEYS)


class OwnershipIndex(dict):
    def __init__(self, by_id=None, by_scoped_id=None):
        super().__init__(by_id or {})
        self.by_scoped_id = dict(by_scoped_id or {})

    @property
    def by_id(self):
        return self


def _clean_str(val):
    if isinstance(val, str) and val.strip():
        return val.strip()
    return str(val) if (isinstance(val, int) and not isinstance(val, bool)) else None


def _norm_path(url_or_path):
    s = str(url_or_path or "").strip()
    if not s:
        return ""
    try:
        p = urllib.parse.urlsplit(s).path or "/"
    except ValueError:
        p = s
    return p.rstrip("/") or "/"


def _unquote_seg(seg):
    try:
        return urllib.parse.unquote(seg)
    except Exception:                                             # noqa: BLE001
        return seg


def _first_unredacted(data, keys, *, lower=False):
    for k in keys:
        cand = _clean_str(data.get(k))
        if cand and not confidentiality._is_redacted(cand):
            return cand.lower() if lower else cand
    return None


def _finalize_ownership_entry(entry, *, scoped=False):
    obs = entry.get("observations") or []
    scopes = {o["collection_scope"] for o in obs if o.get("collection_scope")}
    owners = {o["owner"].lower() for o in obs if o.get("owner")}
    if not scoped and len(scopes) > 1:
        entry["status"], entry["reason"] = "ambiguous", "multiple_collections"
    elif len(owners) > 1:
        entry["status"], entry["reason"] = "ambiguous", "conflicting_owner"
    elif len(owners) == 1:
        entry["status"], entry["reason"] = "confirmed", None
    else:
        entry["status"], entry["reason"] = "unknown", "no_owner_observed"
    return entry


def build_ownership_index_from_records(collection_observations):
    owner_keys, team_keys = _shared_owner_team_keys()
    by_id, by_scoped_id = {}, {}
    for col_obs in (collection_observations if isinstance(collection_observations, (list, tuple)) else ()):
        if not isinstance(col_obs, dict):
            continue
        col_url = str(col_obs.get("collection_url") or "")
        col_scope = _norm_path(col_obs.get("collection_scope") or col_url)
        res_type = str(col_obs.get("resource_type") or "object").strip().lower()
        raw_recs = col_obs.get("records")
        for rec in (raw_recs if isinstance(raw_recs, (list, tuple)) else ()):
            if not isinstance(rec, dict):
                continue
            data = rec.get("data") if isinstance(rec.get("data"), dict) else rec
            oid = next((v for k in _ID_FIELDS if (v := _clean_str(data.get(k)))), None)
            if not oid:
                continue
            pub_raw = data.get("public")
            obs_row = {
                "resource_type": res_type, "collection_url": col_url, "collection_scope": col_scope,
                "object_id": oid, "owner": _first_unredacted(data, owner_keys),
                "team": _first_unredacted(data, team_keys, lower=True),
                "public": pub_raw is True or (isinstance(pub_raw, str) and pub_raw.strip().lower() in ("true", "1", "yes")),
                "record_ref": str(rec.get("ref") or col_url or ""), "observed_at": col_obs.get("observed_at"),
            }
            by_id.setdefault(oid, {"id": oid, "observations": [], "status": "unknown", "reason": None})["observations"].append(obs_row)
            by_scoped_id.setdefault(
                (col_scope, oid), {"id": oid, "collection_scope": col_scope, "observations": [], "status": "unknown", "reason": None},
            )["observations"].append(obs_row)
    for entry in by_id.values():
        _finalize_ownership_entry(entry, scoped=False)
    for entry in by_scoped_id.values():
        _finalize_ownership_entry(entry, scoped=True)
    return OwnershipIndex(by_id=by_id, by_scoped_id=by_scoped_id)


def build_ownership_index_from_l0_ids(ids_payload):
    records: list[dict] = []
    if isinstance(ids_payload, dict):
        buckets = ids_payload.get("buckets") if isinstance(ids_payload.get("buckets"), dict) else ids_payload
        for items in buckets.values():
            if isinstance(items, (list, tuple)):
                records.extend(x for x in items if isinstance(x, dict))
    elif isinstance(ids_payload, (list, tuple)):
        records.extend(x for x in ids_payload if isinstance(x, dict))
    groups, seen_rows = {}, set()
    for rec in records:
        col, oid = _norm_path(rec.get("collection") or ""), _clean_str(rec.get("record_key"))
        field, val = str(rec.get("field") or "").strip().lower(), _clean_str(rec.get("value"))
        if not col.startswith("/") or not oid or not field or not val or confidentiality._is_redacted(val):
            continue
        if (col, oid, field, val) in seen_rows:
            continue
        seen_rows.add((col, oid, field, val))
        row = groups.setdefault((col, oid), {"id": oid, "owner": None, "owner_rank": 999, "team": None, "team_rank": 999, "ref": "", "public": False})
        ref = _clean_str(rec.get("from_log") or rec.get("source"))
        if ref and not row["ref"]:
            row["ref"] = ref
        if field in _OWNER_FIELD_RANK and _OWNER_FIELD_RANK[field] < row["owner_rank"]:
            row["owner"], row["owner_rank"] = val, _OWNER_FIELD_RANK[field]
        elif field in _TEAM_FIELD_RANK and _TEAM_FIELD_RANK[field] < row["team_rank"]:
            row["team"], row["team_rank"] = val.lower(), _TEAM_FIELD_RANK[field]
        elif field == "public" and val.strip().lower() in ("true", "1", "yes"):
            row["public"] = True
    by_col: dict[str, list[dict]] = {}
    for (col, _oid), row in groups.items():
        if row.get("owner") or row.get("team"):
            by_col.setdefault(col, []).append({
                "id": row["id"], "ref": row["ref"] or "l0_ids.json",
                **{k: row[k] for k in ("owner", "team") if row.get(k)},
                **({"public": True} if row.get("public") else {}),
            })
    return build_ownership_index_from_records([
        {"collection_url": col, "collection_scope": col, "resource_type": "object", "records": recs}
        for col, recs in by_col.items()
    ])


def _looks_like_id_segment(segment):
    if not isinstance(segment, str) or not segment.strip():
        return False
    try:
        return bool(__import__("contracts").looks_like_object_id(segment.strip()))
    except Exception:                                             # noqa: BLE001
        return bool(re.fullmatch(r"\d+|[0-9a-fA-F-]{8,}", segment.strip()))


def infer_object_id_from_url(url_or_path):
    for seg in reversed([s for s in _norm_path(url_or_path).split("/") if s]):
        dec = _unquote_seg(seg)
        if _looks_like_id_segment(dec):
            return dec
    raw_u = str(url_or_path or "").strip()
    if "?" in raw_u:
        try:
            q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(raw_u).query, keep_blank_values=False)
        except Exception:                                         # noqa: BLE001
            q_pairs = []
        for qk, qv in q_pairs:
            kl, vs = str(qk or "").strip().lower(), str(qv or "").strip()
            if vs and (kl in ("id", "uid", "uuid", "object_id", "doc_id", "record_id") or kl.endswith("_id")) and _looks_like_id_segment(vs):
                return vs
    return ""


def infer_collection_scope_from_url(url_or_path, object_id=""):
    segs = [s for s in _norm_path(url_or_path).split("/") if s]
    if not segs:
        return ""
    oid = _clean_str(object_id)
    matches = [i for i, seg in enumerate(segs) if _unquote_seg(seg) == oid] if oid else []
    id_idx = matches[-1] if matches else next((i for i in range(len(segs) - 1, -1, -1) if _looks_like_id_segment(_unquote_seg(segs[i]))), -1)
    return "/" + "/".join(segs[:id_idx]) if id_idx > 0 else ""


def _scoped_map_of(index):
    if not isinstance(index, dict):
        return {}
    m = getattr(index, "by_scoped_id", None)
    m = m if isinstance(m, dict) else index.get("by_scoped_id")
    return m if isinstance(m, dict) else {}


def _by_id_map_of(index):
    if not isinstance(index, dict):
        return {}
    bm = getattr(index, "by_id", None)
    return bm if (isinstance(bm, dict) and bm is not index) else (index["by_id"] if isinstance(index.get("by_id"), dict) else index)


def lookup_scoped_ownership(index, collection_scope, object_id):
    scoped, scope, oid = _scoped_map_of(index), _norm_path(collection_scope), _clean_str(object_id)
    if not scoped or not scope or not oid:
        return None
    return next((
        entry for key, entry in scoped.items()
        if isinstance(key, (tuple, list)) and len(key) == 2 and isinstance(entry, dict)
        and _norm_path(key[0]) == scope and _clean_str(key[1]) == oid
    ), None)


def scoped_ownership_enabled() -> bool:
    return os.environ.get("FX_SCOPED_OWNERSHIP", "1").strip() != "0"


def lookup_ownership_for_url(index, url_or_path, object_id=""):
    if not isinstance(index, dict):
        return None
    raw_u = str(url_or_path or "")
    path, oid = _norm_path(raw_u), (_clean_str(object_id) or infer_object_id_from_url(raw_u))
    if not oid:
        return None
    if not scoped_ownership_enabled():
        ent = _by_id_map_of(index).get(oid)
        return ent if isinstance(ent, dict) else None
    scoped = _scoped_map_of(index)
    explicit_scope = ""
    if scoped:
        explicit_scope = infer_collection_scope_from_url(path, object_id=oid)
        if explicit_scope and (hit := lookup_scoped_ownership(index, explicit_scope, oid)) is not None:
            return hit
        segs = [s for s in path.split("/") if s]
        prefix_paths = {"/"} | {"/" + "/".join(segs[:i + 1]) for i in range(len(segs))}
        best, best_len = None, -1
        for key, entry in scoped.items():
            if not isinstance(key, (tuple, list)) or len(key) != 2 or not isinstance(entry, dict):
                continue
            k_scope, k_oid = _norm_path(key[0]), _clean_str(key[1])
            k_segs = [s for s in k_scope.split("/") if s]
            if k_oid == oid and k_scope and (k_scope in prefix_paths or k_scope == path) and segs[:len(k_segs)] == k_segs and len(k_scope) > best_len:
                best, best_len = entry, len(k_scope)
        if best is not None:
            return best
    entry = _by_id_map_of(index).get(oid)
    if not isinstance(entry, dict):
        return None
    if scoped and explicit_scope and entry.get("status") == "confirmed":
        obs_scopes = {_norm_path(o.get("collection_scope") or o.get("collection_url") or "") for o in (entry.get("observations") or ()) if isinstance(o, dict)} - {""}
        if obs_scopes and explicit_scope not in obs_scopes:
            return None
    return entry


__all__ = [
    "OwnershipIndex", "build_ownership_index_from_records", "build_ownership_index_from_l0_ids",
    "infer_object_id_from_url", "infer_collection_scope_from_url", "lookup_scoped_ownership",
    "scoped_ownership_enabled", "lookup_ownership_for_url",
]
