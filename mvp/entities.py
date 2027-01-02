#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""响应正文归一化层：将正文拆解为保留边界与原文引用的 EntitySet（纯函数）。"""
import hashlib
import json
import re
from html.parser import HTMLParser

_TRUNCATION_MARKER = "…[TRUNCATED]"
_MAX_ENVELOPE_DEPTH = 3

_BUSINESS_KEYS = frozenset("data items results records list rows entries content objects resources users members files documents docs projects".split())
_PAGINATION_KEYS = frozenset("page pagination paging links _links next prev previous first last cursor offset limit per_page page_size has_more total_pages page_count".split())
_METADATA_KEYS = frozenset("meta _meta metadata count total total_count summary stats status code".split())
_ERROR_KEYS = frozenset("error errors message detail details".split())
_AUDIT_KEYS = frozenset("audit audits logs events history activity trail".split())
_KEY_ROLES = {
    k: role for role, keys in (
        ("business", _BUSINESS_KEYS), ("audit", _AUDIT_KEYS), ("error", _ERROR_KEYS),
        ("pagination", _PAGINATION_KEYS), ("metadata", _METADATA_KEYS),
    ) for k in keys
}

_IDENTITY_KEYS = frozenset("id name username email".split())
_RECORD_MARKER_KEYS = frozenset("id owner name email owner_id user_id created_by uid user account team tenant org workspace department".split())
_COUNT_KEYS = frozenset("count total total_count".split())
_COUNT_KEY_PRIORITY = {"count": 0, "total": 1, "total_count": 2}
_INHERIT_ROLES = frozenset("audit error pagination metadata".split())
_HEADER_HINTS = frozenset((
    "id name email owner role status title type key value count date user username team tenant "
    "url path action event message amount price quantity description subject category state code "
    "label phone address ssn pass_hash password token secret"
).split())
_SPAN_ATTRS = frozenset(("rowspan", "colspan"))
_JSON_PATH_SPECIAL = frozenset('.[]"\\')


def _as_text(body):
    if body is None:
        return ""
    return body.decode("utf-8", "replace") if isinstance(body, bytes) else (body if isinstance(body, str) else str(body))


def _is_truncated(body, explicit):
    return bool(explicit) or _as_text(body).rstrip().endswith(_TRUNCATION_MARKER)


def _strip_truncation_marker(text):
    s = text.rstrip()
    return s[:-len(_TRUNCATION_MARKER)].rstrip() if s.endswith(_TRUNCATION_MARKER) else text


def _detect_format(body, content_type):
    ct = content_type.decode("utf-8", "replace") if isinstance(content_type, bytes) else (content_type or "")
    ct = str(ct).split(";", 1)[0].strip().lower()
    if "json" in ct:
        return "json"
    if "html" in ct or "xhtml" in ct:
        return "html"
    if ct.startswith("text/"):
        return "json" if _as_text(body).lstrip().startswith(("{", "[")) else "text"
    if ct in ("application/xml", "application/x-www-form-urlencoded",
              "application/javascript", "application/x-yaml", "application/yaml"):
        return "text"
    if ct:
        return "opaque"
    head = _as_text(body).lstrip()
    return "json" if head.startswith(("{", "[")) else ("html" if head.startswith("<") else "text")


def _role_for_key(key):
    return _KEY_ROLES.get(str(key).strip().lower(), "unknown")


def _has_object_element(value):
    return isinstance(value, list) and any(isinstance(item, dict) for item in value)


def _is_candidate_array(value):
    return isinstance(value, list) and (len(value) == 0 or _has_object_element(value))


def _has_collection_array(node, depth=0, parent_role=None):
    if not isinstance(node, dict) or depth > 2:
        return False
    for key, value in node.items():
        role = parent_role if parent_role in _INHERIT_ROLES else _role_for_key(key)
        if (role == "business" and _has_object_element(value)) or (
            isinstance(value, dict) and depth < 2 and _has_collection_array(value, depth + 1, role)
        ):
            return True
    return False


def _is_record_like(node):
    return isinstance(node, dict) and not _has_collection_array(node) and any(
        str(k).strip().lower() in _RECORD_MARKER_KEYS and not isinstance(v, (dict, list)) for k, v in node.items()
    )


def _as_count(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value.is_integer() and value >= 0 else None
    if isinstance(value, str):
        t = value.strip()
        return int(t) if (t.isascii() and t.isdigit() and len(t) <= 18) else None
    return None


def _norm_space(text):
    return " ".join(text.split())


def _norm_key(text):
    return re.sub(r"\s+", "_", _norm_space(text).lower())


def _make_record(data, ref, field_refs, grouping, collection, index, present_fields=None):
    pfields = [str(k) for k in (data if present_fields is None else present_fields)]
    return {"data": data, "ref": ref, "field_refs": field_refs, "grouping": grouping,
            "collection": collection, "index": index, "present_fields": pfields}


def _make_collection(cid, role, records, ambiguous=False):
    return {"id": cid, "path": cid, "role": role, "records": records, "ambiguous": bool(ambiguous)}


def _select_collections(collections):
    for role, prefix in (("business", "multiple_business_collections:"), ("unknown", "multiple_unknown_collections:")):
        matched = [c for c in collections if c["role"] == role]
        if len(matched) == 1:
            return matched[0]["id"], []
        if len(matched) > 1:
            for c in matched:
                c["ambiguous"] = True
            return None, [prefix + ",".join(sorted(c["id"] for c in matched))]
    return None, []


def _entity_set(fmt, parse_state, truncated, collections, selected, ambiguity,
                count=None, envelope_key=None, json_value=None, empty_reason=None, paths=None):
    records = next((list(c["records"]) for c in collections if c["id"] == selected), []) if selected is not None else []
    return {
        "format": fmt, "parse_state": parse_state, "truncated": bool(truncated),
        "collections": collections, "records": records, "selected": selected, "ambiguity": list(ambiguity),
        "collection_meta": {"count": count, "envelope_key": envelope_key, "paths": list(paths or [])},
        "json": json_value, "empty_reason": empty_reason,
    }


def _empty_entity_set(fmt, parse_state, truncated, json_value=None, empty_reason=None):
    return _entity_set(fmt, parse_state, truncated, [], None, [], json_value=json_value, empty_reason=empty_reason)


def _json_path(parent, key):
    kt = str(key)
    return "%s[%s]" % (parent, json.dumps(kt, ensure_ascii=False)) if any(c in kt for c in _JSON_PATH_SPECIAL) else "%s.%s" % (parent, kt)


def _pick_count(candidates):
    if not candidates:
        return None
    best_d = min(x[0] for x in candidates)
    at_d = [x for x in candidates if x[0] == best_d]
    best_p = min(x[1] for x in at_d)
    vals = {x[2] for x in at_d if x[1] == best_p}
    return vals.pop() if len(vals) == 1 else None


def _scan_envelope(root):
    candidates, count_candidates, saw_error = [], [], [False]

    def visit(node, path, depth, parent_role, top_key):
        for key, value in node.items():
            kt, kl = str(key), str(key).strip().lower()
            role = parent_role if parent_role in _INHERIT_ROLES else _role_for_key(kt)
            if role == "error":
                saw_error[0] = True
            cpath, ctop = _json_path(path, kt), (kt if path == "$" else top_key)
            if isinstance(value, list) and _is_candidate_array(value):
                candidates.append((cpath, kt, value, role, ctop))
            elif isinstance(value, dict) and depth + 1 <= _MAX_ENVELOPE_DEPTH and not _is_record_like(value):
                visit(value, cpath, depth + 1, role, ctop)
            elif not isinstance(value, (list, dict)) and kl in _COUNT_KEYS and (parsed := _as_count(value)) is not None:
                count_candidates.append((depth, _COUNT_KEY_PRIORITY[kl], parsed))

    visit(root, "$", 0, None, None)
    return candidates, _pick_count(count_candidates), saw_error[0]


def _json_collection(path, role, array, duplicate_keys=False):
    records = []
    for index, item in enumerate(array):
        if isinstance(item, dict):
            ref, keys = "%s[%d]" % (path, index), [str(k) for k in item.keys()]
            records.append(_make_record(dict(item), ref, {k: _json_path(ref, k) for k in keys},
                                        "ambiguous" if duplicate_keys else "exact", path, index, present_fields=keys))
    return _make_collection(path, role, records)


def _load_json(text):
    state = {"duplicate_keys": False, "duplicate_counts": False}

    def _pairs(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                state["duplicate_keys"] = True
                if str(k).strip().lower() in _COUNT_KEYS:
                    state["duplicate_counts"] = True
            obj[k] = v
        return obj

    try:
        return json.loads(text, object_pairs_hook=_pairs), state["duplicate_keys"], state["duplicate_counts"]
    except (ValueError, TypeError, RecursionError):
        return None


def _normalize_json(text, truncated):
    parsed = _load_json(text)
    if parsed is None:
        return _empty_entity_set("json", "unparsed", truncated, empty_reason="invalid_json")
    data, duplicate_keys, duplicate_counts = parsed
    dup_amb = ["duplicate_keys"] if duplicate_keys else []

    if isinstance(data, list):
        col = _json_collection("$", "business", data, duplicate_keys)
        selected, ambiguity = _select_collections([col])
        state, reason = ("empty_collection", "empty_array") if not data else (("ok", None) if col["records"] else ("ok", "no_object_records"))
        return _entity_set("json", state, truncated, [col], selected, list(ambiguity) + dup_amb,
                           json_value=data, empty_reason=reason, paths=[col["id"]])
    if not isinstance(data, dict):
        return _entity_set("json", "ok", truncated, [], None, list(dup_amb), json_value=data, empty_reason="no_records", paths=[])
    if _is_record_like(data):
        return _entity_set("json", "ok", truncated, [], None, list(dup_amb), json_value=data, paths=[])

    candidates, count, saw_error = _scan_envelope(data)
    count = None if duplicate_counts else count
    collections = [_json_collection(p, role, arr, duplicate_keys) for p, _k, arr, role, _tk in candidates]
    selected, ambiguity = _select_collections(collections)
    env_key = next((tk for p, _k, _a, _r, tk in candidates if p == selected), None) if selected is not None else None

    if selected is not None:
        has_rec = bool(next(c for c in collections if c["id"] == selected)["records"])
        state, reason = ("ok", None) if has_rec else ("empty_collection", "empty_array")
    elif ambiguity:
        state, reason = ("ok", None) if any(c["records"] for c in collections) else ("empty_collection", "empty_array")
    else:
        state, reason = "ok", ("error_only" if saw_error else ("no_business_collection" if collections else "no_records"))
    return _entity_set("json", state, truncated, collections, selected, list(ambiguity) + dup_amb,
                       count=count, envelope_key=env_key, json_value=data, empty_reason=reason,
                       paths=[c["id"] for c in collections])


def _has_nonunit_span(attrs):
    for name, value in attrs or ():
        if str(name).lower() in _SPAN_ATTRS:
            try:
                if int("" if value is None else str(value).strip()) != 1:
                    return True
            except (TypeError, ValueError):
                return True
    return False


def _looks_like_header(cells):
    if any(cell.get("tag") == "th" for cell in cells):
        return True
    keys = [_norm_key(cell["text"]) for cell in cells]
    return (bool(keys) and all(keys) and len(keys) == len(set(keys))
            and all(re.fullmatch(r"[a-z][a-z0-9_ ]*", k) for k in keys)
            and any(k in _HEADER_HINTS for k in keys))


def _segment_kv_entries(entries, collection_id, make_rec_ref, make_field_ref, records):
    """按重复 _IDENTITY_KEYS 切分键值序列并写入 records（跨段/重复键标 ambiguous）。"""
    segments, current, seen = [], [], set()
    for item in entries:
        key, value = item[0], item[1]
        if value and key in _IDENTITY_KEYS and key in seen and current:
            segments.append(current)
            current, seen = [], set()
        current.append(item)
        if value:
            seen.add(key)
    if current:
        segments.append(current)

    multi_segment = len(segments) > 1
    for segment in segments:
        data, field_refs, present_fields, duplicate = {}, {}, [], False
        rec_idx = len(records)
        for key, value, meta in segment:
            if key not in present_fields:
                present_fields.append(key)
            if value:
                if key in data:
                    duplicate = True
                data[key] = value
                field_refs[key] = make_field_ref(rec_idx, meta)
        if data:
            records.append(_make_record(
                data, make_rec_ref(rec_idx, segment[0][2]), field_refs,
                "ambiguous" if (duplicate or multi_segment) else "exact",
                collection_id, rec_idx, present_fields=present_fields,
            ))


class _HTMLCollector(HTMLParser):
    """按文档顺序收集 table、dl 与无表格时的容器级 `Key: Value` 块。"""
    _BLOCK_TAGS = frozenset("h1 h2 h3 h4 h5 h6 p li div".split())
    _CONTAINER_TAGS = frozenset("div section article aside main".split())
    _SKIP_BLOCK_CONTAINERS = frozenset("form nav header footer".split())
    _AUTO_CLOSE_SELF = frozenset(("li", "p"))
    _RECORD_FIELD_HINTS = frozenset((
        "id uid owner owner_id user user_id username profile name email phone phone_number "
        "role team tenant org department ssn password password_hash pass_hash pwd_hash "
        "token secret api_key key account created_by address card_number"
    ).split())

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables, self.dls, self.items, self.block_entries = [], [], [], []
        self._table_stack, self._dl_stack, self._block_stack = [], [], []
        self._container_stack, self._container_seq = [0], 0
        self._block_tag_counts, self._skip_block_depth, self._ignored = {}, 0, 0

    def _table(self):
        return self._table_stack[-1] if self._table_stack else None

    def _dl(self):
        return self._dl_stack[-1] if self._dl_stack else None

    def _append_text(self, text):
        dl, table = self._dl(), self._table()
        if dl is not None and (dl["dd_buf"] is not None or dl["term_buf"] is not None):
            (dl["dd_buf"] if dl["dd_buf"] is not None else dl["term_buf"]).append(text)
        elif table is not None and table["row"] is not None and table["row"].get("cell") is not None:
            table["row"]["cell"]["text"].append(text)
        elif self._block_stack and not self._skip_block_depth:
            self._block_stack[-1]["text"].append(text)

    def handle_data(self, data):
        if not self._ignored and data:
            self._append_text(data)

    def _close_cell(self, table):
        cell = table["row"].get("cell") if table["row"] else None
        if cell is not None:
            cell["text"] = _norm_space("".join(cell["text"]))
            table["row"]["cells"].append(cell)
            table["row"]["cell"] = None

    def _close_row(self, table):
        if table["row"] is not None:
            self._close_cell(table)
            table["rows"].append(table["row"])
            table["row"] = None

    def _close_dl_dd(self, dl):
        if dl["dd_buf"] is not None:
            value, dd_index = _norm_space("".join(dl["dd_buf"])), dl["dd_count"]
            dl["dd_count"] += 1
            if value and dl["pending_term"]:
                dl["pairs"].append((dl["pending_term"], value, dd_index))
            dl["pending_term"], dl["dd_buf"] = None, None

    def _close_dl_term(self, dl):
        if dl["term_buf"] is not None:
            term = _norm_space("".join(dl["term_buf"]))
            dl["term_buf"] = None
            if term:
                dl["pending_term"] = term

    def _close_block(self, entry):
        raw = "" if entry.get("has_child_block") else _norm_space("".join(entry["text"]))
        parsed = _parse_text_line(raw) if raw else None
        if parsed and parsed[0] and len(parsed[0]) <= 32 and parsed[0].count("_") <= 3:
            self.block_entries.append((entry["container_id"], entry["tag"], entry["idx"], parsed[0], parsed[1]))

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in ("script", "style"):
            self._ignored += 1
            return
        if tag in self._SKIP_BLOCK_CONTAINERS:
            self._skip_block_depth += 1
        if tag in self._CONTAINER_TAGS and not self._table_stack and not self._dl_stack:
            self._container_seq += 1
            self._container_stack.append(self._container_seq)

        table, dl = self._table(), self._dl()
        if tag == "table":
            t = {"idx": len(self.tables), "rows": [], "row": None, "spanned": False}
            self.tables.append(t)
            self._table_stack.append(t)
            self.items.append(("table", t["idx"]))
        elif tag == "tr" and table is not None:
            self._close_row(table)
            table["row"] = {"cells": [], "cell": None}
        elif tag in ("td", "th") and table is not None:
            table["spanned"] = table["spanned"] or _has_nonunit_span(attrs)
            table["row"] = table["row"] or {"cells": [], "cell": None}
            self._close_cell(table)
            table["row"]["cell"] = {"tag": tag, "text": []}
        elif tag == "dl":
            d = {"idx": len(self.dls), "pairs": [], "pending_term": None, "term_buf": None, "dd_buf": None, "dd_count": 0}
            self.dls.append(d)
            self._dl_stack.append(d)
            self.items.append(("dl", d["idx"]))
        elif tag in ("dt", "dd") and dl is not None:
            self._close_dl_dd(dl)
            self._close_dl_term(dl)
            dl["term_buf" if tag == "dt" else "dd_buf"] = []
        elif tag == "br":
            self._append_text(" ")
        elif tag in self._BLOCK_TAGS and not self._table_stack and not self._dl_stack and not self._skip_block_depth:
            if tag in self._AUTO_CLOSE_SELF and self._block_stack and self._block_stack[-1]["tag"] == tag:
                self._close_block(self._block_stack.pop())
            if self._block_stack:
                self._block_stack[-1]["has_child_block"] = True
            idx = self._block_tag_counts.get(tag, 0)
            self._block_tag_counts[tag] = idx + 1
            self._block_stack.append({"container_id": self._container_stack[-1], "tag": tag, "idx": idx, "text": [], "has_child_block": False})

    def handle_startendtag(self, tag, attrs):
        tl = tag.lower()
        if tl == "br":
            self._append_text(" ")
        elif tl in ("td", "th", "dt", "dd"):
            self.handle_starttag(tl, attrs)
            self.handle_endtag(tl)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ("script", "style"):
            self._ignored = max(0, self._ignored - 1)
            return
        if tag in self._SKIP_BLOCK_CONTAINERS and self._skip_block_depth:
            self._skip_block_depth -= 1
        if tag in self._CONTAINER_TAGS and len(self._container_stack) > 1 and not self._table_stack and not self._dl_stack:
            self._container_stack.pop()

        table, dl = self._table(), self._dl()
        if tag == "table" and table is not None:
            self._close_row(table)
            self._table_stack.pop()
        elif tag in ("td", "th") and table is not None and table["row"] is not None:
            self._close_cell(table)
        elif tag == "tr" and table is not None:
            self._close_row(table)
        elif tag == "dl" and dl is not None:
            self._close_dl_dd(dl)
            self._close_dl_term(dl)
            self._dl_stack.pop()
        elif tag in ("dt", "dd") and dl is not None:
            (self._close_dl_term if tag == "dt" else self._close_dl_dd)(dl)
        elif tag in self._BLOCK_TAGS and self._block_stack:
            for pos in range(len(self._block_stack) - 1, -1, -1):
                if self._block_stack[pos]["tag"] == tag:
                    while len(self._block_stack) > pos:
                        self._close_block(self._block_stack.pop())
                    break

    @staticmethod
    def _is_vertical_kv_table(rows):
        ne = [r["cells"] for r in rows if r["cells"]]
        return bool(ne) and all(len(c) == 2 and c[0].get("tag") == "th" and c[1].get("tag") == "td" for c in ne)

    def _build_vertical_kv_table(self, table):
        idx, cid = table["idx"], "html:table[%d]" % table["idx"]
        data, field_refs, present_fields, duplicate, first_row = {}, {}, [], False, None
        for r_idx, row in enumerate(table["rows"]):
            if len(row["cells"]) != 2 or not (key := _norm_key(row["cells"][0]["text"])):
                continue
            first_row = r_idx if first_row is None else first_row
            if key in present_fields:
                duplicate = True
            else:
                present_fields.append(key)
            if val := row["cells"][1]["text"]:
                data[key], field_refs[key] = val, "html:table[%d].tr[%d].td[1]" % (idx, r_idx)
        if not present_fields:
            return _make_collection(cid, "business", [])
        rec = _make_record(data, "html:table[%d].tr[%d]" % (idx, first_row or 0), field_refs,
                           "ambiguous" if (duplicate or table["spanned"]) else "exact", cid, 0, present_fields=present_fields)
        return _make_collection(cid, "business", [rec])

    def _build_table(self, table):
        idx, cid, rows = table["idx"], "html:table[%d]" % table["idx"], table["rows"]
        if not rows:
            return _make_collection(cid, "business", [])
        if self._is_vertical_kv_table(rows):
            return self._build_vertical_kv_table(table)
        if _looks_like_header(rows[0]["cells"]):
            headers, data_rows = [_norm_key(c["text"]) or None for c in rows[0]["cells"]], range(1, len(rows))
        else:
            headers, data_rows = ["col%d" % i for i in range(max(len(r["cells"]) for r in rows))], range(0, len(rows))
        used = [k for k in headers if k]
        dup_header, records = len(used) != len(set(used)), []
        for r_idx in data_rows:
            cells = rows[r_idx]["cells"]
            if cells and all(c.get("tag") == "th" for c in cells):
                continue
            data, field_refs, present_fields, duplicate = {}, {}, [], False
            for c_idx, cell in enumerate(cells[:len(headers)]):
                if not (key := headers[c_idx]):
                    continue
                present_fields.append(key)
                if val := cell["text"]:
                    duplicate = duplicate or (key in data)
                    data[key] = val
                    field_refs[key] = "html:table[%d].tr[%d].%s[%d]" % (idx, r_idx, cell["tag"], c_idx)
            if data:
                records.append(_make_record(
                    data, "html:table[%d].tr[%d]" % (idx, r_idx), field_refs,
                    "ambiguous" if (duplicate or dup_header or table["spanned"]) else "exact",
                    cid, len(records), present_fields=present_fields,
                ))
        return _make_collection(cid, "business", records)

    def _build_dls(self):
        records = []
        for dl in self.dls:
            data, field_refs, duplicate = {}, {}, False
            for raw_key, value, dd_index in dl["pairs"]:
                if key := _norm_key(raw_key):
                    duplicate = duplicate or (key in data)
                    data[key], field_refs[key] = value, "html:dl[%d].dd[%d]" % (dl["idx"], dd_index)
            if data:
                records.append(_make_record(data, "html:dl[%d]" % dl["idx"], field_refs,
                                            "ambiguous" if duplicate else "exact", "html:dl",
                                            len(records), present_fields=list(data.keys())))
        return _make_collection("html:dl", "business", records)

    def _build_blocks(self):
        if not self.block_entries:
            return None
        groups = []
        for cid, tag, elem_idx, key, val in self.block_entries:
            if not groups or groups[-1][0] != cid:
                groups.append((cid, [(key, val, (tag, elem_idx))]))
            else:
                groups[-1][1].append((key, val, (tag, elem_idx)))
        records = []
        for _cid, group in groups:
            dkeys = {e[0] for e in group}
            hints = dkeys & self._RECORD_FIELD_HINTS
            if hints and not (len(groups) == 1 and len(hints) < 2):
                _segment_kv_entries(group, "html:blocks", lambda ridx, _m: "html:block[%d]" % ridx,
                                    lambda ridx, m: "html:block[%d].%s[%d]" % (ridx, m[0], m[1]), records)
        return _make_collection("html:blocks", "business", records) if records else None

    def build(self):
        for t in self.tables:
            self._close_row(t)
        for d in self.dls:
            self._close_dl_dd(d)
            self._close_dl_term(d)
        while self._block_stack:
            self._close_block(self._block_stack.pop())
        collections, dl_built = [], False
        for kind, idx in self.items:
            if kind == "table":
                collections.append(self._build_table(self.tables[idx]))
            elif not dl_built:
                collections.append(self._build_dls())
                dl_built = True
        if not collections and (blk := self._build_blocks()) is not None:
            collections.append(blk)
        return collections


def _normalize_html(text, truncated):
    collector = _HTMLCollector()
    try:
        collector.feed(text)
        collector.close()
        collections = collector.build()
        if truncated:
            for col in collections:
                if col.get("records"):
                    col["records"][-1]["grouping"] = "ambiguous"
    except Exception:
        return _empty_entity_set("html", "unparsed", truncated, empty_reason="invalid_html")
    selected, ambiguity = _select_collections(collections)
    if any(col["records"] for col in collections):
        state, reason = "ok", None
    elif collections:
        state, reason = "empty_collection", "no_records"
    elif truncated:
        return _empty_entity_set("html", "unparsed", truncated, empty_reason="truncated_no_records")
    else:
        state, reason = "ok", "no_records"
    return _entity_set("html", state, truncated, collections, selected, ambiguity, empty_reason=reason)


def _parse_text_line(raw):
    line = raw.strip()
    if not line or re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", line):
        return None
    positions = [pos for pos in (line.find(":"), line.find("=")) if pos > 0]
    if not positions:
        return None
    pos = min(positions)
    key, value = line[:pos].strip(), line[pos + 1:].strip()
    return (_norm_key(key), value) if (key and "/" not in key) else None


def _text_records(text):
    blocks, cur = [], []
    for raw in text.splitlines():
        if raw.strip():
            cur.append(raw)
        elif cur:
            blocks.append(cur)
            cur = []
    if cur:
        blocks.append(cur)
    records = []
    for bidx, block in enumerate(blocks):
        entries = [(p[0], p[1], lidx) for lidx, raw in enumerate(block) if (p := _parse_text_line(raw)) is not None]
        if entries:
            _segment_kv_entries(
                entries, "text:blocks",
                lambda _ridx, first_line, b=bidx: "text:block[%d].line[%d]" % (b, first_line),
                lambda _ridx, lidx, b=bidx: "text:block[%d].line[%d]" % (b, lidx), records,
            )
    return records


def _normalize_text(text, truncated):
    records = _text_records(text)
    if truncated and records:
        records[-1]["grouping"] = "ambiguous"
    col = _make_collection("text:blocks", "business", records)
    selected, ambiguity = _select_collections([col])
    if not col["records"] and truncated:
        return _empty_entity_set("text", "unparsed", truncated, empty_reason="truncated_no_records")
    state, reason = ("ok", None) if col["records"] else ("ok", "no_records")
    return _entity_set("text", state, truncated, [col], selected, ambiguity, empty_reason=reason)


def normalize_entities(body, content_type="", truncated=False):
    """把正文归一化成 EntitySet（纯函数，对同一输入幂等）。"""
    text = _as_text(body)
    is_truncated = _is_truncated(text, truncated)
    text = _strip_truncation_marker(text)
    fmt = _detect_format(text, content_type)
    if not text.strip():
        return _empty_entity_set(fmt, "empty_body", is_truncated, empty_reason="empty_body")
    if fmt == "json":
        return _normalize_json(text, is_truncated)
    if fmt == "html":
        return _normalize_html(text, is_truncated)
    if fmt == "text":
        return _normalize_text(text, is_truncated)
    return _empty_entity_set("opaque", "unparsed", is_truncated, empty_reason="unsupported_content_type")


def entity_digest(ents):
    """只对记录字段的 canonical JSON 取哈希；截断时 scope=preserved_prefix。"""
    ents = ents if isinstance(ents, dict) else {}
    payload = [rec.get("data") or {} for rec in (ents.get("records") or []) if isinstance(rec, dict)]
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    is_truncated = bool(ents.get("truncated"))
    return {
        "digest": "sha256:" + hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest(),
        "scope": "preserved_prefix" if is_truncated else "whole_body",
        "truncated": is_truncated, "records": len(payload),
    }


__all__ = ["normalize_entities", "entity_digest"]
