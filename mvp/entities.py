#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""响应正文归一化层：将正文拆解为保留边界与原文引用的 EntitySet（纯函数）。
区分 empty_body、empty_collection 与 unparsed（含 JSON 截断）。
"""
import hashlib
import json
import re
from html.parser import HTMLParser

_TRUNCATION_MARKER = "…[TRUNCATED]"
_MAX_ENVELOPE_DEPTH = 3

# 通用 API 键名
_BUSINESS_KEYS = frozenset((
    "data", "items", "results", "records", "list", "rows", "entries",
    "content", "objects", "resources", "users", "members", "files",
    "documents", "docs", "projects",
))
_PAGINATION_KEYS = frozenset((
    "page", "pagination", "paging", "links", "_links", "next", "prev",
    "previous", "first", "last", "cursor", "offset", "limit", "per_page",
    "page_size", "has_more", "total_pages", "page_count",
))
_METADATA_KEYS = frozenset((
    "meta", "_meta", "metadata", "count", "total", "total_count", "summary",
    "stats", "status", "code",
))
_ERROR_KEYS = frozenset(("error", "errors", "message", "detail", "details"))
_AUDIT_KEYS = frozenset((
    "audit", "audits", "logs", "events", "history", "activity", "trail",
))

_IDENTITY_KEYS = frozenset(("id", "name", "username", "email"))
# 这些标量字段出现即说明对象自身是记录：空子数组（items/errors…）不能把
# 真实单对象改写成信封，否则 {"team":"beta",...,"items":[]} 会被选成空集合。
_RECORD_MARKER_KEYS = frozenset((
    "id", "owner", "name", "email", "owner_id", "user_id", "created_by",
    "uid", "user", "account",
    "team", "tenant", "org", "workspace", "department",
))
_COUNT_KEYS = frozenset(("count", "total", "total_count"))
# 同一层里 count 优先于 total，两者都只取一个，避免逐个键覆盖导致结果
# 依赖键的出现顺序；顶层再统一优先于嵌套（如 pagination.total）。
_COUNT_KEY_PRIORITY = {"count": 0, "total": 1, "total_count": 2}
# 这些角色下的数组继承父级角色，末级键叫 data/items 也不改判 business。
_INHERIT_ROLES = frozenset(("audit", "error", "pagination", "metadata"))

# 无 <th> 时，只有“短标识符 + 至少一个通用表头词”的首行才当表头。
_HEADER_HINTS = frozenset((
    "id", "name", "email", "owner", "role", "status", "title", "type",
    "key", "value", "count", "date", "user", "username", "team",
    "tenant", "url", "path", "action", "event", "message", "amount",
    "price", "quantity", "description", "subject", "category", "state",
    "code", "label", "phone", "address", "ssn", "pass_hash", "password",
    "token", "secret",
))

_SPAN_ATTRS = frozenset(("rowspan", "colspan"))


def _as_text(body):
    if body is None:
        return ""
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    if isinstance(body, str):
        return body
    return str(body)


def _is_truncated(body, explicit):
    return bool(explicit) or _as_text(body).rstrip().endswith(_TRUNCATION_MARKER)


def _strip_truncation_marker(text):
    """去掉正文末尾的 …[TRUNCATED]（其前的尾部空白一并去掉）。"""
    stripped = text.rstrip()
    if stripped.endswith(_TRUNCATION_MARKER):
        return stripped[:-len(_TRUNCATION_MARKER)].rstrip()
    return text


def _detect_format(body, content_type):
    ct = (content_type or "")
    if isinstance(ct, bytes):
        ct = ct.decode("utf-8", "replace")
    ct = str(ct).split(";", 1)[0].strip().lower()
    if "json" in ct:
        return "json"
    if "html" in ct or "xhtml" in ct:
        return "html"
    if ct.startswith("text/"):
        # text/plain 也可能承载合法 JSON（采集/代理误标 MIME 很常见）。
        # 只有 JSON 结构做这个兜底；text/* 里的 HTML 仍按文本处理，
        # 避免把误标成 text/plain 的表格当成 HTML 记录升档。
        head = _as_text(body).lstrip()
        if head.startswith(("{", "[")):
            return "json"
        return "text"
    if ct in ("application/xml", "application/x-www-form-urlencoded",
              "application/javascript", "application/x-yaml", "application/yaml"):
        return "text"
    if ct:
        return "opaque"
    head = _as_text(body).lstrip()
    if head.startswith("{") or head.startswith("["):
        return "json"
    if head.startswith("<"):
        return "html"
    return "text"


def _role_for_key(key):
    k = str(key).strip().lower()
    if k in _BUSINESS_KEYS:
        return "business"
    if k in _AUDIT_KEYS:
        return "audit"
    if k in _ERROR_KEYS:
        return "error"
    if k in _PAGINATION_KEYS:
        return "pagination"
    if k in _METADATA_KEYS:
        return "metadata"
    return "unknown"


def _is_candidate_array(value):
    """空数组，或含任意 dict 元素的数组。

    混合数组（如 [0, {...}]）也要算候选，否则会被静默丢掉，只剩另一个
    集合可选，掩盖真实的多集合歧义。非 dict 元素在生成记录时跳过。
    """
    if not isinstance(value, list):
        return False
    return len(value) == 0 or any(isinstance(item, dict) for item in value)


def _has_object_element(value):
    if not isinstance(value, list):
        return False
    return any(isinstance(item, dict) for item in value)


def _has_collection_array(node, depth=0, parent_role=None):
    """自身或两层内 dict 子节点是否挂着“非空业务集合”数组。

    只有含至少一个 dict 元素的 business 数组才算数：空数组不能把真实
    单对象改写成信封；audit/error/pagination/metadata 下的数组继承父级
    角色，末级键即使是 data/items 也不当作 business 信号。
    """
    if not isinstance(node, dict) or depth > 2:
        return False
    for key, value in node.items():
        role = (parent_role if parent_role in _INHERIT_ROLES
                else _role_for_key(key))
        if role == "business" and _has_object_element(value):
            return True
        if isinstance(value, dict) and depth < 2:
            if _has_collection_array(value, depth + 1, role):
                return True
    return False


def _is_record_like(node):
    """含标量 id/owner/name/email、且近处没有非空业务数组的 dict 是记录。

    空业务数组和 audit/error/pagination 下的数组不算业务信号；中间节点带
    标量 id 不代表它一定是记录：{"data":{"id":"req","body":{"users":[...]}}}
    仍是信封，必须继续扫到 $.data.body.users。单对象
    {"id":1,"owner":"bob","profile":{"bio":"x"}} 仍保持单对象。
    """
    if not isinstance(node, dict):
        return False
    if _has_collection_array(node):
        return False
    for key, value in node.items():
        if str(key).strip().lower() in _RECORD_MARKER_KEYS:
            if not isinstance(value, (dict, list)):
                return True
    return False


def _as_count(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value.is_integer() and value >= 0 else None
    if isinstance(value, str):
        text = value.strip()
        # 非 ASCII 的 isdigit 字符（如 "²"）int() 会抛异常，直接放弃；
        # 超过 18 位的数字串不是可信的 count（也避开 int 的位数上限）。
        if text.isascii() and text.isdigit() and len(text) <= 18:
            return int(text)
    return None


def _norm_space(text):
    return " ".join(text.split())


def _norm_key(text):
    """HTML/文本字段名：去空白、小写，空白转下划线。"""
    return re.sub(r"\s+", "_", _norm_space(text).lower())


def _make_record(data, ref, field_refs, grouping, collection, index,
                 present_fields=None):
    """构造 Record。

    present_fields 是**该行出现过的所有字段名**，包含值为空的字段：
    文本 `owner:`、HTML 空单元格在 data 里没有值，但字段出现本身说明
    这条记录声明了属主/租户，断言层不能把它当成“没有归属字段”。
    """
    if present_fields is None:
        present_fields = [str(key) for key in data]
    else:
        present_fields = [str(key) for key in present_fields]
    return {
        "data": data,
        "ref": ref,
        "field_refs": field_refs,
        "grouping": grouping,
        "collection": collection,
        "index": index,
        "present_fields": present_fields,
    }


def _make_collection(cid, role, records, ambiguous=False):
    return {
        "id": cid,
        "path": cid,
        "role": role,
        "records": records,
        "ambiguous": bool(ambiguous),
    }


def _select_collections(collections):
    """返回 (selected, ambiguity)。歧义时 selected=None 并标记相关集合。"""
    business = [c for c in collections if c["role"] == "business"]
    unknown = [c for c in collections if c["role"] == "unknown"]
    if len(business) == 1:
        return business[0]["id"], []
    if len(business) > 1:
        ids = sorted(c["id"] for c in business)
        for c in business:
            c["ambiguous"] = True
        return None, ["multiple_business_collections:" + ",".join(ids)]
    if len(unknown) == 1:
        return unknown[0]["id"], []
    if len(unknown) > 1:
        ids = sorted(c["id"] for c in unknown)
        for c in unknown:
            c["ambiguous"] = True
        return None, ["multiple_unknown_collections:" + ",".join(ids)]
    return None, []


def _entity_set(fmt, parse_state, truncated, collections, selected, ambiguity,
                count=None, envelope_key=None, json_value=None,
                empty_reason=None, paths=None):
    records = []
    if selected is not None:
        for col in collections:
            if col["id"] == selected:
                records = list(col["records"])
                break
    return {
        "format": fmt,
        "parse_state": parse_state,
        "truncated": bool(truncated),
        "collections": collections,
        "records": records,
        "selected": selected,
        "ambiguity": list(ambiguity),
        "collection_meta": {
            "count": count,
            "envelope_key": envelope_key,
            "paths": list(paths or []),
        },
        "json": json_value,
        "empty_reason": empty_reason,
    }


def _empty_entity_set(fmt, parse_state, truncated, json_value=None,
                      empty_reason=None):
    return _entity_set(fmt, parse_state, truncated, [], None, [],
                       json_value=json_value, empty_reason=empty_reason)


_JSON_PATH_SPECIAL = frozenset('.[]"\\')


def _json_path(parent, key):
    """拼接 JSON 路径；含点/方括号等字符的键改用括号形式。

    {"data.items": [...]} → $["data.items"]，与嵌套 data→items 的
    $.data.items 是两个不同的集合 id。
    """
    key_text = str(key)
    if any(ch in key_text for ch in _JSON_PATH_SPECIAL):
        return "%s[%s]" % (parent, json.dumps(key_text, ensure_ascii=False))
    return "%s.%s" % (parent, key_text)


def _pick_count(candidates):
    """按 (depth, key 优先级) 选 count；同一最佳位置值不同则返回 None。

    candidates 元素为 (depth, priority, value)。depth 越小越靠近顶层，
    同 depth 内 count > total > total_count；只看最佳位置，绝不按 dict
    的键出现顺序逐个覆盖。
    """
    if not candidates:
        return None
    best_depth = min(item[0] for item in candidates)
    at_depth = [item for item in candidates if item[0] == best_depth]
    best_priority = min(item[1] for item in at_depth)
    values = {item[2] for item in at_depth if item[1] == best_priority}
    if len(values) != 1:
        return None
    return values.pop()


def _scan_envelope(root):
    """遍历非记录 dict 节点，收集候选数组。

    candidates 元素为 (path, key, array, role, top_key)；top_key 是选中
    候选的顶层信封键（路径可能用括号形式，不能从路径反推）。
    audit/error/pagination/metadata 父级下的数组继承父级角色；count 按
    (depth, key 优先级) 取，同一最佳位置出现不同值时不猜。
    """
    candidates = []
    count_candidates = []
    saw_error = [False]

    def visit(node, path, depth, parent_role, top_key):
        for key, value in node.items():
            key_text = str(key)
            key_lower = key_text.strip().lower()
            role = (parent_role if parent_role in _INHERIT_ROLES
                    else _role_for_key(key_text))
            if role == "error":
                saw_error[0] = True
            child_path = _json_path(path, key_text)
            child_top = key_text if path == "$" else top_key
            if isinstance(value, list):
                if _is_candidate_array(value):
                    candidates.append((child_path, key_text, value, role,
                                       child_top))
                continue
            if isinstance(value, dict):
                if depth + 1 > _MAX_ENVELOPE_DEPTH:
                    continue
                if _is_record_like(value):
                    continue
                visit(value, child_path, depth + 1, role, child_top)
                continue
            if key_lower in _COUNT_KEYS:
                parsed = _as_count(value)
                if parsed is not None:
                    count_candidates.append(
                        (depth, _COUNT_KEY_PRIORITY[key_lower], parsed))

    visit(root, "$", 0, None, None)
    return candidates, _pick_count(count_candidates), saw_error[0]


def _json_collection(path, role, array, duplicate_keys=False):
    records = []
    for index, item in enumerate(array):
        if not isinstance(item, dict):
            continue
        ref = "%s[%d]" % (path, index)
        field_refs = {str(key): _json_path(ref, key) for key in item.keys()}
        records.append(_make_record(
            dict(item), ref, field_refs,
            "ambiguous" if duplicate_keys else "exact", path, index,
            present_fields=[str(key) for key in item.keys()]))
    return _make_collection(path, role, records)


def _load_json(text):
    """解析 JSON 并检测任意层级的重复键；解析失败返回 None。

    重复键意味着“最后一次赋值生效”掩盖了内容，记录边界不可信，只能
    标 ambiguous，交给断言层压到 T1。同层重复 count/total 还会让
    collection_meta.count 置 None —— 两个不同值里没有可采信的那个。
    """
    state = {"duplicate_keys": False, "duplicate_counts": False}

    def _object_pairs(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                state["duplicate_keys"] = True
                if str(key).strip().lower() in _COUNT_KEYS:
                    state["duplicate_counts"] = True
            obj[key] = value
        return obj

    try:
        data = json.loads(text, object_pairs_hook=_object_pairs)
    except (ValueError, TypeError, RecursionError):
        return None
    return data, state["duplicate_keys"], state["duplicate_counts"]


def _normalize_json(text, truncated):
    parsed = _load_json(text)
    if parsed is None:
        return _empty_entity_set("json", "unparsed", truncated,
                                 empty_reason="invalid_json")
    data, duplicate_keys, duplicate_counts = parsed
    dup_ambiguity = ["duplicate_keys"] if duplicate_keys else []

    if isinstance(data, list):
        collection = _json_collection("$", "business", data, duplicate_keys)
        selected, ambiguity = _select_collections([collection])
        ambiguity = list(ambiguity) + dup_ambiguity
        if not data:
            state, reason = "empty_collection", "empty_array"
        elif collection["records"]:
            state, reason = "ok", None
        else:
            # 非空数组但里面没有对象记录：这是“集合里没有可核对的记录”，
            # 不是“集合为空”。保留 ok，由断言层按证据不足处理。
            state, reason = "ok", "no_object_records"
        return _entity_set("json", state, truncated, [collection], selected,
                           ambiguity, json_value=data, empty_reason=reason,
                           paths=[collection["id"]])

    if not isinstance(data, dict):
        # 顶层标量（如 "ok" / 3）：没有记录结构，交给单对象/未知分支。
        return _entity_set("json", "ok", truncated, [], None,
                           list(dup_ambiguity), json_value=data,
                           empty_reason="no_records", paths=[])

    # 顶层对象自身是记录：保留 json，交给既有单对象分支。空子数组不能
    # 把真实单对象改写成信封；有重复键时 ambiguity 仍要上抛。
    if _is_record_like(data):
        return _entity_set("json", "ok", truncated, [], None,
                           list(dup_ambiguity), json_value=data, paths=[])

    candidates, count, saw_error = _scan_envelope(data)
    if duplicate_counts:
        # 同层重复 count/total：最后一个值不代表真实计数，不采信任何一个。
        count = None
    collections = [
        _json_collection(path, role, array, duplicate_keys)
        for path, _key, array, role, _top_key in candidates
    ]
    selected, ambiguity = _select_collections(collections)
    envelope_key = None
    if selected is not None:
        for path, _key, _array, _role, top_key in candidates:
            if path == selected:
                envelope_key = top_key
                break

    if selected is not None:
        selected_col = next(c for c in collections if c["id"] == selected)
        if selected_col["records"]:
            state, reason = "ok", None
        else:
            state, reason = "empty_collection", "empty_array"
    elif ambiguity:
        if any(col["records"] for col in collections):
            state, reason = "ok", None
        else:
            state, reason = "empty_collection", "empty_array"
    else:
        # 没有可选的业务集合：空对象 / 仅错误信息 / 仅 audit 等。
        # 解析本身成功，保留 ok + 原 JSON，由断言层按“无业务记录”处理；
        # 只有真正的空数组/空业务集合才落 empty_collection。
        state = "ok"
        if saw_error:
            reason = "error_only"
        elif collections:
            reason = "no_business_collection"
        else:
            reason = "no_records"
    ambiguity = list(ambiguity) + dup_ambiguity
    return _entity_set("json", state, truncated, collections, selected,
                       ambiguity, count=count, envelope_key=envelope_key,
                       json_value=data, empty_reason=reason,
                       paths=[col["id"] for col in collections])


def _has_nonunit_span(attrs):
    """单元格是否带非 1 的 rowspan/colspan；跨行/跨列时网格不可信。"""
    for name, value in attrs or ():
        if str(name).lower() not in _SPAN_ATTRS:
            continue
        raw = "" if value is None else str(value).strip()
        try:
            if int(raw) != 1:
                return True
        except (TypeError, ValueError):
            return True
    return False


def _looks_like_header(cells):
    """<th> 首行必是表头；无 <th> 时需“短标识符 + 至少一个通用表头词”。

    只有宽泛的标识符判断会把 alice/active 这类首行数据当表头丢掉。
    """
    if any(cell.get("tag") == "th" for cell in cells):
        return True
    keys = [_norm_key(cell["text"]) for cell in cells]
    if not keys or not all(keys):
        return False
    if len(keys) != len(set(keys)):
        return False
    if not all(re.fullmatch(r"[a-z][a-z0-9_ ]*", key) for key in keys):
        return False
    return any(key in _HEADER_HINTS for key in keys)


class _HTMLCollector(HTMLParser):
    """收集 table 行、dl 键值，以及无 table/dl 时的块级 `Key: Value` 字段；只保留文档顺序。"""

    _BLOCK_TAGS = frozenset(("h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "div"))
    _CONTAINER_TAGS = frozenset(("div", "section", "article", "aside", "main"))
    _SKIP_BLOCK_CONTAINERS = frozenset(("form", "nav", "header", "footer"))
    _AUTO_CLOSE_SELF = frozenset(("li", "p"))
    _RECORD_FIELD_HINTS = frozenset((
        "id", "uid", "owner", "owner_id", "user", "user_id", "username",
        "profile", "name", "email", "phone", "phone_number", "role", "team",
        "tenant", "org", "department", "ssn", "password", "password_hash",
        "pass_hash", "pwd_hash", "token", "secret", "api_key", "key",
        "account", "created_by", "address", "card_number",
    ))

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.dls = []
        self.items = []          # ("table", idx) / ("dl", idx)，按出现顺序
        self.block_entries = []  # (container_id, tag, elem_idx, key, value)
        self._table_stack = []
        self._dl_stack = []
        self._block_stack = []
        self._container_stack = [0]
        self._container_seq = 0
        self._block_tag_counts = {}
        self._skip_block_depth = 0
        self._ignored = 0

    def _table(self):
        return self._table_stack[-1] if self._table_stack else None

    def _dl(self):
        return self._dl_stack[-1] if self._dl_stack else None

    def _append_text(self, text):
        dl = self._dl()
        if dl is not None:
            if dl["dd_buf"] is not None:
                dl["dd_buf"].append(text)
                return
            if dl["term_buf"] is not None:
                dl["term_buf"].append(text)
                return
        table = self._table()
        if table is not None and table["row"] is not None:
            cell = table["row"].get("cell")
            if cell is not None:
                cell["text"].append(text)
                return
        if self._block_stack and not self._skip_block_depth:
            self._block_stack[-1]["text"].append(text)

    def handle_data(self, data):
        if self._ignored:
            return
        if data:
            self._append_text(data)

    def _close_cell(self, table):
        cell = table["row"].get("cell") if table["row"] else None
        if cell is not None:
            cell["text"] = _norm_space("".join(cell["text"]))
            table["row"]["cells"].append(cell)
            table["row"]["cell"] = None

    def _close_row(self, table):
        if table["row"] is None:
            return
        if table["row"].get("cell") is not None:
            self._close_cell(table)
        table["rows"].append(table["row"])
        table["row"] = None

    def _close_dl_dd(self, dl):
        if dl["dd_buf"] is None:
            return
        value = _norm_space("".join(dl["dd_buf"]))
        dd_index = dl["dd_count"]
        dl["dd_count"] += 1
        if value and dl["pending_term"]:
            dl["pairs"].append((dl["pending_term"], value, dd_index))
        dl["pending_term"] = None
        dl["dd_buf"] = None

    def _close_dl_term(self, dl):
        if dl["term_buf"] is None:
            return
        term = _norm_space("".join(dl["term_buf"]))
        dl["term_buf"] = None
        if term:
            dl["pending_term"] = term

    def _close_block(self, entry):
        if entry.get("has_child_block"):
            return
        raw = _norm_space("".join(entry["text"]))
        if not raw:
            return
        parsed = _parse_text_line(raw)
        if parsed is None:
            return
        key, value = parsed
        if not key or len(key) > 32 or key.count("_") > 3:
            return
        self.block_entries.append((entry["container_id"], entry["tag"], entry["idx"], key, value))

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
        if tag == "table":
            idx = len(self.tables)
            table = {"idx": idx, "rows": [], "row": None, "spanned": False}
            self.tables.append(table)
            self._table_stack.append(table)
            self.items.append(("table", idx))
        elif tag == "tr":
            table = self._table()
            if table is not None:
                if table["row"] is not None:
                    self._close_row(table)
                table["row"] = {"cells": [], "cell": None}
        elif tag in ("td", "th"):
            table = self._table()
            if table is not None:
                if _has_nonunit_span(attrs):
                    table["spanned"] = True
                if table["row"] is None:
                    table["row"] = {"cells": [], "cell": None}
                if table["row"].get("cell") is not None:
                    self._close_cell(table)
                table["row"]["cell"] = {"tag": tag, "text": []}
        elif tag == "dl":
            idx = len(self.dls)
            dl = {"idx": idx, "pairs": [], "pending_term": None,
                  "term_buf": None, "dd_buf": None, "dd_count": 0}
            self.dls.append(dl)
            self._dl_stack.append(dl)
            self.items.append(("dl", idx))
        elif tag == "dt":
            dl = self._dl()
            if dl is not None:
                # <dt>/<dd> 的结束标签可省略：新 dt 开始时先收尾上一个 dd/dt。
                self._close_dl_dd(dl)
                self._close_dl_term(dl)
                dl["term_buf"] = []
        elif tag == "dd":
            dl = self._dl()
            if dl is not None:
                self._close_dl_dd(dl)
                self._close_dl_term(dl)
                dl["dd_buf"] = []
        elif tag == "br":
            self._append_text(" ")
        elif (tag in self._BLOCK_TAGS and not self._table_stack
              and not self._dl_stack and not self._skip_block_depth):
            # HTML5 允许省略 </li> / </p>：连续同类标签先收尾前一个，不误标 has_child_block
            if (tag in self._AUTO_CLOSE_SELF and self._block_stack
                    and self._block_stack[-1]["tag"] == tag):
                self._close_block(self._block_stack.pop())
            if self._block_stack:
                self._block_stack[-1]["has_child_block"] = True
            idx = self._block_tag_counts.get(tag, 0)
            self._block_tag_counts[tag] = idx + 1
            self._block_stack.append({
                "container_id": self._container_stack[-1],
                "tag": tag, "idx": idx, "text": [], "has_child_block": False,
            })

    def handle_startendtag(self, tag, attrs):
        tag_l = tag.lower()
        # 自闭合标签（如 <form />、<script src="x" />）不会触发 handle_endtag，
        # 不得递增持久忽略/跳过深度；仅对 <br/> 等空元素保留处理。
        if tag_l == "br":
            self._append_text(" ")
        elif tag_l in ("td", "th", "dt", "dd"):
            self.handle_starttag(tag_l, attrs)
            self.handle_endtag(tag_l)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ("script", "style"):
            if self._ignored:
                self._ignored -= 1
            return
        if tag in self._SKIP_BLOCK_CONTAINERS:
            if self._skip_block_depth:
                self._skip_block_depth -= 1
        if tag in self._CONTAINER_TAGS and len(self._container_stack) > 1 and not self._table_stack and not self._dl_stack:
            self._container_stack.pop()
        if tag == "table":
            table = self._table()
            if table is not None:
                self._close_row(table)
                self._table_stack.pop()
        elif tag in ("td", "th"):
            table = self._table()
            if table is not None and table["row"] is not None:
                self._close_cell(table)
        elif tag == "tr":
            table = self._table()
            if table is not None:
                self._close_row(table)
        elif tag == "dl":
            dl = self._dl()
            if dl is not None:
                self._close_dl_dd(dl)
                self._close_dl_term(dl)
                self._dl_stack.pop()
        elif tag == "dt":
            dl = self._dl()
            if dl is not None:
                self._close_dl_term(dl)
        elif tag == "dd":
            dl = self._dl()
            if dl is not None:
                self._close_dl_dd(dl)
        elif tag in self._BLOCK_TAGS and self._block_stack:
            for pos in range(len(self._block_stack) - 1, -1, -1):
                if self._block_stack[pos]["tag"] == tag:
                    while len(self._block_stack) > pos:
                        self._close_block(self._block_stack.pop())
                    break

    @staticmethod
    def _is_vertical_kv_table(rows):
        """整张表每行都是 1 个 <th> + 1 个 <td>：竖排键值表，不是列头+数据行。"""
        has_row = False
        for row in rows:
            cells = row["cells"]
            if not cells:
                continue
            if (len(cells) != 2
                    or cells[0].get("tag") != "th"
                    or cells[1].get("tag") != "td"):
                return False
            has_row = True
        return has_row

    def _build_vertical_kv_table(self, table):
        """把竖排键值表当成一条记录：th 文本为键、td 为值（空值只记 present_fields）。"""
        idx = table["idx"]
        cid = "html:table[%d]" % idx
        data = {}
        field_refs = {}
        present_fields = []
        duplicate = False
        first_row_index = None
        for row_index, row in enumerate(table["rows"]):
            if len(row["cells"]) != 2:
                continue
            key_cell, value_cell = row["cells"]
            key = _norm_key(key_cell["text"])
            if not key:
                continue
            if first_row_index is None:
                first_row_index = row_index
            if key in present_fields:
                duplicate = True
            else:
                present_fields.append(key)
            value = value_cell["text"]
            if not value:
                continue
            data[key] = value
            field_refs[key] = "html:table[%d].tr[%d].td[1]" % (idx, row_index)
        if not present_fields:
            return _make_collection(cid, "business", [])
        grouping = ("ambiguous"
                    if (duplicate or table["spanned"]) else "exact")
        record = _make_record(
            data,
            "html:table[%d].tr[%d]" % (
                idx, first_row_index if first_row_index is not None else 0),
            field_refs, grouping, cid, 0, present_fields=present_fields)
        return _make_collection(cid, "business", [record])

    def _build_table(self, table):
        idx = table["idx"]
        cid = "html:table[%d]" % idx
        rows = table["rows"]
        if not rows:
            return _make_collection(cid, "business", [])
        # 竖排键值表（每行 1 th + 1 td）须先于表头判定，避免首行属性被误作表头。
        if self._is_vertical_kv_table(rows):
            return self._build_vertical_kv_table(table)
        first = rows[0]["cells"]
        # 有 <th> 时首行必然是表头；没有 <th> 时，只有“短标识符 + 至少一个
        # 通用表头词”的首行才当表头，否则按 col0/col1 保留整张表，
        # 避免把 alice/active 这类首行数据静默丢掉。
        first_keys = [_norm_key(cell["text"]) for cell in first]
        looks_header = _looks_like_header(first)
        if looks_header:
            headers = [key or None for key in first_keys]
            data_rows = range(1, len(rows))
        else:
            width = max(len(row["cells"]) for row in rows)
            headers = ["col%d" % i for i in range(width)]
            data_rows = range(0, len(rows))
        used = [key for key in headers if key]
        duplicate_header = len(used) != len(set(used))
        records = []
        for row_index in data_rows:
            row = rows[row_index]
            # 整行都是 <th> 才是表头/分组标题行（如跨页重复的表头），
            # 不能变成 owner=owner 这种伪数据；数据行首列用
            # <th scope="row"> 是行标题，仍要保留这条记录。
            if row["cells"] and all(
                    cell.get("tag") == "th" for cell in row["cells"]):
                continue
            data = {}
            field_refs = {}
            present_fields = []
            duplicate = False
            for col_index, cell in enumerate(row["cells"]):
                if col_index >= len(headers):
                    break
                key = headers[col_index]
                if not key:
                    continue
                # 空单元格也要记进 present_fields：owner 列为空本身说明
                # 这条记录声明了属主，只是值不可用。
                present_fields.append(key)
                value = cell["text"]
                if not value:
                    continue
                if key in data:
                    duplicate = True
                data[key] = value
                field_refs[key] = "html:table[%d].tr[%d].%s[%d]" % (
                    idx, row_index, cell["tag"], col_index)
            if not data:
                continue
            grouping = ("ambiguous"
                        if (duplicate or duplicate_header or table["spanned"])
                        else "exact")
            records.append(_make_record(
                data, "html:table[%d].tr[%d]" % (idx, row_index),
                field_refs, grouping, cid, len(records),
                present_fields=present_fields))
        return _make_collection(cid, "business", records)

    def _build_dls(self):
        records = []
        for dl in self.dls:
            data = {}
            field_refs = {}
            duplicate = False
            for key, value, dd_index in dl["pairs"]:
                key = _norm_key(key)
                if not key:
                    continue
                if key in data:
                    duplicate = True
                data[key] = value
                field_refs[key] = "html:dl[%d].dd[%d]" % (dl["idx"], dd_index)
            if not data:
                continue
            records.append(_make_record(
                data, "html:dl[%d]" % dl["idx"], field_refs,
                "ambiguous" if duplicate else "exact",
                "html:dl", len(records),
                present_fields=list(data.keys())))
        return _make_collection("html:dl", "business", records)

    def _build_blocks(self):
        """无 table/dl 时按容器边界组装键值块（防跨 <div> 融合不同对象字段）。"""
        if not self.block_entries:
            return None
        # 按容器边界切分（相邻容器不同即独立成组，避免侧边栏 owner 与主体 SSN 融合）
        container_groups = []
        for entry in self.block_entries:
            cid = entry[0]
            if not container_groups or container_groups[-1][0] != cid:
                container_groups.append((cid, [entry]))
            else:
                container_groups[-1][1].append(entry)

        records = []
        for _cid, group in container_groups:
            distinct_keys = {e[3] for e in group}
            # 单容器至少含 1 个典型记录字段，且整组若为纯单容器至少 2 个字段（排除普通散文）
            if not (distinct_keys & self._RECORD_FIELD_HINTS):
                continue
            if len(container_groups) == 1 and len(distinct_keys) < 2:
                continue
            if len(container_groups) == 1 and len(distinct_keys & self._RECORD_FIELD_HINTS) < 2:
                # 防止 "Welcome: Portal / Owner: Site Admin / Note: Contact" 之类散文误判为记录
                continue
            segments = []
            current = []
            seen = set()
            for entry in group:
                key, value = entry[3], entry[4]
                if value and key in _IDENTITY_KEYS and key in seen and current:
                    segments.append(current)
                    current = []
                    seen = set()
                current.append(entry)
                if value:
                    seen.add(key)
            if current:
                segments.append(current)

            multi_segment = len(segments) > 1
            for segment in segments:
                data = {}
                field_refs = {}
                present_fields = []
                duplicate = False
                seg_idx = len(records)
                for _ecid, tag, elem_idx, key, value in segment:
                    if key not in present_fields:
                        present_fields.append(key)
                    if not value:
                        continue
                    if key in data:
                        duplicate = True
                    data[key] = value
                    field_refs[key] = "html:block[%d].%s[%d]" % (seg_idx, tag, elem_idx)
                if not data:
                    continue
                records.append(_make_record(
                    data, "html:block[%d]" % seg_idx, field_refs,
                    "ambiguous" if (duplicate or multi_segment) else "exact",
                    "html:blocks", len(records),
                    present_fields=present_fields))
        if not records:
            return None
        return _make_collection("html:blocks", "business", records)

    def build(self):
        # 截断的 HTML 往往没有闭合标签，先把已打开的行/键值/块收尾。
        for table in self.tables:
            self._close_row(table)
        for dl in self.dls:
            self._close_dl_dd(dl)
            self._close_dl_term(dl)
        while self._block_stack:
            self._close_block(self._block_stack.pop())
        collections = []
        dl_built = False
        for kind, idx in self.items:
            if kind == "table":
                collections.append(self._build_table(self.tables[idx]))
            elif not dl_built:
                collections.append(self._build_dls())
                dl_built = True
        if not collections:
            blk = self._build_blocks()
            if blk is not None:
                collections.append(blk)
        return collections


def _normalize_html(text, truncated):
    collector = _HTMLCollector()
    try:
        collector.feed(text)
        collector.close()
        collections = collector.build()
        if truncated:
            # 截断可能正好切在最后一个单元格/字段中间：已保留的最后一条
            # 记录边界不可信，只能标 ambiguous（没有记录的截断走下面 T1 分支）。
            for collection in collections:
                records = collection.get("records") or []
                if records:
                    records[-1]["grouping"] = "ambiguous"
    except Exception:
        return _empty_entity_set("html", "unparsed", truncated,
                                 empty_reason="invalid_html")
    selected, ambiguity = _select_collections(collections)
    if any(col["records"] for col in collections):
        state, reason = "ok", None
    elif collections:
        # 表格/定义列表存在但无记录（如只有表头）：真正的空集合。
        state, reason = "empty_collection", "no_records"
    elif truncated:
        # 正文被截断且一条记录都没保留：不能说“页面确实没有记录”，
        # 交断言层按证据不足（T1）处理。
        return _empty_entity_set("html", "unparsed", truncated,
                                 empty_reason="truncated_no_records")
    else:
        # 登录页、SPA 兜底页：解析成功，但没有可核对记录。
        state, reason = "ok", "no_records"
    return _entity_set("html", state, truncated, collections, selected,
                       ambiguity, empty_reason=reason)


def _parse_text_line(raw):
    """解析一行 `key: value` / `key=value`；空值行仍保留键名供 present_fields 记录。"""
    line = raw.strip()
    if not line:
        return None
    # 避免把 URL 自身的 scheme 冒号当成 key。
    if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", line):
        return None
    positions = [pos for pos in (line.find(":"), line.find("=")) if pos > 0]
    if not positions:
        return None
    pos = min(positions)
    key = line[:pos].strip()
    value = line[pos + 1:].strip()
    if not key or "/" in key:
        return None
    return _norm_key(key), value


def _text_records(text):
    blocks = []
    current = []
    for raw in text.splitlines():
        if raw.strip():
            current.append(raw)
        elif current:
            blocks.append(current)
            current = []
    if current:
        blocks.append(current)

    records = []
    for block_index, block in enumerate(blocks):
        entries = []
        for line_index, raw in enumerate(block):
            parsed = _parse_text_line(raw)
            if parsed is not None:
                entries.append((line_index, parsed[0], parsed[1]))
        if not entries:
            continue

        # 连续无空行：重复身份键处切分；重复非身份键无法切分 → ambiguous。
        # 空值行只提供 present_fields，不参与切分，否则 `owner:` 这类
        # 没有值的声明会把本来同一段切成两段。
        segments = []
        current = []
        seen = set()
        for entry in entries:
            key, value = entry[1], entry[2]
            if value and key in _IDENTITY_KEYS and key in seen and current:
                segments.append(current)
                current = []
                seen = set()
            current.append(entry)
            if value:
                seen.add(key)
        if current:
            segments.append(current)

        # 一个空行块内因重复身份键切成多段时，切分边界只是启发式：
        # 紧邻段首的字段可能本属上一段，不能把结论绑到具体对象上。
        multi_segment = len(segments) > 1
        for segment in segments:
            data = {}
            field_refs = {}
            present_fields = []
            duplicate = False
            for line_index, key, value in segment:
                if key not in present_fields:
                    present_fields.append(key)
                if not value:
                    continue
                if key in data:
                    duplicate = True
                data[key] = value
                field_refs[key] = "text:block[%d].line[%d]" % (
                    block_index, line_index)
            if not data:
                continue
            # Record.ref 指向该记录的起始原始行；字段各自指到自己的行。
            records.append(_make_record(
                data, "text:block[%d].line[%d]" % (block_index, segment[0][0]),
                field_refs,
                "ambiguous" if (duplicate or multi_segment) else "exact",
                "text:blocks", len(records),
                present_fields=present_fields))
    return records


def _normalize_text(text, truncated):
    records = _text_records(text)
    if truncated and records:
        # 截断可能把最后一条记录切在字段中间：最后一条的边界不可信。
        records[-1]["grouping"] = "ambiguous"
    collection = _make_collection("text:blocks", "business", records)
    selected, ambiguity = _select_collections([collection])
    if collection["records"]:
        state, reason = "ok", None
    elif truncated:
        # 截断且没有键值行：正文不完整，不能宣称页面确实无记录。
        return _empty_entity_set("text", "unparsed", truncated,
                                 empty_reason="truncated_no_records")
    else:
        # 无键值行的文本是解析成功、0 条记录，而不是空集合。
        state, reason = "ok", "no_records"
    return _entity_set("text", state, truncated, [collection], selected,
                       ambiguity, empty_reason=reason)


def normalize_entities(body, content_type="", truncated=False):
    """把正文归一化成 EntitySet。纯函数，对同一输入幂等。

    truncated 可由调用方显式传入；正文以 …[TRUNCATED] 结尾也会置位。
    截断标记在解析前从正文末尾去掉，避免被当成最后一个字段值
    （文本末行、HTML 未闭合单元格）。
    """
    text = _as_text(body)
    is_truncated = _is_truncated(text, truncated)
    text = _strip_truncation_marker(text)
    fmt = _detect_format(text, content_type)

    if not text.strip():
        return _empty_entity_set(fmt, "empty_body", is_truncated,
                                 empty_reason="empty_body")

    if fmt == "json":
        return _normalize_json(text, is_truncated)
    if fmt == "html":
        return _normalize_html(text, is_truncated)
    if fmt == "text":
        return _normalize_text(text, is_truncated)
    return _empty_entity_set("opaque", "unparsed", is_truncated,
                             empty_reason="unsupported_content_type")


def entity_digest(ents):
    """只对记录字段的 canonical JSON 取哈希；截断时 scope=preserved_prefix。"""
    ents = ents if isinstance(ents, dict) else {}
    raw_records = ents.get("records") or []
    payload = []
    for record in raw_records:
        if isinstance(record, dict):
            payload.append(record.get("data") or {})
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"))
    digest = hashlib.sha256(
        canonical.encode("utf-8", "replace")).hexdigest()
    is_truncated = bool(ents.get("truncated"))
    return {
        "digest": "sha256:" + digest,
        "scope": "preserved_prefix" if is_truncated else "whole_body",
        "truncated": is_truncated,
        "records": len(payload),
    }


__all__ = ["normalize_entities", "entity_digest"]
