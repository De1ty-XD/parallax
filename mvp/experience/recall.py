"""有界经验召回；导入时不连接数据库，也不读取证据正文。"""

import json
import os

# 使用包内相对导入，兼容将 mvp/ 加入 sys.path 的导入方式。
from . import store

DEFAULT_LIMIT = 5
DEFAULT_BUDGET = 6144
_KEYS = ("id", "title", "summary", "technique", "target_kind",
         "preconditions", "evidence_count")


def _size(obj) -> int:
    """返回 JSON 文本的 UTF-8 字节数，避免多字节字符突破字节预算。"""
    return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))


def _refresh_size(result) -> int:
    # bytes 字段自身也占字节，迭代至位数稳定以避免超预算。
    while True:
        size = _size(result)
        if result["bytes"] == size:
            return size
        result["bytes"] = size


def recall(query, *, limit=DEFAULT_LIMIT, budget_bytes=DEFAULT_BUDGET, db=None) -> dict:
    """只从 store.ready() 的 verified 元数据中做大小写不敏感子串召回。

    条数和总序列化长度都有界；预算不足时只尝试截短当前最后一条的
    summary，不读取、复制或截断任何 evidence 正文。
    """
    if not isinstance(query, str):
        raise ValueError("query 必须是字符串")
    if not isinstance(limit, int) or limit < 0:
        raise ValueError("limit 必须是非负整数")
    if not isinstance(budget_bytes, int) or budget_bytes < 0:
        raise ValueError("budget_bytes 必须是非负整数")

    result = {"query": query, "count": 0, "bytes": 0,
              "truncated": False, "experiences": []}
    # DEFAULT_LIMIT 同时作为硬上限，防止绕过有界召回。
    limit = min(limit, DEFAULT_LIMIT)
    if not query or limit == 0:
        _refresh_size(result)
        return result

    needle = query.lower()
    # 存储层是唯一 verified 闸门，不自行建连或写 SQL。
    for row in store.ready(db=db):
        title = row.get("title") or ""
        summary = row.get("summary") or ""
        if needle not in title.lower() and needle not in summary.lower():
            continue
        item = {key: row.get(key) for key in _KEYS}
        result["experiences"].append(item)
        result["count"] = len(result["experiences"])
        if _refresh_size(result) <= budget_bytes:
            if result["count"] >= limit:
                break
            continue

        original = item["summary"]
        if not original:
            # 无 summary 可截时放弃当前条，避免虚报 truncated。
            result["experiences"].pop()
            result["count"] = len(result["experiences"])
            _refresh_size(result)
            break

        item["summary"] = ""
        item["truncated"] = True
        result["truncated"] = True
        if _refresh_size(result) > budget_bytes:
            # 空 summary 仍超预算时整条丢弃，不保留截断标记。
            result["experiences"].pop()
            result["count"] = len(result["experiences"])
            result["truncated"] = any(
                entry.get("truncated", False) for entry in result["experiences"])
            _refresh_size(result)
            break

        low, high = 0, len(original)
        while low < high:
            middle = (low + high + 1) // 2
            item["summary"] = original[:middle]
            if _refresh_size(result) <= budget_bytes:
                low = middle
            else:
                high = middle - 1
        item["summary"] = original[:low]
        _refresh_size(result)
        break

    _refresh_size(result)
    return result


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        # 使用临时路径隔离自测数据。
        db = os.path.join(tmp, "experience.db")
        store.add("candidate-only", "needle", status="candidate", db=db)
        for i in range(6):
            store.add(f"cap {i}", "short", status="verified", db=db)
        capped = recall("cap", limit=20, budget_bytes=16000, db=db)
        assert capped["count"] == DEFAULT_LIMIT
        assert recall("candidate-only", db=db)["count"] == 0
        assert recall("", db=db)["count"] == 0
        for i in range(20):
            store.add(f"long {i}", "长" * 1800, status="verified", db=db)
        bounded = recall("long", limit=20, db=db)
        assert _size(bounded) <= DEFAULT_BUDGET
        assert bounded["truncated"]
        assert any(item.get("truncated") for item in bounded["experiences"])
