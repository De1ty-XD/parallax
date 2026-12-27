"""与运行日志同目录的结构化交接状态；导入时不读写文件。"""

import json
import os
import time

DEFAULT_STATE = {
    "goal": "",
    "verified_facts": [],
    "failed_attempts": [],
    "next_steps": [],
    "undelivered_findings": [],
    "updated_at": "",
}


def _default_state() -> dict:
    # 经 JSON 深拷贝，避免调用方修改返回值污染默认状态。
    return json.loads(json.dumps(DEFAULT_STATE, ensure_ascii=False))


def state_path(log_path: str) -> str:
    """把 <ts>.jsonl 派生为同目录的 <ts>.state.json，其余扩展名报错。"""
    try:
        path = os.fspath(log_path)
    except TypeError as exc:
        raise ValueError("log_path 必须是 .jsonl 文件路径") from exc
    if not isinstance(path, str) or not path.endswith(".jsonl"):
        raise ValueError("log_path 必须是 .jsonl 文件路径")
    return path[:-len(".jsonl")] + ".state.json"


def load(log_path) -> dict:
    """读取状态；文件不存在、为空、坏 JSON 或非对象时返回独立默认结构。"""
    path = state_path(log_path)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = handle.read()
    except (FileNotFoundError, UnicodeDecodeError):
        return _default_state()
    if not raw.strip():
        return _default_state()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return _default_state()
    if not isinstance(data, dict):
        return _default_state()
    state = _default_state()
    state.update(data)
    return state


def save(log_path, state) -> str:
    """以临时文件加 os.replace 原子保存状态，不自动创建日志目录。"""
    path = state_path(log_path)
    payload = json.dumps(state, ensure_ascii=False, indent=2)
    # 先写兄弟临时文件再替换，避免读者看到半写 JSON。
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        handle.write(payload)
    os.replace(tmp_path, path)
    return path


def update(log_path, **fields) -> dict:
    """覆盖已知字段、忽略未知字段，刷新本地时间后保存并返回新状态。"""
    state = load(log_path)
    for key, value in fields.items():
        if key in DEFAULT_STATE:
            state[key] = value
    # 保持本地时间格式口径一致。
    state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    save(log_path, state)
    return state


def append(log_path, field, item, *, cap=50) -> dict:
    """向列表字段追加 item；超过 cap 时删除最早项，并保存新状态。"""
    if field not in DEFAULT_STATE or not isinstance(DEFAULT_STATE[field], list):
        raise ValueError("field 必须是列表型状态字段")
    if not isinstance(cap, int) or cap < 0:
        raise ValueError("cap 必须是非负整数")
    state = load(log_path)
    if not isinstance(state[field], list):
        raise ValueError("已有状态字段不是列表")
    state[field].append(item)
    if cap == 0:
        state[field] = []
    else:
        # 仅保留最新 cap 条，避免重试时无限膨胀。
        state[field] = state[field][-cap:]
    state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    save(log_path, state)
    return state


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "run.jsonl")
        assert state_path(log).endswith("run.state.json")
        first, second = load(log), load(log)
        first["verified_facts"].append("x")
        assert second["verified_facts"] == []
        with open(state_path(log), "w", encoding="utf-8") as handle:
            handle.write("bad json")
        assert load(log) == DEFAULT_STATE
        updated = update(log, goal="g", unknown="ignored")
        assert updated["goal"] == "g" and "unknown" not in updated
        assert load(log)["goal"] == "g"
        for value in ("a", "b", "c"):
            appended = append(log, "next_steps", value, cap=2)
        assert appended["next_steps"] == ["b", "c"]
        try:
            state_path("run.log")
            raise AssertionError("非 .jsonl 应报错")
        except ValueError:
            pass
