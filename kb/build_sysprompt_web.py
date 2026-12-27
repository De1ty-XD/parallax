#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""装配系统提示词并生成 mvp/prompts/system.md。

以 knowledge/derived/H_system_prompt.md 为骨架，按 <!-- INSERT: ... --> 标记
填入各数据块，并在末尾追加 Web 专项块 W_web_attack_index.md。
产物不包含时间戳或随机值，确保同输入字节级一致。
token 数通过 llama-tokenize 计算，失败即退出。

用法:
    python kb/build_sysprompt_web.py               # 默认 web 档
    python kb/build_sysprompt_web.py --profile full # 完整档
    python kb/build_sysprompt_web.py --per-block   # 额外逐块统计 token
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import re
import sys
import time

CTX = 262144          # 目标上下文窗口大小，用于计算占比


# 路径定位

def _find_root(start: str) -> str:
    """向上找到含 knowledge/derived/H_system_prompt.md 的工作区根。"""
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "knowledge", "derived", "H_system_prompt.md")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            raise SystemExit("✗ 找不到工作区根目录（需含 knowledge/derived/H_system_prompt.md）")
        d = parent


ROOT = _find_root(os.path.dirname(os.path.abspath(__file__)))
DERIVED = os.path.join(ROOT, "knowledge", "derived")
OUT_PATH = os.path.join(ROOT, "mvp", "prompts", "system.md")

SKELETON = "H_system_prompt.md"

# 骨架中的插入块定义
INSERT_BLOCKS = [
    ("E_ptes_phases", "E_ptes_phases.md"),
    ("A_tactics", "A_tactics.md"),
    ("B_techniques", "B_techniques.md"),
    ("G_binary_index", "G_binary_index.md"),
    ("I_js_analysis", "I_js_analysis.md"),
    ("J_client_sec", "J_client_sec.md"),
]

# 末尾追加的 Web 专项块
APPEND_BLOCK = "W_web_attack_index.md"

# 装配档位：full 包含全部块；web 跳过后渗透块（源文件保留在 knowledge/derived/）
PROFILE_FULL = "full"
PROFILE_WEB = "web"
PROFILES = (PROFILE_FULL, PROFILE_WEB)

# web 档跳过的数据块
POST_EXPLOIT_BLOCKS = ("B_techniques", "G_binary_index")

# 子技术表标记默认替换为未收录说明
SUB_TECH_MARKER = "C_subtechniques"
SUB_TECH_NOTE = ("*（本档未收录子技术表。**不得猜测子技术编号**；"
                 "如需 `T####.###` 粒度，请要求调用方切换到完整档。）*")

MARKER_RE = re.compile(r"<!--\s*INSERT:\s*([A-Za-z0-9_]+)\s*-->")


# token 计数

def _first_existing(cands) -> str | None:
    for c in cands:
        if not c:
            continue
        c = os.path.expanduser(c)
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def resolve_tokenizer() -> tuple[str, str]:
    """返回 (llama-tokenize 可执行文件, 词表 gguf)。"""
    tok = _first_existing([
        os.environ.get("LLAMA_TOKENIZE"),
        "~/llama-mtp/build/bin/llama-tokenize",
        "~/llama.cpp/build/bin/llama-tokenize",
        os.path.join(ROOT, "llama-mtp", "build", "bin", "llama-tokenize"),
    ])
    if not tok:
        raise SystemExit("✗ 找不到 llama-tokenize（设 LLAMA_TOKENIZE 环境变量指定路径）")

    vocab = None
    for c in [os.environ.get("FX_VOCAB"),
              os.environ.get("FX_MODEL"),
              "~/models/qwen38-fx-q6k/Qwen3.8-Flash-Next-Uncensored-MTP-draft.gguf",
              os.path.join(ROOT, "qwen38-fx-q6k",
                           "Qwen3.8-Flash-Next-Uncensored-MTP-draft.gguf")]:
        if c and os.path.isfile(os.path.expanduser(c)):
            vocab = os.path.expanduser(c)
            break
    if not vocab:
        raise SystemExit("✗ 找不到词表 gguf（设 FX_VOCAB 环境变量指定路径）")
    return tok, vocab


def count_tokens(tok: str, vocab: str, path: str) -> int:
    """调用 llama-tokenize 计算 token 数，失败即退出。"""
    r = subprocess.run([tok, "-m", vocab, "-f", path, "--show-count"],
                       capture_output=True, timeout=600)
    blob = (r.stdout or b"").decode("utf-8", "replace") + \
           (r.stderr or b"").decode("utf-8", "replace")
    for line in blob.splitlines():
        if "Total number of tokens:" in line:
            digits = "".join(ch for ch in line.split(":", 1)[1] if ch.isdigit())
            if digits:
                return int(digits)
    raise SystemExit(f"✗ llama-tokenize 未能给出 token 数（rc={r.returncode}）\n{blob[-800:]}")


# ─────────────────────────── 装配 ───────────────────────────

def load(fname: str) -> str:
    with open(os.path.join(DERIVED, fname), encoding="utf-8") as f:
        return f.read().strip()


def demote(md: str, drop_first_h1: bool = True) -> str:
    """将 Markdown 标题降一级并可选去掉首个 h1 标题。"""
    lines = md.split("\n")
    if drop_first_h1 and lines and lines[0].startswith("# "):
        lines = lines[1:]
        while lines and not lines[0].strip():
            lines = lines[1:]
    return "\n".join(("#" + l) if l.startswith("#") else l for l in lines).strip()


def strip_guards(text):
    """剥离 <!-- GUARD:BEGIN --> 与 <!-- GUARD:END --> 之间的护栏段落。"""
    return re.sub(r"(?ms)^<!-- GUARD:BEGIN.*?\n.*?^<!-- GUARD:END -->\n?", "", text)


def assemble(no_guard: bool = False, profile: str = PROFILE_FULL
             ) -> tuple[str, list[tuple[str, str, str]]]:
    """返回 (最终文本, [(marker, 文件名, 插入正文), ...])；web 档跳过 POST_EXPLOIT_BLOCKS。"""
    if profile not in PROFILES:
        raise SystemExit("✗ 未知 profile: %r（可选 %s）" % (profile, PROFILES))
    needed = [SKELETON] + [f for _, f in INSERT_BLOCKS] + [APPEND_BLOCK]
    missing = [f for f in needed if not os.path.isfile(os.path.join(DERIVED, f))]
    if missing:
        raise SystemExit("✗ knowledge/derived/ 缺少必需文件: " + ", ".join(missing))

    text = load(SKELETON)
    # 须先于 HTML 注释清理执行
    if no_guard:
        text = strip_guards(text)
    inserted: list[tuple[str, str, str]] = []

    for marker, fname in INSERT_BLOCKS:
        if profile == PROFILE_WEB and marker in POST_EXPLOIT_BLOCKS:
            text = text.replace(f"<!-- INSERT: {marker} -->", "")
            continue
        token = f"<!-- INSERT: {marker} -->"
        if token not in text:
            raise SystemExit(f"✗ 骨架缺少契约要求的标记: {token}")
        block = demote(load(fname))
        if not block:
            raise SystemExit(f"✗ 数据块为空: {fname}")
        text = text.replace(token, block)
        inserted.append((marker, fname, block))

    sub_token = f"<!-- INSERT: {SUB_TECH_MARKER} -->"
    if sub_token in text:
        text = text.replace(sub_token, SUB_TECH_NOTE)

    left = MARKER_RE.findall(text)
    if left:
        raise SystemExit(f"✗ 仍有 INSERT 标记未替换: {', '.join(sorted(set(left)))}")

    # 清理注释和多余空行
    text = re.sub(r"^> 说明：.*?(?=\n\n)", "", text, flags=re.S | re.M)
    text = text.replace("# 红队作业助手 — System Prompt 骨架", "# 红队作业助手")
    text = re.sub(r"<!--.*?-->\n?", "", text, flags=re.S)
    text = re.sub(r"\n{4,}", "\n\n\n", text)
    text = text.strip()

    # 追加 Web 专项块
    web = load(APPEND_BLOCK)
    if not web:
        raise SystemExit(f"✗ 追加块为空: {APPEND_BLOCK}")
    text = text + "\n\n\n" + web + "\n"
    inserted.append(("(append) " + APPEND_BLOCK, APPEND_BLOCK, web))

    if MARKER_RE.search(text):
        raise SystemExit("✗ 清理后仍检出 INSERT 标记")
    return text, inserted


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ─────────────────────────── 主流程 ───────────────────────────



def main() -> int:
    t0 = time.time()
    args = sys.argv[1:]
    per_block = "--per-block" in args
    no_guard = "--no-guard" in args
    out_path = OUT_PATH
    # 默认使用 web 档，可通过 --profile full 恢复完整档
    profile = PROFILE_WEB
    if "--profile" in args:
        i = args.index("--profile")
        if i + 1 < len(args):
            profile = args[i + 1]
    if "--out" in args:
        i = args.index("--out")
        if i + 1 < len(args):
            out_path = args[i + 1]
    _valued = set()
    for flag in ("--out", "--profile"):
        if flag in args:
            k = args.index(flag)
            if k + 1 < len(args):
                _valued.add(args[k + 1])
    unknown = [a for a in args
               if a not in ("--per-block", "--no-guard", "--out", "--profile")
               and a not in _valued]
    if unknown:
        print(f"✗ 未知参数: {' '.join(unknown)}", file=sys.stderr)
        return 2

    raw_skel = load(SKELETON)
    text, inserted = assemble(no_guard=no_guard, profile=profile)
    if no_guard:
        print("  [--no-guard] 护栏段已剥离（compute 优先 / 6.6 / 6.7）")
    if profile == PROFILE_WEB:
        print("  [--profile web] 跳过后渗透块 %s（源文件保留，换回 full 即可恢复）"
              % "、".join(POST_EXPLOIT_BLOCKS))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(text)

    tok, vocab = resolve_tokenizer()
    n = count_tokens(tok, vocab, out_path)
    size_kb = os.path.getsize(out_path) / 1024

    print("═" * 72)
    print("  WP-01 系统提示词装配（PROJECT.md §2.3）")
    print("═" * 72)
    print(f"  骨架      : knowledge/derived/{SKELETON}")
    for marker, fname, block in inserted:
        if marker.startswith("(append)"):
            continue
        extra = ""
        if per_block:
            extra = f"  {count_tokens(tok, vocab, os.path.join(DERIVED, fname)):>6} tok"
        print(f"  插入      : <!-- INSERT: {marker} --> ← {fname}{extra}")
    if not per_block:
        print("              （逐块 token 数加 --per-block 实测；此处只标字节数）")
    print(f"  追加      : {APPEND_BLOCK} ← Web 专项块（追加在文件末尾）")
    print(f"  说明      : 骨架第 5 个标记 {SUB_TECH_MARKER}（§2.3 未列）"
          f"按 SYS_lite 同规则处理，未插入 6,869 tok 子技术表")
    print("─" * 72)
    print(f"  输出      : {out_path}   {size_kb:.1f} KB   "
          f"{len(text.splitlines())} 行")
    print(f"  sha256    : {sha256_text(text)[:16]}…")
    print(f"  分词器    : {tok}")
    print(f"  词表      : {vocab}")
    print(f"  ★ 实测 token: {n}   （llama-tokenize --show-count）")
    print(f"  上下文占比: {n / CTX * 100:.2f}% / {CTX}")
    print(f"  INSERT 残留: {len(MARKER_RE.findall(text))}")
    print(f"  护栏标记残留: {len(re.findall(chr(60) + chr(33) + chr(45) + chr(45) + ' GUARD:', text))}")
    print(f"  耗时      : {time.time() - t0:.1f}s")
    print("═" * 72)
    # 校验 token 数落在当前档位允许范围内
    _lo = 7000 if no_guard else (7500 if profile == PROFILE_WEB else 9000)
    if not _lo <= n <= 15500:
        print(f"✗ token 数 {n} 不在验收区间 {_lo:,}–15,500（profile={profile}）",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
