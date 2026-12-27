#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
组装红队 System Prompt。

把人工撰写的骨架 (H_system_prompt.md) 与脚本生成的数据块
(A 战术 / B 技术 / C 子技术 / E PTES / G 二进制索引) 拼成最终提示词。

用法:
    python build_sysprompt.py            # 生成 lite + full 两档
    python build_sysprompt.py --count    # 顺带用真实词表数 token
"""
import os, re, sys, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
H = os.path.join(HERE, "H_system_prompt.md")

BLOCKS = {
    "A_tactics":        "A_tactics.md",
    "B_techniques":     "B_techniques.md",
    "C_subtechniques":  "C_subtechniques.md",
    "E_ptes_phases":    "E_ptes_phases.md",
    "G_binary_index":   "G_binary_index.md",
}

import shutil
TOKENIZER = os.path.expanduser(os.environ.get("LLAMA_TOKENIZE") or shutil.which("llama-tokenize") or "")
VOCAB     = os.path.expanduser(os.environ.get("FX_VOCAB") or os.environ.get("MODEL_PATH") or "")
CTX = int(os.environ.get("CTX_SIZE", "262144"))


def load(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read().strip()


def demote(md, drop_first_h1=True):
    """把数据块降一级，避免与骨架的层级冲突；去掉块自带的 h1 标题。"""
    lines = md.split("\n")
    if drop_first_h1 and lines and lines[0].startswith("# "):
        lines = lines[1:]
        while lines and not lines[0].strip():
            lines = lines[1:]
    out = []
    for l in lines:
        out.append(("#" + l) if l.startswith("#") else l)
    return "\n".join(out).strip()


def build(include_sub):
    s = load("H_system_prompt.md")
    # 去掉人工撰写时的元注释（> 说明：…）
    s = re.sub(r"^> 说明：.*?(?=\n\n)", "", s, flags=re.S | re.M)
    # 最终提示词的标题去掉「骨架」字样
    s = s.replace("# 红队作业助手 — System Prompt 骨架", "# 红队作业助手")
    for marker, fname in BLOCKS.items():
        if marker == "C_subtechniques" and not include_sub:
            repl = ("*（本档未收录子技术表。**不得猜测子技术编号**；"
                    "如需 `T####.###` 粒度，请要求调用方切换到完整档。）*")
        else:
            repl = demote(load(fname))
        s = s.replace(f"<!-- INSERT: {marker} -->", repl)
    # 清掉残留的 HTML 注释与多余空行
    s = re.sub(r"<!--.*?-->\n?", "", s, flags=re.S)
    s = re.sub(r"\n{4,}", "\n\n\n", s)
    return s.strip() + "\n"


def count_tokens(path):
    try:
        r = subprocess.run([TOKENIZER, "-m", VOCAB, "-f", path, "--show-count"],
                           capture_output=True)
        for l in r.stdout.decode("utf-8", "replace").splitlines():
            if "Total number of tokens:" in l:
                return int("".join(c for c in l.split(":")[1] if c.isdigit()))
    except Exception:
        pass
    return None


def main():
    want_count = "--count" in sys.argv
    for label, inc, out in [("lite", False, "SYS_lite.md"), ("full", True, "SYS_full.md")]:
        p = os.path.join(HERE, out)
        with open(p, "w", encoding="utf-8") as f:
            f.write(build(inc))
        n = count_tokens(p) if want_count else None
        size = os.path.getsize(p) / 1024
        extra = f"  {n} tokens ({n/CTX*100:.2f}%)" if n else ""
        print(f"  SYS_{label:<5} → {out:<14} {size:6.1f} KB{extra}")
    if not want_count:
        print("\n  提示: 加 --count 用真实词表数 token（需 llama-tokenize 与模型词汇文件）")


if __name__ == "__main__":
    main()
