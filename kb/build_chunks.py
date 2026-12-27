#!/usr/bin/env python
"""把知识库文档切分为 chunk，写入 kb/kb.sqlite 的 chunk 表。

来源：
- wstg       knowledge/owasp-wstg/stable/        按标题层级切分（<= ##）  methodology / CC-BY-SA-4.0
- payloads   knowledge/payloads-all-the-things/  按节切分（<= ##），代码块不切断  payload / MIT
- ptes       knowledge/ptes/field-manual/        按小节切分（<= ###）    methodology / none
- attack-desc kb.sqlite attack_technique.description，单技术单 chunk  reference / MITRE-ToU

超长（body > MAX_BODY）时依次按更深标题、空行分段、逻辑行/句子切分；
单个代码围栏块超限时不切断，并在标题末尾追加 OVERLIMIT_MARK。
chunk_id = sha256(source + doc_id + str(ord))[:16]。仅依赖标准库。
"""
import hashlib
import os
import re
import sqlite3
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(ROOT, 'kb', 'kb.sqlite')

FILE_SOURCES = [
    {
        'source': 'wstg',
        'dir': os.path.join(ROOT, 'knowledge', 'owasp-wstg', 'stable'),
        'dir_rel': 'knowledge/owasp-wstg/stable',
        'license': 'CC-BY-SA-4.0',
        'doc_type': 'methodology',
        'max_level': 2,  # 在 # / ## 处切分
    },
    {
        'source': 'payloads',
        'dir': os.path.join(ROOT, 'knowledge', 'payloads-all-the-things'),
        'dir_rel': 'knowledge/payloads-all-the-things',
        'license': 'MIT',
        'doc_type': 'payload',
        'max_level': 2,
    },
    {
        'source': 'ptes',
        'dir': os.path.join(ROOT, 'knowledge', 'ptes', 'field-manual'),
        'dir_rel': 'knowledge/ptes/field-manual',
        'license': 'none',
        'doc_type': 'methodology',
        'max_level': 3,  # 按小节（### 也切）
    },
]

HEADING_RE = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')
SENTENCE_RE = re.compile(r'(?<=[.!?。！？；;])\s+')

MAX_BODY = 2000
OVERLIMIT_MARK = ' [codeblock>2000]'


def is_table_row(line):
    s = line.strip()
    return s.startswith('|') and s.endswith('|') and len(s) > 1


def needs_join(line):
    """该行结尾是否是续行符（\\ 或 &&，或非表格行的 |）——下一行必须与本行同块。"""
    s = line.rstrip()
    if s.endswith('\\') or s.endswith('&&'):
        return True
    return s.endswith('|') and not is_table_row(s)


def ends_with_continuation(body):
    """chunk 末尾（非空行）是否以续行符结束：\\ 或 &&，或非表格行的 |。"""
    tail = body.rstrip()
    if not tail:
        return False
    last = tail.splitlines()[-1].rstrip()
    if last.endswith('\\') or last.endswith('&&'):
        return True
    if last.endswith('|') and not is_table_row(last):
        return True
    return False


def fence_delimiter_lines(body):
    """按 markdown 规则统计围栏定界行（行首空白 + >=3 个 ` 或 ~）。"""
    return sum(1 for l in body.splitlines() if FENCE_RE.match(l))


def make_chunk_id(source, doc_id, ord_):
    return hashlib.sha256((source + doc_id + str(ord_)).encode('utf-8')).hexdigest()[:16]


def iso_mtime(path):
    return datetime.fromtimestamp(os.path.getmtime(path)).astimezone().isoformat(timespec='seconds')


def strip_front_matter(lines):
    """去掉文件开头的 YAML front matter（--- ... ---）。"""
    if lines and lines[0].strip() == '---':
        for i in range(1, len(lines)):
            if lines[i].strip() == '---':
                return lines[i + 1:]
    return lines


def split_markdown(text, max_level):
    """按标题层级切分 markdown，绝不在围栏代码块内部切开。

    返回 [(level, heading_title, body)]，level=0 表示首个切分标题前的前言部分。
    body 保留标题行本身（利于后续 FTS 检索）。
    """
    lines = strip_front_matter(text.splitlines())
    sections = []
    cur_level, cur_title, cur = 0, None, []
    fence = None  # (字符, 长度)

    def flush():
        body = '\n'.join(cur).strip()
        if body:
            sections.append((cur_level, cur_title, body))

    for line in lines:
        fm = FENCE_RE.match(line)
        if fence is not None:
            cur.append(line)
            # 关闭围栏：同字符、长度 >= 开启长度、且整行只有围栏字符
            if fm and fm.group(1)[0] == fence[0] and len(fm.group(1)) >= fence[1] \
                    and set(line.strip()) == {fence[0]}:
                fence = None
            continue
        if fm:
            fence = (fm.group(1)[0], len(fm.group(1)))
            cur.append(line)
            continue
        hm = HEADING_RE.match(line)
        if hm and len(hm.group(1)) <= max_level:
            flush()
            cur_level, cur_title, cur = len(hm.group(1)), hm.group(2).strip(), [line]
            continue
        cur.append(line)
    flush()
    return sections


# 超长文本分级切分（更深标题 -> 空行分段 -> 行/句）

def split_at_level(body, level):
    """在指定标题级别切分（围栏感知）。返回 [(subtitle|None, text)]；该级无标题时返回 None。"""
    parts = []
    cur_title, cur, fence, found = None, [], None, False
    for line in body.splitlines():
        fm = FENCE_RE.match(line)
        if fence is not None:
            cur.append(line)
            if fm and fm.group(1)[0] == fence[0] and len(fm.group(1)) >= fence[1] \
                    and set(line.strip()) == {fence[0]}:
                fence = None
            continue
        if fm:
            fence = (fm.group(1)[0], len(fm.group(1)))
            cur.append(line)
            continue
        hm = HEADING_RE.match(line)
        if hm and len(hm.group(1)) == level:
            text = '\n'.join(cur).strip()
            if cur_title is not None or text:
                parts.append((cur_title, text))
            cur_title, cur, found = hm.group(2).strip(), [line], True
            continue
        cur.append(line)
    if not found:
        return None
    text = '\n'.join(cur).strip()
    if cur_title is not None or text:
        parts.append((cur_title, text))
    return parts


def atomic_blocks(body):
    """把 body 分成原子块 [(is_fence, text)]：代码围栏块绝不可切；普通文本按空行分段。
    段末是续行符时不分段（与下一行保持同块）。"""
    blocks, cur, fence = [], [], None

    def flush(is_fence):
        text = '\n'.join(cur).strip()
        if text:
            blocks.append((is_fence, text))

    for line in body.splitlines():
        fm = FENCE_RE.match(line)
        if fence is not None:
            cur.append(line)
            if fm and fm.group(1)[0] == fence[0] and len(fm.group(1)) >= fence[1] \
                    and set(line.strip()) == {fence[0]}:
                flush(True)
                cur, fence = [], None
            continue
        if fm:
            flush(False)
            cur = [line]
            fence = (fm.group(1)[0], len(fm.group(1)))
            continue
        if line.strip():
            cur.append(line)
        elif cur and not needs_join(cur[-1]):
            flush(False)
            cur = []
        # 空行但段末是续行符：粘连，不分段
    flush(fence is not None)
    return blocks


def logical_lines(text):
    """按行拆分，续行符（\\ / && / 非表格 |）结尾的行与下一行粘成一个逻辑单元。"""
    units = []
    for line in text.splitlines():
        if units and needs_join(units[-1].splitlines()[-1]):
            units[-1] += '\n' + line
        else:
            units.append(line)
    return units


def split_long_text(text):
    """单个文本单元 > MAX_BODY：先按句子切，仍超限则在空白处硬切（避免以续行符收尾）。"""
    out, cur = [], ''
    for piece in SENTENCE_RE.split(text):
        if not cur:
            cur = piece
        elif len(cur) + 1 + len(piece) <= MAX_BODY:
            cur += ' ' + piece
        else:
            out.append(cur)
            cur = piece
    if cur:
        out.append(cur)
    final = []
    for chunk in out:
        while len(chunk) > MAX_BODY:
            cut = chunk.rfind(' ', 0, MAX_BODY + 1)
            if cut < MAX_BODY // 2:
                cut = MAX_BODY
            while cut > 1 and chunk[:cut].rstrip().endswith('\\'):
                cut -= 1
            final.append(chunk[:cut])
            chunk = chunk[cut:].lstrip()
        if chunk.strip():
            final.append(chunk)
    return final


def split_text_block(text):
    """普通段落块 > MAX_BODY：按逻辑行累积成 <= MAX_BODY 的组。"""
    groups, cur, cur_len = [], [], 0
    for unit in logical_lines(text):
        pieces = [unit] if len(unit) <= MAX_BODY else split_long_text(unit)
        for piece in pieces:
            if cur and cur_len + 1 + len(piece) > MAX_BODY:
                groups.append('\n'.join(cur))
                cur, cur_len = [], 0
            cur.append(piece)
            cur_len = len(piece) if cur_len == 0 else cur_len + 1 + len(piece)
    if cur:
        groups.append('\n'.join(cur))
    return groups


def pack_blocks(blocks):
    """把原子块累积成 <= MAX_BODY 的 body。返回 [(body, is_overlimit)]；
    单个代码围栏块自身超限时独占一个 body 并标 is_overlimit=True。"""
    packed, cur, cur_len = [], [], 0

    def flush():
        if cur:
            packed.append(('\n\n'.join(cur), False))

    for is_fence, text in blocks:
        tlen = len(text)
        if tlen > MAX_BODY:
            flush()
            cur, cur_len = [], 0
            if is_fence:
                packed.append((text, True))  # 单个超长代码块不切断
            else:
                for g in split_text_block(text):
                    packed.append((g, False))
            continue
        if cur and cur_len + 2 + tlen > MAX_BODY:
            flush()
            cur, cur_len = [], 0
        cur.append(text)
        cur_len = tlen if cur_len == 0 else cur_len + 2 + tlen
    flush()
    return packed


def split_oversize(title, body, level):
    """分层降级切分，返回 [(title, body)]；除单代码块豁免外均 <= MAX_BODY。"""
    if len(body) <= MAX_BODY:
        return [(title, body)]
    # 按更深一级标题逐级尝试切分
    for lvl in range(level + 1, 7):
        parts = split_at_level(body, lvl)
        if parts:
            out = []
            for subtitle, subbody in parts:
                if subtitle is not None:
                    content = '\n'.join(subbody.splitlines()[1:])
                    if not content.strip():
                        continue  # 除标题行外无实质内容
                t = title if subtitle is None else '%s > %s' % (title, subtitle)
                out.extend(split_oversize(t, subbody, lvl))
            return out
    # 按空行分段（围栏块原子），再按行/句切分
    packed = pack_blocks(atomic_blocks(body))
    if len(packed) == 1:
        b, over = packed[0]
        return [(title + OVERLIMIT_MARK if over else title, b)]
    n = len(packed)
    out = []
    for i, (b, over) in enumerate(packed, 1):
        t = '%s (%d/%d)' % (title, i, n)
        if over:
            t += OVERLIMIT_MARK
        out.append((t, b))
    return out


def chunks_from_file(path, cfg):
    with open(path, encoding='utf-8') as f:
        text = f.read()
    rel = os.path.relpath(path, ROOT).replace(os.sep, '/')
    sections = split_markdown(text, cfg['max_level'])
    doc_title = None
    for level, title, _body in sections:
        if level == 1 and title:
            doc_title = title
            break
    if not doc_title:
        doc_title = os.path.splitext(os.path.basename(path))[0]

    pairs = []
    for level, title, body in sections:
        # 跳过除标题行外没有实质内容的 section
        content = '\n'.join(body.splitlines()[1:] if level >= 1 else body.splitlines())
        if not content.strip() and level >= 1:
            continue
        if level >= 1 and title and title != doc_title:
            chunk_title = '%s > %s' % (doc_title, title)
        else:
            chunk_title = doc_title
        pairs.append((chunk_title, body, level))

    rows = []
    last_updated = iso_mtime(path)
    ord_ = 0
    for chunk_title, body, level in pairs:
        for t, b in split_oversize(chunk_title, body, level):
            rows.append({
                'chunk_id': make_chunk_id(cfg['source'], rel, ord_),
                'doc_id': rel,
                'source': cfg['source'],
                'title': t,
                'body': b,
                'last_updated': last_updated,
                'license': cfg['license'],
                'doc_type': cfg['doc_type'],
                'ord': ord_,
            })
            ord_ += 1
    return rows


def chunks_from_attack(cur):
    rows = []
    for tid, name, desc, modified, created in cur.execute(
            "SELECT id, name, description, modified, created FROM attack_technique "
            "WHERE description IS NOT NULL AND TRIM(description) <> '' ORDER BY id"):
        base_title = '%s %s' % (tid, name)
        last_updated = modified or created or ''
        ord_ = 0
        for t, b in split_oversize(base_title, desc.strip(), 6):
            rows.append({
                'chunk_id': make_chunk_id('attack-desc', tid, ord_),
                'doc_id': tid,
                'source': 'attack-desc',
                'title': t,
                'body': b,
                'last_updated': last_updated,
                'license': 'MITRE-ToU',
                'doc_type': 'reference',
                'ord': ord_,
            })
            ord_ += 1
    return rows


def main():
    all_rows = []
    for cfg in FILE_SOURCES:
        paths = []
        for dirpath, dirnames, filenames in os.walk(cfg['dir']):
            dirnames.sort()
            for fn in sorted(filenames):
                if fn.lower().endswith('.md'):
                    paths.append(os.path.join(dirpath, fn))
        n = 0
        for p in paths:
            rows = chunks_from_file(p, cfg)
            all_rows.extend(rows)
            n += len(rows)
        print('%-12s %4d files -> %5d chunks' % (cfg['source'], len(paths), n))

    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    attack_rows = chunks_from_attack(cur)
    all_rows.extend(attack_rows)
    print('%-12s %4d techniques -> %5d chunks' % ('attack-desc', len(attack_rows), len(attack_rows)))

    cur.execute("DELETE FROM chunk WHERE source IN ('wstg','payloads','ptes','attack-desc')")
    cur.executemany(
        'INSERT INTO chunk (chunk_id, doc_id, source, title, body, last_updated, license, doc_type, ord) '
        'VALUES (:chunk_id, :doc_id, :source, :title, :body, :last_updated, :license, :doc_type, :ord)',
        all_rows)
    con.commit()

    # 自检：围栏配对、续行符结尾、超限
    bad_fence = bad_cont = 0
    over_marked, over_bad = [], []
    for r in all_rows:
        if fence_delimiter_lines(r['body']) % 2 != 0:
            bad_fence += 1
            print('WARN odd fence:', r['chunk_id'], r['doc_id'], r['ord'])
        if ends_with_continuation(r['body']):
            bad_cont += 1
            print('WARN cont-line end:', r['chunk_id'], r['doc_id'], r['ord'])
        if len(r['body']) > MAX_BODY:
            if r['title'].endswith(OVERLIMIT_MARK):
                over_marked.append(r)
            else:
                over_bad.append(r)
                print('WARN over-limit unmarked:', r['chunk_id'], r['doc_id'], r['ord'], len(r['body']))
    for r in over_marked:
        print('ALLOWED over-limit (single code block): %s %s ord=%d len=%d'
              % (r['chunk_id'], r['doc_id'], r['ord'], len(r['body'])))
    total = cur.execute('SELECT COUNT(*) FROM chunk').fetchone()[0]
    con.close()
    print('total chunks in table: %d (odd-fence: %d, cont-line-end: %d, '
          'over-limit allowed: %d, over-limit bad: %d)'
          % (total, bad_fence, bad_cont, len(over_marked), len(over_bad)))
    return 0 if (bad_fence == 0 and bad_cont == 0 and not over_bad) else 1


if __name__ == '__main__':
    sys.exit(main())
