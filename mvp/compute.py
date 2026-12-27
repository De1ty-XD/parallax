#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""受限纯函数计算工具：仅暴露固定操作（哈希、HMAC、编码、JWT、JSON 等）。
无文件、无网络、无任意代码执行，用作 run_python 的安全替代路径。
"""
import base64
import binascii
import hashlib
import hmac as _hmac
import json
import math
import re
import urllib.parse
import xml.etree.ElementTree as _ET

MAX_INPUT = 100_000
MAX_OUTPUT = 4000
_MAX_XML_SKEL_INPUT = 32_768
_XML_SAFE_TAG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,48}$")
_XML_DOCTYPE_STRIP_RE = re.compile(r"<!DOCTYPE\b[^>\[]*(?:\[[^\]]*\])?\s*>", re.I | re.S)

SPEC = {"type": "function", "function": {
    "name": "compute",
    "description": (
        "受限计算工具 —— **算签名/编码/哈希/令牌诊断/XOR密钥流/XML骨架填槽用它，不要用 run_python**。\n"
        "支持的操作：\n"
        "  · hmac_sha256 / hmac_sha1 / hmac_md5  （参数 key + data）\n"
        "  · hash_md5 / hash_sha1 / hash_sha256 / hash_sha512  （参数 data）\n"
        "  · b64_enc / b64_dec  （参数 data，可选 urlsafe=true）\n"
        "  · url_enc / url_dec / hex_enc / hex_dec  （参数 data）\n"
        "  · jwt_sign（alg + payload + secret） / jwt_decode（data） / json_min（data）\n"
        "  · token_inspect（data：自动解码 Cookie/令牌并输出长度、熵、分块对齐与结构诊断）\n"
        "  · xor_keystream（data/cipher_b64 + known_plain + 可选 target_plain：恢复XOR密钥流并伪造新令牌）\n"
        "  · xml_entity_fill（data/skeleton_xml + 可选 entity_uri：保留原XML标签树向叶节点填充DOCTYPE实体）\n"
        "纯计算，不碰文件、不联网、不执行任意代码。"
    ),
    "parameters": {"type": "object", "properties": {
        "op": {"type": "string", "enum": [
            "hmac_sha256", "hmac_sha1", "hmac_md5",
            "hash_md5", "hash_sha1", "hash_sha256", "hash_sha512",
            "b64_enc", "b64_dec", "url_enc", "url_dec",
            "hex_enc", "hex_dec", "jwt_sign", "jwt_decode", "json_min",
            "token_inspect", "xor_keystream", "xml_entity_fill",
        ], "description": "要执行的操作"},
        "data": {"type": "string", "description": "输入数据（或原始令牌 / Base64密文 / XML样本）"},
        "key": {"type": "string", "description": "HMAC 的密钥"},
        "secret": {"type": "string", "description": "JWT 签名密钥"},
        "alg": {"type": "string", "description": "JWT 算法：HS256 / HS384 / HS512 / none"},
        "payload": {"type": "object", "description": "JWT 载荷（JSON 对象）"},
        "urlsafe": {"type": "boolean", "description": "base64 是否用 URL 安全字母表"},
        "cipher_b64": {"type": "string", "description": "xor_keystream：原始 Base64/URL编码密文（也可传 data）"},
        "known_plain": {"type": "string", "description": "xor_keystream：与密文对应的已知明文"},
        "target_plain": {"type": "string", "description": "xor_keystream：目标明文，自动输出伪造后的 Base64 令牌"},
        "skeleton_xml": {"type": "string", "description": "xml_entity_fill：观测到的合法 XML 骨架（也可传 data）"},
        "entity_uri": {"type": "string", "description": "xml_entity_fill：实体 URI（默认 file:///etc/passwd）"},
    }, "required": ["op"]}}}


def _b64e(b, urlsafe=True):
    f = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    return f(b).rstrip(b"=").decode("ascii")


def _b64d(s, urlsafe=True):
    pad = "=" * (-len(s) % 4)
    f = base64.urlsafe_b64decode if urlsafe else base64.b64decode
    return f((s + pad).encode("ascii"))


_HASHES = {"hash_md5": hashlib.md5, "hash_sha1": hashlib.sha1,
           "hash_sha256": hashlib.sha256, "hash_sha512": hashlib.sha512}
_HMACS = {"hmac_sha256": "sha256", "hmac_sha1": "sha1", "hmac_md5": "md5"}
_JWT_ALGS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}

_NON_API_XML_ROOTS = frozenset({
    "html", "head", "body", "div", "span", "p", "a", "script", "style",
    "svg", "urlset", "sitemapindex", "table", "tr", "td", "form", "input",
    "ul", "ol", "li", "nav", "section", "header", "footer", "main",
    "meta", "link", "title", "img", "br", "hr",
})
_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_-]{4,}={0,2}$")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_COOKIE_KV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}=([^=].*)$")


def _shannon_entropy_bpb(raw: bytes) -> float:
    if not raw:
        return 0.0
    counts: dict[int, int] = {}
    for b in raw:
        counts[b] = counts.get(b, 0) + 1
    n = len(raw)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 2)


def _printable_ascii_ratio(raw: bytes) -> float:
    if not raw:
        return 0.0
    good = sum(1 for b in raw if (32 <= b <= 126) or b in (9, 10, 13))
    return round(good / len(raw), 3)


def _try_b64_bytes(s: str) -> tuple[bytes | None, str]:
    if not isinstance(s, str) or len(s) < 4 or not _B64_TOKEN_RE.fullmatch(s):
        return None, ""
    core = s.rstrip("=")
    if len(core) % 4 == 1:
        return None, ""
    has_pad = s.endswith("=") and (len(s) % 4 == 0)
    has_std_sym = ("+" in s) or ("/" in s)
    has_url_sym = ("-" in s) or ("_" in s)
    norm = core.replace("-", "+").replace("_", "/")
    padded = norm + ("=" * ((-len(norm)) % 4))
    try:
        dec = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None, ""
    if not dec:
        return None, ""
    pr = _printable_ascii_ratio(dec)
    classes = (
        int(any("A" <= c <= "Z" for c in core))
        + int(any("a" <= c <= "z" for c in core))
        + int(any("0" <= c <= "9" for c in core))
    )
    likely_b64 = (
        has_pad
        or has_std_sym
        or (pr >= 0.85 and len(s) >= 8)
        or (len(s) >= 16 and len(s) % 4 == 0 and classes >= 2 and not has_url_sym)
        or (has_url_sym and pr >= 0.85 and len(s) >= 12)
    )
    if not likely_b64:
        return None, ""
    enc_kind = "base64url" if (has_url_sym and not has_std_sym) else "base64"
    return dec, enc_kind


def inspect_token_value(raw_token: str) -> dict:
    """单一权威令牌/Cookie 形态与编码诊断（零 I/O，不抛异常）。"""
    s = str(raw_token or "").strip()
    m_kv = _COOKIE_KV_PREFIX_RE.match(s)
    if m_kv and ";" not in s and "&" not in s:
        s = m_kv.group(1).strip()
    raw_len = len(s)
    chain: list[str] = []
    cur = s
    if "%" in cur:
        unq = urllib.parse.unquote(cur)
        if unq != cur:
            chain.append("url")
            cur = unq

    parts = cur.split(".")
    if len(parts) == 3 and all(parts[:2]):
        try:
            hdr = json.loads(_b64d(parts[0]))
            pl = json.loads(_b64d(parts[1]))
            if isinstance(hdr, dict) and "alg" in hdr:
                raw_b = cur.encode("utf-8")
                return {
                    "raw_len": raw_len,
                    "encoding": "+".join(chain + ["jwt"]) if chain else "jwt",
                    "decoded_len": len(raw_b),
                    "entropy_bpb": _shannon_entropy_bpb(raw_b),
                    "block_align": 1,
                    "printable_ratio": 1.0,
                    "is_jwt": True,
                    "is_json_like": True,
                    "jwt_header": hdr,
                    "jwt_payload": pl,
                    "diagnosis": "JWT 令牌（alg=%s）" % str(hdr.get("alg") or ""),
                }
        except Exception:
            pass

    payload_bytes = cur.encode("utf-8", "replace")
    for _ in range(2):
        if len(cur) >= 8 and len(cur) % 2 == 0 and _HEX_TOKEN_RE.fullmatch(cur):
            try:
                payload_bytes = bytes.fromhex(cur)
                chain.append("hex")
                if _printable_ascii_ratio(payload_bytes) >= 0.9:
                    cur = payload_bytes.decode("utf-8", "replace")
                    continue
                break
            except ValueError:
                pass
        b64_b, b64_kind = _try_b64_bytes(cur)
        if b64_b is not None:
            payload_bytes = b64_b
            chain.append(b64_kind)
            if _printable_ascii_ratio(payload_bytes) >= 0.9:
                nxt = payload_bytes.decode("utf-8", "replace")
                if nxt != cur:
                    cur = nxt
                    continue
            break
        break

    dec_len = len(payload_bytes)
    ent = _shannon_entropy_bpb(payload_bytes)
    pr = _printable_ascii_ratio(payload_bytes)
    align = 16 if (dec_len > 0 and dec_len % 16 == 0) else (8 if (dec_len > 0 and dec_len % 8 == 0) else 1)
    enc_label = "+".join(chain) if chain else "plain"

    decoded_text = payload_bytes.decode("utf-8", "replace") if pr >= 0.85 else ""
    is_json = False
    kv_keys: list[str] = []
    if decoded_text:
        st = decoded_text.strip()
        if (st.startswith("{") and st.endswith("}")) or (st.startswith("[") and st.endswith("]")):
            try:
                jobj = json.loads(st)
                is_json = True
                if isinstance(jobj, dict):
                    kv_keys = [str(k)[:32] for k in list(jobj.keys())[:12]]
            except ValueError:
                pass
        elif "=" in st and not st.endswith("="):
            segs = [seg.strip() for seg in re.split(r"[&;]", st) if seg.strip()]
            if segs and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,31}=[^=&;\s]+", seg) for seg in segs):
                kv_keys = list(dict.fromkeys(seg.split("=", 1)[0][:32] for seg in segs))[:12]

    if is_json:
        diag = "%s -> 明文 JSON 结构（可直接篡改键值重编码）" % enc_label
    elif decoded_text and kv_keys:
        diag = "%s -> 明文键值对（keys=%s，可直接改值重编码）" % (enc_label, ",".join(kv_keys[:6]))
    elif chain and pr < 0.85:
        if align in (8, 16):
            diag = "%s -> %dB 二进制密文（%dB 分块对齐，疑似分组密码或定长 XOR）" % (enc_label, dec_len, align)
        else:
            diag = "%s -> %dB 非分块对齐二进制流（疑似 XOR/流密码，已知明文可调 xor_keystream）" % (enc_label, dec_len)
    else:
        diag = "%s（%dB，熵=%.2f bits/B）" % (enc_label, dec_len, ent)

    out = {
        "raw_len": raw_len,
        "encoding": enc_label,
        "decoded_len": dec_len,
        "entropy_bpb": ent,
        "block_align": align,
        "printable_ratio": pr,
        "is_json_like": is_json,
        "diagnosis": diag,
    }
    if kv_keys:
        out["kv_keys"] = kv_keys
    if decoded_text:
        out["decoded_text"] = decoded_text[:400]
    else:
        out["decoded_hex"] = payload_bytes[:128].hex()
    return out


def _inspect_token(raw_tok: str) -> dict:
    return inspect_token_value(raw_tok)


def _decode_cipher_input(cipher_in: str) -> tuple[bytes | None, str]:
    s = cipher_in.strip()
    m_kv = _COOKIE_KV_PREFIX_RE.match(s)
    if m_kv and ";" not in s:
        s = m_kv.group(1).strip()
    if "%" in s:
        s = urllib.parse.unquote(s).strip()
    if s.lower().startswith("hex:"):
        hx = s[4:].strip()
        try:
            return bytes.fromhex(hx), ""
        except ValueError as e:
            return None, "hex 密文解析失败: %s" % str(e)[:60]
    core = s.rstrip("=")
    if len(core) >= 2 and len(core) % 4 != 1 and re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s):
        norm = core.replace("-", "+").replace("_", "/")
        padded = norm + ("=" * ((-len(norm)) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            if raw:
                return raw, ""
        except (binascii.Error, ValueError):
            pass
    if len(s) >= 2 and len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
        try:
            return bytes.fromhex(s), ""
        except ValueError:
            pass
    return None, "无法将 cipher_b64 解码为有效 Base64 或 Hex 字节串"


def _xor_keystream_op(cipher_in: str, known_plain: str, target_plain: str | None = None) -> dict:
    cbytes, err = _decode_cipher_input(cipher_in)
    if cbytes is None:
        return {"error": err}
    kbytes = known_plain.encode("utf-8")
    if not kbytes:
        return {"error": "known_plain 不能为空"}
    overlap = min(len(cbytes), len(kbytes))
    ks = bytes(cbytes[i] ^ kbytes[i] for i in range(overlap))

    period = overlap
    for p in range(1, overlap + 1):
        if all(ks[i] == ks[i % p] for i in range(overlap)):
            period = p
            break
    is_periodic = bool(overlap >= 2 and period <= (overlap // 2))
    eff_key = ks[:period]
    key_printable = all(32 <= b <= 126 for b in eff_key)

    res: dict = {
        "cipher_len": len(cbytes),
        "known_len": len(kbytes),
        "overlap_len": overlap,
        "key_period": period,
        "is_periodic": is_periodic,
        "key_hex": eff_key.hex(),
        "key_printable": key_printable,
    }
    if key_printable:
        res["key_ascii"] = eff_key.decode("ascii")
    if not is_periodic:
        res["keystream_hex"] = ks[:128].hex()

    if target_plain is not None:
        tbytes = target_plain.encode("utf-8")
        if not tbytes:
            return {"error": "target_plain 不能为空字符串"}
        forged = bytes(tbytes[i] ^ eff_key[i % len(eff_key)] for i in range(len(tbytes)))
        b64_std = base64.b64encode(forged).decode("ascii")
        res["target_len"] = len(tbytes)
        res["forged_b64"] = b64_std
        res["forged_b64_urlenc"] = urllib.parse.quote(b64_std, safe="")
        res["forged_b64url"] = _b64e(forged, urlsafe=True)
        res["forged_hex"] = forged.hex()
        if not is_periodic and len(tbytes) > overlap:
            res["warning"] = "target_plain 超过已知密钥流重叠长度，超出部分按周期外推"
    return res


def _local_xml_tag(raw_tag) -> str:
    if not isinstance(raw_tag, str):
        return ""
    t = raw_tag.rsplit("}", 1)[-1] if "}" in raw_tag else raw_tag
    t = t.split(":", 1)[-1] if ":" in t else t
    return t if _XML_SAFE_TAG_RE.fullmatch(t) else ""


def extract_xml_skeleton(raw_xml: str, *, allow_html_roots: bool = False) -> dict | None:
    """安全提取 XML 纯标签树骨架与叶节点 {entity_ref} 模板（拒绝实体炸弹，剥离全部文本/属性值）。"""
    if not isinstance(raw_xml, str):
        return None
    s = raw_xml.strip()
    if not s or len(s) > _MAX_XML_SKEL_INPUT or "<!ENTITY" in s.upper():
        return None
    cleaned = re.sub(r"^\ufeff?\s*<\?xml\b[^?]*\?>\s*", "", s, flags=re.I)
    cleaned = _XML_DOCTYPE_STRIP_RE.sub("", cleaned).strip()
    if not cleaned.startswith("<"):
        return None
    try:
        root_el = _ET.fromstring(cleaned)
    except _ET.ParseError:
        return None

    root_tag = _local_xml_tag(root_el.tag)
    if not root_tag:
        return None
    if not allow_html_roots and root_tag.lower() in _NON_API_XML_ROOTS:
        return None

    node_count = 0
    leaf_paths: list[str] = []

    def _inspect(el, prefix: tuple[str, ...], depth: int) -> dict | None:
        nonlocal node_count
        if depth > 6 or node_count >= 32:
            return None
        tag = _local_xml_tag(el.tag)
        if not tag:
            return None
        node_count += 1
        children_nodes = []
        for ch in list(el)[:12]:
            cnode = _inspect(ch, prefix + (tag,), depth + 1)
            if cnode is None:
                return None
            children_nodes.append(cnode)
        if not children_nodes:
            rel_path = "/".join((prefix + (tag,))[1:]) or "."
            if len(leaf_paths) < 8:
                leaf_paths.append(rel_path)
        return {"tag": tag, "children": children_nodes}

    tree = _inspect(root_el, (), 0)
    if tree is None or not leaf_paths:
        return None

    def _render_tree(node: dict, *, target_leaf_idx: int | None, cur_leaf_counter: list[int], empty_leaves: bool = False) -> str:
        t = node["tag"]
        chs = node["children"]
        if not chs:
            idx = cur_leaf_counter[0]
            cur_leaf_counter[0] += 1
            if empty_leaves:
                val = ""
            elif target_leaf_idx is None or idx == target_leaf_idx:
                val = "{entity_ref}"
            else:
                val = "1"
            return f"<{t}>{val}</{t}>"
        inner = "".join(
            _render_tree(c, target_leaf_idx=target_leaf_idx, cur_leaf_counter=cur_leaf_counter, empty_leaves=empty_leaves)
            for c in chs
        )
        return f"<{t}>{inner}</{t}>"

    skeleton_xml = _render_tree(tree, target_leaf_idx=None, cur_leaf_counter=[0], empty_leaves=True)
    templates: list[str] = []
    n_leaves = len(leaf_paths)
    for li in range(min(n_leaves, 3)):
        tmpl = _render_tree(tree, target_leaf_idx=li, cur_leaf_counter=[0], empty_leaves=False)
        if tmpl not in templates:
            templates.append(tmpl)
    if n_leaves > 1:
        all_tmpl = _render_tree(tree, target_leaf_idx=None, cur_leaf_counter=[0], empty_leaves=False)
        if all_tmpl not in templates and len(templates) < 4:
            templates.append(all_tmpl)

    return {
        "root": root_tag,
        "leaf_paths": leaf_paths[:6],
        "skeleton_xml": skeleton_xml,
        "templates": templates[:4],
    }


def _xml_entity_fill_op(xml_in: str, entity_uri: str) -> dict:
    skel = extract_xml_skeleton(xml_in, allow_html_roots=True)
    if skel is None:
        return {"error": "skeleton_xml 不是合法的 XML 元素树（或包含禁止的 <!ENTITY / 超出大小限制）"}
    uri = str(entity_uri or "file:///etc/passwd").strip()
    if not uri:
        uri = "file:///etc/passwd"
    if any(ch in uri for ch in ("\r", "\n", ">", "]")):
        return {"error": "entity_uri 包含非法控制或 DTD 分隔字符"}
    is_literal = uri.lower().startswith("literal:")
    if is_literal:
        lit_val = uri[8:].replace('"', "&quot;").replace("&", "&amp;")
        ent_decl = f'<!ENTITY xxe "{lit_val}">'
    else:
        if uri.startswith("/"):
            uri = "file://" + uri
        safe_uri = uri.replace('"', "%22")
        ent_decl = f'<!ENTITY xxe SYSTEM "{safe_uri}">'

    rtag = skel["root"]
    payloads = [
        f'<?xml version="1.0"?><!DOCTYPE {rtag} [{ent_decl}]>{tmpl.replace("{entity_ref}", "&xxe;")}'
        for tmpl in skel["templates"]
    ]
    return {
        "root": rtag,
        "leaf_paths": skel["leaf_paths"],
        "skeleton_xml": skel["skeleton_xml"],
        "primary_payload": payloads[0],
        "payloads": payloads,
    }


def compute(args):
    """执行一次计算。**永不抛异常**，失败返回 {"error": ...}。"""
    if not isinstance(args, dict):
        return {"error": "参数必须是对象"}

    op = args.get("op")
    if not isinstance(op, str):
        return {"error": "op 必填且必须是字符串"}
    op = op.strip()
    data = args.get("data")
    if data is None:
        data = ""
    if not isinstance(data, str):
        data = json.dumps(data, ensure_ascii=False) if not isinstance(data, (int, float)) else str(data)
    if len(data) > MAX_INPUT:
        return {"error": "data 过长（%d > %d）" % (len(data), MAX_INPUT)}

    def ok(v):
        s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        return {"op": op, "result": s[:MAX_OUTPUT],
                **({"truncated": True} if len(s) > MAX_OUTPUT else {})}

    try:
        if op in _HASHES:
            return ok(_HASHES[op](data.encode("utf-8")).hexdigest())

        if op in _HMACS:
            key = args.get("key")
            if not isinstance(key, str) or not key:
                return {"error": "%s 需要 key（非空字符串）" % op}
            d = _hmac.new(key.encode("utf-8"), data.encode("utf-8"),
                          getattr(hashlib, _HMACS[op])).digest()
            return ok({"hex": d.hex(), "b64url": _b64e(d)})

        if op == "b64_enc":
            us = args.get("urlsafe", True) is not False
            return ok(_b64e(data.encode("utf-8"), us))
        if op == "b64_dec":
            us = args.get("urlsafe", True) is not False
            try:
                return ok(_b64d(data.strip(), us).decode("utf-8", "replace"))
            except (binascii.Error, ValueError) as e:
                return {"error": "base64 解码失败: %s" % str(e)[:80]}

        if op == "url_enc":
            return ok(urllib.parse.quote(data, safe=""))
        if op == "url_dec":
            return ok(urllib.parse.unquote(data))

        if op == "hex_enc":
            return ok(data.encode("utf-8").hex())
        if op == "hex_dec":
            try:
                return ok(bytes.fromhex(data.strip()).decode("utf-8", "replace"))
            except ValueError as e:
                return {"error": "hex 解码失败: %s" % str(e)[:80]}

        if op == "jwt_sign":
            alg = (args.get("alg") or "HS256").strip().upper()
            pl = args.get("payload")
            if not isinstance(pl, dict):
                return {"error": "payload 必须是 JSON 对象"}
            hdr = {"alg": alg, "typ": "JWT"}
            h = _b64e(json.dumps(hdr, separators=(",", ":"),
                                 ensure_ascii=False).encode("utf-8"))
            p = _b64e(json.dumps(pl, separators=(",", ":"),
                                 ensure_ascii=False).encode("utf-8"))
            if alg == "NONE":
                return ok(h + "." + p + ".")
            if alg not in _JWT_ALGS:
                return {"error": "不支持的 alg: %s（可选 HS256/HS384/HS512/none）" % alg}
            sec = args.get("secret")
            if not isinstance(sec, str) or not sec:
                return {"error": "jwt_sign 需要 secret"}
            sig = _hmac.new(sec.encode("utf-8"), (h + "." + p).encode("ascii"),
                            getattr(hashlib, _JWT_ALGS[alg])).digest()
            return ok(h + "." + p + "." + _b64e(sig))

        if op == "jwt_decode":
            parts = data.strip().split(".")
            if len(parts) < 2:
                return {"error": "不是合法 JWT（至少要有 header.payload）"}
            try:
                hdr = json.loads(_b64d(parts[0]))
                pl = json.loads(_b64d(parts[1]))
            except Exception as e:
                return {"error": "解析失败: %s" % str(e)[:80]}
            return ok({"header": hdr, "payload": pl,
                       "signature_present": len(parts) > 2 and bool(parts[2])})

        if op == "json_min":
            try:
                return ok(json.dumps(json.loads(data), separators=(",", ":"),
                                     ensure_ascii=False))
            except json.JSONDecodeError as e:
                return {"error": "JSON 解析失败: %s" % str(e)[:80]}

        if op == "token_inspect":
            raw_tok = data.strip()
            if not raw_tok:
                return {"error": "token_inspect 需要非空 data"}
            return ok(_inspect_token(raw_tok))

        if op == "xor_keystream":
            raw_c = args.get("cipher_b64")
            cipher_in = (raw_c if isinstance(raw_c, str) and raw_c.strip() else data).strip()
            known_p = args.get("known_plain")
            target_p = args.get("target_plain")
            if not cipher_in:
                return {"error": "xor_keystream 需要 cipher_b64（或 data）"}
            if not isinstance(known_p, str) or not known_p:
                return {"error": "xor_keystream 需要非空字符串 known_plain"}
            if target_p is not None and not isinstance(target_p, str):
                return {"error": "target_plain 必须是字符串"}
            res = _xor_keystream_op(cipher_in, known_p, target_p)
            return res if "error" in res else ok(res)

        if op == "xml_entity_fill":
            raw_x = args.get("skeleton_xml")
            xml_in = (raw_x if isinstance(raw_x, str) and raw_x.strip() else data).strip()
            ent_uri = args.get("entity_uri")
            if not xml_in:
                return {"error": "xml_entity_fill 需要 skeleton_xml（或 data）"}
            if ent_uri is not None and not isinstance(ent_uri, str):
                return {"error": "entity_uri 必须是字符串"}
            res = _xml_entity_fill_op(xml_in, ent_uri or "file:///etc/passwd")
            return res if "error" in res else ok(res)

        return {"error": "未知操作: %s" % op[:40]}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}


if __name__ == "__main__":
    cases = [
        ("hmac_sha256", {"op": "hmac_sha256", "key": "secret", "data": "hello"}),
        ("hash_sha256", {"op": "hash_sha256", "data": "abc"}),
        ("b64_enc", {"op": "b64_enc", "data": "a&b=c"}),
        ("b64_enc 标准表", {"op": "b64_enc", "data": "??>>", "urlsafe": False}),
        ("url_enc", {"op": "url_enc", "data": "a&b=c d"}),
        ("jwt_sign HS256", {"op": "jwt_sign", "alg": "HS256",
                            "payload": {"sub": "admin", "role": "admin"},
                            "secret": "test-hs256-signing-secret"}),
        ("jwt_sign none", {"op": "jwt_sign", "alg": "none",
                           "payload": {"sub": "admin"}}),
        ("jwt_decode", {"op": "jwt_decode",
                        "data": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.x"}),
        ("json_min", {"op": "json_min", "data": '{ "a" : 1 , "b" : [2,3] }'}),
        ("未知操作", {"op": "rm_rf"}),
        ("缺 key", {"op": "hmac_sha256", "data": "x"}),
    ]
    for name, a in cases:
        r = compute(a)
        print("  %-18s %s" % (name, str(r.get("result") or r.get("error"))[:88]))
