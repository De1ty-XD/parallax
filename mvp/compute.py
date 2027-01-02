#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""受限纯函数计算工具：暴露固定操作（哈希、HMAC、编码、JWT、JSON、XOR、XML 骨架），无文件/网络/任意代码执行。"""
import base64, binascii, hashlib, hmac as _hmac, json, math, re, urllib.parse, xml.etree.ElementTree as _ET

try:
    from http_common import b64url_decode_bytes as _shared_b64u_dec
except ImportError:
    _shared_b64u_dec = None

MAX_INPUT, MAX_OUTPUT, _MAX_XML_SKEL_INPUT = 100_000, 4000, 32_768
_XML_SAFE_TAG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,48}$")
_XML_DOCTYPE_STRIP_RE = re.compile(r"<!DOCTYPE\b[^>\[]*(?:\[[^\]]*\])?\s*>", re.I | re.S)
_OPS = [
    "hmac_sha256", "hmac_sha1", "hmac_md5", "hash_md5", "hash_sha1", "hash_sha256", "hash_sha512",
    "b64_enc", "b64_dec", "url_enc", "url_dec", "hex_enc", "hex_dec", "jwt_sign", "jwt_decode",
    "json_min", "token_inspect", "xor_keystream", "xml_entity_fill",
]
SPEC = {"type": "function", "function": {
    "name": "compute",
    "description": (
        "受限计算工具 —— **算签名/编码/哈希/令牌诊断/XOR密钥流/XML骨架填槽用它，不要用 run_python**。\n"
        "支持：hmac_sha256/hmac_sha1/hmac_md5（key+data）、hash_md5/hash_sha1/hash_sha256/hash_sha512（data）、"
        "b64_enc/b64_dec（data, urlsafe）、url_enc/url_dec/hex_enc/hex_dec（data）、"
        "jwt_sign（alg+payload+secret）/jwt_decode（data）/json_min（data）、"
        "token_inspect（data）、xor_keystream（cipher_b64/data+known_plain+可选target_plain）、"
        "xml_entity_fill（skeleton_xml/data+可选entity_uri）。纯计算，不碰文件、不联网。"
    ),
    "parameters": {"type": "object", "properties": {
        "op": {"type": "string", "enum": _OPS, "description": "要执行的操作"},
        "data": {"type": "string", "description": "输入数据（或原始令牌 / Base64密文 / XML样本）"},
        "key": {"type": "string", "description": "HMAC 密钥"},
        "secret": {"type": "string", "description": "JWT 签名密钥"},
        "alg": {"type": "string", "description": "JWT 算法：HS256 / HS384 / HS512 / none"},
        "payload": {"type": "object", "description": "JWT 载荷（JSON 对象）"},
        "urlsafe": {"type": "boolean", "description": "base64 是否使用 URL 安全字母表"},
        "cipher_b64": {"type": "string", "description": "xor_keystream：原始 Base64/URL编码密文"},
        "known_plain": {"type": "string", "description": "xor_keystream：已知明文"},
        "target_plain": {"type": "string", "description": "xor_keystream：目标明文"},
        "skeleton_xml": {"type": "string", "description": "xml_entity_fill：观测到的合法 XML 骨架"},
        "entity_uri": {"type": "string", "description": "xml_entity_fill：实体 URI（默认 file:///etc/passwd）"},
    }, "required": ["op"]}}}

_HASHES = {"hash_md5": hashlib.md5, "hash_sha1": hashlib.sha1, "hash_sha256": hashlib.sha256, "hash_sha512": hashlib.sha512}
_HMACS = {"hmac_sha256": "sha256", "hmac_sha1": "sha1", "hmac_md5": "md5"}
_JWT_ALGS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
_NON_API_XML_ROOTS = frozenset({
    "html", "head", "body", "div", "span", "p", "a", "script", "style", "svg", "urlset", "sitemapindex",
    "table", "tr", "td", "form", "input", "ul", "ol", "li", "nav", "section", "header", "footer", "main",
    "meta", "link", "title", "img", "br", "hr",
})
_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_-]{2,}={0,2}$")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{2,}$")
_COOKIE_KV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}=([^=].*)$")


def _b64e(b: bytes, urlsafe: bool = True) -> str:
    return (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(b).rstrip(b"=").decode("ascii")

def _b64d(s: str, urlsafe: bool = True) -> bytes:
    if urlsafe and _shared_b64u_dec is not None and (dec := _shared_b64u_dec(s)) is not None:
        return dec
    return (base64.urlsafe_b64decode if urlsafe else base64.b64decode)((s + "=" * (-len(s) % 4)).encode("ascii"))

def b64u_encode(data) -> str:
    return _b64e(data.encode("utf-8") if isinstance(data, str) else bytes(data), True)

def b64u_decode(text) -> bytes:
    return _b64d(str(text or "").strip(), True)

def jwt_encode_hs256(payload_dict, secret, header=None) -> str:
    seg1 = b64u_encode(json.dumps(dict(header or {"alg": "HS256", "typ": "JWT"}), separators=(",", ":"), ensure_ascii=False))
    seg2 = b64u_encode(json.dumps(payload_dict, separators=(",", ":"), ensure_ascii=False))
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    return f"{seg1}.{seg2}.{_b64e(_hmac.new(key, f'{seg1}.{seg2}'.encode('ascii'), hashlib.sha256).digest())}"

def jwt_decode_raw(token) -> dict | None:
    parts = str(token or "").strip().split(".")
    return None if len(parts) < 2 else {"header": json.loads(b64u_decode(parts[0]).decode("utf-8", "replace")),
                                        "payload": json.loads(b64u_decode(parts[1]).decode("utf-8", "replace"))}

def _shannon_entropy_bpb(raw: bytes) -> float:
    if not raw:
        return 0.0
    counts: dict[int, int] = {}
    for b in raw:
        counts[b] = counts.get(b, 0) + 1
    return round(-sum((c / len(raw)) * math.log2(c / len(raw)) for c in counts.values()), 2)

def _printable_ascii_ratio(raw: bytes) -> float:
    return round(sum(1 for b in raw if (32 <= b <= 126) or b in (9, 10, 13)) / len(raw), 3) if raw else 0.0


def _decode_b64_flex(s: str, *, strict_heuristic: bool = False) -> tuple[bytes | None, str]:
    if not isinstance(s, str) or len(s) < (4 if strict_heuristic else 2) or not _B64_TOKEN_RE.fullmatch(s):
        return None, ""
    core = s.rstrip("=")
    if len(core) % 4 == 1:
        return None, ""
    norm = core.replace("-", "+").replace("_", "/")
    try:
        dec = base64.b64decode(norm + ("=" * ((-len(norm)) % 4)), validate=True)
    except (binascii.Error, ValueError):
        return None, ""
    if not dec:
        return None, ""
    has_std, has_url = ("+" in s or "/" in s), ("-" in s or "_" in s)
    if strict_heuristic:
        pr = _printable_ascii_ratio(dec)
        cls = int(any("A" <= c <= "Z" for c in core)) + int(any("a" <= c <= "z" for c in core)) + int(any("0" <= c <= "9" for c in core))
        if not ((s.endswith("=") and len(s) % 4 == 0) or has_std or (pr >= 0.85 and len(s) >= 8)
                or (len(s) >= 16 and len(s) % 4 == 0 and cls >= 2 and not has_url) or (has_url and pr >= 0.85 and len(s) >= 12)):
            return None, ""
    return dec, ("base64url" if (has_url and not has_std) else "base64")


def _decode_cipher_input(cipher_in: str) -> tuple[bytes | None, str]:
    s = str(cipher_in or "").strip()
    if (m_kv := _COOKIE_KV_PREFIX_RE.match(s)) and ";" not in s:
        s = m_kv.group(1).strip()
    s = urllib.parse.unquote(s).strip() if "%" in s else s
    if s.lower().startswith("hex:"):
        try:
            return bytes.fromhex(s[4:].strip()), ""
        except ValueError as e:
            return None, f"hex 密文解析失败: {str(e)[:60]}"
    if (raw := _decode_b64_flex(s, strict_heuristic=False)[0]) is not None:
        return raw, ""
    if len(s) % 2 == 0 and _HEX_TOKEN_RE.fullmatch(s):
        try:
            return bytes.fromhex(s), ""
        except ValueError:
            pass
    return None, "无法将 cipher_b64 解码为有效 Base64 或 Hex 字节串"


def inspect_token_value(raw_token: str) -> dict:
    s = str(raw_token or "").strip()
    if (m_kv := _COOKIE_KV_PREFIX_RE.match(s)) and ";" not in s and "&" not in s:
        s = m_kv.group(1).strip()
    raw_len, chain, cur = len(s), [], s
    if "%" in cur and (unq := urllib.parse.unquote(cur)) != cur:
        chain.append("url")
        cur = unq
    parts = cur.split(".")
    if len(parts) == 3 and all(parts[:2]):
        try:
            hdr, pl = json.loads(_b64d(parts[0])), json.loads(_b64d(parts[1]))
            if isinstance(hdr, dict) and "alg" in hdr:
                raw_b = cur.encode("utf-8")
                return {"raw_len": raw_len, "encoding": "+".join(chain + ["jwt"]) if chain else "jwt",
                        "decoded_len": len(raw_b), "entropy_bpb": _shannon_entropy_bpb(raw_b), "block_align": 1,
                        "printable_ratio": 1.0, "is_jwt": True, "is_json_like": True, "jwt_header": hdr,
                        "jwt_payload": pl, "diagnosis": f"JWT 令牌（alg={hdr.get('alg') or ''}）"}
        except Exception:
            pass

    payload_bytes = cur.encode("utf-8", "replace")
    for _ in range(2):
        step_b, step_k = None, ""
        if len(cur) >= 8 and len(cur) % 2 == 0 and _HEX_TOKEN_RE.fullmatch(cur):
            try:
                step_b, step_k = bytes.fromhex(cur), "hex"
            except ValueError:
                pass
        if step_b is None:
            step_b, step_k = _decode_b64_flex(cur, strict_heuristic=True)
        if step_b is None:
            break
        payload_bytes = step_b
        chain.append(step_k)
        if _printable_ascii_ratio(payload_bytes) >= 0.9 and (nxt := payload_bytes.decode("utf-8", "replace")) != cur:
            cur = nxt
            continue
        break

    dec_len, ent, pr = len(payload_bytes), _shannon_entropy_bpb(payload_bytes), _printable_ascii_ratio(payload_bytes)
    align = 16 if (dec_len > 0 and dec_len % 16 == 0) else (8 if (dec_len > 0 and dec_len % 8 == 0) else 1)
    enc_label, decoded_text, is_json, kv_keys = ("+".join(chain) if chain else "plain"), (payload_bytes.decode("utf-8", "replace") if pr >= 0.85 else ""), False, []
    if st := decoded_text.strip():
        if (st.startswith("{") and st.endswith("}")) or (st.startswith("[") and st.endswith("]")):
            try:
                jobj = json.loads(st)
                is_json, kv_keys = True, ([str(k)[:32] for k in list(jobj.keys())[:12]] if isinstance(jobj, dict) else [])
            except ValueError:
                pass
        elif "=" in st and not st.endswith("="):
            segs = [seg.strip() for seg in re.split(r"[&;]", st) if seg.strip()]
            if segs and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,31}=[^=&;\s]+", seg) for seg in segs):
                kv_keys = list(dict.fromkeys(seg.split("=", 1)[0][:32] for seg in segs))[:12]

    diag = (f"{enc_label} -> 明文 JSON 结构（可直接篡改键值重编码）" if is_json else
            f"{enc_label} -> 明文键值对（keys={','.join(kv_keys[:6])}，可直接改值重编码）" if (decoded_text and kv_keys) else
            (f"{enc_label} -> {dec_len}B 二进制密文（{align}B 分块对齐，疑似分组密码或定长 XOR）" if align in (8, 16)
             else f"{enc_label} -> {dec_len}B 非分块对齐二进制流（疑似 XOR/流密码，已知明文可调 xor_keystream）") if (chain and pr < 0.85)
            else f"{enc_label}（{dec_len}B，熵={ent:.2f} bits/B）")
    out = {"raw_len": raw_len, "encoding": enc_label, "decoded_len": dec_len, "entropy_bpb": ent,
           "block_align": align, "printable_ratio": pr, "is_json_like": is_json, "diagnosis": diag}
    if kv_keys:
        out["kv_keys"] = kv_keys
    out["decoded_text" if decoded_text else "decoded_hex"] = decoded_text[:400] if decoded_text else payload_bytes[:128].hex()
    return out


def _derive_xor_key(cb: bytes, kb: bytes) -> tuple[bytes, bytes, int]:
    n = min(len(cb), len(kb))
    ks = bytes(cb[i] ^ kb[i] for i in range(n))
    period = next((p for p in range(1, n + 1) if all(ks[i] == ks[i % p] for i in range(n))), n)
    return ks[:period], ks, period


def _xor_keystream_op(cipher_in: str, known_plain: str, target_plain: str | None = None) -> dict:
    cbytes, err = _decode_cipher_input(cipher_in)
    if cbytes is None:
        return {"error": err}
    kbytes = known_plain.encode("utf-8")
    if not kbytes:
        return {"error": "known_plain 不能为空"}
    eff_key, ks, period = _derive_xor_key(cbytes, kbytes)
    overlap, is_periodic = len(ks), bool(len(ks) >= 2 and period <= (len(ks) // 2))
    key_printable = all(32 <= b <= 126 for b in eff_key)
    res: dict = {"cipher_len": len(cbytes), "known_len": len(kbytes), "overlap_len": overlap,
                 "key_period": period, "is_periodic": is_periodic, "key_hex": eff_key.hex(), "key_printable": key_printable}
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
        res.update(target_len=len(tbytes), forged_b64=b64_std, forged_b64_urlenc=urllib.parse.quote(b64_std, safe=""),
                   forged_b64url=_b64e(forged, True), forged_hex=forged.hex())
        if not is_periodic and len(tbytes) > overlap:
            res["warning"] = "target_plain 超过已知密钥流重叠长度，超出部分按周期外推"
    return res


def xor_forge(cipher_b64, known_plain, target_plain) -> str:
    cb, err = _decode_cipher_input(str(cipher_b64 or ""))
    kb = known_plain.encode("utf-8") if isinstance(known_plain, str) else bytes(known_plain)
    tb = target_plain.encode("utf-8") if isinstance(target_plain, str) else bytes(target_plain)
    if cb is None or min(len(cb), len(kb)) <= 0:
        raise ValueError(err or "empty cipher or known_plain")
    key, _, _ = _derive_xor_key(cb, kb)
    return base64.b64encode(bytes(tb[i] ^ key[i % len(key)] for i in range(len(tb)))).decode("ascii")


def _local_xml_tag(raw_tag) -> str:
    t = raw_tag.rsplit("}", 1)[-1].split(":", 1)[-1] if isinstance(raw_tag, str) else ""
    return t if _XML_SAFE_TAG_RE.fullmatch(t) else ""


def extract_xml_skeleton(raw_xml: str, *, allow_html_roots: bool = False) -> dict | None:
    if not isinstance(raw_xml, str) or not (s := raw_xml.strip()) or len(s) > _MAX_XML_SKEL_INPUT or "<!ENTITY" in s.upper():
        return None
    cleaned = _XML_DOCTYPE_STRIP_RE.sub("", re.sub(r"^\ufeff?\s*<\?xml\b[^?]*\?>\s*", "", s, flags=re.I)).strip()
    if not cleaned.startswith("<"):
        return None
    try:
        root_el = _ET.fromstring(cleaned)
    except _ET.ParseError:
        return None
    root_tag = _local_xml_tag(root_el.tag)
    if not root_tag or (not allow_html_roots and root_tag.lower() in _NON_API_XML_ROOTS):
        return None
    node_count, leaf_paths = 0, []

    def _inspect(el, prefix: tuple[str, ...], depth: int) -> dict | None:
        nonlocal node_count
        tag = _local_xml_tag(el.tag)
        if depth > 6 or node_count >= 32 or not tag:
            return None
        node_count += 1
        chs = []
        for ch in list(el)[:12]:
            if (cnode := _inspect(ch, prefix + (tag,), depth + 1)) is None:
                return None
            chs.append(cnode)
        if not chs and len(leaf_paths) < 8:
            leaf_paths.append("/".join((prefix + (tag,))[1:]) or ".")
        return {"tag": tag, "children": chs}

    if (tree := _inspect(root_el, (), 0)) is None or not leaf_paths:
        return None

    def _render(node: dict, target_idx: int | None, ctr: list[int], empty: bool = False) -> str:
        t, chs = node["tag"], node["children"]
        if not chs:
            idx = ctr[0]
            ctr[0] += 1
            return f"<{t}>{'' if empty else ('{entity_ref}' if (target_idx is None or idx == target_idx) else '1')}</{t}>"
        return f"<{t}>{''.join(_render(c, target_idx, ctr, empty) for c in chs)}</{t}>"

    templates = list(dict.fromkeys(_render(tree, li, [0]) for li in range(min(len(leaf_paths), 3))))
    if len(leaf_paths) > 1 and len(templates) < 4 and (all_t := _render(tree, None, [0])) not in templates:
        templates.append(all_t)
    return {"root": root_tag, "leaf_paths": leaf_paths[:6], "skeleton_xml": _render(tree, None, [0], empty=True), "templates": templates[:4]}


def _xml_entity_fill_op(xml_in: str, entity_uri: str) -> dict:
    if (skel := extract_xml_skeleton(xml_in, allow_html_roots=True)) is None:
        return {"error": "skeleton_xml 不是合法的 XML 元素树（或包含禁止的 <!ENTITY / 超出大小限制）"}
    uri = str(entity_uri or "file:///etc/passwd").strip() or "file:///etc/passwd"
    if any(ch in uri for ch in ("\r", "\n", ">", "]")):
        return {"error": "entity_uri 包含非法控制或 DTD 分隔字符"}
    ent_decl = (f'<!ENTITY xxe "{uri[8:].replace(chr(34), "&quot;").replace("&", "&amp;")}">' if uri.lower().startswith("literal:")
                else f'<!ENTITY xxe SYSTEM "{(("file://" + uri) if uri.startswith("/") else uri).replace(chr(34), "%22")}">')
    rtag = skel["root"]
    payloads = [f'<?xml version="1.0"?><!DOCTYPE {rtag} [{ent_decl}]>{t.replace("{entity_ref}", "&xxe;")}' for t in skel["templates"]]
    return {"root": rtag, "leaf_paths": skel["leaf_paths"], "skeleton_xml": skel["skeleton_xml"], "primary_payload": payloads[0], "payloads": payloads}


def compute(args):
    if not isinstance(args, dict):
        return {"error": "参数必须是对象"}
    if not isinstance(op := args.get("op"), str):
        return {"error": "op 必填且必须是字符串"}
    op, raw_d = op.strip(), args.get("data")
    data = "" if raw_d is None else (raw_d if isinstance(raw_d, str) else (str(raw_d) if isinstance(raw_d, (int, float)) else json.dumps(raw_d, ensure_ascii=False)))
    if len(data) > MAX_INPUT:
        return {"error": f"data 过长（{len(data)} > {MAX_INPUT}）"}

    def ok(v):
        s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        return {"op": op, "result": s[:MAX_OUTPUT], **({"truncated": True} if len(s) > MAX_OUTPUT else {})}

    try:
        if op in _HASHES:
            return ok(_HASHES[op](data.encode("utf-8")).hexdigest())
        if op in _HMACS:
            if not isinstance(key := args.get("key"), str) or not key:
                return {"error": f"{op} 需要 key（非空字符串）"}
            d = _hmac.new(key.encode("utf-8"), data.encode("utf-8"), getattr(hashlib, _HMACS[op])).digest()
            return ok({"hex": d.hex(), "b64url": _b64e(d)})
        if op == "b64_enc":
            return ok(_b64e(data.encode("utf-8"), args.get("urlsafe", True) is not False))
        if op == "b64_dec":
            return ok(_b64d(data.strip(), args.get("urlsafe", True) is not False).decode("utf-8", "replace"))
        if op in ("url_enc", "url_dec", "hex_enc"):
            return ok(urllib.parse.quote(data, safe="") if op == "url_enc" else (urllib.parse.unquote(data) if op == "url_dec" else data.encode("utf-8").hex()))
        if op == "hex_dec":
            return ok(bytes.fromhex(data.strip()).decode("utf-8", "replace"))
        if op == "jwt_sign":
            alg, pl = (args.get("alg") or "HS256").strip().upper(), args.get("payload")
            if not isinstance(pl, dict):
                return {"error": "payload 必须是 JSON 对象"}
            h, p = _b64e(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")), _b64e(json.dumps(pl, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            if alg == "NONE":
                return ok(f"{h}.{p}.")
            if alg not in _JWT_ALGS:
                return {"error": f"不支持的 alg: {alg}（可选 HS256/HS384/HS512/none）"}
            if not isinstance(sec := args.get("secret"), str) or not sec:
                return {"error": "jwt_sign 需要 secret"}
            return ok(f"{h}.{p}.{_b64e(_hmac.new(sec.encode('utf-8'), f'{h}.{p}'.encode('ascii'), getattr(hashlib, _JWT_ALGS[alg])).digest())}")
        if op == "jwt_decode":
            parts = data.strip().split(".")
            if len(parts) < 2:
                return {"error": "不是合法 JWT（至少要有 header.payload）"}
            try:
                return ok({"header": json.loads(_b64d(parts[0])), "payload": json.loads(_b64d(parts[1])), "signature_present": len(parts) > 2 and bool(parts[2])})
            except Exception as e:
                return {"error": f"解析失败: {str(e)[:80]}"}
        if op == "json_min":
            return ok(json.dumps(json.loads(data), separators=(",", ":"), ensure_ascii=False))
        if op == "token_inspect":
            return ok(inspect_token_value(data.strip())) if data.strip() else {"error": "token_inspect 需要非空 data"}
        if op == "xor_keystream":
            cipher_in = (args["cipher_b64"] if isinstance(args.get("cipher_b64"), str) and args["cipher_b64"].strip() else data).strip()
            known_p, target_p = args.get("known_plain"), args.get("target_plain")
            if not cipher_in or not isinstance(known_p, str) or not known_p or (target_p is not None and not isinstance(target_p, str)):
                return {"error": "xor_keystream 需要 cipher_b64（或 data）" if not cipher_in else ("xor_keystream 需要非空字符串 known_plain" if (not isinstance(known_p, str) or not known_p) else "target_plain 必须是字符串")}
            res = _xor_keystream_op(cipher_in, known_p, target_p)
            return res if "error" in res else ok(res)
        if op == "xml_entity_fill":
            xml_in, ent_uri = (args["skeleton_xml"] if isinstance(args.get("skeleton_xml"), str) and args["skeleton_xml"].strip() else data).strip(), args.get("entity_uri")
            if not xml_in or (ent_uri is not None and not isinstance(ent_uri, str)):
                return {"error": "xml_entity_fill 需要 skeleton_xml（或 data）" if not xml_in else "entity_uri 必须是字符串"}
            res = _xml_entity_fill_op(xml_in, ent_uri or "file:///etc/passwd")
            return res if "error" in res else ok(res)
        return {"error": f"未知操作: {op[:40]}"}
    except (binascii.Error, ValueError, json.JSONDecodeError) as e:
        label = "JSON 解析失败" if op == "json_min" else ("hex 解码失败" if op == "hex_dec" else "base64 解码失败")
        return {"error": f"{label}: {str(e)[:80]}"}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:120]}"}


SPECS = [SPEC]
HANDLERS = {"compute": compute}
