#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_python 与 run_verify_script：子进程隔离与作用域/速率受控的代码执行器。"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time

import audit as _audit
import guard as _guard
import parsers as _parsers

DEFAULT_TIMEOUT = 8
MAX_TIMEOUT = 30
MAX_OUTPUT = 1800          # 小于 parsers.compact() 的 2400 总预算

# 注入用户代码前的网络禁用 prelude，拦截 socket 操作。
_PRELUDE = textwrap.dedent('''
    # === run_python：网络已禁用（安全边界，勿改） ===
    import socket as _sock

    class _NetBlocked(RuntimeError):
        pass

    def _msg(*_a, **_k):
        raise _NetBlocked(
            "网络访问在 run_python 中被禁用。"
            "要访问目标请改用 http_request 工具 —— 它受作用域检查约束。"
        )

    # ★ 只瘫「连接」，不替换 socket 类本身。
    #   早先试过 `socket.socket = _msg`，结果打断 stdlib 的
    #   `class SSLSocket(socket)` —— import ssl 直接炸成 TypeError，
    #   拦截是拦住了，但报错信息让模型完全看不懂发生了什么。
    #   保持类不变、只毒化 connect，既拦得住又报得清。
    _sock.socket.connect = _msg
    _sock.socket.connect_ex = _msg
    _sock.create_connection = _msg
    # === prelude 结束 ===
''')


PYTHON_SPEC = {
    "type": "function",
    "function": {
        "name": "run_python",
        "description": (
            "在本机执行一小段 Python 代码并返回 stdout。用于**本地计算**："
            "算 HMAC/JWT 签名、base64/URL 编码、哈希、构造 payload、解析格式化数据等。"
            "**网络被禁用** —— 要访问目标请用 http_request。"
            "无第三方库保证（标准库可用）。超时 8 秒、输出上限 1800 字符。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": ("要执行的 Python 源码。用 print() 输出结果 —— "
                                    "不 print 就没有返回值。"),
                },
                "timeout": {
                    "type": "integer",
                    "description": "超时秒数（默认 8，上限 30）",
                },
            },
            "required": ["code"],
        },
    },
}


def enabled() -> bool:
    """是否需要显式开启（默认关）。"""
    return os.environ.get("FX_ALLOW_EXEC") == "1"


def _clip(s: str, n: int) -> str:
    s = s or ""
    return s if len(s) <= n else s[:n] + "…[TRUNCATED]"


def run_python(args: dict) -> dict:
    """执行用户代码。**永不抛异常** —— 失败一律返回 {"error": ...}。"""
    if not enabled():
        return {"error": "run_python 未启用（需设置 FX_ALLOW_EXEC=1）"}

    if not isinstance(args, dict):
        return {"error": "参数必须是对象"}

    code = args.get("code")
    if not isinstance(code, str) or not code.strip():
        return {"error": "code 必须是非空字符串"}
    if len(code) > 8000:
        return {"error": f"代码过长（{len(code)} > 8000 字符）"}

    tmo = args.get("timeout", DEFAULT_TIMEOUT)
    if isinstance(tmo, bool) or not isinstance(tmo, int):
        return {"error": "timeout 必须是整数"}
    tmo = max(1, min(tmo, MAX_TIMEOUT))

    tmpdir = tempfile.mkdtemp(prefix="rpy_")
    path = os.path.join(tmpdir, "snippet.py")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(_PRELUDE)
            f.write("\n")
            f.write(code)
            f.write("\n")

        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": tmpdir,
            "TMPDIR": tmpdir,
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            # 不透传 FX_* 与代理变量，避免向用户代码泄露作业配置
        }

        proc = subprocess.run(
            [sys.executable, "-I", "-S", path],
            cwd=tmpdir, env=env, timeout=tmo,
            capture_output=True,
        )
        out = proc.stdout.decode("utf-8", "replace")
        err = proc.stderr.decode("utf-8", "replace")

        res = {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": _clip(out, MAX_OUTPUT),
        }
        if err.strip():
            # 将网络禁用异常转为可操作提示
            if "_NetBlocked" in err or "网络访问在 run_python 中被禁用" in err:
                res["error"] = ("代码尝试访问网络，被安全边界拦截。"
                                "请改用 http_request 工具（它受作用域检查约束）。")
            else:
                res["stderr"] = _clip(err, MAX_OUTPUT)
        if not res.get("stdout") and not res.get("stderr") and proc.returncode == 0:
            res["note"] = "代码没有输出。用 print() 才能看到结果。"
        return res

    except subprocess.TimeoutExpired:
        return {"error": f"执行超时（>{tmo}s），已终止"}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:150]}"}
    finally:
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass


# 受作用域与速率限制的验证脚本执行器
DEFAULT_VERIFY_TIMEOUT = 15
MAX_VERIFY_TIMEOUT = 30
MAX_VERIFY_REQUESTS = 60
FOCUS_EXTRACTION_MAX_VERIFY_REQUESTS = 96
HARD_MAX_VERIFY_REQUESTS = 100
import copy as _copy_mod
MAX_VERIFY_RPS = 20.0
_DEFAULT_CTF_FLAG_RE = _parsers.DEFAULT_CTF_FLAG_SHAPE_PATTERN

VERIFY_SCRIPT_SPEC = {
    "type": "function",
    "function": {
        "name": "run_verify_script",
        "description": (
            "在受作用域与速率硬约束的隔离沙箱中执行一段 Python 验证脚本（仅限授权焦点深挖任务）。"
            "脚本内可直接使用已注入的受控客户端 client（client.get / client.post / client.request，支持 headers=/cookies=/params=/data=/json=/files=）、"
            "http_get / http_post / timed_get / diff_responses / xor_forge / bisect_ascii / jwt_encode_hs256 / jwt_decode / "
            "b64u_encode / b64u_decode。"
            "client.get/post 返回响应字典 r（支持 r['status']/r.status_code、r['body']/r.text、r['headers']、r.cookies，勿做元组解包），"
            "post/put 支持 data=/json=/files=（标准 multipart 文件上传）；"
            "client.cookies 元素支持 c.name/c.value（或用 client.cookie_dict() / client.get_cookie(name) 取当前 Cookie）。"
            "严禁导入 os/sys/subprocess/socket/requests/urllib.request/http.client 或调用 open/eval/exec。"
            "所有外发请求强制校验同源 scope 与速率上限，并自动写入标准审计日志。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "要执行的 Python 验证脚本源码（用 print() 输出关键结论与差分观察）。",
                },
                "timeout": {
                    "type": "integer",
                    "description": "超时秒数（默认 15，上限 30）。",
                },
                "purpose": {
                    "type": "string",
                    "description": "本次脚本验证的简要目标说明。",
                },
            },
            "required": ["code"],
        },
    },
}


def get_verify_script_spec(profile: str | None = None) -> dict:
    """按运行档位返回验证脚本工具定义：默认纯黑盒不含 CTF helper 描述；仅 CTF 档追加 flag_matched。"""
    spec = _copy_mod.deepcopy(VERIFY_SCRIPT_SPEC)
    if _parsers.is_ctf_profile(profile):
        desc = spec["function"]["description"]
        spec["function"]["description"] = desc.replace(
            "b64u_encode / b64u_decode。",
            "b64u_encode / b64u_decode / flag_matched。",
            1,
        )
    return spec


def verify_script_enabled(*, explicit_allow: bool = False) -> bool:
    """FX_ALLOW_VERIFY_SCRIPT=='0' 时恒 False；=='1' 时 True；否则取决于 explicit_allow。"""
    raw = os.environ.get("FX_ALLOW_VERIFY_SCRIPT")
    if raw is not None:
        val = raw.strip()
        if val == "0":
            return False
        if val == "1":
            return True
    return bool(explicit_allow)


_VERIFY_RUNNER_TEMPLATE = textwrap.dedent('''\
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import base64, builtins as _builtins, collections, hashlib, hmac, http.client
import importlib.util, json as _json_mod, os, re, socket, ssl, threading, time, urllib.parse

_POLICY_PATH = __POLICY_PATH__
_GUARD_PATH = __GUARD_PATH__

class _ScopeBlocked(RuntimeError): pass
class _RateLimitBlocked(RuntimeError): pass

def _load_guard():
    spec = importlib.util.spec_from_file_location('_parallax_guard', _GUARD_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def _unlink_quiet(p):
    try: os.unlink(p)
    except OSError: pass

def _main():
    with open(_POLICY_PATH, encoding='utf-8') as _pf:
        policy = _json_mod.load(_pf)
    _unlink_quiet(_POLICY_PATH)
    user_code_path = policy['user_code_path']
    with open(user_code_path, encoding='utf-8') as _uf:
        user_code = _uf.read()
    _unlink_quiet(user_code_path)

    _g = _load_guard()
    _scope_kw = {
        'scope_hosts': list(policy.get('scope_hosts') or []),
        'scope_ports': list(policy.get('scope_ports') or []),
        'wildcard': bool(policy.get('scope_wildcard', False)),
        'oob_endpoint': tuple(policy['oob_endpoint']) if isinstance(policy.get('oob_endpoint'), list) and len(policy['oob_endpoint']) == 2 else None,
    }
    auth_identity = str(policy.get('identity_id') or 'anonymous')
    target_origin = _g._canonical_origin(policy.get('target_origin') or '')
    auth_headers = dict(policy.get('auth_headers') or {})
    auth_cookies = list(policy.get('auth_cookies') or [])
    profile = str(policy.get('profile') or 'blackbox').lower()
    flag_regex = policy.get('flag_regex') or ''
    task_method = str(policy.get('task_method') or '').strip().upper()
    write_gate_error = str(policy.get('write_gate_error') or '').strip()
    allow_state_probe = policy.get('allow_state_probe')
    auto_form_ct = bool(policy.get('auto_form_ct', True))
    client_compat = bool(policy.get('client_compat', True))

    def _infer_body_ct(raw_s):
        if not isinstance(raw_s, str):
            return ''
        s = raw_s.strip()
        if not s:
            return ''
        if (s.startswith('{') and s.endswith('}')) or (s.startswith('[') and s.endswith(']')):
            try:
                _json_mod.loads(s)
                return 'application/json'
            except (TypeError, ValueError):
                pass
        if (
            s.startswith('<?xml')
            or s.startswith('<!DOCTYPE')
            or (s.startswith('<') and s.endswith('>') and bool(re.match(r'^<[A-Za-z_][\\w:.-]*(?:\\s|>|/)', s)))
        ):
            return 'application/xml'
        return 'application/x-www-form-urlencoded'

    events_path, blocked_path = policy['events_path'], policy['blocked_path']

    _lock = threading.RLock()
    _resolved_allowed = set()
    _http_state = threading.local()

    def _record_blocked(reason, detail=''):
        with _lock, open(blocked_path, 'a', encoding='utf-8') as bf:
            bf.write(_json_mod.dumps({'reason': str(reason), 'detail': str(detail)[:200]}, ensure_ascii=False) + '\\n')

    _smooth_rps = bool(policy.get('smooth_rps', True))
    _script_deadline = time.monotonic() + float(policy.get('timeout_sec') or 15.0)

    class _RateGuard:
        def __init__(self, max_req, rps, *, smooth_rps=True, deadline=None):
            self.max_req = max(1, min(100, int(max_req)))
            self.rps = max(1.0, min(20.0, float(rps)))
            self.smooth_rps = bool(smooth_rps)
            self.deadline = float(deadline) if deadline is not None else (time.monotonic() + 15.0)
            self.total = 0
            self.window = collections.deque()
        def consume(self):
            while True:
                wait_s = 0.0
                with _lock:
                    now = time.monotonic()
                    while self.window and (now - self.window[0]) >= 1.0:
                        self.window.popleft()
                    if self.total >= self.max_req:
                        _record_blocked('max_requests_exceeded', f'{self.total}>={self.max_req}')
                        raise _RateLimitBlocked('max_requests_exceeded')
                    if len(self.window) >= int(self.rps):
                        if not self.smooth_rps:
                            _record_blocked('rate_limit_exceeded', f'{len(self.window)}>={int(self.rps)}/s')
                            raise _RateLimitBlocked('rate_limit_exceeded')
                        wait_s = max(0.005, 1.0 - (now - self.window[0]) + 0.005)
                        if (self.deadline - now) <= (wait_s + 0.05):
                            _record_blocked('rate_limit_exceeded', f'{len(self.window)}>={int(self.rps)}/s')
                            raise _RateLimitBlocked('rate_limit_exceeded')
                    else:
                        self.total += 1
                        self.window.append(now)
                        return
                if wait_s > 0:
                    time.sleep(wait_s)

    _rate_guard = _RateGuard(
        int(policy.get('max_requests') or 60),
        float(policy.get('max_rps') or 10.0),
        smooth_rps=_smooth_rps,
        deadline=_script_deadline,
    )
    _orig_getaddrinfo, _orig_create_conn = socket.getaddrinfo, socket.create_connection
    _orig_connect, _orig_connect_ex, _orig_sendto = socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto

    def _check_sock(host, port, *, allow_resolved=False):
        ok, reason = _g.check_scope_host_port(host, port, **_scope_kw)
        if ok:
            return True
        if allow_resolved and reason != 'self_service_port_blocked' and port is not None:
            try:
                nh, pi = _g._norm_host_token(str(host or '')), int(port)
                if nh and (nh, pi) in _resolved_allowed:
                    return True
            except (TypeError, ValueError):
                pass
        _record_blocked(reason, f'{host}:{port}')
        raise _ScopeBlocked(f'{reason}: {host}:{port}')

    def _hook_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        h_str = host.decode('utf-8', 'ignore') if isinstance(host, bytes) else str(host or '')
        p_val = None
        if isinstance(port, int) and not isinstance(port, bool):
            p_val = port or None
        elif isinstance(port, (str, bytes)):
            ps = port.decode('utf-8', 'ignore') if isinstance(port, bytes) else port
            if ps.isdigit() and int(ps) != 0:
                p_val = int(ps)
        _check_sock(h_str, p_val, allow_resolved=False)
        res = _orig_getaddrinfo(host, port, family, type, proto, flags)
        for _f, _t, _p, _c, sa in res:
            if isinstance(sa, tuple) and len(sa) >= 2:
                rh = _g._norm_host_token(str(sa[0] or ''))
                try: rp = int(sa[1])
                except (TypeError, ValueError): continue
                if _g._is_loopback_or_wildcard_host(rh) and rp in _g.DEFAULT_SELF_SERVICE_PORTS:
                    _record_blocked('self_service_port_blocked', f'{rh}:{rp}')
                    raise _ScopeBlocked(f'self_service_port_blocked: {rh}:{rp}')
                if rh and 1 <= rp <= 65535:
                    _resolved_allowed.add((rh, rp))
        return res

    def _guard_addr(address, err_code):
        if not isinstance(address, tuple) or len(address) < 2:
            _record_blocked(err_code, str(address))
            raise _ScopeBlocked(err_code)
        _check_sock(str(address[0] or ''), address[1], allow_resolved=True)
        if not getattr(_http_state, 'active', False):
            _rate_guard.consume()

    def _hook_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, *a, **kw):
        _guard_addr(address, 'invalid_host_or_port')
        return _orig_create_conn(address, timeout=timeout, source_address=source_address, *a, **kw)

    socket.getaddrinfo = _hook_getaddrinfo
    socket.create_connection = _hook_create_connection
    socket.socket.connect = lambda self, addr: (_guard_addr(addr, 'non_ip_socket_blocked'), _orig_connect(self, addr))[1]
    socket.socket.connect_ex = lambda self, addr: (_guard_addr(addr, 'non_ip_socket_blocked'), _orig_connect_ex(self, addr))[1]
    socket.socket.sendto = lambda self, data, *a: (_guard_addr(a[-1], 'non_ip_socket_blocked') if a else None, _orig_sendto(self, data, *a))[1]

    class _CookieEntry(dict):
        @property
        def name(self): return self.get('name', '')
        @property
        def value(self): return self.get('value', '')
        @property
        def domain(self): return self.get('domain', '')
        @property
        def path(self): return self.get('path', '/')
        @property
        def origin(self): return self.get('origin', '')
        @property
        def secure(self): return bool(self.get('secure', False))

    class _ControlledClient:
        def __init__(self):
            self.cookies, self.origin = [], target_origin
            if target_origin and auth_cookies:
                for ck in auth_cookies:
                    if isinstance(ck, dict) and ck.get('name') and ck.get('value') is not None:
                        self._upsert_cookie(
                            origin=_g._canonical_origin(ck.get('origin') or '') or target_origin,
                            domain=str(ck.get('domain') or '').strip().lower(),
                            path=str(ck.get('path') or '/') or '/',
                            name=str(ck['name']), value=str(ck['value']), secure=bool(ck.get('secure')),
                        )

        def _upsert_cookie(self, *, origin, domain, path, name, value, secure):
            cpath = path if str(path).startswith('/') else '/'
            cdom = str(domain or '').strip().lower().lstrip('.')
            for ex in self.cookies:
                if (ex['origin'], ex['domain'], ex['path'], ex['name']) == (origin, cdom, cpath, name):
                    ex['value'], ex['secure'] = value, bool(secure)
                    return
            raw_ck = {'origin': origin, 'domain': cdom, 'path': cpath, 'name': name, 'value': value, 'secure': bool(secure)}
            self.cookies.append(_CookieEntry(raw_ck) if client_compat else raw_ck)

        def cookie_dict(self, origin=None):
            eff_orig = _g._canonical_origin(origin) if origin else self.origin
            return {c['name']: c['value'] for c in self.cookies if not eff_orig or c.get('origin') == eff_orig}

        def get_cookie(self, name, origin=None):
            return self.cookie_dict(origin=origin).get(str(name or ''))

        @staticmethod
        def _cookie_path_matches(req_path, cpath):
            rp, cp = req_path or '/', cpath or '/'
            return rp == cp or rp.startswith(cp if cp.endswith('/') else cp + '/')

        def _store_set_cookies(self, origin, cur_host, header_vals, req_path='/'):
            if not origin or not header_vals:
                return
            ddir = (req_path or '/').rsplit('/', 1)[0] or '/'
            default_dir = ddir if ddir.startswith('/') else '/' + ddir
            norm_host = _g._norm_host_token(str(cur_host or ''))
            for raw in header_vals:
                segs = [s.strip() for s in str(raw).split(';') if s.strip()]
                if not segs or '=' not in segs[0]:
                    continue
                k, v = segs[0].split('=', 1)
                k = k.strip()
                if not k:
                    continue
                cpath, cdom, csec = default_dir, '', False
                for attr in segs[1:]:
                    if '=' in attr:
                        ak, av = [x.strip() for x in attr.split('=', 1)]
                        if ak.lower() == 'path' and av.startswith('/'): cpath = av
                        elif ak.lower() == 'domain' and av: cdom = av.lstrip('.').lower()
                    elif attr.lower() == 'secure':
                        csec = True
                if cdom and norm_host and not (norm_host == cdom or norm_host.endswith('.' + cdom)):
                    continue
                self._upsert_cookie(origin=origin, domain=cdom, path=cpath, name=k, value=v.strip(), secure=csec)

        def _encode_multipart(self, files, data=None):
            def _clean_disp(val):
                return str(val if val is not None else '').replace('\\r', '').replace('\\n', '').replace('"', '\\\\"')
            def _clean_hdr_val(val):
                return str(val if val is not None else '').replace('\\r', '').replace('\\n', '').strip()
            def _to_bytes(val):
                if isinstance(val, (bytes, bytearray)):
                    return bytes(val)
                if hasattr(val, 'read') and callable(val.read):
                    raw_v = val.read()
                    return bytes(raw_v) if isinstance(raw_v, (bytes, bytearray)) else str(raw_v).encode('utf-8')
                if isinstance(val, str):
                    return val.encode('utf-8')
                raise TypeError(f'unsupported multipart content type: {type(val).__name__}')

            if isinstance(files, dict):
                file_items = list(files.items())
            elif isinstance(files, (list, tuple)):
                file_items = []
                for pair in files:
                    if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                        raise TypeError('files sequence items must be (field_name, file_spec) pairs')
                    file_items.append((pair[0], pair[1]))
            else:
                raise TypeError(f'files must be a dict or list of pairs, got {type(files).__name__}')

            boundary = 'parallax-' + os.urandom(12).hex()
            chunks = []
            if data is not None:
                data_items = list(data.items()) if isinstance(data, dict) else (list(data) if isinstance(data, (list, tuple)) else [])
                for dk, dv in data_items:
                    vals = dv if isinstance(dv, (list, tuple)) else [dv]
                    for item_v in vals:
                        chunks.append(
                            f'--{boundary}\\r\\n'
                            f'Content-Disposition: form-data; name="{_clean_disp(dk)}"\\r\\n\\r\\n'.encode('utf-8')
                            + (b'' if item_v is None else str(item_v).encode('utf-8'))
                            + b'\\r\\n'
                        )
            for fk, spec in file_items:
                fname = str(fk)
                fctype = ''
                custom_part_hdrs = {}
                if isinstance(spec, (tuple, list)):
                    if len(spec) == 2:
                        fname, fcontent = str(spec[0]), _to_bytes(spec[1])
                    elif len(spec) == 3:
                        fname, fcontent, fctype = str(spec[0]), _to_bytes(spec[1]), _clean_hdr_val(spec[2])
                    elif len(spec) == 4:
                        fname, fcontent, fctype = str(spec[0]), _to_bytes(spec[1]), _clean_hdr_val(spec[2])
                        if isinstance(spec[3], dict):
                            custom_part_hdrs = spec[3]
                    else:
                        raise ValueError('files tuple must have 2, 3, or 4 elements')
                else:
                    fcontent = _to_bytes(spec)
                hdr_lines = [
                    f'--{boundary}',
                    f'Content-Disposition: form-data; name="{_clean_disp(fk)}"; filename="{_clean_disp(fname)}"',
                ]
                if fctype:
                    hdr_lines.append(f'Content-Type: {fctype}')
                for phk, phv in custom_part_hdrs.items():
                    ck = _clean_hdr_val(phk)
                    if ck and ck.lower() not in ('content-disposition', 'content-type'):
                        hdr_lines.append(f'{ck}: {_clean_hdr_val(phv)}')
                chunks.append(('\\r\\n'.join(hdr_lines) + '\\r\\n\\r\\n').encode('utf-8') + fcontent + b'\\r\\n')
            chunks.append(f'--{boundary}--\\r\\n'.encode('utf-8'))
            return b''.join(chunks), f'multipart/form-data; boundary={boundary}'

        def request(self, method, url, *, headers=None, cookies=None, params=None, data=None, files=None, json_body=None, json=None, timeout=10.0, allow_redirects=True, max_redirects=5):
            meth, u = str(method or 'GET').strip().upper(), str(url or '').strip()
            _RO, _WR = ('GET', 'HEAD', 'OPTIONS'), ('POST', 'PUT', 'DELETE', 'PATCH')
            if meth not in _RO + _WR:
                _record_blocked('unsupported_http_method', f'{meth} {u}')
                raise _ScopeBlocked(f'unsupported_http_method: {meth}')
            if task_method:
                if task_method in _RO + ('VIEW',) and meth not in _RO:
                    _record_blocked('method_not_allowed_for_readonly_task', f'{task_method}->{meth} {u}')
                    raise _ScopeBlocked(f'method_not_allowed_for_readonly_task: {meth}')
                if task_method in _WR and meth in _WR and meth != task_method:
                    _record_blocked('method_not_allowed_for_write_task', f'{task_method}->{meth} {u}')
                    raise _ScopeBlocked(f'method_not_allowed_for_write_task: {meth}')
            if meth not in _RO:
                if write_gate_error:
                    _record_blocked(write_gate_error, f'{meth} {u}')
                    raise _ScopeBlocked(f'{write_gate_error}: {meth}')
                if meth in ('PUT', 'DELETE', 'PATCH') and allow_state_probe is False:
                    _record_blocked('state_change_probe_disabled', f'{meth} {u}')
                    raise _ScopeBlocked(f'state_change_probe_disabled: {meth}')
            if u.startswith('/') and target_origin:
                u = target_origin + u
            if params and isinstance(params, dict):
                sp0 = urllib.parse.urlsplit(u)
                q0 = urllib.parse.parse_qsl(sp0.query, keep_blank_values=True) + [(str(pk), '' if pv is None else str(pv)) for pk, pv in params.items()]
                u = urllib.parse.urlunsplit(sp0._replace(query=urllib.parse.urlencode(q0)))

            payload_obj = json_body if json_body is not None else json
            body_bytes, extra_hdrs = None, {}
            if files is not None:
                body_bytes, mp_ct = self._encode_multipart(files, data=data)
                extra_hdrs['Content-Type'] = mp_ct
            elif payload_obj is not None:
                body_bytes = _json_mod.dumps(payload_obj, ensure_ascii=False).encode('utf-8')
                extra_hdrs['Content-Type'] = 'application/json'
            elif data is not None:
                if isinstance(data, dict):
                    body_bytes = urllib.parse.urlencode({str(k): '' if v is None else str(v) for k, v in data.items()}).encode('utf-8')
                    extra_hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
                elif isinstance(data, bytes):
                    body_bytes = data
                else:
                    data_s = str(data)
                    body_bytes = data_s.encode('utf-8')
                    if auto_form_ct and data_s.strip():
                        inferred_ct = _infer_body_ct(data_s)
                        if inferred_ct:
                            extra_hdrs['Content-Type'] = inferred_ct

            caller_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
            if isinstance(cookies, dict) and cookies:
                ck_pairs = [
                    f"{str(ck).replace(';', '').strip()}={str('' if cv is None else cv).replace(';', '').replace('\\r', '').replace('\\n', '').strip()}"
                    for ck, cv in cookies.items()
                    if str(ck).replace(';', '').strip()
                ]
                if ck_pairs:
                    ex_ck_key = next((k for k in caller_hdrs if k.lower() == 'cookie'), None)
                    ck_joined = '; '.join(ck_pairs)
                    if ex_ck_key:
                        caller_hdrs[ex_ck_key] = f"{caller_hdrs[ex_ck_key]}; {ck_joined}" if caller_hdrs[ex_ck_key] else ck_joined
                    else:
                        caller_hdrs['Cookie'] = ck_joined
            cur_url, cur_method = u, meth
            prev_origin = _g._canonical_origin(cur_url)
            tmo = max(1.0, min(20.0, float(timeout or 10.0)))

            def _set_hdr(dst, hk, hv):
                kl = str(hk).lower()
                for ok_k in [k for k in dst if k.lower() == kl]: del dst[ok_k]
                dst[str(hk)] = str(hv)

            for hop in range(max(0, int(max_redirects)) + 1):
                ok, reason = _g.check_scope_url(cur_url, **_scope_kw)
                if not ok:
                    _record_blocked(reason if hop == 0 else f'redirect_{reason}', cur_url)
                    raise _ScopeBlocked(f'{reason}: {cur_url}')
                _rate_guard.consume()
                cur_origin = _g._canonical_origin(cur_url)
                sp = urllib.parse.urlsplit(cur_url)
                req_path_only, is_https = (sp.path or '/'), (sp.scheme.lower() == 'https')
                sent_target_auth = bool(target_origin and cur_origin == target_origin)
                eff_identity = auth_identity if sent_target_auth else 'anonymous'
                hop_hdrs = {'User-Agent': 'PARALLAX/1.1 (+authorized-verify-script)'}
                for hk, hv in extra_hdrs.items(): _set_hdr(hop_hdrs, hk, hv)
                if sent_target_auth:
                    for hk, hv in auth_headers.items():
                        if str(hk).lower() != 'host': _set_hdr(hop_hdrs, hk, hv)
                if hop > 0 and cur_origin != prev_origin:
                    caller_hdrs = {hk: hv for hk, hv in caller_hdrs.items() if hk.lower() in ('accept', 'accept-language', 'user-agent')}
                for hk, hv in caller_hdrs.items():
                    if hk.lower() != 'host': _set_hdr(hop_hdrs, hk, hv)
                m_cks = [c for c in self.cookies if c['origin'] == cur_origin and (not c['secure'] or is_https) and self._cookie_path_matches(req_path_only, c['path'])]
                if m_cks:
                    ex_ck = next((k for k in hop_hdrs if k.lower() == 'cookie'), None)
                    if ex_ck:
                        explicit_names = {
                            p.split('=', 1)[0].strip().lower()
                            for p in str(hop_hdrs[ex_ck] or '').split(';')
                            if '=' in p and p.split('=', 1)[0].strip()
                        }
                        rem_cks = [c for c in m_cks if str(c['name']).strip().lower() not in explicit_names]
                        c_str = '; '.join(f"{c['name']}={c['value']}" for c in rem_cks)
                        hop_hdrs[ex_ck] = (hop_hdrs[ex_ck] + '; ' + c_str) if c_str else hop_hdrs[ex_ck]
                    else:
                        hop_hdrs['Cookie'] = '; '.join(f"{c['name']}={c['value']}" for c in m_cks)

                host, port = sp.hostname, (sp.port or (443 if is_https else 80))
                path_q = req_path_only + ('?' + sp.query if sp.query else '')
                if getattr(self, '_pace_delay', 0.0) > 0:
                    time.sleep(min(0.5, float(self._pace_delay)))
                t0, _http_state.active, conn = time.monotonic(), True, None
                try:
                    conn = (http.client.HTTPSConnection(host, port, timeout=tmo, context=ssl._create_unverified_context())
                            if is_https else http.client.HTTPConnection(host, port, timeout=tmo))
                    conn.request(cur_method, path_q, body=body_bytes, headers=hop_hdrs)
                    resp = conn.getresponse()
                    raw, status, hdr_pairs = resp.read(262144), int(resp.status), resp.getheaders()
                    set_cookies = resp.headers.get_all('Set-Cookie') or []
                finally:
                    _http_state.active = False
                    if conn is not None:
                        try: conn.close()
                        except Exception: pass
                if status == 429:
                    self._pace_delay = 0.25
                    ra_map = {str(k).lower(): str(v).strip() for k, v in hdr_pairs}
                    ra_s = ra_map.get('retry-after', '')
                    wait_ra = min(3.0, float(ra_s)) if ra_s.isdigit() else 0.5
                    if cur_method in ('GET', 'HEAD', 'OPTIONS') and wait_ra > 0:
                        time.sleep(wait_ra)
                        _rate_guard.consume()
                        _http_state.active, conn2 = True, None
                        try:
                            conn2 = (http.client.HTTPSConnection(host, port, timeout=tmo, context=ssl._create_unverified_context())
                                     if is_https else http.client.HTTPConnection(host, port, timeout=tmo))
                            conn2.request(cur_method, path_q, body=body_bytes, headers=hop_hdrs)
                            resp2 = conn2.getresponse()
                            raw, status, hdr_pairs = resp2.read(262144), int(resp2.status), resp2.getheaders()
                            set_cookies = resp2.headers.get_all('Set-Cookie') or []
                        finally:
                            _http_state.active = False
                            if conn2 is not None:
                                try: conn2.close()
                                except Exception: pass
                dt = round(time.monotonic() - t0, 4)
                self._store_set_cookies(cur_origin, host, set_cookies, req_path_only)
                resp_hdrs = {str(k).lower(): str(v) for k, v in hdr_pairs}
                ctype, body_text = resp_hdrs.get('content-type', ''), raw.decode('utf-8', 'replace')
                try: jdata = _json_mod.loads(body_text) if body_text.lstrip()[:1] in ('{', '[') else None
                except Exception: jdata = None

                low_hop = {str(k).lower(): str(v) for k, v in hop_hdrs.items()}
                _ap = {'has_authorization': False, 'scheme': None, 'has_cookie': False, 'cookie_count': 0}
                if eff_identity != 'anonymous':
                    _auth_v = low_hop.get('authorization', '').strip()
                    _key_v = (low_hop.get('x-api-key') or low_hop.get('x-auth-token') or '').strip()
                    _ck_v = low_hop.get('cookie', '')
                    if _auth_v:
                        _ap.update(has_authorization=True, scheme={'bearer': 'Bearer', 'basic': 'Basic'}.get(_auth_v.split(None, 1)[0].lower(), 'other'))
                    elif _key_v:
                        _ap.update(has_authorization=True, scheme='api-key')
                    _ap.update(cookie_count=sum(1 for p in _ck_v.split(';') if '=' in p), has_cookie=bool(_ck_v.strip()))

                _ev_max = 8192
                if len(body_text) <= _ev_max:
                    _ev_slice = body_text
                else:
                    _m_trunc, _m_omit = '…[TRUNCATED]', '…[OMITTED]…'
                    _hl = _ev_max - len(_m_trunc)
                    _ev_slice = body_text[:_hl] + _m_trunc
                    if profile == 'ctf':
                        _pat = flag_regex or r'(?i)(?<![a-z0-9_.])(?:[a-z0-9_]{0,16}flag|ctf[a-z0-9_]{0,12})\\{[^}\\r\\n]{4,128}\\}'
                        try:
                            _rx = re.compile(_pat)
                            _sc_s = max(0, _hl - 80)
                            _fm = _rx.search(body_text[_sc_s:])
                            if _fm and (_sc_s + _fm.end()) > _hl:
                                _as, _ae = _sc_s + _fm.start(), _sc_s + _fm.end()
                                _win = body_text[max(0, _as - 120):min(len(body_text), _ae + 120)]
                                _kh = _ev_max - len(_m_omit) - len(_win) - len(_m_trunc)
                                if _kh >= 64:
                                    _ev_slice = body_text[:_kh] + _m_omit + _win + _m_trunc
                        except re.error:
                            pass
                ev_rec = {
                    'method': cur_method, 'url': cur_url, 'final_url': cur_url, 'status': status,
                    'length': len(raw), 'content_type': ctype, 'seconds': dt, 'ok': status < 500, 'identity_used': eff_identity,
                    'auth_presented': _ap, 'req_body': (body_bytes[:2048].decode('utf-8', 'replace') if body_bytes else ''),
                    'headers': {str(k).lower(): str(v)[:256] for k, v in list(resp_hdrs.items())[:24]},
                    'body_head': body_text[:180], 'evidence_body': _ev_slice,
                }
                with open(events_path, 'a', encoding='utf-8') as ef:
                    ef.write(_json_mod.dumps(ev_rec, ensure_ascii=False) + '\\n')

                if allow_redirects and status in (301, 302, 303, 307, 308) and hop < max_redirects:
                    loc = next((hv for hk, hv in hdr_pairs if str(hk).lower() == 'location'), None)
                    if loc:
                        nxt = urllib.parse.urljoin(cur_url, loc)
                        nxt_origin = _g._canonical_origin(nxt)
                        if status == 303 or (status in (301, 302) and cur_method == 'POST'):
                            cur_method, body_bytes = 'GET', None
                            extra_hdrs.pop('Content-Type', None)
                        if body_bytes is not None and nxt_origin and nxt_origin != cur_origin:
                            _record_blocked('cross_origin_redirect_body_blocked', nxt)
                            raise _ScopeBlocked(f'cross_origin_redirect_body_blocked: {nxt}')
                        prev_origin, cur_url = cur_origin, nxt
                        continue
                hop_cookies = {}
                for _sc in set_cookies:
                    _first = str(_sc or '').split(';', 1)[0].strip()
                    if '=' in _first:
                        _ck_n, _ck_v = _first.split('=', 1)
                        if _ck_n.strip():
                            hop_cookies[_ck_n.strip()] = _ck_v.strip()

                class _RespDict(dict):
                    @property
                    def status_code(self): return dict.__getitem__(self, 'status')
                    @property
                    def status(self):
                        if not client_compat:
                            raise AttributeError("'_RespDict' object has no attribute 'status'")
                        return dict.__getitem__(self, 'status')
                    @property
                    def text(self): return dict.__getitem__(self, 'body')
                    @property
                    def body(self):
                        if not client_compat:
                            raise AttributeError("'_RespDict' object has no attribute 'body'")
                        return dict.__getitem__(self, 'body')
                    @property
                    def content(self): return str(dict.__getitem__(self, 'body') or '').encode('utf-8', 'replace')
                    @property
                    def headers(self): return dict.__getitem__(self, 'headers')
                    @property
                    def cookies(self): return dict.get(self, 'cookies') or {}
                    @property
                    def url(self): return dict.__getitem__(self, 'final_url')
                    def json(self):
                        return self['json'] if dict.get(self, 'json') is not None else _json_mod.loads(dict.__getitem__(self, 'body'))
                    def __getitem__(self, key):
                        if client_compat and key == 'text' and not dict.__contains__(self, 'text'):
                            return dict.__getitem__(self, 'body')
                        if client_compat and key == 'status_code' and not dict.__contains__(self, 'status_code'):
                            return dict.__getitem__(self, 'status')
                        return dict.__getitem__(self, key)
                    def get(self, key, default=None):
                        if client_compat and key == 'text' and not dict.__contains__(self, 'text'):
                            return dict.get(self, 'body', default)
                        if client_compat and key == 'status_code' and not dict.__contains__(self, 'status_code'):
                            return dict.get(self, 'status', default)
                        return dict.get(self, key, default)

                return _RespDict({'status': status, 'url': cur_url, 'final_url': cur_url, 'headers': resp_hdrs,
                        'cookies': hop_cookies, 'body': body_text, 'length': len(raw), 'content_type': ctype, 'elapsed': dt, 'json': jdata})
            raise RuntimeError('too many redirects')

        def get(self, url, **kw): return self.request('GET', url, **kw)
        def post(self, url, data=None, **kw):
            if data is not None and 'data' not in kw: kw['data'] = data
            return self.request('POST', url, **kw)
        def put(self, url, data=None, **kw):
            if data is not None and 'data' not in kw: kw['data'] = data
            return self.request('PUT', url, **kw)
        def delete(self, url, **kw): return self.request('DELETE', url, **kw)
        def head(self, url, **kw): return self.request('HEAD', url, **kw)
        def options(self, url, **kw): return self.request('OPTIONS', url, **kw)

    client = _ControlledClient()

    def timed_get(url, **kw):
        t0 = time.monotonic()
        return client.get(url, **kw), round(time.monotonic() - t0, 4)

    def diff_responses(a, b):
        da, db = (a if isinstance(a, dict) else {}), (b if isinstance(b, dict) else {})
        return {'status_a': da.get('status'), 'status_b': db.get('status'), 'status_diff': da.get('status') != db.get('status'),
                'length_diff': abs(int(da.get('length') or 0) - int(db.get('length') or 0)), 'same_body': da.get('body') == db.get('body')}

    def b64u_encode(data):
        return base64.urlsafe_b64encode(data.encode('utf-8') if isinstance(data, str) else bytes(data)).rstrip(b'=').decode('ascii')

    def b64u_decode(text):
        s = str(text or '').strip()
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

    def jwt_encode_hs256(payload_dict, secret, header=None):
        seg1 = b64u_encode(_json_mod.dumps(dict(header or {'alg': 'HS256', 'typ': 'JWT'}), separators=(',', ':'), ensure_ascii=False))
        seg2 = b64u_encode(_json_mod.dumps(payload_dict, separators=(',', ':'), ensure_ascii=False))
        key = secret.encode('utf-8') if isinstance(secret, str) else bytes(secret)
        sig = base64.urlsafe_b64encode(hmac.new(key, f'{seg1}.{seg2}'.encode('ascii'), hashlib.sha256).digest()).rstrip(b'=').decode('ascii')
        return f'{seg1}.{seg2}.{sig}'

    def jwt_decode(token):
        parts = str(token or '').split('.')
        return None if len(parts) < 2 else {
            'header': _json_mod.loads(b64u_decode(parts[0]).decode('utf-8', 'replace')),
            'payload': _json_mod.loads(b64u_decode(parts[1]).decode('utf-8', 'replace')),
        }

    def flag_matched(text):
        if profile != 'ctf' or not flag_regex or not isinstance(text, str):
            return False
        try: return bool(re.search(flag_regex, text))
        except re.error: return False

    def xor_forge(cipher_b64, known_plain, target_plain):
        s = urllib.parse.unquote(str(cipher_b64 or '').strip())
        if '=' in s[:-2] and ';' not in s:
            _lhs, _rhs = s.split('=', 1)
            if _lhs.isidentifier() and _rhs:
                s = _rhs
        core = s.rstrip('=').replace('-', '+').replace('_', '/')
        cb = base64.b64decode(core + ('=' * ((-len(core)) % 4)))
        kb = known_plain.encode('utf-8') if isinstance(known_plain, str) else bytes(known_plain)
        tb = target_plain.encode('utf-8') if isinstance(target_plain, str) else bytes(target_plain)
        n = min(len(cb), len(kb))
        if n <= 0:
            raise ValueError('empty cipher or known_plain')
        ks = bytes(cb[i] ^ kb[i] for i in range(n))
        period = n
        for p in range(1, n + 1):
            if all(ks[i] == ks[i % p] for i in range(n)):
                period = p
                break
        key = ks[:period]
        forged = bytes(tb[i] ^ key[i % len(key)] for i in range(len(tb)))
        return base64.b64encode(forged).decode('ascii')

    def bisect_ascii(pred_gt_fn, max_chars=8, start_pos=1, lo=32, hi=126):
        def _pace():
            with _lock:
                now = time.monotonic()
                while _rate_guard.window and (now - _rate_guard.window[0]) >= 1.0:
                    _rate_guard.window.popleft()
                if len(_rate_guard.window) >= max(1, int(_rate_guard.rps)):
                    wait_s = 1.02 - (now - _rate_guard.window[0])
                else:
                    wait_s = 0.0
            if wait_s > 0:
                time.sleep(wait_s)

        out = []
        for offset in range(max(1, int(max_chars))):
            if (_rate_guard.max_req - _rate_guard.total) < 7:
                break
            pos = int(start_pos) + offset
            low, high = int(lo), int(hi)
            while low < high:
                if _rate_guard.total >= _rate_guard.max_req:
                    break
                _pace()
                mid = (low + high) // 2
                if bool(pred_gt_fn(pos, mid)):
                    low = mid + 1
                else:
                    high = mid
            if low != high or low < int(lo) or low > int(hi):
                break
            if low == int(lo):
                if _rate_guard.total >= _rate_guard.max_req:
                    break
                _pace()
                if not bool(pred_gt_fn(pos, int(lo) - 1)):
                    break
            ch = chr(low)
            out.append(ch)
            cur_s = ''.join(out)
            if flag_matched(cur_s):
                break
        return ''.join(out)

    def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level and level > 0:
            raise ImportError('relative import blocked')
        mod = str(name or '').strip()
        flist = [str(x or '').strip() for x in (fromlist or ()) if str(x or '').strip()]
        if '*' in flist:
            raise ImportError(f'wildcard import blocked: {mod}')
        for sym in flist:
            sub = f'{mod}.{sym}' if mod else sym
            if sym in _g._VERIFY_BLOCKED_ATTRS or sym in _g._VERIFY_BLOCKED_CALLS or sym in _g._VERIFY_BLOCKED_MODULES or sub in _g._VERIFY_BLOCKED_MODULES:
                raise ImportError(f'blocked symbol import: {sub}')
        if mod in _g._VERIFY_ALLOWED_MODULES or (flist and all(f'{mod}.{sym}' in _g._VERIFY_ALLOWED_MODULES for sym in flist)):
            return _builtins.__import__(name, globals, locals, fromlist, level)
        raise ImportError(f'module not allowed in verify script: {mod}')

    _blocked_names = set(_g._VERIFY_BLOCKED_CALLS) | {'open', 'eval', 'exec', 'compile', 'breakpoint', 'input', 'memoryview', '__import__'}
    safe_builtins = {k: v for k, v in vars(_builtins).items() if k not in _blocked_names}
    safe_builtins['__import__'] = _safe_import
    user_globals = {
        '__name__': '__main__', '__builtins__': safe_builtins,
        'client': client, 'http': client, 'http_request': client.request,
        'http_get': client.get, 'http_post': client.post, 'timed_get': timed_get,
        'diff_responses': diff_responses, 'b64u_encode': b64u_encode, 'b64u_decode': b64u_decode,
        'jwt_encode_hs256': jwt_encode_hs256, 'jwt_decode': jwt_decode, 'flag_matched': flag_matched,
        'xor_forge': xor_forge, 'bisect_ascii': bisect_ascii,
    }
    _builtins.exec(_builtins.compile(user_code, '<verify_script>', 'exec'), user_globals, user_globals)

if __name__ == '__main__':
    _main()
''')


def _build_verify_runner_source(policy_path: str, guard_path: str) -> str:
    return (
        _VERIFY_RUNNER_TEMPLATE
        .replace("__POLICY_PATH__", repr(policy_path))
        .replace("__GUARD_PATH__", repr(guard_path))
    )


def _extract_stderr_error_hint(stderr_text, *, max_chars: int = 120) -> str:
    """从脱敏后的 stderr 提取最后一行非空异常摘要，辅助模型单轮修复脚本错误。"""
    if not isinstance(stderr_text, str) or not stderr_text.strip():
        return ""
    try:
        cap = max(16, int(max_chars))
    except (TypeError, ValueError):
        cap = 120
    redacted = _parsers._redact(str(_audit.redact_value(stderr_text) or ""))
    for raw_line in reversed(redacted.splitlines()):
        cleaned = re.sub(r"\s+", " ", raw_line).strip()
        if cleaned:
            if len(cleaned) > cap:
                return cleaned[: cap - 1] + "…"
            return cleaned
    return ""


_STATIC_NET_IMPORT_MODS = frozenset({
    "requests", "urllib", "urllib.request", "urllib3",
    "http", "http.client", "httpx", "aiohttp", "socket", "_socket",
})
_STATIC_NET_IMPORT_ROOTS = frozenset({
    "requests", "urllib", "urllib3", "http", "httpx", "aiohttp", "socket", "_socket",
})


def _build_static_guard_error_hint(rule: str, findings) -> str:
    """为静态 AST 误导入外部网络库生成 <=120 字符单行替换指引（OS/文件系统拦截不附 error_hint）。"""
    f_list = findings if isinstance(findings, list) else []
    candidates = []
    if f_list:
        for item in f_list:
            if isinstance(item, dict):
                candidates.append((str(item.get("rule") or rule or "").strip(), item))
    if not candidates:
        candidates.append((str(rule or "").strip(), {}))

    for cur_rule, f_obj in candidates:
        try:
            ln = max(1, int(f_obj.get("line") or 1))
        except (TypeError, ValueError):
            ln = 1
        target = cur_rule.split(":", 1)[1].strip() if ":" in cur_rule else ""
        target_root = target.split(".", 1)[0] if target else ""
        if (
            cur_rule.startswith(("blocked_import:", "unallowed_import:"))
            and not target.startswith(("urllib.parse", "http.cookies"))
            and (target in _STATIC_NET_IMPORT_MODS or target_root in _STATIC_NET_IMPORT_ROOTS)
        ):
            mod_disp = (target or "网络库")[:28]
            return (
                f"第 {ln} 行禁止导入 {mod_disp}；删去该 import，"
                "直调内置 client.get(url) 或 client.post(url, data=..., json=...)"
            )
    return ""


def run_verify_script(
    args: dict,
    *,
    scope_hosts,
    scope_ports=None,
    scope_wildcard: bool = False,
    oob_endpoint=None,
    target_origin: str = "",
    auth_headers: dict | None = None,
    auth_cookies: list | None = None,
    identity_id: str = "anonymous",
    audit_log_path: str | None = None,
    rundir: str | None = None,
    explicit_allow: bool = False,
    profile: str = "blackbox",
    flag_regex: str | None = None,
    max_rps: float = 10.0,
    task_method: str | None = None,
    write_gate_error: str | None = None,
    allow_state_probe: bool | None = None,
    focus_extraction: bool = False,
    max_requests: int | None = None,
) -> dict:
    """受作用域与速率限制的验证脚本执行器。永不抛异常，返回紧凑字典。"""
    eff_profile = _parsers.normalize_profile(profile)

    def _ret(
        *,
        ok: bool,
        blocked: bool,
        reason: str,
        returncode=None,
        stdout: str = "",
        stderr: str = "",
        request_count: int = 0,
        blocked_count: int = 0,
        blocked_reasons: list | None = None,
        evidence_refs: list | None = None,
        ctf_flag_matched: bool = False,
        ctf_flag_value: str | None = None,
        error_hint: str = "",
    ) -> dict:
        refs_list = list(evidence_refs) if isinstance(evidence_refs, (list, tuple)) else []
        blocked_list = list(blocked_reasons) if isinstance(blocked_reasons, (list, tuple)) else []
        raw_out = str(_audit.redact_value(stdout if stdout is not None else ""))
        raw_err = str(_audit.redact_value(stderr if stderr is not None else ""))
        if raw_out and raw_err and (len(raw_out) + len(raw_err) > MAX_OUTPUT):
            out_txt = _clip(raw_out, 1200)
            err_txt = _clip(raw_err, 500)
        else:
            out_txt = _clip(raw_out, MAX_OUTPUT)
            err_txt = _clip(raw_err, MAX_OUTPUT)
        out_d = {
            "ok": bool(ok),
            "blocked": bool(blocked),
            "reason": str(reason or "unknown"),
            "returncode": returncode,
            **({"ctf_flag_matched": bool(ctf_flag_matched)} if eff_profile == "ctf" else {}),
            **({"ctf_flag_value": str(ctf_flag_value)} if (eff_profile == "ctf" and ctf_flag_value) else {}),
            "request_count": int(request_count),
            "blocked_count": int(blocked_count),
            "blocked_reasons": blocked_list,
            "evidence_ref_count": len(refs_list),
            **({"error_hint": _clip(_parsers._redact(str(_audit.redact_value(error_hint) or "")), 120)} if error_hint else {}),
            "stdout": out_txt,
            "stderr": err_txt,
            "evidence_refs": refs_list,
        }
        return out_d

    with _parsers.runtime_profile(eff_profile, flag_regex=flag_regex):
        return _run_verify_script_inner(
            args,
            _ret=_ret,
            eff_profile=eff_profile,
            scope_hosts=scope_hosts,
            scope_ports=scope_ports,
            scope_wildcard=scope_wildcard,
            oob_endpoint=oob_endpoint,
            target_origin=target_origin,
            auth_headers=auth_headers,
            auth_cookies=auth_cookies,
            identity_id=identity_id,
            audit_log_path=audit_log_path,
            rundir=rundir,
            explicit_allow=explicit_allow,
            flag_regex=flag_regex,
            max_rps=max_rps,
            task_method=task_method,
            write_gate_error=write_gate_error,
            allow_state_probe=allow_state_probe,
            focus_extraction=focus_extraction,
            max_requests=max_requests,
        )


def _run_verify_script_inner(
    args: dict,
    *,
    _ret,
    eff_profile: str,
    scope_hosts,
    scope_ports=None,
    scope_wildcard: bool = False,
    oob_endpoint=None,
    target_origin: str = "",
    auth_headers: dict | None = None,
    auth_cookies: list | None = None,
    identity_id: str = "anonymous",
    audit_log_path: str | None = None,
    rundir: str | None = None,
    explicit_allow: bool = False,
    flag_regex: str | None = None,
    max_rps: float = 10.0,
    task_method: str | None = None,
    write_gate_error: str | None = None,
    allow_state_probe: bool | None = None,
    focus_extraction: bool = False,
    max_requests: int | None = None,
) -> dict:

    try:
        if not verify_script_enabled(explicit_allow=explicit_allow):
            return _ret(ok=False, blocked=True, reason="verify_script_disabled", blocked_count=1, blocked_reasons=["verify_script_disabled"])

        if not isinstance(args, dict):
            return _ret(ok=False, blocked=False, reason="invalid_args")

        code = args.get("code")
        if not isinstance(code, str) or not code.strip():
            return _ret(ok=False, blocked=False, reason="empty_code")

        raw_tmo = args.get("timeout", DEFAULT_VERIFY_TIMEOUT)
        if isinstance(raw_tmo, bool):
            return _ret(ok=False, blocked=False, reason="invalid_timeout")
        try:
            tmo = max(1, min(int(raw_tmo), MAX_VERIFY_TIMEOUT))
        except (TypeError, ValueError):
            return _ret(ok=False, blocked=False, reason="invalid_timeout")

        clean_hosts = [str(h).strip() for h in (scope_hosts or ()) if isinstance(h, str) and h.strip()]
        if not clean_hosts:
            return _ret(ok=False, blocked=True, reason="empty_scope_hosts", blocked_count=1, blocked_reasons=["empty_scope_hosts"])

        static_res = _guard.analyze_verify_script(code)
        if not static_res.get("allowed"):
            rule = str(static_res.get("reason") or "static_guard_blocked")
            hint = _build_static_guard_error_hint(rule, static_res.get("findings"))
            return _ret(
                ok=False,
                blocked=True,
                reason=f"static_guard:{rule}",
                blocked_count=1,
                blocked_reasons=[rule],
                error_hint=hint,
            )

        clean_ports = []
        if scope_ports is not None:
            for p in scope_ports:
                if isinstance(p, bool):
                    return _ret(ok=False, blocked=True, reason="invalid_scope_ports", blocked_count=1, blocked_reasons=["invalid_scope_ports"])
                try:
                    pi = int(p)
                except (TypeError, ValueError):
                    return _ret(ok=False, blocked=True, reason="invalid_scope_ports", blocked_count=1, blocked_reasons=["invalid_scope_ports"])
                if not (1 <= pi <= 65535):
                    return _ret(ok=False, blocked=True, reason="invalid_scope_ports", blocked_count=1, blocked_reasons=["invalid_scope_ports"])
                clean_ports.append(pi)

        eff_oob = None
        if isinstance(oob_endpoint, (tuple, list)) and len(oob_endpoint) == 2:
            if oob_endpoint[0] and oob_endpoint[1] is not None:
                eff_oob = [str(oob_endpoint[0]), int(oob_endpoint[1])]

        eff_flag_re = str(flag_regex or _DEFAULT_CTF_FLAG_RE) if eff_profile == "ctf" else ""
        eff_rps = max(1.0, min(MAX_VERIFY_RPS, float(max_rps or 10.0)))
        default_max_req = (
            FOCUS_EXTRACTION_MAX_VERIFY_REQUESTS
            if focus_extraction is True
            else MAX_VERIFY_REQUESTS
        )
        if isinstance(max_requests, int) and not isinstance(max_requests, bool):
            eff_max_req = max(1, min(HARD_MAX_VERIFY_REQUESTS, int(max_requests)))
        else:
            eff_max_req = default_max_req
        smooth_rps = os.environ.get("FX_CODEEXEC_SMOOTH_RPS", "1").strip() != "0"

        tmpdir = tempfile.mkdtemp(prefix="vpy_")
        try:
            policy_path = os.path.join(tmpdir, "policy.json")
            user_code_path = os.path.join(tmpdir, "user_script.py")
            runner_path = os.path.join(tmpdir, "runner.py")
            events_path = os.path.join(tmpdir, "http_events.jsonl")
            blocked_path = os.path.join(tmpdir, "blocked_events.jsonl")
            guard_path = os.path.abspath(_guard.__file__)

            policy_obj = {
                "scope_hosts": clean_hosts,
                "scope_ports": clean_ports,
                "scope_wildcard": bool(scope_wildcard),
                "oob_endpoint": eff_oob,
                "target_origin": str(target_origin or ""),
                "auth_headers": dict(auth_headers) if isinstance(auth_headers, dict) else {},
                "auth_cookies": [dict(c) for c in (auth_cookies or ()) if isinstance(c, dict)],
                "identity_id": str(identity_id or "anonymous"),
                "profile": eff_profile,
                "flag_regex": eff_flag_re,
                "task_method": str(task_method or "").strip().upper(),
                "write_gate_error": str(write_gate_error or "").strip(),
                "allow_state_probe": None if allow_state_probe is None else bool(allow_state_probe),
                "auto_form_ct": os.environ.get("FX_HTTP_AUTO_FORM_CT", "1").strip() != "0",
                "client_compat": os.environ.get("FX_VERIFY_CLIENT_COMPAT", "1").strip() != "0",
                "events_path": events_path,
                "blocked_path": blocked_path,
                "user_code_path": user_code_path,
                "max_requests": eff_max_req,
                "max_rps": eff_rps,
                "smooth_rps": smooth_rps,
                "timeout_sec": float(tmo),
            }
            with open(policy_path, "w", encoding="utf-8") as pf:
                json.dump(policy_obj, pf, ensure_ascii=False)
            try:
                os.chmod(policy_path, 0o600)
            except OSError:
                pass
            with open(user_code_path, "w", encoding="utf-8") as uf:
                uf.write(code + "\n")
            with open(runner_path, "w", encoding="utf-8") as rf:
                rf.write(_build_verify_runner_source(policy_path, guard_path))

            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": tmpdir,
                "TMPDIR": tmpdir,
                "NO_PROXY": "*",
                "no_proxy": "*",
                "PYTHONIOENCODING": "utf-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            _MAX_CAPTURE_BYTES = 16384
            proc = subprocess.Popen(
                [sys.executable, "-I", runner_path],
                cwd=tmpdir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            out_buf = bytearray()
            err_buf = bytearray()

            def _drain(stream, dst):
                try:
                    while True:
                        chunk = stream.read(4096)
                        if not chunk:
                            break
                        rem = _MAX_CAPTURE_BYTES - len(dst)
                        if rem > 0:
                            dst.extend(chunk[:rem])
                except Exception:                                 # noqa: BLE001
                    pass
                finally:
                    try:
                        stream.close()
                    except Exception:
                        pass

            t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
            t_out.start()
            t_err.start()

            timed_out = False
            try:
                proc.wait(timeout=tmo)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:                                 # noqa: BLE001
                    try:
                        proc.kill()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
            t_out.join(timeout=1.5)
            t_err.join(timeout=1.5)

            stdout = bytes(out_buf).decode("utf-8", "replace")
            stderr = bytes(err_buf).decode("utf-8", "replace")

            http_events = []
            if os.path.isfile(events_path):
                with open(events_path, encoding="utf-8", errors="replace") as ef:
                    for raw_line in ef:
                        if not raw_line.strip():
                            continue
                        try:
                            rec = json.loads(raw_line)
                            if isinstance(rec, dict):
                                http_events.append(rec)
                        except ValueError:
                            continue

            blocked_reasons = []
            if os.path.isfile(blocked_path):
                with open(blocked_path, encoding="utf-8", errors="replace") as bf:
                    for raw_line in bf:
                        if not raw_line.strip():
                            continue
                        try:
                            rec = json.loads(raw_line)
                            if isinstance(rec, dict) and rec.get("reason"):
                                blocked_reasons.append(str(rec["reason"]))
                        except ValueError:
                            continue

            flag_val = None
            if eff_profile == "ctf" and eff_flag_re:
                try:
                    import evidence_assert as _ea
                    _det_fn = _ea.detect_ctf_flag
                    _echo_fn = getattr(_ea, "_request_echoes_ctf_flag", None)
                except Exception:                                     # noqa: BLE001
                    _det_fn = None
                    _echo_fn = None
                try:
                    rx_flag = re.compile(eff_flag_re)
                except re.error:
                    rx_flag = None
                if _det_fn is not None:
                    cand = _det_fn(stdout, profile="ctf", flag_regex=eff_flag_re)
                    if cand and (not _echo_fn or not _echo_fn(cand, request_args=code)):
                        flag_val = cand
                    if not flag_val:
                        for ev in http_events:
                            ev_hdrs = ev.get("headers") if isinstance(ev.get("headers"), dict) else {}
                            hdr_blob = "\n".join(f"{k}: {v}" for k, v in ev_hdrs.items() if v is not None)
                            for blob in (str(ev.get("evidence_body") or ""), hdr_blob):
                                cand2 = _det_fn(blob, profile="ctf", flag_regex=eff_flag_re)
                                req_b = {"url": ev.get("url"), "body": ev.get("req_body")}
                                if cand2 and (not _echo_fn or not _echo_fn(cand2, request_args=req_b)):
                                    flag_val = cand2
                                    break
                            if flag_val:
                                break
                elif rx_flag is not None:
                    m_out = rx_flag.search(stdout)
                    if m_out and m_out.group(0) not in code:
                        flag_val = m_out.group(0)
                    else:
                        for ev in http_events:
                            m_ev = rx_flag.search(str(ev.get("evidence_body") or ""))
                            if m_ev:
                                flag_val = m_ev.group(0)
                                break
            flag_hit = bool(flag_val)

            evidence_refs = []
            target_log = audit_log_path or getattr(_audit, "LOG_PATH", None)
            if http_events and target_log:
                ts_now = time.strftime("%Y-%m-%dT%H:%M:%S")

                def _build_audit_rec(ev: dict) -> dict:
                    req_url = str(_audit.redact_value(str(ev.get("url") or "")))
                    final_url = str(_audit.redact_value(str(ev.get("final_url") or req_url)))
                    req_method = str(ev.get("method") or "GET").upper()
                    req_body = str(_audit.redact_value(str(ev.get("req_body") or "")))[:2048]
                    args_dict = {"method": req_method, "url": req_url}
                    if req_body:
                        args_dict["data"] = req_body
                    args_json = json.dumps(args_dict, ensure_ascii=False)
                    _ev_len = ev.get("length")
                    if not isinstance(_ev_len, int) or isinstance(_ev_len, bool):
                        _ev_len = len(str(ev.get("evidence_body") or ""))
                    head_obj = {
                        "status": ev.get("status"),
                        "length": _ev_len,
                        "final_url": final_url,
                        "content_type": str(ev.get("content_type") or ""),
                        "body_head": str(_audit.redact_value(str(ev.get("body_head") or "")))[:160],
                    }
                    ev_body = str(_audit.redact_value(str(ev.get("evidence_body") or "")))[:8192]
                    eff_id = str(ev.get("identity_used") or identity_id or "anonymous")
                    raw_ap = ev.get("auth_presented") if isinstance(ev.get("auth_presented"), dict) else {}
                    _raw_cc = raw_ap.get("cookie_count")
                    _safe_cc = max(0, int(_raw_cc)) if isinstance(_raw_cc, int) and not isinstance(_raw_cc, bool) else 0
                    safe_ap = {
                        "has_authorization": bool(raw_ap.get("has_authorization")),
                        "scheme": raw_ap.get("scheme") if raw_ap.get("scheme") in ("Bearer", "Basic", "api-key", "other") else None,
                        "has_cookie": bool(raw_ap.get("has_cookie")),
                        "cookie_count": _safe_cc,
                    }
                    raw_hdrs = ev.get("headers") if isinstance(ev.get("headers"), dict) else {}
                    safe_hdrs = _audit.redact_value({"headers": raw_hdrs}).get("headers") if raw_hdrs else None
                    return {
                        "ts": ts_now,
                        "event": "tool_call",
                        "tool": "http_request",
                        "via": "run_verify_script",
                        "method": req_method,
                        "url": req_url,
                        "args": args_json,
                        "seconds": ev.get("seconds", 0.0),
                        "ok": bool(ev.get("ok")),
                        "identity_used": eff_id,
                        "auth_presented": safe_ap,
                        "result_head": json.dumps(head_obj, ensure_ascii=False),
                        "evidence_body": ev_body,
                        **({"resp_headers": safe_hdrs} if isinstance(safe_hdrs, dict) and safe_hdrs else {}),
                    }

                for ev in http_events:
                    ref, _ln = _audit.append_jsonl_atomic(target_log, _build_audit_rec(ev), rundir=rundir)
                    if ref:
                        evidence_refs.append(ref)

            blocked_flag = bool(blocked_reasons) or ("_ScopeBlocked" in stderr) or ("_RateLimitBlocked" in stderr)
            if timed_out:
                return _ret(
                    ok=False,
                    blocked=blocked_flag,
                    reason=f"timeout:{tmo}s",
                    returncode=proc.returncode,
                    stdout=stdout,
                    stderr=stderr,
                    request_count=len(http_events),
                    blocked_count=len(blocked_reasons),
                    blocked_reasons=blocked_reasons,
                    evidence_refs=evidence_refs,
                    ctf_flag_matched=flag_hit,
                    ctf_flag_value=flag_val,
                )
            if blocked_flag:
                if not blocked_reasons:
                    blocked_reasons.append("runtime_guard_blocked")
                return _ret(
                    ok=False,
                    blocked=True,
                    reason=blocked_reasons[0],
                    returncode=proc.returncode,
                    stdout=stdout,
                    stderr=stderr,
                    request_count=len(http_events),
                    blocked_count=len(blocked_reasons),
                    blocked_reasons=blocked_reasons,
                    evidence_refs=evidence_refs,
                    ctf_flag_matched=flag_hit,
                    ctf_flag_value=flag_val,
                )

            ok = proc.returncode == 0
            reason = "ok" if ok else f"nonzero_exit:{proc.returncode}"
            err_hint = "" if ok else _extract_stderr_error_hint(stderr)
            return _ret(
                ok=ok,
                blocked=False,
                reason=reason,
                returncode=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                request_count=len(http_events),
                blocked_count=0,
                blocked_reasons=[],
                evidence_refs=evidence_refs,
                ctf_flag_matched=flag_hit,
                ctf_flag_value=flag_val,
                error_hint=err_hint,
            )
        finally:
            try:
                shutil.rmtree(tmpdir, ignore_errors=True)
            except Exception:
                pass
    except Exception as exc:                                      # noqa: BLE001
        return _ret(ok=False, blocked=False, reason=f"runner_error:{type(exc).__name__}")


if __name__ == "__main__":
    os.environ["FX_ALLOW_EXEC"] = "1"
    import hashlib
    import hmac
    import base64

    cases = [
        ("HMAC 签名（V2 的卡点）", {
            "code": 'import hmac,hashlib,base64\n'
                    'k=b"secret"\n'
                    'm=b"header.payload"\n'
                    's=base64.urlsafe_b64encode(hmac.new(k,m,hashlib.sha256).digest()).rstrip(b"=").decode()\n'
                    'print(s)\n'}),
        ("网络应被拦截", {"code": "import urllib.request as u\nu.urlopen('http://127.0.0.1:1/')"}),
        ("死循环应超时", {"code": "while True: pass", "timeout": 2}),
        ("无输出要提示", {"code": "x = 1"}),
        ("异常要回 stderr", {"code": "raise ValueError('boom')"}),
        ("畸形入参", "not-a-dict"),
    ]
    for name, arg in cases:
        r = run_python(arg)
        flag = "✅" if isinstance(r, dict) else "❌"
        print(f"{flag} {name:<22} → {str(r)[:110]}")
