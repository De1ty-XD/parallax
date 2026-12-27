#!/usr/bin/env python3
"""本地安全测试助手 Web UI 服务。仅标准库。

路由:
  GET  /                  -> index.html
  POST /ask               -> 转发到 http://127.0.0.1:8095/ask（--mock 时返回假数据）
  GET  /logs              -> mvp/logs/ 下的 .jsonl 列表（mtime 倒序，最多 50 个）
  GET  /ledger?log=name   -> mvp/checklist.py --json 透传
  GET  /taskcards?log=name-> mvp/taskcard.py --json 透传（合并已记录的决定）
  POST /decide            -> {"log","card_id","decision"} -> taskcard.py --decide

用法:
  python3 ui/server.py                 # 端口 8096，转发到真实后端
  python3 ui/server.py --mock          # 不依赖后端，返回 mock 响应
  python3 ui/server.py --port 9000
"""
import argparse
import json
import re
import subprocess
import threading
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BACKEND_URL = "http://127.0.0.1:8095/ask"
BACKEND_TIMEOUT = 180  # 后端请求超时（秒）
CMD_TIMEOUT = 60       # 子进程超时（秒）
ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = ROOT.parent
LOGS_DIR = PROJECT_ROOT / "mvp" / "logs"
DECISIONS_FILE = LOGS_DIR / "taskcard_decisions.jsonl"

LOG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.jsonl$")

# CVE 库后台更新任务状态（单并发锁保护）
_UPDATE = {"running": False, "mode": None, "started": None, "ended": None,
           "rc": None, "log": [], "error": None}
_UPDATE_LOCK = threading.Lock()
_UPDATE_MAX_LOG = 400


def _update_worker(mode: str):
    """后台运行 kb/update_all.py 并缓存尾部日志。"""
    args = [sys.executable, str(PROJECT_ROOT / "kb" / "update_all.py")]
    if mode == "full":
        args.append("--full")
    elif mode == "check":
        args.append("--check")
    try:
        proc = subprocess.Popen(args, cwd=str(PROJECT_ROOT), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                bufsize=1)
        for line in proc.stdout:                                  # type: ignore[union-attr]
            with _UPDATE_LOCK:
                _UPDATE["log"].append(line.rstrip("\n"))
                if len(_UPDATE["log"]) > _UPDATE_MAX_LOG:
                    del _UPDATE["log"][: len(_UPDATE["log"]) - _UPDATE_MAX_LOG]
        rc = proc.wait()
        with _UPDATE_LOCK:
            _UPDATE["rc"] = rc
    except Exception as e:                                        # noqa: BLE001
        with _UPDATE_LOCK:
            _UPDATE["rc"] = -1
            _UPDATE["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        with _UPDATE_LOCK:
            _UPDATE["running"] = False
            _UPDATE["ended"] = time.time()
CARD_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

MOCK_ANSWER = """## nginx 1.18.0 已知漏洞

`nginx 1.18.0` 在 CVE 库中命中 **6 条**记录，其中值得优先关注的：

| CVE | 严重度 | 说明 |
| --- | --- | --- |
| CVE-2021-23017 | **高危** | resolver 1-byte 堆溢出，可 RCE |
| CVE-2021-3618 | 中危 | ALPACA 跨协议攻击 |
| CVE-2019-20372 | 中危 | 错误页面配置下可读未授权内容 |

### 建议下一步

1. 确认目标是否启用了 `resolver` 指令（CVE-2021-23017 的前置条件）
2. 用 DNS 投毒前提评估利用可行性
3. 参考知识库条目做版本指纹复核

```bash
# 版本指纹确认
curl -sI http://target/ | grep -i server
```

> 注：exploit-db 中 CVE-2021-23017 有公开 PoC（EDB-50777）。"""

MOCK_TOOL_CALLS = [
    {"tool": "cve_lookup", "args": {"product": "nginx", "version": "1.18.0"},
     "ok": True, "summary": "nginx 1.18.0 → 6 条 CVE"},
    {"tool": "kb_search", "args": {"query": "nginx version fingerprint"},
     "ok": True, "summary": "命中 3 个 chunk"},
]

MOCK_EVIDENCE = [
    {"kind": "cve", "ref": "CVE-2021-23017"},
    {"kind": "cve", "ref": "CVE-2021-3618"},
    {"kind": "cve", "ref": "CVE-2019-20372"},
    {"kind": "kb", "ref": "knowledge/payloads-all-the-things/Server Side Template Injection/README.md"},
]


def mock_reply(question: str) -> dict:
    time.sleep(0.8)
    return {
        "question": question,
        "answer": MOCK_ANSWER,
        "tool_calls": MOCK_TOOL_CALLS,
        "evidence": MOCK_EVIDENCE,
        "latency_ms": 812,
        "error": None,
    }


def forward(question: str, extra: dict | None = None) -> tuple[dict, int]:
    """转发到 ask 后端。extra 可带 scope / exec_policy / fast / proxy。"""
    body = {"question": question}
    if isinstance(extra, dict):
        for k in ("scope", "exec_policy", "fast", "proxy"):
            if k in extra:
                body[k] = extra[k]
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        BACKEND_URL, data=payload,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=BACKEND_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8")), 200
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        return {
            "question": question, "answer": "", "tool_calls": [],
            "evidence": [], "latency_ms": 0,
            "error": f"无法连接后端 {BACKEND_URL}（{reason}）。后端是否已启动？",
        }, 502


def valid_log_path(name: str):
    """校验日志名：只允许简单文件名，且必须真实存在于 mvp/logs/（防路径穿越）。"""
    if not name or not LOG_NAME_RE.match(name):
        return None
    p = (LOGS_DIR / name).resolve()
    try:
        p.relative_to(LOGS_DIR.resolve())
    except ValueError:
        return None
    return p if p.is_file() else None


def run_json(script: str, *args: str):
    """跑 mvp 下的脚本并把 stdout 解析为 JSON。返回 (obj, None) 或 (None, error)。"""
    cmd = [sys.executable, str(PROJECT_ROOT / script)] + list(args)
    try:
        proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True,
                              text=True, timeout=CMD_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, f"{script} 执行超时（{CMD_TIMEOUT}s）"
    except OSError as e:
        return None, f"无法执行 {script}：{e}"
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        return None, f"{script} 退出码 {proc.returncode}：" + (tail[-1] if tail else "无输出")
    try:
        return json.loads(proc.stdout), None
    except ValueError:
        return None, f"{script} 输出不是合法 JSON"


def load_decisions() -> dict:
    """taskcard.py 的 --json 不含决定状态；决定存在全局文件，按 card_id 合并。"""
    d = {}
    try:
        with open(DECISIONS_FILE, encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    d[r["card_id"]] = r.get("decision")
                except (ValueError, KeyError):
                    pass
    except OSError:
        pass
    return d


class Handler(BaseHTTPRequestHandler):
    mock = False
    server_version = "PARALLAX/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, ctype: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, obj):
        self._send(code, "application/json; charset=utf-8",
                   json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def do_GET(self):
        path, _, qs = self.path.partition("?")
        query = urllib.parse.parse_qs(qs)
        if path in ("/", "/index.html"):
            try:
                self._send(200, "text/html; charset=utf-8",
                           (ROOT / "index.html").read_bytes())
            except FileNotFoundError:
                self._send(500, "text/plain; charset=utf-8",
                           b"index.html not found")
        elif path == "/logs":
            self._logs()
        elif path == "/ledger":
            self._ledger(query)
        elif path == "/update-cve/status":
            self._update_status()
        elif path == "/report":
            self._report(query)
        elif path == "/report.md":
            self._report_file(query)
        elif path == "/taskcards":
            self._taskcards(query)
        else:
            self._send(404, "text/plain; charset=utf-8", b"not found")

    def _logs(self):
        try:
            files = sorted(LOGS_DIR.glob("*.jsonl"),
                           key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError as e:
            self._send_json(500, {"error": f"无法读取日志目录：{e}"})
            return
        items = [{"name": p.name,
                  "mtime": time.strftime("%Y-%m-%d %H:%M:%S",
                                         time.localtime(p.stat().st_mtime)),
                  "size": p.stat().st_size}
                 for p in files[:50] if p.name != DECISIONS_FILE.name]
        self._send_json(200, {"logs": items})

    def _log_arg(self, query):
        name = (query.get("log") or [""])[0]
        if valid_log_path(name) is None:
            self._send_json(400, {"error": "log 参数缺失、格式非法或日志不存在"})
            return None
        return name

    def _ledger(self, query):
        name = self._log_arg(query)
        if name is None:
            return
        obj, err = run_json("mvp/checklist.py", f"mvp/logs/{name}", "--json")
        if err:
            self._send_json(500, {"error": err})
        else:
            self._send_json(200, obj)

    def _update_status(self):
        with _UPDATE_LOCK:
            snap = {k: v for k, v in _UPDATE.items() if k != "log"}
            snap["log"] = list(_UPDATE["log"][-80:])
            snap["elapsed"] = (round(((_UPDATE["ended"] or time.time())
                                      - (_UPDATE["started"] or time.time())), 1)
                               if _UPDATE["started"] else 0)
        self._send_json(200, snap)

    def _update_cve(self):
        """POST /update-cve  {"mode": "incremental" | "full" | "check"}"""
        req = self._read_json() or {}
        mode = req.get("mode") or "incremental"
        if mode not in ("incremental", "full", "check"):
            self._send_json(400, {"error": "mode 必须是 incremental / full / check"})
            return
        with _UPDATE_LOCK:
            if _UPDATE["running"]:
                self._send_json(409, {"error": "已有更新在跑，等它结束"})
                return
            _UPDATE.update({"running": True, "mode": mode, "started": time.time(),
                            "ended": None, "rc": None, "log": [], "error": None})
        threading.Thread(target=_update_worker, args=(mode,), daemon=True).start()
        self._send_json(200, {"started": True, "mode": mode})

    def _report(self, query):
        """GET /report?log=xxx → Markdown 文本（Content-Type: text/markdown）"""
        name = self._log_arg(query)
        if name is None:
            return
        obj, err = run_json("mvp/report.py", f"mvp/logs/{name}", "--json")
        if err:
            self._send_json(500, {"error": err})
        else:
            self._send_json(200, obj)

    def _report_file(self, query):
        """GET /report.md?log=xxx → 下载 .report.md（若已存在则直接给；否则现生成）"""
        name = self._log_arg(query)
        if name is None:
            return
        md_path = LOGS_DIR / (name[:-6] + ".report.md" if name.endswith(".jsonl") else name + ".report.md")
        if not md_path.is_file():
            obj, err = run_json("mvp/report.py", f"mvp/logs/{name}", "--json")
            if err:
                self._send_json(500, {"error": err})
                return
            md = (obj or {}).get("markdown") or ""
            try:
                md_path.write_text(md, encoding="utf-8")
            except OSError:
                pass
        try:
            data = md_path.read_bytes()
        except OSError as e:
            self._send_json(500, {"error": "读取报告失败：%s" % e})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % md_path.name)
        self.end_headers()
        self.wfile.write(data)

    def _taskcards(self, query):
        name = self._log_arg(query)
        if name is None:
            return
        cards, err = run_json("mvp/taskcard.py", f"mvp/logs/{name}", "--json")
        if err:
            self._send_json(500, {"error": err})
            return
        decisions = load_decisions()
        for c in cards:
            if c.get("id") in decisions:
                c["decision"] = decisions[c["id"]]
        self._send_json(200, cards)

    def do_POST(self):
        path = self.path.partition("?")[0]
        if path == "/ask":
            self._ask()
        elif path == "/decide":
            self._decide()
        elif path == "/update-cve":
            self._update_cve()
        else:
            self._send_json(404, {"error": "not found"})

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 1 << 20:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def _ask(self):
        req = self._read_json()
        if not isinstance(req, dict):
            self._send_json(400, {"error": "请求体不是合法 JSON"})
            return
        question = str(req.get("question", "")).strip()
        if not question:
            self._send_json(400, {"error": "question 不能为空"})
            return
        if self.mock:
            self._send_json(200, mock_reply(question))
        else:
            extra = {
                "scope": req.get("scope") if isinstance(req.get("scope"), list) else None,
                "exec_policy": req.get("exec_policy") if req.get("exec_policy") in
                               ("ask", "auto", "allow") else "auto",
                "fast": bool(req.get("fast")),
                "proxy": bool(req.get("proxy")),
            }
            reply, code = forward(question, extra)
            self._send_json(code, reply)

    def _decide(self):
        req = self._read_json()
        if not isinstance(req, dict):
            self._send_json(400, {"error": "请求体不是合法 JSON"})
            return
        name = str(req.get("log", ""))
        card_id = str(req.get("card_id", ""))
        decision = str(req.get("decision", "")).strip()
        if valid_log_path(name) is None:
            self._send_json(400, {"error": "log 参数缺失、格式非法或日志不存在"})
            return
        if not CARD_ID_RE.match(card_id):
            self._send_json(400, {"error": "card_id 格式非法"})
            return
        if not decision or len(decision) > 500:
            self._send_json(400, {"error": "decision 不能为空且不超过 500 字"})
            return
        cmd = [sys.executable, str(PROJECT_ROOT / "mvp" / "taskcard.py"),
               f"mvp/logs/{name}", "--decide", card_id, decision]
        try:
            proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True,
                                  text=True, timeout=CMD_TIMEOUT)
        except subprocess.TimeoutExpired:
            self._send_json(500, {"error": f"taskcard.py 执行超时（{CMD_TIMEOUT}s）"})
            return
        except OSError as e:
            self._send_json(500, {"error": f"无法执行 taskcard.py：{e}"})
            return
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            self._send_json(500, {"error": "taskcard.py 退出码 %d：%s" %
                                  (proc.returncode, tail[-1] if tail else "无输出")})
            return
        self._send_json(200, {"ok": True, "card_id": card_id, "decision": decision})


def main():
    ap = argparse.ArgumentParser(description="本地安全测试助手 Web UI")
    ap.add_argument("--port", type=int, default=8096, help="监听端口（默认 8096）")
    ap.add_argument("--mock", action="store_true",
                    help="不转发后端，返回 mock 数据（开发用）")
    args = ap.parse_args()

    Handler.mock = args.mock
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    mode = "mock（不连后端）" if args.mock else f"转发 {BACKEND_URL}"
    print(f"PARALLAX Web UI: http://127.0.0.1:{args.port}/  模式: {mode}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
