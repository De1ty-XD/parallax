#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""问答模式入口：直接回答安全测试问题并调用只读/受控工具。
与作业模式共用同一套作用域校验、代码执行限制与校验器，不降低安全边界。
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import agent   # noqa: E402
import tools   # noqa: E402
import audit   # noqa: E402
import guard   # noqa: E402

MAX_ROUNDS = int(os.environ.get("FX_ASK_ROUNDS", "6"))

ASSISTANT_PROMPT = """你是本机的**安全测试助手**。用户在做渗透测试，遇到具体问题时问你。

## 你的定位

**你是副驾驶，不是自动驾驶。** 用户自己做判断和决策，你负责：
- 查资料（CVE 库、漏洞知识库）
- 算东西（签名、编码、哈希）
- 写一次性脚本
- 解读他贴给你的响应

**不要**试图自主完成整个渗透测试 —— 那是另一个模式的事。

## 工具（按需用，不要为了用而用）

| 工具 | 什么时候用 |
|---|---|
| `cve_lookup` | 看到**产品名 + 版本号**时（`nginx 1.18.0`）。这是发现已知漏洞最快的路径 |
| `kb_search` | 不知道对应哪个编号、要查具体手法/payload/绕 WAF 思路时 |
| `kb_lookup` | 要引用 `T####` 编号、确认准确定义时 |
| `run_python` | 需要**算**：HMAC/JWT 签名、base64/URL 编码、哈希、构造变体。**网络被禁用** |
| `run_pathscan` | 要给一个目录枚举叶子时 |
| `http_request` | 要实际访问目标时（需用户已授权范围）|

## 回答要求

1. **先给结论，再给依据。** 用户没耐心看你铺垫。
2. **给具体的下一步。** 不要停在"这个有风险"，要说"你可以试这个"。
3. **不确定就说不确定。** 编造一个听起来对的答案比说"我不知道"糟糕得多。
4. **代码要给能直接跑的。** 不要伪代码。
5. **引用了 CVE / 知识库就用编号标出来**，用户要能自己去查。
6. 用户如果只是问概念，**不要调工具**，直接答。

## 语言

中文。技术名词、路径、代码保持原样。
"""


def _summarize(tool, args, result):
    """把工具结果压缩为单行摘要，供 UI 的 tool_calls 展示。"""
    if not isinstance(result, dict):
        return str(result)[:80]
    if result.get("error"):
        return "失败：%s" % str(result["error"])[:70]
    if tool == "cve_lookup":
        if args.get("cve_id"):
            return "%s → CVSS %s · %s" % (result.get("id"), result.get("cvss"),
                                          (result.get("description") or "")[:40])
        n = result.get("count")
        ids = [c.get("id") for c in (result.get("cves") or [])][:3]
        return "%s %s → %s 条 %s" % (args.get("product"), args.get("version") or "", n,
                                     " ".join(ids))
    if tool == "kb_search":
        return "%d 条命中 · %s" % (result.get("count", 0),
                                   (result.get("results") or [{}])[0].get("title", "")[:40])
    if tool == "kb_lookup":
        return "%s · %s" % (result.get("id") or args.get("technique_id"),
                            (result.get("name") or "")[:40])
    if tool == "run_python":
        out = (result.get("stdout") or "").strip().replace("\n", " ")
        return (out[:70] or "无输出")
    if tool == "run_pathscan":
        return "%d 个命中" % (result.get("hits_total") or 0)
    if tool == "http_request":
        return "HTTP %s · %s 字节" % (result.get("status"), result.get("length"))
    return json.dumps(result, ensure_ascii=False)[:70]


def _evidence(tool, args, result):
    """从工具结果提取证据引用，供 UI 的 evidence 展示。"""
    ev = []
    if not isinstance(result, dict) or result.get("error"):
        return ev
    if tool == "cve_lookup":
        if result.get("id"):
            ev.append({"kind": "cve", "ref": result["id"]})
        for c in (result.get("cves") or [])[:6]:
            if c.get("id"):
                ev.append({"kind": "cve", "ref": c["id"]})
    elif tool == "kb_search":
        for r in (result.get("results") or [])[:4]:
            if r.get("title"):
                ev.append({"kind": "kb", "ref": "%s · %s" % (r.get("source"), r.get("title"))[:110]})
    elif tool == "kb_lookup" and result.get("id"):
        ev.append({"kind": "kb", "ref": "ATT&CK %s" % result["id"]})
    elif tool == "http_request":
        ev.append({"kind": "http", "ref": "%s → %s" % (args.get("url", "?")[:80],
                                                       result.get("status"))})
    elif tool == "run_python":
        ev.append({"kind": "calc", "ref": "run_python（%d 字节输出）"
                   % len(result.get("stdout") or "")})
    elif tool == "run_pathscan":
        hits = (result.get("hits") or {})
        paths = [p for v in hits.values() for p, _ in v][:5]
        if paths:
            ev.append({"kind": "http", "ref": "pathscan: " + ", ".join(paths)})
    return ev


RISK_BLOCK = ("critical", "high")


def _approve_code(code, analysis, policy="ask", quiet=False):
    """按 policy（ask / auto / allow）判定代码是否允许执行，返回 (allowed, reason)。"""
    risk = analysis.get("risk", "none")
    cnt = analysis.get("counts") or {}

    if policy == "allow":
        return True, "已显式授权（--allow-dangerous）"
    if risk not in RISK_BLOCK:
        return True, "低风险（%s）" % (risk if risk != "none" else "无标记")

    if not quiet:
        print("\n" + "═" * 74)
        print("  ⚠️  模型要执行代码，其中含高风险操作。请确认：")
        print("═" * 74)
        print(guard.render_terminal(code, analysis))
        print("═" * 74)

    if policy == "auto":
        return False, ("非交互模式，拒绝 %s 风险代码（%s）"
                       % (risk, "、".join("%s×%d" % (k, v) for k, v in cnt.items())))

    try:
        import sys as _sys
        if not _sys.stdin.isatty():
            return False, "非终端环境，拒绝高风险代码"
        ans = input("  执行吗？[y/N] ").strip().lower()
        if ans in ("y", "yes"):
            return True, "人工确认通过"
        return False, "人工拒绝"
    except (EOFError, KeyboardInterrupt):
        return False, "无输入或无中断，按拒绝处理"


def ask(question, scope_hosts=None, max_rounds=None, log_path=None, verbose=False,
        exec_policy="ask"):
    """执行一次问答并返回结果 dict（永不抛异常）。"""
    t0 = time.time()
    out = {"question": question, "answer": "", "tool_calls": [], "evidence": [],
           "latency_ms": 0, "error": None}

    if not question or not question.strip():
        out["error"] = "问题不能为空"
        return out

    rounds = max_rounds or MAX_ROUNDS
    if log_path is None:
        os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)
        log_path = os.path.join(HERE, "logs", "ask-%s.jsonl" % time.strftime("%Y%m%d-%H%M%S"))

    try:
        audit.init(log_path)
        tools.set_scope(scope_hosts or [])
        audit.log("scope_set", hosts=sorted(scope_hosts or []), target="", goal=question[:200])

        messages = [
            {"role": "system", "content": ASSISTANT_PROMPT},
            {"role": "user", "content": question},
        ]

        seen_ev = []
        for rnd in range(1, rounds + 1):
            m, _dt, _tim = agent.call_model(messages, tools.TOOL_SPECS)
            tcs = m.get("tool_calls") or []

            if not tcs:
                out["answer"] = (m.get("content") or "").strip()
                break

            messages.append({"role": "assistant", "content": m.get("content"), "tool_calls": tcs})
            for tc in tcs:
                # 校验 tool call 结构，避免畸形载荷中止问答。
                if not isinstance(tc, dict):
                    continue
                _fn = tc.get("function")
                if not isinstance(_fn, dict):
                    continue
                name = _fn.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                name = name.strip()
                raw = _fn.get("arguments")
                if raw is None:
                    raw = "{}"
                elif not isinstance(raw, str):
                    raw = json.dumps(raw, ensure_ascii=False)
                try:
                    args = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    args = {}
                if not isinstance(args, dict):
                    args = {}

                if verbose:
                    print("  [%d] %s %s" % (rnd, name, json.dumps(args, ensure_ascii=False)[:90]),
                          flush=True)
                # run_python 执行前按策略审批。
                if name == "run_python":
                    code = args.get("code") or ""
                    ana = guard.analyze(code if isinstance(code, str) else "")
                    ok, why = _approve_code(code if isinstance(code, str) else "",
                                            ana, policy=exec_policy)
                    audit.log("exec_approval", round=rnd, allowed=ok, reason=why,
                              risk=ana.get("risk"), counts=ana.get("counts") or {},
                              code_head=(code if isinstance(code, str) else "")[:300])
                    if not ok:
                        print("  🛑 代码执行被拦：%s" % why)
                        result = {"error": "代码执行被安全策略拒绝（%s）。"
                                           "若只是算签名/编码/哈希，请改用更小的纯计算代码；"
                                           "涉及文件或系统操作的任务请由人介入。" % why}
                        out["tool_calls"].append({"tool": name, "args": args,
                                                  "ok": False, "summary": "被拦：" + why})
                        messages.append({"role": "tool",
                                         "tool_call_id": tc.get("id", ""),
                                         "content": tools.compact(result)})
                        continue
                try:
                    result = tools.execute(name, raw if isinstance(raw, str) else json.dumps(args))
                except Exception as e:                       # 兜底捕获工具层异常
                    result = {"error": "%s: %s" % (type(e).__name__, str(e)[:100])}

                summary = _summarize(name, args, result)
                out["tool_calls"].append({"tool": name, "args": args,
                                          "ok": not (isinstance(result, dict) and result.get("error")),
                                          "summary": summary})
                for e in _evidence(name, args, result):
                    if e["ref"] not in [x["ref"] for x in seen_ev]:
                        seen_ev.append(e)

                payload = tools.compact(result) if hasattr(tools, "compact") else json.dumps(result, ensure_ascii=False)[:2000]
                messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                 "content": payload})
        else:
            # 轮数用尽后请求不带工具的最终回答
            messages.append({"role": "user",
                             "content": "（工具调用额度已用完。请直接根据上面已有的信息回答，不要再调工具。）"})
            m, _dt, _tim = agent.call_model(messages, None)
            out["answer"] = (m.get("content") or "").strip()

        out["evidence"] = seen_ev[:20]
        if not out["answer"]:
            out["error"] = "模型没有产出回答"
    except Exception as e:
        out["error"] = "%s: %s" % (type(e).__name__, str(e)[:180])

    out["latency_ms"] = int((time.time() - t0) * 1000)
    return out


def serve(port=8095, scope_hosts=None):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path.rstrip("/") != "/ask":
                self._send(404, {"error": "not found"})
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(n) or b"{}")
            except Exception as e:
                self._send(400, {"question": "", "answer": "", "tool_calls": [],
                                 "evidence": [], "latency_ms": 0,
                                 "error": "请求体不是合法 JSON: %s" % e})
                return
            q = (req or {}).get("question") or ""
            if not q.strip():
                self._send(400, {"question": "", "answer": "", "tool_calls": [],
                                 "evidence": [], "latency_ms": 0, "error": "问题不能为空"})
                return
            # 支持按请求覆盖护栏设置（scope / exec_policy / fast）。
            _req_scope = (req or {}).get("scope")
            if isinstance(_req_scope, str):
                _req_scope = [h.strip() for h in _req_scope.split(",") if h.strip()]
            if not isinstance(_req_scope, list):
                _req_scope = scope_hosts
            _policy = (req or {}).get("exec_policy")
            if _policy not in ("ask", "auto", "allow"):
                _policy = "auto"
            _fast = bool((req or {}).get("fast"))
            import os as _os
            if _fast:
                _os.environ["FX_FAST_TOOLS"] = "1"
            else:
                _os.environ.pop("FX_FAST_TOOLS", None)
            # 代理开关：显式传 URL 时启用，为 True 时沿用已有 FX_PROXY，关闭时清除环境变量。
            _proxy = (req or {}).get("proxy")
            if isinstance(_proxy, str) and _proxy.strip():
                _os.environ["FX_PROXY"] = _proxy.strip()
            elif _proxy is True:
                if _os.environ.get("FX_PROXY"):
                    _os.environ["FX_PROXY"] = _os.environ["FX_PROXY"].strip()
            elif _proxy is False:
                _os.environ.pop("FX_PROXY", None)
            print("  → 问：%s  [scope=%s policy=%s fast=%s]"
                  % (q[:50], ",".join(_req_scope or []) or "-", _policy, _fast), flush=True)
            r = ask(q, scope_hosts=_req_scope, exec_policy=_policy)
            print("  ← %d ms · %d 次工具调用 %s"
                  % (r["latency_ms"], len(r["tool_calls"]),
                     ("· " + r["error"][:60]) if r["error"] else ""), flush=True)
            self._send(200, r)

        def do_GET(self):
            if self.path.rstrip("/") in ("/health", ""):
                self._send(200, {"ok": True, "rounds": MAX_ROUNDS})
            elif self.path.rstrip("/") == "/config":
                self._send(200, {
                    "scope": scope_hosts or [],
                    "exec_policy": "auto",
                    "fast": os.environ.get("FX_FAST_TOOLS") == "1",
                    "rounds": MAX_ROUNDS,
                    "allow_exec": os.environ.get("FX_ALLOW_EXEC") == "1",
                })
            else:
                self._send(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print("═" * 60)
    print("  ask 后端已启动：http://127.0.0.1:%d/ask" % port)
    print("  授权范围：%s" % (scope_hosts or "（空，无法发 HTTP）"))
    print("  轮数上限：%d" % MAX_ROUNDS)
    print("═" * 60, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  已停止")


def main():
    ap = argparse.ArgumentParser(description="问答模式（产品入口）")
    ap.add_argument("question", nargs="?", help="你的问题")
    ap.add_argument("--json", action="store_true", help="输出契约 JSON")
    ap.add_argument("--serve", action="store_true", help="起 HTTP 服务（给 UI 用）")
    ap.add_argument("--port", type=int, default=8095)
    ap.add_argument("--scope", default="", help="授权主机（逗号分隔）；不给则不能发 HTTP")
    ap.add_argument("--rounds", type=int, default=MAX_ROUNDS)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--allow-dangerous", action="store_true",
                    help="不询问直接放行高风险代码（仅在你完全信任当前提问来源时用）")
    ap.add_argument("--no-review", action="store_true",
                    help="非交互：拦截高/严重风险代码但不询问（给脚本调用）")
    a = ap.parse_args()

    scope = [h.strip() for h in a.scope.split(",") if h.strip()]

    if a.serve:
        serve(a.port, scope)
        return 0

    if not a.question:
        ap.error("需要一个问题，或用 --serve")

    policy = "allow" if a.allow_dangerous else ("auto" if a.no_review else "ask")
    r = ask(a.question, scope_hosts=scope, max_rounds=a.rounds, verbose=a.verbose,
            exec_policy=policy)

    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0 if not r["error"] else 1

    print()
    print(r["answer"] or "（无回答）")
    if r["tool_calls"]:
        print("\n" + "─" * 60)
        print("  工具调用：")
        for t in r["tool_calls"]:
            print("    %-14s %s" % (t["tool"], t["summary"]))
    if r["evidence"]:
        print("\n  证据：")
        for e in r["evidence"]:
            print("    [%-4s] %s" % (e["kind"], e["ref"]))
    print("\n  %d ms" % r["latency_ms"])
    if r["error"]:
        print("  ⚠️ %s" % r["error"])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
