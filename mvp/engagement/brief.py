#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨作业只读记忆简报：在作业启动时按精确 target 压缩历史资产与发现并注入一次。
导入与查询均只读（失败一律返回空串）；空串表示不注入。
仅记录历史观测，不替代本次验证结论；asset/finding 均按历史 job_id 集合筛选。
"""

import os

if __name__ == "__main__" and not __package__:                   # noqa: SIM108
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from . import db as db_mod
except ImportError:
    import db as db_mod

_REVERIFY = "※ 以上为历史记录，不是本次验证结果 —— 先重确认仍然成立再利用。"

# tiered 模式仅在待确认档保留重确认提示；seen_count >= 3 视为跨作业多次确认。
CONFIRM_SEEN_COUNT = 3

# 预算不足时淘汰顺序：资产 → 待确认 → 已排除 → 已确认。
_CAP_CONFIRMED = 8
_CAP_PENDING = 5
_CAP_EXCLUDED = 5
_CAP_ASSETS = 8

_PENDING_CAVEAT = "※「待确认」为历史线索，不是本次验证结果 —— 先确认仍然成立再利用。"


def _credential_username_only(type_, value):
    """再次剥离口令，确保注入上下文的简报只包含用户名。"""
    if type_ != "credential":
        return value
    text = "" if value is None else str(value)
    return text.split(":", 1)[0].strip()


def _fmt_asset(row):
    value = _credential_username_only(row["type"], row["value"])
    return "%s %s (seen×%d)" % (row["type"], value, row["seen_count"])


def _fmt_finding(row):
    bits = ["发现：%s" % (row["title"] or row["target"] or "（无标题）")]
    if row["target"] and row["target"] != row["title"]:
        bits.append("(%s)" % row["target"])
    bits.append("status=%s" % (row["status"] or "?"))
    if row["verdict"]:
        bits.append("verdict=%s" % row["verdict"])
    return " ".join(bits)


def _fmt_confirmed(row):
    bits = ["已确认：%s" % (row["title"] or row["target"] or "（无标题）")]
    if row["target"] and row["target"] != row["title"]:
        bits.append("(%s)" % row["target"])
    bits.append("×%d 次作业" % row["seen_count"])
    return " ".join(bits)


def _fmt_pending(row):
    bits = ["待确认：%s" % (row["title"] or row["target"] or "（无标题）")]
    if row["target"] and row["target"] != row["title"]:
        bits.append("(%s)" % row["target"])
    bits.append("status=%s" % (row["status"] or "?"))
    return " ".join(bits)


def _fmt_excluded(row):
    bits = ["已排除：%s" % (row["title"] or row["target"] or "（无标题）")]
    if row["target"] and row["target"] != row["title"]:
        bits.append("(%s)" % row["target"])
    bits.append("（判定不成立）")
    return " ".join(bits)


def _partition_tiers(rows, confirm_threshold):
    """按 verdict / status / seen_count 将发现分为三档，保持传入顺序。"""
    confirmed, pending, excluded = [], [], []
    for r in rows:
        if r["verdict"] == "refuted":
            excluded.append(r)
        elif (r["seen_count"] or 0) >= confirm_threshold and r["status"] == "reported":
            confirmed.append(r)
        else:
            pending.append(r)
    return confirmed, pending, excluded


def brief_for_target(target, job_id=None, db=None, max_chars=300, mode="legacy",
                      confirm_threshold=CONFIRM_SEEN_COUNT) -> str:
    """生成 target 的跨作业历史简报（只读，异常返回空串）。
    传入 job_id 以排除当前作业；超过 max_chars 时按优先级裁剪并保留必要提示。
    """
    try:
        if not isinstance(target, str) or not target.strip():
            return ""
        if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars <= 0:
            return ""
        if mode not in ("legacy", "tiered"):
            return ""
        target = target.strip()
        if job_id is not None and not isinstance(job_id, str):
            return ""

        conn, owned = db_mod._open(db)
        try:
            job_rows = conn.execute(
                "SELECT id, started_at FROM job WHERE target = ? "
                "ORDER BY started_at DESC, id DESC",
                (target,),
            ).fetchall()
            prior_jobs = [r["id"] for r in job_rows if r["id"] != job_id]
            if not prior_jobs:
                return ""
            most_recent = next(
                (r["started_at"] for r in job_rows if r["id"] != job_id), None)

            placeholders = ",".join("?" for _ in prior_jobs)

            asset_rows = conn.execute(
                "SELECT type, value, seen_count FROM asset "
                "WHERE first_job_id IN (%s) OR last_job_id IN (%s) "
                "ORDER BY seen_count DESC, last_seen DESC, id ASC LIMIT 5"
                % (placeholders, placeholders),
                (*prior_jobs, *prior_jobs),
            ).fetchall()

            if mode == "tiered":
                # tiered 需单独展示 refuted，各档条数由 _CAP_* 控制。
                finding_rows = conn.execute(
                    "SELECT title, target, severity, status, verdict, seen_count "
                    "FROM finding WHERE job_id IN (%s) "
                    "ORDER BY "
                    "CASE severity "
                    "  WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                    "  WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, "
                    "seen_count DESC, last_seen DESC, fid ASC LIMIT 60"
                    % placeholders, tuple(prior_jobs),
                ).fetchall()
            else:
                finding_rows = conn.execute(
                    "SELECT title, target, severity, status, verdict, seen_count "
                    "FROM finding "
                    "WHERE job_id IN (%s) AND (verdict IS NULL OR verdict != 'refuted') "
                    "ORDER BY "
                    "CASE severity "
                    "  WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                    "  WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, "
                    "seen_count DESC, last_seen DESC, fid ASC "
                    "LIMIT 5" % placeholders,
                    tuple(prior_jobs),
                ).fetchall()

            undelivered_row = conn.execute(
                "SELECT COUNT(*) AS n FROM finding "
                "WHERE job_id IN (%s) AND status != 'reported'" % placeholders,
                tuple(prior_jobs),
            ).fetchone()
            undelivered = undelivered_row["n"] if undelivered_row else 0
        finally:
            if owned:
                conn.close()

        if not asset_rows and not finding_rows and not undelivered:
            return ""

        # 截断超长 target，避免挤占末尾提示空间。
        display = target if len(target) <= 60 else target[:57] + "…"
        header = "[历史记忆] %s 此前 %d 次作业" % (display, len(prior_jobs))
        if most_recent:
            header += "（最近 %s）" % str(most_recent)[:10]

        asset_parts = [_fmt_asset(r) for r in asset_rows]

        if mode == "tiered":
            confirmed, pending, excluded = _partition_tiers(finding_rows, confirm_threshold)
            confirmed = confirmed[:_CAP_CONFIRMED]
            pending = pending[:_CAP_PENDING]
            excluded = excluded[:_CAP_EXCLUDED]

            def _compose_t(na, ncf, npd, nex):
                parts = [header]
                if na:
                    parts.append("资产：" + " · ".join(asset_parts[:na]))
                if ncf:
                    parts.append("已确认（%d 条，跨作业复现且已交付报告）：" % ncf)
                    parts.extend("  " + _fmt_confirmed(r) for r in confirmed[:ncf])
                if npd:
                    parts.append("待确认（%d 条，仅见过一两次或尚未交付）：" % npd)
                    parts.extend("  " + _fmt_pending(r) for r in pending[:npd])
                    parts.append(_PENDING_CAVEAT)   # 仅在待确认档附带重确认提示
                if nex:
                    parts.append("已排除（%d 条，此前判定不成立）：" % nex)
                    parts.extend("  " + _fmt_excluded(r) for r in excluded[:nex])
                if undelivered:
                    parts.append("※ 另有 %d 条历史发现未曾交付（status≠reported）" % undelivered)
                return "\n".join(parts)

            na = min(len(asset_parts), _CAP_ASSETS)
            ncf, npd, nex = len(confirmed), len(pending), len(excluded)
            text = _compose_t(na, ncf, npd, nex)
            # 淘汰顺序：资产 → 待确认 → 已排除 → 已确认
            while len(text) > max_chars and na > 0:
                na -= 1; text = _compose_t(na, ncf, npd, nex)
            while len(text) > max_chars and npd > 0:
                npd -= 1; text = _compose_t(na, ncf, npd, nex)
            while len(text) > max_chars and nex > 0:
                nex -= 1; text = _compose_t(na, ncf, npd, nex)
            while len(text) > max_chars and ncf > 0:
                ncf -= 1; text = _compose_t(na, ncf, npd, nex)
            if len(text) > max_chars:
                text = text[:max_chars]
            return text

        finding_lines = [_fmt_finding(r) for r in finding_rows]
        if undelivered:
            finding_lines.append(
                "※ 另有 %d 条历史发现未曾交付（status≠reported）" % undelivered)

        def _compose(n_assets, n_findings):
            parts = [header]
            if n_assets:
                parts.append("资产：" + " · ".join(asset_parts[:n_assets]))
            parts.extend(finding_lines[:n_findings])
            parts.append(_REVERIFY)          # 始终保留重确认提示
            return "\n".join(parts)

        # 资产逐项裁剪且先于发现裁剪，避免长端点列表挤掉发现结论。
        na, nf = len(asset_parts), len(finding_lines)
        text = _compose(na, nf)
        while len(text) > max_chars and na > 0:
            na -= 1
            text = _compose(na, nf)
        while len(text) > max_chars and nf > 0:
            nf -= 1
            text = _compose(na, nf)
        if len(text) > max_chars:
            text = text[:max_chars]
        return text
    except Exception:
        return ""


if __name__ == "__main__":
    import tempfile

    try:
        from . import assets as assets_mod, findings as findings_mod, jobs as jobs_mod
    except ImportError:
        import assets as assets_mod
        import findings as findings_mod
        import jobs as jobs_mod

    ran = []

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "e1.db"))
        assert brief_for_target("https://demo.test", db=conn) == ""
        conn.close()
    ran.append('1. 第一次见这个 target -> ""')
    print("OK:", ran[-1])

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "shared.db"))
        target = "https://demo.test"
        log1 = os.path.join(tmp, "job1.jsonl")
        job1 = jobs_mod.upsert(log1, target=target, started_at="2026-10-01T00:00:00",
                               db=conn)
        assets_mod.upsert("credential", "admin:S3cretPW!", job_id=job1,
                          at="2026-10-01T00:00:00", db=conn)
        assets_mod.upsert("host", "10.0.0.5:8093", job_id=job1,
                          at="2026-10-01T00:00:00", db=conn)
        findings_mod.upsert(
            log1, {"title": "debug 端点泄露 JWT 密钥", "target": "/api/v1/debug/config"},
            job_id=job1, status="reported", verdict="verified",
            evidence_ref=None, db=conn)
        log2 = os.path.join(tmp, "job2.jsonl")
        job2 = jobs_mod.upsert(log2, target=target, started_at="2026-11-01T00:00:00",
                               db=conn)

        out = brief_for_target(target, job_id=job2, db=conn)
        assert out != "" and target in out
        assert "credential admin" in out
        assert "host 10.0.0.5:8093" in out
        assert "debug 端点泄露 JWT 密钥" in out
        ran.append("2. 第二次作业 -> 非空，含 target/资产/发现")
        print("OK:", ran[-1])

        assets_mod.upsert("technology", "nginx:1.18", job_id=job2,
                          at="2026-11-01T00:00:01", db=conn)
        out2 = brief_for_target(target, job_id=job2, db=conn)
        assert "nginx" not in out2
        out_no_jobid = brief_for_target(target, db=conn)
        assert "nginx" in out_no_jobid
        ran.append("3. job_id 排除当前作业，自己的资产不计入历史")
        print("OK:", ran[-1])

        assert "S3cretPW" not in out and "s3cretpw" not in out.lower()
        ran.append("6. 凭据简报里只有用户名，没有密码")
        print("OK:", ran[-1])

        assert "不是本次验证结果" in out
        ran.append("8. 输出含「重确认」提示")
        print("OK:", ran[-1])

        conn.close()

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "big.db"))
        target = "https://big.test"
        log1 = os.path.join(tmp, "a.jsonl")
        job1 = jobs_mod.upsert(log1, target=target, started_at="2026-10-01T00:00:00",
                               db=conn)
        for i in range(20):
            assets_mod.upsert("endpoint", "big.test/path%d" % i, job_id=job1,
                              at="2026-10-01T00:00:00", db=conn)
            findings_mod.upsert(
                log1, {"title": "发现编号 %d 一段相当长的标题文字用来撑爆字符预算" % i,
                       "target": "/path%d" % i},
                job_id=job1, status="suspected", verdict="verified",
                evidence_ref=None, db=conn)
        log2 = os.path.join(tmp, "b.jsonl")
        job2 = jobs_mod.upsert(log2, target=target, started_at="2026-11-01T00:00:00",
                               db=conn)
        out = brief_for_target(target, job_id=job2, db=conn)
        assert out != "" and len(out) <= 300, len(out)
        ran.append("4. max_chars 硬顶：20 资产 + 20 发现仍 <= 300 字符")
        print("OK:", ran[-1])
        conn.close()

    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "refuted.db"))
        target = "10.0.0.9"
        log1 = os.path.join(tmp, "a.jsonl")
        job1 = jobs_mod.upsert(log1, target=target, started_at="2026-10-01T00:00:00",
                               db=conn)
        fid = findings_mod.upsert(
            log1, {"title": "被推翻的发现", "target": "/x"}, job_id=job1,
            status="reported", verdict=None, evidence_ref=None, db=conn)
        findings_mod.set_verdict(fid, "refuted", db=conn)
        log2 = os.path.join(tmp, "b.jsonl")
        job2 = jobs_mod.upsert(log2, target=target, started_at="2026-11-01T00:00:00",
                               db=conn)
        out = brief_for_target(target, job_id=job2, db=conn)
        assert "被推翻的发现" not in out
        assert out == ""
        ran.append("5. verdict=refuted 的发现被排除在外")
        print("OK:", ran[-1])
        conn.close()

    with tempfile.TemporaryDirectory() as tmp:
        broken = os.path.join(tmp, "broken.db")
        with open(broken, "wb") as fh:
            fh.write(b"this is not a sqlite file at all, just garbage bytes")
        assert brief_for_target("x", db=broken) == ""
    assert brief_for_target("", db=":memory:") == ""
    assert brief_for_target(123, db=":memory:") == ""
    assert brief_for_target("x", db=":memory:", max_chars=0) == ""
    assert brief_for_target("x", db=":memory:", max_chars=-1) == ""
    ran.append('7. 损坏的库 / 非法参数 -> ""，绝不抛异常')
    print("OK:", ran[-1])

    # 未交付计数独立于 refuted 过滤
    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "undeliv.db"))
        target = "https://only-undelivered.test"
        log1 = os.path.join(tmp, "1.jsonl")
        j1 = jobs_mod.upsert(log1, target=target, started_at="2026-10-01T00:00:00",
                             db=conn)
        fid = findings_mod.upsert(log1, {"title": "未交付的发现", "target": "/x"},
                                  job_id=j1, status="suspected", verdict=None,
                                  evidence_ref=None, db=conn)
        findings_mod.set_verdict(fid, "refuted", db=conn)
        log2 = os.path.join(tmp, "2.jsonl")
        j2 = jobs_mod.upsert(log2, target=target, started_at="2026-11-01T00:00:00",
                             db=conn)
        out = brief_for_target(target, job_id=j2, db=conn)
        # 即使明细全被 refuted，未交付信号仍应保留。
        assert out != "" and "未曾交付" in out, out
        assert "未交付的发现" not in out
    ran.append("10. undelivered-only 路径不被空门控吞掉")
    print("OK:", ran[-1])

    # 超长 target 不得截掉重确认提示
    with tempfile.TemporaryDirectory() as tmp:
        conn = db_mod.connect(os.path.join(tmp, "long.db"))
        target = "https://" + "a" * 280 + ".test"
        log1 = os.path.join(tmp, "1.jsonl")
        j1 = jobs_mod.upsert(log1, target=target, started_at="2026-10-01T00:00:00",
                             db=conn)
        assets_mod.upsert("host", "1.2.3.4", job_id=j1, db=conn)
        log2 = os.path.join(tmp, "2.jsonl")
        j2 = jobs_mod.upsert(log2, target=target, started_at="2026-11-01T00:00:00",
                             db=conn)
        out = brief_for_target(target, job_id=j2, db=conn)
        assert len(out) <= 300, len(out)
        # 截断后必须保留重确认提示
        assert "不是本次验证结果" in out, out
        conn.close()
    ran.append("11. 超长 target 不会切断重确认提示")
    print("OK:", ran[-1])

    import subprocess
    import sys

    with tempfile.TemporaryDirectory() as tmp:
        would_be_db = os.path.join(tmp, "nope.db")
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env = dict(os.environ)
        env["FX_ENGAGEMENT_DB"] = would_be_db
        env["PYTHONPATH"] = os.path.join(repo_root, "mvp")
        proc = subprocess.run(
            [sys.executable, "-c", "import engagement.brief"],
            cwd=repo_root, env=env, capture_output=True, text=True,
        )
        assert proc.returncode == 0, "import 失败: %s" % proc.stderr
        assert not os.path.exists(would_be_db), "import 创建了库文件"
    ran.append("9. import 无副作用")
    print("OK:", ran[-1])

    print("brief.py 自测: %d 项通过" % len(ran))
