"""Inventory local template checkouts and publish a read-only metadata catalogue."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

import yaml


KB = Path(__file__).resolve().parent
SOURCES = {"nuclei": "nuclei-templates", "afrog": "afrog", "xray": "xray"}
PROTOCOL_DIRS = frozenset("cloud code dast dns file headless http javascript network ssl websocket".split())
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
VULN_ID = re.compile(r"(?<![A-Za-z0-9])(?:CVE-\d{4}-\d{4,}|CNVD-\d{4}-\d{4,})(?![A-Za-z0-9])", re.I)
# CPE 2.3 components may contain escaped punctuation, including a literal colon.
CPE_COMPONENT = r"(?:\\.|[^:\\])+"
CPE = re.compile(rf"cpe:2\.3:[aho]:({CPE_COMPONENT}):({CPE_COMPONENT})(?::{CPE_COMPONENT}){{8}}")
APP_ID = 0x504F434D  # POCM
SCHEMA_VERSION = 2

OOB_STATES = ("matched", "no_known_hit", "indeterminate")
_NON_HTTP_PROTOCOLS = frozenset({"cloud", "code", "dast", "dns", "file", "headless", "javascript", "network", "ssl", "tcp", "udp", "websocket"})
_OOB_RULES = (
    ("interactsh_var", re.compile(r"interactsh(?:-url|_url)?", re.I)),
    ("oob_domain_or_keyword", re.compile(r"\b(?:oob|dnslog|ceye\.io|burpcollaborator|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|requestbin|webhook\.site|canarytokens)\b", re.I)),
    ("reverse_dsl", re.compile(r"\breverse\.(?:wait|url|domain|rmi|jndi)\b|\bnewreverse\(", re.I)),
    ("jndi_or_dir_proto", re.compile(r"(?:\b(?:jndi|ldap|ldaps|rmi|iiop)://|\$\{jndi:)", re.I)),
)
_HARDCODED_URL_RE = re.compile(r"https?://([A-Za-z0-9._-]+)(?::\d+)?", re.I)
_SAFE_LITERAL_HOSTS = frozenset({"127.0.0.1", "localhost", "example.com", "example.invalid", "example.org"})
_WRITE_MUTATION_METHODS = frozenset({"DELETE", "PUT", "PATCH"})
_DESTRUCTIVE_MUTATION_RE = re.compile(
    r"(?:\brm\s+-[rf]{1,2}\b|\bdrop\s+(?:table|database)\b|\bdelete\s+from\b|\btruncate\s+table\b|"
    r"eval\s*\(\s*\$_(?:post|get|request)|runtime\.getruntime\(\)\.exec|"
    r"filename=[\"']?[^\"';\r\n]+\.(?:jsp|jspx|php|asp|aspx)\b)",
    re.I,
)
_GENERIC_SINGLE_SEGS = frozenset({"api", "login", "admin", "index.php", "index.html", "robots.txt", "healthz", "status", "test", "app"})
_HTTP_TARGET_PREFIX_RE = re.compile(r"^(?:\{\{\s*(?:BaseURL|RootURL|Hostname|Scheme)\s*\}\}|https?://[^/]+)", re.I)
_TMPL_VAR_RE = re.compile(r"\{\{[^}]+\}\}")


def json_text(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def classify(source, path):
    top = path.parts[0]
    if source == "nuclei":
        if path.as_posix() == "http/technologies/wappalyzer-mapping.yml":
            return "technology_mapping"
        if top in PROTOCOL_DIRS:
            return "template"
        return {"workflows": "workflow", "profiles": "profile", "helpers": "helper"}.get(top, "repository_file")
    if source == "xray":
        if top == "pocs":
            return "template"
        return {"fingerprints": "fingerprint", "tests": "test"}.get(top, "repository_file")
    if path.parts[:2] == ("pocs", "afrog-pocs"):
        return "template"
    if path.parts[:2] == ("pocs", "unverified"):
        return "unverified_template"
    if top in ("examples", "pocs"):
        return "sample_or_auxiliary"
    return "repository_file"


def string_items(value, field):
    """Yield the exact field location for each string scalar."""
    if isinstance(value, list):
        for index, item in enumerate(value):
            yield from string_items(item, f"{field}[{index}]")
    elif isinstance(value, str) and value.strip():
        yield field, value.strip()


def metadata(source, kind, data, relpath_str=""):
    if not isinstance(data, dict):
        raise ValueError("expected a YAML mapping")
    is_xray = source == "xray"
    id_field = "name" if is_xray else "id"
    raw_id = data.get(id_field)
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError(f"missing or invalid {id_field}")
    section = "detail" if is_xray else "info"
    info = data.get(section, {} if is_xray else None)
    if not isinstance(info, dict):
        raise ValueError(f"invalid {section}")
    title = raw_id if is_xray else info.get("name")
    if not isinstance(title, str) or not title.strip():
        raise ValueError("missing or invalid title")
    classification = info.get("classification") or {}
    meta = info.get("metadata") or {}
    if not isinstance(classification, dict) or not isinstance(meta, dict):
        raise ValueError("invalid classification or metadata mapping")
    ref_key = "links" if is_xray else "reference"
    refs = list(string_items(info.get(ref_key), f"{section}.{ref_key}"))
    associations = set()

    def add_ids(items, relation):
        for field, value in items:
            for match in VULN_ID.finditer(value):
                associations.add((match.group().upper(), relation, field))

    add_ids([(id_field, raw_id)], "declared")
    for prefix, mapping in [(section, info), (f"{section}.classification", classification)]:
        for key, value in mapping.items():
            if str(key).lower() in {"cve", "cnvd", "cve-id", "cnvd-id"}:
                add_ids(string_items(value, f"{prefix}.{key}"), "declared")
    add_ids(refs, "reference")

    products = []
    for prefix, mapping in [(section, info), (f"{section}.metadata", meta)]:
        vendor = mapping.get("vendor")
        vendor = vendor.strip() if isinstance(vendor, str) else ""
        for field, product in string_items(mapping.get("product"), f"{prefix}.product"):
            products.append((vendor.lower(), product.lower(), vendor, product, field))
    for field, value in string_items(classification.get("cpe"), f"{section}.classification.cpe"):
        match = CPE.fullmatch(value)
        if match:
            raw_vendor, raw_product = match.groups()
            if raw_product not in {"*", "-"}:
                vendor = "" if raw_vendor in {"*", "-"} else re.sub(r"\\(.)", r"\1", raw_vendor)
                product = re.sub(r"\\(.)", r"\1", raw_product)
                products.append((vendor.lower(), product.lower(), raw_vendor, raw_product, field))
    tags = [tag.strip() for _, value in string_items(info.get("tags"), f"{section}.tags")
            for tag in value.split(",") if tag.strip()]
    verified = info.get("verified", meta.get("verified"))
    status = {"true": "verified", "false": "unverified"}.get(str(verified).lower(), "unknown")
    if kind == "unverified_template":
        status = "unverified"
    severity = info.get("severity")
    audit = audit_template(source, data, relpath_str)
    return {
        "raw_id": raw_id.strip(), "title": title.strip(),
        "severity": severity.lower() if isinstance(severity, str) else None,
        "verification": status, "tags": tags, "references": [v for _, v in refs],
        "associations": sorted(associations), "products": products,
        "protocol": audit["protocol"],
        "oob_audit_state": audit["oob_audit_state"],
        "oob_audit_hits": audit["oob_audit_hits"],
        "mutation_audit_state": audit["mutation_audit_state"],
        "mutation_audit_hits": audit["mutation_audit_hits"],
        "surface_hints": audit["surface_hints"],
    }


def _walk_exec_scalars(value, field):
    """Yield (field, text) for executable template fields, excluding descriptive metadata."""
    if isinstance(value, dict):
        for k, v in value.items():
            ks = str(k)
            if field == "" and ks in {"id", "name", "info", "detail"}:
                continue
            nxt = f"{field}.{ks}" if field else ks
            yield from _walk_exec_scalars(v, nxt)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            yield from _walk_exec_scalars(item, f"{field}[{idx}]")
    elif isinstance(value, str) and value.strip():
        yield field, value.strip()


def _infer_protocol(source, relpath_str, data):
    top = relpath_str.split("/", 1)[0] if relpath_str else ""
    if source == "nuclei":
        if top in PROTOCOL_DIRS:
            if top == "dast":
                if isinstance(data.get("http") or data.get("requests"), list):
                    return "http"
                return "dast"
            if top == "network":
                return "tcp"
            return top
        for key in ("http", "requests"):
            if key in data:
                return "http"
        for key in ("code", "javascript", "headless", "dns", "ssl", "websocket", "file", "cloud", "tcp", "network"):
            if key in data:
                return "tcp" if key == "network" else key
        return "unknown"
    transport = str(data.get("transport") or "").strip().lower()
    if transport:
        return "code" if transport == "go" else transport
    if isinstance(data.get("rules"), dict):
        for r in data["rules"].values():
            if isinstance(r, dict) and ("go" in r or str(r.get("type") or "").lower() == "go"):
                return "code"
        return "http"
    if isinstance(data.get("http") or data.get("requests"), list):
        return "http"
    return "unknown"


def _clean_static_surface_path(raw_target):
    s = str(raw_target or "").strip()
    if not s:
        return None
    # 处理 nuclei raw HTTP 首行 "GET /path HTTP/1.1"
    first_line = s.splitlines()[0].strip()
    m_raw = re.match(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)", first_line, re.I)
    if m_raw:
        s = m_raw.group(1)
    s = _HTTP_TARGET_PREFIX_RE.sub("", s).strip()
    if not s.startswith("/"):
        return None
    s = s.split("?", 1)[0].split("#", 1)[0]
    m_var = _TMPL_VAR_RE.search(s)
    if m_var:
        prefix = s[:m_var.start()].rstrip("/")
        segs = [seg for seg in prefix.split("/") if seg]
        if len(segs) < 2:
            return None
        s = "/" + "/".join(segs)
    if not s or "{{" in s or "}}" in s:
        return None
    if not s.startswith("/"):
        s = "/" + s
    return s


def _path_specificity(clean_path):
    segs = [s for s in clean_path.split("/") if s]
    if not segs:
        return 0.05
    if len(segs) == 1:
        return 0.35 if segs[0].lower() in _GENERIC_SINGLE_SEGS else 0.50
    if len(segs) >= 3:
        return 0.90
    return 0.80


def _collect_http_requests(data):
    """收集声明式 HTTP 请求方法与目标路径列表。"""
    reqs = []
    for block_key in ("http", "requests"):
        blocks = data.get(block_key)
        if not isinstance(blocks, list):
            continue
        for idx, blk in enumerate(blocks):
            if not isinstance(blk, dict):
                continue
            m = str(blk.get("method") or "").upper()
            for p_idx, p in enumerate(blk.get("path") or [] if isinstance(blk.get("path"), list) else []):
                reqs.append((f"{block_key}[{idx}].path[{p_idx}]", m or "GET", str(p)))
            for r_idx, raw in enumerate(blk.get("raw") or [] if isinstance(blk.get("raw"), list) else []):
                rs = str(raw or "")
                first = rs.splitlines()[0].strip() if rs else ""
                rm = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)", first, re.I)
                reqs.append((f"{block_key}[{idx}].raw[{r_idx}]", rm.group(1).upper() if rm else (m or "GET"), rm.group(2) if rm else first))
    rules = data.get("rules")
    if isinstance(rules, dict):
        for rname, rbody in rules.items():
            if not isinstance(rbody, dict):
                continue
            req = rbody.get("request")
            if isinstance(req, dict):
                m = str(req.get("method") or "GET").upper()
                p = req.get("path")
                if isinstance(p, str):
                    reqs.append((f"rules.{rname}.request.path", m, p))
            elif isinstance(req, list):
                for idx, item in enumerate(req):
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        reqs.append((f"rules.{rname}.request[{idx}].path", str(item.get("method") or "GET").upper(), item["path"]))
    return reqs


def audit_template(source, data, relpath_str=""):
    """纯静态审计：推断协议、三态 OOB 标签、三态变更标签与 HTTP 表面线索。"""
    protocol = _infer_protocol(source, relpath_str, data)
    oob_hits = []
    mutation_hits = []
    surface_hints = {}

    has_dynamic_exec = bool(
        protocol != "http"
        or any(k in data for k in ("flow", "code", "javascript", "headless", "dns", "ssl", "websocket", "file", "cloud", "tcp", "network"))
    )

    for field, val in _walk_exec_scalars(data, ""):
        for rule_name, rx in _OOB_RULES:
            m = rx.search(val)
            if m:
                oob_hits.append({"rule": rule_name, "field": field, "token": m.group(0)[:80]})
        dm = _DESTRUCTIVE_MUTATION_RE.search(val)
        if dm:
            mutation_hits.append({"rule": "destructive_pattern", "field": field, "token": dm.group(0)[:80]})

    reqs = _collect_http_requests(data)
    has_unbounded_host = False
    for field, method, target in reqs:
        if method in _WRITE_MUTATION_METHODS:
            mutation_hits.append({"rule": "write_method", "field": field, "token": method})
        t_clean = target.strip()
        if t_clean.startswith(("http://", "https://")):
            hm = _HARDCODED_URL_RE.match(t_clean)
            if hm:
                host = hm.group(1).lower()
                if host not in _SAFE_LITERAL_HOSTS and not host.startswith("{{"):
                    oob_hits.append({"rule": "hardcoded_external_url", "field": field, "token": host})
        elif "{{" in t_clean and not _HTTP_TARGET_PREFIX_RE.match(t_clean) and not t_clean.startswith("/"):
            has_unbounded_host = True

        cpath = _clean_static_surface_path(t_clean)
        if cpath:
            spec = _path_specificity(cpath)
            key = ("static_path", cpath)
            if key not in surface_hints or spec > surface_hints[key]:
                surface_hints[key] = spec

    if oob_hits:
        oob_state = "matched"
    elif has_dynamic_exec or has_unbounded_host or protocol != "http":
        oob_state = "indeterminate"
    else:
        oob_state = "no_known_hit"

    if mutation_hits:
        mut_state = "matched"
    elif has_dynamic_exec or protocol != "http":
        mut_state = "indeterminate"
    else:
        mut_state = "no_known_hit"

    return {
        "protocol": protocol,
        "oob_audit_state": oob_state,
        "oob_audit_hits": oob_hits[:20],
        "mutation_audit_state": mut_state,
        "mutation_audit_hits": mutation_hits[:20],
        "surface_hints": [
            {"hint_kind": hk, "hint_value": hv, "specificity": sp}
            for (hk, hv), sp in sorted(surface_hints.items())
        ],
    }


def raise_walk_error(error):
    raise error


def inventory(root):
    records = []
    commits = {}
    counts = {}
    dirty = {}
    collisions = Counter()
    for source, dirname in SOURCES.items():
        repo = root / dirname
        if not (repo / ".git").exists():
            raise ValueError(f"missing checkout: {repo}")
        commit = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"], text=True
        ).strip()
        commits[source] = commit
        porcelain = subprocess.check_output(
            ["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=all"],
            text=True,
        ).splitlines()
        dirty[source] = [ln for ln in porcelain if ln.strip()]
        counter = Counter(discovered=0, included=0, excluded=0, failed=0)
        for directory, dirs, names in os.walk(repo, onerror=raise_walk_error):
            dirs[:] = sorted(d for d in dirs if d != ".git")
            for name in sorted(names):
                path = Path(directory) / name
                if path.suffix.lower() not in {".yaml", ".yml"}:
                    continue
                rel = path.relative_to(repo)
                kind = classify(source, rel)
                row = dict(source=source, path=rel.as_posix(), kind=kind, commit=commit,
                           sha256=None, status="excluded", reason=kind)
                try:
                    if path.is_symlink() or not path.is_file():
                        raise ValueError("expected a regular source file")
                    content = path.read_bytes()
                    row["sha256"] = hashlib.sha256(content).hexdigest()
                    if kind in {"template", "unverified_template"}:
                        parsed = yaml.load(content, Loader=LOADER)
                        template = metadata(source, kind, parsed, rel.as_posix())
                        row.update(template=template, status="included", reason=None)
                        collisions[source, template["raw_id"]] += 1
                except yaml.YAMLError as exc:
                    mark = getattr(exc, "problem_mark", None)
                    where = f" at line {mark.line + 1}" if mark else ""
                    row.update(status="failed", reason=type(exc).__name__ + where)
                except (ValueError, OSError, RecursionError) as exc:
                    row.update(status="failed", reason=str(exc))
                counter["discovered"] += 1
                counter[row["status"]] += 1
                records.append(row)
        counts[source] = dict(counter)
    duplicates = [dict(source=s, raw_id=i, count=n) for (s, i), n in sorted(collisions.items()) if n > 1]
    return records, dict(commits=commits, counts=counts, duplicate_ids=duplicates, dirty=dirty)


SCHEMA = """
CREATE TABLE source_snapshot(source TEXT PRIMARY KEY, commit_hash TEXT NOT NULL);
CREATE TABLE source_file(
    id INTEGER PRIMARY KEY, source TEXT NOT NULL REFERENCES source_snapshot, relpath TEXT NOT NULL,
    sha256 TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, reason TEXT,
    UNIQUE(source, relpath)
);
CREATE TABLE poc_template(
    file_id INTEGER PRIMARY KEY REFERENCES source_file, raw_id TEXT NOT NULL, title TEXT NOT NULL,
    severity TEXT, verification TEXT NOT NULL, tags_json TEXT NOT NULL, references_json TEXT NOT NULL,
    protocol TEXT NOT NULL,
    oob_audit_state TEXT NOT NULL CHECK (oob_audit_state IN ('matched', 'no_known_hit', 'indeterminate')),
    oob_audit_hits_json TEXT NOT NULL,
    mutation_audit_state TEXT NOT NULL CHECK (mutation_audit_state IN ('matched', 'no_known_hit', 'indeterminate')),
    mutation_audit_hits_json TEXT NOT NULL
);
CREATE INDEX by_oob_state ON poc_template(oob_audit_state, protocol);
CREATE TABLE template_surface_hint(
    file_id INTEGER NOT NULL REFERENCES poc_template, hint_kind TEXT NOT NULL, hint_value TEXT NOT NULL,
    specificity REAL NOT NULL, PRIMARY KEY(file_id, hint_kind, hint_value)
);
CREATE INDEX by_surface_specific ON template_surface_hint(hint_kind, hint_value) WHERE specificity >= 0.75;
CREATE TABLE vulnerability(vuln_id TEXT PRIMARY KEY);
CREATE TABLE template_vulnerability(
    file_id INTEGER NOT NULL REFERENCES poc_template, vuln_id TEXT NOT NULL REFERENCES vulnerability,
    relation TEXT NOT NULL, field TEXT NOT NULL, PRIMARY KEY(file_id, vuln_id, relation, field)
);
CREATE INDEX by_vuln ON template_vulnerability(vuln_id, relation);
CREATE TABLE template_product(
    file_id INTEGER NOT NULL REFERENCES poc_template, vendor TEXT NOT NULL, product TEXT NOT NULL,
    raw_vendor TEXT NOT NULL, raw_product TEXT NOT NULL, field TEXT NOT NULL,
    PRIMARY KEY(file_id, field)
);
CREATE INDEX by_product ON template_product(product, vendor);
"""


def populate(db, records, commits):
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    db.execute(f"PRAGMA application_id={APP_ID}")
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    db.executemany("INSERT INTO source_snapshot VALUES (?,?)", commits.items())
    for row in records:
        file_id = db.execute(
            "INSERT INTO source_file(source,relpath,sha256,kind,status,reason) VALUES (?,?,?,?,?,?)",
            (row["source"], row["path"], row["sha256"], row["kind"], row["status"], row["reason"])
        ).lastrowid
        t = row.get("template")
        if t is None:
            continue
        db.execute("INSERT INTO poc_template VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (file_id, t["raw_id"], t["title"], t["severity"], t["verification"],
                    json_text(t["tags"]), json_text(t["references"]),
                    t["protocol"], t["oob_audit_state"], json_text(t["oob_audit_hits"]),
                    t["mutation_audit_state"], json_text(t["mutation_audit_hits"])))
        db.executemany("INSERT OR IGNORE INTO vulnerability VALUES (?)",
                       [(v,) for v, _, _ in t["associations"]])
        db.executemany("INSERT INTO template_vulnerability VALUES (?,?,?,?)",
                       [(file_id, *entry) for entry in t["associations"]])
        db.executemany("INSERT INTO template_product VALUES (?,?,?,?,?,?)",
                       [(file_id, *entry) for entry in t["products"]])
        db.executemany("INSERT OR IGNORE INTO template_surface_hint VALUES (?,?,?,?)",
                       [(file_id, h["hint_kind"], h["hint_value"], h["specificity"]) for h in t.get("surface_hints") or ()])


def validate(db, counts):
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("SQLite foreign key check failed")
    for source, count in counts.items():
        totals = db.execute("""
            SELECT count(*),count(t.file_id),sum(f.status='excluded') FROM source_file f
            LEFT JOIN poc_template t ON t.file_id=f.id WHERE f.source=?
        """, (source,)).fetchone()
        if totals != (count["discovered"], count["included"], count["excluded"]):
            raise ValueError(f"{source}: stored counts differ from inventory")


def publish(out, records, summary):
    if out.exists():
        with closing(sqlite3.connect(out.resolve().as_uri() + "?mode=ro", uri=True)) as existing:
            if existing.execute("PRAGMA application_id").fetchone()[0] != APP_ID:
                raise ValueError(f"destination is not a PoC metadata catalogue: {out}")
    with tempfile.NamedTemporaryFile(dir=out.parent, prefix=f".{out.name}.", delete=False) as handle:
        tmp = Path(handle.name)
    try:
        with closing(sqlite3.connect(tmp)) as db:
            populate(db, records, summary["commits"])
            validate(db, summary["counts"])
            db.commit()
        os.replace(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("inventory", "build"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--root", type=Path, default=KB.parent / "poc")
        cmd.add_argument("--json", action="store_true")
        if name == "build":
            cmd.add_argument("--out", type=Path, default=KB / "poc.sqlite")
    args = parser.parse_args(argv)
    try:
        records, summary = inventory(args.root)
        errors = [f'{r["source"]}/{r["path"]}: {r["reason"]}' for r in records if r["status"] == "failed"]
        for source, counts in summary["counts"].items():
            if counts["included"] == 0:
                errors.append(f"{source}: no templates included")
        if args.command == "build":
            for source, dirty_lines in (summary.get("dirty") or {}).items():
                if dirty_lines:
                    errors.append(
                        f"{source}: dirty worktree ({len(dirty_lines)} uncommitted/untracked changes); clean or commit before build"
                    )
        if args.command == "build" and not errors:
            publish(args.out, records, summary)
        if args.json:
            result = dict(summary, errors=errors)
            if args.command == "inventory":
                result["files"] = [{k: v for k, v in r.items() if k != "template"} for r in records]
            print(json_text(result))
        else:
            for source, counts in summary["counts"].items():
                print(source, summary["commits"][source][:12], json_text(counts))
            print("duplicate upstream IDs:", json_text(summary["duplicate_ids"]))
            for error in errors:
                print(error, file=sys.stderr)
            if args.command == "build" and not errors:
                print("published", args.out)
        return int(bool(errors))
    except (ValueError, OSError, sqlite3.Error, subprocess.CalledProcessError) as exc:
        print(f"catalogue: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
