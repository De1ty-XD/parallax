"""Read-only lookup of template metadata, identifiers and source provenance."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys


KB = Path(__file__).resolve().parent


def _kb_db_path(name: str) -> Path:
    import os
    env_dir = os.environ.get("PARALLAX_KB_DIR")
    if env_dir:
        return Path(env_dir).resolve() / name
    local = KB / name
    parent = KB.parent.parent / "kb" / name
    if not local.exists() and parent.exists():
        return parent
    return local
BASE = """
    SELECT f.id, f.source, f.relpath, s.commit_hash, f.sha256, f.kind, f.status, f.reason,
           t.raw_id, t.title, t.severity, t.verification, t.tags_json, t.references_json,
           t.protocol, t.oob_audit_state, t.oob_audit_hits_json,
           t.mutation_audit_state, t.mutation_audit_hits_json
    FROM source_file f JOIN source_snapshot s USING(source)
    LEFT JOIN poc_template t ON t.file_id=f.id
"""


def readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def describe(db, row):
    item = dict(row)
    file_id = item.pop("id")
    for key in ("tags", "references", "oob_audit_hits", "mutation_audit_hits"):
        item[key] = json.loads(item.pop(key + "_json") or "[]")
    item["identifiers"] = [dict(r) for r in db.execute("""
        SELECT vuln_id,relation,field FROM template_vulnerability
        WHERE file_id=? ORDER BY vuln_id,relation,field
    """, (file_id,))]
    item["products"] = [dict(r) for r in db.execute("""
        SELECT vendor,product,raw_vendor,raw_product,field FROM template_product
        WHERE file_id=? ORDER BY field
    """, (file_id,))]
    item["surface_hints"] = [dict(r) for r in db.execute("""
        SELECT hint_kind,hint_value,specificity FROM template_surface_hint
        WHERE file_id=? ORDER BY specificity DESC, hint_kind, hint_value
    """, (file_id,))]
    return item


def by_id(db, vuln_id):
    identifier = vuln_id.strip().upper()
    result = {"id": identifier, "declared": [], "reference_only": []}
    rows = db.execute(BASE + """
        JOIN (SELECT DISTINCT file_id FROM template_vulnerability WHERE vuln_id=?) m ON f.id=m.file_id
        ORDER BY f.source,f.relpath
    """, (identifier,))
    for row in rows:
        item = describe(db, row)
        matches = [entry for entry in item["identifiers"] if entry["vuln_id"] == identifier]
        group = "declared" if any(m["relation"] == "declared" for m in matches) else "reference_only"
        result[group].append(dict(item, matches=matches))
    return result


def by_product(db, name, cve_path):
    name = name.strip().lower()
    aliases = []
    alias_status = "available"
    if cve_path.is_file():
        with closing(readonly(cve_path)) as cve:
            aliases = [dict(r) for r in cve.execute("""
                SELECT vendor, product, source, confidence FROM product_alias
                WHERE alias=? ORDER BY vendor,product
            """, (name,))]
    else:
        alias_status = "unavailable"
    matches = {}

    def collect(rows, basis):
        for row in rows:
            matches.setdefault(row["file_id"], []).append(dict(basis, field=row["field"],
                                                                vendor=row["vendor"], product=row["product"]))

    query = "SELECT file_id,field,vendor,product FROM template_product WHERE product=?"
    collect(db.execute(query, (name,)), {"kind": "direct"})
    for alias in aliases:
        collect(db.execute(query + " AND vendor=?", (alias["product"].lower(), alias["vendor"].lower())),
                {"kind": "alias", "alias": name, "alias_source": alias["source"]})
    results = []
    for file_id, reasons in matches.items():
        row = db.execute(BASE + " WHERE f.id=?", (file_id,)).fetchone()
        results.append(dict(describe(db, row), matches=reasons))
    results.sort(key=lambda item: (item["source"], item["relpath"]))
    return {"product": name, "alias_status": alias_status, "aliases": aliases, "results": results}


def by_path(db, source, path):
    row = db.execute(BASE + " WHERE f.source=? AND f.relpath=?", (source, path)).fetchone()
    return {"source": source, "path": path, "results": [describe(db, row)] if row else []}


VALID_OOB_STATES = ("matched", "no_known_hit", "indeterminate")


def parse_oob_states(oob_states):
    """严格解析 OOB 审计状态过滤条件；仅显式 'all' 返回 'all'，拒绝空串/空列表/未知状态。"""
    if isinstance(oob_states, str):
        raw_s = oob_states.strip()
        if raw_s.lower() == "all":
            return "all"
        items = [x.strip() for x in raw_s.split(",") if x.strip()]
    else:
        items = [str(x).strip() for x in (oob_states or ()) if str(x).strip()]
    if not items:
        raise ValueError("oob_states cannot be empty; pass explicit 'all' or valid state names")
    if len(items) == 1 and items[0].lower() == "all":
        return "all"
    invalid = [x for x in items if x not in VALID_OOB_STATES]
    if invalid:
        raise ValueError(f"invalid oob_state(s): {invalid}; valid={list(VALID_OOB_STATES)} or 'all'")
    out = []
    for x in items:
        if x not in out:
            out.append(x)
    return out


def _normalize_surface_paths(paths):
    out = []
    for raw in paths or ():
        s = str(raw or "").strip().split("?", 1)[0].split("#", 1)[0]
        if not s:
            continue
        if not s.startswith("/"):
            s = "/" + s
        if s not in out:
            out.append(s)
    return out


def by_surface(db, paths, *, min_specificity=0.75, oob_states=("no_known_hit",), case_insensitive=False):
    """按高特异性静态表面路径检索模板；默认精确匹配大小写并仅返回 oob_audit_state='no_known_hit'。"""
    parsed_oob = parse_oob_states(oob_states)
    norm_paths = _normalize_surface_paths(paths)
    oob_list = [] if parsed_oob == "all" else parsed_oob
    if not norm_paths:
        return {
            "paths": [],
            "min_specificity": float(min_specificity),
            "oob_states": "all" if parsed_oob == "all" else oob_list,
            "case_insensitive": bool(case_insensitive),
            "results": [],
        }
    query_vals = [p.lower() for p in norm_paths] if case_insensitive else norm_paths
    ph_paths = ",".join("?" * len(query_vals))
    params = [*query_vals, float(min_specificity)]
    oob_clause = ""
    if parsed_oob != "all":
        ph_oob = ",".join("?" * len(oob_list))
        oob_clause = f" AND t.oob_audit_state IN ({ph_oob})"
        params.extend(oob_list)
    path_expr = "LOWER(h.hint_value)" if case_insensitive else "h.hint_value"
    match_mode = "case_insensitive" if case_insensitive else "exact"
    sql = f"""
        SELECT h.file_id, h.hint_kind, h.hint_value, h.specificity
        FROM template_surface_hint h
        JOIN poc_template t ON t.file_id = h.file_id
        WHERE {path_expr} IN ({ph_paths}) AND h.specificity >= ?{oob_clause}
        ORDER BY h.specificity DESC, h.file_id
    """
    matched = {}
    for r in db.execute(sql, params):
        matched.setdefault(r["file_id"], []).append({
            "hint_kind": r["hint_kind"],
            "hint_value": r["hint_value"],
            "specificity": r["specificity"],
            "match_mode": match_mode,
        })
    results = []
    for file_id, reasons in matched.items():
        row = db.execute(BASE + " WHERE f.id=?", (file_id,)).fetchone()
        if row:
            results.append(dict(describe(db, row), surface_matches=reasons))
    results.sort(key=lambda item: (item["source"], item["relpath"]))
    return {
        "paths": norm_paths,
        "min_specificity": float(min_specificity),
        "oob_states": "all" if parsed_oob == "all" else oob_list,
        "case_insensitive": bool(case_insensitive),
        "results": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=_kb_db_path("poc.sqlite"))
    parser.add_argument("--cve-db", type=Path, default=_kb_db_path("cve.sqlite"))
    parser.add_argument("--json", action="store_true", help="compact JSON output")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--id")
    group.add_argument("--product")
    group.add_argument("--path")
    group.add_argument("--surface", nargs="+", help="one or more static HTTP paths")
    parser.add_argument("--source", choices=("nuclei", "afrog", "xray"))
    parser.add_argument("--oob-state", default="no_known_hit",
                        help="comma-separated OOB audit states for --surface, or explicit 'all'")
    parser.add_argument("--min-specificity", type=float, default=0.75)
    parser.add_argument("--ignore-case", action="store_true",
                        help="perform explicit case-insensitive path lookup for --surface")
    args = parser.parse_args(argv)
    if (args.path is None) != (args.source is None):
        parser.error("--source and --path must be supplied together")
    try:
        with closing(readonly(args.db)) as db:
            if args.id is not None:
                result = by_id(db, args.id)
            elif args.product is not None:
                result = by_product(db, args.product, args.cve_db)
            elif args.surface is not None:
                parsed_oob = parse_oob_states(args.oob_state)
                result = by_surface(
                    db, args.surface,
                    min_specificity=args.min_specificity,
                    oob_states=parsed_oob,
                    case_insensitive=bool(args.ignore_case),
                )
            else:
                result = by_path(db, args.source, args.path)
        print(json.dumps(result, ensure_ascii=False, indent=None if args.json else 2))
        return 0
    except (sqlite3.Error, OSError, ValueError) as exc:
        print(f"catalogue lookup: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
