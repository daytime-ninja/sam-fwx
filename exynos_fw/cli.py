"""Script-friendly command line.

Every command prints exactly one JSON document on stdout (``--pretty`` to indent);
progress goes to stderr (silence with ``-q``). Exit codes:

    0  success, everything verified
    1  finished, but some verification failed (see "errors" / "invalid_files")
    2  bad usage or unreadable input
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

from . import __version__
from .cache import Cache

EXIT_OK, EXIT_VERIFY, EXIT_USAGE = 0, 1, 2


def _default_cache(out: str) -> str:
    return os.environ.get("EXYNOS_FW_CACHE") or os.path.join(os.path.dirname(os.path.abspath(out)) or ".",
                                                               ".exynos_fw_cache")


def _emit(obj, pretty: bool) -> None:
    s = json.dumps(obj, indent=1 if pretty else None, sort_keys=True, default=str)
    sys.stdout.write(s + "\n")
    sys.stdout.flush()


def _logger(quiet: bool):
    t0 = time.time()

    def log(msg: str) -> None:
        if not quiet:
            sys.stderr.write("[%7.1fs] %s\n" % (time.time() - t0, msg))
            sys.stderr.flush()
    return log


def _load_manifest(out: str):
    p = os.path.join(out, "manifest.jsonl")
    if not os.path.exists(p):
        raise FileNotFoundError("no manifest.jsonl in %s (run extract first)" % out)
    with open(p, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _resolve_out(out: str) -> str:
    """Accept either <out>/<build> or <out> containing exactly one build."""
    if os.path.exists(os.path.join(out, "manifest.jsonl")):
        return out
    subs = [d for d in os.listdir(out) if os.path.exists(os.path.join(out, d, "manifest.jsonl"))] \
        if os.path.isdir(out) else []
    if len(subs) == 1:
        return os.path.join(out, subs[0])
    if len(subs) > 1:
        raise FileNotFoundError("several builds in %s, pick one: %s" % (out, ", ".join(sorted(subs))))
    raise FileNotFoundError("no extraction found in %s" % out)


# ---- commands ------------------------------------------------------------------------------------

def cmd_scan(a) -> int:
    from . import tarmd5, lz4
    pkgs = tarmd5.find_packages(a.firmware)
    out = []
    for p in pkgs:
        members = []
        with open(p.path, "rb") as f:
            for m in p.members:
                d = {"name": m.name, "size": m.size, "offset": m.offset}
                if m.compressed:
                    f.seek(m.offset)
                    try:
                        info = lz4.frame_info(f.read(32))
                        if "content_size" in info:
                            d["uncompressed_size"] = info["content_size"]
                    except lz4.LZ4Error:
                        pass
                members.append(d)
        out.append({"slot": p.slot, "file": os.path.basename(p.path), "size": os.path.getsize(p.path),
                    "md5": p.md5_expected, "members": members})
    _emit({"firmware": os.path.abspath(a.firmware), "packages": out}, a.pretty)
    return EXIT_OK


def cmd_extract(a) -> int:
    from .pipeline import CATEGORIES, Run
    cats = CATEGORIES if a.only in (None, "all") else [c.strip() for c in a.only.split(",")]
    bad = [c for c in cats if c not in CATEGORIES]
    if bad:
        _emit({"error": "unknown categories: %s" % ", ".join(bad), "valid": list(CATEGORIES)}, a.pretty)
        return EXIT_USAGE
    cache = Cache(a.cache or _default_cache(a.out))
    run = Run(a.firmware, a.out, cache, list(cats), _logger(a.quiet), verify_md5=a.verify_md5,
              force=a.force)
    rep = run.run()
    brief = {k: rep[k] for k in ("ok", "build", "output", "manifest", "categories", "seconds",
                                 "errors", "warnings", "validation", "categories_summary", "cache")
             if k in rep}
    brief["stages"] = {k: v for k, v in rep["stages"].items() if k != "partitions"}
    if not a.full:
        brief["validation"] = dict(rep["validation"], invalid_files=rep["validation"]["invalid_files"][:25])
        brief["stages"].pop("super", None)
        brief["report"] = os.path.join(rep["output"], "report.json")
    _emit(rep if a.full else brief, a.pretty)
    return EXIT_OK if rep["ok"] else EXIT_VERIFY


def cmd_verify(a) -> int:
    """Re-hash every materialised file and re-run its validator (ignores the cache memo)."""
    import hashlib
    from . import validate, trustlet, tzar, ecdsa
    out = _resolve_out(a.out)
    recs = _load_manifest(out)
    # load root certs from the extracted tzar rootcert libraries so chains can be checked
    certs = []
    for r in recs:
        if r["path"].startswith("derived/tzar/rootcerts/") and r["path"].endswith(".der"):
            with open(os.path.join(out, *r["path"].split("/")), "rb") as f:
                c = ecdsa.parse_cert(f.read())
            certs.append(c)
    trustlet.register_roots(certs)
    problems = []
    checked = 0
    for r in recs:
        if r["kind"] == "symlink":
            continue
        if a.category and a.category not in r["categories"]:
            continue
        p = os.path.join(out, *r["path"].split("/"))
        if not os.path.exists(p):
            problems.append({"path": r["path"], "problem": "missing"})
            continue
        with open(p, "rb") as f:
            data = f.read()
        checked += 1
        if hashlib.sha256(data).hexdigest() != r["sha256"]:
            problems.append({"path": r["path"], "problem": "sha256 mismatch"})
            continue
        if a.hash_only:
            continue
        v = validate.validate(r["path"], data)
        if v["ok"] is False:
            problems.append({"path": r["path"], "problem": "invalid", "type": v["type"],
                             "errors": v["errors"]})
        elif r.get("valid") is not None and v["ok"] != r["valid"]:
            problems.append({"path": r["path"], "problem": "validation result differs from manifest"})
    _emit({"output": out, "checked": checked, "ok": not problems, "problems": problems}, a.pretty)
    return EXIT_OK if not problems else EXIT_VERIFY


def cmd_ls(a) -> int:
    out = _resolve_out(a.out)
    recs = _load_manifest(out)
    rx = re.compile(a.grep, re.I) if a.grep else None
    res = []
    for r in recs:
        if a.category and a.category not in r["categories"]:
            continue
        if a.type and r.get("type") != a.type:
            continue
        if a.partition and r["partition"] != a.partition:
            continue
        if a.invalid and r.get("valid") is not False:
            continue
        if a.kind and r["kind"] != a.kind:
            continue
        if rx and not (rx.search(r["path"]) or rx.search(r["source"])):
            continue
        res.append(r if a.long else {k: r.get(k) for k in ("path", "type", "size", "valid", "sha256")})
    total = len(res)
    if a.limit:
        res = res[:a.limit]
    _emit({"output": out, "count": total, "shown": len(res), "entries": res}, a.pretty)
    return EXIT_OK


def cmd_show(a) -> int:
    out = _resolve_out(a.out)
    recs = _load_manifest(out)
    hits = [r for r in recs if r["path"] == a.path or r["source"] == a.path
            or r["path"].endswith(a.path) or r["source"].endswith(a.path)]
    if not hits:
        _emit({"error": "no manifest entry matches %s" % a.path}, a.pretty)
        return EXIT_USAGE
    extra = []
    if any("trustlets" in h["categories"] for h in hits):
        ip = os.path.join(out, "derived", "trustlets", "index.json")
        if os.path.exists(ip):
            with open(ip, encoding="utf-8") as f:
                idx = json.load(f)
            srcs = {h["source"] for h in hits}
            extra = [t for t in idx if t["source"] in srcs]
    _emit({"output": out, "matches": hits[:a.limit], "count": len(hits), "trustlet_details": extra}, a.pretty)
    return EXIT_OK


def cmd_cache(a) -> int:
    root = a.cache or os.environ.get("EXYNOS_FW_CACHE")
    if not root:
        _emit({"error": "give --cache DIR or set EXYNOS_FW_CACHE"}, a.pretty)
        return EXIT_USAGE
    c = Cache(root)
    if a.action == "stats":
        _emit(c.stats(), a.pretty)
    elif a.action == "gc":
        _emit(c.gc(drop_stages=a.drop_stages), a.pretty)
    elif a.action == "find":
        if not a.pattern:
            _emit({"error": "cache find needs a pattern"}, a.pretty)
            return EXIT_USAGE
        _emit({"matches": c.find(a.pattern, a.limit or 50)}, a.pretty)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="exynos-fw", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--pretty", action="store_true", help="indent JSON output")
        p.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")

    p = sub.add_parser("scan", help="list packages and members of a firmware directory (no extraction)")
    p.add_argument("firmware")
    common(p)
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("extract", help="extract, verify and index the selected categories")
    p.add_argument("firmware", help="directory with the BL_/AP_/... .tar.md5 files")
    p.add_argument("-o", "--out", required=True, help="output root; results go to <out>/<build>")
    p.add_argument("--only", help="comma list of: tzar,trustlets,vendor-libs,framework,sepolicy (default all)")
    p.add_argument("--cache", help="cache directory (default: $EXYNOS_FW_CACHE or <out>/../.exynos_fw_cache)")
    p.add_argument("--verify-md5", action="store_true", help="also check the Odin MD5 of the BL/AP tars")
    p.add_argument("--force", action="store_true", help="ignore selection/validation memos (objects are reused)")
    p.add_argument("--full", action="store_true", help="print the whole report instead of a summary")
    common(p)
    p.set_defaults(fn=cmd_extract)

    p = sub.add_parser("verify", help="re-hash and re-validate every file of an extraction")
    p.add_argument("out")
    p.add_argument("--category")
    p.add_argument("--hash-only", action="store_true")
    common(p)
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("ls", help="query the manifest")
    p.add_argument("out")
    p.add_argument("--category")
    p.add_argument("--type", help="elf, zip, trustlet, cil, contexts, selinux-policy, ...")
    p.add_argument("--partition")
    p.add_argument("--kind", choices=("file", "symlink", "derived"))
    p.add_argument("--grep", help="regex on output path or source chain")
    p.add_argument("--invalid", action="store_true", help="only files that failed validation")
    p.add_argument("--long", action="store_true", help="full records")
    p.add_argument("--limit", type=int, default=0)
    common(p)
    p.set_defaults(fn=cmd_ls)

    p = sub.add_parser("show", help="full record(s) for a path or source (suffix match)")
    p.add_argument("out")
    p.add_argument("path")
    p.add_argument("--limit", type=int, default=20)
    common(p)
    p.set_defaults(fn=cmd_show)

    p = sub.add_parser("cache", help="cache maintenance")
    p.add_argument("action", choices=("stats", "gc", "find"))
    p.add_argument("pattern", nargs="?")
    p.add_argument("--cache")
    p.add_argument("--drop-stages", action="store_true", help="gc: also delete partition images")
    p.add_argument("--limit", type=int, default=0)
    common(p)
    p.set_defaults(fn=cmd_cache)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (FileNotFoundError, NotADirectoryError, PermissionError) as e:
        _emit({"error": str(e)}, getattr(a, "pretty", False))
        return EXIT_USAGE
    except Exception as e:  # keep the one-JSON-document contract even on crashes
        import traceback
        _emit({"error": "%s: %s" % (type(e).__name__, e), "traceback": traceback.format_exc()},
              getattr(a, "pretty", False))
        return EXIT_VERIFY


if __name__ == "__main__":
    sys.exit(main())
