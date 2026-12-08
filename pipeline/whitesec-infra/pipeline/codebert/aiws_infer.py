import argparse, hashlib, json, sys
from pathlib import Path

LANG_BY_EXT = {".py": "Python", ".java": "Java", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
               ".cjs": "JavaScript", ".php": "PHP"}
OUT_OF_SCOPE_EXT = {".ts", ".tsx"}
MIN_FUNC_LINES = 2
SNIPPET_CONTEXT = 5
try:
    SCANNER_VERSION = hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:12]
except Exception:
    SCANNER_VERSION = "unknown"


def lizard_units(rel, text, language, min_lines=MIN_FUNC_LINES, context=SNIPPET_CONTEXT, not_scored=None):
    import lizard
    lines = text.splitlines()
    try:
        funcs = lizard.analyze_file.analyze_source_code(rel, text).function_list
    except Exception:
        funcs = []
    units, inside = [], [False] * (len(lines) + 2)
    seen = {}
    for f in funcs:
        s, e = int(f.start_line), int(f.end_line)
        for i in range(s, min(e, len(lines)) + 1):
            inside[i] = True
        if e - s + 1 < min_lines:
            if not_scored is not None:
                nm = f.name or "<anonymous>"
                not_scored.append({"id": f"{rel}::{nm}@L{s}", "file": rel, "function": nm, "start": s, "end": e,
                                   "language": language, "unit": "function", "reason": "lt_min_lines"})
            continue
        name = f.name or "<anonymous>"
        key = f"{rel}::{name}@L{s}"
        if key in seen:
            continue
        seen[key] = 1
        units.append({"id": key, "file": rel, "function": name, "start": s, "end": e, "language": language,
                      "unit": "function", "code": "\n".join(lines[s - 1:e])})
    size = 2 * context + 1
    i = 1
    while i <= len(lines):
        if inside[i]:
            i += 1
            continue
        j = i
        while j <= len(lines) and not inside[j]:
            j += 1
        for s in range(i, j, size):
            e = min(s + size - 1, j - 1)
            chunk = lines[s - 1:e]
            if sum(1 for x in chunk if x.strip()) >= 2:
                units.append({"id": f"{rel}::<module:{s}-{e}>", "file": rel, "function": f"<module:{s}-{e}>",
                              "start": s, "end": e, "language": language, "unit": "module_snippet",
                              "code": "\n".join(chunk)})
        i = j
    return units


def _whole_file(rel, f, language, reason):
    try:
        with open(f, "rb") as fh:
            n = sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1 << 20), b"")) + 1
    except OSError:
        n = None
    return {"id": f"{rel}::<file>", "file": rel, "function": "<file>", "start": 1, "end": n, "language": language,
            "unit": "file", "reason": reason}


def scan_units(root, excludes=(), max_file_bytes=1_000_000, not_scored=None, context=False):
    root = Path(root)
    ns = not_scored if not_scored is not None else []
    units, skipped = [], {"too_large": 0, "excluded": 0, "files": 0, "minified": 0, "out_of_scope_ext": 0}
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.is_symlink():
            continue
        ext = f.suffix.lower()
        rel = f.relative_to(root).as_posix()
        in_excl = any(part in excludes for part in rel.split("/")[:-1])
        if ext in OUT_OF_SCOPE_EXT:
            skipped["out_of_scope_ext"] += 1
            if not in_excl:
                ns.append(_whole_file(rel, f, "TypeScript", "out_of_scope_ext"))
            continue
        if ext not in LANG_BY_EXT:
            continue
        if f.name.lower().endswith(".min.js"):
            skipped["minified"] += 1
            if not in_excl:
                ns.append(_whole_file(rel, f, LANG_BY_EXT[ext], "minified"))
            continue
        if in_excl:
            skipped["excluded"] += 1
            continue
        if f.stat().st_size > max_file_bytes:
            skipped["too_large"] += 1
            ns.append(_whole_file(rel, f, LANG_BY_EXT[ext], "too_large"))
            continue
        skipped["files"] += 1
        text = f.read_text(encoding="utf-8", errors="replace")
        fu = lizard_units(rel, text, LANG_BY_EXT[ext], not_scored=ns)
        if context and fu:
            import tao_khoi
            st = tao_khoi.add_context(fu, text, LANG_BY_EXT[ext])
            skipped["context_units"] = skipped.get("context_units", 0) + st["with_context"]
            skipped["context_parse_error"] = skipped.get("context_parse_error", 0) + st["parse_error"]
        units += fu
    return units, skipped


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["units"])
    ap.add_argument("--root", default=".")
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--max-file-bytes", type=int, default=1_000_000)
    ap.add_argument("--context", action="store_true")
    a = ap.parse_args(argv)
    ns = []
    if a.context:
        sys.path.insert(0, str(Path(__file__).resolve().parent / "tao_khoi"))
        import tao_khoi
        ok, bad = tao_khoi.manifest_ok()
        if not ok:
            sys.exit(f"tao_khoi bi sua (sha lech): {bad}")
    units, skipped = scan_units(a.root, set(a.exclude), a.max_file_bytes, not_scored=ns, context=a.context)
    sys.stdout.write(json.dumps({"units": units, "skipped": skipped, "not_scored": ns,
                                 "scanner_version": SCANNER_VERSION,
                                 "context_version": tao_khoi.VERSION if a.context else None}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
