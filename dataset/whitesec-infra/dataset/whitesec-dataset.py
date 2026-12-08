#!/usr/bin/env python3
"""whitesec-dataset - CodeBERT Dataset Storage tren Dataset (Data Server, 192.168.12.202).

  whitesec-dataset release v1 du_lieu.jsonl      # 1 file JSONL co truong split
  whitesec-dataset release v1 thu_muc_csv/       # train.csv, val.csv|validation.csv, test.csv (dinh dang 01_prepare_data.py)
  whitesec-dataset release v2.2 dataset_v2.2/    # v2.6: train/val/test.jsonl cua dataset_model (nhieu nhan, 'labels')
  whitesec-dataset list
  whitesec-dataset verify v1

Dataset chi nam o day (file + manifest + SHA-256), KHONG nap vao PostgreSQL.
Security Worker (Pipeline) lay ban chi doc qua rsync (khoa bi gioi han -ro) de kiem tra model khi nap.

Moi mau can: sample_id (hoac id), code, language (hoac programming_language), split va
  - 1 nhan: label (hoac cls_gt) thuoc 6 lop + SAFE, HOAC
  - nhieu nhan (v2.6): labels = danh sach con cua 6 nhom (rong = mau am, khong thuoc 6 nhom).
    INSECURE_AUTHENTICATION (ten trong dataset_model) duoc doi thanh AUTHENTICATION_WEAKNESS (ten chung ha tang).
Tuy chon: cwes (list hoac chuoi "CWE-89;CWE-79"), metadata (object) va moi cot khac (dua vao metadata).
TAP TEST mac dinh KHONG dua vao ban phat hanh (May Pipeline doc duoc kho nay); chi dem so luong + SHA-256.
  Them --include-test neu that su can (vd. danh gia cuoi mot lan ngoai luong tu dong).
Thu muc nguon co DATA_CARD.md (dataset_model): SHA-256 cua train/val/test.jsonl phai khop DATA_CARD.
Ban phat hanh la CHI DOC; sua du lieu => phat hanh phien ban moi.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HOME = Path.home()
RELEASES = Path(os.environ.get("WHITESEC_DATA_ROOT", str(HOME / "whitesec-data"))) / "datasets"
GROUPS6 = {"SQL_INJECTION", "XSS", "OS_COMMAND_INJECTION", "PATH_TRAVERSAL",
           "AUTHENTICATION_WEAKNESS", "HARDCODED_CREDENTIALS"}
LABELS = GROUPS6 | {"SAFE"}
ALIASES = {"INSECURE_AUTHENTICATION": "AUTHENTICATION_WEAKNESS"}
SPLITS = {"train": "train", "val": "validation", "valid": "validation", "validation": "validation", "test": "test"}
VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
csv.field_size_limit(sys.maxsize)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fail(msg: str):
    print(f"LOI: {msg}", file=sys.stderr)
    sys.exit(1)


def read_rows(src: Path):
    if src.is_dir() and any((src / f"{n}.jsonl").is_file() for n in ("train", "val", "validation", "test")):
        for name in ("train", "val", "validation", "test"):
            f = src / f"{name}.jsonl"
            if f.is_file():
                with f.open(encoding="utf-8") as fh:
                    for i, line in enumerate(fh, 1):
                        if line.strip():
                            try:
                                row = json.loads(line)
                            except json.JSONDecodeError as e:
                                fail(f"{f.name}:{i} JSON khong hop le: {e}")
                            row.setdefault("split", name)
                            yield f"{f.name}:{i}", row
        return
    if src.is_dir():
        found = False
        for name in ("train", "val", "validation", "test"):
            f = src / f"{name}.csv"
            if f.is_file():
                found = True
                with f.open(encoding="utf-8-sig", newline="") as fh:
                    for i, row in enumerate(csv.DictReader(fh), 1):
                        row.setdefault("split", name)
                        yield f"{f.name}:{i}", row
        if not found:
            fail(f"{src} khong co train.csv / val.csv / test.csv")
    elif src.suffix.lower() == ".jsonl":
        with src.open(encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                if line.strip():
                    try:
                        yield f"{src.name}:{i}", json.loads(line)
                    except json.JSONDecodeError as e:
                        fail(f"{src.name}:{i} JSON khong hop le: {e}")
    elif src.suffix.lower() == ".csv":
        with src.open(encoding="utf-8-sig", newline="") as fh:
            for i, row in enumerate(csv.DictReader(fh), 1):
                yield f"{src.name}:{i}", row
    else:
        fail("Chi nhan .jsonl, .csv hoac thu muc chua train/val/test.csv")


def normalize(where: str, row: dict, problems: list):
    get = lambda *keys: next((row[k] for k in keys if row.get(k) not in (None, "")), None)
    sid = get("sample_id", "id")
    code = get("code")
    multi = isinstance(row.get("labels"), list)
    if multi:
        labels = sorted({ALIASES.get(str(x).strip().upper(), str(x).strip().upper()) for x in row["labels"]})
        bad = [x for x in labels if x not in GROUPS6]
        if bad:
            problems.append(f"{where}: labels {bad} khong thuoc 6 nhom {sorted(GROUPS6)}")
        label = labels[0] if len(labels) == 1 else "SAFE" if not labels else "MULTI"
    else:
        label = (get("label", "cls_gt") or "").strip().upper()
        label = ALIASES.get(label, label)
        labels = [] if label == "SAFE" else [label]
    language = (get("language", "programming_language") or "").strip()
    split = SPLITS.get(str(get("split") or "").strip().lower())
    cwes = get("cwes", "cwe") or []
    if isinstance(cwes, str):
        cwes = [c.strip() for c in re.split(r"[;,|]", cwes) if c.strip()]
    for field, value in (("sample_id", sid), ("code", code), ("language", language)):
        if not value:
            problems.append(f"{where}: thieu {field}")
    if not multi and label not in LABELS:
        problems.append(f"{where}: nhan '{label}' khong thuoc {sorted(LABELS)}")
    if not split:
        problems.append(f"{where}: split khong hop le (train/validation/test)")
    skip = {"sample_id", "id", "code", "label", "cls_gt", "language", "programming_language", "split", "cwes", "cwe",
            "metadata", "labels", "label_vector"}
    metadata = dict(row.get("metadata") or {}) if isinstance(row.get("metadata"), dict) else {}
    metadata.update({k: v for k, v in row.items() if k not in skip and v not in (None, "")})
    code = str(code or "")
    return {
        "sample_id": str(sid or ""), "language": language, "label": label, "labels": labels,
        "label_mode": "multi" if multi else "single",
        "cwes": [str(c) for c in cwes], "split": split or "",
        "code": code, "code_sha256": sha256_bytes(code.encode("utf-8")), "metadata": metadata,
    }


def cmd_release(args):
    if not VERSION_RE.match(args.version):
        fail("Ten phien ban chi gom chu, so, . _ -")
    out = RELEASES / args.version
    if out.exists():
        fail(f"Phien ban {args.version} da ton tai. Ban phat hanh khong duoc sua; hay dat phien ban moi.")
    src = Path(args.source).expanduser().resolve()
    problems, samples = [], []
    for where, row in read_rows(src):
        samples.append(normalize(where, row, problems))
    if not samples:
        problems.append("Khong co mau nao")
    ids = Counter(s["sample_id"] for s in samples)
    problems += [f"sample_id trung: {k} ({n} lan)" for k, n in ids.items() if n > 1]
    by_hash = {}
    for s in samples:
        by_hash.setdefault(s["code_sha256"], []).append(s)
    for h, group in by_hash.items():
        if len({s["split"] for s in group}) > 1:
            problems.append(f"Ro ri du lieu: cung mot doan code o nhieu split ({', '.join(s['sample_id'] for s in group[:5])})")
        if len({tuple(s["labels"]) for s in group}) > 1:
            problems.append(f"Nhan mau thuan cho cung doan code ({', '.join(s['sample_id'] for s in group[:5])})")
    src_files = ([src / f"{n}.csv" for n in ("train", "val", "validation", "test")] +
                 [src / f"{n}.jsonl" for n in ("train", "val", "validation", "test")]) if src.is_dir() else [src]
    files_sha = {f.name: sha256_bytes(f.read_bytes()) for f in src_files if f.is_file()}
    card = src / "DATA_CARD.md" if src.is_dir() else None
    card_hashes = {}
    if card and card.is_file():   # dataset_model: "- `train.jsonl`: `<sha256>`"
        # v2.2: "- `train.jsonl`: `<sha>`" ; v2.3: "- train.jsonl: `<sha>`"
        card_hashes = dict(re.findall(r"- `?(\w+\.jsonl)`?: `([0-9a-f]{64})`", card.read_text(encoding="utf-8")))
        if not card_hashes:
            print("CANH BAO: DATA_CARD.md khong co dong SHA-256 nao doc duoc - khong doi chieu duoc", file=sys.stderr)
        for name, want in card_hashes.items():
            if name in files_sha and files_sha[name] != want:
                problems.append(f"{name}: SHA-256 {files_sha[name][:12]}... KHONG khop DATA_CARD ({want[:12]}...)")
    if problems:
        print("\n".join(problems[:200]))
        fail(f"{len(problems)} van de - chua phat hanh. Sua du lieu nguon roi chay lai.")

    def counts(rows):
        neg = "NEGATIVE" if any(r["label_mode"] == "multi" for r in rows) else "SAFE"
        lab, cell = Counter(), {}
        for r in rows:
            keys = r["labels"] or [neg]
            lab.update(keys)
            for k in keys:
                cell.setdefault(r["split"], {}).setdefault(k, Counter())[r["language"]] += 1
        return {"split": dict(Counter(r["split"] for r in rows)), "label": dict(lab),
                "language": dict(Counter(r["language"] for r in rows)),
                "unit": dict(Counter(str((r["metadata"] or {}).get("unit", "function")) for r in rows)),
                "multi_label_samples": sum(1 for r in rows if len(r["labels"]) > 1),
                # bang nhom x ngon ngu theo tung split (D6 / bao cao)
                "label_x_language": {sp: {k: dict(v) for k, v in sorted(d.items())} for sp, d in sorted(cell.items())}}

    all_counts = counts(samples)
    test_excluded = 0
    if not args.include_test:
        test_excluded = sum(1 for s in samples if s["split"] == "test")
        samples = [s for s in samples if s["split"] != "test"]
    samples.sort(key=lambda s: (["train", "validation", "test"].index(s["split"]), s["sample_id"]))
    body = "".join(json.dumps(s, ensure_ascii=False, sort_keys=True) + "\n" for s in samples).encode("utf-8")
    digest = sha256_bytes(body)
    manifest = {
        "schema_version": 2, "version": args.version,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sample_count": len(samples), "sha256": digest,
        "files": {"samples.jsonl": digest},
        "label_mode": "multi" if any(s["label_mode"] == "multi" for s in samples) else "single",
        "counts": counts(samples),
        "counts_all_splits": all_counts,
        "test_split": {"included": bool(args.include_test), "excluded_samples": test_excluded,
                       "note": "Tap test chi dung danh gia cuoi MOT lan, ngoai luong tu dong"},
        "source": {"name": src.name, "note": args.note or "",
                   # SHA-256 file nguon - doi chieu voi DATA_CARD / run_config.json (dataset_sha256) cua model
                   "files_sha256": files_sha, "data_card_sha256": card_hashes,
                   "data_card_match": (all(files_sha.get(k) == v for k, v in card_hashes.items())
                                       if card_hashes else None)},
        "rules": "SAFE / NEGATIVE = khong thuoc 6 nhom; khong co nghia ma an toan tuyet doi.",
    }
    tmp = RELEASES / f".{args.version}.tmp"
    tmp.mkdir(parents=True)
    (tmp / "samples.jsonl").write_bytes(body)
    (tmp / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for f in tmp.iterdir():
        f.chmod(0o444)
    tmp.rename(out)
    out.chmod(0o555)
    (RELEASES / "LATEST").write_text(args.version + "\n")
    print(json.dumps({k: manifest[k] for k in ("version", "sample_count", "sha256", "label_mode", "test_split", "counts")},
                     ensure_ascii=False, indent=2))
    if manifest["source"]["data_card_match"]:
        print("SHA-256 train/val/test.jsonl: KHOP DATA_CARD")
    print(f"\nDA PHAT HANH {args.version} tai {out}")


def load_release(version: str):
    d = RELEASES / version
    if not d.is_dir():
        fail(f"Khong co phien ban {version}")
    m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    body = (d / "samples.jsonl").read_bytes()
    if sha256_bytes(body) != m["sha256"]:
        fail(f"{version}: checksum KHONG khop manifest - du lieu da bi sua")
    return d, m, body


def cmd_list(_):
    RELEASES.mkdir(parents=True, exist_ok=True)
    latest = (RELEASES / "LATEST").read_text().strip() if (RELEASES / "LATEST").exists() else None
    rows = []
    for d in sorted(p for p in RELEASES.iterdir() if p.is_dir() and not p.name.startswith(".")):
        try:
            m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
            rows.append({"version": d.name, "samples": m.get("sample_count"), "sha256": m.get("sha256"),
                         "latest": d.name == latest})
        except (OSError, ValueError):
            rows.append({"version": d.name, "error": "manifest loi"})
    print(json.dumps({"releases_dir": str(RELEASES), "latest": latest, "releases": rows}, ensure_ascii=False, indent=2))


def cmd_verify(args):
    _, m, _ = load_release(args.version)
    print(f"{args.version}: checksum OK ({m['sample_count']} mau)")



def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("release"); r.add_argument("version"); r.add_argument("source"); r.add_argument("--note")
    r.add_argument("--include-test", action="store_true", help="dua ca tap test vao ban phat hanh (mac dinh KHONG)")
    sub.add_parser("list")
    v = sub.add_parser("verify"); v.add_argument("version")
    a = ap.parse_args()
    {"release": cmd_release, "list": cmd_list, "verify": cmd_verify}[a.cmd](a)


if __name__ == "__main__":
    main()
