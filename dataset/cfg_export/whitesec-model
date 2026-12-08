#!/usr/bin/env python3
"""whitesec-model - Model Artifact Storage tren Dataset (Data Server, 192.168.12.202).

  whitesec-model publish c03_v51 ~/whitesec-data/incoming/checkpoints --dataset v5_1_e03
  whitesec-model list
  whitesec-model verify c03_v51

Hai dang model:
  * cu (c03_v51 + verifier): SHA256SUMS, gate_config.json, c03_v51/, verifier_codebert_v51/.
  * v2.6 - nhieu nhan (dataset_model, make_handoff.py): thu muc giai nen handoff_model_<run>.zip
      SHA256SUMS.txt + model_<run>/{checkpoint/, thresholds.json, metrics_val.json, run_config.json}
    whitesec-model publish v22_sel_e8 ~/whitesec-data/incoming/handoff_model_v22_sel_e8 --dataset v2.2
    Kiem: moi file cua model_<run>/ co trong SHA256SUMS.txt va khop; run_config.json dataset_sha256.val
    phai khop val.jsonl cua dataset --dataset (model duoc train dung dataset nay).
publish: kiem checksum tung file -> chep vao kho -> CHI DOC -> SHA256SUMS + MODEL.json -> LATEST.
--dataset: phien ban dataset dung de kiem tra model khi Security Worker nap (Training / evaluation data).
Ban phat hanh khong duoc sua; model moi => ten moi.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(os.environ.get("WHITESEC_DATA_ROOT", str(Path.home() / "whitesec-data")))
MODELS, DATASETS = ROOT / "models", ROOT / "datasets"
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
REQUIRED = ["SHA256SUMS", "gate_config.json", "c03_v51/model.safetensors", "c03_v51/config.json",
            "c03_v51/labels.json", "c03_v51/run_info.json", "verifier_codebert_v51/model.safetensors"]


def fail(msg):
    print(f"LOI: {msg}", file=sys.stderr)
    sys.exit(1)


def file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_sums(d: Path):
    """Nhu `sha256sum -c SHA256SUMS`: moi dong '<sha>  <duong dan>' phai khop."""
    entries = 0
    for line in (d / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, rel = line.partition("  ")
        rel = rel.lstrip("*").strip()
        p = (d / rel).resolve()
        if d.resolve() not in p.parents or not p.is_file():
            fail(f"SHA256SUMS tro toi file khong co: {rel}")
        if file_sha(p) != digest.strip().lower():
            fail(f"{rel}: checksum KHONG khop SHA256SUMS")
        entries += 1
    if not entries:
        fail("SHA256SUMS rong")
    return entries


ML_REQUIRED = ["thresholds.json", "metrics_val.json", "run_config.json", "checkpoint/config.json",
               "checkpoint/model.safetensors"]
GROUPS6 = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "INSECURE_AUTHENTICATION",
           "HARDCODED_CREDENTIALS"]


def find_multilabel(src: Path):
    """-> (thu muc model, file SHA256SUMS.txt cua goi ban giao, tien to duong dan trong file do) hoac None."""
    def ok(d):
        return (d / "thresholds.json").is_file() and (d / "checkpoint" / "config.json").is_file()
    if ok(src):
        sums = src / "SHA256SUMS.txt" if (src / "SHA256SUMS.txt").is_file() else src.parent / "SHA256SUMS.txt"
        return src, sums, src.name + "/"
    cands = [d for d in src.iterdir() if d.is_dir() and ok(d)] if src.is_dir() else []
    if len(cands) == 1:
        return cands[0], src / "SHA256SUMS.txt", cands[0].name + "/"
    if len(cands) > 1:
        fail(f"Nhieu thu muc model trong {src}: {[d.name for d in cands]}")
    return None


def check_handoff_sums(model_dir: Path, sums: Path, prefix: str):
    """Moi file trong model_dir phai co dong '<sha>  <prefix><duong dan>' khop trong SHA256SUMS.txt."""
    if not sums.is_file():
        fail(f"Khong co {sums.name} (goi ban giao cua make_handoff.py) - khong kiem tra duoc toan ven")
    want = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        digest, _, rel = line.strip().partition("  ")
        rel = rel.lstrip("*").strip().replace("\\", "/")
        if rel.startswith(prefix):
            want[rel[len(prefix):]] = digest.lower()
    files = sorted(p.relative_to(model_dir).as_posix() for p in model_dir.rglob("*") if p.is_file())
    if not files:
        fail(f"{model_dir} rong")
    for rel in files:
        if rel not in want:
            fail(f"{prefix}{rel} khong co trong {sums.name}")
        if file_sha(model_dir / rel) != want[rel]:
            fail(f"{prefix}{rel}: checksum KHONG khop {sums.name}")
    missing = sorted(set(want) - set(files))
    if missing:
        fail(f"Thieu file so voi {sums.name}: {missing[:10]}")
    return len(files)


def publish_multilabel(a, model_dir: Path, sums: Path, prefix: str):
    missing = [f for f in ML_REQUIRED if not (model_dir / f).is_file()]
    if missing:
        fail(f"Thieu {missing} trong {model_dir}")
    n = check_handoff_sums(model_dir, sums, prefix)
    cfg = json.loads((model_dir / "run_config.json").read_text(encoding="utf-8"))
    th = json.loads((model_dir / "thresholds.json").read_text(encoding="utf-8"))
    metrics = json.loads((model_dir / "metrics_val.json").read_text(encoding="utf-8"))
    groups = cfg.get("groups") or GROUPS6
    if sorted(groups) != sorted(GROUPS6) or sorted(th) != sorted(GROUPS6):
        fail(f"groups/thresholds khong dung 6 nhom: {groups} / {sorted(th)}")
    if metrics.get("macro_f1") is None:
        fail("metrics_val.json khong co macro_f1 - khong co gi de kiem tra lai khi nap")
    man = json.loads((DATASETS / a.dataset / "manifest.json").read_text(encoding="utf-8"))
    ds_val = (man.get("source") or {}).get("files_sha256", {}).get("val.jsonl")
    want_val = (cfg.get("dataset_sha256") or {}).get("val")
    if not ds_val or ds_val != want_val:
        fail(f"Model KHONG duoc train/chon nguong tren dataset {a.dataset}: val.jsonl {str(ds_val)[:12]} "
             f"!= run_config {str(want_val)[:12]}")
    MODELS.mkdir(parents=True, exist_ok=True)
    tmp = MODELS / f".{a.name}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(model_dir, tmp)
    tmp.chmod(0o755)
    lines = []
    for p in sorted(x for x in tmp.rglob("*") if x.is_file()):
        lines.append(f"{file_sha(p)}  {p.relative_to(tmp).as_posix()}")
    (tmp / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    check_sums(tmp)
    meta = {"schema_version": 2, "name": a.name, "format": "multilabel_sigmoid",
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "checkpoint_sha256": file_sha(tmp / "SHA256SUMS"), "files_checked": n,
            "dataset_version": a.dataset, "groups": groups, "thresholds": th,
            "expected_val_macro_f1": metrics["macro_f1"],
            "expected_false_alarm": metrics.get("all_zero_false_alarm_rate"),
            "train_data_sha256": cfg.get("dataset_sha256"), "max_len": cfg.get("max_len", 512),
            "truncation": cfg.get("truncation"), "base_model": cfg.get("model"), "versions": cfg.get("versions"),
            "best_val_macro_f1": metrics["macro_f1"],
            "size_bytes": sum(p.stat().st_size for p in tmp.rglob("*") if p.is_file()), "note": a.note or ""}
    (tmp / "MODEL.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    for p in sorted(tmp.rglob("*"), reverse=True):
        p.chmod(0o555 if p.is_dir() else 0o444)
    tmp.chmod(0o555)
    tmp.rename(MODELS / a.name)
    (MODELS / "LATEST").write_text(a.name + "\n")
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    print(f"\nDA PHAT HANH MODEL {a.name} (nhieu nhan) tai {MODELS / a.name} - LATEST -> {a.name}")


def cmd_publish(a):
    if not NAME_RE.match(a.name):
        fail("Ten model chi gom chu, so, . _ -")
    out = MODELS / a.name
    if out.exists():
        fail(f"Model {a.name} da ton tai. Ban phat hanh khong duoc sua; hay dat ten moi.")
    src = Path(a.source).expanduser().resolve()
    ds = DATASETS / a.dataset / "manifest.json"
    if not ds.is_file():
        fail(f"Chua co dataset {a.dataset} (whitesec-dataset release truoc)")
    ml = find_multilabel(src)
    if ml:
        return publish_multilabel(a, *ml)
    missing = [f for f in REQUIRED if not (src / f).is_file()]
    if missing:
        fail(f"Thieu {missing} trong {src} (khong phai model cu c03_v51, cung khong phai goi model nhieu nhan)")
    n = check_sums(src)
    run_info = json.loads((src / "c03_v51" / "run_info.json").read_text())
    MODELS.mkdir(parents=True, exist_ok=True)
    tmp = MODELS / f".{a.name}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(src, tmp)
    tmp.chmod(0o755)          # nguon co the chi doc; can ghi MODEL.json truoc khi khoa lai
    check_sums(tmp)
    meta = {"schema_version": 1, "name": a.name, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "checkpoint_sha256": file_sha(tmp / "SHA256SUMS"), "files_checked": n,
            "dataset_version": a.dataset, "best_val_macro_f1": run_info.get("best_val_macro_f1"),
            "size_bytes": sum(p.stat().st_size for p in tmp.rglob("*") if p.is_file()), "note": a.note or ""}
    (tmp / "MODEL.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    for p in sorted(tmp.rglob("*"), reverse=True):
        p.chmod(0o555 if p.is_dir() else 0o444)
    tmp.chmod(0o555)
    tmp.rename(out)
    (MODELS / "LATEST").write_text(a.name + "\n")
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    print(f"\nDA PHAT HANH MODEL {a.name} tai {out}")


def cmd_list(_):
    MODELS.mkdir(parents=True, exist_ok=True)
    latest = (MODELS / "LATEST").read_text().strip() if (MODELS / "LATEST").exists() else None
    rows = []
    for d in sorted(p for p in MODELS.iterdir() if p.is_dir() and not p.name.startswith(".")):
        try:
            m = json.loads((d / "MODEL.json").read_text())
            rows.append({"name": d.name, "checkpoint_sha256": m.get("checkpoint_sha256"),
                         "dataset_version": m.get("dataset_version"), "latest": d.name == latest})
        except (OSError, ValueError):
            rows.append({"name": d.name, "error": "MODEL.json loi"})
    print(json.dumps({"models_dir": str(MODELS), "latest": latest, "models": rows}, ensure_ascii=False, indent=2))


def cmd_verify(a):
    d = MODELS / a.name
    if not (d / "MODEL.json").is_file():
        fail(f"Khong co model {a.name}")
    m = json.loads((d / "MODEL.json").read_text())
    n = check_sums(d)
    if file_sha(d / "SHA256SUMS") != m["checkpoint_sha256"]:
        fail("SHA256SUMS da bi thay doi so voi MODEL.json")
    print(f"{a.name}: {n} file khop checksum")


def cmd_use(a):
    cmd_verify(a)
    (MODELS / "LATEST").write_text(a.name + "\n")
    print(f"LATEST -> {a.name}. Lan quet tiep theo, may Pipeline se nap model nay (model moi: kiem tra tren val truoc).")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("publish"); p.add_argument("name"); p.add_argument("source")
    p.add_argument("--dataset", required=True); p.add_argument("--note")
    sub.add_parser("list")
    v = sub.add_parser("verify"); v.add_argument("name")
    u = sub.add_parser("use", help="doi model dang phat hanh (LATEST), vd. quay lai c03_v51"); u.add_argument("name")
    a = ap.parse_args()
    {"publish": cmd_publish, "list": cmd_list, "verify": cmd_verify, "use": cmd_use}[a.cmd](a)


if __name__ == "__main__":
    main()
