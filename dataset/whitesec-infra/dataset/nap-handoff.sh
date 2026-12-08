#!/bin/bash
# v2.6 - May Dataset (192.168.12.202): nap goi ban giao cua nhom (dataset_model / make_handoff.py) vao kho.
#   bash ~/whitesec-infra/dataset/nap-handoff.sh ~/whitesec-data/incoming/handoff_v2.2.zip \
#        [~/whitesec-data/incoming/handoff_model_v22_sel_e8.zip]
# 1. Giai nen AN TOAN vao ~/whitesec-data/incoming/<ten zip>/ (khong ghi de, chan ../ va symlink)
# 2. Kiem SHA256SUMS.txt cua goi (moi file)
# 3. whitesec-dataset release <phien ban>   (tap test KHONG dua vao kho; chi dem so + SHA-256)
# 4. whitesec-model publish <model> --dataset <phien ban>   (LATEST -> model moi)
# Lan quet tiep theo, may Pipeline tu kiem tra model tren tap validation roi moi dung.
set -euo pipefail
INC="$HOME/whitesec-data/incoming"
die() { printf '\nDUNG: %s\n' "$*" >&2; exit 1; }
[ $# -ge 1 ] || die "Cach dung: nap-handoff.sh handoff_<dataset>.zip [handoff_model_<run>.zip]"
command -v whitesec-dataset >/dev/null && command -v whitesec-model >/dev/null || die "Chua cai whitesec-dataset / whitesec-model (upgrade v2.6)"
install -d -m 700 "$INC"

extract() {   # $1 = zip -> in ra thu muc giai nen
  python3 -I - "$1" "$INC" <<'PY'
import hashlib, sys, zipfile
from pathlib import Path
zp, inc = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
out = inc / zp.stem
if out.exists():
    print(out); sys.exit(0)
tmp = inc / f".{zp.stem}.tmp"
if tmp.exists():
    sys.exit(f"Con thu muc do dang {tmp} - doi ten no roi chay lai")
tmp.mkdir()
with zipfile.ZipFile(zp) as z:
    for i in z.infolist():
        name = i.filename.replace("\\", "/")
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if name.startswith("/") or ".." in parts or (i.external_attr >> 16) & 0o170000 == 0o120000:
            sys.exit(f"Duong dan khong an toan trong zip: {name}")
        if i.is_dir() or not parts:
            continue
        t = tmp.joinpath(*parts)
        t.parent.mkdir(parents=True, exist_ok=True)
        with z.open(i) as src, open(t, "xb") as dst:
            while b := src.read(1 << 20):
                dst.write(b)
sums = tmp / "SHA256SUMS.txt"
if not sums.is_file():
    sys.exit("Goi khong co SHA256SUMS.txt")
# SHA256SUMS.txt cua make_handoff.py liet ke CA dataset lan model (dung chung cho 2 zip):
# moi file co trong zip (tru README/SHA256SUMS) phai co dong khop; dong cua file thuoc zip kia bo qua.
want = {}
for line in sums.read_text(encoding="utf-8").splitlines():
    if line.strip():
        digest, _, rel = line.strip().partition("  ")
        want[rel.strip().lstrip("*").replace("\\", "/")] = digest.lower()
n = 0
for p in sorted(x for x in tmp.rglob("*") if x.is_file()):
    rel = p.relative_to(tmp).as_posix()
    if rel in ("SHA256SUMS.txt", "README_HANDOFF.md"):
        continue
    if rel not in want:
        sys.exit(f"{rel} khong co trong SHA256SUMS.txt")
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    if h.hexdigest() != want[rel]:
        sys.exit(f"SHA-256 KHONG khop: {rel}")
    n += 1
if n == 0:
    sys.exit("Zip khong co file du lieu nao")
tmp.rename(out)
print(out)
print(f"  {n} file khop SHA256SUMS.txt", file=sys.stderr)
PY
}

DZ="$(readlink -f "$1")"; [ -f "$DZ" ] || die "Khong thay $1"
DS_DIR="$(extract "$DZ")"
DS_SUB=$(find "$DS_DIR" -maxdepth 1 -type d -name 'dataset_*' | head -1)
[ -n "$DS_SUB" ] || die "Khong thay thu muc dataset_* trong $DS_DIR"
VER="${DS_SUB##*/dataset_}"
echo "== Dataset $VER ($DS_SUB)"
if whitesec-dataset list | grep -q "\"version\": \"$VER\""; then
  echo "  Da phat hanh $VER truoc do - kiem tra lai:"; whitesec-dataset verify "$VER"
else
  whitesec-dataset release "$VER" "$DS_SUB" --note "goi ban giao $(basename "$DZ")" > "$INC/release-$VER.log" \
    || { tail -30 "$INC/release-$VER.log"; die "Phat hanh dataset $VER that bai (chi tiet: $INC/release-$VER.log)"; }
  grep -E "KHOP DATA_CARD|DA PHAT HANH" "$INC/release-$VER.log" | sed 's/^/  /'
fi
python3 - "$HOME/whitesec-data/datasets/$VER/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
a = m.get("counts_all_splits") or m["counts"]
print(f"  Mau trong kho: {m['sample_count']} | theo split (ca test): {a['split']} | test dua vao kho: "
      f"{(m.get('test_split') or {}).get('included')}")
print(f"  Mau co nhieu nhan: {a.get('multi_label_samples')} | don vi: {a.get('unit')}")
langs = ["Python", "Java", "JavaScript", "PHP"]
for sp, tab in (a.get("label_x_language") or {}).items():
    print(f"\n  Nhom x ngon ngu - {sp}")
    print("  " + f"{'nhom':<26}" + "".join(f"{l:>11}" for l in langs) + f"{'tong':>8}")
    order = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "AUTHENTICATION_WEAKNESS",
             "HARDCODED_CREDENTIALS", "NEGATIVE", "SAFE"]
    for g in [x for x in order if x in tab or x not in ("NEGATIVE", "SAFE")]:   # nhom 0 mau van hien (o trong)
        row = tab.get(g, {})
        print("  " + f"{g:<26}" + "".join(f"{row.get(l, 0):>11}" for l in langs) + f"{sum(row.values()):>8}")
PY

if [ $# -ge 2 ]; then
  MZ="$(readlink -f "$2")"; [ -f "$MZ" ] || die "Khong thay $2"
  M_DIR="$(extract "$MZ")"
  M_SUB=$(find "$M_DIR" -maxdepth 1 -type d -name 'model_*' | head -1)
  [ -n "$M_SUB" ] || die "Khong thay thu muc model_* trong $M_DIR"
  NAME="${M_SUB##*/model_}"
  echo "== Model $NAME"
  if whitesec-model list | grep -q "\"name\": \"$NAME\""; then
    echo "  Da phat hanh $NAME truoc do"; whitesec-model verify "$NAME"; whitesec-model use "$NAME"
  else
    whitesec-model publish "$NAME" "$M_DIR" --dataset "$VER" --note "goi ban giao $(basename "$MZ")" | tail -8
  fi
fi
echo; whitesec-model list | python3 -c 'import json,sys; d=json.load(sys.stdin); print("Model dang phat hanh (LATEST):", d["latest"])'
echo -e "\nNAP GOI BAN GIAO: XONG"
