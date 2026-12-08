#!/usr/bin/env bash
# Thay aiws_infer.py (ban gon, chi mode units) cho image aiws-codebert:cpu. Chay tren Pipeline.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=~/whitesec-infra/pipeline/codebert
IMG=aiws-codebert:cpu
BAKIMG=aiws-codebert:cpu-bak-e7be160c
TS=$(date +%Y%m%d-%H%M%S)
BAK=~/bak_docker_cleanup/$TS
OLD=e7be160ce9286253
NEW=$(sha256sum "$HERE/aiws_infer.py" | cut -c1-16)
SAMPLE=${SAMPLE:-$HOME/whitesec-infra}

cd "$D"
cur=$(sha256sum aiws_infer.py | cut -c1-16)
[ "$cur" = "$OLD" ] || { echo "DUNG: aiws_infer.py la $cur, khong phai $OLD"; exit 1; }
[ "$NEW" = "1c9f6f4392b0ce8f" ] || [ -n "${SKIP_NEW_SHA:-}" ] || echo "canh bao: sha ban moi $NEW"
if [ -n "$(docker ps -q --filter ancestor=$IMG)" ]; then
  echo "DUNG: dang co container chay tu $IMG (job dang quet?) - doi xong roi chay lai"; docker ps --filter ancestor=$IMG; exit 1
fi
grep -q '^COPY aiws_infer.py code_preprocess.py func_extract.py ./' Dockerfile || { echo "DUNG: dong COPY trong Dockerfile khac du kien"; grep -n COPY Dockerfile; exit 1; }

mkdir -p "$BAK"
cp -a aiws_infer.py code_preprocess.py func_extract.py Dockerfile "$BAK/"
docker tag $IMG $BAKIMG
echo "backup: $BAK  + image $BAKIMG"

run_units() { docker run --rm --network none --read-only --tmpfs /tmp --memory 2g --cpus 2 --pids-limit 128 \
  --cap-drop ALL --security-opt no-new-privileges -v "$SAMPLE":/src:ro --entrypoint python "$1" aiws_infer.py \
  units --root /src --max-file-bytes 1000000 --exclude node_modules --exclude .git; }
echo "chay thu image CU tren $SAMPLE ..."; run_units $IMG > /tmp/units_old.json

cp "$HERE/aiws_infer.py" aiws_infer.py
mkdir -p "$BAK/moved"; mv code_preprocess.py func_extract.py "$BAK/moved/"
sed -i 's/^COPY aiws_infer.py code_preprocess.py func_extract.py \.\//COPY aiws_infer.py .\//' Dockerfile

rollback() {
  echo "!! LOI -> tra lai ban cu"
  cp -a "$BAK/aiws_infer.py" "$BAK/Dockerfile" "$D/"; cp -a "$BAK/moved/"*.py "$D/"
  docker tag $BAKIMG $IMG; exit 1; }
trap rollback ERR

docker build -t $IMG .
echo "chay thu image MOI ..."; run_units $IMG > /tmp/units_new.json
python3 - <<'P' || rollback
import json, sys
a = json.load(open("/tmp/units_old.json")); b = json.load(open("/tmp/units_new.json"))
va, vb = a.pop("scanner_version"), b.pop("scanner_version")
print("units", len(a["units"]), "not_scored", len(a["not_scored"]), a["skipped"])
print("scanner_version", va, "->", vb)
sys.exit(0 if a == b else 1)
P
trap - ERR
echo "DAT: output units giong het ban cu. aiws_infer.py $NEW, image $IMG da build lai."
echo "Ban cu: $BAK (file) va image $BAKIMG. Rollback: bash $HERE/rollback_docker_cleanup.sh $BAK"
