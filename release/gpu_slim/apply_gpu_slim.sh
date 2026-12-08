#!/usr/bin/env bash
# Thay ~/whitesec-gpu/app/aiws_infer.py (e8c01a3b, 827 dong) bang ban gon (V27b, ac2212bebef47fd8, 288 dong). Chay tren Pipeline.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
APP=~/whitesec-gpu/app
OLD=e8c01a3b0e06be49
NEW=ac2212bebef47fd8
BAK=~/bak_gpu_slim/$(date +%Y%m%d-%H%M%S)
[ "$(cat ~/whitesec-gpu/models/ACTIVE.txt)" = "V27b" ] || { echo "DUNG: ACTIVE khong phai V27b"; exit 1; }
[ "$(sha256sum "$APP/aiws_infer.py" | cut -c1-16)" = "$OLD" ] || { echo "DUNG: aiws_infer.py hien tai khong phai $OLD"; exit 1; }
[ "$(sha256sum "$HERE/aiws_infer.py" | cut -c1-16)" = "$NEW" ] || { echo "DUNG: file moi sai sha"; exit 1; }
EXEC=$(systemctl cat whitesec-gpu 2>/dev/null | grep -E '^ExecStart' || true)
echo "dich vu: $EXEC"
echo "$EXEC" | grep -q aiws_gpu_chung.py || { echo "DUNG: dich vu khong chay aiws_gpu_chung.py - gui dong ExecStart cho Claude"; exit 1; }
PID=$(systemctl show -p MainPID --value whitesec-gpu)
TOKEN=$(sudo cat /proc/$PID/environ | tr '\0' '\n' | sed -n 's/^AIWS_API_TOKEN=//p')
[ -n "$TOKEN" ] || { echo "DUNG: khong doc duoc AIWS_API_TOKEN cua dich vu"; exit 1; }

python3 "$HERE/make_units.py" "$APP" > /tmp/gpu_units.json
predict() { curl -sf -m 600 -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data-binary @/tmp/gpu_units.json http://localhost:8090/v1/predict > "$1"; }
wait_up() { for i in $(seq 1 60); do curl -sf -m 5 http://localhost:8090/health > /tmp/gpu_health.json 2>/dev/null && return 0; sleep 3; done; return 1; }
echo "cham thu bang ban CU ..."; predict /tmp/gpu_old.json

mkdir -p "$BAK"; cp -a "$APP/aiws_infer.py" "$BAK/"
echo "backup: $BAK"
restore() {
  echo "!! LOI -> tra lai ban cu"; sudo cp -a "$BAK/aiws_infer.py" "$APP/aiws_infer.py"
  sudo systemctl restart whitesec-gpu; wait_up && echo "da tra lai, dich vu chay lai"; exit 1; }
trap restore ERR

sudo cp "$HERE/aiws_infer.py" "$APP/aiws_infer.py"
sudo systemctl restart whitesec-gpu
wait_up || { sudo journalctl -u whitesec-gpu -n 30 --no-pager; false; }
python3 -c "import json;h=json.load(open('/tmp/gpu_health.json'));print('health',h['status'],'| scanner',h['scanner_version'],'| model',h['model_dir'].split('/')[-1])"
echo "cham thu bang ban MOI ..."; predict /tmp/gpu_new.json
python3 "$HERE/compare.py" /tmp/gpu_old.json /tmp/gpu_new.json
trap - ERR
echo "DAT: aiws_infer.py GPU da thay ($NEW). Ban cu: $BAK. Rollback: bash $HERE/rollback_gpu_slim.sh $BAK"
