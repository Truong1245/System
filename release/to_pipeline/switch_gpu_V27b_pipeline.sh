#!/bin/bash
# Run on PIPELINE from the uploaded folder (~/to_pipeline) AFTER: (1) Dataset published V27b, (2) one scan made the worker
# download ~/whitesec-work/models/store/V27b. Backs up everything it replaces into ~/bak_v27b (rollback_to_V25b.sh restores).
# No pass-2: models/V27b_xacminh must NOT exist.
set -e
H="$(cd "$(dirname "$0")" && pwd)"
S=~/whitesec-work/models/store/V27b; G=~/whitesec-gpu; B=~/bak_v27b
GATE=~/whitesec-infra/security-config/gate/gate_5x5.json
OLD_INFER=e7be160ce9286253495214a3272f7a99a5861e612008d6e45a6f9146837837b6
OLD_GATE=d2d5f08a1fea99379878995022284664688284c595e744d45dbe47de16465811
NEW_INFER_SCRIPT=$(python3 -c "import json;print(json.load(open('$H/locks/V27b.json'))['script_sha256']['scripts/infer_window.py'])")
cd "$H" && sha256sum -c SHA256SUMS_pipeline.txt
[ -d "$S" ] || { echo "Missing $S - run one scan on the Dashboard first (log 'chua kiem tra duoc tren GPU' is expected), then rerun"; exit 1; }
[ "$(sha256sum "$S/scripts/infer_window.py" | cut -c1-64)" = "$NEW_INFER_SCRIPT" ] || { echo "store/V27b/scripts/infer_window.py is not the V27b adapter - stop"; exit 1; }
[ "$(sha256sum "$G/app/aiws_infer.py" | cut -c1-64)" = "$OLD_INFER" ] || { echo "aiws_infer.py on server is not e7be160c - stop, send it back for review"; exit 1; }
[ "$(sha256sum "$GATE" | cut -c1-64)" = "$OLD_GATE" ] || { echo "gate_5x5.json on server is not d2d5f08a - stop, send it back for review"; exit 1; }
mkdir -p "$B"
sudo systemctl stop whitesec-gpu-autoload.timer 2>/dev/null || true
cat "$G/models/ACTIVE.txt" > "$B/ACTIVE.old"; echo "old ACTIVE: $(cat "$B/ACTIVE.old")"
cp -a "$G/app/aiws_infer.py" "$B/aiws_infer.py.old"
cp -a "$GATE" "$B/gate_5x5.json.old"
[ -e "$G/models/V27b" ] && { echo "$G/models/V27b already exists -> moved to $B"; sudo mv "$G/models/V27b" "$B/V27b.existing.$(date +%H%M%S)"; }
[ -e "$G/models/V27b_xacminh" ] && { echo "pass-2 folder found -> moved to $B (V27b runs without pass-2)"; sudo mv "$G/models/V27b_xacminh" "$B/V27b_xacminh.$(date +%H%M%S)"; }
[ -e "$G/locks/V27b.json" ] && sudo cp "$G/locks/V27b.json" "$B/V27b.json.existing"
cp -a "$S" "$G/models/V27b"
sudo cp "$H/locks/V27b.json" "$G/locks/V27b.json"
sudo cp "$H/app/aiws_infer.py" "$G/app/aiws_infer.py"
cp "$H/config/gate_5x5.json" "$GATE"
sha256sum "$G/locks/V27b.json" "$G/app/aiws_infer.py" "$GATE" "$G/models/V27b/thresholds.json" "$G/models/V27b/scripts/infer_window.py"
echo V27b | sudo tee "$G/models/ACTIVE.txt"
sudo systemctl restart whitesec-gpu && sleep 40
sudo journalctl -u whitesec-gpu -n 80 --no-pager | grep -i -E "nap|V27b|self_test|lech|thieu|loi|error|memory|GPU CHUNG|xacminh|luot" | tail -15
nvidia-smi --query-gpu=memory.used,memory.total --format=csv 2>/dev/null || true
echo "Next: run one scan -> worker checks V27b on validation via GPU (expected macro-F1 0.501, tolerance 0.01) -> activates."
echo "Keep whitesec-gpu-autoload.timer stopped (it was 'failed' before)."
