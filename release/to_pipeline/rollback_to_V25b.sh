#!/bin/bash
# Run on PIPELINE: return the GPU service to V25b and restore aiws_infer.py + gate_5x5.json from ~/bak_v27b.
# Then on DATASET run:  whitesec-model use V25b
set -e
G=~/whitesec-gpu; B=~/bak_v27b; GATE=~/whitesec-infra/security-config/gate/gate_5x5.json
[ -f "$B/aiws_infer.py.old" ] && sudo cp "$B/aiws_infer.py.old" "$G/app/aiws_infer.py"
[ -f "$B/gate_5x5.json.old" ] && cp "$B/gate_5x5.json.old" "$GATE"
echo V25b | sudo tee "$G/models/ACTIVE.txt"
sudo systemctl restart whitesec-gpu && sleep 30
sudo journalctl -u whitesec-gpu -n 30 --no-pager | grep -i -E "nap|V25b|loi|error|GPU CHUNG" | tail -6
sha256sum "$G/app/aiws_infer.py" "$GATE"
echo "Now on DATASET: whitesec-model use V25b"
