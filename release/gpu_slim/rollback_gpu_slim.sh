#!/usr/bin/env bash
# bash rollback_gpu_slim.sh ~/bak_gpu_slim/<thoi_gian>  -> tra lai aiws_infer.py e8c01a3b
set -euo pipefail
BAK=${1:?can duong dan backup}
sudo cp -a "$BAK/aiws_infer.py" ~/whitesec-gpu/app/aiws_infer.py
sudo systemctl restart whitesec-gpu
for i in $(seq 1 60); do curl -sf -m 5 http://localhost:8090/health >/dev/null 2>&1 && break; sleep 3; done
sha256sum ~/whitesec-gpu/app/aiws_infer.py | cut -c1-16
curl -s http://localhost:8090/health | python3 -c "import sys,json;h=json.load(sys.stdin);print('health',h['status'],'| scanner',h['scanner_version'])"
