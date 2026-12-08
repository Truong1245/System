#!/bin/bash
# Run on PIPELINE from ~/to_pipeline_lazy. Replaces aiws_infer.py (440ba5e9 -> e8c01a3b: code_preprocess / func_extract
# imported only where the old head512 model and diff/files commands use them) and MOVES the two files to ~/bak_lazy
# (not deleted). Same for ~/whitesec-infra/pipeline/codebert only if its aiws_infer.py is also 440ba5e9.
set -e
H="$(cd "$(dirname "$0")" && pwd)"
B=~/bak_lazy; OLD=440ba5e910b2ddd74e645c739e9da8aef81a330f08d462e7240ae93b46dfaf52
cd "$H" && sha256sum -c SHA256SUMS_lazy.txt
[ "$(cat ~/whitesec-gpu/models/ACTIVE.txt)" = "V27b" ] || { echo "ACTIVE is not V27b - stop"; exit 1; }
mkdir -p "$B"
for D in ~/whitesec-gpu/app ~/whitesec-infra/pipeline/codebert; do
  [ -f "$D/aiws_infer.py" ] || { echo "skip $D (no aiws_infer.py)"; continue; }
  if [ "$(sha256sum "$D/aiws_infer.py" | cut -c1-64)" != "$OLD" ]; then
    echo "skip $D: aiws_infer.py is $(sha256sum "$D/aiws_infer.py" | cut -c1-8), not 440ba5e9 - left unchanged"; continue
  fi
  T="$B/$(echo "$D" | tr '/' '_')"; mkdir -p "$T"
  sudo cp -a "$D/aiws_infer.py" "$T/aiws_infer.py.old"
  sudo cp "$H/app/aiws_infer.py" "$D/aiws_infer.py"
  for f in code_preprocess.py func_extract.py; do [ -f "$D/$f" ] && sudo mv "$D/$f" "$T/$f"; done
  sudo find "$D/__pycache__" -name "code_preprocess*.pyc" -o -name "func_extract*.pyc" 2>/dev/null | xargs -r sudo mv -t "$T/"
  echo "updated $D -> backup $T"; ls "$T"
done
sudo systemctl restart whitesec-gpu && sleep 40
sudo journalctl -u whitesec-gpu -n 60 --no-pager | grep -i -E "nap|V27b|error|traceback|ModuleNotFound|GPU CHUNG" | tail -8
curl -s localhost:8090/health | python3 -c "import sys,json;h=json.load(sys.stdin);print('health:',h['status'],'| model',h['model_dir'].split('/')[-1],'| scanner',h['scanner_version'])"
echo "Expect scanner e8c01a3b0e06. Next: run one small scan on the Dashboard. Keep ~/bak_lazy until rollback is no longer needed."
