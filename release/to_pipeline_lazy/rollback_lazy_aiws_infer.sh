#!/bin/bash
# Run on PIPELINE: put back aiws_infer.py 440ba5e9 + code_preprocess.py + func_extract.py from ~/bak_lazy.
# Must be run BEFORE rollback_to_V25b.sh (the older aiws_infer needs the two files).
set -e
B=~/bak_lazy
for D in ~/whitesec-gpu/app ~/whitesec-infra/pipeline/codebert; do
  T="$B/$(echo "$D" | tr '/' '_')"
  [ -d "$T" ] || continue
  sudo cp -a "$T/aiws_infer.py.old" "$D/aiws_infer.py"
  for f in code_preprocess.py func_extract.py; do [ -f "$T/$f" ] && sudo cp -a "$T/$f" "$D/$f"; done
  echo "restored $D"
done
sudo systemctl restart whitesec-gpu && sleep 40
curl -s localhost:8090/health | python3 -c "import sys,json;h=json.load(sys.stdin);print('health:',h['status'],'| scanner',h['scanner_version'])"
