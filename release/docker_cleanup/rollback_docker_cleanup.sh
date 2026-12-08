#!/usr/bin/env bash
# bash rollback_docker_cleanup.sh ~/bak_docker_cleanup/<thoi_gian>
set -euo pipefail
BAK=${1:?can duong dan backup}
D=~/whitesec-infra/pipeline/codebert
cp -a "$BAK/aiws_infer.py" "$BAK/Dockerfile" "$D/"
cp -a "$BAK/moved/code_preprocess.py" "$BAK/moved/func_extract.py" "$D/"
docker tag aiws-codebert:cpu-bak-e7be160c aiws-codebert:cpu
sha256sum "$D/aiws_infer.py" | cut -c1-16
echo "da tra lai ban e7be160c (file + image)"
