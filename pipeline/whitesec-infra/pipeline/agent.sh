#!/bin/bash
# WhiteSec agent - Pipeline. Orchestrator tren Server goi qua khoa SSH bi gioi han
# (command=, from=192.168.12.200). Chi 2 lenh; khong co shell.
#   health   : trang thai Docker / worker / dich vu CodeBERT GPU (v2.9) / model
#   run-job  : Job Receiver - nhan noi dung job (JSON qua stdin), kiem tra, bat Security Worker
set -uo pipefail
cmd="${SSH_ORIGINAL_COMMAND:-}"
src="${SSH_CLIENT:-local}"; src="${src%% *}"
case "$cmd" in
  health)
    echo "host=$(hostname)"
    echo "docker=$(systemctl is-active docker 2>/dev/null || true)"
    echo "worker_service=$(systemctl is-active whitesec-worker.service 2>/dev/null || true)"
    # v2.9: CodeBERT chi chay tren dich vu GPU (URL lay tu cau hinh whitesec-worker.service)
    echo "codebert=$(/usr/bin/python3 - <<'PY' 2>/dev/null || echo gpu_check_error
import json, pathlib, shlex, subprocess, urllib.request
env = subprocess.run(["systemctl", "show", "-p", "Environment", "--value", "whitesec-worker.service"],
                     capture_output=True, text=True, timeout=10).stdout
url = dict(x.split("=", 1) for x in shlex.split(env) if "=" in x).get("WHITESEC_AI_GPU_URL", "").rstrip("/")
if not url:
    print("gpu_not_configured")
else:
    tok = pathlib.Path.home() / ".config/whitesec/aiws-token"
    req = urllib.request.Request(url + "/health", headers={"Authorization": "Bearer " + (tok.read_text().strip() if tok.exists() else "")})
    try:
        h = json.load(urllib.request.urlopen(req, timeout=4))
        print(f"gpu_{h.get('status')} {h.get('device')} {str(h.get('gpu_name') or '').replace(' ', '_')} sha={str(h.get('checkpoint_sha256'))[:12]}")
    except Exception:
        print("gpu_unreachable " + url)
PY
)"
    echo "model=$(python3 -c 'import json,pathlib;print(json.loads((pathlib.Path.home()/"whitesec-work/models/active.json").read_text())["name"])' 2>/dev/null || echo none)"
    echo "inbox=$(ls ~/whitesec-work/inbox/job-*.json 2>/dev/null | wc -l)"
    echo "disk_free=$(df -h / | awk 'NR==2 {print $4}')"
    ;;
  run-job)
    /usr/bin/python3 /usr/local/bin/whitesec-job-receiver
    rc=$?
    logger -t whitesec-agent "src=$src cmd=$cmd result=$rc"
    exit $rc
    ;;
  *)
    logger -t whitesec-agent "src=$src cmd=${cmd:0:80} result=denied"
    echo "DENIED: lenh khong nam trong danh sach cho phep" >&2
    exit 2
    ;;
esac
logger -t whitesec-agent "src=$src cmd=$cmd result=ok"
