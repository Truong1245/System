#!/bin/bash
# WhiteSec agent - Dataset (Data Server). Orchestrator tren Server goi qua khoa SSH bi gioi han (command=).
# Chi chay cac lenh trong danh sach; khong co shell.
set -uo pipefail
cmd="${SSH_ORIGINAL_COMMAND:-}"
src="${SSH_CLIENT:-local}"; src="${src%% *}"
case "$cmd" in
  health)
    echo "host=$(hostname)"
    echo "postgresql=$(systemctl is-active postgresql 2>/dev/null || true)"
    echo "disk_free=$(df -h / | awk 'NR==2 {print $4}')"
    ;;
  storage-status)
    python3 - <<'PY'
import json, subprocess
def run(c):
    try:
        return json.loads(subprocess.run(c, capture_output=True, text=True, timeout=30).stdout)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:200]}
print(json.dumps({"datasets": run(["whitesec-dataset", "list"]), "models": run(["whitesec-model", "list"])}))
PY
    ;;
  *)
    logger -t whitesec-agent "src=$src cmd=${cmd:0:80} result=denied"
    echo "DENIED: lenh khong nam trong danh sach cho phep" >&2
    exit 2
    ;;
esac
rc=$?
logger -t whitesec-agent "src=$src cmd=$cmd result=$rc"
exit $rc
