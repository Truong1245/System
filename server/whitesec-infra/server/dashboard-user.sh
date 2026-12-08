#!/bin/bash
# Quan ly tai khoan dang nhap dashboard (chay tren Server). Mat khau nhap an, luu dang bam scrypt.
#   bash ~/whitesec-infra/server/dashboard-user.sh add <ten>       tao tai khoan
#   bash ~/whitesec-infra/server/dashboard-user.sh passwd <ten>    doi mat khau (dang xuat moi phien)
#   bash ~/whitesec-infra/server/dashboard-user.sh disable <ten>   khoa tai khoan
#   bash ~/whitesec-infra/server/dashboard-user.sh list
set -euo pipefail
[ $# -ge 1 ] || { sed -n '3,6p' "$0"; exit 1; }
exec "$HOME/whitesec-api/.venv/bin/python" -c '
import os, runpy, sys
for line in open("/etc/whitesec/api.env"):
    if "=" in line and not line.startswith("#"):
        k, v = line.rstrip("\n").split("=", 1)
        os.environ.setdefault(k, v)
app = os.path.expanduser("~/whitesec-api")
sys.path.insert(0, app)
sys.argv = ["dashboard-user"] + sys.argv[1:]
runpy.run_path(os.path.join(app, "scan_requests.py"), run_name="__main__")
' "$1" "${2:-x}"
