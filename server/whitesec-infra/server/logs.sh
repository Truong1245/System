#!/bin/bash
# Xem Centralized Log Storage (database whitesec_logs tren may Dataset) bang tai khoan quan tri.
# Status & Results API KHONG doc log; chi quan tri vien xem tai day.
#   bash ~/whitesec-infra/server/logs.sh [so_dong]      (hoi mat khau sudo cua tai khoan dataset)
N="${1:-30}"
[[ "$N" =~ ^[0-9]+$ ]] || { echo "So dong phai la so"; exit 1; }
ssh -t dataset "sudo -u postgres psql -X -d whitesec_logs -c \"SELECT to_char(created_at AT TIME ZONE 'Asia/Ho_Chi_Minh','MM-DD HH24:MI:SS') AS gio, source, category, level, job_id, left(message,110) AS message FROM public.events ORDER BY id DESC LIMIT $N\""
