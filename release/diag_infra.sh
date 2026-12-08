#!/bin/bash
# Read-only health check. Run on EACH host (server, dataset, pipeline): bash diag_infra.sh 2>&1 | tee ~/diag_$(hostname).txt
# Changes nothing. Looks for: full disk, low RAM, failed services, upload size limits, GPU/OOM errors, recent errors.
J() { sudo -n journalctl "$@" 2>/dev/null || journalctl "$@" 2>/dev/null; }
echo "===== $(hostname) $(date -Is)"
echo "----- 1. DISK (>90% = problem; uploads fail when / or /tmp or docker dir is full)"
df -h -x tmpfs -x devtmpfs 2>/dev/null
for d in ~/whitesec-data ~/whitesec-work ~/whitesec-gpu ~/bak_v27 ~/bak_v27b ~/to_dataset ~/to_pipeline /var/lib/docker /tmp; do
  [ -e "$d" ] && du -sh "$d" 2>/dev/null
done
echo "----- 2. RAM / SWAP"
free -h
echo "----- 3. WHITESEC / WEB SERVICES"
systemctl list-units --all --no-pager 2>/dev/null | grep -i -E "whitesec|aiws|nginx|caddy|docker|gunicorn|uvicorn" | head -30
echo "failed:"; systemctl --failed --no-pager 2>/dev/null | head -15
echo "----- 4. DOCKER"
command -v docker >/dev/null && { sudo -n docker ps -a --format '{{.Names}}\t{{.Status}}' 2>/dev/null || docker ps -a --format '{{.Names}}\t{{.Status}}' 2>/dev/null; sudo -n docker system df 2>/dev/null; }
echo "----- 5. UPLOAD SIZE LIMITS (nginx / app)"
grep -R -n -i -E "client_max_body_size|client_body_timeout|proxy_read_timeout|proxy_request_buffering" /etc/nginx 2>/dev/null | head -20
grep -R -n -i -E "MAX_UPLOAD|MAX_CONTENT_LENGTH|max_upload|upload_limit|MAX_BYTES" ~/whitesec-* /etc/whitesec* 2>/dev/null --include=*.env --include=*.py --include=*.json --include=*.yml --include=*.yaml --include=*.conf | head -20
echo "----- 6. GPU (pipeline)"
command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=name,memory.used,memory.total,utilization.gpu --format=csv
[ -f ~/whitesec-gpu/models/ACTIVE.txt ] && echo "ACTIVE: $(cat ~/whitesec-gpu/models/ACTIVE.txt)"
[ -d ~/whitesec-gpu/models ] && ls ~/whitesec-gpu/models
echo "----- 7. ERRORS LAST 6 HOURS (whitesec*, nginx, docker)"
for u in $(systemctl list-units --all --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -i -E "whitesec|aiws|nginx|docker"); do
  n=$(J -u "$u" --since "-6h" --no-pager 2>/dev/null | grep -c -i -E "error|traceback|out of memory|killed|oom|no space|413|502|504|timeout|refused|lech|thieu")
  [ "$n" -gt 0 ] && { echo ">> $u: $n lines"; J -u "$u" --since "-6h" --no-pager | grep -i -E "error|traceback|out of memory|killed|oom|no space|413|502|504|timeout|refused|lech|thieu" | tail -8; }
done
echo "kernel OOM killer:"; J -k --since "-24h" --no-pager | grep -i -E "out of memory|oom-kill|killed process" | tail -5
[ -f /var/log/nginx/error.log ] && { echo "nginx error.log:"; sudo -n tail -n 15 /var/log/nginx/error.log 2>/dev/null || tail -n 15 /var/log/nginx/error.log; }
echo "===== done"
