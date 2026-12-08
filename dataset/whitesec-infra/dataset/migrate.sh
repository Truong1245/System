#!/bin/bash
# Ap dung migration chua chay cho 2 database tren may Dataset (chay lai an toan).
#   bash ~/whitesec-infra/dataset/migrate.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
apply() {  # db thu_muc
  for f in "$ROOT/db/$2"/*.sql; do
    v=$(basename "$f" .sql)
    if sudo -u postgres psql -X -tA -d "$1" -c "SELECT 1 FROM pg_tables WHERE schemaname='public' AND tablename='schema_migrations'" | grep -q 1 \
       && sudo -u postgres psql -X -tA -d "$1" -c "SELECT 1 FROM public.schema_migrations WHERE version='$v'" | grep -q 1; then
      echo "$1/$v: da ap dung"
    else
      sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -d "$1" < "$f" && echo "$1/$v: OK"
    fi
  done
}
apply whitesec whitesec
apply whitesec_logs logs
