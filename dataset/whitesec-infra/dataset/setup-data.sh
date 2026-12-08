#!/bin/bash
# Dataset - Data Server (192.168.12.202):
#   PostgreSQL Database (whitesec)      - ket qua; ket noi duoc tu Server (app) va Pipeline (worker), bat buoc TLS
#   Centralized Log Storage (whitesec_logs)
#   CodeBERT Dataset Storage  ~/whitesec-data/datasets   (whitesec-dataset)
#   Model Artifact Storage    ~/whitesec-data/models     (whitesec-model)
# Chay bang tai khoan thuong (script tu goi sudo):  bash ~/whitesec-infra/dataset/setup-data.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
say() { printf '\n=== %s ===\n' "$*"; }
die() { printf '\nDUNG: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" != 0 ] || die "Chay bang tai khoan thuong, khong dung sudo truoc lenh"
ip -4 -o addr | grep -q ' 192.168.12.202/24' || die "May nay chua co IP 192.168.12.202"

say "1. PostgreSQL + chung chi TLS rieng (CN=dataset)"
sudo apt-get update -q
sudo apt-get install -y -q postgresql openssl python3 rsync
V=$(ls /etc/postgresql | sort -V | tail -1); CONF=/etc/postgresql/$V/main
echo "PostgreSQL $V"
SSLD=/etc/postgresql/whitesec-tls
if ! sudo test -s "$SSLD/server.crt"; then
  sudo install -d -m 750 -o postgres -g postgres "$SSLD"
  sudo -u postgres openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=dataset" \
    -addext "subjectAltName=DNS:dataset,IP:192.168.12.202" \
    -keyout "$SSLD/server.key" -out "$SSLD/server.crt" 2>/dev/null
  sudo chmod 600 "$SSLD/server.key"; sudo chmod 644 "$SSLD/server.crt"
fi
sudo tee "$CONF/conf.d/10-whitesec.conf" >/dev/null <<EOF
listen_addresses = '*'
password_encryption = 'scram-sha-256'
ssl = on
ssl_cert_file = '$SSLD/server.crt'
ssl_key_file = '$SSLD/server.key'
ssl_min_protocol_version = 'TLSv1.2'
EOF
sudo cp -a "$CONF/pg_hba.conf" "$CONF/pg_hba.conf.bak-$(date +%Y%m%d%H%M%S)"
sudo sed -i '/# WHITESEC-BEGIN/,/# WHITESEC-END/d' "$CONF/pg_hba.conf"
sudo tee -a "$CONF/pg_hba.conf" >/dev/null <<'EOF'
# WHITESEC-BEGIN - chi 2 may duoc vao, bat buoc TLS + mat khau
hostssl  whitesec       whitesec_app     192.168.12.200/32  scram-sha-256
hostssl  whitesec_logs  whitesec_app     192.168.12.200/32  scram-sha-256
hostssl  whitesec       whitesec_worker  192.168.12.201/32  scram-sha-256
hostssl  whitesec_logs  whitesec_worker  192.168.12.201/32  scram-sha-256
# WHITESEC-END
EOF

install -d -m 700 ~/.config/whitesec
for r in app worker; do
  [ -s ~/.config/whitesec/db-$r-password ] || (umask 077; openssl rand -base64 36 | tr -d '/+=\n' | cut -c1-32 > ~/.config/whitesec/db-$r-password)
done
APW=$(cat ~/.config/whitesec/db-app-password); WPW=$(cat ~/.config/whitesec/db-worker-password)
sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -v apw="$APW" -v wpw="$WPW" <<'SQL'
SELECT 'CREATE ROLE whitesec_app LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='whitesec_app')\gexec
SELECT 'CREATE ROLE whitesec_worker LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='whitesec_worker')\gexec
ALTER ROLE whitesec_app PASSWORD :'apw';
ALTER ROLE whitesec_worker PASSWORD :'wpw' CONNECTION LIMIT 10;
SELECT 'CREATE DATABASE whitesec' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='whitesec')\gexec
SELECT 'CREATE DATABASE whitesec_logs' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='whitesec_logs')\gexec
SQL
unset APW WPW
sudo systemctl enable postgresql >/dev/null
sudo systemctl restart postgresql
sudo cat "$SSLD/server.crt" > ~/.config/whitesec/db-ca.pem   # chung chi cong khai (khong phai khoa bi mat)

say "2. Migration"
bash "$ROOT/dataset/migrate.sh"

say "3. Kho dataset + kho model + cong cu"
install -d -m 755 ~/whitesec-data ~/whitesec-data/datasets ~/whitesec-data/models
install -d -m 700 ~/whitesec-data/incoming
sudo install -m 755 "$ROOT/dataset/whitesec-dataset.py" /usr/local/bin/whitesec-dataset
sudo install -m 755 "$ROOT/dataset/whitesec-model.py" /usr/local/bin/whitesec-model
sudo install -m 755 "$ROOT/dataset/agent.sh" /usr/local/bin/whitesec-agent
command -v rrsync >/dev/null || [ -x /usr/share/doc/rsync/scripts/rrsync ] || echo "CANH BAO: khong thay rrsync"

say "KIEM TRA"
ok=1
sudo ss -ltn | grep -q '0.0.0.0:5432' && echo "PostgreSQL nghe LAN: OK" || { echo "PostgreSQL: FAIL"; ok=0; }
[ "$(sudo -u postgres psql -X -tA -c 'SHOW ssl')" = on ] && echo "TLS: on" || { echo "TLS: FAIL"; ok=0; }
n=$(sudo -u postgres psql -X -tA -d whitesec -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
echo "Bang trong whitesec: $n (mong doi 7)"; [ "$n" -ge 7 ] || ok=0
n=$(sudo -u postgres psql -X -tA -d whitesec_logs -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
echo "Bang trong whitesec_logs: $n (mong doi 2)"; [ "$n" -ge 2 ] || ok=0
whitesec-dataset list >/dev/null && whitesec-model list >/dev/null && echo "whitesec-dataset / whitesec-model: OK" || ok=0
echo "Fingerprint TLS: $(openssl x509 -in ~/.config/whitesec/db-ca.pem -noout -fingerprint -sha256 | cut -d= -f2)"
[ "$ok" = 1 ] && echo -e "\nSETUP DATA SERVER: PASSED" || { echo -e "\nSETUP DATA SERVER: FAILED"; exit 1; }
