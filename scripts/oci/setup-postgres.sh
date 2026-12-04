#!/usr/bin/env bash
# Bootstrap PostgreSQL 16 on the OCI Postgres VM (private VCN access only + SSL + daily backups).
# Usage: sudo PG_PASSWORD='<strong-secret>' VCN_CIDR='10.42.0.0/16' bash setup-postgres.sh
set -euo pipefail

PG_DB="${PG_DB:-wormhole}"
PG_USER="${PG_USER:-wormhole}"
PG_PASSWORD="${PG_PASSWORD:?PG_PASSWORD is required}"
VCN_CIDR="${VCN_CIDR:-10.42.0.0/16}"
PRIVATE_IP="${PRIVATE_IP:-$(hostname -I | awk '{print $1}')}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y postgresql postgresql-contrib iptables-persistent

PG_VER="$(pg_lsclusters --no-header | awk '{print $1; exit}')"
PG_CONF="/etc/postgresql/${PG_VER}/main/postgresql.conf"
PG_HBA="/etc/postgresql/${PG_VER}/main/pg_hba.conf"

# Listen only on localhost and the private VCN interface, with TLS enabled.
sed -i "s|^#*listen_addresses\s*=.*|listen_addresses = 'localhost,${PRIVATE_IP}'|" "$PG_CONF"
sed -i "s|^#*ssl\s*=.*|ssl = on|" "$PG_CONF"
sed -i "s|^#*password_encryption\s*=.*|password_encryption = scram-sha-256|" "$PG_CONF"
sed -i "s|^#*max_connections\s*=.*|max_connections = 200|" "$PG_CONF"

# Allow SSL-only SCRAM-SHA-256 connections from the private VCN CIDR.
HBA_LINE="hostssl ${PG_DB} ${PG_USER} ${VCN_CIDR} scram-sha-256"
grep -qxF "$HBA_LINE" "$PG_HBA" || echo "$HBA_LINE" >> "$PG_HBA"

systemctl enable --now postgresql
systemctl restart postgresql

# Create or update role and database idempotently.
sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${PG_USER}') THEN
    EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', '${PG_USER}', '${PG_PASSWORD}');
  ELSE
    EXECUTE format('ALTER ROLE %I WITH LOGIN PASSWORD %L', '${PG_USER}', '${PG_PASSWORD}');
  END IF;
END
\$\$;
SQL

if ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname = '${PG_DB}'" | grep -q 1; then
  sudo -u postgres createdb -O "${PG_USER}" "${PG_DB}"
fi

# Open port 5432 in OCI Ubuntu iptables strictly from VCN_CIDR.
if ! iptables -C INPUT -p tcp -s "${VCN_CIDR}" --dport 5432 -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null; then
  iptables -I INPUT 5 -p tcp -s "${VCN_CIDR}" --dport 5432 -m conntrack --ctstate NEW -j ACCEPT
fi
netfilter-persistent save

# Daily compressed pg_dump backup timer.
install -d -m 750 -o postgres -g postgres /var/backups/wormhole-pg
cat >/etc/systemd/system/wormhole-pg-backup.service <<'EOF'
[Unit]
Description=Wormhole PostgreSQL daily backup

[Service]
Type=oneshot
User=postgres
ExecStart=/bin/sh -c 'pg_dump -Fc wormhole > /var/backups/wormhole-pg/wormhole-$(date +%%Y%%m%%d-%%H%%M%%S).dump && find /var/backups/wormhole-pg -name "*.dump" -mtime +14 -delete'
EOF

cat >/etc/systemd/system/wormhole-pg-backup.timer <<'EOF'
[Unit]
Description=Run Wormhole PostgreSQL backup daily

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now wormhole-pg-backup.timer

echo "postgres-ready private_ip=${PRIVATE_IP} db=${PG_DB} user=${PG_USER}"
