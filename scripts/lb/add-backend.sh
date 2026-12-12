#!/usr/bin/env bash
# Turns a fresh Ubuntu/Debian VM into a Wormhole backend over SSH.
# Usage: scripts/lb/add-backend.sh <user@host> <public-origin> [--key FILE] [--ref BRANCH] [--lb-cidr CIDR] [--db-url postgres://...] [-- extra wormhole flags]
# Example: scripts/lb/add-backend.sh ubuntu@10.0.0.12 https://wormhole-api.example.com --key ~/.ssh/wormhole_oci --lb-cidr 10.0.0.0/16
# Afterwards, add "<host-private-ip>:8080" to your load balancer (scripts/lb/Caddyfile or scripts/lb/oci-lb.sh).
set -euo pipefail
TARGET=${1:?usage: add-backend.sh user@host public-origin [--key FILE] [--ref BRANCH] [--lb-cidr CIDR] [-- flags]}
ORIGIN=${2:?public origin required, e.g. https://wormhole-api.example.com}
shift 2
KEY=""; REF=main; CIDR=10.0.0.0/16; EXTRA=""; DBURL=""
while [ $# -gt 0 ]; do
  case $1 in
    --key) KEY=$2; shift 2;;
    --ref) REF=$2; shift 2;;
    --lb-cidr) CIDR=$2; shift 2;;
    --db-url) DBURL=$2; shift 2;;
    --) shift; EXTRA="$*"; break;;
    *) echo "unknown option $1" >&2; exit 1;;
  esac
done
SSH=(ssh -o StrictHostKeyChecking=accept-new ${KEY:+-i "$KEY"} "$TARGET")
"${SSH[@]}" sudo bash -s -- "$ORIGIN" "$REF" "$CIDR" "$EXTRA" "$DBURL" <<'REMOTE'
set -euo pipefail
ORIGIN=$1; REF=$2; CIDR=$3; EXTRA=$4; DBURL=$5
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq g++ make libsqlite3-dev libssl-dev libpq-dev zlib1g-dev git iptables
if [ -d /opt/wormhole/.git ]; then git -C /opt/wormhole fetch -q origin && git -C /opt/wormhole checkout -q "$REF" && git -C /opt/wormhole pull -q --ff-only origin "$REF"
else git clone -q --branch "$REF" https://github.com/InternetBowser670/wormhole /opt/wormhole; fi
make -C /opt/wormhole/server/src/http
mkdir -p /var/lib/wormhole
# Flags live in an env file so you can change them without editing the unit.
[ -f /etc/wormhole.env ] || echo "WORMHOLE_FLAGS=--demo --public-origin $ORIGIN --trust-proxy $CIDR $EXTRA" > /etc/wormhole.env
# A hosted PostgreSQL URL goes in the env file (mode 600), never on the command line.
if [ -n "$DBURL" ]; then
  sed -i '/^WORMHOLE_DB_URL=/d' /etc/wormhole.env; echo "WORMHOLE_DB_URL=$DBURL" >> /etc/wormhole.env
fi
chmod 600 /etc/wormhole.env
cat > /etc/systemd/system/wormhole.service <<U
[Unit]
Description=Wormhole
After=network.target
[Service]
Restart=on-failure
LimitNOFILE=65536
TimeoutStopSec=30
WorkingDirectory=/opt/wormhole
EnvironmentFile=/etc/wormhole.env
ExecStart=/opt/wormhole/server/src/http/wormhole --listen 0.0.0.0:8080 --db /var/lib/wormhole/wormhole.sqlite --web web --drain-seconds 15 \$WORMHOLE_FLAGS
[Install]
WantedBy=multi-user.target
U
# Allow only the load balancer network to reach 8080 (Oracle images ship a restrictive iptables INPUT chain).
iptables -C INPUT -p tcp --dport 8080 -s "$CIDR" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 8080 -s "$CIDR" -j ACCEPT
command -v netfilter-persistent >/dev/null && netfilter-persistent save || true
systemctl daemon-reload && systemctl enable wormhole && systemctl restart wormhole
sleep 2; curl -fsS http://127.0.0.1:8080/status && echo
REMOTE
echo "Backend ready. Add its private IP:8080 to the load balancer."
