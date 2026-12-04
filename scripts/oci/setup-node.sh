#!/usr/bin/env bash
# Bootstrap a Wormhole C++ backend VM on OCI connected to shared PostgreSQL.
# Required env: WORMHOLE_DB (postgres://...), WORMHOLE_PUBLIC_ORIGIN (https://... or http://...)
# Optional env: WORMHOLE_REPO, WORMHOLE_BRANCH, VCN_CIDR, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, WORMHOLE_DASHBOARD_ORIGIN
set -euo pipefail

WORMHOLE_REPO="${WORMHOLE_REPO:-https://github.com/InternetBowser670/wormhole.git}"
WORMHOLE_BRANCH="${WORMHOLE_BRANCH:-main}"
WORMHOLE_DIR="${WORMHOLE_DIR:-/opt/wormhole}"
WORMHOLE_DB="${WORMHOLE_DB:?WORMHOLE_DB is required}"
WORMHOLE_PUBLIC_ORIGIN="${WORMHOLE_PUBLIC_ORIGIN:?WORMHOLE_PUBLIC_ORIGIN is required}"
VCN_CIDR="${VCN_CIDR:-10.42.0.0/16}"
GOOGLE_CLIENT_ID="${GOOGLE_CLIENT_ID:-}"
GOOGLE_CLIENT_SECRET="${GOOGLE_CLIENT_SECRET:-}"
WORMHOLE_DASHBOARD_ORIGIN="${WORMHOLE_DASHBOARD_ORIGIN:-}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y g++ make git libsqlite3-dev libssl-dev libpq-dev curl iptables-persistent

if ! id -u wormhole >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin wormhole
fi

if [ "${WORMHOLE_SKIP_GIT:-0}" != "1" ]; then
  if [ ! -d "${WORMHOLE_DIR}/.git" ]; then
    rm -rf "${WORMHOLE_DIR}"
    git clone --branch "${WORMHOLE_BRANCH}" "${WORMHOLE_REPO}" "${WORMHOLE_DIR}"
  else
    git -C "${WORMHOLE_DIR}" fetch --prune origin "${WORMHOLE_BRANCH}"
    git -C "${WORMHOLE_DIR}" checkout "${WORMHOLE_BRANCH}"
    git -C "${WORMHOLE_DIR}" reset --hard "origin/${WORMHOLE_BRANCH}"
  fi
fi

# Ensure swap exists on <=2 GB RAM VMs (e.g. Always Free E2.1.Micro) so g++ C++20 compilation never OOMs.
MEM_KB="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
if [ "$MEM_KB" -gt 0 ] && [ "$MEM_KB" -lt 2097152 ] && [ "$(swapon --show | wc -l)" -eq 0 ]; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -qxF '/swapfile none swap sw 0 0' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

JOBS="$(nproc 2>/dev/null || echo 1)"
if [ "$MEM_KB" -gt 0 ] && [ "$MEM_KB" -lt 2097152 ]; then
  JOBS=1
fi
make -C "${WORMHOLE_DIR}/server/src/http" -j"${JOBS}"

if ! ldd "${WORMHOLE_DIR}/server/src/http/wormhole" | grep -q libpq; then
  echo "ERROR: wormhole binary was not linked with libpq" >&2
  exit 1
fi

install -d -m 750 -o wormhole -g wormhole /var/lib/wormhole
install -d -m 750 -o root -g wormhole /etc/wormhole
{
  printf 'WORMHOLE_DB_URL=%q\n' "${WORMHOLE_DB}"
  printf 'WORMHOLE_PUBLIC_ORIGIN=%q\n' "${WORMHOLE_PUBLIC_ORIGIN}"
  printf 'WORMHOLE_DASHBOARD_ORIGIN=%q\n' "${WORMHOLE_DASHBOARD_ORIGIN}"
  printf 'GOOGLE_CLIENT_ID=%q\n' "${GOOGLE_CLIENT_ID}"
  printf 'GOOGLE_CLIENT_SECRET=%q\n' "${GOOGLE_CLIENT_SECRET}"
} >/etc/wormhole/wormhole.env
chown root:wormhole /etc/wormhole/wormhole.env
chmod 640 /etc/wormhole/wormhole.env

cat >/usr/local/bin/wormhole-start <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
set -a
source /etc/wormhole/wormhole.env
set +a
args=(
  --demo
  --listen 0.0.0.0:8080
  --public-origin "${WORMHOLE_PUBLIC_ORIGIN}"
  --jar /var/lib/wormhole/wormhole.jar
  --web /opt/wormhole/web
  --drain-seconds 15
)
if [ -n "${WORMHOLE_DASHBOARD_ORIGIN:-}" ]; then
  args+=(--dashboard-origin "${WORMHOLE_DASHBOARD_ORIGIN}")
fi
if [ -n "${GOOGLE_CLIENT_ID:-}" ]; then
  args+=(--google-client-id "${GOOGLE_CLIENT_ID}")
fi
if [ -n "${GOOGLE_CLIENT_SECRET:-}" ]; then
  args+=(--google-client-secret "${GOOGLE_CLIENT_SECRET}")
fi
exec /opt/wormhole/server/src/http/wormhole "${args[@]}"
EOF
chmod 0755 /usr/local/bin/wormhole-start

cat >/etc/systemd/system/wormhole.service <<'EOF'
[Unit]
Description=Wormhole C++ Proxy Backend
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=wormhole
Group=wormhole
WorkingDirectory=/opt/wormhole
ExecStart=/usr/local/bin/wormhole-start
Restart=on-failure
RestartSec=2
KillSignal=SIGTERM
TimeoutStopSec=30
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# Open port 8080 strictly to the private VCN CIDR in OCI Ubuntu iptables.
if ! iptables -C INPUT -p tcp -s "${VCN_CIDR}" --dport 8080 -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null; then
  iptables -I INPUT 5 -p tcp -s "${VCN_CIDR}" --dport 8080 -m conntrack --ctstate NEW -j ACCEPT
fi
netfilter-persistent save

systemctl daemon-reload
systemctl enable --now wormhole
systemctl restart wormhole

for i in $(seq 1 40); do
  if body="$(curl -fsS --max-time 2 http://127.0.0.1:8080/status 2>/dev/null)"; then
    echo "wormhole-node-ready status=${body}"
    exit 0
  fi
  sleep 0.25
done

journalctl -u wormhole -n 40 --no-pager >&2 || true
echo "ERROR: wormhole failed health check on 127.0.0.1:8080/status" >&2
exit 1
