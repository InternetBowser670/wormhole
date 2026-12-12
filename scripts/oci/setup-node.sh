#!/usr/bin/env bash
# Bootstrap a Wormhole C++ backend VM (OCI cluster or single-host systemd node).
# Required env: WORMHOLE_DB (postgres://... or /path/to/wormhole.sqlite), WORMHOLE_PUBLIC_ORIGIN (https://... or http://...)
# Optional env: WORMHOLE_REPO, WORMHOLE_BRANCH, WORMHOLE_DIR, WORMHOLE_SKIP_GIT, WORMHOLE_LISTEN,
#               WORMHOLE_CONFIG, WORMHOLE_DEMO, WORMHOLE_DRAIN_SECONDS, WORMHOLE_DASHBOARD_ORIGIN,
#               WORMHOLE_TRUST_PROXY, VCN_CIDR, WORMHOLE_SKIP_IPTABLES, WORMHOLE_TLS_CHECK_TOKEN,
#               GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, WORMHOLE_MAX_BODY, WORMHOLE_INFLIGHT,
#               WORMHOLE_FREE_DEMO_*, WORMHOLE_EGRESS_*, WORMHOLE_TLS_PROFILE, WORMHOLE_NO_HTTP2,
#               WORMHOLE_X402_*, WORMHOLE_TRIAL_*, WORMHOLE_EXTRA_FLAGS
set -euo pipefail

WORMHOLE_REPO="${WORMHOLE_REPO:-https://github.com/InternetBowser670/wormhole.git}"
WORMHOLE_BRANCH="${WORMHOLE_BRANCH:-main}"
WORMHOLE_DIR="${WORMHOLE_DIR:-/opt/wormhole}"
WORMHOLE_DB="${WORMHOLE_DB:?WORMHOLE_DB is required}"
WORMHOLE_PUBLIC_ORIGIN="${WORMHOLE_PUBLIC_ORIGIN:?WORMHOLE_PUBLIC_ORIGIN is required}"
WORMHOLE_LISTEN="${WORMHOLE_LISTEN:-0.0.0.0:8080}"
WORMHOLE_DEMO="${WORMHOLE_DEMO:-1}"
WORMHOLE_DRAIN_SECONDS="${WORMHOLE_DRAIN_SECONDS:-15}"
VCN_CIDR="${VCN_CIDR:-10.42.0.0/16}"
WORMHOLE_SKIP_IPTABLES="${WORMHOLE_SKIP_IPTABLES:-0}"
GOOGLE_CLIENT_ID="${GOOGLE_CLIENT_ID:-}"
GOOGLE_CLIENT_SECRET="${GOOGLE_CLIENT_SECRET:-}"
WORMHOLE_DASHBOARD_ORIGIN="${WORMHOLE_DASHBOARD_ORIGIN:-}"

if [ -z "${WORMHOLE_TRUST_PROXY+x}" ]; then
  case "${WORMHOLE_LISTEN}" in
    127.0.0.1:*|\[::1\]:*) WORMHOLE_TRUST_PROXY="127.0.0.1" ;;
    *) WORMHOLE_TRUST_PROXY="${VCN_CIDR}" ;;
  esac
elif [ "${WORMHOLE_TRUST_PROXY}" = "none" ]; then
  WORMHOLE_TRUST_PROXY=""
fi

is_loopback_listen=0
case "${WORMHOLE_LISTEN}" in
  127.0.0.1:*|\[::1\]:*) is_loopback_listen=1 ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt_pkgs=(g++ make git libsqlite3-dev libssl-dev libpq-dev zlib1g-dev curl)
if [ "${WORMHOLE_SKIP_IPTABLES}" != "1" ] && [ "${is_loopback_listen}" != "1" ]; then
  apt_pkgs+=(iptables-persistent)
fi
apt-get update -y
apt-get install -y "${apt_pkgs[@]}"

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

# Ensure swap exists on <=2 GB RAM VMs (e.g. Always Free E2.1.Micro / e2-micro) so g++ C++20 compilation never OOMs.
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

write_env_if_set() {
  local key="$1"
  local val="${2:-}"
  if [ -n "${val}" ]; then
    printf '%s=%q\n' "${key}" "${val}"
  fi
}

{
  printf 'WORMHOLE_DB_URL=%q\n' "${WORMHOLE_DB}"
  printf 'WORMHOLE_PUBLIC_ORIGIN=%q\n' "${WORMHOLE_PUBLIC_ORIGIN}"
  printf 'WORMHOLE_LISTEN=%q\n' "${WORMHOLE_LISTEN}"
  printf 'WORMHOLE_DEMO=%q\n' "${WORMHOLE_DEMO}"
  printf 'WORMHOLE_DRAIN_SECONDS=%q\n' "${WORMHOLE_DRAIN_SECONDS}"
  write_env_if_set WORMHOLE_CONFIG "${WORMHOLE_CONFIG:-}"
  write_env_if_set WORMHOLE_DASHBOARD_ORIGIN "${WORMHOLE_DASHBOARD_ORIGIN}"
  write_env_if_set WORMHOLE_TRUST_PROXY "${WORMHOLE_TRUST_PROXY}"
  write_env_if_set WORMHOLE_TLS_CHECK_TOKEN "${WORMHOLE_TLS_CHECK_TOKEN:-}"
  write_env_if_set GOOGLE_CLIENT_ID "${GOOGLE_CLIENT_ID}"
  write_env_if_set GOOGLE_CLIENT_SECRET "${GOOGLE_CLIENT_SECRET}"
  write_env_if_set WORMHOLE_MAX_BODY "${WORMHOLE_MAX_BODY:-}"
  write_env_if_set WORMHOLE_INFLIGHT "${WORMHOLE_INFLIGHT:-}"
  write_env_if_set WORMHOLE_FREE_DEMO_BYTES "${WORMHOLE_FREE_DEMO_BYTES:-}"
  write_env_if_set WORMHOLE_FREE_DEMO_REQUESTS "${WORMHOLE_FREE_DEMO_REQUESTS:-}"
  write_env_if_set WORMHOLE_FREE_DEMO_RPM "${WORMHOLE_FREE_DEMO_RPM:-}"
  write_env_if_set WORMHOLE_FREE_DEMO_MAX_BODY "${WORMHOLE_FREE_DEMO_MAX_BODY:-}"
  write_env_if_set WORMHOLE_FREE_DEMO_TTL "${WORMHOLE_FREE_DEMO_TTL:-}"
  write_env_if_set WORMHOLE_FREE_DEMO_INFLIGHT "${WORMHOLE_FREE_DEMO_INFLIGHT:-}"
  write_env_if_set WORMHOLE_EGRESS_IP "${WORMHOLE_EGRESS_IP:-}"
  write_env_if_set WORMHOLE_EGRESS_PEER "${WORMHOLE_EGRESS_PEER:-}"
  write_env_if_set WORMHOLE_EGRESS_PEER_FILE "${WORMHOLE_EGRESS_PEER_FILE:-}"
  write_env_if_set WORMHOLE_EGRESS_POLICY "${WORMHOLE_EGRESS_POLICY:-}"
  write_env_if_set WORMHOLE_EGRESS_COOLDOWN "${WORMHOLE_EGRESS_COOLDOWN:-}"
  write_env_if_set WORMHOLE_EGRESS_MAX_FAILURES "${WORMHOLE_EGRESS_MAX_FAILURES:-}"
  write_env_if_set WORMHOLE_EGRESS_FREEBIND "${WORMHOLE_EGRESS_FREEBIND:-}"
  write_env_if_set WORMHOLE_TLS_PROFILE "${WORMHOLE_TLS_PROFILE:-}"
  write_env_if_set WORMHOLE_NO_HTTP2 "${WORMHOLE_NO_HTTP2:-}"
  write_env_if_set WORMHOLE_X402_ENABLED "${WORMHOLE_X402_ENABLED:-}"
  write_env_if_set WORMHOLE_X402_NETWORK "${WORMHOLE_X402_NETWORK:-}"
  write_env_if_set WORMHOLE_X402_ASSET "${WORMHOLE_X402_ASSET:-}"
  write_env_if_set WORMHOLE_X402_ASSET_NAME "${WORMHOLE_X402_ASSET_NAME:-}"
  write_env_if_set WORMHOLE_X402_ASSET_VERSION "${WORMHOLE_X402_ASSET_VERSION:-}"
  write_env_if_set WORMHOLE_X402_PAY_TO "${WORMHOLE_X402_PAY_TO:-}"
  write_env_if_set WORMHOLE_X402_AMOUNT "${WORMHOLE_X402_AMOUNT:-}"
  write_env_if_set WORMHOLE_X402_BYTES_PER_UNIT "${WORMHOLE_X402_BYTES_PER_UNIT:-}"
  write_env_if_set WORMHOLE_X402_OVERAGE_AMOUNT "${WORMHOLE_X402_OVERAGE_AMOUNT:-}"
  write_env_if_set WORMHOLE_X402_OVERAGE_BYTES_PER_UNIT "${WORMHOLE_X402_OVERAGE_BYTES_PER_UNIT:-}"
  write_env_if_set WORMHOLE_X402_MAX_TIMEOUT "${WORMHOLE_X402_MAX_TIMEOUT:-}"
  write_env_if_set WORMHOLE_X402_FACILITATOR_URL "${WORMHOLE_X402_FACILITATOR_URL:-}"
  write_env_if_set WORMHOLE_X402_FACILITATOR_AUTH "${WORMHOLE_X402_FACILITATOR_AUTH:-}"
  write_env_if_set WORMHOLE_X402_NO_DEV_SIGNER "${WORMHOLE_X402_NO_DEV_SIGNER:-}"
  write_env_if_set WORMHOLE_TRIAL_DURATION_SECONDS "${WORMHOLE_TRIAL_DURATION_SECONDS:-}"
  write_env_if_set WORMHOLE_TRIAL_BYTES "${WORMHOLE_TRIAL_BYTES:-}"
  write_env_if_set WORMHOLE_TRIAL_MEDIA_BLOCKED "${WORMHOLE_TRIAL_MEDIA_BLOCKED:-}"
  write_env_if_set WORMHOLE_EXTRA_FLAGS "${WORMHOLE_EXTRA_FLAGS:-}"
} >/etc/wormhole/wormhole.env
chown root:wormhole /etc/wormhole/wormhole.env
chmod 640 /etc/wormhole/wormhole.env

cat >/usr/local/bin/wormhole-start <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
set -a
source /etc/wormhole/wormhole.env
set +a

args=()
if [ -n "${WORMHOLE_CONFIG:-}" ]; then
  args+=(--config "${WORMHOLE_CONFIG}")
fi
if [ "${WORMHOLE_DEMO:-1}" = "1" ]; then
  args+=(--demo)
fi
args+=(
  --listen "${WORMHOLE_LISTEN:-0.0.0.0:8080}"
  --public-origin "${WORMHOLE_PUBLIC_ORIGIN}"
  --web /opt/wormhole/web
  --drain-seconds "${WORMHOLE_DRAIN_SECONDS:-15}"
)
if [ -n "${WORMHOLE_DASHBOARD_ORIGIN:-}" ]; then
  args+=(--dashboard-origin "${WORMHOLE_DASHBOARD_ORIGIN}")
fi
if [ -n "${WORMHOLE_TRUST_PROXY:-}" ]; then
  args+=(--trust-proxy "${WORMHOLE_TRUST_PROXY}")
fi
if [ -n "${WORMHOLE_TLS_CHECK_TOKEN:-}" ]; then
  args+=(--tls-check-token "${WORMHOLE_TLS_CHECK_TOKEN}")
fi
if [ -n "${GOOGLE_CLIENT_ID:-}" ]; then
  args+=(--google-client-id "${GOOGLE_CLIENT_ID}")
fi
if [ -n "${GOOGLE_CLIENT_SECRET:-}" ]; then
  args+=(--google-client-secret "${GOOGLE_CLIENT_SECRET}")
fi
if [ -n "${WORMHOLE_MAX_BODY:-}" ]; then
  args+=(--max-body "${WORMHOLE_MAX_BODY}")
fi
if [ -n "${WORMHOLE_INFLIGHT:-}" ]; then
  args+=(--inflight "${WORMHOLE_INFLIGHT}")
fi
if [ -n "${WORMHOLE_FREE_DEMO_BYTES:-}" ]; then
  args+=(--free-demo-bytes "${WORMHOLE_FREE_DEMO_BYTES}")
fi
if [ -n "${WORMHOLE_FREE_DEMO_REQUESTS:-}" ]; then
  args+=(--free-demo-requests "${WORMHOLE_FREE_DEMO_REQUESTS}")
fi
if [ -n "${WORMHOLE_FREE_DEMO_RPM:-}" ]; then
  args+=(--free-demo-rpm "${WORMHOLE_FREE_DEMO_RPM}")
fi
if [ -n "${WORMHOLE_FREE_DEMO_MAX_BODY:-}" ]; then
  args+=(--free-demo-max-body "${WORMHOLE_FREE_DEMO_MAX_BODY}")
fi
if [ -n "${WORMHOLE_FREE_DEMO_TTL:-}" ]; then
  args+=(--free-demo-ttl "${WORMHOLE_FREE_DEMO_TTL}")
fi
if [ -n "${WORMHOLE_FREE_DEMO_INFLIGHT:-}" ]; then
  args+=(--free-demo-inflight "${WORMHOLE_FREE_DEMO_INFLIGHT}")
fi
if [ -n "${WORMHOLE_EGRESS_IP:-}" ]; then
  args+=(--egress-ip "${WORMHOLE_EGRESS_IP}")
fi
if [ -n "${WORMHOLE_EGRESS_PEER:-}" ]; then
  args+=(--egress-peer "${WORMHOLE_EGRESS_PEER}")
fi
if [ -n "${WORMHOLE_EGRESS_PEER_FILE:-}" ]; then
  args+=(--egress-peer-file "${WORMHOLE_EGRESS_PEER_FILE}")
fi
if [ -n "${WORMHOLE_EGRESS_POLICY:-}" ]; then
  args+=(--egress-policy "${WORMHOLE_EGRESS_POLICY}")
fi
if [ -n "${WORMHOLE_EGRESS_COOLDOWN:-}" ]; then
  args+=(--egress-cooldown "${WORMHOLE_EGRESS_COOLDOWN}")
fi
if [ -n "${WORMHOLE_EGRESS_MAX_FAILURES:-}" ]; then
  args+=(--egress-max-failures "${WORMHOLE_EGRESS_MAX_FAILURES}")
fi
if [ "${WORMHOLE_EGRESS_FREEBIND:-0}" = "1" ] || [ "${WORMHOLE_EGRESS_FREEBIND:-}" = "true" ]; then
  args+=(--egress-freebind)
fi
if [ -n "${WORMHOLE_TLS_PROFILE:-}" ]; then
  args+=(--tls-profile "${WORMHOLE_TLS_PROFILE}")
fi
if [ "${WORMHOLE_NO_HTTP2:-0}" = "1" ] || [ "${WORMHOLE_NO_HTTP2:-}" = "true" ]; then
  args+=(--no-http2)
fi
if [ -n "${WORMHOLE_X402_ASSET_NAME:-}" ]; then
  args+=(--x402-asset-name "${WORMHOLE_X402_ASSET_NAME}")
fi
if [ -n "${WORMHOLE_X402_ASSET_VERSION:-}" ]; then
  args+=(--x402-asset-version "${WORMHOLE_X402_ASSET_VERSION}")
fi
if [ -n "${WORMHOLE_X402_OVERAGE_AMOUNT:-}" ]; then
  args+=(--x402-overage-amount "${WORMHOLE_X402_OVERAGE_AMOUNT}")
fi
if [ -n "${WORMHOLE_X402_OVERAGE_BYTES_PER_UNIT:-}" ]; then
  args+=(--x402-overage-bytes-per-unit "${WORMHOLE_X402_OVERAGE_BYTES_PER_UNIT}")
fi
if [ -n "${WORMHOLE_X402_MAX_TIMEOUT:-}" ]; then
  args+=(--x402-max-timeout "${WORMHOLE_X402_MAX_TIMEOUT}")
fi
if [ "${WORMHOLE_X402_NO_DEV_SIGNER:-0}" = "1" ] || [ "${WORMHOLE_X402_NO_DEV_SIGNER:-}" = "true" ]; then
  args+=(--no-x402-dev-signer)
fi
if [ -n "${WORMHOLE_TRIAL_DURATION_SECONDS:-}" ]; then
  args+=(--trial-duration-seconds "${WORMHOLE_TRIAL_DURATION_SECONDS}")
fi
if [ -n "${WORMHOLE_TRIAL_BYTES:-}" ]; then
  args+=(--trial-bytes "${WORMHOLE_TRIAL_BYTES}")
fi
if [ "${WORMHOLE_TRIAL_MEDIA_BLOCKED:-}" = "0" ] || [ "${WORMHOLE_TRIAL_MEDIA_BLOCKED:-}" = "false" ]; then
  args+=(--no-trial-media-blocked)
fi
if [ -n "${WORMHOLE_EXTRA_FLAGS:-}" ]; then
  read -r -a extra_flags <<< "${WORMHOLE_EXTRA_FLAGS}"
  args+=("${extra_flags[@]}")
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

LISTEN_PORT="${WORMHOLE_LISTEN##*:}"

# Open the backend port strictly to the private VCN CIDR in OCI Ubuntu iptables.
if [ "${WORMHOLE_SKIP_IPTABLES}" != "1" ] && [ "${is_loopback_listen}" != "1" ]; then
  if ! iptables -C INPUT -p tcp -s "${VCN_CIDR}" --dport "${LISTEN_PORT}" -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null; then
    iptables -I INPUT 5 -p tcp -s "${VCN_CIDR}" --dport "${LISTEN_PORT}" -m conntrack --ctstate NEW -j ACCEPT
  fi
  if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save
  fi
fi

systemctl daemon-reload
systemctl enable wormhole
systemctl restart wormhole

for i in $(seq 1 40); do
  if body="$(curl -fsS --max-time 2 "http://127.0.0.1:${LISTEN_PORT}/status" 2>/dev/null)"; then
    echo "wormhole-node-ready status=${body}"
    exit 0
  fi
  sleep 0.25
done

journalctl -u wormhole -n 40 --no-pager >&2 || true
echo "ERROR: wormhole failed health check on 127.0.0.1:${LISTEN_PORT}/status" >&2
exit 1
