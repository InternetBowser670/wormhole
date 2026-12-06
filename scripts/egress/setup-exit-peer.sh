#!/usr/bin/env bash
# Install and configure an authenticated SOCKS5 exit peer (microsocks + systemd or dante-server)
# on Ubuntu/Debian, bound to the host's primary egress interface, optionally restricted via
# iptables/ufw to --allow-from CIDRs, and print the socks5h://user:pass@ip:port URI.
set -euo pipefail

PORT=1080
SOCKS_USER="wormhole"
SOCKS_PASS=""
IFACE=""
LISTEN_IP="0.0.0.0"
EGRESS_IP=""
PUBLIC_IP=""
BACKEND="auto"
ALLOW_FROMS=()

usage() {
  cat <<'EOF'
Usage: setup-exit-peer.sh [options]

Options:
  --port <port>           SOCKS5 listen port (default: 1080)
  --user <username>       SOCKS5 username (default: wormhole)
  --password <password>   SOCKS5 password (default: auto-generated)
  --iface <iface>         Primary egress interface (default: auto-detected)
  --listen-ip <ip>        Local listen IP (default: 0.0.0.0)
  --egress-ip <ip>        Outbound bind IP on --iface (default: primary IPv4 on --iface)
  --public-ip <ip>        Public IP printed in socks5h:// URI (default: auto-detected)
  --allow-from <cidr>     Restrict TCP access to this CIDR (repeatable)
  --backend <mode>        auto (default), microsocks, or dante
  -h, --help              Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --port)
      PORT="${2:?--port requires a value}"
      shift 2
      ;;
    --user)
      SOCKS_USER="${2:?--user requires a value}"
      shift 2
      ;;
    --password)
      SOCKS_PASS="${2:?--password requires a value}"
      shift 2
      ;;
    --iface)
      IFACE="${2:?--iface requires a value}"
      shift 2
      ;;
    --listen-ip)
      LISTEN_IP="${2:?--listen-ip requires a value}"
      shift 2
      ;;
    --egress-ip)
      EGRESS_IP="${2:?--egress-ip requires a value}"
      shift 2
      ;;
    --public-ip)
      PUBLIC_IP="${2:?--public-ip requires a value}"
      shift 2
      ;;
    --allow-from)
      ALLOW_FROMS+=("${2:?--allow-from requires a CIDR}")
      shift 2
      ;;
    --backend)
      BACKEND="${2:?--backend requires a value}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: setup-exit-peer.sh must be run as root (try sudo)." >&2
  exit 1
fi

case "$PORT" in
  ''|*[!0-9]*)
    echo "ERROR: invalid --port: $PORT" >&2
    exit 1
    ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "ERROR: --port out of range (1..65535): $PORT" >&2
  exit 1
fi

if [ -z "$SOCKS_USER" ]; then
  echo "ERROR: --user cannot be empty" >&2
  exit 1
fi

if [ -z "$SOCKS_PASS" ]; then
  if command -v openssl >/dev/null 2>&1; then
    SOCKS_PASS="$(openssl rand -hex 16)"
  else
    SOCKS_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)"
  fi
fi

if [ -z "$IFACE" ]; then
  IFACE="$(ip -4 route show default | awk '/^default/ {for (i = 1; i <= NF; ++i) if ($i == "dev") {print $(i + 1); exit}}')"
fi
if [ -z "$IFACE" ]; then
  echo "ERROR: could not auto-detect primary egress interface; pass --iface" >&2
  exit 1
fi

if [ -z "$EGRESS_IP" ]; then
  EGRESS_IP="$(ip -4 -o addr show dev "$IFACE" scope global | awk 'NR == 1 {sub(/\/.*/, "", $4); print $4}')"
fi
if [ -z "$EGRESS_IP" ]; then
  echo "ERROR: could not detect IPv4 address on interface $IFACE; pass --egress-ip" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null

if [ "$BACKEND" = "auto" ]; then
  if apt-cache show microsocks >/dev/null 2>&1; then
    BACKEND="microsocks"
  else
    BACKEND="dante"
  fi
fi

case "$BACKEND" in
  microsocks)
    apt-get install -y microsocks >/dev/null
    MICROSOCKS_BIN="$(command -v microsocks)"
    install -d -m 750 /etc/wormhole
    cat >/etc/wormhole/exit-peer.env <<EOF
LISTEN_IP=${LISTEN_IP}
PORT=${PORT}
EGRESS_IP=${EGRESS_IP}
SOCKS_USER=${SOCKS_USER}
SOCKS_PASS=${SOCKS_PASS}
EOF
    chmod 0600 /etc/wormhole/exit-peer.env

    cat >/etc/systemd/system/wormhole-exit-peer.service <<EOF
[Unit]
Description=Wormhole Authenticated SOCKS5 Exit Peer (microsocks)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/wormhole/exit-peer.env
ExecStart=${MICROSOCKS_BIN} -i \${LISTEN_IP} -p \${PORT} -b \${EGRESS_IP} -u \${SOCKS_USER} -P \${SOCKS_PASS}
Restart=always
RestartSec=2
NoNewPrivileges=yes
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now wormhole-exit-peer.service
    systemctl restart wormhole-exit-peer.service
    ;;

  dante)
    apt-get install -y dante-server >/dev/null
    if ! id -u "$SOCKS_USER" >/dev/null 2>&1; then
      useradd --system --no-create-home --shell /usr/sbin/nologin "$SOCKS_USER"
    fi
    printf '%s:%s\n' "$SOCKS_USER" "$SOCKS_PASS" | chpasswd

    cat >/etc/danted.conf <<EOF
logoutput: syslog
internal: ${LISTEN_IP} port = ${PORT}
external: ${IFACE}
socksmethod: username
clientmethod: none
user.privileged: root
user.unprivileged: nobody

client pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error
}

socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: bind connect udpassociate
    log: error
    socksmethod: username
}
EOF
    systemctl enable --now danted
    systemctl restart danted
    ;;

  *)
    echo "ERROR: invalid --backend '$BACKEND' (expected auto, microsocks, or dante)" >&2
    exit 1
    ;;
esac

if [ "${#ALLOW_FROMS[@]}" -gt 0 ]; then
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    for cidr in "${ALLOW_FROMS[@]}"; do
      ufw insert 1 allow from "$cidr" to any port "$PORT" proto tcp >/dev/null || \
        ufw allow from "$cidr" to any port "$PORT" proto tcp >/dev/null
    done
    ufw deny "${PORT}/tcp" >/dev/null || true
  fi

  if command -v iptables >/dev/null 2>&1; then
    CHAIN="WORMHOLE_EXIT_${PORT}"
    iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
    for cidr in "${ALLOW_FROMS[@]}"; do
      iptables -A "$CHAIN" -p tcp -s "$cidr" --dport "$PORT" -j ACCEPT
    done
    iptables -A "$CHAIN" -p tcp --dport "$PORT" -j DROP
    if ! iptables -C INPUT -p tcp --dport "$PORT" -j "$CHAIN" 2>/dev/null; then
      iptables -I INPUT 1 -p tcp --dport "$PORT" -j "$CHAIN"
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >/dev/null 2>&1 || true
    fi
  fi
fi

if [ -z "$PUBLIC_IP" ]; then
  if command -v curl >/dev/null 2>&1; then
    PUBLIC_IP="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 3 https://checkip.amazonaws.com 2>/dev/null || true)"
    PUBLIC_IP="${PUBLIC_IP//$'\n'/}"
    PUBLIC_IP="${PUBLIC_IP//$'\r'/}"
  fi
fi
if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP="$EGRESS_IP"
fi

echo "socks5h://${SOCKS_USER}:${SOCKS_PASS}@${PUBLIC_IP}:${PORT}"
