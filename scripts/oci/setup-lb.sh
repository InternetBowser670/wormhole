#!/usr/bin/env bash
# Bootstrap Caddy edge load balancer on the OCI LB VM.
# Required env: BACKENDS="10.42.2.10:8080 10.42.2.11:8080"
# Optional env: SITE_ADDRESS=":80" (or your domain, e.g. "staging-api.internetbowser.com" for automatic HTTPS)
set -euo pipefail

BACKENDS="${BACKENDS:?BACKENDS space-separated host:port list is required}"
SITE_ADDRESS="${SITE_ADDRESS:-:80}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg iptables-persistent

if ! command -v caddy >/dev/null 2>&1; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  apt-get update -y
  apt-get install -y caddy
fi

# Open ports 80 and 443 in OCI Ubuntu iptables.
for port in 80 443; do
  if ! iptables -C INPUT -p tcp --dport "$port" -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null; then
    iptables -I INPUT 5 -p tcp --dport "$port" -m conntrack --ctstate NEW -j ACCEPT
  fi
done
netfilter-persistent save

TLS_BLOCK=""
case "${SITE_ADDRESS}" in
  :*) ;;
  *) TLS_BLOCK=$'\ttls {\n\t\tkey_type p384\n\t}\n' ;;
esac

cat >/etc/caddy/Caddyfile <<EOF
${SITE_ADDRESS} {
${TLS_BLOCK}	# IP-hash keeps each visitor on one backend for per-host cookie jars and in-flight caps,
	# with automatic failover when a backend enters draining (/status -> 503).
	reverse_proxy ${BACKENDS} {
		lb_policy ip_hash
		lb_try_duration 3s
		lb_try_interval 250ms
		fail_duration 10s
		max_fails 2
		health_uri /status
		health_interval 5s
		health_timeout 2s
		health_status 200
		header_up X-Real-IP {remote_host}
	}
}
EOF

caddy validate --config /etc/caddy/Caddyfile
systemctl enable --now caddy
systemctl reload caddy || systemctl restart caddy

echo "caddy-lb-ready site=${SITE_ADDRESS} backends=${BACKENDS}"
