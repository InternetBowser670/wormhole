---
title: Self-Hosting & Deployment
description: Build and operate your own single-box Wormhole v1 C++ server with SQLite, systemd, and Caddy on a $4–6/mo Linux VPS.
eyebrow: Reference & Operations
---

Wormhole v1.0 is designed to run on a single $4–6/month Linux machine (1 shared vCPU, 1 GB RAM, ~20 GB disk): **one C++20 binary, one SQLite file, systemd, and Caddy**. No Node.js, Redis, Docker, or separate database service is needed on the proxy server.

## 1. Install build tools & compile on Linux

Build directly on the target Linux host (never copy a Windows `.exe`):

```bash title="Install dependencies & build"
sudo apt-get update
sudo apt-get install -y g++ make libsqlite3-dev libssl-dev sqlite3

git clone https://github.com/InternetBowser670/wormhole.git /opt/wormhole
cd /opt/wormhole
make -C server/src/http
```

That compiles `server/src/http/wormhole` with OpenSSL TLS (used for outbound `https` upstream fetches, Google OAuth token exchange, and JWKS verification) and SQLite WAL support.

## 2. Configure systemd

Create the data directory and a root-readable environment file for your Google OAuth credentials:

```bash title="Prepare data & secrets"
sudo mkdir -p /var/lib/wormhole /etc/wormhole
sudo chmod 700 /etc/wormhole

sudo tee /etc/wormhole/env >/dev/null <<'EOF'
GOOGLE_CLIENT_ID=your-google-oauth-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-google-oauth-client-secret
EOF
sudo chmod 600 /etc/wormhole/env
```

Save `/etc/systemd/system/wormhole.service`:

```ini title="/etc/systemd/system/wormhole.service"
[Unit]
Description=Wormhole Web Proxy
After=network.target

[Service]
Restart=on-failure
LimitNOFILE=65536
WorkingDirectory=/opt/wormhole
EnvironmentFile=/etc/wormhole/env
ExecStart=/opt/wormhole/server/src/http/wormhole \
  --demo \
  --listen 127.0.0.1:8080 \
  --public-origin https://proxy.example.com \
  --dashboard-origin self \
  --db /var/lib/wormhole/wormhole.sqlite \
  --web web \
  --max-body 2097152 \
  --inflight 16 \
  --google-client-id ${GOOGLE_CLIENT_ID} \
  --google-client-secret ${GOOGLE_CLIENT_SECRET}

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash title="Start wormhole.service"
sudo systemctl daemon-reload
sudo systemctl enable --now wormhole
sudo systemctl status wormhole
```

:::info Single-host vs split-domain dashboard
- Pass `--dashboard-origin self` when running standalone so the C++ binary serves the static HTML/CSS/JS dashboard directly at `https://proxy.example.com/dashboard/`.
- When hosting a separate Next.js marketing/dashboard site (for example `https://wormhole.example.com` paired with `https://wormhole-api.example.com`), omit `--dashboard-origin` (auto-derived for `api.` / `*-api.` hosts) or pass `--dashboard-origin https://wormhole.example.com`.
:::

## 3. Front with Caddy (visitor TLS)

Listen on `127.0.0.1:8080` only and let Caddy terminate Let's Encrypt TLS on ports 80 and 443:

```caddy title="/etc/caddy/Caddyfile"
proxy.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Add `https://proxy.example.com/auth/google/callback` as an Authorized Redirect URI in your Google Cloud OAuth client.

## 4. Seed your first admin account

Admin access is stored in the SQLite `admins` table — **never** as a CLI flag and never auto-granted to the first user who signs in. After starting Wormhole once so the SQLite schema is initialized, add your email (or Google subject):

```bash title="Seed admin row in SQLite"
sqlite3 /var/lib/wormhole/wormhole.sqlite \
  "INSERT INTO admins (entry) VALUES ('operator@example.com');"
```

Now sign in at `/dashboard/` with that Google account. You can then:

- Generate your embedder API secret (`whk_...`) for `POST /v1/users` and `POST /v1/sessions`.
- Edit any stored embedder's remaining byte balance (`POST /dashboard/balance`).
- Grant or revoke `unlimited` embed and admin access.
- Set any stored end user's remaining bytes.

## Key CLI flags

| Flag | Default / Notes |
| --- | --- |
| `--listen HOST:PORT` | `127.0.0.1:8080` (keep bound to loopback behind Caddy/Nginx). |
| `--public-origin ORIGIN` | Required; public visitor origin with **no trailing slash**. |
| `--db FILE` | Path to the SQLite ledger (`wormhole.sqlite`). |
| `--web DIR` | Path to static `web/` directory (frame shell, demos, single-host dashboard). |
| `--demo` | Seeds fixture allowlist (`https://fixture.local/*`) and `demo` token (1 MiB balance, 256 KiB response cap, 1 in-flight fetch) while `/v1/sessions` tokens browse public URLs under the SSRF guard with normal limits. |
| `--max-body BYTES` | Max single upstream response size (default `2097152` = 2 MiB; anonymous `--demo` fixture token uses `262144` unless `--max-body` is set). |
| `--inflight N` | Per-session concurrent upstream fetch cap (default `16`; anonymous `--demo` fixture token uses `1` unless `--inflight` is set). |
| `--dashboard-origin ORIGIN` | Main-site origin for `/dashboard` CORS/redirects; pass `self` to serve `/dashboard/` directly from C++. |
| `--google-client-id` / `--google-client-secret` | Google OAuth credentials for dashboard sign-in. |
| `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight` | Optional overrides for the account-gated Free-Tier Browser Demo. |

## Backups

Stop the service briefly and copy both the SQLite ledger and the adjacent cookie jar file:

```bash title="Backup ledger and cookie jar"
sudo systemctl stop wormhole
sudo cp -a /var/lib/wormhole/wormhole.sqlite /var/backups/wormhole.sqlite
sudo cp -a /var/lib/wormhole/wormhole.sqlite.jar /var/backups/wormhole.sqlite.jar
sudo systemctl start wormhole
```
