---
title: Self-Hosting & Deployment
description: Build and operate your own single-box Wormhole ({{VERSION}}) C++ server with SQLite, systemd, and Caddy on a $4–6/mo Linux VPS.
eyebrow: Reference & Operations
---

Wormhole ({{VERSION}}) is designed to run on a single $4–6/month Linux machine (1 shared vCPU, 1 GB RAM, ~20 GB disk): **one C++20 binary, one SQLite file, systemd, and Caddy**. No Node.js, Redis, Docker, or separate database service is needed on the proxy server.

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
  --inflight 16

[Install]
WantedBy=multi-user.target
```

`EnvironmentFile` puts `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the process environment. Wormhole reads those variables when `--google-client-id` and `--google-client-secret` are omitted. Do not expand them on the `ExecStart` line. systemd drops an empty `${GOOGLE_CLIENT_ID}`, and the following `--google-client-secret` flag is then sent to Google as `client_id` (`401 invalid_client`).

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
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

Add `https://proxy.example.com/auth/google/callback` as an Authorized Redirect URI in your Google Cloud OAuth client, and pass `--trust-proxy 127.0.0.1` to `wormhole` so Caddy's forwarded headers are honored.

### Optional: Caddy on-demand TLS for verified custom subdomains

To allow embedders to verify dedicated subdomains (see [Custom-Domain Serving](/docs/custom-domains)) on a self-hosted box, enable Caddy `on_demand_tls` gated by Wormhole's loopback-only `GET /internal/tls-check?domain=<host>` check:

```caddy title="/etc/caddy/Caddyfile (with verified custom subdomains)"
{
    on_demand_tls {
        ask http://127.0.0.1:8080/internal/tls-check
    }
}

https:// {
    tls {
        on_demand
    }
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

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
| `--db FILE\|postgres://URL` | Path to the SQLite WAL ledger (`wormhole.sqlite`) or hosted PostgreSQL URL (`WORMHOLE_DB_URL`) for multi-host deploys. |
| `--web DIR` | Path to static `web/` directory (frame shell, demos, single-host dashboard). |
| `--demo` | Seeds fixture allowlist (`https://fixture.local/*`) and `demo` token (1 MiB balance, 256 KiB response cap, 1 in-flight fetch) while `/v1/sessions` tokens browse public URLs under the SSRF guard with normal limits. |
| `--max-body BYTES` | Max single upstream response size (default `2097152` = 2 MiB; anonymous `--demo` fixture token uses `262144` unless `--max-body` is set). |
| `--inflight N` | Per-session concurrent upstream fetch cap (default `16`; anonymous `--demo` fixture token uses `1` unless `--inflight` is set). |
| `--drain-seconds N` | Graceful drain wait on `SIGTERM`/`SIGINT` while `/status` returns `503` (default `10`). |
| `--trust-proxy CIDR\|IP` | Repeatable/comma-separated trusted reverse-proxy IPv4/IPv6 addresses or CIDRs whose `X-Forwarded-*` headers are honored (untrusted peers are stripped). |
| `--tls-check-token TOKEN` | Optional bearer/query token authorizing non-loopback callers to `GET /internal/tls-check` (loopback peers without forwarded headers are allowed by default). |
| `--dashboard-origin ORIGIN` | Main-site origin for `/dashboard` CORS/redirects; pass `self` to serve `/dashboard/` directly from C++. |
| `--google-client-id` / `--google-client-secret` | Google OAuth credentials for dashboard sign-in. Optional when `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are set in the environment. |
| `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight` | Optional overrides for the account-gated Free-Tier Browser Demo. |
| `--remote-chromium` | Enable on-demand Hybrid Remote Chromium (`/r/<token>/capabilities` and `/r/<token>/ws`; disabled by default). |
| `--remote-chromium-bin PATH` | Path to Chromium/Chrome/Edge binary (or `WORMHOLE_REMOTE_CHROMIUM_BIN`; auto-discovers `chromium`, `google-chrome`, or `msedge` when omitted). |
| `--remote-chromium-cdp-url URL` | Optional pre-launched CDP `http://` or `ws://` endpoint (e.g., dedicated Chromium container or test harness). |
| `--remote-chromium-origin HOST` | Repeatable/comma-separated auth origins that auto-enter Remote Chromium (default `accounts.google.com`). |
| `--remote-chromium-stay-origin HOST` | Repeatable/comma-separated Google app origins that stay in Remote Chromium instead of auto-returning to v2 (default `accounts.google.com,myaccount.google.com,mail.google.com,drive.google.com,docs.google.com,calendar.google.com`). |
| `--remote-chromium-max-sessions N` | Max concurrent Remote Chromium sessions (default `8`). |
| `--remote-chromium-idle-seconds N` | Idle timeout in seconds before reaping a Remote Chromium session and cleaning its temp profile (default `120`). |
| `--remote-chromium-fps N` | Target screencast frame rate (default `20`). |
| `--remote-chromium-arg ARG` | Repeatable extra argument appended to the Chromium command line (e.g., `--no-sandbox` inside hardened containers). |
| `--no-remote-chromium-headless` | Disable `--headless=new` (for local graphical debugging). |

## Optional: Hybrid Remote Chromium operations & isolation

Standard v1 and v2 browsing runs inside the single C++ binary on a $4–6/month 1 GB VPS without Chromium. If you enable `--remote-chromium` for in-frame Google Accounts and incompatible auth origins:

1. **Binary or container lifecycle:** Install `chromium` / `google-chrome` on the host (`--remote-chromium-bin` or `WORMHOLE_REMOTE_CHROMIUM_BIN`), or run Chromium in a dedicated sidecar container and pass `--remote-chromium-cdp-url`. You can also configure the full `"remoteChromium"` block in `--config <file.json>` (`enabled`, `binaryPath`, `cdpUrl`, `origins`, `stayOrigins`, `maxSessions`, `idleSeconds`, `maxWidth`, `maxHeight`, `fps`, `jpegQuality`, `headless`, `extraArgs`).
2. **Profile & network isolation:** Wormhole launches each session with a fresh temporary `--user-data-dir` (recursively deleted on close, idle expiry, and `SIGTERM`/`SIGINT` drain), `--webrtc-ip-handling-policy=disable_non_proxied_udp` (no WebRTC UDP IP leaks), `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` (no local DNS leaks), `--proxy-bypass-list=""`, and `--proxy-server=http://127.0.0.1:<port>` pointing strictly to Wormhole's SSRF-guarded loopback egress proxy.
3. **Sandboxing & cgroup resource caps:** Keep Chromium's user-namespace/seccomp sandbox enabled wherever the host kernel supports unprivileged user namespaces. Inside hardened Linux containers without user namespaces, combine `--remote-chromium-arg=--no-sandbox` and `--disable-dev-shm-usage` (already passed by Wormhole) with container seccomp/AppArmor profiles, `PrivateTmp=yes`, and systemd/cgroup memory and CPU caps (`MemoryMax=`, `CPUQuota=`) sized for `--remote-chromium-max-sessions`.
4. **Cost & metering:** Because Remote Chromium streams server-rendered frames (`fps` / JPEG frames) and consumes host RAM/CPU, reserve it for auth origins (`accounts.google.com`) while letting ordinary browsing stay on the low-cost v2 encrypted byte tunnel. All Chromium proxy bytes and streamed WebSocket frames still debit end-user and embedder budgets atomically (closing with WebSocket `1008` when exhausted).

## Backups

Per-user cookies are stored in the shared `cookies` table inside the same SQLite WAL database (no separate `.jar` file). Stop the service briefly and copy the SQLite file:

```bash title="Backup SQLite ledger"
sudo systemctl stop wormhole
sudo cp -a /var/lib/wormhole/wormhole.sqlite /var/backups/wormhole.sqlite
sudo systemctl start wormhole
```
