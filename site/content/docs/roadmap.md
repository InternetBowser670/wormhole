---
title: Limitations & Roadmap
description: Honest breakdown of what Wormhole v1 ({{VERSION}}) does not do yet, what ships in v1.x, and what is reserved for v2.
eyebrow: Reference & Operations
---

:::info v1 Scope & Roadmap
Wormhole `{{VERSION}}` is the **v1 release**. Core embedder workflows are live and free, while capabilities for full browser parity, multi-instance scaling, custom domains, and billing belong to v1.x and v2.
:::

## Current v1 (`{{VERSION}}`) limitations

Plan around these boundaries when integrating today:

1. **No JavaScript rewriting:** `<script>` contents and inline event handlers are left untouched. Static HTML/CSS pages, server-rendered sites, and form-based flows (such as DuckDuckGo HTML) work cleanly; heavy client-side SPAs that compute URLs in JavaScript (`fetch`, `window.location`, dynamic imports) will break out of `/p/<token>/...`.
2. **No WebSockets or long-lived streams:** v1's transport layer performs HTTP/1.1 request/response fetches only.
3. **No in-proxy Google sign-in / OAuth popups:** Signing into third-party sites with Google inside a proxied page requires script rewriting, popup/redirect bridging, and fallbacks for pages sending `X-Frame-Options` or restrictive CSP `frame-ancestors`. (This is separate from your **embedder dashboard** Google OAuth, which works today.)
4. **Server reads proxied traffic in v1:** Because the C++ server fetches targets and rewrites HTML/CSS, it sees document bodies and target cookies. v1 is free and makes no end-to-end encryption claim.
5. **Single origin & single egress IP:** All proxied URLs currently serve from Wormhole's primary `--public-origin` and dial upstream from the host's default outbound IP.
6. **Single-process SQLite deploy:** v1.0 runs as one C++ process against one local SQLite file (plus adjacent `.jar` file).

## Upcoming v1.x milestones (before v2)

These milestones build directly on top of v1 without breaking `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />`:

### 1. Load balancing & shared state (`v1.x`)
- ✅ Shipped in `{{VERSION}}`: graceful drain on `SIGTERM`/`SIGINT` (`/status` returns `503` while finishing in-flight fetches and meter commits; `--drain-seconds`), with a health-checked Caddy config and an Oracle Always Free load balancer script in `scripts/lb/` (active/standby until shared storage ships).
- Trusted forwarded-header handling (`--trust-proxy` CIDRs/addresses for `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`).
- ✅ Shipped in `{{VERSION}}`: a hosted PostgreSQL ledger (`--db postgres://...` or `WORMHOLE_DB_URL`) shared by every instance for accounts, balances, sessions, and quotas, plus the `wormhole-lb` npm CLI (`npm run vm:add`) and multi-VM `/status` node tracking (`WORMHOLE_BACKENDS`).
- Remaining: moving cookies out of local `*.jar` files into the shared store (until then the load balancer uses `ip_hash` affinity).

### 2. Custom-domain serving
Serve the iframe shell and proxied pages under your own domain with zero custom proxy code:
- **Same-domain path rewrite (`embedder.com/<prefix>/...`)** via Vercel/Netlify/Cloudflare/Nginx/Caddy rewrites with configurable neutral prefixes and encoded target-URL path segments (keeps visitor DNS/IP traffic strictly on your host, with dashboard warnings about same-origin exposure and host proxy limits).
- **Verified CNAME subdomain (`<sub.embedder.com>`)** fronted by a shared-IP CDN/edge (such as Cloudflare for SaaS) or Caddy on-demand TLS — preserving full origin isolation and future WebSocket/v2 tunnel compatibility.

### 3. Egress IP rotation
- Configurable IPv4 pools, routed IPv6 subnets (e.g. `/64`), or egress peers inside the C++ dialer with per-session or per-request rotation and cooldown tracking, reducing upstream datacenter-IP rate limiting.

## v2 — Encrypted tunnel, full browser & billing

v2 is the paid product and introduces:

- **Encrypted byte tunnel:** Your operator page asks Wormhole to open a TCP tunnel to the target and speaks TLS itself through that tunnel. Wormhole forwards ciphertext, records destination and byte counts for metering, and **cannot read headers, cookies, or page bodies**.
- **Client-side script rewriting, WebSockets, and in-proxy OAuth sign-in:** Full in-proxy browser surface running on the operator's origin while keeping the same `<WormholeFrame sessionUrl={...} />` prop contract.
- **Operator billing (`POST /v1/topup` via x402 v2 & card invoicing):**

| | Trial (v2) | Operator, $12 / month (v2) |
| --- | --- | --- |
| **Who** | One new operator account | Same account after trial |
| **Allowance** | 10 minutes or 40 MB (whichever comes first) | 200 GB included, then $0.03 / GB |
| **Video & audio streams** | Off | Inside the allowance |
| **Reset** | Once per account | Monthly 200 GB resets with the invoice |

Until v2 launches, **v1 sends no invoice and `POST /v1/topup` stays unmounted (`404`)**.
