---
title: Limitations & Roadmap
description: Breakdown of what Wormhole v2 ({{VERSION}}) ships today, how it differs from the v1 fallback, and what remains planned.
eyebrow: Reference & Operations
---

:::info v2, Hybrid Remote Chromium & v1 Scope & Roadmap
Wormhole `{{VERSION}}` ships the **v2 encrypted byte tunnel & browser-side engine** (`?transport=v2` over `/t/<token>/...`) — including browser-side TLS 1.2/1.3, HTTP/1.1, cookie jar, C++20/WASM HTML/CSS/URL/JS rewriter, runtime API virtualization, and proxied `ws://`/`wss://` WebSockets — alongside optional on-demand **Hybrid Remote Chromium** (`/r/<token>/ws`) and the free **v1 C++ HTML/CSS fallback** (`/p/<token>/...`).
:::

## Current v1 (`/p/*`) vs v2 (`?transport=v2`) boundaries

Plan around these boundaries when integrating today:

1. **v1 (`/p/*`) leaves JavaScript untouched:** On v1, the C++ server rewrites HTML, CSS, and `Location` redirects; `<script>` contents, inline event handlers, and WebSockets stay unchanged. Static HTML/CSS pages and server-rendered flows work on v1, while client-side SPAs and WebSockets run on **v2 (`?transport=v2`, default)**.
2. **v2 (`?transport=v2`) rewrites JavaScript, virtualizes browser APIs, and proxies WebSockets:** In `{{VERSION}}`, v2 runs `web/js-rewriter.js`, `web/js-runtime.js`, `web/ws-client.js`, and `web/frame/sw.js` inside the visitor's browser over the encrypted `/t/<token>/...` tunnel—rewriting ES modules, `import()`, `import.meta`, `location`, `top`/`parent`, `eval`, `importmap`, inline handlers, `fetch`, `XHR`, `WebSocket`, `History`, `Worker`, `document.cookie`, DOM HTML/URL setters, and scoped `Storage` for browser feature-parity.
3. **OAuth sign-in & Hybrid Remote Chromium:** Standard OAuth popups run in-frame on v2. When `--remote-chromium` is enabled, navigating to `accounts.google.com` or configured `--remote-chromium-origin` hosts transitions on-demand to an isolated per-session Chromium viewport (`/r/<token>/ws`) with two-way v2 cookie sync; when disabled, Google Accounts falls back to opening in a new browser tab (`#google=`). See [OAuth and Hybrid Remote Chromium](/docs/react-embed#in-proxy-oauth).
4. **Encryption boundary:** In v1, the C++ server fetches targets and reads/rewrites HTML and CSS. In v2, the browser terminates target TLS over `/t/<token>/...`, so Wormhole only forwards ciphertext and bills bytes without reading headers, cookies, or bodies.

## Shipped v1.x & v2 milestones

These milestones build on the same `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` embed contract:

### 1. Load balancing & shared state (shipped in 1.1.0–1.3.0)
- ✅ Graceful drain on `SIGTERM`/`SIGINT` (`/status` returns `503` while finishing in-flight fetches and meter commits; `--drain-seconds`), with reference Caddy and Oracle Always Free load balancer configs in `scripts/lb/`.
- ✅ Hosted PostgreSQL ledger (`--db postgres://...` or `WORMHOLE_DB_URL`), SQLite WAL with 5000 ms busy timeout and atomic `BEGIN IMMEDIATE` transactions, shared `cookies` table across all backends, `wormhole-lb` CLI, and multi-VM `/status` tracking.
- ✅ Trusted forwarded-header handling (`--trust-proxy` CIDRs/addresses for `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, stripping forwarded headers from untrusted peers).

### 2. Custom-domain serving (shipped in 1.4.0)
- ✅ Serve the iframe shell and proxied pages under your own domain with zero custom proxy code (see [Custom-Domain Serving](/docs/custom-domains)):
  - **Same-domain path rewrite (`embedder.com/<prefix>/...`)** via Vercel/Netlify/Cloudflare/Nginx/Caddy rewrites with configurable neutral prefixes, unpadded base64url encoded target-URL path segments (`/p/<token>/e/<base64url>`), and dashboard trade-off warnings.
  - **Verified CNAME subdomain (`<sub.embedder.com>`)** verified via DNS TXT (`_wormhole-verify.<host>`) or HTTP challenge (`/.well-known/wormhole-verify.txt`), strict session-to-host enforcement, primary-origin isolation for `/dashboard*`/`/admin*`/`/auth/*`/`/v1/*`, and loopback-gated `GET /internal/tls-check` for Caddy on-demand TLS.

### 3. Egress IP rotation (shipped in 1.5.0)
- ✅ Configurable IPv4 pools, routed IPv6 subnets (e.g. `/64`), and HTTP/`CONNECT`/`SOCKS5` egress peers (`--egress-ip`, `--egress-peer`, `--egress-peer-file`, `--config`) with `sticky`, `per-request`, and `per-host` rotation, host-scoped `429` cooldowns, and browser-aligned TLS/HTTP/2 transport.

### 4. v2 Encrypted tunnel, browser engine, WebSockets, and operator billing (shipped in 1.6.0–2.0.0)
- ✅ **Operator billing (`POST /v1/topup` via x402 v2 & Operator Trial, 1.6.0 & 1.10.0):** Real EIP-712 + secp256k1 verification, persistent `x402_nonces`, atomic verify -> credit -> settle with rollback (mounted by default on loopback or with `--x402-facilitator-url` / `--topup`), and once-per-account 10-minute / 40 MB Operator Trial enforcement.
- ✅ **v2 Encrypted byte tunnel (`GET /t/<token>/<host:port>`, 1.7.0):** Pre-connect auth, budget, SSRF IP pinning, and egress dialing relaying raw binary WebSocket ciphertext frames without terminating target TLS.
- ✅ **Browser-side TLS 1.2/1.3, HTTP/1.1 client, and RFC 6265 cookie jar (1.8.0):** End-to-end WebCrypto TLS (`web/tls.js`, `web/x509.js`), HTTP/1.1 (`web/http-client.js`), and browser-only target cookie storage (`web/cookie-jar.js`).
- ✅ **Browser-side HTML/CSS/URL rewriter & Service Worker runtime (1.9.0):** `web/rewriter.js`, `web/url.js`, and `web/frame/sw.js` powering `?transport=v2` navigations under `/frame/v2/<token>/...`.
- ✅ **Browser-side JavaScript rewriting, WASM acceleration, & runtime virtualization (1.11.0–1.12.0):** `web/js-rewriter.js`, `web/js-runtime.js`, `web/runtime-bundle.js`, `web/rewriter-wasm.wasm`, and `web/net-wasm.wasm` rewriting ES modules, `location`, `top`/`parent`, `eval`, `importmap`, inline handlers, and virtualizing `document.cookie`, `fetch`, `XHR`, `History`, `Worker`, `postMessage`, DOM setters, and scoped `Storage`.
- ✅ **Proxied `ws://` and `wss://` WebSockets (2.0.0):** `web/ws-client.js` and runtime `WebSocket` virtualization over `/t/<token>/...` and `WormholeTlsStream` with RFC 6455 framing, `HttpOnly` Service Worker cookie sync, and `1008` byte-limit teardown.
- ✅ **In-proxy OAuth & Hybrid Remote Chromium (2.2.21–2.3.0):** Embedded `Sec-Fetch-Dest: document` normalization, cross-origin CORS `GET` `Origin` synthesis, in-frame virtual OAuth popup modals sharing the same Service Worker and cookie jar, `postMessage` origin preservation across `window.close()`, origin-scoped `StorageEvent`/`BroadcastChannel`, `hasStorageAccess`/`requestStorageAccess` shims, awaited cookie persistence on all navigations, external `#google=` tab fallback (2.2.26), and on-demand Hybrid Remote Chromium (`/r/<token>/capabilities`, `/r/<token>/ws` with `wormhole-remote-v1`, two-way v2 cookie handoff, loopback SSRF egress proxy, and atomic byte metering, 2.3.0)—keeping `<WormholeFrame sessionUrl={...} />` unchanged.

## v2 Operator pricing

| | Trial (v2) | Operator, $12 / month (v2) |
| --- | --- | --- |
| **Who** | One new operator account | Same account after trial |
| **Allowance** | 10 minutes or 40 MB (whichever comes first) | 200 GB included, then $0.03 / GB |
| **Video & audio streams** | Off (v1 `/p/*`) | Inside the allowance |
| **Reset** | Once per account | Monthly 200 GB resets with the invoice |
