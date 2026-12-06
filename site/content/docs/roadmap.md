---
title: Limitations & Roadmap
description: Honest breakdown of what Wormhole v1 ({{VERSION}}) does not do yet, what ships in v1.x, and what is reserved for v2.
eyebrow: Reference & Operations
---

:::info v1 & v2 Scope & Roadmap
Wormhole `{{VERSION}}` ships both the free **v1 C++ HTML/CSS proxy** (`/p/<token>/...`) and the **v2 encrypted byte tunnel & browser-side engine** (`?transport=v2` over `/t/<token>/...`) with browser-side TLS 1.2/1.3, HTTP/1.1, cookie jar, HTML/CSS/URL rewriter, JavaScript rewriter, and runtime API virtualization.
:::

## Current v1 (`/p/*`) vs v2 (`?transport=v2`) boundaries

Plan around these boundaries when integrating today:

1. **v1 (`/p/*`) leaves JavaScript untouched:** On v1, the C++ server rewrites HTML, CSS, and `Location` redirects; `<script>` contents and inline event handlers stay unchanged. Static HTML/CSS pages and server-rendered flows work on v1, while heavy client-side SPAs require **v2 (`?transport=v2`)**.
2. **v2 (`?transport=v2`) rewrites JavaScript & virtualizes browser APIs:** In `{{VERSION}}`, v2 runs `web/js-rewriter.js`, `web/js-runtime.js`, and `web/frame/sw.js` inside the visitor's browser over the encrypted `/t/<token>/...` tunnel—rewriting ES modules, `import()`, `import.meta`, `location`, `top`/`parent`, `eval`, `importmap`, inline handlers, `fetch`, `XHR`, `History`, `Worker`, `document.cookie`, DOM HTML/URL setters, and scoped `Storage` for browser feature-parity.
3. **No WebSockets or in-proxy Google OAuth yet:** Target-site `WebSocket` connections and in-proxy Google sign-in popups (including fallbacks for pages sending `X-Frame-Options` or restrictive `frame-ancestors`) are the remaining v2 milestones after JS rewriting. (Embedder dashboard Google OAuth works today.)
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

### 4. v2 Encrypted tunnel, browser engine, and operator billing (shipped in 1.6.0–1.11.0)
- ✅ **Operator billing (`POST /v1/topup` via x402 v2 & Operator Trial, 1.6.0 & 1.10.0):** Real EIP-712 + secp256k1 verification, persistent `x402_nonces`, atomic verify -> credit -> settle with rollback (mounted by default on loopback or with `--x402-facilitator-url` / `--topup`), and once-per-account 10-minute / 40 MB Operator Trial enforcement.
- ✅ **v2 Encrypted byte tunnel (`GET /t/<token>/<host:port>`, 1.7.0):** Pre-connect auth, budget, SSRF IP pinning, and egress dialing relaying raw binary WebSocket ciphertext frames without terminating target TLS.
- ✅ **Browser-side TLS 1.2/1.3, HTTP/1.1 client, and RFC 6265 cookie jar (1.8.0):** End-to-end WebCrypto TLS (`web/tls.js`, `web/x509.js`), HTTP/1.1 (`web/http-client.js`), and browser-only target cookie storage (`web/cookie-jar.js`).
- ✅ **Browser-side HTML/CSS/URL rewriter & Service Worker runtime (1.9.0):** `web/rewriter.js`, `web/url.js`, and `web/frame/sw.js` powering `?transport=v2` navigations under `/frame/v2/<token>/...`.
- ✅ **Browser-side JavaScript rewriting & runtime virtualization (1.11.0):** `web/js-rewriter.js`, `web/js-runtime.js`, and `web/runtime-bundle.js` rewriting ES modules, `location`, `top`/`parent`, `eval`, `importmap`, inline handlers, and virtualizing `document.cookie`, `fetch`, `XHR`, `History`, `Worker`, `postMessage`, DOM setters, and scoped `Storage`.
- ⏳ **Remaining v2 milestones:** Proxied WebSockets and in-proxy OAuth/Google sign-in popups while keeping `<WormholeFrame sessionUrl={...} />` unchanged.

## v2 Operator pricing

| | Trial (v2) | Operator, $12 / month (v2) |
| --- | --- | --- |
| **Who** | One new operator account | Same account after trial |
| **Allowance** | 10 minutes or 40 MB (whichever comes first) | 200 GB included, then $0.03 / GB |
| **Video & audio streams** | Off (v1 `/p/*`) | Inside the allowance |
| **Reset** | Once per account | Monthly 200 GB resets with the invoice |
