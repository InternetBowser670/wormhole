---
title: Metering, Cookies & Security
description: How Wormhole ({{VERSION}}) bills bytes, bounds concurrency, isolates cookies, rewrites HTML/CSS/JS, proxies WebSockets, and blocks SSRF attacks.
eyebrow: Reference & Operations
---

Understanding how the C++ proxy enforces budgets, cookies, rewriting, and SSRF protection helps you size per-user limits and handle edge cases cleanly.

## Byte metering & budgets

Wormhole meters **two integers on the upstream exchange, before rewriting**:

:::diagram kind="metering-pipeline" title="Per-request metering, SSRF guard, and cookie jar pipeline"
billed_bytes = upstream_request_body_bytes + upstream_response_body_bytes_received (request lines and HTTP headers excluded).
Pipeline: 1. Token decode & Host check -> 2. Pre-fetch user & embedder balance gate -> 3. In-flight slot (default 16) -> 4. SSRF guard + pinned public IP -> 5. Cookie jar + HTML/CSS rewrite -> 6. Atomic SQLite/Postgres debit floored at 0.
:::

- Request lines and HTTP headers are **excluded**, so longer rewritten proxy URLs never inflate byte usage.
- After an upstream response finishes (including if it aborts past `--max-body`), Wormhole applies the total in **one atomic SQLite transaction**:
  - Adds `billed_bytes` to the end user's `consumed` counter.
  - Subtracts `billed_bytes` from the end user's `remaining` bytes (floored at `0`).
  - Subtracts `billed_bytes` from the embedder's `balance` (floored at `0`).

### Pre-fetch gate rules

Before opening an upstream socket, the server evaluates:

| Actor / State | Allowed to start fetch? |
| --- | --- |
| Saved admin account (`admins` table) | **Always allowed** (usage counters still record; SSRF guard still runs). |
| End user `remaining <= 0` | **Refused (`403 byte limit`)** — even if the embedder has `unlimited` enabled. |
| Embedder `balance <= 0` and `unlimited = false` | **Refused (`403 byte limit`)**. |
| Embedder `unlimited = true` and user `remaining > 0` | **Allowed** (embedder balance check skipped). |

## Per-session in-flight cap & body cap

Because actual response size is known only as bytes stream in from upstream, several concurrent requests that pass the pre-fetch check can finish past zero and floor the stored balance at `0`.

Two caps bound that overshoot:

1. **Per-session in-flight cap** (`--inflight`, default `16` concurrent upstream fetches per browse token): tracked per `token_hash` in `meter::PerSessionInflight`. Excess concurrent requests for that session receive `503 busy` without blocking unrelated sessions.
2. **Per-response body cap** (`--max-body`, default `2 MiB`, or `256 KiB` for the anonymous `--demo` fixture token): if an upstream response exceeds the cap (whether `Content-Length` or `Transfer-Encoding: chunked`), Wormhole closes the upstream socket, bills the bytes already read, and returns `502` (`413` on free-tier demo sessions).

## Per-user, per-site cookie jar

- Cookies are stored server-side keyed by `(end_user_id, target_host)` — **not** by browse token — so a visitor stays logged in across 1-hour session renewals as long as your backend reuses their `usr_...` ID.
- Upstream `Set-Cookie` headers are parsed into the jar and **stripped** from responses sent to the iframe. The visitor's browser never receives target-site cookies.
- When attaching cookies to an upstream fetch, Wormhole honors `Domain`, `Path`, `Expires`, `Max-Age`, and `Secure` (`Secure` cookies attach only to `https://` targets) and prunes expired entries on read.
- Incoming browser `Cookie`, `Authorization`, and Wormhole dashboard cookies are **never** forwarded to upstream targets.

## HTML & CSS rewriter

Wormhole uses its own C++20 HTML and CSS rewriter (`server/src/rewriter/`, no AGPL third-party proxy code).

### Rewritten content types

- `text/html`
- `application/xhtml+xml`
- `text/css`

Missing charsets default to UTF-8. If charset decoding fails, raw bytes pass through unchanged and are still billed. All other content types (images, fonts, JSON, etc.) pass through without rewriting.

### HTML & CSS rules

- **HTML attributes rewritten:** `href`, `src`, `action`, `poster`, `cite`, `data`, `formaction`, `background`, and URL-bearing attributes on `link`, `img`, `script`, `source`, `video`, `audio`, `iframe`, `embed`, `object`, `form`, `area`, `base`, and `meta`.
- **`srcset`:** parsed into comma-separated candidates; each URL is rewritten while width/density descriptors stay intact.
- **`<base href>` & `<meta http-equiv="refresh">`:** rewritten to proxy URLs so relative links and meta redirects stay inside the session.
- **CSS & `<style>` blocks:** rewrites `url(...)` tokens (quoted or unquoted) and `@import` strings.
- **Redirects (`3xx`):** Wormhole re-runs the SSRF address guard on the resolved `Location` target, rewrites `Location` to `/p/<token>/<absolute-target>`, and returns the `3xx` to the iframe rather than following hops silently inside the server.
- **Left unchanged in v1:** `data:`, `blob:`, `javascript:`, `mailto:`, fragment-only `#id` links, and **all `<script>` source code / inline event handlers**.

## v2 browser-side rewriter & JS runtime (`?transport=v2`)

When the iframe shell runs in v2 mode (`?transport=v2`), requests route through the `/frame/sw.js` Service Worker, `web/http-client.js`, `web/tls.js`, `web/cookie-jar.js`, and the raw `/t/<token>/...` encrypted byte tunnel instead of `/p/*`:

- **HTML/CSS/URL rewriter (`web/rewriter.js`):** mirrors the v1 rules targeting `/frame/v2/<token>/...` (or `/frame/v2/<token>/e/<base64url>`), filters `<script>` rewriting to JS/module types (skipping `application/json`), rewrites `<script type="importmap">`, strips SRI `integrity` attributes on `<script>`/`<link>`, neutralizes `<meta http-equiv="Content-Security-Policy*">`, rewrites `on*` inline event handlers and `javascript:` URLs, and injects the synchronous runtime bootstrap.
- **ECMAScript rewriter (`web/js-rewriter.js`):** tokenizes and rewrites static ES module `import`/`export ... from` specifiers, dynamic `import(...)`, `import.meta.url` / `import.meta.resolve`, direct `eval(...)`, scope-safe `location` reads/assignments/destructuring, and `top`/`parent` frame-boundary accesses while preserving strings, regex literals, template literals, object keys, declarations, and shadowed parameters.
- **Browser runtime virtualization (`web/js-runtime.js`, `web/runtime-bundle.js`, `web/ws-client.js`):** served synchronously by the Service Worker at `/frame/v2-runtime.js`, virtualizing `WormholeLocation`, synchronous `document.cookie` (seeded with non-`HttpOnly` cookies and synced back to `WormholeCookieJar`), `document.URL`/`referrer`/`domain`, `fetch`, `XMLHttpRequest`, `sendBeacon`, `EventSource`, proxied `ws://`/`wss://` `WebSocket` connections (via `WormholeWebSocket` + `WormholeTlsStream` + `/t/<token>/...`), `Worker`/`SharedWorker`/`importScripts`, guarded `navigator.serviceWorker.register`, `window.open`, `history.pushState`/`replaceState`, `postMessage`, `Function`/`eval`/string timers, DOM URL/HTML setters (`setAttribute`, `innerHTML`, `DOMParser`, `document.write`), and target-origin-scoped `localStorage`/`sessionStorage`.

## SSRF address guard

Every upstream dial — and every `3xx` redirect `Location` before it is returned to the iframe — runs through `server/src/guard/`:

- Only `http://` and `https://` schemes are accepted.
- Hostnames are resolved and **every returned IP address** is checked (and literal IPs are checked directly).
- Blocked ranges include:
  - IPv4: `127.0.0.0/8` (loopback), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918 private), `169.254.0.0/16` (link-local / cloud metadata), `0.0.0.0/8` (unspecified).
  - IPv6: `::1`, `fc00::/7`, `fe80::/10`, `::`.
- Blocked targets fail closed with `403 address refused` without opening a socket.
- Upstream `https://` fetches use OpenSSL TLS with SNI and full peer/hostname certificate verification against the host OS trust store.

## Hybrid Remote Chromium (`/r/<token>/ws`)

When `--remote-chromium` is enabled, Wormhole uses a **hybrid architecture**: ordinary browsing stays on the cheap v2 encrypted byte tunnel (`/t/<token>/...`), while navigating to `accounts.google.com`, any configured `--remote-chromium-origin`, or explicit `?mode=remote` / `?transport=remote` transitions on-demand to an isolated, unmodified per-session headless Chromium viewport streamed inside `<WormholeFrame>` over `/r/<token>/ws` (`wormhole-remote-v1`).

- **Why v2 stays the default:** Headless Chromium uses server CPU, RAM, and streamed JPEG frame bandwidth (`fps`), whereas v2 runs TLS, rewriting, and rendering in the visitor's browser at minimal server cost. Reserving Remote Chromium for Google Accounts and incompatible auth origins keeps normal browsing fast and inexpensive.
- **Two-way cookie handoff & Google cookie isolation:** Entering Remote Chromium exports `WormholeCookieJar` cookies (`wormhole:v2-cookies-export`) and hydrates Chromium via CDP `Network.setCookies`. On post-auth redirect to any non-Google destination outside `--remote-chromium-stay-origin` (or manual **Return to v2**), Wormhole fetches `Network.getAllCookies`, strips Google auth/app cookies so they remain isolated inside Chromium, and imports only non-Google app cookies back into `WormholeCookieJar` (`wormhole:v2-cookies-import`). When `--remote-chromium` is disabled, `#google=` external-tab handoff remains active.
- **Loopback SSRF egress proxy & leak prevention:** Chromium is launched with a fresh temporary `--user-data-dir`, `--proxy-server=http://127.0.0.1:<port>`, `--proxy-bypass-list=""`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, and `--webrtc-ip-handling-policy=disable_non_proxied_udp` (blocking non-proxied WebRTC UDP and local DNS leaks). All outbound HTTP and HTTPS `CONNECT` traffic flows through Wormhole's per-session loopback proxy enforcing self-origin refusal, `guard::check_host_port_with_addresses`, and `EgressPool` (`--egress-ip` / `--egress-peer`) rotation.
- **Atomic byte metering & lifecycle bounds:** Both Chromium's proxied upstream/downstream traffic and streamed `/r/<token>/ws` frames/messages debit end-user and embedder budgets (and free-demo quotas) atomically via `Service::record_remote_bytes`, closing with WebSocket Close `1008` (`byte limit`) when exhausted. The anonymous `--demo` token stays locked to `https://fixture.local/*` (`403` on `/r/demo/*`). Active sessions are capped at `maxSessions` (default `8`) and reaped after `idleSeconds` (default `120`) with recursive cleanup of every temporary `--user-data-dir`.
