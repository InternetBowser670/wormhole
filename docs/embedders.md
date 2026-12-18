# Wormhole Embedder Guide (v2)

> [!IMPORTANT]
> **v2, Hybrid Remote Chromium & v1 scope (`2.3.0`):** Wormhole ships the **v2 encrypted byte tunnel & browser engine** (`?transport=v2` default on `/frame/?token=<token>`) alongside the free **v1 server-side HTML/CSS proxy** (`/p/<token>/...` fallback) and optional **Hybrid Remote Chromium** (`/r/<token>/ws`) for interactive Google Accounts and configured auth origins.
>
> **Shipped (`2.3.0`):** Google OAuth embedder sign-in, hashed embedder API secrets (`whk_...`), `POST /v1/users`, `POST /v1/sessions` (returning `iframeUrl` and `tunnelUrl`), `POST /v1/topup` (x402 v2 billing, default-on for loopback or when `--x402-facilitator-url`/`--topup` is set) + once-per-account Operator Trial (`POST /dashboard/trial`), v2 encrypted byte tunnel (`/t/<token>/<host:port>`, `/t/<token>/e/<base64url>`, and `/t/<token>/mux`), browser-side TLS 1.2/1.3 & HTTP/1.1 & RFC 6265 cookie jar, browser-side C++20/WASM HTML/CSS/URL/JS rewriting & runtime API virtualization (including proxied `ws://` and `wss://` WebSockets), **Hybrid Remote Chromium** (`/r/<token>/capabilities` and `/r/<token>/ws` with two-way v2 cookie sync, loopback SSRF egress proxy, and atomic byte metering), egress IP rotation & HTTP/2 upstream transport, load-balancing graceful drain & `--trust-proxy` (SQLite WAL / PostgreSQL), **zero-code custom-domain serving** (path-rewrite prefixes and verified CNAME subdomains with `/internal/tls-check`), the live iframe browse shell (`web/frame/`), and the TypeScript `<WormholeFrame>` component.
>
> **In-proxy OAuth & Hybrid Remote Chromium (`2.2.21` / `2.3.0`):** Standard OAuth popups run inside the embedded iframe via virtual popup modals sharing the Service Worker and `WormholeCookieJar`. For `accounts.google.com` and configured `--remote-chromium-origin` hosts (or `?mode=remote`), when `--remote-chromium` is enabled the frame transitions on-demand to an isolated per-session Chromium viewport streamed over `/r/<token>/ws` (`wormhole-remote-v1`), hydrating v2 cookies on entry and auto-returning to v2 with non-Google app cookies on post-auth redirect; when disabled, it falls back cleanly to the `#google=` external browser tab link.

---

## How Wormhole v2 and v1 work (architecture & trust model)

Wormhole is designed so your backend controls access and budgets while your frontend only renders an iframe:

1. **Secret isolation:** Your backend holds the embedder API secret (`whk_...`). Your browser bundle never sees the secret; it only receives a short-lived `session.iframeUrl` minted by your server and passes it to `<WormholeFrame>`.
2. **Origin isolation:** By default, the iframe document and all proxied resources are served from Wormhole's origin (`<public_origin>`). Proxied pages do not run on your site's origin and cannot access your site's cookies, `localStorage`, or authenticated APIs.
3. **Encryption boundaries (v2 vs. v1):** Visitor traffic to your site and to Wormhole uses standard HTTPS. By default (**v2**), the visitor's browser opens an encrypted byte tunnel (`/t/<token>/...`), performs TLS 1.2/1.3 directly to the target site, runs the HTML/CSS/JS/WASM rewriter and `WebSocket` client locally, and keeps target cookies in the visitor's browser—so Wormhole forwards ciphertext and meters bytes without reading headers, cookies, or bodies. In **v1** (`?transport=v1` or when Service Workers are unavailable), Wormhole's C++ server fetches the target over `http`/`https`, stores cookies in the server-side jar, and rewrites HTML and CSS on the server.
4. **No visitor accounts:** Visitors do not create Wormhole accounts, do not have Wormhole passwords, and are never billed.

---

## Quick-start integration

### 1. Sign in and generate an API secret

1. Open `/dashboard` on Wormhole and sign in with Google.
2. In the dashboard, generate an **Embedder API secret** (`POST /dashboard/secret`).
3. Copy the secret (`whk_...`, 192-bit random) into your backend's secret manager (for example, `WORMHOLE_API_SECRET`).

> [!WARNING]
> Your API secret is **shown only once** when created or rotated. Wormhole stores only its SHA-256 hash and displays a non-secret 12-character prefix (`secretPrefix`) afterward. Rotating the secret immediately invalidates and replaces the previous secret.

### 2. Create an end user from your backend

Create one Wormhole end user per visitor (or per account in your app) so usage caps and server-side target cookies persist across browse sessions.

**`curl`:**

```bash
curl -X POST "https://wormhole-api.example.com/v1/users" \
  -H "Authorization: Bearer $WORMHOLE_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"remainingBytes": 10485760}'
```

**Node / TypeScript (`fetch`):**

```ts
const userRes = await fetch(`${process.env.WORMHOLE_API_ORIGIN}/v1/users`, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${process.env.WORMHOLE_API_SECRET}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ remainingBytes: 10 * 1024 * 1024 }), // optional, defaults to 1 MiB (1048576)
});

if (!userRes.ok) {
  throw new Error(`POST /v1/users failed: ${userRes.status}`);
}

const user: {
  id: string;
  embedderId: string;
  remainingBytes: number;
  consumedBytes: number;
} = await userRes.json();
```

### 3. Mint a browse session from your backend

Exchange a stored `userId` for a short-lived browse session before rendering the iframe:

**`curl`:**

```bash
curl -X POST "https://wormhole-api.example.com/v1/sessions" \
  -H "Authorization: Bearer $WORMHOLE_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"userId": "usr_...", "ttlSeconds": 3600}'
```

**Node / TypeScript (`fetch`):**

```ts
const sessionRes = await fetch(`${process.env.WORMHOLE_API_ORIGIN}/v1/sessions`, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${process.env.WORMHOLE_API_SECRET}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    userId: user.id,
    ttlSeconds: 3600, // optional; default 3600 (1 hour), allowed range 60..86400
  }),
});

if (!sessionRes.ok) {
  throw new Error(`POST /v1/sessions failed: ${sessionRes.status}`);
}

const session: {
  token: string;
  userId: string;
  expiresAt: string;
  expiresIn: number;
  iframeUrl: string;
} = await sessionRes.json();

// Return ONLY session.iframeUrl (and optionally expiresAt) to your frontend.
```

### 4. Render `<WormholeFrame>` in React / TypeScript

Pass `session.iframeUrl` to `<WormholeFrame>`:

```tsx
import { WormholeFrame } from "./WormholeFrame";

export function BrowseView({ iframeUrl }: { iframeUrl: string }) {
  return <WormholeFrame sessionUrl={iframeUrl} title="Browse" />;
}
```

- TypeScript source: [`web/embed/WormholeFrame.tsx`](../web/embed/WormholeFrame.tsx) (package metadata in [`web/embed/package.json`](../web/embed/package.json)).
- Browser ESM + type declarations: [`web/react/WormholeFrame.js`](../web/react/WormholeFrame.js) and [`web/react/WormholeFrame.d.ts`](../web/react/WormholeFrame.d.ts).
- `<WormholeFrame>` renders an `<iframe>` whose `src` is `sessionUrl` and nothing else. It does not create users, mint sessions, or send secrets.
- When the iframe loads `<public_origin>/frame/?token=<token>` with a minted token, `web/frame/` presents a live URL-bar browse shell that defaults to **v2** (`/frame/v2/<token>/...` over `/t/<token>/...` with browser-side TLS, HTML/CSS/JS rewriting, and WebSockets), falling back to **v1** (`/p/<token>/<target-url>`) when `?transport=v1` is passed or Service Workers are unavailable. (When `token` is `demo` or absent, `web/frame/` stays in the built-in `https://fixture.local/*` fixture demo.)

---

## API reference

### Authentication

Authenticate server-to-server calls to `/v1/*` with either header:

- `Authorization: Bearer <secret>`
- `X-Wormhole-Secret: <secret>`

All `/v1/*` responses include `Cache-Control: no-store`.

### `POST /v1/users`

Creates an end user owned by the authenticated embedder.

- **Request body** (optional JSON):
  ```json
  {
    "remainingBytes": 1048576
  }
  ```
  - `remainingBytes`: optional non-negative integer. Defaults to `1048576` (1 MiB).
- **Response (`201 Created`, `Cache-Control: no-store`):**
  ```json
  {
    "id": "usr_0123456789abcdef",
    "embedderId": "109876543210987654321",
    "remainingBytes": 1048576,
    "consumedBytes": 0
  }
  ```

### `POST /v1/sessions`

Mints a 256-bit cryptographic browse token bound to the authenticated embedder and the specified end user. The token is stored SHA-256 hashed in SQLite (`unrestricted = 1`, allowing arbitrary public `http`/`https` targets subject to the SSRF guard and byte budgets).

- **Request body** (required JSON):
  ```json
  {
    "userId": "usr_0123456789abcdef",
    "ttlSeconds": 3600,
    "host": "browse.mirror2.org"
  }
  ```
  - `userId`: required string. Must belong to the authenticated embedder (returns `404` `USER_NOT_FOUND` otherwise).
  - `ttlSeconds`: optional integer in `60..86400`. Defaults to `3600` (1 hour).
  - `host`: optional verified custom-domain hostname owned by the authenticated embedder (e.g. `"browse.mirror2.org"`). When supplied, binds the session to that host and emits `iframeUrl` and `tunnelUrl` under it (`404` `CUSTOM_DOMAIN_NOT_FOUND` if not owned, `400` `CUSTOM_DOMAIN_UNVERIFIED` if unverified). When omitted, uses the embedder's default verified custom domain or falls back to Wormhole's primary origin.
- **Response (`201 Created`, `Cache-Control: no-store`):**
  ```json
  {
    "token": "<256-bit-random-token>",
    "userId": "usr_0123456789abcdef",
    "expiresAt": "2026-12-03T04:40:00Z",
    "expiresIn": 3600,
    "iframeUrl": "https://wormhole-api.example.com/frame/?token=<256-bit-random-token>"
  }
  ```

### `POST /v1/topup` (x402 v2 billing)

`POST /v1/topup` implements x402 v2 USDC top-ups (`$12 / 200 GB` Operator plan and `$0.03 / GB` overage, alongside the once-per-account 10-minute / 40 MB Operator Trial via `POST /dashboard/trial`). Mounted by default on loopback origins with the in-process dev facilitator, and on non-loopback origins when `--x402-facilitator-url` or `--topup` is configured (pass `--no-topup` to disable anywhere, returning `404`). Unpaid requests return `402` with `PAYMENT-REQUIRED`; paid retries present `PAYMENT-SIGNATURE` and return `200` with `PAYMENT-RESPONSE` after verify and settle succeed.

### Status codes

| Status | Meaning |
| --- | --- |
| `201` | Resource created (`POST /v1/users` or `POST /v1/sessions`). |
| `400` | Malformed JSON, missing required fields, or out-of-range parameters (such as negative `remainingBytes` or `ttlSeconds` outside `60..86400`). |
| `401` | Missing or invalid embedder API secret. |
| `403` | Proxy byte budget exhausted (user remaining bytes is `0`, or embedder balance is `0` with unlimited off), or SSRF/allowlist refusal on `/p/<token>/...`. |
| `404` | Unknown `userId` (or `userId` owned by a different embedder) on `POST /v1/sessions`, or unmounted route such as `POST /v1/topup`. |
| `502` | Upstream fetch failed (DNS, TCP/TLS handshake, or invalid upstream HTTP response). |
| `503` | Per-session in-flight concurrency cap exceeded (default 16 concurrent upstream fetches). |

---

## Metering, budgets, sessions, cookies, and security

### Byte metering and budgets

- **What is counted:** Each proxied exchange bills `upstream_request_body_bytes + upstream_response_body_bytes`, measured **before** HTML/CSS rewriting. Request lines and HTTP headers are excluded so rewritten proxy URLs do not inflate billing.
- **Atomic accounting:** After the upstream response finishes, the total is added to the end user's `consumedBytes` and subtracted from both the end user's `remainingBytes` and the embedder's balance in a single SQLite transaction that floors at `0`.
- **Pre-fetch gate:** Before opening an upstream socket, Wormhole checks budgets:
  - If the end user's `remainingBytes` is `0`, the server returns `403` without dialing upstream.
  - If the embedder's balance is `0` and unlimited embed is off, the server returns `403` without dialing upstream.
  - If unlimited embed is enabled for the embedder, the embedder balance check is skipped, but an end user at `0` is still refused.
  - Saved admin accounts (`admins` table) are exempt from usage limits (counters still record and the SSRF guard remains active).
- **Adjusting balances:** A saved admin can edit any stored embedder's byte balance (`POST /dashboard/balance` via `/admin` or static `/dashboard/`) and edit any stored end user's `remainingBytes` (`POST /dashboard/users`). Neither endpoint creates missing accounts (`404`).

### Concurrency and response caps

- **Per-session in-flight cap:** Each browse session allows up to **16** concurrent upstream fetches by default. Additional concurrent fetches receive `503`. Because fetches are metered on completion, this cap bounds how far concurrent fetches can overshoot a low remaining balance.
- **Max response body cap:** A single upstream response exceeding the configured cap is aborted and returns an error page; bytes already read are still metered.
- **Demo isolation:** When the server runs with `--demo`, the anonymous `demo` token remains strictly locked to the built-in `https://fixture.local/*` fixture (256 KiB cap, 1 in-flight fetch). Minted `/v1/sessions` tokens are unrestricted for public `http`/`https` targets and retain the server's normal response cap (default 2 MiB) and per-session in-flight cap (default 16).

### Server-side cookie jar

- Cookies received via upstream `Set-Cookie` are stored server-side, keyed by `userId` and target host, and stripped from the response sent to the visitor's browser.
- The jar honors `Domain`, `Path`, `Expires`, `Max-Age`, and `Secure` (`Secure` cookies are only attached to `https` targets), deleting expired cookies on read.
- Cookies persist across browse sessions for the same `userId`.

### SSRF address guard and header hygiene

- Every upstream target—and every `3xx` redirect `Location` before it is returned to the iframe—is checked by the address guard.
- Only `http` and `https` schemes are allowed. DNS results and literal IP addresses in loopback, private, link-local, or unspecified ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`, `::`) are refused without opening a socket.
- Outbound `https` fetches use OpenSSL TLS with SNI and peer/hostname verification against the system trust store.
- Incoming Wormhole cookies, the browse token, and iframe `Authorization` headers are never forwarded upstream.

---

## Custom-domain serving (zero-code)

Embedders can serve the iframe shell and proxied resources on their own domain without running custom proxy code or changing `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />`. Configure and verify your custom domain in `/dashboard` (`POST /dashboard/domain` and `POST /dashboard/domain/verify`):

1. **Same-domain path rewrite (`https://embedder.com/<neutral-prefix>`):**
   - Forward a neutral path prefix (such as `/portal`, avoiding `/proxy` and reserved Wormhole routes) from Vercel (`vercel.json` `rewrites`), Netlify (`_redirects`), Cloudflare Rules, Nginx, or Caddy to Wormhole. Both prefix-stripped and prefix-preserving reverse proxies are supported.
   - Verify ownership via DNS TXT (`_wormhole-verify.<host>` = `wormhole-verify=<whv_...>`) or static HTTP file (`https://embedder.com/.well-known/wormhole-verify.txt`).
   - Enable encoded target-URL path segments (`/p/<token>/e/<base64url>[#fragment]`, on by default for path rewrites) so target hostnames do not appear in cleartext.
   - **Trade-offs:** proxied pages share `embedder.com`'s origin (exposing non-`HttpOnly` cookies, `localStorage`, and same-origin APIs unless sandboxed; incoming `Cookie` and `Authorization` headers are still stripped before every upstream fetch) and traffic is subject to your host's rewrite timeouts, payload limits, egress billing, and lack of WebSockets/v2 tunnel. Pure static hosts without rewrites (such as GitHub Pages) cannot use path rewrites.
2. **Dedicated subdomains (`https://<sub.embedder.com>`):**
   - Point one or more neutral subdomains (such as `browse.mirror1.com`, `browse.mirror2.org` — up to 25 per account, unlimited for admins) at Wormhole via `CNAME` under a single `WORMHOLE_API_SECRET`, and verify each via DNS TXT (`_wormhole-verify.<host>`) or HTTP challenge (`POST /dashboard/domains`, `POST /dashboard/domain/verify`, `POST /dashboard/domain/default`).
   - Preserves origin isolation (keep your main site's cookies host-only, without `Domain=.embedder.com`), works with pure static hosts including GitHub Pages, and supports WebSockets, the v2 tunnel, and Hybrid Remote Chromium. Self-hosted single-box deploys can terminate TLS with Caddy `on_demand_tls` querying `GET /internal/tls-check?domain=<host>`, which returns `200` for any verified subdomain in `embedder_custom_domains`.

**Isolation guarantees:**
- `POST /v1/sessions` binds each session to the requested verified `host` (or your default verified custom domain when `host` is omitted) and emits `iframeUrl` and `tunnelUrl` under that base (with `&enc=1` when target encoding is on). Keep calling `/v1/*` on Wormhole's primary API origin.
- Every `/frame/?token=<token>`, `/p/<token>/*`, `/t/<token>/*`, `/r/<token>/capabilities`, and `/r/<token>/ws` request enforces `Host` / trusted `X-Forwarded-Host` against the **session's bound `custom_domain_host`** (or primary host when unbound), returning `403` on mismatch — including across two different verified subdomains on the same embedder account.
- Custom domains serve only `/frame/*`, `/url.js`, `/backend.js`, `/remote-client.js`, `/p/*`, `/t/*`, `/r/*`, and the v2 browser engine modules (`/rewriter.js`, `/js-rewriter.js`, `/js-runtime.js`, `/runtime-bundle.js`, `/tunnel.js`, `/mux.js`, `/ws-client.js`, `/x509.js`, `/ca-roots.pem`, `/tls.js`, `/cookie-jar.js`, `/http-client.js`, `/h2-client.js`, `/rewriter-wasm.*`, `/net-wasm.js`, `/net-wasm.wasm`, `/net-wasm-simd.wasm`, `/proto-wasm.*`); `/dashboard*`, `/admin*`, `/auth/*`, `/v1/*`, and `/internal/*` stay strictly on Wormhole's primary origin (`403` on custom domains).

---

## Current boundaries

Be aware of these boundaries before deploying to visitors:

- **v1 (`/p/*`) leaves JavaScript untouched:** In v1 fallback mode, `<script>` contents, inline event handlers, and WebSockets are not proxied—use default v2 mode (`?transport=v2`) for SPAs, dynamic scripts, and proxied `ws://`/`wss://` WebSockets.
- **In-proxy OAuth & Hybrid Remote Chromium (`2.2.21`–`2.3.0`):** On v2, standard OAuth redirects and popups run inside the embedded iframe (using in-frame virtual popup modals that share the same Service Worker, `postMessage`/`StorageEvent`/`BroadcastChannel` relays, and browser-side cookie jar). For `accounts.google.com` and configured `--remote-chromium-origin` hosts (or explicit `?mode=remote` / `?transport=remote`), enabling `--remote-chromium` transitions on-demand to an isolated per-session Chromium viewport streamed over `/r/<token>/ws` (`wormhole-remote-v1`), routing all Chromium traffic through Wormhole's loopback SSRF + `EgressPool` proxy with atomic byte metering (including streamed frames, closing with `1008` on exhaustion) and anonymous `--demo` fixture lock, hydrating v2 cookies on entry and auto-returning to v2 with non-Google app cookies on post-auth redirects (while keeping Google cookies isolated inside Chromium). When `--remote-chromium` is disabled, interactive Google Accounts navigations fall back to opening the validated HTTPS link in an external browser tab (`#google=`).

---

## Release summary

### Shipped (`2.3.0`)

1. **v1 load balancing and shared state (1.1.0–1.3.0):** `/status` graceful drain (`503` on `SIGTERM`/`SIGINT`), hosted PostgreSQL ledger (`--db postgres://...` / `WORMHOLE_DB_URL`), SQLite WAL with busy timeout, shared `cookies` table across instances, and `--trust-proxy` forwarded-header handling.
2. **Custom-domain serving (1.4.0):** zero-code path-rewrite bases with neutral prefixes and base64url-encoded target segments, verified CNAME subdomains, strict host enforcement, primary-origin dashboard isolation, and Caddy `/internal/tls-check`.
3. **Egress IP rotation (1.5.0):** configurable IPv4/IPv6/subnet and HTTP/`CONNECT`/`SOCKS5` outbound pools with `sticky`/`per-request`/`per-host` rotation and HTTP/2 + browser TLS.
4. **x402 v2 billing & Operator Trial (1.6.0 & 1.10.0):** `POST /v1/topup` (x402 v2 ERC-3009 USDC) and once-per-account 10-minute / 40 MB trial (`POST /dashboard/trial`).
5. **v2 Encrypted tunnel, browser engine, & Hybrid Remote Chromium (1.7.0–2.3.0):** raw TCP byte tunnel (`/t/<token>/...`, `/t/<token>/mux`), browser-side TLS 1.2/1.3 & HTTP/1.1 & cookie jar, C++20/WASM HTML/CSS/URL/JS rewriter & Service Worker runtime, proxied `ws://`/`wss://` WebSockets (`web/ws-client.js`), in-frame OAuth popups, and on-demand Hybrid Remote Chromium (`/r/<token>/capabilities`, `/r/<token>/ws`) with two-way v2 cookie sync and loopback SSRF/egress metering.

**Stable embed contract:** `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` stays the same across custom domains, load balancing, v1, v2, and Hybrid Remote Chromium.
