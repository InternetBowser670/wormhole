# Wormhole Embedder Guide (v1)

> [!IMPORTANT]
> **v1 scope notice:** Wormhole v1 is free (`POST /v1/topup` is **not** mounted in v1) and ships the HTML/CSS proxy, `/v1/*` API, cookie jar, SSRF guard, and SQLite byte meter.
>
> **Included in v1 (`1.4.0`):** Google OAuth embedder sign-in, hashed embedder API secrets (`whk_...`), `POST /v1/users`, `POST /v1/sessions`, proxying arbitrary public `http` and `https` targets (OpenSSL TLS with SNI/hostname verification and `Transfer-Encoding: chunked` decoding), HTML/CSS/URL/redirect rewriting, shared per-user server-side cookies (SQLite WAL or PostgreSQL), SSRF protection with pinned IP dialing, atomic byte metering, per-session concurrency caps, load-balancing graceful drain & `--trust-proxy`, **zero-code custom-domain serving** (path-rewrite prefixes with base64url-encoded target segments and verified CNAME subdomains with `/internal/tls-check`), the live iframe browse shell (`web/frame/`), and the TypeScript `<WormholeFrame>` component.
>
> **Coming next (v1.x & v2):** Egress IP rotation, JavaScript rewriting (SPAs/dynamic URLs), WebSockets, in-proxy OAuth/Google sign-in, the v2 encrypted byte tunnel, and operator billing (`POST /v1/topup`).

---

## How v1 works (architecture & trust model)

Wormhole is designed so your backend controls access and budgets while your frontend only renders an iframe:

1. **Secret isolation:** Your backend holds the embedder API secret (`whk_...`). Your browser bundle never sees the secret; it only receives a short-lived `session.iframeUrl` minted by your server and passes it to `<WormholeFrame>`.
2. **Origin isolation:** By default, the iframe document and all proxied resources are served from Wormhole's origin (`<public_origin>`). Proxied pages do not run on your site's origin and cannot access your site's cookies, `localStorage`, or authenticated APIs.
3. **Encryption transparency:** Visitor traffic to your site and to Wormhole uses standard HTTPS. In **v1**, Wormhole's C++ server fetches the target over `http`/`https` and rewrites HTML and CSS before sending the response to the iframe—which means the v1 server reads proxied pages. v1 is free and does not claim end-to-end opacity. The **v2** encrypted byte tunnel (where the visitor's browser performs TLS directly to the target and Wormhole only forwards ciphertext) is a later milestone.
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
- When the iframe loads `<public_origin>/frame/?token=<token>` with a minted token, `web/frame/` presents a live URL-bar browse shell that navigates to `/p/<token>/<target-url>`. (When `token` is `demo` or absent, `web/frame/` stays in the built-in `https://fixture.local/*` fixture demo.)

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
    "ttlSeconds": 3600
  }
  ```
  - `userId`: required string. Must belong to the authenticated embedder (returns `404` otherwise).
  - `ttlSeconds`: optional integer in `60..86400`. Defaults to `3600` (1 hour).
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

### `POST /v1/topup` (not mounted in v1)

v1 does **not** bill. `POST /v1/topup` is intentionally unmounted and returns `404`. Operator billing (x402 v2 and card invoicing) arrives with v2.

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
2. **Dedicated subdomain (`https://<sub.embedder.com>`):**
   - Point a neutral subdomain at Wormhole via `CNAME` and verify ownership via DNS TXT (`_wormhole-verify.<sub.embedder.com>`) or HTTP challenge.
   - Preserves origin isolation (keep your main site's cookies host-only, without `Domain=.embedder.com`), works with pure static hosts including GitHub Pages, and supports WebSockets and the v2 tunnel. Self-hosted single-box deploys can terminate TLS with Caddy `on_demand_tls` querying `GET /internal/tls-check?domain=<host>`.

**Isolation guarantees:**
- Once verified, `POST /v1/sessions` automatically emits `iframeUrl` under your custom proxy base (with `&enc=1` when target encoding is on). Keep calling `/v1/*` on Wormhole's primary API origin.
- Every `/p/<token>/*` and `/frame/?token=<token>` request enforces `Host` / trusted `X-Forwarded-Host` against the session embedder's expected host (`403` on mismatch).
- Custom domains serve only `/frame/*`, `/url.js`, `/backend.js`, and `/p/*`; `/dashboard*`, `/admin*`, `/auth/*`, `/v1/*`, and `/internal/*` stay strictly on Wormhole's primary origin (`403` on custom domains).

---

## Current v1 limitations

Be aware of these v1 boundaries before deploying to visitors:

- **JavaScript is not rewritten:** `<script>` contents and inline event handlers are left unchanged. Sites that construct URLs dynamically in JavaScript (`fetch`, `XMLHttpRequest`, `window.location`, client-side SPA routers) will attempt direct requests and leave the proxy.
- **No WebSockets or long-lived streams:** v1 proxies individual HTTP/1.1 request/response exchanges only.
- **No in-proxy OAuth / Google sign-in and iframe framing restrictions:** In-proxy sign-in popups and OAuth flows are not yet supported. Target sites that send `X-Frame-Options` or restrictive CSP `frame-ancestors` may refuse to render inside an iframe.
- **Single-IP egress:** Outbound upstream fetches currently use the host's default outbound IP until egress IP rotation ships.

---

## What is coming next (roadmap)

### Completed v1.x milestones

1. **v1 load balancing and shared state (shipped in 1.1.0–1.3.0):** `/status` graceful drain (`503` on `SIGTERM`/`SIGINT`), hosted PostgreSQL ledger (`--db postgres://...` / `WORMHOLE_DB_URL`), SQLite WAL with busy timeout, shared `cookies` table across instances, and `--trust-proxy` forwarded-header handling.
2. **Custom-domain serving (shipped in 1.4.0):** zero-code path-rewrite bases with neutral prefixes and base64url-encoded target segments, verified CNAME subdomains, strict host enforcement, primary-origin dashboard isolation, and Caddy `/internal/tls-check`.

### Upcoming pre-v2 milestone

3. **Egress IP rotation:** Configurable IPv4/IPv6 outbound source-address pools with per-session or per-request rotation in the C++ dialer.

### v2 (paid product)

- **Encrypted byte tunnel:** The operator's page performs TLS directly to the target through a Wormhole TCP tunnel; Wormhole forwards ciphertext and meters bytes without reading page headers, cookies, or bodies.
- **Full in-proxy browser capabilities:** JavaScript rewriting, WebSockets, and in-proxy OAuth / Google sign-in.
- **Operator billing:** `POST /v1/topup` (x402 v2) and card invoicing—**$12/month Operator plan** (200 GB included, $0.03/GB overage) with a one-time **10-minute / 40 MB trial** for new operator accounts.

**Stable embed contract:** `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` stays the same across custom domains, load balancing, and the v2 upgrade.
