# Wormhole plan

## Product

Wormhole is a hosted web proxy for the person who runs a site in the shape of CroxyProxy or PeteZah. That operator connects Wormhole to their site. A visitor of the site opens an `http` or `https` URL through it. v1 fetches the target on the C++ server and rewrites the document. v2, the paid product, is a byte tunnel: the operator's page performs TLS to the target, and Wormhole carries the ciphertext.

The operator pays. Visitors do not pay and do not have a Wormhole password. v1 sends no invoice. The price is in [Pricing](#pricing) and starts with v2.

## Locked decisions

- The paying customer is the site operator. Their dashboard account is a Google sign-in, not email and a password. Visitors are not accounts, do not pay, and do not get a Wormhole password.
- v1 does not charge. v2 bills the price in [Pricing](#pricing). A card pays that invoice. x402 can pay the same invoice.
- The embedder creates end users through the API. Wormhole stores the users, limits, usage, and cookies, and the dashboard is where those are managed.
- The embedder's server exchanges an end-user id for a short-lived browse session. The React bundle holds that session and never holds the embedder secret or the top-up key.
- By default, the iframe is served from Wormhole's origin, v1 fetches and rewrites on the C++ server, the embedder ships no proxy files, and the proxied site does not share the embedder's origin. Embedders can optionally serve the proxy on their own domain without running custom server code—either via a declarative path-rewrite rule on their existing site host (keeping all visitor traffic on `embedder.com`'s own host IP with no Wormhole DNS/CNAME exposure, at the cost of same-origin isolation) or via a verified custom subdomain fronted by a shared-IP edge (keeping origin isolation and v2 tunnel/WebSocket support). See [Later: custom-domain serving](#later-custom-domain-serving).
- The rewriter is ours. Scramjet is AGPL-3.0-only and is not part of the product.
- v1 rewrites HTML, CSS, and URLs, rewrites redirect `Location` headers, and stores cookies. The iframe requests the next hop. The server proxies `http` and `https` targets over HTTP/1.1 (using OpenSSL TLS for `https` targets).
- The meter counts request bytes plus response bytes. A fetch already in flight can finish. If the user's remaining bytes are 0, the next fetch is refused. If the embedder balance is 0 and unlimited is off, same refusal. If unlimited is on, the embedder balance does not block. A user at 0 is still refused when the embedder is unlimited. Unlimited does not delete usage counters.
- Later, past Scramjet parity: a full in-proxy browser, including WebSockets and signing in with Google inside a proxied page. That sign-in is not the embedder dashboard's Google OAuth.
- The server is C++. The proxy, rewriter, cookie jar, meter, sessions, and x402 checks run there.

## v1

The hot path is a C++20 server. It speaks HTTP/1.1 (with OpenSSL TLS—SNI, peer/hostname verification against the system/distro trust store—for `https` upstream targets, plus `Transfer-Encoding: chunked` decoding while enforcing per-response body caps), keeps the ledger in SQLite, and leaves visitor TLS to a reverse proxy. The demo fixture (`https://fixture.local/page`, its linked follow-up `https://fixture.local/next`, and its stylesheet `https://fixture.local/style.css`) is built in and is not dialed; when `--demo` is enabled, its 256 KiB response cap and 1 in-flight fetch limit apply only to the anonymous `demo` fixture token while minted `/v1/sessions` tokens use the server's configured response cap (default 2 MiB) and per-session in-flight cap (default 16). The server exposes `GET /status` (and `HEAD /status`) returning JSON `{ "ok": true, "version": "<version>" }` with `Cache-Control: no-store` so callers and the website's `/status` page can check whether the API is online and which version it is running. On the hosted deployment, the live embedder dashboard runs on the main website at `/dashboard` (showing embedder API secret management, a conditional link to `/admin` only for saved admins, and a link to `/demo`), the account-gated Free-Tier Browser Demo runs at `/demo` (linked from `/dashboard` and `/#demo`), and all live admin controls live on `/admin`, backed by the C++ server's credentialed session and mutation endpoints (`/dashboard/session`, `/dashboard/logout`, `/dashboard/secret`, `/dashboard/balance`, `/dashboard/grant`, `/dashboard/admin`, `/dashboard/users`, `/dashboard/demo/status`, `/dashboard/demo/session`); requests to `/dashboard/` on the API subdomain redirect to the main domain, and Google OAuth redirects back to the main domain (`next=/dashboard`, `next=/admin`, or `next=/demo`) after setting the `HttpOnly` dashboard session cookie on the API server. Single-host self-hosted deployments with no separate main site continue to serve the static HTML, CSS, and JS dashboard directly from the C++ process at `/dashboard/`. There is no second database; all dashboard reads and writes go through the C++ server's ledger. Public navigation hides `/admin`, and non-admins never receive or see the admin directory. `<WormholeFrame>` stays TypeScript (`web/embed/WormholeFrame.tsx`, plus `web/react/WormholeFrame.d.ts`) and calls that server; `web/frame/` serves the fixture demo when `token` is `demo` or absent and a live URL-bar browse shell when loaded with a minted `?token=<token>`. v1.0 keeps the ledger in-process with SQLite, so a byte decrement is one transaction. Multi-instance horizontal load balancing (SQLite WAL for single-host multi-process workers and a shared hosted transactional database for multi-host deploys) is a v1.x milestone in [Later: load balancing (v1.x)](#later-load-balancing-v1x).

### Embed

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

`sessionUrl` comes from the embedder's server. The component renders the iframe and nothing else.

### Session and users

- Dashboard sign-in is Google OAuth (`prompt=select_account` so Google always shows the account chooser), not email and a password. The client id and secret come from `--google-client-id` / `--google-client-secret`, or from `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` when those flags are omitted. A flag whose next argument is another flag is not used as the credential. A successful login upserts that embedder into the one SQLite ledger: the Google subject is the embedder id, plus email, and the display name when Google sends one. Signing in again updates that row. It does not insert a duplicate subject.
- Admin is a row in the `admins` table of that same SQLite file, a Google subject or an email, not a process flag and not whoever logged in first. Sign-in does not add someone who is not already listed. When a listed person signs in, their Google subject is saved on that list too. A saved admin can grant or revoke admin for another saved embedder. That write does not insert a missing embedder. Only a saved admin can grant and revoke unlimited embed. The signed-in admin page lists the admin list, every saved embedder, and every end user. Other embedders do not see that directory. Unlimited does not delete usage counters.
- Signed-in embedders generate or rotate an API secret (`whk_...`, 192-bit random) via `/dashboard` (`POST /dashboard/secret`). The secret is stored SHA-256 hashed in SQLite, shown only once on creation/rotation, and displayed as a non-secret 12-character prefix (`secretPrefix`) thereafter.
- `POST /v1/users` authenticated with `Authorization: Bearer <secret>` (or `X-Wormhole-Secret: <secret>`) creates an end user owned by that embedder (optional `{"remainingBytes": <non-negative int>}`, default `1048576` = 1 MiB) and returns `201` JSON with `Cache-Control: no-store`: `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- `POST /v1/sessions` authenticated with the embedder secret takes `{"userId":"usr_...", "ttlSeconds": 3600}` (`ttlSeconds` optional, default 1 hour, allowed range `60..86400`), verifies `userId` belongs to the authenticated embedder (`404` otherwise), mints a 256-bit cryptographic browse token stored SHA-256 hashed in SQLite (`unrestricted = 1`), and returns `201` JSON with `Cache-Control: no-store`: `{"token":"...","userId":"...","expiresAt":"YYYY-MM-DDTHH:MM:SSZ","expiresIn":3600,"iframeUrl":"<public_origin>/frame/?token=<token>","tunnelUrl":"wss://<public_host>/t/<token>"}`.
- All `/v1/*` and `/status` JSON error responses on the C++ API server (and `/api/*` and `/v1/*` error routes on the main website) return structured JSON (`error`, `code`, `message`, `hint`, `status`, `docs`) so automated callers can handle failures without parsing HTML. The main website also publishes `/openapi.json`, `/.well-known/api-catalog` (RFC 9727), `/sitemap.xml`, `/robots.txt`, `/llms.txt` and `/llms-full.txt` (with explicit when-to-use agent guidance), `/agent-instructions.md`, dedicated `/cli` and `/sdk` pages, Schema.org `SoftwareApplication` + `WebAPI` JSON-LD on `/`, full JS-free SSR content on `/dashboard` and `/demo`, and `Accept: text/markdown` content negotiation with `Vary: Accept` across public pages and 404 responses. The repository ships the zero-dependency `@internetbowser/wormhole-cli` (`cli/bin/wormhole.mjs`) for status probes, end-user creation, session minting, proxy URL construction, and cluster operations.
- The token is bound to one embedder and one end user. Browse tokens are stored hashed. Dashboard sessions are separate hashed cookies, not browse tokens.
- The admin dashboard sets remaining bytes on a stored end user (`POST /dashboard/users`) and edits remaining bytes on a stored embedder (`POST /dashboard/balance`). Neither endpoint inserts missing rows (`404`). Eligible zero-balance non-admin embedders can activate their one-time Operator Trial via `POST /dashboard/trial`, and embedders can top up their byte balance via `POST /v1/topup` (x402 v2 exact scheme; pass `--no-topup` to disable).

### Proxy

A proxied resource is `https://<wormhole>/p/<token>/<target-url>`.

1. Resolve the token. If it is missing or expired, show a session error.
2. If the user's remaining bytes are 0, HTTP 403 byte limit, no fetch. If the embedder balance is 0 and unlimited is off and no Operator Trial is active (or the trial expired/exhausted), same refusal. During an active Operator Trial (`balance == 0`), `audio/*` and `video/*` responses on v1 are refused with HTTP 403 when `trialMediaBlocked` is enabled. If unlimited is on, the embedder balance does not block. A user at 0 is still refused when the embedder is unlimited. HTTP 402 stays reserved for the x402 top-up.
3. Accept only `http` and `https`. Refuse loopback, link-local, and private addresses, including after a redirect, and pin the validated public addresses for the upstream dial so DNS rebinding cannot bypass the guard.
4. Attach that user's cookie jar for the target site and fetch upstream.
5. Rewrite HTML and CSS before the body reaches the iframe. Rewrite redirect `Location` headers the same way.
6. Keep `Set-Cookie` in the server-side jar. The visitor's browser does not receive the target site's cookies.
7. Add the request and response byte counts to usage and subtract them from both remaining budgets.

HTML rewrite covers URL attributes (`href`, `src`, `action`, `poster`, `srcset`, and the rest of the URL-bearing set), `<base>`, and `meta` refresh. CSS rewrite covers `url()` and `@import`, including `<style>` blocks. Script source is left unchanged. A page that builds URLs in JavaScript will leave the proxy. That is the v1 limit.

Concurrency: a fetch starts only when the pre-fetch check above allows it. Actual size is applied when the response ends. Several fetches that pass the check together can finish past the cap. A per-session cap on in-flight upstream fetches (default 16) bounds that overshoot. One response also has a configurable max body size so a single object cannot exhaust memory.

### Free-Tier Browser Demo

Signed-in embedders can launch an account-gated **Free-Tier Browser Demo** at `/demo` on the Next.js site (linked from `/dashboard` and `/#demo`; Google OAuth accepts `next=/demo`), while signed-out visitors immediately see the original built-in `https://fixture.local/*` fixture demo directly on `/demo` (as well as `/#demo`) and remain strictly locked to that fixture on `--demo`.

- Backed by `GET /dashboard/demo/status` and `POST /dashboard/demo/session` (strict CORS + `wh_dashboard` cookie + CSRF on `POST`), minting a hashed 256-bit free-tier browse token stored in SQLite `free_demo_sessions` (revoked on logout), with rolling 24-hour quotas in SQLite `free_demo_quotas` (enforced across both v1 `/p/*` and v2 `/t/<token>/...` tunnels).
- Supports DuckDuckGo (default), Google Search, and URL navigation across up to 3 tabs with an omnibox search/address bar: public URLs route through `/frame/?token=<token>&url=<target>&autonav=1&bridge=1` (v2 Service Worker + browser-side HTML/CSS/JS rewriter and runtime over `/t/<token>/...`, falling back to v1 `/p/*` when Service Worker is unavailable), while `https://fixture.local/*` uses the built-in v1 fixture route, with full SSRF address guard on targets and redirects.
- Both v2 (`web/js-runtime.js` bridge mode) and v1 free-tier HTML/XHTML responses (including server-side Google `/url` and DuckDuckGo `/l/` click-redirect unwrapping) emit `postMessage` navigation events, paired with sandboxed tab iframes (`allow-same-origin allow-scripts allow-forms`) and origin-checked `postMessage` tab handling so search results, `target="_blank"`/`_top`/`_parent` links, `window.open` calls, and middle-clicks/Ctrl-clicks stay inside Wormhole and open new proxy tabs inside `/demo` (syncing omnibox URLs, titles, and Back/Forward history).
- Strict server-enforced free-tier limits for non-admin embedders (with optional CLI overrides `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight`):
  - 5 MiB / 24h bytes and 60 requests / 24h.
  - 15 requests / minute (HTTP 429 + `Retry-After`).
  - 512 KiB max single response (HTTP 413).
  - 2 in-flight fetches per embedder (HTTP 503).
  - 10-minute session TTL.
  - `GET`/`HEAD` only (HTTP 405).
  - Audio/video/binary content types blocked (HTTP 403).
- Saved admin accounts (`admins` table) never have usage limits on either the browser demo or normal proxy sessions (exempt from byte, request, burst rate, response size, concurrency, tab, HTTP method, and media/binary caps, with an extended 12-hour demo session TTL; usage counters still record for visibility, and the SSRF address guard remains active).
- The Free-Tier Browser Demo itself never charges visitors or operators (`POST /v1/topup` is the operator x402 top-up endpoint shipped in 1.6.0).

### Top-up (shipped in 1.6.0)

`POST /v1/topup` implements the x402 v2 HTTP transport for the operator invoice and overage top-ups in [Pricing](#pricing). On loopback origins (`127.0.0.1`, `localhost`, `[::1]`) it is mounted by default using the in-process dev facilitator; on non-loopback production origins it automatically stays disabled (`404 TOPUP_UNMOUNTED`) unless a remote facilitator (`--x402-facilitator-url` / `WORMHOLE_X402_FACILITATOR_URL`) is configured or the operator explicitly passes `--topup` / `WORMHOLE_X402_ENABLED=1` (pass `--no-topup` to force-disable anywhere).

- Unpaid: HTTP 402 and a base64 `PAYMENT-REQUIRED` header. The payload is an x402 v2 `PaymentRequired` with `x402Version: 2` and an `accepts` entry of scheme `exact`, plus `network`, `amount`, `asset`, and `payTo`.
- Paid: the dashboard (or Bearer-secret caller) retries with base64 `PAYMENT-SIGNATURE` containing an EIP-712 `TransferWithAuthorization` (ERC-3009) signature over secp256k1. The server verifies the signature, the amount, the payee, the network/asset, the validity window, and a persistent single-use nonce in the shared ledger (`x402_nonces`), then atomically credits `amount * bytesPerUnit` bytes, then settles, rolling the credit back atomically if settlement fails, and returns HTTP 200 with base64 `PAYMENT-RESPONSE` (`success: true`).
- A malformed payload or missing signature is HTTP 400. A bad signature, wrong amount, wrong payee, wrong network/asset, expired authorization, replayed nonce, or failed settlement returns HTTP 402 and credits nothing.
- Credit is `amount * bytesPerUnit`, both values from config (defaulting to the Operator `$12` / 200 GB plan and `$0.03`/GB overage, alongside the 10-minute / 40 MB trial allowance config).
- Default network for local dev is `eip155:84532` (Base Sepolia USDC). Asset, payee, amounts, `bytesPerUnit`, and facilitator URL come from CLI/env/JSON config. The dev facilitator runs in-process and performs full cryptographic EIP-712 + secp256k1 verification. A remote facilitator (`--x402-facilitator-url` / `WORMHOLE_X402_FACILITATOR_URL`) is a config swap behind the same verify -> credit -> settle boundary.

There is no email-and-password dashboard account. The embedder secret is stored hashed. The dashboard top-up screen is the only UI that signs a payment (via browser wallet `eth_signTypedData_v4` or the built-in local dev signer so the flow runs without a browser wallet). `<WormholeFrame>` never imports the top-up helper or dev signer.

### Seams kept for the full browser

v1 does not implement these. The boundaries below stay stable so the later work extends them.

- Transport sits behind one interface. v1's implementation is an HTTP fetch. WebSockets and longer-lived streams plug in there.
- Rewrite sits behind one interface. v1 rewrites documents and CSS. Script instrumentation plugs in there.
- The cookie jar is per end user and per target site, and the redirect follower re-checks every hop. OAuth redirect chains inside a proxied page, including Google, need that store.
- The rewriter, redirect handler, iframe shell, and `session.iframeUrl` take the public proxy base URL (origin plus path prefix) as an input rather than hardcoding Wormhole's origin, so custom-domain serving swaps the base without changing `<WormholeFrame sessionUrl>`.
- `<WormholeFrame sessionUrl>` does not change when the frame gains script rewriting, WebSockets, or custom-domain serving.

Google sign-in inside a proxied page is a later project of its own. It needs script rewriting, popup and redirect handling, and a cookie policy Google will accept. Many Google pages also refuse to load inside an iframe (`X-Frame-Options` or `frame-ancestors`). That is not the embedder dashboard's Google OAuth, which signs the embedder into `/dashboard/`. The plan records the in-proxy goal and does not pretend v1 reaches it.

## Later

- Load balancing (v1.x) in [Later: load balancing (v1.x)](#later-load-balancing-v1x), so multiple C++ server instances can run behind Caddy, Nginx, HAProxy, or a cloud LB with shared state and graceful drain.
- Custom-domain serving in [Custom-domain serving (shipped in 1.4.0)](#custom-domain-serving-shipped-in-140), so embedders can serve the proxy under their own domain without running custom backend code.
- Egress IP rotation in [Egress IP rotation (shipped in 1.5.0)](#egress-ip-rotation-shipped-in-150), so outbound upstream fetches can rotate across configured IPv4/IPv6 pools or egress peers rather than sharing one datacenter IP.
- The encrypted byte tunnel in [Encryption](#encryption). This is the v2 transport.
- Script rewriting in the operator's page, so `fetch`, `location`, and imports stay inside the proxy and the proxied origin stays the operator's domain.
- WebSockets, then the rest of a normal browser's network surface.
- Google sign-in inside a proxied page, and other OAuth popups and redirect flows. This is not dashboard Google OAuth.
- Live chain settlement through a hosted facilitator.
- The reliability features you said you would detail.

## Encryption

The visitor's connection to the operator's site is ordinary HTTPS. The school or workplace network sees that host and not the target URL.

v1's C++ process fetches the target and rewrites HTML, so that process reads the page. A process that rewrites a document has to read it. v1 is free, and it does not claim otherwise.

v2 hides the page from Wormhole. The operator's page asks Wormhole to open a TCP connection to the target, then speaks TLS to the target itself through that tunnel. Wormhole forwards bytes. It records the destination and the byte count, because those are what the meter bills. It does not read headers, cookies, or the body. The rewriter runs in the operator's browser, on the operator's origin, which is the same split a PeteZah-style site already uses for Ultraviolet or Scramjet and a bare backend. Cookies stay in the visitor's browser.

### v2 Encrypted Byte Tunnel Transport (shipped in 1.7.0)

The C++ server mounts the v2 raw byte tunnel alongside v1 `/p/*` at `GET /t/<token>/<host:port>` (and base64url-encoded `GET /t/<token>/e/<base64url>`), upgraded via standard RFC 6455 binary WebSockets (`Sec-WebSocket-Protocol: wormhole-tunnel-v2`) so browsers and reverse proxies/CDNs (including verified custom subdomains) carry raw ciphertext bidirectionally without terminating target TLS on Wormhole:

- **Pre-connect gating**: validates the browse token (`401`), session-to-host isolation (`403`), user and embedder byte budgets respecting `unlimited` and saved `admin` rules (`403 byte limit`), SSRF address guard on `host:port` refusing private/loopback/link-local/unspecified literals and DNS results while pinning validated public IPs (`403 address refused`), and the per-session in-flight stream cap (`503 busy`) before opening any upstream socket.
- **Zero TLS termination & Milestone 3 egress dialing**: dials the pinned public destination through the configured Milestone 3 egress pool (`--egress-ip`, `--egress-peer` over `socks5[h]://` or `http[s]://` `CONNECT`) and relays raw binary frames bidirectionally without reading TLS records, HTTP headers, cookies, or bodies.
- **Live bidirectional metering**: bills total upstream + downstream ciphertext bytes atomically against both end-user and embedder balances in `server/src/store/`, capping upstream reads to remaining budget and cleanly closing the stream with WebSocket Close `1008` (`byte limit`) when balances reach `0`.
- **Browser client transport seam (`web/tunnel.js`, `web/url.js`, `web/frame/frame.js`)**: exposes `WormholeTunnelStream`, `WormholeTransport`, and the `postMessage` bridge (`wormhole:tunnel-*`) behind `<WormholeFrame sessionUrl>` (with `<WormholeFrame>` props unchanged and v1 HTTP fetch/rewrite mode working cleanly alongside v2), ready for browser-side TLS, script rewriting, WebSockets, and in-proxy OAuth.

### v2 Browser-Side TLS, HTTP/1.1 Client, and Cookie Jar (shipped in 1.8.0)

Built directly on top of `WormholeTunnelStream` / `WormholeTransport.openStream({ host, port })` using standard browser WebCrypto (`crypto.subtle`) and plain ESM with zero third-party or Node-only runtime dependencies (no Scramjet or Mercury Workshop code):

- **Browser-side TLS 1.2 & TLS 1.3 (`web/tls.js`, `web/x509.js`, `web/ca-roots.pem`)**: performs end-to-end TLS 1.3 (RFC 8446, including HelloRetryRequest and KeyUpdate) and TLS 1.2 (RFC 5246, ECDHE + AES-GCM with Extended Master Secret and secure renegotiation) inside the visitor's browser over `WormholeTunnelStream` with SNI (omitted for IP literals), X25519 / P-256 / P-384 key exchange, AES-128-GCM / AES-256-GCM record protection, RFC 8446 §4.1.3 downgrade detection, and full ASN.1/DER X.509v3 certificate chain, validity-window, BasicConstraints/KeyUsage, signature (ECDSA, RSA-PSS, RSA-PKCS1), and SAN/CN hostname/IP verification against the bundled Mozilla NSS root CA store (`web/ca-roots.pem`) by default or caller-supplied trust anchors (`trustedCerts`).
- **Browser-side HTTP/1.1 client (`web/http-client.js`)**: sends HTTP/1.1 requests over plain TCP tunnels (`http://`) or `WormholeTlsStream` (`https://`), decodes `Content-Length`, `Transfer-Encoding: chunked`, EOF-delimited bodies, and `gzip`/`deflate` responses, handles `301`/`302`/`303`/`307`/`308` redirects (manual, error, or follow with proper method/body/credential transitions and hop cookie storage), and cleanly closes streams and surfaces typed `WormholeByteLimitError` errors whenever Wormhole terminates a stream with WebSocket Close `1008` (`byte limit`).
- **Browser-side cookie jar (`web/cookie-jar.js`)**: RFC 6265 per-target cookie store in the visitor's browser honoring `Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, `__Secure-`/`__Host-` prefixes, `HttpOnly`, and expired-cookie pruning (with optional browser `Storage` persistence), so target cookies stay strictly in the visitor's browser and never reside on Wormhole's server during v2 requests.
- **Unchanged v1 & embed contract**: `<WormholeFrame sessionUrl>` and v1 `/p/*` proxying continue unchanged; `web/frame/frame.js` wires `WormholeCookieJar` and `WormholeHttpClient` alongside `WormholeTransport`, and custom domains allowlist the v2 browser modules (`/x509.js`, `/ca-roots.pem`, `/tls.js`, `/cookie-jar.js`, `/http-client.js`).

### v2 Browser-Side HTML/CSS/URL Rewriter and Service Worker Runtime (shipped in 1.9.0)

Built in plain browser-compatible ESM with zero third-party or Node-only dependencies (no Scramjet or Mercury Workshop code) so v2 documents, subresources, and redirects rewrite and execute inside the visitor's browser while Wormhole carries only encrypted ciphertext:

- **Browser-side HTML/CSS/URL rewriter (`web/rewriter.js`, `web/url.js`)**: mirrors Wormhole's v1 rewriting rules in browser JS, targeting local v2 proxy URLs (`/frame/v2/<token>/<target>` and base64url-encoded `/frame/v2/<token>/e/<base64url>`). Rewrites URL attributes (`href`, `src`, `action`, `poster`, `cite`, `object[data]`, `formaction`, `background`, `xlink:href`), `srcset`/`imagesrcset`, `<base href>`, `<meta http-equiv="refresh">`, inline `style="..."` and `<style>` blocks, and CSS `url()`/`@import` while preserving `data:`, `blob:`, `javascript:`, `mailto:`, and `#fragment` references and decoding/encoding UTF-8, Windows-1252, and UTF-16LE/BE bodies. Script text and inline event handlers remain unchanged behind a clean `rewriteScript` instrumentation seam for the next milestone.
- **Service Worker & v2 frame runtime (`web/frame/sw.js`, `web/frame/frame.js`)**: defaults `/frame/?token=<token>` to v2, registering `/frame/sw.js` scoped under `/frame/` (working cleanly on primary origins, custom subdomains, and path-rewrite prefixes without colliding with `/p/*` or the embedder's own routes) and routing navigations, subresource fetches, form submissions, and `3xx` `Location` redirects through `WormholeHttpClient` -> `WormholeTlsStream` / `WormholeCookieJar` -> `WormholeTransport` (`/t/<token>/...`). Falls back cleanly to v1 `/p/*` when `?transport=v1` / `?mode=v1` is passed or when Service Worker is unavailable without explicit `?transport=v2`, keeps `<WormholeFrame sessionUrl>` unchanged, and allowlists `/rewriter.js` and `/frame/sw.js` on verified custom domains.

### v2 Browser-Side Script Rewriting and Runtime Instrumentation (shipped in 1.11.0)

Built in plain browser-compatible ESM with zero third-party or Node-only dependencies (no Scramjet or Mercury Workshop code) so proxied JavaScript modules, classic scripts, inline scripts, event handlers, and dynamic browser APIs stay inside the proxy on the operator's domain for browser feature-parity:

- **ECMAScript tokenizer & rewriter (`web/js-rewriter.js`)**: rewrites static ES module `import`/`export ... from` specifiers, dynamic `import(...)`, `import.meta.url` / `import.meta.resolve`, direct `eval(...)`, scope-safe `location` reads/assignments/member accesses/destructuring (`location`, `window.location`, `document.location`, `self.location`, `globalThis.location`, `obj["location"]`), and frame-boundary `top` / `parent` references while preserving string literals, comments, regex literals vs division, nested template literals, object keys, declarations, and shadowed local parameters. Also rewrites `<script type="importmap">` mappings (`rewriteImportMap`).
- **Browser runtime instrumentation (`web/js-runtime.js`, `web/runtime-bundle.js`)**: installs the synchronous virtualized browser environment (`__wh$`) before target scripts execute (served by the Service Worker at `/frame/v2-runtime.js` from the same ESM sources with zero duplication): virtual `WormholeLocation`, synchronous `document.cookie` backed by `WormholeCookieJar` (with Service Worker sync for non-`HttpOnly` writes), `document.URL`/`documentURI`/`baseURI`/`referrer`/`domain`, `fetch`/`Request`/`Response.prototype.url`, `XMLHttpRequest.prototype.open`/`responseURL`, `navigator.sendBeacon`, `EventSource`, `Worker`/`SharedWorker`/`importScripts` (while protecting Wormhole's own `/frame/sw.js` from target `navigator.serviceWorker.register`), `window.open`, `history.pushState`/`replaceState`, `Window.prototype.postMessage`, `Function`/`eval`/`setTimeout`/`setInterval`, DOM URL/HTML setters (`setAttribute`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `DOMParser`, `document.write`, `HTMLAnchorElement` URL getters, `CSSStyleDeclaration`), SRI `integrity` stripping, and target-origin-scoped `localStorage`/`sessionStorage` isolation.
- **HTML, Service Worker, and custom-domain integration (`web/rewriter.js`, `web/frame/sw.js`, `server/src/http/main.cpp`)**: filters `<script>` rewriting by JS MIME/module type (leaving `application/json` untouched and rewriting `importmap`), strips SRI `integrity` and `<meta http-equiv="Content-Security-Policy">`, rewrites `on*` inline event handlers and `javascript:` URLs, injects the synchronous runtime bootstrap into proxied HTML documents and Worker scripts, and allowlists `/js-rewriter.js`, `/js-runtime.js`, and `/runtime-bundle.js` on verified custom domains.

### v2 Proxied WebSockets (shipped in 2.0.0)

Built in plain browser-compatible ESM with zero third-party or Node-only dependencies so proxied pages and Workers open standard `ws://` and `wss://` WebSocket connections directly through Wormhole's encrypted byte tunnel without exposing target WebSocket traffic or terminating target TLS on Wormhole's server:

- **Browser-side RFC 6455 WebSocket client (`web/ws-client.js`)**: implements `WormholeWebSocket` and `connectWebSocket` on top of `WormholeTransport` (`/t/<token>/<host:port>` and `/t/<token>/e/<base64url>`) and `WormholeTlsStream` (for `wss://` with SNI, ALPN `http/1.1`, and X.509 certificate verification), performing the HTTP/1.1 `Upgrade: websocket` handshake with `Sec-WebSocket-Key`/`Sec-WebSocket-Accept`, `Origin`, `Sec-WebSocket-Protocol`, and `Cookie` headers, saving `101` `Set-Cookie` responses into `WormholeCookieJar`, framing client-masked and server-unmasked text/binary/continuation/ping/pong/close messages, enforcing UTF-8 validation (`1007`) and protocol checks (`1002`), and cleanly surfacing tunnel budget exhaustion (`1008`).
- **Runtime, Service Worker, and custom-domain integration (`web/js-runtime.js`, `web/frame/sw.js`, `web/frame/frame.js`, `server/src/http/main.cpp`)**: wraps `global.WebSocket` in Window and Worker contexts (resolving relative, `http://`/`https://`, and `ws://`/`wss://` URLs against the virtual document base, validating fragments/subprotocols per WHATWG spec, fetching `HttpOnly` cookies and session TLS/user-agent config from `/frame/sw.js` via `wormhole:v2-ws-handshake-init` when controlled, syncing `101` `Set-Cookie` headers back via `wormhole:v2-cookie-set`, and keeping `MessageEvent.origin` virtualized to the target WebSocket origin), exposes `WormholeWebSocket` in `web/frame/frame.js`, and allowlists `/ws-client.js` on verified custom domains in `server/src/http/main.cpp`.

## Pricing

v1 does not charge. These prices start when the v2 tunnel is what an operator is billed for.

The buyer is the site operator. Their visitors are not billed. The operator's alternative is a small VPS plus a free rewriting engine, which is about $5 a month, so the price sits near that and not near a datacenter-proxy rate of about $0.50 per GB.

| | Trial | Operator, $12 / month |
|---|---|---|
| Who | One new operator account | That same account, after the trial |
| Allowance | 10 minutes, and stop at 40 MB if that comes first | 200 GB included, then $0.03 per GB |
| Video and audio streams | Off | Inside the allowance |
| When it ends | Once per account | The month's included 200 GB resets with the invoice |

The trial exists so an operator can judge speed. It is not a free backend for their visitors. A site with real traffic is on the $12 plan. Included traffic at $12 for 200 GB is $0.06 per GB. Overage at $0.03 per GB stays far above bandwidth cost on the $4–$6 host, which is about $1 per terabyte after the host's included transfer.

`bytesPerUnit` in the top-up config is derived from this table. The $12 invoice credits 200 GB (`amount = 12000000`, `bytesPerUnit = 16667` -> `200,004,000,000` B). A later overage top-up credits bytes at $0.03 per GB (`overageAmount = 30000`, `overageBytesPerUnit = 33334` -> `1,000,020,000` B per GB). Trial config defaults to `600` seconds (10 minutes) and `40000000` bytes (40 MB) with video/audio blocked.

Operator Trial enforcement (shipped in 1.10.0):

- Eligible new zero-balance, non-admin, non-unlimited operator accounts can activate their once-per-account trial via `POST /dashboard/trial` (surfaced as `embedder.trial` in `GET /dashboard/session` and in both `/dashboard` and `/dashboard/`).
- Once started, the store tracks `trial_started_ns`, `trial_remaining_bytes`, and `trial_ended` on `embedders` across SQLite WAL and PostgreSQL. Proxy (`/p/*`) and tunnel (`/t/*`) requests are allowed while `now < trialStarted + trialDurationSeconds`, `trialRemainingBytes > 0`, and `user.remaining > 0`.
- Each completed request atomically debits `trial_remaining_bytes` (flooring at `0` and marking `trial_ended = 1` when exhausted). Whichever limit arrives first—10 minutes (`trialDurationSeconds`) or 40 MB (`trialBytes`)—permanently ends the trial (`HTTP 403`) so it cannot be restarted on that account.
- While running on an active trial (`balance == 0`), v1 `/p/*` responses with `audio/*` or `video/*` `Content-Type` return `HTTP 403` when `trialMediaBlocked` is enabled (still recording consumed bytes).
- Saved admins (`admins` table), `unlimited` embedders, and paid x402 top-ups (`balance > 0`, settling `trial_ended = 1`) bypass trial restrictions and media blocking.

## Own deployment

The baseline deployment for v1.0 is one machine you already pay for, or a new one in the $4–6/month class (1 shared vCPU, 1 GB RAM, about 20 GB disk) running one C++ binary and one SQLite file. A home box is the same shape. Scaling to multiple processes or multiple hosts behind a load balancer is a v1.x milestone in [Later: load balancing (v1.x)](#later-load-balancing-v1x).

- Build on that machine with `g++`, `make`, `libsqlite3-dev`, and `libssl-dev`: `make -C server/src/http`. The process links OpenSSL for identity-assertion checks, outbound token and JWKS fetches, and outbound `https` upstream proxy fetches. Run `./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web`. Do not copy a Windows executable onto the server.
- systemd runs the binary. It restarts on failure. Nothing else is required to serve. Caddy, or the equivalent, terminates Let's Encrypt on one hostname and proxies to `127.0.0.1:8080`.
- On a single-box v1.0 deploy, the ledger is the SQLite file on that disk. A backup is a copy of the file. No second database service is required until scaling across multiple hosts behind a load balancer ([Later: load balancing (v1.x)](#later-load-balancing-v1x)).
- TLS is a free Let's Encrypt certificate on one hostname. Caddy or the binary itself can terminate it.
- The demo is two pages beside the binary: a static page and a React page. The same process serves the files. Node is not installed on the machine. The React page loads React in the browser.
- The demo is not an open proxy. Its config is a fixture allowlist, one in-flight fetch, a 256 KiB body cap, and a 1 MiB balance. It has no top-up.
- Not required for a single-box deploy: a container cluster, a managed database, Redis, a second region, a separate frontend host, a GPU, or a hosted payment facilitator.

Payment stays a later step. When it arrives, it is a config change on this same process, not a new service.

## Later: load balancing (v1.x)

Single-box deployments continue to run one C++ process with one local SQLite file. When traffic outgrows a single process or requires zero-downtime deploys and failover, v1.x adds support for running multiple Wormhole C++ server instances behind an HTTP load balancer (such as Caddy, Nginx, HAProxy, or a cloud edge load balancer):

- **Health checks and graceful drain**: load balancers probe `GET /status` (or `HEAD /status`). On `SIGTERM`/`SIGINT`, an instance enters draining mode—returning HTTP `503` on `/status` so the load balancer pulls it from the pool—while the listener stays up and in-flight upstream fetches and meter transactions finish. It exits once idle or after `--drain-seconds` (default 10). **Shipped in 1.1.0.**
- **Reference LB tier (shipped in 1.1.0, updated in 1.3.0)**: `scripts/lb/Caddyfile` (health-checked `reverse_proxy`) and `scripts/lb/oci-lb.sh` (Oracle Always Free flexible load balancer) front the backends on port 8080. With private SQLite files only the first backend is active and the others are standby (`lb_policy first` / OCI `backup`). With a shared store (PostgreSQL across hosts or SQLite WAL on a single host), all durable state including cookies is shared so `round_robin` works without sticky `ip_hash` (session-affinity routing remains optional to keep per-session in-flight caps and burst rate limits local).
- **Trusted forwarded headers (shipped in 1.3.0)**: an explicit trusted-proxy configuration (`--trust-proxy` CIDRs/addresses, repeatable or comma-separated, supporting IPv4, IPv6, and IPv4-mapped IPv6) controls when the server honors `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`. Forwarded headers from untrusted peers are ignored and stripped. Trusted values resolve the client IP (right-to-left unwinding past trusted proxy hops), derive the per-request effective public origin (for `/backend.js`, HTML/CSS rewriting, redirect `Location`, `/v1/sessions` `iframeUrl`, `/dashboard/demo/session` `proxyBase`, OAuth `redirect_uri`, and `Secure` session cookies), and drive host/origin validation (including CORS and dashboard POST `Origin` checks).
- **Shared state across instances (shipped in 1.2.0 and 1.3.0)**:
  - Every instance shares one authoritative store (`server/src/store/`) for embedders, the admin list, end users, balances, browse and dashboard sessions, OAuth state, free-demo quotas, and the per-user, per-site cookie jar (`cookies` table, moving cookies out of per-process local `*.jar` files into SQLite and PostgreSQL while preserving `Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, and expired-cookie cleanup on read). Byte decrements remain a single atomic transaction flooring at `0`.
  - Single-host multi-process deploys share one SQLite database configured with `WAL` mode, an explicit busy timeout (`5000` ms), and atomic `BEGIN IMMEDIATE` transactions (including transactional schema setup).
  - Multi-host deploys across separate machines or regions use a shared hosted PostgreSQL database (`--db postgres://...` or `WORMHOLE_DB_URL`) behind the `store` interface; separate hosts never run against private local SQLite files. Row-locked byte debits (`FOR UPDATE`) and transactional cookie upserts/prunes keep concurrent hosts consistent.
- **Routing and per-session concurrency**: with cookies in the shared store, `round_robin` works across every backend; the load balancer may optionally use session-affinity routing (such as `ip_hash` or hashing the browse token/path) so per-session in-flight caps and burst rate limits stay local with automatic failover when a backend leaves the pool, while all durable session, cookie, and balance state stays consistent across instances.
- **Stable embed contract**: load balancing lives strictly in the server and edge tier; `<WormholeFrame sessionUrl>` and the HTML/CSS rewriter do not change.

Milestone 1 (v1.x load balancing and shared state) is complete as of 1.3.0. Single-box deployments continue to run one process and one local SQLite file with no extra services.

## Custom-domain serving (shipped in 1.4.0)

Embedders can serve the iframe shell and proxied resources under their own domain instead of Wormhole's domain, without running custom proxy code outside their existing site hosting. This keeps visitor traffic on the embedder's domain even on networks that filter Wormhole's primary host or IP.

Two zero-code setups are supported:

1. **Same-domain path rewrite on existing site hosting (`embedder.com/<prefix>/...`) — strongest against DNS, CNAME, and IP blocking.** On hosts that support declarative reverse-proxy rewrites (such as Vercel `vercel.json` `rewrites`, Netlify `_redirects`/`netlify.toml`, Cloudflare Origin or Transform rules, Nginx, or Caddy), the embedder forwards a configurable, neutral path prefix (rather than a hardcoded `/proxy/` path) to Wormhole, proves ownership via DNS TXT (`_wormhole-verify.<host>`) or HTTP well-known challenge (`/.well-known/wormhole-verify.txt`), and activates that verified public base URL (`https://embedder.com/<prefix>`) in the dashboard. No backend code runs on the embedder's server. Because the visitor's browser only ever resolves and connects to `embedder.com`'s existing hosting IP, Wormhole's domain, CNAME chain, and server IP never appear in visitor DNS or network traffic. Pairing this with an encoded target-URL path segment (`/p/<token>/e/<base64url>`, enabled by default for path rewrites instead of a cleartext `https://...` target in the URL path) also avoids exposing target hostnames in the request URL. Trade-offs: proxied documents share `embedder.com`'s origin—exposing non-`HttpOnly` cookies, `localStorage`, and same-origin APIs on `embedder.com` to scripts in proxied pages unless isolated via iframe sandboxing—and traffic is subject to the host's rewrite timeouts, payload limits, egress billing, and lack of WebSocket/tunnel proxying. Pure static hosts without reverse-proxy rewrites (such as GitHub Pages) cannot use path rewrites. The dashboard warns clearly about these trade-offs.
2. **Dedicated subdomain via DNS CNAME (`<sub.embedder.com>`) fronted by a shared-IP edge — best for origin isolation, static hosts, and v2.** The embedder points a neutral subdomain at Wormhole with a `CNAME` record, proves ownership via DNS TXT (`_wormhole-verify.<sub.embedder.com>`) or HTTP challenge (`/.well-known/wormhole-verify.txt`), and activates the hostname in the dashboard. No site-hosting config or backend code is required, so this works even with pure static hosts such as GitHub Pages. For hosted multi-embedder deploys, front custom subdomains behind a shared-IP CDN/edge (such as Cloudflare for SaaS) rather than exposing a single raw VPS IP directly, so a firewall cannot blocklist one dedicated origin IP without affecting shared edge traffic; self-hosted single-box deploys can terminate TLS directly with Caddy on-demand TLS gated by the internal `GET /internal/tls-check?domain=<host>` ledger check. Because the proxy runs on a separate subdomain, proxied documents stay off `embedder.com`'s origin (embedders should keep their own site cookies host-only, not scoped to `.embedder.com`), traffic avoids third-party host rewrite limits, and WebSockets and the v2 encrypted tunnel work natively.

Scope boundary: custom-domain routing and shared-edge hosting hide Wormhole's hostname and server IP from network, DNS, and IP-level filters. They do not hide rendered page content or DOM from in-browser endpoint extensions that run inside the visitor's browser.

Server behavior when custom domains are enabled:

- Each embedder row stores optional custom proxy base fields (`mode`: `path_rewrite` or `subdomain`, `scheme`, `host`, optional neutral `prefix`, `verified`, `verify_token`, and `encode_targets`; default is Wormhole's `--public-origin` and `/p`) and supports unpadded base64url encoded target-URL path segments (`/p/<token>/e/<base64url>[#fragment]`) in addition to standard `/p/<token>/<target>` so target URLs do not have to appear in cleartext in the path.
- Both prefix-stripped edge rewrites (such as Vercel `rewrites` / Netlify `_redirects` forwarding `/frame/...` and `/p/...` with `X-Forwarded-Host`) and prefix-preserving reverse proxies (forwarding `/<prefix>/frame/...` and `/<prefix>/p/...`) are handled seamlessly.
- On a proxy or iframe-shell request, the server resolves the effective public base from the session's embedder and rejects mismatched `Host` or trusted `X-Forwarded-Host` values (`403`) so one embedder's domain cannot be spoofed for another session.
- Rewritten HTML and CSS URLs, redirect `Location` headers, the iframe shell (`web/frame/`), and `session.iframeUrl` from `POST /v1/sessions` all emit URLs under that resolved base. `<WormholeFrame sessionUrl>` does not change.
- Custom domains serve only the iframe shell (`/frame/*`, `/url.js`, `/backend.js`) and proxy routes (`/p/*`). `/dashboard/`, `/admin`, `/v1/*`, `/internal/*`, and Google OAuth callbacks stay strictly on Wormhole's primary origin and return `403` on custom domains.
- Incoming `Cookie` and `Authorization` headers remain stripped before any upstream fetch, so embedder site credentials are never forwarded upstream even under a same-domain path rewrite.
- `GET /internal/tls-check?domain=<host>` (loopback-only by default, or authorized with `--tls-check-token`) returns `200` only for Wormhole's primary host or verified `subdomain`-mode embedder hosts, gating Caddy on-demand TLS against certificate-issuance abuse.

Milestone 2 (custom-domain serving) is complete as of 1.4.0.

## Egress IP rotation & browser-aligned upstream transport (shipped in 1.5.0)

When many visitors share one cloud VPS IP or a server speaks an HTTP/1.1 `Accept-Encoding: identity` OpenSSL fingerprint, upstream sites frequently rate-limit or challenge that traffic. Starting in 1.5.0, the C++ upstream dialer supports reproducible JSON configuration (`--config wormhole.json`), multi-protocol egress pools, and a browser-aligned TLS/HTTP2 client:

- **Reproducible JSON config (`--config <file.json>`)**: loads listener, origins, DB, allowlist, sessions, `trustProxy`, `egress`, and `tls` settings from a documented JSON file ([wormhole.example.json](wormhole.example.json)), with CLI flags supported as overrides.
- **Configurable pool (`--egress-ip`, `--egress-peer`, `--egress-peer-file`, `egress.peerFeed`)**: accepts repeatable or comma-separated local IPv4 addresses, local IPv6 addresses, routed IPv6 CIDR subnets (such as `/64` or `/56`, binding synthesized host addresses with `IP_FREEBIND`/`IPV6_FREEBIND`), and upstream egress peers over `http://`, `https://`, `socks5://`, or `socks5h://` (`http[s]://` or `socks5[h]://[user:pass@]host[:port]`). Supports mtime/`SIGHUP` hot-reload via `--egress-peer-file` and native C++20 periodic peer-feed syncing + reachability probing via `egress.peerFeed`.
- **Rotation policies & host-scoped cooldowns (`--egress-policy`, `--egress-cooldown`, `--egress-max-failures`, `--egress-freebind`)**: supports `sticky` (per-session deterministic FNV-1a pinning, default), `per-request` (round-robin), and `per-host` (`sticky-host`, per `(session, targetHost)` pinning). Transport/bind errors cool down an entry globally past `--egress-max-failures`, while HTTP `429` responses (honoring `Retry-After`) cool down the entry scoped to the target hostname so one site's rate limit rotates traffic away without blacklisting that IP for other sites.
- **Browser-aligned TLS, HTTP/2, compression, and headers (`--tls-profile`, `--no-http2`)**: configures OpenSSL with a modern TLS 1.2/1.3 cipher/curve/sigalg profile, OCSP stapling, per-origin TLS session resumption caching, ALPN (`h2,http/1.1`), a native C++20 RFC 9113/7541 HTTP/2 + HPACK client when ALPN selects `h2`, pure C++20 RFC 1951/1952 `gzip`/`deflate` decompression (billing compressed upstream wire bytes), and safe forwarding of browser headers (`Sec-CH-UA*`, `Sec-Fetch-*`, `Upgrade-Insecure-Requests`, and unwrapped target `Referer`) while keeping Wormhole cookies/tokens/`Authorization` stripped.
- **Unchanged embed & SSRF boundaries**: `<WormholeFrame sessionUrl>` and the HTML/CSS rewriter do not change, and the SSRF address guard still validates every target and redirect hop and pins public destination IPs before dialing.

Milestone 3 (egress IP rotation) is complete as of 1.5.0.

## Remaining build order

1. ~~v1.x load balancing and shared state~~ (**shipped in 1.1.0–1.3.0**): `/status` health/drain readiness, graceful shutdown, trusted forwarded-header handling (`--trust-proxy`), and shared cookie/session/ledger storage (SQLite WAL with busy timeout for single-host multi-process and PostgreSQL behind `store` for multi-host deploys behind Caddy/Nginx/HAProxy/cloud LB).
2. ~~Custom-domain serving~~ (**shipped in 1.4.0**): declarative host path-rewrite bases with configurable neutral prefixes and encoded target segments, plus verified embedder subdomains (shared-IP edge or Caddy on-demand TLS via `/internal/tls-check`).
3. ~~Egress IP rotation~~ (**shipped in 1.5.0**): configurable IPv4/IPv6/subnet/peer outbound pools (`--egress-ip`, `--egress-peer`) and sticky/per-request rotation with cooldown failover (`--egress-policy`, `--egress-cooldown`, `--egress-max-failures`, `--egress-freebind`) in the C++ dialer.
4. ~~C++ x402 top-up (`POST /v1/topup`)~~ (**shipped in 1.6.0**): quote, real EIP-712 + secp256k1 verification, persistent SQLite/PostgreSQL single-use nonce store, strict verify -> credit (`amount * bytesPerUnit`) -> settle with atomic rollback, in-process & remote facilitator boundary, and dashboard top-up UI + dev signer.
5. v2 browser engine: ~~v2 encrypted byte tunnel transport~~ (**shipped in 1.7.0**); ~~browser-side TLS 1.2/1.3, HTTP/1.1 client, and browser-side cookie jar~~ (**shipped in 1.8.0**); ~~browser-side HTML/CSS/URL rewriter and Service Worker runtime~~ (**shipped in 1.9.0**); ~~browser-side script rewriting and runtime instrumentation~~ (**shipped in 1.11.0**); remaining: WebSockets and in-proxy OAuth sign-in.
