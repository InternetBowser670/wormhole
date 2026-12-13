# Wormhole plan

| | |
| --- | --- |
| [Product](#product) | Who pays, and what v1 and v2 are |
| [Hosted release status](#hosted-release-status) | Current deployment and remaining release work |
| [Locked decisions](#locked-decisions) | Rules that do not move |
| [v1](#v1) | Server, sessions, proxy, demo, top-up |
| [Encryption](#encryption) | What the network sees, v2 tunnel, and Remote Chromium |
| [Pricing](#pricing) | Trial, $12 plan, byte math |
| [Own deployment](#own-deployment) | One machine, one process, one SQLite file |
| [Remaining build order](#remaining-build-order) | What has shipped, and what is left |

## Product

The Wormhole v2 product page links directly to `/demo` from the `/#demo` anchor. Signed-out visitors can try the built-in fixture below the sign-in prompt on `/demo`. The free-tier browser requires sign-in.

On the homepage, smooth wheel scrolling moves the session walkthrough horizontally through Embed, Tunnel and Rewrite, with visible space between slides during transitions. Visitors can also jump to a step. Without JavaScript, with reduced motion or when the walkthrough cannot fit the viewport, the steps stack vertically. The Tunnel illustration keeps the padlock visually distinct from the tunnel rings in both themes. The pricing grid shows the Operator Trial, monthly rate, overage, metering and sign-in boundaries without expanding any panels.

The Next.js site defaults to the homepage's dark theme. Visitors can switch between light and dark from the shared navigation or with the D shortcut. Their choice persists across pages and applies to navigation and horizon artwork. In light mode the black hole keeps its dark center and glowing rim while the sky and ridges fade into the cream page background. Decorative animations respect reduced-motion preferences.

The v1 request-flow diagram in the docs stacks its stages in request order and keeps text inside each stage on narrow screens and at browser zoom.

## Product feedback

Visitors can submit bugs, ideas, and other feedback without signing in at `/feedback` or `POST /v1/feedback` on the primary API origin. The stateless Streamable HTTP MCP endpoint at `/v1/feedback/mcp` exposes `submit_feedback` with the same input and receipt. Submissions require a title and message and may include a follow-up email. All three entry points share a five-submission limit per client IP per ten-minute window.

The shared SQLite or PostgreSQL ledger stores reports. Saved admins open **Feedback triage** in `/admin` to review the queue, filter by status, and update a report's status and priority. Reports begin as New with Normal priority. Admin mutations require the dashboard session and CSRF token. Abuse and privacy requests use the separate reporting process at `/abuse`.

Wormhole is a hosted web proxy for the person who runs a site in the shape of CroxyProxy or PeteZah. That operator connects Wormhole to their site. A visitor opens an `http` or `https` URL through it.

| | v1 | v2 |
| --- | --- | --- |
| Who pays | Nobody. v1 sends no invoice. | The operator. Visitors do not pay and do not have a Wormhole password. |
| Where TLS to the target ends | The C++ server, which then rewrites the document | The operator's page. Wormhole carries the ciphertext. |
| Price | Free | [Pricing](#pricing) |

```mermaid
flowchart LR
  visitor[Visitor] --> site[Operator site]
  site --> frame[Iframe]
  frame -->|v1 fetch and rewrite| cpp[C++ server]
  frame -->|v2 TLS in the page| tunnel[Byte tunnel]
  cpp --> target[Target]
  tunnel --> target
```

## Hosted release status

On 12 December 2026, the hosted site and C++ API were both verified on **2.2.16**. The API returned HTTP 200 from `GET /status`, and the site, proxy tests, and backend deploy jobs passed. See the [hosted status page](https://wormhole.internetbowser.com/status) and [GitHub Actions run](https://github.com/InternetBowser670/wormhole/actions/runs/48985382359).

| Version | Shipped |
| --- | --- |
| 2.2.14 | Root `npm run dev` runs the site and a local C++ proxy with a disposable browse session. |
| 2.2.15 | The hosted demo can open a proxied page in a top-level browser tab using the existing demo session. |
| 2.2.16 | Affected Chromium frames temporarily hide the classic viewport scrollbar during native view transitions. Scrolling and page animations continue to work. |

The [open roadmap items](#later) include sign-in inside proxied pages and live payment settlement through a hosted facilitator. Full-release verification still needs results for real-site browsing across browsers and mobile devices, sustained load, backup restoration, and rollback. The independent security review also remains unverified.

## Locked decisions

| Decision | Rule |
| --- | --- |
| Who pays | The site operator. Dashboard sign-in is Google, not email and a password. Visitors are not accounts, do not pay, and do not get a Wormhole password. |
| When money moves | v1 does not charge. v2 bills the price in [Pricing](#pricing). A card pays that invoice. x402 can pay the same invoice. |
| Who creates visitors | The embedder, through the API. Wormhole stores the users, limits, usage, and cookies. The dashboard is where those are managed. |
| What the browser holds | The embedder's server exchanges an end-user id for a short-lived browse session. The React bundle holds that session and never holds the embedder secret or the top-up key. |
| Default origin | The iframe is served from Wormhole's origin. v1 fetches and rewrites on the C++ server. The embedder ships no proxy files. The proxied site does not share the embedder's origin. |
| Optional own domain | An embedder can serve the proxy on their own domain without custom server code. A path rewrite on their existing host keeps visitor traffic on `embedder.com`'s own IP, with no Wormhole DNS or CNAME, and gives up origin isolation. A verified subdomain on a shared-IP edge keeps origin isolation and the v2 tunnel. See [Custom-domain serving](#custom-domain-serving-shipped-in-140). |
| Rewriter | The rewriter is ours. Scramjet is AGPL-3.0-only and is not part of the product. |
| v1 rewrite | HTML, CSS, URLs, and redirect `Location` headers. Cookies stay on the server. The iframe requests the next hop. The server proxies `http` and `https` over HTTP/1.1, with OpenSSL TLS for `https`. |
| Meter | Request bytes plus response bytes. A fetch already in flight can finish. User remaining bytes at 0 refuse the next fetch. Embedder balance at 0 refuses it when unlimited is off. Unlimited skips only the embedder check. A user at 0 is still refused. Unlimited does not delete usage counters. |
| Full browser | WebSockets and OAuth popups are supported. When `--remote-chromium` is enabled, `accounts.google.com` and configured auth origins transition into an isolated Remote Chromium viewport over `/r/<token>/ws`; when disabled, Google Accounts opens in a separate browser tab (`#google=`). Dashboard sign-in remains separate. |
| Where it runs | The server is C++. The proxy, rewriter, cookie jar, meter, sessions, and x402 checks run there. |

## v1

The hot path is a C++20 server. Visitor TLS stays on a reverse proxy.

| | |
| --- | --- |
| Upstream | HTTP/1.1. `https` uses OpenSSL with SNI, peer and hostname checks against the system trust store, and `Transfer-Encoding: chunked` decoding inside the body cap. |
| Ledger | SQLite, in process. One byte decrement is one transaction. |
| Built-in fixture | `https://fixture.local/page`, `https://fixture.local/next`, and `https://fixture.local/style.css`. Synthesized in process. Not dialed. |
| `--demo` caps | 256 KiB and 1 in-flight fetch, and only for the anonymous `demo` token. |
| Minted sessions | `--max-body` default 2 MiB. `--inflight` default 16. |
| Health | `GET` and `HEAD /status` return `{ "ok": true, "version": "<version>" }` with `Cache-Control: no-store`. |
| Scale-out | Multi-process and multi-host ledgers are [Later: load balancing (v1.x)](#later-load-balancing-v1x). |

| Surface | Where it lives |
| --- | --- |
| Hosted dashboard | Main site `/dashboard`: API secret, a link to `/admin` for saved admins only, and a link to `/demo`. |
| Free-tier demo | `/demo`, also linked from `/dashboard` and `/#demo`. |
| Admin | `/admin` only. Public navigation hides it. Non-admins never receive the directory. |
| API host | `/dashboard/` on the API subdomain redirects to the main domain. |
| Google return | `next=/dashboard`, `next=/admin`, or `next=/demo`, after the `HttpOnly` dashboard cookie is set on the API server. |
| Single-host | The C++ process serves the static dashboard at `/dashboard/`. Same ledger. No second database. |
| Frame | `<WormholeFrame>` is TypeScript (`web/embed/WormholeFrame.tsx`, `web/react/WormholeFrame.d.ts`) and calls that server. `web/frame/` shows the fixture when `token` is `demo` or absent, and the URL bar when `?token=<token>` is minted. |

<details>
<summary>Dashboard endpoints the website calls</summary>

`/dashboard/session`, `/dashboard/logout`, `/dashboard/secret`, `/dashboard/balance`, `/dashboard/grant`, `/dashboard/admin`, `/dashboard/users`, `/dashboard/demo/status`, `/dashboard/demo/session`.

</details>

### Embed

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

`sessionUrl` comes from the embedder's server. The component renders the iframe and nothing else.

### Session and users

| Rule | Contract |
| --- | --- |
| Google sign-in | `prompt=select_account`, so Google always shows the account chooser. Client id and secret come from `--google-client-id` / `--google-client-secret`, or from `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` when those flags are omitted. A flag whose next argument is another flag is not used as the credential. |
| Embedder row | A successful login upserts one SQLite row. The Google subject is the embedder id, plus email, and the display name when Google sends one. Signing in again updates that row. It does not insert a duplicate subject. |
| Admin | A row in `admins`: a Google subject or an email. Not a process flag, and not whoever logged in first. Sign-in does not add someone who is not already listed. When a listed person signs in, their Google subject is saved on that list too. |
| Admin powers | A saved admin can grant or revoke admin for another saved embedder. That write does not insert a missing embedder. Only a saved admin can grant or revoke unlimited embed. The admin page lists admins, every saved embedder, and every end user. Other embedders do not see that directory. Unlimited does not delete usage counters. |
| API secret | Signed-in embedders generate or rotate `whk_...` (192-bit random) via `POST /dashboard/secret`. Stored SHA-256 hashed. Shown once. After that, only the 12-character `secretPrefix`. |
| Create a user | `POST /v1/users` with `Authorization: Bearer <secret>` or `X-Wormhole-Secret: <secret>`. Optional `{"remainingBytes": <non-negative int>}`, default `1048576` (1 MiB). `201`, `Cache-Control: no-store`: `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`. |
| Mint a session | `POST /v1/sessions` with `{"userId":"usr_...","ttlSeconds":3600}`. `ttlSeconds` optional, default 1 hour, allowed `60..86400`. `userId` must belong to that embedder (`404` otherwise). 256-bit token, stored SHA-256 hashed, `unrestricted = 1`. `201`: `token`, `userId`, `expiresAt` (`YYYY-MM-DDTHH:MM:SSZ`), `expiresIn`, `iframeUrl` (`<public_origin>/frame/?token=<token>`), `tunnelUrl` (`wss://<public_host>/t/<token>`). |
| Errors | `/v1/*` and `/status` on the C++ server, and `/api/*` and `/v1/*` on the website, return `error`, `code`, `message`, `hint`, `status`, `docs`. |
| Discovery | The website publishes `/openapi.json`, `/.well-known/api-catalog` (RFC 9727), `/sitemap.xml`, `/robots.txt`, `/llms.txt`, `/llms-full.txt`, `/agent-instructions.md`, `/cli`, `/sdk`, Schema.org `SoftwareApplication` and `WebAPI` JSON-LD on `/`, JS-free SSR on `/dashboard` and `/demo`, and `Accept: text/markdown` with `Vary: Accept` on public pages and 404s. |
| Policies | The hosted site publishes `/terms`, `/privacy`, and `/abuse`. A report is filed by email to `internetbowser670@gmail.com`. The form prepares that email. Stopping a session uses the admin ledger: revoke admin and unlimited when those exemptions apply, set the embedder balance to 0, and set the end user's remaining bytes to 0. The next fetch is HTTP 403. An open v2 tunnel closes with WebSocket close code 1008 when the budget is exhausted. |
| CLI | `@internetbowser/wormhole-cli` (`cli/bin/wormhole.mjs`): status, end users, sessions, proxy URLs, cluster operations. No dependencies. |
| Binding | One token, one embedder, one end user. Browse tokens are hashed. Dashboard sessions are separate hashed cookies. |
| Edits | `POST /dashboard/users` sets remaining bytes on a stored end user. `POST /dashboard/balance` edits a stored embedder. Neither inserts a missing row (`404`). `POST /dashboard/trial` starts the one-time Operator Trial for an eligible zero-balance non-admin. `POST /v1/topup` is the x402 v2 top-up. `--no-topup` disables it. |

### Proxy

A proxied resource is `https://<wormhole>/p/<token>/<target-url>`.

1. Resolve the token. If it is missing or expired, show a session error.
2. If the user's remaining bytes are 0, HTTP 403 byte limit, no fetch. If the embedder balance is 0, unlimited is off, and no Operator Trial is active, same refusal. During an active trial (`balance == 0`), `audio/*` and `video/*` on v1 are refused with HTTP 403 when `trialMediaBlocked` is enabled. Unlimited skips only the embedder check. A user at 0 is still refused. HTTP 402 stays reserved for x402 top-up.
3. Accept only `http` and `https`. Refuse loopback, link-local, and private addresses, including after a redirect. Pin the validated public addresses so DNS rebinding cannot bypass the guard.
4. Attach that user's cookie jar for the target site and fetch upstream.
5. Rewrite HTML and CSS before the body reaches the iframe. Rewrite redirect `Location` the same way.
6. Keep `Set-Cookie` in the server-side jar. The visitor's browser does not receive the target site's cookies.
7. Add the request and response byte counts to usage and subtract them from both remaining budgets.

| Rewritten | Left unchanged in v1 |
| --- | --- |
| URL attributes (`href`, `src`, `action`, `poster`, `srcset`, and the rest of the URL-bearing set), `<base>`, `meta` refresh | Script source |
| CSS `url()` and `@import`, including `<style>` blocks | URLs a page builds in JavaScript. That page leaves the proxy. This is the v1 limit. |

| Bound | Rule |
| --- | --- |
| When a fetch may start | Only after the pre-fetch check above passes. Size is applied when the response ends. |
| Overshoot | Several fetches that pass together can finish past the cap. |
| In flight | Per session, default 16 upstream fetches. |
| One body | Configurable max, so one object cannot exhaust memory. |

### Free-Tier Browser Demo

The root `npm run dev` workflow serves a local test browser at `http://127.0.0.1:3000/demo` with a disposable, metered browse session. Both servers bind to loopback and use the local checkout. The local session can browse public destinations through the normal address guard so media hosts can change during playback. The hosted demo requires Google sign-in.

| Who | What they get |
| --- | --- |
| Signed-in embedder | Account-gated demo at `/demo` (from `/dashboard`, `/#demo`, or Google `next=/demo`). |
| Signed-out visitor | On `/demo`, the embed-account sign-in prompt first, followed by the built-in `https://fixture.local/*` fixture (locked to that fixture on `--demo`). |

| Limit, non-admin | Value |
| --- | --- |
| Bytes | 5 MiB / 24h |
| Requests | 60 / 24h |
| Burst | 15 / minute, HTTP 429 + `Retry-After` |
| One response | 512 KiB, HTTP 413 |
| In flight | 2 per embedder, HTTP 503 |
| Session | 10 minutes |
| Methods | `GET` and `HEAD` only, HTTP 405 otherwise |
| Media | Audio, video, and binary types blocked, HTTP 403 |
| Overrides | `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight` |

Saved admins have no usage limits on the demo or on normal proxy sessions. Counters still record. The address guard still runs. Demo session TTL for an admin is 12 hours. The demo itself does not charge. `POST /v1/topup` is the operator top-up from 1.6.0.

<details>
<summary>Demo tokens, tabs, and click handling</summary>

- `GET /dashboard/demo/status` and `POST /dashboard/demo/session` use strict CORS, the `wh_dashboard` cookie, and CSRF on `POST`. The token is 256 bits, stored hashed in `free_demo_sessions`, and revoked on logout. Rolling 24-hour quotas live in `free_demo_quotas` and apply to both `/p/*` and `/t/<token>/...`.
- DuckDuckGo is the default, plus Google Search and URL navigation, up to 3 tabs, with an omnibox. Public URLs use `/frame/?token=<token>&url=<target>&autonav=1&bridge=1` (v2 Service Worker, browser rewriter, and `/t/<token>/...`, falling back to `/p/*` when the Service Worker is unavailable). `https://fixture.local/*` uses the built-in v1 fixture. Targets and redirects go through the address guard.
- v2 (`web/js-runtime.js` bridge mode) and v1 free-tier HTML/XHTML (including Google `/url` and DuckDuckGo `/l/` unwrapping) emit `postMessage` navigation events. Tab iframes are sandboxed with `allow-same-origin allow-scripts allow-forms`. Origin-checked `postMessage` keeps search results, `target="_blank"` / `_top` / `_parent`, `window.open`, and middle-click or Ctrl-click inside `/demo`, and syncs the omnibox, titles, and Back/Forward history.

</details>

### Top-up (shipped in 1.6.0)

`POST /v1/topup` is the x402 v2 transport for the operator invoice and overage in [Pricing](#pricing).

| Where | Mount |
| --- | --- |
| Loopback `127.0.0.1`, `localhost`, `[::1]` | On by default, in-process dev facilitator |
| Any other origin | Off (`404 TOPUP_UNMOUNTED`) until `--x402-facilitator-url` / `WORMHOLE_X402_FACILITATOR_URL` or `--topup` / `WORMHOLE_X402_ENABLED=1` |
| Force off | `--no-topup`, including on loopback |

| Result | What the caller sees |
| --- | --- |
| Unpaid | HTTP 402 and base64 `PAYMENT-REQUIRED`. x402 v2 `PaymentRequired`, `x402Version: 2`, one `accepts` entry: scheme `exact`, plus `network`, `amount`, `asset`, and `payTo`. |
| Paid and settled | HTTP 200 and base64 `PAYMENT-RESPONSE` with `success: true`. Credit is `amount * bytesPerUnit`, applied atomically, then settle. A failed settle rolls the credit back. |
| Malformed or unsigned | HTTP 400 |
| Bad signature, wrong amount, wrong payee, wrong network or asset, expired window, replayed nonce, or failed settle | HTTP 402 and no credit |

The nonce is single-use in `x402_nonces`. Amounts, `bytesPerUnit`, asset, payee, and facilitator URL come from CLI, env, or JSON. Local default network is `eip155:84532` (Base Sepolia USDC). The dev facilitator verifies EIP-712 and secp256k1 in process. A remote facilitator is the same verify, then credit, then settle boundary.

There is no email-and-password dashboard account. The embedder secret is stored hashed. The dashboard top-up screen is the only UI that signs a payment, via `eth_signTypedData_v4` or the local dev signer. `<WormholeFrame>` never imports that helper or signer.

### Seams kept for the full browser

v1 does not implement these. The boundaries stay stable so later work extends them.

| Seam | What stays put |
| --- | --- |
| Transport | One interface. v1 is an HTTP fetch. WebSockets and longer streams plug in there. |
| Rewrite | One interface. v1 rewrites documents and CSS. Script instrumentation plugs in there. |
| Cookies and hops | Per end user and per target site. Every proxied redirect hop is checked again. Embedded OAuth uses the frame’s cookie jar. When Remote Chromium is enabled, v2->remote hydrates session cookies and remote->v2 syncs non-Google app cookies back into `WormholeCookieJar`. External Google sign-in uses the browser’s cookie jar. |
| Public base | The rewriter, redirect handler, iframe shell, and `session.iframeUrl` take origin plus path prefix as an input. Custom domains swap the base. `<WormholeFrame sessionUrl>` does not change. |
| Component | `sessionUrl` does not change when the frame gains script rewriting, WebSockets, or a custom domain. |

### Google Accounts and OAuth sign-in (2.2.26 / 2.3.0)

Google can reject sign-in in rewritten or simulated embedded browsers. Wormhole supports two modes behind the same `<WormholeFrame sessionUrl title>` contract:

1. **Hybrid Remote Chromium (shipped in 2.3.0, when `--remote-chromium` is enabled):** Normal browsing stays on the low-cost v2 encrypted byte tunnel (`/t/<token>/...`, `/t/<token>/mux`). When a visitor navigates (via address bar, link, redirect, or `window.open` popup) to `accounts.google.com` or any configured `--remote-chromium-origin` (or explicitly passes `?mode=remote` / `?transport=remote`), the frame transitions on-demand to an isolated, unmodified per-session Chromium viewport streamed inside `<WormholeFrame>` over `/r/<token>/ws` (`Sec-WebSocket-Protocol: wormhole-remote-v1`).
   - **v2 → Remote Chromium handoff:** Before connecting `/r/<token>/ws`, the v2 Service Worker exports the session's `WormholeCookieJar` entries (`wormhole:v2-cookies-export`) and sends them in `init` so Chromium hydrates them via CDP `Network.setCookies`.
   - **Remote Chromium → v2 auto-return:** When authentication completes and Chromium navigates to a non-Google destination (not in `--remote-chromium-stay-origin`, which defaults to `accounts.google.com`, `myaccount.google.com`, `mail.google.com`, `drive.google.com`, `docs.google.com`, `calendar.google.com`), or when the visitor clicks **Return to v2**, the server emits a `handoff` event containing the destination URL and non-Google app cookies (`Network.getAllCookies` filtered to exclude Google auth/app domains). The frame awaits `wormhole:v2-cookies-import` into `WormholeCookieJar`, closes the remote session, and resumes seamlessly in `/frame/v2/<token>/...`.
2. **External browser tab fallback (2.2.26, active when `--remote-chromium` is disabled):** Interactive Google Accounts navigations, including redirects and popups, show a link to the validated Google HTTPS URL. The user opens that link in a separate browser tab. OAuth queries stay in the local handoff fragment (`#google=`) and out of parent messages. Rejected sign-in URLs restart at `https://accounts.google.com/` without the failed flow parameters. No forms, proxy credentials, or referrers are forwarded by the handoff, and browser cookies stay outside Wormhole.

Ordinary Google Search, resource requests, and dashboard OAuth are unchanged.

Other OAuth popups (`window.open` with popup features, named popups, blank popups navigated later, or `<form target>` submissions into named popups) open inside an in-frame virtual popup modal that shares the exact same storage partition, Service Worker, and browser-side cookie jar as the opener—without opening an external browser window. The JS runtime preserves `MessageEvent.origin` even when a popup calls `window.opener.postMessage()` immediately before `window.close()`, origin-scopes `StorageEvent` and `BroadcastChannel` for `storagerelay://` and popup relays, resolves `document.hasStorageAccess()`/`requestStorageAccess()`, and awaits cookie persistence before returning any navigation response (including HTTP 200 OAuth callbacks).

From 2.2.22, the v2 browser engine aligns its TLS 1.3 ClientHello (RFC 8701 GREASE, Chrome extensions, and padding), HTTP/2 transport (`SETTINGS`, `WINDOW_UPDATE`, and `:method`, `:authority`, `:scheme`, `:path` pseudo-header ordering), and Service Worker `Sec-CH-UA*` Client Hints (with per-origin `Accept-CH` persistence) with Chrome. Both the JS and WASM rewriters trap dynamic computed member access (`obj[key]`), while the JS runtime masks `Function.prototype.toString` across patched natives and descriptors, rewrites `TrustedScript` eval payloads, scrubs proxy URLs and engine frames from `Performance` entries and `Error.stack`, and removes bootstrap DOM/global markers after installation.

### Hybrid Remote Chromium contract (shipped in 2.3.0)

| Piece | Contract |
| --- | --- |
| Capability discovery | `GET /r/<token>/capabilities` returns `{ "enabled", "origins", "stayOrigins", "wsPath", "maxWidth", "maxHeight" }` (also reflected by `"remoteChromium": true\|false` on `GET /status`). Custom domains allowlist `/r/*` and `/remote-client.js`. |
| Streaming & control socket | `GET /r/<token>/ws` upgrades with `Sec-WebSocket-Protocol: wormhole-remote-v1`. Server-to-client screencast frames use a 12-byte big-endian binary header (`['W','H', 0x01, format(1=jpeg,2=png,3=webp), u32 frameId, u16 width, u16 height]`) + image payload; JSON messages carry `init`, `ack`, `mouse`, `wheel`, `key`, `text`, `resize`, `navigate`, `back`, `forward`, `reload`, `handoff_request`, `ready`, `nav`, `handoff`, and `error`. |
| SSRF & egress routing | Every Remote Chromium instance is forced (`--proxy-server=http://127.0.0.1:<port>`, `--proxy-bypass-list=""`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`) through Wormhole's per-session loopback HTTP + HTTPS `CONNECT` egress proxy (`remote_egress_proxy`), which enforces self-origin refusal, `guard::check_host_port_with_addresses` (supporting `--fixture-upstream` only for allowlisted test hosts), and `EgressPool` (`--egress-ip` / `--egress-peer`) rotation. |
| Atomic byte metering & demo lock | Both Chromium's proxied upstream/downstream bytes and streamed `/r/<token>/ws` frames/messages debit end-user and embedder budgets (and free-demo quotas) atomically via `Service::record_remote_bytes`, closing with WebSocket Close `1008` (`byte limit`) when exhausted. The anonymous `--demo` token remains locked to `https://fixture.local/*` (`403` on `/r/demo/*`). |
| Lifecycle & isolation | Sessions are bounded by `maxSessions` (default `8`) and `idleSeconds` (default `120`). Each session spawns with a fresh temporary `--user-data-dir` (no shared cookies/history across sessions) that is recursively deleted on close, idle expiry, or server shutdown/drain. |
| Cost & why v2 stays default | Remote Chromium consumes server CPU, RAM, and streamed image frame bytes (`fps` / JPEG frames) for every frame viewed, whereas the default v2 encrypted byte tunnel runs TLS, rewriting, and rendering in the visitor's browser. Remote Chromium is therefore reserved on-demand for Google Accounts / configured incompatible origins (or explicit `?mode=remote` / `?transport=remote`), while ordinary browsing remains on cheap v2 `/t/<token>/...`. |
| Deployment & ops | Configure `--remote-chromium` plus `--remote-chromium-bin` / `WORMHOLE_REMOTE_CHROMIUM_BIN` (or auto-discovered `chromium` / `google-chrome` / `msedge`, or pre-launched `--remote-chromium-cdp-url`), `--remote-chromium-origin`, `--remote-chromium-stay-origin`, `--remote-chromium-max-sessions`, `--remote-chromium-idle-seconds`, `--remote-chromium-fps`, `--remote-chromium-arg`, `--no-remote-chromium-headless`, or `"remoteChromium"` in `--config`. In Linux containers, isolate Chromium with user/PID/network namespaces and seccomp plus cgroup memory/CPU caps (using `--no-sandbox` via `--remote-chromium-arg` only inside an already-sandboxed unprivileged container, alongside `--disable-dev-shm-usage`). |

## Later

| Item | Status |
| --- | --- |
| [Load balancing (v1.x)](#later-load-balancing-v1x) | Shipped in 1.1.0–1.3.0 |
| [Custom-domain serving](#custom-domain-serving-shipped-in-140) | Shipped in 1.4.0 |
| [Egress IP rotation](#egress-ip-rotation) | Shipped in 1.5.0 |
| [Encrypted byte tunnel](#encryption) | Shipped. This is the v2 transport. |
| Script rewriting in the operator's page | Shipped in 1.11.0. `fetch`, `location`, and imports stay inside the proxy. |
| WebSockets | Shipped in 2.0.0. The rest of a normal browser's network surface is still open. |
| OAuth sign-in & Hybrid Remote Chromium | In-frame popup support shipped in 2.2.21; external `#google=` tab handoff in 2.2.26; on-demand Hybrid Remote Chromium (`/r/<token>/ws`) shipped in 2.3.0. |
| Live chain settlement through a hosted facilitator | Open |
| Reliability features still to be detailed | Open |

## Encryption

| Hop | What is visible |
| --- | --- |
| Visitor to the operator's site | Ordinary HTTPS. The school or workplace network sees that host, not the target URL. |
| v1 | The C++ process fetches the target and rewrites HTML, so that process reads the page. A process that rewrites a document has to read it. v1 is free and does not claim otherwise. |
| v2 | The operator's page asks Wormhole for a TCP connection, then speaks TLS to the target through that tunnel. Wormhole records the destination and the byte count, because those are what the meter bills. It does not read headers, cookies, or the body. |

The rewriter runs in the operator's browser, on the operator's origin. Cookies stay in the visitor's browser. That is the same split a PeteZah-style site already uses for Ultraviolet or Scramjet and a bare backend.

```mermaid
flowchart TB
  subgraph v1path [v1]
    v1page[C++ reads and rewrites the page]
  end
  subgraph v2path [v2]
    browser[Browser speaks TLS]
    bytes[Wormhole forwards ciphertext and meters bytes]
    browser --> bytes
  end
```

### v2 Encrypted Byte Tunnel Transport (shipped in 1.7.0)

| | |
| --- | --- |
| Mount | `GET /t/<token>/<host:port>` and `GET /t/<token>/e/<base64url>`, beside v1 `/p/*` |
| Upgrade | RFC 6455 binary WebSocket, `Sec-WebSocket-Protocol: wormhole-tunnel-v2` |
| Carried by | Browsers, reverse proxies, and CDNs, including verified custom subdomains |
| Not done on Wormhole | Target TLS termination |

<details>
<summary>Pre-connect gate, dial, meter, and browser seam</summary>

- **Pre-connect gating**: validates the browse token (`401`), session-to-host isolation (`403`), user and embedder byte budgets respecting `unlimited` and saved `admin` rules (`403 byte limit`), refuses a destination whose hostname is the effective public origin, the dashboard origin, or the session custom-domain host (`403 address refused`, no dial), runs the SSRF address guard on `host:port` refusing private/loopback/link-local/unspecified literals and DNS results while pinning validated public IPs (`403 address refused`), and enforces the per-session in-flight stream cap (`503 busy`) before opening any upstream socket.
- **Zero TLS termination and Milestone 3 egress dialing**: dials the pinned public destination through the configured egress pool (`--egress-ip`, `--egress-peer` over `socks5[h]://` or `http[s]://` `CONNECT`) and relays raw binary frames bidirectionally without reading TLS records, HTTP headers, cookies, or bodies.
- **Live bidirectional metering**: bills total upstream and downstream ciphertext bytes atomically against both end-user and embedder balances in `server/src/store/`, capping upstream reads to remaining budget and closing the stream with WebSocket Close `1008` (`byte limit`) when balances reach `0`.
- **Browser client transport seam** (`web/tunnel.js`, `web/url.js`, `web/frame/frame.js`): exposes `WormholeTunnelStream`, `WormholeTransport`, and the `postMessage` bridge (`wormhole:tunnel-*`) behind `<WormholeFrame sessionUrl>`. Props stay unchanged. v1 HTTP fetch and rewrite keeps working beside v2.

### Engine cache and multiplexed tunnel (2.2.0)

From 2.2.11, the worker still rewrites incoming content with its own engine. A page starts a separate WebAssembly instance only when it rewrites dynamic HTML, CSS, import maps, or scripts. Its JavaScript rewriter handles synchronous calls while WebAssembly loads.

From 2.2.9, the browser preloads the classic runtime on navigations that use script rewriting. The frame builds proxy URLs without loading the rewriter, and plain HTTP sessions skip downloading the certificate roots. The server may compress static engine files with gzip when the browser accepts it. Target-site responses continue through the normal proxy and metering paths.

From 2.2.7, automatic navigation starts the service worker without creating another HTTP, TLS or WebSocket client in the temporary frame. The interactive URL bar keeps its client APIs. The worker caches the prebuilt classic runtime and reuses the same WebAssembly responses for compilation and later page requests. It loads the scalar or SIMD networking module as needed. Long-lived connections release sent chunks as they drain.

The page runtime uses the browser's live base URI to avoid repeated document searches when the default base applies. Changes to a base tag take effect synchronously. Plain styles and text bypass rewriting, and repeated cookie reads reuse the last value until a write, sync, URL change or expiry.

The service worker caches `rewriter-wasm.wasm`, `net-wasm.wasm`, `net-wasm-simd.wasm`, `proto-wasm.wasm`, and `/frame/v2-runtime.js` under `wormhole-engine-<version>`, where `<version>` is the same string `GET /status` returns. `web/net-wasm.js` instantiates `net-wasm-simd.wasm` when `WebAssembly.validate` accepts WASM SIMD and otherwise instantiates scalar `net-wasm.wasm`. Redirects inside that version do not transfer those bodies again. The server sends a strong ETag and `Cache-Control: no-cache` on the wasm files. A new service worker deletes older `wormhole-engine-*` caches. Target-site responses stay uncached. `<WormholeFrame sessionUrl title>` does not fetch those files itself.

v2 traffic for one browse token shares `GET /t/<token>/mux` (`Sec-WebSocket-Protocol: wormhole-tunnel-mux-v1`), including under a verified custom-domain prefix. Each existing upstream TCP connection is one stream: one HTTP/2 session per origin, each pooled HTTP/1.1 connection, and each proxied WebSocket. The client assigns stream ids from 1. An open carries the port and a UTF-8 host of at most 300 bytes, and the client waits for open-ok before sending data. Each direction starts with 256 KiB of credit. Data frames are at most 64 KiB. Only data bytes are metered. A bad open, a failed dial, or a reset affects that stream. Byte limit is code 1008 on the stream, and bytes already transferred stay billed. A session that is already out of bytes fails the upgrade with 403. The socket closes after 60 seconds with no streams. The next open connects again and does not replay. Dedicated workers use the service worker's socket. Shared workers and any run without a service worker use `/t/<token>/<host:port>` or `/t/<token>/e/<base64url>`, which stay available. v1 `/p/` stays ordinary HTTP.

</details>

### v2 Browser-Side TLS, HTTP/1.1 Client, and Cookie Jar (shipped in 1.8.0)

Built on `WormholeTunnelStream` / `WormholeTransport.openStream({ host, port })` with `crypto.subtle` and plain ESM. No third-party proxy code and no Node-only runtime.

| Module | Job |
| --- | --- |
| `web/tls.js`, `web/x509.js`, `web/ca-roots.pem` | TLS 1.2 and 1.3 in the visitor's browser |
| `web/http-client.js`, `web/h2-client.js` | HTTP/2 when the origin selects it, otherwise HTTP/1.1 with keep-alive. Redirects and `1008` stay the same |
| `web/cookie-jar.js` | RFC 6265 cookies in the visitor's browser |

<details>
<summary>TLS, HTTP, and cookie contract</summary>

- **TLS 1.3** (RFC 8446, including HelloRetryRequest and KeyUpdate) and **TLS 1.2** (RFC 5246, ECDHE plus AES-GCM, Extended Master Secret, secure renegotiation) run over `WormholeTunnelStream`. SNI is sent for names and omitted for IP literals. Key exchange is X25519, P-256, or P-384. Records are AES-128-GCM or AES-256-GCM. From 2.1.0 the record seal and open run in `net-wasm` (one call per application-data buffer). From 2.2.3 that module is `net-wasm-simd.wasm` when `WebAssembly.validate` accepts WASM SIMD, and scalar `net-wasm.wasm` otherwise. WebCrypto remains the fallback when neither module is ready. Downgrade detection follows RFC 8446 §4.1.3. The chain check covers ASN.1/DER X.509v3, validity, BasicConstraints, KeyUsage, ECDSA, RSA-PSS, RSA-PKCS1, and SAN/CN hostname or IP match against the bundled Mozilla NSS roots, or against caller-supplied `trustedCerts`.
- **HTTP/2** (RFC 9113) is the HTTPS default from 2.1.0. The client offers ALPN `h2` and `http/1.1`. When the origin selects `h2`, every request for that origin shares one tunnel and one TLS session (`web/h2-client.js`). Origins that stay on HTTP/1.1 use a keep-alive pool. `http://` stays HTTP/1.1. Bodies may be `Content-Length`, chunked, or EOF on HTTP/1.1, and DATA frames on HTTP/2. `gzip` and `deflate` are decoded. Redirects `301`, `302`, `303`, `307`, and `308` support manual, error, and follow, with the matching method, body, and credential rules, and cookies stored per hop. A WebSocket Close `1008` becomes `WormholeByteLimitError` and the stream closes. Pass `http2: false` or `keepAlive: false` to force a one-shot HTTP/1.1 exchange.
- **Cookies** honor `Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, `__Secure-` and `__Host-` prefixes, and `HttpOnly`, and expired cookies are pruned on read. Optional browser `Storage` can persist them. During v2 they are not stored on Wormhole's server.
- `<WormholeFrame sessionUrl>` and v1 `/p/*` stay as they are. `web/frame/frame.js` wires the jar and HTTP client next to the transport. Custom domains allow `/x509.js`, `/ca-roots.pem`, `/tls.js`, `/cookie-jar.js`, `/http-client.js`, `/h2-client.js`, and `/proto-wasm.js`. The page runtime loads `/rewriter-wasm.wasm` and rewrites dynamic scripts with it.

</details>

### v2 Browser-Side HTML/CSS/URL Rewriter and Service Worker Runtime (shipped in 1.9.0)

Plain browser ESM. Documents, subresources, and redirects rewrite in the visitor's browser. Wormhole carries ciphertext.

| Piece | Job |
| --- | --- |
| `web/rewriter.js`, `web/url.js` | Same URL and CSS rules as v1, aimed at `/frame/v2/<token>/...` |
| `web/frame/sw.js` | Service Worker scope `/frame/`. Default transport is v2. |
| Fallback | `?transport=v1` or `?mode=v1`, or no Service Worker unless `?transport=v2` was explicit, uses `/p/*` |

<details>
<summary>What the rewriter and Service Worker touch</summary>

- Rewritten: `href`, `src`, `action`, `poster`, `cite`, `object[data]`, `formaction`, `background`, `xlink:href`, `srcset`, `imagesrcset`, `<base href>`, `<meta http-equiv="refresh">`, inline `style`, `<style>`, CSS `url()` and `@import`.
- Left unchanged by the URL rewriter: `data:`, `blob:`, `javascript:`, `mailto:`, and `#fragment`. Charsets: UTF-8, Windows-1252, UTF-16LE, UTF-16BE.
- At 1.9.0, script text and inline event handlers stayed behind the `rewriteScript` seam. That seam is filled in 1.11.0 below.
- `/frame/?token=<token>` registers `/frame/sw.js` on the primary origin, on custom subdomains, and under path-rewrite prefixes, without colliding with `/p/*` or the embedder's own routes. Navigations, subresources, forms, and `3xx` `Location` values go through `WormholeHttpClient`, then TLS or the cookie jar, then `WormholeTransport` (`/t/<token>/...`). `<WormholeFrame sessionUrl>` does not change. Custom domains allow `/rewriter.js` and `/frame/sw.js`.

</details>

### v2 Browser-Side Script Rewriting and Runtime Instrumentation (shipped in 1.11.0)

Plain browser ESM. Proxied modules, classic scripts, inline scripts, event handlers, and browser APIs stay on the operator's domain.

| Piece | Job |
| --- | --- |
| `web/js-rewriter.js` | Rewrites imports, `import.meta`, `eval`, `location`, and `top` / `parent` |
| `web/js-runtime.js`, `web/runtime-bundle.js` | Installs `__wh$` before target scripts run |
| Served at | `/frame/v2-runtime.js`, from those same sources |

<details>
<summary>Rewritten syntax, virtualized APIs, and CSP</summary>

- The tokenizer rewrites static `import` / `export ... from`, dynamic `import(...)`, `import.meta.url`, `import.meta.resolve`, direct `eval(...)`, and scope-safe `location` reads, assignments, member access, and destructuring (`location`, `window.location`, `document.location`, `self.location`, `globalThis.location`, `obj["location"]`), plus `top` and `parent`. It leaves strings, comments, regex versus division, nested templates, object keys, declarations, and shadowed parameters alone. `rewriteImportMap` covers `<script type="importmap">`.
- The runtime virtualizes `WormholeLocation`, synchronous `document.cookie` backed by `WormholeCookieJar` (Service Worker sync for non-`HttpOnly` writes), `document.URL`, `documentURI`, `baseURI`, `referrer`, `domain`, `fetch`, `Request`, `Response.prototype.url`, `XMLHttpRequest.prototype.open` and `responseURL`, `navigator.sendBeacon`, `EventSource`, `Worker`, `SharedWorker`, `importScripts` (Wormhole's own `/frame/sw.js` is protected from `navigator.serviceWorker.register`), `window.open`, `history.pushState` / `replaceState`, `Window.prototype.postMessage`, `Function`, `eval`, `setTimeout`, `setInterval`, DOM URL and HTML setters (`setAttribute`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `DOMParser`, `document.write`, anchor URL getters, `CSSStyleDeclaration`), SRI `integrity` stripping, and target-origin `localStorage` / `sessionStorage`.
- The v2 runtime preserves native view transitions and animations. In framed Chromium 152–160 documents with a classic viewport scrollbar, it temporarily hides that scrollbar until the native document or scoped transition finishes. Scrolling stays enabled and overlapping transitions share the workaround. The demo also offers **Open in browser tab** to browse in a top-level document with the same proxy session.
- From 2.2.20, embedded frames isolate scrolling inside the embedded browser: `:root` applies `overscroll-behavior: contain` (along with the frame shell and demo viewport containers), `Element.prototype.scrollIntoView` and `scrollIntoViewIfNeeded` scroll only containers up to the top-most proxied frame, `focus()` prevents native outer-frame scrolling and scrolls within the embedded browser when needed, and same-document `#fragment` clicks and `location.hash` updates scroll only within the embedded frame.
- From 2.2.19, a popup opened first at `about:blank` keeps the opener's browse session when a site assigns its destination. The v2 Service Worker saves cookies set by redirect responses before returning the redirect and restores saved cookies before initializing a session after a restart. Google Accounts uses the [browser sign-in flow](#google-accounts-from-the-iframe-2221).
- HTML integration rewrites JavaScript and module scripts, leaves `application/json` alone, rewrites import maps, strips `integrity` and `<meta http-equiv="Content-Security-Policy">`, rewrites `on*` handlers and `javascript:` URLs, and injects the runtime into documents and Worker scripts. Custom domains allow `/js-rewriter.js`, `/js-runtime.js`, and `/runtime-bundle.js`.

</details>

### v2 Proxied WebSockets (shipped in 2.0.0)

Proxied pages and Workers open `ws://` and `wss://` through the encrypted tunnel. Wormhole does not terminate target TLS for those sockets.

| Piece | Job |
| --- | --- |
| `web/ws-client.js` | `WormholeWebSocket` and `connectWebSocket` on `WormholeTransport` and, for `wss://`, `WormholeTlsStream` |
| Runtime | `global.WebSocket` in windows and workers |
| Allowlist | `/ws-client.js` on verified custom domains |

<details>
<summary>Handshake, frames, and Service Worker cookie sync</summary>

- The handshake is HTTP/1.1 `Upgrade: websocket` with `Sec-WebSocket-Key`, `Sec-WebSocket-Accept`, `Origin`, `Sec-WebSocket-Protocol`, and `Cookie`. A `101` `Set-Cookie` is saved in `WormholeCookieJar`. `wss://` uses SNI, ALPN `http/1.1`, and X.509 verification. Targets are `/t/<token>/<host:port>` and `/t/<token>/e/<base64url>`.
- Client frames are masked. Server frames are not. Text, binary, continuation, ping, pong, and close are framed. UTF-8 failure is close `1007`. A protocol error is close `1002`. Budget exhaustion is close `1008`.
- `web/js-runtime.js` resolves relative, `http`, `https`, `ws`, and `wss` URLs against the virtual document base and checks fragments and subprotocols. When a Service Worker controls the page, `wormhole:v2-ws-handshake-init` supplies `HttpOnly` cookies and the session TLS and user-agent config. `101` `Set-Cookie` syncs back with `wormhole:v2-cookie-set`. `MessageEvent.origin` stays the target WebSocket origin. `web/frame/frame.js` exposes `WormholeWebSocket`.
- The page's synchronous cookie store is seeded with the Service Worker jar's non-`HttpOnly` `Cookie` snapshot, a host-only `/` placeholder per name. A later synced or script-set cookie of the same name replaces that placeholder (it never sits beside it), so a rotated cookie such as X's `ct0` CSRF token is the only `ct0` in `document.cookie`. The runtime also calls `navigator.serviceWorker.startMessages()` so syncs apply before `DOMContentLoaded`.

</details>

## Pricing

v1 does not charge. These prices start when the operator is billed for the v2 tunnel.

The buyer is the site operator. Visitors are not billed. The operator's alternative is a small VPS plus a free rewriting engine, about $5 a month, so the price sits near that and not near a datacenter-proxy rate of about $0.50 per GB.

| | Trial | Operator, $12 / month |
| --- | --- | --- |
| Who | One new operator account | That same account, after the trial |
| Allowance | 10 minutes, and stop at 40 MB if that comes first | 200 GB included, then $0.03 per GB |
| Video and audio streams | Off | Inside the allowance |
| When it ends | Once per account | The month's included 200 GB resets with the invoice |

| Figure | Value |
| --- | --- |
| Included traffic | $12 for 200 GB is $0.06 per GB |
| Overage | $0.03 per GB, still far above bandwidth on the $4–$6 host (about $1 per terabyte after the host's included transfer) |
| $12 invoice | `amount = 12000000`, `bytesPerUnit = 16667`, which credits `200,004,000,000` bytes |
| Overage top-up | `overageAmount = 30000`, `overageBytesPerUnit = 33334`, which credits `1,000,020,000` bytes per GB |
| Trial defaults | `600` seconds, `40000000` bytes, video and audio blocked |

The trial is there so an operator can judge speed. It is not a free backend for their visitors. A site with real traffic is on the $12 plan.

| Trial rule | Contract |
| --- | --- |
| Who can start | A new account with zero balance, not an admin, not unlimited, via `POST /dashboard/trial` |
| Where it shows | `embedder.trial` on `GET /dashboard/session`, on `/dashboard` and on `/dashboard/` |
| Store | `trial_started_ns`, `trial_remaining_bytes`, `trial_ended` on `embedders`, SQLite WAL and PostgreSQL. Shipped in 1.10.0. |
| Allowed while | `now < trialStarted + trialDurationSeconds`, `trialRemainingBytes > 0`, and `user.remaining > 0`, on `/p/*` and `/t/*` |
| Debit | Each finished request debits `trial_remaining_bytes`, floors at `0`, and sets `trial_ended = 1` when exhausted |
| End | 10 minutes or 40 MB, whichever arrives first, then HTTP 403. That account cannot start it again. |
| Media | On an active trial (`balance == 0`), v1 `audio/*` and `video/*` return HTTP 403 when `trialMediaBlocked` is enabled. Consumed bytes still record. |
| Bypass | Saved admins, `unlimited` embedders, and a paid balance above 0. Settlement sets `trial_ended = 1`. |

## Own deployment

The v1.0 shape is one machine you already pay for, or a new one in the $4–6/month class: 1 shared vCPU, 1 GB RAM, about 20 GB disk, one C++ binary, one SQLite file. A home box is the same shape. More than one process or host is [Later: load balancing (v1.x)](#later-load-balancing-v1x).

| Piece | Rule |
| --- | --- |
| Build on the server | `g++`, `make`, `libsqlite3-dev`, `libssl-dev`, then `make -C server/src/http`. OpenSSL covers identity checks, token and JWKS fetches, and outbound `https`. Do not copy a Windows executable onto the server. |
| Run | `./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web` |
| Process manager | systemd restarts on failure. Nothing else is required to serve. |
| Visitor TLS | Caddy, or the equivalent, terminates Let's Encrypt on one hostname and proxies to `127.0.0.1:8080`. |
| Backup | Copy the SQLite file. No second database until more than one host. |
| Demo pages | A static page and a React page beside the binary. The same process serves both. Node is not installed. The React page loads React in the browser. |
| Demo is not an open proxy | Fixture allowlist, 1 in-flight fetch, 256 KiB body cap, 1 MiB balance, no top-up. |

Not required on one box (for standard v1/v2 without Remote Chromium): a container cluster, a managed database, Redis, a second region, a separate frontend host, a GPU, or a hosted payment facilitator. When `--remote-chromium` is enabled, install headless Chromium/Chrome (or point `--remote-chromium-cdp-url` at a dedicated Chromium container) and size host RAM/CPU and cgroup limits for `--remote-chromium-max-sessions` (default `8`).

Payment, when it is turned on, is a config change on this same process, not a new service.

## Later: load balancing (v1.x)

One box stays one C++ process and one local SQLite file. When traffic outgrows that process, or a deploy has to move with no dropped requests, v1.x runs several C++ instances behind Caddy, Nginx, HAProxy, or a cloud load balancer.

| Piece | Contract | Shipped |
| --- | --- | --- |
| Drain | Balancers probe `GET` or `HEAD /status`. On `SIGTERM` or `SIGINT` the instance returns HTTP 503 on `/status` and stays up until in-flight fetches and meter transactions finish, or until `--drain-seconds` (default 10). | 1.1.0 |
| Reference tier | `scripts/lb/Caddyfile` and `scripts/lb/oci-lb.sh` (Oracle Always Free) in front of port 8080. Private SQLite keeps the first backend active and the others standby (`lb_policy first` / OCI `backup`). A shared store can use `round_robin`. Sticky `ip_hash` stays optional so per-session in-flight caps and burst limits can remain local. | 1.1.0, updated 1.3.0 |
| Forwarded headers | `--trust-proxy` is a repeatable or comma-separated list of IPv4, IPv6, and IPv4-mapped IPv6 CIDRs. Untrusted peers have `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` ignored and stripped. A trusted peer's client IP is the rightmost untrusted hop. That request's public origin feeds `/backend.js`, HTML/CSS rewriting, `Location`, `iframeUrl`, demo `proxyBase`, OAuth `redirect_uri`, `Secure` cookies, and dashboard CORS. | 1.3.0 |
| Shared store | One `server/src/store/` for embedders, admins, users, balances, browse and dashboard sessions, OAuth state, free-demo quotas, and the `cookies` table. Cookies left per-process `*.jar` files. `Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, and expiry-on-read stay. Byte decrements stay one transaction, floored at 0. | 1.2.0 and 1.3.0 |
| One host, many processes | One SQLite file, `WAL`, busy timeout `5000` ms, `BEGIN IMMEDIATE`, including schema setup. | 1.2.0 |
| Many hosts | `--db postgres://...` or `WORMHOLE_DB_URL`. Separate hosts do not use private local SQLite. Row locks (`FOR UPDATE`) and transactional cookie upserts keep them consistent. | 1.2.0 |
| Embed | Load balancing stays in the server and the edge. `<WormholeFrame sessionUrl>` and the HTML/CSS rewriter do not change. | — |

Milestone 1 is complete as of 1.3.0.

<a id="custom-domain-serving-shipped-in-140"></a>
<a id="later-custom-domain-serving"></a>

## Custom-domain serving (shipped in 1.4.0)

Embedders can serve the iframe and proxied resources on their own domain without running a proxy of their own. Visitor traffic can stay off Wormhole's hostname.

| | Path rewrite | Subdomain |
| --- | --- | --- |
| URL | `embedder.com/<prefix>/...` | `<sub.embedder.com>` |
| Best when | DNS, CNAME, and IP blocking are the threat | You want origin isolation, a static host, or the v2 tunnel |
| How | Declarative rewrite on the existing host: Vercel `rewrites`, Netlify `_redirects` / `netlify.toml`, Cloudflare Origin or Transform rules, Nginx, or Caddy | `CNAME` to Wormhole. Hosted deploys sit behind a shared-IP edge such as Cloudflare for SaaS. A single box can use Caddy on-demand TLS gated by `GET /internal/tls-check?domain=<host>`. |
| Proof | DNS TXT `_wormhole-verify.<host>` or `/.well-known/wormhole-verify.txt` | Same checks, on the subdomain |
| Visitor network sees | Only `embedder.com`'s existing IP | The subdomain, not a raw dedicated VPS IP on hosted deploys |
| Origin | Shared with `embedder.com` | Separate. Keep the main site's cookies host-only, not on `.embedder.com`. |
| Tunnel | Subject to that host's timeouts, body limits, egress bill, and often no WebSocket | WebSockets and the v2 tunnel work |
| Encoded targets | On by default: `/p/<token>/e/<base64url>` so the target host is not in the path | Available the same way |
| Static-only hosts | GitHub Pages cannot path-rewrite | Works, including GitHub Pages |
| Code on the embedder | None | None |

Both modes hide Wormhole's hostname and server IP from network, DNS, and IP filters. They do not hide the rendered page from an extension running inside the visitor's browser. The dashboard states the path-rewrite trade-offs: non-`HttpOnly` cookies, `localStorage`, and same-origin APIs on `embedder.com` are visible to scripts in the proxied page unless the iframe is sandboxed.

| Server rule | Contract |
| --- | --- |
| Stored on the embedder | `mode` (`path_rewrite` or `subdomain`), `scheme`, `host`, optional neutral `prefix`, `verified`, `verify_token`, `encode_targets`. Default is `--public-origin` and `/p`. |
| Path shapes | `/p/<token>/<target>` and unpadded base64url `/p/<token>/e/<base64url>[#fragment]` |
| Proxies | Prefix-stripped rewrites (Vercel, Netlify, with `X-Forwarded-Host`) and prefix-preserving proxies (`/<prefix>/frame/...`, `/<prefix>/p/...`) both work. |
| Host check | The session's embedder picks the public base. A mismatched `Host` or trusted `X-Forwarded-Host` is HTTP 403. |
| Emitted URLs | Rewritten HTML and CSS, `Location`, `web/frame/`, and `iframeUrl` from `POST /v1/sessions` use that base. `<WormholeFrame sessionUrl>` does not change. |
| Allowed paths | `/frame/*`, `/url.js`, `/backend.js`, and `/p/*` only. `/dashboard/`, `/admin`, `/v1/*`, `/internal/*`, and Google OAuth stay on Wormhole's primary origin and return 403 on a custom domain. |
| Credentials | Incoming `Cookie` and `Authorization` are stripped before every upstream fetch, including a same-domain path rewrite. |
| TLS ask | `GET /internal/tls-check?domain=<host>` is loopback-only, or allowed with `--tls-check-token`. HTTP 200 only for Wormhole's primary host or a verified `subdomain` host. |

Milestone 2 is complete as of 1.4.0.

<a id="egress-ip-rotation"></a>

## Egress IP rotation & browser-aligned upstream transport (shipped in 1.5.0)

One shared VPS address, or an HTTP/1.1 client that advertises `Accept-Encoding: identity`, gets rate-limited. From 1.5.0 the dialer can rotate exits and speak a browser-shaped TLS and HTTP/2 client.

| Control | Contract |
| --- | --- |
| `--config <file.json>` | Listener, origins, DB, allowlist, sessions, `trustProxy`, `egress`, and `tls`. CLI flags override the file. Example: [wormhole.example.json](wormhole.example.json). |
| Pool | `--egress-ip`, `--egress-peer`, `--egress-peer-file`, `egress.peerFeed`. Local IPv4, local IPv6, routed IPv6 CIDRs (`/64`, `/56`) with `IP_FREEBIND` / `IPV6_FREEBIND`, and peers on `http://`, `https://`, `socks5://`, or `socks5h://`. The peer file reloads on mtime or `SIGHUP`. |
| Policy | `--egress-policy`: `sticky` (per session, FNV-1a, the default), `per-request` (round-robin), or `per-host` (pin per session and target host). |
| Cooldown | `--egress-cooldown`, `--egress-max-failures`, `--egress-freebind`. Bind failures cool an entry down globally. HTTP 429, honoring `Retry-After`, cools that entry for that target host only. |
| TLS and HTTP/2 | `--tls-profile`, `--no-http2`. TLS 1.2 and 1.3, OCSP stapling, per-origin session resumption, ALPN `h2,http/1.1`, a C++20 HTTP/2 and HPACK client when ALPN selects `h2`, gzip and deflate inflate (RFC 1951/1952) with billing on compressed wire bytes, and forwarding of `Sec-CH-UA*`, `Sec-Fetch-*`, `Upgrade-Insecure-Requests`, and the unwrapped target `Referer`. Wormhole cookies, tokens, and `Authorization` stay stripped. |
| Unchanged | `<WormholeFrame sessionUrl>`, the HTML/CSS rewriter, and the address guard. Every target and redirect is still checked, and the dial uses the pinned public addresses. |

Milestone 3 is complete as of 1.5.0.

## Remaining build order

| # | Work | State |
| --- | --- | --- |
| 1 | Load balancing and shared state: `/status` drain, `--trust-proxy`, shared cookies and ledger (SQLite WAL on one host, PostgreSQL for many hosts) | Shipped in 1.1.0–1.3.0 |
| 2 | Custom-domain serving: path-rewrite bases, encoded target segments, verified subdomains, `/internal/tls-check` | Shipped in 1.4.0 |
| 3 | Egress rotation: `--egress-ip`, `--egress-peer`, sticky and per-request policy, cooldown failover | Shipped in 1.5.0 |
| 4 | `POST /v1/topup`: EIP-712 and secp256k1, single-use nonce, verify then credit `amount * bytesPerUnit` then settle, with rollback | Shipped in 1.6.0 |
| 5 | v2 browser engine & Hybrid Remote Chromium | Tunnel 1.7.0. Browser TLS, HTTP, and cookies 1.8.0. HTML/CSS rewriter and Service Worker 1.9.0. Script rewriting 1.11.0. WebSockets 2.0.0. Engine cache and multiplexed tunnel 2.2.0. Top-level demo browsing and the framed Chromium workaround shipped in 2.2.15–2.2.16. Google Accounts opens in the browser from 2.2.21, with Chrome TLS/H2/Client Hints, computed-member rewriting, and runtime stealth shipped in 2.2.22, external `#google=` fallback in 2.2.26, and on-demand Hybrid Remote Chromium (`/r/<token>/ws`) with bidirectional v2 cookie handoff in 2.3.0. |
