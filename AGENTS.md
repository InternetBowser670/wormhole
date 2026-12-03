# Development procedures

[PLAN.md](PLAN.md) is the product contract. This file is how to implement it. A behavior change updates both files in the same change. [README.md](README.md) stays a short description of the product.

A shipped change increments the version in the changelog. Bump `VERSION` in [site/lib/release.ts](site/lib/release.ts), add that version at the top of `releases`, and keep `k_version` in [server/src/http/version.hpp](server/src/http/version.hpp) in sync.

v1 does not bill. Do not mount `POST /v1/topup` in v1. The operator price and the v2 encrypted tunnel are in [PLAN.md](PLAN.md).

The listening server is `server/src/http`. From the repo root, `make -C server/src/http` builds `server/src/http/wormhole` (`wormhole.exe` on Windows). `make -C server/src/http test` boots that binary against a local fixture. On Windows, put `C:\msys64\ucrt64\bin` on `PATH` so `g++` and `python` are the UCRT64 tools.

Demo preset, from the repo root:

```
./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin http://127.0.0.1:8080 --db wormhole.sqlite --web web
```

`--demo` allowlists only the built-in fixture (`https://fixture.local/page`, its follow-up `https://fixture.local/next`, and its stylesheet `https://fixture.local/style.css`), caps one response at 256 KiB, allows one in-flight fetch, and seeds the token `demo` with a 1 MiB balance for ten years. Those fixture resources are synthesized in the process and are not dialed. Proxy target parsing restores a single reverse-proxy-collapsed scheme slash (`https:/` to `https://`, `http:/` to `http://`) before running the scheme and address guard. Real upstream fetches support both `http` and `https` (via OpenSSL TLS with SNI, peer/hostname verification against the system/distro trust store, and `Transfer-Encoding: chunked` decoding while enforcing per-response body caps). Visitor TLS belongs on Caddy or another reverse proxy in front of the process. `--public-origin` is the origin visitors use, with no trailing slash. The process prints `listening <host> <port>`.

Optional free-tier demo CLI overrides: `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight`.

Without `--demo`, pass at least one `--allow` and one `--session token,user,embedder,userBytes[,embedderBytes]`. Four fields keep today's behavior (both balances equal). An optional fifth field is the embedder balance when it must differ from the user's remaining bytes. Do not start with an empty allowlist. `--fixture-upstream http://127.0.0.1:PORT` dials that origin only for an allowlisted visitor URL. The address guard still refuses a visitor URL that names a private address.

`--google-client-id` and `--google-client-secret` are config only and are not committed. Admin is a row in the SQLite `admins` table, a Google subject or an email, not a process flag. `--dashboard-origin` optionally sets the main-site origin where `/dashboard` lives; when omitted and `--public-origin` uses an `api.` or `*-api.` host (such as `https://wormhole-api.internetbowser.com`), it is auto-derived to the sibling main origin (`https://wormhole.internetbowser.com`). Pass `--dashboard-origin self` to disable auto-derivation. `--oauth-issuer` defaults to `https://accounts.google.com`. `--oauth-token-url` defaults to `https://oauth2.googleapis.com/token`. `--oauth-jwks-url` defaults to `https://www.googleapis.com/oauth2/v3/certs`. `--oauth-jwks-file` is an optional local JWKS. Tests use that file or an http fixture. The `--demo` command above does not need these flags.

## Remaining order of work

Build remaining milestones in this order. Start a later step only when the earlier step's tests pass against the code that step ships.

1. End-user API and balance controls: `POST /v1/users`, `POST /v1/sessions`, and embedder balance editing.
2. Custom-domain serving: declarative host path-rewrite bases with configurable neutral prefixes and encoded target segments, plus verified embedder subdomains (shared-IP edge or Caddy on-demand TLS).
3. Egress IP rotation: configurable IPv4/IPv6 outbound source-address pools and per-session/per-request rotation in the C++ dialer.
4. C++ x402 top-up (`POST /v1/topup`): quote, verify, credit, settle, replay refusal (v2 billing).
5. Hosted ledger for more than one process behind a load balancer. Until it starts, keep one process and one local SQLite file.
6. v2 encrypted tunnel, script rewriting, WebSockets, and in-proxy OAuth sign-in.

Keep the hot path in C++20: accept, budget check, upstream fetch, rewrite, byte count. React calls the server. It does not fetch upstream targets.

## Tree

Repository layout. Put each concern in its own directory so a proxy change does not grow inside the rewriter.

```
server/src/auth/        Google OAuth ID-token verify and dashboard auth.
server/src/rewriter/    HTML, CSS, and URL rules. No sockets.
server/src/proxy/       Request path, redirects, header policy.
server/src/meter/       Reserve, reconcile, in-flight cap.
server/src/jar/         Per-user, per-site cookies.
server/src/guard/       Scheme and address checks.
server/src/session/     Browse tokens, users, embedder secrets (planned).
server/src/x402/        Header codec, exact-scheme verify, nonce store (planned).
server/src/store/       SQLite ledger and accounts.
server/src/http/        Accept loop, static files, and the upstream HTTP client.
server/tests/           Tests linked to those libraries.
web/embed/              <WormholeFrame>.
web/frame/              Document loaded inside the iframe.
web/dashboard/          Google sign-in, synced identity, admin account directory.
site/app/dashboard/     Live embedder and admin dashboard on the main Next.js site.
site/app/admin/         Restricted live admin dashboard on the main Next.js site.
site/app/demo/          Account-gated Free-Tier Browser Demo on the main Next.js site.
site/app/status/        Live API reachability and version status page on the Next.js site.
```

The rewriter, meter, guard, jar, and x402 codec are libraries with no listening socket. The HTTP process is the only place that binds a port. Tests of those libraries call the functions. Tests of the proxy start the server binary.

## Rewriter

Call the rewriter with the response body, the content type, the charset, the browse token, and Wormhole's public origin. It returns a body or a pass-through flag. It does not fetch, and it does not read the ledger.

Rewrite these content types after decoding to Unicode:

- `text/html`
- `application/xhtml+xml`
- `text/css`

When the charset is missing, use UTF-8. When decoding fails, pass the raw bytes through and still bill those raw bytes.

HTML:

- Rewrite URL attributes: `href`, `src`, `action`, `poster`, `cite`, `data`, `formaction`, `background`, and the URL-bearing attributes of `link`, `img`, `script`, `source`, `video`, `audio`, `iframe`, `embed`, `object`, `form`, `area`, `base`, and `meta`.
- Parse `srcset` as comma-separated candidates. Rewrite each URL. Leave the descriptors in place.
- Rewrite `content` on `meta` when `http-equiv` is `refresh`, and rewrite the URL inside a `url=` section.
- Replace `<base href>` with the proxied form of that URL so later relative URLs resolve through the proxy.
- Rewrite `url()` and `@import` inside `<style>` blocks with the CSS rules below.
- Leave the text of `<script>` elements and inline event handlers unchanged.

CSS:

- Rewrite `url()` tokens, with or without quotes, including whitespace inside the parentheses.
- Rewrite `@import` strings.
- Leave `data:` URLs unchanged.
- A relative URL resolves against the target document's URL, then becomes a proxy URL.

Proxy URL shape:

```
https://<wormhole-origin>/p/<token>/<absolute-target-url>
```

The target URL is the absolute `http` or `https` URL, including query. Preserve the fragment on the proxy URL. Protocol-relative URLs (`//host/path`) take the target document's scheme.

Leave these URLs unchanged: `data:`, `blob:`, `javascript:`, `mailto:`, and fragment-only links (`#id`).

## Address guard

Run this before every upstream connection, including every redirect target the server is about to hand back to the iframe.

- Allow scheme `http` and `https` only.
- Resolve the host and test every returned address.
- Refuse loopback, link-local, private, and unspecified addresses, including `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`, and `::`.
- Refuse a literal address in those ranges when the URL has no name to resolve.
- A failure here returns a short error page and does not open a socket to that address.

## Proxy request

A proxied resource is `GET` or `POST` (and the other ordinary methods) at `/p/<token>/<target-url>`.

Handle it in this order:

1. Decode the token. A missing or expired token returns a session error page. Do not fetch.
2. Load the end user and the embedder. If the user's remaining bytes are 0, HTTP 403 byte limit, no fetch. If the embedder balance is 0 and unlimited is off, same refusal. If unlimited is on, the embedder balance does not block. A user at 0 is still refused when the embedder is unlimited. Leave HTTP 402 for `POST /v1/topup` only.
3. Run the address guard on the target.
4. If this session already has 16 upstream fetches in flight, wait or refuse with a short busy page. The cap is config, default 16. Count a fetch from the moment the upstream socket opens until the body is fully read.
5. Attach the cookie jar for this end user and this target site. Send only those cookies upstream.
6. Fetch the target (`http` or `https` via OpenSSL TLS with SNI and peer/hostname verification, decoding `Transfer-Encoding: chunked` responses while enforcing the body cap). Set `Host` to the target host. Forward the visitor's method, `Accept`, `Accept-Language`, `Content-Type`, and body. Do not forward the browse token, Wormhole cookies, or any `Authorization` the iframe added.
7. On a 3xx with `Location`, run the address guard on the new target, rewrite `Location` to a proxy URL, and return that 3xx to the iframe. Do not open the next hop inside the server. The iframe's next request is a new metered fetch.
8. Store each upstream `Set-Cookie` in the jar. Strip `Set-Cookie` from the response the iframe sees.
9. For HTML and CSS types, rewrite the body, then write it to the client. For every other type, stream the upstream bytes through.
10. Bill the sizes defined under Meter, then release the in-flight slot.

Strip hop-by-hop response headers (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Upgrade`). Pass through the status code and `Content-Type`.

Cap one response body at a configured maximum. Past the cap, close the upstream and return an error page. Still bill the bytes already read.

## Cookie jar

Key each stored cookie by end-user id and the target host it belongs to. Honor `Domain`, `Path`, `Expires`, `Max-Age`, and `Secure` when choosing which cookies to attach to an upstream request. `Secure` cookies attach only to `https` targets.

The jar survives across browse sessions for that same end user, because usage and login state on the target site belong to the user, not to one iframe token. Delete expired cookies when they are read.

## Meter

Bill two integers, measured on the upstream exchange, before rewrite:

- The upstream request body size.
- The upstream response body size, as received.

Exclude request lines and headers, so a longer rewritten URL does not change the price.

Apply the same total to the end user's consumed bytes and to the embedder's balance. Do it in one SQLite transaction that floors at 0. The transaction runs after the response finishes.

A fetch may start only when step 2 allows it. Several fetches that pass that check together may finish above 0 and drive the stored balance to 0. The in-flight cap bounds how far that can go. The next fetch then hits step 2 and returns 403.

Top-up credit is `amount * bytesPerUnit`. Both numbers come from config. Credit lands in the embedder balance only after verify succeeds and settle succeeds. A failed settle leaves the balance unchanged.

## x402 top-up

`POST /v1/topup` is the only x402 route. Implement the codec and the exact-scheme checks in `server/src/x402/` with no sockets. The HTTP layer maps results onto status codes.

Unpaid request:

- Status 402.
- Header `PAYMENT-REQUIRED` whose value is base64 of a JSON `PaymentRequired`.
- `x402Version` is 2.
- `accepts` has one entry: `scheme` `exact`, plus `network`, `amount`, `asset`, and `payTo`.
- The body is a short JSON error. It is not a proxied document.

Paid request, header `PAYMENT-SIGNATURE`, base64 of a JSON `PaymentPayload`:

- Reject malformed JSON or a missing signature with HTTP 400.
- Check that the signature authorizes this quoted `amount` to this `payTo`, on this `network` and `asset`, and that the nonce has not been used.
- A failed check, a wrong amount, a wrong payee, or a replayed nonce returns HTTP 402 and credits nothing.
- On success, credit bytes, then settle. If settle fails, roll the credit back and return HTTP 402.
- On full success, respond 200 with base64 `PAYMENT-RESPONSE` and `"success": true`.

The dev facilitator lives in-process and performs that signature check. A stub that always returns success is a broken facilitator. The default network is `eip155:84532`. Asset, payee, amount, and `bytesPerUnit` are config. A remote facilitator replaces the in-process one through config and uses the same verify-then-credit-then-settle order.

Store the embedder API secret as a hash. There is no embedder password. The dashboard top-up screen is the only UI that signs a payment. A dev signer exists for local runs so the check can be exercised without a browser wallet. The embed package never imports that signer.

## Accounts and sessions

- Embedder dashboard sign-in is Google OAuth (`prompt=select_account` so Google always shows the account chooser), not email and a password. A successful login upserts that embedder into the existing one-file SQLite ledger: Google subject (the embedder id), email, and display name when Google sends one. Signing in again updates that row. It does not insert a duplicate subject.
- Admin is a row in the `admins` table of that same SQLite file, a Google subject or an email, not a process flag and not whoever logged in first. Sign-in does not add someone who is not already listed. When a listed person signs in, their Google subject is saved on that list too. A saved admin can grant or revoke admin for another saved embedder. That write does not insert a missing embedder. Only a saved admin can grant and revoke unlimited embed. The signed-in admin page lists the admin list, every saved embedder, and every end user. Other embedders do not see that directory. Unlimited skips only the embedder balance check on the pre-fetch gate. The end user's remaining bytes still refuse the fetch when they are 0. Unlimited does not delete usage counters. `POST /v1/topup` stays unmounted. v1 still does not charge.
- Visitors are not accounts and do not get a Wormhole password.
- `POST /v1/users` and `POST /v1/sessions` stay later. They are not this milestone. When they exist, `POST /v1/users` requires the embedder secret and creates an end user id, and `POST /v1/sessions` requires the embedder secret and a user id. It returns the token, the expiry, and `iframeUrl`. `POST /dashboard/users` sets remaining bytes on an end user who is already stored. It does not create a user. A missing user is left uninserted.
- A browse token is at least 128 bits from a cryptographic generator, stored hashed, bound to one embedder and one end user, and expires after one hour.
- Dashboard sessions are separate hashed cookies, not browse tokens.
- The admin dashboard sets remaining bytes for a stored end user and shows each embedder's balance. Editing that balance stays later. Enforcement uses the smaller of the user's remaining cap and the embedder's remaining balance, except unlimited skips the embedder balance check.

## React

`<WormholeFrame>` takes `sessionUrl` and `title` and renders an iframe whose `src` is `sessionUrl`. It does not create users, mint sessions, or attach payment headers.

The iframe document is a shell that navigates to `/p/<token>/<target>` for the URL the visitor enters. The shell is served from Wormhole's origin. Browser-loaded scripts run with `window` and without Node globals (`module`, `require`).

When `--dashboard-origin` is empty (single-host deploys and local tests), the C++ process serves the static HTML, CSS, and JS dashboard directly at `/dashboard/`. Production Linux hosts do not run Node and there is no second database. When `--dashboard-origin` is set (or auto-derived from an `api.` / `*-api.` public origin), `/dashboard` and `/dashboard/` on the API subdomain redirect to `<dashboard-origin>/dashboard`, `/auth/google/callback` redirects back to `<dashboard-origin>/dashboard` (or `/admin` when started with `?next=/admin`, `/demo` when started with `?next=/demo`, or `/dashboard?auth_error=<code>` on error), and the C++ server serves credentialed JSON dashboard endpoints (`GET /dashboard/session`, `POST /dashboard/logout`, `GET /dashboard/demo/status`, `POST /dashboard/demo/session`, and JSON mode on `POST /dashboard/grant`, `POST /dashboard/admin`, `POST /dashboard/users`) with strict `Origin`-checked CORS limited to the dashboard origin. The C++ server also exposes `GET /status` (and `HEAD /status`) returning `{"ok":true,"version":"<version>"}` with `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`. The Next.js main site hosts the live embedder dashboard at `/dashboard` (showing a conditional link to `/admin` only when signed in as a saved admin, plus a link to `/demo`), the dedicated live admin dashboard at `/admin` (hiding public nav links and showing an access-required notice to non-admins unless `WORMHOLE_ADMIN_PREVIEW=1` is set), the account-gated Free-Tier Browser Demo at `/demo` (linked from `/dashboard` and `/#demo`), and the live API status page at `/status` backed by `GET /api/status` (probing `/status`, with a `/backend.js` reachability fallback when an older binary is deployed). Embedders sign in with Google. A saved admin sees the admin list, every saved embedder, and every end user, can grant or revoke admin, can grant or revoke unlimited embed from that list, and can set a stored end user's remaining bytes. Other embedders do not see the directory. Creating end users, minting browse sessions, editing an embedder's balance, and the x402 top-up handshake against `POST /v1/topup` stay later. That handshake reads `PAYMENT-REQUIRED`, sends `PAYMENT-SIGNATURE`, and reads `PAYMENT-RESPONSE`. It lives in one helper. Tests for the handshake call that helper.

## Tests

A passing test drives the shipped function or the shipped server binary.

- Rewriter tests feed fixture HTML and CSS and assert the rewritten URLs, including `srcset`, `<base>`, meta refresh, CSS `url()`, and the schemes that stay unchanged.
- Guard tests cover public names, literal private addresses, and a redirect target that resolves private.
- Meter tests cover a zero balance refusing the next fetch, an in-flight response that finishes, and two fetches applying one combined decrement.
- x402 tests generate a signer in the test, accept a valid payload, and reject a bad signature, a wrong amount, a wrong payee, a replayed nonce, and a settle failure. They credit bytes only on the success path.
- Proxy tests boot the server binary and a local upstream fixture. They assert the fixture body for a funded session, the absence of that body on 403 and on a refused address, and two concurrent sessions receiving only their own fixture.
- The launch check starts that same binary twice, separately, against the fixture.
- The frame check loads the real iframe shell, submits the fixture URL, and expects the fixture text in the result region.

Do not reimplement the rewriter, the meter, or the signature check inside a test. Do not replace the server with a handler written in the test.

## Demo and deploy

The demo is two pages. `web/demo` is static and mounts the frame with `web/embed`. `web/react` renders the same frame through `<WormholeFrame>`. Neither page fetches an arbitrary URL. The frame calls `backendOrigin` in `web/backend.js` and navigates to `/p/<token>/https://fixture.local/page` on that origin. `web/backend.js` defaults `backendOrigin` to the deployed Wormhole API origin, and the C++ server serves `/backend.js` dynamically with its `--public-origin`. Do not add a bundler, a dev server, or a Node service to serve the pages. The production machine does not run Node.

The anonymous `--demo` token remains strictly locked to the built-in `https://fixture.local/*` fixture (shown directly on `/demo` for signed-out visitors as well as `/#demo`). For signed-in embedders, the Next.js site hosts an account-gated **Embedder Free-Tier Browser Demo** at `/demo` (linked from `/dashboard` and `/#demo`; Google OAuth accepts `next=/demo`):

- Backed by `GET /dashboard/demo/status` and `POST /dashboard/demo/session` (strict CORS + `wh_dashboard` cookie + CSRF on `POST`), minting a hashed 256-bit free-tier browse token stored in SQLite `free_demo_sessions` (revoked on logout), with rolling 24-hour quotas in SQLite `free_demo_quotas`.
- Supports DuckDuckGo HTML (default), Google Search, and URLs across up to 3 tabs with an omnibox search/address bar, using the same HTML/CSS rewriter (upstream scripts unchanged) and full SSRF address guard on targets and redirects.
- For free-demo requests, `proxy::Service` unwraps Google `/url?q=...` / `/url?url=...` and DuckDuckGo `/l/?uddg=...` click-redirects directly into SSRF-checked proxied 302 redirects (bypassing unrewritten JS redirector pages) and injects a lightweight pure-ASCII `<script data-wormhole-bridge="1">` navigation bridge into 2xx HTML/XHTML responses. Combined with `sandbox="allow-same-origin allow-scripts allow-forms"` and origin-checked `postMessage` handling in `/demo`, search result clicks, `target="_blank"`/`_top`/`_parent` links, `window.open`, and middle-click/Ctrl-click open cleanly inside `/demo`'s proxy tabs instead of leaving the proxy or opening real browser tabs, and keep tab history/titles/omnibox synced.
- Strict server-enforced free-tier limits for non-admin embedders (overridable via `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight`): 5 MiB / 24h bytes, 60 requests / 24h, 15 requests / minute (HTTP 429 + `Retry-After`), 512 KiB max single response (HTTP 413), 2 in-flight fetches per embedder (HTTP 503), 10-minute session TTL, `GET`/`HEAD` only (HTTP 405), and audio/video/binary content types blocked (HTTP 403).
- Saved admin accounts (`admins` table) have no usage limits on either the browser demo or normal proxy sessions (exempt from byte, request, burst rate, response size, concurrency, tab, HTTP method, and media/binary caps, with an extended 12-hour demo session TTL; usage counters still record and the SSRF address guard remains active).
- v1 still does not bill and `POST /v1/topup` remains unmounted.

Deployment is one Linux machine, one C++ process, one SQLite file, and systemd, as [PLAN.md](PLAN.md) records. The demo's server config is a fixture allowlist, one in-flight fetch, a 256 KiB body cap, and a 1 MiB balance, with no top-up. Do not add a second service for the demo. A hosted database for more than one process is the later hosted-ledger item. Do not add it in the current deploy.

## Later milestones

v1 leaves these extension points in place. Later work adds implementations behind them and keeps `<WormholeFrame sessionUrl>` stable.

- Custom-domain serving. Allow embedders to serve the iframe shell and proxied resources on their own domain without running custom backend code: either a declarative path-rewrite prefix on their existing host (`embedder.com/<prefix>/...` via Vercel, Netlify, Cloudflare, Caddy, or Nginx rewrites—keeping all visitor traffic on `embedder.com`'s own host IP with no Wormhole DNS/CNAME/IP exposure, paired with a configurable neutral prefix, encoded target-URL path segments, and a dashboard warning about same-origin exposure and host proxy limits) or a verified custom subdomain pointed at Wormhole via DNS CNAME (fronted by a shared-IP CDN/edge such as Cloudflare for SaaS for hosted deploys, or Caddy on-demand TLS gated by an internal ledger check for self-hosted deploys, preserving origin isolation and v2 WebSocket/tunnel support). Pass the embedder's resolved public base (origin plus optional path prefix) into the rewriter, redirect handler, iframe shell, and `session.iframeUrl`, reject mismatched request hosts against the session's embedder, and keep `/dashboard/`, `/admin`, and OAuth callbacks strictly on Wormhole's primary origin.
- Egress IP rotation. Bind outbound upstream sockets in the C++ transport layer to a configured pool of IPv4 addresses, a routed IPv6 subnet, or egress peers with per-session or per-request rotation and cooldown tracking, keeping `<WormholeFrame sessionUrl>` and the SSRF address guard unchanged.
- Hosted ledger. v1's ledger is one local SQLite file on the machine that runs the process. Before more than one process runs behind a load balancer, move embedders, the admin list, end users, balances, sessions, and cookies to one hosted database. A byte decrement stays one transaction. Do not point a second process at a private SQLite file.
- Transport. v1's implementation is one HTTP fetch per resource. WebSockets and longer-lived streams are new implementations of that interface.
- Rewrite. v1 implements document and CSS rewriting. Script instrumentation is a new implementation. It is the milestone that makes `fetch`, `location`, and imports stay inside the proxy.
- Jar and redirects. The per-user jar and the per-hop address check stay the store OAuth redirects use. Google sign-in inside a proxied page is its own milestone after script rewriting. It needs popup and redirect handling. Many Google pages refuse to render inside an iframe, so that milestone includes a documented fallback when the target sends `X-Frame-Options` or `frame-ancestors` that block Wormhole's origin. That milestone is not the embedder dashboard's Google OAuth.

Write new proxy code in this repo. Do not vendor Scramjet or other Mercury Workshop proxy code.

When a milestone starts, add its procedure here before writing the code, and add the behavior to [PLAN.md](PLAN.md).

## License

The project is under the PolyForm Strict License 1.0.0. The text in `LICENSE` is the published license, plus the copyright line. Do not replace it with MIT, Apache, BSD, GPL, AGPL, BSL, or a custom grant. Do not edit the PolyForm text. Do not relicense third-party files.
