# Development procedures

[PLAN.md](PLAN.md) is the product contract. This file is how to implement it. A behavior change updates both files in the same change. [README.md](README.md) stays a short description of the product.

A shipped change increments the version in the changelog. Add the new release entry at the top of `releases` in [site/lib/release.ts](site/lib/release.ts) — that single source of truth automatically derives `VERSION` for the site, interpolates `{{VERSION}}` across `site/content/docs/*.md` and `/llms*.txt`, and generates the C++ server's `GET /status` version at build time via [server/src/http/Makefile](server/src/http/Makefile).

For local browser testing, use Node 22.13+ and install the site dependencies with `npm ci --prefix site`. Run `npm run dev` from the repository root and open `http://127.0.0.1:3000/demo`. The launcher builds the C++ proxy and classic browser bundle from the checkout, sets the site's backend origin to the local proxy, and seeds a bounded browse session in a disposable SQLite database. Restart the launcher after editing proxy or browser engine code. Each launch binds the proxy on a fresh loopback port so it gets a separate service worker cache.

`POST /v1/topup` is mounted starting in 1.6.0: enabled by default on loopback origins (`127.0.0.1`, `localhost`, `[::1]`) with the in-process dev facilitator, and automatically disabled on non-loopback production origins unless `--x402-facilitator-url` / `WORMHOLE_X402_FACILITATOR_URL` is configured or `--topup` / `WORMHOLE_X402_ENABLED=1` is passed (pass `--no-topup` to force-disable anywhere). The operator price and the v2 encrypted tunnel are in [PLAN.md](PLAN.md).

The listening server is `server/src/http`. From the repo root, `make -C server/src/http` builds `server/src/http/wormhole` (`wormhole.exe` on Windows). `make -C server/src/http test` boots that binary against a local fixture. On Windows, put `C:\msys64\ucrt64\bin` on `PATH` so `g++` and `python` are the UCRT64 tools.

Demo preset, from the repo root:

```
./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin http://127.0.0.1:8080 --db wormhole.sqlite --web web
```

`--demo` allowlists only the built-in fixture (`https://fixture.local/page`, its follow-up `https://fixture.local/next`, and its stylesheet `https://fixture.local/style.css`) for the anonymous `demo` token, capping that restricted fixture session at 256 KiB and 1 in-flight fetch (unless `--max-body` or `--inflight` overrides it), and seeds the token `demo` with a 1 MiB balance for ten years. Minted `/v1/sessions` tokens keep the server's normal `--max-body` (default 2 MiB) and `--inflight` (default 16) caps. Those fixture resources are synthesized in the process and are not dialed. Proxy target parsing restores a single reverse-proxy-collapsed scheme slash (`https:/` to `https://`, `http:/` to `http://`) before running the scheme and address guard. Real upstream fetches support both `http` and `https` (via OpenSSL TLS with SNI, peer/hostname verification against the system/distro trust store, and `Transfer-Encoding: chunked` decoding while enforcing per-response body caps). Visitor TLS belongs on Caddy or another reverse proxy in front of the process. `--public-origin` is the origin visitors use, with no trailing slash. The process prints `listening <host> <port>`.

Optional free-tier demo CLI overrides: `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight`.

Without `--demo`, pass at least one `--allow` and one `--session token,user,embedder,userBytes[,embedderBytes]`. Four fields keep today's behavior (both balances equal). An optional fifth field is the embedder balance when it must differ from the user's remaining bytes. Do not start with an empty allowlist. `--fixture-upstream http://127.0.0.1:PORT` dials that origin only for an allowlisted visitor URL. The address guard still refuses a visitor URL that names a private address.

`--google-client-id` and `--google-client-secret` are config only and are not committed. When those flags are omitted, the process uses `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` from the environment. Do not interpolate `${GOOGLE_CLIENT_ID}` into a systemd `ExecStart` line: an empty substitution is dropped and the next flag is sent to Google as `client_id`. Admin is a row in the SQLite `admins` table, a Google subject or an email, not a process flag. `--dashboard-origin` optionally sets the main-site origin where `/dashboard` lives; when omitted and `--public-origin` uses an `api.` or `*-api.` host (such as `https://wormhole-api.internetbowser.com`), it is auto-derived to the sibling main origin (`https://wormhole.internetbowser.com`). Pass `--dashboard-origin self` to disable auto-derivation. `--trust-proxy` is a repeatable (or comma-separated) list of trusted reverse-proxy IPv4/IPv6 addresses or CIDRs (default empty, trusting no peer); only requests whose direct socket peer matches `--trust-proxy` honor `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`, while untrusted peers have forwarded headers ignored and stripped. `--config <file.json>` loads a reproducible JSON config file ([wormhole.example.json](wormhole.example.json); CLI flags override JSON fields). `--egress-ip` (repeatable/comma-separated local IPv4, IPv6, or routed IPv6 CIDR subnets), `--egress-peer` (repeatable/comma-separated `http[s]://` or `socks5[h]://[user:pass@]host[:port]` egress peers), `--egress-peer-file` (hot-reloaded on mtime/`SIGHUP`), `--egress-policy` (`sticky` default, `per-request`, or `per-host`), `--egress-cooldown` (default `60` s), `--egress-max-failures` (default `1`), `--egress-freebind`, `--tls-profile` (`browser` default or `default`), and `--no-http2` configure outbound egress rotation and TLS/HTTP2 transport in the C++ dialer. `--remote-chromium` (disabled by default), `--remote-chromium-bin` (`WORMHOLE_REMOTE_CHROMIUM_BIN`), `--remote-chromium-cdp-url`, `--remote-chromium-origin` (default `accounts.google.com`), `--remote-chromium-stay-origin` (default `accounts.google.com,myaccount.google.com,mail.google.com,drive.google.com,docs.google.com,calendar.google.com`), `--remote-chromium-max-sessions` (default `8`), `--remote-chromium-idle-seconds` (default `120`), `--remote-chromium-fps` (default `20`), `--remote-chromium-arg`, and `--no-remote-chromium-headless` (plus `"remoteChromium"` in `--config`) configure Hybrid Remote Chromium. `--oauth-issuer` defaults to `https://accounts.google.com`. `--oauth-token-url` defaults to `https://oauth2.googleapis.com/token`. `--oauth-jwks-url` defaults to `https://www.googleapis.com/oauth2/v3/certs`. `--oauth-jwks-file` is an optional local JWKS. Tests use that file or an http fixture. The `--demo` command above does not need these flags.

## Remaining order of work

Build remaining milestones in this order. Start a later step only when the earlier step's tests pass against the code that step ships.

1. ~~v1.x load balancing and shared state~~ (**shipped in 1.1.0–1.3.0**): `/status` health/drain readiness and graceful shutdown (`--drain-seconds`) + `scripts/lb/` configs in 1.1.0; PostgreSQL hosted ledger (`--db postgres://...` / `WORMHOLE_DB_URL`), `wormhole-lb` CLI, and multi-VM `/status` tracking in 1.2.0; trusted forwarded-header handling (`--trust-proxy`), shared cookie jar in `server/src/store/` (SQLite WAL with busy timeout + PostgreSQL), and updated `scripts/lb/` routing in 1.3.0.
2. ~~Custom-domain serving~~ (**shipped in 1.4.0**): per-embedder verified custom proxy base (`path_rewrite` with neutral prefix or dedicated `subdomain`), DNS TXT / HTTP challenge verification (`POST /dashboard/domain`, `POST /dashboard/domain/verify`), unpadded base64url encoded target-URL path segments (`/p/<token>/e/<base64url>`), strict session-to-host enforcement, primary-origin restriction for `/dashboard*`, `/admin*`, `/auth/*`, `/v1/*`, and loopback-gated `GET /internal/tls-check` for Caddy on-demand TLS.
3. ~~Egress IP rotation~~ (**shipped in 1.5.0**): configurable IPv4/IPv6/subnet/peer outbound pools (`--egress-ip`, `--egress-peer`) and sticky/per-request rotation with cooldown failover (`--egress-policy`, `--egress-cooldown`, `--egress-max-failures`, `--egress-freebind`) in `server/src/http/egress.*` and `upstream.cpp`.
4. ~~C++ x402 top-up (`POST /v1/topup`)~~ (**shipped in 1.6.0**): socket-free `server/src/x402/` codec + real EIP-712/secp256k1 verifier, persistent `x402_nonces` table in `server/src/store/`, in-process dev facilitator and remote HTTP facilitator (`server/src/http/x402_facilitator.*`), strict verify -> credit -> settle with atomic rollback, `POST /v1/topup`, and shared top-up helper + dev signer in `web/dashboard/topup.js` and `site/lib/x402.ts`.
5. ~~v2 browser engine~~ (**shipped in 1.7.0–2.2.22**): ~~v2 encrypted byte tunnel transport~~ (**shipped in 1.7.0** — `guard::check_host_port_with_addresses`, socket-free RFC 6455 codec in `server/src/proxy/tunnel.*`, `proxy::Service::authorize_tunnel` / `record_tunnel_bytes`, raw TCP egress dialer `dial_tunnel_upstream` in `server/src/http/upstream.*`, bidirectional relay `server/src/http/tunnel_http.*` on `/t/<token>/<host:port>` and `/t/<token>/e/<base64url>`, and browser client seam `web/tunnel.js` + `web/frame/frame.js`); ~~browser-side TLS 1.2/1.3, HTTP/1.1 client, and cookie jar~~ (**shipped in 1.8.0** — `web/x509.js`, `web/tls.js`, `web/cookie-jar.js`, `web/http-client.js`, custom-domain static allowlist in `server/src/http/main.cpp`, and `web/frame/frame.js` wiring); ~~browser-side HTML/CSS/URL rewriter and Service Worker runtime~~ (**shipped in 1.9.0** — `web/rewriter.js`, `web/url.js`, `web/frame/sw.js`, `web/frame/frame.js` `?transport=v2` routing, and custom-domain allowlist in `server/src/http/main.cpp`); ~~browser-side script rewriting and runtime instrumentation~~ (**shipped in 1.11.0** — `web/js-rewriter.js`, `web/js-runtime.js`, `web/runtime-bundle.js`, `web/rewriter.js` script/event/importmap/SRI/CSP hooks, `web/frame/sw.js` runtime wiring & cookie sync, and custom-domain allowlist in `server/src/http/main.cpp`); ~~proxied WebSockets~~ (**shipped in 2.0.0** — `web/ws-client.js`, `WebSocket` virtualization in `web/js-runtime.js`, `wormhole:v2-ws-handshake-init` in `web/frame/sw.js`, and `/ws-client.js` custom-domain allowlist in `server/src/http/main.cpp`); ~~in-proxy OAuth and Google sign-in~~ (**shipped in 2.2.21–2.2.22** — `sec-fetch-dest: document` normalization for embedded navigations in `web/frame/sw.js` and `server/src/proxy/proxy.cpp`, cross-origin `cors` `GET` `Origin` synthesis, in-frame virtual popup modals in `web/js-runtime.js` sharing the same Service Worker and cookie jar, `postMessage` origin preservation across `window.close()`, origin-scoped `StorageEvent`/`BroadcastChannel`, `hasStorageAccess`/`requestStorageAccess` shims, awaited cookie persistence on all navigations, plus Chrome TLS 1.3 GREASE/extensions/padding in `web/tls.js`, Chrome HTTP/2 SETTINGS/WINDOW_UPDATE/pseudo-header order in `web/h2-client.js`, `Sec-CH-UA*`/`Accept-CH` synthesis in `web/frame/sw.js`, dynamic computed-member trapping in `web/js-rewriter.js` + `server/src/wasm_rewriter/js_rewriter.cpp`, and `Function.prototype.toString` masking, `TrustedScript` eval rewriting, `Performance`/`Error.stack` scrubbing, and bootstrap DOM/global cleanup in `web/js-runtime.js`).

6. ~~Hybrid Remote Chromium~~ (**shipped in 2.3.0**): on-demand per-session Chromium viewport over `/r/<token>/ws` (`wormhole-remote-v1`) + `/r/<token>/capabilities` in `server/src/proxy/remote_browser.*`, `server/src/http/remote_egress_proxy.*`, `server/src/http/remote_chromium.*`, and `server/src/http/remote_http.*`, plus `web/remote-client.js`, `web/frame/sw.js`, `web/frame/frame.js`, and `web/js-runtime.js`, with bidirectional cookie hydration/export and loopback SSRF + `EgressPool` + atomic byte metering while keeping ordinary browsing on v2 `/t/<token>/...` and `#google=` external-tab fallback when disabled.

## Tree

Repository layout. Put each concern in its own directory so a proxy change does not grow inside the rewriter.

```
server/src/auth/        Google OAuth ID-token verify and dashboard auth.
server/src/rewriter/    HTML, CSS, and URL rules. No sockets.
server/src/proxy/       Request path, redirects, header policy.
server/src/meter/       Reserve, reconcile, in-flight cap.
server/src/jar/         Per-user, per-site cookies.
server/src/guard/       Scheme and address checks.
server/src/session/     Browse tokens, users, embedder secrets.
server/src/x402/        Header codec, exact-scheme EIP-712 + secp256k1 verify, facilitator & nonce ledger boundaries (no sockets).
server/src/store/       SQLite / shared transactional ledger, accounts, and sessions.
server/src/http/        Accept loop, static files, and the upstream HTTP client.
server/tests/           Tests linked to those libraries.
docs/embedders.md       Embedder integration guide for v1.
cli/                    Official zero-dependency Wormhole CLI (@internetbowser/wormhole-cli).
web/embed/              <WormholeFrame> (TypeScript component and package metadata).
web/frame/              Document loaded inside the iframe (fixture demo and live URL-bar browse shell).
web/dashboard/          Google sign-in, synced identity, admin account directory.
site/app/dashboard/     Live embedder and admin dashboard on the main Next.js site.
site/app/page.tsx       Server-rendered v2 product page. Keep /#demo as a direct link to /demo. Use Motion for the scroll-driven horizontal session walkthrough and artwork, with homepage-only wheel smoothing. Stack steps without scripting, for reduced motion or if the pinned view would clip content. Render pricing and limits in a responsive grid.
site/components/session-walkthrough.*  Homepage walkthrough and artwork. Include the gutter in the horizontal slide width so slides have space during transitions and align at rest. Use theme colors and an opaque backdrop to keep the padlock clear of the tunnel rings.
site/app/globals.css    Shared site typography, layout, and theme colors. Keep the dark default, saved light preference, and docs code highlighting in sync. Share the sky gradient and ridge filter across the homepage and compact headers. Apply inversion only to the foreground ridges.
site/app/docs/          Markdown + Shiki documentation system (/docs, /llms.txt, /llms-full.txt). Size request-flow cards to the diagram's available width.
site/content/docs/      Source Markdown docs, code examples, and AI agent prompts.
site/app/admin/         Restricted live admin dashboard on the main Next.js site.
site/app/feedback/      Public product feedback form on the main Next.js site.
site/app/demo/          Account-gated Free-Tier Browser Demo on the main Next.js site.
site/app/status/        Live API reachability and version status page on the Next.js site.
site/app/terms/         Hosted-service terms.
site/app/privacy/       Hosted-service privacy policy.
site/app/abuse/         Abuse and privacy report process. A report is filed by email.
```

The rewriter, meter, guard, jar, and x402 codec are libraries with no listening socket. The HTTP process is the only place that binds a port. Tests of those libraries call the functions. Tests of the proxy start the server binary.

Product feedback is stored in the shared ledger. `api_http.cpp` handles `POST /v1/feedback` and the MCP transport at `/v1/feedback/mcp` using the same submission validation and transactional rate limit. `dashboard_http.cpp` handles `GET /dashboard/feedback` and CSRF-protected `POST /dashboard/feedback` for saved admins. Keep the browser form, MCP tool schema, and [feedback documentation](site/content/docs/feedback.md) in sync with the API.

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
https://<public-base>/p/<token>/<absolute-target-url>
https://<public-base>/p/<token>/e/<base64url-target-url>
```

`<public-base>` defaults to Wormhole's `--public-origin` (and switches to the session embedder's verified custom proxy base `<scheme>://<host>[<prefix>]` when active). In cleartext mode, the target URL is the absolute `http` or `https` URL, including query. In encoded mode (`/e/<base64url>`), the target URL without fragment is encoded with unpadded RFC 4648 §5 base64url so target hostnames do not appear in cleartext and reverse-proxy rewrites do not collapse `://` or alter query strings (any extra `?query` appended by HTML `<form method="GET">` is merged onto the decoded target). Preserve the fragment on the outer proxy URL in both modes. Protocol-relative URLs (`//host/path`) take the target document's scheme.

Leave these URLs unchanged: `data:`, `blob:`, `javascript:`, `mailto:`, and fragment-only links (`#id`).

## Address guard

Run this before every upstream connection, including every redirect target the server is about to hand back to the iframe.

- Allow scheme `http` and `https` only.
- Resolve the host and test every returned address, returning the validated public addresses so the upstream dialer connects directly to the pinned IPs without re-resolving DNS (preventing DNS rebinding TOCTOU).
- Refuse loopback, link-local, private, and unspecified addresses, including `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`, and `::`.
- Refuse a literal address in those ranges when the URL has no name to resolve.
- A failure here returns a short error page and does not open a socket to that address.

## Proxy request

A proxied resource is `GET` or `POST` (and the other ordinary methods) at `/p/<token>/<target-url>`.

Handle it in this order:

2. Handle it in this order:
   1. Decode the token. A missing or expired token returns a session error page. Do not fetch.
   2. Load the end user and the embedder. If the user's remaining bytes are 0, HTTP 403 byte limit, no fetch. If the embedder balance is 0 and unlimited is off and no active Operator Trial is running (or the trial expired/exhausted), same refusal. If unlimited is on, the embedder balance does not block. A user at 0 is still refused when the embedder is unlimited. Leave HTTP 402 for `POST /v1/topup` only.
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

The jar survives across browse sessions for that same end user, because usage and login state on the target site belong to the user, not to one iframe token. Delete expired cookies when they are read. Cookies are stored in the shared store (`server/src/store/` `cookies` table, supporting both local SQLite WAL with a 5000 ms busy timeout and atomic `BEGIN IMMEDIATE` transactions, and hosted PostgreSQL) rather than per-process `*.jar` files. Cookie parsing and header formatting remain in `server/src/jar/` with no sockets or database dependencies. The legacy `--jar` CLI flag is accepted as a deprecated no-op so existing launch scripts do not break.

## Trusted forwarded headers (`--trust-proxy`)

Implement trusted proxy matching and forwarded-header resolution in `server/src/proxy/forwarded.hpp` / `forwarded.cpp` with no listening socket so it can be unit-tested directly.

- `--trust-proxy <cidr-or-ip[,...]>` is repeatable and accepts IPv4 addresses/CIDRs and IPv6 addresses/CIDRs. Invalid entries fail startup. When omitted, no peer is trusted.
- Capture the direct socket peer IP on `accept()` (normalizing IPv4-mapped IPv6 `::ffff:a.b.c.d` so IPv4 CIDRs match dual-stack sockets).
- When the direct peer does NOT match `--trust-proxy`, ignore and strip `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `Forwarded` from incoming request headers; keep `client_ip = peer_ip` and `effective_origin = --public-origin`.
- When the direct peer matches `--trust-proxy`:
  - Resolve `client_ip` by walking `X-Forwarded-For` from right to left past trusted proxy hops to the rightmost untrusted valid IP (preventing client-prepended spoofing while supporting multi-hop trusted proxy chains).
  - Validate `X-Forwarded-Proto` (`http` or `https`, rightmost non-empty token) and `X-Forwarded-Host` (strict RFC `host[:port]`, rightmost non-empty token, normalizing default ports `:80`/`:443`). Reject malformed `Host` or trusted `X-Forwarded-Proto` / `X-Forwarded-Host` values with HTTP 400.
  - Derive the per-request effective public origin (`<proto>://<host>`) and use it for `/backend.js`, HTML/CSS rewriting, redirect `Location` headers, `/v1/sessions` `iframeUrl`, `/dashboard/demo/session` `proxyBase`, Google OAuth `redirect_uri`, `Secure` cookie attributes, and dashboard CORS/POST `Origin` validation (auto-deriving the sibling dashboard origin when `--dashboard-origin` is not explicitly fixed).

## Custom-domain serving

Implement pure custom-domain input validation and normalization in `server/src/proxy/custom_domain.hpp` / `custom_domain.cpp` (no sockets) and DNS TXT / HTTP challenge checks in `server/src/http/domain_verify.hpp` / `domain_verify.cpp`.

- Store optional per-embedder custom-domain columns on `embedders` in `server/src/store/` (SQLite WAL and PostgreSQL): `custom_domain_mode` (`""`, `"path_rewrite"`, or `"subdomain"`), `custom_domain_scheme` (`"https"` or `"http"`), `custom_domain_host`, `custom_domain_prefix` (empty or `/segment` without trailing slash; required for `path_rewrite` and rejected on reserved routes), `custom_domain_verified`, `custom_domain_verify_token` (`whv_` + 128-bit random hex), and `custom_domain_encode_targets`. Reject hosts that collide with Wormhole's primary or dashboard origin, IP literals, single-label hosts, or hosts already verified by another embedder (`409`).
- Expose `POST /dashboard/domain` (save/clear) and `POST /dashboard/domain/verify` (DNS TXT `_wormhole-verify.<host>` or HTTP `/.well-known/wormhole-verify.txt`, supporting `--verify-dns-file` and `--verify-http-origin` overrides in tests) with CSRF + strict dashboard CORS + HTML form fallback, and surface the configuration and trade-off warnings in both `site/app/dashboard` and self-hosted `/dashboard/`.
- In `POST /v1/sessions`, emit `iframeUrl` under the embedder's verified custom proxy base (`<public_base>/frame/?token=<token>[&enc=1]`). In `web/frame/frame.js` and `web/url.js`, derive the active proxy base from `location.origin` + path prefix before `/frame` and encode targets when `&enc=1` is present.
- Enforce host isolation in `main.cpp` and `proxy::Service`:
  - Custom domains may serve ONLY the iframe shell (`/frame/*`, `/url.js`, `/backend.js`, `/remote-client.js`, with or without the embedder's path prefix), v1 proxy routes (`/p/*`), v2 byte-tunnel routes (`/t/*`), and Remote Chromium routes (`/r/*`). Reject `/dashboard*`, `/admin*`, `/auth/*`, `/v1/*`, `/internal/*`, and all other non-frame/proxy paths on custom domains with HTTP `403`.
  - On `/p/<token>/*` and `/frame/?token=<token>`, validate the incoming `Host` (or trusted `X-Forwarded-Host`) against the session embedder's expected host (its verified `custom_domain_host` when active, else Wormhole's primary origin host). Reject mismatched hosts with HTTP `403` before any upstream fetch or billing.
  - Keep incoming `Cookie` and `Authorization` headers stripped before every upstream fetch even under same-domain path rewrites.
- Expose `GET /internal/tls-check?domain=<host>` for Caddy `on_demand_tls` (`ask`): allow only direct loopback peers (with no forwarded headers) or callers presenting `--tls-check-token`, returning `200` only for Wormhole's primary host or a verified `subdomain`-mode host in the ledger, and `403` otherwise.

## Egress IP rotation & TLS/HTTP2 transport

Implement JSON config loading in `server/src/http/config.hpp` / `config.cpp`, pool management and cooldown tracking in `server/src/http/egress.hpp` / `egress.cpp`, pure C++20 RFC 9113/7541 HTTP/2 + HPACK in `server/src/http/h2.*`, pure C++20 RFC 1951/1952 inflate decompression in `server/src/http/inflate.*`, and outbound source binding / peer tunneling / TLS session caching in `server/src/http/upstream.cpp`, keeping `<WormholeFrame>`, the HTML/CSS rewriter, and the SSRF address guard unchanged:

- Support `--config <file.json>` (`ServerConfig`) alongside CLI flags (`--egress-ip`, `--egress-peer`, `--egress-peer-file`, `--egress-policy`, `--egress-cooldown`, `--egress-max-failures`, `--egress-freebind`, `--tls-profile`, `--no-http2`) and optional in-process C++20 `egress.peerFeed` periodic sync + `probe_egress_peer` checks. Fail startup atomically on invalid specs.
- Run `guard::check_url_with_addresses` on every target and redirect hop first and pin the validated public IPs before selecting from `EgressPool` (passing `UpstreamCall::session_key` and `UpstreamCall::target_host` from `proxy::Service`).
- Match IPv4/IPv6 address families between the pinned destination IPs and local egress source addresses (`bind()` with `IP_BIND_ADDRESS_NO_PORT` and optional `IP_FREEBIND`/`IPV6_FREEBIND` before `connect()`), falling back safely to the OS default route when a pool contains no entry matching the target's address family.
- Support HTTP forward requests, HTTPS TLS-wrapped `CONNECT` tunnels, and `socks5://` / `socks5h://` (RFC 1928 + RFC 1929 auth) tunnels through `--egress-peer` entries (never leaking `Proxy-Authorization` to the upstream origin).
- Record bind/connect errors globally (immediately cooling down unbindable local addresses) and upstream/peer `429` responses scoped to `target_host` (honoring `Retry-After`), failing over across healthy candidates and falling back to earliest-expiring cooling candidates when all compatible entries are in cooldown.
- Configure OpenSSL with a browser-aligned TLS 1.2/1.3 profile (`--tls-profile browser`, OCSP stapling, ALPN `h2,http/1.1`, per-origin `SSL_SESSION` resumption cache), speak HTTP/2 when ALPN selects `h2`, decompress `gzip`/`deflate` responses while billing compressed wire bytes, and forward safe browser headers (`Sec-CH-UA*`, `Sec-Fetch-*`, `Upgrade-Insecure-Requests`, unwrapped target `Referer`).

## v2 Encrypted Byte Tunnel Transport

Implement raw TCP target checking in `server/src/guard/` (`guard::check_host_port_with_addresses`), socket-free path parsing and RFC 6455 WebSocket handshake/framing in `server/src/proxy/tunnel.hpp` / `tunnel.cpp`, tunnel session/budget/SSRF/inflight authorization and atomic byte metering on `proxy::Service` (`authorize_tunnel` / `record_tunnel_bytes`), raw TCP egress dialing in `server/src/http/upstream.cpp` (`dial_tunnel_upstream`), and full-duplex non-blocking bidirectional byte relay in `server/src/http/tunnel_http.hpp` / `tunnel_http.cpp`:

- Mount `GET /t/<token>/<host:port>` and `GET /t/<token>/e/<base64url>` (also under verified custom-domain prefixes, keeping `/tunnel.js` allowed alongside `/url.js` and `/frame/*`). `POST /v1/sessions` returns `tunnelUrl` alongside `iframeUrl`.
- Enforce the exact pre-connect order before opening an upstream socket: parse target -> require `GET` (`405`) and valid RFC 6455 upgrade headers (`426`) -> authenticate browse token (`401`) -> verify session-to-host isolation (`403`) -> check user & embedder byte budgets respecting `unlimited` and saved `admins` (`403 BYTE_LIMIT`) -> refuse a destination hostname equal to the effective public origin, the dashboard origin, or the session custom-domain host (`403 ADDRESS_REFUSED`, no dial) -> run `guard::check_host_port_with_addresses` refusing private/loopback/link-local/unspecified targets and pinning public IPs (`403 ADDRESS_REFUSED`; allow `--fixture-upstream` only for allowlisted test hosts) -> acquire a per-session in-flight slot shared with v1 (`503 BUSY`). The v2 rewriter and Service Worker collapse nested `/frame/v2` URLs and fetch the proxy origin directly so a second HTML rewrite does not open a tunnel to Wormhole itself.
- Dial the pinned public IPs through `EgressPool` (local IPv4/IPv6/subnet source binding, `socks5[h]://`, or `http[s]://` `CONNECT`) without terminating target TLS or reading headers/cookies/bodies.
- Upgrade with `101 Switching Protocols` (`Sec-WebSocket-Protocol: wormhole-tunnel-v2` when offered) and relay raw binary WebSocket frames (`opcode 0x2` + continuations; reject text frames with `1003` and unmasked client frames with `1002`) bidirectionally using non-blocking `poll()`/`WSAPoll()` with bounded backpressure buffers.
- Meter total raw tunneled payload bytes (upstream + downstream ciphertext, excluding WebSocket frame overhead), flushing periodically and on close via `store::Db::apply_bytes`, capping upstream reads to remaining budget so depleted sessions cleanly receive WebSocket Close `1008` (`byte limit`) and floor at `0`.
- Keep the browser-side transport seam in `web/tunnel.js` (`WormholeTunnelStream`, `WormholeTransport`, `attachTunnelBridge`) and `web/url.js` (`buildTunnelUrl`, `normalizeTunnelTarget`), wired into `web/frame/frame.js` without changing `<WormholeFrame sessionUrl>` or breaking v1 HTTP fetch/rewrite mode.

## v2 Browser-Side TLS, HTTP/1.1 Client, and Cookie Jar

Keep all v2 client modules in plain browser-compatible ESM under `web/` using standard Web APIs (`crypto.subtle`, `crypto.getRandomValues`, `DecompressionStream`, `TextEncoder`/`TextDecoder`, `URL`, `WebSocket`) with no Node-only runtime dependencies and no third-party proxy code:

- `web/x509.js` & `web/ca-roots.pem`: ASN.1/DER parser, PEM-to-DER decoder (`parsePemCertificates`), X.509v3 certificate parser (`parseX509Certificate`), RFC 6125/9525 SAN/CN hostname & IP matching (`verifyHostname`), validity-window and BasicConstraints/KeyUsage checks, default Mozilla NSS root CA bundle (`web/ca-roots.pem`, loaded via `initDefaultTrustedCerts()` when `trustedCerts` is omitted), and WebCrypto chain signature verification (`verifyCertificateChain` for ECDSA P-256/P-384/P-521, RSASSA-PKCS1-v1_5, RSASSA-PSS, and Ed25519).
- `web/tls.js`: `WormholeTlsStream` and `connectTls` implementing TLS 1.3 (RFC 8446, AES-128-GCM-SHA256 / AES-256-GCM-SHA384, X25519 / P-256 / P-384, HelloRetryRequest, KeyUpdate, downgrade sentinel check) and TLS 1.2 (RFC 5246, ECDHE-ECDSA / ECDHE-RSA + AES-128/256-GCM, Extended Master Secret, RFC 5746 renegotiation_info) on top of `WormholeTunnelStream`, sending SNI for DNS hosts, verifying `CertificateVerify`/`ServerKeyExchange` and the certificate chain, sending `close_notify` on close, and surfacing `WormholeByteLimitError` (`code: "BYTE_LIMIT"`, `closeCode: 1008`) on tunnel budget exhaustion.
- `web/cookie-jar.js`: `WormholeCookieJar` implementing RFC 6265 `Set-Cookie` parsing and `Cookie` header selection (`Domain`, `Path`, `Expires`, `Max-Age`, `Secure`, `__Secure-`/`__Host-` prefixes, `HttpOnly`, `SameSite`, expired-cookie pruning on read, and optional `Storage` persistence) strictly inside the visitor's browser.
- `web/http-client.js` and `web/h2-client.js`: `WormholeHttpClient` built on `WormholeTransport`, `WormholeTlsStream`, and `WormholeCookieJar`. `https://` offers ALPN `h2,http/1.1` and multiplexes every request for an origin on one HTTP/2 session when the server selects `h2` (2.1.0). Otherwise it uses HTTP/1.1 with keep-alive. `http://` stays HTTP/1.1. Bodies may be `Content-Length`, chunked, or EOF on HTTP/1.1. `gzip` and `deflate` are decompressed. Redirects `301`/`302`/`303`/`307`/`308` support `follow`/`manual`/`error`. Cookies update per hop. A tunnel Close `1008` tears the stream down. TLS application data is sealed and opened in `net-wasm`. `web/net-wasm.js` loads `net-wasm-simd.wasm` when `WebAssembly.validate` accepts WASM SIMD and otherwise loads scalar `net-wasm.wasm` (WebCrypto remains the fallback when neither module is ready).
- Allowlist `/x509.js`, `/ca-roots.pem`, `/tls.js`, `/cookie-jar.js`, `/http-client.js`, `/h2-client.js`, and `/proto-wasm.js` alongside `/tunnel.js` on verified custom domains in `server/src/http/main.cpp`, and expose `window.wormholeCookieJar` and `window.wormholeHttpClient` alongside `window.wormholeTransport` in `web/frame/frame.js`. The classic page bundle loads `/rewriter-wasm.wasm` so dynamic script and HTML rewrites stay in the C++ rewriter.

## v2 Browser-Side Rewriter and Service Worker Runtime

Implement the v2 browser-side HTML/CSS/URL rewriter and Service Worker navigation runtime in plain browser-compatible ESM with zero third-party proxy code and zero Node-only runtime dependencies:

- `web/url.js`: add `V2_PROXY_PREFIX` (`"/frame/v2"`), `buildV2ProxyUrl`, and `parseV2ProxyUrl` supporting both cleartext (`/frame/v2/<token>/<target>`) and unpadded base64url encoded (`/frame/v2/<token>/e/<base64url>`) proxy paths, GET form extra-query merging, collapsed-scheme recovery, and fragment preservation while keeping v1 `buildSessionProxyUrl` and `buildTunnelUrl` unchanged.
- `web/rewriter.js`: mirror `server/src/rewriter/` (`parseDocumentBase`, `resolveReference`, `formatProxyUrl`, `rewriteUrl`, `rewriteCss`, `rewriteHtml`, `rewriteDocument`, `parseContentType`) targeting `/frame/v2/<token>/...` by default (configurable `proxyPrefix` for v1 parity), supporting UTF-8, Windows-1252/ISO-8859-1, and UTF-16LE/BE, HTML URL attributes (`href`, `src`, `action`, `poster`, `cite`, `object[data]`, `formaction`, `background`, `xlink:href`), `srcset`/`imagesrcset`, `<base href>`, `<meta http-equiv="refresh">`, inline `style` + `<style>`, and CSS `url()`/`@import`, while leaving `<script>` bodies and inline event handlers unchanged behind an explicit `rewriteScript` seam.
- `web/frame/sw.js`: export `createV2Runtime` and attach Service Worker `install`/`activate`/`message`/`fetch` handlers when running inside a `ServiceWorkerGlobalScope` (scope `/frame/`), intercepting `/frame/v2/<token>/...` requests, forwarding safe headers + unwrapped `Referer` + request bodies through `WormholeHttpClient` (`redirect: "manual"`) over `WormholeTransport` (`/t/<token>/...`), keeping `Set-Cookie` exclusively in `WormholeCookieJar`, rewriting `3xx` `Location` headers to `/frame/v2/<token>/...`, rewriting HTML/CSS response bodies via `rewriteDocument`, and returning clean `403`/`502` pages on `WormholeByteLimitError` (`1008`) or TLS/HTTP failures.
- `web/frame/frame.js` & `server/src/http/main.cpp`: default `/frame/?token=<token>` to v2 via `buildFrameNavigationUrl` and `ensureV2ServiceWorker` so form submissions and navigations register and initialize `/frame/sw.js` before navigating to `/frame/v2/<token>/...` (falling back cleanly to v1 `/p/<token>/...` when `?transport=v1` / `?mode=v1` is passed or when Service Worker is unavailable without explicit `?transport=v2`), and allowlist `/rewriter.js` and `/frame/sw.js` on verified custom domains in `server/src/http/main.cpp`.

## v2 Browser-Side Script Rewriting and Runtime Instrumentation

Keep delayed navigation of blank popups in the opener's v2 browse session for both native windows and in-page popups. Preserve explicit `noopener` and `noreferrer`. Restore saved session cookies before Service Worker initialization and persist redirect response cookies before returning the redirect.

Implement full browser-side JavaScript rewriting and runtime API virtualization in plain browser-compatible ESM under `web/` with zero third-party proxy code and zero Node-only runtime dependencies:

- `web/js-rewriter.js`: export `rewriteJs(code, options)` and `rewriteImportMap(jsonText, options)`. Tokenize ECMAScript cleanly (strings, comments, hashbangs, nested template literals, regex literals vs division, optional chaining, private fields, bigints) and rewrite:
  - Static ES module `import` / `export ... from` specifiers and `<script type="importmap">` entries via `resolveReference` / `formatProxyUrl` (leaving `data:`, `blob:`, and unmapped bare specifiers intact).
  - Dynamic `import(spec, opts)` -> `import(__wh$.importUrl(spec, baseUrl), opts)`, `import.meta.url` -> `__wh$.metaUrl(import.meta.url)`, and `import.meta.resolve(...)` -> `__wh$.metaResolve(import.meta, ...)`.
  - Direct `eval(code)` -> `eval(__wh$.rewriteEval(code, baseUrl, isModule))` (preserving local scope).
  - Scope-safe `location` reads/assignments/member accesses/destructuring (`location`, `window.location`, `document.location`, `self.location`, `globalThis.location`, `obj["location"]`, `const { location } = expr`) and `top` / `parent` frame-isolation traps, skipping declarations, property names after `.`/`?.`, object literal keys, and labels.
  - Inline event handler bodies (`inlineEvent: true`) cleanly.
- `web/js-runtime.js` & `web/runtime-bundle.js`: implement `installWormholeRuntime(global, config)` / `createWormholeRuntime(config)` and deterministic classic-script bundling (`buildClassicRuntimeBundle`) from the ESM sources (`url.js`, `rewriter.js`, `js-rewriter.js`, `js-runtime.js`) with zero duplicated logic:
  - Virtual `WormholeLocation` (`href`, `origin`, `protocol`, `host`, `hostname`, `port`, `pathname`, `search`, `hash`, `assign`, `replace`, `reload`, `toString`) navigating within `/frame/v2/<token>/...`.
  - Synchronous `document.cookie` getter/setter seeded from non-`HttpOnly` `WormholeCookieJar` entries and synced back to the Service Worker via `wormhole:v2-cookie-set`, plus `document.URL`, `document.documentURI`, `document.baseURI`, `document.referrer`, and `document.domain`.
  - Network/navigation/storage hooks: `fetch` + `Request` + `Response.prototype.url`, `XMLHttpRequest.prototype.open` + `responseURL`, `navigator.sendBeacon`, `EventSource`, `Worker` / `SharedWorker` / `importScripts`, guarded `navigator.serviceWorker.register`, `window.open`, `history.pushState`/`replaceState`, `Window.prototype.postMessage` / `MessageEvent.prototype.origin`, `Function` / indirect `eval` / string `setTimeout` & `setInterval`, DOM URL/HTML setters (`setAttribute`/`getAttribute`, `innerHTML`/`outerHTML`/`insertAdjacentHTML`, `DOMParser`, `document.write`/`writeln`, `Range.createContextualFragment`, element URL/origin properties, `CSSStyleDeclaration`, SRI `integrity` stripping), and target-origin-scoped `localStorage`/`sessionStorage`.
  - Keep native view transitions and animations intact. Work around Chromium issue 588510068 by temporarily setting the root `scrollbar-width` to `none` for overlapping native document or element transitions in framed Chromium 152–160 documents with a classic viewport scrollbar. Restore the inline value and priority after the last transition settles. The demo's **Open in browser tab** option uses the same session with a top-level bootstrap and without iframe bridge messaging.
  - Contain scrolling inside embedded frames (`isEmbeddedInHostFrame`): apply `overscroll-behavior: contain` to `:root` (plus `web/frame/frame.css`, `site/app/globals.css`, and `site/app/demo/page.tsx`), override `Element.prototype.scrollIntoView` / `scrollIntoViewIfNeeded` and `HTMLElement` / `SVGElement` / `Element.prototype.focus` (with `preventScroll: true`) to scroll only scroll containers up to the top-most proxied frame, and intercept same-document `#fragment` clicks, `WormholeLocation` same-document hash updates, and fragment `popstate` transitions so they scroll the embedded browser without scrolling the embedding host.
- `web/rewriter.js`, `web/frame/sw.js`, and `server/src/http/main.cpp`:
  - In `web/rewriter.js`, restrict `rewriteScript` to JS/module `<script>` tags, rewrite `<script type="importmap">`, strip `integrity` attributes and `<meta http-equiv="Content-Security-Policy">` when `rewriteScript` is enabled, rewrite `on*` event handler attributes and `javascript:` URLs, and inject optional `bootstrapHtml` at the start of `<head>` / document.
  - In `web/frame/sw.js`, wire `rewriteJs` by default in `createV2Runtime`, serve `/frame/v2-runtime.js` synchronously using `buildClassicRuntimeBundle`, inject the config + runtime `<script>` tags + non-`HttpOnly` cookie snapshot into HTML responses, instrument classic/module Worker scripts, and handle `wormhole:v2-cookie-set` messages to update `WormholeCookieJar`.
  - Allowlist `/js-rewriter.js`, `/js-runtime.js`, and `/runtime-bundle.js` on verified custom domains in `server/src/http/main.cpp`.

## Google Accounts from the live iframe (2.2.26 / 2.3.0)

- Handle interactive `accounts.google.com` (and configured `--remote-chromium-origin` hosts) navigation in the frame shell, v2 Service Worker, and popup runtime. When `GET /r/<token>/capabilities` reports `enabled: true`, document navigations and `window.open` popups to a configured remote origin redirect (`303`) locally to `<proxyBase>/frame/?token=<token>[&bridge=1][&enc=1]#remote=<encoded-target>` instead of opening an external tab. When `enabled: false`, preserve the `#google=<encoded-target>` external-tab handoff behavior. The v1 fallback sends document requests back to the shell after the session and host checks. Keep the anonymous fixture locked. Leave ordinary Google Search and non-document resources alone.
- For the `#google=` fallback: on a Google `/v3/signin/rejected` URL, discard the failed flow parameters and start at `https://accounts.google.com/`. Only accept HTTPS on the exact Google Accounts origin without userinfo. Reject malformed handoff fragments. Use a local 303 for document requests so POST bodies are dropped.
- Present a user-activated link to the real HTTPS Google origin when Remote Chromium is disabled. Validate the destination again in the shell, preserve the original OAuth query, and keep it out of parent messages. Use a local URL fragment when carrying the destination to the shell. Do not forward form bodies, Wormhole tokens or referrers to Google, rewrite Google's login document, or import browser cookies. Keep dashboard OAuth and `<WormholeFrame sessionUrl title>` unchanged.
- Wait for the v2 cookie store on navigations and redirects with `Set-Cookie`. Check that a fixture app's own session cookie survives an immediate worker restart after an HTTP 200 callback, stays out of JavaScript when `HttpOnly` is set, and stays scoped to that app.
- Exercise address entry, automatic navigation, popups, redirects, encoded targets, custom prefixes and invalid destinations. Check the real Google sign-in screen from the local demo without entering credentials. Use a controlled fixture for callback and cookie tests.
- From 2.2.22, keep Chrome alignment and runtime stealth across `web/tls.js` (RFC 8701 GREASE, extensions, 512-byte ClientHello padding), `web/h2-client.js` (Chrome SETTINGS/WINDOW_UPDATE/`:method`, `:authority`, `:scheme`, `:path` order), `web/frame/sw.js` (`Sec-CH-UA*` + `Accept-CH` persistence, `Upgrade-Insecure-Requests`), `web/js-rewriter.js` + `server/src/wasm_rewriter/js_rewriter.cpp` (dynamic computed member trapping via `getProp`/`getPropOpt`/`setProp`/`addProp`/`callProp`/`callPropOpt`/`callPropMaybe`/`callPropOptMaybe`), and `web/js-runtime.js` (`Function.prototype.toString` masking, `TrustedScript` eval, `PerformanceEntry`/`Error.stack` scrubbing, and bootstrap DOM/global cleanup).

## Hybrid Remote Chromium (2.3.0)

Implement on-demand Remote Chromium streaming behind `<WormholeFrame sessionUrl title>` while keeping ordinary browsing on the cheap v2 encrypted byte tunnel (`/t/<token>/...`, `/t/<token>/mux`):

- **Config (`server/src/http/config.hpp/.cpp`, `server/src/http/main.cpp`):** Add `RemoteChromiumConfig` (`enabled = false`, `binary_path` via `--remote-chromium-bin` / `WORMHOLE_REMOTE_CHROMIUM_BIN`, `cdp_url` via `--remote-chromium-cdp-url`, `origins = {"accounts.google.com"}` via `--remote-chromium-origin`, `stay_origins = {"accounts.google.com", "myaccount.google.com", "mail.google.com", "drive.google.com", "docs.google.com", "calendar.google.com"}` via `--remote-chromium-stay-origin`, `max_sessions = 8` via `--remote-chromium-max-sessions`, `idle_seconds = 120` via `--remote-chromium-idle-seconds`, `max_width = 1920`, `max_height = 1080`, `fps = 20` via `--remote-chromium-fps`, `jpeg_quality = 75`, `headless = true` / `--no-remote-chromium-headless`, `extra_args` via `--remote-chromium-arg`, plus JSON `"remoteChromium"` object in `--config`). Expose `"remoteChromium": bool` on `GET /status`, route `/r/<token>/capabilities` and `/r/<token>/ws` (including custom-domain prefixes), allowlist `/remote-client.js` in `is_custom_domain_static_path`, and clean up active sessions on shutdown/drain.
- **Socket-free protocol & policy (`server/src/proxy/remote_browser.hpp/.cpp`, `server/src/proxy/proxy.hpp/.cpp`):**
  - Define `k_remote_subprotocol = "wormhole-remote-v1"`, route parsers (`parse_remote_ws_target`, `parse_remote_capabilities_target`), 12-byte big-endian binary frame codec (`['W','H', 0x01, format(1=jpeg,2=png,3=webp), u32 frame_id, u16 width, u16 height]` + payload via `encode_remote_frame`/`decode_remote_frame`), `RemoteCookie` sanitization (`sanitize_cookies_for_hydration`, `sanitize_cookies_for_export`, `sanitize_cookies_for_export_for_target`), `is_remote_stay_host`, `is_google_auth_or_app_cookie_domain`, and `should_handoff_to_v2`.
  - Add `proxy::Service::authorize_remote_browser` (enforcing token auth `401`, custom-domain host isolation `403`, anonymous `--demo` fixture lock `403`, budget/trial/unlimited/admin/free-demo checks `403`/`429`, and WebSocket subprotocol `"wormhole-remote-v1"` / `426`) and `proxy::Service::record_remote_bytes` (atomic `db_.apply_bytes` + `free_demo` quota debit).
- **Per-session loopback egress proxy (`server/src/http/remote_egress_proxy.hpp/.cpp`):** Listen on `127.0.0.1:0` (ephemeral port) for HTTP and HTTPS `CONNECT`. Enforce self-origin refusal, run `guard::check_host_port_with_addresses` (supporting `--fixture-upstream` for allowlisted test hosts), dial via `EgressPool` / `dial_tunnel_upstream`, relay bytes bidirectionally, and meter every upstream/downstream byte via `Service::record_remote_bytes`, closing active tunnels and triggering session byte-limit teardown when remaining budget reaches `0`.
- **Chromium supervisor & CDP client (`server/src/http/remote_chromium.hpp/.cpp`, `server/src/http/remote_http.hpp/.cpp`):**
  - Enforce `max_sessions`, `idle_seconds`, and per-session temporary `--user-data-dir` isolation with guaranteed recursive cleanup on close/idle/shutdown.
  - Launch Chromium/Chrome/Edge (or attach to `cdp_url`) with `--headless=new`, `--remote-debugging-port=0`, `--user-data-dir=<temp>`, `--proxy-server=http://127.0.0.1:<egress_proxy_port>`, `--proxy-bypass-list=""`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, `--no-first-run`, `--no-default-browser-check`, `--disable-blink-features=AutomationControlled`, `--window-size=1280,800`, `--disable-sync`, `--disable-background-networking`, `--mute-audio`, `--disable-dev-shm-usage`, and `extra_args`. In hardened Linux containers without user namespaces, pass `--no-sandbox` via `--remote-chromium-arg` alongside seccomp/namespace isolation and cgroup memory/CPU caps.
  - Implement an in-process C++20 RFC 6455 CDP client: hydrate `Network.setCookies`, configure `Emulation.setDeviceMetricsOverride` (with desktop `screenWidth`/`screenHeight` >= `1920x1080`), query `Browser.getVersion` in headless mode to override `HeadlessChrome/` with `Chrome/` via `Emulation.setUserAgentOverride` and `userAgentMetadata` before sending the initial `Page.navigate`, run `Page.enable`, `Network.enable`, `Page.startScreencast` (`everyNthFrame: 1`, pipelining `Page.screencastFrameAck` without blocking on visitor paint RTT, enforcing `opts.fps` `1..60` via server-side `frame_interval` pacing and clamped `poll`/`WSAPoll` timeouts, bounding slow clients at `6` unacked frames / `512 KiB` outbound queue with single-slot `pending_frame` coalescing, and processing client `ack` cumulatively for `<= frameId`), dispatch `Input.dispatchMouseEvent` / wheel / `Input.dispatchKeyEvent` / `Input.insertText`, handle `ack` / `resize` (skipping no-ops) / `navigate` / `back` / `forward` / `reload` / `handoff_request`, stream `WH\x01` binary frames and `ready` / `nav` / `handoff` / `error` JSON messages on `GET /r/<token>/ws`, meter streamed frames/messages, and close with `1008` (`byte limit`) on exhaustion. On `handoff`, call `Network.getAllCookies` and run `sanitize_cookies_for_export_for_target` (stripping all Google auth/app cookies for non-Google targets, and preserving `.google.com`/`.youtube.com` session cookies while still excluding `accounts.google.*`/`accounts.youtube.com` login-endpoint host cookies for Google/YouTube targets).
- **Browser viewport & two-way v2 handoff (`web/remote-client.js`, `web/url.js`, `web/frame/*`, `web/js-runtime.js`):**
  - `web/remote-client.js` (`WormholeRemoteClient`, `parseRemoteFramePacket`) connects `/r/<token>/ws` (`wormhole-remote-v1`, accepting a `cookiesPromise` so the WebSocket handshake runs in parallel with cookie export), coalesces incoming `WH\x01` frames to the latest pending packet while a decode/draw is in flight (resizing `<canvas id="remote-canvas">` right before `drawImage` on an `{ alpha: false }` 2D context), throttles/coalesces `mousemove` (`16ms` leading+trailing, flushed before `mousedown`/`mouseup`/`wheel`) and debounces `ResizeObserver` (`80ms` leading+trailing), forwards mouse/wheel/keyboard/paste/resize/navigation events, and handles `handoff` and close `1008`.
  - `web/frame/sw.js` caches `/r/<token>/capabilities`, adds `wormhole:v2-cookies-export` and `wormhole:v2-cookies-import` (awaiting persistence before replying), and redirects matching remote origins to `#remote=<encoded-target>` when enabled (or `#google=` when disabled). `web/frame/frame.js` activates `#remote-viewport` for `#remote=`, `?mode=remote`, `?transport=remote`, or `#google=` when `capabilities.enabled` is true, overlaps `/r/<token>/ws` connection with non-blocking Service Worker readiness (`ensureV2ServiceWorker` fast-path when a controller is already active) and `wormhole:v2-cookies-export`, preserves `bridge=1` postMessage sync, and on `handoff` imports returned cookies back into `WormholeCookieJar` before navigating cleanly into `/frame/v2/<token>/...` (or `/p/<token>/...` if `?transport=v1`). Keep `<WormholeFrame sessionUrl title>` unchanged.

## v2 Proxied WebSockets

Implement browser-side proxied `ws://` and `wss://` WebSocket support in plain browser-compatible ESM under `web/` with zero third-party proxy code and zero Node-only runtime dependencies:

- `web/ws-client.js`: implement `WormholeWebSocket`, `WormholeWebSocketError`, `connectWebSocket`, `computeWebSocketAccept`, `encodeWebSocketFrame`, and `WebSocketFrameDecoder` on top of `WormholeTransport` (`/t/<token>/<host:port>` and `/t/<token>/e/<base64url>`), `WormholeTlsStream` (for `wss://` with SNI, ALPN `["http/1.1"]`, and X.509 chain/hostname verification), and `WormholeCookieJar` / cookie callbacks. Enforce WHATWG URL/subprotocol validation, RFC 6455 HTTP/1.1 `Upgrade: websocket` handshake checks (`101`, `Sec-WebSocket-Accept`, `Sec-WebSocket-Protocol`, `Set-Cookie`), serialized masked client frames, unmasked server frame decoding (text, binary `blob`/`arraybuffer`, continuation fragments, automatic ping->pong, close handshake, UTF-8 validation `1007`, protocol error `1002`), and clean `1008` byte-limit teardown.
- `web/js-runtime.js`, `web/frame/sw.js`, `web/frame/frame.js`, and `server/src/http/main.cpp`:
  - In `web/js-runtime.js`, capture `OrigWebSocket`, `OrigMessageChannel`, and `ServiceWorker.prototype.postMessage` before patching, and replace `global.WebSocket` with a spec-compliant `WrappedWebSocket` supporting Window and Worker contexts, relative/`http`/`https`/`ws`/`wss` URL resolution against `runtime.baseUrl`, subprotocol validation, lazy dynamic import of `${proxyBase}/ws-client.js` (or injected `webSocketConnect` / `WebSocketClient`), Service Worker handshake lookup (`wormhole:v2-ws-handshake-init` for `HttpOnly` cookies, `trustedCerts`, `rejectUnauthorized`, `userAgent`, and `encodeTarget` with clean fallback when SW is unavailable), and `101` `Set-Cookie` synchronization (`wormhole:v2-cookie-set`).
  - In `web/frame/sw.js`, handle `wormhole:v2-ws-handshake-init` in `handleMessage` and reply via `MessageChannel` port in the SW `message` listener.
  - Expose `WormholeWebSocket` in `web/frame/frame.js` and allowlist `/ws-client.js` in `is_custom_domain_static_path` in `server/src/http/main.cpp`.

## Engine cache and multiplexed tunnel (2.2.0)

Cache Wormhole's engine files in the service worker and carry every v2 upstream connection for one browse token on one WebSocket.

- From 2.2.7, run `node scripts/build-runtime.mjs` after changing the classic runtime sources or linker. It uses `buildClassicRuntimeBundle` and the minifier in the locked site dependencies (`npm ci --prefix site`). Commit `web/frame/v2-runtime.js` and verify it with `node scripts/build-runtime.mjs --check`. The server serves it with the same ETag policy as WASM, including on custom domains. No production Node process is required.
- Keep the fixture and automatic navigation free of the interactive shell's `web/frame/clients.js` imports. Initialize networking in the worker with the versioned cache loader and load only the selected network WASM variant unless it fails. Retire sent mux buffers and close finished message ports. Run the browser and retained-buffer benchmarks in `bench/v2-client/` when changing these paths.
- From 2.2.9, preload the classic runtime on rewritten navigations and keep its blocking script tag ahead of target scripts. Leave the frame URL codec independent of the WASM loader. Start default root loading alongside verified HTTPS connections that need it. The HTTP build links zlib for gzip variants of static engine assets. Keep cache validators specific to the selected representation and vary on `Accept-Encoding`.
- From 2.2.11, initialize the page-local rewriter on its first dynamic HTML, CSS, import map or script rewrite. Use the captured browser fetch and keep the synchronous JavaScript fallback while it loads. The worker still initializes its own rewriter before rewriting incoming content and reuses its engine cache handle.
- Service worker cache name `wormhole-engine-<version>` uses the `GET /status` version baked into `/frame/sw.js` when the process serves it (`{{WORMHOLE_VERSION}}`). `rewriter-wasm.wasm`, `net-wasm.wasm`, `net-wasm-simd.wasm`, `proto-wasm.wasm`, and `/frame/v2-runtime.js` are answered from that cache, including a custom-domain prefix. Paths under `/frame/v2/<token>/` stay upstream fetches. Activating a new version deletes other `wormhole-engine-*` caches.
- The C++ static handler sends a SHA-256 ETag and `Cache-Control: no-cache` for those wasm files, and `304` when `If-None-Match` matches. Target-site HTML, CSS, and JS stay uncached.
- `<WormholeFrame>` keeps `sessionUrl` and `title` only. The iframe document loads the frame that owns the cache.
- `GET /t/<token>/mux` with `Sec-WebSocket-Protocol: wormhole-tunnel-mux-v1` is the shared socket. The socket-free record codec lives in `server/src/proxy/tunnel.*`. `proxy::Service::authorize_mux` checks the session before the upgrade and returns 403 when the session is already out of bytes. `authorize_mux_stream` runs the address guard, budget check, and in-flight slot for each open, then `server/src/http/tunnel_mux.cpp` dials. Records are one binary WebSocket frame: type, big-endian u32 stream id, payload. Types are open, open-ok, open-err, data, window, close, and reset. Each direction has a 256 KiB credit window and data frames are at most 64 KiB. Only data bytes are metered. One stream's reset, including byte-limit code 1008, leaves the socket up. The socket closes after 60 seconds with no streams.
- Keep mux authorization and slot acquisition on the relay thread. Run authorized upstream dials concurrently in `server/src/http/tunnel_mux.cpp` with a process-wide limit of 128 concurrent dials. Wake the relay on completion, retain the slot through cancellation, and match replies by stream ID. Test blocked handshakes against a loopback CONNECT peer.
- `web/mux.js` is the browser session. The service worker's `WormholeTransport` uses it for fetches. A page or dedicated worker opens its stream with `wormhole:v2-mux-open` on a `MessageChannel`. A shared worker, a test, or any run without a service worker still uses `/t/<token>/<host:port>` and `/t/<token>/e/<base64url>`. Custom domains allow `/mux.js`. v1 `/p/` and the dashboard and API stay ordinary HTTP.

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
- Check that the EIP-712 `TransferWithAuthorization` (ERC-3009) secp256k1 signature recovers `authorization.from` and authorizes this quoted `amount` to this `payTo`, on this `network` and `asset`, within `validAfter <= now < validBefore`, and that the nonce has not been used in `server/src/store/` (`x402_nonces`).
- A failed check, a wrong amount, a wrong payee, wrong network/asset, expired authorization, or a replayed nonce returns HTTP 402 and credits nothing.
- On success, atomically reserve the single-use nonce and credit `amount * bytesPerUnit` bytes, then settle. If settle fails, atomically roll the credit and pending nonce back and return HTTP 402.
- On full success, mark the nonce settled and respond 200 with base64 `PAYMENT-RESPONSE` and `"success": true`.

The dev facilitator lives in-process (`x402::InProcessDevFacilitator`) and performs full cryptographic Keccak-256 + EIP-712 + OpenSSL secp256k1 `ecrecover` verification. A stub that always returns success is a broken facilitator. The default network is `eip155:84532`. Asset, payee, operator/overage amounts, `bytesPerUnit`, and trial allowance (`--trial-duration-seconds`, `--trial-bytes`, `--trial-media-blocked` / `--no-trial-media-blocked`) are config via CLI (`--x402-*`), env (`WORMHOLE_X402_*`), or JSON (`billing` in `--config`). A remote facilitator (`server/src/http/x402_facilitator.*`, configured via `--x402-facilitator-url` / `WORMHOLE_X402_FACILITATOR_URL`) replaces the in-process one through config and uses the same verify-then-credit-then-settle-with-rollback order.

## Operator Trial

- Store per-embedder trial columns (`trial_started_ns`, `trial_remaining_bytes`, `trial_ended`) in `server/src/store/` (SQLite WAL and PostgreSQL).
- `Db::start_embedder_trial` atomically starts a once-per-account trial (`already_used` if `trial_started_ns > 0 || trial_ended`). `Db::expire_embedder_trial_if_needed` persists `trial_ended = 1` once `now >= trial_started_ns + trial_duration_seconds` or `trial_remaining_bytes <= 0`. `Db::apply_bytes` debits `balance` when `balance > 0`, and otherwise debits `trial_remaining_bytes` (flooring at `0` and marking `trial_ended = 1` at `0`) during an active trial. `Db::commit_x402_topup_settlement` marks `trial_ended = 1` on paid settlement without touching trial state on rollback.
- `meter::evaluate_trial` / `meter::may_start_session` evaluate active/expired/exhausted state; `proxy::Service::handle`, `proxy::Service::authorize_tunnel`, `proxy::Service::record_tunnel_bytes`, and `tunnel_http.cpp` enforce the 10-minute / 40 MB cutoff (whichever comes first) and block `audio/*` and `video/*` responses on v1 `/p/*` (`403`) when `trialMediaBlocked` is enabled, while preserving saved admin, `unlimited`, and paid `balance > 0` behavior.
- Expose `POST /dashboard/trial` (dashboard cookie + CSRF, CORS-checked, HTML form fallback) and `embedder.trial` in `GET /dashboard/session` and both dashboard UIs (`server/src/auth/auth.cpp`, `site/lib/dashboard.ts`, `site/components/embedder-dashboard.tsx`).

Store the embedder API secret as a hash. There is no embedder password. The dashboard top-up screen (`site/components/embedder-dashboard.tsx` and self-hosted `/dashboard/`) is the only UI that signs a payment, using the shared top-up handshake helper (`web/dashboard/topup.js` / `web/dashboard/topup.mjs` and `site/lib/x402.ts`). A pure-JS secp256k1 dev signer exists in that helper for local runs so the check can be exercised without a browser wallet. The embed package (`web/embed/`, `web/react/WormholeFrame.*`) never imports that helper or signer.

## Accounts and sessions

- Embedder dashboard sign-in is Google OAuth (`prompt=select_account` so Google always shows the account chooser), not email and a password. A successful login upserts that embedder into the existing one-file SQLite ledger: Google subject (the embedder id), email, and display name when Google sends one. Signing in again updates that row. It does not insert a duplicate subject.
- Admin is a row in the `admins` table of that same SQLite file, a Google subject or an email, not a process flag and not whoever logged in first. Sign-in does not add someone who is not already listed. When a listed person signs in, their Google subject is saved on that list too. A saved admin can grant or revoke admin for another saved embedder. That write does not insert a missing embedder. Only a saved admin can grant and revoke unlimited embed. The signed-in admin page lists the admin list, every saved embedder, and every end user. Other embedders do not see that directory. Unlimited skips only the embedder balance check on the pre-fetch gate. The end user's remaining bytes still refuse the fetch when they are 0. Unlimited does not delete usage counters. `POST /v1/topup` is mounted starting in 1.6.0 (default-on for loopback origins; `--no-topup` to disable).
- Visitors are not accounts and do not get a Wormhole password.
- Signed-in embedders generate or rotate an API secret (`whk_...`, 192-bit random) via `POST /dashboard/secret`. Secrets are stored SHA-256 hashed in SQLite, shown only once on creation/rotation, and surfaced as a 12-character `secretPrefix` thereafter.
- `POST /v1/users` (authenticated via `Authorization: Bearer <secret>` or `X-Wormhole-Secret: <secret>`) creates an end user owned by that embedder (optional `{"remainingBytes": <non-negative int>}`, default `1048576` = 1 MiB) and returns `201` JSON with `Cache-Control: no-store`: `{"id":"usr_...","embedderId":"...","remainingBytes":1048576,"consumedBytes":0}`.
- `POST /v1/sessions` (authenticated via `Authorization: Bearer <secret>` or `X-Wormhole-Secret: <secret>`) takes `{"userId":"usr_...", "ttlSeconds": 3600}` (`ttlSeconds` optional, default 3600s, allowed range `60..86400`), verifies `userId` belongs to the authenticated embedder (`404` otherwise), mints a 256-bit cryptographic browse token stored SHA-256 hashed in SQLite (`unrestricted = 1`), and returns `201` JSON with `Cache-Control: no-store`: `{"token":"...","userId":"...","expiresAt":"YYYY-MM-DDTHH:MM:SSZ","expiresIn":3600,"iframeUrl":"<public_origin>/frame/?token=<token>"}`. Expired `sessions`, `oauth_states`, and `dashboard_sessions` rows are pruned on insert.
- JSON API error responses on `/v1/*` and `/status` (plus Next.js `/api/*` and `/v1/*`) emit structured JSON with `error`, `code`, `message`, `hint`, `status`, and `docs` (keeping `error` backward-compatible). The Next.js site also exposes `/openapi.json`, `/.well-known/api-catalog`, `/api`, `/sitemap.xml`, `/robots.txt`, `/llms.txt` and `/llms-full.txt` (with explicit `When to Use Wormhole` agent guidance), `/agent-instructions.md`, dedicated `/cli` and `/sdk` pages, Schema.org `SoftwareApplication` + `WebAPI` JSON-LD and `<meta name="keywords">` on `/`, full JS-free SSR content on `/dashboard` and `/demo`, and `Accept: text/markdown` content negotiation with `Vary: Accept` (including HTTP 404 Markdown responses) via `site/proxy.ts` and `site/app/api/markdown/route.ts`.
- `POST /dashboard/users` sets remaining bytes on an end user who is already stored. It does not create a user (`404` on missing user). `POST /dashboard/balance` lets a saved admin edit remaining bytes on a stored embedder and does not insert a missing embedder (`404`).
- A browse token is 256 bits from a cryptographic generator, stored SHA-256 hashed, bound to one embedder and one end user, and defaults to a one-hour lifetime.
- Dashboard sessions are separate hashed cookies, not browse tokens.
- Enforcement uses the smaller of the user's remaining cap and the embedder's remaining balance, except unlimited skips the embedder balance check (and saved admins are exempt from usage limits while still recording counters and enforcing the SSRF guard).

## React

`<WormholeFrame>` (`web/embed/WormholeFrame.tsx` + `web/embed/package.json`, and `web/react/WormholeFrame.js` + `web/react/WormholeFrame.d.ts`) takes `sessionUrl` and `title` and renders an iframe whose `src` is `sessionUrl`. It does not create users, mint sessions, or attach payment headers.

The iframe document (`web/frame/`) serves the built-in fixture demo when `token` is `demo` or absent, and a live URL-bar browse shell when loaded with a minted session `?token=<token>` (using `buildSessionProxyUrl` in `web/url.js`), navigating to `/p/<token>/<target>` for the URL the visitor enters. The shell is served from Wormhole's origin. Browser-loaded scripts run with `window` and without Node globals (`module`, `require`).

When `--dashboard-origin` is empty (single-host deploys and local tests), the C++ process serves the static HTML, CSS, and JS dashboard directly at `/dashboard/`. Production Linux hosts do not run Node and there is no second database. When `--dashboard-origin` is set (or auto-derived from an `api.` / `*-api.` public origin), `/dashboard` and `/dashboard/` on the API subdomain redirect to `<dashboard-origin>/dashboard`, `/auth/google/callback` redirects back to `<dashboard-origin>/dashboard` (or `/admin` when started with `?next=/admin`, `/demo` when started with `?next=/demo`, or `/dashboard?auth_error=<code>` on error), and the C++ server serves credentialed JSON dashboard endpoints (`GET /dashboard/session`, `POST /dashboard/logout`, `POST /dashboard/secret`, `GET /dashboard/demo/status`, `POST /dashboard/demo/session`, and JSON mode on `POST /dashboard/grant`, `POST /dashboard/admin`, `POST /dashboard/users`, `POST /dashboard/balance`) with strict `Origin`-checked CORS limited to the dashboard origin. The C++ server also exposes `GET /status` (and `HEAD /status`) returning `{"ok":true,"version":"<version>"}` with `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`. The Next.js main site hosts the live embedder dashboard at `/dashboard` (with embedder API secret creation/rotation, a conditional link to `/admin` only when signed in as a saved admin, and a link to `/demo`), the dedicated live admin dashboard at `/admin` (hiding public nav links and showing an access-required notice to non-admins unless `WORMHOLE_ADMIN_PREVIEW=1` is set), the account-gated Free-Tier Browser Demo at `/demo` (linked from `/dashboard` and `/#demo`), and the live API status page at `/status` backed by `GET /api/status` (probing `/status`, with a `/backend.js` reachability fallback when an older binary is deployed). Embedders sign in with Google. A saved admin sees the admin list, every saved embedder, and every end user, can grant or revoke admin, can grant or revoke unlimited embed from that list, can edit a stored embedder's remaining byte balance (`POST /dashboard/balance`), and can set a stored end user's remaining bytes (`POST /dashboard/users`). Other embedders do not see the directory. The x402 top-up handshake against `POST /v1/topup` (mounted starting in 1.6.0; pass `--no-topup` to disable) reads `PAYMENT-REQUIRED`, signs via browser wallet or local dev signer, sends `PAYMENT-SIGNATURE`, and reads `PAYMENT-RESPONSE`. It lives in one helper (`web/dashboard/topup.js` / `site/lib/x402.ts`). Tests for the handshake call that helper.

## Tests

A passing test drives the shipped function or the shipped server binary.

- Rewriter tests feed fixture HTML and CSS and assert the rewritten URLs, including `srcset`, `<base>`, meta refresh, CSS `url()`, and the schemes that stay unchanged.
- Guard tests cover public names, literal private addresses, and a redirect target that resolves private.
- Meter tests cover a zero balance refusing the next fetch, an in-flight response that finishes, and two fetches applying one combined decrement.
- x402 tests generate a signer in the test, accept a valid payload, and reject a bad signature, a wrong amount, a wrong payee, a replayed nonce, and a settle failure. They credit bytes only on the success path.
- Proxy tests boot the server binary and a local upstream fixture. They assert the fixture body for a funded session, the absence of that body on 403 and on a refused address, and two concurrent sessions receiving only their own fixture.
- The launch check starts that same binary twice, separately, against the fixture.
- The frame check loads the real iframe shell, submits the fixture URL, and expects the fixture text in the result region.

- Remote browser unit and integration tests (`server/tests/proxy/remote_browser_test.cpp` and `server/tests/proxy/remote_chromium_test.py`) cover `/r/<token>/ws` & `/r/<token>/capabilities` parsing, `WH\x01` frame encoding/decoding, cookie sanitization, stay-origin vs. handoff matching, loopback SSRF egress proxying, mock CDP hydration/screencast/handoff, pipelined `Page.screencastFrameAck` with headless UA override before initial `Page.navigate`, `--remote-chromium-fps` pacing, slow-client backpressure with cumulative `ack`, and `1008` byte-limit close; browser JS tests (`web/remote-client.test.mjs`, `web/frame/frame.test.mjs`, `web/frame/v2_frame_e2e.test.mjs`) cover latest-frame decode coalescing, input/resize throttling, parallel cookie-promise startup, `#remote=` handoff, cookie export/import, and `#google=` fallback when disabled.
- Do not reimplement the rewriter, the meter, or the signature check inside a test. Do not replace the server with a handler written in the test.

## Demo and deploy

The demo is two pages. `web/demo` is static and mounts the frame with `web/embed`. `web/react` renders the same frame through `<WormholeFrame>`. Neither page fetches an arbitrary URL. The frame calls `backendOrigin` in `web/backend.js` and navigates to `/p/<token>/https://fixture.local/page` on that origin. `web/backend.js` defaults `backendOrigin` to the deployed Wormhole API origin, and the C++ server serves `/backend.js` dynamically with its `--public-origin`. Do not add a bundler, a dev server, or a Node service to serve the pages. The production machine does not run Node.

The anonymous `--demo` token remains strictly locked to the built-in `https://fixture.local/*` fixture (shown below the embed-account sign-in prompt on `/demo` for signed-out visitors). For signed-in embedders, the Next.js site hosts an account-gated **Embedder Free-Tier Browser Demo** at `/demo` (linked from `/dashboard` and `/#demo`; Google OAuth accepts `next=/demo`):

- Backed by `GET /dashboard/demo/status` and `POST /dashboard/demo/session` (strict CORS + `wh_dashboard` cookie + CSRF on `POST`), minting a hashed 256-bit free-tier browse token stored in SQLite `free_demo_sessions` (revoked on logout), with rolling 24-hour quotas in SQLite `free_demo_quotas` (enforced across both v1 `/p/*` and v2 `/t/<token>/...` tunnels via `Service::authorize_tunnel` and `Service::record_free_demo_tunnel_bytes`).
- Supports DuckDuckGo (default), Google Search, and URLs across up to 3 tabs with an omnibox search/address bar: public URLs route through `/frame/?token=<token>&url=<target>&autonav=1&bridge=1` (v2 Service Worker + browser-side HTML/CSS/JS rewriter and runtime over `/t/<token>/...`, falling back to v1 `/p/*` when Service Worker is unavailable), while `https://fixture.local/*` uses the built-in v1 fixture route, with full SSRF address guard on targets and redirects.
- For free-demo requests, v2 `web/js-runtime.js` (`bridge: true`) and v1 `proxy::Service` (`<script data-wormhole-bridge="1">` + Google `/url?q=...` and DuckDuckGo `/l/?uddg=...` unwrapping) emit origin-checked `postMessage` navigation/open-tab events to `/demo`. Combined with `sandbox="allow-same-origin allow-scripts allow-forms"` and origin-checked `postMessage` handling in `/demo`, search result clicks, `target="_blank"`/`_top`/`_parent` links, `window.open`, and middle-click/Ctrl-click open cleanly inside `/demo`'s proxy tabs instead of leaving the proxy or opening real browser tabs, and keep tab history/titles/omnibox synced.
- Strict server-enforced free-tier limits for non-admin embedders (overridable via `--free-demo-bytes`, `--free-demo-requests`, `--free-demo-rpm`, `--free-demo-max-body`, `--free-demo-ttl`, `--free-demo-inflight`): 5 MiB / 24h bytes, 60 requests / 24h, 15 requests / minute (HTTP 429 + `Retry-After`), 512 KiB max single response (HTTP 413), 2 in-flight fetches per embedder (HTTP 503), 10-minute session TTL, `GET`/`HEAD` only (HTTP 405), and audio/video/binary content types blocked (HTTP 403).
- Saved admin accounts (`admins` table) have no usage limits on either the browser demo or normal proxy sessions (exempt from byte, request, burst rate, response size, concurrency, tab, HTTP method, and media/binary caps, with an extended 12-hour demo session TTL; usage counters still record and the SSRF address guard remains active).
- The Free-Tier Browser Demo itself does not charge (`POST /v1/topup` is mounted starting in 1.6.0 for operator x402 top-ups; pass `--no-topup` to disable).

Deployment for v1.0 is one Linux machine, one C++ process, one SQLite file, and systemd, as [PLAN.md](PLAN.md) records. The demo's server config is a fixture allowlist, one in-flight fetch, a 256 KiB body cap, and a 1 MiB balance, with no top-up. Do not add a second service for the demo. Multi-instance load balancing and shared storage are a v1.x milestone under [Later milestones](#later-milestones).

### Production API VM (Google Cloud)

- **Host:** GCE instance `wormhole-server` in project `wormhole-ib-prod`, zone `us-central1-a` (`e2-micro`, Ubuntu 24.04.5 LTS, ~953 MiB RAM + 1 GiB `/swapfile`, internal IP `10.128.0.2`, external IP `35.208.232.5`). Access via `gcloud compute ssh wormhole-server --zone=us-central1-a`.
- **Checkout & binary:** `/opt/wormhole` running `/opt/wormhole/server/src/http/wormhole` under `User=wormhole` / `Group=wormhole`, listening on `127.0.0.1:8080` with `--demo`, `--trust-proxy 127.0.0.1`, `--public-origin https://wormhole-api.internetbowser.com`, `--db /var/lib/wormhole/wormhole.sqlite`, and `--web web`.
- **Reverse proxy:** Caddy (`/etc/caddy/Caddyfile`) terminates TLS (`key_type p384`) for `wormhole-api.internetbowser.com` plus `https://` on-demand TLS for verified custom subdomains (gated by `ask http://127.0.0.1:8080/internal/tls-check`), forwarding `X-Forwarded-Host` and `X-Forwarded-Proto` to `127.0.0.1:8080`.
- **Systemd & env files:** `/etc/systemd/system/wormhole.service` loads `/etc/wormhole/oauth.env` (Google OAuth credentials, mode `0600`) and `/etc/wormhole/wormhole.env` (mode `0640`, `root:wormhole`, holding `WORMHOLE_X402_*` for Base Mainnet `eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, PayAI facilitator `https://facilitator.payai.network`, and `payTo` `0x075bf8b3cf0d62dd98e6a1754f3b7811f593beff`; keep secrets out of git).
- **Auto-deploy:** `/usr/local/bin/wormhole-deploy` acquires `/var/lock/wormhole-deploy.lock`, resets `/opt/wormhole` to `origin/main`, and runs [scripts/deploy.sh](scripts/deploy.sh) `--apply` to incrementally rebuild when needed and restart `wormhole.service`.

## Later milestones

v1.0 leaves these extension points in place. Later work adds implementations behind them and keeps `<WormholeFrame sessionUrl>` stable.

- Load balancing (v1.x). Run multiple Wormhole C++ instances behind an HTTP load balancer (Caddy, Nginx, HAProxy, or a cloud edge LB) for horizontal scaling, failover, and zero-downtime deploys: probe `GET`/`HEAD /status` and return `503` while draining on `SIGTERM`/`SIGINT` until in-flight fetches and meter commits finish; honor `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` only from configured `--trust-proxy` CIDRs/addresses; move per-user cookies out of local `*.jar` files into the shared store behind `server/src/store/` (SQLite WAL with busy timeout for single-host multi-process, or a hosted transactional database for multi-host deploys) keeping byte decrements in one atomic transaction; use session-affinity routing by browse token so per-session in-flight caps stay local with automatic failover; boot at least two instances in tests behind a local load-balancing harness to verify shared state, forwarded headers, and graceful drain.

- Custom-domain serving. Allow embedders to serve the iframe shell and proxied resources on their own domain without running custom backend code: either a declarative path-rewrite prefix on their existing host (`embedder.com/<prefix>/...` via Vercel, Netlify, Cloudflare, Caddy, or Nginx rewrites—keeping all visitor traffic on `embedder.com`'s own host IP with no Wormhole DNS/CNAME/IP exposure, paired with a configurable neutral prefix, encoded target-URL path segments, and a dashboard warning about same-origin exposure and host proxy limits) or a verified custom subdomain pointed at Wormhole via DNS CNAME (fronted by a shared-IP CDN/edge such as Cloudflare for SaaS for hosted deploys, or Caddy on-demand TLS gated by an internal ledger check for self-hosted deploys, preserving origin isolation and v2 WebSocket/tunnel support). Pass the embedder's resolved public base (origin plus optional path prefix) into the rewriter, redirect handler, iframe shell, and `session.iframeUrl`, reject mismatched request hosts against the session's embedder, and keep `/dashboard/`, `/admin`, and OAuth callbacks strictly on Wormhole's primary origin.
- Egress IP rotation (**shipped in 1.5.0**). Bind outbound upstream sockets in the C++ transport layer (`server/src/http/egress.*` and `upstream.cpp`) to a configured pool of IPv4 addresses, IPv6 addresses, routed IPv6 subnets, or upstream HTTP/`CONNECT` egress peers with per-session sticky or per-request rotation and cooldown tracking, keeping `<WormholeFrame sessionUrl>` and the SSRF address guard unchanged.
- Transport. v1's implementation is one HTTP fetch per resource. WebSockets and longer-lived streams are new implementations of that interface.
- Rewrite. v1 implements document and CSS rewriting. Script instrumentation is a new implementation. It is the milestone that makes `fetch`, `location`, and imports stay inside the proxy.
- Jar and redirects. Keep per-user cookies and per-hop address checks for proxied pages. Google Accounts opens in the real browser. A relying site must support resuming sign-in in an embedded session before the iframe can show that account.

Write new proxy code in this repo. Do not vendor Scramjet or other Mercury Workshop proxy code.

When a milestone starts, add its procedure here before writing the code, and add the behavior to [PLAN.md](PLAN.md).

## License

The project is under the PolyForm Strict License 1.0.0. The text in `LICENSE` is the published license, plus the copyright line. Do not replace it with MIT, Apache, BSD, GPL, AGPL, BSL, or a custom grant. Do not edit the PolyForm text. Do not relicense third-party files.
