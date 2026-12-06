<img src="assets/icon.svg" width="64" height="64" alt="">

Licensed under the [PolyForm Strict License 1.0.0](LICENSE). Noncommercial use is allowed. Copies, changes, and forks are not.
InternetBowser, https://internetbowser.com

# Wormhole

Wormhole is a hosted web proxy. An embedder adds a React component to their site. The component renders an iframe on Wormhole's origin. A visitor opens an `http` or `https` URL in that frame. Wormhole fetches the page, rewrites it, and serves its subresources through the same session.

The paying customer is the person who runs the site. Their visitors do not pay, and they do not get a Wormhole password. v1 does not charge. v2 is $12 a month with 200 GB included, then $0.03 per GB. A new operator can try it once, for 10 minutes, with a 40 MB cap. The operator's server creates visitors and trades a user id for a short browse session. The browser only receives that session. The price and the encrypted tunnel are specified in [PLAN.md](PLAN.md).

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

## v2 (default) & v1 fallback

The server is C++20. It hosts the user/session/billing API (`POST /v1/users`, `POST /v1/sessions`, `POST /v1/topup`), the v2 encrypted byte tunnel (`/t/<token>/<host:port>`), and the v1 HTTP/1.1 HTML/CSS fallback (`/p/<token>/...`). The embed component is TypeScript/React (`<WormholeFrame>`) and calls that server—see [docs/embedders.md](docs/embedders.md) for the integration guide, boundaries, and roadmap. On single-host deploys, the C++ process serves the static dashboard at `/dashboard/`; on hosted deploys, the main Next.js site serves the live dashboard (`/dashboard`) and restricted admin dashboard (`/admin`) backed directly by the C++ server's SQLite/PostgreSQL ledger (there is no second database). Embedders sign in with Google and generate a hashed API secret (`whk_...`) for server-to-server calls. Admin is a row in that database, not a process flag. A saved admin sees the admin list, saved embedder accounts, and end users, and can grant admin, grant unlimited embed, edit an embedder's remaining balance, and set an end user's remaining bytes.

By default, `/frame/?token=<token>` runs **v2**: a browser Service Worker (`web/frame/sw.js`) and C++20/WASM engine terminate TLS 1.2/1.3 inside the visitor's browser over `/t/<token>/...`, rewrite HTML, CSS, URLs, and JavaScript (`fetch`, `XHR`, `import`/`eval`, `location`, Workers, `document.cookie`, DOM setters, and scoped `Storage`), and tunnel proxied `ws://`/`wss://` `WebSocket` connections (`web/ws-client.js`), keeping target cookies in the visitor's browser while Wormhole forwards ciphertext and meters bytes. When Service Workers are unavailable (or `?transport=v1` is passed), the frame falls back cleanly to **v1**, where the C++ server fetches targets and rewrites HTML, CSS, and `Location` redirects with a per-user server-side cookie jar.

The meter counts upstream request and response bytes (ciphertext bytes on v2). A request already in flight can finish. If the user's remaining bytes are 0, HTTP 403 byte limit (or WebSocket Close `1008` on active v2 tunnels). If the embedder balance is 0, unlimited is off, and no active Operator Trial is running, same refusal. If unlimited is on, the embedder balance does not block. A user at 0 is still refused when the embedder is unlimited.

## Remaining v2 work

In-proxy OAuth / Google sign-in popups and redirect/framing fallbacks (`X-Frame-Options` / `frame-ancestors`). That in-page sign-in is not the embedder dashboard's Google sign-in. The React prop stays `sessionUrl`. All requirements are specified in [PLAN.md](PLAN.md).

## Run

One C++ process and one SQLite file. On the Linux machine that will run it:

```
sudo apt install g++ make libsqlite3-dev libssl-dev
make -C server/src/http
./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web
```

The process links OpenSSL for identity-assertion checks, outbound OAuth token and JWKS fetches, and outbound `https` upstream proxy fetches (with SNI and hostname verification). `--demo` serves the pages in `web/` and locks the anonymous `demo` token to the built-in fixture, while minted `/v1/sessions` tokens proxy public `http` and `https` targets. Put Caddy, or another reverse proxy, on the public hostname and proxy it to that port. Build on the server.

The full server guide is [DEPLOY.md](DEPLOY.md). Local demo: `scripts/start.sh` or `scripts/start.ps1`. Add `test` to either script to run the proxy checks. GitHub Actions runs those checks. Vercel deploys the site from `main`.

## Docs

- [docs/embedders.md](docs/embedders.md) is the embedder integration guide for v1.
- [PLAN.md](PLAN.md) is the product contract.
- [AGENTS.md](AGENTS.md) is the development procedure.
