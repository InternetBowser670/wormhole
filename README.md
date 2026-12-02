<img src="assets/icon.svg" width="64" height="64" alt="">

Licensed under the [PolyForm Strict License 1.0.0](LICENSE). Noncommercial use is allowed. Copies, changes, and forks are not.
InternetBowser, https://internetbowser.com

# Wormhole

Wormhole is a hosted web proxy. An embedder adds a React component to their site. The component renders an iframe on Wormhole's origin. A visitor opens an `http` or `https` URL in that frame. Wormhole fetches the page, rewrites it, and serves its subresources through the same session.

The paying customer is the person who runs the site. Their visitors do not pay, and they do not get a Wormhole password. v1 does not charge. v2 is $12 a month with 200 GB included, then $0.03 per GB. A new operator can try it once, for 10 minutes, with a 40 MB cap. The operator's server creates visitors and trades a user id for a short browse session. The browser only receives that session. The price and the encrypted tunnel are specified in [PLAN.md](PLAN.md).

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

## v1

The server is C++. It is the proxy, the HTML and CSS rewriter, the cookie jar, the byte meter, sessions, and the x402 top-up check. The dashboard and the embed component are React, and they call that server.

v1 rewrites documents and stylesheets: URL attributes, `<base>`, meta refresh, CSS `url()` and `@import`, and redirect targets. Cookies stay in a server-side jar per end user and target site. Script source is left as the site sent it. A page that builds URLs in JavaScript leaves the proxy.

The meter counts the upstream request body and the upstream response body. A fetch already in flight can finish. The next fetch stops when the end user's remaining bytes or the embedder's balance is at 0.

## After v1

The same iframe should grow into a full in-proxy browser: script rewriting, WebSockets, and sign-in flows such as Google. The React prop stays `sessionUrl`. That work is specified in [PLAN.md](PLAN.md) and is not part of v1.

## Run

One C++ process and one SQLite file. On the Linux machine that will run it:

```
sudo apt install g++ make libsqlite3-dev
make -C server/src/http
./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web
```

`--demo` serves the pages in `web/` and allowlists only the built-in fixture. Put Caddy, or another reverse proxy, on the public hostname and proxy it to that port. Build on the server. This binary fetches upstream HTTP only. The fixture page is not a real network fetch.

The full server guide is [DEPLOY.md](DEPLOY.md). Local demo: `scripts/start.sh` or `scripts/start.ps1`. Add `test` to either script to run the proxy checks. GitHub Actions runs those checks. Vercel deploys the site from `main`.

## Docs

- [PLAN.md](PLAN.md) is the product contract.
- [AGENTS.md](AGENTS.md) is the development procedure.
