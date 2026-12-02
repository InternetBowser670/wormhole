# Wormhole plan

Agreed in the grill. Implementation starts when you say go.

## Product

Wormhole is a hosted web proxy. An embedder drops a React component on their site. The component renders an iframe on Wormhole's origin. Inside that frame, a visitor can open an `http` or `https` URL. Wormhole fetches the target, rewrites the document, and serves subresources through the same session.

The embedder pays. They top up a byte balance with x402, then set their own cap and a cap per end user from a Wormhole dashboard. End users do not pay and do not have a Wormhole password.

## Locked decisions

- The embedder's account is email. x402 is only how they add credit.
- The embedder creates end users through the API. Wormhole stores the users, limits, usage, and cookies, and the dashboard is where those are managed.
- The embedder's server exchanges an end-user id for a short-lived browse session. The React bundle holds that session and never holds the embedder secret or the top-up key.
- The iframe is served from Wormhole's origin. v1 fetches and rewrites on the C++ server. The embedder ships no proxy files. The proxied site does not share the embedder's origin.
- The rewriter is ours. Scramjet is AGPL-3.0-only and is not part of the product.
- v1 rewrites HTML, CSS, and URLs, rewrites redirect `Location` headers, and stores cookies. The iframe requests the next hop. The server proxies over ordinary HTTP.
- The meter counts request bytes plus response bytes. A fetch already in flight can finish. The next fetch fails when the end-user cap or the embedder balance is exhausted.
- Later, past Scramjet parity: a full in-proxy browser, including WebSockets and signing in with Google.
- The server is C++. The proxy, rewriter, cookie jar, meter, sessions, and x402 checks run there.

## v1

The hot path is a C++20 server: Boost.Beast and Asio for streaming HTTP, OpenSSL for upstream TLS and for checking the x402 signature. The React dashboard and `<WormholeFrame>` stay TypeScript and call that server. v1 keeps the ledger in-process with SQLite, so a byte decrement is one transaction. More than one server instance waits on a shared database later.

### Embed

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

`sessionUrl` comes from the embedder's server. The component renders the iframe and nothing else.

### Session and users

- `POST /v1/users` with the embedder secret creates an end user and returns an id.
- `POST /v1/sessions` with that id returns a token, an expiry, and `iframeUrl`.
- Default session lifetime is 1 hour.
- The token is bound to one embedder and one end user.
- The dashboard can set a byte cap on the embedder and a byte cap on each user.

### Proxy

A proxied resource is `https://<wormhole>/p/<token>/<target-url>`.

1. Resolve the token. If it is missing or expired, show a session error.
2. If the user's remaining bytes or the embedder's balance is already 0, fail this fetch with HTTP 403 and a short limit page. HTTP 402 stays reserved for the x402 top-up.
3. Accept only `http` and `https`. Refuse loopback, link-local, and private addresses, including after a redirect.
4. Attach that user's cookie jar for the target site and fetch upstream.
5. Rewrite HTML and CSS before the body reaches the iframe. Rewrite redirect `Location` headers the same way.
6. Keep `Set-Cookie` in the server-side jar. The visitor's browser does not receive the target site's cookies.
7. Add the request and response byte counts to usage and subtract them from both remaining budgets.

HTML rewrite covers URL attributes (`href`, `src`, `action`, `poster`, `srcset`, and the rest of the URL-bearing set), `<base>`, and `meta` refresh. CSS rewrite covers `url()` and `@import`, including `<style>` blocks. Script source is left unchanged. A page that builds URLs in JavaScript will leave the proxy. That is the v1 limit.

Concurrency: a fetch starts only when remaining bytes are above 0. Actual size is applied when the response ends. Several fetches that pass the check together can finish past the cap. A per-session cap on in-flight upstream fetches (default 16) bounds that overshoot. One response also has a configurable max body size so a single object cannot exhaust memory.

### Top-up

`POST /v1/topup` uses the x402 v2 HTTP transport.

- Unpaid: HTTP 402 and a base64 `PAYMENT-REQUIRED` header. The payload is an x402 v2 `PaymentRequired` with `x402Version: 2` and an `accepts` entry of scheme `exact`, plus `network`, `amount`, `asset`, and `payTo`.
- Paid: the dashboard retries with base64 `PAYMENT-SIGNATURE`. The server verifies the signature, the amount, the payee, and a single-use nonce, then credits bytes, then settles, then returns base64 `PAYMENT-RESPONSE` with `success: true`.
- A bad payload is HTTP 400. A bad signature, wrong amount, wrong payee, replayed nonce, or failed settlement credits nothing.
- Credit is `amount * bytesPerUnit`, both values from config.
- Default network for local dev is `eip155:84532`. Asset and payee come from config. The dev facilitator runs in-process and checks the signature. A remote facilitator is a config swap, not a second implementation.

The dashboard account is email and a password. Password hashes and the embedder secret are stored hashed. The top-up screen is the only place a wallet is required. Local dev can use a built-in signer so the flow runs without an extension.

### Seams kept for the full browser

v1 does not implement these. The boundaries below stay stable so the later work extends them.

- Transport sits behind one interface. v1's implementation is an HTTP fetch. WebSockets and longer-lived streams plug in there.
- Rewrite sits behind one interface. v1 rewrites documents and CSS. Script instrumentation plugs in there.
- The cookie jar is per end user and per target site, and the redirect follower re-checks every hop. OAuth redirect chains, including Google, need that store.
- `<WormholeFrame sessionUrl>` does not change when the frame gains script rewriting or WebSockets.

Google sign-in is a later project of its own. It needs script rewriting, popup and redirect handling, and a cookie policy Google will accept. Many Google pages also refuse to load inside an iframe. The plan records the goal and does not pretend v1 reaches it.

## Later

- Script rewriting so `fetch`, `location`, and imports stay inside the proxy.
- WebSockets, then the rest of a normal browser's network surface.
- Google sign-in and other OAuth popups and redirect flows.
- Same-origin service worker on the embedder's site, for embedders who need the proxied origin to be theirs.
- Live chain settlement through a hosted facilitator.
- The reliability features you said you would detail.

## Own deployment

One machine you already pay for, or a new one in the $4–6/month class (1 shared vCPU, 1 GB RAM, about 20 GB disk). The v1 process is one C++ binary and one SQLite file, so that size is the target. A home box is the same shape.

- systemd runs the binary. It restarts on failure. Nothing else is required to serve.
- The ledger is the SQLite file on that disk. A backup is a copy of the file. There is no second database service.
- TLS is a free Let's Encrypt certificate on one hostname. Caddy or the binary itself can terminate it.
- The demo is two pages beside the binary: a static page and a React page. The same process serves the files. Node is not installed on the machine. The React page loads React in the browser.
- The demo is not an open proxy. Its config is a fixture allowlist, one in-flight fetch, a 256 KiB body cap, and a 1 MiB balance. It has no top-up.
- Not in this deploy: a container cluster, a managed database, Redis, a second region, a separate frontend host, a GPU, or a hosted payment facilitator.

Payment stays a later step. When it arrives, it is a config change on this same process, not a new service.

## Build order, once you say go

1. C++ rewriter and URL rules, with tests on fixture HTML and CSS.
2. C++ proxy handler: session check, budgets, SSRF refusal, cookie jar, rewrite, byte accounting.
3. C++ x402 top-up: quote, verify, credit, settle, replay refusal.
4. C++ embedder auth, user create, and session mint. React dashboard for caps and balance.
5. `<WormholeFrame>` and an iframe shell that loads a local fixture through the real C++ server.
6. Tests that boot that server binary. Two launch runs. A browser pass on the iframe for the fixture page.
