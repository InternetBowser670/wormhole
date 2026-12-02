<img src="assets/icon.svg" width="64" height="64" alt="">

Licensed under the [PolyForm Strict License 1.0.0](LICENSE). Noncommercial use is allowed. Copies, changes, and forks are not.

# Wormhole

Wormhole is a hosted web proxy. An embedder adds a React component to their site. The component renders an iframe on Wormhole's origin. A visitor opens an `http` or `https` URL in that frame. Wormhole fetches the page, rewrites it, and serves its subresources through the same session.

The embedder pays. They create an email account, top up a byte balance with [x402](https://github.com/coinbase/x402), and set a cap for themselves and a cap for each end user from the Wormhole dashboard. End users do not pay, and they do not get a Wormhole password. The embedder's server creates those users and trades a user id for a short browse session. The browser only receives that session.

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

## v1

The server is C++. It is the proxy, the HTML and CSS rewriter, the cookie jar, the byte meter, sessions, and the x402 top-up check. The dashboard and the embed component are React, and they call that server.

v1 rewrites documents and stylesheets: URL attributes, `<base>`, meta refresh, CSS `url()` and `@import`, and redirect targets. Cookies stay in a server-side jar per end user and target site. Script source is left as the site sent it. A page that builds URLs in JavaScript leaves the proxy.

The meter counts the upstream request body and the upstream response body. A fetch already in flight can finish. The next fetch stops when the end user's remaining bytes or the embedder's balance is at 0.

## After v1

The same iframe should grow into a full in-proxy browser: script rewriting, WebSockets, and sign-in flows such as Google. The React prop stays `sessionUrl`. That work is specified in [PLAN.md](PLAN.md) and is not part of v1.

## Docs

- [PLAN.md](PLAN.md) is the product contract.
- [AGENTS.md](AGENTS.md) is the development procedure.
