---
title: Custom-Domain Serving
description: "Serve Wormhole's iframe shell and proxied pages on your own domain with zero custom backend code—via a same-domain path rewrite or a verified CNAME subdomain."
eyebrow: Integration & Code
badge: New
---

Embedders can serve Wormhole's iframe shell and proxied resources on **their own domain** instead of `wormhole-api.internetbowser.com`, with **zero custom proxy code** and **no change to `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />`**.

Once you verify a custom domain in the [Embedder Dashboard](/dashboard), `POST /v1/sessions` automatically emits `session.iframeUrl` under your verified base, and Wormhole rewrites HTML links, CSS `url()`/`@import`, and redirect `Location` headers under that base.

## Choose a custom-domain mode

Wormhole (`{{VERSION}}`) supports two zero-code setups:

:::diagram kind="custom-domain-modes" title="Same-domain path rewrite vs. dedicated CNAME subdomain"
Mode 1 (embedder.com/<prefix>): Strongest DNS/IP stealth, shares embedder.com origin unless sandboxed, requires reverse-proxy rewrite rule.
Mode 2 (browse.embedder.com): Isolated origin, works on pure static hosts via CNAME, supports WebSockets & v2 tunnel.
:::

| Feature | Same-domain path rewrite (`embedder.com/<prefix>`) | Dedicated subdomain (`browse.embedder.com`) |
| --- | --- | --- |
| **DNS / CNAME / IP blocking resistance** | **Strongest** — visitor connects only to `embedder.com`'s existing host IP; Wormhole's hostname and IP never appear in visitor DNS or network traffic. | **Strong** when fronted by a shared-IP edge (e.g. Cloudflare for SaaS); self-hosted single-box uses Caddy on-demand TLS. |
| **Origin isolation from your main site** | **Shared origin** — proxied pages share `embedder.com`'s origin unless isolated via iframe sandboxing. | **Isolated origin** — proxied pages stay off `embedder.com`'s origin (keep your own site cookies host-only). |
| **Encoded target-URL segments** | Enabled by default (`/p/<token>/e/<base64url>`). | Optional toggle in the dashboard. |
| **Works on pure static hosts (e.g. GitHub Pages)** | No — requires declarative reverse-proxy rewrites (Vercel, Netlify, Cloudflare, Nginx, Caddy). | **Yes** — requires only a DNS `CNAME` record. |
| **Host proxy limits & v2 tunnel** | Subject to host rewrite timeouts, payload caps, egress billing, and no WebSockets/v2 tunnel. | Avoids host rewrite limits; supports WebSockets and the v2 encrypted tunnel natively. |

:::info Scope boundary
Custom-domain routing hides Wormhole's hostname and server IP from network, DNS, and IP-level filters. It does **not** hide rendered page content or DOM from in-browser endpoint extensions running inside the visitor's browser.
:::

## Mode 1: Same-domain path rewrite (`https://embedder.com/<prefix>`)

Use a configurable, neutral path prefix (such as `/portal` or `/app-view` — avoid obvious names like `/proxy`) and a declarative reverse-proxy rewrite rule on your existing site host.

:::caution Trade-offs for same-domain path rewrites
- **Same-origin exposure:** Proxied documents share `embedder.com`'s origin, exposing non-`HttpOnly` cookies, `localStorage`, and same-origin APIs on `embedder.com` to scripts in proxied pages unless isolated via iframe sandboxing. Wormhole still strips all incoming `Cookie` and `Authorization` headers before every upstream fetch, so your site's credentials are never forwarded to upstream targets.
- **Host proxy limits:** Traffic counts against your hosting provider's rewrite timeouts, response payload limits, and egress billing, and does not support WebSockets or the v2 encrypted tunnel. Pure static hosts without reverse-proxy rewrites (such as GitHub Pages) cannot use this mode.
:::

### 1. Save your path-rewrite base in the dashboard

1. Sign in at `/dashboard` (or `/dashboard/` on self-hosted deploys).
2. Under **Custom domain**, choose **Same-domain path rewrite**.
3. Enter your site hostname (for example `embedder.com`) and a neutral path prefix (for example `/portal`).
   - Reserved Wormhole top-level segments (`/p`, `/frame`, `/dashboard`, `/admin`, `/auth`, `/v1`, `/status`, `/demo`, `/react`, `/embed`, `/internal`, `/.well-known`) are rejected.
4. Keep **Encode target URLs in path segments** checked so proxied URLs emit `/portal/p/<token>/e/<base64url>` with no cleartext target hostnames or `://` in the path.
5. Click **Save custom domain**. Wormhole generates a verification token (`whv_...`).

### 2. Verify domain ownership

Prove control of `embedder.com` using **either** method, then click **Verify now**:

- **Option 1 — HTTP challenge (fastest for static/frontend hosts):** Serve the exact text `wormhole-verify=<whv_...>` at `https://embedder.com/.well-known/wormhole-verify.txt` (for example, place it at `public/.well-known/wormhole-verify.txt` and deploy).
- **Option 2 — DNS TXT record:** Add a `TXT` record at `_wormhole-verify.embedder.com` with value `wormhole-verify=<whv_...>`.

### 3. Add a declarative rewrite rule on your host

Wormhole supports **both** prefix-stripped rewrites (Vercel/Netlify forwarding `/frame/...` and `/p/...`) and prefix-preserving rewrites (Caddy/Nginx forwarding `/portal/frame/...` and `/portal/p/...`). Your proxy must forward `X-Forwarded-Host` (or `Host`) matching your verified hostname.

::::tabs
:::tab Vercel (`vercel.json`)
```json title="vercel.json"
{
  "rewrites": [
    {
      "source": "/portal/:path*",
      "destination": "https://wormhole-api.internetbowser.com/:path*"
    }
  ]
}
```
:::
:::tab Netlify (`_redirects` / `netlify.toml`)
```text title="_redirects"
/portal/*  https://wormhole-api.internetbowser.com/:splat  200
```

```toml title="netlify.toml"
[[redirects]]
  from = "/portal/*"
  to = "https://wormhole-api.internetbowser.com/:splat"
  status = 200
  force = true
```
:::
:::tab Nginx
```nginx title="nginx.conf"
location /portal/ {
    proxy_pass https://wormhole-api.internetbowser.com/;
    proxy_ssl_server_name on;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```
:::
:::tab Caddy
```caddy title="Caddyfile"
embedder.com {
    handle_path /portal/* {
        reverse_proxy https://wormhole-api.internetbowser.com {
            header_up X-Forwarded-Host {host}
            header_up X-Forwarded-Proto {scheme}
        }
    }
}
```
:::
::::

## Mode 2: Dedicated subdomains (`https://browse.embedder.com`)

A dedicated subdomain preserves origin isolation, works with pure static hosts (including GitHub Pages), and works natively with WebSockets, the v2 encrypted tunnel, and Hybrid Remote Chromium.

A single embedder account (and single `WORMHOLE_API_SECRET`) can verify and serve **multiple CNAME subdomains** (for example `browse.mirror1.com` and `browse.mirror2.org` — up to 25 domains per account, unlimited for admins). One verified domain can be marked as the **default** for `POST /v1/sessions` calls that omit `host`, and you can select any verified subdomain per session by passing `"host"`.

### 1. Add and verify one or more subdomains

1. Sign in at `/dashboard` and open **Custom domains**.
2. Choose **Dedicated subdomain (CNAME)** and enter a neutral subdomain (for example `browse.mirror1.com`). Leave the path prefix blank unless you also want a custom prefix.
3. Click **Add custom domain**. Repeat for additional mirror subdomains (for example `browse.mirror2.org`).
4. For each domain, add its DNS `TXT` record `_wormhole-verify.<host>` = `wormhole-verify=<whv_...>` (recommended — works before switching your `CNAME` so there is no TLS chicken-and-egg issue), or serve the HTTP challenge file.
5. Click **Verify now** on each domain. Use **Set default** on any verified domain to control which base `POST /v1/sessions` emits when `host` is omitted.

### 2. Point DNS and terminate TLS

- **Hosted / shared-IP edge:** Point each verified subdomain via `CNAME` to the shared-IP edge hostname (such as a Cloudflare for SaaS fallback origin) rather than a raw VPS IP.
- **Self-hosted single-box with Caddy on-demand TLS:** Point each verified subdomain via `CNAME` to your Wormhole host and configure Caddy's `on_demand_tls` `ask` endpoint to query Wormhole's internal ledger check (`GET /internal/tls-check?domain=<host>`):

```caddy title="/etc/caddy/Caddyfile (on-demand TLS for verified subdomains)"
{
    on_demand_tls {
        ask http://127.0.0.1:8080/internal/tls-check
    }
}

https:// {
    tls {
        on_demand
    }
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

Pass `--trust-proxy 127.0.0.1` on the Wormhole server so forwarded headers from Caddy are honored. `GET /internal/tls-check` returns `200` **only** for Wormhole's primary host or verified `subdomain`-mode embedder hosts (it refuses unverified hosts and `path_rewrite` hosts with `403`, and allows only direct loopback callers unless `--tls-check-token` is presented).

:::tip Keep your main site's cookies host-only
When running a dedicated subdomain like `browse.embedder.com`, keep your application's own authentication cookies on `embedder.com` **host-only** (omit `Domain=.embedder.com`) so proxied pages on the subdomain cannot read them.
:::

## Zero code changes in your app (with optional per-session `host`)

Your server-side integration and `<WormholeFrame />` component stay identical. Omit `host` to mint under your default verified domain (or Wormhole's primary origin), or pass `"host"` to mint under any verified subdomain on your account:

```ts title="Mint a session using your default domain or an explicit verified subdomain"
const session = await fetch("https://wormhole-api.internetbowser.com/v1/sessions", {
  method: "POST",
  headers: {
    Authorization: `Bearer ${process.env.WORMHOLE_API_SECRET}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    userId,
    ttlSeconds: 3600,
    host: "browse.mirror2.org", // optional — omit to use your default verified domain
  }),
}).then((r) => r.json());

// With explicit host "browse.mirror2.org":
//   session.iframeUrl === "https://browse.mirror2.org/frame/?token=<tok>"
//   session.tunnelUrl === "wss://browse.mirror2.org/t/<tok>"
// With default verified path-rewrite https://embedder.com/portal + encoded targets (host omitted):
//   session.iframeUrl === "https://embedder.com/portal/frame/?token=<tok>&enc=1"
```

If `host` is not configured on your embedder account, `POST /v1/sessions` returns `404` (`CUSTOM_DOMAIN_NOT_FOUND`). If `host` is configured but has not completed verification yet, it returns `400` (`CUSTOM_DOMAIN_UNVERIFIED`).

```tsx title="No change to <WormholeFrame />"
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

## Encoded target-URL path segments

In addition to cleartext `/p/<token>/<absolute-target-url>`, Wormhole supports unpadded RFC 4648 §5 base64url encoded target segments:

```text
https://<public-base>/p/<token>/e/<base64url-target-url>[#fragment]
```

- The target URL without `#fragment` is UTF-8 base64url-encoded (characters `A-Z`, `a-z`, `0-9`, `-`, `_`, no `=` padding).
- Fragments (`#section`) remain on the outer proxy URL so in-page anchors work natively.
- Extra query strings appended by HTML `<form method="GET">` submissions (`/p/<token>/e/<base64url>?q=hello`) are automatically merged onto the decoded target URL before SSRF checks and fetching.
- Malformed encoded segments return HTTP `400`.

## Host enforcement & route isolation

Wormhole enforces strict multi-tenant host isolation at the HTTP and proxy layers:

- **Per-session host binding:** Each minted session records its bound `custom_domain_host` (or empty for the primary origin). Every `/frame/?token=<token>`, `/p/<token>/*`, `/t/<token>/*`, `/r/<token>/capabilities`, and `/r/<token>/ws` request validates the incoming `Host` (or trusted `X-Forwarded-Host`) against that session's bound host. Mismatched hosts — including using a token minted for `browse.mirror1.com` on `browse.mirror2.org` or on the primary origin — are rejected with HTTP `403` before any upstream fetch or billing occurs.
- **Primary-origin restriction:** Custom domains serve **only** the iframe shell (`/frame/*`, `/url.js`, `/backend.js`, `/remote-client.js`, and the v2 client modules `/tunnel.js`, `/mux.js`, `/tls.js`, `/x509.js`, `/cookie-jar.js`, `/http-client.js`, `/h2-client.js`, `/proto-wasm.js`, `/ws-client.js`, `/rewriter.js`, `/js-rewriter.js`, `/js-runtime.js`, `/runtime-bundle.js`), v1 proxy routes (`/p/*`), v2 WebSocket byte-tunnel routes (`/t/*`), and Remote Chromium routes (`/r/*`), with or without the embedder's verified path prefix. Requests to `/dashboard*`, `/admin*`, `/auth/*`, `/v1/*`, `/internal/*`, `/status`, or `/` on a custom domain return HTTP `403`.
- **Credential stripping:** Incoming `Cookie` and `Authorization` headers are always stripped before dialing any upstream target, even under same-domain path rewrites. Only the end user's per-target cookies from Wormhole's server-side cookie jar are sent upstream.
- **Single-tenant ownership:** Once a domain is verified by one embedder, another embedder attempting to claim the same hostname receives HTTP `409 Conflict`.
