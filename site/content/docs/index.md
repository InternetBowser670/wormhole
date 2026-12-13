---
title: Wormhole API Documentation & v2 Overview
description: "Official Wormhole API documentation for v2 ({{VERSION}}): encrypted byte tunnel, browser-side TLS/JS/WASM rewriting, proxied WebSockets, backend session endpoints, React embed SDK, and CLI."
eyebrow: Getting Started
---

:::info Wormhole v2 ({{VERSION}}) scope
You are reading documentation for **Wormhole `{{VERSION}}`**. By default, `/frame/?token=<token>` runs the **v2 encrypted byte tunnel & browser engine** (`/t/<token>/...`, `/t/<token>/mux`) with browser-side TLS 1.2/1.3, HTML/CSS/URL/JS/WASM rewriting, runtime API virtualization, proxied `ws://`/`wss://` WebSockets, browser-side cookie jar, Operator Trial, and x402 v2 billing (`POST /v1/topup`). When Service Workers are unavailable (or `?transport=v1` is passed), it falls back cleanly to the free **v1** server-side HTML/CSS proxy (`/p/<token>/...`).

When `--remote-chromium` is enabled on the server, navigating to `accounts.google.com` or configured `--remote-chromium-origin` hosts (or passing `?mode=remote`) transitions on-demand inside the same frame to an isolated Remote Chromium viewport (`/r/<token>/ws`), returning automatically to v2 after sign-in. When disabled, Google Accounts opens in a separate browser tab (`#google=`). See [OAuth and Hybrid Remote Chromium](/docs/react-embed#in-proxy-oauth).
:::

Wormhole is a hosted **C++20 web proxy** built for site operators running browser-in-a-page experiences (similar in shape to CroxyProxy or PeteZah). You authenticate your backend with a hashed API secret, mint short-lived browse sessions for your visitors, and render one iframe component on your page:

```tsx title="BrowseView.tsx"
import { WormholeFrame } from "./WormholeFrame";

export function BrowseView({ iframeUrl }: { iframeUrl: string }) {
  return <WormholeFrame sessionUrl={iframeUrl} title="Browse" />;
}
```

## Fastest setup: let your coding agent wire it up

Most teams integrate Wormhole in **under two minutes** with a coding agent (**Claude Code, Codex, Cursor, Windsurf, or Antigravity**). Your agent can inspect your existing stack, wire up server-only secret handling, persist `usr_...` user IDs, mount `<WormholeFrame />`, and run your tests automatically:

1. Sign in at the [Embedder Dashboard](/dashboard), click **Generate API secret**, and store `WORMHOLE_API_SECRET` in your backend `.env` or secret manager (never paste your real secret into a prompt).
2. Paste the universal prompt below into your coding agent — or see [AI Agent Setup & Prompts](/docs/agent-prompts) for framework-specific, static-site, audit, and self-hosting prompts.

:::prompt title="Universal auto-detect setup (any stack)" agents="Claude Code · Codex · Cursor · Windsurf · Antigravity"
Integrate Wormhole ({{VERSION}}) into this repository.

First, fetch the full specification if you have web access: https://wormhole.internetbowser.com/llms-full.txt
Otherwise follow the exact Wormhole contract below:
- API origin env var: `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- API secret env var: `WORMHOLE_API_SECRET` (format `whk_...`). SERVER-ONLY — never expose in client bundles, `NEXT_PUBLIC_*` / `VITE_*`, static HTML, or git.
- Create end user: `POST <origin>/v1/users` with `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- Mint browse session: `POST <origin>/v1/sessions` with `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` (`ttlSeconds` 60..86400) -> HTTP 201 `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>","tunnelUrl":"wss://<host>/t/<token>"}`.
- `iframeUrl` defaults to Wormhole v2 (encrypted byte tunnel `/t/<token>/...`, browser-side TLS, HTML/CSS/JS rewriting, proxied `ws://`/`wss://` WebSockets, OAuth popups, on-demand Hybrid Remote Chromium `/r/<token>/ws` for Google Accounts when enabled or external tab `#google=` fallback when disabled, and Service Worker; append `&transport=v1` for server-side HTML/CSS fallback). Operator billing (free trial + x402 `POST /v1/topup`) stays in `/dashboard` or server ops—never in visitor bundles.

Tasks:
1. Inspect this repo's stack (Next.js, Express, FastAPI/Flask/Django, Go, or static site needing a serverless Worker/Function) and follow its existing conventions.
2. Add a server-only endpoint that persists one `usr_...` ID per visitor/account (re-creating on 404), mints a 1-hour browse session via `POST /v1/sessions`, and returns ONLY `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
3. Render `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` (strictly `{ sessionUrl, title }` -> `<iframe src={sessionUrl} title={title} />`) or an `<iframe>` in a sized container with loading, error, and session-refresh controls.
4. Update `.env.example` (never commit real secrets), verify zero secret leakage into client bundles, and run the project's typecheck/lint/tests.
:::

Prefer to wire it up step by step yourself? Follow the [Manual Setup Guide](/docs/quickstart) or copy directly from [Code Examples](/docs/examples).

## How Wormhole works

Every moving piece of the proxy hot path runs inside a single C++20 binary (`server/src/http/wormhole`) paired with the browser-side v2 engine (`web/frame/sw.js`, `web/tls.js`, `web/ws-client.js`, WASM rewriters) and one SQLite/PostgreSQL store:

:::diagram kind="architecture-v1" title="Wormhole request & trust-boundary flow"
```text
Visitor Browser                  Your Backend Server                 Wormhole C++ Server              Target Website
───────────────                  ───────────────────                 ───────────────────              ──────────────
1. Loads your page ────────────▶ 2. POST /v1/users ────────────────▶ Creates usr_... in SQLite
                                    (Bearer whk_...)
                                 3. POST /v1/sessions ─────────────▶ Mints 256-bit hashed token
                                    { userId, ttlSeconds }            returns { iframeUrl }
4. Renders <WormholeFrame> ◀──── Returns iframeUrl ONLY
   (never sees whk_ secret)
5. Enters URL in iframe ───────────────────────────────────────────▶ /p/<token>/<target-url>
                                                                     • Budget & inflight check
                                                                     • SSRF address guard
                                                                     • Attach user cookie jar ──────▶ HTTP/HTTPS fetch
                                                                     • Rewrite HTML/CSS & Location ◀─ Upstream response
6. Renders rewritten page ◀───────────────────────────────────────── • Strip Set-Cookie & bill bytes
```
:::

### Core design principles

- **Your secret never touches the browser.** Only your server holds `whk_...`. The browser receives a short-lived `iframeUrl` bound to one `(embedder, end-user)` pair.
- **Origin isolation by default.** The iframe loads from Wormhole's origin (`https://wormhole-api.internetbowser.com`), so proxied pages cannot read your site's cookies or `localStorage`.
- **Transparent encryption boundaries.** By default, v2 opens an encrypted byte tunnel (`/t/<token>/...`) where the visitor's browser terminates target TLS, proxies `ws://`/`wss://` WebSockets, and runs the HTML/CSS/JS/WASM rewriter locally—Wormhole carries ciphertext and meters bytes without reading headers, cookies, or bodies. The optional v1 fallback (`/p/<token>/...`) fetches and rewrites HTML/CSS on the C++ server.
- **Stable embed contract.** `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` will not change when custom domains, script rewriting, WebSockets, or the v2 encrypted tunnel land.

## What works today in `{{VERSION}}`

| Capability | Status in `{{VERSION}}` |
| --- | --- |
| Google OAuth dashboard (`/dashboard`) & hashed API secret rotation | **Live** |
| `POST /v1/users` & `POST /v1/sessions` (256-bit hashed browse tokens) | **Live** |
| HTTP & HTTPS upstream fetching (OpenSSL TLS + SNI + chunked decoding) | **Live** |
| HTML & CSS URL rewriting (`href`, `src`, `srcset`, `<base>`, `meta refresh`, CSS `url()`/`@import`, `Location`) | **Live** |
| Per-user, per-site server-side cookie jar (`Set-Cookie` stripped from client) | **Live** |
| Single-transaction SQLite byte metering & per-session in-flight cap (default `16`) | **Live** |
| SSRF guard blocking private, loopback, link-local, and unspecified IPs on targets & redirects | **Live** |
| Live iframe URL-bar browse shell (`web/frame/`) & TypeScript `<WormholeFrame>` | **Live** |
| Free-Tier Browser Demo (`/demo`) with DuckDuckGo, Google Search, and 3 tabs | **Live** |
| Egress IP rotation & browser-aligned TLS/HTTP2 transport | **Live (1.5.0)** |
| Operator x402 v2 billing (`POST /v1/topup`) & Operator Trial (`POST /dashboard/trial`) | **Live (1.6.0 / 1.10.0)** |
| v2 encrypted byte tunnel (`/t/<token>/...`), browser TLS/HTTP/cookie jar, HTML/CSS/JS/WASM rewriter & runtime (`?transport=v2`) | **Live** |
| Proxied `ws://` and `wss://` WebSockets over `/t/<token>/...` (`web/ws-client.js`) | **Live** |
| Hybrid Remote Chromium (`/r/<token>/capabilities`, `/r/<token>/ws`, two-way v2 cookie handoff, loopback SSRF egress proxy) | **Live (2.3.0)** |
| Google Accounts `#google=` external-tab fallback (active when `--remote-chromium` is disabled) | **Live (2.2.26)** |

## Where to go next

::::cards
:::card title="AI Agent Setup & Prompts" href="/docs/agent-prompts" tag="Fastest" icon="spark"
Drop-in prompts for Claude Code, Codex, Cursor, Windsurf, and Antigravity — or pass `/llms-full.txt`.
:::
:::card title="Manual Setup Guide" href="/docs/quickstart" tag="5 min" icon="book"
Step-by-step setup from Google sign-in and `whk_...` secret generation to rendering `<WormholeFrame />`.
:::
:::card title="Code Examples" href="/docs/examples" tag="6 stacks" icon="code"
Copy-pasteable backend and frontend templates for Next.js, Express, FastAPI, Go, Vanilla JS, and cURL.
:::
:::card title="Static Sites & Serverless" href="/docs/static-sites" tag="Zero VPS" icon="layers"
Pair GitHub Pages, Cloudflare Pages, Netlify, or Vercel static sites with a 50-line serverless function.
:::
:::card title="Custom-Domain Serving" href="/docs/custom-domains" tag="New" icon="globe"
Serve Wormhole's iframe shell and proxied routes on your own domain via path rewrite or CNAME subdomain.
:::
:::card title="HTTP API Reference" href="/docs/api" tag="OpenAPI 3.1" icon="terminal"
Inspect exact request/response payloads, status codes, `/p/<token>/...`, and `/dashboard/*` routes.
:::
::::

Operating your own instance or developing on Windows? See [Self-Hosting & Deployment](/docs/self-hosting), [Metering, Cookies & Security](/docs/concepts), and [Local Development on Windows (WSL)](/docs/wsl).
