---
title: Wormhole API Documentation & v1 Overview
description: "Official Wormhole API documentation for v1 ({{VERSION}}): architecture, backend session endpoints, React embed SDK, CLI, and v2 roadmap."
eyebrow: Getting Started
---

:::info Wormhole v1 ({{VERSION}}) scope
You are reading documentation for **Wormhole `{{VERSION}}`**. v1 is free (`POST /v1/topup` remains unmounted and returns `404`) and includes the core embedder APIs (`POST /v1/users`, `POST /v1/sessions`), hashed API secret rotation, admin balance editing, per-session concurrency metering, the live iframe shell, and TypeScript `<WormholeFrame>`.

**Planned for v1.x & v2:** Multi-instance load balancing (v1.x), custom-domain serving, egress IP rotation, JavaScript rewriting, WebSockets, in-proxy OAuth/Google sign-in, and v2 encrypted byte tunneling / billing. Read [Limitations & Roadmap](/docs/roadmap) before shipping to production users.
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
Integrate Wormhole v1 ({{VERSION}}) into this repository.

First, fetch the full specification if you have web access: https://wormhole.internetbowser.com/llms-full.txt
Otherwise follow the exact Wormhole v1 contract below:
- API origin env var: `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- API secret env var: `WORMHOLE_API_SECRET` (format `whk_...`). SERVER-ONLY — never expose in client bundles, `NEXT_PUBLIC_*` / `VITE_*`, static HTML, or git.
- Create end user: `POST <origin>/v1/users` with `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- Mint browse session: `POST <origin>/v1/sessions` with `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` (`ttlSeconds` 60..86400) -> HTTP 201 `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>"}`.
- Do NOT implement billing (`POST /v1/topup` is unmounted in v1 and returns 404). v1 rewrites HTML and CSS on the server (no JS rewriting or WebSockets yet).

Tasks:
1. Inspect this repo's stack (Next.js, Express, FastAPI/Flask/Django, Go, or static site needing a serverless Worker/Function) and follow its existing conventions.
2. Add a server-only endpoint that persists one `usr_...` ID per visitor/account (re-creating on 404), mints a 1-hour browse session via `POST /v1/sessions`, and returns ONLY `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
3. Render `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` (strictly `{ sessionUrl, title }` -> `<iframe src={sessionUrl} title={title} />`) or an `<iframe>` in a sized container with loading, error, and session-refresh controls.
4. Update `.env.example` (never commit real secrets), verify zero secret leakage into client bundles, and run the project's typecheck/lint/tests.
:::

Prefer to wire it up step by step yourself? Follow the [Manual Setup Guide](/docs/quickstart) or copy directly from [Code Examples](/docs/examples).

## How v1 works

Every moving piece of the proxy hot path runs inside a single C++20 binary (`server/src/http/wormhole`) backed by one SQLite file:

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

### Core design principles

- **Your secret never touches the browser.** Only your server holds `whk_...`. The browser receives a short-lived `iframeUrl` bound to one `(embedder, end-user)` pair.
- **Origin isolation by default.** The iframe loads from Wormhole's origin (`https://wormhole-api.internetbowser.com`), so proxied pages cannot read your site's cookies or `localStorage`.
- **Transparent about v1 encryption.** Because v1 fetches and rewrites HTML/CSS on the C++ server, the Wormhole server reads proxied documents. **v1 is free** and never claims end-to-end blindness. The encrypted byte tunnel where Wormhole only forwards ciphertext arrives in **v2**.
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
| Billing / `POST /v1/topup` (x402 v2) | **Unmounted (`404`) — v2** |
| JavaScript rewriting, WebSockets, in-proxy OAuth | **Planned — v2** |

## Where to go next

- **Fastest integration (recommended):** let your coding agent wire everything up with [AI Agent Setup & Prompts](/docs/agent-prompts) or [`/llms-full.txt`](/llms-full.txt).
- **Prefer manual setup?** Follow the step-by-step [Manual Setup Guide](/docs/quickstart).
- **Running a static site (GitHub Pages / Cloudflare / Netlify)?** Follow [Static Sites & Serverless Backends](/docs/static-sites).
- **Copy working code:** browse the [Code Examples](/docs/examples) for Next.js, Express, Python, Go, Vanilla JS, and `cURL`.
- **Inspect exact payloads & status codes:** read the [HTTP API Reference](/docs/api).
- **Run your own C++ instance:** see [Self-Hosting & Deployment](/docs/self-hosting).
- **Develop locally on Windows?** Follow [Local Development on Windows (WSL)](/docs/wsl).
