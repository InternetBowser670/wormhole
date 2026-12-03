---
title: Overview & Early-Adopter Status
description: What Wormhole v1 (0.4.0) does today, how the architecture works, and what is still coming before 1.0 and v2.
eyebrow: Getting Started
---

:::warning Early Adopter Preview — Wormhole v1 is not yet feature-complete
You are reading documentation for **Wormhole `0.4.0`** (pre-1.0). Core embedder APIs (`POST /v1/users`, `POST /v1/sessions`), hashed API secret rotation, admin balance editing, per-session concurrency metering, the live iframe shell, and TypeScript `<WormholeFrame>` are live and free to test.

**Not built yet:** JavaScript rewriting, WebSockets, in-proxy OAuth/Google sign-in, multi-instance load balancing (v1.x), custom-domain serving, egress IP rotation, and v2 encrypted byte tunneling / billing (`POST /v1/topup` remains unmounted and returns `404`). Read the full [Limitations & Roadmap](/docs/roadmap) before shipping to production users.
:::

Wormhole is a hosted **C++20 web proxy** built for site operators running browser-in-a-page experiences (similar in shape to CroxyProxy or PeteZah). You authenticate your backend with a hashed API secret, mint short-lived browse sessions for your visitors, and render one iframe component on your page:

```tsx title="BrowseView.tsx"
import { WormholeFrame } from "@wormhole/embed";

export function BrowseView({ iframeUrl }: { iframeUrl: string }) {
  return <WormholeFrame sessionUrl={iframeUrl} title="Browse" />;
}
```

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

## What works today in `0.4.0`

| Capability | Status in `0.4.0` |
| --- | --- |
| Google OAuth dashboard (`/dashboard`) & hashed API secret rotation | **Live** |
| `POST /v1/users` & `POST /v1/sessions` (256-bit hashed browse tokens) | **Live** |
| HTTP & HTTPS upstream fetching (OpenSSL TLS + SNI + chunked decoding) | **Live** |
| HTML & CSS URL rewriting (`href`, `src`, `srcset`, `<base>`, `meta refresh`, CSS `url()`/`@import`, `Location`) | **Live** |
| Per-user, per-site server-side cookie jar (`Set-Cookie` stripped from client) | **Live** |
| Single-transaction SQLite byte metering & per-session in-flight cap (default `16`) | **Live** |
| SSRF guard blocking private, loopback, link-local, and unspecified IPs on targets & redirects | **Live** |
| Live iframe URL-bar browse shell (`web/frame/`) & TypeScript `<WormholeFrame>` | **Live** |
| Free-Tier Browser Demo (`/demo`) with DuckDuckGo HTML, Google Search, and 3 tabs | **Live** |
| Billing / `POST /v1/topup` (x402 v2) | **Unmounted (`404`) — v2** |
| JavaScript rewriting, WebSockets, in-proxy OAuth | **Planned — v2** |

## Where to go next

- **Start integrating in 5 minutes:** follow the [Early-Adopter Setup Guide](/docs/quickstart).
- **Running a static site (GitHub Pages / Cloudflare / Netlify)?** Follow [Static Sites & Serverless Backends](/docs/static-sites).
- **Copy working code:** browse the [Code Examples](/docs/examples) for Next.js, Express, Python, Go, Vanilla JS, and `cURL`.
- **Let your coding agent wire it up:** grab a ready-made prompt from [AI Agent Prompts](/docs/agent-prompts) or point your agent at [`/llms-full.txt`](/llms-full.txt).
- **Inspect exact payloads & status codes:** read the [HTTP API Reference](/docs/api).
- **Run your own C++ instance:** see [Self-Hosting & Deployment](/docs/self-hosting).
