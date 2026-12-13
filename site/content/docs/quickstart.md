---
title: Manual Setup Guide
description: Step-by-step manual setup from Google sign-in and API secret creation to creating users, minting sessions, and embedding WormholeFrame.
eyebrow: Getting Started
---

:::tip Fastest path: let a coding agent do Steps 3–6 for you
Using **Claude Code, Codex, Cursor, Windsurf, or Antigravity**? Generate your API secret in Step 1 below, save it to `.env.local`, and then paste our one-shot prompt from [AI Agent Setup & Prompts](/docs/agent-prompts) (or pass [`/llms-full.txt`](/llms-full.txt)) to wire up your backend and `<WormholeFrame />` automatically.
:::

This guide walks through the manual setup from zero to a working embedded Wormhole proxy in about five minutes. Start free with the one-time **Operator Trial** (10 minutes or 40 MB) in `/dashboard`, then top up with x402 USDC on Base (**$12 / month** for 200 GB, **$0.03 / GB** overage).

:::info Prerequisites
- A Google account to sign in to the [Embedder Dashboard](/dashboard).
- A backend server (Next.js Route Handler, Express, FastAPI, Go, etc.) — or, if you run a pure static site on GitHub Pages / Cloudflare Pages / Netlify, a single free-tier serverless function (see [Static Sites & Serverless Backends](/docs/static-sites)) — where you can safely keep `WORMHOLE_API_SECRET`.
- A frontend page that can render an `<iframe>` or React `<WormholeFrame />`.
:::

## Step 1 — Sign in & generate your API secret

1. Open the [Embedder Dashboard](/dashboard) and click **Sign in with Google**.
2. In the **API secret** card, click **Generate API secret**.
3. Copy the `whk_...` value immediately and store it in your backend environment (for example `.env.local` or your deployment secrets manager):

```bash title=".env.local"
WORMHOLE_API_ORIGIN=https://wormhole-api.internetbowser.com
WORMHOLE_API_SECRET=whk_replace_with_your_one_time_secret
```

:::caution Secrets are shown once and stored hashed
Wormhole stores only the SHA-256 hash of your API secret plus its 12-character non-secret prefix (`whk_xxxxxxxx`). If you lose the secret, click **Rotate API secret** in `/dashboard` — rotating immediately invalidates the old secret.

Never put `WORMHOLE_API_SECRET` in `NEXT_PUBLIC_*`, `VITE_*`, or any client-side JavaScript bundle.
:::

## Step 2 — Activate your Operator Trial or top up balance

New embedder accounts start with a byte balance of **`0`**.

- On the **hosted Wormhole API** (`https://wormhole-api.internetbowser.com`), open `/dashboard` and click **Start free trial** for a once-per-account **Operator Trial** (10 minutes or 40 MB, audio/video streams off on v1), or top up bandwidth directly via **x402 USDC on Base** (`POST /v1/topup`, **$12 / 200 GB** Operator plan or **$0.03 / GB** overage). You can also test browsing anytime in the [Free-Tier Browser Demo](/demo) (5 MiB / 24h, 60 requests / 24h).
- If you are **self-hosting**, sign in once, add your Google email or subject to the SQLite `admins` table (see [Self-Hosting](/docs/self-hosting)), and then use `/admin` (`POST /dashboard/balance` or **Grant unlimited**) to fund your embedder account.

:::tip How budgets work
Before every upstream fetch, Wormhole checks two budgets:
1. The **end user's** `remainingBytes` must be `> 0`.
2. Your **embedder's** `balance` must be `> 0` — unless an admin granted your embedder **unlimited embed** (which skips only the embedder balance check; a user at `0` is still refused with HTTP `403`).
:::

## Step 3 — Create an end user (`POST /v1/users`)

Each visitor or logged-in user on your site maps to a Wormhole end-user ID (`usr_...`). Create one on your backend and persist that `id` alongside your own user or session record so their server-side cookies and remaining byte budget persist across browse sessions.

```bash title="Create an end user"
curl -sS -X POST "$WORMHOLE_API_ORIGIN/v1/users" \
  -H "Authorization: Bearer $WORMHOLE_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"remainingBytes": 10485760}'
```

Expected response (`201 Created`, `Cache-Control: no-store`):

```json title="201 Created"
{
  "id": "usr_7f9a3d02b1c4e8a91234567890abcdef",
  "embedderId": "110248495921238986420",
  "remainingBytes": 10485760,
  "consumedBytes": 0
}
```

- `remainingBytes` is optional; if omitted, Wormhole defaults to `1048576` (1 MiB).
- Every user you create appears in the **End users** summary on your `/dashboard`.

## Step 4 — Mint a short-lived browse session (`POST /v1/sessions`)

When a visitor opens your browse page, have your backend exchange their `usr_...` ID for a short-lived browse token (256-bit random, stored SHA-256 hashed, default TTL 1 hour / `3600` seconds, allowed range `60`–`86400`):

```bash title="Mint a browse session"
curl -sS -X POST "$WORMHOLE_API_ORIGIN/v1/sessions" \
  -H "Authorization: Bearer $WORMHOLE_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
    "userId": "usr_7f9a3d02b1c4e8a91234567890abcdef",
    "ttlSeconds": 3600
  }'
```

Expected response (`201 Created`, `Cache-Control: no-store`):

```json title="201 Created"
{
  "token": "a4f9...64_hex_chars...",
  "userId": "usr_7f9a3d02b1c4e8a91234567890abcdef",
  "expiresAt": "2026-12-03T12:30:00Z",
  "expiresIn": 3600,
  "iframeUrl": "https://wormhole-api.internetbowser.com/frame/?token=a4f9..."
}
```

Return **only** `iframeUrl` and `expiresAt` to your frontend (you can optionally append `&url=https%3A%2F%2Fexample.com` to pre-fill the iframe shell's address bar).

## Step 5 — Render `<WormholeFrame>` in your frontend

Pass `session.iframeUrl` straight to `<WormholeFrame>`:

```tsx title="components/WormholeFrame.tsx"
import type { ReactElement } from "react";

export interface WormholeFrameProps {
  sessionUrl: string;
  title: string;
}

export function WormholeFrame({ sessionUrl, title }: WormholeFrameProps): ReactElement {
  return <iframe src={sessionUrl} title={title} />;
}
```

Or copy `web/embed/WormholeFrame.tsx` directly from the Wormhole repository, then wrap it in a sized container:

```tsx title="app/browse/page.tsx"
<div className="wormhole-viewport">
  <WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
</div>
```

When loaded with a minted `?token=<token>`, Wormhole's iframe shell renders a live URL bar that defaults to **v2** (browser-side TLS + HTML/CSS/JS rewriter over `/t/<token>/...`, with automatic on-demand Hybrid Remote Chromium `/r/<token>/ws` for Google Accounts when `--remote-chromium` is enabled or `#google=` external-tab fallback when disabled, and automatic v1 `/p/<token>/...` fallback when Service Workers are unavailable or `?transport=v1` is passed).

## Step 6 — Verify locally before shipping

Check the API health endpoint first:

```bash title="Verify API reachability"
curl -sS "$WORMHOLE_API_ORIGIN/status"
# {"ok":true,"version":"{{VERSION}}","remoteChromium":false}
```

If you want a completely local loop without touching the hosted API, start the local C++ server from the repo root:

::::tabs
:::tab Linux / macOS
```bash title="Run local Wormhole server"
sh scripts/start.sh
```
:::
:::tab Windows (PowerShell)
```powershell title="Run local Wormhole server"
.\scripts\start.ps1
```
:::
::::

## Production checklist

Before sending live traffic to your integration, double-check every box:

- [ ] `WORMHOLE_API_SECRET` lives exclusively on your backend (zero occurrences in client bundles or git history).
- [ ] Your backend persists each visitor's `usr_...` ID so cookies and per-user byte limits survive across sessions.
- [ ] Your backend caches or mints sessions with `Cache-Control: no-store` and refreshes before `expiresAt` (default 1 hour).
- [ ] Your frontend handles session minting errors cleanly (`401` invalid/rotated secret, `404` unknown user) and sets an explicit width/height on the iframe container.
- [ ] You understand the v2 vs. v1 boundary: default v2 sessions (`?transport=v2`) handle JavaScript SPAs and proxied `ws://`/`wss://` WebSockets inside the browser, while v1 fallback (`?transport=v1`) rewrites HTML and CSS only.

Ready for full framework templates? Head to [Code Examples](/docs/examples) or copy a drop-in prompt from [AI Agent Prompts](/docs/agent-prompts).
