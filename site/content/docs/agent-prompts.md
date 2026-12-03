---
title: AI Agent Prompts
description: Copy-pasteable, spec-accurate prompts for Claude Code, Cursor, Codex, Windsurf, and Antigravity to wire up or audit Wormhole v1.
eyebrow: Integration & Code
badge: Copy
---

Use these prompts directly in **Claude Code, Codex, Cursor, Windsurf, or Antigravity**. Each prompt encodes Wormhole `0.4.0`'s exact API routes, security invariants, and v1 boundaries so your agent does not hallucinate endpoints, leak `whk_...` secrets to client code, or assume v2 features that are not shipped yet.

:::tip Feed the full docs to any coding agent in one URL
If your agent supports URL or `@web` context, give it our machine-readable Markdown endpoints:
- **Concise index:** [`https://wormhole.internetbowser.com/llms.txt`](/llms.txt)
- **Complete concatenated docs:** [`https://wormhole.internetbowser.com/llms-full.txt`](/llms-full.txt)
:::

## 1. Integrate Wormhole into a Next.js App Router app

:::prompt title="Next.js App Router + TypeScript full integration" agents="Claude Code · Codex · Cursor · Antigravity"
Integrate Wormhole v1 (0.4.0) into this Next.js App Router project.

Wormhole v1 contract (follow strictly):
- Base API origin: `process.env.WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- Auth secret: `process.env.WORMHOLE_API_SECRET` (format `whk_...`). NEVER expose this in `NEXT_PUBLIC_*` or any Client Component.
- `POST <origin>/v1/users`:
  - Headers: `Authorization: Bearer <secret>`, `Content-Type: application/json`
  - Body: `{"remainingBytes": 10485760}` (optional, non-negative integer; defaults to 1048576)
  - Response: HTTP 201 JSON `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`
- `POST <origin>/v1/sessions`:
  - Headers: `Authorization: Bearer <secret>`, `Content-Type: application/json`
  - Body: `{"userId":"usr_...", "ttlSeconds": 3600}` (`ttlSeconds` optional, 60..86400)
  - Response: HTTP 201 JSON `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>"}`
- `POST /v1/topup` is NOT mounted in v1 (returns 404). Do not implement billing or top-up UI.
- v1 rewrites HTML and CSS on the server (leaving JavaScript untouched; no WebSockets).

Tasks:
1. Inspect how this project stores users/sessions and environment variables.
2. Add a server-only Route Handler `POST /api/wormhole/session` that:
   - Looks up or creates a persistent `wormholeUserId` (`usr_...`) for the current user/visitor via `POST /v1/users`.
   - Calls `POST /v1/sessions` with `ttlSeconds: 3600`.
   - Returns ONLY `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
   - Handles 401/403/404/5xx upstream failures cleanly without leaking secrets.
3. Add a typed `WormholeFrame` component (`{ sessionUrl: string; title: string }` rendering only `<iframe src={sessionUrl} title={title} />`) and a Client Component browse page that fetches `/api/wormhole/session`, displays loading/error states, allows renewing an expired session, and sizes the iframe container cleanly.
4. Update `.env.example` with `WORMHOLE_API_ORIGIN` and `WORMHOLE_API_SECRET` placeholders.
5. Run typecheck/lint/build and verify zero occurrences of `WORMHOLE_API_SECRET` in client bundles.
:::

## 2. Integrate Wormhole into an Express / Node backend + React frontend

:::prompt title="Node.js / Express backend + React frontend integration" agents="Claude Code · Codex · Cursor · Antigravity"
Add Wormhole v1 (0.4.0) proxied browsing to this Node.js/Express + React project.

Exact Wormhole v1 API contract:
- Server env vars: `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`) and `WORMHOLE_API_SECRET` (`whk_...`, server-only).
- Create end user: `POST <origin>/v1/users` with `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- Mint browse session: `POST <origin>/v1/sessions` with `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` -> HTTP 201 `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"..."}`.
- Do NOT implement billing (`POST /v1/topup` is unmounted in v1).

Tasks:
1. Create a backend module `wormholeClient` wrapping `POST /v1/users` and `POST /v1/sessions` with timeouts and typed error handling.
2. Persist the mapping from our app's user/visitor ID to Wormhole's `usr_...` ID using this repo's existing database or session store so end-user cookies and remaining byte caps persist across sessions.
3. Mount `POST /api/wormhole/session` returning `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
4. Add `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` (strictly `{ sessionUrl, title }` rendering `<iframe src={sessionUrl} title={title} />`) plus a container component with explicit dimensions, retry on error, and a Refresh Session button.
5. Add unit tests mocking the Wormhole HTTP responses and run the existing test suite.
:::

## 3. Integrate Wormhole into a Python (FastAPI / Flask / Django) app

:::prompt title="Python backend integration (FastAPI / Flask / Django)" agents="Claude Code · Codex · Cursor · Antigravity"
Wire up Wormhole v1 (0.4.0) in this Python web application.

Wormhole v1 API details:
- Read `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`) and `WORMHOLE_API_SECRET` (`whk_...`) from environment variables on the server only.
- `POST <origin>/v1/users` with header `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 returning `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- `POST <origin>/v1/sessions` with header `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` -> HTTP 201 returning `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"..."}`.
- `POST /v1/topup` does not exist in v1; do not add billing code.

Tasks:
1. Detect which framework this repo uses (FastAPI, Flask, or Django) and follow its existing conventions.
2. Add a service helper that creates/reuses a Wormhole `usr_...` ID per user/visitor and mints a 1-hour session via `POST /v1/sessions`.
3. Expose a backend endpoint that returns `{ "iframeUrl", "expiresAt", "expiresIn" }` with `Cache-Control: no-store` (never returning the `whk_...` secret).
4. Add or update the frontend template/component to embed `<iframe src="{iframeUrl}" title="Browse">` inside a full-height container with a clear error fallback and session refresh button.
5. Write pytest tests for happy path, 401 unauthorized secret, and 404 user-not-found recovery, and run pytest.
:::

## 4. Security & v1 edge-case audit prompt

:::prompt title="Audit an existing Wormhole v1 integration" agents="Claude Code · Codex · Cursor · Antigravity"
Audit this codebase's Wormhole v1 (0.4.0) integration for security, reliability, and spec compliance.

Check every item and report concrete file:line findings (fix any issues you find after reporting them):
1. Secret hygiene: verify `WORMHOLE_API_SECRET` (`whk_...`) never appears in client bundles, `NEXT_PUBLIC_*` / `VITE_*` env vars, logs, error responses, or git-tracked files.
2. Response caching: verify endpoints returning `iframeUrl` / browse tokens set `Cache-Control: no-store` so tokens are never cached by CDNs or shared proxies.
3. User persistence: verify each visitor reuses their `usr_...` ID across sessions instead of leaking a brand-new Wormhole user on every page load (which would lose server-side cookies and bypass per-user byte caps).
4. Cross-user isolation: verify one visitor cannot pass another visitor's `userId` to our session-minting endpoint.
5. Session expiry & error UX: verify the UI handles expired 1-hour tokens, HTTP 403 byte-limit responses, HTTP 503 per-session concurrency responses, and network errors cleanly.
6. v1 scope honesty: verify no code calls unmounted `POST /v1/topup` or promises client-side JS rewriting / WebSockets / end-to-end encryption in v1.
:::

## 5. Self-host Wormhole on a Linux VPS (systemd + Caddy)

:::prompt title="Self-host Wormhole C++ server on Ubuntu/Debian" agents="Claude Code · Codex · Cursor · Antigravity"
Help me deploy a self-hosted Wormhole v1 (0.4.0) single-box instance on Ubuntu/Debian Linux.

Verified Wormhole v1 deployment rules:
- One C++20 binary (`server/src/http/wormhole`) + one SQLite file (`/var/lib/wormhole/wormhole.sqlite`). Do NOT install Node, Redis, Docker, or a second database on the proxy host.
- Dependencies: `sudo apt install g++ make libsqlite3-dev libssl-dev`.
- Build on the Linux host: `make -C server/src/http` (never copy a Windows `.exe`).
- Listen on `127.0.0.1:8080` only; terminate visitor TLS on Caddy (`reverse_proxy 127.0.0.1:8080`).
- `--public-origin` must match the public HTTPS origin with NO trailing slash.
- Single-host deploy (no separate Next.js site): pass `--dashboard-origin self` so `/dashboard/` is served directly by the C++ server.
- Google OAuth dashboard flags: `--google-client-id` and `--google-client-secret` (loaded from a root-only systemd `EnvironmentFile`, never committed to git).
- Admin is NOT a CLI flag — after starting once so the SQLite file is initialized, seed an admin with:
  `sqlite3 /var/lib/wormhole/wormhole.sqlite "INSERT INTO admins (entry) VALUES ('you@example.com');"`
- Backup copies both `/var/lib/wormhole/wormhole.sqlite` and `/var/lib/wormhole/wormhole.sqlite.jar` while `wormhole.service` is stopped.

Generate:
1. The exact build & install commands.
2. `/etc/systemd/system/wormhole.service` (with `LimitNOFILE=65536` and `EnvironmentFile=/etc/wormhole/env`).
3. `/etc/caddy/Caddyfile` for my public hostname.
4. Post-deploy verification commands (`curl /status`, admin SQLite seed, and a `POST /v1/users` + `POST /v1/sessions` smoke test).
:::

## 6. Static site (GitHub Pages / Cloudflare Pages / Netlify / Vercel) + serverless backend

:::prompt title="Static HTML/JS site + serverless Wormhole session minter" agents="Claude Code · Codex · Cursor · Antigravity"
Add Wormhole v1 (0.4.0) proxied browsing to this static HTML/CSS/JS site using a single serverless function so `WORMHOLE_API_SECRET` never reaches the browser.

Exact Wormhole v1 contract:
- Wormhole API origin: `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- Embedder secret: `WORMHOLE_API_SECRET` (`whk_...`, stored ONLY in platform secrets — NEVER in static HTML, client JS, `wrangler.toml`, or git).
- `POST <origin>/v1/users` with `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- `POST <origin>/v1/sessions` with `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` -> HTTP 201 `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>"}`.
- `POST /v1/topup` is NOT mounted in v1.

Tasks:
1. Detect how this static site is hosted (GitHub Pages -> Cloudflare Worker; Cloudflare Pages -> `functions/api/wormhole-session.js`; Netlify -> `netlify/functions/wormhole-session.mjs`; Vercel -> `api/wormhole-session.js`). If unclear, default to a Cloudflare Worker (`worker.js` + `wrangler.toml`) with strict `ALLOWED_ORIGIN` CORS checking.
2. Implement the serverless `POST` endpoint that:
   - Reads the visitor's `usr_...` ID from an `HttpOnly; Secure` cookie (`wh_end_user`), creating a user via `POST /v1/users` only when absent (or on 404 recovery) so cookies and per-user byte caps persist across sessions.
   - Mints a 1-hour browse session via `POST /v1/sessions`.
   - Returns ONLY `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
3. Add or update the static HTML page (`index.html` or `browse.html`) to fetch the endpoint with `credentials: "include"`, mount `<iframe src={iframeUrl} title="Browse">` inside a full-height container, and include a "New session" button + error handling.
4. Print the exact deploy & secret-upload commands (`wrangler secret put WORMHOLE_API_SECRET`, etc.) and verify zero secret values exist in any committed file.
:::
