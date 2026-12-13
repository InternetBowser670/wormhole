---
title: AI Agent Setup & Prompts
description: "The fastest way to integrate Wormhole ({{VERSION}}): copy one spec-accurate prompt into Claude Code, Codex, Cursor, Windsurf, or Antigravity, or hand your agent /llms-full.txt."
eyebrow: Getting Started
badge: Fastest
---

For most projects, **agentic setup is the fastest and safest way to integrate Wormhole**. Instead of wiring up environment variables, user-ID persistence, session minting, `Cache-Control: no-store`, error handling, and `<WormholeFrame />` by hand, let **Claude Code, Codex, Cursor, Windsurf, or Antigravity** inspect your codebase and build the exact integration for your stack.

Every prompt below encodes Wormhole `{{VERSION}}`'s exact API routes, security invariants, and v2/v1 boundaries so your agent will not hallucinate endpoints, leak `whk_...` secrets into client bundles, or put operator x402 billing inside visitor-facing bundles.

## How agentic setup works (60 seconds)

::::steps
:::step title="Generate your API secret"
Sign in at the [Embedder Dashboard](/dashboard), click **Generate API secret**, and save `WORMHOLE_API_SECRET` in your local `.env` or secret manager. *(Never paste your actual `whk_...` value into an AI chat.)*
:::
:::step title="Paste one prompt below"
Use the **Universal Auto-Detect prompt** for any repository, or pick a stack-specific prompt (`Next.js`, `Express`, `Python`, `Static Site`, `Custom Domain`, or `Self-Host`).
:::
:::step title="Review & run"
Your agent writes the backend endpoint + `<WormholeFrame />`, adds `.env.example`, verifies zero client-side secret leakage, and runs your test suite.
:::
::::

:::tip Give any coding agent the entire Wormhole docs in one URL
If your agent supports URL or `@web` context, attach our machine-readable Markdown endpoints directly:
- **Complete concatenated docs (recommended):** [`https://wormhole.internetbowser.com/llms-full.txt`](/llms-full.txt)
- **Concise page index:** [`https://wormhole.internetbowser.com/llms.txt`](/llms.txt)
:::

## 0. Universal auto-detect setup (recommended for any repo)

Works out of the box on Next.js, Express, FastAPI, Flask, Django, Go, Rails, or pure static sites (GitHub Pages / Cloudflare Pages / Netlify / Vercel):

:::prompt title="Auto-detect stack & integrate Wormhole" agents="Claude Code · Codex · Cursor · Windsurf · Antigravity"
Integrate Wormhole ({{VERSION}}) into this repository.

If you have web access, read the complete specification first: https://wormhole.internetbowser.com/llms-full.txt
Follow the exact Wormhole contract strictly:
- Base API origin: `WORMHOLE_API_ORIGIN` env var (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- Embedder API secret: `WORMHOLE_API_SECRET` env var (format `whk_...`). SERVER-ONLY — never expose in client bundles, `NEXT_PUBLIC_*` / `VITE_*`, static HTML, `wrangler.toml`, logs, or git.
- `POST <origin>/v1/users`:
  - Headers: `Authorization: Bearer <secret>`, `Content-Type: application/json`
  - Body: `{"remainingBytes": 10485760}` (optional, non-negative integer; defaults to 1048576)
  - Response: HTTP 201 JSON `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`
- `POST <origin>/v1/sessions`:
  - Headers: `Authorization: Bearer <secret>`, `Content-Type: application/json`
  - Body: `{"userId":"usr_...", "ttlSeconds": 3600}` (`ttlSeconds` optional, 60..86400)
  - Response: HTTP 201 JSON `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<public-base>/frame/?token=<token>[&enc=1]"}` (treat `iframeUrl` as opaque: if the embedder verifies a custom domain in `/dashboard`, Wormhole automatically switches `iframeUrl` to their custom subdomain or path-rewrite base without code changes)
- `iframeUrl` defaults to v2 (encrypted byte tunnel `/t/<token>/...`, browser-side TLS, HTML/CSS/JS rewriting, Service Worker, proxied WebSockets, OAuth popups, and on-demand Hybrid Remote Chromium `/r/<token>/ws` for Google Accounts when enabled or external `#google=` tab fallback when disabled; append `&transport=v1` for server-side HTML/CSS fallback).
- Operator billing (free 10 min / 40 MB Operator Trial, then $12 / 200 GB and $0.03 / GB overage via x402 `POST /v1/topup`) is handled by the operator in `/dashboard` or server scripts—do not put payment signing in visitor UI.

Tasks:
1. Inspect this repo to detect its framework/hosting model (full-stack app, separate API + SPA, or static site needing a single Cloudflare/Netlify/Vercel serverless function) and follow its existing conventions.
2. Implement a server-only session endpoint (`POST`) that:
   - Looks up or creates a persistent Wormhole `usr_...` ID per user/visitor (storing it in the app's DB, session, or an `HttpOnly; Secure` cookie, and transparently re-creating if Wormhole returns 404).
   - Calls `POST /v1/sessions` with `ttlSeconds: 3600`.
   - Returns ONLY `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
   - Handles 401/403/404/5xx upstream failures cleanly without leaking secrets.
3. Add a typed `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` component (strictly `{ sessionUrl, title }` -> `<iframe src={sessionUrl} title={title} />`) or equivalent static HTML `<iframe>` inside an explicitly sized container with loading, error, and session-refresh controls.
4. Update `.env.example` (or print exact secret-upload commands for serverless hosts), verify zero occurrences of `WORMHOLE_API_SECRET` in client bundles or committed files, and run the project's lint/typecheck/tests.
:::

## 1. Integrate Wormhole into a Next.js App Router app

:::prompt title="Next.js App Router + TypeScript full integration" agents="Claude Code · Codex · Cursor · Antigravity"
Integrate Wormhole ({{VERSION}}) into this Next.js App Router project.

Wormhole contract (follow strictly):
- Base API origin: `process.env.WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- Auth secret: `process.env.WORMHOLE_API_SECRET` (format `whk_...`). NEVER expose this in `NEXT_PUBLIC_*` or any Client Component.
- `POST <origin>/v1/users`:
  - Headers: `Authorization: Bearer <secret>`, `Content-Type: application/json`
  - Body: `{"remainingBytes": 10485760}` (optional, non-negative integer; defaults to 1048576)
  - Response: HTTP 201 JSON `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`
- `POST <origin>/v1/sessions`:
  - Headers: `Authorization: Bearer <secret>`, `Content-Type: application/json`
  - Body: `{"userId":"usr_...", "ttlSeconds": 3600}` (`ttlSeconds` optional, 60..86400)
  - Response: HTTP 201 JSON `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<public-base>/frame/?token=<token>[&enc=1]"}` (treat `iframeUrl` as opaque: if the embedder verifies a custom domain in `/dashboard`, Wormhole automatically switches `iframeUrl` to their custom subdomain or path-rewrite base without code changes)
- `iframeUrl` defaults to v2 (encrypted byte tunnel `/t/<token>/...`, browser-side TLS, HTML/CSS/JS rewriting, Service Worker, proxied WebSockets, OAuth popups, and on-demand Hybrid Remote Chromium `/r/<token>/ws` for Google Accounts when enabled or external `#google=` tab fallback when disabled; pass `?transport=v1` for server-side HTML/CSS fallback).
- Do not put operator x402 top-up (`POST /v1/topup`) or payment signing in visitor-facing bundles—top-ups happen in `/dashboard` or backend ops.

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
Add Wormhole ({{VERSION}}) proxied browsing to this Node.js/Express + React project.

Exact Wormhole API contract:
- Server env vars: `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`) and `WORMHOLE_API_SECRET` (`whk_...`, server-only).
- Create end user: `POST <origin>/v1/users` with `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- Mint browse session: `POST <origin>/v1/sessions` with `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` -> HTTP 201 `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"..."}`.
- Keep operator billing (`POST /v1/topup`) out of visitor UI; end users never pay.

Tasks:
1. Create a backend module `wormholeClient` wrapping `POST /v1/users` and `POST /v1/sessions` with timeouts and typed error handling.
2. Persist the mapping from our app's user/visitor ID to Wormhole's `usr_...` ID using this repo's existing database or session store so end-user cookies and remaining byte caps persist across sessions.
3. Mount `POST /api/wormhole/session` returning `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
4. Add `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` (strictly `{ sessionUrl, title }` rendering `<iframe src={sessionUrl} title={title} />`) plus a container component with explicit dimensions, retry on error, and a Refresh Session button.
5. Add unit tests mocking the Wormhole HTTP responses and run the existing test suite.
:::

## 3. Integrate Wormhole into a Python (FastAPI / Flask / Django) app

:::prompt title="Python backend integration (FastAPI / Flask / Django)" agents="Claude Code · Codex · Cursor · Antigravity"
Wire up Wormhole ({{VERSION}}) in this Python web application.

Wormhole API details:
- Read `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`) and `WORMHOLE_API_SECRET` (`whk_...`) from environment variables on the server only.
- `POST <origin>/v1/users` with header `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 returning `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- `POST <origin>/v1/sessions` with header `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` -> HTTP 201 returning `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"..."}`.
- Keep operator billing (`POST /v1/topup`) out of visitor UI; end users never pay.

Tasks:
1. Detect which framework this repo uses (FastAPI, Flask, or Django) and follow its existing conventions.
2. Add a service helper that creates/reuses a Wormhole `usr_...` ID per user/visitor and mints a 1-hour session via `POST /v1/sessions`.
3. Expose a backend endpoint that returns `{ "iframeUrl", "expiresAt", "expiresIn" }` with `Cache-Control: no-store` (never returning the `whk_...` secret).
4. Add or update the frontend template/component to embed `<iframe src="{iframeUrl}" title="Browse">` inside a full-height container with a clear error fallback and session refresh button.
5. Write pytest tests for happy path, 401 unauthorized secret, and 404 user-not-found recovery, and run pytest.
:::

## 4. Security & integration edge-case audit prompt

:::prompt title="Audit an existing Wormhole integration" agents="Claude Code · Codex · Cursor · Antigravity"
Audit this codebase's Wormhole ({{VERSION}}) integration for security, reliability, and spec compliance.

Check every item and report concrete file:line findings (fix any issues you find after reporting them):
1. Secret hygiene: verify `WORMHOLE_API_SECRET` (`whk_...`) never appears in client bundles, `NEXT_PUBLIC_*` / `VITE_*` env vars, logs, error responses, or git-tracked files.
2. Response caching: verify endpoints returning `iframeUrl` / browse tokens set `Cache-Control: no-store` so tokens are never cached by CDNs or shared proxies.
3. User persistence: verify each visitor reuses their `usr_...` ID across sessions instead of leaking a brand-new Wormhole user on every page load (which would lose server-side cookies and bypass per-user byte caps).
4. Cross-user isolation: verify one visitor cannot pass another visitor's `userId` to our session-minting endpoint.
5. Session expiry & error UX: verify the UI handles expired 1-hour tokens, HTTP 403 byte-limit responses, HTTP 503 per-session concurrency responses, and network errors cleanly.
6. Scope & billing hygiene: verify visitor bundles never call `POST /v1/topup` or import payment signers, and verify `<WormholeFrame />` keeps target-site and OAuth cookies isolated inside the browse session.
7. Custom-domain hygiene (if configured): verify `session.iframeUrl` is passed verbatim to `<WormholeFrame />` (never rewriting its origin in client code), verify app auth cookies are host-only (not scoped to `.embedder.com`) when using a dedicated subdomain, verify same-domain path rewrites use a neutral prefix (not `/proxy`) with encoded targets enabled and iframe sandboxing warnings reviewed, and verify `/v1/*` API calls still target Wormhole's primary API origin (not the custom domain).
:::

## 5. Self-host Wormhole on a Linux VPS (systemd + Caddy)

:::prompt title="Self-host Wormhole C++ server on Ubuntu/Debian" agents="Claude Code · Codex · Cursor · Antigravity"
Help me deploy a self-hosted Wormhole ({{VERSION}}) single-box instance on Ubuntu/Debian Linux.

Verified Wormhole deployment rules:
- One C++20 binary (`server/src/http/wormhole`) + one SQLite file (`/var/lib/wormhole/wormhole.sqlite`). Do NOT install Node, Redis, Docker, or a second database on the proxy host.
- Dependencies: `sudo apt install g++ make libsqlite3-dev libssl-dev`.
- Build on the Linux host: `make -C server/src/http` (never copy a Windows `.exe`).
- Listen on `127.0.0.1:8080` only; terminate visitor TLS on Caddy (`reverse_proxy 127.0.0.1:8080`).
- `--public-origin` must match the public HTTPS origin with NO trailing slash.
- Single-host deploy (no separate Next.js site): pass `--dashboard-origin self` so `/dashboard/` is served directly by the C++ server.
- Google OAuth credentials: set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in a root-only systemd `EnvironmentFile` (never committed to git). Do not put `${GOOGLE_CLIENT_ID}` on `ExecStart`; the server reads those variables itself. `--google-client-id` and `--google-client-secret` still override the environment when passed with real values.
- Admin is NOT a CLI flag — after starting once so the SQLite file is initialized, seed an admin with:
  `sqlite3 /var/lib/wormhole/wormhole.sqlite "INSERT INTO admins (entry) VALUES ('you@example.com');"`
- Backup copies `/var/lib/wormhole/wormhole.sqlite` (SQLite WAL — cookies live inside the `cookies` table in the same database, no separate `.jar` file) while `wormhole.service` is stopped.
- Optional custom-subdomain support: pass `--trust-proxy 127.0.0.1` and configure Caddy `on_demand_tls` with `ask http://127.0.0.1:8080/internal/tls-check`.

Generate:
1. The exact build & install commands.
2. `/etc/systemd/system/wormhole.service` (with `LimitNOFILE=65536` and `EnvironmentFile=/etc/wormhole/env`).
3. `/etc/caddy/Caddyfile` for my public hostname.
4. Post-deploy verification commands (`curl /status`, admin SQLite seed, and a `POST /v1/users` + `POST /v1/sessions` smoke test).
:::

## 6. Static site (GitHub Pages / Cloudflare Pages / Netlify / Vercel) + serverless backend

:::prompt title="Static HTML/JS site + serverless Wormhole session minter" agents="Claude Code · Codex · Cursor · Antigravity"
Add Wormhole ({{VERSION}}) proxied browsing to this static HTML/CSS/JS site using a single serverless function so `WORMHOLE_API_SECRET` never reaches the browser.

Exact Wormhole contract:
- Wormhole API origin: `WORMHOLE_API_ORIGIN` (default `https://wormhole-api.internetbowser.com`, strip trailing slash).
- Embedder secret: `WORMHOLE_API_SECRET` (`whk_...`, stored ONLY in platform secrets — NEVER in static HTML, client JS, `wrangler.toml`, or git).
- `POST <origin>/v1/users` with `Authorization: Bearer <secret>` and JSON `{"remainingBytes": 10485760}` -> HTTP 201 `{"id":"usr_...","embedderId":"...","remainingBytes":...,"consumedBytes":0}`.
- `POST <origin>/v1/sessions` with `Authorization: Bearer <secret>` and JSON `{"userId":"usr_...","ttlSeconds":3600}` -> HTTP 201 `{"token":"...","userId":"...","expiresAt":"...","expiresIn":3600,"iframeUrl":"<origin>/frame/?token=<token>"}`.
- Keep operator billing (`POST /v1/topup`) out of visitor UI; end users never pay.

Tasks:
1. Detect how this static site is hosted (GitHub Pages -> Cloudflare Worker; Cloudflare Pages -> `functions/api/wormhole-session.js`; Netlify -> `netlify/functions/wormhole-session.mjs`; Vercel -> `api/wormhole-session.js`). If unclear, default to a Cloudflare Worker (`worker.js` + `wrangler.toml`) with strict `ALLOWED_ORIGIN` CORS checking.
2. Implement the serverless `POST` endpoint that:
   - Reads the visitor's `usr_...` ID from an `HttpOnly; Secure` cookie (`wh_end_user`), creating a user via `POST /v1/users` only when absent (or on 404 recovery) so cookies and per-user byte caps persist across sessions.
   - Mints a 1-hour browse session via `POST /v1/sessions`.
   - Returns ONLY `{ iframeUrl, expiresAt, expiresIn }` with `Cache-Control: no-store`.
3. Add or update the static HTML page (`index.html` or `browse.html`) to fetch the endpoint with `credentials: "include"`, mount `<iframe src={iframeUrl} title="Browse">` inside a full-height container, and include a "New session" button + error handling.
4. Print the exact deploy & secret-upload commands (`wrangler secret put WORMHOLE_API_SECRET`, etc.) and verify zero secret values exist in any committed file.
:::

## 7. Configure a custom domain (path rewrite or dedicated subdomain)

:::prompt title="Add zero-code Wormhole custom-domain serving to this repo" agents="Claude Code · Codex · Cursor · Windsurf · Antigravity"
Configure zero-code custom-domain serving for Wormhole ({{VERSION}}) in this repository.

Read the custom-domain specification first if you have web access: https://wormhole.internetbowser.com/docs/custom-domains (or https://wormhole.internetbowser.com/llms-full.txt).

Exact Wormhole custom-domain contract:
- Do NOT change `<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />` or rewrite `session.iframeUrl` in client code. Once verified in `/dashboard`, `POST https://wormhole-api.internetbowser.com/v1/sessions` automatically returns `iframeUrl` under the embedder's verified base (`https://embedder.com/<prefix>/frame/?token=<tok>&enc=1` or `https://<sub.embedder.com>/frame/?token=<tok>`).
- Backend calls to `POST /v1/users` and `POST /v1/sessions` MUST continue targeting Wormhole's primary API origin (`WORMHOLE_API_ORIGIN`), NEVER the custom domain (custom domains strictly serve only `/frame/*`, `/url.js`, `/backend.js`, `/remote-client.js`, `/tunnel.js`, `/mux.js`, `/tls.js`, `/x509.js`, `/cookie-jar.js`, `/http-client.js`, `/h2-client.js`, `/proto-wasm.js`, `/ws-client.js`, `/rewriter.js`, `/js-rewriter.js`, `/js-runtime.js`, `/runtime-bundle.js`, `/p/*`, `/t/*`, and `/r/*`, returning HTTP 403 on `/dashboard*`, `/admin*`, `/auth/*`, and `/v1/*`).
- Two zero-code modes exist:
  1. Same-domain path rewrite (`https://embedder.com/<neutral-prefix>`): requires declarative reverse-proxy rewrites (Vercel `vercel.json`, Netlify `_redirects`/`netlify.toml`, Cloudflare Rules, Nginx, or Caddy), a neutral prefix (avoid `/proxy`; reserved segments like `/p`, `/frame`, `/dashboard`, `/admin`, `/auth`, `/v1`, `/internal`, `/.well-known` are rejected), and encoded targets (`/p/<token>/e/<base64url>`). Warn the user clearly about same-origin exposure (non-`HttpOnly` cookies, `localStorage`, same-origin APIs unless sandboxed; Wormhole still strips incoming `Cookie`/`Authorization` before upstream fetches) and host proxy limits (timeouts, payload caps, egress billing, no WebSockets/v2 tunnel; incompatible with pure static hosts like GitHub Pages).
  2. Dedicated subdomain (`https://<sub.embedder.com>`): works with every host including GitHub Pages via DNS `CNAME`, preserves origin isolation, and supports WebSockets/v2 tunnels. Audit this repo's cookies to make sure main-site auth cookies are host-only (no `Domain=.embedder.com`).
- Ownership verification uses either DNS TXT `_wormhole-verify.<host>` = `wormhole-verify=<whv_...>` or static HTTP file `/.well-known/wormhole-verify.txt` containing `wormhole-verify=<whv_...>`.

Tasks:
1. Inspect this repository's hosting platform (Vercel, Netlify, Cloudflare, Nginx/Caddy, or GitHub Pages) and recommend the appropriate mode (or apply the mode I specify).
2. If using **same-domain path rewrite**:
   - Add the declarative rewrite rule for a neutral prefix (default `/portal` unless I name another) forwarding to `https://wormhole-api.internetbowser.com/:path*` (keeping existing app routes untouched and forwarding `X-Forwarded-Host`).
   - Add a placeholder/instructions for `public/.well-known/wormhole-verify.txt` (or the DNS TXT record) and review `<iframe sandbox=...>` isolation if needed.
3. If using **dedicated subdomain**:
   - Print the exact DNS `TXT` verification record and `CNAME` record (plus Caddy `on_demand_tls` `/internal/tls-check` snippet if self-hosting), and audit any `Set-Cookie` / session cookie config in this repo to ensure cookies are host-only.
4. Verify `session.iframeUrl` is passed unmodified to the iframe, verify `/v1/*` still uses `WORMHOLE_API_ORIGIN`, and run the repo's lint/build/tests.
:::
