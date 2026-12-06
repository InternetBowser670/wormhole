---
title: Static Sites & Serverless Backends
description: Step-by-step backend setup for static site owners (GitHub Pages, Cloudflare Pages, Netlify, Vercel static, S3) using a single free-tier serverless function.
eyebrow: Integration & Code
---

If your site is pure static HTML, CSS, and JavaScript (hosted on **GitHub Pages, Cloudflare Pages, Netlify, Vercel, Neocities, or S3**), you do **not** need a full VPS or backend framework to integrate Wormhole v1.

You only need **one tiny serverless function** (about 50 lines of JavaScript) to keep your `WORMHOLE_API_SECRET` off the browser and mint `iframeUrl` sessions for visitors.

:::caution Why you cannot call `/v1/sessions` directly from static HTML
Your `whk_...` embedder secret authorizes creating end users and minting sessions billed against your embedder balance. If you put `whk_...` in client-side JavaScript, anyone opening DevTools can copy it and exhaust your account.

Putting `whk_...` inside a free-tier Cloudflare Worker, Cloudflare Pages Function, Netlify Function, or Vercel Function keeps the secret completely hidden on the server while your site stays 100% static.
:::

## How the static-site setup works

:::diagram kind="static-serverless" title="Static site + serverless session minter flow"
```text
Static Site (GitHub Pages / Netlify / Cloudflare Pages)
  │
  │  1. Browser calls POST /api/wormhole-session (no secret in client JS)
  ▼
Tiny Serverless Function (Cloudflare Worker / Netlify / Vercel Function)
  │  • Checks Origin matches your static site
  │  • Reads or creates usr_... ID (stored in HttpOnly cookie)
  │  • Calls POST /v1/users & POST /v1/sessions using WORMHOLE_API_SECRET
  │  • Returns ONLY { iframeUrl, expiresAt, expiresIn }
  ▼
Static Page mounts <iframe src={iframeUrl} title="Browse">
```
:::

## Pick your serverless backend

Choose whichever host fits your static site. **Cloudflare Pages Functions**, **Netlify Functions**, and **Vercel Functions** run on the *same origin* as your static files (zero CORS setup). **Cloudflare Workers** works with *any* static host — including **GitHub Pages**, **Neocities**, and **S3**.

::::tabs
:::tab Cloudflare Worker (GitHub Pages / Any Static Host)
Works with **GitHub Pages**, S3, Neocities, or any static host on Cloudflare's free tier (100,000 requests/day).

```js title="worker.js"
const DEFAULT_WORMHOLE_ORIGIN = "https://wormhole-api.internetbowser.com";
const USER_COOKIE = "wh_end_user";
const DEFAULT_USER_BYTES = 10 * 1024 * 1024; // 10 MiB per visitor

function readCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

function corsHeaders(allowedOrigin) {
  return {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    Vary: "Origin",
  };
}

export default {
  async fetch(request, env) {
    const allowedOrigin = (env.ALLOWED_ORIGIN || "").replace(/\/$/, "");
    const origin = request.headers.get("Origin") || "";

    if (!allowedOrigin || origin !== allowedOrigin) {
      return new Response(JSON.stringify({ error: "origin not allowed" }), {
        status: 403,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    const cors = corsHeaders(allowedOrigin);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "method not allowed" }), {
        status: 405,
        headers: { ...cors, "Content-Type": "application/json" },
      });
    }

    const wormholeOrigin = (env.WORMHOLE_API_ORIGIN || DEFAULT_WORMHOLE_ORIGIN).replace(/\/$/, "");
    const authHeaders = {
      Authorization: `Bearer ${env.WORMHOLE_API_SECRET}`,
      "Content-Type": "application/json",
    };

    let userId = readCookie(request.headers.get("Cookie"), USER_COOKIE);
    let setCookie = null;

    const createUser = async () => {
      const userRes = await fetch(`${wormholeOrigin}/v1/users`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ remainingBytes: DEFAULT_USER_BYTES }),
      });
      if (!userRes.ok) {
        throw new Error(`POST /v1/users failed (${userRes.status})`);
      }
      const created = await userRes.json();
      setCookie = `${USER_COOKIE}=${encodeURIComponent(created.id)}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=None`;
      return created.id;
    };

    try {
      if (!userId) {
        userId = await createUser();
      }

      let sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ userId, ttlSeconds: 3600 }),
      });

      // If the stored userId no longer exists (e.g. rotated DB), create a fresh user once.
      if (sessionRes.status === 404) {
        userId = await createUser();
        sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ userId, ttlSeconds: 3600 }),
        });
      }

      if (!sessionRes.ok) {
        return new Response(JSON.stringify({ error: `session mint failed (${sessionRes.status})` }), {
          status: 502,
          headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" },
        });
      }

      const session = await sessionRes.json();
      const headers = new Headers({
        ...cors,
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      if (setCookie) headers.append("Set-Cookie", setCookie);

      return new Response(
        JSON.stringify({
          iframeUrl: session.iframeUrl,
          expiresAt: session.expiresAt,
          expiresIn: session.expiresIn,
        }),
        { status: 200, headers },
      );
    } catch (err) {
      return new Response(
        JSON.stringify({ error: err instanceof Error ? err.message : "worker error" }),
        {
          status: 502,
          headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" },
        },
      );
    }
  },
};
```

Deploy with Wrangler (never put `WORMHOLE_API_SECRET` inside `wrangler.toml`):

```toml title="wrangler.toml"
name = "wormhole-session-minter"
main = "worker.js"
compatibility_date = "2026-01-01"

[vars]
ALLOWED_ORIGIN = "https://yourname.github.io"
WORMHOLE_API_ORIGIN = "https://wormhole-api.internetbowser.com"
```

```bash title="Deploy Cloudflare Worker"
npx wrangler login
npx wrangler secret put WORMHOLE_API_SECRET   # paste whk_... when prompted
npx wrangler deploy
```
:::
:::tab Cloudflare Pages Function
If your static site is deployed on **Cloudflare Pages**, drop this file into `functions/api/wormhole-session.js` in the same repo. It runs on your own origin at `/api/wormhole-session` with zero CORS config.

```js title="functions/api/wormhole-session.js"
const DEFAULT_WORMHOLE_ORIGIN = "https://wormhole-api.internetbowser.com";
const USER_COOKIE = "wh_end_user";
const DEFAULT_USER_BYTES = 10 * 1024 * 1024; // 10 MiB

function readCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

export async function onRequestPost({ request, env }) {
  const wormholeOrigin = (env.WORMHOLE_API_ORIGIN || DEFAULT_WORMHOLE_ORIGIN).replace(/\/$/, "");
  const authHeaders = {
    Authorization: `Bearer ${env.WORMHOLE_API_SECRET}`,
    "Content-Type": "application/json",
  };

  let userId = readCookie(request.headers.get("Cookie"), USER_COOKIE);
  let setCookie = null;

  const createUser = async () => {
    const res = await fetch(`${wormholeOrigin}/v1/users`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ remainingBytes: DEFAULT_USER_BYTES }),
    });
    if (!res.ok) throw new Error(`POST /v1/users failed (${res.status})`);
    const created = await res.json();
    setCookie = `${USER_COOKIE}=${encodeURIComponent(created.id)}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`;
    return created.id;
  };

  try {
    if (!userId) userId = await createUser();

    let sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ userId, ttlSeconds: 3600 }),
    });
    if (sessionRes.status === 404) {
      userId = await createUser();
      sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ userId, ttlSeconds: 3600 }),
      });
    }
    if (!sessionRes.ok) {
      return Response.json({ error: "session mint failed" }, { status: 502 });
    }

    const session = await sessionRes.json();
    const headers = new Headers({
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    if (setCookie) headers.append("Set-Cookie", setCookie);

    return new Response(
      JSON.stringify({
        iframeUrl: session.iframeUrl,
        expiresAt: session.expiresAt,
        expiresIn: session.expiresIn,
      }),
      { status: 200, headers },
    );
  } catch (err) {
    return Response.json(
      { error: err instanceof Error ? err.message : "function error" },
      { status: 502, headers: { "Cache-Control": "no-store" } },
    );
  }
}
```

In Cloudflare Pages → **Settings → Environment variables**, add `WORMHOLE_API_SECRET` (encrypted secret) and redeploy.
:::
:::tab Netlify Function
Add a single function file in `netlify/functions/wormhole-session.mjs` alongside your static site, then set `WORMHOLE_API_SECRET` in **Site configuration → Environment variables**.

```js title="netlify/functions/wormhole-session.mjs"
const DEFAULT_WORMHOLE_ORIGIN = "https://wormhole-api.internetbowser.com";
const USER_COOKIE = "wh_end_user";
const DEFAULT_USER_BYTES = 10 * 1024 * 1024; // 10 MiB

function readCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

export default async function handler(request) {
  if (request.method !== "POST") {
    return new Response(JSON.stringify({ error: "method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  const wormholeOrigin = (
    process.env.WORMHOLE_API_ORIGIN || DEFAULT_WORMHOLE_ORIGIN
  ).replace(/\/$/, "");
  const authHeaders = {
    Authorization: `Bearer ${process.env.WORMHOLE_API_SECRET}`,
    "Content-Type": "application/json",
  };

  let userId = readCookie(request.headers.get("cookie"), USER_COOKIE);
  let setCookie = null;

  const createUser = async () => {
    const res = await fetch(`${wormholeOrigin}/v1/users`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ remainingBytes: DEFAULT_USER_BYTES }),
    });
    if (!res.ok) throw new Error(`POST /v1/users failed (${res.status})`);
    const created = await res.json();
    setCookie = `${USER_COOKIE}=${encodeURIComponent(created.id)}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`;
    return created.id;
  };

  try {
    if (!userId) userId = await createUser();

    let sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ userId, ttlSeconds: 3600 }),
    });
    if (sessionRes.status === 404) {
      userId = await createUser();
      sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ userId, ttlSeconds: 3600 }),
      });
    }
    if (!sessionRes.ok) {
      return new Response(JSON.stringify({ error: "session mint failed" }), {
        status: 502,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    const session = await sessionRes.json();
    const headers = new Headers({
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    if (setCookie) headers.append("Set-Cookie", setCookie);

    return new Response(
      JSON.stringify({
        iframeUrl: session.iframeUrl,
        expiresAt: session.expiresAt,
        expiresIn: session.expiresIn,
      }),
      { status: 200, headers },
    );
  } catch (err) {
    return new Response(
      JSON.stringify({ error: err instanceof Error ? err.message : "function error" }),
      { status: 502, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } },
    );
  }
}

export const config = {
  path: "/api/wormhole-session",
};
```
:::
:::tab Vercel Static + Function
For a plain static `index.html` deployed on Vercel (no React or Next.js needed), drop this single file in `api/wormhole-session.js` and add `WORMHOLE_API_SECRET` in Vercel Project Settings → Environment Variables.

```js title="api/wormhole-session.js"
const DEFAULT_WORMHOLE_ORIGIN = "https://wormhole-api.internetbowser.com";
const USER_COOKIE = "wh_end_user";
const DEFAULT_USER_BYTES = 10 * 1024 * 1024; // 10 MiB

function readCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "method not allowed" });
  }

  const wormholeOrigin = (
    process.env.WORMHOLE_API_ORIGIN || DEFAULT_WORMHOLE_ORIGIN
  ).replace(/\/$/, "");
  const authHeaders = {
    Authorization: `Bearer ${process.env.WORMHOLE_API_SECRET}`,
    "Content-Type": "application/json",
  };

  let userId = readCookie(req.headers.cookie, USER_COOKIE);

  const createUser = async () => {
    const userRes = await fetch(`${wormholeOrigin}/v1/users`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ remainingBytes: DEFAULT_USER_BYTES }),
    });
    if (!userRes.ok) throw new Error(`POST /v1/users failed (${userRes.status})`);
    const created = await userRes.json();
    res.setHeader(
      "Set-Cookie",
      `${USER_COOKIE}=${encodeURIComponent(created.id)}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`,
    );
    return created.id;
  };

  try {
    if (!userId) userId = await createUser();

    let sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ userId, ttlSeconds: 3600 }),
    });
    if (sessionRes.status === 404) {
      userId = await createUser();
      sessionRes = await fetch(`${wormholeOrigin}/v1/sessions`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ userId, ttlSeconds: 3600 }),
      });
    }
    if (!sessionRes.ok) {
      return res.status(502).json({ error: "session mint failed" });
    }

    const session = await sessionRes.json();
    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({
      iframeUrl: session.iframeUrl,
      expiresAt: session.expiresAt,
      expiresIn: session.expiresIn,
    });
  } catch (err) {
    return res.status(502).json({
      error: err instanceof Error ? err.message : "function error",
    });
  }
}
```
:::
::::

## Mount Wormhole in your static HTML page

Point `SESSION_ENDPOINT` to either `/api/wormhole-session` (same-origin on Cloudflare Pages, Netlify, or Vercel) or your deployed Cloudflare Worker URL (`https://wormhole-session-minter.your-subdomain.workers.dev`):

```html title="index.html"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Browse</title>
  <style>
    body { margin: 0; font-family: system-ui, sans-serif; padding: 1rem; }
    .bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem; }
    .viewport { width: 100%; height: 82dvh; border: 1px solid #d4c8b6; border-radius: 12px; overflow: hidden; }
    .viewport iframe { width: 100%; height: 100%; border: 0; display: block; }
  </style>
</head>
<body>
  <div class="bar">
    <span id="status">Starting browse session…</span>
    <button id="refresh" type="button">New session</button>
  </div>
  <div id="mount" class="viewport"></div>

  <script type="module">
    // Use "/api/wormhole-session" for Cloudflare Pages / Netlify / Vercel,
    // or your full https://*.workers.dev URL for GitHub Pages / external static hosts.
    const SESSION_ENDPOINT = "/api/wormhole-session";

    const mount = document.getElementById("mount");
    const status = document.getElementById("status");
    const refreshBtn = document.getElementById("refresh");

    async function startSession() {
      refreshBtn.disabled = true;
      status.textContent = "Starting browse session…";
      try {
        const res = await fetch(SESSION_ENDPOINT, {
          method: "POST",
          credentials: "include",
          cache: "no-store",
        });
        const data = await res.json();
        if (!res.ok || !data.iframeUrl) {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        const iframe = document.createElement("iframe");
        iframe.src = data.iframeUrl;
        iframe.title = "Browse";
        mount.replaceChildren(iframe);
        status.textContent = `Session expires ${new Date(data.expiresAt).toLocaleTimeString()}`;
      } catch (err) {
        status.textContent = err instanceof Error ? err.message : "Could not start session.";
      } finally {
        refreshBtn.disabled = false;
      }
    }

    refreshBtn.addEventListener("click", startSession);
    startSession();
  </script>
</body>
</html>
```

## Security checklist for static site owners

- **Pin `ALLOWED_ORIGIN` strictly:** If using a separate Cloudflare Worker (for GitHub Pages / S3), check `Origin === env.ALLOWED_ORIGIN` and never return `Access-Control-Allow-Origin: *`.
- **Keep `whk_...` in platform secrets only:** Never commit `WORMHOLE_API_SECRET` in `wrangler.toml`, `netlify.toml`, or `.env` files pushed to GitHub.
- **Protect public endpoints from bots:** Because any visitor can trigger `POST /api/wormhole-session`, add Cloudflare Rate Limiting, Cloudflare Turnstile, or your own site login before minting sessions on high-traffic public sites so bots cannot drain your embedder balance.
- **Reuse the `wh_end_user` cookie:** Keeping the `usr_...` ID in an `HttpOnly` cookie means returning visitors keep their Wormhole server-side cookies and stay bounded by their per-user `remainingBytes` cap instead of creating a brand-new user on every refresh.

## Serving the proxy on your own custom domain

You can also serve the iframe shell and proxied pages on your own domain without changing your serverless function or `index.html`:

- **GitHub Pages / S3 / pure static hosts:** Register a **dedicated subdomain** (`browse.yourdomain.com`) in `/dashboard`, verify via DNS TXT, and point a `CNAME` record at Wormhole. Pure static hosts cannot run reverse-proxy path rewrites, so dedicated subdomains are the right fit and keep proxied pages isolated from your main site's origin.
- **Vercel / Netlify / Cloudflare:** You can use either a **dedicated subdomain** or a **same-domain path rewrite** (`vercel.json` `rewrites` or Netlify `_redirects` with a neutral prefix like `/portal` and base64url-encoded targets). Review the same-origin exposure and host proxy limit trade-offs in [Custom-Domain Serving](/docs/custom-domains).

In both modes, your serverless function keeps calling Wormhole's primary API origin (`POST /v1/users`, `POST /v1/sessions`), and `session.iframeUrl` automatically points to your verified custom domain.
