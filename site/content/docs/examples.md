---
title: Code Examples
description: Copy-pasteable backend and frontend integration examples for Next.js App Router, Express, Python FastAPI, Go, Vanilla JS, and cURL.
eyebrow: Integration & Code
---

Every example below follows the same security boundary: **your backend** authenticates to Wormhole with `WORMHOLE_API_SECRET` (`whk_...`), manages `usr_...` end users, mints short-lived `iframeUrl` sessions, and hands **only** `iframeUrl` to the browser.

## Backend session minting

Pick your stack below. Each snippet creates an end user if your app does not have one stored yet, mints a 1-hour browse session, and returns `{ iframeUrl, expiresAt }` with `Cache-Control: no-store`.

::::tabs
:::tab Next.js (App Router)
```ts title="app/api/wormhole/session/route.ts"
import { NextResponse } from "next/server";

const WORMHOLE_ORIGIN = (
  process.env.WORMHOLE_API_ORIGIN || "https://wormhole-api.internetbowser.com"
).replace(/\/$/, "");
const WORMHOLE_SECRET = process.env.WORMHOLE_API_SECRET;

// Replace with your real database / session store lookup.
async function getOrCreateWormholeUserId(appUserId: string): Promise<string> {
  const existing = await findStoredWormholeUser(appUserId);
  if (existing) return existing;

  const res = await fetch(`${WORMHOLE_ORIGIN}/v1/users`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${WORMHOLE_SECRET}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ remainingBytes: 10 * 1024 * 1024 }), // 10 MiB
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(`Wormhole /v1/users failed with HTTP ${res.status}`);
  }

  const created = (await res.json()) as { id: string };
  await saveStoredWormholeUser(appUserId, created.id);
  return created.id;
}

export async function POST() {
  if (!WORMHOLE_SECRET) {
    return NextResponse.json(
      { error: "WORMHOLE_API_SECRET is not configured" },
      { status: 500 },
    );
  }

  // Replace with your app's authenticated user or visitor session ID.
  const appUserId = "visitor-session-id";

  try {
    const userId = await getOrCreateWormholeUserId(appUserId);
    const sessionRes = await fetch(`${WORMHOLE_ORIGIN}/v1/sessions`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${WORMHOLE_SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ userId, ttlSeconds: 3600 }),
      cache: "no-store",
    });

    if (!sessionRes.ok) {
      return NextResponse.json(
        { error: `Failed to mint browse session (${sessionRes.status})` },
        { status: 502 },
      );
    }

    const session = (await sessionRes.json()) as {
      iframeUrl: string;
      expiresAt: string;
      expiresIn: number;
    };

    return NextResponse.json(
      {
        iframeUrl: session.iframeUrl,
        expiresAt: session.expiresAt,
        expiresIn: session.expiresIn,
      },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return NextResponse.json({ error: message }, { status: 502 });
  }
}

// Placeholder helpers — replace with Prisma, Drizzle, Postgres, Redis, etc.
const mem = new Map<string, string>();
async function findStoredWormholeUser(id: string) {
  return mem.get(id) ?? null;
}
async function saveStoredWormholeUser(id: string, wormholeUserId: string) {
  mem.set(id, wormholeUserId);
}
```
:::
:::tab Express (TypeScript)
```ts title="src/routes/wormhole.ts"
import express from "express";

const router = express.Router();
const WORMHOLE_ORIGIN = (
  process.env.WORMHOLE_API_ORIGIN || "https://wormhole-api.internetbowser.com"
).replace(/\/$/, "");
const WORMHOLE_SECRET = process.env.WORMHOLE_API_SECRET!;

// Replace with persistent DB storage in production.
const userMap = new Map<string, string>();

async function ensureWormholeUser(visitorKey: string): Promise<string> {
  const existing = userMap.get(visitorKey);
  if (existing) return existing;

  const res = await fetch(`${WORMHOLE_ORIGIN}/v1/users`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${WORMHOLE_SECRET}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ remainingBytes: 10 * 1024 * 1024 }),
  });

  if (!res.ok) throw new Error(`POST /v1/users failed: ${res.status}`);
  const data = (await res.json()) as { id: string };
  userMap.set(visitorKey, data.id);
  return data.id;
}

router.post("/api/wormhole/session", async (req, res) => {
  try {
    const visitorKey = String(req.headers["x-visitor-id"] || "anonymous");
    const userId = await ensureWormholeUser(visitorKey);

    const sessionRes = await fetch(`${WORMHOLE_ORIGIN}/v1/sessions`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${WORMHOLE_SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ userId, ttlSeconds: 3600 }),
    });

    if (!sessionRes.ok) {
      return res.status(502).json({ error: "Could not mint Wormhole session" });
    }

    const session = (await sessionRes.json()) as {
      iframeUrl: string;
      expiresAt: string;
      expiresIn: number;
    };

    res.setHeader("Cache-Control", "no-store");
    return res.json({
      iframeUrl: session.iframeUrl,
      expiresAt: session.expiresAt,
      expiresIn: session.expiresIn,
    });
  } catch (err) {
    return res.status(500).json({
      error: err instanceof Error ? err.message : "Session error",
    });
  }
});

export default router;
```
:::
:::tab Python (FastAPI)
```python title="wormhole_routes.py"
import os
import httpx
from fastapi import APIRouter, HTTPException, Response

router = APIRouter()

WORMHOLE_ORIGIN = os.environ.get(
    "WORMHOLE_API_ORIGIN", "https://wormhole-api.internetbowser.com"
).rstrip("/")
WORMHOLE_SECRET = os.environ["WORMHOLE_API_SECRET"]

# Replace with your database (SQLAlchemy, Postgres, Redis, etc.)
USER_MAP: dict[str, str] = {}


async def get_or_create_user(client: httpx.AsyncClient, visitor_id: str) -> str:
    if visitor_id in USER_MAP:
        return USER_MAP[visitor_id]

    resp = await client.post(
        f"{WORMHOLE_ORIGIN}/v1/users",
        headers={"Authorization": f"Bearer {WORMHOLE_SECRET}"},
        json={"remainingBytes": 10 * 1024 * 1024},
    )
    if resp.status_code != 201:
        raise HTTPException(status_code=502, detail="Failed to create Wormhole user")

    user_id = resp.json()["id"]
    USER_MAP[visitor_id] = user_id
    return user_id


@router.post("/api/wormhole/session")
async def mint_session(response: Response, visitor_id: str = "demo-visitor"):
    async with httpx.AsyncClient(timeout=15.0) as client:
        user_id = await get_or_create_user(client, visitor_id)
        resp = await client.post(
            f"{WORMHOLE_ORIGIN}/v1/sessions",
            headers={"Authorization": f"Bearer {WORMHOLE_SECRET}"},
            json={"userId": user_id, "ttlSeconds": 3600},
        )
        if resp.status_code != 201:
            raise HTTPException(status_code=502, detail="Failed to mint browse session")

        payload = resp.json()
        response.headers["Cache-Control"] = "no-store"
        return {
            "iframeUrl": payload["iframeUrl"],
            "expiresAt": payload["expiresAt"],
            "expiresIn": payload["expiresIn"],
        }
```
:::
:::tab Go (net/http)
```go title="wormhole.go"
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type wormholeClient struct {
	origin string
	secret string
	http   *http.Client
}

type createUserResp struct {
	ID string `json:"id"`
}

type createSessionResp struct {
	Token     string `json:"token"`
	UserID    string `json:"userId"`
	ExpiresAt string `json:"expiresAt"`
	ExpiresIn int    `json:"expiresIn"`
	IframeURL string `json:"iframeUrl"`
}

func newWormholeClient() *wormholeClient {
	origin := os.Getenv("WORMHOLE_API_ORIGIN")
	if origin == "" {
		origin = "https://wormhole-api.internetbowser.com"
	}
	return &wormholeClient{
		origin: strings.TrimRight(origin, "/"),
		secret: os.Getenv("WORMHOLE_API_SECRET"),
		http:   &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *wormholeClient) CreateUser(remainingBytes int64) (string, error) {
	body, _ := json.Marshal(map[string]any{"remainingBytes": remainingBytes})
	req, err := http.NewRequest("POST", c.origin+"/v1/users", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("POST /v1/users returned %d", resp.StatusCode)
	}
	var out createUserResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.ID, nil
}

func (c *wormholeClient) CreateSession(userID string, ttlSeconds int) (*createSessionResp, error) {
	body, _ := json.Marshal(map[string]any{
		"userId":     userID,
		"ttlSeconds": ttlSeconds,
	})
	req, err := http.NewRequest("POST", c.origin+"/v1/sessions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("POST /v1/sessions returned %d", resp.StatusCode)
	}
	var out createSessionResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
```
:::
:::tab cURL smoke test
```bash title="smoke-test.sh"
set -euo pipefail

export WORMHOLE_API_ORIGIN="${WORMHOLE_API_ORIGIN:-https://wormhole-api.internetbowser.com}"
: "${WORMHOLE_API_SECRET:?Set WORMHOLE_API_SECRET=whk_... first}"

echo "1) Check API status"
curl -fsS "$WORMHOLE_API_ORIGIN/status"
echo

echo "2) Create end user (5 MiB remaining)"
USER_JSON=$(curl -fsS -X POST "$WORMHOLE_API_ORIGIN/v1/users" \
  -H "Authorization: Bearer $WORMHOLE_API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"remainingBytes": 5242880}')
echo "$USER_JSON"

USER_ID=$(echo "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

echo "3) Mint 1-hour browse session"
SESSION_JSON=$(curl -fsS -X POST "$WORMHOLE_API_ORIGIN/v1/sessions" \
  -H "Authorization: Bearer $WORMHOLE_API_SECRET" \
  -H "Content-Type: application/json" \
  -d "{\"userId\":\"$USER_ID\",\"ttlSeconds\":3600}")
echo "$SESSION_JSON"
```
:::
::::

## Frontend mount & session refresh

Pair the backend route above with a React Client Component (or plain HTML/JS) that fetches a fresh `iframeUrl`, displays loading/error states, and lets the visitor renew their session before it expires.

::::tabs
:::tab React / Next.js Client
```tsx title="components/BrowsePortal.tsx"
"use client";

import { useCallback, useEffect, useState } from "react";
import { WormholeFrame } from "./WormholeFrame";

type SessionState = {
  iframeUrl: string;
  expiresAt: string;
};

export function BrowsePortal({ initialUrl }: { initialUrl?: string }) {
  const [session, setSession] = useState<SessionState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const mintSession = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/wormhole/session", {
        method: "POST",
        cache: "no-store",
      });
      const data = (await res.json()) as Partial<SessionState> & { error?: string };
      if (!res.ok || !data.iframeUrl || !data.expiresAt) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      const iframeUrl = initialUrl
        ? `${data.iframeUrl}&url=${encodeURIComponent(initialUrl)}`
        : data.iframeUrl;
      setSession({ iframeUrl, expiresAt: data.expiresAt });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start session");
    } finally {
      setLoading(false);
    }
  }, [initialUrl]);

  useEffect(() => {
    void mintSession();
  }, [mintSession]);

  if (loading && !session) {
    return <p>Starting Wormhole session…</p>;
  }

  if (error && !session) {
    return (
      <div>
        <p role="alert">{error}</p>
        <button type="button" onClick={() => void mintSession()}>
          Retry
        </button>
      </div>
    );
  }

  return (
    <section className="browse-shell">
      <div className="browse-toolbar">
        <span>Session expires {new Date(session!.expiresAt).toLocaleTimeString()}</span>
        <button type="button" onClick={() => void mintSession()} disabled={loading}>
          {loading ? "Refreshing…" : "New session"}
        </button>
      </div>
      <div className="browse-frame-box">
        <WormholeFrame sessionUrl={session!.iframeUrl} title="Browse" />
      </div>
    </section>
  );
}
```
:::
:::tab Vanilla HTML / JS
```html title="browse.html"
<div id="wormhole-mount" style="height: 80vh; border: 1px solid #d4c8b6; border-radius: 12px; overflow: hidden;">
  <p style="padding: 1rem;">Starting browse session…</p>
</div>

<script type="module">
  const mount = document.getElementById("wormhole-mount");

  async function boot() {
    const res = await fetch("/api/wormhole/session", {
      method: "POST",
      cache: "no-store",
    });
    if (!res.ok) {
      mount.textContent = "Could not start browse session.";
      return;
    }
    const { iframeUrl } = await res.json();
    const iframe = document.createElement("iframe");
    iframe.src = iframeUrl;
    iframe.title = "Browse";
    iframe.style.width = "100%";
    iframe.style.height = "100%";
    iframe.style.border = "0";
    mount.replaceChildren(iframe);
  }

  boot();
</script>
```
:::
::::

:::tip Keep the iframe container explicitly sized
`<WormholeFrame>` intentionally renders a bare `<iframe src={sessionUrl} title={title} />` with no inline styles so your site controls layout. Style the parent container with `display: grid` or `iframe { width: 100%; height: 100%; border: 0; }`. See [React & Iframe Shell](/docs/react-embed) for full CSS recipes.
:::
