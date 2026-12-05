---
title: Wormhole HTTP API Reference
description: Exact Wormhole API endpoints, authentication headers, request/response schemas, and HTTP status codes for Wormhole v1 ({{VERSION}}).
eyebrow: Reference & Operations
---

**Default hosted base URL:** `https://wormhole-api.internetbowser.com`
**OpenAPI 3.1 specification:** `https://wormhole.internetbowser.com/openapi.json`
**RFC 9727 API catalog:** `https://wormhole.internetbowser.com/.well-known/api-catalog`

All `/v1/*` and `/dashboard/*` responses return `Cache-Control: no-store`.

## Structured JSON Errors

All JSON API error responses (across `https://wormhole-api.internetbowser.com/v1/*`, `/status`, and `https://wormhole.internetbowser.com/api/*`) return `Content-Type: application/json; charset=utf-8` with machine-readable error codes, messages, and resolution hints:

```json title="401 Unauthorized"
{
  "error": "unauthorized",
  "code": "UNAUTHORIZED",
  "message": "Missing embedder API secret.",
  "hint": "Pass Authorization: Bearer <whk_...> or X-Wormhole-Secret: <whk_...>. Generate or rotate your secret at https://wormhole.internetbowser.com/dashboard.",
  "status": 401,
  "docs": "https://wormhole.internetbowser.com/docs/api"
}
```

## Authentication

Server-to-server `/v1/*` endpoints authenticate with your embedder API secret (`whk_...`), generated or rotated in `/dashboard`:

- Preferred: `Authorization: Bearer whk_...`
- Alternative: `X-Wormhole-Secret: whk_...`

Missing, malformed, rotated, or unknown secrets return `401 Unauthorized` with `code: "UNAUTHORIZED"`.

## `POST /v1/users`

Creates a new end user owned by the authenticated embedder.

### Request

```http title="POST /v1/users"
POST /v1/users HTTP/1.1
Host: wormhole-api.internetbowser.com
Authorization: Bearer whk_...
Content-Type: application/json

{
  "remainingBytes": 1048576
}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `remainingBytes` | `integer` (`>= 0`) | No | Initial remaining byte cap for this end user. Defaults to `1048576` (1 MiB) if omitted or if the request body is empty. |

### Response (`201 Created`)

```json title="201 Created"
{
  "id": "usr_7f9a3d02b1c4e8a91234567890abcdef",
  "embedderId": "110248495921238986420",
  "remainingBytes": 1048576,
  "consumedBytes": 0
}
```

| Status | Meaning |
| --- | --- |
| `201` | User created. Persist `id` (`usr_...`) on your backend. |
| `400` | Malformed JSON or negative / invalid `remainingBytes`. |
| `401` | Missing or invalid embedder secret. |
| `405` | Non-`POST` HTTP method. |

## `POST /v1/sessions`

Mints a 256-bit cryptographic browse token bound to `(embedder, user)` and stored SHA-256 hashed in SQLite (`unrestricted = 1`).

### Request

```http title="POST /v1/sessions"
POST /v1/sessions HTTP/1.1
Host: wormhole-api.internetbowser.com
Authorization: Bearer whk_...
Content-Type: application/json

{
  "userId": "usr_7f9a3d02b1c4e8a91234567890abcdef",
  "ttlSeconds": 3600
}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `userId` | `string` | Yes | End-user ID returned by `POST /v1/users` and owned by the authenticating embedder. |
| `ttlSeconds` | `integer` | No | Session lifetime in seconds. Defaults to `3600` (1 hour). Allowed range: `60` to `86400`. |

### Response (`201 Created`)

```json title="201 Created"
{
  "token": "64_lowercase_hex_characters",
  "userId": "usr_7f9a3d02b1c4e8a91234567890abcdef",
  "expiresAt": "2026-12-03T12:30:00Z",
  "expiresIn": 3600,
  "iframeUrl": "https://wormhole-api.internetbowser.com/frame/?token=64_lowercase_hex_characters"
}
```

| Status | Meaning |
| --- | --- |
| `201` | Browse session minted. Pass `iframeUrl` to `<WormholeFrame />`. |
| `400` | Malformed JSON, missing `userId`, or `ttlSeconds` outside `60..86400`. |
| `401` | Missing or invalid embedder secret. |
| `404` | `userId` does not exist or belongs to a different embedder. |
| `405` | Non-`POST` HTTP method. |

## `GET | POST /p/<token>/<target-url>`

The proxy data plane loaded inside the iframe. Reverse-proxy-collapsed scheme slashes (`https:/` → `https://`, `http:/` → `http://`) are restored before scheme and SSRF checks.

| Status | Meaning |
| --- | --- |
| `2xx` / `3xx` / `4xx` / `5xx` | Upstream response passed through (HTML/CSS rewritten; `Location` rewritten and re-checked; `Set-Cookie` stored in server-side jar and stripped). |
| `400` | Missing or unusable target URL. |
| `401` | Missing, unknown, or expired browse token. |
| `403` | Budget exhausted (`byte limit`), SSRF address guard refusal (`address refused`), or disallowed target on a `--demo` fixture token (`not allowed`). |
| `502` | Upstream connection error or response exceeded `--max-body` cap. |
| `503` | Per-session in-flight concurrency cap reached (`busy`). |

## `GET | HEAD /status`

Public health and version probe with `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`.

```json title="200 OK"
{
  "ok": true,
  "version": "{{VERSION}}"
}
```

## Dashboard & Admin endpoints

These routes authenticate via the `HttpOnly` `wh_dashboard` Google OAuth session cookie (plus CSRF token on `POST` mutations) with strict `Origin`-checked CORS limited to `--dashboard-origin`:

| Method & Path | Who | Purpose |
| --- | --- | --- |
| `GET /dashboard/session` | Signed-in / signed-out | Returns session identity, `hasSecret`, `secretPrefix`, `ownUsers`, and (for saved admins only) `admins`, `embedders`, and global `users`. |
| `POST /dashboard/secret` | Signed-in embedder | Generates or rotates the embedder API secret (`whk_...`) and returns it once. |
| `POST /dashboard/logout` | Signed-in embedder | Deletes the dashboard session cookie and revokes active free-demo sessions. |
| `POST /dashboard/balance` | Saved admin | Sets remaining byte balance on a stored embedder (`404` if missing). |
| `POST /dashboard/users` | Saved admin | Sets remaining bytes on a stored end user (`404` if missing). |
| `POST /dashboard/grant` | Saved admin | Grants or revokes `unlimited` embed for a stored embedder. |
| `POST /dashboard/admin` | Saved admin | Grants or revokes admin status for a stored embedder. |
| `GET /dashboard/demo/status` | Signed-in embedder | Returns 24h free-tier browser demo quota usage and limits. |
| `POST /dashboard/demo/session` | Signed-in embedder | Mints a 10-minute hashed free-demo browse token (12-hour TTL for admins). |

## `POST /v1/topup` (unmounted in v1)

:::info Billing stays in v2
`POST /v1/topup` (x402 v2 payment handshake) is intentionally **unmounted** in v1 and returns `404 Not Found`. HTTP `402` remains reserved for v2 billing; byte-limit refusals in v1 always return HTTP `403`.
:::
