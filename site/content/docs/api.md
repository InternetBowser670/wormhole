---
title: Wormhole HTTP API Reference
description: Exact Wormhole API endpoints, authentication headers, request/response schemas, and HTTP status codes for Wormhole ({{VERSION}}).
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

The users, sessions, and top-up endpoints accept an embedder API secret (`whk_...`), generated or rotated in `/dashboard`:

- Preferred: `Authorization: Bearer whk_...`
- Alternative: `X-Wormhole-Secret: whk_...`

Missing, malformed, rotated, or unknown secrets return `401 Unauthorized` with `code: "UNAUTHORIZED"`.

The [feedback API and MCP tool](/docs/feedback) accept submissions without an account or API secret. The MCP endpoint uses JSON-RPC for protocol responses.

## `POST /v1/feedback`

Submits a bug report, feature idea, or other feedback. Send a UTF-8 JSON object with `category`, `title`, `message`, and an optional `email`. The response is HTTP `201` with an `id` you can keep as a reference.

[See the feedback request, rate limits, and MCP example.](/docs/feedback)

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
  "iframeUrl": "https://wormhole-api.internetbowser.com/frame/?token=64_lowercase_hex_characters",
  "tunnelUrl": "wss://wormhole-api.internetbowser.com/t/64_lowercase_hex_characters"
}
```

| Status | Meaning |
| --- | --- |
| `201` | Browse session minted. Pass `iframeUrl` verbatim to `<WormholeFrame />` (uses the requested verified `host`, your default verified custom domain, or Wormhole's primary origin). |
| `400` | Malformed JSON, missing `userId`, `ttlSeconds` outside `60..86400`, invalid `host` (`INVALID_HOST`), or unverified custom domain (`CUSTOM_DOMAIN_UNVERIFIED`). |
| `401` | Missing or invalid embedder secret. |
| `403` | Sent to a custom proxy domain instead of Wormhole's primary API origin (`CUSTOM_DOMAIN_FORBIDDEN`). |
| `404` | `userId` does not exist or belongs to a different embedder (`USER_NOT_FOUND`), or requested `host` is not configured on this embedder (`CUSTOM_DOMAIN_NOT_FOUND`). |
| `405` | Non-`POST` HTTP method. |

## `GET | POST /p/<token>/<target-url>` (and `/p/<token>/e/<base64url>`)

The proxy data plane loaded inside the iframe (also reachable under an embedder's verified neutral path-rewrite prefix `<prefix>/p/<token>/...`). Reverse-proxy-collapsed scheme slashes (`https:/` → `https://`, `http:/` → `http://`) are restored before scheme and SSRF checks.

In encoded mode (`/p/<token>/e/<base64url>[#fragment]`), the target URL without fragment is encoded with unpadded RFC 4648 §5 base64url so target hostnames do not appear in cleartext; extra `?query` parameters appended by HTML `<form method="GET">` are merged onto the decoded target URL. Incoming `Cookie` and `Authorization` headers are always stripped before upstream fetches.

| Status | Meaning |
| --- | --- |
| `2xx` / `3xx` / `4xx` / `5xx` | Upstream response passed through (HTML/CSS rewritten under the session's resolved public base; `Location` rewritten and re-checked; `Set-Cookie` stored in server-side jar and stripped). |
| `400` | Missing, unusable, or malformed base64url target URL. |
| `401` | Missing, unknown, or expired browse token. |
| `403` | Budget exhausted (`byte limit`), SSRF address guard refusal (`address refused`), disallowed target on a `--demo` fixture token (`not allowed`), or request `Host` / trusted `X-Forwarded-Host` does not match the session embedder's expected host. |
| `502` | Upstream connection error or response exceeded `--max-body` cap. |
| `503` | Per-session in-flight concurrency cap reached (`busy`). |

## `GET /t/<token>/<host:port>` (and `/t/<token>/e/<base64url>`) — v2 encrypted tunnel

WebSocket (`Sec-WebSocket-Protocol: wormhole-tunnel-v2`, or multiplexed `GET /t/<token>/mux` with `wormhole-tunnel-mux-v1`) byte tunnel used by the `?transport=v2` browser engine (`web/frame/sw.js`, `web/tls.js`, `web/http-client.js`, `web/ws-client.js`, `web/rewriter.js`, `web/js-rewriter.js`, `web/js-runtime.js`). Validates the token (`401`), session host (`403`), byte budgets (`403`), SSRF IP-pinned `host:port` (`403`), and in-flight cap (`503`) before opening an outbound TCP socket and relaying raw ciphertext frames without terminating target TLS. When budgets reach `0`, the server closes the stream with WebSocket Close `1008` (`byte limit`).

## `GET /r/<token>/capabilities` & `GET /r/<token>/ws` — Hybrid Remote Chromium (`2.3.0`)

On-demand isolated Chromium streaming endpoints (also reachable under verified custom-domain prefixes):

- **`GET /r/<token>/capabilities`:** Authenticates the browse token (`401`), session host (`403`), and anonymous `--demo` fixture lock (`403`), returning `Cache-Control: no-store` JSON:
  ```json title="200 OK"
  {
    "enabled": true,
    "origins": ["accounts.google.com"],
    "stayOrigins": ["accounts.google.com", "myaccount.google.com", "mail.google.com", "drive.google.com", "docs.google.com", "calendar.google.com"],
    "wsPath": "/r/<token>/ws",
    "maxWidth": 1920,
    "maxHeight": 1080
  }
  ```
- **`GET /r/<token>/ws`:** Upgrades to a WebSocket (`Sec-WebSocket-Protocol: wormhole-remote-v1`; `426` if missing/invalid) after checking token auth (`401`), session host (`403`), anonymous `--demo` fixture lock (`403`), user/embedder/free-demo byte budgets & rate limits (`403`/`429`), and `maxSessions` concurrency.
  - **Client → Server JSON:** `init` (`url`, `width`, `height`, `dpr`, `returnMode`, `cookies`), `ack` (`frameId`), `mouse`, `wheel`, `key`, `text`, `resize`, `navigate`, `back`, `forward`, `reload`, `handoff_request`.
  - **Server → Client JSON:** `ready` (`url`, `width`, `height`), `nav` (`url`, `title`, `canGoBack`, `canGoForward`), `handoff` (`url`, `title`, `cookies` filtered to non-Google app cookies), `error` (`code`, `message`).
  - **Server → Client binary frames:** 12-byte big-endian header `['W','H', 0x01, format(1=jpeg,2=png,3=webp), u32 frameId, u16 width, u16 height]` followed by the encoded frame payload.
  - **Metering & close:** Both Chromium's proxied HTTP/CONNECT traffic (routed through Wormhole's loopback SSRF egress proxy) and streamed WebSocket frames/messages debit budgets atomically via `Service::record_remote_bytes`; budget exhaustion closes the socket with WebSocket Close `1008` (`byte limit`).

## `GET | HEAD /internal/tls-check?domain=<host>`

Internal Caddy `on_demand_tls` (`ask`) check. Allowed only from direct loopback peers (no forwarded headers) or callers presenting `--tls-check-token` (`Authorization: Bearer <token>` or `?token=<token>`). Returns `200` `{"allowed":true,"domain":"..."}` only when `domain` matches Wormhole's primary host or a verified `subdomain`-mode embedder host in the ledger, and `403` otherwise.

## `GET | HEAD /status`

Public health and version probe with `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`.

```json title="200 OK"
{
  "ok": true,
  "version": "{{VERSION}}",
  "remoteChromium": false
}
```

## Dashboard & Admin endpoints

These routes authenticate via the `HttpOnly` `wh_dashboard` Google OAuth session cookie (plus CSRF token on `POST` mutations) with strict `Origin`-checked CORS limited to `--dashboard-origin`:

| Method & Path | Who | Purpose |
| --- | --- | --- |
| `GET /dashboard/session` | Signed-in / signed-out | Returns session identity, `hasSecret`, `secretPrefix`, `customDomain` (default domain), `customDomains` (all configured domains), `ownUsers`, and (for saved admins only) `admins`, `embedders`, and global `users`. |
| `POST /dashboard/secret` | Signed-in embedder | Generates or rotates the embedder API secret (`whk_...`) and returns it once. |
| `POST /dashboard/domain` / `POST /dashboard/domains` / `DELETE /dashboard/domain` | Signed-in embedder | Adds or updates a custom domain (`action=save`, up to 25 per account; unlimited for admins; `409` if already verified by another embedder), removes a specific host (`action=remove` or `DELETE` with `host`), or clears all domains (`action=clear` without `host`). |
| `POST /dashboard/domain/verify` | Signed-in embedder | Verifies ownership of the specified `host` (or default domain if omitted) via DNS TXT (`_wormhole-verify.<host>`) and/or HTTP challenge (`/.well-known/wormhole-verify.txt`), returning `422` if not yet matched. |
| `POST /dashboard/domain/default` | Signed-in embedder | Marks a verified custom domain (`host`) as the embedder's default domain for `POST /v1/sessions` when `host` is omitted (`400` if unverified, `404` if not found). |
| `POST /dashboard/trial` | Signed-in embedder | Activates the once-per-account Operator Trial (10 minutes or 40 MB, whichever comes first). |
| `POST /dashboard/logout` | Signed-in embedder | Deletes the dashboard session cookie and revokes active free-demo sessions. |
| `POST /dashboard/balance` | Saved admin | Sets remaining byte balance on a stored embedder (`404` if missing). |
| `POST /dashboard/users` | Saved admin | Sets remaining bytes on a stored end user (`404` if missing). |
| `POST /dashboard/grant` | Saved admin | Grants or revokes `unlimited` embed for a stored embedder. |
| `POST /dashboard/admin` | Saved admin | Grants or revokes admin status for a stored embedder. |
| `GET /dashboard/demo/status` | Signed-in embedder | Returns 24h free-tier browser demo quota usage and limits. |
| `POST /dashboard/demo/session` | Signed-in embedder | Mints a 10-minute hashed free-demo browse token (12-hour TTL for admins). |

## `POST /v1/topup` (x402 v2 billing)

:::info x402 v2 top-up availability
`POST /v1/topup` is mounted by default on loopback origins (`127.0.0.1`, `localhost`, `[::1]`) using the in-process dev facilitator, and on production origins when `--x402-facilitator-url` / `WORMHOLE_X402_FACILITATOR_URL` or `--topup` / `WORMHOLE_X402_ENABLED=1` is configured (`--no-topup` disables it anywhere, returning `404 TOPUP_UNMOUNTED`). Unpaid requests return HTTP `402` with `PAYMENT-REQUIRED`; paid retries present `PAYMENT-SIGNATURE` (ERC-3009 `TransferWithAuthorization`) and credit `amount * bytesPerUnit` bytes after verify and settle succeed. Byte-limit refusals on `/p/*` and `/t/*` always return HTTP `403`.
:::
