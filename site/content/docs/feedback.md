---
title: Feedback API, MCP & Triage
description: Submit Wormhole feedback from the web form, HTTP API, or MCP, and triage reports in the admin dashboard.
eyebrow: Reference & Operations
---

Use [Send feedback](/feedback) to report a bug or suggest an improvement. Include steps to reproduce a bug, what you expected, and what happened. Leave out credentials, browse tokens, and private page contents. Use [Report abuse](/abuse) for abuse and privacy requests.

## HTTP API

Send `POST /v1/feedback` to the primary Wormhole API origin. Submitting feedback does not require sign-in or an embedder secret.

```bash
curl https://wormhole-api.internetbowser.com/v1/feedback \
  -H 'Content-Type: application/json' \
  --data '{"category":"bug","title":"Refresh loses my position","message":"Open the dashboard, scroll down, and press Refresh."}'
```

| Field | Accepted value |
| --- | --- |
| `category` | `bug`, `idea`, or `other`. |
| `title` | Required single line, up to 160 UTF-8 bytes. |
| `message` | Required details, up to 8,000 UTF-8 bytes. |
| `email` | Optional contact address, up to 254 bytes. |

The API replies with HTTP `201 Created` and a reference such as `{"id":"fb_0123456789abcdef0123456789abcdef"}`. Keep that reference for follow-up.

Malformed or invalid submissions receive `400`. Requests over 64 KiB receive `413`. Requests without `Content-Type: application/json` receive `415`. The HTTP API and MCP share a limit of five successful submissions per client IP in each ten-minute window. HTTP clients receive `429` with `Retry-After` when the window is full.

## MCP

Add a remote MCP server in your client using Streamable HTTP and the following URL.

```text
https://wormhole-api.internetbowser.com/v1/feedback/mcp
```

If your client uses an `mcpServers` configuration with remote URLs, use this entry.

```json
{
  "mcpServers": {
    "wormhole-feedback": {
      "url": "https://wormhole-api.internetbowser.com/v1/feedback/mcp"
    }
  }
}
```

The `submit_feedback` tool accepts the same fields as the HTTP API and returns a receipt with the reference ID. The server uses stateless [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), with JSON responses to requests and no standalone event stream. For self-hosted setups, use your primary API origin in place of the hosted URL.

For example, ask your MCP client to submit a feature idea titled “Filter sessions by date” with a description of the date range you need. Review the text the client plans to send, then keep the returned `fb_…` reference.

## Admin triage

Sign in with a saved admin account, open [Admin dashboard](/admin), and select **Feedback triage**. Filter by status, expand a report to read its details, choose a status and priority, and select **Save triage**.

- Statuses are **New**, **In review**, **Resolved**, and **Dismissed**.
- Priorities are **Low**, **Normal**, and **High**. New submissions start at **Normal**.
- Reports show their reference, category, submission time, source, and contact email if provided.

The form, API, and MCP all write to the same SQLite or PostgreSQL database. Only saved admins can read and update the queue.

The dashboard reads `GET /dashboard/feedback` with its signed-in cookie. The optional `status` filter accepts `new`, `in-review`, `resolved`, or `dismissed`. The response includes up to 25 `reports` and a `nextCursor` to pass as `cursor` with the same filter. The dashboard saves via `POST /dashboard/feedback` with URL-encoded `id`, `status`, `priority`, and `csrf` fields. Both routes use the dashboard's origin policy and require saved-admin access.
