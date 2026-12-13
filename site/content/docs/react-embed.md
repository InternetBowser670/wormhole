---
title: <WormholeFrame> & Iframe Shell
description: Component props, TypeScript definitions, layout CSS, and how Wormhole's iframe shell switches between fixture demo and live browsing.
eyebrow: Integration & Code
---

Wormhole keeps the browser-side integration intentionally minimal: a single React component with two props, backed by a zero-bundler iframe shell served from Wormhole's origin.

## Component contract

```tsx title="web/embed/WormholeFrame.tsx"
import type { ReactElement } from "react";

export interface WormholeFrameProps {
  sessionUrl: string;
  title: string;
}

export function WormholeFrame({ sessionUrl, title }: WormholeFrameProps): ReactElement {
  return <iframe src={sessionUrl} title={title} />;
}
```

### Props

| Prop | Type | Required | Description |
| --- | --- | --- | --- |
| `sessionUrl` | `string` | Yes | The `iframeUrl` returned by your backend from `POST /v1/sessions` (for example `https://wormhole-api.internetbowser.com/frame/?token=...`). |
| `title` | `string` | Yes | Accessible iframe label (`title` attribute), such as `"Browse"`. |

### What `<WormholeFrame>` never does

- It **never** accepts or stores an embedder API secret (`whk_...`).
- It **never** calls `POST /v1/users` or `POST /v1/sessions`.
- It **never** fetches upstream targets or attaches payment headers.
- Its `sessionUrl` prop works identically across custom-domain serving, v2 encrypted tunnel + TLS/HTTP/JS rewriting, proxied WebSockets, and v1 server-side HTML/CSS fallback.

## Repository files

The repo ships both TypeScript and zero-bundler ESM browser files:

- `web/embed/WormholeFrame.tsx` + `web/embed/package.json` — TypeScript React component.
- `web/react/WormholeFrame.js` + `web/react/WormholeFrame.d.ts` — ESM component + TypeScript declarations for zero-bundler environments.
- `web/embed/wormhole-frame.js` — plain DOM helper for static HTML pages.

## Recommended container CSS

Because `<WormholeFrame>` renders an unstyled `<iframe>`, give its wrapper an explicit height and remove the default browser iframe border:

```css title="wormhole-container.css"
.wormhole-viewport {
  inline-size: 100%;
  block-size: min(82dvh, 48rem);
  border: 1px solid #d4c8b6;
  border-radius: 0.75rem;
  overflow: hidden;
  background: #fffaf3;
}

.wormhole-viewport > iframe {
  display: block;
  inline-size: 100%;
  block-size: 100%;
  border: 0;
}
```

## How the iframe shell (`web/frame/`) works

`session.iframeUrl` points to `/frame/?token=<raw-token>` on Wormhole's origin. The iframe shell automatically adapts based on `?token=`:

1. **Fixture demo mode** (`?token=demo` or no token):
   - Renders the locked fixture demo UI targeting only `https://fixture.local/page`.
2. **Live browse session mode** (`?token=<minted-token>`):
   - Renders an address-bar form (`#browse-form`, `#target-url`) matching light/dark color schemes.
   - Resolves the proxy origin from `location.origin` (with `backendOrigin` fallback) so custom-domain serving will work without changing the shell.
   - Normalizes bare domains (e.g. `example.com` → `https://example.com/`), rejects non-`http`/`https` schemes (`javascript:`, `data:`, `file:`, `blob:`, `mailto:`), and routes through the v2 Service Worker + encrypted byte tunnel `/t/<token>/...` by default (or `/p/<token>/<target-url>` when `transport=v1`).

### In-proxy OAuth

Google can [reject sign-in in an embedded browser](https://support.google.com/accounts/answer/7675428). For Google Accounts, Wormhole shows an **Open Google in a new tab** link. The browser opens the original Google authorization URL directly. A rejected sign-in URL starts fresh without its parameters.

The external tab uses your regular browser cookies. It cannot sign you into the embedded page. For a third-party login, open the original site directly in your browser and start sign-in there. This is separate from signing into the Wormhole dashboard.

Other providers can use embedded sign-in on v2 if they allow it.

- OAuth popups (`window.open` with popup features, named popups, blank popups navigated later, and `<form target>` submissions) open in an in-frame virtual popup modal that shares the same storage partition, Service Worker, and browser-side cookie jar as the opener.
- `MessageEvent.origin` stays intact even when a popup calls `window.opener.postMessage()` immediately before `window.close()`, `StorageEvent` and `BroadcastChannel` are scoped by virtual origin, and the Service Worker awaits cookie persistence before returning any navigation response (including HTTP 200 callbacks).

### Pre-filling a starting URL (`?url=`)

You can append an optional `url` query parameter to `session.iframeUrl` to pre-fill the iframe shell's address bar:

```ts title="Pre-filling an initial target URL"
const urlWithTarget = `${session.iframeUrl}&url=${encodeURIComponent("https://example.com")}`;
```

:::info Security note on `?url=`
The iframe shell validates `?url=` with `buildSessionProxyUrl` before accepting it and never auto-navigates on invalid or non-`http(s)` schemes. All target URLs are also checked server-side by the C++ SSRF address guard before any socket is opened.
:::
