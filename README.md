<img src="assets/icon.svg" width="64" height="64" alt="">

Licensed under the [PolyForm Strict License 1.0.0](LICENSE). Noncommercial use is allowed. Copies, changes, and forks are not.
Commercial sites are permitted on the hosted service under its [Terms](https://wormhole.internetbowser.com/terms). The source code and self-hosting remain noncommercial under PolyForm Strict 1.0.0.
InternetBowser, https://internetbowser.com

Support: [internetbowsergd@gmail.com](mailto:internetbowsergd@gmail.com) for integration and general help. [Feedback](https://wormhole.internetbowser.com/feedback) for bug reports and feature requests. [/abuse](https://wormhole.internetbowser.com/abuse) for abuse reports.

# Wormhole

A hosted web proxy. The operator adds one React component. Visitors open an `http` or `https` URL inside that iframe.

```tsx
<WormholeFrame sessionUrl={session.iframeUrl} title="Browse" />
```

| | |
| --- | --- |
| Who pays | The site operator. Visitors are not accounts and do not get a Wormhole password. |
| What the browser receives | A short browse session. Never the API secret. |
| v1 | Free. The C++ server fetches the page and rewrites it. |
| v2, the default | **$12 / month**, 200 GB included, then **$0.03 / GB**. |
| Trial | Once per new operator: 10 minutes or 40 MB, whichever comes first. |

Price and tunnel rules: [PLAN.md](PLAN.md).

## How a visit moves

```mermaid
flowchart LR
  visitor[Visitor] --> site[Operator site]
  site --> api[Operator backend]
  api -->|POST /v1/users and /v1/sessions| wormhole[Wormhole]
  wormhole -->|iframeUrl only| frame[WormholeFrame]
  frame -->|v2 /t or v1 /p| wormhole
  wormhole --> target[Target site]
```

The operator's server creates the visitor and trades that user id for the session. `<WormholeFrame>` renders the iframe and nothing else.

## v2 default and v1 fallback

The server is C++20. It hosts `POST /v1/users`, `POST /v1/sessions`, `POST /v1/topup`, the v2 tunnel, and the v1 HTML/CSS proxy. Integration boundaries are in [docs/embedders.md](docs/embedders.md).

| | v2, default | v1 fallback |
| --- | --- | --- |
| When | `/frame/?token=<token>` | Service Worker unavailable, or `?transport=v1` |
| Path | `/t/<token>/<host:port>` | `/p/<token>/...` |
| TLS to the target | Visitor's browser | C++ server, OpenSSL |
| What Wormhole reads | Ciphertext and the byte count | The document, so it can rewrite HTML and CSS |
| Rewrite | HTML, CSS, URLs, JavaScript, `fetch`, `XHR`, `location`, Workers, `document.cookie`, DOM setters, scoped storage, `ws://` / `wss://` | HTML, CSS, and `Location` |
| Cookies | Stay in the visitor's browser | Per-user, per-site jar on the server |
| Code | `web/frame/sw.js`, `web/tls.js`, `web/ws-client.js` | HTTP/1.1 on the C++ server |

| Deploy | Where the dashboard lives |
| --- | --- |
| One machine | The C++ process serves `/dashboard/` |
| Hosted | Next.js serves `/dashboard` and a restricted `/admin` |
| Ledger | One SQLite or PostgreSQL store. There is no second database. |

Sign-in is Google. The API secret (`whk_...`) is stored as a hash. Admin is a row in that database, not a process flag. A saved admin sees the admin list, embedder accounts, and end users, and can grant admin, grant unlimited embed, edit an embedder's remaining balance, and set an end user's remaining bytes.

## When the next fetch stops

The meter counts upstream request bytes plus response bytes. On v2 those are ciphertext bytes. A fetch already in flight can finish.

| Condition | Result |
| --- | --- |
| User remaining bytes are 0 | HTTP 403 byte limit. An open v2 tunnel closes with WebSocket `1008`. |
| Embedder balance is 0, unlimited is off, and no Operator Trial is active | Same refusal |
| Unlimited is on | The embedder balance does not block |
| User remaining bytes are 0 while unlimited is on | Still refused |

## In-proxy OAuth

> [!NOTE]
> From 2.2.21, v2 runs Google Accounts and third-party OAuth redirect and popup sign-in flows inside the embedded iframe, sharing the same Service Worker and browser-side cookie jar without opening another browser window. That sign-in is separate from the embedder dashboard's Google OAuth. The React prop stays `sessionUrl`. See [PLAN.md](PLAN.md).

## Run

One C++ process and one SQLite file. Build on the Linux machine that will run it.

```
sudo apt install g++ make libsqlite3-dev libssl-dev
make -C server/src/http
./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web
```

| Piece | What it does |
| --- | --- |
| OpenSSL | Identity checks, OAuth token and JWKS fetches, outbound `https` with SNI and hostname verification |
| `--demo` | Serves `web/`. The anonymous `demo` token stays on the built-in fixture. Minted `/v1/sessions` tokens proxy public `http` and `https`. |
| Reverse proxy | Caddy, or another proxy, owns the public hostname and forwards to that port |

| Next | |
| --- | --- |
| Server guide | [DEPLOY.md](DEPLOY.md) |
| Local demo | `scripts/start.sh` or `scripts/start.ps1`. Add `test` to run the proxy checks. |
| CI | GitHub Actions runs those checks. Vercel deploys the site from `main`. |

## Read next

| File | What it is |
| --- | --- |
| [docs/embedders.md](docs/embedders.md) | Embedder integration guide |
| [PLAN.md](PLAN.md) | Product contract |
| [AGENTS.md](AGENTS.md) | Development procedure |
