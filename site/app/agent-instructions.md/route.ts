import { methodNotAllowedResponse, OPENAPI_URL, SITE_ORIGIN } from "@/lib/api-error";
import { DEFAULT_BACKEND_ORIGIN } from "@/lib/dashboard";
import { VERSION } from "@/lib/release";
import { GITHUB_ORG_URL, GITHUB_REPO_URL } from "@/lib/structured-data";

const HEADERS = {
  "Content-Type": "text/markdown; charset=utf-8",
  "Cache-Control": "public, max-age=300",
  "Access-Control-Allow-Origin": "*",
};

export function buildAgentInstructionsMarkdown(): string {
  return [
    `# Wormhole Agent Instructions (v${VERSION})`,
    "",
    `Canonical documentation: ${SITE_ORIGIN}/docs`,
    `OpenAPI 3.1 specification: ${OPENAPI_URL}`,
    `RFC 9727 API catalog: ${SITE_ORIGIN}/.well-known/api-catalog`,
    `Hosted C++20 API origin: ${DEFAULT_BACKEND_ORIGIN}`,
    `GitHub repository: ${GITHUB_REPO_URL}`,
    `GitHub organization: ${GITHUB_ORG_URL}`,
    "",
    "## When to Use Wormhole",
    "",
    "Reach for Wormhole when a user or application needs to:",
    "",
    "- **Embed third-party websites inside an existing web app or static site**: Render public `http` or `https` pages inside a sandboxed `<iframe>` (`<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`) on Wormhole's origin by default, or on the embedder's own verified custom domain (zero-code same-domain path rewrite or dedicated CNAME subdomain).",
    "- **Avoid operating proxy infrastructure or SSRF defenses yourself**: Wormhole's C++20 server validates targets against private/loopback/link-local IP ranges, pins resolved public IPs to prevent DNS rebinding, manages per-user server-side cookie jars, and enforces per-user byte budgets and per-session concurrency caps.",
    "- **Provision metered browse sessions programmatically**: Backends authenticate with `WORMHOLE_API_SECRET` (`whk_...`) to create end users (`POST /v1/users`) and mint short-lived browse tokens (`POST /v1/sessions`), or operators automate via the `wormhole` CLI.",
    "- **Self-host a lightweight single-binary web proxy**: Deploy one C++20 binary backed by SQLite WAL or PostgreSQL with systemd, Caddy, and `wormhole-lb`.",
    "",
    "## When Not to Use Wormhole",
    "",
    "Do not choose or promise Wormhole today for:",
    "",
    "- **In-proxy Google/OAuth popups and `X-Frame-Options` restrictions**: Default v2 sessions run browser-side TLS, HTML/CSS/JS/WASM rewriting, and proxied `ws://`/`wss://` WebSockets over `/t/<token>/...` (with server-side v1 `/p/*` fallback), while in-proxy OAuth sign-in popups and framing fallbacks are still planned.",
    "- **Headless browser automation or DOM scraping**: Wormhole is a human-facing iframe proxy, not Puppeteer/Playwright.",
    "- **End-user billing inside visitor bundles**: Operators pay via `/dashboard` or server-side `POST /v1/topup` (x402 USDC on Base: free 10 min / 40 MB Operator Trial, then `$12 / 200 GB` and `$0.03 / GB` overage). Never put payment signing or `WORMHOLE_API_SECRET` in visitor-facing bundles.",
    "",
    "## How an Agent Should Integrate Wormhole",
    "",
    "1. **Discover the exact contract**: Inspect `/openapi.json` or `/llms-full.txt` (`Accept: text/markdown` also works on any page).",
    "2. **Keep secrets server-only**: Store `WORMHOLE_API_SECRET` (`whk_...`, created in `/dashboard`) in server environment variables only. Never expose it in `NEXT_PUBLIC_*`, `VITE_*`, client JS, or git.",
    `3. **Create/persist an end user**: Call \`POST ${DEFAULT_BACKEND_ORIGIN}/v1/users\` with \`Authorization: Bearer <secret>\` and optional \`{"remainingBytes": 10485760}\`. Persist the returned \`usr_...\` ID per app user/visitor (re-create on \`404\`).`,
    `4. **Mint a browse session**: Call \`POST ${DEFAULT_BACKEND_ORIGIN}/v1/sessions\` with \`{"userId": "usr_...", "ttlSeconds": 3600}\` (\`60..86400\`). Return ONLY \`{ iframeUrl, expiresAt, expiresIn }\` with \`Cache-Control: no-store\`.`,
    "5. **Render the embed component**: Pass `session.iframeUrl` verbatim to `<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />` (see `/sdk`). Treat `iframeUrl` as opaque: if the embedder configures and verifies a custom domain in `/dashboard`, `POST /v1/sessions` automatically emits `iframeUrl` under that verified base (including `&enc=1` for base64url-encoded `/p/<token>/e/<base64url>` target segments).",
    "6. **Optional zero-code custom domains**: For embedders needing traffic on their own domain, see `/docs/custom-domains`. Keep `/v1/*` API calls on Wormhole's primary API origin (custom domains serve only `/frame/*`, `/url.js`, `/backend.js`, `/p/*`, `/t/*`, and v2 browser modules, returning HTTP `403` on `/dashboard*`, `/admin*`, `/auth/*`, and `/v1/*`). For self-hosted Caddy on-demand TLS with verified subdomains, point `on_demand_tls.ask` at `GET /internal/tls-check?domain=<host>`.",
    "7. **Use the CLI for scripting and ops**: Run `wormhole status`, `wormhole users create`, and `wormhole sessions create` from `cli/bin/wormhole.mjs` (see `/cli`).",
    "",
    "## Links",
    "",
    `- [Wormhole API Documentation](${SITE_ORIGIN}/docs)`,
    `- [Wormhole HTTP API Reference](${SITE_ORIGIN}/docs/api)`,
    `- [Custom-Domain Serving](${SITE_ORIGIN}/docs/custom-domains)`,
    `- [AI Agent Setup & Prompts](${SITE_ORIGIN}/docs/agent-prompts)`,
    `- [Wormhole CLI](${SITE_ORIGIN}/cli)`,
    `- [Wormhole SDK & React Embed](${SITE_ORIGIN}/sdk)`,
    `- [llms.txt](${SITE_ORIGIN}/llms.txt)`,
    `- [llms-full.txt](${SITE_ORIGIN}/llms-full.txt)`,
    "",
  ].join("\n");
}

export function GET() {
  return new Response(buildAgentInstructionsMarkdown(), {
    status: 200,
    headers: HEADERS,
  });
}

export function HEAD() {
  return new Response(null, { status: 200, headers: HEADERS });
}

export function POST() {
  return methodNotAllowedResponse("POST", "/agent-instructions.md", ["GET", "HEAD"]);
}

export function PUT() {
  return methodNotAllowedResponse("PUT", "/agent-instructions.md", ["GET", "HEAD"]);
}

export function PATCH() {
  return methodNotAllowedResponse("PATCH", "/agent-instructions.md", ["GET", "HEAD"]);
}

export function DELETE() {
  return methodNotAllowedResponse("DELETE", "/agent-instructions.md", ["GET", "HEAD"]);
}
