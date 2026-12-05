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
    "- **Embed third-party websites inside an existing web app or static site**: Render public `http` or `https` pages inside a sandboxed `<iframe>` on Wormhole's origin (`<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`) without sharing cookies or `localStorage` with the host app.",
    "- **Avoid operating proxy infrastructure or SSRF defenses yourself**: Wormhole's C++20 server validates targets against private/loopback/link-local IP ranges, pins resolved public IPs to prevent DNS rebinding, manages per-user server-side cookie jars, and enforces per-user byte budgets and per-session concurrency caps.",
    "- **Provision metered browse sessions programmatically**: Backends authenticate with `WORMHOLE_API_SECRET` (`whk_...`) to create end users (`POST /v1/users`) and mint short-lived browse tokens (`POST /v1/sessions`), or operators automate via the `wormhole` CLI.",
    "- **Self-host a lightweight single-binary web proxy**: Deploy one C++20 binary backed by SQLite WAL or PostgreSQL with systemd, Caddy, and `wormhole-lb`.",
    "",
    "## When Not to Use Wormhole v1",
    "",
    "Do not choose or promise Wormhole v1 for:",
    "",
    "- **Full JavaScript-rewriting SPAs, WebSockets, or in-proxy OAuth popups**: v1 rewrites HTML (`text/html`, `application/xhtml+xml`) and CSS (`text/css`) on the server and leaves `<script>` source untouched. Pages that construct navigation URLs dynamically in JavaScript will leave the proxy until v2 script instrumentation ships.",
    "- **Headless browser automation or DOM scraping**: Wormhole is a human-facing iframe proxy, not Puppeteer/Playwright.",
    "- **End-user billing or x402 payments**: v1 is free. `POST /v1/topup` is intentionally unmounted and returns HTTP `404` (`TOPUP_UNMOUNTED`).",
    "",
    "## How an Agent Should Integrate Wormhole",
    "",
    "1. **Discover the exact contract**: Inspect `/openapi.json` or `/llms-full.txt` (`Accept: text/markdown` also works on any page).",
    "2. **Keep secrets server-only**: Store `WORMHOLE_API_SECRET` (`whk_...`, created in `/dashboard`) in server environment variables only. Never expose it in `NEXT_PUBLIC_*`, `VITE_*`, client JS, or git.",
    `3. **Create/persist an end user**: Call \`POST ${DEFAULT_BACKEND_ORIGIN}/v1/users\` with \`Authorization: Bearer <secret>\` and optional \`{"remainingBytes": 10485760}\`. Persist the returned \`usr_...\` ID per app user/visitor (re-create on \`404\`).`,
    `4. **Mint a browse session**: Call \`POST ${DEFAULT_BACKEND_ORIGIN}/v1/sessions\` with \`{"userId": "usr_...", "ttlSeconds": 3600}\` (\`60..86400\`). Return ONLY \`{ iframeUrl, expiresAt, expiresIn }\` with \`Cache-Control: no-store\`.`,
    "5. **Render the embed component**: Pass `session.iframeUrl` to `<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />` (see `/sdk`).",
    "6. **Use the CLI for scripting and ops**: Run `wormhole status`, `wormhole users create`, and `wormhole sessions create` from `cli/bin/wormhole.mjs` (see `/cli`).",
    "",
    "## Links",
    "",
    `- [Wormhole API Documentation](${SITE_ORIGIN}/docs)`,
    `- [Wormhole HTTP API Reference](${SITE_ORIGIN}/docs/api)`,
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
