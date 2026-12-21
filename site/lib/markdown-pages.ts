import { SITE_ORIGIN } from "@/lib/api-error";
import { normalizePathname } from "@/lib/agent-negotiation";
import { backendOrigin, DEFAULT_BACKEND_ORIGIN } from "@/lib/dashboard";
import { DEFAULT_DEMO_LIMITS, formatBytes } from "@/lib/demo";
import { DOCS_NAV, getDocPage } from "@/lib/docs";
import { EMBED_SNIPPET, releases, VERSION } from "@/lib/release";
import { checkApiStatus } from "@/lib/status";
import { abuseDocument, legalDocumentMarkdown, privacyDocument, termsDocument } from "@/lib/legal";
import { GITHUB_ORG_URL, GITHUB_REPO_URL } from "@/lib/structured-data";

export type RenderedMarkdownPage = {
  status: number;
  markdown: string;
  cacheControl: string;
};

function sanitizePathForMarkdown(pathname: string): string {
  return pathname.replace(/[\r\n`]/g, "");
}

export function buildNotFoundMarkdown(requestedPath: string): string {
  const safePath = sanitizePathForMarkdown(requestedPath || "/");
  return [
    "# 404: Page Not Found",
    "",
    `The requested path \`${safePath}\` does not exist on Wormhole (${SITE_ORIGIN}).`,
    "",
    "## Available Resources",
    "",
    `- [Homepage](${SITE_ORIGIN}/): Wormhole v${VERSION} summary, limits, and embed snippet`,
    `- [Documentation](${SITE_ORIGIN}/docs): Setup guides, code examples, AI agent prompts, and API reference`,
    `- [llms.txt](${SITE_ORIGIN}/llms.txt): Concise machine-readable documentation index`,
    `- [llms-full.txt](${SITE_ORIGIN}/llms-full.txt): Complete concatenated documentation for agents`,
    `- [OpenAPI Specification](${SITE_ORIGIN}/openapi.json): OpenAPI 3.1 HTTP API schema`,
    `- [API Catalog (RFC 9727)](${SITE_ORIGIN}/.well-known/api-catalog): Machine-readable API linkset`,
    `- [Sitemap](${SITE_ORIGIN}/sitemap.xml): XML index of public pages`,
    `- [API Status](${SITE_ORIGIN}/status): Live reachability and version of the C++20 proxy server`,
    `- [Terms](${SITE_ORIGIN}/terms): Hosted-service terms`,
    `- [Privacy](${SITE_ORIGIN}/privacy): Hosted-service privacy policy`,
    `- [Report abuse](${SITE_ORIGIN}/abuse): How to report harmful use and how a session is stopped`,
    "",
  ].join("\n");
}

function buildHomepageMarkdown(): string {
  const apiOrigin = backendOrigin() || DEFAULT_BACKEND_ORIGIN;
  const docLinks = DOCS_NAV.flatMap((section) =>
    section.items.map((item) => `- [${item.title}](${SITE_ORIGIN}${item.href})`),
  );

  return [
    `# Wormhole (v${VERSION}): Hosted Web Proxy & Iframe API`,
    "",
    "> A window through to another website. Wormhole is a hosted C++20 web proxy with a v2 encrypted byte tunnel, browser-side TLS 1.2/1.3, HTML/CSS/JS/WASM rewriting, proxied WebSockets, and an isolated iframe (with a server-side v1 fallback).",
    "",
    "Start with a free Operator Trial (10 minutes or 40 MB), then **$12 / month** for 200 GB included and **$0.03 / GB** overage via x402 USDC on Base (`POST /v1/topup`). End users do not pay and do not get a password. Embedder dashboard sign-in uses Google OAuth.",
    "",
    "## When to Use Wormhole",
    "",
    "- **Embed third-party web pages in an isolated iframe**: Use Wormhole when your app needs a sandboxed browser-in-a-page (`<WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />`) without sharing cookies or `localStorage` with your domain.",
    "- **Enforce SSRF protection, browser-side TLS, and byte budgets**: Wormhole pins resolved public IPs (blocking private/loopback/link-local ranges), terminates target TLS inside the visitor's browser on v2, proxies `ws://`/`wss://` WebSockets, and meters request + response bytes atomically.",
    "- **In-frame Google OAuth & Hybrid Remote Chromium**: Normal browsing runs on the fast v2 encrypted byte tunnel (`/t/<token>/mux`); navigating to `accounts.google.com` transitions on demand to an isolated ephemeral Chromium viewport (`/r/<token>/ws`, `wormhole-remote-v1`) with two-way cookie handoff and automatic return to v2 (or `#google=` external-tab fallback when `--remote-chromium` is disabled).",
    "",
    "## How a Session Works",
    "",
    "1. **Embed**: Your backend creates an end user and mints a short-lived browse session. `<WormholeFrame>` renders an isolated iframe on Wormhole's origin, or your own verified custom domain, with zero client secrets.",
    "2. **Tunnel**: By default (v2), the visitor's browser opens an encrypted byte tunnel (`/t/<token>/...`) and performs TLS 1.2/1.3 directly to the target site through Wormhole's SSRF-guarded C++20 relay.",
    "3. **Rewrite**: A browser Service Worker and C++20/WASM engine rewrite HTML, CSS, URLs, and JavaScript, and proxy `ws://`/`wss://` WebSockets inside the frame, with a server-side v1 (`/p/*`) fallback when Service Workers are unavailable.",
    "",
    "## Google OAuth & Hybrid Remote Chromium",
    "",
    "1. **Trigger & capability check**: Navigating to `accounts.google.com` (link, redirect, or popup) checks `GET /r/<token>/capabilities` and switches the same `<WormholeFrame>` to `#remote=`.",
    "2. **Cookie hydration & hardened Chromium**: `wormhole:v2-cookies-export` hydrates `WormholeCookieJar` cookies via CDP `Network.setCookies` into a temporary `--user-data-dir` Chromium instance with `AutomationControlled` disabled, `HeadlessChrome/` replaced in User-Agent/`Sec-CH-UA` via `Emulation.setUserAgentOverride`, and all traffic locked to Wormhole's loopback SSRF egress proxy (`127.0.0.1:<port>`, `MAP * ~NOTFOUND`, non-proxied WebRTC UDP disabled).",
    "3. **Post-auth auto-return & cookie boundary**: On callback to a relying app outside `--remote-chromium-stay-origin`, `Network.getAllCookies` strips Google auth/app cookies to keep Google credentials isolated inside the ephemeral profile, then imports only sanitized app cookies back into `WormholeCookieJar` (`wormhole:v2-cookies-import`) before resuming v2. Non-Google OAuth providers run directly on v2 via in-frame virtual popup modals.",
    "",
    "## Pricing & Current Boundaries",
    "",
    "- **Pricing & Operator Trial**: Free once-per-account trial (10 minutes or 40 MB; audio/video off on v1), then `$12 / month` (200 GB included) and `$0.03 / GB` overage via x402 USDC on Base from `/dashboard`. End users never pay.",
    "- **OAuth isolation**: Embedded pages use a separate cookie jar. Remote Chromium isolates Google auth cookies inside an ephemeral `--user-data-dir` profile and never reads your outer browser cookies.",
    "- **The meter stops the next fetch or stream**: Wormhole counts request plus response bytes atomically. When either budget hits `0`, new requests return HTTP `403` and active v2 tunnels close with WebSocket Close `1008`.",
    "- **Public demo vs. signed-in browser demo**: Anonymous `demo` is locked to `https://fixture.local/*`; sign in at `/demo` for the free-tier browser demo or activate your Operator Trial at `/dashboard`.",
    "",
    "## Embed Snippet",
    "",
    "```tsx",
    EMBED_SNIPPET,
    "```",
    "",
    "## Quick HTTP API Summary",
    "",
    `- **API Base URL**: \`${apiOrigin}\``,
    "- **Authentication**: `Authorization: Bearer whk_...` or `X-Wormhole-Secret: whk_...` (generate/rotate secrets in `/dashboard`).",
    "- **Create end user**: `POST /v1/users` with optional `{\"remainingBytes\": 1048576}` → `201 Created`.",
    "- **Mint browse session**: `POST /v1/sessions` with `{\"userId\": \"usr_...\", \"ttlSeconds\": 3600}` → `201 Created` returning `token`, `expiresAt`, `expiresIn`, and `iframeUrl`.",
    "- **Health probe**: `GET /status` → `200 OK` `{\"ok\": true, \"version\": \"...\"}` (or `503` while draining).",
    "",
    "## Machine-Readable Discovery",
    "",
    `- [OpenAPI 3.1 Specification](${SITE_ORIGIN}/openapi.json)`,
    `- [API Catalog (RFC 9727)](${SITE_ORIGIN}/.well-known/api-catalog)`,
    `- [llms.txt](${SITE_ORIGIN}/llms.txt)`,
    `- [llms-full.txt](${SITE_ORIGIN}/llms-full.txt)`,
    `- [Agent Instructions](${SITE_ORIGIN}/agent-instructions.md)`,
    `- [Site API Index](${SITE_ORIGIN}/api)`,
    `- [Live API Status JSON](${SITE_ORIGIN}/api/status)`,
    `- [Sitemap](${SITE_ORIGIN}/sitemap.xml)`,
    "",
    "## Developer Tools & Key Pages",
    "",
    `- [Wormhole CLI](${SITE_ORIGIN}/cli): Official CLI (\`@internetbowser/wormhole-cli\`) for \`status\`, \`users create\`, \`sessions create\`, \`proxy-url\`, and \`lb\``,
    `- [Wormhole SDK & React Embed](${SITE_ORIGIN}/sdk): \`<WormholeFrame>\` TypeScript/React component and static DOM embed`,
    `- [Embedder Dashboard](${SITE_ORIGIN}/dashboard): Google OAuth sign-in, API secret rotation, and end-user summary`,
    `- [Demo](${SITE_ORIGIN}/demo): Built-in fixture demo and account-gated Free-Tier Browser Demo`,
    `- [Status](${SITE_ORIGIN}/status): Live reachability, latency, and version of the C++20 API server`,
    `- [Changelog](${SITE_ORIGIN}/changelog): Release history from v0.1.0 to v${VERSION}`,
    `- [Terms](${SITE_ORIGIN}/terms): Rules for the hosted service`,
    `- [Privacy](${SITE_ORIGIN}/privacy): What the hosted service stores`,
    `- [Report abuse](${SITE_ORIGIN}/abuse): File a report and how a session is stopped`,
    `- [GitHub Organization (InternetBowser670)](${GITHUB_ORG_URL})`,
    `- [GitHub Repository](${GITHUB_REPO_URL})`,
    "",
    "## Documentation",
    "",
    ...docLinks,
    "",
  ].join("\n");
}

function buildDashboardMarkdown(): string {
  const apiOrigin = backendOrigin() || DEFAULT_BACKEND_ORIGIN;
  return [
    "# Embedder Dashboard",
    "",
    "> Embedders sign in with Google to manage their API secret, view their end users, and check their remaining byte balance. Visitors are not accounts and do not get a password.",
    "",
    `- **Google OAuth sign-in**: ${apiOrigin}/auth/google`,
    `- **Session endpoint**: \`GET ${apiOrigin}/dashboard/session\` (credentialed cookie session)`,
    `- **Rotate API secret**: \`POST ${apiOrigin}/dashboard/secret\` (generates \`whk_...\` stored SHA-256 hashed)`,
    "",
    "## Integration Workflow",
    "",
    "1. Sign in with Google on `/dashboard` and generate a server-side Bearer API secret (`whk_...`).",
    `2. Create an end user from your backend with \`POST ${apiOrigin}/v1/users\`.`,
    `3. Mint a short-lived browse session with \`POST ${apiOrigin}/v1/sessions\`.`,
    `4. Render \`${EMBED_SNIPPET}\` in your frontend.`,
    "",
    "## Resources",
    "",
    `- [AI Agent Setup & Prompts](${SITE_ORIGIN}/docs/agent-prompts)`,
    `- [Manual Setup Guide](${SITE_ORIGIN}/docs/quickstart)`,
    `- [HTTP API Reference](${SITE_ORIGIN}/docs/api)`,
    `- [OpenAPI Specification](${SITE_ORIGIN}/openapi.json)`,
    `- [Free-Tier Browser Demo](${SITE_ORIGIN}/demo)`,
    "",
  ].join("\n");
}

function buildDemoMarkdown(): string {
  const apiOrigin = backendOrigin() || DEFAULT_BACKEND_ORIGIN;
  const limits = DEFAULT_DEMO_LIMITS;
  const ttlMinutes = Math.max(1, Math.round(limits.sessionTtlSeconds / 60));

  return [
    "# Wormhole Demo",
    "",
    "> Sign in with a Google embed account to open the metered multi-tab Free-Tier Browser Demo, or try the built-in fixture demo without signing in.",
    "",
    "## Account-Gated Free-Tier Browser Demo",
    "",
    `Sign in with Google at ${apiOrigin}/auth/google?next=%2Fdemo to browse with DuckDuckGo (default) or Google Search across up to ${limits.maxTabs} concurrent tabs over the v2 encrypted tunnel with browser-side HTML/CSS/JS rewriting.`,
    "",
    "| Limit | Free-Tier Cap |",
    "| --- | --- |",
    `| Daily byte cap | ${formatBytes(limits.dailyBytes)} / 24h |`,
    `| Daily request cap | ${limits.dailyRequests} requests / 24h |`,
    `| Burst rate cap | ${limits.requestsPerMinute} requests / minute |`,
    `| Max response size | ${formatBytes(limits.maxBodyBytes)} / response |`,
    `| Concurrency | ${limits.inflightCap} in-flight fetches |`,
    `| Browser tabs | ${limits.maxTabs} tabs max |`,
    `| Session lifetime | ${ttlMinutes} minutes |`,
    `| Allowed methods | ${limits.methods.join(", ")} only |`,
    "| Media & binaries | Audio, video & binary blocked |",
    "| Address guard | SSRF & private IPs refused per hop |",
    "| Rewriter scope | v2 encrypted tunnel and browser-side HTML/CSS/JS rewriter |",
    "",
    "Saved admin accounts are exempt from usage limits while counters still record and the SSRF address guard remains active.",
    "",
    "## Built-in Fixture Demo (No Sign-in Required)",
    "",
    `- **Backend**: \`${apiOrigin}\``,
    "- **Allowlisted fixture URL**: `https://fixture.local/page` (plus `https://fixture.local/next` and `https://fixture.local/style.css`)",
    `- **Proxy URL**: \`${apiOrigin}/p/demo/https://fixture.local/page\``,
    "- The anonymous `demo` token is strictly locked to the built-in fixture and is not an open proxy.",
    "",
    "## Links",
    "",
    `- [Embedder Dashboard](${SITE_ORIGIN}/dashboard)`,
    `- [Documentation](${SITE_ORIGIN}/docs)`,
    `- [OpenAPI Specification](${SITE_ORIGIN}/openapi.json)`,
    "",
  ].join("\n");
}

function buildChangelogMarkdown(): string {
  const lines: string[] = [
    "# Wormhole Changelog",
    "",
    `Current version: **v${VERSION}**. Versioning starts at 0.1.0 and now ships v${VERSION} with encrypted tunnels, browser-side TLS/JS/WASM rewriting, proxied WebSockets, Hybrid Remote Chromium, and x402 billing.`,
    "",
  ];

  for (const release of releases) {
    lines.push(`## v${release.version} (${release.displayDate})`);
    lines.push("");
    lines.push(release.summary);
    lines.push("");
    for (const note of release.notes) {
      lines.push(`### ${note.title}`);
      lines.push("");
      lines.push(note.body);
      lines.push("");
    }
  }

  return lines.join("\n");
}

async function buildStatusMarkdown(): Promise<string> {
  const snapshot = await checkApiStatus();
  const lines: string[] = [
    "# Wormhole API Status",
    "",
    `- **Status**: ${snapshot.status}`,
    `- **API Origin**: ${snapshot.origin || "not configured"}`,
    `- **Probed Endpoint**: ${snapshot.endpoint || "none"}`,
    `- **API Version**: ${snapshot.apiVersion ?? "unavailable"}`,
    `- **Website Version**: ${snapshot.siteVersion}`,
    `- **Version Match**: ${snapshot.versionMatch}`,
    `- **HTTP Status**: ${snapshot.httpStatus ?? "none"}`,
    `- **Latency**: ${snapshot.latencyMs !== null ? `${snapshot.latencyMs} ms` : "unavailable"}`,
    `- **Checked At**: ${snapshot.checkedAt}`,
    `- **Detail**: ${snapshot.detail}`,
    "",
    `JSON status endpoint: ${SITE_ORIGIN}/api/status`,
    "",
  ];

  if (snapshot.nodes.length > 0) {
    lines.push("## Backend VMs");
    lines.push("");
    lines.push("| Node | Host | Status | Version | Latency | Detail |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const node of snapshot.nodes) {
      const latency = node.latencyMs !== null ? `${node.latencyMs} ms` : "-";
      lines.push(
        `| ${node.name} | \`${node.host}\` | ${node.status} | ${node.apiVersion ?? "-"} | ${latency} | ${node.detail} |`,
      );
    }
    lines.push("");
  }

  return lines.join("\n");
}

function buildAdminMarkdown(): string {
  return [
    "# Admin Dashboard (Restricted)",
    "",
    "The Wormhole admin dashboard is restricted to accounts listed in the server's `admins` table.",
    "",
    `- [Embedder Dashboard](${SITE_ORIGIN}/dashboard)`,
    `- [Documentation](${SITE_ORIGIN}/docs)`,
    `- [OpenAPI Specification](${SITE_ORIGIN}/openapi.json)`,
    "",
  ].join("\n");
}

function buildCliMarkdown(): string {
  const apiOrigin = backendOrigin() || DEFAULT_BACKEND_ORIGIN;
  return [
    `# Wormhole CLI (v${VERSION})`,
    "",
    "> Official zero-dependency Node.js CLI (`@internetbowser/wormhole-cli`) for probing Wormhole health, creating metered end users, minting browse sessions, building `/p/<token>/` proxy URLs, and provisioning cluster backends.",
    "",
    "## Run from Repository Checkout",
    "",
    "`@internetbowser/wormhole-cli` is not currently published on npm. Clone the repository and link it locally or run `node cli/bin/wormhole.mjs` directly.",
    "",
    "```bash",
    `git clone ${GITHUB_REPO_URL}.git`,
    "cd wormhole",
    "npm --prefix cli link",
    "wormhole --help",
    "```",
    "",
    "## Environment Variables",
    "",
    `- \`WORMHOLE_API_ORIGIN\`: API origin (default \`${apiOrigin}\`)`,
    "- `WORMHOLE_API_SECRET`: Server-only embedder Bearer secret (`whk_...`) from `/dashboard`",
    "",
    "## Commands",
    "",
    "- `wormhole status [--origin <url>] [--json]`: Probe `GET /status`",
    "- `wormhole users create [--remaining-bytes <bytes>] [--json]`: Call `POST /v1/users`",
    "- `wormhole sessions create --user <usr_...> [--ttl <seconds>] [--json]`: Call `POST /v1/sessions`",
    "- `wormhole proxy-url --token <token> [--origin <url>] [--json] <target-url>`: Construct a `/p/<token>/<target-url>` proxy URL",
    "- `wormhole lb <args...>`: Provision or inspect load-balanced backend VMs via `wormhole-lb`",
    "",
    "## Links",
    "",
    `- [Wormhole HTTP API Reference](${SITE_ORIGIN}/docs/api)`,
    `- [Wormhole SDK & React Embed](${SITE_ORIGIN}/sdk)`,
    `- [OpenAPI 3.1 Specification](${SITE_ORIGIN}/openapi.json)`,
    `- [GitHub CLI Source](${GITHUB_REPO_URL}/tree/main/cli)`,
    "- Direct support: [internetbowsergd@gmail.com](mailto:internetbowsergd@gmail.com)",
    "",
  ].join("\n");
}

function buildSdkMarkdown(): string {
  return [
    `# Wormhole SDK & React Embed (v${VERSION})`,
    "",
    "> Minimal React/TypeScript (`<WormholeFrame>`) and zero-bundler DOM embed component backed by Wormhole's server-side user and session APIs.",
    "",
    "## Component Contract",
    "",
    "```tsx",
    EMBED_SNIPPET,
    "```",
    "",
    "- `sessionUrl`: The `iframeUrl` returned by your backend from `POST /v1/sessions`.",
    "- `title`: Accessible iframe title attribute (e.g. `\"Browse\"`).",
    "- Never embeds `whk_...` secrets, never calls `/v1/*` directly from the browser, and never imports payment headers.",
    "",
    "## Repository Files",
    "",
    "`@wormhole/embed` is private to the repository and not published on npm. Copy the source file you need directly from `web/embed/` or `web/react/`.",
    "",
    "- `web/embed/WormholeFrame.tsx`: React TypeScript component",
    "- `web/react/WormholeFrame.js` + `web/react/WormholeFrame.d.ts`: Zero-bundler ESM module & declarations",
    "- `web/embed/wormhole-frame.js`: Vanilla DOM mount helper",
    "- `web/url.js`: Shared `buildSessionProxyUrl` helper",
    "",
    "## Links",
    "",
    `- [React & Iframe Shell Guide](${SITE_ORIGIN}/docs/react-embed)`,
    `- [Code Examples](${SITE_ORIGIN}/docs/examples)`,
    `- [Wormhole CLI](${SITE_ORIGIN}/cli)`,
    `- [GitHub Embed Source](${GITHUB_REPO_URL}/tree/main/web/embed)`,
    "- Direct support: [internetbowsergd@gmail.com](mailto:internetbowsergd@gmail.com)",
    "",
  ].join("\n");
}

export async function renderPageMarkdown(
  rawPathname: string,
): Promise<RenderedMarkdownPage> {
  const pathname = normalizePathname(rawPathname);

  if (pathname === "/") {
    return {
      status: 200,
      markdown: buildHomepageMarkdown(),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/cli") {
    return {
      status: 200,
      markdown: buildCliMarkdown(),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/sdk") {
    return {
      status: 200,
      markdown: buildSdkMarkdown(),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/dashboard") {
    return {
      status: 200,
      markdown: buildDashboardMarkdown(),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/demo") {
    return {
      status: 200,
      markdown: buildDemoMarkdown(),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/changelog") {
    return {
      status: 200,
      markdown: buildChangelogMarkdown(),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/status") {
    return {
      status: 200,
      markdown: await buildStatusMarkdown(),
      cacheControl: "no-store",
    };
  }

  if (pathname === "/terms") {
    return {
      status: 200,
      markdown: legalDocumentMarkdown(termsDocument),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/privacy") {
    return {
      status: 200,
      markdown: legalDocumentMarkdown(privacyDocument),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/abuse") {
    return {
      status: 200,
      markdown: legalDocumentMarkdown(abuseDocument),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/abuse/ready") {
    return {
      status: 200,
      markdown: [
        "# Email this report",
        "",
        "Open this page in a browser to send the prepared report. The report is filed when the mailbox receives the email.",
        "",
        `- [Report abuse](${SITE_ORIGIN}/abuse)`,
        "",
      ].join("\n"),
      cacheControl: "no-store",
    };
  }

  if (pathname === "/feedback") {
    return {
      status: 200,
      markdown: [
        "# Send feedback",
        "",
        `Use the [feedback form](${SITE_ORIGIN}/feedback) to report a bug or suggest an improvement.`,
        `For programmatic submissions, see the [HTTP API and MCP guide](${SITE_ORIGIN}/docs/feedback).`,
        "For direct integration or account support, email [internetbowsergd@gmail.com](mailto:internetbowsergd@gmail.com).",
        "",
      ].join("\n"),
      cacheControl: "public, max-age=300",
    };
  }

  if (pathname === "/admin") {
    return {
      status: 200,
      markdown: buildAdminMarkdown(),
      cacheControl: "no-store",
    };
  }

  if (pathname === "/docs" || pathname.startsWith("/docs/")) {
    const slug = pathname === "/docs" ? "index" : pathname.slice("/docs/".length);
    if (!slug.includes("/")) {
      const page = await getDocPage(slug);
      if (page) {
        const lines: string[] = [
          `# ${page.title}`,
          "",
        ];
        if (page.description) {
          lines.push(`> ${page.description}`, "");
        }
        lines.push(`Source: ${SITE_ORIGIN}${page.href}`, "", page.rawMarkdown, "");
        return {
          status: 200,
          markdown: lines.join("\n"),
          cacheControl: "public, max-age=300",
        };
      }
    }
  }

  return {
    status: 404,
    markdown: buildNotFoundMarkdown(pathname),
    cacheControl: "no-store",
  };
}
