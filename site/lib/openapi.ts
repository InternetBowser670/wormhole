import { DEFAULT_BACKEND_ORIGIN } from "@/lib/dashboard";
import { VERSION } from "@/lib/release";
import { OPENAPI_URL, SITE_ORIGIN } from "@/lib/api-error";

export function buildOpenApiSpec() {
  const apiOrigin = DEFAULT_BACKEND_ORIGIN;

  return {
    openapi: "3.1.0",
    info: {
      title: "Wormhole HTTP API",
      version: VERSION,
      summary:
        "Hosted C++20 web proxy API for creating end users, minting browse sessions, running the v2 encrypted byte tunnel (/t/<token>/...), proxying v1 HTML/CSS fallback pages (/p/<token>/...), settling x402 v2 top-ups, and probing service health.",
      description:
        "Wormhole is a hosted web proxy for site operators with a v2 browser engine (encrypted byte tunnel, browser-side TLS 1.2/1.3, HTML/CSS/JS/WASM rewriting, and proxied WebSockets) and a server-side v1 fallback. Embedders create end users (POST /v1/users), mint short-lived browse sessions (POST /v1/sessions), top up byte balance via x402 v2 (POST /v1/topup), and embed <WormholeFrame sessionUrl={session.iframeUrl} title=\"Browse\" />.",
      license: {
        name: "PolyForm Strict License 1.0.0",
        url: "https://github.com/InternetBowser670/wormhole/blob/HEAD/LICENSE",
      },
    },
    externalDocs: {
      description: "Wormhole Documentation and Machine-Readable Reference",
      url: `${SITE_ORIGIN}/docs/api`,
    },
    servers: [
      {
        url: apiOrigin,
        description: "Hosted Wormhole C++20 proxy and embedder API server",
      },
      {
        url: SITE_ORIGIN,
        description: "Wormhole main website, OpenAPI catalog, and status aggregation API",
      },
    ],
    tags: [
      { name: "Users", description: "Manage metered end users owned by an embedder." },
      { name: "Sessions", description: "Mint short-lived browse tokens for iframe embedding." },
      { name: "Feedback", description: "Submit product feedback for admin triage." },
      { name: "Billing", description: "x402 v2 exact-scheme bandwidth top-ups for embedders." },
      { name: "Proxy", description: "Metered v2 encrypted byte tunnel (/t/*) and v1 HTML/CSS fallback (/p/*) data plane." },
      { name: "Status", description: "Service health, drain readiness, and version probes." },
      { name: "Discovery", description: "Machine-readable API discovery endpoints." },
    ],
    paths: {
      "/v1/feedback": {
        servers: [{ url: apiOrigin }],
        post: {
          tags: ["Feedback"],
          operationId: "submitFeedback",
          summary: "Submit a bug report, feature idea, or other feedback",
          description: "Titles and messages are limited to 160 and 8,000 UTF-8 bytes respectively. A client IP can submit up to five reports per ten-minute window across HTTP and MCP.",
          security: [],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["category", "title", "message"],
                  properties: {
                    category: { type: "string", enum: ["bug", "idea", "other"] },
                    title: { type: "string", minLength: 1, maxLength: 160 },
                    message: { type: "string", minLength: 1, maxLength: 8000 },
                    email: { type: "string", maxLength: 254, description: "Optional email address for follow-up." },
                  },
                },
              },
            },
          },
          responses: {
            "201": {
              description: "Feedback received.",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["id"],
                    properties: { id: { type: "string", pattern: "^fb_[0-9a-f]{32}$" } },
                  },
                },
              },
            },
            "400": { description: "Invalid feedback or malformed JSON." },
            "403": { description: "Request origin is not allowed." },
            "413": { description: "JSON body exceeded 64 KiB." },
            "415": { description: "Content-Type must be application/json." },
            "429": {
              description: "Submission limit reached.",
              headers: { "Retry-After": { schema: { type: "integer" } } },
            },
          },
        },
      },
      "/v1/feedback/mcp": {
        servers: [{ url: apiOrigin }],
        post: {
          tags: ["Feedback"],
          operationId: "submitMcpMessage",
          summary: "Connect to the stateless feedback MCP server",
          description: "Streamable HTTP endpoint for MCP clients. The submit_feedback tool uses the same fields and limits as POST /v1/feedback.",
          externalDocs: { url: `${SITE_ORIGIN}/docs/feedback#mcp` },
          security: [],
          requestBody: {
            required: true,
            content: { "application/json": { schema: { type: "object" } } },
          },
          responses: {
            "200": {
              description: "JSON-RPC response to an MCP request.",
              content: { "application/json": { schema: { type: "object" } } },
            },
            "202": { description: "Notification accepted." },
            "400": { description: "Invalid MCP message or unsupported protocol version." },
            "403": { description: "Request origin is not allowed." },
          },
        },
      },
      "/v1/users": {
        post: {
          tags: ["Users"],
          operationId: "createEndUser",
          summary: "Create a metered end user",
          description:
            "Creates a new end user owned by the authenticated embedder with an optional starting remaining byte budget (defaults to 1048576 bytes / 1 MiB).",
          security: [{ BearerAuth: [] }, { WormholeSecretHeader: [] }],
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateUserRequest" },
              },
            },
          },
          responses: {
            "201": {
              description: "End user created.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/UserAccount" },
                },
              },
            },
            "400": {
              description: "Malformed JSON body or invalid remainingBytes.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "401": {
              description: "Missing, invalid, or rotated embedder API secret.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "403": {
              description: "Request sent to a custom proxy domain instead of Wormhole's primary API origin (CUSTOM_DOMAIN_FORBIDDEN).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "405": {
              description: "Unsupported HTTP method (only POST is allowed).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "500": {
              description: "Server error while storing the user.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/v1/sessions": {
        post: {
          tags: ["Sessions"],
          operationId: "createBrowseSession",
          summary: "Mint a browse session token",
          description:
            "Mints a 256-bit cryptographic browse token bound to the authenticated embedder and an owned end user, stored SHA-256 hashed in the ledger.",
          security: [{ BearerAuth: [] }, { WormholeSecretHeader: [] }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateSessionRequest" },
              },
            },
          },
          responses: {
            "201": {
              description: "Browse session minted.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/BrowseSession" },
                },
              },
            },
            "400": {
              description: "Malformed JSON body, missing userId, ttlSeconds out of range (60..86400), invalid host (INVALID_HOST), or unverified custom domain (CUSTOM_DOMAIN_UNVERIFIED).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "401": {
              description: "Missing, invalid, or rotated embedder API secret.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "403": {
              description: "Request sent to a custom proxy domain instead of Wormhole's primary API origin (CUSTOM_DOMAIN_FORBIDDEN).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "404": {
              description: "End user does not exist or does not belong to the authenticated embedder (USER_NOT_FOUND), or requested host is not configured on this embedder (CUSTOM_DOMAIN_NOT_FOUND).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "405": {
              description: "Unsupported HTTP method (only POST is allowed).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/v1/topup": {
        post: {
          tags: ["Billing"],
          operationId: "topupBalance",
          summary: "Top up embedder byte balance via x402 v2",
          description:
            "Performs an x402 v2 exact-scheme payment handshake (EIP-712 TransferWithAuthorization on secp256k1). Unpaid requests return HTTP 402 with a base64 PAYMENT-REQUIRED header; retrying with a signed base64 PAYMENT-SIGNATURE header verifies the signature and single-use nonce, credits amount * bytesPerUnit bytes, settles via the configured in-process or remote facilitator (rolling back atomically on settlement failure), and returns HTTP 200 with base64 PAYMENT-RESPONSE.",
          security: [{ BearerAuth: [] }, { WormholeSecretHeader: [] }],
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    plan: { type: "string", enum: ["operator", "overage"], default: "operator" },
                    gigabytes: { type: "integer", minimum: 1, maximum: 10000, default: 1 },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Payment verified and settled; embedder balance credited. Includes base64 PAYMENT-RESPONSE header.",
            },
            "400": {
              description: "Malformed JSON body, malformed base64/JSON PAYMENT-SIGNATURE, or missing signature.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "401": {
              description: "Missing or invalid embedder authentication.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "402": {
              description:
                "Payment required (unpaid quote) or rejected (bad signature, wrong amount/payee/network/asset, replayed nonce, expired, or settlement failed). Includes base64 PAYMENT-REQUIRED header; credits nothing.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "405": {
              description: "Unsupported HTTP method (only POST and OPTIONS are allowed).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/p/{token}/{targetUrl}": {
        get: {
          tags: ["Proxy"],
          operationId: "proxyGet",
          summary: "Proxy an upstream resource via GET",
          description:
            "Fetches an http or https target through the SSRF address guard and per-user cookie jar, rewrites HTML and CSS documents, and bills upstream request + response body bytes.",
          parameters: [
            {
              name: "token",
              in: "path",
              required: true,
              description: "Browse session token returned by POST /v1/sessions (or 'demo' for the built-in fixture).",
              schema: { type: "string" },
            },
            {
              name: "targetUrl",
              in: "path",
              required: true,
              description: "Absolute http or https target URL.",
              schema: { type: "string", format: "uri" },
            },
          ],
          responses: {
            "200": {
              description: "Proxied upstream response (HTML/CSS rewritten; other media streamed through).",
              content: {
                "text/html": { schema: { type: "string" } },
                "text/css": { schema: { type: "string" } },
                "application/octet-stream": { schema: { type: "string", format: "binary" } },
              },
            },
            "302": {
              description: "Upstream redirect with SSRF-checked, proxy-rewritten Location header.",
            },
            "400": { description: "Missing or malformed target URL." },
            "401": { description: "Missing, unknown, or expired browse token." },
            "403": {
              description:
                "Byte budget exhausted, SSRF address guard refusal, disallowed target, or request Host / trusted X-Forwarded-Host does not match the session embedder's expected host.",
            },
            "502": { description: "Upstream connection failure or response exceeded max body cap." },
            "503": { description: "Per-session in-flight fetch concurrency cap reached." },
          },
        },
      },
      "/p/{token}/e/{encodedTarget}": {
        get: {
          tags: ["Proxy"],
          operationId: "proxyGetEncoded",
          summary: "Proxy an upstream resource using a base64url-encoded target segment",
          description:
            "Same proxy data plane as /p/{token}/{targetUrl}, accepting an unpadded RFC 4648 §5 base64url-encoded absolute http/https target URL so target hostnames do not appear in cleartext (also available under an embedder's verified neutral path-rewrite prefix). Extra GET form query parameters appended after the encoded segment are merged onto the decoded target URL before SSRF checks.",
          parameters: [
            {
              name: "token",
              in: "path",
              required: true,
              description: "Browse session token returned by POST /v1/sessions.",
              schema: { type: "string" },
            },
            {
              name: "encodedTarget",
              in: "path",
              required: true,
              description: "Unpadded RFC 4648 §5 base64url encoding of the absolute http/https target URL (without fragment).",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Proxied upstream response (HTML/CSS rewritten under the session's resolved public base).",
            },
            "302": {
              description: "Upstream redirect with SSRF-checked, proxy-rewritten Location header.",
            },
            "400": { description: "Malformed base64url target segment." },
            "401": { description: "Missing, unknown, or expired browse token." },
            "403": {
              description:
                "Byte budget exhausted, SSRF address guard refusal, or request Host / trusted X-Forwarded-Host does not match the session embedder's expected host.",
            },
            "502": { description: "Upstream connection failure or response exceeded max body cap." },
            "503": { description: "Per-session in-flight fetch concurrency cap reached." },
          },
        },
      },
      "/t/{token}/{hostPort}": {
        get: {
          tags: ["Proxy"],
          operationId: "tunnelConnect",
          summary: "Open a v2 encrypted byte tunnel (RFC 6455 binary WebSocket)",
          description:
            "Upgrades to RFC 6455 binary WebSocket (Sec-WebSocket-Protocol: wormhole-tunnel-v2) after verifying the browse token, session host, user/embedder budgets, SSRF IP-pinned host:port, and per-session concurrency cap. Relays raw TCP/TLS ciphertext bidirectionally without terminating target TLS (used by the v2 Service Worker, HTTP/1.1 client, and proxied ws:// / wss:// WebSocket client). Closes with WebSocket Close 1008 when budgets reach 0.",
          parameters: [
            {
              name: "token",
              in: "path",
              required: true,
              description: "Browse session token returned by POST /v1/sessions.",
              schema: { type: "string" },
            },
            {
              name: "hostPort",
              in: "path",
              required: true,
              description: "Target host:port (or [ipv6]:port) to dial through the SSRF address guard.",
              schema: { type: "string" },
            },
          ],
          responses: {
            "101": { description: "Switching Protocols to wormhole-tunnel-v2 binary byte relay." },
            "400": { description: "Malformed tunnel target." },
            "401": { description: "Missing, unknown, or expired browse token." },
            "403": { description: "Byte budget exhausted, SSRF address guard refusal, or host mismatch." },
            "426": { description: "Missing RFC 6455 WebSocket upgrade headers." },
            "502": { description: "Upstream TCP connection failed." },
            "503": { description: "Per-session in-flight tunnel concurrency cap reached." },
          },
        },
      },
      "/t/{token}/e/{encodedTarget}": {
        get: {
          tags: ["Proxy"],
          operationId: "tunnelConnectEncoded",
          summary: "Open a v2 encrypted byte tunnel using a base64url-encoded host:port",
          description:
            "Same v2 encrypted byte tunnel as /t/{token}/{hostPort}, accepting an unpadded RFC 4648 §5 base64url-encoded host:port target.",
          parameters: [
            {
              name: "token",
              in: "path",
              required: true,
              description: "Browse session token returned by POST /v1/sessions.",
              schema: { type: "string" },
            },
            {
              name: "encodedTarget",
              in: "path",
              required: true,
              description: "Unpadded RFC 4648 §5 base64url encoding of host:port.",
              schema: { type: "string" },
            },
          ],
          responses: {
            "101": { description: "Switching Protocols to wormhole-tunnel-v2 binary byte relay." },
            "400": { description: "Malformed base64url tunnel target." },
            "401": { description: "Missing, unknown, or expired browse token." },
            "403": { description: "Byte budget exhausted, SSRF address guard refusal, or host mismatch." },
            "426": { description: "Missing RFC 6455 WebSocket upgrade headers." },
            "502": { description: "Upstream TCP connection failed." },
            "503": { description: "Per-session in-flight tunnel concurrency cap reached." },
          },
        },
      },
      "/internal/tls-check": {
        get: {
          tags: ["Status"],
          operationId: "checkOnDemandTlsDomain",
          summary: "Internal Caddy on-demand TLS domain allowlist check",
          description:
            "Loopback-only (or authorized via --tls-check-token) endpoint for Caddy on_demand_tls. Returns HTTP 200 only when domain matches Wormhole's primary host or a verified subdomain-mode embedder custom domain in the ledger; returns HTTP 403 otherwise.",
          parameters: [
            {
              name: "domain",
              in: "query",
              required: true,
              description: "DNS hostname Caddy is asking to issue a TLS certificate for.",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Domain is allowed for on-demand TLS certificate issuance.",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["allowed", "domain"],
                    properties: {
                      allowed: { type: "boolean", const: true },
                      domain: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Missing or invalid domain query parameter." },
            "403": { description: "Caller not authorized (non-loopback without --tls-check-token) or domain not a verified subdomain/primary host." },
            "405": { description: "Unsupported HTTP method (only GET and HEAD are allowed)." },
          },
        },
      },
      "/status": {
        get: {
          tags: ["Status"],
          operationId: "getServerStatus",
          summary: "Check C++ API server health and version",
          description:
            "Returns HTTP 200 with ok: true and the running server version when healthy, or HTTP 503 with status: draining during graceful shutdown.",
          responses: {
            "200": {
              description: "Server is healthy and accepting traffic.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/HealthStatus" },
                },
              },
            },
            "405": {
              description: "Unsupported HTTP method (only GET and HEAD are allowed).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "503": {
              description: "Server is draining in-flight requests prior to shutdown.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/DrainingStatus" },
                },
              },
            },
          },
        },
      },
      "/api": {
        get: {
          tags: ["Discovery"],
          operationId: "getSiteApiIndex",
          summary: "List Wormhole API discovery links",
          description:
            "Served on https://wormhole.internetbowser.com/api. Returns links to the OpenAPI specification, RFC 9727 API catalog, documentation, status endpoint, and hosted C++ API origin.",
          servers: [
            {
              url: SITE_ORIGIN,
              description: "Wormhole main website origin",
            },
          ],
          responses: {
            "200": {
              description: "API discovery index.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ApiIndex" },
                },
              },
            },
            "405": {
              description: "Unsupported HTTP method.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      "/api/status": {
        get: {
          tags: ["Status"],
          operationId: "getAggregatedApiStatus",
          summary: "Probe live API reachability and configured backend VMs",
          description:
            "Served on https://wormhole.internetbowser.com/api/status. Probes the configured Wormhole API server and backend VMs and returns an aggregated status snapshot.",
          servers: [
            {
              url: SITE_ORIGIN,
              description: "Wormhole main website origin",
            },
          ],
          responses: {
            "200": {
              description: "Live API status snapshot.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ApiStatusSnapshot" },
                },
              },
            },
            "405": {
              description: "Unsupported HTTP method (only GET and HEAD are allowed).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
    },
    components: {
      securitySchemes: {
        BearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "whk_...",
          description: "Embedder API secret generated or rotated on https://wormhole.internetbowser.com/dashboard.",
        },
        WormholeSecretHeader: {
          type: "apiKey",
          in: "header",
          name: "X-Wormhole-Secret",
          description: "Alternative header carrying the embedder API secret (whk_...).",
        },
      },
      schemas: {
        CreateUserRequest: {
          type: "object",
          additionalProperties: false,
          properties: {
            remainingBytes: {
              type: "integer",
              minimum: 0,
              default: 1048576,
              description: "Initial remaining byte cap for the new end user (defaults to 1048576 bytes / 1 MiB).",
            },
          },
        },
        UserAccount: {
          type: "object",
          required: ["id", "embedderId", "remainingBytes", "consumedBytes"],
          properties: {
            id: {
              type: "string",
              description: "Generated end-user identifier (prefix usr_).",
              example: "usr_7f9a3d02b1c4e8a91234567890abcdef",
            },
            embedderId: {
              type: "string",
              description: "Owning embedder Google subject identifier.",
            },
            remainingBytes: {
              type: "integer",
              minimum: 0,
              description: "Remaining byte budget for this end user.",
            },
            consumedBytes: {
              type: "integer",
              minimum: 0,
              description: "Cumulative upstream bytes consumed by this end user.",
            },
          },
        },
        CreateSessionRequest: {
          type: "object",
          required: ["userId"],
          additionalProperties: false,
          properties: {
            userId: {
              type: "string",
              minLength: 1,
              description: "End-user identifier returned by POST /v1/users.",
            },
            ttlSeconds: {
              type: "integer",
              minimum: 60,
              maximum: 86400,
              default: 3600,
              description: "Browse session lifetime in seconds (60 to 86400, default 3600).",
            },
            host: {
              type: "string",
              minLength: 1,
              description:
                "Optional verified custom-domain hostname owned by this embedder (for example, browse.mirror2.org). When provided, binds the session and emits iframeUrl and tunnelUrl under that domain; when omitted, uses the embedder's default verified custom domain or falls back to Wormhole's primary origin.",
              example: "browse.mirror2.org",
            },
          },
        },
        BrowseSession: {
          type: "object",
          required: ["token", "userId", "expiresAt", "expiresIn", "iframeUrl"],
          properties: {
            token: {
              type: "string",
              description: "64-character lowercase hexadecimal 256-bit browse token.",
            },
            userId: {
              type: "string",
              description: "End-user identifier bound to this session.",
            },
            expiresAt: {
              type: "string",
              format: "date-time",
              description: "UTC ISO-8601 expiration timestamp.",
            },
            expiresIn: {
              type: "integer",
              minimum: 60,
              maximum: 86400,
              description: "Session lifetime in seconds.",
            },
            iframeUrl: {
              type: "string",
              format: "uri",
              description:
                "Opaque URL to pass verbatim as sessionUrl into <WormholeFrame />. Uses the requested verified host, the embedder's default verified custom proxy base (<scheme>://<host>[<prefix>]/frame/?token=<token>[&enc=1]), or falls back to <public_origin>/frame/?token=<token>.",
            },
            tunnelUrl: {
              type: "string",
              format: "uri",
              description: "Base WebSocket tunnel URL (<ws_origin>/t/<token>) for v2 encrypted byte streams.",
            },
          },
        },
        HealthStatus: {
          type: "object",
          required: ["ok", "version"],
          properties: {
            ok: { type: "boolean", const: true },
            version: { type: "string", example: VERSION },
          },
        },
        DrainingStatus: {
          type: "object",
          required: ["ok", "status", "version"],
          properties: {
            ok: { type: "boolean", const: false },
            status: { type: "string", const: "draining" },
            version: { type: "string", example: VERSION },
          },
        },
        BackendNodeStatus: {
          type: "object",
          required: ["id", "name", "host", "status", "apiVersion", "httpStatus", "latencyMs", "detail", "checkedAt"],
          properties: {
            id: { type: "string" },
            name: { type: "string" },
            region: { type: "string" },
            host: { type: "string" },
            status: { type: "string", enum: ["online", "draining", "degraded", "offline", "unconfigured"] },
            apiVersion: { type: ["string", "null"] },
            httpStatus: { type: ["integer", "null"] },
            latencyMs: { type: ["integer", "null"] },
            detail: { type: "string" },
            checkedAt: { type: "string", format: "date-time" },
          },
        },
        ApiStatusSnapshot: {
          type: "object",
          required: [
            "status",
            "origin",
            "endpoint",
            "apiVersion",
            "siteVersion",
            "versionMatch",
            "httpStatus",
            "latencyMs",
            "checkedAt",
            "detail",
            "source",
            "nodes",
          ],
          properties: {
            status: { type: "string", enum: ["online", "draining", "degraded", "offline", "unconfigured"] },
            origin: { type: "string" },
            endpoint: { type: "string" },
            apiVersion: { type: ["string", "null"] },
            siteVersion: { type: "string" },
            versionMatch: { type: "string", enum: ["match", "mismatch", "unknown"] },
            httpStatus: { type: ["integer", "null"] },
            latencyMs: { type: ["integer", "null"] },
            checkedAt: { type: "string", format: "date-time" },
            detail: { type: "string" },
            source: { type: "string", enum: ["status", "fallback", "none"] },
            nodes: {
              type: "array",
              items: { $ref: "#/components/schemas/BackendNodeStatus" },
            },
          },
        },
        ApiIndex: {
          type: "object",
          required: ["name", "version", "apiOrigin", "openapi", "apiCatalog", "docs", "llmsTxt", "endpoints"],
          properties: {
            name: { type: "string" },
            version: { type: "string" },
            apiOrigin: { type: "string", format: "uri" },
            openapi: { type: "string", format: "uri" },
            apiCatalog: { type: "string", format: "uri" },
            docs: { type: "string", format: "uri" },
            llmsTxt: { type: "string", format: "uri" },
            endpoints: {
              type: "object",
              additionalProperties: { type: "string" },
            },
          },
        },
        ErrorResponse: {
          type: "object",
          required: ["error", "code", "message", "hint", "status", "docs"],
          properties: {
            error: {
              type: "string",
              description: "Short machine-readable error identifier.",
              example: "unauthorized",
            },
            code: {
              type: "string",
              description: "Normalized uppercase error code.",
              example: "UNAUTHORIZED",
            },
            message: {
              type: "string",
              description: "Human- and agent-readable explanation of the error.",
            },
            hint: {
              type: "string",
              description: "Actionable guidance for resolving the error.",
            },
            status: {
              type: "integer",
              description: "HTTP status code.",
              example: 401,
            },
            docs: {
              type: "string",
              format: "uri",
              description: "URL to relevant API documentation or OpenAPI specification.",
              example: OPENAPI_URL,
            },
          },
        },
      },
    },
  };
}

export function buildApiCatalog() {
  return {
    linkset: [
      {
        anchor: DEFAULT_BACKEND_ORIGIN,
        "service-desc": [
          {
            href: OPENAPI_URL,
            type: "application/openapi+json",
          },
        ],
        "service-doc": [
          {
            href: `${SITE_ORIGIN}/docs/api`,
            type: "text/html",
          },
          {
            href: `${SITE_ORIGIN}/llms.txt`,
            type: "text/plain",
          },
        ],
        status: [
          {
            href: `${DEFAULT_BACKEND_ORIGIN}/status`,
            type: "application/json",
          },
        ],
      },
      {
        anchor: `${SITE_ORIGIN}/api`,
        "service-desc": [
          {
            href: OPENAPI_URL,
            type: "application/openapi+json",
          },
        ],
        "service-doc": [
          {
            href: `${SITE_ORIGIN}/docs/api`,
            type: "text/html",
          },
        ],
        status: [
          {
            href: `${SITE_ORIGIN}/api/status`,
            type: "application/json",
          },
        ],
      },
    ],
  };
}
