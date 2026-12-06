// Wormhole v2 Service Worker runtime.
// Intercepts local /frame/v2/<token>/... requests inside the proxy scope and fulfills them
// via WormholeHttpClient (browser-side TLS 1.2/1.3 + HTTP/1.1 + WormholeCookieJar) over
// WormholeTransport (/t/<token>/...), then rewrites HTML/CSS/URLs in the browser.

import { WormholeCookieJar } from "../cookie-jar.js";
import { WormholeHttpClient, WormholeHttpError } from "../http-client.js";
import { formatProxyUrl, rewriteDocument } from "../rewriter.js";
import { WormholeByteLimitError, WormholeTlsError } from "../tls.js";
import { WormholeTransport } from "../tunnel.js";
import { parseV2ProxyUrl, V2_PROXY_PREFIX } from "../url.js";

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([100, 101, 102, 103, 204, 205, 304]);

const FORWARDED_REQUEST_HEADERS = [
  "accept",
  "accept-language",
  "content-type",
  "cache-control",
  "pragma",
  "range",
  "if-modified-since",
  "if-none-match",
];

const STRIPPED_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "upgrade",
  "set-cookie",
  "set-cookie2",
  "content-encoding",
  "content-length",
  "content-security-policy",
  "content-security-policy-report-only",
  "x-frame-options",
  "cross-origin-embedder-policy",
  "cross-origin-opener-policy",
]);

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function makeErrorResponse(status, message) {
  const html =
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
    "<meta name=\"color-scheme\" content=\"light dark\">" +
    "<title>Wormhole</title></head><body><main>" +
    `<h1>HTTP ${status}</h1><p>${escapeHtml(message)}</p>` +
    "</main></body></html>";
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function sessionKey(proxyBase, token) {
  return `${String(proxyBase || "").replace(/\/+$/, "")}\0${String(token || "").trim()}`;
}

export function createV2Runtime(defaultConfig = {}) {
  const sessions = new Map();

  function configureSession(config = {}) {
    const proxyBase = String(config.proxyBase || defaultConfig.proxyBase || "").trim().replace(/\/+$/, "");
    const token = String(config.token || "").trim();
    if (!proxyBase || !token) return null;

    const key = sessionKey(proxyBase, token);
    const existing = sessions.get(key);
    const encodeTarget =
      config.encodeTarget !== undefined
        ? Boolean(config.encodeTarget)
        : existing
          ? existing.encodeTarget
          : Boolean(defaultConfig.encodeTarget);
    const WebSocketImpl = config.WebSocketImpl || (existing && existing.WebSocketImpl) || defaultConfig.WebSocketImpl;
    const now = config.now || (existing && existing.now) || defaultConfig.now;
    const trustedCerts =
      config.trustedCerts !== undefined
        ? config.trustedCerts
        : existing
          ? existing.trustedCerts
          : defaultConfig.trustedCerts || null;
    const rejectUnauthorized =
      config.rejectUnauthorized !== undefined
        ? config.rejectUnauthorized !== false
        : existing
          ? existing.rejectUnauthorized
          : defaultConfig.rejectUnauthorized !== false;
    const rewriteScript =
      typeof config.rewriteScript === "function"
        ? config.rewriteScript
        : existing
          ? existing.rewriteScript
          : typeof defaultConfig.rewriteScript === "function"
            ? defaultConfig.rewriteScript
            : null;

    const cookieJar =
      config.cookieJar ||
      (existing && existing.cookieJar) ||
      defaultConfig.cookieJar ||
      new WormholeCookieJar({ now });

    const transport =
      existing &&
      existing.transport &&
      existing.WebSocketImpl === WebSocketImpl &&
      existing.encodeTarget === encodeTarget
        ? existing.transport
        : new WormholeTransport({
            proxyBase,
            token,
            encodeTarget,
            mode: "v2",
            WebSocketImpl,
          });

    const httpClient = new WormholeHttpClient({
      transport,
      cookieJar,
      trustedCerts,
      rejectUnauthorized,
      now,
    });

    const entry = {
      proxyBase,
      token,
      encodeTarget,
      trustedCerts,
      rejectUnauthorized,
      rewriteScript,
      WebSocketImpl,
      now,
      cookieJar,
      transport,
      httpClient,
    };
    sessions.set(key, entry);
    return entry;
  }

  function getOrCreateSession(proxyBase, token, encodeTargetHint = false) {
    const key = sessionKey(proxyBase, token);
    const existing = sessions.get(key);
    if (existing) return existing;
    return configureSession({
      proxyBase,
      token,
      encodeTarget: encodeTargetHint,
    });
  }

  async function handleRequest(request) {
    const parsed = parseV2ProxyUrl(request.url, defaultConfig.proxyBase || "");
    if (!parsed.ok) {
      let pathname = "";
      try {
        pathname = new URL(request.url).pathname;
      } catch {
        pathname = "";
      }
      if (pathname.includes(V2_PROXY_PREFIX + "/")) {
        return makeErrorResponse(400, "Invalid v2 proxy request URL.");
      }
      return null;
    }

    const session = getOrCreateSession(parsed.proxyBase, parsed.token, parsed.encodeTarget);
    if (!session) {
      return makeErrorResponse(401, "Missing v2 browse session.");
    }

    const method = String(request.method || "GET").toUpperCase();
    const reqHeaders = [];
    if (request.headers) {
      for (const name of FORWARDED_REQUEST_HEADERS) {
        const val = request.headers.get(name);
        if (val) reqHeaders.push([name, val]);
      }
      const rawReferer = request.headers.get("referer");
      if (rawReferer) {
        const refParsed = parseV2ProxyUrl(rawReferer, parsed.proxyBase);
        if (refParsed.ok) {
          reqHeaders.push(["Referer", refParsed.targetWithoutFragment]);
        }
      }
    }

    let reqBody = null;
    if (method !== "GET" && method !== "HEAD" && request.body !== null) {
      const buf = await request.arrayBuffer();
      if (buf && buf.byteLength > 0) {
        reqBody = new Uint8Array(buf);
      }
    }

    let upstream;
    try {
      upstream = await session.httpClient.fetch(parsed.targetWithoutFragment, {
        method,
        headers: reqHeaders,
        body: reqBody,
        redirect: "manual",
        trustedCerts: session.trustedCerts,
        rejectUnauthorized: session.rejectUnauthorized,
      });
    } catch (err) {
      if (err instanceof WormholeByteLimitError) {
        return makeErrorResponse(403, "Byte limit reached.");
      }
      if (err instanceof WormholeTlsError) {
        return makeErrorResponse(502, `TLS error: ${err.message}`);
      }
      if (err instanceof WormholeHttpError) {
        return makeErrorResponse(502, `Upstream HTTP error: ${err.message}`);
      }
      return makeErrorResponse(502, err && err.message ? err.message : "Upstream tunnel request failed.");
    }

    const encodeTarget = session.encodeTarget || parsed.encodeTarget;
    const outHeaders = new Headers();
    for (const [name, value] of upstream.headers) {
      const lower = name.toLowerCase();
      if (STRIPPED_RESPONSE_HEADERS.has(lower)) continue;
      if (lower === "location") continue;
      outHeaders.append(name, value);
    }

    if (REDIRECT_STATUSES.has(upstream.status)) {
      const rawLocation = upstream.headers.get("location");
      if (rawLocation) {
        let nextUrl;
        try {
          nextUrl = new URL(rawLocation, parsed.targetWithoutFragment);
        } catch {
          return makeErrorResponse(502, "Upstream returned an invalid redirect Location.");
        }
        if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
          return makeErrorResponse(403, "Redirect to unsupported scheme.");
        }
        const rewrittenLocation = formatProxyUrl(
          parsed.proxyBase,
          V2_PROXY_PREFIX,
          parsed.token,
          nextUrl.href,
          encodeTarget,
        );
        outHeaders.set("Location", rewrittenLocation);
      }
      return new Response(null, {
        status: upstream.status,
        statusText: upstream.statusText || "",
        headers: outHeaders,
      });
    }

    if (method === "HEAD" || NULL_BODY_STATUSES.has(upstream.status)) {
      return new Response(null, {
        status: upstream.status,
        statusText: upstream.statusText || "",
        headers: outHeaders,
      });
    }

    const contentType = upstream.headers.get("content-type") || "";
    const rewritten = rewriteDocument({
      body: upstream.body,
      contentType,
      token: parsed.token,
      proxyBase: parsed.proxyBase,
      proxyPrefix: V2_PROXY_PREFIX,
      documentUrl: parsed.targetWithoutFragment,
      encodeTarget,
      rewriteScript: session.rewriteScript,
    });

    const outBody = rewritten.passthrough ? upstream.body : rewritten.bodyBytes;
    return new Response(outBody, {
      status: upstream.status,
      statusText: upstream.statusText || "",
      headers: outHeaders,
    });
  }

  function closeAll(code = 1000, reason = "sw-shutdown") {
    for (const entry of sessions.values()) {
      entry.transport.closeAll(code, reason);
    }
  }

  return {
    sessions,
    configureSession,
    getOrCreateSession,
    handleRequest,
    closeAll,
  };
}

const isServiceWorker =
  typeof self !== "undefined" &&
  typeof self.skipWaiting === "function" &&
  typeof self.clients !== "undefined";

if (isServiceWorker) {
  const scopeBase =
    self.registration && typeof self.registration.scope === "string"
      ? self.registration.scope.replace(/\/frame\/?$/, "").replace(/\/+$/, "")
      : "";
  const runtime = createV2Runtime({ proxyBase: scopeBase });

  self.addEventListener("install", () => {
    self.skipWaiting();
  });

  self.addEventListener("activate", (event) => {
    event.waitUntil(self.clients.claim());
  });

  self.addEventListener("message", (event) => {
    const data = event && event.data;
    if (!data || typeof data !== "object") return;
    if (data.type === "wormhole:v2-init") {
      const configured = runtime.configureSession({
        proxyBase: data.proxyBase || scopeBase,
        token: data.token,
        encodeTarget: data.encodeTarget,
        trustedCerts: data.trustedCerts,
        rejectUnauthorized: data.rejectUnauthorized,
      });
      const replyPayload = {
        type: "wormhole:v2-ready",
        ok: Boolean(configured),
        proxyBase: configured ? configured.proxyBase : scopeBase,
        token: configured ? configured.token : "",
      };
      if (event.ports && event.ports[0]) {
        event.ports[0].postMessage(replyPayload);
      } else if (event.source && typeof event.source.postMessage === "function") {
        event.source.postMessage(replyPayload);
      }
    } else if (data.type === "wormhole:v2-close") {
      runtime.closeAll(1000, "client-close");
    }
  });

  self.addEventListener("fetch", (event) => {
    const reqUrl = event.request && event.request.url;
    if (!reqUrl) return;
    let pathname = "";
    try {
      pathname = new URL(reqUrl).pathname;
    } catch {
      return;
    }
    if (!pathname.includes(V2_PROXY_PREFIX + "/")) {
      return;
    }
    event.respondWith(
      runtime.handleRequest(event.request).then((res) => res || fetch(event.request)),
    );
  });
}
