// Wormhole v2 Service Worker runtime.
// Intercepts local /frame/v2/<token>/... requests inside the proxy scope and fulfills them
// via WormholeHttpClient (browser-side TLS 1.2/1.3 + HTTP/2 or HTTP/1.1 + WormholeCookieJar) over
// WormholeTransport (/t/<token>/...), then rewrites HTML/CSS/URLs in the browser.

import { parseSetCookieHeader, WormholeCookieJar } from "../cookie-jar.js";
import { WormholeHttpClient, WormholeHttpError } from "../http-client.js";
import { rewriteImportMap, rewriteJs } from "../js-rewriter.js";
import { formatProxyUrl, rewriteDocument, rewriteHtml } from "../rewriter.js";
import {
  initRewriterWasm,
  markBuiltinImportMapRewriter,
  markBuiltinJsRewriter,
} from "../rewriter-wasm.js";
import { initNetWasm } from "../net-wasm.js";
import { initProtoWasm } from "../proto-wasm.js";
import { WormholeByteLimitError, WormholeTlsError } from "../tls.js";
import { WormholeTransport } from "../tunnel.js";
import {
  buildRemoteCapabilitiesUrl, collapseProxyTarget, DEFAULT_REMOTE_ORIGINS,
  googleAccountsDestination, googleAccountsShellUrl, normalizeRemoteOrigins,
  parseV2ProxyUrl, remoteNavigationDestination, remoteShellUrl, V2_PROXY_PREFIX,
} from "../url.js";
import { initDefaultTrustedCerts } from "../x509.js";

const textEncoder = new TextEncoder();
const RUNTIME_NAME = "__wh$";
export const ENGINE_CACHE_VERSION = "{{WORMHOLE_VERSION}}";
export const ENGINE_CACHE_NAME = `wormhole-engine-${ENGINE_CACHE_VERSION}`;
const ENGINE_FILL_HEADER = "x-wormhole-engine-fill";

export function isEngineAssetPath(pathname) {
  const path = String(pathname || "");
  if (path.includes("/frame/v2/")) return false;
  return (
    path.endsWith("/rewriter-wasm.wasm") ||
    path.endsWith("/net-wasm.wasm") ||
    path.endsWith("/net-wasm-simd.wasm") ||
    path.endsWith("/proto-wasm.wasm") ||
    path.endsWith("/frame/v2-runtime.js")
  );
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([100, 101, 102, 103, 204, 205, 304]);

const SKIPPED_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "proxy-connection",
  "proxy-authenticate",
  "proxy-authorization",
  "content-length",
  "accept-encoding",
  "cookie",
  "cookie2",
  "origin",
  "referer",
  "sec-fetch-site",
  "sec-fetch-mode",
  "sec-fetch-dest",
  "sec-fetch-user",
]);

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
  "cross-origin-opener-policy-report-only",
  "cross-origin-resource-policy",
  "referrer-policy",
  "clear-site-data",
  "accept-ch",
  "critical-ch",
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

const HIGH_ENTROPY_CH_HINTS = [
  "architecture",
  "bitness",
  "formFactors",
  "fullVersionList",
  "model",
  "platformVersion",
  "uaFullVersion",
  "wow64",
];

const NAVIGATE_ACCEPT =
  "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";

function escapeSfString(value) {
  return String(value ?? "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function formatChString(value) {
  return `"${escapeSfString(value)}"`;
}

function formatChBrandList(list) {
  if (!Array.isArray(list)) return "";
  const parts = [];
  for (const item of list) {
    if (!item || typeof item.brand !== "string" || !item.brand) continue;
    const ver = item.version !== undefined && item.version !== null ? String(item.version) : "";
    parts.push(`"${escapeSfString(item.brand)}";v="${escapeSfString(ver)}"`);
  }
  return parts.join(", ");
}

function deriveUserAgentDataFromUa(ua) {
  if (typeof ua !== "string" || !ua) return null;
  const chromeMatch = /Chrome\/(\d+)(?:\.(\d+\.\d+\.\d+))?/i.exec(ua);
  if (!chromeMatch) return null;
  const major = chromeMatch[1];
  const fullVer = chromeMatch[2] ? `${major}.${chromeMatch[2]}` : `${major}.0.0.0`;
  const edgMatch = /Edg(?:A|iOS)?\/(\d+)(?:\.(\d+\.\d+\.\d+))?/i.exec(ua);
  const brands = edgMatch
    ? [
        { brand: "Microsoft Edge", version: edgMatch[1] },
        { brand: "Chromium", version: major },
        { brand: "Not_A Brand", version: "24" },
      ]
    : [
        { brand: "Google Chrome", version: major },
        { brand: "Chromium", version: major },
        { brand: "Not_A Brand", version: "24" },
      ];
  const fullVersionList = edgMatch
    ? [
        { brand: "Microsoft Edge", version: edgMatch[2] ? `${edgMatch[1]}.${edgMatch[2]}` : `${edgMatch[1]}.0.0.0` },
        { brand: "Chromium", version: fullVer },
        { brand: "Not_A Brand", version: "24.0.0.0" },
      ]
    : [
        { brand: "Google Chrome", version: fullVer },
        { brand: "Chromium", version: fullVer },
        { brand: "Not_A Brand", version: "24.0.0.0" },
      ];
  const mobile = /Mobile|Android/i.test(ua);
  let platform = "";
  let platformVersion = "";
  if (/Windows/i.test(ua)) {
    platform = "Windows";
    platformVersion = /Windows NT 10\.0/i.test(ua) ? "15.0.0" : "";
  } else if (/Android/i.test(ua)) {
    platform = "Android";
  } else if (/Macintosh|Mac OS X/i.test(ua)) {
    platform = "macOS";
  } else if (/CrOS/i.test(ua)) {
    platform = "Chrome OS";
  } else if (/Linux/i.test(ua)) {
    platform = "Linux";
  }
  return {
    brands,
    mobile,
    platform,
    architecture: /arm64|aarch64/i.test(ua) ? "arm" : "x86",
    bitness: /Win64|x64|amd64|x86_64|arm64/i.test(ua) ? "64" : "32",
    formFactors: [mobile ? "Mobile" : "Desktop"],
    fullVersionList,
    model: "",
    platformVersion,
    uaFullVersion: fullVer,
    wow64: false,
  };
}

function createClientHintsResolver(uaData, userAgent) {
  const source = uaData || deriveUserAgentDataFromUa(userAgent);
  if (!source) return null;
  let highEntropyPromise = null;
  let highEntropyResolved = null;
  const loadHighEntropy = () => {
    if (highEntropyResolved) return Promise.resolve(highEntropyResolved);
    if (!highEntropyPromise) {
      if (typeof source.getHighEntropyValues === "function") {
        highEntropyPromise = Promise.resolve()
          .then(() => source.getHighEntropyValues(HIGH_ENTROPY_CH_HINTS))
          .then((vals) => {
            highEntropyResolved = vals && typeof vals === "object" ? vals : {};
            return highEntropyResolved;
          })
          .catch(() => {
            highEntropyResolved = {};
            return highEntropyResolved;
          });
      } else {
        highEntropyResolved = source;
        highEntropyPromise = Promise.resolve(highEntropyResolved);
      }
    }
    return highEntropyPromise;
  };
  // Warm up high-entropy hints immediately in the background when available.
  if (typeof source.getHighEntropyValues === "function") {
    loadHighEntropy();
  }
  return {
    getLowEntropy() {
      const out = [];
      const brands = formatChBrandList(source.brands);
      if (brands) out.push(["Sec-CH-UA", brands]);
      if (typeof source.mobile === "boolean") {
        out.push(["Sec-CH-UA-Mobile", source.mobile ? "?1" : "?0"]);
      }
      if (typeof source.platform === "string" && source.platform) {
        out.push(["Sec-CH-UA-Platform", formatChString(source.platform)]);
      }
      return out;
    },
    async getHighEntropy(requestedHints) {
      if (!requestedHints || requestedHints.size === 0) return [];
      const vals = await loadHighEntropy();
      const merged = {
        architecture: vals.architecture ?? source.architecture,
        bitness: vals.bitness ?? source.bitness,
        formFactors: vals.formFactors ?? source.formFactors,
        fullVersionList: vals.fullVersionList ?? source.fullVersionList,
        model: vals.model ?? source.model,
        platformVersion: vals.platformVersion ?? source.platformVersion,
        uaFullVersion: vals.uaFullVersion ?? source.uaFullVersion,
        wow64: vals.wow64 ?? source.wow64,
      };
      const out = [];
      for (const token of requestedHints) {
        switch (token) {
          case "sec-ch-ua-arch":
            if (typeof merged.architecture === "string") {
              out.push(["Sec-CH-UA-Arch", formatChString(merged.architecture)]);
            }
            break;
          case "sec-ch-ua-bitness":
            if (typeof merged.bitness === "string") {
              out.push(["Sec-CH-UA-Bitness", formatChString(merged.bitness)]);
            }
            break;
          case "sec-ch-ua-full-version":
            if (typeof merged.uaFullVersion === "string" && merged.uaFullVersion) {
              out.push(["Sec-CH-UA-Full-Version", formatChString(merged.uaFullVersion)]);
            }
            break;
          case "sec-ch-ua-full-version-list": {
            const fvl = formatChBrandList(merged.fullVersionList);
            if (fvl) out.push(["Sec-CH-UA-Full-Version-List", fvl]);
            break;
          }
          case "sec-ch-ua-model":
            if (typeof merged.model === "string") {
              out.push(["Sec-CH-UA-Model", formatChString(merged.model)]);
            }
            break;
          case "sec-ch-ua-platform-version":
            if (typeof merged.platformVersion === "string") {
              out.push(["Sec-CH-UA-Platform-Version", formatChString(merged.platformVersion)]);
            }
            break;
          case "sec-ch-ua-wow64":
            if (typeof merged.wow64 === "boolean") {
              out.push(["Sec-CH-UA-WoW64", merged.wow64 ? "?1" : "?0"]);
            }
            break;
          case "sec-ch-ua-form-factors":
            if (Array.isArray(merged.formFactors) && merged.formFactors.length > 0) {
              out.push([
                "Sec-CH-UA-Form-Factors",
                merged.formFactors.map((f) => formatChString(f)).join(", "),
              ]);
            }
            break;
          default:
            break;
        }
      }
      return out;
    },
  };
}

function parseAcceptChHeader(rawValues) {
  const hints = new Set();
  for (const raw of rawValues) {
    for (const part of String(raw || "").split(",")) {
      const tok = part.trim().toLowerCase();
      if (tok) hints.add(tok);
    }
  }
  return hints;
}

function buildAcceptLanguageFromNavigator() {
  if (typeof navigator === "undefined") return undefined;
  const langs = Array.isArray(navigator.languages)
    ? navigator.languages.map((s) => String(s || "").trim()).filter(Boolean)
    : [];
  if (langs.length === 0 && typeof navigator.language === "string" && navigator.language.trim()) {
    langs.push(navigator.language.trim());
  }
  if (langs.length === 0) return undefined;
  const parts = [];
  for (let i = 0; i < langs.length && i < 6; i += 1) {
    if (i === 0) {
      parts.push(langs[i]);
    } else {
      const q = Math.max(0.1, Number((1 - i * 0.1).toFixed(1)));
      parts.push(`${langs[i]};q=${q}`);
    }
  }
  return parts.join(",");
}

function registrableSiteKey(rawHostname) {
  const host = String(rawHostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (!host) return "";
  if (host.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return host;
  }
  const labels = host.split(".").filter(Boolean);
  if (labels.length <= 2) return host;
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  if (
    tld.length === 2 &&
    labels.length >= 3 &&
    (sld === "co" || sld === "com" || sld === "org" || sld === "net" || sld === "gov" || sld === "edu" || sld === "ac")
  ) {
    return labels.slice(-3).join(".");
  }
  return labels.slice(-2).join(".");
}

function computeSecFetchSite(refTargetUrl, targetUrl) {
  try {
    const refUrl = new URL(refTargetUrl);
    const dstUrl = new URL(targetUrl);
    if (refUrl.origin === dstUrl.origin) return "same-origin";
    if (registrableSiteKey(refUrl.hostname) === registrableSiteKey(dstUrl.hostname)) {
      return "same-site";
    }
    return "cross-site";
  } catch {
    return "";
  }
}

function createIndexedDbSessionStore() {
  if (typeof indexedDB === "undefined" || !indexedDB || typeof indexedDB.open !== "function") {
    return null;
  }
  let dbPromise = null;
  const openDb = () => {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
      try {
        const req = indexedDB.open("wormhole_v2_sw", 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains("sessions")) {
            db.createObjectStore("sessions", { keyPath: "key" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
      } catch (err) {
        reject(err);
      }
    }).catch(() => {
      dbPromise = null;
      return null;
    });
    return dbPromise;
  };
  return {
    async get(key) {
      const db = await openDb();
      if (!db) return null;
      return new Promise((resolve) => {
        try {
          const tx = db.transaction("sessions", "readonly");
          const req = tx.objectStore("sessions").get(key);
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => resolve(null);
        } catch {
          resolve(null);
        }
      });
    },
    async put(record) {
      const db = await openDb();
      if (!db) return;
      return new Promise((resolve) => {
        try {
          const tx = db.transaction("sessions", "readwrite");
          tx.objectStore("sessions").put(record);
          tx.oncomplete = () => resolve();
          tx.onerror = () => resolve();
          tx.onabort = () => resolve();
        } catch {
          resolve();
        }
      });
    },
  };
}

function safeRewriteJs(code, ctx) {
  try {
    return rewriteJs(code, {
      ...ctx,
      runtimeName: ctx && ctx.runtimeName ? ctx.runtimeName : RUNTIME_NAME,
    });
  } catch {
    return code;
  }
}
markBuiltinJsRewriter(safeRewriteJs);

function safeRewriteImportMap(jsonText, ctx) {
  try {
    return rewriteImportMap(jsonText, ctx);
  } catch {
    return jsonText;
  }
}
markBuiltinImportMapRewriter(safeRewriteImportMap);

function encodeSafeConfigJson(configObj) {
  return JSON.stringify(configObj)
    .replace(/<\//g, "<\\/")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function buildHtmlBootstrap(proxyBase, configPayload) {
  const safeJson = encodeSafeConfigJson(configPayload);
  const cleanBase = escapeHtml(String(proxyBase || "").replace(/\/+$/, ""));
  return (
    `<script data-wormhole-config="1">window.__wormholeConfig=${safeJson};</script>` +
    `<script data-wormhole-runtime="1" src="${cleanBase}/frame/v2-runtime.js"></script>`
  );
}

function looksLikeEsModule(jsText) {
  return /(?:^|[;\n])\s*(?:import\s+(?:[\w*{]|["'])|export\s+(?:default|const|let|var|function|class|\*|\{))/.test(
    String(jsText || ""),
  );
}

function buildWorkerBootstrap(proxyBase, configPayload, jsText) {
  const safeJson = encodeSafeConfigJson(configPayload);
  const cleanBase = String(proxyBase || "").replace(/\/+$/, "");
  if (looksLikeEsModule(jsText)) {
    const runtimeUrl = JSON.stringify(`${cleanBase}/js-runtime.js`);
    return (
      `import { installWormholeRuntime as __wh_install } from ${runtimeUrl};\n` +
      `self.__wormholeConfig=${safeJson};\n` +
      `__wh_install(self, self.__wormholeConfig);\n`
    );
  }
  const runtimeUrl = JSON.stringify(`${cleanBase}/frame/v2-runtime.js`);
  return `self.__wormholeConfig=${safeJson};importScripts(${runtimeUrl});\n`;
}

function baseMediaType(contentType) {
  const raw = String(contentType || "");
  const semi = raw.indexOf(";");
  return (semi === -1 ? raw : raw.slice(0, semi)).trim().toLowerCase();
}

function htmlCharset(contentType) {
  const match = /charset\s*=\s*"?([^";\s]+)"?/i.exec(String(contentType || ""));
  return match ? match[1].trim().toLowerCase() : "utf-8";
}

function extractHeadBaseUrl(headHtml, documentUrl) {
  const m = /<base\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(headHtml);
  if (!m) return documentUrl;
  const rawHref = (m[1] ?? m[2] ?? m[3] ?? "").trim();
  if (!rawHref) return documentUrl;
  try {
    const resolved = new URL(rawHref, documentUrl);
    if (resolved.protocol === "http:" || resolved.protocol === "https:") {
      resolved.hash = "";
      return resolved.href;
    }
  } catch {
    // Keep documentUrl on invalid <base href>.
  }
  return documentUrl;
}

function rewriteHtmlStream(byteStream, documentUrl, rewriteOptions) {
  const decoder = new TextDecoder("utf-8");
  const encoder = new TextEncoder();
  let pending = "";
  let flushedHead = false;
  let bodyBaseUrl = documentUrl;
  return byteStream.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        const start = Math.max(0, pending.length - ("</head>".length - 1));
        pending += decoder.decode(chunk, { stream: true });
        if (flushedHead) return;
        // Only rescan the overlap where a closing tag could straddle two chunks.
        const idx = pending.slice(start).search(/<\/head>/i);
        if (idx === -1) return;
        const cut = start + idx + "</head>".length;
        const head = pending.slice(0, cut);
        pending = pending.slice(cut);
        bodyBaseUrl = extractHeadBaseUrl(head, documentUrl);
        const rewritten = rewriteHtml(head, documentUrl, rewriteOptions);
        controller.enqueue(encoder.encode(rewritten));
        flushedHead = true;
      },
      flush(controller) {
        pending += decoder.decode();
        if (!pending && flushedHead) return;
        const rewritten = flushedHead
          ? rewriteHtml(pending, bodyBaseUrl, { ...rewriteOptions, bootstrapHtml: "" })
          : rewriteHtml(pending, documentUrl, rewriteOptions);
        if (rewritten) controller.enqueue(encoder.encode(rewritten));
      },
    }),
  );
}

function isJsMediaType(mediaType) {
  return (
    mediaType === "application/javascript" ||
    mediaType === "text/javascript" ||
    mediaType === "application/x-javascript" ||
    mediaType === "text/ecmascript" ||
    mediaType === "application/ecmascript"
  );
}

export function createV2Runtime(defaultConfig = {}) {
  const sessions = new Map();
  const restorePromises = new Map();
  const capabilitiesCache = new Map();
  const sessionStore =
    defaultConfig.sessionStore !== undefined
      ? defaultConfig.sessionStore
      : defaultConfig.persistState === false
        ? null
        : createIndexedDbSessionStore();
  let memoryRuntime = null;
  const popupClients = new Set();

  function addBoundedClient(set, id) {
    if (!id) return;
    if (set.size >= 500) {
      const oldest = set.values().next().value;
      if (oldest !== undefined) set.delete(oldest);
    }
    set.add(id);
  }

  function persistSession(entry) {
    if (!sessionStore || !entry || typeof sessionStore.put !== "function") return;
    const key = sessionKey(entry.proxyBase, entry.token);
    const safeTrustedCerts =
      typeof entry.trustedCerts === "string" ||
      Array.isArray(entry.trustedCerts) ||
      entry.trustedCerts === null
        ? entry.trustedCerts
        : null;
    const record = {
      key,
      proxyBase: entry.proxyBase,
      token: entry.token,
      encodeTarget: Boolean(entry.encodeTarget),
      enableJsRewriting: entry.enableJsRewriting !== false,
      bridge: Boolean(entry.bridge),
      bridgeOrigin: entry.bridgeOrigin || "",
      rejectUnauthorized: entry.rejectUnauthorized !== false,
      trustedCerts: safeTrustedCerts,
      cookies:
        entry.cookieJar && typeof entry.cookieJar.toJSON === "function"
          ? entry.cookieJar.toJSON()
          : [],
      acceptCh:
        entry.acceptChByOrigin instanceof Map && entry.acceptChByOrigin.size > 0
          ? Object.fromEntries(
              Array.from(entry.acceptChByOrigin.entries(), ([orig, set]) => [orig, Array.from(set)]),
            )
          : {},
      updatedAt: Date.now(),
    };
    try {
      return Promise.resolve(sessionStore.put(record)).catch(() => {});
    } catch {
      // Ignore persistence errors.
    }
  }

  async function restoreSession(proxyBase, token, encodeTargetHint = false) {
    const cleanBase = String(proxyBase || defaultConfig.proxyBase || "").trim().replace(/\/+$/, "");
    const cleanTok = String(token || "").trim();
    if (!cleanBase || !cleanTok) return null;
    const key = sessionKey(cleanBase, cleanTok);
    const existing = sessions.get(key);
    if (existing) return existing;
    if (!sessionStore || typeof sessionStore.get !== "function") {
      return getOrCreateSession(cleanBase, cleanTok, encodeTargetHint);
    }
    let pending = restorePromises.get(key);
    if (!pending) {
      pending = (async () => {
        let saved = null;
        try {
          saved = await sessionStore.get(key);
        } catch {
          saved = null;
        }
        const live = sessions.get(key);
        if (live) {
          if (saved && Array.isArray(saved.cookies) && saved.cookies.length > 0 && live.cookieJar) {
            for (const c of saved.cookies) {
              if (!c || !c.name) continue;
              const existingCookies = live.cookieJar.getCookies(
                `${c.secure ? "https" : "http"}://${c.domain}${c.path || "/"}`,
              );
              if (!existingCookies.some((ec) => ec.name === c.name && ec.domain === c.domain && ec.path === c.path)) {
                const line = `${c.name}=${c.value}; Path=${c.path || "/"}${c.hostOnly ? "" : `; Domain=${c.domain}`}${c.secure ? "; Secure" : ""}${c.httpOnly ? "; HttpOnly" : ""}`;
                live.cookieJar.setCookie(`${c.secure ? "https" : "http"}://${c.domain}${c.path || "/"}`, line);
              }
            }
          }
          return live;
        }
        if (saved && typeof saved === "object") {
          const jar = new WormholeCookieJar({ now: defaultConfig.now });
          if (Array.isArray(saved.cookies) && typeof jar.fromJSON === "function") {
            jar.fromJSON(saved.cookies);
          }
          const acceptChByOrigin = new Map();
          if (saved.acceptCh && typeof saved.acceptCh === "object") {
            for (const [orig, arr] of Object.entries(saved.acceptCh)) {
              if (orig && Array.isArray(arr) && arr.length > 0) {
                acceptChByOrigin.set(
                  orig,
                  new Set(arr.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean)),
                );
              }
            }
          }
          return configureSession(
            {
              proxyBase: cleanBase,
              token: cleanTok,
              encodeTarget: saved.encodeTarget !== undefined ? Boolean(saved.encodeTarget) : encodeTargetHint,
              enableJsRewriting: saved.enableJsRewriting,
              bridge: saved.bridge,
              bridgeOrigin: saved.bridgeOrigin,
              trustedCerts: saved.trustedCerts !== undefined ? saved.trustedCerts : undefined,
              rejectUnauthorized: saved.rejectUnauthorized,
              cookieJar: jar,
              acceptChByOrigin,
            },
            { skipPersist: true },
          );
        }
        return getOrCreateSession(cleanBase, cleanTok, encodeTargetHint);
      })().finally(() => {
        restorePromises.delete(key);
      });
      restorePromises.set(key, pending);
    }
    return pending;
  }

  function broadcastCookieSync(proxyBase, token, targetUrl, rawSetCookies) {
    if (!Array.isArray(rawSetCookies) || rawSetCookies.length === 0) return;
    const visibleCookies = [];
    for (const line of rawSetCookies) {
      try {
        const parsedCookie = parseSetCookieHeader(line, targetUrl);
        if (parsedCookie && !parsedCookie.httpOnly) {
          visibleCookies.push(line);
        }
      } catch {
        // Ignore malformed Set-Cookie line.
      }
    }
    if (visibleCookies.length === 0) return;
    const payload = {
      type: "wormhole:v2-cookie-sync",
      proxyBase,
      token,
      url: targetUrl,
      cookies: visibleCookies,
    };
    if (typeof defaultConfig.onCookieSync === "function") {
      try {
        defaultConfig.onCookieSync(payload);
      } catch {
        // Ignore callback failures.
      }
    }
    if (typeof self !== "undefined" && self.clients && typeof self.clients.matchAll === "function") {
      self.clients
        .matchAll({ type: "window", includeUncontrolled: true })
        .then((clients) => {
          for (const client of clients) {
            if (client && typeof client.postMessage === "function") {
              client.postMessage(payload);
            }
          }
        })
        .catch(() => {});
    }
  }

  function configureSession(config = {}, internalOpts = {}) {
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
    const enableJsRewriting =
      config.enableJsRewriting !== undefined
        ? config.enableJsRewriting !== false
        : existing
          ? existing.enableJsRewriting
          : defaultConfig.enableJsRewriting !== false;
    const bridge =
      config.bridge !== undefined
        ? Boolean(config.bridge)
        : existing
          ? Boolean(existing.bridge)
          : Boolean(defaultConfig.bridge);
    const bridgeOrigin =
      typeof config.bridgeOrigin === "string"
        ? config.bridgeOrigin
        : existing && typeof existing.bridgeOrigin === "string"
          ? existing.bridgeOrigin
          : typeof defaultConfig.bridgeOrigin === "string"
            ? defaultConfig.bridgeOrigin
            : "";
    const customRewriteScript =
      typeof config.rewriteScript === "function"
        ? config.rewriteScript
        : existing
          ? existing.customRewriteScript
          : typeof defaultConfig.rewriteScript === "function"
            ? defaultConfig.rewriteScript
            : null;
    const customRewriteImportMap =
      typeof config.rewriteImportMap === "function"
        ? config.rewriteImportMap
        : existing
          ? existing.customRewriteImportMap
          : typeof defaultConfig.rewriteImportMap === "function"
            ? defaultConfig.rewriteImportMap
            : null;
    const rewriteScript = customRewriteScript
      ? customRewriteScript
      : enableJsRewriting
        ? safeRewriteJs
        : null;
    const rewriteImportMapFn = customRewriteImportMap
      ? customRewriteImportMap
      : enableJsRewriting
        ? safeRewriteImportMap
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
            mux: config.mux !== undefined ? Boolean(config.mux) : defaultConfig.mux !== false,
            WebSocketImpl,
          });

    const browserUserAgent =
      typeof config.userAgent === "string"
        ? config.userAgent
        : typeof defaultConfig.userAgent === "string"
          ? defaultConfig.userAgent
          : typeof navigator !== "undefined" &&
              typeof navigator.userAgent === "string" &&
              navigator.userAgent.trim()
            ? navigator.userAgent.trim()
            : undefined;

    const browserAcceptLanguage =
      typeof config.acceptLanguage === "string"
        ? config.acceptLanguage
        : typeof defaultConfig.acceptLanguage === "string"
          ? defaultConfig.acceptLanguage
          : existing && typeof existing.acceptLanguage === "string"
            ? existing.acceptLanguage
            : buildAcceptLanguageFromNavigator();

    const rawUserAgentData =
      config.userAgentData !== undefined
        ? config.userAgentData
        : defaultConfig.userAgentData !== undefined
          ? defaultConfig.userAgentData
          : existing && existing.rawUserAgentData !== undefined
            ? existing.rawUserAgentData
            : typeof navigator !== "undefined" && navigator.userAgentData
              ? navigator.userAgentData
              : undefined;
    const clientHints =
      existing &&
      existing.clientHints &&
      existing.rawUserAgentData === rawUserAgentData &&
      existing.userAgent === browserUserAgent
        ? existing.clientHints
        : createClientHintsResolver(rawUserAgentData, browserUserAgent);
    const acceptChByOrigin =
      config.acceptChByOrigin instanceof Map
        ? config.acceptChByOrigin
        : existing && existing.acceptChByOrigin instanceof Map
          ? existing.acceptChByOrigin
          : new Map();

    const sameClient =
      transport === (existing && existing.transport) &&
      existing.httpClient &&
      existing.trustedCerts === trustedCerts &&
      existing.rejectUnauthorized === rejectUnauthorized &&
      existing.userAgent === browserUserAgent;
    if (!sameClient && existing && existing.httpClient && typeof existing.httpClient.close === "function") {
      existing.httpClient.close().catch(() => {});
    }
    const httpClient = sameClient
      ? existing.httpClient
      : new WormholeHttpClient({
          transport,
          cookieJar,
          trustedCerts,
          rejectUnauthorized,
          now,
          ...(browserUserAgent !== undefined ? { userAgent: browserUserAgent } : {}),
        });

    const maxConcurrentFetches =
      Number.isInteger(config.maxConcurrentFetches) && config.maxConcurrentFetches > 0
        ? config.maxConcurrentFetches
        : existing && Number.isInteger(existing.maxConcurrentFetches) && existing.maxConcurrentFetches > 0
          ? existing.maxConcurrentFetches
          : Number.isInteger(defaultConfig.maxConcurrentFetches) && defaultConfig.maxConcurrentFetches > 0
            ? defaultConfig.maxConcurrentFetches
            : 64;

    const entry = {
      proxyBase,
      token,
      encodeTarget,
      trustedCerts,
      rejectUnauthorized,
      enableJsRewriting,
      bridge,
      bridgeOrigin,
      customRewriteScript,
      customRewriteImportMap,
      rewriteScript,
      rewriteImportMap: rewriteImportMapFn,
      WebSocketImpl,
      now,
      cookieJar,
      transport,
      httpClient,
      userAgent: browserUserAgent,
      rawUserAgentData,
      clientHints,
      acceptChByOrigin,
      acceptLanguage: browserAcceptLanguage,
      maxConcurrentFetches,
      inFlightFetches: existing ? existing.inFlightFetches || 0 : 0,
      fetchWaiters: existing && Array.isArray(existing.fetchWaiters) ? existing.fetchWaiters : [],
    };
    sessions.set(key, entry);
    if (!internalOpts.skipPersist) {
      persistSession(entry);
    }
    return entry;
  }

  async function withSessionFetchSlot(session, fn) {
    const limit =
      Number.isInteger(session.maxConcurrentFetches) && session.maxConcurrentFetches > 0
        ? session.maxConcurrentFetches
        : 64;
    if (session.inFlightFetches >= limit) {
      await new Promise((resolve) => session.fetchWaiters.push(resolve));
    }
    session.inFlightFetches += 1;
    try {
      return await fn();
    } finally {
      session.inFlightFetches -= 1;
      const nextResolve = session.fetchWaiters.shift();
      if (nextResolve) nextResolve();
    }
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

  let engineCachePromise;
  function engineCache() {
    if (typeof caches === "undefined" || !caches || typeof caches.open !== "function") {
      return Promise.resolve(null);
    }
    if (!engineCachePromise) {
      engineCachePromise = caches.open(ENGINE_CACHE_NAME).catch(() => {
        engineCachePromise = undefined;
        return null;
      });
    }
    return engineCachePromise;
  }

  async function purgeEngineCaches() {
    if (typeof caches === "undefined" || !caches || typeof caches.keys !== "function") return;
    const keys = await caches.keys();
    await Promise.all(
      keys
        .filter((key) => key.startsWith("wormhole-engine-") && key !== ENGINE_CACHE_NAME)
        .map((key) => caches.delete(key)),
    );
  }

  // A worker's own fetches bypass its fetch handler. Use the same cache for
  // instantiation and for the engine assets requested by controlled documents.
  async function fetchEngineAsset(url) {
    const key = String(url);
    const cache = await engineCache();
    if (cache) {
      const hit = await cache.match(key).catch(() => null);
      if (hit) return hit;
    }
    if (memoryRuntime?.key === key) {
      return new Response(memoryRuntime.bytes, { headers: memoryRuntime.headers });
    }
    const fetchFn = defaultConfig.fetchImpl || fetch;
    const response = await fetchFn(key, { headers: { [ENGINE_FILL_HEADER]: "1" } });
    if (!response.ok) return response;
    if (cache) {
      try {
        await cache.put(key, response.clone());
        return response;
      } catch {
        // Storage may be blocked or out of quota. Keep the classic runtime usable.
      }
    }
    if (key.endsWith("/frame/v2-runtime.js")) {
      const bytes = await response.arrayBuffer();
      memoryRuntime = { key, bytes, headers: response.headers };
      return new Response(bytes, { headers: response.headers });
    }
    return response;
  }

  async function serveEngineAsset(request, url) {
    const method = String(request.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") return makeErrorResponse(405, "Method not allowed.");
    const response = await fetchEngineAsset(url.origin + url.pathname);
    const etag = response.headers.get("etag");
    if (etag && request.headers?.get("if-none-match") === etag) {
      return new Response(null, { status: 304, headers: { ETag: etag, "Cache-Control": "no-cache" } });
    }
    if (method === "HEAD") return new Response(null, response);
    return response;
  }

  async function warmup() {
    await Promise.all([
      initRewriterWasm(undefined, fetchEngineAsset),
      initNetWasm(undefined, fetchEngineAsset),
      initProtoWasm(undefined, fetchEngineAsset),
    ]);
  }

  async function getRemoteCapabilities(proxyBase, token) {
    const cleanBase = String(proxyBase || defaultConfig.proxyBase || "").trim().replace(/\/+$/, "");
    const cleanTok = String(token || "").trim();
    const fallback = { enabled: false, origins: DEFAULT_REMOTE_ORIGINS.slice() };
    if (!cleanBase || !cleanTok || cleanTok === "demo") {
      return fallback;
    }
    if (defaultConfig.remoteCapabilities !== undefined) {
      const rc = defaultConfig.remoteCapabilities;
      return {
        enabled: Boolean(rc && rc.enabled),
        origins:
          rc && Array.isArray(rc.origins)
            ? normalizeRemoteOrigins(rc.origins)
            : DEFAULT_REMOTE_ORIGINS.slice(),
        stayOrigins: rc && Array.isArray(rc.stayOrigins) ? rc.stayOrigins : [],
      };
    }
    const key = sessionKey(cleanBase, cleanTok);
    if (capabilitiesCache.has(key)) {
      return capabilitiesCache.get(key);
    }
    const fetchFn =
      typeof defaultConfig.capabilitiesFetchImpl === "function"
        ? defaultConfig.capabilitiesFetchImpl
        : typeof fetch === "function"
          ? fetch
          : null;
    if (!fetchFn) {
      return fallback;
    }
    const capUrlRes = buildRemoteCapabilitiesUrl(cleanBase, cleanTok);
    if (!capUrlRes.ok) {
      return fallback;
    }
    const pending = (async () => {
      try {
        const opts = { credentials: "omit" };
        if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
          opts.signal = AbortSignal.timeout(1500);
        }
        const res = await fetchFn(capUrlRes.url, opts);
        if (!res || !res.ok) return fallback;
        const data = await res.json();
        if (!data || typeof data !== "object") return fallback;
        return {
          enabled: Boolean(data.enabled),
          origins: Array.isArray(data.origins)
            ? normalizeRemoteOrigins(data.origins)
            : DEFAULT_REMOTE_ORIGINS.slice(),
          stayOrigins: Array.isArray(data.stayOrigins) ? data.stayOrigins : [],
        };
      } catch {
        return fallback;
      }
    })();
    capabilitiesCache.set(key, pending);
    return pending;
  }

  function exportSessionCookies(session) {
    if (!session || !session.cookieJar || typeof session.cookieJar.toJSON !== "function") {
      return [];
    }
    const entries = session.cookieJar.toJSON();
    if (!Array.isArray(entries)) return [];
    return entries
      .map((c) => {
        const rawDomain = String(c.domain || "").replace(/^\.+/, "").toLowerCase();
        const domain = c.hostOnly ? rawDomain : rawDomain ? "." + rawDomain : "";
        const expires =
          typeof c.expiresAt === "number" && Number.isFinite(c.expiresAt) && c.expiresAt > 0
            ? Math.floor(c.expiresAt / 1000)
            : 0;
        return {
          name: String(c.name || ""),
          value: String(c.value ?? ""),
          domain,
          path: typeof c.path === "string" && c.path.startsWith("/") ? c.path : "/",
          secure: Boolean(c.secure),
          httpOnly: Boolean(c.httpOnly),
          sameSite: c.sameSite || "Lax",
          expires,
        };
      })
      .filter((c) => c.name && c.domain);
  }

  function importSessionCookies(session, cookies) {
    if (!session || !session.cookieJar || !Array.isArray(cookies)) return 0;
    let count = 0;
    for (const c of cookies) {
      if (!c || typeof c !== "object") continue;
      const name = typeof c.name === "string" ? c.name.trim() : "";
      const rawDomain = typeof c.domain === "string" ? c.domain.trim() : "";
      const bareDomain = rawDomain.replace(/^\.+/, "").toLowerCase();
      if (!name || !bareDomain) continue;
      const hostOnly =
        c.hostOnly !== undefined ? Boolean(c.hostOnly) : !rawDomain.startsWith(".");
      const path = typeof c.path === "string" && c.path.startsWith("/") ? c.path : "/";
      const secure = Boolean(c.secure);
      const httpOnly = Boolean(c.httpOnly);
      const rawSameSite = typeof c.sameSite === "string" ? c.sameSite.trim().toLowerCase() : "";
      const sameSite =
        rawSameSite === "strict"
          ? "Strict"
          : rawSameSite === "none"
            ? "None"
            : rawSameSite === "lax"
              ? "Lax"
              : "";
      let expiresMs = null;
      if (typeof c.expiresAt === "number" && Number.isFinite(c.expiresAt) && c.expiresAt > 0) {
        expiresMs = c.expiresAt;
      } else if (typeof c.expires === "number" && Number.isFinite(c.expires) && c.expires > 0) {
        expiresMs = c.expires > 1e12 ? c.expires : c.expires * 1000;
      }
      const reqUrl = `${secure ? "https" : "http"}://${bareDomain}${path}`;
      let line = `${name}=${String(c.value ?? "")}; Path=${path}`;
      if (!hostOnly) line += `; Domain=${bareDomain}`;
      if (secure) line += "; Secure";
      if (httpOnly) line += "; HttpOnly";
      if (sameSite) line += `; SameSite=${sameSite}`;
      if (expiresMs !== null) line += `; Expires=${new Date(expiresMs).toUTCString()}`;
      if (session.cookieJar.setCookie(reqUrl, line)) {
        count += 1;
      }
    }
    return count;
  }

  async function handleRequest(request, navInfo) {
    let reqUrlObj = null;
    try {
      reqUrlObj = new URL(request.url);
    } catch {
      reqUrlObj = null;
    }
    if (reqUrlObj && isEngineAssetPath(reqUrlObj.pathname)) {
      try {
        return await serveEngineAsset(request, reqUrlObj);
      } catch (err) {
        return makeErrorResponse(502, err && err.message ? err.message : "Failed to load a Wormhole engine file.");
      }
    }

    const parsed = parseV2ProxyUrl(reqUrlObj || request.url, defaultConfig.proxyBase || "");
    if (!parsed.ok) {
      const pathname = reqUrlObj?.pathname || "";
      if (pathname.includes(V2_PROXY_PREFIX + "/")) {
        return makeErrorResponse(400, "Invalid v2 proxy request URL.");
      }
      return null;
    }

    const wasmPromise = initRewriterWasm(undefined, fetchEngineAsset);
    const session = await restoreSession(parsed.proxyBase, parsed.token, parsed.encodeTarget);
    if (!session) {
      return makeErrorResponse(401, "Missing v2 browse session.");
    }

    const collapsedTarget = collapseProxyTarget(parsed.proxyBase, parsed.targetWithoutFragment);
    const targetUrl = collapsedTarget.url;

    const nav = navInfo && typeof navInfo === "object" ? navInfo : {};
    const replacesClientId = typeof nav.replacesClientId === "string" ? nav.replacesClientId : "";
    const resultingClientId = typeof nav.resultingClientId === "string" ? nav.resultingClientId : "";
    const requestMode = String(request.mode || "");
    const method = String(request.method || "GET").toUpperCase();
    const encodeTarget = session.encodeTarget || parsed.encodeTarget;
    let remoteCaps = null;
    if (requestMode === "navigate") {
      remoteCaps = await getRemoteCapabilities(parsed.proxyBase, parsed.token);
    }

    let popupNav = false;
    if (requestMode === "navigate") {
      if (parsed.popupNav) popupNav = true;
      if (resultingClientId && popupClients.has(resultingClientId)) popupNav = true;
      if (replacesClientId && popupClients.has(replacesClientId)) popupNav = true;
    }

    function accountNavigation(url) {
      if (requestMode !== "navigate") return null;
      if (remoteCaps && remoteCaps.enabled) {
        const destination = remoteNavigationDestination(url, remoteCaps.origins);
        if (destination === null) return null;
        if (!destination || parsed.token === "demo") {
          return makeErrorResponse(403, "Remote browser navigation unavailable.");
        }
        return new Response(null, {
          status: 303,
          headers: {
            Location: remoteShellUrl(parsed.proxyBase, parsed.token, destination, {
              bridge: Boolean(session.bridge) && !popupNav,
              bridgeOrigin: !popupNav ? session.bridgeOrigin : "",
              encodeTarget,
              popup: Boolean(popupNav),
            }),
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
          },
        });
      }
      const destination = googleAccountsDestination(url);
      if (destination === null) return null;
      if (!destination || parsed.token === "demo") {
        return makeErrorResponse(403, "Google Accounts navigation unavailable.");
      }
      return new Response(null, {
        status: 303,
        headers: {
          Location: googleAccountsShellUrl(parsed.proxyBase, parsed.token, destination),
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        },
      });
    }
    const handoff = accountNavigation(targetUrl);
    if (handoff) return handoff;

    const reqHeaders = [];
    const rawReferer =
      (request.headers && request.headers.get("referer")) ||
      (typeof request.referrer === "string" ? request.referrer : "");
    const refParsed = rawReferer ? parseV2ProxyUrl(rawReferer, parsed.proxyBase) : { ok: false };
    const initialSecFetchDest =
      (request.headers && request.headers.get("sec-fetch-dest")) ||
      (typeof request.destination === "string" ? request.destination : "");
    if (popupNav) {
      addBoundedClient(popupClients, resultingClientId);
    }

    let hasAcceptLanguage = false;
    if (request.headers) {
      for (const [name, val] of request.headers.entries()) {
        const lower = String(name).toLowerCase();
        if (SKIPPED_REQUEST_HEADERS.has(lower) || !val) continue;
        if (lower === "accept-language") hasAcceptLanguage = true;
        reqHeaders.push([name, val]);
      }

      const rawOrigin = request.headers.get("origin");
      if (rawOrigin === "null") {
        reqHeaders.push(["Origin", "null"]);
      } else if (rawOrigin) {
        if (refParsed.ok) {
          try {
            reqHeaders.push(["Origin", new URL(refParsed.targetWithoutFragment).origin]);
          } catch {
            // Ignore invalid referrer URL.
          }
        } else {
          try {
            const proxyOrigin = new URL(parsed.proxyBase).origin;
            if (rawOrigin === proxyOrigin) {
              reqHeaders.push(["Origin", new URL(targetUrl).origin]);
            }
          } catch {
            // Ignore invalid proxyBase/target URL.
          }
        }
      } else if (method !== "GET" && method !== "HEAD") {
        if (refParsed.ok) {
          try {
            reqHeaders.push(["Origin", new URL(refParsed.targetWithoutFragment).origin]);
          } catch {
            // Ignore invalid referrer URL.
          }
        } else if (request.mode === "same-origin") {
          try {
            reqHeaders.push(["Origin", new URL(targetUrl).origin]);
          } catch {
            // Ignore invalid target URL.
          }
        }
      } else if (refParsed.ok && request.mode === "cors") {
        // Because all /frame/v2/ URLs share the proxy origin, Chromium omits the
        // Origin header on cross-origin GET/HEAD CORS fetches (such as Google
        // Identity Services /gsi/status). Synthesize the caller's target origin.
        try {
          const refOrigin = new URL(refParsed.targetWithoutFragment).origin;
          const targetOrigin = new URL(targetUrl).origin;
          if (refOrigin && targetOrigin && refOrigin !== targetOrigin) {
            reqHeaders.push(["Origin", refOrigin]);
          }
        } catch {
          // Ignore invalid URL.
        }
      }

      const rawSecFetchSite = request.headers.get("sec-fetch-site");
      if (refParsed.ok) {
        const sfs = computeSecFetchSite(refParsed.targetWithoutFragment, targetUrl);
        if (sfs) reqHeaders.push(["sec-fetch-site", sfs]);
      } else if (rawSecFetchSite === "none" || request.mode === "navigate") {
        reqHeaders.push(["sec-fetch-site", "none"]);
      } else if (request.mode === "same-origin") {
        reqHeaders.push(["sec-fetch-site", "same-origin"]);
      }

      const rawSecFetchMode = request.headers.get("sec-fetch-mode");
      if (rawSecFetchMode) {
        reqHeaders.push(["sec-fetch-mode", rawSecFetchMode]);
      } else if (
        request.mode === "navigate" ||
        request.mode === "cors" ||
        request.mode === "no-cors" ||
        request.mode === "same-origin" ||
        request.mode === "websocket"
      ) {
        reqHeaders.push(["sec-fetch-mode", request.mode]);
      }

      const rawSecFetchDest = request.headers.get("sec-fetch-dest");
      if (rawSecFetchDest) {
        reqHeaders.push(["sec-fetch-dest", rawSecFetchDest]);
      } else if (typeof request.destination === "string" && (request.destination || request.mode)) {
        reqHeaders.push(["sec-fetch-dest", request.destination || "empty"]);
      }

      const rawSecFetchUser = request.headers.get("sec-fetch-user");
      if (rawSecFetchUser) {
        reqHeaders.push(["sec-fetch-user", rawSecFetchUser]);
      }
    } else if (method !== "GET" && method !== "HEAD" && refParsed.ok) {
      try {
        reqHeaders.push(["Origin", new URL(refParsed.targetWithoutFragment).origin]);
      } catch {
        // Ignore invalid referrer URL.
      }
    }
    if (!hasAcceptLanguage && session.acceptLanguage) {
      reqHeaders.push(["Accept-Language", session.acceptLanguage]);
    }
    if (refParsed.ok) {
      try {
        const refUrlObj = new URL(refParsed.targetWithoutFragment);
        const targetUrlObj = new URL(targetUrl);
        if (refUrlObj.origin === targetUrlObj.origin) {
          reqHeaders.push(["Referer", refParsed.targetWithoutFragment]);
        } else if (!(refUrlObj.protocol === "https:" && targetUrlObj.protocol === "http:")) {
          // Default browser strict-origin-when-cross-origin: send origin + "/"
          // across origins instead of leaking full paths/query strings (e.g. OAuth codes).
          reqHeaders.push(["Referer", refUrlObj.origin + "/"]);
        }
      } catch {
        reqHeaders.push(["Referer", refParsed.targetWithoutFragment]);
      }
    }
    if (popupNav) {
      for (let i = reqHeaders.length - 1; i >= 0; i -= 1) {
        const lower = String(reqHeaders[i][0] || "").toLowerCase();
        if (lower === "sec-fetch-dest" || lower === "sec-fetch-mode" || lower === "sec-fetch-user") {
          reqHeaders.splice(i, 1);
        }
      }
      reqHeaders.push(["sec-fetch-dest", "document"]);
      reqHeaders.push(["sec-fetch-mode", "navigate"]);
      reqHeaders.push(["sec-fetch-user", "?1"]);
    } else if (requestMode === "navigate") {
      // The Wormhole browser itself is embedded in an <iframe>, so Chromium marks
      // navigations inside the embedded browser with destination="iframe".
      // Present embedded navigations as normal top-level documents upstream so
      // IdPs (such as Google OAuth / ServiceLogin) do not reject them with 401/403.
      let hasDest = false;
      let hasUser = false;
      for (let i = 0; i < reqHeaders.length; i += 1) {
        const lower = String(reqHeaders[i][0] || "").toLowerCase();
        if (lower === "sec-fetch-dest") {
          hasDest = true;
          if (String(reqHeaders[i][1] || "").toLowerCase() === "iframe") {
            reqHeaders[i][1] = "document";
          }
        } else if (lower === "sec-fetch-user") {
          hasUser = true;
        }
      }
      if (!hasDest) {
        reqHeaders.push(["sec-fetch-dest", "document"]);
      }
      if (!hasUser && initialSecFetchDest === "iframe") {
        reqHeaders.push(["sec-fetch-user", "?1"]);
      }
    }

    const hasReqHeader = (lowerName) =>
      reqHeaders.some(([name]) => String(name).toLowerCase() === lowerName);

    if (requestMode === "navigate") {
      if (!hasReqHeader("upgrade-insecure-requests")) {
        reqHeaders.push(["Upgrade-Insecure-Requests", "1"]);
      }
      const acceptIdx = reqHeaders.findIndex(([name]) => String(name).toLowerCase() === "accept");
      if (acceptIdx === -1) {
        reqHeaders.push(["Accept", NAVIGATE_ACCEPT]);
      } else if (String(reqHeaders[acceptIdx][1] || "").trim() === "*/*") {
        reqHeaders[acceptIdx][1] = NAVIGATE_ACCEPT;
      }
    }

    let targetOrigin = "";
    try {
      targetOrigin = new URL(targetUrl).origin;
    } catch {
      targetOrigin = "";
    }
    if (targetUrl.startsWith("https://") && session.clientHints) {
      for (const [chName, chVal] of session.clientHints.getLowEntropy()) {
        if (!hasReqHeader(chName.toLowerCase())) {
          reqHeaders.push([chName, chVal]);
        }
      }
      const requestedCh =
        targetOrigin && session.acceptChByOrigin instanceof Map
          ? session.acceptChByOrigin.get(targetOrigin)
          : null;
      if (requestedCh && requestedCh.size > 0) {
        const highHints = await session.clientHints.getHighEntropy(requestedCh);
        for (const [chName, chVal] of highHints) {
          if (!hasReqHeader(chName.toLowerCase())) {
            reqHeaders.push([chName, chVal]);
          }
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

    if (collapsedTarget.self) {
      try {
        const init = { method, redirect: "manual", credentials: "omit" };
        if (reqBody) init.body = reqBody;
        return await fetch(targetUrl, init);
      } catch (err) {
        return makeErrorResponse(502, err && err.message ? err.message : "Proxy origin request failed.");
      }
    }

    // Overlap root loading with the first TLS connection. The verifier
    // awaits the same promise before it accepts the certificate chain.
    if (targetUrl.startsWith("https:") && session.trustedCerts == null && session.rejectUnauthorized) {
      initDefaultTrustedCerts().catch(() => {});
    }
    let upstream;
    try {
      upstream = await withSessionFetchSlot(session, () =>
        session.httpClient.fetch(targetUrl, {
          method,
          headers: reqHeaders,
          body: reqBody,
          redirect: "manual",
          stream: true,
          trustedCerts: session.trustedCerts,
          rejectUnauthorized: session.rejectUnauthorized,
        }),
      );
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

    let acceptChUpdated = false;
    if (targetUrl.startsWith("https://") && targetOrigin && upstream.headers && session.acceptChByOrigin instanceof Map) {
      const acceptChHeaders =
        typeof upstream.headers.getAll === "function"
          ? upstream.headers.getAll("accept-ch")
          : upstream.headers.get("accept-ch")
            ? [upstream.headers.get("accept-ch")]
            : [];
      if (acceptChHeaders.length > 0) {
        const parsedHints = parseAcceptChHeader(acceptChHeaders);
        if (parsedHints.size === 0) {
          if (session.acceptChByOrigin.delete(targetOrigin)) acceptChUpdated = true;
        } else {
          const prev = session.acceptChByOrigin.get(targetOrigin);
          const same =
            prev &&
            prev.size === parsedHints.size &&
            Array.from(parsedHints).every((h) => prev.has(h));
          if (!same) {
            session.acceptChByOrigin.set(targetOrigin, parsedHints);
            acceptChUpdated = true;
          }
        }
      }
    }

    const setCookies =
      upstream.headers && typeof upstream.headers.getSetCookie === "function"
        ? upstream.headers.getSetCookie()
        : [];
    if (setCookies.length > 0 || acceptChUpdated) {
      const saved = persistSession(session);
      // A callback can set the app's session on a final 200 document. The
      // next navigation may start in a new worker as soon as we return.
      if (requestMode === "navigate" || REDIRECT_STATUSES.has(upstream.status)) await saved;
      if (setCookies.length > 0) {
        broadcastCookieSync(parsed.proxyBase, parsed.token, targetUrl, setCookies);
      }
    }

    const contentType = upstream.headers.get("content-type") || "";
    const outHeaders = new Headers();
    for (const [name, value] of upstream.headers) {
      const lower = name.toLowerCase();
      if (STRIPPED_RESPONSE_HEADERS.has(lower)) continue;
      if (lower === "location") continue;
      outHeaders.append(name, value);
    }

    if (
      upstream.streamed &&
      upstream.body &&
      typeof upstream.body.cancel === "function" &&
      (REDIRECT_STATUSES.has(upstream.status) || method === "HEAD" || NULL_BODY_STATUSES.has(upstream.status))
    ) {
      upstream.body.cancel().catch(() => {});
    }

    if (REDIRECT_STATUSES.has(upstream.status)) {
      const rawLocation = upstream.headers.get("location");
      if (rawLocation) {
        let nextUrl;
        try {
          nextUrl = new URL(rawLocation, targetUrl);
        } catch {
          return makeErrorResponse(502, "Upstream returned an invalid redirect Location.");
        }
        if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
          return makeErrorResponse(403, "Redirect to unsupported scheme.");
        }
        const redirectHandoff = accountNavigation(nextUrl.href);
        if (redirectHandoff) return redirectHandoff;
        const rewrittenLocation = formatProxyUrl(
          parsed.proxyBase,
          V2_PROXY_PREFIX,
          parsed.token,
          nextUrl.href,
          encodeTarget,
          popupNav,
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

    const dest = request && typeof request.destination === "string" ? request.destination : "";
    const isWorkerRequest = dest === "worker" || dest === "sharedworker";

    const mediaType = baseMediaType(contentType);
    const isHtml = mediaType === "text/html" || mediaType === "application/xhtml+xml";
    let configPayload = null;
    let bootstrapHtml = "";
    if (session.enableJsRewriting && (isHtml || (isWorkerRequest && isJsMediaType(mediaType)))) {
      const cookies =
        typeof session.cookieJar.getCookieHeader === "function"
          ? session.cookieJar.getCookieHeader(targetUrl, { includeHttpOnly: false })
          : typeof session.cookieJar.getCookieString === "function"
            ? session.cookieJar.getCookieString(targetUrl, { includeHttpOnly: false })
            : "";
      configPayload = {
        proxyBase: parsed.proxyBase,
        proxyPrefix: V2_PROXY_PREFIX,
        token: parsed.token,
        encodeTarget,
        documentUrl: targetUrl,
        cookies,
      };
      if (session.bridge) {
        configPayload.bridge = true;
        if (session.bridgeOrigin) {
          configPayload.bridgeOrigin = session.bridgeOrigin;
        }
      }
      if (remoteCaps && remoteCaps.enabled) {
        configPayload.remoteChromium = {
          enabled: true,
          origins: remoteCaps.origins,
        };
      }
      if (isHtml) {
        bootstrapHtml = buildHtmlBootstrap(parsed.proxyBase, configPayload);
        // Start the blocking runtime lookup alongside HTML parsing. Keep the
        // synchronous script tag so target scripts always see installed hooks.
        if (requestMode === "navigate") {
          outHeaders.append("Link", `<${parsed.proxyBase}/frame/v2-runtime.js>; rel=preload; as=script`);
        }
      }
    }

    if (upstream.streamed && upstream.body && typeof upstream.body.getReader === "function") {
      {
        const rewritable = isHtml || mediaType === "text/css" || isJsMediaType(mediaType);
        if (!rewritable) {
          return new Response(upstream.body, {
            status: upstream.status,
            statusText: upstream.statusText || "",
            headers: outHeaders,
          });
        }
        await wasmPromise;
        const charset = htmlCharset(contentType);
        const utf8Html = isHtml &&
          (charset === "utf-8" || charset === "utf8" || charset === "unicode-1-1-utf-8");
        if (utf8Html) {
          return new Response(
            rewriteHtmlStream(upstream.body, targetUrl, {
              proxyBase: parsed.proxyBase,
              proxyPrefix: V2_PROXY_PREFIX,
              token: parsed.token,
              encodeTarget,
              bootstrapHtml,
              rewriteScript: session.rewriteScript,
              rewriteImportMap: session.rewriteImportMap,
            }),
            {
              status: upstream.status,
              statusText: upstream.statusText || "",
              headers: outHeaders,
            },
          );
        }
        const reader = upstream.body.getReader();
        const parts = [];
        for (;;) {
          const next = await reader.read();
          if (next.done) break;
          parts.push(next.value);
        }
        let len = 0;
        for (const part of parts) len += part.byteLength;
        const buffered = new Uint8Array(len);
        let off = 0;
        for (const part of parts) {
          buffered.set(part, off);
          off += part.byteLength;
        }
        upstream = { ...upstream, body: buffered, streamed: false };
      }
    }

    if (upstream.streamed) {
      return new Response(null, {
        status: upstream.status,
        statusText: upstream.statusText || "",
        headers: outHeaders,
      });
    }

    await wasmPromise;
    const rewritten = rewriteDocument({
      body: upstream.body,
      contentType,
      token: parsed.token,
      proxyBase: parsed.proxyBase,
      proxyPrefix: V2_PROXY_PREFIX,
      documentUrl: targetUrl,
      encodeTarget,
      rewriteScript: session.rewriteScript,
      rewriteImportMap: session.rewriteImportMap,
      bootstrapHtml,
    });

    let outBody = rewritten.passthrough ? upstream.body : rewritten.bodyBytes;
    if (
      isWorkerRequest &&
      session.enableJsRewriting &&
      configPayload &&
      !rewritten.passthrough &&
      isJsMediaType(rewritten.mediaType)
    ) {
      const workerPrefix = buildWorkerBootstrap(parsed.proxyBase, configPayload, rewritten.body);
      outBody = textEncoder.encode(workerPrefix + rewritten.body);
      outHeaders.set("Content-Type", `${rewritten.mediaType}; charset=utf-8`);
    }
    return new Response(outBody, {
      status: upstream.status,
      statusText: upstream.statusText || "",
      headers: outHeaders,
    });
  }

  function handleMessage(data) {
    if (!data || typeof data !== "object") return null;
    if (data.type === "wormhole:v2-init") {
      const configured = configureSession({
        proxyBase: data.proxyBase || defaultConfig.proxyBase || "",
        token: data.token,
        encodeTarget: data.encodeTarget,
        enableJsRewriting: data.enableJsRewriting,
        bridge: data.bridge,
        bridgeOrigin: data.bridgeOrigin,
        trustedCerts: data.trustedCerts,
        rejectUnauthorized: data.rejectUnauthorized,
      });
      return {
        type: "wormhole:v2-ready",
        ok: Boolean(configured),
        proxyBase: configured
          ? configured.proxyBase
          : String(defaultConfig.proxyBase || "").replace(/\/+$/, ""),
        token: configured ? configured.token : "",
      };
    }
    if (data.type === "wormhole:v2-cookie-set") {
      const proxyBase = data.proxyBase || defaultConfig.proxyBase || "";
      if (!proxyBase || !data.token || !data.url || typeof data.cookie !== "string") {
        return { type: "wormhole:v2-cookie-ack", ok: false };
      }
      const session = getOrCreateSession(proxyBase, data.token, Boolean(data.encodeTarget));
      if (!session) {
        return { type: "wormhole:v2-cookie-ack", ok: false };
      }
      const ok = session.cookieJar.setCookie(data.url, data.cookie);
      if (ok) {
        persistSession(session);
      }
      return { type: "wormhole:v2-cookie-ack", ok: Boolean(ok) };
    }
    if (data.type === "wormhole:v2-ws-handshake-init") {
      const proxyBase = data.proxyBase || defaultConfig.proxyBase || "";
      if (!proxyBase || !data.token || !data.url) {
        return { type: "wormhole:v2-ws-handshake-ready", ok: false };
      }
      const session = getOrCreateSession(proxyBase, data.token, Boolean(data.encodeTarget));
      if (!session) {
        return { type: "wormhole:v2-ws-handshake-ready", ok: false };
      }
      let cookies = "";
      try {
        cookies = session.cookieJar.getCookieHeader(data.url, { includeHttpOnly: true });
      } catch {
        cookies = "";
      }
      const safeTrustedCerts =
        typeof session.trustedCerts === "string" ||
        Array.isArray(session.trustedCerts) ||
        session.trustedCerts === null
          ? session.trustedCerts
          : null;
      return {
        type: "wormhole:v2-ws-handshake-ready",
        ok: true,
        cookies,
        encodeTarget: session.encodeTarget,
        trustedCerts: safeTrustedCerts,
        rejectUnauthorized: session.rejectUnauthorized,
        userAgent: session.userAgent,
      };
    }
    if (data.type === "wormhole:v2-cookies-export") {
      const proxyBase = data.proxyBase || defaultConfig.proxyBase || "";
      if (!proxyBase || !data.token) {
        return { type: "wormhole:v2-cookies-exported", ok: false, cookies: [] };
      }
      const session = getOrCreateSession(proxyBase, data.token, Boolean(data.encodeTarget));
      if (!session) {
        return { type: "wormhole:v2-cookies-exported", ok: false, cookies: [] };
      }
      return {
        type: "wormhole:v2-cookies-exported",
        ok: true,
        cookies: exportSessionCookies(session),
      };
    }
    if (data.type === "wormhole:v2-cookies-import") {
      const proxyBase = data.proxyBase || defaultConfig.proxyBase || "";
      if (!proxyBase || !data.token) {
        return Promise.resolve({ type: "wormhole:v2-cookies-imported", ok: false, imported: 0 });
      }
      const session = getOrCreateSession(proxyBase, data.token, Boolean(data.encodeTarget));
      if (!session) {
        return Promise.resolve({ type: "wormhole:v2-cookies-imported", ok: false, imported: 0 });
      }
      const imported = importSessionCookies(session, data.cookies);
      return Promise.resolve(persistSession(session))
        .catch(() => {})
        .then(() => ({
          type: "wormhole:v2-cookies-imported",
          ok: true,
          imported,
        }));
    }
    if (data.type === "wormhole:v2-mux-open") {
      return null;
    }
    if (data.type === "wormhole:v2-close") {
      closeAll(1000, "client-close");
      return { type: "wormhole:v2-closed", ok: true };
    }
    return null;
  }

  async function attachMuxPort(data, port) {
    if (!port || typeof port.postMessage !== "function") return;
    const proxyBase = data.proxyBase || defaultConfig.proxyBase || "";
    const token = data.token;
    const host = typeof data.host === "string" ? data.host : "";
    const portNum = Number(data.port);
    const fail = (message, code = 1006) => {
      try {
        port.postMessage({ type: "error", message, code });
      } catch {
        // Port already closed.
      }
      port.close?.();
    };
    if (!proxyBase || !token || !host || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      fail("Missing mux stream target.");
      return;
    }
    const session = await restoreSession(proxyBase, token, Boolean(data.encodeTarget));
    if (!session || !session.transport) {
      fail("Missing v2 browse session.");
      return;
    }
    let stream;
    try {
      stream = await session.transport.openStream({ host, port: portNum });
    } catch (err) {
      const code = err && err.code === 1008 ? 1008 : 1006;
      fail(err && err.message ? err.message : "Could not open mux stream.", code);
      return;
    }
    let credit = 256 * 1024;
    const pending = [];
    const flushToStream = () => {
      while (pending.length > 0 && credit > 0) {
        let chunk = pending[0];
        if (chunk.byteLength > credit) {
          pending[0] = chunk.subarray(credit);
          chunk = chunk.subarray(0, credit);
        } else {
          pending.shift();
        }
        credit -= chunk.byteLength;
        try {
          stream.send(chunk);
        } catch (err) {
          fail(err && err.message ? err.message : "Mux send failed.");
          return;
        }
      }
    };
    port.onmessage = (event) => {
      const msg = event && event.data;
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "send" && msg.data) {
        const bytes = msg.data instanceof Uint8Array ? msg.data : new Uint8Array(msg.data);
        pending.push(bytes);
        flushToStream();
      } else if (msg.type === "close") {
        try {
          stream.close(typeof msg.code === "number" ? msg.code : 1000, msg.reason || "");
        } catch {
          // Stream already closed.
        }
      } else if (msg.type === "window") {
        const room = 256 * 1024 - credit;
        const add = Number(msg.credit) || 0;
        if (room > 0 && add > 0) credit += Math.min(room, add);
        flushToStream();
      }
    };
    stream.onCredit = (added) => {
      credit = Math.min(256 * 1024, credit + added);
      flushToStream();
      try {
        port.postMessage({ type: "window", credit: added });
      } catch {
        // Port closed.
      }
    };
    stream.onData((chunk) => {
      const copy = chunk.byteOffset === 0 && chunk.byteLength === chunk.buffer.byteLength ? chunk : chunk.slice();
      try {
        port.postMessage({ type: "data", data: copy.buffer }, [copy.buffer]);
      } catch {
        try {
          port.postMessage({ type: "data", data: chunk.slice().buffer });
        } catch {
          // Port closed.
        }
      }
    });
    stream.onClose((info) => {
      try {
        port.postMessage({
          type: "closed",
          code: info && info.code,
          reason: info && info.reason,
          byteLimitExceeded: Boolean(info && info.byteLimitExceeded),
        });
      } catch {
        // Port closed.
      }
      pending.length = 0;
      port.onmessage = null;
      port.close?.();
    });
    try {
      port.postMessage({ type: "opened", host: stream.host, port: stream.port });
      if (typeof port.start === "function") port.start();
    } catch {
      fail("Could not start mux port.");
    }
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
    restoreSession,
    getRemoteCapabilities,
    handleRequest,
    handleMessage,
    attachMuxPort,
    warmup,
    purgeEngineCaches,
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
  const ready = runtime.warmup();

  self.addEventListener("install", (event) => {
    event.waitUntil(Promise.all([
      ready,
      runtime.handleRequest(new Request(scopeBase + "/frame/v2-runtime.js")),
    ]));
    self.skipWaiting();
  });

  self.addEventListener("activate", (event) => {
    event.waitUntil(Promise.all([self.clients.claim(), runtime.purgeEngineCaches()]));
  });

  self.addEventListener("message", (event) => {
    const data = event && event.data;
    if (!data || typeof data !== "object") return;
    if (data.type === "wormhole:v2-mux-open" && event.ports && event.ports[0]) {
      const port = event.ports[0];
      const job = runtime.attachMuxPort(data, port);
      if (typeof event.waitUntil === "function") event.waitUntil(job);
      return;
    }
    const replyOrHandle = () => {
      const reply = runtime.handleMessage(data);
      const sendReply = (res) => {
        if (
          res &&
          (data.type === "wormhole:v2-init" ||
            data.type === "wormhole:v2-ws-handshake-init" ||
            data.type === "wormhole:v2-cookies-export" ||
            data.type === "wormhole:v2-cookies-import" ||
            (event.ports && event.ports[0]))
        ) {
          if (event.ports && event.ports[0]) {
            event.ports[0].postMessage(res);
          } else if (event.source && typeof event.source.postMessage === "function") {
            event.source.postMessage(res);
          }
        }
      };
      if (reply && typeof reply.then === "function") {
        const p = reply.then(sendReply);
        if (typeof event.waitUntil === "function") event.waitUntil(p);
        return p;
      }
      sendReply(reply);
      return null;
    };
    if (
      (data.type === "wormhole:v2-init" ||
        data.type === "wormhole:v2-cookie-set" ||
        data.type === "wormhole:v2-ws-handshake-init" ||
        data.type === "wormhole:v2-cookies-export" ||
        data.type === "wormhole:v2-cookies-import") &&
      data.token &&
      !runtime.sessions.has(sessionKey(data.proxyBase || scopeBase, data.token)) &&
      typeof runtime.restoreSession === "function"
    ) {
      const p = runtime
        .restoreSession(data.proxyBase || scopeBase, data.token, Boolean(data.encodeTarget))
        .catch(() => null)
        .then(() => replyOrHandle());
      if (typeof event.waitUntil === "function") {
        event.waitUntil(p);
      }
      return;
    }
    replyOrHandle();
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
    if (event.request.headers && event.request.headers.get("x-wormhole-engine-fill") === "1") {
      return;
    }
    if (!isEngineAssetPath(pathname) && !pathname.includes(V2_PROXY_PREFIX + "/")) {
      return;
    }
    event.respondWith(
      runtime.handleRequest(event.request, {
        clientId: event.clientId || "",
        resultingClientId: event.resultingClientId || "",
        replacesClientId: event.replacesClientId || "",
      }).then((res) => res || fetch(event.request)),
    );
  });
}
