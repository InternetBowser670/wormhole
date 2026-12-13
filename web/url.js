const FIXTURE_TARGET = "https://fixture.local/page";
const SCHEME_PREFIX = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
const HOST_PORT_PREFIX = /^(?:(?:[a-zA-Z0-9-]+\.)+[a-zA-Z0-9-]+|localhost):\d{1,5}(?:[/?#]|$)/i;

export function fixtureCheck(target) {
  return target === FIXTURE_TARGET;
}

export function buildProxyUrl(frameOrigin, token, target) {
  if (!fixtureCheck(target)) {
    return { ok: false };
  }
  return {
    ok: true,
    url: frameOrigin + "/p/" + token + "/" + FIXTURE_TARGET,
  };
}

export function proxyCall(backendOrigin, token) {
  const origin = (backendOrigin || "").replace(/\/$/, "");
  if (!origin) {
    return { ok: false, reason: "missing-origin" };
  }
  return buildProxyUrl(origin, token, FIXTURE_TARGET);
}

// Keep the navigation shell independent of the WASM rewriter. Modern engines
// can encode/decode URL-safe bytes directly, without a binary string copy.
const targetEncoder = new TextEncoder();
const targetDecoder = new TextDecoder("utf-8", { fatal: true });

export function encodeTargetUrl(targetUrl) {
  const str = String(targetUrl || "");
  if (!str) return "";
  const bytes = targetEncoder.encode(str);
  if (typeof bytes.toBase64 === "function") {
    return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeTargetUrl(encoded) {
  if (typeof encoded !== "string" || !encoded) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    return null;
  }
  const remainder = encoded.length % 4;
  // Require zero unused bits, as the server's unpadded decoder does.
  if (remainder === 1 ||
      (remainder === 2 && !/[AQgw]$/.test(encoded)) ||
      (remainder === 3 && !/[AEIMQUYcgkosw048]$/.test(encoded))) return null;
  try {
    if (typeof Uint8Array.fromBase64 === "function") {
      return targetDecoder.decode(Uint8Array.fromBase64(encoded, { alphabet: "base64url" }));
    }
    const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return targetDecoder.decode(bytes);
  } catch {
    return null;
  }
}

export const V2_PROXY_PREFIX = "/frame/v2";

// null means ordinary navigation. An empty string is an Accounts URL that
// must neither be proxied nor offered as an external sign-in link.
export function googleAccountsDestination(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.hostname.replace(/\.$/, "") !== "accounts.google.com") return null;
  if (url.origin !== "https://accounts.google.com" || url.username || url.password) return "";
  // A rejection page includes a user identifier and stale flow parameters.
  if (/^\/(?:v\d+\/)?signin\/rejected\/?$/i.test(url.pathname)) return url.origin + "/";
  return url.href;
}

export function googleAccountsShellUrl(proxyBase, token, destination) {
  return proxyBase + "/frame/?token=" + encodeURIComponent(token) + "#google=" + encodeTargetUrl(destination);
}

export const DEFAULT_REMOTE_ORIGINS = ["accounts.google.com"];

export function normalizeRemoteOrigins(origins) {
  if (origins === undefined || origins === null) {
    return DEFAULT_REMOTE_ORIGINS.slice();
  }
  if (!Array.isArray(origins)) return [];
  const out = [];
  const seen = new Set();
  for (const item of origins) {
    const trimmed = String(item || "").trim().toLowerCase().replace(/\/+$/, "");
    if (!trimmed) continue;
    let normalized = trimmed;
    if (!trimmed.includes("://")) {
      normalized = trimmed.replace(/\.+$/, "");
    } else {
      try {
        const u = new URL(trimmed);
        if (u.protocol !== "http:" && u.protocol !== "https:") continue;
        normalized = u.origin.toLowerCase();
      } catch {
        continue;
      }
    }
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out;
}

export function remoteNavigationDestination(raw, origins = DEFAULT_REMOTE_ORIGINS) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const host = url.hostname.replace(/\.$/, "").toLowerCase();
  if (!host) return null;

  const normalizedOrigins = normalizeRemoteOrigins(origins);
  for (const entry of normalizedOrigins) {
    if (entry.includes("://")) {
      let entryUrl;
      try {
        entryUrl = new URL(entry);
      } catch {
        continue;
      }
      if (host !== entryUrl.hostname.replace(/\.$/, "").toLowerCase()) continue;
      if (url.origin !== entryUrl.origin || url.username || url.password) return "";
      if (host === "accounts.google.com" && /^\/(?:v\d+\/)?signin\/rejected\/?$/i.test(url.pathname)) {
        return url.origin + "/";
      }
      return url.href;
    }

    if (entry.includes(":") && !entry.startsWith("[")) {
      const idx = entry.lastIndexOf(":");
      const entryHost = entry.slice(0, idx);
      const entryPort = entry.slice(idx + 1);
      if (host !== entryHost) continue;
      const effectivePort = url.port || (url.protocol === "https:" ? "443" : url.protocol === "http:" ? "80" : "");
      if ((url.protocol !== "http:" && url.protocol !== "https:") || effectivePort !== entryPort || url.username || url.password) {
        return "";
      }
      return url.href;
    }

    if (host !== entry) continue;
    if (url.username || url.password) return "";
    if (host === "accounts.google.com") {
      if (url.origin !== "https://accounts.google.com") return "";
      if (/^\/(?:v\d+\/)?signin\/rejected\/?$/i.test(url.pathname)) return url.origin + "/";
      return url.href;
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") return "";
    return url.href;
  }
  return null;
}

export function remoteShellUrl(proxyBase, token, destination, options = {}) {
  const cleanBase = (typeof proxyBase === "string" ? proxyBase.trim() : "").replace(/\/+$/, "");
  let url = cleanBase + "/frame/?token=" + encodeURIComponent(String(token || "").trim());
  if (options && options.bridge) {
    url += "&bridge=1";
    if (typeof options.bridgeOrigin === "string" && options.bridgeOrigin) {
      url += "&bridge_origin=" + encodeURIComponent(options.bridgeOrigin);
    }
  }
  if (options && options.encodeTarget) {
    url += "&enc=1";
  }
  if (options && options.popup) {
    url += "&popup=1";
  }
  return url + "#remote=" + encodeTargetUrl(destination);
}

export function parseRemoteFragment(hash) {
  const raw = typeof hash === "string" ? hash : "";
  if (!raw.startsWith("#remote=")) return null;
  const decoded = decodeTargetUrl(raw.slice("#remote=".length));
  if (!decoded) return null;
  try {
    const parsed = new URL(decoded);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (!parsed.hostname || parsed.username || parsed.password) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

export function buildRemoteWsUrl(frameOrigin, token, options = {}) {
  const origin = (typeof frameOrigin === "string" ? frameOrigin.trim() : "").replace(/\/+$/, "");
  if (!origin) return { ok: false, reason: "missing-origin" };
  let wsBase;
  if (/^https:\/\//i.test(origin)) wsBase = "wss://" + origin.slice(8);
  else if (/^http:\/\//i.test(origin)) wsBase = "ws://" + origin.slice(7);
  else if (/^wss?:\/\//i.test(origin)) wsBase = origin;
  else return { ok: false, reason: "missing-origin" };
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) return { ok: false, reason: "missing-token" };
  const wsPath = options && typeof options.wsPath === "string" && options.wsPath.trim()
    ? (options.wsPath.trim().startsWith("/") ? options.wsPath.trim() : "/" + options.wsPath.trim())
    : "/r/" + encodeURIComponent(cleanToken) + "/ws";
  return {
    ok: true,
    url: wsBase + wsPath,
  };
}

export function buildRemoteCapabilitiesUrl(frameOrigin, token) {
  const origin = (typeof frameOrigin === "string" ? frameOrigin.trim() : "").replace(/\/+$/, "");
  if (!origin) return { ok: false, reason: "missing-origin" };
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) return { ok: false, reason: "missing-token" };
  return {
    ok: true,
    url: origin + "/r/" + encodeURIComponent(cleanToken) + "/capabilities",
  };
}

function buildPrefixedProxyUrl(frameOrigin, proxyPrefix, token, rawInput, options = {}) {
  const trimmed = typeof rawInput === "string" ? rawInput.trim() : "";
  if (!trimmed) {
    return { ok: false, reason: "empty" };
  }

  const origin = (typeof frameOrigin === "string" ? frameOrigin.trim() : "").replace(/\/+$/, "");
  if (!origin) {
    return { ok: false, reason: "missing-origin" };
  }

  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) {
    return { ok: false, reason: "missing-token" };
  }

  let normalized;
  const schemeMatch = !HOST_PORT_PREFIX.test(trimmed) ? SCHEME_PREFIX.exec(trimmed) : null;
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return { ok: false, reason: "bad-scheme" };
    }
    normalized = trimmed;
  } else if (!/\s/.test(trimmed) && trimmed.startsWith("//")) {
    normalized = "https:" + trimmed;
  } else if (!/\s/.test(trimmed) && (trimmed.includes(".") || trimmed.includes(":"))) {
    normalized = "https://" + trimmed;
  } else {
    return { ok: false, reason: "invalid-url" };
  }

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return { ok: false, reason: "invalid-url" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: "bad-scheme" };
  }
  if (!parsed.hostname) {
    return { ok: false, reason: "invalid-url" };
  }

  const cleanPrefix = proxyPrefix.startsWith("/") ? proxyPrefix.replace(/\/+$/, "") : "/" + proxyPrefix.replace(/\/+$/, "");
  const encodeTarget = Boolean(options && options.encodeTarget);
  if (encodeTarget) {
    const hashIdx = parsed.href.indexOf("#");
    const bare = hashIdx === -1 ? parsed.href : parsed.href.slice(0, hashIdx);
    const fragment = hashIdx === -1 ? "" : parsed.href.slice(hashIdx);
    return {
      ok: true,
      url: origin + cleanPrefix + "/" + encodeURIComponent(cleanToken) + "/e/" + encodeTargetUrl(bare) + fragment,
      target: parsed.href,
    };
  }

  return {
    ok: true,
    url: origin + cleanPrefix + "/" + encodeURIComponent(cleanToken) + "/" + parsed.href,
    target: parsed.href,
  };
}

export function buildSessionProxyUrl(frameOrigin, token, rawInput, options = {}) {
  return buildPrefixedProxyUrl(frameOrigin, "/p", token, rawInput, options);
}

export function buildV2ProxyUrl(proxyBase, token, rawInput, options = {}) {
  return buildPrefixedProxyUrl(proxyBase, V2_PROXY_PREFIX, token, rawInput, options);
}

export function parseV2ProxyUrl(rawProxyUrl, expectedProxyBase = "") {
  let parsed;
  try {
    parsed = rawProxyUrl instanceof URL ? rawProxyUrl : new URL(String(rawProxyUrl));
  } catch {
    return { ok: false, reason: "invalid-url" };
  }

  const cleanExpectedBase = (typeof expectedProxyBase === "string" ? expectedProxyBase.trim() : "").replace(/\/+$/, "");
  const fullHref = parsed.origin + parsed.pathname + parsed.search + parsed.hash;

  let markerIdx = -1;
  let proxyBase = "";
  if (cleanExpectedBase) {
    const expectedMarker = cleanExpectedBase + V2_PROXY_PREFIX + "/";
    if (!fullHref.startsWith(expectedMarker)) {
      return { ok: false, reason: "not-v2-proxy-url" };
    }
    proxyBase = cleanExpectedBase;
    markerIdx = expectedMarker.length;
  } else {
    const pathMarker = V2_PROXY_PREFIX + "/";
    const idx = parsed.pathname.indexOf(pathMarker);
    if (idx === -1) {
      return { ok: false, reason: "not-v2-proxy-url" };
    }
    const prefix = parsed.pathname.slice(0, idx);
    proxyBase = parsed.origin + prefix;
    markerIdx = (parsed.origin + prefix + pathMarker).length;
  }

  const rest = fullHref.slice(markerIdx);
  const slashIdx = rest.indexOf("/");
  if (slashIdx <= 0) {
    return { ok: false, reason: "missing-token" };
  }

  let token;
  try {
    token = decodeURIComponent(rest.slice(0, slashIdx));
  } catch {
    return { ok: false, reason: "invalid-token" };
  }
  if (!token) {
    return { ok: false, reason: "missing-token" };
  }

  let rawTargetWithFrag = rest.slice(slashIdx + 1);
  if (!rawTargetWithFrag) {
    return { ok: false, reason: "missing-target" };
  }
  let popupNav = false;
  if (rawTargetWithFrag.startsWith("popup/")) {
    popupNav = true;
    rawTargetWithFrag = rawTargetWithFrag.slice("popup/".length);
  }
  if (!rawTargetWithFrag) {
    return { ok: false, reason: "missing-target" };
  }

  const hashIdx = rawTargetWithFrag.indexOf("#");
  const rawTarget = hashIdx === -1 ? rawTargetWithFrag : rawTargetWithFrag.slice(0, hashIdx);
  const fragment = hashIdx === -1 ? "" : rawTargetWithFrag.slice(hashIdx);

  let target;
  let encodeTarget = false;
  if (rawTarget.startsWith("e/")) {
    encodeTarget = true;
    let encodedRest = rawTarget.slice(2);
    let extraQuery = "";
    const qIdx = encodedRest.indexOf("?");
    if (qIdx !== -1) {
      extraQuery = encodedRest.slice(qIdx + 1);
      encodedRest = encodedRest.slice(0, qIdx);
    }
    const decoded = decodeTargetUrl(encodedRest);
    if (!decoded) {
      return { ok: false, reason: "invalid-encoded-target" };
    }
    target = decoded;
    if (extraQuery) {
      const innerHash = target.indexOf("#");
      if (innerHash !== -1) target = target.slice(0, innerHash);
      target += (target.includes("?") ? "&" : "?") + extraQuery;
    }
  } else {
    target = rawTarget;
    if (/^https:\/[^/]/i.test(target)) {
      target = "https://" + target.slice(7);
    } else if (/^http:\/[^/]/i.test(target)) {
      target = "http://" + target.slice(6);
    }
  }

  let targetUrl;
  try {
    targetUrl = new URL(target);
  } catch {
    return { ok: false, reason: "invalid-target" };
  }
  if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
    return { ok: false, reason: "bad-scheme" };
  }

  return {
    ok: true,
    proxyBase,
    token,
    encodeTarget,
    popupNav,
    target: targetUrl.href + fragment,
    targetWithoutFragment: targetUrl.href,
    fragment,
  };
}

// Unwrap nested /frame/v2 URLs. `self` means the final URL is the proxy origin
// and must be fetched directly instead of opened as another tunnel.
export function collapseProxyTarget(proxyBase, absoluteUrl) {
  const cleanBase = String(proxyBase ?? "").trim().replace(/\/+$/, "");
  const raw = String(absoluteUrl ?? "");
  let origin = "";
  try {
    origin = new URL(cleanBase).origin;
  } catch {
    return { url: raw, self: false };
  }
  let current = raw;
  for (let depth = 0; ; depth += 1) {
    let parsed;
    try {
      parsed = new URL(current);
    } catch {
      return { url: current, self: false };
    }
    if (parsed.origin !== origin) return { url: current, self: false };
    if (depth === 8) return { url: current, self: true };
    const inner = parseV2ProxyUrl(parsed, cleanBase);
    if (!inner.ok) return { url: current, self: true };
    current = inner.target;
  }
}

export function normalizeTunnelTarget(rawTarget) {
  if (rawTarget && typeof rawTarget === "object") {
    const rawHost = typeof rawTarget.host === "string" ? rawTarget.host.trim() : "";
    const rawPort = Number(rawTarget.port);
    if (!rawHost || !Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
      return { ok: false, reason: "invalid-target" };
    }
    const bareHost = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
    if (!bareHost || /[\s/?#@\\]/.test(bareHost)) {
      return { ok: false, reason: "invalid-target" };
    }
    const hostPort = bareHost.includes(":") ? `[${bareHost}]:${rawPort}` : `${bareHost}:${rawPort}`;
    return { ok: true, host: bareHost.toLowerCase(), port: rawPort, hostPort: hostPort.toLowerCase() };
  }

  const trimmed = typeof rawTarget === "string" ? rawTarget.trim() : "";
  if (!trimmed) {
    return { ok: false, reason: "empty" };
  }
  if (/[\s\\]/.test(trimmed)) {
    return { ok: false, reason: "invalid-target" };
  }

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  if (hasScheme) {
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, reason: "invalid-target" };
    }
    const proto = parsed.protocol.toLowerCase();
    if (proto !== "https:" && proto !== "http:" && proto !== "wss:" && proto !== "ws:") {
      return { ok: false, reason: "bad-scheme" };
    }
    if (!parsed.hostname) {
      return { ok: false, reason: "invalid-target" };
    }
    const port = parsed.port
      ? Number(parsed.port)
      : proto === "https:" || proto === "wss:"
        ? 443
        : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, reason: "invalid-target" };
    }
    const bareHost = parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")
      ? parsed.hostname.slice(1, -1).toLowerCase()
      : parsed.hostname.toLowerCase();
    const hostPort = bareHost.includes(":") ? `[${bareHost}]:${port}` : `${bareHost}:${port}`;
    return { ok: true, host: bareHost, port, hostPort };
  }

  // Check for non-URL scheme like javascript:, data:, mailto:
  const bareScheme = !HOST_PORT_PREFIX.test(trimmed) && !trimmed.startsWith("[") ? SCHEME_PREFIX.exec(trimmed) : null;
  if (bareScheme) {
    return { ok: false, reason: "bad-scheme" };
  }

  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close < 2 || trimmed[close + 1] !== ":") {
      return { ok: false, reason: "invalid-target" };
    }
    const bareHost = trimmed.slice(1, close).toLowerCase();
    const portStr = trimmed.slice(close + 2);
    if (!/^\d{1,5}$/.test(portStr)) {
      return { ok: false, reason: "invalid-target" };
    }
    const port = Number(portStr);
    if (port < 1 || port > 65535 || /[/?#@]/.test(bareHost)) {
      return { ok: false, reason: "invalid-target" };
    }
    return { ok: true, host: bareHost, port, hostPort: `[${bareHost}]:${port}` };
  }

  const colon = trimmed.lastIndexOf(":");
  if (colon <= 0 || trimmed.indexOf(":") !== colon) {
    return { ok: false, reason: "invalid-target" };
  }
  const host = trimmed.slice(0, colon).toLowerCase();
  const portStr = trimmed.slice(colon + 1);
  if (!/^\d{1,5}$/.test(portStr) || /[/?#@]/.test(host)) {
    return { ok: false, reason: "invalid-target" };
  }
  const port = Number(portStr);
  if (port < 1 || port > 65535) {
    return { ok: false, reason: "invalid-target" };
  }
  return { ok: true, host, port, hostPort: `${host}:${port}` };
}

export function buildTunnelUrl(frameOrigin, token, rawTarget, options = {}) {
  const origin = (typeof frameOrigin === "string" ? frameOrigin.trim() : "").replace(/\/+$/, "");
  if (!origin) {
    return { ok: false, reason: "missing-origin" };
  }
  let wsBase;
  if (/^https:\/\//i.test(origin)) {
    wsBase = "wss://" + origin.slice(8);
  } else if (/^http:\/\//i.test(origin)) {
    wsBase = "ws://" + origin.slice(7);
  } else if (/^wss?:\/\//i.test(origin)) {
    wsBase = origin;
  } else {
    return { ok: false, reason: "missing-origin" };
  }

  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) {
    return { ok: false, reason: "missing-token" };
  }

  const norm = normalizeTunnelTarget(rawTarget);
  if (!norm.ok) {
    return norm;
  }

  try {
    const proxyHost = new URL(origin).hostname.toLowerCase();
    if (proxyHost && norm.host === proxyHost) {
      return { ok: false, reason: "self-target" };
    }
  } catch {
    return { ok: false, reason: "missing-origin" };
  }

  const encodeTarget = Boolean(options && options.encodeTarget);
  const pathDest = encodeTarget ? "e/" + encodeTargetUrl(norm.hostPort) : norm.hostPort;
  return {
    ok: true,
    url: wsBase + "/t/" + encodeURIComponent(cleanToken) + "/" + pathDest,
    host: norm.host,
    port: norm.port,
    hostPort: norm.hostPort,
  };
}

export function buildMuxUrl(frameOrigin, token) {
  const origin = (typeof frameOrigin === "string" ? frameOrigin.trim() : "").replace(/\/+$/, "");
  if (!origin) return { ok: false, reason: "missing-origin" };
  let wsBase;
  if (/^https:\/\//i.test(origin)) wsBase = "wss://" + origin.slice(8);
  else if (/^http:\/\//i.test(origin)) wsBase = "ws://" + origin.slice(7);
  else if (/^wss?:\/\//i.test(origin)) wsBase = origin;
  else return { ok: false, reason: "missing-origin" };
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) return { ok: false, reason: "missing-token" };
  return {
    ok: true,
    url: wsBase + "/t/" + encodeURIComponent(cleanToken) + "/mux",
  };
}
