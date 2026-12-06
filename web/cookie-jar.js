// Browser-side RFC 6265 cookie jar for Wormhole v2 requests.
// Keeps target site cookies strictly inside the visitor's browser rather than on Wormhole's server.

function isIpv4(host) {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
  return host.split(".").every((p) => Number(p) <= 255);
}

function isIpAddress(host) {
  return host.includes(":") || isIpv4(host);
}

export function canonicalHost(rawHost) {
  let host = String(rawHost || "").trim();
  if (!host) return "";
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close < 2) return "";
    host = host.slice(1, close);
  }
  host = host.toLowerCase();
  const firstColon = host.indexOf(":");
  if (firstColon !== -1 && firstColon === host.lastIndexOf(":")) {
    const portPart = host.slice(firstColon + 1);
    if (/^\d+$/.test(portPart)) {
      host = host.slice(0, firstColon);
    }
  }
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  return host;
}

export function domainMatches(requestHost, cookieDomain) {
  const host = canonicalHost(requestHost);
  const domain = canonicalHost(cookieDomain);
  if (!host || !domain) return false;
  if (host === domain) return true;
  if (isIpAddress(host) || host.length <= domain.length) return false;
  return host.endsWith("." + domain);
}

export function defaultPath(uriPath) {
  if (typeof uriPath !== "string" || !uriPath.startsWith("/")) {
    return "/";
  }
  const secondSlash = uriPath.indexOf("/", 1);
  if (secondSlash === -1) {
    return "/";
  }
  const lastSlash = uriPath.lastIndexOf("/");
  if (lastSlash <= 0) {
    return "/";
  }
  return uriPath.slice(0, lastSlash);
}

export function pathMatches(requestPath, cookiePath) {
  const reqPath = typeof requestPath === "string" && requestPath.startsWith("/") ? requestPath : "/";
  const cPath = typeof cookiePath === "string" && cookiePath ? cookiePath : "/";
  if (reqPath === cPath) return true;
  if (reqPath.startsWith(cPath)) {
    if (cPath.endsWith("/")) return true;
    if (reqPath.charCodeAt(cPath.length) === 47) return true; // '/'
  }
  return false;
}

function parseUrlInput(rawUrl) {
  if (rawUrl instanceof URL) return rawUrl;
  return new URL(String(rawUrl));
}

function isSecureScheme(protocol) {
  const p = String(protocol || "").toLowerCase();
  return p === "https:" || p === "wss:";
}

function cookieStorageKey(cookie) {
  return `${cookie.hostOnly ? "H" : "D"}\t${cookie.domain}\t${cookie.path}\t${cookie.name}`;
}

export function parseSetCookieHeader(headerLine, requestUrl, nowMs = Date.now()) {
  if (typeof headerLine !== "string") return null;
  const line = headerLine.trim();
  if (!line) return null;

  const url = parseUrlInput(requestUrl);
  const reqHost = canonicalHost(url.hostname);
  if (!reqHost) return null;
  const reqPath = url.pathname || "/";
  const reqSecure = isSecureScheme(url.protocol);

  const parts = line.split(";");
  const nameValue = parts[0];
  const eqIdx = nameValue.indexOf("=");
  if (eqIdx <= 0) return null;

  const name = nameValue.slice(0, eqIdx).trim();
  const value = nameValue.slice(eqIdx + 1).trim();
  if (!name || /[\x00-\x1f\x7f]/.test(name) || /[\x00-\x1f\x7f]/.test(value)) {
    return null;
  }

  let domainAttr = "";
  let pathAttr = "";
  let expiresAt = null;
  let hasMaxAge = false;
  let secure = false;
  let httpOnly = false;
  let sameSite = "Lax";

  for (let i = 1; i < parts.length; i += 1) {
    const rawAttr = parts[i].trim();
    if (!rawAttr) continue;
    const attrEq = rawAttr.indexOf("=");
    const attrName = (attrEq === -1 ? rawAttr : rawAttr.slice(0, attrEq)).trim().toLowerCase();
    const attrVal = attrEq === -1 ? "" : rawAttr.slice(attrEq + 1).trim();

    if (attrName === "domain") {
      if (attrVal) {
        domainAttr = attrVal.startsWith(".") ? attrVal.slice(1) : attrVal;
      }
    } else if (attrName === "path") {
      if (attrVal.startsWith("/")) {
        pathAttr = attrVal;
      }
    } else if (attrName === "max-age") {
      if (/^-?\d+$/.test(attrVal)) {
        const secs = Number(attrVal);
        hasMaxAge = true;
        expiresAt = secs <= 0 ? 0 : nowMs + secs * 1000;
      }
    } else if (attrName === "expires") {
      if (!hasMaxAge && attrVal) {
        const parsedMs = Date.parse(attrVal);
        if (!Number.isNaN(parsedMs)) {
          expiresAt = parsedMs;
        }
      }
    } else if (attrName === "secure") {
      secure = true;
    } else if (attrName === "httponly") {
      httpOnly = true;
    } else if (attrName === "samesite") {
      const lower = attrVal.toLowerCase();
      if (lower === "strict") sameSite = "Strict";
      else if (lower === "none") sameSite = "None";
      else if (lower === "lax") sameSite = "Lax";
    }
  }

  // Enforce RFC 6265bis cookie name prefixes.
  if (name.startsWith("__Secure-")) {
    if (!secure || !reqSecure) return null;
  }
  if (name.startsWith("__Host-")) {
    if (!secure || !reqSecure || domainAttr !== "" || pathAttr !== "/") {
      return null;
    }
  }

  let hostOnly = true;
  let domain = reqHost;
  if (domainAttr) {
    const canonDomain = canonicalHost(domainAttr);
    if (!canonDomain || isIpAddress(canonDomain)) {
      if (canonDomain !== reqHost) return null;
    }
    if (!domainMatches(reqHost, canonDomain)) {
      return null;
    }
    // Reject overly broad single-label Domain attributes (like Domain=com or Domain=local)
    // when the request host is multi-label.
    if (!canonDomain.includes(".") && reqHost.includes(".")) {
      return null;
    }
    hostOnly = false;
    domain = canonDomain;
  }

  const path = pathAttr || defaultPath(reqPath);

  return {
    name,
    value,
    domain,
    hostOnly,
    path,
    expiresAt, // null = session cookie; number = epoch ms
    secure,
    httpOnly,
    sameSite,
    creationTime: nowMs,
  };
}

export class WormholeCookieJar {
  constructor(options = {}) {
    this._now = typeof options.now === "function" ? options.now : () => Date.now();
    this._storage = options.storage || null;
    this._storageKey = typeof options.storageKey === "string" && options.storageKey
      ? options.storageKey
      : "wormhole:v2:cookies";
    this._maxCookies = Number.isInteger(options.maxCookies) && options.maxCookies > 0
      ? options.maxCookies
      : 3000;
    this._seq = 0;
    this._cookies = new Map();

    if (this._storage) {
      this._loadFromStorage();
    }
  }

  _loadFromStorage() {
    try {
      const raw = this._storage.getItem(this._storageKey);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        this.fromJSON(parsed);
      }
    } catch {
      // Ignore corrupt or inaccessible browser storage.
    }
  }

  _saveToStorage() {
    if (!this._storage) return;
    try {
      this._storage.setItem(this._storageKey, JSON.stringify(this.toJSON()));
    } catch {
      // Ignore storage quota or privacy-mode errors.
    }
  }

  _pruneExpired(nowMs) {
    let removed = false;
    for (const [key, cookie] of this._cookies.entries()) {
      if (cookie.expiresAt !== null && cookie.expiresAt <= nowMs) {
        this._cookies.delete(key);
        removed = true;
      }
    }
    if (removed) {
      this._saveToStorage();
    }
  }

  setCookie(requestUrl, setCookieHeader, nowMs = this._now()) {
    const parsed = parseSetCookieHeader(setCookieHeader, requestUrl, nowMs);
    if (!parsed) return false;

    const key = cookieStorageKey(parsed);
    if (parsed.expiresAt !== null && parsed.expiresAt <= nowMs) {
      const deleted = this._cookies.delete(key);
      if (deleted) this._saveToStorage();
      return true;
    }

    const existing = this._cookies.get(key);
    if (existing) {
      parsed.creationTime = existing.creationTime;
      parsed._order = existing._order;
    } else {
      parsed._order = ++this._seq;
      if (this._cookies.size >= this._maxCookies) {
        this._pruneExpired(nowMs);
        if (this._cookies.size >= this._maxCookies) {
          const oldestKey = this._cookies.keys().next().value;
          if (oldestKey !== undefined) {
            this._cookies.delete(oldestKey);
          }
        }
      }
    }

    this._cookies.set(key, parsed);
    this._saveToStorage();
    return true;
  }

  setCookies(requestUrl, headers, nowMs = this._now()) {
    if (!Array.isArray(headers)) return 0;
    let count = 0;
    for (const h of headers) {
      if (this.setCookie(requestUrl, h, nowMs)) count += 1;
    }
    return count;
  }

  getCookies(requestUrl, options = {}) {
    const nowMs = options.nowMs !== undefined ? options.nowMs : this._now();
    const includeHttpOnly = options.includeHttpOnly !== false;
    this._pruneExpired(nowMs);

    const url = parseUrlInput(requestUrl);
    const reqHost = canonicalHost(url.hostname);
    if (!reqHost) return [];
    const reqPath = url.pathname || "/";
    const reqSecure = isSecureScheme(url.protocol);

    const matched = [];
    for (const cookie of this._cookies.values()) {
      if (cookie.secure && !reqSecure) continue;
      if (!includeHttpOnly && cookie.httpOnly) continue;
      if (cookie.hostOnly) {
        if (reqHost !== cookie.domain) continue;
      } else {
        if (!domainMatches(reqHost, cookie.domain)) continue;
      }
      if (!pathMatches(reqPath, cookie.path)) continue;
      matched.push(cookie);
    }

    // RFC 6265 §5.4 ordering: longer Path first, then earlier creationTime/insertion order.
    matched.sort((a, b) => {
      if (b.path.length !== a.path.length) return b.path.length - a.path.length;
      if (a.creationTime !== b.creationTime) return a.creationTime - b.creationTime;
      return (a._order || 0) - (b._order || 0);
    });

    return matched.map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain,
      hostOnly: c.hostOnly,
      path: c.path,
      expiresAt: c.expiresAt,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite,
    }));
  }

  getCookieHeader(requestUrl, options = {}) {
    const cookies = this.getCookies(requestUrl, options);
    if (cookies.length === 0) return "";
    return cookies.map((c) => `${c.name}=${c.value}`).join("; ");
  }

  clear() {
    this._cookies.clear();
    this._saveToStorage();
  }

  get size() {
    return this._cookies.size;
  }

  toJSON() {
    const nowMs = this._now();
    const out = [];
    for (const c of this._cookies.values()) {
      if (c.expiresAt !== null && c.expiresAt <= nowMs) continue;
      out.push({
        name: c.name,
        value: c.value,
        domain: c.domain,
        hostOnly: c.hostOnly,
        path: c.path,
        expiresAt: c.expiresAt,
        secure: c.secure,
        httpOnly: c.httpOnly,
        sameSite: c.sameSite,
        creationTime: c.creationTime,
      });
    }
    return out;
  }

  fromJSON(entries) {
    if (!Array.isArray(entries)) return;
    const nowMs = this._now();
    this._cookies.clear();
    for (const item of entries) {
      if (!item || typeof item.name !== "string" || typeof item.domain !== "string") continue;
      if (item.expiresAt !== null && item.expiresAt !== undefined && item.expiresAt <= nowMs) {
        continue;
      }
      const cookie = {
        name: item.name,
        value: String(item.value ?? ""),
        domain: canonicalHost(item.domain),
        hostOnly: Boolean(item.hostOnly),
        path: typeof item.path === "string" && item.path.startsWith("/") ? item.path : "/",
        expiresAt: typeof item.expiresAt === "number" ? item.expiresAt : null,
        secure: Boolean(item.secure),
        httpOnly: Boolean(item.httpOnly),
        sameSite: item.sameSite || "Lax",
        creationTime: typeof item.creationTime === "number" ? item.creationTime : nowMs,
        _order: ++this._seq,
      };
      if (!cookie.name || !cookie.domain) continue;
      this._cookies.set(cookieStorageKey(cookie), cookie);
    }
  }
}
