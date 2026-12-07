// Browser-side RFC 6265 cookie jar for Wormhole v2 requests.
// Keeps target site cookies strictly inside the visitor's browser rather than on Wormhole's server.

import {
  bindProtoJar,
  isProtoWasmReady,
  wasmJarClear,
  wasmJarConsumeDirty,
  wasmJarCreate,
  wasmJarDump,
  wasmJarHeader,
  wasmJarLoad,
  wasmJarMatch,
  wasmJarSetMany,
  wasmJarSize,
} from "./proto-wasm.js";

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
    this._byDomain = new Map();
    this._minExpiresAt = Infinity;
    this._wasmId = 0;
    if (isProtoWasmReady()) {
      this._wasmId = wasmJarCreate(this._maxCookies);
      if (this._wasmId) bindProtoJar(this, this._wasmId);
    }

    if (this._storage) {
      this._loadFromStorage();
    }
  }

  _useWasm() {
    return this._wasmId > 0 && isProtoWasmReady();
  }

  _wasmRequest(requestUrl) {
    const url = parseUrlInput(requestUrl);
    return {
      host: canonicalHost(url.hostname),
      path: url.pathname || "/",
      secure: isSecureScheme(url.protocol),
    };
  }

  _saveWasmIfDirty() {
    if (wasmJarConsumeDirty(this._wasmId)) this._saveToStorage();
  }

  _addToDomainBucket(key, cookie) {
    let bucket = this._byDomain.get(cookie.domain);
    if (!bucket) {
      bucket = new Map();
      this._byDomain.set(cookie.domain, bucket);
    }
    bucket.set(key, cookie);
    if (cookie.expiresAt !== null && cookie.expiresAt < this._minExpiresAt) {
      this._minExpiresAt = cookie.expiresAt;
    }
  }

  _deleteEntry(key, cookie) {
    this._cookies.delete(key);
    const bucket = this._byDomain.get(cookie.domain);
    if (bucket) {
      bucket.delete(key);
      if (bucket.size === 0) {
        this._byDomain.delete(cookie.domain);
      }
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

  _pruneExpired(nowMs, save = true) {
    if (nowMs < this._minExpiresAt) return false;
    let removed = false;
    let nextMin = Infinity;
    for (const [key, cookie] of this._cookies.entries()) {
      if (cookie.expiresAt !== null) {
        if (cookie.expiresAt <= nowMs) {
          this._deleteEntry(key, cookie);
          removed = true;
        } else if (cookie.expiresAt < nextMin) {
          nextMin = cookie.expiresAt;
        }
      }
    }
    this._minExpiresAt = nextMin;
    if (removed && save) {
      this._saveToStorage();
    }
    return removed;
  }

  _setCookieInternal(requestUrl, setCookieHeader, nowMs) {
    const parsed = parseSetCookieHeader(setCookieHeader, requestUrl, nowMs);
    if (!parsed) return { accepted: false, dirty: false };

    const key = cookieStorageKey(parsed);
    if (parsed.expiresAt !== null && parsed.expiresAt <= nowMs) {
      const existing = this._cookies.get(key);
      if (existing) {
        this._deleteEntry(key, existing);
        return { accepted: true, dirty: true };
      }
      return { accepted: true, dirty: false };
    }

    const existing = this._cookies.get(key);
    if (existing) {
      parsed.creationTime = existing.creationTime;
      parsed._order = existing._order;
      if (existing.expiresAt !== null && existing.expiresAt === this._minExpiresAt) {
        // Recompute min on next prune check if we replaced the min-expiry cookie with a later one
        if (parsed.expiresAt === null || parsed.expiresAt > existing.expiresAt) {
          this._minExpiresAt = 0;
        }
      }
    } else {
      parsed._order = ++this._seq;
      if (this._cookies.size >= this._maxCookies) {
        this._pruneExpired(nowMs, false);
        if (this._cookies.size >= this._maxCookies) {
          const oldestEntry = this._cookies.entries().next().value;
          if (oldestEntry) {
            this._deleteEntry(oldestEntry[0], oldestEntry[1]);
          }
        }
      }
    }

    this._cookies.set(key, parsed);
    this._addToDomainBucket(key, parsed);
    return { accepted: true, dirty: true };
  }

  setCookie(requestUrl, setCookieHeader, nowMs = this._now()) {
    if (this._useWasm()) {
      const accepted = this._setCookiesWasm(requestUrl, [setCookieHeader], nowMs);
      return accepted > 0;
    }
    const res = this._setCookieInternal(requestUrl, setCookieHeader, nowMs);
    if (res.dirty) {
      this._saveToStorage();
    }
    return res.accepted;
  }

  setCookies(requestUrl, headers, nowMs = this._now()) {
    if (this._useWasm()) return this._setCookiesWasm(requestUrl, headers, nowMs);
    if (!Array.isArray(headers)) return 0;
    let count = 0;
    let dirty = false;
    for (const h of headers) {
      const res = this._setCookieInternal(requestUrl, h, nowMs);
      if (res.accepted) count += 1;
      if (res.dirty) dirty = true;
    }
    if (dirty) {
      this._saveToStorage();
    }
    return count;
  }

  _setCookiesWasm(requestUrl, headers, nowMs) {
    if (!Array.isArray(headers)) return 0;
    const req = this._wasmRequest(requestUrl);
    const accepted = wasmJarSetMany(this._wasmId, req.host, req.path, req.secure, headers, nowMs);
    this._saveWasmIfDirty();
    return accepted < 0 ? 0 : accepted;
  }

  getCookies(requestUrl, options = {}) {
    if (this._useWasm()) {
      const nowMs = options.nowMs !== undefined ? options.nowMs : this._now();
      const includeHttpOnly = options.includeHttpOnly !== false;
      const req = this._wasmRequest(requestUrl);
      const matched = wasmJarMatch(this._wasmId, req.host, req.path, req.secure, nowMs, includeHttpOnly);
      this._saveWasmIfDirty();
      return matched || [];
    }
    const nowMs = options.nowMs !== undefined ? options.nowMs : this._now();
    const includeHttpOnly = options.includeHttpOnly !== false;
    this._pruneExpired(nowMs);

    const url = parseUrlInput(requestUrl);
    const reqHost = canonicalHost(url.hostname);
    if (!reqHost) return [];
    const reqPath = url.pathname || "/";
    const reqSecure = isSecureScheme(url.protocol);

    const matched = [];
    const collectBucket = (bucket, allowHostOnly) => {
      if (!bucket) return;
      for (const cookie of bucket.values()) {
        if (!allowHostOnly && cookie.hostOnly) continue;
        if (cookie.secure && !reqSecure) continue;
        if (!includeHttpOnly && cookie.httpOnly) continue;
        if (!pathMatches(reqPath, cookie.path)) continue;
        matched.push(cookie);
      }
    };

    collectBucket(this._byDomain.get(reqHost), true);
    if (!isIpAddress(reqHost)) {
      let dotIdx = reqHost.indexOf(".");
      while (dotIdx !== -1) {
        const parentDomain = reqHost.slice(dotIdx + 1);
        if (parentDomain) {
          collectBucket(this._byDomain.get(parentDomain), false);
        }
        dotIdx = reqHost.indexOf(".", dotIdx + 1);
      }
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
    if (this._useWasm()) {
      const nowMs = options.nowMs !== undefined ? options.nowMs : this._now();
      const includeHttpOnly = options.includeHttpOnly !== false;
      const req = this._wasmRequest(requestUrl);
      const header = wasmJarHeader(this._wasmId, req.host, req.path, req.secure, nowMs, includeHttpOnly);
      this._saveWasmIfDirty();
      return header || "";
    }
    const cookies = this.getCookies(requestUrl, options);
    if (cookies.length === 0) return "";
    return cookies.map((c) => `${c.name}=${c.value}`).join("; ");
  }

  clear() {
    if (this._useWasm()) {
      wasmJarClear(this._wasmId);
      this._saveToStorage();
      return;
    }
    this._cookies.clear();
    this._byDomain.clear();
    this._minExpiresAt = Infinity;
    this._saveToStorage();
  }

  get size() {
    if (this._useWasm()) return wasmJarSize(this._wasmId);
    return this._cookies.size;
  }

  toJSON() {
    if (this._useWasm()) return wasmJarDump(this._wasmId, this._now()) || [];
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
    if (this._useWasm()) {
      const nowMs = this._now();
      wasmJarClear(this._wasmId);
      for (const item of entries) {
        if (!item || typeof item.name !== "string" || typeof item.domain !== "string") continue;
        if (item.expiresAt !== null && item.expiresAt !== undefined && item.expiresAt <= nowMs) continue;
        const name = item.name;
        const domain = canonicalHost(item.domain);
        const path = typeof item.path === "string" && item.path.startsWith("/") ? item.path : "/";
        if (!name || !domain) continue;
        let flags = 0;
        if (item.hostOnly) flags |= 1;
        if (item.secure) flags |= 2;
        if (item.httpOnly) flags |= 4;
        const hasExpiry = typeof item.expiresAt === "number";
        if (hasExpiry) flags |= 8;
        wasmJarLoad(
          this._wasmId,
          name,
          String(item.value ?? ""),
          domain,
          path,
          item.sameSite || "Lax",
          flags,
          hasExpiry ? item.expiresAt : 0,
          typeof item.creationTime === "number" ? item.creationTime : nowMs,
        );
      }
      wasmJarConsumeDirty(this._wasmId);
      return;
    }
    const nowMs = this._now();
    this._cookies.clear();
    this._byDomain.clear();
    this._minExpiresAt = Infinity;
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
      const key = cookieStorageKey(cookie);
      this._cookies.set(key, cookie);
      this._addToDomainBucket(key, cookie);
    }
  }
}
