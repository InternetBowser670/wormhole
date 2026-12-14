// Browser-side v2 runtime instrumentation for Wormhole.
// Provides WormholeLocation, scope-safe location/top/parent traps, synchronous
// document.cookie backed by RFC 6265 subset + SW sync, network/navigation/eval/DOM/storage
// virtualization, all with zero external dependencies and safe guards for Worker/Node scopes.

import {
  DEFAULT_REMOTE_ORIGINS,
  V2_PROXY_PREFIX,
  googleAccountsDestination,
  googleAccountsShellUrl,
  normalizeRemoteOrigins,
  parseV2ProxyUrl,
  remoteNavigationDestination,
  remoteShellUrl,
} from "./url.js";
import {
  formatProxyUrl,
  formatResolvedTarget,
  parseDocumentBase,
  resolveReference,
  rewriteCss,
  rewriteHtml,
} from "./rewriter.js";

export const DEFAULT_RUNTIME_NAME = "__wh$";
const STORAGE_KEY_PREFIX = "wh_v2:";
const INSTALLED_MARK = Symbol.for("wormhole.v2.runtimeInstalled");
const REAL_LOC_FALLBACK = Object.freeze({
  href: "about:blank",
  origin: "null",
  protocol: "about:",
  host: "",
  hostname: "",
  port: "",
  pathname: "blank",
  search: "",
  hash: "",
  assign() {},
  replace() {},
  reload() {},
  toString() {
    return this.href;
  },
});

let lazyLoadedJsRewriter = null;
let attemptedLazyLoad = false;
const wsClientModuleCache = new Map();
const nativeFunctionStrings = new WeakMap();

function makeNativeFunctionString(name) {
  return `function ${name || ""}() { [native code] }`;
}

function isTrustedScriptFor(g, val) {
  if (!val || typeof val !== "object" || !g) return false;
  try {
    if (g.trustedTypes && typeof g.trustedTypes.isScript === "function" && g.trustedTypes.isScript(val)) {
      return true;
    }
    if (typeof g.TrustedScript === "function" && val instanceof g.TrustedScript) {
      return true;
    }
  } catch {
    // Ignore TrustedTypes checks.
  }
  return false;
}

function toTrustedScriptFor(g, rewritten) {
  try {
    const dp = g && g.trustedTypes && g.trustedTypes.defaultPolicy;
    if (dp && typeof dp.createScript === "function") {
      return dp.createScript(rewritten);
    }
  } catch {
    // Fall back to string when no default policy or disallowed.
  }
  return rewritten;
}

function maskNativeFn(fn, origFn, fallbackName, fallbackLength) {
  if (typeof fn !== "function") return fn;
  const hasOrig = typeof origFn === "function";
  const origName = hasOrig && typeof origFn.name === "string" ? origFn.name : "";
  const isGenericOrigName =
    origName === "" || origName === "get" || origName === "set" || origName === "value";
  const targetName =
    !isGenericOrigName
      ? origName
      : typeof fallbackName === "string"
        ? fallbackName
        : origName || fn.name || "";
  const targetLength =
    hasOrig && typeof origFn.length === "number"
      ? origFn.length
      : typeof fallbackLength === "number"
        ? fallbackLength
        : fn.length;
  try {
    if (fn.name !== targetName) {
      Object.defineProperty(fn, "name", {
        value: targetName,
        writable: false,
        enumerable: false,
        configurable: true,
      });
    }
  } catch {
    // Ignore non-configurable name.
  }
  try {
    if (typeof targetLength === "number" && fn.length !== targetLength) {
      Object.defineProperty(fn, "length", {
        value: targetLength,
        writable: false,
        enumerable: false,
        configurable: true,
      });
    }
  } catch {
    // Ignore non-configurable length.
  }
  nativeFunctionStrings.set(fn, makeNativeFunctionString(targetName));
  return fn;
}

function isNodeEnv() {
  return (
    typeof process !== "undefined" &&
    Boolean(process.versions) &&
    typeof process.versions.node === "string"
  );
}

function loadWsClientModule(proxyBase) {
  if (
    typeof __wh_bundle_modules__ !== "undefined" &&
    __wh_bundle_modules__ &&
    __wh_bundle_modules__["ws-client.js"]
  ) {
    return Promise.resolve(__wh_bundle_modules__["ws-client.js"]);
  }
  const clean = cleanBase(proxyBase);
  const spec = clean ? `${clean}/ws-client.js` : "./ws-client.js";
  if (!wsClientModuleCache.has(spec)) {
    wsClientModuleCache.set(
      spec,
      Promise.resolve(import(spec)).catch((err) => {
        if (clean && isNodeEnv()) {
          return import("./ws-client.js").catch(() => {
            wsClientModuleCache.delete(spec);
            throw err;
          });
        }
        wsClientModuleCache.delete(spec);
        throw err;
      }),
    );
  }
  return wsClientModuleCache.get(spec);
}

function getJsRewriterModule() {
  if (
    typeof __wh_bundle_modules__ !== "undefined" &&
    __wh_bundle_modules__ &&
    __wh_bundle_modules__["js-rewriter.js"]
  ) {
    return __wh_bundle_modules__["js-rewriter.js"];
  }
  if (lazyLoadedJsRewriter) {
    return lazyLoadedJsRewriter;
  }
  if (!attemptedLazyLoad && typeof __wh_bundle_modules__ === "undefined") {
    attemptedLazyLoad = true;
    try {
      Promise.resolve(import("./js-rewriter.js"))
        .then((mod) => {
          if (mod) lazyLoadedJsRewriter = mod;
        })
        .catch(() => {});
    } catch {
      // Ignore in environments without dynamic import support.
    }
  }
  return null;
}

function cleanBase(rawBase) {
  return String(rawBase || "").trim().replace(/\/+$/, "");
}

function cleanPrefix(rawPrefix) {
  let p = String(rawPrefix || V2_PROXY_PREFIX).trim();
  if (!p.startsWith("/")) p = "/" + p;
  if (p.length > 1) p = p.replace(/\/+$/, "");
  return p;
}

function isLeftAloneScheme(url) {
  return /^(?:data|blob|mailto|about|tel|sms):/i.test(String(url || "").trim());
}

function isJavaScriptUrl(url) {
  return /^javascript:/i.test(String(url || "").trim());
}

function isBareModuleSpecifier(specifier) {
  const s = String(specifier || "").trim();
  if (!s) return false;
  if (
    s.startsWith("/") ||
    s.startsWith("./") ||
    s.startsWith("../") ||
    s === "." ||
    s === ".."
  ) {
    return false;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)) {
    return false;
  }
  return true;
}

function isHtmlWs(c) {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x0c;
}

function mapSrcsetUrls(srcset, mapper) {
  const input = String(srcset ?? "");
  let out = "";
  let i = 0;
  const n = input.length;
  while (i < n) {
    const sep = i;
    while (i < n && (isHtmlWs(input.charCodeAt(i)) || input[i] === ",")) i += 1;
    out += input.slice(sep, i);
    if (i >= n) break;

    const tokenStart = i;
    while (i < n && !isHtmlWs(input.charCodeAt(i))) i += 1;
    const tokenEnd = i;
    let urlEnd = tokenEnd;
    while (urlEnd > tokenStart && input[urlEnd - 1] === ",") urlEnd -= 1;
    const endedWithComma = urlEnd !== tokenEnd;
    const rawUrl = input.slice(tokenStart, urlEnd);
    out += mapper(rawUrl);

    if (endedWithComma) {
      i = urlEnd;
      continue;
    }
    const descStart = i;
    while (i < n && input[i] !== ",") i += 1;
    out += input.slice(descStart, i);
  }
  return out;
}

function makeSecurityError(global, message) {
  if (global && typeof global.DOMException === "function") {
    return new global.DOMException(message, "SecurityError");
  }
  if (typeof DOMException === "function") {
    return new DOMException(message, "SecurityError");
  }
  const err = new Error(message);
  err.name = "SecurityError";
  return err;
}

// --- RFC 6265 subset for synchronous document.cookie ---

function isIpv4(host) {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
  return host.split(".").every((p) => Number(p) <= 255);
}

function isIpAddress(host) {
  return host.includes(":") || isIpv4(host);
}

function canonicalHost(rawHost) {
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
  if (host.endsWith(".")) host = host.slice(0, -1);
  return host;
}

function domainMatches(reqHost, cookieDomain) {
  const host = canonicalHost(reqHost);
  const domain = canonicalHost(cookieDomain);
  if (!host || !domain) return false;
  if (host === domain) return true;
  if (isIpAddress(host) || host.length <= domain.length) return false;
  return host.endsWith("." + domain);
}

function defaultCookiePath(uriPath) {
  if (typeof uriPath !== "string" || !uriPath.startsWith("/")) return "/";
  const secondSlash = uriPath.indexOf("/", 1);
  if (secondSlash === -1) return "/";
  const lastSlash = uriPath.lastIndexOf("/");
  if (lastSlash <= 0) return "/";
  return uriPath.slice(0, lastSlash);
}

function pathMatches(reqPath, cookiePath) {
  const rp = typeof reqPath === "string" && reqPath.startsWith("/") ? reqPath : "/";
  const cp = typeof cookiePath === "string" && cookiePath ? cookiePath : "/";
  if (rp === cp) return true;
  if (rp.startsWith(cp)) {
    if (cp.endsWith("/")) return true;
    if (rp.charCodeAt(cp.length) === 47) return true;
  }
  return false;
}

function createMemoryCookieStore(getTargetUrl, nowFn) {
  const cookies = new Map();
  let seq = 0;
  let lastHeader = null;

  function keyFor(c) {
    return `${c.hostOnly ? "H" : "D"}\t${c.domain}\t${c.path}\t${c.name}`;
  }

  function pruneExpired(nowMs) {
    for (const [k, c] of cookies.entries()) {
      if (c.expiresAt !== null && c.expiresAt <= nowMs) {
        cookies.delete(k);
      }
    }
  }

  // A bare `name=value` seed (the service worker's Cookie-header snapshot) carries no
  // Domain/Path attributes, so it is stored as a host-only, path "/" placeholder marked
  // `seeded`. The placeholder is superseded by any real cookie of the same name (see
  // supersedeSeeded) so a refreshed cookie (e.g. X's rotating ct0 CSRF token) never
  // coexists with its stale seed in document.cookie.
  function supersedeSeeded(name, domain, hostOnly, path) {
    for (const [k, c] of cookies.entries()) {
      if (!c.seeded || c.name !== name || c.path !== path) continue;
      const covers = hostOnly ? c.domain === domain : domainMatches(c.domain, domain);
      if (covers) cookies.delete(k);
    }
  }

  function seedFromCookieString(cookieString, urlStr) {
    if (!cookieString || typeof cookieString !== "string") return;
    let parsedUrl;
    try {
      parsedUrl = new URL(urlStr);
    } catch {
      return;
    }
    const host = canonicalHost(parsedUrl.hostname);
    if (!host) return;
    const nowMs = nowFn();
    for (const rawPart of cookieString.split(";")) {
      const part = rawPart.trim();
      if (!part) continue;
      const eq = part.indexOf("=");
      if (eq <= 0) continue;
      const name = part.slice(0, eq).trim();
      const value = part.slice(eq + 1).trim();
      if (!name) continue;
      const entry = {
        name,
        value,
        domain: host,
        hostOnly: true,
        path: "/",
        expiresAt: null,
        secure: false,
        httpOnly: false,
        seeded: true,
        creationTime: nowMs,
        _order: ++seq,
      };
      // A fresh snapshot of the same name replaces any earlier snapshot or synced copy
      // that applies to this host at path "/", instead of living beside it.
      for (const [k, c] of cookies.entries()) {
        if (c.name !== name || c.path !== "/") continue;
        if (c.hostOnly ? c.domain === host : domainMatches(host, c.domain)) cookies.delete(k);
      }
      cookies.set(keyFor(entry), entry);
    }
  }

  function seed(initialCookies, urlStr) {
    if (!initialCookies) return;
    lastHeader = null;
    if (typeof initialCookies === "string") {
      seedFromCookieString(initialCookies, urlStr);
      return;
    }
    if (Array.isArray(initialCookies)) {
      for (const item of initialCookies) {
        if (typeof item === "string") {
          set(item, urlStr, { allowHttpOnly: false });
        } else if (item && typeof item === "object" && typeof item.name === "string") {
          if (item.httpOnly) continue;
          const entry = {
            name: item.name,
            value: String(item.value ?? ""),
            domain: canonicalHost(item.domain || new URL(urlStr).hostname),
            hostOnly: item.hostOnly !== false,
            path: typeof item.path === "string" && item.path.startsWith("/") ? item.path : "/",
            expiresAt: typeof item.expiresAt === "number" ? item.expiresAt : null,
            secure: Boolean(item.secure),
            httpOnly: false,
            creationTime: typeof item.creationTime === "number" ? item.creationTime : nowFn(),
            _order: ++seq,
          };
          if (entry.name && entry.domain) {
            cookies.set(keyFor(entry), entry);
          }
        }
      }
    }
  }

  function set(cookieHeaderLine, urlStr = getTargetUrl(), options = {}) {
    if (typeof cookieHeaderLine !== "string") return false;
    const line = cookieHeaderLine.trim();
    if (!line) return false;

    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return false;
    }
    const reqHost = canonicalHost(url.hostname);
    if (!reqHost) return false;
    const reqPath = url.pathname || "/";
    const reqSecure = url.protocol === "https:" || url.protocol === "wss:";
    const nowMs = nowFn();

    const parts = line.split(";");
    const nv = parts[0];
    const eqIdx = nv.indexOf("=");
    if (eqIdx <= 0) return false;
    const name = nv.slice(0, eqIdx).trim();
    const value = nv.slice(eqIdx + 1).trim();
    if (!name || /[\x00-\x1f\x7f]/.test(name) || /[\x00-\x1f\x7f]/.test(value)) {
      return false;
    }

    let domainAttr = "";
    let pathAttr = "";
    let expiresAt = null;
    let hasMaxAge = false;
    let secure = false;
    let httpOnly = false;

    for (let i = 1; i < parts.length; i += 1) {
      const rawAttr = parts[i].trim();
      if (!rawAttr) continue;
      const eq = rawAttr.indexOf("=");
      const attrName = (eq === -1 ? rawAttr : rawAttr.slice(0, eq)).trim().toLowerCase();
      const attrVal = eq === -1 ? "" : rawAttr.slice(eq + 1).trim();

      if (attrName === "domain") {
        if (attrVal) domainAttr = attrVal.startsWith(".") ? attrVal.slice(1) : attrVal;
      } else if (attrName === "path") {
        if (attrVal.startsWith("/")) pathAttr = attrVal;
      } else if (attrName === "max-age") {
        if (/^-?\d+$/.test(attrVal)) {
          const secs = Number(attrVal);
          hasMaxAge = true;
          expiresAt = secs <= 0 ? 0 : nowMs + secs * 1000;
        }
      } else if (attrName === "expires") {
        if (!hasMaxAge && attrVal) {
          const ms = Date.parse(attrVal);
          if (!Number.isNaN(ms)) expiresAt = ms;
        }
      } else if (attrName === "secure") {
        secure = true;
      } else if (attrName === "httponly") {
        httpOnly = true;
      }
    }

    if (httpOnly && !options.allowHttpOnly) {
      return false;
    }
    if (name.startsWith("__Secure-") && (!secure || !reqSecure)) {
      return false;
    }
    if (name.startsWith("__Host-") && (!secure || !reqSecure || domainAttr !== "" || pathAttr !== "/")) {
      return false;
    }

    let hostOnly = true;
    let domain = reqHost;
    if (domainAttr) {
      const canon = canonicalHost(domainAttr);
      if (!canon) return false;
      if (isIpAddress(canon) && canon !== reqHost) return false;
      if (!domainMatches(reqHost, canon)) return false;
      if (!canon.includes(".") && reqHost.includes(".")) return false;
      hostOnly = false;
      domain = canon;
    }

    const path = pathAttr || defaultCookiePath(reqPath);
    const entry = {
      name,
      value,
      domain,
      hostOnly,
      path,
      expiresAt,
      secure,
      httpOnly: false,
      creationTime: nowMs,
      _order: ++seq,
    };
    const key = keyFor(entry);
    lastHeader = null;
    supersedeSeeded(name, domain, hostOnly, path);
    if (expiresAt !== null && expiresAt <= nowMs) {
      cookies.delete(key);
      return true;
    }

    const existing = cookies.get(key);
    if (existing) {
      entry.creationTime = existing.creationTime;
      entry._order = existing._order;
    }
    cookies.set(key, entry);
    return true;
  }

  function getHeader(urlStr = getTargetUrl()) {
    const nowMs = nowFn();
    if (lastHeader && lastHeader.url === urlStr && nowMs < lastHeader.until) {
      return lastHeader.value;
    }
    pruneExpired(nowMs);
    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return "";
    }
    const reqHost = canonicalHost(url.hostname);
    if (!reqHost) return "";
    const reqPath = url.pathname || "/";
    const reqSecure = url.protocol === "https:" || url.protocol === "wss:";

    const matched = [];
    let until = Infinity;
    for (const c of cookies.values()) {
      if (c.expiresAt !== null && c.expiresAt < until) until = c.expiresAt;
      if (c.secure && !reqSecure) continue;
      if (c.hostOnly) {
        if (reqHost !== c.domain) continue;
      } else {
        if (!domainMatches(reqHost, c.domain)) continue;
      }
      if (!pathMatches(reqPath, c.path)) continue;
      matched.push(c);
    }

    matched.sort((a, b) => {
      if (b.path.length !== a.path.length) return b.path.length - a.path.length;
      if (a.creationTime !== b.creationTime) return a.creationTime - b.creationTime;
      return a._order - b._order;
    });

    const value = matched.map((c) => `${c.name}=${c.value}`).join("; ");
    lastHeader = typeof urlStr === "string" ? { url: urlStr, until, value } : null;
    return value;
  }

  return { seed, set, getHeader, _map: cookies };
}

// --- WormholeLocation ---

function freezeOriginList(origins) {
  const list = Array.isArray(origins) ? origins.slice() : [];
  Object.defineProperties(list, {
    item: {
      value(index) {
        return index >= 0 && index < this.length ? this[index] : null;
      },
      enumerable: false,
    },
    contains: {
      value(origin) {
        return this.includes(String(origin));
      },
      enumerable: false,
    },
  });
  return Object.freeze(list);
}

export class WormholeLocation {
  constructor(options = {}) {
    const initialTarget = String(options.targetUrl || "https://example.invalid/");
    this._url = new URL(initialTarget);
    this._proxyBase = cleanBase(options.proxyBase);
    this._proxyPrefix = cleanPrefix(options.proxyPrefix);
    this._token = String(options.token || "").trim();
    this._encodeTarget = Boolean(options.encodeTarget);
    this._realLoc = options.realLoc || REAL_LOC_FALLBACK;
    this._onNavigate = typeof options.onNavigate === "function" ? options.onNavigate : null;
    this._onBeforeNavigate =
      typeof options.onBeforeNavigate === "function" ? options.onBeforeNavigate : null;
    this._onStateUpdate = typeof options.onStateUpdate === "function" ? options.onStateUpdate : null;
    this._getAncestorOrigins =
      typeof options.getAncestorOrigins === "function" ? options.getAncestorOrigins : null;
    this._onSameDocumentHash =
      typeof options.onSameDocumentHash === "function" ? options.onSameDocumentHash : null;
    this._ancestorOrigins = freezeOriginList([]);
  }

  _setTargetUrl(newTargetUrl) {
    try {
      const parsed = new URL(String(newTargetUrl), this._url.href);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        this._url = parsed;
        if (this._onStateUpdate) this._onStateUpdate(this._url.href);
        return true;
      }
    } catch {
      // Ignore invalid URL updates.
    }
    return false;
  }

  _resolveToTarget(rawUrl) {
    const raw = String(rawUrl ?? "");
    if (isJavaScriptUrl(raw)) {
      return { kind: "javascript", url: raw };
    }
    if (this._proxyBase) {
      let candidate = raw;
      if (raw.startsWith("/")) {
        try {
          candidate = new URL(this._proxyBase).origin + raw;
        } catch {
          candidate = raw;
        }
      }
      const parsedProxy = parseV2ProxyUrl(candidate, this._proxyBase);
      if (parsedProxy.ok) {
        return { kind: "http", url: new URL(parsedProxy.target) };
      }
    }
    const next = new URL(raw, this._url.href);
    if (next.protocol !== "http:" && next.protocol !== "https:") {
      throw new TypeError(`Unsupported navigation scheme: ${next.protocol}`);
    }
    return { kind: "http", url: next };
  }

  _navigateToUrl(nextUrl, mode, options = {}) {
    if (this._onBeforeNavigate) {
      try {
        this._onBeforeNavigate(nextUrl.href, mode);
      } catch {
        // Ignore callback error.
      }
    }
    const prevHref = this._url.href;
    const isSameDocHash =
      Boolean(this._onSameDocumentHash) &&
      mode !== "reload" &&
      urlsMatchIgnoringFragment(nextUrl.href, prevHref) &&
      (Boolean(options.isHashChange) ||
        nextUrl.hash !== "" ||
        Boolean(options.hasHashSign));
    this._url = nextUrl;
    if (this._onStateUpdate) this._onStateUpdate(nextUrl.href);
    if (isSameDocHash) {
      this._onSameDocumentHash(nextUrl, prevHref, mode);
      return;
    }
    const proxyUrl = formatProxyUrl(
      this._proxyBase,
      this._proxyPrefix,
      this._token,
      nextUrl.href,
      this._encodeTarget,
      this._isPopupDocument(),
    );
    if (this._onNavigate) {
      this._onNavigate(proxyUrl, nextUrl.href, mode);
      return;
    }
    if (mode === "replace" && this._realLoc && typeof this._realLoc.replace === "function") {
      this._realLoc.replace(proxyUrl);
      return;
    }
    if (this._realLoc && typeof this._realLoc.assign === "function") {
      this._realLoc.assign(proxyUrl);
      return;
    }
    if (this._realLoc && "href" in this._realLoc) {
      this._realLoc.href = proxyUrl;
    }
  }

  assign(url) {
    const raw = String(url ?? "");
    const resolved = this._resolveToTarget(raw);
    if (resolved.kind === "javascript") return;
    this._navigateToUrl(resolved.url, "assign", { hasHashSign: raw.includes("#") });
  }

  replace(url) {
    const raw = String(url ?? "");
    const resolved = this._resolveToTarget(raw);
    if (resolved.kind === "javascript") return;
    this._navigateToUrl(resolved.url, "replace", { hasHashSign: raw.includes("#") });
  }

  _isPopupDocument() {
    try {
      const href = this._realLoc && typeof this._realLoc.href === "string" ? this._realLoc.href : "";
      if (!href) return false;
      const parsed = parseV2ProxyUrl(href, this._proxyBase);
      return Boolean(parsed.ok && parsed.popupNav);
    } catch {
      return false;
    }
  }

  reload(forceReload) {
    const proxyUrl = formatProxyUrl(
      this._proxyBase,
      this._proxyPrefix,
      this._token,
      this._url.href,
      this._encodeTarget,
      this._isPopupDocument(),
    );
    if (this._onNavigate) {
      this._onNavigate(proxyUrl, this._url.href, "reload");
      return;
    }
    if (this._realLoc && typeof this._realLoc.reload === "function") {
      this._realLoc.reload(forceReload);
    }
  }

  get href() {
    return this._url.href;
  }
  set href(val) {
    this.assign(val);
  }

  get origin() {
    return this._url.origin;
  }

  get protocol() {
    return this._url.protocol;
  }
  set protocol(val) {
    const next = new URL(this._url.href);
    next.protocol = String(val);
    if (next.protocol === "http:" || next.protocol === "https:") {
      this._navigateToUrl(next, "assign");
    }
  }

  get host() {
    return this._url.host;
  }
  set host(val) {
    const next = new URL(this._url.href);
    next.host = String(val);
    this._navigateToUrl(next, "assign");
  }

  get hostname() {
    return this._url.hostname;
  }
  set hostname(val) {
    const next = new URL(this._url.href);
    next.hostname = String(val);
    this._navigateToUrl(next, "assign");
  }

  get port() {
    return this._url.port;
  }
  set port(val) {
    const next = new URL(this._url.href);
    next.port = String(val);
    this._navigateToUrl(next, "assign");
  }

  get pathname() {
    return this._url.pathname;
  }
  set pathname(val) {
    const next = new URL(this._url.href);
    next.pathname = String(val);
    this._navigateToUrl(next, "assign");
  }

  get search() {
    return this._url.search;
  }
  set search(val) {
    const next = new URL(this._url.href);
    next.search = String(val);
    this._navigateToUrl(next, "assign");
  }

  get hash() {
    return this._url.hash;
  }
  set hash(val) {
    const next = new URL(this._url.href);
    next.hash = String(val);
    this._navigateToUrl(next, "assign", { isHashChange: true });
  }

  get ancestorOrigins() {
    return this._getAncestorOrigins ? this._getAncestorOrigins() : this._ancestorOrigins;
  }

  toString() {
    return this._url.href;
  }

  valueOf() {
    return this;
  }

  [Symbol.toPrimitive](hint) {
    if (hint === "number") return NaN;
    return this._url.href;
  }
}

// --- URL helpers & runtime factory ---

const POPUP_META = Symbol.for("wormhole.popupMeta");
const RAW_FRAME_ELEMENT_FN = Symbol.for("wormhole.rawFrameElement");

function getWindowPopupMeta(win) {
  if (!win || (typeof win !== "object" && typeof win !== "function")) return null;
  try {
    const rawGetter = win[RAW_FRAME_ELEMENT_FN];
    const fe = typeof rawGetter === "function" ? rawGetter() : win.frameElement;
    if (fe && typeof fe === "object" && fe[POPUP_META]) {
      return fe[POPUP_META];
    }
  } catch {
    return null;
  }
  return null;
}

function urlsMatchIgnoringFragment(a, b) {
  if (!a || !b) return false;
  try {
    const ua = new URL(a);
    const ub = new URL(b);
    ua.hash = "";
    ub.hash = "";
    return ua.href === ub.href;
  } catch {
    return String(a).split("#")[0] === String(b).split("#")[0];
  }
}

function inferConfigFromGlobal(globalObj, rawConfig = {}) {
  const cfg = rawConfig && typeof rawConfig === "object" ? rawConfig : {};
  const realLoc = cfg.realLoc || (globalObj && globalObj.location) || REAL_LOC_FALLBACK;
  let inferred = { ok: false };
  if (realLoc && typeof realLoc.href === "string") {
    inferred = parseV2ProxyUrl(realLoc.href, cfg.proxyBase || "");
  }

  const proxyBase = cleanBase(cfg.proxyBase || (inferred.ok ? inferred.proxyBase : ""));
  const proxyPrefix = cleanPrefix(cfg.proxyPrefix || V2_PROXY_PREFIX);
  const token = String(cfg.token || (inferred.ok ? inferred.token : "") || "").trim();
  const encodeTarget =
    cfg.encodeTarget !== undefined
      ? Boolean(cfg.encodeTarget)
      : inferred.ok
        ? Boolean(inferred.encodeTarget)
        : false;
  let documentUrl = String(
    cfg.documentUrl ||
      cfg.targetUrl ||
      cfg.url ||
      (inferred.ok ? inferred.target : "") ||
      "https://example.invalid/",
  );
  if (!documentUrl.includes("#")) {
    const rawHash =
      realLoc && typeof realLoc.hash === "string" && realLoc.hash.startsWith("#")
        ? realLoc.hash
        : inferred.ok && inferred.fragment
          ? inferred.fragment
          : "";
    if (
      rawHash &&
      rawHash.length > 1 &&
      (!inferred.ok || urlsMatchIgnoringFragment(inferred.targetWithoutFragment, documentUrl))
    ) {
      documentUrl += rawHash;
    }
  }
  const baseUrl = String(cfg.baseUrl || documentUrl);

  return {
    ...cfg,
    realLoc,
    proxyBase,
    proxyPrefix,
    token,
    encodeTarget,
    documentUrl,
    baseUrl,
    runtimeName: String(cfg.runtimeName || DEFAULT_RUNTIME_NAME),
  };
}

export function createWormholeRuntime(rawConfig = {}) {
  const globalObj = rawConfig.global || (typeof globalThis !== "undefined" ? globalThis : {});
  const cfg = inferConfigFromGlobal(globalObj, rawConfig);
  const nowFn = typeof cfg.now === "function" ? cfg.now : () => Date.now();
  const runtimeName = cfg.runtimeName;

  let currentTargetUrl = cfg.documentUrl;
  let currentBaseUrl = cfg.baseUrl;
  const parsedDocBase = parseDocumentBase(currentBaseUrl);
  if (parsedDocBase) {
    currentBaseUrl = parsedDocBase.href;
  }

  function getAncestorOrigins() {
    const list = [];
    let cur = globalObj;
    const seen = new Set();
    if (cur) seen.add(cur);
    while (cur) {
      if (getWindowPopupMeta(cur)) {
        break;
      }
      let p = null;
      try {
        p = cur.parent;
      } catch {
        break;
      }
      if (!p || p === cur || seen.has(p) || !isProxiedWormholeWindow(p)) {
        break;
      }
      seen.add(p);
      const rt = getRuntimeForWindow(p);
      if (rt && rt.location && typeof rt.location.origin === "string") {
        list.push(rt.location.origin);
      } else {
        try {
          const href = p.location && typeof p.location.href === "string" ? p.location.href : "";
          const parsed = href ? parseV2ProxyUrl(href, cfg.proxyBase) : { ok: false };
          if (parsed.ok) {
            list.push(new URL(parsed.targetWithoutFragment).origin);
          }
        } catch {
          // Ignore unreadable ancestor location.
        }
      }
      cur = p;
    }
    return freezeOriginList(list);
  }

  const virtualLocation = new WormholeLocation({
    targetUrl: currentTargetUrl,
    proxyBase: cfg.proxyBase,
    proxyPrefix: cfg.proxyPrefix,
    token: cfg.token,
    encodeTarget: cfg.encodeTarget,
    realLoc: cfg.realLoc,
    onNavigate: cfg.onNavigate,
    onBeforeNavigate: (nextHref, mode) => {
      if (typeof cfg.onBeforeNavigate === "function") {
        cfg.onBeforeNavigate(nextHref, mode);
      }
    },
    getAncestorOrigins,
    onStateUpdate(nextHref) {
      currentTargetUrl = nextHref;
      currentBaseUrl = nextHref.split("#")[0];
    },
  });

  // Capture the browser's live base before installing our virtual baseURI.
  // In the common no-<base> case this avoids walking every node on each write.
  const nativeBase = globalObj.Node?.prototype &&
    Object.getOwnPropertyDescriptor(globalObj.Node.prototype, "baseURI")?.get;
  function getActiveBaseUrl() {
    if (globalObj && globalObj.document && typeof globalObj.document.querySelector === "function") {
      try {
        if (nativeBase && nativeBase.call(globalObj.document) === cfg.realLoc.href) {
          return currentBaseUrl || currentTargetUrl;
        }
        const baseEl = globalObj.document.querySelector("base[href]");
        if (baseEl) {
          const href = baseEl.href;
          if (href && /^https?:/i.test(href)) {
            return href.split("#")[0];
          }
        }
      } catch {
        // Ignore querySelector errors in partial mocks.
      }
    }
    return currentBaseUrl || currentTargetUrl;
  }

  function getProxyOrigin() {
    if (cfg.proxyBase) {
      try {
        return new URL(cfg.proxyBase).origin;
      } catch {
        // Ignore invalid proxyBase.
      }
    }
    if (cfg.realLoc && typeof cfg.realLoc.origin === "string" && cfg.realLoc.origin !== "null") {
      return cfg.realLoc.origin;
    }
    return "";
  }

  const proxyOrigin = getProxyOrigin();
  const proxyStem = cfg.proxyBase + cfg.proxyPrefix + "/" + encodeURIComponent(cfg.token) + "/";
  function parseProxyCandidate(rawUrl) {
    // URL parsing can normalize backslashes, dot segments and ASCII whitespace.
    // Ordinary relative references need neither an origin lookup nor a thrown URL error.
    if (!rawUrl.includes("frame") && !/[\t\n\r]/.test(rawUrl)) return null;
    const candidate = rawUrl.startsWith("/") ? proxyOrigin + rawUrl : rawUrl;
    return parseV2ProxyUrl(candidate, cfg.proxyBase);
  }

  function unwrapUrl(rawUrl, options = {}) {
    if (typeof rawUrl !== "string" || !rawUrl) return rawUrl;
    const parsed = parseProxyCandidate(rawUrl);
    if (!parsed?.ok) return rawUrl;
    return options.stripFragment ? parsed.targetWithoutFragment : parsed.target;
  }

  function toProxyUrl(rawUrl, baseOverride) {
    const str = String(rawUrl ?? "");
    const trimmed = str.trim();
    if (!trimmed) {
      const base = baseOverride || getActiveBaseUrl();
      return formatProxyUrl(cfg.proxyBase, cfg.proxyPrefix, cfg.token, base, cfg.encodeTarget);
    }
    if (isLeftAloneScheme(trimmed) || isJavaScriptUrl(trimmed) || trimmed.startsWith("#")) {
      return str;
    }

    // Already proxied? Avoid double-wrapping.
    const already = parseProxyCandidate(trimmed);
    if (already?.ok) {
      return formatProxyUrl(
        cfg.proxyBase,
        cfg.proxyPrefix,
        cfg.token,
        already.target,
        cfg.encodeTarget,
        already.popupNav,
      );
    }

    const base = baseOverride || getActiveBaseUrl();
    // Ordinary relative paths need one native resolution. Keep unusual syntax,
    // authority changes and nested proxy URLs on the general rewriter path.
    if (!trimmed.startsWith("//") && /^[a-z0-9._~/-]+$/i.test(trimmed)) {
      try {
        const target = new URL(trimmed, base);
        if ((target.protocol === "http:" || target.protocol === "https:") && target.origin !== proxyOrigin) {
          return formatResolvedTarget(proxyStem, target.href, cfg.encodeTarget);
        }
      } catch {
        // Fall through for malformed or nonstandard bases.
      }
    }
    const resolved = resolveReference(trimmed, base);
    if (!resolved) return str;
    return formatProxyUrl(cfg.proxyBase, cfg.proxyPrefix, cfg.token, resolved, cfg.encodeTarget);
  }

  function resolveJsRewriter() {
    if (typeof cfg.rewriteJs === "function") {
      return {
        rewriteJs: cfg.rewriteJs,
        rewriteImportMap:
          typeof cfg.rewriteImportMap === "function" ? cfg.rewriteImportMap : null,
      };
    }
    const mod = getJsRewriterModule();
    if (mod && typeof mod.rewriteJs === "function") {
      return {
        rewriteJs: mod.rewriteJs,
        rewriteImportMap:
          typeof cfg.rewriteImportMap === "function"
            ? cfg.rewriteImportMap
            : typeof mod.rewriteImportMap === "function"
              ? mod.rewriteImportMap
              : null,
      };
    }
    return { rewriteJs: null, rewriteImportMap: null };
  }

  function rewriteJsCode(code, opts = {}) {
    if (typeof code !== "string") return code;
    const { rewriteJs } = resolveJsRewriter();
    if (!rewriteJs) return code;
    return rewriteJs(code, {
      runtimeName,
      documentUrl: currentTargetUrl,
      baseUrl: opts.baseUrl || getActiveBaseUrl(),
      proxyBase: cfg.proxyBase,
      proxyPrefix: cfg.proxyPrefix,
      token: cfg.token,
      encodeTarget: cfg.encodeTarget,
      isModule: Boolean(opts.isModule ?? cfg.isModule),
      inlineEvent: Boolean(opts.inlineEvent),
    });
  }

  function rewriteImportMapJson(jsonText, opts = {}) {
    if (typeof jsonText !== "string") return jsonText;
    const { rewriteImportMap } = resolveJsRewriter();
    if (!rewriteImportMap) return jsonText;
    return rewriteImportMap(jsonText, {
      documentUrl: currentTargetUrl,
      baseUrl: opts.baseUrl || getActiveBaseUrl(),
      proxyBase: cfg.proxyBase,
      proxyPrefix: cfg.proxyPrefix,
      token: cfg.token,
      encodeTarget: cfg.encodeTarget,
    });
  }

  function encodeSafeConfigJson(configObj) {
    return JSON.stringify(configObj)
      .replace(/<\//g, "<\\/")
      .replace(/\u2028/g, "\\u2028")
      .replace(/\u2029/g, "\\u2029");
  }

  function escapeBootstrapAttr(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function buildChildBootstrapHtml() {
    if (!cfg.proxyBase || !cfg.token) return "";
    const payload = {
      proxyBase: cfg.proxyBase,
      proxyPrefix: cfg.proxyPrefix,
      token: cfg.token,
      encodeTarget: cfg.encodeTarget,
      documentUrl: currentTargetUrl,
      baseUrl: getActiveBaseUrl(),
      cookies: getCookieString(),
    };
    if (cfg.remoteChromium) {
      payload.remoteChromium = cfg.remoteChromium;
    }
    const safeJson = encodeSafeConfigJson(payload);
    const escBase = escapeBootstrapAttr(cfg.proxyBase);
    return (
      `<script data-wormhole-config="1">window.__wormholeConfig=${safeJson};</script>` +
      `<script data-wormhole-runtime="1" src="${escBase}/frame/v2-runtime.js"></script>`
    );
  }

  function rewriteHtmlFragment(html, opts = {}) {
    const text = String(html ?? "");
    if (!opts.bootstrap && !text.includes("<")) return text;
    const base = opts.baseUrl || getActiveBaseUrl();
    const { rewriteJs, rewriteImportMap } = resolveJsRewriter();
    const bootstrapHtml = opts.bootstrap ? buildChildBootstrapHtml() : "";
    return rewriteHtml(text, base, {
      proxyBase: cfg.proxyBase,
      proxyPrefix: cfg.proxyPrefix,
      token: cfg.token,
      encodeTarget: cfg.encodeTarget,
      xml: Boolean(opts.xml),
      bootstrapHtml,
      rewriteScript: rewriteJs
        ? (scriptCode, meta) =>
            rewriteJs(scriptCode, {
              runtimeName,
              documentUrl: meta.documentUrl || currentTargetUrl,
              baseUrl: meta.baseUrl || base,
              proxyBase: cfg.proxyBase,
              proxyPrefix: cfg.proxyPrefix,
              token: cfg.token,
              encodeTarget: cfg.encodeTarget,
              isModule: Boolean(meta.isModule),
              inlineEvent: Boolean(meta.inlineEvent),
            })
        : null,
      rewriteImportMap: rewriteImportMap || null,
    });
  }

  function rewriteCssText(css, opts = {}) {
    const text = String(css ?? "");
    if (!/url|@|\\/i.test(text)) return text;
    return rewriteCss(text, opts.baseUrl || getActiveBaseUrl(), {
      proxyBase: cfg.proxyBase,
      proxyPrefix: cfg.proxyPrefix,
      token: cfg.token,
      encodeTarget: cfg.encodeTarget,
    });
  }

  function rewriteAttrUrlOrJs(rawVal) {
    const str = String(rawVal ?? "");
    if (isJavaScriptUrl(str)) {
      const body = str.slice("javascript:".length);
      if (!body.trim()) return str;
      const rewritten = rewriteJsCode(body, { inlineEvent: true });
      return "javascript:" + rewritten;
    }
    return toProxyUrl(str);
  }

  // --- Window / frame isolation helpers ---

  function isProxiedWormholeWindow(win) {
    if (!win) return false;
    if (win === globalObj) return true;
    try {
      if (win.__wormholeRuntime) return true;
      const loc = win.location;
      if (loc && typeof loc.href === "string") {
        const parsed = parseV2ProxyUrl(loc.href, cfg.proxyBase);
        if (parsed.ok) return true;
      }
      if (loc && typeof loc.pathname === "string" && loc.pathname.includes(cfg.proxyPrefix + "/")) {
        return true;
      }
    } catch {
      // Cross-origin access throws SecurityError -> definitely not a same-origin proxied window.
      return false;
    }
    return false;
  }

  function isWindowLike(obj) {
    if (!obj || typeof obj !== "object") return false;
    if (obj === globalObj) return true;
    if (typeof globalObj.Window === "function" && obj instanceof globalObj.Window) return true;
    try {
      if (obj.window === obj || obj.self === obj) return true;
      if (obj.__wormholeRuntime) return true;
    } catch {
      return true;
    }
    return false;
  }

  function isLocationTarget(obj) {
    if (!obj) return false;
    if (obj === cfg.realLoc || obj === virtualLocation) return true;
    if (typeof globalObj.Location === "function" && obj instanceof globalObj.Location) return true;
    return false;
  }

  function getRuntimeForWindow(obj) {
    if (!obj) return null;
    if (obj === globalObj || obj === globalObj.document) return runtime;
    try {
      if (obj.__wormholeRuntime && obj.__wormholeRuntime.location) {
        return obj.__wormholeRuntime;
      }
      if (
        obj.defaultView &&
        obj.defaultView !== obj &&
        obj.defaultView.__wormholeRuntime &&
        obj.defaultView.__wormholeRuntime.location
      ) {
        return obj.defaultView.__wormholeRuntime;
      }
    } catch {
      return null;
    }
    return null;
  }

  // --- Trap methods matching js-rewriter.js contract ---

  function checkLoc(val) {
    if (isLocationTarget(val)) return virtualLocation;
    return val;
  }

  function getLoc(obj) {
    if (obj === null || obj === undefined) {
      return obj.location;
    }
    const rt = getRuntimeForWindow(obj);
    if (rt) return rt.location;
    const val = obj.location;
    if (isLocationTarget(val)) return virtualLocation;
    return val;
  }

  function getLocOpt(obj) {
    if (obj === null || obj === undefined) return undefined;
    return getLoc(obj);
  }

  function setLoc(obj, val) {
    if (arguments.length === 1) {
      virtualLocation.href = obj;
      return obj;
    }
    if (obj === null || obj === undefined) {
      obj.location = val;
      return val;
    }
    const rt = getRuntimeForWindow(obj);
    if (rt) {
      rt.location.href = val;
      return val;
    }
    if (isLocationTarget(obj)) {
      virtualLocation.href = val;
      return val;
    }
    obj.location = val;
    return val;
  }

  function addLoc(obj, val) {
    if (arguments.length === 1) {
      const next = String(virtualLocation.href) + String(obj);
      virtualLocation.href = next;
      return next;
    }
    if (obj === null || obj === undefined) {
      return (obj.location += val);
    }
    const rt = getRuntimeForWindow(obj);
    if (rt) {
      const next = String(rt.location.href) + String(val);
      rt.location.href = next;
      return next;
    }
    if (isLocationTarget(obj)) {
      const next = String(virtualLocation.href) + String(val);
      virtualLocation.href = next;
      return next;
    }
    return (obj.location += val);
  }

  function setLocHref(target, val) {
    if (arguments.length === 1) {
      virtualLocation.href = target;
      return target;
    }
    if (isLocationTarget(target)) {
      virtualLocation.href = val;
      return val;
    }
    const rt = getRuntimeForWindow(target);
    if (rt) {
      rt.location.href = val;
      return val;
    }
    target.href = val;
    return val;
  }

  function addLocHref(target, val) {
    if (arguments.length === 1) {
      const next = String(virtualLocation.href) + String(target);
      virtualLocation.href = next;
      return next;
    }
    if (isLocationTarget(target)) {
      const next = String(virtualLocation.href) + String(val);
      virtualLocation.href = next;
      return next;
    }
    const rt = getRuntimeForWindow(target);
    if (rt) {
      const next = String(rt.location.href) + String(val);
      rt.location.href = next;
      return next;
    }
    return (target.href += val);
  }

  let wrapCrossWindowFn = (w) => w;

  function wrapLoc(obj) {
    if (obj === null || obj === undefined || (typeof obj !== "object" && typeof obj !== "function")) {
      return obj;
    }
    if (isLocationTarget(obj)) {
      return virtualLocation;
    }
    const rt = getRuntimeForWindow(obj);
    if (!rt && !isWindowLike(obj)) {
      return obj;
    }
    if (obj !== globalObj && isWindowLike(obj)) {
      const wrapped = wrapCrossWindowFn(obj);
      if (wrapped !== obj) {
        return wrapped;
      }
    }
    return new Proxy(obj, {
      get(target, prop) {
        if (prop === "location") {
          return rt ? rt.location : getLoc(target);
        }
        if (prop === "top") {
          return checkTop(target.top);
        }
        if (prop === "parent") {
          return checkParent(target.parent);
        }
        const value = Reflect.get(target, prop, target);
        if (typeof value === "function") {
          if (target === globalObj.document) {
            return value.bind(target);
          }
          if (
            isWindowLike(target) &&
            prop !== "eval" &&
            !Object.prototype.hasOwnProperty.call(value, "prototype") &&
            Object.keys(value).length === 0
          ) {
            return value.bind(target);
          }
        }
        return value;
      },
      set(target, prop, value) {
        if (prop === "location") {
          setLoc(target, value);
          return true;
        }
        return Reflect.set(target, prop, value, target);
      },
    });
  }

  function resolveSandboxedTop(val) {
    if (getWindowPopupMeta(globalObj)) return globalObj;
    let cur = globalObj;
    const seen = new Set();
    while (cur && !seen.has(cur)) {
      if (getWindowPopupMeta(cur)) break;
      seen.add(cur);
      let p = null;
      try {
        p = cur.parent;
      } catch {
        break;
      }
      if (!p || p === cur || !isProxiedWormholeWindow(p)) {
        break;
      }
      cur = p;
    }
    if (cur && cur !== globalObj) return cur;
    if (cur === globalObj && isProxiedWormholeWindow(val) && !getWindowPopupMeta(globalObj)) {
      // Only honor val when we didn't hit a popup boundary on our ancestor chain.
      return cur;
    }
    return cur || globalObj;
  }

  function checkTop(val) {
    if (arguments.length === 0) {
      if (getWindowPopupMeta(globalObj)) return globalObj;
      return wrapCrossWindowFn(resolveSandboxedTop(globalObj.top));
    }
    let isRealTop = false;
    try {
      isRealTop = val === globalObj.top;
    } catch {
      isRealTop = false;
    }
    if (!isRealTop && !isWindowLike(val)) {
      return val;
    }
    if (getWindowPopupMeta(globalObj)) {
      return globalObj;
    }
    if (isRealTop) {
      return wrapCrossWindowFn(resolveSandboxedTop(val));
    }
    return wrapCrossWindowFn(isProxiedWormholeWindow(val) ? val : globalObj);
  }

  function getTop(obj) {
    if (obj === null || obj === undefined) {
      return obj.top;
    }
    const v = obj.top;
    if (isWindowLike(obj)) {
      return checkTop(v);
    }
    return v;
  }

  function getTopOpt(obj) {
    if (obj === null || obj === undefined) return undefined;
    return getTop(obj);
  }

  function checkParent(val) {
    if (arguments.length === 0) {
      if (getWindowPopupMeta(globalObj)) return globalObj;
      const p = globalObj.parent;
      return isProxiedWormholeWindow(p) ? wrapCrossWindowFn(p) : globalObj;
    }
    let isRealParent = false;
    try {
      isRealParent = val === globalObj.parent;
    } catch {
      isRealParent = false;
    }
    if (!isRealParent && !isWindowLike(val)) {
      return val;
    }
    if (getWindowPopupMeta(globalObj)) {
      return globalObj;
    }
    return isProxiedWormholeWindow(val) ? wrapCrossWindowFn(val) : globalObj;
  }

  function getParent(obj) {
    if (obj === null || obj === undefined) {
      return obj.parent;
    }
    const v = obj.parent;
    if (isWindowLike(obj)) {
      return checkParent(v);
    }
    return v;
  }

  function getParentOpt(obj) {
    if (obj === null || obj === undefined) return undefined;
    return getParent(obj);
  }

  function toPropertyKey(prop) {
    if (typeof prop === "string" || typeof prop === "symbol") return prop;
    if (typeof prop !== "object" || prop === null) {
      if (typeof prop !== "function") return String(prop);
    }
    return Reflect.ownKeys({ [prop]: 1 })[0];
  }

  function resolvePropKey(prop) {
    if (typeof prop === "string") return prop;
    if (typeof prop !== "object" && typeof prop !== "function") return prop;
    if (prop === null) return prop;
    return toPropertyKey(prop);
  }

  const EVAL_MAP_KEY = Symbol.for("wormhole.v2.evalMap");
  let evalMapHost = globalObj;
  try {
    let cur = globalObj;
    for (let depth = 0; depth < 16 && cur && cur.parent && cur.parent !== cur; depth += 1) {
      const p = cur.parent;
      // Access a property to verify same-origin before walking up.
      if (p[EVAL_MAP_KEY] || p.__wormholeRuntime) {
        evalMapHost = p;
      }
      cur = p;
    }
  } catch {
    // Cross-origin parent boundary: stay at highest reachable same-origin host.
  }
  const evalMap =
    (evalMapHost && evalMapHost[EVAL_MAP_KEY]) ||
    new WeakMap();
  if (evalMapHost && !evalMapHost[EVAL_MAP_KEY]) {
    try {
      Object.defineProperty(evalMapHost, EVAL_MAP_KEY, {
        value: evalMap,
        configurable: true,
        enumerable: false,
        writable: false,
      });
    } catch {
      // Ignore.
    }
  }
  const origGlobalEval = globalObj && typeof globalObj.eval === "function" ? globalObj.eval : null;
  const wrappedIndirectEval = origGlobalEval
    ? {
        eval(code) {
          if (typeof code === "string" || isTrustedScriptFor(globalObj, code)) {
            return origGlobalEval.call(globalObj, rewriteEval(code, getActiveBaseUrl(), false));
          }
          return origGlobalEval.call(globalObj, code);
        },
      }.eval
    : null;
  if (wrappedIndirectEval && origGlobalEval) {
    maskNativeFn(wrappedIndirectEval, origGlobalEval, "eval", 1);
    evalMap.set(origGlobalEval, wrappedIndirectEval);
  }

  function checkEval(val) {
    if (typeof val !== "function") return val;
    const mapped = evalMap.get(val);
    if (mapped) return mapped;
    return origGlobalEval && val === origGlobalEval ? wrappedIndirectEval : val;
  }

  function checkEvalOn(obj, val) {
    if (typeof val !== "function") return val;
    const targetRt = getRuntimeForWindow(obj);
    if (targetRt && targetRt._origEval === val && typeof targetRt._indirectEval === "function") {
      return targetRt._indirectEval;
    }
    return checkEval(val);
  }

  function getProp(obj, prop) {
    if (obj === null || obj === undefined) {
      return obj[prop];
    }
    const key = resolvePropKey(prop);
    if (key === "location") return getLoc(obj);
    if (key === "top") return getTop(obj);
    if (key === "parent") return getParent(obj);
    if (key === "eval") {
      return checkEvalOn(obj, obj.eval);
    }
    return obj[key];
  }

  function getPropOpt(obj, prop) {
    if (obj === null || obj === undefined) return undefined;
    return getProp(obj, prop);
  }

  function setProp(obj, prop, val) {
    if (obj === null || obj === undefined) {
      return (obj[prop] = val);
    }
    const key = resolvePropKey(prop);
    if (key === "location") return setLoc(obj, val);
    return (obj[key] = val);
  }

  function addProp(obj, prop, val) {
    if (obj === null || obj === undefined) {
      return (obj[prop] += val);
    }
    const key = resolvePropKey(prop);
    if (key === "location") return addLoc(obj, val);
    return (obj[key] += val);
  }

  function callProp(obj, prop, ...args) {
    const fn = getProp(obj, prop);
    return Reflect.apply(fn, obj, args);
  }

  function callPropOpt(obj, prop, ...args) {
    if (obj === null || obj === undefined) return undefined;
    const fn = getProp(obj, prop);
    return Reflect.apply(fn, obj, args);
  }

  function callPropMaybe(obj, prop, ...args) {
    const fn = getProp(obj, prop);
    if (fn === null || fn === undefined) return undefined;
    return Reflect.apply(fn, obj, args);
  }

  function callPropOptMaybe(obj, prop, ...args) {
    if (obj === null || obj === undefined) return undefined;
    const fn = getProp(obj, prop);
    if (fn === null || fn === undefined) return undefined;
    return Reflect.apply(fn, obj, args);
  }

  function optGet(obj) {
    if (obj === null || obj === undefined) return undefined;
    return function (prop) {
      return getProp(obj, prop);
    };
  }

  function optCall(obj) {
    if (obj === null || obj === undefined) return undefined;
    return function (prop, ...args) {
      const fn = getProp(obj, prop);
      return Reflect.apply(fn, obj, args);
    };
  }

  function callPropMaybeFn(obj, prop) {
    const fn = getProp(obj, prop);
    if (fn === null || fn === undefined) return undefined;
    return function (...args) {
      return Reflect.apply(fn, obj, args);
    };
  }

  function optCallMaybe(obj) {
    if (obj === null || obj === undefined) return undefined;
    return function (prop) {
      const fn = getProp(obj, prop);
      if (fn === null || fn === undefined) return undefined;
      return function (...args) {
        return Reflect.apply(fn, obj, args);
      };
    };
  }

  function isWormholeEngineAsset(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl) return false;
    if (!/^(?:https?:)?\//i.test(rawUrl)) return false;
    const parsed = parseProxyCandidate(rawUrl);
    if (parsed && parsed.ok) return false;
    let u;
    try {
      u = new URL(rawUrl, proxyOrigin || "https://wormhole.invalid");
    } catch {
      return false;
    }
    if (proxyOrigin && /^https?:/i.test(rawUrl) && u.origin !== proxyOrigin) {
      return false;
    }
    const p = u.pathname || "";
    return (
      p.endsWith("/frame/v2-runtime.js") ||
      p.endsWith("/frame/sw.js") ||
      p.endsWith("/rewriter-wasm.js") ||
      p.endsWith("/ws-client.js") ||
      p.endsWith(".wasm")
    );
  }

  function importUrl(specifier, baseUrl) {
    const s = String(specifier ?? "");
    const trimmed = s.trim();
    if (!trimmed || isLeftAloneScheme(trimmed) || isBareModuleSpecifier(trimmed)) {
      return s;
    }
    return toProxyUrl(trimmed, baseUrl || getActiveBaseUrl());
  }

  function metaUrl(rawMetaUrl) {
    if (typeof rawMetaUrl !== "string" || !rawMetaUrl) {
      return currentTargetUrl;
    }
    return unwrapUrl(rawMetaUrl);
  }

  function metaResolve(metaObj, specifier, baseUrl) {
    if (typeof metaObj === "string") {
      // Fallback if called as metaResolve(specifier, baseUrl)
      const base = typeof specifier === "string" && specifier ? specifier : getActiveBaseUrl();
      return new URL(metaObj, base).href;
    }
    const spec = String(specifier ?? "");
    const unwrappedMeta =
      metaObj && typeof metaObj.url === "string"
        ? metaUrl(metaObj.url)
        : baseUrl || getActiveBaseUrl();
    if (metaObj && typeof metaObj.resolve === "function") {
      try {
        const resolved = metaObj.resolve(spec);
        return unwrapUrl(resolved);
      } catch (err) {
        if (!isBareModuleSpecifier(spec)) {
          return new URL(spec, unwrappedMeta).href;
        }
        throw err;
      }
    }
    return new URL(spec, unwrappedMeta).href;
  }

  function rewriteEval(code, baseUrl, isModule) {
    const targetBase = baseUrl || getActiveBaseUrl();
    if (typeof code === "string") {
      return rewriteJsCode(code, {
        baseUrl: targetBase,
        isModule: Boolean(isModule),
      });
    }
    if (isTrustedScriptFor(globalObj, code)) {
      const raw = String(code);
      const rewritten = rewriteJsCode(raw, {
        baseUrl: targetBase,
        isModule: Boolean(isModule),
      });
      return rewritten === raw ? code : toTrustedScriptFor(globalObj, rewritten);
    }
    return code;
  }

  // --- Synchronous cookie store ---

  const cookieStore = createMemoryCookieStore(() => currentTargetUrl, nowFn);
  cookieStore.seed(cfg.cookies, currentTargetUrl);

  const swContainer =
    cfg.serviceWorkerContainer ||
    (globalObj && globalObj.navigator ? globalObj.navigator.serviceWorker : null);
  const origSwCtrlDesc = swContainer ? getPropDescriptor(swContainer, "controller") : null;

  function getRealSwController() {
    if (!swContainer) return null;
    try {
      if (origSwCtrlDesc && origSwCtrlDesc.desc) {
        if (typeof origSwCtrlDesc.desc.get === "function") {
          return origSwCtrlDesc.desc.get.call(swContainer);
        }
        if ("value" in origSwCtrlDesc.desc) {
          return origSwCtrlDesc.desc.value;
        }
      }
      return swContainer.controller || null;
    } catch {
      return null;
    }
  }

  if (swContainer && typeof swContainer.addEventListener === "function") {
    try {
      // Messages posted by the service worker are queued until DOMContentLoaded unless the
      // page opts in. Cookie syncs (rotated CSRF cookies such as X's ct0) must apply before
      // the app's first API calls, which can fire earlier than DOMContentLoaded.
      if (typeof swContainer.startMessages === "function") {
        try {
          swContainer.startMessages();
        } catch {
          // Ignore containers that reject startMessages().
        }
      }
      swContainer.addEventListener("message", (event) => {
        const data = event && event.data;
        if (!data || typeof data !== "object" || data.type !== "wormhole:v2-cookie-sync") {
          return;
        }
        if (data.token && cfg.token && String(data.token) !== String(cfg.token)) {
          return;
        }
        if (
          data.proxyBase &&
          cfg.proxyBase &&
          String(data.proxyBase).replace(/\/+$/, "") !== String(cfg.proxyBase).replace(/\/+$/, "")
        ) {
          return;
        }
        if (typeof data.url !== "string" || !Array.isArray(data.cookies)) {
          return;
        }
        for (const cookieLine of data.cookies) {
          if (typeof cookieLine === "string" && cookieLine) {
            cookieStore.set(cookieLine, data.url, { allowHttpOnly: false });
          }
        }
      });
    } catch {
      // Ignore if serviceWorkerContainer does not accept listeners.
    }
  }

  function notifyCookieSet(cookieHeader) {
    const payload = {
      type: "wormhole:v2-cookie-set",
      proxyBase: cfg.proxyBase,
      token: cfg.token,
      url: currentTargetUrl,
      cookie: String(cookieHeader),
    };
    if (typeof cfg.onCookieSet === "function") {
      try {
        cfg.onCookieSet(payload);
      } catch {
        // Ignore user callback failures.
      }
    }
    try {
      const ctrl = getRealSwController();
      if (ctrl && typeof ctrl.postMessage === "function") {
        ctrl.postMessage(payload);
      }
    } catch {
      // Ignore postMessage failures when SW controller is unavailable.
    }
  }

  function getCookieString() {
    return cookieStore.getHeader(currentTargetUrl);
  }

  function setCookieString(val) {
    const str = String(val ?? "");
    if (cookieStore.set(str, currentTargetUrl, { allowHttpOnly: false })) {
      notifyCookieSet(str);
    }
  }

  const runtime = {
    runtimeName,
    realLoc: cfg.realLoc,
    location: virtualLocation,
    config: cfg,
    get proxyBase() {
      return cfg.proxyBase;
    },
    get proxyPrefix() {
      return cfg.proxyPrefix;
    },
    get token() {
      return cfg.token;
    },
    get encodeTarget() {
      return cfg.encodeTarget;
    },
    get targetUrl() {
      return currentTargetUrl;
    },
    get baseUrl() {
      return getActiveBaseUrl();
    },
    checkLoc,
    getLoc,
    getLocOpt,
    setLoc,
    addLoc,
    setLocHref,
    addLocHref,
    wrapLoc,
    checkTop,
    getTop,
    getTopOpt,
    checkParent,
    getParent,
    getParentOpt,
    getProp,
    getPropOpt,
    setProp,
    addProp,
    callProp,
    callPropOpt,
    callPropMaybe,
    callPropOptMaybe,
    optGet,
    optCall,
    callPropMaybeFn,
    optCallMaybe,
    importUrl,
    metaUrl,
    metaResolve,
    checkEval,
    checkEvalOn,
    _origEval: origGlobalEval,
    _indirectEval: wrappedIndirectEval,
    rewriteEval,
    rewriteUrl: toProxyUrl,
    unwrapUrl,
    rewriteHtml: rewriteHtmlFragment,
    rewriteCss: rewriteCssText,
    rewriteJs: rewriteJsCode,
    rewriteImportMap: rewriteImportMapJson,
    getCookieString,
    setCookieString,
    _cookieStore: cookieStore,
    _updateTargetUrl(nextUrl) {
      return virtualLocation._setTargetUrl(nextUrl);
    },
    _rewriteAttrUrlOrJs: rewriteAttrUrlOrJs,
    _getRuntimeForWindow: getRuntimeForWindow,
    _isProxiedWormholeWindow: isProxiedWormholeWindow,
    _isWindowLike: isWindowLike,
    _getRealSwController: getRealSwController,
    _isWormholeEngineAsset: isWormholeEngineAsset,
    _setCrossWindowWrapper(fn) {
      if (typeof fn === "function") wrapCrossWindowFn = fn;
    },
  };

  return runtime;
}

// --- Installation onto global Window / Worker / Node test object ---

function defineNonEnumerable(obj, key, value) {
  try {
    Object.defineProperty(obj, key, {
      value,
      writable: true,
      enumerable: false,
      configurable: true,
    });
  } catch {
    obj[key] = value;
  }
}

function getPropDescriptor(obj, prop) {
  let cur = obj;
  while (cur) {
    const desc = Object.getOwnPropertyDescriptor(cur, prop);
    if (desc) return { owner: cur, desc };
    cur = Object.getPrototypeOf(cur);
  }
  return null;
}

function patchProperty(targets, prop, descriptorFactory) {
  for (const target of targets) {
    if (!target || (typeof target !== "object" && typeof target !== "function")) continue;
    const own = Object.getOwnPropertyDescriptor(target, prop);
    if (own && !own.configurable) continue;
    const original = own || getPropDescriptor(Object.getPrototypeOf(target), prop)?.desc;
    const nextDesc = descriptorFactory(original || null);
    if (!nextDesc) continue;
    if (typeof nextDesc.get === "function") {
      maskNativeFn(nextDesc.get, original && original.get, `get ${prop}`, 0);
    }
    if (typeof nextDesc.set === "function") {
      maskNativeFn(nextDesc.set, original && original.set, `set ${prop}`, 1);
    }
    if (typeof nextDesc.value === "function") {
      maskNativeFn(nextDesc.value, original && original.value, prop);
    }
    try {
      Object.defineProperty(target, prop, {
        configurable: true,
        enumerable: own ? own.enumerable : original ? Boolean(original.enumerable) : true,
        ...nextDesc,
      });
      return true;
    } catch {
      // Try next target if this target rejects redefinition.
    }
  }
  return false;
}

function patchMethod(targets, prop, wrapperFactory, fallbackLength) {
  for (const target of targets) {
    if (!target || (typeof target !== "object" && typeof target !== "function")) continue;
    const found = getPropDescriptor(target, prop);
    const owner = found ? found.owner : target;
    const desc = found ? found.desc : null;
    if (desc && !desc.configurable && !desc.writable) continue;
    const origFn =
      desc && typeof desc.value === "function"
        ? desc.value
        : typeof target[prop] === "function"
          ? target[prop]
          : null;
    if (!origFn) continue;
    const wrapped = wrapperFactory(origFn);
    if (typeof wrapped !== "function") continue;
    maskNativeFn(wrapped, origFn, prop, fallbackLength);
    try {
      if (desc && !desc.configurable) {
        owner[prop] = wrapped;
      } else {
        Object.defineProperty(owner, prop, {
          value: wrapped,
          writable: desc ? Boolean(desc.writable) : true,
          enumerable: desc ? Boolean(desc.enumerable) : true,
          configurable: true,
        });
      }
      return true;
    } catch {
      try {
        target[prop] = wrapped;
        return true;
      } catch {
        // Try next target.
      }
    }
  }
  return false;
}

function createScopedStorage(realStorage, getPrefix) {
  const methods = {
    getItem(key) {
      return realStorage.getItem(getPrefix() + String(key));
    },
    setItem(key, value) {
      realStorage.setItem(getPrefix() + String(key), String(value));
    },
    removeItem(key) {
      realStorage.removeItem(getPrefix() + String(key));
    },
    clear() {
      const prefix = getPrefix();
      const toRemove = [];
      for (let i = 0; i < realStorage.length; i += 1) {
        const k = realStorage.key(i);
        if (typeof k === "string" && k.startsWith(prefix)) {
          toRemove.push(k);
        }
      }
      for (const k of toRemove) {
        realStorage.removeItem(k);
      }
    },
    key(index) {
      const prefix = getPrefix();
      let count = 0;
      for (let i = 0; i < realStorage.length; i += 1) {
        const k = realStorage.key(i);
        if (typeof k === "string" && k.startsWith(prefix)) {
          if (count === index) return k.slice(prefix.length);
          count += 1;
        }
      }
      return null;
    },
  };

  function scopedKeys() {
    const prefix = getPrefix();
    const out = [];
    for (let i = 0; i < realStorage.length; i += 1) {
      const k = realStorage.key(i);
      if (typeof k === "string" && k.startsWith(prefix)) {
        out.push(k.slice(prefix.length));
      }
    }
    return out;
  }

  return new Proxy(methods, {
    get(target, prop) {
      if (prop === "length") {
        return scopedKeys().length;
      }
      if (prop in target) {
        return target[prop];
      }
      if (typeof prop === "string") {
        const v = target.getItem(prop);
        return v === null ? undefined : v;
      }
      return undefined;
    },
    set(target, prop, value) {
      if (typeof prop === "string" && !(prop in target) && prop !== "length") {
        target.setItem(prop, value);
        return true;
      }
      return false;
    },
    has(target, prop) {
      if (prop in target || prop === "length") return true;
      if (typeof prop === "string") return target.getItem(prop) !== null;
      return false;
    },
    deleteProperty(target, prop) {
      if (typeof prop === "string" && !(prop in target) && prop !== "length") {
        target.removeItem(prop);
        return true;
      }
      return false;
    },
    ownKeys() {
      return scopedKeys();
    },
    getOwnPropertyDescriptor(target, prop) {
      if (typeof prop === "string" && !(prop in target) && prop !== "length") {
        const v = target.getItem(prop);
        if (v !== null) {
          return {
            value: v,
            writable: true,
            enumerable: true,
            configurable: true,
          };
        }
      }
      return undefined;
    },
  });
}

function getVirtualDomain(targetUrl) {
  try {
    return new URL(targetUrl).hostname;
  } catch {
    return "";
  }
}

function installFramedTransitionScrollbarWorkaround(g) {
  const doc = g.document;
  const major = Number(/\bChrome\/(\d+)/.exec(g.navigator?.userAgent || "")?.[1]);
  if (!doc || !g.top || g.top === g || !(major >= 152 && major <= 160)) return;

  // Chromium issue 588510068: the root scrollbar can split the subframe's
  // capture effect. Keep scrolling enabled and leave the animations native.
  const property = "scrollbar-width";
  const captures = new WeakMap();

  function holdScrollbar() {
    const root = doc.documentElement;
    const style = root?.style;
    if (!style) return null;
    let capture = captures.get(root);
    if (!capture) {
      const { clientWidth, clientHeight } = root;
      if (!clientWidth || !clientHeight ||
          (g.innerWidth <= clientWidth && g.innerHeight <= clientHeight)) return null;
      capture = {
        count: 0,
        value: style.getPropertyValue(property),
        priority: style.getPropertyPriority(property),
      };
      style.setProperty(property, "none", "important");
      captures.set(root, capture);
    }
    capture.count += 1;
    return () => {
      if (--capture.count > 0) return;
      captures.delete(root);
      // The update callback can edit inline styles while the transition runs.
      if (style.getPropertyValue(property) === "none" &&
          style.getPropertyPriority(property) === "important") {
        style.setProperty(property, capture.value, capture.priority);
      }
    };
  }

  function wrap(target, inDocument) {
    const original = target && getPropDescriptor(target, "startViewTransition");
    const start = original?.desc.value;
    if (typeof start !== "function" || !original.desc.configurable) return;
    const wrappedStartViewTransition = {
      startViewTransition(...args) {
        const release = inDocument(this) ? holdScrollbar() : null;
        try {
          const transition = Reflect.apply(start, this, args);
          if (release) transition.finished.then(release, release);
          return transition;
        } catch (error) {
          release?.();
          throw error;
        }
      },
    }.startViewTransition;
    maskNativeFn(wrappedStartViewTransition, start, "startViewTransition", start.length);
    Object.defineProperty(original.owner, "startViewTransition", {
      ...original.desc,
      value: wrappedStartViewTransition,
    });
  }

  wrap(doc, receiver => receiver === doc);
  if (g.Element?.prototype) {
    wrap(g.Element.prototype, receiver => receiver instanceof g.Element && receiver.ownerDocument === doc);
  }
}

export function installWormholeRuntime(global, config = {}) {
  const g = global || (typeof globalThis !== "undefined" ? globalThis : {});
  if (g[INSTALLED_MARK] && g.__wormholeRuntime) {
    // Already installed on this global: update targetUrl/cookies if provided and return existing.
    const existing = g.__wormholeRuntime;
    if (config && (config.documentUrl || config.targetUrl || config.url)) {
      existing._updateTargetUrl(config.documentUrl || config.targetUrl || config.url);
    }
    if (config && config.cookies) {
      existing._cookieStore.seed(config.cookies, existing.targetUrl);
    }
    return existing;
  }

  const runtime = createWormholeRuntime({ ...config, global: g });
  defineNonEnumerable(g, runtime.runtimeName, runtime);
  defineNonEnumerable(g, "__wormholeRuntime", runtime);
  defineNonEnumerable(g, INSTALLED_MARK, true);

  // Capture & mask Function.prototype.toString early so every patched native fn/getter/setter/ctor
  // (including Function.prototype.toString itself) reports "[native code]".
  const EarlyFunction = typeof g.Function === "function" ? g.Function : null;
  const earlyFnProto =
    EarlyFunction &&
    EarlyFunction.prototype &&
    typeof EarlyFunction.prototype.toString === "function"
      ? EarlyFunction.prototype
      : null;
  if (earlyFnProto) {
    const toStringDesc = Object.getOwnPropertyDescriptor(earlyFnProto, "toString");
    const origFnToString =
      toStringDesc && typeof toStringDesc.value === "function"
        ? toStringDesc.value
        : earlyFnProto.toString;
    if (
      typeof origFnToString === "function" &&
      !nativeFunctionStrings.has(origFnToString) &&
      (!toStringDesc || toStringDesc.configurable)
    ) {
      const maskedToString = {
        toString() {
          if (typeof this === "function") {
            const masked = nativeFunctionStrings.get(this);
            if (masked !== undefined) return masked;
          }
          return origFnToString.call(this);
        },
      }.toString;
      maskNativeFn(maskedToString, origFnToString, "toString", 0);
      try {
        Object.defineProperty(earlyFnProto, "toString", {
          value: maskedToString,
          writable: toStringDesc ? Boolean(toStringDesc.writable) : true,
          enumerable: toStringDesc ? Boolean(toStringDesc.enumerable) : false,
          configurable: true,
        });
      } catch {
        // Ignore if Function.prototype.toString is non-configurable.
      }
    }
  }

  installFramedTransitionScrollbarWorkaround(g);

  const origFrameElPropEarly = getPropDescriptor(g, "frameElement");
  defineNonEnumerable(g, RAW_FRAME_ELEMENT_FN, () => {
    try {
      if (origFrameElPropEarly && origFrameElPropEarly.desc) {
        if (typeof origFrameElPropEarly.desc.get === "function") {
          return origFrameElPropEarly.desc.get.call(g);
        }
        return origFrameElPropEarly.desc.value || null;
      }
    } catch {
      return null;
    }
    return null;
  });

  function isInternalWormholeMessage(data) {
    return (
      data &&
      typeof data === "object" &&
      typeof data.type === "string" &&
      data.type.startsWith("wormhole:")
    );
  }

  function getProxyOriginSafe() {
    if (runtime.proxyBase) {
      try {
        return new URL(runtime.proxyBase).origin;
      } catch {
        // Ignore.
      }
    }
    if (runtime.realLoc && typeof runtime.realLoc.origin === "string" && runtime.realLoc.origin !== "null") {
      return runtime.realLoc.origin;
    }
    return "";
  }

  const winPostTarget =
    g.Window && g.Window.prototype && typeof g.Window.prototype.postMessage === "function"
      ? g.Window.prototype
      : typeof g.postMessage === "function"
        ? g
        : null;
  const origPostMessage =
    winPostTarget && typeof winPostTarget.postMessage === "function"
      ? winPostTarget.postMessage
      : null;

  const CROSS_WINDOW_TARGET = Symbol.for("wormhole.crossWindowTarget");
  const POSTMESSAGE_ORIGIN_QUEUE = Symbol.for("wormhole.postMessageOriginQueue");
  const crossWindowCache = new WeakMap();
  const wrappedToRawWindow = new WeakMap();
  const messageEventOriginCache = new WeakMap();

  function unwrapCrossWindow(win) {
    if (!win || (typeof win !== "object" && typeof win !== "function")) return win;
    const localRaw = wrappedToRawWindow.get(win);
    if (localRaw) return localRaw;
    try {
      if (win[CROSS_WINDOW_TARGET]) return win[CROSS_WINDOW_TARGET];
    } catch {
      // Ignore cross-origin / proxy access errors.
    }
    return win;
  }

  function resolveTargetOriginForPostMessage(spec, receiverWin) {
    if (spec === "*") return { action: "pass", targetOrigin: "*" };
    const rawReceiver = unwrapCrossWindow(receiverWin);
    let receiverTargetOrigin = null;
    try {
      const recvRt = rawReceiver === g ? runtime : runtime._getRuntimeForWindow(rawReceiver);
      if (recvRt && recvRt.location) {
        receiverTargetOrigin = recvRt.location.origin;
      } else if (rawReceiver && rawReceiver.location && rawReceiver.location.href) {
        const parsed = parseV2ProxyUrl(rawReceiver.location.href, runtime.proxyBase);
        if (parsed && parsed.ok && parsed.target) {
          receiverTargetOrigin = new URL(parsed.target).origin;
        }
      }
    } catch {
      receiverTargetOrigin = null;
    }
    const proxyOrigin = getProxyOriginSafe();
    if (spec === "/") {
      if (receiverTargetOrigin && receiverTargetOrigin !== runtime.location.origin) {
        return { action: "drop" };
      }
      return { action: "pass", targetOrigin: proxyOrigin || "/" };
    }
    let wantOrigin = null;
    try {
      wantOrigin = new URL(spec).origin;
    } catch {
      return { action: "pass", targetOrigin: spec };
    }
    if (!wantOrigin || wantOrigin === "null") {
      return { action: "pass", targetOrigin: spec };
    }
    if (receiverTargetOrigin) {
      if (wantOrigin !== receiverTargetOrigin) {
        return { action: "drop" };
      }
      return { action: "pass", targetOrigin: proxyOrigin || spec };
    }
    return { action: "pass", targetOrigin: spec };
  }

  function invokePostMessageFromCurrentRealm(targetWin, argList) {
    if (!origPostMessage) return undefined;
    const rawTarget = unwrapCrossWindow(targetWin);
    const message = argList[0];
    const targetOriginOrOptions = argList.length >= 2 ? argList[1] : undefined;
    if (isInternalWormholeMessage(message)) {
      return origPostMessage.apply(rawTarget, argList);
    }
    let nextTargetOrigin = targetOriginOrOptions;
    if (typeof targetOriginOrOptions === "string") {
      const resolved = resolveTargetOriginForPostMessage(targetOriginOrOptions, rawTarget);
      if (resolved.action === "drop") {
        return undefined;
      }
      nextTargetOrigin = resolved.targetOrigin;
    } else if (
      targetOriginOrOptions &&
      typeof targetOriginOrOptions === "object" &&
      typeof targetOriginOrOptions.targetOrigin === "string"
    ) {
      const resolved = resolveTargetOriginForPostMessage(
        targetOriginOrOptions.targetOrigin,
        rawTarget,
      );
      if (resolved.action === "drop") {
        return undefined;
      }
      nextTargetOrigin = {
        ...targetOriginOrOptions,
        targetOrigin: resolved.targetOrigin,
      };
    }
    try {
      const targetProxyOrigin = getProxyOriginSafe();
      if (targetProxyOrigin && rawTarget && (typeof rawTarget === "object" || typeof rawTarget === "function")) {
        let q = rawTarget[POSTMESSAGE_ORIGIN_QUEUE];
        if (!Array.isArray(q)) {
          q = [];
          defineNonEnumerable(rawTarget, POSTMESSAGE_ORIGIN_QUEUE, q);
        }
        if (q.length >= 256) q.splice(0, q.length - 128);
        q.push({ origin: runtime.location.origin, source: g });
      }
    } catch {
      // Target window is genuinely cross-origin; cannot stamp queue.
    }
    if (argList.length >= 3) {
      return origPostMessage.call(rawTarget, message, nextTargetOrigin, argList[2]);
    }
    if (argList.length === 2) {
      return origPostMessage.call(rawTarget, message, nextTargetOrigin);
    }
    return origPostMessage.apply(rawTarget, argList);
  }

  const pendingPopupLocations = new WeakMap();

  function trackBlankPopup(win, virtual) {
    const navigate = (url, mode) => {
      const next = rewrite(url);
      if (mode === "href") win.location.href = next;
      else win.location[mode](next);
    };
    const rewrite = (url) => {
      const resolved = new URL(String(url), runtime.baseUrl).href;
      if (virtual) {
        const dest = getRemoteDestination(resolved);
        if (dest !== null) {
          return buildRemoteShell(dest, true);
        }
      }
      const rewritten = runtime.rewriteUrl(resolved);
      return virtual ? markPopupProxyUrl(rewritten) : rewritten;
    };
    pendingPopupLocations.set(win, {
      get href() { return win.location.href; },
      set href(url) { navigate(url, "href"); },
      assign(url) { navigate(url, "assign"); },
      replace(url) { navigate(url, "replace"); },
    });
  }

  function getBlankPopupLocation(win) {
    const pending = pendingPopupLocations.get(win);
    if (!pending) return null;
    try {
      if (win.location.href === "about:blank") return pending;
    } catch {
      // The popup may have navigated out of the proxy.
    }
    return null;
  }

  function wrapCrossWindow(win) {
    if (!win || (typeof win !== "object" && typeof win !== "function")) return win;
    const target = unwrapCrossWindow(win);
    if (target === g) return g;
    const targetPopup = getWindowPopupMeta(target);
    if (!targetPopup && !pendingPopupLocations.has(target) && !runtime._isProxiedWormholeWindow(target)) return target;
    let hasPostMessage = false;
    try {
      hasPostMessage = typeof target.postMessage === "function";
    } catch {
      hasPostMessage = false;
    }
    if (!hasPostMessage) {
      return target;
    }
    const existingProxy = crossWindowCache.get(target);
    if (existingProxy) return existingProxy;

    let cachedProxy = null;
    const crossPostMessage = origPostMessage
      ? maskNativeFn(
          {
            postMessage() {
              const explicitTarget =
                this &&
                this !== cachedProxy &&
                (this === g || wrappedToRawWindow.has(this) || runtime._isProxiedWormholeWindow(this))
                  ? this
                  : target;
              return invokePostMessageFromCurrentRealm(explicitTarget, arguments);
            },
          }.postMessage,
          origPostMessage,
          "postMessage",
          origPostMessage.length,
        )
      : null;

    cachedProxy = new Proxy(target, {
      get(t, prop) {
        if (prop === CROSS_WINDOW_TARGET) {
          return t;
        }
        if (prop === "location") {
          return getBlankPopupLocation(t) || runtime.getLoc(t);
        }
        if (prop === "eval") {
          return runtime.checkEvalOn(t, Reflect.get(t, "eval", t));
        }
        if (prop === "top") {
          const popupMeta = getWindowPopupMeta(t);
          if (popupMeta) return cachedProxy;
          return wrapCrossWindow(runtime.checkTop(Reflect.get(t, "top", t)));
        }
        if (prop === "parent") {
          const popupMeta = getWindowPopupMeta(t);
          if (popupMeta) return cachedProxy;
          return wrapCrossWindow(runtime.checkParent(Reflect.get(t, "parent", t)));
        }
        if (prop === "opener") {
          const popupMeta = getWindowPopupMeta(t);
          if (popupMeta) {
            return popupMeta.opener ? wrapCrossWindow(popupMeta.opener) : null;
          }
          return wrapCrossWindow(runtime.checkParent(Reflect.get(t, "opener", t)));
        }
        if (prop === "window" || prop === "self" || prop === "frames") {
          return cachedProxy;
        }
        if (prop === "postMessage" && crossPostMessage) {
          return crossPostMessage;
        }
        if (prop === "closed") {
          const popupMeta = getWindowPopupMeta(t);
          if (popupMeta) {
            return Boolean(popupMeta.closed || !popupMeta.frameEl || !popupMeta.frameEl.isConnected);
          }
        }
        if (prop === "close") {
          const popupMeta = getWindowPopupMeta(t);
          if (popupMeta && typeof popupMeta.closePopup === "function") {
            return popupMeta.closePopup;
          }
        }
        const value = Reflect.get(t, prop, t);
        if (value && typeof value === "object") {
          if (value === t) return cachedProxy;
          if (typeof prop === "string" && /^\d+$/.test(prop) && runtime._isProxiedWormholeWindow(value)) {
            return wrapCrossWindow(value);
          }
        }
        if (
          typeof value === "function" &&
          prop !== "eval" &&
          !Object.prototype.hasOwnProperty.call(value, "prototype") &&
          Object.keys(value).length === 0
        ) {
          return value.bind(t);
        }
        return value;
      },
      set(t, prop, value) {
        if (prop === "location") {
          const blankLocation = getBlankPopupLocation(t);
          if (blankLocation) {
            blankLocation.href = value;
            return true;
          }
          runtime.setLoc(t, value);
          return true;
        }
        return Reflect.set(t, prop, value, t);
      },
    });
    crossWindowCache.set(target, cachedProxy);
    wrappedToRawWindow.set(cachedProxy, target);
    return cachedProxy;
  }

  runtime._setCrossWindowWrapper(wrapCrossWindow);

  const OrigWebSocket = typeof g.WebSocket === "function" ? g.WebSocket : null;
  const OrigMessageChannel =
    typeof g.MessageChannel === "function"
      ? g.MessageChannel
      : typeof MessageChannel === "function"
        ? MessageChannel
        : null;
  const origSwPostMessage =
    g.ServiceWorker &&
    g.ServiceWorker.prototype &&
    typeof g.ServiceWorker.prototype.postMessage === "function"
      ? g.ServiceWorker.prototype.postMessage
      : null;

  let realParentWin = null;
  try {
    realParentWin = g.parent;
  } catch {
    realParentWin = null;
  }
  let rawParentPostMessage = null;
  if (realParentWin && realParentWin !== g) {
    try {
      if (typeof realParentWin.postMessage === "function") {
        rawParentPostMessage = realParentWin.postMessage;
      }
    } catch {
      rawParentPostMessage = null;
    }
  }
  const isTopProxiedFrame = runtime.checkTop() === g;
  const isVirtualPopup = Boolean(getWindowPopupMeta(g));
  const bridgeEnabled = Boolean(
    config.bridge &&
      !isVirtualPopup &&
      isTopProxiedFrame &&
      realParentWin &&
      realParentWin !== g &&
      rawParentPostMessage,
  );
  const bridgeDocId = bridgeEnabled
    ? `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
    : "";
  const remoteEnabled = Boolean(config.remoteChromium && config.remoteChromium.enabled);
  const remoteOrigins =
    config.remoteChromium && Array.isArray(config.remoteChromium.origins)
      ? normalizeRemoteOrigins(config.remoteChromium.origins)
      : DEFAULT_REMOTE_ORIGINS.slice();
  function getRemoteDestination(rawUrl) {
    return remoteEnabled
      ? remoteNavigationDestination(rawUrl, remoteOrigins)
      : googleAccountsDestination(rawUrl);
  }
  function buildRemoteShell(destination, isPopup = false) {
    if (remoteEnabled) {
      return remoteShellUrl(runtime.proxyBase, runtime.token, destination, {
        bridge: Boolean(bridgeEnabled) && !isPopup,
        bridgeOrigin: !isPopup ? config.bridgeOrigin : "",
        encodeTarget: runtime.encodeTarget,
        popup: Boolean(isPopup),
      });
    }
    return googleAccountsShellUrl(runtime.proxyBase, runtime.token, destination);
  }

  function postDemoBridge(payload) {
    if (!bridgeEnabled) return;
    // Keep authorization URLs in the frame. The worker serves the handoff.
    if (getRemoteDestination(payload.url) !== null) return;
    try {
      rawParentPostMessage.call(realParentWin, payload, config.bridgeOrigin || "*");
    } catch {
      // Ignore parent postMessage failures.
    }
  }
  function notifyDemoBridgeNavigated(mode, overrideUrl) {
    if (!bridgeEnabled) return;
    const title = g.document && typeof g.document.title === "string" ? g.document.title : "";
    postDemoBridge({
      type: "wormhole:navigated",
      url: overrideUrl || runtime.location.href,
      title,
      docId: bridgeDocId,
      mode: mode || "load",
    });
  }
  if (bridgeEnabled && typeof config.onBeforeNavigate !== "function") {
    runtime.config.onBeforeNavigate = (nextHref) => {
      const title = g.document && typeof g.document.title === "string" ? g.document.title : "";
      postDemoBridge({
        type: "wormhole:loading",
        url: nextHref,
        title,
        docId: bridgeDocId,
      });
    };
  }

  // --- 0. Global origin & frameElement virtualization ---
  const origOriginProp = getPropDescriptor(g, "origin");
  const originTargets = [];
  if (origOriginProp && origOriginProp.owner) originTargets.push(origOriginProp.owner);
  if (!originTargets.includes(g)) originTargets.push(g);
  if (g.Window && g.Window.prototype && !originTargets.includes(g.Window.prototype)) {
    originTargets.push(g.Window.prototype);
  }
  if (
    g.WorkerGlobalScope &&
    g.WorkerGlobalScope.prototype &&
    !originTargets.includes(g.WorkerGlobalScope.prototype)
  ) {
    originTargets.push(g.WorkerGlobalScope.prototype);
  }
  patchProperty(originTargets, "origin", () => ({
    get: () => runtime.location.origin,
    set(val) {
      try {
        Object.defineProperty(this, "origin", {
          value: val,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } catch {
        // Ignore if non-configurable.
      }
    },
  }));

  const origFrameElProp = getPropDescriptor(g, "frameElement");
  if (origFrameElProp || (g.Window && g.Window.prototype)) {
    const frameElTargets = [];
    if (origFrameElProp && origFrameElProp.owner) frameElTargets.push(origFrameElProp.owner);
    if (!frameElTargets.includes(g)) frameElTargets.push(g);
    if (g.Window && g.Window.prototype && !frameElTargets.includes(g.Window.prototype)) {
      frameElTargets.push(g.Window.prototype);
    }
    patchProperty(frameElTargets, "frameElement", (origDesc) => ({
      get() {
        try {
          if (getWindowPopupMeta(g) || runtime.checkTop() === g) {
            return null;
          }
          const parentWin = g.parent;
          if (!parentWin || parentWin === g || !runtime._isProxiedWormholeWindow(parentWin)) {
            return null;
          }
          const parentRt = runtime._getRuntimeForWindow(parentWin);
          let parentTargetOrigin = parentRt && parentRt.location ? parentRt.location.origin : null;
          if (!parentTargetOrigin) {
            try {
              const rawParentHref = parentWin.location && parentWin.location.href;
              const parsed = rawParentHref
                ? parseV2ProxyUrl(rawParentHref, runtime.proxyBase)
                : null;
              if (parsed && parsed.ok && parsed.target) {
                parentTargetOrigin = new URL(parsed.target).origin;
              }
            } catch {
              parentTargetOrigin = null;
            }
          }
          if (!parentTargetOrigin || parentTargetOrigin !== runtime.location.origin) {
            return null;
          }
        } catch {
          return null;
        }
        if (origDesc && typeof origDesc.get === "function") {
          return origDesc.get.call(this);
        }
        return origDesc && "value" in origDesc ? origDesc.value : null;
      },
    }));
  }

  // --- 1. Document properties & cookie ---
  const doc = g.document;
  if (doc && typeof doc === "object") {
    const docProto = g.Document && g.Document.prototype;
    const nodeProto = g.Node && g.Node.prototype;
    const docTargets = [
      ...(Object.prototype.hasOwnProperty.call(doc, "URL") ? [doc] : []),
      ...(docProto ? [docProto] : []),
      doc,
    ];

    let virtualDomain = null;
    const origReferrer = getPropDescriptor(doc, "referrer");
    let initialReferrer = "";
    if (config.referrer !== undefined) {
      initialReferrer = runtime.unwrapUrl(String(config.referrer || ""), { stripFragment: true });
    } else if (origReferrer && origReferrer.desc) {
      try {
        const rawRef =
          typeof origReferrer.desc.get === "function"
            ? origReferrer.desc.get.call(doc)
            : origReferrer.desc.value;
        if (typeof rawRef === "string" && rawRef) {
          const parsedRef = parseV2ProxyUrl(rawRef, runtime.proxyBase);
          initialReferrer = parsedRef.ok ? parsedRef.targetWithoutFragment : "";
        }
      } catch {
        initialReferrer = "";
      }
    }

    patchProperty(
      Object.prototype.hasOwnProperty.call(doc, "cookie") ? [doc] : docTargets,
      "cookie",
      () => ({
        get: () => runtime.getCookieString(),
        set: (val) => runtime.setCookieString(val),
      }),
    );

    patchProperty(
      Object.prototype.hasOwnProperty.call(doc, "URL") ? [doc] : docTargets,
      "URL",
      () => ({ get: () => runtime.targetUrl }),
    );
    patchProperty(
      Object.prototype.hasOwnProperty.call(doc, "documentURI") ? [doc] : docTargets,
      "documentURI",
      () => ({ get: () => runtime.targetUrl }),
    );
    const origBaseDesc = getPropDescriptor(doc, "baseURI");
    const baseTargets = [
      ...(Object.prototype.hasOwnProperty.call(doc, "baseURI") ? [doc] : []),
      ...(origBaseDesc && origBaseDesc.owner && origBaseDesc.owner !== doc ? [origBaseDesc.owner] : []),
      ...(nodeProto ? [nodeProto] : []),
      doc,
    ];
    patchProperty(
      baseTargets,
      "baseURI",
      (origDesc) => ({
        get() {
          if (this === doc || (this && this.ownerDocument === doc)) {
            return runtime.baseUrl;
          }
          if (origDesc && typeof origDesc.get === "function") {
            return runtime.unwrapUrl(origDesc.get.call(this));
          }
          return runtime.baseUrl;
        },
      }),
    );
    patchProperty(
      Object.prototype.hasOwnProperty.call(doc, "referrer") ? [doc] : docTargets,
      "referrer",
      () => ({ get: () => initialReferrer }),
    );
    // Wormhole's v2 cookie jar already grants full cookie access to every proxied
    // origin regardless of host iframe sandboxing or third-party cookie blocking.
    if (typeof doc.hasStorageAccess === "function" || (docProto && typeof docProto.hasStorageAccess === "function")) {
      patchProperty(docTargets, "hasStorageAccess", () => ({
        value: {
          hasStorageAccess() {
            return Promise.resolve(true);
          },
        }.hasStorageAccess,
        writable: true,
      }));
    }
    if (typeof doc.requestStorageAccess === "function" || (docProto && typeof docProto.requestStorageAccess === "function")) {
      patchProperty(docTargets, "requestStorageAccess", () => ({
        value: {
          requestStorageAccess() {
            return Promise.resolve();
          },
        }.requestStorageAccess,
        writable: true,
      }));
    }
    patchProperty(
      Object.prototype.hasOwnProperty.call(doc, "domain") ? [doc] : docTargets,
      "domain",
      () => ({
        get: () => (virtualDomain !== null ? virtualDomain : getVirtualDomain(runtime.targetUrl)),
        set: (val) => {
          const host = getVirtualDomain(runtime.targetUrl);
          const next = String(val ?? "").trim().toLowerCase();
          if (next && (next === host || host.endsWith("." + next))) {
            virtualDomain = next;
          }
        },
      }),
    );

    if (docProto) {
      const origDvDesc = getPropDescriptor(docProto, "defaultView");
      if (origDvDesc && origDvDesc.desc && typeof origDvDesc.desc.get === "function") {
        const origDvGet = origDvDesc.desc.get;
        patchProperty([docProto], "defaultView", () => ({
          get() {
            const dv = origDvGet.call(this);
            return dv ? wrapCrossWindow(dv) : dv;
          },
        }));
      }
    }

    // document.write & document.writeln
    for (const methodName of ["write", "writeln"]) {
      const target = Object.prototype.hasOwnProperty.call(doc, methodName)
        ? doc
        : docProto || doc;
      patchMethod(
        [target, doc],
        methodName,
        (origFn) =>
          ({
            [methodName](...args) {
              const joined = args.map((a) => String(a ?? "")).join("");
              const rewritten = runtime.rewriteHtml(joined);
              return origFn.call(this, rewritten);
            },
          })[methodName],
        1,
      );
    }
  }

  // --- 2. Fetch, Request, Response.prototype.url ---
  const OrigRequest = typeof g.Request === "function" ? g.Request : null;
  const origReqUrlDesc = OrigRequest ? getPropDescriptor(OrigRequest.prototype, "url") : null;
  const INTERNAL_REQ_URL = Symbol("wormhole.requestRawUrl");

  if (OrigRequest) {
    if (origReqUrlDesc && origReqUrlDesc.desc && typeof origReqUrlDesc.desc.get === "function") {
      const origGet = origReqUrlDesc.desc.get;
      patchProperty([OrigRequest.prototype], "url", () => ({
        get() {
          const raw = origGet.call(this);
          return runtime.unwrapUrl(raw, { stripFragment: true });
        },
      }));
    }

    const WrappedRequest = function Request(input, init) {
      let nextInput = input;
      if (typeof input === "string" || (typeof URL === "function" && input instanceof URL)) {
        nextInput = runtime.rewriteUrl(String(input));
      } else if (input && typeof input === "object" && typeof input.url === "string") {
        const rawUrl =
          origReqUrlDesc && origReqUrlDesc.desc && typeof origReqUrlDesc.desc.get === "function"
            ? origReqUrlDesc.desc.get.call(input)
            : input.url;
        const proxied = runtime.rewriteUrl(rawUrl);
        if (proxied !== rawUrl) {
          nextInput = proxied;
        }
      }
      const req = new OrigRequest(nextInput, init);
      if (
        !origReqUrlDesc &&
        typeof req === "object" &&
        typeof req.url === "string"
      ) {
        const rawStored = req.url;
        req[INTERNAL_REQ_URL] = rawStored;
        try {
          Object.defineProperty(req, "url", {
            get: () => runtime.unwrapUrl(rawStored, { stripFragment: true }),
            configurable: true,
          });
        } catch {
          // Ignore if non-configurable.
        }
      }
      return req;
    };
    WrappedRequest.prototype = OrigRequest.prototype;
    try {
      Object.defineProperty(OrigRequest.prototype, "constructor", {
        value: WrappedRequest,
        writable: true,
        configurable: true,
      });
    } catch {
      // Ignore.
    }
    maskNativeFn(WrappedRequest, OrigRequest, "Request", 1);
    defineNonEnumerable(g, "Request", WrappedRequest);
  }

  if (typeof g.Response === "function" && g.Response.prototype) {
    const origResUrlDesc = getPropDescriptor(g.Response.prototype, "url");
    if (origResUrlDesc && origResUrlDesc.desc && typeof origResUrlDesc.desc.get === "function") {
      const origGet = origResUrlDesc.desc.get;
      patchProperty([g.Response.prototype], "url", () => ({
        get() {
          return runtime.unwrapUrl(origGet.call(this), { stripFragment: true });
        },
      }));
    }
  }

  if (typeof g.fetch === "function") {
    patchMethod(
      [g],
      "fetch",
      (origFetch) =>
        ({
          fetch(input, init) {
            let nextInput = input;
            let nextInit = init;
            if (typeof input === "string" || (typeof URL === "function" && input instanceof URL)) {
              nextInput = runtime.rewriteUrl(String(input));
            } else if (input && typeof input === "object") {
              const rawUrl =
                input[INTERNAL_REQ_URL] !== undefined
                  ? input[INTERNAL_REQ_URL]
                  : origReqUrlDesc &&
                      origReqUrlDesc.desc &&
                      typeof origReqUrlDesc.desc.get === "function" &&
                      OrigRequest &&
                      input instanceof OrigRequest
                    ? origReqUrlDesc.desc.get.call(input)
                    : typeof input.url === "string"
                      ? input.url
                      : null;
              if (typeof rawUrl === "string") {
                const proxied = runtime.rewriteUrl(rawUrl);
                if (proxied !== rawUrl) {
                  if (OrigRequest) {
                    try {
                      nextInput =
                        init !== undefined
                          ? new OrigRequest(new OrigRequest(proxied, input), init)
                          : new OrigRequest(proxied, input);
                      nextInit = undefined;
                    } catch {
                      nextInput = init !== undefined ? new OrigRequest(proxied, init) : new OrigRequest(proxied);
                      nextInit = undefined;
                    }
                  } else {
                    nextInput = proxied;
                  }
                }
              }
            }
            const resPromise =
              nextInit !== undefined
                ? origFetch.call(this === undefined ? g : this, nextInput, nextInit)
                : origFetch.call(this === undefined ? g : this, nextInput);
            if (resPromise && typeof resPromise.then === "function") {
              return resPromise.then((res) => {
                if (
                  res &&
                  typeof res === "object" &&
                  typeof res.url === "string" &&
                  Object.prototype.hasOwnProperty.call(res, "url")
                ) {
                  const rawResUrl = res.url;
                  const unwrapped = runtime.unwrapUrl(rawResUrl, { stripFragment: true });
                  if (unwrapped !== rawResUrl) {
                    try {
                      Object.defineProperty(res, "url", {
                        get: maskNativeFn(() => unwrapped, null, "get url", 0),
                        configurable: true,
                      });
                    } catch {
                      // Ignore non-configurable mock response url.
                    }
                  }
                }
                return res;
              });
            }
            return resPromise;
          },
        }).fetch,
      1,
    );
  }

  // --- 3. XMLHttpRequest ---
  if (typeof g.XMLHttpRequest === "function" && g.XMLHttpRequest.prototype) {
    const xhrProto = g.XMLHttpRequest.prototype;
    if (typeof xhrProto.open === "function") {
      patchMethod(
        [xhrProto],
        "open",
        (origOpen) =>
          ({
            open(method, url, ...rest) {
              const proxied = runtime.rewriteUrl(String(url ?? ""));
              return origOpen.call(this, method, proxied, ...rest);
            },
          }).open,
        2,
      );
    }
    const origRespUrlDesc = getPropDescriptor(xhrProto, "responseURL");
    if (origRespUrlDesc && origRespUrlDesc.desc && typeof origRespUrlDesc.desc.get === "function") {
      const origGet = origRespUrlDesc.desc.get;
      patchProperty([xhrProto], "responseURL", () => ({
        get() {
          return runtime.unwrapUrl(origGet.call(this), { stripFragment: true });
        },
      }));
    }
  }

  // --- 4. navigator.sendBeacon & navigator.serviceWorker.register ---
  if (g.navigator && typeof g.navigator === "object") {
    const navProto = g.Navigator && g.Navigator.prototype;
    if (typeof g.navigator.sendBeacon === "function") {
      const beaconTargets = Object.prototype.hasOwnProperty.call(g.navigator, "sendBeacon")
        ? [g.navigator]
        : [navProto, g.navigator].filter(Boolean);
      patchMethod(
        beaconTargets,
        "sendBeacon",
        (origBeacon) =>
          ({
            sendBeacon(url, data) {
              return origBeacon.call(this, runtime.rewriteUrl(String(url ?? "")), data);
            },
          }).sendBeacon,
        1,
      );
    }

    const swObj = g.navigator.serviceWorker;
    const swProto = g.ServiceWorkerContainer && g.ServiceWorkerContainer.prototype;
    if (swObj || swProto) {
      const swMethodTargets = (prop) =>
        swObj && Object.prototype.hasOwnProperty.call(swObj, prop)
          ? [swObj]
          : [swProto, swObj].filter(Boolean);

      if ((swObj && typeof swObj.register === "function") || (swProto && typeof swProto.register === "function")) {
        patchMethod(
          swMethodTargets("register"),
          "register",
          () =>
            ({
              register() {
                return Promise.reject(
                  makeSecurityError(
                    g,
                    "ServiceWorker registration is disabled inside Wormhole proxy sessions.",
                  ),
                );
              },
            }).register,
          1,
        );
      }
      for (const [methodName, returnVal, len] of [
        ["getRegistration", () => Promise.resolve(undefined), 0],
        ["getRegistrations", () => Promise.resolve([]), 0],
      ]) {
        if ((swObj && typeof swObj[methodName] === "function") || (swProto && typeof swProto[methodName] === "function")) {
          patchMethod(
            swMethodTargets(methodName),
            methodName,
            () => ({ [methodName]: returnVal })[methodName],
            len,
          );
        }
      }
      for (const [propName, getterFn] of [
        ["controller", () => null],
        ["ready", () => new Promise(() => {})],
      ]) {
        patchProperty(swMethodTargets(propName), propName, () => ({ get: getterFn }));
      }
    }

    // Disable browser-native FedCM so Google/IdP OAuth uses proxied popup/redirect flows
    const creds = g.navigator.credentials;
    if (creds && typeof creds === "object" && typeof creds.get === "function") {
      const credsProto = g.CredentialsContainer && g.CredentialsContainer.prototype;
      const credsTargets = Object.prototype.hasOwnProperty.call(creds, "get")
        ? [creds]
        : [credsProto, creds].filter(Boolean);
      patchMethod(
        credsTargets,
        "get",
        (origCredGet) =>
          ({
            get(options) {
              if (options && typeof options === "object" && "identity" in options) {
                const err =
                  typeof g.DOMException === "function"
                    ? new g.DOMException("FedCM is not supported inside Wormhole proxy sessions.", "NotSupportedError")
                    : Object.assign(new Error("FedCM is not supported inside Wormhole proxy sessions."), {
                        name: "NotSupportedError",
                      });
                return Promise.reject(err);
              }
              return origCredGet.apply(this, arguments);
            },
          }).get,
        0,
      );
    }
  }

  for (const fedGlobal of ["IdentityCredential", "IdentityProvider", "IdentityUserInfo"]) {
    if (fedGlobal in g) {
      try {
        const desc = Object.getOwnPropertyDescriptor(g, fedGlobal);
        if (!desc || desc.configurable) {
          Object.defineProperty(g, fedGlobal, {
            value: undefined,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        }
      } catch {
        // Ignore non-configurable FedCM globals.
      }
    }
  }

  if (g.indexedDB && typeof g.indexedDB === "object") {
    const idbProto = g.IDBFactory && g.IDBFactory.prototype;
    const idbTargets = Object.prototype.hasOwnProperty.call(g.indexedDB, "databases")
      ? [g.indexedDB]
      : [idbProto, g.indexedDB].filter(Boolean);
    patchMethod(
      idbTargets,
      "databases",
      (origDatabases) =>
        ({
          databases() {
            return Promise.resolve(origDatabases.apply(this, arguments)).then((list) =>
              Array.isArray(list) ? list.filter((d) => !d || d.name !== "wormhole_v2_sw") : list,
            );
          },
        }).databases,
      0,
    );
  }

  // Virtualize window.opener & window.close for OAuth popups (real or virtual modal)
  const origOpenerProp = getPropDescriptor(g, "opener");
  if (origOpenerProp && origOpenerProp.desc && origOpenerProp.desc.configurable) {
    const origOpenerGet = origOpenerProp.desc.get;
    const origOpenerVal = origOpenerProp.desc.value;
    const origOpenerSet = origOpenerProp.desc.set;
    const openerGet = maskNativeFn(
      function () {
        const pm = getWindowPopupMeta(g);
        if (pm) {
          return pm.opener ? wrapCrossWindow(pm.opener) : null;
        }
        const raw =
          typeof origOpenerGet === "function" ? origOpenerGet.call(this) : origOpenerVal;
        if (!raw) return raw;
        if (runtime._isProxiedWormholeWindow(raw)) {
          return wrapCrossWindow(raw);
        }
        return null;
      },
      origOpenerGet,
      "get opener",
      0,
    );
    const openerSet = maskNativeFn(
      function (val) {
        if (val === null) {
          const pm = getWindowPopupMeta(g);
          if (pm) pm.opener = null;
          if (typeof origOpenerSet === "function") origOpenerSet.call(this, null);
        }
      },
      origOpenerSet,
      "set opener",
      1,
    );
    try {
      Object.defineProperty(origOpenerProp.owner, "opener", {
        get: openerGet,
        set: openerSet,
        configurable: true,
        enumerable: Boolean(origOpenerProp.desc.enumerable),
      });
    } catch {
      // Ignore non-configurable opener.
    }
  }

  if (typeof g.close === "function") {
    patchMethod(
      [g],
      "close",
      (origClose) =>
        ({
          close() {
            const pm = getWindowPopupMeta(g);
            if (pm && typeof pm.closePopup === "function") {
              pm.closePopup();
              return;
            }
            return origClose.apply(this === undefined ? g : this, arguments);
          },
        }).close,
      0,
    );
  }

  // --- 5. EventSource ---
  if (typeof g.EventSource === "function") {
    const OrigEventSource = g.EventSource;
    const origEsUrlDesc = getPropDescriptor(OrigEventSource.prototype, "url");
    if (origEsUrlDesc && origEsUrlDesc.desc && typeof origEsUrlDesc.desc.get === "function") {
      const origGet = origEsUrlDesc.desc.get;
      patchProperty([OrigEventSource.prototype], "url", () => ({
        get() {
          return runtime.unwrapUrl(origGet.call(this));
        },
      }));
    }
    const WrappedEventSource = function EventSource(url, eventSourceInitDict) {
      const proxied = runtime.rewriteUrl(String(url ?? ""));
      const es =
        eventSourceInitDict !== undefined
          ? new OrigEventSource(proxied, eventSourceInitDict)
          : new OrigEventSource(proxied);
      if (
        !origEsUrlDesc &&
        es &&
        typeof es === "object" &&
        typeof es.url === "string" &&
        Object.prototype.hasOwnProperty.call(es, "url")
      ) {
        const rawEsUrl = es.url;
        try {
          Object.defineProperty(es, "url", {
            get: maskNativeFn(() => runtime.unwrapUrl(rawEsUrl), null, "get url", 0),
            configurable: true,
          });
        } catch {
          // Ignore.
        }
      }
      return es;
    };
    WrappedEventSource.prototype = OrigEventSource.prototype;
    try {
      Object.defineProperty(OrigEventSource.prototype, "constructor", {
        value: WrappedEventSource,
        writable: true,
        configurable: true,
      });
    } catch {
      // Ignore.
    }
    for (const k of ["CONNECTING", "OPEN", "CLOSED"]) {
      if (k in OrigEventSource) WrappedEventSource[k] = OrigEventSource[k];
    }
    maskNativeFn(WrappedEventSource, OrigEventSource, "EventSource", 1);
    defineNonEnumerable(g, "EventSource", WrappedEventSource);
  }

  // --- 5b. WebSocket ---
  const hasWebSocketTransport = Boolean(
    OrigWebSocket ||
      typeof config.webSocketConnect === "function" ||
      typeof config.WebSocketClient === "function" ||
      (config.transport && typeof config.transport.openStream === "function"),
  );
  if (hasWebSocketTransport) {
    const WS_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
    const OrigEventCtor = typeof g.Event === "function" ? g.Event : typeof Event === "function" ? Event : null;
    const OrigMessageEventCtor =
      typeof g.MessageEvent === "function"
        ? g.MessageEvent
        : typeof MessageEvent === "function"
          ? MessageEvent
          : null;
    const OrigCloseEventCtor =
      typeof g.CloseEvent === "function"
        ? g.CloseEvent
        : typeof CloseEvent === "function"
          ? CloseEvent
          : null;
    const OrigDomException =
      typeof g.DOMException === "function"
        ? g.DOMException
        : typeof DOMException === "function"
          ? DOMException
          : null;

    function makeWsDomError(name, message, FallbackCtor) {
      if (OrigDomException) {
        return new OrigDomException(message, name);
      }
      if (FallbackCtor) {
        const err = new FallbackCtor(message);
        err.name = name;
        return err;
      }
      const err = new Error(message);
      err.name = name;
      return err;
    }

    function makeWsEvent(type, props = {}) {
      if (type === "message" && OrigMessageEventCtor) {
        try {
          return new OrigMessageEventCtor("message", {
            data: props.data,
            origin: props.origin || "",
            lastEventId: "",
          });
        } catch {
          // Fall through.
        }
      }
      if (type === "close" && OrigCloseEventCtor) {
        try {
          return new OrigCloseEventCtor("close", {
            wasClean: Boolean(props.wasClean),
            code: typeof props.code === "number" ? props.code : 1005,
            reason: typeof props.reason === "string" ? props.reason : "",
          });
        } catch {
          // Fall through.
        }
      }
      if (OrigEventCtor) {
        try {
          const ev = new OrigEventCtor(type);
          for (const [k, v] of Object.entries(props)) {
            try {
              Object.defineProperty(ev, k, { value: v, enumerable: true, configurable: true });
            } catch {
              // Ignore readonly properties.
            }
          }
          return ev;
        } catch {
          // Fall through.
        }
      }
      return { type, ...props };
    }

    function parseTargetWsUrl(rawUrl) {
      const raw = rawUrl instanceof URL ? rawUrl.href : String(rawUrl ?? "");
      if (raw.includes("#")) {
        throw makeWsDomError("SyntaxError", `The WebSocket URL '${raw}' contains a fragment identifier.`, SyntaxError);
      }
      let candidate = raw;
      const unwrapped = runtime.unwrapUrl(raw);
      if (unwrapped !== raw) {
        candidate = unwrapped;
      }
      let parsed;
      try {
        parsed = new URL(candidate, runtime.baseUrl);
      } catch {
        throw makeWsDomError("SyntaxError", `The URL '${raw}' is invalid.`, SyntaxError);
      }
      if (parsed.hash) {
        throw makeWsDomError("SyntaxError", `The WebSocket URL '${raw}' contains a fragment identifier.`, SyntaxError);
      }
      const proto = parsed.protocol.toLowerCase();
      if (proto === "http:") parsed.protocol = "ws:";
      else if (proto === "https:") parsed.protocol = "wss:";
      else if (proto !== "ws:" && proto !== "wss:") {
        throw makeWsDomError("SyntaxError", `Unsupported WebSocket URL scheme '${parsed.protocol}'.`, SyntaxError);
      }
      if (!parsed.hostname) {
        throw makeWsDomError("SyntaxError", `The WebSocket URL '${raw}' is missing a host.`, SyntaxError);
      }
      return parsed;
    }

    function validateWsProtocols(protocols) {
      if (protocols === undefined || protocols === null) return [];
      let list;
      if (typeof protocols === "string") {
        list = [protocols];
      } else if (typeof protocols[Symbol.iterator] === "function") {
        list = Array.from(protocols, (p) => String(p));
      } else {
        throw new TypeError("WebSocket protocols must be a string or an iterable of strings.");
      }
      const seen = new Set();
      for (const p of list) {
        if (!p || !WS_TOKEN_RE.test(p)) {
          throw makeWsDomError("SyntaxError", `The subprotocol '${p}' is invalid.`, SyntaxError);
        }
        if (seen.has(p)) {
          throw makeWsDomError("SyntaxError", `The subprotocol '${p}' was duplicated.`, SyntaxError);
        }
        seen.add(p);
      }
      return list;
    }

    function getSwController() {
      const liveCtrl = runtime._getRealSwController();
      if (liveCtrl) return liveCtrl;
      const container =
        config.serviceWorkerContainer ||
        (g.navigator && typeof g.navigator === "object" ? g.navigator.serviceWorker : null);
      return container && container.controller ? container.controller : null;
    }

    function querySwWsHandshake(targetWsUrl) {
      const ctrl = getSwController();
      if (!ctrl) return Promise.resolve(null);
      const postFn = origSwPostMessage || (typeof ctrl.postMessage === "function" ? ctrl.postMessage : null);
      if (!postFn || !OrigMessageChannel) return Promise.resolve(null);
      return new Promise((resolve) => {
        let settled = false;
        const ch = new OrigMessageChannel();
        const finish = (data) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          ch.port1.onmessage = null;
          ch.port1.close?.();
          resolve(data?.ok ? data : null);
        };
        const timer = setTimeout(() => finish(null), 500);
        if (timer && typeof timer.unref === "function") timer.unref();
        ch.port1.onmessage = (event) => finish(event?.data);
        try {
          postFn.call(
            ctrl,
            {
              type: "wormhole:v2-ws-handshake-init",
              proxyBase: runtime.proxyBase,
              token: runtime.token,
              encodeTarget: runtime.encodeTarget,
              url: targetWsUrl,
            },
            [ch.port2],
          );
        } catch {
          finish(null);
        }
      });
    }

    function syncSetCookiesFromWs(wsUrl, setCookies) {
      if (!Array.isArray(setCookies) || setCookies.length === 0) return;
      for (const line of setCookies) {
        runtime._cookieStore.set(line, wsUrl, { allowHttpOnly: false });
        const payload = {
          type: "wormhole:v2-cookie-set",
          proxyBase: runtime.proxyBase,
          token: runtime.token,
          encodeTarget: runtime.encodeTarget,
          url: wsUrl,
          cookie: String(line),
        };
        if (typeof config.onCookieSet === "function") {
          try {
            config.onCookieSet(payload);
          } catch {
            // Ignore callback failure.
          }
        }
        const ctrl = getSwController();
        const postFn =
          ctrl && (origSwPostMessage || (typeof ctrl.postMessage === "function" ? ctrl.postMessage : null));
        if (ctrl && postFn) {
          try {
            postFn.call(ctrl, payload);
          } catch {
            // Ignore postMessage failure.
          }
        }
      }
    }

    function isSharedWorkerRealm() {
      return typeof SharedWorkerGlobalScope !== "undefined" && g instanceof SharedWorkerGlobalScope;
    }

    function createMuxBridgeTransport(ctrl, postFn) {
      return {
        mux: true,
        openStream({ host, port }) {
          if (!OrigMessageChannel) return Promise.reject(new Error("MessageChannel is unavailable."));
          const ch = new OrigMessageChannel();
          const pagePort = ch.port1;
          let credit = 0;
          const pending = [];
          const waiters = [];
          const queue = [];
          let queueHead = 0;
          let closed = null;
          let opened = false;
          let rejectReady;
          let resolveReady;
          const ready = new Promise((resolve, reject) => {
            resolveReady = resolve;
            rejectReady = reject;
          });
          let resolveClosed;
          const closedPromise = new Promise((resolve) => {
            resolveClosed = resolve;
          });
          const stream = {
            host,
            port,
            state: "connecting",
            bytesSent: 0,
            bytesReceived: 0,
            _closedInfo: null,
            ready,
            closed: closedPromise,
            send(data) {
              if (stream.state === "closed") throw new Error("Cannot send on a closed mux bridge.");
              const view = data instanceof Uint8Array ? data : new Uint8Array(data);
              const bytes = view.slice();
              const byteLength = bytes.byteLength;
              pending.push(bytes);
              flush();
              return byteLength;
            },
            read() {
              if (queueHead < queue.length) {
                const chunk = queue[queueHead];
                queue[queueHead] = undefined;
                queueHead += 1;
                if (queueHead === queue.length || (queueHead >= 64 && queueHead * 2 >= queue.length)) {
                  queue.splice(0, queueHead);
                  queueHead = 0;
                }
                return Promise.resolve(chunk);
              }
              if (closed) return Promise.resolve(null);
              return new Promise((resolve) => waiters.push(resolve));
            },
            onData() {
              return () => {};
            },
            onClose(listener) {
              if (closed) {
                try {
                  listener(closed);
                } catch {
                  // Isolate listener errors.
                }
              }
              stream._closeListener = listener;
              return () => {
                if (stream._closeListener === listener) stream._closeListener = null;
              };
            },
            onError() {
              return () => {};
            },
            close(code = 1000, reason = "") {
              if (stream.state === "closed") return;
              stream.state = "closing";
              try {
                pagePort.postMessage({ type: "close", code, reason });
              } catch {
                // Port already closed.
              }
              finish(code, reason);
            },
          };
          function flush() {
            while (pending.length > 0 && credit > 0) {
              let chunk = pending[0];
              if (chunk.byteLength > credit) {
                pending[0] = chunk.subarray(credit);
                chunk = chunk.subarray(0, credit);
              } else {
                pending.shift();
              }
              credit -= chunk.byteLength;
              stream.bytesSent += chunk.byteLength;
              const copy = chunk.byteOffset === 0 && chunk.byteLength === chunk.buffer.byteLength ? chunk : chunk.slice();
              pagePort.postMessage({ type: "send", data: copy.buffer }, [copy.buffer]);
            }
          }
          function finish(code, reason) {
            if (closed) return;
            stream.state = "closed";
            closed = {
              code: typeof code === "number" ? code : 1006,
              reason: typeof reason === "string" ? reason : "",
              byteLimitExceeded: code === 1008,
              bytesSent: stream.bytesSent,
              bytesReceived: stream.bytesReceived,
            };
            stream._closedInfo = closed;
            pagePort.onmessage = null;
            pagePort.close?.();
            pending.length = 0;
            for (const waiter of waiters) waiter(null);
            waiters.length = 0;
            if (!opened) rejectReady(new Error(closed.reason || "mux bridge closed"));
            if (typeof stream._closeListener === "function") {
              try {
                stream._closeListener(closed);
              } catch {
                // Isolate listener errors.
              }
            }
            resolveClosed(closed);
          }
          pagePort.onmessage = (event) => {
            const msg = event && event.data;
            if (!msg || typeof msg !== "object") return;
            if (msg.type === "opened") {
              opened = true;
              stream.state = "open";
              stream.host = msg.host || host;
              stream.port = msg.port || port;
              credit = 256 * 1024;
              resolveReady(stream);
              flush();
            } else if (msg.type === "data" && msg.data) {
              const chunk = new Uint8Array(msg.data);
              stream.bytesReceived += chunk.byteLength;
              if (waiters.length) {
                waiters.shift()(chunk);
              } else {
                queue.push(chunk);
              }
            } else if (msg.type === "window") {
              const room = 256 * 1024 - credit;
              const add = Number(msg.credit) || 0;
              if (room > 0 && add > 0) credit += Math.min(room, add);
              flush();
            } else if (msg.type === "closed" || msg.type === "error") {
              const code = msg.code === 1008 || msg.byteLimitExceeded ? 1008 : msg.code || 1006;
              finish(code, msg.reason || msg.message || "");
            }
          };
          if (typeof pagePort.start === "function") pagePort.start();
          try {
            postFn.call(
              ctrl,
              {
                type: "wormhole:v2-mux-open",
                proxyBase: runtime.proxyBase,
                token: runtime.token,
                encodeTarget: runtime.encodeTarget,
                host,
                port,
              },
              [ch.port2],
            );
          } catch (err) {
            finish(1006, err && err.message ? err.message : "mux bridge failed");
          }
          return ready;
        },
      };
    }

    const WrappedWebSocket = function WebSocket(url, protocols) {
      if (!(this instanceof WrappedWebSocket)) {
        throw new TypeError("Failed to construct 'WebSocket': Please use the 'new' operator.");
      }
      const parsedUrl = parseTargetWsUrl(url);
      const validatedProtocols = validateWsProtocols(protocols);
      let selfProxySocket = false;
      const proxyOriginForWs = getProxyOriginSafe();
      if (proxyOriginForWs && OrigWebSocket) {
        try {
          const asHttp = new URL(parsedUrl.href);
          if (asHttp.protocol === "wss:") asHttp.protocol = "https:";
          else if (asHttp.protocol === "ws:") asHttp.protocol = "http:";
          selfProxySocket = asHttp.origin === new URL(proxyOriginForWs).origin;
        } catch {
          selfProxySocket = false;
        }
      }

      this._parsedUrl = parsedUrl;
      this._offeredProtocols = validatedProtocols;
      this._readyState = 0;
      this._protocol = "";
      this._extensions = "";
      this._binaryType = "blob";
      this._listeners = new Map();
      this._onopen = null;
      this._onmessage = null;
      this._onerror = null;
      this._onclose = null;
      this._inner = null;
      this._aborted = false;
      this._closedEmitted = false;
      this._errorEmitted = false;

      const emitEvent = (ev) => {
        const key = ev.type;
        const propFn = this[`_on${key}`];
        if (typeof propFn === "function") {
          try {
            propFn.call(this, ev);
          } catch {
            // Isolate listener error.
          }
        }
        const list = this._listeners.get(key);
        if (list && list.length > 0) {
          for (const entry of list.slice()) {
            if (entry.once) this.removeEventListener(key, entry.listener);
            try {
              entry.listener.call(this, ev);
            } catch {
              // Isolate listener error.
            }
          }
        }
      };

      const finishClose = (code, reason, wasClean) => {
        if (this._closedEmitted) return;
        this._closedEmitted = true;
        this._readyState = 3;
        emitEvent(
          makeWsEvent("close", {
            wasClean: Boolean(wasClean),
            code: typeof code === "number" ? code : 1006,
            reason: typeof reason === "string" ? reason : "",
          }),
        );
      };

      const emitError = (err) => {
        if (this._errorEmitted) return;
        this._errorEmitted = true;
        emitEvent(makeWsEvent("error", { error: err, message: err && err.message ? err.message : "" }));
      };

      this._emitError = emitError;
      this._finishClose = finishClose;
      this._dispatchInternal = emitEvent;

      (async () => {
        try {
          if (selfProxySocket) {
            const inner =
              validatedProtocols.length > 0
                ? new OrigWebSocket(parsedUrl.href, validatedProtocols)
                : new OrigWebSocket(parsedUrl.href);
            this._attachInner(inner);
            return;
          }
          if (typeof config.webSocketConnect === "function") {
            const inner = await config.webSocketConnect({
              url: parsedUrl.href,
              protocols: validatedProtocols,
              runtime,
              OrigWebSocket,
              cookieHeader: runtime._cookieStore.getHeader(parsedUrl.href),
              origin: runtime.location.origin,
              onSetCookies: syncSetCookiesFromWs,
            });
            if (!inner) {
              throw new Error("webSocketConnect did not return a socket.");
            }
            this._attachInner(inner);
            return;
          }

          let WsClientClass = config.WebSocketClient || null;
          if (!WsClientClass) {
            const mod = await loadWsClientModule(runtime.proxyBase);
            WsClientClass = mod && mod.WormholeWebSocket;
          }
          if (typeof WsClientClass !== "function") {
            throw new Error("WormholeWebSocket client is unavailable.");
          }
          if (this._aborted) {
            finishClose(1006, "", false);
            return;
          }

          const swInit = await querySwWsHandshake(parsedUrl.href);
          if (this._aborted) {
            finishClose(1006, "", false);
            return;
          }

          const cookieHeader =
            swInit && typeof swInit.cookies === "string"
              ? swInit.cookies
              : runtime._cookieStore.getHeader(parsedUrl.href);
          const trustedCerts =
            config.trustedCerts !== undefined
              ? config.trustedCerts
              : swInit && swInit.trustedCerts !== undefined
                ? swInit.trustedCerts
                : undefined;
          const rejectUnauthorized =
            config.rejectUnauthorized !== undefined
              ? config.rejectUnauthorized
              : swInit && swInit.rejectUnauthorized !== undefined
                ? swInit.rejectUnauthorized
                : undefined;
          const userAgent =
            config.userAgent !== undefined
              ? config.userAgent
              : swInit && swInit.userAgent !== undefined
                ? swInit.userAgent
                : g.navigator && typeof g.navigator.userAgent === "string"
                  ? g.navigator.userAgent
                  : undefined;

          const swCtrl = isSharedWorkerRealm() ? null : getSwController();
          const postFn =
            swCtrl && (origSwPostMessage || (typeof swCtrl.postMessage === "function" ? swCtrl.postMessage : null));
          const bridgeTransport = swCtrl && postFn ? createMuxBridgeTransport(swCtrl, postFn) : null;
          const inner = new WsClientClass(parsedUrl.href, validatedProtocols, {
            proxyBase: runtime.proxyBase,
            token: runtime.token,
            encodeTarget:
              swInit && swInit.encodeTarget !== undefined
                ? Boolean(swInit.encodeTarget)
                : runtime.encodeTarget,
            WebSocketImpl: OrigWebSocket,
            transport: bridgeTransport || config.transport,
            cookieJar: config.cookieJar,
            origin: runtime.location.origin,
            cookieHeader,
            trustedCerts,
            rejectUnauthorized,
            userAgent,
            now: config.now,
            onSetCookies: syncSetCookiesFromWs,
          });
          this._attachInner(inner);
        } catch (err) {
          if (!this._aborted) {
            emitError(err);
          }
          finishClose(1006, "", false);
        }
      })();
    };

    WrappedWebSocket.prototype._attachInner = function _attachInner(inner) {
      this._inner = inner;
      try {
        inner.binaryType = this._binaryType;
      } catch {
        // Ignore if inner binaryType setter throws.
      }
      if (this._aborted) {
        try {
          if (typeof inner.close === "function") inner.close();
        } catch {
          // Ignore.
        }
        this._finishClose(1006, "", false);
        return;
      }
      const bindEv = (evName, handler) => {
        if (typeof inner.addEventListener === "function") {
          inner.addEventListener(evName, handler);
        } else {
          inner[`on${evName}`] = handler;
        }
      };
      bindEv("open", () => {
        if (this._aborted || this._closedEmitted) return;
        this._readyState = 1;
        this._protocol = typeof inner.protocol === "string" ? inner.protocol : "";
        this._extensions = typeof inner.extensions === "string" ? inner.extensions : "";
        this._dispatchInternal(makeWsEvent("open"));
      });
      bindEv("message", (ev) => {
        if (this._closedEmitted) return;
        this._dispatchInternal(
          makeWsEvent("message", {
            data: ev ? ev.data : undefined,
            origin: (ev && ev.origin) || this._parsedUrl.origin,
          }),
        );
      });
      bindEv("error", (ev) => {
        if (this._closedEmitted) return;
        this._emitError((ev && ev.error) || ev);
      });
      bindEv("close", (ev) => {
        this._finishClose(
          ev && typeof ev.code === "number" ? ev.code : 1006,
          ev && typeof ev.reason === "string" ? ev.reason : "",
          Boolean(ev && ev.wasClean),
        );
      });
    };

    WrappedWebSocket.prototype.addEventListener = maskNativeFn(
      {
        addEventListener(type, listener, options) {
          if (typeof listener !== "function") return;
          const key = String(type);
          let list = this._listeners.get(key);
          if (!list) {
            list = [];
            this._listeners.set(key, list);
          }
          const once = Boolean(options && typeof options === "object" && options.once);
          if (list.some((item) => item.listener === listener)) return;
          list.push({ listener, once });
        },
      }.addEventListener,
      null,
      "addEventListener",
      2,
    );

    WrappedWebSocket.prototype.removeEventListener = maskNativeFn(
      {
        removeEventListener(type, listener) {
          const key = String(type);
          const list = this._listeners.get(key);
          if (!list) return;
          const next = list.filter((item) => item.listener !== listener);
          if (next.length === 0) this._listeners.delete(key);
          else this._listeners.set(key, next);
        },
      }.removeEventListener,
      null,
      "removeEventListener",
      2,
    );

    WrappedWebSocket.prototype.dispatchEvent = maskNativeFn(
      {
        dispatchEvent(event) {
          if (!event || typeof event.type !== "string") return true;
          this._dispatchInternal(event);
          return true;
        },
      }.dispatchEvent,
      null,
      "dispatchEvent",
      1,
    );

    WrappedWebSocket.prototype.send = maskNativeFn(
      {
        send(data) {
          if (this._readyState === 0) {
            throw makeWsDomError("InvalidStateError", "Still in CONNECTING state.");
          }
          if (this._readyState !== 1 || !this._inner) return;
          this._inner.send(data);
        },
      }.send,
      null,
      "send",
      1,
    );

    WrappedWebSocket.prototype.close = maskNativeFn(
      {
        close(code, reason) {
          if (code !== undefined) {
            const numCode = Number(code);
            if (!Number.isInteger(numCode) || (numCode !== 1000 && (numCode < 3000 || numCode > 4999))) {
              throw makeWsDomError(
                "InvalidAccessError",
                `The close code must be either 1000, or between 3000 and 4999 (got ${code}).`,
              );
            }
          } else if (reason !== undefined && reason !== "") {
            throw makeWsDomError("InvalidAccessError", "Close reason requires a close code.");
          }
          if (reason !== undefined && new TextEncoder().encode(String(reason)).byteLength > 123) {
            throw makeWsDomError("SyntaxError", "The WebSocket close reason exceeds 123 UTF-8 bytes.", SyntaxError);
          }
          if (this._readyState === 2 || this._readyState === 3) return;
          if (this._readyState === 0 && !this._inner) {
            this._aborted = true;
            this._readyState = 2;
            return;
          }
          this._readyState = 2;
          if (this._inner && typeof this._inner.close === "function") {
            this._inner.close(code, reason);
          }
        },
      }.close,
      null,
      "close",
      0,
    );

    const wsProtoDescs = {
      url: {
        get() {
          return this._parsedUrl.href;
        },
        configurable: true,
      },
      readyState: {
        get() {
          return this._readyState;
        },
        configurable: true,
      },
      bufferedAmount: {
        get() {
          return this._inner && typeof this._inner.bufferedAmount === "number"
            ? this._inner.bufferedAmount
            : 0;
        },
        configurable: true,
      },
      extensions: {
        get() {
          return this._extensions;
        },
        configurable: true,
      },
      protocol: {
        get() {
          return this._protocol;
        },
        configurable: true,
      },
      binaryType: {
        get() {
          return this._binaryType;
        },
        set(val) {
          if (val === "blob" || val === "arraybuffer") {
            this._binaryType = val;
            if (this._inner) {
              try {
                this._inner.binaryType = val;
              } catch {
                // Ignore.
              }
            }
          }
        },
        configurable: true,
      },
      onopen: {
        get() {
          return this._onopen;
        },
        set(fn) {
          this._onopen = typeof fn === "function" ? fn : null;
        },
        configurable: true,
      },
      onmessage: {
        get() {
          return this._onmessage;
        },
        set(fn) {
          this._onmessage = typeof fn === "function" ? fn : null;
        },
        configurable: true,
      },
      onerror: {
        get() {
          return this._onerror;
        },
        set(fn) {
          this._onerror = typeof fn === "function" ? fn : null;
        },
        configurable: true,
      },
      onclose: {
        get() {
          return this._onclose;
        },
        set(fn) {
          this._onclose = typeof fn === "function" ? fn : null;
        },
        configurable: true,
      },
    };
    for (const [k, d] of Object.entries(wsProtoDescs)) {
      if (typeof d.get === "function") maskNativeFn(d.get, null, `get ${k}`, 0);
      if (typeof d.set === "function") maskNativeFn(d.set, null, `set ${k}`, 1);
    }
    Object.defineProperties(WrappedWebSocket.prototype, wsProtoDescs);

    for (const [k, v] of [
      ["CONNECTING", 0],
      ["OPEN", 1],
      ["CLOSING", 2],
      ["CLOSED", 3],
    ]) {
      WrappedWebSocket[k] = v;
      WrappedWebSocket.prototype[k] = v;
    }

    maskNativeFn(WrappedWebSocket, OrigWebSocket, "WebSocket", 1);
    defineNonEnumerable(g, "WebSocket", WrappedWebSocket);
  }

  // --- 6. Worker, SharedWorker, importScripts ---
  for (const ctorName of ["Worker", "SharedWorker"]) {
    if (typeof g[ctorName] === "function") {
      const OrigWorker = g[ctorName];
      const WrappedWorker = function (scriptURL, options) {
        const s = String(scriptURL ?? "");
        const rewritten = isLeftAloneScheme(s) ? s : runtime.rewriteUrl(s);
        return options !== undefined ? new OrigWorker(rewritten, options) : new OrigWorker(rewritten);
      };
      WrappedWorker.prototype = OrigWorker.prototype;
      try {
        Object.defineProperty(OrigWorker.prototype, "constructor", {
          value: WrappedWorker,
          writable: true,
          configurable: true,
        });
      } catch {
        // Ignore.
      }
      maskNativeFn(WrappedWorker, OrigWorker, ctorName, 1);
      defineNonEnumerable(g, ctorName, WrappedWorker);
    }
  }

  if (typeof g.importScripts === "function") {
    patchMethod(
      [g],
      "importScripts",
      (origImportScripts) =>
        ({
          importScripts(...urls) {
            const rewritten = urls.map((u) => {
              const s = String(u ?? "");
              return isLeftAloneScheme(s) ? s : runtime.rewriteUrl(s);
            });
            return origImportScripts.apply(this === undefined ? g : this, rewritten);
          },
        }).importScripts,
      0,
    );
  }

  // --- 7. window.open (with in-proxy virtual popup fallback for OAuth/sandboxed frames) ---
  function markPopupProxyUrl(proxyUrl) {
    const raw = String(proxyUrl || "");
    if (!raw || /^about:blank$/i.test(raw)) return raw;
    let parsed;
    try {
      parsed = new URL(raw, runtime.proxyBase || undefined);
    } catch {
      return raw;
    }
    const marker = `${runtime.proxyPrefix || "/frame/v2"}/`;
    const path = parsed.pathname;
    const idx = path.indexOf(marker);
    if (idx === -1) return raw;
    const after = path.slice(idx + marker.length);
    const slash = after.indexOf("/");
    if (slash <= 0) return raw;
    const rest = after.slice(slash + 1);
    if (rest.startsWith("popup/")) return parsed.href;
    parsed.pathname = `${path.slice(0, idx)}${marker}${after.slice(0, slash)}/popup/${rest}`;
    return parsed.href;
  }

  function setPopupSource(frame, src) {
    const destination = getRemoteDestination(runtime.unwrapUrl(src));
    if (destination !== null) {
      const shell = buildRemoteShell(destination, true);
      withDomHookGuard(() => frame.setAttribute("src", shell));
    } else {
      frame.setAttribute("src", markPopupProxyUrl(src));
    }
  }

  function openVirtualPopup(finalSrc, targetName, openerWin) {
    const hostWin = unwrapCrossWindow(runtime.checkTop()) || g;
    const hostDoc = hostWin && hostWin.document ? hostWin.document : doc;
    if (!hostDoc || typeof hostDoc.createElement !== "function") {
      return null;
    }
    const cleanName = typeof targetName === "string" ? targetName.trim() : "";
    const namedKey =
      cleanName && !/^(_blank|_self|_top|_parent)$/i.test(cleanName) ? cleanName : "";
    if (!hostWin.__wormholeOpenPopups) {
      defineNonEnumerable(hostWin, "__wormholeOpenPopups", new Map());
    }
    if (namedKey) {
      const existingMeta = hostWin.__wormholeOpenPopups.get(namedKey);
      if (
        existingMeta &&
        !existingMeta.closed &&
        existingMeta.frameEl &&
        existingMeta.frameEl.isConnected
      ) {
        if (finalSrc && !/^about:blank$/i.test(finalSrc)) {
          setPopupSource(existingMeta.frameEl, finalSrc);
        }
        return wrapCrossWindow(existingMeta.frameEl.contentWindow);
      }
    }

    const overlay = hostDoc.createElement("div");
    overlay.setAttribute("data-wormhole-popup-overlay", "1");
    overlay.setAttribute(
      "style",
      "position:fixed;inset:0;z-index:2147483647;background:rgba(15,23,42,0.58);display:flex;align-items:center;justify-content:center;padding:16px;box-sizing:border-box;",
    );

    const dialog = hostDoc.createElement("div");
    dialog.setAttribute(
      "style",
      "width:min(520px,100%);height:min(700px,92vh);background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 24px 48px rgba(0,0,0,0.38);display:flex;flex-direction:column;border:1px solid rgba(148,163,184,0.35);",
    );

    const bar = hostDoc.createElement("div");
    bar.setAttribute(
      "style",
      "display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 12px;background:#0f172a;color:#e2e8f0;font:500 12px/1.3 system-ui,-apple-system,sans-serif;flex-shrink:0;",
    );

    const titleEl = hostDoc.createElement("span");
    titleEl.setAttribute(
      "style",
      "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;opacity:0.9;",
    );
    const updatePopupBarTitle = (rawHref) => {
      const unwrapped = runtime.unwrapUrl(String(rawHref || ""));
      try {
        const u = new URL(unwrapped);
        titleEl.textContent = u.host || unwrapped;
      } catch {
        titleEl.textContent = unwrapped || "Authentication";
      }
    };
    updatePopupBarTitle(finalSrc === "about:blank" ? "" : finalSrc);

    const closeBtn = hostDoc.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "Close";
    closeBtn.setAttribute(
      "style",
      "border:1px solid rgba(148,163,184,0.4);background:rgba(255,255,255,0.08);color:#f8fafc;border-radius:6px;padding:3px 9px;cursor:pointer;font:inherit;",
    );

    const frameEl = hostDoc.createElement("iframe");
    frameEl.setAttribute("data-wormhole-popup", "1");
    frameEl.setAttribute("style", "flex:1 1 auto;width:100%;height:100%;border:0;background:#fff;");
    if (namedKey) frameEl.name = namedKey;

    const meta = {
      opener: openerWin || g,
      frameEl,
      overlay,
      name: namedKey,
      closed: false,
      closePopup: null,
    };
    meta.closePopup = () => {
      if (meta.closed) return;
      meta.closed = true;
      if (namedKey && hostWin.__wormholeOpenPopups.get(namedKey) === meta) {
        hostWin.__wormholeOpenPopups.delete(namedKey);
      }
      try {
        if (overlay.style) overlay.style.display = "none";
      } catch {
        // Ignore style errors.
      }
      const removeOverlay = () => {
        try {
          if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
        } catch {
          // Ignore DOM removal errors.
        }
      };
      // Keep the hidden iframe attached briefly so async window.opener.postMessage()
      // calls made right before window.close() keep a live event.source during dispatch.
      if (typeof g.setTimeout === "function") {
        const timer = g.setTimeout(removeOverlay, 150);
        if (timer && typeof timer.unref === "function") timer.unref();
      } else {
        removeOverlay();
      }
    };
    frameEl[POPUP_META] = meta;
    closeBtn.addEventListener("click", meta.closePopup);
    frameEl.addEventListener("load", () => {
      try {
        const cw = frameEl.contentWindow;
        const innerTarget =
          (cw && cw.__wormholeRuntime && cw.__wormholeRuntime.targetUrl) ||
          (cw && cw.location && cw.location.href) ||
          "";
        if (innerTarget && innerTarget !== "about:blank") {
          updatePopupBarTitle(innerTarget);
        }
      } catch {
        // Ignore.
      }
    });

    bar.appendChild(titleEl);
    bar.appendChild(closeBtn);
    dialog.appendChild(bar);
    dialog.appendChild(frameEl);
    overlay.appendChild(dialog);

    const mountPoint = hostDoc.body || hostDoc.documentElement;
    if (!mountPoint || typeof mountPoint.appendChild !== "function") {
      return null;
    }
    if (namedKey) {
      hostWin.__wormholeOpenPopups.set(namedKey, meta);
    }
    mountPoint.appendChild(overlay);
    const popupSrc = finalSrc || "about:blank";
    setPopupSource(frameEl, popupSrc);

    const cw = unwrapCrossWindow(frameEl.contentWindow);
    if (cw && popupSrc === "about:blank") trackBlankPopup(cw, true);
    return cw ? wrapCrossWindow(cw) : null;
  }

  if (typeof g.open === "function") {
    patchMethod(
      [g],
      "open",
      (origOpen) =>
        ({
          open(url, target, features) {
            const targetStr = typeof target === "string" ? target.trim() : "";
            const lowerTarget = targetStr.toLowerCase();
            const featuresStr = typeof features === "string" ? features.trim() : "";
            const suppressOpener = Array.from(
              featuresStr.matchAll(/(?:^|[\s,])(?:noopener|noreferrer)(?:\s*=\s*([^\s,]*))?(?=$|[\s,])/gi),
            ).some(([, value]) =>
              value === undefined || value === "" || /^(?:yes|true)$/i.test(value) || Boolean(parseInt(value, 10)),
            );
            const rawUrlStr = url === undefined || url === null ? "" : String(url).trim();
            const isBlankTargetUrl = !rawUrlStr || /^about:blank$/i.test(rawUrlStr);
            const inPlace = lowerTarget === "_self" || lowerTarget === "_top" || lowerTarget === "_parent";
            const isNamedPopup = Boolean(targetStr && lowerTarget !== "_blank" && !inPlace);
            const wantsPopupWindow = Boolean(
              featuresStr || isNamedPopup || (isBlankTargetUrl && !inPlace),
            );

            let rewrittenUrl = isBlankTargetUrl ? "about:blank" : url;
            if (!isBlankTargetUrl && url !== undefined && url !== null) {
              rewrittenUrl = runtime._rewriteAttrUrlOrJs(String(url));
            }

            if (bridgeEnabled && !wantsPopupWindow && url !== undefined && url !== null) {
              if (rawUrlStr && !/^about:blank$/i.test(rawUrlStr) && !isLeftAloneScheme(rawUrlStr) && !isJavaScriptUrl(rawUrlStr)) {
                try {
                  const unwrapped = runtime.unwrapUrl(rawUrlStr);
                  const resolved = new URL(unwrapped, runtime.targetUrl);
                  if (getRemoteDestination(resolved.href) !== null) {
                    return openVirtualPopup(rewrittenUrl, targetStr, g);
                  }
                  if (resolved.protocol === "http:" || resolved.protocol === "https:") {
                    postDemoBridge({
                      type: "wormhole:open-tab",
                      url: resolved.href,
                      title: "",
                      activate: true,
                      fallbackCurrentTab: true,
                    });
                    return null;
                  }
                } catch {
                  // Fall through to normal window.open on invalid URL.
                }
              }
            }

            let safeTarget = target;
            if (lowerTarget === "_top" || lowerTarget === "_parent") {
              safeTarget = "_self";
            }
            // Inside an embedded iframe, a real window.open() popup can cross browser
            // storage partitions (losing the iframe's Service Worker and cookie jar)
            // and leaves the embedded browser. Always host OAuth/login popups inside
            // an in-frame virtual popup modal so they share the exact same SW & jar.
            if (
              remoteEnabled &&
              !inPlace &&
              !suppressOpener &&
              url !== undefined &&
              url !== null &&
              rawUrlStr &&
              !/^about:blank$/i.test(rawUrlStr) &&
              !isLeftAloneScheme(rawUrlStr) &&
              !isJavaScriptUrl(rawUrlStr)
            ) {
              try {
                const unwrapped = runtime.unwrapUrl(rawUrlStr);
                const resolved = new URL(unwrapped, runtime.targetUrl);
                const dest = getRemoteDestination(resolved.href);
                if (dest !== null) {
                  const popupWin = openVirtualPopup(rewrittenUrl, targetStr, g);
                  if (popupWin) return popupWin;
                  if (dest && origOpen) {
                    const remoteWin = origOpen.call(
                      this === undefined ? g : this,
                      buildRemoteShell(dest, true),
                      safeTarget,
                      features,
                    );
                    return remoteWin ? wrapCrossWindow(remoteWin) : remoteWin;
                  }
                }
              } catch {
                // Fall through to standard popup handling.
              }
            }
            if (
              embeddedInHost &&
              (wantsPopupWindow || (!bridgeEnabled && lowerTarget === "_blank")) &&
              !inPlace &&
              !suppressOpener
            ) {
              return openVirtualPopup(
                typeof rewrittenUrl === "string" ? rewrittenUrl : "about:blank",
                targetStr,
                g,
              );
            }
            let opened = null;
            if (!(bridgeEnabled && !wantsPopupWindow)) {
              try {
                opened = origOpen.call(this === undefined ? g : this, rewrittenUrl, safeTarget, features);
              } catch {
                opened = null;
              }
            }
            if (opened) {
              if (isBlankTargetUrl && wantsPopupWindow && !suppressOpener) trackBlankPopup(opened, false);
              return wrapCrossWindow(opened);
            }
            // A successful noopener open also returns null. Do not open a second window with an opener.
            if (suppressOpener) return null;
            if (wantsPopupWindow || lowerTarget === "_blank") {
              return openVirtualPopup(
                typeof rewrittenUrl === "string" ? rewrittenUrl : "about:blank",
                targetStr,
                g,
              );
            }
            return opened;
          },
        }).open,
      0,
    );
  }

  // --- 8. History pushState / replaceState + popstate/hashchange sync + embedded scroll containment ---
  const origHistoryMethods = { pushState: null, replaceState: null };
    if (g.history && typeof g.history === "object") {
    const histProto = g.History && g.History.prototype;
    for (const methodName of ["pushState", "replaceState"]) {
      const origDesc = getPropDescriptor(g.history, methodName);
      const origFn =
        origDesc && typeof origDesc.desc.value === "function"
          ? origDesc.desc.value
          : typeof g.history[methodName] === "function"
            ? g.history[methodName]
            : null;
      if (origFn) {
        origHistoryMethods[methodName] = origFn;
        const target = Object.prototype.hasOwnProperty.call(g.history, methodName)
          ? g.history
          : histProto || g.history;
        patchMethod(
          [target, g.history],
          methodName,
          () =>
            ({
              [methodName](state, unused, url) {
                if (url !== undefined && url !== null && String(url) !== "") {
                  const rawUrl = String(url);
                  const resolvedTarget = new URL(
                    runtime.unwrapUrl(rawUrl),
                    runtime.targetUrl,
                  );
                  if (resolvedTarget.protocol === "http:" || resolvedTarget.protocol === "https:") {
                    if (resolvedTarget.origin !== runtime.location.origin) {
                      throw makeSecurityError(
                        g,
                        `Failed to execute '${methodName}' on 'History': cross-origin URL '${resolvedTarget.href}'.`,
                      );
                    }
                    const proxied = formatProxyUrl(
                      runtime.proxyBase,
                      runtime.proxyPrefix,
                      runtime.token,
                      resolvedTarget.href,
                      runtime.encodeTarget,
                    );
                    runtime._updateTargetUrl(resolvedTarget.href);
                    if (bridgeEnabled) {
                      notifyDemoBridgeNavigated(methodName === "pushState" ? "push" : "replace", resolvedTarget.href);
                    }
                    return origFn.call(this, state, unused, proxied);
                  }
                }
                return origFn.apply(this, arguments);
              },
            })[methodName],
          2,
        );
      }
    }
  }

  function isEmbeddedInHostFrame() {
    if (getWindowPopupMeta(g)) return true;
    try {
      const realTop = g.top;
      if (!realTop || realTop === g) return false;
      const topProxied = unwrapCrossWindow(runtime.checkTop());
      if (!topProxied) return true;
      const topParent = topProxied.parent;
      return Boolean(topParent && topParent !== topProxied);
    } catch {
      return true;
    }
  }

  const embeddedInHost = Boolean(doc && typeof doc === "object" && isEmbeddedInHostFrame());

  function getRawFrameElementSafe(win) {
    if (!win) return null;
    try {
      const rawFn = win[RAW_FRAME_ELEMENT_FN];
      if (typeof rawFn === "function") return rawFn();
      return win.frameElement || null;
    } catch {
      return null;
    }
  }

  function parseCssPx(val) {
    if (typeof val !== "string" || !val) return 0;
    const n = parseFloat(val);
    return Number.isFinite(n) ? n : 0;
  }

  function getComputedStyleSafe(win, el) {
    if (!win || typeof win.getComputedStyle !== "function" || !el) return null;
    try {
      return win.getComputedStyle(el);
    } catch {
      return null;
    }
  }

  function computeAxisScrollDelta(elStart, elEnd, viewStart, viewEnd, align) {
    if (align === "start") return elStart - viewStart;
    if (align === "end") return elEnd - viewEnd;
    if (align === "center") return (elStart + elEnd) / 2 - (viewStart + viewEnd) / 2;
    const elSize = elEnd - elStart;
    const viewSize = viewEnd - viewStart;
    if (elStart < viewStart && elEnd > viewEnd) return 0;
    if (elStart < viewStart) {
      return elSize <= viewSize ? elStart - viewStart : elEnd - viewEnd;
    }
    if (elEnd > viewEnd) {
      return elSize <= viewSize ? elEnd - viewEnd : elStart - viewStart;
    }
    return 0;
  }

  function applyElementScroll(container, left, top, behavior) {
    if (typeof container.scrollTo === "function") {
      try {
        container.scrollTo({ left, top, behavior });
        return;
      } catch {
        try {
          container.scrollTo(left, top);
          return;
        } catch {
          // Fall through to scrollLeft/scrollTop.
        }
      }
    }
    if ("scrollLeft" in container) container.scrollLeft = left;
    if ("scrollTop" in container) container.scrollTop = top;
  }

  function applyViewportScroll(win, rootScroller, left, top, behavior) {
    if (win && typeof win.scrollTo === "function") {
      try {
        win.scrollTo({ left, top, behavior });
        return;
      } catch {
        try {
          win.scrollTo(left, top);
          return;
        } catch {
          // Fall through to scrollingElement.
        }
      }
    }
    if (rootScroller) {
      if ("scrollLeft" in rootScroller) rootScroller.scrollLeft = left;
      if ("scrollTop" in rootScroller) rootScroller.scrollTop = top;
    }
  }

  function getParentNodeOrHost(node) {
    if (!node) return null;
    if (node.parentElement) return node.parentElement;
    const p = node.parentNode;
    if (p && p.nodeType === 11 && p.host) return p.host;
    return null;
  }

  function normalizeScrollIntoViewArgs(rawArg) {
    if (rawArg === undefined || rawArg === null || rawArg === true) {
      return { behavior: "auto", block: "start", inline: "nearest" };
    }
    if (rawArg === false) {
      return { behavior: "auto", block: "end", inline: "nearest" };
    }
    if (typeof rawArg === "object") {
      const b = rawArg.behavior;
      const behavior = b === "smooth" || b === "instant" ? b : "auto";
      const blk = rawArg.block;
      const block =
        blk === "start" || blk === "center" || blk === "end" || blk === "nearest"
          ? blk
          : "start";
      const inl = rawArg.inline;
      const inline =
        inl === "start" || inl === "center" || inl === "end" || inl === "nearest"
          ? inl
          : "nearest";
      return { behavior, block, inline };
    }
    return { behavior: "auto", block: "start", inline: "nearest" };
  }

  function isElementScrollNeededInEmbedded(el) {
    if (!el || el.isConnected === false || typeof el.getBoundingClientRect !== "function") {
      return false;
    }
    const boundaryWin = getWindowPopupMeta(g) ? g : unwrapCrossWindow(runtime.checkTop()) || g;
    let curWin = g;
    let curDoc = el.ownerDocument || doc;
    if (!curDoc) return false;
    const elRect = el.getBoundingClientRect();
    const elStyle = getComputedStyleSafe(curWin, el);
    const box = {
      left: elRect.left - parseCssPx(elStyle && elStyle.scrollMarginLeft),
      top: elRect.top - parseCssPx(elStyle && elStyle.scrollMarginTop),
      right: elRect.right + parseCssPx(elStyle && elStyle.scrollMarginRight),
      bottom: elRect.bottom + parseCssPx(elStyle && elStyle.scrollMarginBottom),
    };
    let node = getParentNodeOrHost(el);
    while (curWin && curDoc) {
      const rootEl = curDoc.documentElement;
      const rootScroller = curDoc.scrollingElement || rootEl || curDoc.body;
      let fixedToViewport = Boolean(elStyle && elStyle.position === "fixed");
      while (node) {
        if (node !== rootEl && node !== rootScroller) {
          const style = getComputedStyleSafe(curWin, node);
          if (
            style &&
            ((style.transform && style.transform !== "none") ||
              (style.perspective && style.perspective !== "none") ||
              (style.filter && style.filter !== "none") ||
              (style.backdropFilter && style.backdropFilter !== "none"))
          ) {
            fixedToViewport = false;
          }
          if (!fixedToViewport && typeof node.getBoundingClientRect === "function") {
            const ox = style ? style.overflowX : "";
            const oy = style ? style.overflowY : "";
            const canX =
              (style ? ox === "auto" || ox === "scroll" || ox === "overlay" : true) &&
              (node.scrollWidth || 0) > (node.clientWidth || 0);
            const canY =
              (style ? oy === "auto" || oy === "scroll" || oy === "overlay" : true) &&
              (node.scrollHeight || 0) > (node.clientHeight || 0);
            if (canX || canY) {
              const r = node.getBoundingClientRect();
              const cl = r.left + (node.clientLeft || 0);
              const ct = r.top + (node.clientTop || 0);
              const cr = cl + (node.clientWidth || 0);
              const cb = ct + (node.clientHeight || 0);
              const pl = parseCssPx(style && style.scrollPaddingLeft);
              const pt = parseCssPx(style && style.scrollPaddingTop);
              const pr = parseCssPx(style && style.scrollPaddingRight);
              const pb = parseCssPx(style && style.scrollPaddingBottom);
              if (
                (canX && computeAxisScrollDelta(box.left, box.right, cl + pl, cr - pr, "nearest") !== 0) ||
                (canY && computeAxisScrollDelta(box.top, box.bottom, ct + pt, cb - pb, "nearest") !== 0)
              ) {
                return true;
              }
            }
          }
        }
        node = getParentNodeOrHost(node);
      }
      if (!fixedToViewport) {
        const vpW = (rootEl && rootEl.clientWidth) || curWin.innerWidth || (rootScroller && rootScroller.clientWidth) || 0;
        const vpH = (rootEl && rootEl.clientHeight) || curWin.innerHeight || (rootScroller && rootScroller.clientHeight) || 0;
        const rStyle = getComputedStyleSafe(curWin, rootEl || rootScroller);
        const pl = parseCssPx(rStyle && rStyle.scrollPaddingLeft);
        const pt = parseCssPx(rStyle && rStyle.scrollPaddingTop);
        const pr = parseCssPx(rStyle && rStyle.scrollPaddingRight);
        const pb = parseCssPx(rStyle && rStyle.scrollPaddingBottom);
        const maxX = rootScroller ? Math.max(0, (rootScroller.scrollWidth || 0) - vpW) : 0;
        const maxY = rootScroller ? Math.max(0, (rootScroller.scrollHeight || 0) - vpH) : 0;
        if (
          (maxX > 0 && computeAxisScrollDelta(box.left, box.right, pl, vpW - pr, "nearest") !== 0) ||
          (maxY > 0 && computeAxisScrollDelta(box.top, box.bottom, pt, vpH - pb, "nearest") !== 0)
        ) {
          return true;
        }
      }
      if (curWin === boundaryWin) break;
      const frameEl = getRawFrameElementSafe(curWin);
      const rawParent = frameEl && frameEl.ownerDocument && frameEl.ownerDocument.defaultView;
      const parentWin = rawParent ? unwrapCrossWindow(rawParent) : null;
      if (!frameEl || !parentWin || !runtime._isProxiedWormholeWindow(parentWin)) break;
      if (typeof frameEl.getBoundingClientRect !== "function") break;
      const fr = frameEl.getBoundingClientRect();
      const ox = fr.left + (frameEl.clientLeft || 0);
      const oy = fr.top + (frameEl.clientTop || 0);
      box.left += ox;
      box.right += ox;
      box.top += oy;
      box.bottom += oy;
      curWin = parentWin;
      curDoc = frameEl.ownerDocument;
      node = getParentNodeOrHost(frameEl);
    }
    return false;
  }

  function scrollIntoViewWithinEmbedded(el, rawArg) {
    if (!el || el.isConnected === false || typeof el.getBoundingClientRect !== "function") {
      return;
    }
    if (typeof el.getClientRects === "function" && el.getClientRects().length === 0) {
      const st = getComputedStyleSafe(g, el);
      if (st && st.display === "none") return;
    }
    const opts = normalizeScrollIntoViewArgs(rawArg);
    const boundaryWin = getWindowPopupMeta(g) ? g : unwrapCrossWindow(runtime.checkTop()) || g;
    let curWin = g;
    let curDoc = el.ownerDocument || doc;
    if (!curDoc) return;

    const elRect = el.getBoundingClientRect();
    const elStyle = getComputedStyleSafe(curWin, el);
    const box = {
      left: elRect.left - parseCssPx(elStyle && elStyle.scrollMarginLeft),
      top: elRect.top - parseCssPx(elStyle && elStyle.scrollMarginTop),
      right: elRect.right + parseCssPx(elStyle && elStyle.scrollMarginRight),
      bottom: elRect.bottom + parseCssPx(elStyle && elStyle.scrollMarginBottom),
    };

    let node = getParentNodeOrHost(el);
    let fixedToViewport = Boolean(elStyle && elStyle.position === "fixed");

    while (curWin && curDoc) {
      const rootEl = curDoc.documentElement;
      const rootScroller = curDoc.scrollingElement || rootEl || curDoc.body;

      while (node) {
        if (node !== rootEl && node !== rootScroller) {
          const style = getComputedStyleSafe(curWin, node);
          if (
            style &&
            ((style.transform && style.transform !== "none") ||
              (style.perspective && style.perspective !== "none") ||
              (style.filter && style.filter !== "none") ||
              (style.backdropFilter && style.backdropFilter !== "none"))
          ) {
            fixedToViewport = false;
          }
          if (!fixedToViewport && typeof node.getBoundingClientRect === "function") {
            const ox = style ? style.overflowX : "";
            const oy = style ? style.overflowY : "";
            const canX =
              (style ? ox === "auto" || ox === "scroll" || ox === "overlay" : true) &&
              (node.scrollWidth || 0) > (node.clientWidth || 0);
            const canY =
              (style ? oy === "auto" || oy === "scroll" || oy === "overlay" : true) &&
              (node.scrollHeight || 0) > (node.clientHeight || 0);
            if (canX || canY) {
              const cRect = node.getBoundingClientRect();
              const cLeft = cRect.left + (node.clientLeft || 0);
              const cTop = cRect.top + (node.clientTop || 0);
              const cRight = cLeft + (node.clientWidth || 0);
              const cBottom = cTop + (node.clientHeight || 0);
              const padLeft = parseCssPx(style && style.scrollPaddingLeft);
              const padTop = parseCssPx(style && style.scrollPaddingTop);
              const padRight = parseCssPx(style && style.scrollPaddingRight);
              const padBottom = parseCssPx(style && style.scrollPaddingBottom);
              const dx = canX
                ? computeAxisScrollDelta(box.left, box.right, cLeft + padLeft, cRight - padRight, opts.inline)
                : 0;
              const dy = canY
                ? computeAxisScrollDelta(box.top, box.bottom, cTop + padTop, cBottom - padBottom, opts.block)
                : 0;
              const curLeft = node.scrollLeft || 0;
              const curTop = node.scrollTop || 0;
              const maxLeft = Math.max(0, (node.scrollWidth || 0) - (node.clientWidth || 0));
              const maxTop = Math.max(0, (node.scrollHeight || 0) - (node.clientHeight || 0));
              const nextLeft = Math.min(maxLeft, Math.max(0, curLeft + dx));
              const nextTop = Math.min(maxTop, Math.max(0, curTop + dy));
              const appliedDx = nextLeft - curLeft;
              const appliedDy = nextTop - curTop;
              if (appliedDx !== 0 || appliedDy !== 0) {
                applyElementScroll(node, nextLeft, nextTop, opts.behavior);
                box.left -= appliedDx;
                box.right -= appliedDx;
                box.top -= appliedDy;
                box.bottom -= appliedDy;
              }
            }
          }
        }
        node = getParentNodeOrHost(node);
      }

      if (!fixedToViewport) {
        const vpWidth =
          (rootEl && rootEl.clientWidth) ||
          curWin.innerWidth ||
          (rootScroller && rootScroller.clientWidth) ||
          0;
        const vpHeight =
          (rootEl && rootEl.clientHeight) ||
          curWin.innerHeight ||
          (rootScroller && rootScroller.clientHeight) ||
          0;
        const rootStyle = getComputedStyleSafe(curWin, rootEl || rootScroller);
        const padLeft = parseCssPx(rootStyle && rootStyle.scrollPaddingLeft);
        const padTop = parseCssPx(rootStyle && rootStyle.scrollPaddingTop);
        const padRight = parseCssPx(rootStyle && rootStyle.scrollPaddingRight);
        const padBottom = parseCssPx(rootStyle && rootStyle.scrollPaddingBottom);
        const curX =
          curWin.scrollX !== undefined
            ? curWin.scrollX
            : curWin.pageXOffset !== undefined
              ? curWin.pageXOffset
              : rootScroller
                ? rootScroller.scrollLeft || 0
                : 0;
        const curY =
          curWin.scrollY !== undefined
            ? curWin.scrollY
            : curWin.pageYOffset !== undefined
              ? curWin.pageYOffset
              : rootScroller
                ? rootScroller.scrollTop || 0
                : 0;
        const maxX = rootScroller ? Math.max(0, (rootScroller.scrollWidth || 0) - vpWidth) : 0;
        const maxY = rootScroller ? Math.max(0, (rootScroller.scrollHeight || 0) - vpHeight) : 0;
        const dx =
          maxX > 0
            ? computeAxisScrollDelta(box.left, box.right, padLeft, vpWidth - padRight, opts.inline)
            : 0;
        const dy =
          maxY > 0
            ? computeAxisScrollDelta(box.top, box.bottom, padTop, vpHeight - padBottom, opts.block)
            : 0;
        const nextX = Math.min(maxX, Math.max(0, curX + dx));
        const nextY = Math.min(maxY, Math.max(0, curY + dy));
        const appliedDx = nextX - curX;
        const appliedDy = nextY - curY;
        if (appliedDx !== 0 || appliedDy !== 0) {
          applyViewportScroll(curWin, rootScroller, nextX, nextY, opts.behavior);
          box.left -= appliedDx;
          box.right -= appliedDx;
          box.top -= appliedDy;
          box.bottom -= appliedDy;
        }
      }

      if (curWin === boundaryWin) break;
      const frameEl = getRawFrameElementSafe(curWin);
      const rawParent = frameEl && frameEl.ownerDocument && frameEl.ownerDocument.defaultView;
      const parentWin = rawParent ? unwrapCrossWindow(rawParent) : null;
      if (!frameEl || !parentWin || !runtime._isProxiedWormholeWindow(parentWin)) break;
      if (typeof frameEl.getBoundingClientRect !== "function") break;
      const fRect = frameEl.getBoundingClientRect();
      const cLeft = fRect.left + (frameEl.clientLeft || 0);
      const cTop = fRect.top + (frameEl.clientTop || 0);
      const cRight = cLeft + (frameEl.clientWidth || fRect.width || 0);
      const cBottom = cTop + (frameEl.clientHeight || fRect.height || 0);
      box.left += cLeft;
      box.right += cLeft;
      box.top += cTop;
      box.bottom += cTop;
      if (cRight > cLeft && box.right > cLeft && box.left < cRight) {
        box.left = Math.max(box.left, cLeft);
        box.right = Math.min(box.right, cRight);
      }
      if (cBottom > cTop && box.bottom > cTop && box.top < cBottom) {
        box.top = Math.max(box.top, cTop);
        box.bottom = Math.min(box.bottom, cBottom);
      }
      curWin = parentWin;
      curDoc = frameEl.ownerDocument;
      node = getParentNodeOrHost(frameEl);
      const fStyle = getComputedStyleSafe(curWin, frameEl);
      fixedToViewport = Boolean(fStyle && fStyle.position === "fixed");
    }
  }

  function findFragmentTarget(documentObj, hash) {
    if (!documentObj || !hash || hash === "#") return null;
    const rawId = hash.slice(1);
    if (!rawId) return null;
    const candidates = [rawId];
    try {
      const decoded = decodeURIComponent(rawId);
      if (decoded && decoded !== rawId) candidates.unshift(decoded);
    } catch {
      // Keep rawId on malformed percent-encoding.
    }
    if (typeof documentObj.getElementById === "function") {
      for (const id of candidates) {
        const byId = documentObj.getElementById(id);
        if (byId) return byId;
      }
    }
    if (typeof documentObj.getElementsByName === "function") {
      for (const id of candidates) {
        const named = documentObj.getElementsByName(id);
        if (named && named.length > 0) {
          for (let i = 0; i < named.length; i += 1) {
            const el = named[i];
            if (el && String(el.tagName || "").toUpperCase() === "A") return el;
          }
        }
      }
    }
    return null;
  }

  function scrollToFragmentWithinEmbedded(hash) {
    if (!doc) return;
    const targetEl = findFragmentTarget(doc, hash);
    if (targetEl) {
      scrollIntoViewWithinEmbedded(targetEl, {
        block: "start",
        inline: "nearest",
        behavior: "auto",
      });
      return;
    }
    const rawId = typeof hash === "string" && hash.startsWith("#") ? hash.slice(1) : "";
    if (!hash || hash === "#" || rawId.toLowerCase() === "top") {
      const rootScroller = doc.scrollingElement || doc.documentElement || doc.body;
      applyViewportScroll(g, rootScroller, 0, 0, "auto");
    }
  }

  function navigateToSameDocumentFragment(nextHref, mode = "assign", prevHrefOverride = null) {
    const oldHref = prevHrefOverride !== null ? prevHrefOverride : runtime.targetUrl;
    let oldHash = "";
    try {
      oldHash = new URL(oldHref).hash;
    } catch {
      oldHash = "";
    }
    let nextUrl;
    try {
      nextUrl = new URL(nextHref, runtime.targetUrl);
    } catch {
      return;
    }
    const nextHash = nextUrl.hash;
    const hashChanged = oldHash !== nextHash;
    const proxiedHref = formatProxyUrl(
      runtime.proxyBase,
      runtime.proxyPrefix,
      runtime.token,
      nextUrl.href,
      runtime.encodeTarget,
      runtime.location._isPopupDocument(),
    );
    if (g.history && typeof g.history === "object") {
      const histFn =
        mode === "replace"
          ? origHistoryMethods.replaceState
          : hashChanged
            ? origHistoryMethods.pushState
            : null;
      if (typeof histFn === "function") {
        try {
          histFn.call(g.history, null, "", proxiedHref);
        } catch {
          // Ignore restricted history state updates.
        }
      }
    }
    runtime._updateTargetUrl(nextUrl.href);
    scrollToFragmentWithinEmbedded(nextHash);
    if (hashChanged) {
      if (typeof g.dispatchEvent === "function") {
        try {
          const ev =
            typeof g.HashChangeEvent === "function"
              ? new g.HashChangeEvent("hashchange", { oldURL: oldHref, newURL: nextUrl.href })
              : typeof g.Event === "function"
                ? new g.Event("hashchange")
                : null;
          if (ev) g.dispatchEvent(ev);
        } catch {
          // Ignore dispatchEvent failures.
        }
      }
      if (bridgeEnabled) {
        notifyDemoBridgeNavigated(mode === "replace" ? "replace" : "hash", nextUrl.href);
      }
    }
  }

  if (embeddedInHost) {
    // Contain wheel/touch scroll chaining inside the embedded document root.
    const rule = ":root{overscroll-behavior:contain!important;}";
    let installedSheet = false;
    try {
      if (
        typeof g.CSSStyleSheet === "function" &&
        doc.adoptedStyleSheets &&
        typeof doc.adoptedStyleSheets[Symbol.iterator] === "function"
      ) {
        const sheet = new g.CSSStyleSheet();
        if (typeof sheet.replaceSync === "function") {
          sheet.replaceSync(rule);
          doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
          installedSheet = true;
        }
      }
    } catch {
      installedSheet = false;
    }
    if (!installedSheet) {
      try {
        const existing =
          typeof doc.querySelector === "function"
            ? doc.querySelector("style[data-wormhole-scroll]")
            : null;
        if (!existing && typeof doc.createElement === "function") {
          const mountTarget = doc.head || doc.documentElement;
          if (mountTarget && typeof mountTarget.appendChild === "function") {
            const styleEl = doc.createElement("style");
            styleEl.setAttribute("data-wormhole-scroll", "1");
            styleEl.textContent = rule;
            mountTarget.appendChild(styleEl);
          }
        }
      } catch {
        // Ignore in partial DOM mocks.
      }
    }

    if (typeof g.Element === "function" && g.Element.prototype) {
      const elProto = g.Element.prototype;
      if (typeof elProto.scrollIntoView === "function" || "scrollIntoView" in elProto) {
        patchProperty([elProto], "scrollIntoView", () => ({
          value: {
            scrollIntoView(arg) {
              scrollIntoViewWithinEmbedded(this, arg);
            },
          }.scrollIntoView,
          writable: true,
        }));
      }
      if (typeof elProto.scrollIntoViewIfNeeded === "function") {
        patchMethod(
          [elProto],
          "scrollIntoViewIfNeeded",
          () =>
            ({
              scrollIntoViewIfNeeded(centerIfNeeded = true) {
                if (!isElementScrollNeededInEmbedded(this)) return;
                const center = arguments.length === 0 || Boolean(centerIfNeeded);
                scrollIntoViewWithinEmbedded(this, {
                  behavior: "auto",
                  block: center ? "center" : "nearest",
                  inline: center ? "center" : "nearest",
                });
              },
            }).scrollIntoViewIfNeeded,
          0,
        );
      }
    }

    const patchedFocusOwners = new Set();
    for (const Ctor of [g.HTMLElement, g.SVGElement, g.Element]) {
      const proto = Ctor && Ctor.prototype;
      if (!proto) continue;
      const focusDesc = getPropDescriptor(proto, "focus");
      if (
        !focusDesc ||
        !focusDesc.desc ||
        typeof focusDesc.desc.value !== "function" ||
        !focusDesc.desc.configurable ||
        patchedFocusOwners.has(focusDesc.owner)
      ) {
        continue;
      }
      patchedFocusOwners.add(focusDesc.owner);
      const origFocus = focusDesc.desc.value;
      const wrappedFocus = maskNativeFn(
        {
          focus(options) {
            const wantsScroll = !(options && typeof options === "object" && options.preventScroll);
            const nextOpts =
              options && typeof options === "object"
                ? { ...options, preventScroll: true }
                : { preventScroll: true };
            const res = origFocus.call(this, nextOpts);
            if (wantsScroll && this && this.isConnected !== false) {
              const ownerDoc = this.ownerDocument || doc;
              const root = typeof this.getRootNode === "function" ? this.getRootNode() : null;
              const isFocused =
                !ownerDoc ||
                !("activeElement" in ownerDoc) ||
                ownerDoc.activeElement === this ||
                (root && root !== ownerDoc && root.activeElement === this);
              if (isFocused) {
                scrollIntoViewWithinEmbedded(this, {
                  block: "nearest",
                  inline: "nearest",
                  behavior: "auto",
                });
              }
            }
            return res;
          },
        }.focus,
        origFocus,
        "focus",
        origFocus.length,
      );
      try {
        Object.defineProperty(focusDesc.owner, "focus", {
          ...focusDesc.desc,
          value: wrappedFocus,
        });
      } catch {
        // Ignore non-configurable focus.
      }
    }

    if (typeof doc.getElementById === "function" && typeof g.scrollTo === "function") {
      runtime.location._onSameDocumentHash = (nextUrl, prevHref, mode) => {
        navigateToSameDocumentFragment(nextUrl.href, mode, prevHref);
      };
    }
  }

  if (typeof g.addEventListener === "function") {
    const syncFromRealLoc = (ev) => {
      const prevTargetUrl = runtime.targetUrl;
      let prevHash = "";
      try {
        prevHash = new URL(prevTargetUrl).hash;
      } catch {
        prevHash = "";
      }
      try {
        const href = runtime.realLoc && runtime.realLoc.href;
        if (typeof href === "string" && href) {
          const parsed = parseV2ProxyUrl(href, runtime.proxyBase);
          if (parsed.ok) {
            runtime._updateTargetUrl(parsed.target);
          }
        }
      } catch {
        // Ignore.
      }
      if (embeddedInHost && ev && ev.type === "popstate") {
        try {
          if (urlsMatchIgnoringFragment(prevTargetUrl, runtime.targetUrl)) {
            const nextHash = new URL(runtime.targetUrl).hash;
            if (nextHash !== prevHash) {
              scrollToFragmentWithinEmbedded(nextHash);
            }
          }
        } catch {
          // Ignore.
        }
      }
      if (bridgeEnabled && ev && ev.type) {
        notifyDemoBridgeNavigated(ev.type === "hashchange" ? "hash" : "popstate");
      }
    };
    try {
      g.addEventListener("popstate", syncFromRealLoc);
      g.addEventListener("hashchange", syncFromRealLoc);
    } catch {
      // Ignore if addEventListener rejects in restricted contexts.
    }

    if (bridgeEnabled || embeddedInHost) {
      const unwrapBridgeHref = (rawHref) => {
        if (typeof rawHref !== "string") return null;
        const trimmed = rawHref.trim();
        if (!trimmed || trimmed.startsWith("#") || isLeftAloneScheme(trimmed) || isJavaScriptUrl(trimmed)) {
          return null;
        }
        try {
          const unwrapped = runtime.unwrapUrl(trimmed);
          const parsed = new URL(unwrapped, runtime.baseUrl);
          if (parsed.protocol === "http:" || parsed.protocol === "https:") {
            return parsed.href;
          }
        } catch {
          return null;
        }
        return null;
      };
      const closestLink = (node) => {
        const el = node && node.nodeType === 1 ? node : node && node.parentElement;
        return el && typeof el.closest === "function" ? el.closest("a[href],area[href]") : null;
      };
      const linkTitle = (el) => {
        const t = String((el.getAttribute && el.getAttribute("title")) || el.textContent || "")
          .replace(/\s+/g, " ")
          .trim();
        return t.length > 80 ? t.slice(0, 80) : t;
      };
      const effectiveLinkTarget = (el) => {
        let t = String((el.getAttribute && el.getAttribute("target")) || "").trim().toLowerCase();
        if (!t && doc && typeof doc.querySelector === "function") {
          const baseEl = doc.querySelector("base[target]");
          if (baseEl && baseEl.getAttribute) {
            t = String(baseEl.getAttribute("target") || "").trim().toLowerCase();
          }
        }
        return t;
      };
      const openTab = (e, link, activate, fallbackCurrentTab) => {
        if (!bridgeEnabled) return;
        const targetUrl = unwrapBridgeHref(link.getAttribute("href"));
        if (!targetUrl) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        if (getRemoteDestination(targetUrl) !== null) {
          openVirtualPopup(runtime._rewriteAttrUrlOrJs(targetUrl), "_blank", g);
          return;
        }
        postDemoBridge({
          type: "wormhole:open-tab",
          url: targetUrl,
          title: linkTitle(link),
          activate,
          fallbackCurrentTab,
        });
      };
      try {
        g.addEventListener("auxclick", (e) => {
          if (!e || e.defaultPrevented || e.button !== 1) return;
          const link = closestLink(e.target);
          if (link) openTab(e, link, false, false);
        }, true);
        g.addEventListener(
          "click",
          (e) => {
            if (!e || e.defaultPrevented || e.button !== 0) return;
            const link = closestLink(e.target);
            if (!link) return;
            const rawHref = typeof link.getAttribute === "function" ? link.getAttribute("href") : "";
            const trimmedHref = typeof rawHref === "string" ? rawHref.trim() : "";
            const modBg = Boolean(e.ctrlKey || e.metaKey);
            const modFg = Boolean(e.shiftKey);
            const tgt = effectiveLinkTarget(link);

            if (modBg || modFg || (tgt && tgt !== "_self" && tgt !== "_top" && tgt !== "_parent")) {
              openTab(e, link, !modBg, !modBg && !modFg);
              return;
            }

            if (
              embeddedInHost &&
              !modBg &&
              !modFg &&
              !e.altKey &&
              (!tgt || tgt === "_self" || tgt === "_top" || tgt === "_parent") &&
              trimmedHref &&
              !isLeftAloneScheme(trimmedHref) &&
              !isJavaScriptUrl(trimmedHref)
            ) {
              try {
                const unwrapped = runtime.unwrapUrl(trimmedHref);
                const resolved = new URL(unwrapped, runtime.baseUrl);
                const hasExplicitHash =
                  trimmedHref.startsWith("#") ||
                  resolved.hash !== "" ||
                  trimmedHref.includes("#");
                if (
                  (resolved.protocol === "http:" || resolved.protocol === "https:") &&
                  hasExplicitHash &&
                  urlsMatchIgnoringFragment(resolved.href, runtime.targetUrl)
                ) {
                  if (typeof e.preventDefault === "function") e.preventDefault();
                  navigateToSameDocumentFragment(resolved.href, "assign");
                  return;
                }
              } catch {
                // Ignore invalid fragment hrefs.
              }
            }

            if (bridgeEnabled) {
              const targetUrl = unwrapBridgeHref(rawHref);
              if (targetUrl && targetUrl.split("#")[0] !== runtime.targetUrl.split("#")[0]) {
                postDemoBridge({
                  type: "wormhole:loading",
                  url: targetUrl,
                  title: linkTitle(link),
                  docId: bridgeDocId,
                });
              }
            }
          },
          false,
        );
        g.addEventListener("submit", (e) => {
          if (!e || e.defaultPrevented) return;
          const form = e.target;
          if (String(form?.tagName).toLowerCase() !== "form") return;
          const sub = e.submitter;
          const targetAttr = (sub?.getAttribute?.("formtarget") || effectiveLinkTarget(form) || "").trim();
          // If a form submits into an open named virtual popup iframe, mark its
          // action URL with /popup/ so the Service Worker sends sec-fetch-dest: document.
          if (targetAttr) {
            try {
              const hostWin = unwrapCrossWindow(runtime.checkTop()) || g;
              const openMap = hostWin && hostWin.__wormholeOpenPopups;
              const popupMeta = openMap && openMap.get(targetAttr);
              if (popupMeta && !popupMeta.closed) {
                if (sub && typeof sub.getAttribute === "function" && sub.getAttribute("formaction")) {
                  const marked = markPopupProxyUrl(runtime.rewriteUrl(sub.getAttribute("formaction")));
                  withDomHookGuard(() => sub.setAttribute("formaction", marked));
                } else if (typeof form.getAttribute === "function") {
                  const rawFormAct = form.getAttribute("action") || runtime.targetUrl;
                  const marked = markPopupProxyUrl(runtime.rewriteUrl(rawFormAct));
                  withDomHookGuard(() => form.setAttribute("action", marked));
                }
              }
            } catch {
              // Ignore form target lookup errors.
            }
          }
          const rawAction = sub?.getAttribute("formaction") || form.getAttribute("action") || runtime.targetUrl;
          const nextUrl = unwrapBridgeHref(rawAction) || runtime.targetUrl;
          if (!bridgeEnabled) return;
          postDemoBridge({ type: "wormhole:loading", url: nextUrl, title: "", docId: bridgeDocId });
        });
        if (bridgeEnabled) {
          if (doc && doc.readyState !== "loading") {
            notifyDemoBridgeNavigated("load");
          } else if (doc && typeof doc.addEventListener === "function") {
            doc.addEventListener("DOMContentLoaded", () => notifyDemoBridgeNavigated("load"), { once: true });
          }
          g.addEventListener("load", () => notifyDemoBridgeNavigated("update"));
          g.addEventListener("pageshow", (e) =>
            notifyDemoBridgeNavigated(e && e.persisted ? "popstate" : "update"),
          );
        }
      } catch {
        // Ignore bridge/scroll listener errors.
      }
    }
  }

  // --- 9. postMessage & MessageEvent.prototype.origin / source ---
  if (winPostTarget && origPostMessage) {
    patchMethod(
      [winPostTarget],
      "postMessage",
      () =>
        ({
          postMessage() {
            return invokePostMessageFromCurrentRealm(this === undefined ? g : this, arguments);
          },
        }).postMessage,
      origPostMessage.length,
    );
  }

  if (typeof g.MessageEvent === "function" && g.MessageEvent.prototype) {
    const origSourceDesc = getPropDescriptor(g.MessageEvent.prototype, "source");
    if (origSourceDesc && origSourceDesc.desc && typeof origSourceDesc.desc.get === "function") {
      const origSourceGet = origSourceDesc.desc.get;
      patchProperty([g.MessageEvent.prototype], "source", () => ({
        get() {
          const rawSource = origSourceGet.call(this);
          if (!rawSource || (typeof rawSource !== "object" && typeof rawSource !== "function")) {
            return rawSource;
          }
          if (rawSource === g) return g;
          if (runtime._isProxiedWormholeWindow(rawSource)) {
            return wrapCrossWindow(rawSource);
          }
          return rawSource;
        },
      }));
    }

    const origOriginDesc = getPropDescriptor(g.MessageEvent.prototype, "origin");
    if (origOriginDesc && origOriginDesc.desc && typeof origOriginDesc.desc.get === "function") {
      const origGet = origOriginDesc.desc.get;
      patchProperty([g.MessageEvent.prototype], "origin", () => ({
        get() {
          const cached = messageEventOriginCache.get(this);
          if (cached !== undefined) return cached;
          const rawOrigin = origGet.call(this);
          try {
            if (isInternalWormholeMessage(this.data)) {
              return rawOrigin;
            }
          } catch {
            // Ignore getter error on data.
          }
          const proxyOrigin = getProxyOriginSafe();
          let rawSrc = null;
          try {
            rawSrc = origSourceDesc && origSourceDesc.desc && typeof origSourceDesc.desc.get === "function"
              ? origSourceDesc.desc.get.call(this)
              : this.source;
          } catch {
            rawSrc = null;
          }
          const isWindowMessage = !this.target || this.target === g || this.currentTarget === g;
          if (proxyOrigin && rawOrigin === proxyOrigin && isWindowMessage) {
            try {
              const q = g[POSTMESSAGE_ORIGIN_QUEUE];
              if (Array.isArray(q) && q.length > 0) {
                let idx = -1;
                if (rawSrc) {
                  idx = q.findIndex((entry) => entry && entry.source === rawSrc);
                } else {
                  idx = 0;
                }
                if (idx !== -1) {
                  const [entry] = q.splice(idx, 1);
                  if (entry && typeof entry.origin === "string" && entry.origin) {
                    messageEventOriginCache.set(this, entry.origin);
                    return entry.origin;
                  }
                }
              }
            } catch {
              // Fall through to live source inspection.
            }
          }
          let src = null;
          try {
            src = this.source;
          } catch {
            src = null;
          }
          if (src) {
            try {
              const srcRt = runtime._getRuntimeForWindow(src);
              if (srcRt && srcRt.location) {
                messageEventOriginCache.set(this, srcRt.location.origin);
                return srcRt.location.origin;
              }
              if (src.location && typeof src.location.href === "string") {
                const parsed = parseV2ProxyUrl(src.location.href, runtime.proxyBase);
                if (parsed && parsed.ok && parsed.target) {
                  const resolvedOrigin = new URL(parsed.target).origin;
                  messageEventOriginCache.set(this, resolvedOrigin);
                  return resolvedOrigin;
                }
              }
            } catch {
              return rawOrigin;
            }
            return rawOrigin;
          }
          if (proxyOrigin && rawOrigin === proxyOrigin) {
            messageEventOriginCache.set(this, runtime.location.origin);
            return runtime.location.origin;
          }
          return rawOrigin;
        },
      }));
    }
  }

  // --- 10. Dynamic JS execution: Function, Async/Generator ctors, eval, setTimeout/setInterval ---
  const OrigFunction = typeof g.Function === "function" ? g.Function : null;
  if (OrigFunction) {
    function wrapFunctionCtor(OrigCtor, kindPrefix, fallbackName) {
      const WrappedCtor = function (...args) {
        if (args.length === 0) {
          return OrigCtor();
        }
        const params = args.slice(0, -1).map((a) => String(a)).join(",");
        const body = String(args[args.length - 1] ?? "");
        const expr = `(${kindPrefix}(${params}\n){\n${body}\n})`;
        const rewritten = runtime.rewriteEval(expr, runtime.baseUrl, false);
        try {
          const factory = new OrigFunction(`return (${rewritten});`);
          return factory();
        } catch {
          const rewrittenBody = runtime.rewriteEval(body, runtime.baseUrl, false);
          return OrigCtor(...args.slice(0, -1), rewrittenBody);
        }
      };
      WrappedCtor.prototype = OrigCtor.prototype;
      try {
        Object.defineProperty(OrigCtor.prototype, "constructor", {
          value: WrappedCtor,
          writable: true,
          configurable: true,
        });
      } catch {
        // Ignore.
      }
      maskNativeFn(WrappedCtor, OrigCtor, fallbackName || "Function", 1);
      return WrappedCtor;
    }

    const WrappedFunction = wrapFunctionCtor(OrigFunction, "function", "Function");
    defineNonEnumerable(g, "Function", WrappedFunction);

    for (const [sample, syntax, prefix, ctorLabel] of [
      [async function () {}, "async function(){}", "async function", "AsyncFunction"],
      [function* () {}, "function*(){}", "function*", "GeneratorFunction"],
      [async function* () {}, "async function*(){}", "async function*", "AsyncGeneratorFunction"],
    ]) {
      try {
        // Use functions from this realm directly. A different realm, such
        // as an about:blank child, still needs its own prototype patched.
        const SpecialCtor = g === globalThis
          ? Object.getPrototypeOf(sample).constructor
          : new OrigFunction(`return Object.getPrototypeOf(${syntax}).constructor`)();
        if (typeof SpecialCtor === "function" && SpecialCtor !== OrigFunction) {
          wrapFunctionCtor(SpecialCtor, prefix, ctorLabel);
        }
      } catch {
        // Ignore if runtime disables generator/async eval probe.
      }
    }
  }

  // Keep intrinsic global `eval` intact so direct `eval(...)` calls rewritten by
  // js-rewriter (`eval(__wh$.rewriteEval(...))`) retain local lexical scope.
  // Indirect `eval` calls (`(0, eval)(...)`, `window.eval(...)`, `obj["eval"](...)`)
  // route through `runtime.checkEval` / `runtime.getProp` / `runtime.callProp`.

  for (const timerName of ["setTimeout", "setInterval"]) {
    if (typeof g[timerName] === "function") {
      patchMethod(
        [g],
        timerName,
        (origTimer) =>
          ({
            [timerName](handler, timeout, ...rest) {
              const nextHandler =
                typeof handler === "string" || isTrustedScriptFor(g, handler)
                  ? runtime.rewriteEval(handler, runtime.baseUrl, false)
                  : handler;
              return origTimer.call(this === undefined ? g : this, nextHandler, timeout, ...rest);
            },
          })[timerName],
        1,
      );
    }
  }

  // --- 11. DOM Traps ---
  let domHookDepth = 0;
  function withDomHookGuard(fn) {
    domHookDepth += 1;
    try {
      return fn();
    } finally {
      domHookDepth -= 1;
    }
  }

  function isUrlAttrForTag(element, attrLower) {
    if (
      attrLower === "href" ||
      attrLower === "src" ||
      attrLower === "action" ||
      attrLower === "poster" ||
      attrLower === "cite" ||
      attrLower === "formaction" ||
      attrLower === "background" ||
      attrLower === "xlink:href"
    ) {
      return true;
    }
    return attrLower === "data" && String(element.tagName).toUpperCase() === "OBJECT";
  }

  function rewriteSrcsetValue(val) {
    return mapSrcsetUrls(val, (u) => runtime.rewriteUrl(u));
  }

  function unwrapSrcsetValue(val) {
    return mapSrcsetUrls(val, (u) => runtime.unwrapUrl(u));
  }

  if (typeof g.Element === "function" && g.Element.prototype) {
    const elProto = g.Element.prototype;
    const origSetAttr = typeof elProto.setAttribute === "function" ? elProto.setAttribute : null;
    const origGetAttr = typeof elProto.getAttribute === "function" ? elProto.getAttribute : null;
    const origRemoveAttr = typeof elProto.removeAttribute === "function" ? elProto.removeAttribute : null;

    if (origSetAttr) {
      patchMethod(
        [elProto],
        "setAttribute",
        () =>
          ({
            setAttribute(name, value) {
              if (domHookDepth > 0) {
                return origSetAttr.call(this, name, value);
              }
              const lower = String(name || "").toLowerCase();
              if (lower === "integrity") {
                if (origRemoveAttr) {
                  try {
                    origRemoveAttr.call(this, name);
                  } catch {
                    // Ignore.
                  }
                }
                return;
              }
              let nextVal = String(value ?? "");
              if (lower === "style") {
                nextVal = runtime.rewriteCss(nextVal);
              } else if (lower === "srcset" || lower === "imagesrcset") {
                nextVal = rewriteSrcsetValue(nextVal);
              } else if (/^on[a-z]+$/.test(lower)) {
                nextVal = runtime.rewriteJs(nextVal, { inlineEvent: true });
              } else if (lower === "srcdoc" && String(this.tagName).toUpperCase() === "IFRAME") {
                nextVal = runtime.rewriteHtml(nextVal, { bootstrap: true });
              } else if (isUrlAttrForTag(this, lower)) {
                nextVal = runtime._rewriteAttrUrlOrJs(nextVal);
              }
              return withDomHookGuard(() => origSetAttr.call(this, name, nextVal));
            },
          }).setAttribute,
        2,
      );
    }

    if (origGetAttr) {
      patchMethod(
        [elProto],
        "getAttribute",
        () =>
          ({
            getAttribute(name) {
              const val = origGetAttr.call(this, name);
              if (val === null || val === undefined) return val;
              const lower = String(name || "").toLowerCase();
              if (lower === "srcset" || lower === "imagesrcset") {
                return unwrapSrcsetValue(String(val));
              }
              if (isUrlAttrForTag(this, lower)) {
                return runtime.unwrapUrl(String(val));
              }
              return val;
            },
          }).getAttribute,
        1,
      );
    }

    if (typeof elProto.setAttributeNS === "function") {
      patchMethod(
        [elProto],
        "setAttributeNS",
        (origSetAttrNS) =>
          ({
            setAttributeNS(ns, name, value) {
              if (domHookDepth > 0) {
                return origSetAttrNS.call(this, ns, name, value);
              }
              const lower = String(name || "").toLowerCase();
              if (lower === "integrity") return;
              let nextVal = String(value ?? "");
              if (lower === "href" || lower === "xlink:href" || lower === "src") {
                nextVal = runtime._rewriteAttrUrlOrJs(nextVal);
              }
              return withDomHookGuard(() => origSetAttrNS.call(this, ns, name, nextVal));
            },
          }).setAttributeNS,
        3,
      );
    }

    // innerHTML, outerHTML, insertAdjacentHTML
    const htmlContainerProtos = [elProto];
    if (g.HTMLElement && g.HTMLElement.prototype && g.HTMLElement.prototype !== elProto) {
      htmlContainerProtos.push(g.HTMLElement.prototype);
    }

    for (const propName of ["innerHTML", "outerHTML"]) {
      const found = getPropDescriptor(elProto, propName) ||
        (g.HTMLElement && g.HTMLElement.prototype ? getPropDescriptor(g.HTMLElement.prototype, propName) : null);
      if (found && found.desc && typeof found.desc.set === "function") {
        const origGet = found.desc.get;
        const origSet = found.desc.set;
        patchProperty([found.owner], propName, () => ({
          get: origGet,
          set(htmlVal) {
            if (domHookDepth > 0) {
              return origSet.call(this, htmlVal);
            }
            let next = String(htmlVal ?? "");
            if (propName === "innerHTML") {
              const tag = String(this.tagName || "").toUpperCase();
              if (tag === "SCRIPT") {
                const t = String(this.type || "").split(";")[0].trim().toLowerCase();
                if (t === "importmap") {
                  next = runtime.rewriteImportMap(next);
                } else if (
                  !t ||
                  t === "module" ||
                  t === "text/javascript" ||
                  t === "application/javascript" ||
                  t === "application/x-javascript" ||
                  t === "text/ecmascript" ||
                  t === "application/ecmascript"
                ) {
                  next = runtime.rewriteJs(next, { isModule: t === "module" });
                }
                return withDomHookGuard(() => origSet.call(this, next));
              }
              if (tag === "STYLE") {
                return withDomHookGuard(() => origSet.call(this, runtime.rewriteCss(next)));
              }
            }
            return withDomHookGuard(() => origSet.call(this, runtime.rewriteHtml(next)));
          },
        }));
      }
    }

    if (typeof elProto.insertAdjacentHTML === "function") {
      patchMethod(
        [elProto],
        "insertAdjacentHTML",
        (origInsertAdj) =>
          ({
            insertAdjacentHTML(position, text) {
              if (domHookDepth > 0) {
                return origInsertAdj.call(this, position, text);
              }
              return withDomHookGuard(() =>
                origInsertAdj.call(this, position, runtime.rewriteHtml(String(text ?? ""))),
              );
            },
          }).insertAdjacentHTML,
        2,
      );
    }
  }

  if (typeof g.Range === "function" && g.Range.prototype && typeof g.Range.prototype.createContextualFragment === "function") {
    patchMethod(
      [g.Range.prototype],
      "createContextualFragment",
      (origFrag) =>
        ({
          createContextualFragment(tagString) {
            if (domHookDepth > 0) return origFrag.call(this, tagString);
            return withDomHookGuard(() => origFrag.call(this, runtime.rewriteHtml(String(tagString ?? ""))));
          },
        }).createContextualFragment,
      1,
    );
  }

  if (typeof g.DOMParser === "function" && g.DOMParser.prototype && typeof g.DOMParser.prototype.parseFromString === "function") {
    patchMethod(
      [g.DOMParser.prototype],
      "parseFromString",
      (origParse) =>
        ({
          parseFromString(str, type) {
            if (domHookDepth > 0) return origParse.call(this, str, type);
            const media = String(type || "").trim().toLowerCase();
            if (media === "text/html" || media === "application/xhtml+xml") {
              const rewritten = runtime.rewriteHtml(String(str ?? ""), {
                xml: media === "application/xhtml+xml",
              });
              return withDomHookGuard(() => origParse.call(this, rewritten, type));
            }
            return origParse.call(this, str, type);
          },
        }).parseFromString,
      2,
    );
  }

  // Element URL property descriptors
  function hookUrlProp(ctorName, propName, attrName, mode = "url") {
    const Ctor = g[ctorName];
    if (!Ctor || !Ctor.prototype) return;
    const proto = Ctor.prototype;
    const existing = Object.getOwnPropertyDescriptor(proto, propName);
    if (existing && !existing.configurable) return;

    const fallbackStore = new WeakMap();

    patchProperty([proto], propName, (origDesc) => ({
      get() {
        let raw;
        if (origDesc && typeof origDesc.get === "function") {
          raw = origDesc.get.call(this);
        } else if (typeof this.getAttribute === "function") {
          raw = this.getAttribute(attrName) || "";
        } else {
          raw = fallbackStore.get(this) || "";
        }
        const s = String(raw ?? "");
        if (mode === "srcset") return unwrapSrcsetValue(s);
        return runtime.unwrapUrl(s);
      },
      set(val) {
        const s = String(val ?? "");
        const rewritten =
          domHookDepth > 0
            ? s
            : mode === "srcset"
              ? rewriteSrcsetValue(s)
              : runtime._rewriteAttrUrlOrJs(s);
        if (origDesc && typeof origDesc.set === "function") {
          withDomHookGuard(() => origDesc.set.call(this, rewritten));
        } else if (typeof this.setAttribute === "function") {
          withDomHookGuard(() => this.setAttribute(attrName, rewritten));
        } else {
          fallbackStore.set(this, rewritten);
        }
      },
    }));
  }

  function hookAnchorUrlParts(ctorName) {
    const Ctor = g[ctorName];
    if (!Ctor || !Ctor.prototype) return;
    const proto = Ctor.prototype;

    function parseAnchorUrl(el) {
      try {
        const href = el.href;
        if (!href) return null;
        return new URL(href);
      } catch {
        return null;
      }
    }

    patchProperty([proto], "origin", () => ({
      get() {
        const u = parseAnchorUrl(this);
        return u ? u.origin : "";
      },
    }));

    for (const part of ["protocol", "host", "hostname", "port", "pathname", "search", "hash"]) {
      patchProperty([proto], part, () => ({
        get() {
          const u = parseAnchorUrl(this);
          return u ? u[part] : "";
        },
        set(val) {
          const u = parseAnchorUrl(this);
          if (!u) return;
          u[part] = String(val ?? "");
          this.href = u.href;
        },
      }));
    }
  }

  hookUrlProp("HTMLAnchorElement", "href", "href");
  hookAnchorUrlParts("HTMLAnchorElement");
  hookUrlProp("HTMLAreaElement", "href", "href");
  hookAnchorUrlParts("HTMLAreaElement");

  hookUrlProp("HTMLImageElement", "src", "src");
  hookUrlProp("HTMLImageElement", "srcset", "srcset", "srcset");

  hookUrlProp("HTMLScriptElement", "src", "src");
  if (g.HTMLScriptElement && g.HTMLScriptElement.prototype) {
    const scriptProto = g.HTMLScriptElement.prototype;
    function rewriteScriptBodyForElement(el, val) {
      const t = String(el.type || "").split(";")[0].trim().toLowerCase();
      const raw = String(val ?? "");
      if (t === "importmap") {
        return runtime.rewriteImportMap(raw);
      }
      if (
        !t ||
        t === "module" ||
        t === "text/javascript" ||
        t === "application/javascript" ||
        t === "application/x-javascript" ||
        t === "text/ecmascript" ||
        t === "application/ecmascript"
      ) {
        return runtime.rewriteJs(raw, { isModule: t === "module" });
      }
      return raw;
    }

    patchProperty([scriptProto], "text", (origDesc) => ({
      get() {
        if (origDesc && typeof origDesc.get === "function") return origDesc.get.call(this);
        return this.textContent || "";
      },
      set(val) {
        const next = domHookDepth > 0 ? String(val ?? "") : rewriteScriptBodyForElement(this, val);
        withDomHookGuard(() => {
          if (origDesc && typeof origDesc.set === "function") {
            origDesc.set.call(this, next);
          } else {
            this.textContent = next;
          }
        });
      },
    }));

    const nodeTextDesc = g.Node && g.Node.prototype ? getPropDescriptor(g.Node.prototype, "textContent") : null;
    if (nodeTextDesc && nodeTextDesc.desc && typeof nodeTextDesc.desc.set === "function") {
      const origGet = nodeTextDesc.desc.get;
      const origSet = nodeTextDesc.desc.set;
      patchProperty([scriptProto], "textContent", () => ({
        get() {
          return origGet.call(this);
        },
        set(val) {
          const next = domHookDepth > 0 ? String(val ?? "") : rewriteScriptBodyForElement(this, val);
          withDomHookGuard(() => origSet.call(this, next));
        },
      }));
    }
    patchProperty([scriptProto], "integrity", () => ({
      get: () => "",
      set() {
        if (typeof this.removeAttribute === "function") {
          try {
            this.removeAttribute("integrity");
          } catch {
            // Ignore.
          }
        }
      },
    }));
  }

  hookUrlProp("HTMLLinkElement", "href", "href");
  hookUrlProp("HTMLLinkElement", "imageSrcset", "imagesrcset", "srcset");
  if (g.HTMLLinkElement && g.HTMLLinkElement.prototype) {
    const linkProto = g.HTMLLinkElement.prototype;
    if ("imagesrcset" in linkProto) {
      hookUrlProp("HTMLLinkElement", "imagesrcset", "imagesrcset", "srcset");
    }
    patchProperty([linkProto], "integrity", () => ({
      get: () => "",
      set() {
        if (typeof this.removeAttribute === "function") {
          try {
            this.removeAttribute("integrity");
          } catch {
            // Ignore.
          }
        }
      },
    }));
  }

  hookUrlProp("HTMLIFrameElement", "src", "src");
  if (g.HTMLIFrameElement && g.HTMLIFrameElement.prototype) {
    const iframeProto = g.HTMLIFrameElement.prototype;
    patchProperty([iframeProto], "srcdoc", (origDesc) => ({
      get() {
        if (origDesc && typeof origDesc.get === "function") return origDesc.get.call(this);
        return typeof this.getAttribute === "function" ? this.getAttribute("srcdoc") || "" : "";
      },
      set(val) {
        const rewritten =
          domHookDepth > 0
            ? String(val ?? "")
            : runtime.rewriteHtml(String(val ?? ""), { bootstrap: true });
        withDomHookGuard(() => {
          if (origDesc && typeof origDesc.set === "function") {
            origDesc.set.call(this, rewritten);
          } else if (typeof this.setAttribute === "function") {
            this.setAttribute("srcdoc", rewritten);
          }
        });
      },
    }));

    const origCwDesc = getPropDescriptor(iframeProto, "contentWindow");
    const origCdDesc = getPropDescriptor(iframeProto, "contentDocument");

    function ensureBlankIframeRuntime(iframeEl) {
      if (!origCwDesc || !origCwDesc.desc || typeof origCwDesc.desc.get !== "function") {
        return null;
      }
      const cw = origCwDesc.desc.get.call(iframeEl);
      if (!cw || (typeof cw !== "object" && typeof cw !== "function")) return cw;
      try {
        if (cw[INSTALLED_MARK]) return cw;
        const srcAttr =
          typeof iframeEl.getAttribute === "function" ? iframeEl.getAttribute("src") : "";
        const srcTrimmed = String(srcAttr || "").trim();
        const isBlankSrc = !srcTrimmed || /^about:blank$/i.test(srcTrimmed);
        const cwLoc = cw.location;
        const cwHref = cwLoc && typeof cwLoc.href === "string" ? cwLoc.href : "";
        if (
          isBlankSrc &&
          (cwHref === "" || cwHref === "about:blank" || cwHref === "about:srcdoc")
        ) {
          installWormholeRuntime(cw, {
            proxyBase: runtime.proxyBase,
            proxyPrefix: runtime.proxyPrefix,
            token: runtime.token,
            encodeTarget: runtime.encodeTarget,
            documentUrl: runtime.targetUrl,
            baseUrl: runtime.baseUrl,
            referrer: runtime.targetUrl,
            cookies: runtime.getCookieString(),
            remoteChromium: runtime.config.remoteChromium,
            realLoc: cwLoc,
            serviceWorkerContainer:
              runtime.config.serviceWorkerContainer ||
              (g.navigator ? g.navigator.serviceWorker : null),
            onCookieSet: runtime.config.onCookieSet,
          });
        }
      } catch {
        // Cross-origin or restricted iframe: ignore.
      }
      return cw;
    }

    if (origCwDesc && origCwDesc.desc && typeof origCwDesc.desc.get === "function") {
      patchProperty([iframeProto], "contentWindow", () => ({
        get() {
          return wrapCrossWindow(ensureBlankIframeRuntime(this));
        },
      }));
    }
    if (origCdDesc && origCdDesc.desc && typeof origCdDesc.desc.get === "function") {
      const origCdGet = origCdDesc.desc.get;
      patchProperty([iframeProto], "contentDocument", () => ({
        get() {
          ensureBlankIframeRuntime(this);
          return origCdGet.call(this);
        },
      }));
    }
  }

  hookUrlProp("HTMLFormElement", "action", "action");
  if (g.HTMLFormElement && g.HTMLFormElement.prototype && typeof g.HTMLFormElement.prototype.submit === "function") {
    const formProto = g.HTMLFormElement.prototype;
    patchMethod(
      [formProto],
      "submit",
      (origFormSubmit) =>
        ({
          submit() {
            try {
              const rawTarget = typeof this.getAttribute === "function" ? String(this.getAttribute("target") || "").trim() : "";
              const lowerTarget = rawTarget.toLowerCase();
              if (lowerTarget === "_top" || lowerTarget === "_parent") {
                withDomHookGuard(() => this.setAttribute("target", "_self"));
              } else if (rawTarget && lowerTarget !== "_self" && lowerTarget !== "_blank") {
                const hostWin = unwrapCrossWindow(runtime.checkTop()) || g;
                const openMap = hostWin && hostWin.__wormholeOpenPopups;
                const popupMeta = openMap && openMap.get(rawTarget);
                if (popupMeta && !popupMeta.closed && typeof this.getAttribute === "function") {
                  const rawAct = this.getAttribute("action") || runtime.targetUrl;
                  withDomHookGuard(() => this.setAttribute("action", markPopupProxyUrl(runtime.rewriteUrl(rawAct))));
                }
              }
            } catch {
              // Ignore form target normalization errors.
            }
            return origFormSubmit.call(this);
          },
        }).submit,
      0,
    );
  }
  hookUrlProp("HTMLButtonElement", "formAction", "formaction");
  hookUrlProp("HTMLInputElement", "formAction", "formaction");
  hookUrlProp("HTMLInputElement", "src", "src");
  hookUrlProp("HTMLMediaElement", "src", "src");
  hookUrlProp("HTMLVideoElement", "poster", "poster");
  hookUrlProp("HTMLSourceElement", "src", "src");
  hookUrlProp("HTMLSourceElement", "srcset", "srcset", "srcset");
  hookUrlProp("HTMLObjectElement", "data", "data");
  hookUrlProp("HTMLEmbedElement", "src", "src");
  hookUrlProp("HTMLBaseElement", "href", "href");

  // CSSStyleDeclaration.prototype.setProperty & .cssText
  if (typeof g.CSSStyleDeclaration === "function" && g.CSSStyleDeclaration.prototype) {
    const cssProto = g.CSSStyleDeclaration.prototype;
    if (typeof cssProto.setProperty === "function") {
      patchMethod(
        [cssProto],
        "setProperty",
        (origSetProperty) =>
          ({
            setProperty(propName, value, priority) {
              if (domHookDepth > 0) {
                return origSetProperty.call(this, propName, value, priority);
              }
              let nextVal = value;
              if (typeof value === "string" && /url\s*\(/i.test(value)) {
                nextVal = runtime.rewriteCss(value);
              }
              return withDomHookGuard(() => origSetProperty.call(this, propName, nextVal, priority));
            },
          }).setProperty,
        2,
      );
    }
    patchProperty([cssProto], "cssText", (origDesc) => {
      if (!origDesc) return null;
      return {
        get: origDesc.get,
        set(val) {
          if (domHookDepth > 0) {
            return origDesc.set.call(this, val);
          }
          const rewritten = runtime.rewriteCss(String(val ?? ""));
          return withDomHookGuard(() => origDesc.set.call(this, rewritten));
        },
      };
    });
  }

  // --- 12. Target-origin-scoped localStorage, sessionStorage, StorageEvent, and BroadcastChannel ---
  const getStoragePrefix = () => STORAGE_KEY_PREFIX + runtime.location.origin + ":";
  const realToScopedStorage = new Map();
  for (const storageName of ["localStorage", "sessionStorage"]) {
    let realStorage = null;
    try {
      realStorage = g[storageName];
    } catch {
      realStorage = null;
    }
    if (
      realStorage &&
      typeof realStorage.getItem === "function" &&
      typeof realStorage.setItem === "function" &&
      typeof realStorage.removeItem === "function"
    ) {
      const scoped = createScopedStorage(realStorage, getStoragePrefix);
      realToScopedStorage.set(realStorage, scoped);
      const origStorageDesc = getPropDescriptor(g, storageName);
      const storageTarget =
        origStorageDesc && origStorageDesc.owner && (!origStorageDesc.desc || origStorageDesc.desc.configurable)
          ? origStorageDesc.owner
          : g;
      patchProperty([storageTarget, g], storageName, (origDesc) => ({
        get() {
          if (this === g || this === undefined || this === null) {
            return scoped;
          }
          if (origDesc && typeof origDesc.get === "function") {
            return origDesc.get.call(this);
          }
          return scoped;
        },
      }));
    }
  }

  // Virtualize StorageEvent (key, url, storageArea) and filter cross-origin storage
  // events so Google's storagerelay:// and popup-to-opener OAuth storage relays work.
  if (typeof g.StorageEvent === "function" && g.StorageEvent.prototype) {
    const seProto = g.StorageEvent.prototype;
    const origKeyDesc = getPropDescriptor(seProto, "key");
    const origKeyGet = origKeyDesc && origKeyDesc.desc && typeof origKeyDesc.desc.get === "function"
      ? origKeyDesc.desc.get
      : null;
    if (origKeyGet) {
      patchProperty([seProto], "key", () => ({
        get() {
          const rawKey = origKeyGet.call(this);
          if (typeof rawKey !== "string") return rawKey;
          const prefix = getStoragePrefix();
          return rawKey.startsWith(prefix) ? rawKey.slice(prefix.length) : rawKey;
        },
      }));
    }
    const origUrlDesc = getPropDescriptor(seProto, "url");
    if (origUrlDesc && origUrlDesc.desc && typeof origUrlDesc.desc.get === "function") {
      const origUrlGet = origUrlDesc.desc.get;
      patchProperty([seProto], "url", () => ({
        get() {
          const rawUrl = origUrlGet.call(this);
          return typeof rawUrl === "string" && rawUrl ? runtime.unwrapUrl(rawUrl) : rawUrl;
        },
      }));
    }
    const origAreaDesc = getPropDescriptor(seProto, "storageArea");
    if (origAreaDesc && origAreaDesc.desc && typeof origAreaDesc.desc.get === "function") {
      const origAreaGet = origAreaDesc.desc.get;
      patchProperty([seProto], "storageArea", () => ({
        get() {
          const rawArea = origAreaGet.call(this);
          return realToScopedStorage.get(rawArea) || rawArea;
        },
      }));
    }

    const storageEventMatchesOrigin = (ev) => {
      if (!ev || !origKeyGet) return true;
      let rawKey = null;
      try {
        rawKey = origKeyGet.call(ev);
      } catch {
        return true;
      }
      if (rawKey === null || rawKey === undefined) return true;
      const keyStr = String(rawKey);
      if (!keyStr.startsWith(STORAGE_KEY_PREFIX)) return true;
      return keyStr.startsWith(getStoragePrefix());
    };

    if (typeof g.addEventListener === "function") {
      const wrappedStorageListeners = new WeakMap();
      const wrapStorageListener = (listener) => {
        if (!listener || (typeof listener !== "function" && typeof listener !== "object")) {
          return listener;
        }
        let wrapped = wrappedStorageListeners.get(listener);
        if (!wrapped) {
          wrapped = function storageFilter(ev) {
            if (!storageEventMatchesOrigin(ev)) return;
            if (typeof listener === "function") return listener.call(this, ev);
            if (typeof listener.handleEvent === "function") return listener.handleEvent(ev);
          };
          wrappedStorageListeners.set(listener, wrapped);
        }
        return wrapped;
      };
      patchMethod(
        [g],
        "addEventListener",
        (origAdd) =>
          ({
            addEventListener(type, listener, options) {
              if (type === "storage" && (this === g || this === undefined || this === null)) {
                return origAdd.call(this, type, wrapStorageListener(listener), options);
              }
              return origAdd.call(this, type, listener, options);
            },
          }).addEventListener,
        2,
      );
      if (typeof g.removeEventListener === "function") {
        patchMethod(
          [g],
          "removeEventListener",
          (origRemove) =>
            ({
              removeEventListener(type, listener, options) {
                if (
                  type === "storage" &&
                  (this === g || this === undefined || this === null) &&
                  listener &&
                  wrappedStorageListeners.has(listener)
                ) {
                  return origRemove.call(this, type, wrappedStorageListeners.get(listener), options);
                }
                return origRemove.call(this, type, listener, options);
              },
            }).removeEventListener,
          2,
        );
      }
    }
  }

  // Scope BroadcastChannel names by target virtual origin so popup/opener auth
  // channels stay isolated per target site.
  if (typeof g.BroadcastChannel === "function") {
    const OrigBroadcastChannel = g.BroadcastChannel;
    const bcNames = new WeakMap();
    try {
      class WormholeBroadcastChannel extends OrigBroadcastChannel {
        constructor(name) {
          const cleanName = String(name ?? "");
          super(getStoragePrefix() + cleanName);
          bcNames.set(this, cleanName);
        }
        get name() {
          return bcNames.has(this) ? bcNames.get(this) : super.name;
        }
      }
      const nameGetDesc = Object.getOwnPropertyDescriptor(WormholeBroadcastChannel.prototype, "name");
      if (nameGetDesc && typeof nameGetDesc.get === "function") {
        maskNativeFn(
          nameGetDesc.get,
          getPropDescriptor(OrigBroadcastChannel.prototype, "name")?.desc?.get,
          "get name",
          0,
        );
      }
      maskNativeFn(WormholeBroadcastChannel, OrigBroadcastChannel, "BroadcastChannel", 1);
      defineNonEnumerable(g, "BroadcastChannel", WormholeBroadcastChannel);
    } catch {
      // Ignore if BroadcastChannel cannot be subclassed or reassigned.
    }
  }

  // --- 13. Performance API virtualization ---
  const PerfEntryProto = g.PerformanceEntry && g.PerformanceEntry.prototype;
  const origPerfNameDesc = PerfEntryProto ? getPropDescriptor(PerfEntryProto, "name") : null;
  const origPerfNameGet =
    origPerfNameDesc && origPerfNameDesc.desc && typeof origPerfNameDesc.desc.get === "function"
      ? origPerfNameDesc.desc.get
      : null;

  function getRawPerfEntryName(entry) {
    if (!entry || typeof entry !== "object") return undefined;
    if (origPerfNameGet) {
      try {
        return origPerfNameGet.call(entry);
      } catch {
        // Fall through for plain mock objects.
      }
    }
    return entry.name;
  }

  function getUnwrappedPerfEntryName(entry) {
    const raw = getRawPerfEntryName(entry);
    if (typeof raw !== "string") return raw;
    const et = entry.entryType;
    if (et === "mark" || et === "measure") return raw;
    return runtime.unwrapUrl(raw);
  }

  function shouldKeepPerfEntry(entry) {
    if (!entry || typeof entry !== "object") return true;
    const et = entry.entryType;
    if (et === "mark" || et === "measure") return true;
    const raw = getRawPerfEntryName(entry);
    if (typeof raw !== "string") return true;
    return !runtime._isWormholeEngineAsset(raw);
  }

  function filterAndUnwrapPerfEntries(entries) {
    if (!Array.isArray(entries)) return entries;
    const out = [];
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!shouldKeepPerfEntry(entry)) continue;
      if (
        entry &&
        typeof entry === "object" &&
        Object.prototype.hasOwnProperty.call(entry, "name") &&
        typeof entry.name === "string" &&
        entry.entryType !== "mark" &&
        entry.entryType !== "measure"
      ) {
        const unwrapped = runtime.unwrapUrl(entry.name);
        if (unwrapped !== entry.name) {
          try {
            const desc = Object.getOwnPropertyDescriptor(entry, "name");
            if (desc && desc.configurable) {
              Object.defineProperty(entry, "name", {
                value: unwrapped,
                writable: Boolean(desc.writable),
                enumerable: Boolean(desc.enumerable),
                configurable: true,
              });
            }
          } catch {
            // Ignore non-configurable mock entry.
          }
        }
      }
      out.push(entry);
    }
    return out;
  }

  if (PerfEntryProto) {
    if (origPerfNameGet) {
      patchProperty([origPerfNameDesc.owner], "name", () => ({
        get() {
          const raw = origPerfNameGet.call(this);
          if (typeof raw !== "string") return raw;
          const et = this.entryType;
          if (et === "mark" || et === "measure") return raw;
          return runtime.unwrapUrl(raw);
        },
      }));
    }
    if (typeof PerfEntryProto.toJSON === "function") {
      patchMethod(
        [PerfEntryProto],
        "toJSON",
        (origToJson) =>
          ({
            toJSON() {
              const obj = origToJson.call(this);
              if (
                obj &&
                typeof obj === "object" &&
                typeof obj.name === "string" &&
                obj.entryType !== "mark" &&
                obj.entryType !== "measure"
              ) {
                obj.name = runtime.unwrapUrl(obj.name);
              }
              return obj;
            },
          }).toJSON,
        0,
      );
    }
  }

  function patchPerformanceListHost(targets) {
    for (const target of targets) {
      if (!target || (typeof target !== "object" && typeof target !== "function")) continue;
      const origGetEntries =
        typeof target.getEntries === "function" ? target.getEntries : null;
      const origGetByType =
        typeof target.getEntriesByType === "function" ? target.getEntriesByType : null;
      const origGetByName =
        typeof target.getEntriesByName === "function" ? target.getEntriesByName : null;

      if (origGetEntries) {
        patchMethod(
          [target],
          "getEntries",
          () =>
            ({
              getEntries() {
                return filterAndUnwrapPerfEntries(origGetEntries.apply(this, arguments));
              },
            }).getEntries,
          0,
        );
      }
      if (origGetByType) {
        patchMethod(
          [target],
          "getEntriesByType",
          () =>
            ({
              getEntriesByType(entryType) {
                return filterAndUnwrapPerfEntries(origGetByType.apply(this, arguments));
              },
            }).getEntriesByType,
          1,
        );
      }
      if (origGetByName) {
        patchMethod(
          [target],
          "getEntriesByName",
          () =>
            ({
              getEntriesByName(name, entryType) {
                const wantName = String(name ?? "");
                if (
                  entryType !== "mark" &&
                  entryType !== "measure" &&
                  runtime._isWormholeEngineAsset(wantName)
                ) {
                  return [];
                }
                if (entryType !== undefined && origGetByType) {
                  const list = filterAndUnwrapPerfEntries(origGetByType.call(this, entryType));
                  const matched = Array.isArray(list)
                    ? list.filter((e) => getUnwrappedPerfEntryName(e) === wantName)
                    : [];
                  if (matched.length > 0) return matched;
                } else if (origGetEntries) {
                  const list = filterAndUnwrapPerfEntries(origGetEntries.call(this));
                  const matched = Array.isArray(list)
                    ? list.filter(
                        (e) =>
                          getUnwrappedPerfEntryName(e) === wantName &&
                          (entryType === undefined || e.entryType === String(entryType)),
                      )
                    : [];
                  if (matched.length > 0) return matched;
                }
                const direct = filterAndUnwrapPerfEntries(origGetByName.apply(this, arguments));
                if (Array.isArray(direct) && direct.length > 0) return direct;
                const proxied = runtime.rewriteUrl(wantName);
                if (proxied !== wantName) {
                  return filterAndUnwrapPerfEntries(
                    entryType !== undefined
                      ? origGetByName.call(this, proxied, entryType)
                      : origGetByName.call(this, proxied),
                  );
                }
                return Array.isArray(direct) ? direct : [];
              },
            }).getEntriesByName,
          1,
        );
      }
    }
  }

  const perfTargets = [];
  if (g.Performance && g.Performance.prototype) {
    perfTargets.push(g.Performance.prototype);
  } else if (g.performance && typeof g.performance === "object") {
    perfTargets.push(g.performance);
  }
  if (g.PerformanceObserverEntryList && g.PerformanceObserverEntryList.prototype) {
    perfTargets.push(g.PerformanceObserverEntryList.prototype);
  }
  if (perfTargets.length > 0) {
    patchPerformanceListHost(perfTargets);
  }

  if (typeof g.PerformanceObserver === "function") {
    const OrigPerfObs = g.PerformanceObserver;
    if (OrigPerfObs.prototype && typeof OrigPerfObs.prototype.takeRecords === "function") {
      patchMethod(
        [OrigPerfObs.prototype],
        "takeRecords",
        (origTake) =>
          ({
            takeRecords() {
              return filterAndUnwrapPerfEntries(origTake.apply(this, arguments));
            },
          }).takeRecords,
        0,
      );
    }
    const WrappedPerfObs = function PerformanceObserver(callback) {
      if (!(this instanceof WrappedPerfObs)) {
        throw new TypeError("Failed to construct 'PerformanceObserver': Please use the 'new' operator.");
      }
      if (typeof callback !== "function") {
        return new OrigPerfObs(callback);
      }
      return new OrigPerfObs((list, observer) => {
        if (list && typeof list.getEntries === "function") {
          const kept = list.getEntries();
          if (Array.isArray(kept) && kept.length === 0) return;
        }
        return callback.call(this, list, observer);
      });
    };
    WrappedPerfObs.prototype = OrigPerfObs.prototype;
    const supDesc = Object.getOwnPropertyDescriptor(OrigPerfObs, "supportedEntryTypes");
    if (supDesc && typeof supDesc.get === "function") {
      try {
        Object.defineProperty(WrappedPerfObs, "supportedEntryTypes", {
          get: maskNativeFn(() => supDesc.get.call(OrigPerfObs), supDesc.get, "get supportedEntryTypes", 0),
          enumerable: Boolean(supDesc.enumerable),
          configurable: true,
        });
      } catch {
        // Ignore.
      }
    }
    try {
      Object.defineProperty(OrigPerfObs.prototype, "constructor", {
        value: WrappedPerfObs,
        writable: true,
        configurable: true,
      });
    } catch {
      // Ignore.
    }
    maskNativeFn(WrappedPerfObs, OrigPerfObs, "PerformanceObserver", 1);
    defineNonEnumerable(g, "PerformanceObserver", WrappedPerfObs);
  }

  // --- 14. Error.prepareStackTrace & Error.prototype.stack scrubbing ---
  const urlTokenRe = /(?:https?:\/\/|\/)[^\s)"'<>]+/g;

  function scrubProxyUrlToken(rawToken) {
    const m2 = /^(.*?)(:\d+:\d+)$/.exec(rawToken);
    if (m2) {
      const unwrapped = runtime.unwrapUrl(m2[1]);
      if (unwrapped !== m2[1]) return unwrapped + m2[2];
    }
    const direct = runtime.unwrapUrl(rawToken);
    if (direct !== rawToken) return direct;
    const m1 = /^(.*?)(:\d+)$/.exec(rawToken);
    if (m1) {
      const unwrapped = runtime.unwrapUrl(m1[1]);
      if (unwrapped !== m1[1]) return unwrapped + m1[2];
    }
    return rawToken;
  }

  function scrubProxyUrlsInText(text) {
    if (typeof text !== "string" || !text.includes(runtime.proxyPrefix + "/")) {
      return text;
    }
    return text.replace(urlTokenRe, (token) => scrubProxyUrlToken(token));
  }

  function isWormholeEngineStackFrame(frameText) {
    if (typeof frameText !== "string" || !frameText) return false;
    if (runtime._isWormholeEngineAsset(frameText)) return true;
    const matches = frameText.match(urlTokenRe);
    if (!matches) return false;
    for (let i = 0; i < matches.length; i += 1) {
      const tok = matches[i].replace(/:\d+(?::\d+)?$/, "");
      if (runtime._isWormholeEngineAsset(tok)) return true;
    }
    return false;
  }

  function scrubStackString(stackStr) {
    if (typeof stackStr !== "string" || !stackStr) return stackStr;
    const lines = stackStr.split("\n");
    const out = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (i > 0 && isWormholeEngineStackFrame(line)) {
        continue;
      }
      out.push(scrubProxyUrlsInText(line));
    }
    return out.join("\n");
  }

  if (typeof g.Error === "function" && (g === globalThis || g.Error !== Error)) {
    const origPrepareDesc = Object.getOwnPropertyDescriptor(g.Error, "prepareStackTrace");
    if (!origPrepareDesc || origPrepareDesc.configurable) {
      let userPrepare =
        typeof g.Error.prepareStackTrace === "function" ? g.Error.prepareStackTrace : undefined;
      let inPrepare = false;

      const wrapCallSite = (cs) => {
        if (!cs || typeof cs !== "object") return cs;
        return new Proxy(cs, {
          get(target, prop) {
            const val = Reflect.get(target, prop, target);
            if (typeof val !== "function") return val;
            if (
              prop === "getFileName" ||
              prop === "getScriptNameOrSourceURL" ||
              prop === "getEvalOrigin" ||
              prop === "toString"
            ) {
              return function () {
                const res = val.apply(target, arguments);
                return typeof res === "string" ? scrubProxyUrlsInText(res) : res;
              };
            }
            return function () {
              return val.apply(target, arguments);
            };
          },
        });
      };

      const whPrepare = maskNativeFn(
        function prepareStackTrace(err, structuredStackTrace) {
          if (inPrepare) {
            if (typeof userPrepare === "function") {
              return userPrepare(err, structuredStackTrace);
            }
            return undefined;
          }
          inPrepare = true;
          try {
            const frames = Array.isArray(structuredStackTrace) ? structuredStackTrace : [];
            const kept = [];
            for (let i = 0; i < frames.length; i += 1) {
              const cs = frames[i];
              let file = "";
              let scriptUrl = "";
              let str = "";
              try {
                file = cs && typeof cs.getFileName === "function" ? cs.getFileName() || "" : "";
                scriptUrl =
                  cs && typeof cs.getScriptNameOrSourceURL === "function"
                    ? cs.getScriptNameOrSourceURL() || ""
                    : "";
                if (!file && !scriptUrl && cs && typeof cs.toString === "function") {
                  str = cs.toString() || "";
                }
              } catch {
                // Ignore CallSite read errors.
              }
              if (
                isWormholeEngineStackFrame(file) ||
                isWormholeEngineStackFrame(scriptUrl) ||
                (str && isWormholeEngineStackFrame(str))
              ) {
                continue;
              }
              kept.push(cs);
            }
            if (typeof userPrepare === "function") {
              return userPrepare(err, kept.map(wrapCallSite));
            }
            let header = "Error";
            try {
              if (err && typeof err === "object") {
                const errName = err.name === undefined ? "Error" : String(err.name);
                const errMsg = err.message === undefined ? "" : String(err.message);
                header = errName === "" ? errMsg : errMsg === "" ? errName : `${errName}: ${errMsg}`;
              } else if (err !== undefined) {
                header = String(err);
              }
            } catch {
              header = "Error";
            }
            if (kept.length === 0) return header;
            const lines = [header];
            for (let i = 0; i < kept.length; i += 1) {
              const cs = kept[i];
              let line = "";
              try {
                line = cs && typeof cs.toString === "function" ? String(cs.toString()) : String(cs);
              } catch {
                line = "";
              }
              if (line) {
                lines.push("    at " + scrubProxyUrlsInText(line));
              }
            }
            return lines.join("\n");
          } finally {
            inPrepare = false;
          }
        },
        null,
        "prepareStackTrace",
        2,
      );

      const getPrepare = maskNativeFn(() => whPrepare, null, "get prepareStackTrace", 0);
      const setPrepare = maskNativeFn(
        (v) => {
          userPrepare = typeof v === "function" ? v : undefined;
        },
        null,
        "set prepareStackTrace",
        1,
      );
      try {
        Object.defineProperty(g.Error, "prepareStackTrace", {
          get: getPrepare,
          set: setPrepare,
          enumerable: false,
          configurable: true,
        });
      } catch {
        // Ignore if Error.prepareStackTrace cannot be defined.
      }
    }

    const errProtoStackDesc = g.Error.prototype
      ? getPropDescriptor(g.Error.prototype, "stack")
      : null;
    if (
      errProtoStackDesc &&
      errProtoStackDesc.desc &&
      typeof errProtoStackDesc.desc.get === "function" &&
      errProtoStackDesc.desc.configurable
    ) {
      const origStackGet = errProtoStackDesc.desc.get;
      const origStackSet = errProtoStackDesc.desc.set;
      let inStackGet = false;
      patchProperty([errProtoStackDesc.owner], "stack", () => ({
        get() {
          if (inStackGet) return origStackGet.call(this);
          inStackGet = true;
          try {
            const raw = origStackGet.call(this);
            return typeof raw === "string" ? scrubStackString(raw) : raw;
          } finally {
            inStackGet = false;
          }
        },
        ...(typeof origStackSet === "function"
          ? {
              set(val) {
                return origStackSet.call(this, val);
              },
            }
          : {}),
      }));
    }
  }

  // --- 15. Clean up DOM & global bootstrap fingerprints ---
  if (doc && typeof doc === "object") {
    try {
      const toRemove = [];
      if (typeof doc.querySelectorAll === "function") {
        const nodes = doc.querySelectorAll(
          "script[data-wormhole-config], script[data-wormhole-runtime]",
        );
        if (nodes && typeof nodes.length === "number") {
          for (let i = 0; i < nodes.length; i += 1) {
            toRemove.push(nodes[i]);
          }
        }
      } else {
        for (const container of [doc.head, doc.documentElement, doc.body]) {
          const kids = container && container.children;
          if (!kids || typeof kids.length !== "number") continue;
          for (let i = 0; i < kids.length; i += 1) {
            const el = kids[i];
            if (
              el &&
              typeof el.getAttribute === "function" &&
              (el.getAttribute("data-wormhole-config") !== null ||
                el.getAttribute("data-wormhole-runtime") !== null)
            ) {
              toRemove.push(el);
            }
          }
        }
      }
      for (let i = 0; i < toRemove.length; i += 1) {
        const el = toRemove[i];
        if (el && el.parentNode && typeof el.parentNode.removeChild === "function") {
          el.parentNode.removeChild(el);
        } else if (el && typeof el.remove === "function") {
          el.remove();
        }
      }
    } catch {
      // Ignore DOM cleanup errors in partial mocks.
    }
  }

  if ("__wormholeConfig" in g) {
    try {
      delete g.__wormholeConfig;
    } catch {
      try {
        g.__wormholeConfig = undefined;
      } catch {
        // Ignore non-configurable __wormholeConfig.
      }
    }
  }

  return runtime;
}
