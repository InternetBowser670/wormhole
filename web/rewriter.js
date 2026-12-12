// Browser-compatible HTML, CSS, and URL rewriter for Wormhole v2.
// Mirrors server/src/rewriter/ rules with zero Node-only or third-party dependencies,
// targeting local v2 proxy URLs (/frame/v2/<token>/...) and keeping a clean seam
// for future JS script instrumentation.

import {
  wasmResolveReference,
  wasmRewriteCss,
  wasmRewriteDocument,
  wasmRewriteHtml,
  wasmRewriteUrl,
} from "./rewriter-wasm.js";
import { collapseProxyTarget, encodeTargetUrl, V2_PROXY_PREFIX } from "./url.js";

const textEncoder = new TextEncoder();
const textDecoderUtf8Fatal = new TextDecoder("utf-8", { fatal: true });

// Bytes 0x80-0x9F in Windows-1252. Undefined slots keep U+00xx so round-trip preserves them.
const CP1252_TABLE = [
  0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
  0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
  0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
  0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178,
];

const CP1252_REVERSE = new Map();
for (let i = 0; i < CP1252_TABLE.length; i += 1) {
  const cp = CP1252_TABLE[i];
  CP1252_REVERSE.set(cp, 0x80 + i);
}

function isHtmlWsCode(c) {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x0c;
}

function isAsciiAlphaCode(c) {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

function isAsciiDigitCode(c) {
  return c >= 0x30 && c <= 0x39;
}

function isAsciiAlnumCode(c) {
  return isAsciiAlphaCode(c) || isAsciiDigitCode(c);
}

function isHexDigitCode(c) {
  return isAsciiDigitCode(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}

function hexValue(c) {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  return -1;
}

function preprocessUrlInput(raw) {
  let out = "";
  const str = String(raw ?? "");
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) continue;
    out += str[i];
  }
  let begin = 0;
  let end = out.length;
  while (begin < end && out.charCodeAt(begin) <= 0x20) begin += 1;
  while (end > begin && out.charCodeAt(end - 1) <= 0x20) end -= 1;
  return out.slice(begin, end);
}

function extractScheme(str) {
  if (!str || !isAsciiAlphaCode(str.charCodeAt(0))) return null;
  let i = 1;
  while (i < str.length) {
    const c = str.charCodeAt(i);
    if (isAsciiAlnumCode(c) || c === 0x2b /* + */ || c === 0x2d /* - */ || c === 0x2e /* . */) {
      i += 1;
      continue;
    }
    if (c === 0x3a /* : */) return str.slice(0, i);
    return null;
  }
  return null;
}

function isSpecialHttpScheme(schemeLower) {
  return schemeLower === "http" || schemeLower === "https";
}

function isLeftAloneScheme(schemeLower) {
  return (
    schemeLower === "data" ||
    schemeLower === "blob" ||
    schemeLower === "javascript" ||
    schemeLower === "mailto"
  );
}

export function parseDocumentBase(documentUrl) {
  const cleaned = preprocessUrlInput(documentUrl);
  const scheme = extractScheme(cleaned);
  if (!scheme) return null;
  const sl = scheme.toLowerCase();
  if (!isSpecialHttpScheme(sl)) return null;
  const rest = cleaned.slice(scheme.length + 1).replace(/\\/g, "/");
  if (!rest.startsWith("//")) return null;
  try {
    const parsed = new URL(sl + ":" + rest);
    if (!parsed.hostname) return null;
    parsed.hash = "";
    return parsed;
  } catch {
    return null;
  }
}

export function resolveReference(raw, baseUrl) {
  const rawStr = String(raw ?? "");
  const baseStr = baseUrl instanceof URL ? baseUrl.href : baseUrl ? String(baseUrl) : "";
  const wasmOut = wasmResolveReference(rawStr, baseStr);
  if (wasmOut !== undefined) return wasmOut;

  const base = baseUrl instanceof URL ? baseUrl : baseUrl ? parseDocumentBase(baseUrl) : null;
  const cleaned = preprocessUrlInput(raw);

  if (cleaned === "") {
    if (!base) return null;
    const copy = new URL(base.href);
    copy.hash = "";
    return copy.href;
  }

  // Fragment-only links stay on the proxied document.
  if (cleaned.startsWith("#")) return null;

  const scheme = extractScheme(cleaned);
  if (scheme) {
    const sl = scheme.toLowerCase();
    if (isLeftAloneScheme(sl) || !isSpecialHttpScheme(sl)) return null;
    const rest = cleaned.slice(scheme.length + 1).replace(/\\/g, "/");
    try {
      if (rest.startsWith("//")) {
        const parsed = new URL(sl + ":" + rest);
        return parsed.hostname ? parsed.href : null;
      }
      if (base && `${sl}:` === base.protocol) {
        const parsed = new URL(sl + ":" + rest, base.href);
        return parsed.hostname ? parsed.href : null;
      }
      const noAuth = rest.replace(/^\/+/, "");
      const parsed = new URL(`${sl}://${noAuth}`);
      return parsed.hostname ? parsed.href : null;
    } catch {
      return null;
    }
  }

  if (!base) return null;
  const rest = cleaned.replace(/\\/g, "/");
  try {
    if (rest.startsWith("//")) {
      const parsed = new URL(base.protocol + rest);
      return parsed.hostname ? parsed.href : null;
    }
    const parsed = new URL(rest, base.href);
    return parsed.hostname ? parsed.href : null;
  } catch {
    return null;
  }
}

export function formatProxyUrl(
  proxyBase,
  proxyPrefix = V2_PROXY_PREFIX,
  token,
  absoluteUrl,
  encodeTarget = false,
  popupNav = false,
) {
  const cleanBase = String(proxyBase ?? "").trim().replace(/\/+$/, "");
  let cleanPrefix = String(proxyPrefix || V2_PROXY_PREFIX).trim();
  if (!cleanPrefix.startsWith("/")) cleanPrefix = "/" + cleanPrefix;
  if (cleanPrefix.length > 1) cleanPrefix = cleanPrefix.replace(/\/+$/, "");
  const cleanToken = encodeURIComponent(String(token ?? "").trim());

  const collapsed = collapseProxyTarget(cleanBase, absoluteUrl);
  if (collapsed.self) return collapsed.url;
  const popupSeg = popupNav ? "/popup" : "";
  return formatResolvedTarget(`${cleanBase}${cleanPrefix}/${cleanToken}${popupSeg}/`, collapsed.url, encodeTarget);
}

// Caller has already excluded the proxy origin and normalized the session path.
export function formatResolvedTarget(stem, abs, encodeTarget) {
  if (!encodeTarget) return stem + abs;
  const hashIdx = abs.indexOf("#");
  const bare = hashIdx === -1 ? abs : abs.slice(0, hashIdx);
  const fragment = hashIdx === -1 ? "" : abs.slice(hashIdx);
  return `${stem}e/${encodeTargetUrl(bare)}${fragment}`;
}

export function rewriteUrl(rawUrl, documentUrl, options = {}) {
  const rawStr = String(rawUrl ?? "");
  const docStr = documentUrl instanceof URL ? documentUrl.href : String(documentUrl ?? "");
  const wasmOut = wasmRewriteUrl(
    rawStr,
    docStr,
    String(options.proxyBase ?? ""),
    String(options.proxyPrefix ?? V2_PROXY_PREFIX),
    String(options.token ?? ""),
    Boolean(options.encodeTarget),
  );
  if (wasmOut !== null) return wasmOut;

  const resolved = resolveReference(rawUrl, documentUrl);
  if (!resolved) return rawUrl;
  return formatProxyUrl(
    options.proxyBase ?? "",
    options.proxyPrefix ?? V2_PROXY_PREFIX,
    options.token ?? "",
    resolved,
    Boolean(options.encodeTarget),
  );
}

// --- CSS rewriter ---

function isCssIdentChar(c) {
  return isAsciiAlnumCode(c) || c === 0x5f /* _ */ || c === 0x2d /* - */ || c >= 0x80;
}

function consumeCssEscape(css, state) {
  if (state.i >= css.length) return "";
  const c = css.charCodeAt(state.i);
  if (c === 0x0d /* \r */) {
    state.i += 1;
    if (state.i < css.length && css.charCodeAt(state.i) === 0x0a) state.i += 1;
    return "";
  }
  if (c === 0x0a /* \n */ || c === 0x0c /* \f */) {
    state.i += 1;
    return "";
  }
  if (isHexDigitCode(c)) {
    let cp = 0;
    let count = 0;
    while (state.i < css.length && count < 6 && isHexDigitCode(css.charCodeAt(state.i))) {
      cp = (cp << 4) | hexValue(css.charCodeAt(state.i));
      state.i += 1;
      count += 1;
    }
    if (state.i < css.length && isHtmlWsCode(css.charCodeAt(state.i))) {
      if (css.charCodeAt(state.i) === 0x0d) {
        state.i += 1;
        if (state.i < css.length && css.charCodeAt(state.i) === 0x0a) state.i += 1;
      } else {
        state.i += 1;
      }
    }
    if (cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) cp = 0xfffd;
    return String.fromCodePoint(cp);
  }
  const ch = css[state.i];
  state.i += 1;
  return ch;
}

function cssEscapeUrl(url, quote) {
  let out = "";
  for (let i = 0; i < url.length; i += 1) {
    const ch = url[i];
    if (ch === "\\" || ch === quote || ch === "\n" || ch === "\r" || ch === "\f") {
      out += "\\";
      if (ch === "\n") out += "a ";
      else if (ch === "\r") out += "d ";
      else if (ch === "\f") out += "c ";
      else out += ch;
    } else {
      out += ch;
    }
  }
  return out;
}

function isUnquotedCssUrlSafe(url) {
  if (!url) return false;
  for (let i = 0; i < url.length; i += 1) {
    const c = url.charCodeAt(i);
    if (
      isHtmlWsCode(c) ||
      c === 0x22 /* " */ ||
      c === 0x27 /* ' */ ||
      c === 0x28 /* ( */ ||
      c === 0x29 /* ) */ ||
      c === 0x5c /* \ */ ||
      c < 0x20 ||
      c === 0x7f
    ) {
      return false;
    }
  }
  return true;
}

function atCssUrlFn(css, i) {
  if (i > 0 && isCssIdentChar(css.charCodeAt(i - 1))) return false;
  if (i + 4 > css.length) return false;
  if (css.slice(i, i + 3).toLowerCase() !== "url") return false;
  return css[i + 3] === "(";
}

function atCssImport(css, i) {
  if (i > 0 && isCssIdentChar(css.charCodeAt(i - 1))) return false;
  if (i + 7 > css.length) return false;
  if (css.slice(i, i + 7).toLowerCase() !== "@import") return false;
  if (i + 7 < css.length && isCssIdentChar(css.charCodeAt(i + 7))) return false;
  return true;
}

function copyCssQuoted(css, state) {
  const quote = css[state.i];
  const start = state.i;
  state.i += 1;
  while (state.i < css.length) {
    if (css[state.i] === "\\") {
      state.i += 1;
      if (state.i < css.length) state.i += 1;
      continue;
    }
    if (css[state.i] === quote) {
      state.i += 1;
      break;
    }
    state.i += 1;
  }
  return css.slice(start, state.i);
}

function readCssQuotedUrl(css, state, quote) {
  let url = "";
  while (state.i < css.length) {
    const ch = css[state.i];
    if (ch === quote) {
      state.i += 1;
      return { ok: true, url };
    }
    if (ch === "\\") {
      state.i += 1;
      url += consumeCssEscape(css, state);
      continue;
    }
    url += ch;
    state.i += 1;
  }
  return { ok: false, url };
}

export function rewriteCss(cssText, documentUrlOrBase, options = {}) {
  const css = String(cssText ?? "");
  const proxyBase = options.proxyBase ?? "";
  const proxyPrefix = options.proxyPrefix ?? V2_PROXY_PREFIX;
  const token = options.token ?? "";
  const encodeTarget = Boolean(options.encodeTarget);
  const docStr =
    documentUrlOrBase instanceof URL
      ? documentUrlOrBase.href
      : documentUrlOrBase
        ? String(documentUrlOrBase)
        : "";
  const wasmOut = wasmRewriteCss(
    css,
    docStr,
    String(proxyBase),
    String(proxyPrefix),
    String(token),
    encodeTarget,
  );
  if (wasmOut !== null) return wasmOut;

  const base =
    documentUrlOrBase instanceof URL
      ? documentUrlOrBase
      : documentUrlOrBase
        ? parseDocumentBase(documentUrlOrBase)
        : null;

  let out = "";
  let wantImportString = false;
  const state = { i: 0 };

  while (state.i < css.length) {
    if (wantImportString && isHtmlWsCode(css.charCodeAt(state.i))) {
      out += css[state.i];
      state.i += 1;
      continue;
    }
    if (css[state.i] === "/" && state.i + 1 < css.length && css[state.i + 1] === "*") {
      const end = css.indexOf("*/", state.i + 2);
      const stop = end === -1 ? css.length : end + 2;
      out += css.slice(state.i, stop);
      state.i = stop;
      continue;
    }
    if (wantImportString && (css[state.i] === '"' || css[state.i] === "'")) {
      wantImportString = false;
      const start = state.i;
      const quote = css[state.i];
      state.i += 1;
      const read = readCssQuotedUrl(css, state, quote);
      if (!read.ok) {
        out += css.slice(start, state.i);
        continue;
      }
      const abs = resolveReference(read.url, base);
      if (abs) {
        const proxied = formatProxyUrl(proxyBase, proxyPrefix, token, abs, encodeTarget);
        out += quote + cssEscapeUrl(proxied, quote) + quote;
      } else {
        out += css.slice(start, state.i);
      }
      continue;
    }
    wantImportString = false;

    if (atCssUrlFn(css, state.i)) {
      const start = state.i;
      const fnName = css.slice(state.i, state.i + 3);
      const scan = { i: state.i + 4 };
      const ws1 = scan.i;
      while (scan.i < css.length && isHtmlWsCode(css.charCodeAt(scan.i))) scan.i += 1;
      const before = css.slice(ws1, scan.i);

      let matched = false;
      if (scan.i < css.length) {
        let quote = "";
        let rawUrl = "";
        let ok = true;
        if (css[scan.i] === '"' || css[scan.i] === "'") {
          quote = css[scan.i];
          scan.i += 1;
          const read = readCssQuotedUrl(css, scan, quote);
          ok = read.ok;
          rawUrl = read.url;
        } else {
          while (
            scan.i < css.length &&
            css[scan.i] !== ")" &&
            !isHtmlWsCode(css.charCodeAt(scan.i))
          ) {
            if (css[scan.i] === "\\") {
              scan.i += 1;
              rawUrl += consumeCssEscape(css, scan);
              continue;
            }
            rawUrl += css[scan.i];
            scan.i += 1;
          }
        }
        if (ok) {
          const ws2 = scan.i;
          while (scan.i < css.length && isHtmlWsCode(css.charCodeAt(scan.i))) scan.i += 1;
          if (scan.i < css.length && css[scan.i] === ")") {
            const after = css.slice(ws2, scan.i);
            scan.i += 1;
            const abs = resolveReference(rawUrl, base);
            if (abs) {
              const proxied = formatProxyUrl(proxyBase, proxyPrefix, token, abs, encodeTarget);
              out += `${fnName}(${before}`;
              if (quote) {
                out += quote + cssEscapeUrl(proxied, quote) + quote;
              } else if (isUnquotedCssUrlSafe(proxied)) {
                out += proxied;
              } else {
                out += '"' + cssEscapeUrl(proxied, '"') + '"';
              }
              out += `${after})`;
            } else {
              out += css.slice(start, scan.i);
            }
            state.i = scan.i;
            matched = true;
          }
        }
      }
      if (matched) continue;
    }

    if (atCssImport(css, state.i)) {
      out += css.slice(state.i, state.i + 7);
      state.i += 7;
      wantImportString = true;
      continue;
    }

    if (css[state.i] === '"' || css[state.i] === "'") {
      out += copyCssQuoted(css, state);
      continue;
    }

    out += css[state.i];
    state.i += 1;
  }

  return out;
}

// --- HTML rewriter ---

const NAMED_ENTITIES = new Map([
  ["amp", 0x26],
  ["lt", 0x3c],
  ["gt", 0x3e],
  ["quot", 0x22],
  ["apos", 0x27],
  ["nbsp", 0xa0],
]);

function decodeEntities(input) {
  let out = "";
  let i = 0;
  while (i < input.length) {
    if (input[i] !== "&") {
      out += input[i];
      i += 1;
      continue;
    }
    const semi = input.indexOf(";", i + 1);
    if (semi === -1 || semi - i > 32) {
      out += "&";
      i += 1;
      continue;
    }
    const ent = input.slice(i + 1, semi);
    let cp = null;
    if (ent.startsWith("#")) {
      const body = ent.slice(1);
      if (body.length > 0) {
        let base = 10;
        let idx = 0;
        if (body[0] === "x" || body[0] === "X") {
          base = 16;
          idx = 1;
        }
        if (idx < body.length) {
          let val = 0;
          let valid = true;
          for (; idx < body.length; idx += 1) {
            const c = body.charCodeAt(idx);
            let digit = -1;
            if (isAsciiDigitCode(c)) digit = c - 0x30;
            else if (base === 16 && c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
            else if (base === 16 && c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
            else {
              valid = false;
              break;
            }
            val = val * base + digit;
            if (val > 0x10ffff) {
              val = 0xfffd;
              break;
            }
          }
          if (valid) {
            if (val === 0 || (val >= 0xd800 && val <= 0xdfff)) val = 0xfffd;
            cp = val;
          }
        }
      }
    } else {
      const found = NAMED_ENTITIES.get(ent.toLowerCase());
      if (found !== undefined) cp = found;
    }
    if (cp === null) {
      out += "&";
      i += 1;
      continue;
    }
    out += String.fromCodePoint(cp);
    i = semi + 1;
  }
  return out;
}

function escapeAttr(str, quote) {
  let out = "";
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "&") out += "&amp;";
    else if (ch === '"' && quote === '"') out += "&quot;";
    else if (ch === "'" && quote === "'") out += "&#39;";
    else if (ch === "<") out += "&lt;";
    else out += ch;
  }
  return out;
}

function needsAttrQuotes(value) {
  if (!value) return true;
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (
      isHtmlWsCode(c) ||
      c === 0x22 /* " */ ||
      c === 0x27 /* ' */ ||
      c === 0x3d /* = */ ||
      c === 0x3c /* < */ ||
      c === 0x3e /* > */ ||
      c === 0x60 /* ` */
    ) {
      return true;
    }
  }
  return false;
}

function formatAttrValue(value, quote) {
  if (!quote && needsAttrQuotes(value)) {
    return '"' + escapeAttr(value, '"') + '"';
  }
  return escapeAttr(value, quote);
}

function isPlainUrlAttr(tagName, attrName) {
  if (
    attrName === "href" ||
    attrName === "src" ||
    attrName === "action" ||
    attrName === "poster" ||
    attrName === "cite" ||
    attrName === "formaction" ||
    attrName === "background" ||
    attrName === "xlink:href"
  ) {
    return true;
  }
  return attrName === "data" && tagName === "object";
}

function isSrcsetAttr(attrName) {
  return attrName === "srcset" || attrName === "imagesrcset";
}

const JS_SCRIPT_TYPES = new Set([
  "",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
  "text/ecmascript",
  "application/ecmascript",
  "module",
]);

function normalizeScriptType(rawType) {
  if (!rawType) return "";
  const semi = rawType.indexOf(";");
  const media = semi === -1 ? rawType : rawType.slice(0, semi);
  return media.trim().toLowerCase();
}

function extractJavaScriptUrlCode(decoded) {
  const cleaned = preprocessUrlInput(decoded);
  const scheme = extractScheme(cleaned);
  if (!scheme || scheme.toLowerCase() !== "javascript") return null;
  const colon = decoded.indexOf(":");
  if (colon === -1) return null;
  return decoded.slice(colon + 1);
}

function isTrivialJavaScriptUrl(jsCode) {
  const trimmed = jsCode.trim();
  if (!trimmed) return true;
  return /^void\s*(?:\(\s*0\s*\)|0)\s*;?$/i.test(trimmed);
}

function rewriteImportMapValue(val, baseUrl, proxyBase, proxyPrefix, token, encodeTarget) {
  if (typeof val !== "string" || !val) return val;
  const trimmed = val.trim();
  const isPathOrUrl =
    trimmed.startsWith("./") ||
    trimmed.startsWith("../") ||
    trimmed.startsWith("/") ||
    /^https?:\/\//i.test(trimmed);
  if (!isPathOrUrl) return val;
  const abs = resolveReference(trimmed, baseUrl);
  if (!abs) return val;
  return formatProxyUrl(proxyBase, proxyPrefix, token, abs, encodeTarget);
}

function rewriteImportMapFallback(jsonText, options = {}) {
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return jsonText;
  }
  if (!parsed || typeof parsed !== "object") return jsonText;
  const baseUrl = options.baseUrl || options.documentUrl || "";
  const proxyBase = options.proxyBase ?? "";
  const proxyPrefix = options.proxyPrefix ?? V2_PROXY_PREFIX;
  const token = options.token ?? "";
  const encodeTarget = Boolean(options.encodeTarget);

  const rewriteRecord = (rec) => {
    if (!rec || typeof rec !== "object" || Array.isArray(rec)) return rec;
    const out = {};
    for (const [k, v] of Object.entries(rec)) {
      out[k] = typeof v === "string"
        ? rewriteImportMapValue(v, baseUrl, proxyBase, proxyPrefix, token, encodeTarget)
        : v;
    }
    return out;
  };

  let changed = false;
  const clone = { ...parsed };
  if (parsed.imports && typeof parsed.imports === "object" && !Array.isArray(parsed.imports)) {
    clone.imports = rewriteRecord(parsed.imports);
    changed = true;
  }
  if (parsed.scopes && typeof parsed.scopes === "object" && !Array.isArray(parsed.scopes)) {
    const nextScopes = {};
    for (const [scopeKey, scopeMap] of Object.entries(parsed.scopes)) {
      const rewrittenKey = rewriteImportMapValue(
        scopeKey,
        baseUrl,
        proxyBase,
        proxyPrefix,
        token,
        encodeTarget,
      );
      nextScopes[rewrittenKey] = rewriteRecord(scopeMap);
    }
    clone.scopes = nextScopes;
    changed = true;
  }
  if (!changed) return jsonText;
  return JSON.stringify(clone);
}

const VOID_ELEMENTS = new Set([
  "area", "base", "br", "col", "embed", "hr", "img", "input",
  "link", "meta", "param", "source", "track", "wbr",
]);

const RAW_TEXT_ELEMENTS = new Set([
  "script", "textarea", "title", "xmp", "noembed", "noframes", "plaintext",
]);

function rewriteSrcset(input, base, proxyBase, proxyPrefix, token, encodeTarget) {
  let out = "";
  let i = 0;
  const n = input.length;
  while (i < n) {
    const sep = i;
    while (i < n && (isHtmlWsCode(input.charCodeAt(i)) || input[i] === ",")) i += 1;
    out += input.slice(sep, i);
    if (i >= n) break;

    const tokenStart = i;
    while (i < n && !isHtmlWsCode(input.charCodeAt(i))) i += 1;
    const tokenEnd = i;
    let urlEnd = tokenEnd;
    while (urlEnd > tokenStart && input[urlEnd - 1] === ",") urlEnd -= 1;
    const endedWithComma = urlEnd !== tokenEnd;
    const rawUrl = input.slice(tokenStart, urlEnd);
    const abs = resolveReference(rawUrl, base);
    out += abs ? formatProxyUrl(proxyBase, proxyPrefix, token, abs, encodeTarget) : rawUrl;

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

function rewriteRefreshContent(content, base, proxyBase, proxyPrefix, token, encodeTarget) {
  let i = 0;
  const n = content.length;
  while (i < n && isHtmlWsCode(content.charCodeAt(i))) i += 1;
  if (i >= n || !isAsciiDigitCode(content.charCodeAt(i))) return null;
  while (i < n && isAsciiDigitCode(content.charCodeAt(i))) i += 1;
  if (i < n && content[i] === ".") {
    i += 1;
    while (i < n && isAsciiDigitCode(content.charCodeAt(i))) i += 1;
  }
  while (i < n && isHtmlWsCode(content.charCodeAt(i))) i += 1;
  if (i >= n || content[i] !== ";") return null;
  i += 1;
  while (i < n && isHtmlWsCode(content.charCodeAt(i))) i += 1;

  if (i + 3 <= n && content.slice(i, i + 3).toLowerCase() === "url") {
    let j = i + 3;
    while (j < n && isHtmlWsCode(content.charCodeAt(j))) j += 1;
    if (j < n && content[j] === "=") {
      i = j + 1;
      while (i < n && isHtmlWsCode(content.charCodeAt(i))) i += 1;
    }
  }

  let q = "";
  if (i < n && (content[i] === '"' || content[i] === "'")) {
    q = content[i];
    i += 1;
  }
  const urlStart = i;
  let urlEnd = n;
  if (q) {
    urlEnd = i;
    while (urlEnd < n && content[urlEnd] !== q) urlEnd += 1;
  } else {
    while (urlEnd > urlStart && isHtmlWsCode(content.charCodeAt(urlEnd - 1))) urlEnd -= 1;
  }

  const rawUrl = content.slice(urlStart, urlEnd);
  const abs = resolveReference(rawUrl, base);
  if (!abs) return null;
  const proxied = formatProxyUrl(proxyBase, proxyPrefix, token, abs, encodeTarget);
  let rebuilt = content.slice(0, urlStart) + proxied;
  if (q && urlEnd < n && content[urlEnd] === q) {
    rebuilt += q + content.slice(urlEnd + 1);
  } else {
    rebuilt += content.slice(urlEnd);
  }
  return rebuilt;
}

function startsWithCi(haystack, idx, needleLower) {
  if (idx + needleLower.length > haystack.length) return false;
  return haystack.slice(idx, idx + needleLower.length).toLowerCase() === needleLower;
}

function parseHtmlTag(html, i) {
  if (i >= html.length || html[i] !== "<") return null;
  let p = i + 1;
  let endTag = false;
  if (p < html.length && html[p] === "/") {
    endTag = true;
    p += 1;
    while (p < html.length && isHtmlWsCode(html.charCodeAt(p))) p += 1;
  }
  if (p >= html.length || !isAsciiAlphaCode(html.charCodeAt(p))) return null;
  const nameStart = p;
  while (p < html.length) {
    const c = html.charCodeAt(p);
    if (isAsciiAlnumCode(c) || c === 0x2d /* - */ || c === 0x3a /* : */ || c === 0x5f /* _ */) {
      p += 1;
    } else {
      break;
    }
  }
  const name = html.slice(nameStart, p).toLowerCase();
  const attrs = [];
  let selfClosing = false;

  while (p < html.length) {
    const spaceBegin = p;
    while (p < html.length && isHtmlWsCode(html.charCodeAt(p))) p += 1;
    if (p >= html.length) break;
    if (html[p] === ">") {
      p += 1;
      break;
    }
    if (html[p] === "/") {
      let q = p + 1;
      while (q < html.length && isHtmlWsCode(html.charCodeAt(q))) q += 1;
      if (q < html.length && html[q] === ">") {
        selfClosing = true;
        p = q + 1;
        break;
      }
    }
    const nameAt = p;
    while (p < html.length) {
      const c = html.charCodeAt(p);
      if (c === 0x3d /* = */ || c === 0x3e /* > */ || c === 0x2f /* / */ || isHtmlWsCode(c)) break;
      p += 1;
    }
    if (p === nameAt) {
      p += 1;
      continue;
    }
    const nameEnd = p;
    const attrName = html.slice(nameAt, nameEnd).toLowerCase();
    let hasValue = false;
    let quote = "";
    let valueBegin = 0;
    let valueEnd = 0;

    while (p < html.length && isHtmlWsCode(html.charCodeAt(p))) p += 1;
    if (p < html.length && html[p] === "=") {
      p += 1;
      while (p < html.length && isHtmlWsCode(html.charCodeAt(p))) p += 1;
      hasValue = true;
      if (p < html.length && (html[p] === '"' || html[p] === "'")) {
        quote = html[p];
        p += 1;
        valueBegin = p;
        while (p < html.length && html[p] !== quote) p += 1;
        valueEnd = p;
        if (p < html.length) p += 1;
      } else {
        valueBegin = p;
        while (p < html.length && !isHtmlWsCode(html.charCodeAt(p)) && html[p] !== ">") {
          p += 1;
        }
        valueEnd = p;
      }
    }
    const attrEnd = p;
    attrs.push({
      name: attrName,
      spaceBegin,
      nameBegin: nameAt,
      nameEnd,
      attrEnd,
      hasValue,
      quote,
      valueBegin,
      valueEnd,
    });
  }

  return { endTag, selfClosing, name, end: p, attrs };
}

function findHtmlEndTag(html, from, tagName) {
  const marker = "</" + tagName;
  for (let i = from; i + marker.length <= html.length; i += 1) {
    if (html[i] !== "<") continue;
    if (!startsWithCi(html, i, marker)) continue;
    const j = i + marker.length;
    if (j >= html.length) return i;
    const c = html.charCodeAt(j);
    if (isHtmlWsCode(c) || c === 0x3e /* > */ || c === 0x2f /* / */) return i;
  }
  return -1;
}

export function rewriteHtml(htmlText, documentUrl, options = {}) {
  const html = String(htmlText ?? "");
  const proxyBase = options.proxyBase ?? "";
  const proxyPrefix = options.proxyPrefix ?? V2_PROXY_PREFIX;
  const token = options.token ?? "";
  const encodeTarget = Boolean(options.encodeTarget);
  const xml = Boolean(options.xml);
  const rewriteScript = typeof options.rewriteScript === "function" ? options.rewriteScript : null;
  const rewriteImportMap = typeof options.rewriteImportMap === "function" ? options.rewriteImportMap : null;
  const bootstrapHtml = typeof options.bootstrapHtml === "string" && options.bootstrapHtml
    ? options.bootstrapHtml
    : "";

  const wasmOut = wasmRewriteHtml(html, String(documentUrl ?? ""), {
    proxyBase: String(proxyBase),
    proxyPrefix: String(proxyPrefix),
    token: String(token),
    encodeTarget,
    xml,
    rewriteScript,
    rewriteImportMap,
    fallbackImportMap: rewriteImportMapFallback,
    bootstrapHtml,
    runtimeName: options.runtimeName || "__wh$",
  });
  if (wasmOut !== null) return wasmOut;

  const documentBase = parseDocumentBase(documentUrl);
  let currentBase = documentBase;

  let seenBase = false;
  let headInsertPos = -1;
  let htmlInsertPos = -1;
  let doctypeInsertPos = -1;
  const edits = [];

  const addValueEdit = (attr, formatted) => {
    const raw = html.slice(attr.valueBegin, attr.valueEnd);
    if (formatted !== raw) {
      edits.push({ begin: attr.valueBegin, end: attr.valueEnd, repl: formatted });
    }
  };

  let i = 0;
  while (i < html.length) {
    if (html[i] !== "<") {
      i += 1;
      continue;
    }
    if (startsWithCi(html, i, "<!--")) {
      const end = html.indexOf("-->", i + 4);
      i = end === -1 ? html.length : end + 3;
      continue;
    }
    if (xml && startsWithCi(html, i, "<![cdata[")) {
      const end = html.indexOf("]]>", i + 9);
      i = end === -1 ? html.length : end + 3;
      continue;
    }
    if (i + 1 < html.length && (html[i + 1] === "!" || html[i + 1] === "?")) {
      const end = html.indexOf(">", i + 2);
      const nextPos = end === -1 ? html.length : end + 1;
      if (doctypeInsertPos === -1 && startsWithCi(html, i, "<!doctype")) {
        doctypeInsertPos = nextPos;
      }
      i = nextPos;
      continue;
    }

    const tag = parseHtmlTag(html, i);
    if (!tag) {
      i += 1;
      continue;
    }
    i = tag.end;
    if (tag.endTag) continue;

    if (tag.name === "head" && headInsertPos === -1) {
      headInsertPos = tag.end;
    } else if (tag.name === "html" && htmlInsertPos === -1) {
      htmlInsertPos = tag.end;
    }

    let isRefresh = false;
    if (tag.name === "meta") {
      for (const attr of tag.attrs) {
        if (!attr.hasValue) continue;
        if (attr.name === "http-equiv") {
          const val = decodeEntities(html.slice(attr.valueBegin, attr.valueEnd)).trim().toLowerCase();
          if (val === "refresh") {
            isRefresh = true;
          } else if (
            rewriteScript &&
            (val === "content-security-policy" || val === "content-security-policy-report-only")
          ) {
            edits.push({
              begin: attr.nameBegin,
              end: attr.nameEnd,
              repl: "data-wormhole-csp-disabled",
            });
          }
        } else if (rewriteScript && attr.name === "name") {
          const val = decodeEntities(html.slice(attr.valueBegin, attr.valueEnd)).trim().toLowerCase();
          if (val === "referrer") {
            edits.push({
              begin: attr.nameBegin,
              end: attr.nameEnd,
              repl: "data-wormhole-referrer-disabled",
            });
          }
        }
      }
    }

    let attrsObj = null;
    const getAttrsObj = () => {
      if (attrsObj) return attrsObj;
      attrsObj = {};
      for (const a of tag.attrs) {
        attrsObj[a.name] = a.hasValue ? decodeEntities(html.slice(a.valueBegin, a.valueEnd)) : "";
      }
      return attrsObj;
    };

    for (const attr of tag.attrs) {
      if (rewriteScript && (tag.name === "script" || tag.name === "link") && attr.name === "integrity") {
        const canEatSpace =
          attr.spaceBegin < attr.nameBegin &&
          (attr.attrEnd >= html.length ||
            isHtmlWsCode(html.charCodeAt(attr.attrEnd)) ||
            html[attr.attrEnd] === ">" ||
            html[attr.attrEnd] === "/");
        edits.push({
          begin: canEatSpace ? attr.spaceBegin : attr.nameBegin,
          end: attr.attrEnd,
          repl: "",
        });
        continue;
      }
      if (!attr.hasValue) continue;
      const raw = html.slice(attr.valueBegin, attr.valueEnd);
      const isBaseHref = tag.name === "base" && attr.name === "href";
      const baseFor = isBaseHref ? documentBase : currentBase;

      if (attr.name === "style") {
        const decoded = decodeEntities(raw);
        const css = rewriteCss(decoded, baseFor, { proxyBase, proxyPrefix, token, encodeTarget });
        if (css !== decoded) addValueEdit(attr, formatAttrValue(css, attr.quote));
      } else if (isSrcsetAttr(attr.name)) {
        const decoded = decodeEntities(raw);
        const rewritten = rewriteSrcset(decoded, baseFor, proxyBase, proxyPrefix, token, encodeTarget);
        if (rewritten !== decoded) addValueEdit(attr, formatAttrValue(rewritten, attr.quote));
      } else if (tag.name === "meta" && attr.name === "content" && isRefresh) {
        const decoded = decodeEntities(raw);
        const rebuilt = rewriteRefreshContent(decoded, baseFor, proxyBase, proxyPrefix, token, encodeTarget);
        if (rebuilt !== null && rebuilt !== decoded) {
          addValueEdit(attr, formatAttrValue(rebuilt, attr.quote));
        }
      } else if (isPlainUrlAttr(tag.name, attr.name)) {
        const decoded = decodeEntities(raw);
        const jsCode = rewriteScript ? extractJavaScriptUrlCode(decoded) : null;
        if (jsCode !== null) {
          if (!isTrivialJavaScriptUrl(jsCode)) {
            const rewrittenJs = rewriteScript(jsCode, {
              documentUrl,
              baseUrl: currentBase ? currentBase.href : documentUrl,
              proxyBase,
              proxyPrefix,
              token,
              encodeTarget,
              attrs: getAttrsObj(),
              inline: true,
              inlineEvent: true,
              isModule: false,
            });
            if (typeof rewrittenJs === "string" && rewrittenJs !== jsCode) {
              addValueEdit(attr, formatAttrValue("javascript:" + rewrittenJs, attr.quote));
            }
          }
        } else {
          const resolved = resolveReference(decoded, baseFor);
          if (resolved) {
            const proxied = formatProxyUrl(proxyBase, proxyPrefix, token, resolved, encodeTarget);
            addValueEdit(attr, formatAttrValue(proxied, attr.quote));
          }
        }
      } else if (rewriteScript && /^on[a-z]+$/.test(attr.name)) {
        const decoded = decodeEntities(raw);
        if (decoded.trim()) {
          const rewrittenEvent = rewriteScript(decoded, {
            documentUrl,
            baseUrl: currentBase ? currentBase.href : documentUrl,
            proxyBase,
            proxyPrefix,
            token,
            encodeTarget,
            attrs: getAttrsObj(),
            inline: true,
            inlineEvent: true,
            isModule: false,
          });
          if (typeof rewrittenEvent === "string" && rewrittenEvent !== decoded) {
            addValueEdit(attr, formatAttrValue(rewrittenEvent, attr.quote));
          }
        }
      }
    }

    if (tag.name === "base" && !seenBase) {
      const hrefAttr = tag.attrs.find((a) => a.name === "href" && a.hasValue);
      if (hrefAttr) {
        seenBase = true;
        const decoded = decodeEntities(html.slice(hrefAttr.valueBegin, hrefAttr.valueEnd));
        const resolved = resolveReference(decoded, documentBase);
        if (resolved) {
          try {
            const nextBase = new URL(resolved);
            nextBase.hash = "";
            currentBase = nextBase;
          } catch {
            // Keep existing base.
          }
        }
      }
    }

    const closedEmpty = tag.selfClosing && (xml || VOID_ELEMENTS.has(tag.name));
    if (closedEmpty || VOID_ELEMENTS.has(tag.name)) continue;
    if (tag.name !== "style" && !RAW_TEXT_ELEMENTS.has(tag.name)) continue;

    const contentBegin = i;
    const endAt = findHtmlEndTag(html, contentBegin, tag.name);
    const contentEnd = endAt === -1 ? html.length : endAt;

    if (tag.name === "style") {
      const body = html.slice(contentBegin, contentEnd);
      const css = rewriteCss(body, currentBase, { proxyBase, proxyPrefix, token, encodeTarget });
      if (css !== body) {
        edits.push({ begin: contentBegin, end: contentEnd, repl: css });
      }
    } else if (tag.name === "script" && (rewriteScript || rewriteImportMap)) {
      const attrs = getAttrsObj();
      const scriptType = normalizeScriptType(attrs.type);
      const baseUrl = currentBase ? currentBase.href : documentUrl;
      if (scriptType === "importmap") {
        const body = html.slice(contentBegin, contentEnd);
        const rewrittenMap = rewriteImportMap
          ? rewriteImportMap(body, {
              documentUrl,
              baseUrl,
              proxyBase,
              proxyPrefix,
              token,
              encodeTarget,
            })
          : rewriteImportMapFallback(body, {
              documentUrl,
              baseUrl,
              proxyBase,
              proxyPrefix,
              token,
              encodeTarget,
            });
        if (typeof rewrittenMap === "string" && rewrittenMap !== body) {
          edits.push({ begin: contentBegin, end: contentEnd, repl: rewrittenMap });
        }
      } else if (rewriteScript && JS_SCRIPT_TYPES.has(scriptType)) {
        const body = html.slice(contentBegin, contentEnd);
        if (body.trim()) {
          const rewrittenScript = rewriteScript(body, {
            documentUrl,
            baseUrl,
            proxyBase,
            proxyPrefix,
            token,
            encodeTarget,
            attrs,
            inline: true,
            inlineEvent: false,
            isModule: scriptType === "module",
          });
          if (typeof rewrittenScript === "string" && rewrittenScript !== body) {
            edits.push({ begin: contentBegin, end: contentEnd, repl: rewrittenScript });
          }
        }
      }
    }

    if (endAt === -1) {
      i = html.length;
      continue;
    }
    const endTag = parseHtmlTag(html, endAt);
    i = endTag ? endTag.end : endAt;
  }

  if (bootstrapHtml) {
    const insertPos =
      headInsertPos !== -1
        ? headInsertPos
        : htmlInsertPos !== -1
          ? htmlInsertPos
          : doctypeInsertPos !== -1
            ? doctypeInsertPos
            : 0;
    edits.push({ begin: insertPos, end: insertPos, repl: bootstrapHtml });
  }

  if (edits.length === 0) return html;
  edits.sort((a, b) => a.begin - b.begin || a.end - b.end);
  const parts = [];
  let cursor = 0;
  for (let k = 0; k < edits.length; k += 1) {
    const edit = edits[k];
    if (edit.begin < cursor || edit.end < edit.begin || edit.end > html.length) continue;
    if (edit.begin > cursor) parts.push(html.slice(cursor, edit.begin));
    if (edit.repl) parts.push(edit.repl);
    cursor = edit.end;
  }
  if (cursor < html.length) parts.push(html.slice(cursor));
  return parts.join("");
}

// --- Charset codec & top-level document entry point ---

export function parseContentType(headerValue) {
  const raw = String(headerValue ?? "");
  const parts = raw.split(";");
  const mediaType = parts[0].trim().toLowerCase();
  let charset = "";
  for (let i = 1; i < parts.length; i += 1) {
    const p = parts[i].trim();
    const eq = p.indexOf("=");
    if (eq === -1) continue;
    const k = p.slice(0, eq).trim().toLowerCase();
    if (k === "charset") {
      let v = p.slice(eq + 1).trim();
      if (
        v.length >= 2 &&
        ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))
      ) {
        v = v.slice(1, -1).trim();
      }
      charset = v.toLowerCase();
      break;
    }
  }
  return { mediaType, charset };
}

function parseEncodingLabel(charset) {
  let cs = String(charset ?? "").trim();
  if (
    cs.length >= 2 &&
    ((cs.startsWith('"') && cs.endsWith('"')) || (cs.startsWith("'") && cs.endsWith("'")))
  ) {
    cs = cs.slice(1, -1).trim();
  }
  cs = cs.toLowerCase();
  if (!cs || cs === "utf-8" || cs === "utf8" || cs === "unicode-1-1-utf-8") {
    return "utf-8";
  }
  if (cs === "utf-16le" || cs === "utf-16") return "utf-16le";
  if (cs === "utf-16be") return "utf-16be";
  if (
    cs === "windows-1252" ||
    cs === "cp1252" ||
    cs === "x-cp1252" ||
    cs === "iso-8859-1" ||
    cs === "iso8859-1" ||
    cs === "iso_8859-1" ||
    cs === "latin1" ||
    cs === "latin-1" ||
    cs === "l1" ||
    cs === "cp819" ||
    cs === "csisolatin1" ||
    cs === "us-ascii" ||
    cs === "ascii" ||
    cs === "ansi_x3.4-1968"
  ) {
    return "windows-1252";
  }
  return null;
}

function decodeBodyBytes(bytes, encoding) {
  if (encoding === "utf-8") {
    try {
      return { text: textDecoderUtf8Fatal.decode(bytes), encoding, utf16Little: true };
    } catch {
      return null;
    }
  }
  if (encoding === "windows-1252") {
    let text = "";
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      const cp = b >= 0x80 && b <= 0x9f ? CP1252_TABLE[b - 0x80] : b;
      text += String.fromCharCode(cp);
    }
    return { text, encoding, utf16Little: true };
  }
  if (encoding === "utf-16le" || encoding === "utf-16be") {
    let little = encoding === "utf-16le";
    let offset = 0;
    let prefix = "";
    if (bytes.length >= 2) {
      if (bytes[0] === 0xfe && bytes[1] === 0xff) {
        little = false;
        offset = 2;
        prefix = "\uFEFF";
      } else if (bytes[0] === 0xff && bytes[1] === 0xfe) {
        little = true;
        offset = 2;
        prefix = "\uFEFF";
      }
    }
    if ((bytes.length - offset) % 2 !== 0) return null;
    let text = prefix;
    for (let i = offset; i < bytes.length; i += 2) {
      const unit = little ? bytes[i] | (bytes[i + 1] << 8) : (bytes[i] << 8) | bytes[i + 1];
      if (unit >= 0xd800 && unit <= 0xdbff) {
        if (i + 3 >= bytes.length) return null;
        const low = little ? bytes[i + 2] | (bytes[i + 3] << 8) : (bytes[i + 2] << 8) | bytes[i + 3];
        if (low < 0xdc00 || low > 0xdfff) return null;
        const cp = 0x10000 + (((unit - 0xd800) << 10) | (low - 0xdc00));
        text += String.fromCodePoint(cp);
        i += 2;
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        return null;
      } else {
        text += String.fromCharCode(unit);
      }
    }
    return { text, encoding, utf16Little: little };
  }
  return null;
}

function encodeBodyText(text, decodedInfo, textKind) {
  if (decodedInfo.encoding === "utf-8") {
    return textEncoder.encode(text);
  }
  if (decodedInfo.encoding === "windows-1252") {
    const out = [];
    for (let i = 0; i < text.length; ) {
      const cp = text.codePointAt(i);
      i += cp > 0xffff ? 2 : 1;
      let byteVal = -1;
      if (cp <= 0x7f || (cp >= 0xa0 && cp <= 0xff)) {
        byteVal = cp;
      } else if (cp === 0x81 || cp === 0x8d || cp === 0x8f || cp === 0x90 || cp === 0x9d) {
        byteVal = cp;
      } else if (CP1252_REVERSE.has(cp)) {
        byteVal = CP1252_REVERSE.get(cp);
      }
      if (byteVal >= 0) {
        out.push(byteVal);
      } else if (textKind === "css") {
        const hex = cp.toString(16).toUpperCase().padStart(6, "0");
        const esc = `\\${hex} `;
        for (let k = 0; k < esc.length; k += 1) out.push(esc.charCodeAt(k));
      } else {
        const ref = `&#x${cp.toString(16).toUpperCase()};`;
        for (let k = 0; k < ref.length; k += 1) out.push(ref.charCodeAt(k));
      }
    }
    return new Uint8Array(out);
  }
  const little = decodedInfo.utf16Little;
  const out = new Uint8Array(text.length * 2);
  let pos = 0;
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    if (little) {
      out[pos] = unit & 0xff;
      out[pos + 1] = (unit >> 8) & 0xff;
    } else {
      out[pos] = (unit >> 8) & 0xff;
      out[pos + 1] = unit & 0xff;
    }
    pos += 2;
  }
  return out;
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

export function rewriteDocument(input = {}) {
  const wasmOut = wasmRewriteDocument(
    {
      ...input,
      fallbackImportMap: rewriteImportMapFallback,
    },
    decodeBodyBytes,
  );
  if (wasmOut !== null) return wasmOut;

  const parsedCt = parseContentType(input.contentType);
  const mediaType = parsedCt.mediaType;
  const charsetRaw = input.charset !== undefined && input.charset !== "" ? input.charset : parsedCt.charset;
  const rewriteScript = typeof input.rewriteScript === "function" ? input.rewriteScript : null;
  const rewriteImportMap = typeof input.rewriteImportMap === "function" ? input.rewriteImportMap : null;
  const bootstrapHtml = typeof input.bootstrapHtml === "string" ? input.bootstrapHtml : "";

  const isHtml = mediaType === "text/html" || mediaType === "application/xhtml+xml";
  const isCss = mediaType === "text/css";
  const isJs = isJsMediaType(mediaType);

  if (!isHtml && !isCss && !(isJs && rewriteScript)) {
    return { passthrough: true };
  }

  const encoding = parseEncodingLabel(charsetRaw);
  if (!encoding) {
    return { passthrough: true };
  }

  let decodedInfo;
  if (typeof input.body === "string") {
    decodedInfo = { text: input.body, encoding: "utf-8", utf16Little: true };
  } else {
    const rawBytes =
      input.body instanceof Uint8Array
        ? input.body
        : input.body instanceof ArrayBuffer
          ? new Uint8Array(input.body)
          : ArrayBuffer.isView(input.body)
            ? new Uint8Array(input.body.buffer, input.body.byteOffset, input.body.byteLength)
            : null;
    if (!rawBytes) {
      return { passthrough: true };
    }
    decodedInfo = decodeBodyBytes(rawBytes, encoding);
    if (!decodedInfo) {
      return { passthrough: true };
    }
  }

  const proxyBase = input.proxyBase ?? "";
  const proxyPrefix = input.proxyPrefix ?? V2_PROXY_PREFIX;
  const token = input.token ?? "";
  const documentUrl = input.documentUrl ?? "";
  const encodeTarget = Boolean(input.encodeTarget);

  let rewrittenText;
  let kind = "html";
  if (isCss) {
    kind = "css";
    rewrittenText = rewriteCss(decodedInfo.text, documentUrl, {
      proxyBase,
      proxyPrefix,
      token,
      encodeTarget,
    });
  } else if (isJs) {
    kind = "js";
    const result = rewriteScript(decodedInfo.text, {
      documentUrl,
      baseUrl: documentUrl,
      proxyBase,
      proxyPrefix,
      token,
      encodeTarget,
      contentType: mediaType,
      inline: false,
      isModule: Boolean(input.isModule),
    });
    if (typeof result !== "string") {
      return { passthrough: true };
    }
    rewrittenText = result;
  } else {
    rewrittenText = rewriteHtml(decodedInfo.text, documentUrl, {
      proxyBase,
      proxyPrefix,
      token,
      encodeTarget,
      xml: mediaType === "application/xhtml+xml",
      rewriteScript,
      rewriteImportMap,
      bootstrapHtml,
    });
  }

  const bodyBytes = encodeBodyText(rewrittenText, decodedInfo, kind);
  return {
    passthrough: false,
    body: rewrittenText,
    bodyBytes,
    mediaType,
    encoding,
  };
}
