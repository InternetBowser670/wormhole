// Zero-dependency browser-compatible ECMAScript tokenizer, parser, and rewriter for Wormhole v2.

import { formatProxyUrl, resolveReference } from "./rewriter.js";
import {
  markBuiltinImportMapRewriter,
  markBuiltinJsRewriter,
  wasmRewriteImportMap,
  wasmRewriteJs,
} from "./rewriter-wasm.js";
import { V2_PROXY_PREFIX } from "./url.js";

export const DEFAULT_RUNTIME_NAME = "__wh$";

const ID_START_RE = /\p{ID_Start}/u;
const ID_CONTINUE_RE = /\p{ID_Continue}/u;

const TRAPPED_MEMBERS = new Set(["location", "top", "parent"]);

const UPDATE_OPS = new Set(["++", "--"]);
const ASSIGN_OPS = new Set([
  "=", "+=", "-=", "*=", "/=", "%=", "**=",
  "<<=", ">>=", ">>>=", "&=", "|=", "^=",
  "&&=", "||=", "??=",
]);

const BINARY_PRECEDENCE = new Map([
  ["||", 3], ["??", 3],
  ["&&", 4],
  ["|", 5],
  ["^", 6],
  ["&", 7],
  ["==", 8], ["!=", 8], ["===", 8], ["!==", 8],
  ["<", 9], [">", 9], ["<=", 9], [">=", 9], ["in", 9], ["instanceof", 9],
  ["<<", 10], [">>", 10], [">>>", 10],
  ["+", 11], ["-", 11],
  ["*", 12], ["/", 12], ["%", 12],
  ["**", 13],
]);

const UNARY_KEYWORDS = new Set(["delete", "void", "typeof"]);
const UNARY_PUNCTS = new Set(["+", "-", "!", "~"]);

// Punctuators ordered longest-first where prefixes overlap.
const MULTI_PUNCTS = [
  ">>>=", "===", "!==", ">>>", "<<=", ">>=", "**=", "&&=", "||=", "??=", "...",
  "++", "--", "<<", ">>", "**", "<=", ">=", "==", "!=", "+=", "-=", "*=", "/=",
  "%=", "&=", "|=", "^=", "&&", "||", "??", "=>",
];

function isAsciiDigit(c) {
  return c >= 0x30 && c <= 0x39;
}

function isHexDigit(c) {
  return isAsciiDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}

function isLineTerminator(c) {
  return c === 0x0a || c === 0x0d || c === 0x2028 || c === 0x2029;
}

function isWhitespaceCode(c) {
  return (
    c === 0x20 ||
    c === 0x09 ||
    c === 0x0b ||
    c === 0x0c ||
    c === 0xa0 ||
    c === 0xfeff ||
    c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c === 0x202f ||
    c === 0x205f ||
    c === 0x3000
  );
}

function isIdentStartChar(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  if ((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c === 0x24) {
    return true;
  }
  if (c < 0x80) return false;
  return ID_START_RE.test(ch);
}

function isIdentPartChar(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  if (
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    (c >= 0x30 && c <= 0x39) ||
    c === 0x5f ||
    c === 0x24
  ) {
    return true;
  }
  if (c < 0x80) return false;
  return ID_CONTINUE_RE.test(ch) || c === 0x200c || c === 0x200d;
}

function isUrlLikeSpecifier(spec) {
  if (typeof spec !== "string" || !spec) return false;
  if (spec.startsWith("./") || spec.startsWith("../") || spec.startsWith("/")) {
    return true;
  }
  return /^https?:\/\//i.test(spec);
}

function encodeJsStringLiteral(str, quote) {
  const q = quote === "'" ? "'" : '"';
  let out = q;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    const code = ch.charCodeAt(0);
    if (ch === "\\") out += "\\\\";
    else if (ch === q) out += "\\" + q;
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (code === 0x2028) out += "\\u2028";
    else if (code === 0x2029) out += "\\u2029";
    else out += ch;
  }
  out += q;
  return out;
}

function rewriteStaticSpecifierLiteral(rawQuote, decodedValue, ctx) {
  if (!isUrlLikeSpecifier(decodedValue)) return null;
  const abs = resolveReference(decodedValue, ctx.baseUrl);
  if (!abs) return null;
  const proxied = formatProxyUrl(ctx.proxyBase, ctx.proxyPrefix, ctx.token, abs, ctx.encodeTarget);
  if (proxied === decodedValue) return null;
  return encodeJsStringLiteral(proxied, rawQuote);
}

export function rewriteImportMap(jsonText, options = {}) {
  if (typeof jsonText !== "string") return jsonText;
  const baseUrl = String(options.baseUrl ?? options.documentUrl ?? "");
  const proxyBase = String(options.proxyBase ?? "");
  const proxyPrefix = String(options.proxyPrefix ?? V2_PROXY_PREFIX);
  const token = String(options.token ?? "");
  const encodeTarget = Boolean(options.encodeTarget);

  const wasmOut = wasmRewriteImportMap(
    jsonText,
    baseUrl,
    proxyBase,
    proxyPrefix,
    token,
    encodeTarget,
  );
  if (wasmOut !== null) return wasmOut;

  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return jsonText;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonText;
  }

  const parsedBaseUrl = options.baseUrl ?? options.documentUrl ?? "";
  const parsedProxyBase = options.proxyBase ?? "";
  const parsedProxyPrefix = options.proxyPrefix ?? V2_PROXY_PREFIX;
  const parsedToken = options.token ?? "";
  const parsedEncodeTarget = Boolean(options.encodeTarget);

  let changed = false;

  const rewriteEntries = (mapObj) => {
    if (!mapObj || typeof mapObj !== "object" || Array.isArray(mapObj)) return;
    for (const key of Object.keys(mapObj)) {
      const val = mapObj[key];
      if (typeof val !== "string" || !isUrlLikeSpecifier(val)) continue;
      const abs = resolveReference(val, parsedBaseUrl);
      if (!abs) continue;
      const proxied = formatProxyUrl(parsedProxyBase, parsedProxyPrefix, parsedToken, abs, parsedEncodeTarget);
      if (proxied !== val) {
        mapObj[key] = proxied;
        changed = true;
      }
    }
  };

  rewriteEntries(parsed.imports);
  if (parsed.scopes && typeof parsed.scopes === "object" && !Array.isArray(parsed.scopes)) {
    for (const scopeKey of Object.keys(parsed.scopes)) {
      rewriteEntries(parsed.scopes[scopeKey]);
    }
  }

  return changed ? JSON.stringify(parsed) : jsonText;
}

// --- ECMAScript Tokenizer ---

function createTokenizer(source) {
  const len = source.length;
  let pos = 0;
  let templateStack = [];
  let lineBefore = false;

  if (len >= 2 && source[0] === "#" && source[1] === "!") {
    pos = 2;
    while (pos < len && !isLineTerminator(source.charCodeAt(pos))) {
      pos += 1;
    }
    lineBefore = true;
  }

  function skipSpaceAndComments() {
    while (pos < len) {
      const c = source.charCodeAt(pos);
      if (isLineTerminator(c)) {
        lineBefore = true;
        if (c === 0x0d && pos + 1 < len && source.charCodeAt(pos + 1) === 0x0a) {
          pos += 2;
        } else {
          pos += 1;
        }
        continue;
      }
      if (isWhitespaceCode(c)) {
        pos += 1;
        continue;
      }
      if (c === 0x2f /* / */ && pos + 1 < len) {
        const next = source.charCodeAt(pos + 1);
        if (next === 0x2f /* // */) {
          pos += 2;
          while (pos < len && !isLineTerminator(source.charCodeAt(pos))) {
            pos += 1;
          }
          continue;
        }
        if (next === 0x2a /* /* */) {
          pos += 2;
          while (pos < len) {
            const bc = source.charCodeAt(pos);
            if (bc === 0x2a && pos + 1 < len && source.charCodeAt(pos + 1) === 0x2f) {
              pos += 2;
              break;
            }
            if (isLineTerminator(bc)) lineBefore = true;
            pos += 1;
          }
          continue;
        }
      }
      break;
    }
  }

  function readHexValue(count) {
    if (pos + count > len) return null;
    let val = 0;
    for (let i = 0; i < count; i += 1) {
      const c = source.charCodeAt(pos + i);
      let d;
      if (isAsciiDigit(c)) d = c - 0x30;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else return null;
      val = (val << 4) | d;
    }
    pos += count;
    return val;
  }

  function readUnicodeEscape() {
    // Assumes current char at pos is 'u'.
    if (pos >= len || source[pos] !== "u") return null;
    pos += 1;
    if (pos < len && source[pos] === "{") {
      pos += 1;
      let val = 0;
      let digits = 0;
      while (pos < len && source[pos] !== "}") {
        const c = source.charCodeAt(pos);
        let d = -1;
        if (isAsciiDigit(c)) d = c - 0x30;
        else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
        else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
        if (d < 0) return null;
        val = val * 16 + d;
        digits += 1;
        pos += 1;
        if (val > 0x10ffff) return null;
      }
      if (pos >= len || source[pos] !== "}" || digits === 0) return null;
      pos += 1;
      return String.fromCodePoint(val);
    }
    const code = readHexValue(4);
    if (code === null) return null;
    return String.fromCharCode(code);
  }

  function readEscapeInString() {
    if (pos >= len) return "";
    const ch = source[pos];
    const c = ch.charCodeAt(0);
    pos += 1;
    if (c === 0x0d) {
      if (pos < len && source.charCodeAt(pos) === 0x0a) pos += 1;
      return "";
    }
    if (c === 0x0a || c === 0x2028 || c === 0x2029) return "";
    switch (ch) {
      case "n": return "\n";
      case "r": return "\r";
      case "t": return "\t";
      case "b": return "\b";
      case "f": return "\f";
      case "v": return "\v";
      case "0":
        if (pos < len && isAsciiDigit(source.charCodeAt(pos))) return "\0";
        return "\0";
      case "x": {
        const v = readHexValue(2);
        return v === null ? "x" : String.fromCharCode(v);
      }
      case "u": {
        const savePos = pos - 1;
        pos -= 1;
        const decoded = readUnicodeEscape();
        if (decoded !== null) return decoded;
        pos = savePos + 1;
        return "u";
      }
      default:
        return ch;
    }
  }

  function readString(start, quote) {
    const lb = lineBefore;
    lineBefore = false;
    pos += 1; // skip opening quote
    let decoded = "";
    while (pos < len) {
      const ch = source[pos];
      if (ch === quote) {
        pos += 1;
        return { type: "STRING", value: decoded, quote, start, end: pos, lineBefore: lb };
      }
      if (ch === "\\") {
        pos += 1;
        decoded += readEscapeInString();
        continue;
      }
      const c = ch.charCodeAt(0);
      if (c === 0x0a || c === 0x0d) {
        // Unterminated string literal.
        break;
      }
      decoded += ch;
      pos += 1;
    }
    return { type: "STRING", value: decoded, quote, start, end: pos, lineBefore: lb };
  }

  function readTemplatePart(start, isHead) {
    const lb = lineBefore;
    lineBefore = false;
    let decoded = "";
    while (pos < len) {
      const ch = source[pos];
      if (ch === "`") {
        pos += 1;
        if (!isHead && templateStack.length > 0) {
          templateStack.pop();
        }
        return {
          type: isHead ? "TEMPLATE_NO_SUB" : "TEMPLATE_TAIL",
          value: decoded,
          start,
          end: pos,
          lineBefore: lb,
        };
      }
      if (ch === "$" && pos + 1 < len && source[pos + 1] === "{") {
        pos += 2;
        if (isHead) {
          templateStack.push({ braceDepth: 0 });
        }
        return {
          type: isHead ? "TEMPLATE_HEAD" : "TEMPLATE_MIDDLE",
          value: decoded,
          start,
          end: pos,
          lineBefore: lb,
        };
      }
      if (ch === "\\") {
        pos += 1;
        decoded += readEscapeInString();
        continue;
      }
      decoded += ch;
      pos += 1;
    }
    if (!isHead && templateStack.length > 0) {
      templateStack.pop();
    }
    return {
      type: isHead ? "TEMPLATE_NO_SUB" : "TEMPLATE_TAIL",
      value: decoded,
      start,
      end: pos,
      lineBefore: lb,
    };
  }

  function readRegex(start) {
    const lb = lineBefore;
    lineBefore = false;
    pos += 1; // skip opening '/'
    let inClass = false;
    while (pos < len) {
      const c = source.charCodeAt(pos);
      if (isLineTerminator(c)) {
        break;
      }
      if (c === 0x5c /* \ */) {
        pos += 1;
        if (pos < len && !isLineTerminator(source.charCodeAt(pos))) {
          pos += 1;
        }
        continue;
      }
      if (c === 0x5b /* [ */) {
        inClass = true;
        pos += 1;
        continue;
      }
      if (c === 0x5d /* ] */ && inClass) {
        inClass = false;
        pos += 1;
        continue;
      }
      if (c === 0x2f /* / */ && !inClass) {
        pos += 1;
        while (pos < len) {
          const cp = source.codePointAt(pos);
          const ch = String.fromCodePoint(cp);
          if (!isIdentPartChar(ch)) break;
          pos += ch.length;
        }
        return { type: "REGEX", value: source.slice(start, pos), start, end: pos, lineBefore: lb };
      }
      pos += 1;
    }
    return { type: "REGEX", value: source.slice(start, pos), start, end: pos, lineBefore: lb };
  }

  function readNumber(start) {
    const lb = lineBefore;
    lineBefore = false;
    if (source[pos] === "0" && pos + 1 < len) {
      const next = source[pos + 1];
      if (next === "x" || next === "X" || next === "b" || next === "B" || next === "o" || next === "O") {
        pos += 2;
        while (pos < len) {
          const c = source.charCodeAt(pos);
          if (isHexDigit(c) || c === 0x5f /* _ */) pos += 1;
          else break;
        }
        if (pos < len && source[pos] === "n") pos += 1;
        return { type: "NUMBER", value: source.slice(start, pos), start, end: pos, lineBefore: lb };
      }
    }
    while (pos < len && (isAsciiDigit(source.charCodeAt(pos)) || source[pos] === "_")) {
      pos += 1;
    }
    if (pos < len && source[pos] === "." && !(pos + 1 < len && source[pos + 1] === ".")) {
      pos += 1;
      while (pos < len && (isAsciiDigit(source.charCodeAt(pos)) || source[pos] === "_")) {
        pos += 1;
      }
    }
    if (pos < len && (source[pos] === "e" || source[pos] === "E")) {
      const expPos = pos;
      pos += 1;
      if (pos < len && (source[pos] === "+" || source[pos] === "-")) pos += 1;
      if (pos < len && isAsciiDigit(source.charCodeAt(pos))) {
        while (pos < len && (isAsciiDigit(source.charCodeAt(pos)) || source[pos] === "_")) {
          pos += 1;
        }
      } else {
        pos = expPos;
      }
    }
    if (pos < len && source[pos] === "n") pos += 1;
    return { type: "NUMBER", value: source.slice(start, pos), start, end: pos, lineBefore: lb };
  }

  function readIdentName() {
    let name = "";
    while (pos < len) {
      if (source[pos] === "\\" && pos + 1 < len && source[pos + 1] === "u") {
        const savePos = pos;
        pos += 1;
        const decoded = readUnicodeEscape();
        if (decoded !== null) {
          name += decoded;
          continue;
        }
        pos = savePos;
        break;
      }
      const cp = source.codePointAt(pos);
      const ch = String.fromCodePoint(cp);
      if (name === "" ? isIdentStartChar(ch) : isIdentPartChar(ch)) {
        name += ch;
        pos += ch.length;
      } else {
        break;
      }
    }
    return name;
  }

  function readToken(allowRegex = true) {
    skipSpaceAndComments();
    if (pos >= len) {
      const lb = lineBefore;
      lineBefore = false;
      return { type: "EOF", value: "", start: len, end: len, lineBefore: lb };
    }

    const start = pos;
    const ch = source[pos];

    if (ch === "}" && templateStack.length > 0 && templateStack[templateStack.length - 1].braceDepth === 0) {
      pos += 1;
      return readTemplatePart(start, false);
    }

    if (ch === "`") {
      pos += 1;
      return readTemplatePart(start, true);
    }

    if (ch === "'" || ch === '"') {
      return readString(start, ch);
    }

    if (ch === "/") {
      if (allowRegex) {
        return readRegex(start);
      }
      const lb = lineBefore;
      lineBefore = false;
      if (pos + 1 < len && source[pos + 1] === "=") {
        pos += 2;
        return { type: "PUNCT", value: "/=", start, end: pos, lineBefore: lb };
      }
      pos += 1;
      return { type: "PUNCT", value: "/", start, end: pos, lineBefore: lb };
    }

    if (ch === "#") {
      const lb = lineBefore;
      lineBefore = false;
      pos += 1;
      const name = readIdentName();
      return { type: "PRIVATE_IDENT", value: "#" + name, start, end: pos, lineBefore: lb };
    }

    const c = ch.charCodeAt(0);
    if (isAsciiDigit(c) || (ch === "." && pos + 1 < len && isAsciiDigit(source.charCodeAt(pos + 1)))) {
      return readNumber(start);
    }

    if (
      isIdentStartChar(ch) ||
      (ch === "\\" && pos + 1 < len && source[pos + 1] === "u")
    ) {
      const lb = lineBefore;
      lineBefore = false;
      const name = readIdentName();
      if (name) {
        return { type: "IDENT", value: name, start, end: pos, lineBefore: lb };
      }
    }

    const lb = lineBefore;
    lineBefore = false;

    if (ch === "?" && pos + 1 < len && source[pos + 1] === ".") {
      // Optional chaining ?. only when NOT followed by a decimal digit (a?.1:2).
      if (pos + 2 >= len || !isAsciiDigit(source.charCodeAt(pos + 2))) {
        pos += 2;
        return { type: "PUNCT", value: "?.", start, end: pos, lineBefore: lb };
      }
    }

    for (const op of MULTI_PUNCTS) {
      if (source.startsWith(op, pos)) {
        pos += op.length;
        return { type: "PUNCT", value: op, start, end: pos, lineBefore: lb };
      }
    }

    if (ch === "{" && templateStack.length > 0) {
      templateStack[templateStack.length - 1].braceDepth += 1;
    } else if (ch === "}" && templateStack.length > 0) {
      templateStack[templateStack.length - 1].braceDepth -= 1;
    }

    pos += 1;
    return { type: "PUNCT", value: ch, start, end: pos, lineBefore: lb };
  }

  function save() {
    return {
      pos,
      lineBefore,
      templateStack: templateStack.map((item) => ({ braceDepth: item.braceDepth })),
    };
  }

  function restore(state) {
    pos = state.pos;
    lineBefore = state.lineBefore;
    templateStack = state.templateStack.map((item) => ({ braceDepth: item.braceDepth }));
  }

  return { readToken, save, restore };
}

// --- Edit tree rendering ---

function renderRange(src, start, end, edits, isShadowed) {
  if (!edits || edits.length === 0) return src.slice(start, end);
  const renderSub = (from, to, childEdits, shadowedFn = isShadowed) =>
    renderRange(src, from, to, childEdits, shadowedFn);
  let out = "";
  let cursor = start;
  let emittedEdit = false;
  for (const edit of edits) {
    if (edit.start < cursor || edit.end > end) continue;
    if (edit.start > cursor) {
      const gap = src.slice(cursor, edit.start);
      if (emittedEdit && out.length > 0 && isIdentPartChar(out[out.length - 1]) && isIdentPartChar(gap[0])) {
        out += " ";
      }
      out += gap;
    }
    const repl =
      typeof edit.text === "string"
        ? edit.text
        : edit.build(src, renderSub, isShadowed);
    if (out.length > 0 && repl.length > 0 && isIdentPartChar(out[out.length - 1]) && isIdentPartChar(repl[0])) {
      out += " ";
    }
    out += repl;
    emittedEdit = true;
    cursor = edit.end;
  }
  if (end > cursor) {
    const tail = src.slice(cursor, end);
    if (emittedEdit && out.length > 0 && isIdentPartChar(out[out.length - 1]) && isIdentPartChar(tail[0])) {
      out += " ";
    }
    out += tail;
  }
  return out;
}

// --- Scope & Parser/Rewriter ---

export function rewriteJs(code, options = {}) {
  const src = String(code ?? "");
  if (!src) return src;

  const rt = typeof options.runtimeName === "string" && options.runtimeName.trim()
    ? options.runtimeName.trim()
    : DEFAULT_RUNTIME_NAME;
  const baseUrl = String(options.baseUrl ?? options.documentUrl ?? "");
  const proxyBase = String(options.proxyBase ?? "");
  const proxyPrefix = String(options.proxyPrefix ?? V2_PROXY_PREFIX);
  const token = String(options.token ?? "");
  const encodeTarget = Boolean(options.encodeTarget);
  const isModule = Boolean(options.isModule);
  const inlineEvent = Boolean(options.inlineEvent);

  if (!options.noWasm) {
    const wasmOut = wasmRewriteJs(src, {
      runtimeName: rt,
      baseUrl,
      proxyBase,
      proxyPrefix,
      token,
      encodeTarget,
      isModule,
      inlineEvent,
    });
    if (wasmOut !== null) return wasmOut;
  }

  const baseUrlJson = JSON.stringify(baseUrl);

  const staticCtx = { baseUrl, proxyBase, proxyPrefix, token, encodeTarget };

  const tokenizer = createTokenizer(src);
  let cur = tokenizer.readToken(true);

  const rootScope = {
    type: isModule ? "global-module" : "global-script",
    parent: null,
    bindings: new Set(),
  };
  let currentScope = rootScope;

  const MAX_PARSE_DEPTH = 750;
  let parseDepth = 0;
  let depthExceeded = false;

  const editStack = [[]];

  function currentEdits() {
    return editStack[editStack.length - 1];
  }

  function pushEditList() {
    const arr = [];
    editStack.push(arr);
    return arr;
  }

  function popEditList() {
    return editStack.pop();
  }

  function appendEdits(list) {
    const target = currentEdits();
    for (let i = 0; i < list.length; i += 1) {
      target.push(list[i]);
    }
  }

  function addEdit(edit) {
    currentEdits().push(edit);
  }

  function enterScope(type) {
    currentScope = { type, parent: currentScope, bindings: new Set() };
    return currentScope;
  }

  function exitScope() {
    if (currentScope.parent) {
      currentScope = currentScope.parent;
    }
  }

  function declareBinding(name, kind) {
    if (!name) return;
    if (kind === "var" || kind === "hoisted-fn") {
      let s = currentScope;
      while (s && s.type === "block") {
        s = s.parent;
      }
      if (!s) return;
      // In classic scripts, top-level var/function do not shadow global window.location/top/parent.
      if (s.type === "global-script") return;
      s.bindings.add(name);
      return;
    }
    currentScope.bindings.add(name);
  }

  function isShadowed(scope, name) {
    let s = scope;
    while (s) {
      if (s.bindings.has(name)) return true;
      s = s.parent;
    }
    return false;
  }

  function next(allowRegex = true) {
    const prev = cur;
    cur = tokenizer.readToken(allowRegex);
    return prev;
  }

  function peekAfterCur(allowRegex = true) {
    const saved = tokenizer.save();
    const tok = tokenizer.readToken(allowRegex);
    tokenizer.restore(saved);
    return tok;
  }

  function isToken(type, value) {
    return cur.type === type && (value === undefined || cur.value === value);
  }

  function isPunct(value) {
    return cur.type === "PUNCT" && cur.value === value;
  }

  function isKeyword(value) {
    return cur.type === "IDENT" && cur.value === value;
  }

  function matchPunct(value, allowRegex = true) {
    if (isPunct(value)) {
      return next(allowRegex);
    }
    return null;
  }

  function consumeSemicolon() {
    if (isPunct(";")) {
      next(true);
      return true;
    }
    return cur.type === "EOF" || isPunct("}") || cur.lineBefore;
  }

  // Checks if `(` at cur opens an arrow function parameter list `( ... ) =>`.
  function isArrowParamList() {
    if (!isPunct("(")) return false;
    const saved = tokenizer.save();
    let depth = 1;
    let allowRegex = true;
    while (depth > 0) {
      const t = tokenizer.readToken(allowRegex);
      if (t.type === "EOF") {
        tokenizer.restore(saved);
        return false;
      }
      if (t.type === "PUNCT") {
        if (t.value === "(" || t.value === "[" || t.value === "{") {
          depth += 1;
          allowRegex = true;
        } else if (t.value === ")" || t.value === "]" || t.value === "}") {
          depth -= 1;
          allowRegex = false;
        } else {
          allowRegex = t.value !== "++" && t.value !== "--";
        }
      } else if (t.type === "IDENT") {
        allowRegex =
          t.value === "return" || t.value === "throw" || t.value === "case" ||
          t.value === "delete" || t.value === "void" || t.value === "typeof" ||
          t.value === "yield" || t.value === "await" || t.value === "in" ||
          t.value === "instanceof" || t.value === "of" || t.value === "new" ||
          t.value === "else" || t.value === "do";
      } else {
        allowRegex = false;
      }
    }
    const afterParen = tokenizer.readToken(false);
    tokenizer.restore(saved);
    return afterParen.type === "PUNCT" && afterParen.value === "=>" && !afterParen.lineBefore;
  }

  function registerPatternBindings(patternInfo, kind) {
    if (!patternInfo) return;
    for (const name of patternInfo.names) {
      declareBinding(name, kind);
    }
  }

  // Parse a binding/destructuring pattern used in declarations, params, catch, or LHS of assignment.
  // Returns { start, end, names, hasLocationKey }.
  function parsePattern(isDeclaration) {
    const start = cur.start;
    const names = [];
    let hasLocationKey = false;

    if (cur.type === "IDENT") {
      const id = next(false);
      names.push(id.value);
      return { start, end: id.end, names, hasLocationKey: false };
    }

    if (isPunct("{")) {
      next(true); // '{'
      while (cur.type !== "EOF" && !isPunct("}")) {
        if (isPunct("...")) {
          next(true);
          const rest = parsePattern(isDeclaration);
          names.push(...rest.names);
          matchPunct(",", true);
          continue;
        }
        let propKeyName = null;
        if (isPunct("[")) {
          next(true);
          if (cur.type === "STRING" || cur.type === "TEMPLATE_NO_SUB") {
            const inner = cur.value;
            const afterKey = peekAfterCur(false);
            if (afterKey.type === "PUNCT" && afterKey.value === "]") {
              propKeyName = inner;
            }
          }
          parseExpression(true);
          matchPunct("]", false);
        } else if (cur.type === "IDENT" || cur.type === "STRING" || cur.type === "NUMBER") {
          const keyTok = next(false);
          if (keyTok.type === "IDENT" || keyTok.type === "STRING") {
            propKeyName = keyTok.value;
          }
          if (keyTok.type === "IDENT" && !isPunct(":")) {
            // Shorthand binding: `{ location }` or `{ location = def }`
            if (keyTok.value === "location") hasLocationKey = true;
            names.push(keyTok.value);
            if (isPunct("=")) {
              next(true);
              parseAssignmentExpression(true);
            }
            matchPunct(",", true);
            continue;
          }
        } else {
          next(true);
          continue;
        }

        if (propKeyName === "location") hasLocationKey = true;

        if (matchPunct(":", true)) {
          const valPat = parsePattern(isDeclaration);
          names.push(...valPat.names);
          if (isPunct("=")) {
            next(true);
            parseAssignmentExpression(true);
          }
        }
        if (!matchPunct(",", true)) {
          if (!isPunct("}")) {
            // Error recovery: avoid infinite loop on weird syntax
            if (cur.type === "IDENT" || cur.type === "STRING" || cur.type === "NUMBER" || isPunct("[") || isPunct("...")) {
              continue;
            }
            next(true);
          }
        }
      }
      const close = matchPunct("}", false);
      return { start, end: close ? close.end : cur.start, names, hasLocationKey };
    }

    if (isPunct("[")) {
      next(true); // '['
      while (cur.type !== "EOF" && !isPunct("]")) {
        if (isPunct(",")) {
          next(true);
          continue;
        }
        if (isPunct("...")) {
          next(true);
          const rest = parsePattern(isDeclaration);
          names.push(...rest.names);
          matchPunct(",", true);
          continue;
        }
        const elemPat = parsePattern(isDeclaration);
        names.push(...elemPat.names);
        if (isPunct("=")) {
          next(true);
          parseAssignmentExpression(true);
        }
        if (!matchPunct(",", true) && !isPunct("]")) {
          next(true);
        }
      }
      const close = matchPunct("]", false);
      return { start, end: close ? close.end : cur.start, names, hasLocationKey: false };
    }

    // Fallback for malformed patterns
    const tok = next(false);
    return { start, end: tok.end, names, hasLocationKey: false };
  }

  function parseParameterList() {
    matchPunct("(", true);
    const paramNames = [];
    while (cur.type !== "EOF" && !isPunct(")")) {
      if (isPunct("...")) next(true);
      const pat = parsePattern(true);
      paramNames.push(...pat.names);
      registerPatternBindings(pat, "param");
      if (isPunct("=")) {
        next(true);
        const rhsEdits = pushEditList();
        const rhsSpan = parseAssignmentExpression(true);
        popEditList();
        if (pat.hasLocationKey) {
          addEdit({
            start: rhsSpan.start,
            end: rhsSpan.end,
            build(s, render, shadowedFn) {
              return `${rt}.wrapLoc(${render(rhsSpan.start, rhsSpan.end, rhsEdits, shadowedFn)})`;
            },
          });
        } else {
          appendEdits(rhsEdits);
        }
      }
      if (!matchPunct(",", true) && !isPunct(")")) {
        next(true);
      }
    }
    matchPunct(")", false);
    return paramNames;
  }

  function parseObjectLiteralOrDestructPattern(inForHeader = false) {
    const start = cur.start;
    next(true); // '{'
    const props = [];
    let hasLocationKey = false;
    const innerEdits = pushEditList();

    while (cur.type !== "EOF" && !isPunct("}")) {
      if (isPunct("...")) {
        next(true);
        parseAssignmentExpression(true);
        matchPunct(",", true);
        continue;
      }

      // Check method modifiers: get, set, async, *
      let isGenerator = false;
      let isAsync = false;
      if (isPunct("*")) {
        isGenerator = true;
        next(true);
      } else if (isKeyword("async")) {
        const after = peekAfterCur(false);
        if (after.type !== "PUNCT" || (after.value !== ":" && after.value !== "," && after.value !== "}" && after.value !== "(")) {
          if (!after.lineBefore) {
            isAsync = true;
            next(true);
            if (isPunct("*")) {
              isGenerator = true;
              next(true);
            }
          }
        }
      } else if (isKeyword("get") || isKeyword("set")) {
        const after = peekAfterCur(false);
        if (after.type !== "PUNCT" || (after.value !== ":" && after.value !== "," && after.value !== "}" && after.value !== "(")) {
          next(true);
        }
      }

      let keyTok = null;
      let propKeyName = null;
      if (isPunct("[")) {
        next(true);
        if (cur.type === "STRING" || cur.type === "TEMPLATE_NO_SUB") {
          const inner = cur.value;
          const afterKey = peekAfterCur(false);
          if (afterKey.type === "PUNCT" && afterKey.value === "]") {
            propKeyName = inner;
          }
        }
        parseExpression(true);
        matchPunct("]", false);
      } else if (cur.type === "IDENT" || cur.type === "STRING" || cur.type === "NUMBER") {
        keyTok = next(false);
        if (keyTok.type === "IDENT" || keyTok.type === "STRING") {
          propKeyName = keyTok.value;
        }
      } else {
        next(true);
        continue;
      }

      if (propKeyName === "location") hasLocationKey = true;

      if (isPunct("(")) {
        // Method definition: `{ location() {} }`
        enterScope("function");
        parseParameterList();
        if (isPunct("{")) parseBlockStatement(false);
        exitScope();
        matchPunct(",", true);
        continue;
      }

      if (isAsync || isGenerator) {
        matchPunct(",", true);
        continue;
      }

      if (matchPunct(":", true)) {
        const valEdits = pushEditList();
        const valSpan = parseAssignmentExpression(true);
        popEditList();
        props.push({ kind: "kv", valSpan, valEdits });
        if (!matchPunct(",", true) && !isPunct("}")) {
          next(true);
        }
        continue;
      }

      // Shorthand property `{ location }` or destructuring default `{ location = def }`
      if (matchPunct("=", true)) {
        const defEdits = pushEditList();
        const defSpan = parseAssignmentExpression(true);
        popEditList();
        props.push({ kind: "default", keyTok, defSpan, defEdits });
        if (!matchPunct(",", true) && !isPunct("}")) {
          next(true);
        }
        continue;
      }

      if (keyTok && keyTok.type === "IDENT") {
        props.push({ kind: "shorthand", keyTok, scope: currentScope });
      }
      if (!matchPunct(",", true) && !isPunct("}")) {
        if (cur.type !== "IDENT" && cur.type !== "STRING" && cur.type !== "NUMBER" && !isPunct("[") && !isPunct("...")) {
          next(true);
        }
      }
    }

    const close = matchPunct("}", false);
    const end = close ? close.end : cur.start;
    popEditList();

    // If `=` follows immediately (or `in`/`of` in a `for` header), this `{ ... }` is a destructuring target!
    const isDestructAssignTarget =
      isPunct("=") || (inForHeader && (isKeyword("of") || isKeyword("in")));
    if (isDestructAssignTarget) {
      // Append edits for computed keys, default values, and unwrapped inner member targets.
      appendEdits(innerEdits);
      for (const p of props) {
        if (p.kind === "default") {
          appendEdits(p.defEdits);
        } else if (p.kind === "kv" && !p.valSpan.isAggregate) {
          appendUnwrappedDestructEdits(p.valEdits, p.valSpan.start, p.valSpan.end);
        }
      }
      return { start, end, isDestructObj: true, hasLocationKey, isAggregate: true };
    }

    // Normal object literal expression: commit kv edits and shorthand rewrites.
    appendEdits(innerEdits);
    for (const p of props) {
      if (p.kind === "kv") {
        appendEdits(p.valEdits);
      } else if (p.kind === "default") {
        appendEdits(p.defEdits);
      } else if (p.kind === "shorthand" && (TRAPPED_MEMBERS.has(p.keyTok.value) || p.keyTok.value === "eval")) {
        const k = p.keyTok;
        const propScope = p.scope;
        const trap =
          k.value === "location"
            ? "checkLoc"
            : k.value === "top"
              ? "checkTop"
              : k.value === "parent"
                ? "checkParent"
                : "checkEval";
        addEdit({
          start: k.start,
          end: k.end,
          build(s, _render, shadowedFn) {
            if (shadowedFn(propScope, k.value)) return s.slice(k.start, k.end);
            return `${k.value}: ${rt}.${trap}(${k.value})`;
          },
        });
      }
    }
    return { start, end, isDestructObj: false, hasLocationKey: false, isAggregate: true };
  }

  function appendUnwrappedDestructEdits(editsList, spanStart, spanEnd) {
    for (const e of editsList) {
      if (e.start === spanStart && e.end === spanEnd) {
        if (e.isBareTrap) continue;
        if (e.unwrapEdits) {
          appendUnwrappedDestructEdits(e.unwrapEdits, spanStart, spanEnd);
          continue;
        }
      }
      addEdit(e);
    }
  }

  function parseArrayLiteralOrDestructPattern(inForHeader = false) {
    const start = cur.start;
    next(true); // '['
    const elemRecords = [];
    while (cur.type !== "EOF" && !isPunct("]")) {
      if (isPunct(",")) {
        next(true);
        continue;
      }
      if (isPunct("...")) {
        next(true);
      }
      const elemEdits = pushEditList();
      const elemSpan = parseAssignmentExpression(true);
      popEditList();
      elemRecords.push({ elemSpan, elemEdits });
      if (!matchPunct(",", true) && !isPunct("]")) {
        next(true);
      }
    }
    const close = matchPunct("]", false);
    const end = close ? close.end : cur.start;
    const isDestructAssignTarget =
      isPunct("=") || (inForHeader && (isKeyword("of") || isKeyword("in")));
    if (!isDestructAssignTarget) {
      for (const r of elemRecords) {
        appendEdits(r.elemEdits);
      }
    } else {
      // Only commit edits from sub-expressions that aren't bare/outer member traps on assignment targets.
      for (const r of elemRecords) {
        if (r.elemSpan.isAggregate) continue;
        appendUnwrappedDestructEdits(r.elemEdits, r.elemSpan.start, r.elemSpan.end);
      }
    }
    return { start, end, isDestructArr: isDestructAssignTarget, isAggregate: true };
  }

  function parseFunctionExpression(isAsync) {
    const start = cur.start;
    next(true); // 'function'
    if (isPunct("*")) next(true);
    let fnName = null;
    if (cur.type === "IDENT") {
      fnName = next(true).value;
    }
    enterScope("function");
    if (fnName) declareBinding(fnName, "fn-expr");
    if (isPunct("(")) parseParameterList();
    let end = cur.start;
    if (isPunct("{")) {
      const blk = parseBlockStatement(false);
      end = blk.end;
    }
    exitScope();
    return { start, end, isAsync };
  }

  function parseClassBody() {
    matchPunct("{", true);
    while (cur.type !== "EOF" && !isPunct("}")) {
      if (isPunct(";")) {
        next(true);
        continue;
      }
      if (isKeyword("static")) {
        const after = peekAfterCur(true);
        if (after.type === "PUNCT" && after.value === "{") {
          next(true); // 'static'
          enterScope("block");
          parseBlockStatement(false);
          exitScope();
          continue;
        }
        if (after.type !== "PUNCT" || (after.value !== "=" && after.value !== ";" && after.value !== "(")) {
          next(true); // 'static' modifier
        }
      }

      if (isPunct("*")) {
        next(true);
      } else if (isKeyword("async")) {
        const after = peekAfterCur(false);
        if (after.type !== "PUNCT" || (after.value !== "=" && after.value !== ";" && after.value !== "(")) {
          if (!after.lineBefore) {
            next(true);
            if (isPunct("*")) next(true);
          }
        }
      } else if (isKeyword("get") || isKeyword("set")) {
        const after = peekAfterCur(false);
        if (after.type !== "PUNCT" || (after.value !== "=" && after.value !== ";" && after.value !== "(")) {
          next(true);
        }
      }

      if (isPunct("[")) {
        next(true);
        parseExpression(true);
        matchPunct("]", false);
      } else if (
        cur.type === "IDENT" ||
        cur.type === "PRIVATE_IDENT" ||
        cur.type === "STRING" ||
        cur.type === "NUMBER"
      ) {
        next(false);
      } else {
        next(true);
        continue;
      }

      if (isPunct("(")) {
        enterScope("function");
        parseParameterList();
        if (isPunct("{")) parseBlockStatement(false);
        exitScope();
      } else if (matchPunct("=", true)) {
        parseAssignmentExpression(true);
        consumeSemicolon();
      } else {
        consumeSemicolon();
      }
    }
    const close = matchPunct("}", false);
    return close ? close.end : cur.start;
  }

  function parseClassExpression() {
    const start = cur.start;
    next(true); // 'class'
    let clsName = null;
    if (cur.type === "IDENT" && !isKeyword("extends")) {
      clsName = next(true).value;
    }
    if (isKeyword("extends")) {
      next(true);
      commitReadIfNeeded(parseLeftHandSideExpression(true));
    }
    enterScope("block");
    if (clsName) declareBinding(clsName, "let");
    const end = isPunct("{") ? parseClassBody() : cur.start;
    exitScope();
    return { start, end };
  }

  function parseTemplateLiteral() {
    const start = cur.start;
    if (cur.type === "TEMPLATE_NO_SUB") {
      const t = next(false);
      return { start, end: t.end, literalString: t.value };
    }
    // TEMPLATE_HEAD
    next(true);
    while (cur.type !== "EOF") {
      parseExpression(true);
      if (cur.type === "TEMPLATE_MIDDLE") {
        next(true);
        continue;
      }
      if (cur.type === "TEMPLATE_TAIL") {
        const tail = next(false);
        return { start, end: tail.end };
      }
      break;
    }
    return { start, end: cur.start };
  }

  function parseArguments() {
    matchPunct("(", true);
    const args = [];
    while (cur.type !== "EOF" && !isPunct(")")) {
      const isSpread = Boolean(matchPunct("...", true));
      const argEdits = pushEditList();
      const argSpan = parseAssignmentExpression(true);
      popEditList();
      args.push({ start: argSpan.start, end: argSpan.end, isSpread, edits: argEdits });
      if (!matchPunct(",", true) && !isPunct(")")) {
        next(true);
      }
    }
    const close = matchPunct(")", false);
    return { args, end: close ? close.end : cur.start };
  }

  function parsePrimaryExpression(inForHeader = false) {
    const start = cur.start;

    if (isKeyword("async")) {
      const after = peekAfterCur(false);
      if (!after.lineBefore) {
        if (after.type === "IDENT" && after.value === "function") {
          next(true);
          return parseFunctionExpression(true);
        }
        if (after.type === "IDENT" && after.value !== "of") {
          const saved = tokenizer.save();
          next(false);
          const afterId = peekAfterCur(false);
          if (afterId.type === "PUNCT" && afterId.value === "=>" && !afterId.lineBefore) {
            enterScope("function");
            const paramTok = next(false);
            declareBinding(paramTok.value, "param");
            next(true); // '=>'
            const end = parseArrowBody();
            exitScope();
            return { start, end, isArrow: true };
          }
          tokenizer.restore(saved);
        }
        if (after.type === "PUNCT" && after.value === "(") {
          const saved = tokenizer.save();
          next(false);
          if (isArrowParamList()) {
            enterScope("function");
            parseParameterList();
            next(true); // '=>'
            const end = parseArrowBody();
            exitScope();
            return { start, end, isArrow: true };
          }
          tokenizer.restore(saved);
        }
      }
    }

    if (isKeyword("function")) {
      return parseFunctionExpression(false);
    }

    if (isKeyword("class")) {
      return parseClassExpression();
    }

    if (isPunct("{")) {
      return parseObjectLiteralOrDestructPattern(inForHeader);
    }

    if (isPunct("[")) {
      return parseArrayLiteralOrDestructPattern(inForHeader);
    }

    if (isPunct("(")) {
      if (isArrowParamList()) {
        enterScope("function");
        parseParameterList();
        next(true); // '=>'
        const end = parseArrowBody();
        exitScope();
        return { start, end, isArrow: true };
      }
      next(true);
      const innerEdits = pushEditList();
      const inner = parseExpression(true);
      popEditList();
      const close = matchPunct(")", false);
      appendEdits(innerEdits);
      return {
        start,
        end: close ? close.end : cur.start,
        isParenthesized: true,
        innerIsDestructObj: Boolean(inner && inner.isDestructObj),
        hasLocationKey: Boolean(inner && inner.hasLocationKey),
      };
    }

    if (cur.type === "TEMPLATE_NO_SUB" || cur.type === "TEMPLATE_HEAD") {
      return parseTemplateLiteral();
    }

    if (cur.type === "NUMBER" || cur.type === "STRING" || cur.type === "REGEX" || cur.type === "PRIVATE_IDENT") {
      const tok = next(false);
      return {
        start: tok.start,
        end: tok.end,
        literalString: tok.type === "STRING" ? tok.value : undefined,
        isNumericLiteral: tok.type === "NUMBER",
      };
    }

    if (cur.type === "IDENT") {
      const tok = next(false);
      // Single-param arrow function: `x => ...`
      if (isPunct("=>") && !cur.lineBefore) {
        enterScope("function");
        declareBinding(tok.value, "param");
        next(true); // '=>'
        const end = parseArrowBody();
        exitScope();
        return { start, end, isArrow: true };
      }
      if (tok.value === "import") {
        return { start: tok.start, end: tok.end, isImportKw: true };
      }
      if (tok.value === "super") {
        return { start: tok.start, end: tok.end, isSuper: true };
      }
      if (tok.value === "eval") {
        return { start: tok.start, end: tok.end, bareIdent: "eval", scope: currentScope };
      }
      if (TRAPPED_MEMBERS.has(tok.value)) {
        return { start: tok.start, end: tok.end, bareIdent: tok.value, scope: currentScope };
      }
      return { start: tok.start, end: tok.end };
    }

    // Fallback: consume unexpected token without throwing.
    const tok = next(false);
    return { start: tok.start, end: tok.end };
  }

  function parseArrowBody() {
    if (isPunct("{")) {
      const blk = parseBlockStatement(false);
      return blk.end;
    }
    const expr = parseAssignmentExpression(true);
    return expr.end;
  }

  function commitReadIfNeeded(node, wrapInNew = false) {
    if (!node) return false;
    if (node.kind === "trapped-member") {
      const helper =
        node.prop === "location"
          ? node.optional ? "getLocOpt" : "getLoc"
          : node.prop === "top"
            ? node.optional ? "getTopOpt" : "getTop"
            : node.optional ? "getParentOpt" : "getParent";
      const baseEdits = node.baseEdits;
      const baseStart = node.baseStart;
      const baseEnd = node.baseEnd;
      addEdit({
        start: node.start,
        end: node.end,
        isMemberReadTrap: true,
        unwrapEdits: baseEdits,
        build(s, render, shadowedFn) {
          const callStr = `${rt}.${helper}(${render(baseStart, baseEnd, baseEdits, shadowedFn)})`;
          return wrapInNew ? `(${callStr})` : callStr;
        },
      });
      return true;
    }
    if (node.kind === "computed-member") {
      const optional = Boolean(node.optional);
      const baseEdits = node.baseEdits;
      const baseStart = node.baseStart;
      const baseEnd = node.baseEnd;
      const idxEdits = node.idxEdits;
      const idxStart = node.idxStart;
      const idxEnd = node.idxEnd;
      const idxHasComma = node.idxHasComma;
      const idxLiteral = node.idxLiteral || null;
      addEdit({
        start: node.start,
        end: node.end,
        isMemberReadTrap: true,
        unwrapEdits: idxLiteral ? baseEdits : [...baseEdits, ...idxEdits],
        build(s, render, shadowedFn) {
          const baseStr = render(baseStart, baseEnd, baseEdits, shadowedFn);
          let idxStr = idxLiteral || render(idxStart, idxEnd, idxEdits, shadowedFn);
          if (!idxLiteral && idxHasComma) idxStr = `(${idxStr})`;
          const callStr = optional
            ? `${rt}.optGet(${baseStr})?.(${idxStr})`
            : `${rt}.getProp(${baseStr}, ${idxStr})`;
          return wrapInNew ? `(${callStr})` : callStr;
        },
      });
      return true;
    }
    if (node.bareIdent && (TRAPPED_MEMBERS.has(node.bareIdent) || node.bareIdent === "eval")) {
      const name = node.bareIdent;
      const scope = node.scope;
      const helper =
        name === "location"
          ? "checkLoc"
          : name === "top"
            ? "checkTop"
            : name === "parent"
              ? "checkParent"
              : "checkEval";
      addEdit({
        start: node.start,
        end: node.end,
        isBareTrap: true,
        build(s, _render, shadowedFn) {
          if (shadowedFn(scope, name)) return s.slice(node.start, node.end);
          const callStr = `${rt}.${helper}(${s.slice(node.start, node.end)})`;
          return wrapInNew ? `(${callStr})` : callStr;
        },
      });
      return true;
    }
    return false;
  }

  function makeCallPropEdit(cm, callOpt, args, end) {
    const baseOpt = Boolean(cm.optional);
    return {
      start: cm.start,
      end,
      build(s, render, shadowedFn) {
        const baseStr = render(cm.baseStart, cm.baseEnd, cm.baseEdits, shadowedFn);
        let idxStr = cm.idxLiteral || render(cm.idxStart, cm.idxEnd, cm.idxEdits, shadowedFn);
        if (!cm.idxLiteral && cm.idxHasComma) idxStr = `(${idxStr})`;
        const renderedArgs = args.map(
          (a) => `${a.isSpread ? "..." : ""}${render(a.start, a.end, a.edits, shadowedFn)}`,
        );
        const commaArgsStr = renderedArgs.length > 0 ? `, ${renderedArgs.join(", ")}` : "";
        const bareArgsStr = renderedArgs.join(", ");
        if (baseOpt && callOpt) {
          return `${rt}.optCallMaybe(${baseStr})?.(${idxStr})?.(${bareArgsStr})`;
        }
        if (baseOpt) {
          return `${rt}.optCall(${baseStr})?.(${idxStr}${commaArgsStr})`;
        }
        if (callOpt) {
          return `${rt}.callPropMaybeFn(${baseStr}, ${idxStr})?.(${bareArgsStr})`;
        }
        return `${rt}.callProp(${baseStr}, ${idxStr}${commaArgsStr})`;
      },
    };
  }

  function handleSubscript(curExpr, hasOptPunct, lbrackStart) {
    const baseEdits = pushEditList();
    const committed = commitReadIfNeeded(curExpr);
    const optReplacedAfterBase = committed
      ? Boolean(curExpr.inOptionalChain)
      : Boolean(curExpr.optChainReplaced);
    popEditList();

    next(true); // '['
    let idxExpr = null;
    let idxEdits = [];
    if (!isPunct("]")) {
      idxEdits = pushEditList();
      idxExpr = parseExpression(true);
      popEditList();
    }
    const close = matchPunct("]", false);
    const end = close ? close.end : cur.start;
    const chainOpt = hasOptPunct || Boolean(curExpr.inOptionalChain);

    if (
      idxExpr &&
      idxEdits.length === 0 &&
      typeof idxExpr.literalString === "string" &&
      TRAPPED_MEMBERS.has(idxExpr.literalString) &&
      !curExpr.isSuper
    ) {
      return {
        kind: "trapped-member",
        prop: idxExpr.literalString,
        optional: chainOpt,
        inOptionalChain: chainOpt,
        optChainReplaced: false,
        baseStart: curExpr.start,
        baseEnd: curExpr.end,
        baseEdits,
        start: curExpr.start,
        end,
      };
    }
    if (
      !idxExpr ||
      curExpr.isSuper ||
      (idxEdits.length === 0 &&
        ((typeof idxExpr.literalString === "string" && idxExpr.literalString !== "eval") ||
          idxExpr.isNumericLiteral))
    ) {
      appendEdits(baseEdits);
      if (!hasOptPunct && optReplacedAfterBase) {
        addEdit({ start: lbrackStart, end: lbrackStart, text: "?." });
      }
      appendEdits(idxEdits);
      return {
        start: curExpr.start,
        end,
        inOptionalChain: chainOpt,
        optChainReplaced: false,
      };
    }
    return {
      kind: "computed-member",
      optional: chainOpt,
      inOptionalChain: chainOpt,
      optChainReplaced: false,
      baseStart: curExpr.start,
      baseEnd: curExpr.end,
      baseEdits,
      idxStart: idxExpr.start,
      idxEnd: idxExpr.end,
      idxEdits,
      idxHasComma: Boolean(idxExpr.hasComma),
      start: curExpr.start,
      end,
    };
  }

  function parseMemberOrCallChain(base, allowCalls) {
    let curExpr = base;

    while (cur.type !== "EOF") {
      // Handle `import(...)` and `import.meta.url` / `import.meta.resolve(...)`
      if (curExpr.isImportKw) {
        if (allowCalls && isPunct("(")) {
          const { args, end } = parseArguments();
          if (args.length >= 1 && !args[0].isSpread) {
            const a0 = args[0];
            addEdit({
              start: a0.start,
              end: a0.end,
              build(s, render, shadowedFn) {
                return `${rt}.importUrl(${render(a0.start, a0.end, a0.edits, shadowedFn)}, ${baseUrlJson})`;
              },
            });
            for (let i = 1; i < args.length; i += 1) {
              appendEdits(args[i].edits);
            }
          } else {
            for (const a of args) appendEdits(a.edits);
          }
          curExpr = { start: curExpr.start, end };
          continue;
        }
        if (isPunct(".") && peekAfterCur(false).value === "meta") {
          next(false); // '.'
          const metaTok = next(false); // 'meta'
          if (isPunct(".")) {
            const afterMetaDot = peekAfterCur(false);
            if (afterMetaDot.type === "IDENT" && afterMetaDot.value === "url") {
              next(false); // '.'
              const urlTok = next(false); // 'url'
              addEdit({
                start: curExpr.start,
                end: urlTok.end,
                text: `${rt}.metaUrl(import.meta.url)`,
              });
              curExpr = { start: curExpr.start, end: urlTok.end };
              continue;
            }
            if (afterMetaDot.type === "IDENT" && afterMetaDot.value === "resolve") {
              const saved = tokenizer.save();
              next(false); // '.'
              const resolveTok = next(false); // 'resolve'
              if (allowCalls && isPunct("(")) {
                const { args, end } = parseArguments();
                if (args.length >= 1 && !args[0].isSpread) {
                  const a0 = args[0];
                  const extraArgs = args.slice(1);
                  addEdit({
                    start: curExpr.start,
                    end,
                    build(s, render, shadowedFn) {
                      let extra = "";
                      for (const ea of extraArgs) {
                        extra += `, ${render(ea.start, ea.end, ea.edits, shadowedFn)}`;
                      }
                      return `${rt}.metaResolve(import.meta, ${render(a0.start, a0.end, a0.edits, shadowedFn)}, ${baseUrlJson}${extra})`;
                    },
                  });
                } else {
                  for (const a of args) appendEdits(a.edits);
                }
                curExpr = { start: curExpr.start, end };
                continue;
              }
              tokenizer.restore(saved);
            }
          }
          curExpr = { start: curExpr.start, end: metaTok.end };
          continue;
        }
      }

      if (isPunct(".") || isPunct("?.")) {
        const op = next(false);
        const optional = op.value === "?.";
        const chainOpt = optional || Boolean(curExpr.inOptionalChain);

        // `obj?.(args)` or `obj?.[expr]`
        if (optional && isPunct("(")) {
          if (!allowCalls) {
            // Unlikely in `new a?.()`, bail cleanly
            break;
          }
          if (curExpr.kind === "computed-member") {
            const { args, end } = parseArguments();
            addEdit(makeCallPropEdit(curExpr, true, args, end));
            curExpr = {
              start: curExpr.start,
              end,
              isCallResult: true,
              inOptionalChain: true,
              optChainReplaced: true,
            };
            continue;
          }
          commitReadIfNeeded(curExpr, false);
          const { args, end } = parseArguments();
          for (const a of args) appendEdits(a.edits);
          curExpr = {
            start: curExpr.start,
            end,
            isCallResult: true,
            inOptionalChain: true,
            optChainReplaced: false,
          };
          continue;
        }
        if (optional && isPunct("[")) {
          curExpr = handleSubscript(curExpr, true, cur.start);
          continue;
        }

        if (cur.type === "IDENT" || cur.type === "PRIVATE_IDENT") {
          const propTok = next(false);
          if (
            propTok.type === "IDENT" &&
            TRAPPED_MEMBERS.has(propTok.value) &&
            !curExpr.isSuper
          ) {
            const baseEdits = pushEditList();
            const committed = commitReadIfNeeded(curExpr);
            if (!optional && !committed && curExpr.optChainReplaced) {
              addEdit({ start: op.start, end: op.end, text: "?." });
            }
            popEditList();
            curExpr = {
              kind: "trapped-member",
              prop: propTok.value,
              optional: chainOpt,
              inOptionalChain: chainOpt,
              optChainReplaced: false,
              baseStart: curExpr.start,
              baseEnd: curExpr.end,
              baseEdits,
              start: curExpr.start,
              end: propTok.end,
            };
          } else if (propTok.type === "IDENT" && propTok.value === "eval" && !curExpr.isSuper) {
            const baseEdits = pushEditList();
            const committed = commitReadIfNeeded(curExpr);
            if (!optional && !committed && curExpr.optChainReplaced) {
              addEdit({ start: op.start, end: op.end, text: "?." });
            }
            popEditList();
            curExpr = {
              kind: "computed-member",
              optional: chainOpt,
              inOptionalChain: chainOpt,
              optChainReplaced: false,
              baseStart: curExpr.start,
              baseEnd: curExpr.end,
              baseEdits,
              idxStart: propTok.start,
              idxEnd: propTok.end,
              idxEdits: [],
              idxHasComma: false,
              idxLiteral: '"eval"',
              start: curExpr.start,
              end: propTok.end,
            };
          } else {
            const committed = commitReadIfNeeded(curExpr);
            const optReplaced = committed ? Boolean(curExpr.inOptionalChain) : Boolean(curExpr.optChainReplaced);
            if (!optional && optReplaced) {
              addEdit({ start: op.start, end: op.end, text: "?." });
            }
            curExpr = {
              start: curExpr.start,
              end: propTok.end,
              inOptionalChain: chainOpt,
              optChainReplaced: false,
            };
          }
          continue;
        }
        break;
      }

      if (isPunct("[")) {
        curExpr = handleSubscript(curExpr, false, cur.start);
        continue;
      }

      if (allowCalls && isPunct("(")) {
        // Check direct `eval(...)`.
        if (curExpr.bareIdent === "eval") {
          const evalScope = curExpr.scope;
          const { args, end } = parseArguments();
          if (args.length >= 1 && !args[0].isSpread) {
            const a0 = args[0];
            addEdit({
              start: a0.start,
              end: a0.end,
              build(s, render, shadowedFn) {
                const renderedArg = render(a0.start, a0.end, a0.edits, shadowedFn);
                if (shadowedFn(evalScope, "eval")) return renderedArg;
                return `${rt}.rewriteEval(${renderedArg}, ${baseUrlJson}, ${isModule})`;
              },
            });
            for (let i = 1; i < args.length; i += 1) {
              appendEdits(args[i].edits);
            }
          } else {
            for (const a of args) appendEdits(a.edits);
          }
          curExpr = { start: curExpr.start, end, isCallResult: true };
          continue;
        }

        if (curExpr.kind === "computed-member") {
          const { args, end } = parseArguments();
          addEdit(makeCallPropEdit(curExpr, false, args, end));
          curExpr = {
            start: curExpr.start,
            end,
            isCallResult: true,
            inOptionalChain: Boolean(curExpr.inOptionalChain),
            optChainReplaced: Boolean(curExpr.inOptionalChain),
          };
          continue;
        }

        const lparenStart = cur.start;
        const committed = commitReadIfNeeded(curExpr, false);
        const optReplaced = committed ? Boolean(curExpr.inOptionalChain) : Boolean(curExpr.optChainReplaced);
        if (optReplaced) {
          addEdit({ start: lparenStart, end: lparenStart, text: "?." });
        }
        const { args, end } = parseArguments();
        for (const a of args) appendEdits(a.edits);
        curExpr = {
          start: curExpr.start,
          end,
          isCallResult: true,
          inOptionalChain: Boolean(curExpr.inOptionalChain),
          optChainReplaced: false,
        };
        continue;
      }

      if (cur.type === "TEMPLATE_NO_SUB" || cur.type === "TEMPLATE_HEAD") {
        commitReadIfNeeded(curExpr, false);
        const tpl = parseTemplateLiteral();
        curExpr = { start: curExpr.start, end: tpl.end };
        continue;
      }

      break;
    }

    return curExpr;
  }

  function parseNewExpression(allowCalls = true) {
    if (++parseDepth > MAX_PARSE_DEPTH) {
      depthExceeded = true;
      parseDepth -= 1;
      return { start: cur.start, end: cur.start };
    }
    try {
    const start = cur.start;
    next(true); // 'new'
    if (isPunct(".")) {
      // `new.target`
      next(false);
      const id = next(false);
      return parseMemberOrCallChain({ start, end: id.end }, allowCalls);
    }
    const calleeEdits = pushEditList();
    let callee;
    if (isKeyword("new")) {
      callee = parseNewExpression(false);
    } else {
      const base = parsePrimaryExpression();
      callee = parseMemberOrCallChain(base, false);
    }
    commitReadIfNeeded(callee);
    popEditList();
    if (calleeEdits.length > 0 && calleeEdits[0].start === callee.start) {
      addEdit({
        start: callee.start,
        end: callee.end,
        build(s, render, shadowedFn) {
          return `(${render(callee.start, callee.end, calleeEdits, shadowedFn)})`;
        },
      });
    } else {
      appendEdits(calleeEdits);
    }
    if (isPunct("(")) {
      const { args, end } = parseArguments();
      for (const a of args) appendEdits(a.edits);
      return parseMemberOrCallChain({ start, end }, allowCalls);
    }
    return { start, end: callee.end };
    } finally {
      parseDepth -= 1;
    }
  }

  function parseLeftHandSideExpression(allowCalls = true, inForHeader = false) {
    if (isKeyword("new")) {
      return parseNewExpression(allowCalls);
    }
    const base = parsePrimaryExpression(inForHeader);
    return parseMemberOrCallChain(base, allowCalls);
  }

  function parseUpdateExpression(isStmtStart = false, inForHeader = false) {
    if (cur.type === "PUNCT" && UPDATE_OPS.has(cur.value)) {
      const op = next(true);
      const operand = parseUnaryExpression(false, false);
      // Do NOT rewrite `++location` / `++obj.top` / `++obj[k]` (invalid / write target).
      if (operand.kind === "trapped-member") {
        appendEdits(operand.baseEdits);
      } else if (operand.kind === "computed-member") {
        appendEdits(operand.baseEdits);
        appendEdits(operand.idxEdits);
      }
      return { start: op.start, end: operand.end };
    }

    const lhs = parseLeftHandSideExpression(true, inForHeader);
    if (!cur.lineBefore && cur.type === "PUNCT" && UPDATE_OPS.has(cur.value)) {
      const op = next(false);
      if (lhs.kind === "trapped-member") {
        appendEdits(lhs.baseEdits);
      } else if (lhs.kind === "computed-member") {
        appendEdits(lhs.baseEdits);
        appendEdits(lhs.idxEdits);
      }
      return { start: lhs.start, end: op.end };
    }

    return lhs;
  }

  function parseUnaryExpression(isStmtStart = false, inForHeader = false) {
    if (++parseDepth > MAX_PARSE_DEPTH) {
      depthExceeded = true;
      parseDepth -= 1;
      return { start: cur.start, end: cur.start };
    }
    try {
    if (
      (cur.type === "PUNCT" && UNARY_PUNCTS.has(cur.value)) ||
      (cur.type === "IDENT" && UNARY_KEYWORDS.has(cur.value)) ||
      isKeyword("await")
    ) {
      const op = next(true);
      if (op.value === "typeof" && cur.type === "IDENT" && TRAPPED_MEMBERS.has(cur.value)) {
        const after = peekAfterCur(false);
        const isBare =
          after.type !== "PUNCT" ||
          (after.value !== "." && after.value !== "?." && after.value !== "[");
        if (isBare) {
          const id = next(false);
          const scope = currentScope;
          const helper = id.value === "location" ? "checkLoc" : id.value === "top" ? "checkTop" : "checkParent";
          const prefix = isStmtStart ? ";" : "";
          addEdit({
            start: op.start,
            end: id.end,
            build(s, _render, shadowedFn) {
              if (shadowedFn(scope, id.value)) return s.slice(op.start, id.end);
              return `${prefix}(typeof ${id.value} === "undefined" ? "undefined" : typeof ${rt}.${helper}(${id.value}))`;
            },
          });
          return { start: op.start, end: id.end };
        }
      }

      const sub = parseUnaryExpression(false, false);
      if (op.value === "delete" && sub.kind === "trapped-member") {
        // Preserve `delete obj.top` etc.
        appendEdits(sub.baseEdits);
      } else if (op.value === "delete" && sub.kind === "computed-member") {
        appendEdits(sub.baseEdits);
        appendEdits(sub.idxEdits);
      } else {
        commitReadIfNeeded(sub, false);
      }
      return { start: op.start, end: sub.end };
    }
    return parseUpdateExpression(isStmtStart, inForHeader);
    } finally {
      parseDepth -= 1;
    }
  }

  function parseBinaryExpression(minPrec, allowIn = true, isStmtStart = false, inForHeader = false) {
    if (++parseDepth > MAX_PARSE_DEPTH) {
      depthExceeded = true;
      parseDepth -= 1;
      return { start: cur.start, end: cur.start };
    }
    try {
    let left = parseUnaryExpression(isStmtStart, inForHeader);
    if (depthExceeded) return left;
    // Commit read if left wasn't consumed by assignment or for-in/for-of.
    const nextIsBinary =
      (cur.type === "PUNCT" || cur.type === "IDENT") &&
      BINARY_PRECEDENCE.has(cur.value) &&
      (allowIn || cur.value !== "in");
    if (nextIsBinary) {
      commitReadIfNeeded(left, false);
    }

    while (!depthExceeded) {
      const isOp =
        (cur.type === "PUNCT" || cur.type === "IDENT") &&
        BINARY_PRECEDENCE.has(cur.value) &&
        (allowIn || cur.value !== "in");
      if (!isOp) break;
      const prec = BINARY_PRECEDENCE.get(cur.value);
      if (prec < minPrec) break;

      const op = next(true);
      const nextMin = op.value === "**" ? prec : prec + 1;
      const right = parseBinaryExpression(nextMin, allowIn, false, false);
      commitReadIfNeeded(right, false);
      left = { start: left.start, end: right.end };
    }
    return left;
    } finally {
      parseDepth -= 1;
    }
  }

  function parseAssignmentExpression(allowIn = true, isStmtStart = false, inForHeader = false) {
    if (++parseDepth > MAX_PARSE_DEPTH) {
      depthExceeded = true;
      parseDepth -= 1;
      return { start: cur.start, end: cur.start };
    }
    try {
    let outerStart;
    let chained = false;
    while (cur.type !== "EOF" && !depthExceeded) {
      if (isKeyword("yield")) {
        const y = next(true);
        if (!chained) outerStart = y.start;
        if (!cur.lineBefore && isPunct("*")) {
          next(true);
          chained = true;
          isStmtStart = false;
          inForHeader = false;
          continue;
        }
        if (
          !cur.lineBefore &&
          cur.type !== "EOF" &&
          !isPunct(";") &&
          !isPunct("}") &&
          !isPunct(")") &&
          !isPunct("]") &&
          !isPunct(",") &&
          !isPunct(":")
        ) {
          chained = true;
          isStmtStart = false;
          inForHeader = false;
          continue;
        }
        return { start: outerStart, end: y.end };
      }

      const lhsEdits = pushEditList();
      const left = parseBinaryExpression(1, allowIn, isStmtStart, inForHeader);
      popEditList();
      if (!chained) outerStart = left.start;
      if (depthExceeded) return { start: outerStart, end: left.end };

      if (cur.type === "PUNCT" && ASSIGN_OPS.has(cur.value)) {
        const op = next(true);

        // Case 1: Destructuring assignment `({ location } = expr)`
        const isDestructLoc =
          (left.isDestructObj || (left.isParenthesized && left.innerIsDestructObj)) &&
          left.hasLocationKey &&
          op.value === "=";
        if (isDestructLoc) {
          appendEdits(lhsEdits);
          const rhsEdits = pushEditList();
          const rhs = parseAssignmentExpression(allowIn);
          popEditList();
          addEdit({
            start: rhs.start,
            end: rhs.end,
            build(s, render, shadowedFn) {
              return `${rt}.wrapLoc(${render(rhs.start, rhs.end, rhsEdits, shadowedFn)})`;
            },
          });
          return { start: outerStart, end: rhs.end };
        }

        // Case 2: Member `obj.location = rhs` / `obj.location += rhs`
        if (left.kind === "trapped-member" && left.prop === "location" && !left.optional && (op.value === "=" || op.value === "+=")) {
          const rhsEdits = pushEditList();
          const rhs = parseAssignmentExpression(allowIn);
          popEditList();
          const helper = op.value === "=" ? "setLoc" : "addLoc";
          addEdit({
            start: left.start,
            end: rhs.end,
            isMemberAssignTrap: true,
            unwrapEdits: [...left.baseEdits, ...rhsEdits],
            build(s, render, shadowedFn) {
              return `${rt}.${helper}(${render(left.baseStart, left.baseEnd, left.baseEdits, shadowedFn)}, ${render(rhs.start, rhs.end, rhsEdits, shadowedFn)})`;
            },
          });
          return { start: outerStart, end: rhs.end };
        }

        // Case 2b: Computed member `obj[k] = rhs` / `obj[k] += rhs`
        if (left.kind === "computed-member" && !left.idxLiteral && !left.optional && (op.value === "=" || op.value === "+=")) {
          const rhsEdits = pushEditList();
          const rhs = parseAssignmentExpression(allowIn);
          popEditList();
          const helper = op.value === "=" ? "setProp" : "addProp";
          addEdit({
            start: left.start,
            end: rhs.end,
            isMemberAssignTrap: true,
            unwrapEdits: [...left.baseEdits, ...left.idxEdits, ...rhsEdits],
            build(s, render, shadowedFn) {
              const baseStr = render(left.baseStart, left.baseEnd, left.baseEdits, shadowedFn);
              let idxStr = render(left.idxStart, left.idxEnd, left.idxEdits, shadowedFn);
              if (left.idxHasComma) idxStr = `(${idxStr})`;
              const rhsStr = render(rhs.start, rhs.end, rhsEdits, shadowedFn);
              return `${rt}.${helper}(${baseStr}, ${idxStr}, ${rhsStr})`;
            },
          });
          return { start: outerStart, end: rhs.end };
        }

        // Case 3: Bare `location = rhs` / `location += rhs`
        if (left.bareIdent === "location" && (op.value === "=" || op.value === "+=")) {
          const rhsEdits = pushEditList();
          const rhs = parseAssignmentExpression(allowIn);
          popEditList();
          const helper = op.value === "=" ? "setLocHref" : "addLocHref";
          const locScope = left.scope;
          const needAsiSemi = isStmtStart;
          addEdit({
            start: left.start,
            end: rhs.end,
            isMemberAssignTrap: true,
            unwrapEdits: rhsEdits,
            build(s, render, shadowedFn) {
              const rhsStr = render(rhs.start, rhs.end, rhsEdits, shadowedFn);
              if (shadowedFn(locScope, "location")) {
                return `${s.slice(left.start, left.end)} ${op.value} ${rhsStr}`;
              }
              const prefix = needAsiSemi ? ";" : "";
              return `${prefix}(location === ${rt}.realLoc ? ${rt}.${helper}(${rhsStr}) : (location ${op.value} ${rhsStr}))`;
            },
          });
          return { start: outerStart, end: rhs.end };
        }

        // Case 4: Other assignments (`top = ...`, `parent = ...`, `obj.top = ...`, `obj[k] ^= ...`, `x = ...`)
        if (left.kind === "trapped-member") {
          appendEdits(left.baseEdits);
        } else if (left.kind === "computed-member") {
          appendEdits(left.baseEdits);
          appendEdits(left.idxEdits);
        } else {
          appendEdits(lhsEdits);
        }
        chained = true;
        isStmtStart = false;
        inForHeader = false;
        continue;
      }

      appendEdits(lhsEdits);
      if (isPunct("?")) {
        commitReadIfNeeded(left, false);
        next(true); // '?'
        parseAssignmentExpression(true);
        matchPunct(":", true);
        chained = true;
        isStmtStart = false;
        inForHeader = false;
        continue;
      }
      if (!chained && inForHeader && (isKeyword("of") || isKeyword("in"))) {
        // LHS of `for (lhs of/in rhs)`: do NOT rewrite target `location` / `obj.top` / `obj[k]`.
        if (left.kind === "trapped-member") {
          appendEdits(left.baseEdits);
        } else if (left.kind === "computed-member") {
          appendEdits(left.baseEdits);
          appendEdits(left.idxEdits);
        }
        return left;
      }
      commitReadIfNeeded(left, false);
      if (chained) return { start: outerStart, end: left.end };
      return left;
    }
    return { start: outerStart ?? cur.start, end: cur.end };
    } finally {
      parseDepth -= 1;
    }
  }

  function parseExpression(allowIn = true, isStmtStart = false, inForHeader = false) {
    let first = parseAssignmentExpression(allowIn, isStmtStart, inForHeader);
    while (isPunct(",")) {
      next(true);
      const item = parseAssignmentExpression(allowIn, false, false);
      first = { start: first.start, end: item.end, hasComma: true };
    }
    return first;
  }

  function parseVarDeclaration(kind) {
    next(true); // var / let / const
    while (cur.type !== "EOF") {
      const pat = parsePattern(true);
      registerPatternBindings(pat, kind);
      if (isPunct("=")) {
        next(true);
        const rhsEdits = pushEditList();
        const rhsSpan = parseAssignmentExpression(true);
        popEditList();
        if (pat.hasLocationKey) {
          addEdit({
            start: rhsSpan.start,
            end: rhsSpan.end,
            build(s, render, shadowedFn) {
              return `${rt}.wrapLoc(${render(rhsSpan.start, rhsSpan.end, rhsEdits, shadowedFn)})`;
            },
          });
        } else {
          appendEdits(rhsEdits);
        }
      }
      if (!matchPunct(",", true)) break;
    }
  }

  function parseFunctionDeclaration() {
    next(true); // 'function'
    if (isPunct("*")) next(true);
    if (cur.type === "IDENT") {
      const nameTok = next(true);
      declareBinding(nameTok.value, "hoisted-fn");
    }
    enterScope("function");
    if (isPunct("(")) parseParameterList();
    if (isPunct("{")) parseBlockStatement(false);
    exitScope();
  }

  function parseClassDeclaration() {
    next(true); // 'class'
    if (cur.type === "IDENT" && !isKeyword("extends")) {
      const nameTok = next(true);
      declareBinding(nameTok.value, "let");
    }
    if (isKeyword("extends")) {
      next(true);
      commitReadIfNeeded(parseLeftHandSideExpression(true));
    }
    enterScope("block");
    if (isPunct("{")) parseClassBody();
    exitScope();
  }

  function parseImportAttributesIfPresent() {
    if ((isKeyword("with") || isKeyword("assert")) && !cur.lineBefore) {
      const after = peekAfterCur(true);
      if (after.type === "PUNCT" && after.value === "{") {
        next(true); // with/assert
        next(true); // '{'
        let depth = 1;
        while (cur.type !== "EOF" && depth > 0) {
          if (isPunct("{")) depth += 1;
          else if (isPunct("}")) depth -= 1;
          next(true);
        }
      }
    }
  }

  function rewriteSpecifierToken(tok) {
    if (!tok || tok.type !== "STRING") return;
    const replacement = rewriteStaticSpecifierLiteral(tok.quote, tok.value, staticCtx);
    if (replacement !== null) {
      addEdit({ start: tok.start, end: tok.end, text: replacement });
    }
  }

  function parseImportStatement() {
    const startTok = next(true); // 'import'
    if (isPunct("(") || isPunct(".")) {
      // Dynamic `import(...)` or `import.meta...` at statement level.
      const base = { start: startTok.start, end: startTok.end, isImportKw: true };
      const expr = parseMemberOrCallChain(base, true, false);
      commitReadIfNeeded(expr, false);
      // Finish any trailing binary/assignment/comma operators on this statement!
      while (cur.type !== "EOF") {
        if (BINARY_PRECEDENCE.has(cur.value) && (cur.type === "PUNCT" || cur.type === "IDENT")) {
          const op = next(true);
          const nextMin = op.value === "**" ? BINARY_PRECEDENCE.get(op.value) : BINARY_PRECEDENCE.get(op.value) + 1;
          const right = parseBinaryExpression(nextMin);
          commitReadIfNeeded(right, false);
          continue;
        }
        if (isPunct("?")) {
          next(true);
          parseAssignmentExpression(true);
          matchPunct(":", true);
          parseAssignmentExpression(true);
          continue;
        }
        if (isPunct(",")) {
          next(true);
          parseAssignmentExpression(true);
          continue;
        }
        break;
      }
      consumeSemicolon();
      return;
    }

    // Static import declaration.
    if (cur.type === "STRING") {
      rewriteSpecifierToken(next(false));
      parseImportAttributesIfPresent();
      consumeSemicolon();
      return;
    }

    // `import [source|defer] ... from "spec"`
    if ((isKeyword("source") || isKeyword("defer")) && peekAfterCur(true).value !== "from" && peekAfterCur(true).value !== ",") {
      next(true);
    }

    while (cur.type !== "EOF" && !isKeyword("from") && !isPunct(";")) {
      if (isPunct("{")) {
        next(true);
        while (cur.type !== "EOF" && !isPunct("}")) {
          if (cur.type === "IDENT" || cur.type === "STRING") {
            const imported = next(true);
            if (isKeyword("as")) {
              next(true);
              if (cur.type === "IDENT") {
                declareBinding(next(true).value, "import");
              }
            } else if (imported.type === "IDENT") {
              declareBinding(imported.value, "import");
            }
          } else {
            next(true);
          }
          matchPunct(",", true);
        }
        matchPunct("}", true);
      } else if (isPunct("*")) {
        next(true);
        if (isKeyword("as")) {
          next(true);
          if (cur.type === "IDENT") {
            declareBinding(next(true).value, "import");
          }
        }
      } else if (cur.type === "IDENT") {
        declareBinding(next(true).value, "import");
      } else {
        next(true);
      }
      matchPunct(",", true);
    }

    if (isKeyword("from")) {
      next(true);
      if (cur.type === "STRING") {
        rewriteSpecifierToken(next(false));
      }
    }
    parseImportAttributesIfPresent();
    consumeSemicolon();
  }

  function parseExportStatement() {
    next(true); // 'export'

    if (isKeyword("default")) {
      next(true);
      if (isKeyword("async") && peekAfterCur(true).value === "function" && !peekAfterCur(true).lineBefore) {
        next(true);
        parseFunctionDeclaration();
        return;
      }
      if (isKeyword("function")) {
        parseFunctionDeclaration();
        return;
      }
      if (isKeyword("class")) {
        parseClassDeclaration();
        return;
      }
      parseAssignmentExpression(true);
      consumeSemicolon();
      return;
    }

    if (isPunct("*")) {
      next(true);
      if (isKeyword("as")) {
        next(true);
        if (cur.type === "IDENT" || cur.type === "STRING") next(true);
      }
      if (isKeyword("from")) {
        next(true);
        if (cur.type === "STRING") {
          rewriteSpecifierToken(next(false));
        }
      }
      parseImportAttributesIfPresent();
      consumeSemicolon();
      return;
    }

    if (isPunct("{")) {
      next(true);
      while (cur.type !== "EOF" && !isPunct("}")) {
        next(true);
      }
      matchPunct("}", true);
      if (isKeyword("from")) {
        next(true);
        if (cur.type === "STRING") {
          rewriteSpecifierToken(next(false));
        }
        parseImportAttributesIfPresent();
      }
      consumeSemicolon();
      return;
    }

    if (isKeyword("var") || isKeyword("let") || isKeyword("const")) {
      const k = cur.value;
      parseVarDeclaration(k);
      consumeSemicolon();
      return;
    }
    if (isKeyword("async") && peekAfterCur(true).value === "function" && !peekAfterCur(true).lineBefore) {
      next(true);
      parseFunctionDeclaration();
      return;
    }
    if (isKeyword("function")) {
      parseFunctionDeclaration();
      return;
    }
    if (isKeyword("class")) {
      parseClassDeclaration();
      return;
    }

    parseStatement(false);
  }

  function parseBlockStatement(createScope = true) {
    const start = cur.start;
    matchPunct("{", true);
    if (createScope) enterScope("block");
    let prevEndedWithoutSemi = false;
    while (cur.type !== "EOF" && !isPunct("}")) {
      prevEndedWithoutSemi = parseStatement(prevEndedWithoutSemi);
    }
    const close = matchPunct("}", true);
    if (createScope) exitScope();
    return { start, end: close ? close.end : cur.start };
  }

  function isLetDeclarationStart() {
    const after = peekAfterCur(true);
    if (after.type === "PUNCT") {
      return after.value === "{" || after.value === "[";
    }
    if (after.type === "IDENT") {
      return !after.lineBefore && after.value !== "in" && after.value !== "instanceof";
    }
    return false;
  }

  // Returns true if this statement ended WITHOUT an explicit ';' (for ASI '(' guard).
  function parseStatement(prevEndedWithoutSemi = false) {
    if (++parseDepth > MAX_PARSE_DEPTH) {
      depthExceeded = true;
      parseDepth -= 1;
      return false;
    }
    try {
    if (isPunct(";")) {
      next(true);
      return false;
    }

    if (isPunct("{")) {
      parseBlockStatement(true);
      return false;
    }

    if (isKeyword("import")) {
      parseImportStatement();
      return false;
    }

    if (isKeyword("export")) {
      parseExportStatement();
      return false;
    }

    if (isKeyword("var") || isKeyword("const") || (isKeyword("let") && isLetDeclarationStart())) {
      const kind = cur.value;
      parseVarDeclaration(kind);
      const hadSemi = isPunct(";");
      consumeSemicolon();
      return !hadSemi;
    }

    if (isKeyword("async")) {
      const after = peekAfterCur(true);
      if (after.type === "IDENT" && after.value === "function" && !after.lineBefore) {
        next(true);
        parseFunctionDeclaration();
        return false;
      }
    }

    if (isKeyword("function")) {
      parseFunctionDeclaration();
      return false;
    }

    if (isKeyword("class")) {
      parseClassDeclaration();
      return false;
    }

    if (isKeyword("if")) {
      next(true);
      if (isPunct("(")) {
        next(true);
        parseExpression(true);
        matchPunct(")", true);
      }
      parseStatement(false);
      if (isKeyword("else")) {
        next(true);
        parseStatement(false);
      }
      return false;
    }

    if (isKeyword("while")) {
      next(true);
      if (isPunct("(")) {
        next(true);
        parseExpression(true);
        matchPunct(")", true);
      }
      parseStatement(false);
      return false;
    }

    if (isKeyword("do")) {
      next(true);
      parseStatement(false);
      if (isKeyword("while")) {
        next(true);
        if (isPunct("(")) {
          next(true);
          parseExpression(true);
          matchPunct(")", true);
        }
      }
      const hadSemi = isPunct(";");
      consumeSemicolon();
      return !hadSemi;
    }

    if (isKeyword("for")) {
      next(true);
      if (isKeyword("await")) next(true);
      enterScope("block");
      if (isPunct("(")) {
        next(true);
        if (!isPunct(";")) {
          if (isKeyword("var") || isKeyword("const") || (isKeyword("let") && isLetDeclarationStart())) {
            const kind = cur.value;
            next(true);
            const pat = parsePattern(true);
            registerPatternBindings(pat, kind);
            if (isKeyword("of") || isKeyword("in")) {
              next(true);
              parseExpression(true);
            } else {
              if (isPunct("=")) {
                next(true);
                const rhsEdits = pushEditList();
                const rhsSpan = parseAssignmentExpression(false);
                popEditList();
                if (pat.hasLocationKey) {
                  addEdit({
                    start: rhsSpan.start,
                    end: rhsSpan.end,
                    build(s, render, shadowedFn) {
                      return `${rt}.wrapLoc(${render(rhsSpan.start, rhsSpan.end, rhsEdits, shadowedFn)})`;
                    },
                  });
                } else {
                  appendEdits(rhsEdits);
                }
              }
              while (matchPunct(",", true)) {
                const p2 = parsePattern(true);
                registerPatternBindings(p2, kind);
                if (isPunct("=")) {
                  next(true);
                  parseAssignmentExpression(false);
                }
              }
              if (matchPunct(";", true)) {
                if (!isPunct(";")) parseExpression(true);
                if (matchPunct(";", true) && !isPunct(")")) {
                  parseExpression(true);
                }
              }
            }
          } else {
            parseExpression(false, false, true);
            if (isKeyword("of") || isKeyword("in")) {
              next(true);
              parseExpression(true);
            } else if (matchPunct(";", true)) {
              if (!isPunct(";")) parseExpression(true);
              if (matchPunct(";", true) && !isPunct(")")) {
                parseExpression(true);
              }
            }
          }
        } else {
          next(true); // ';'
          if (!isPunct(";")) parseExpression(true);
          if (matchPunct(";", true) && !isPunct(")")) {
            parseExpression(true);
          }
        }
        matchPunct(")", true);
      }
      parseStatement(false);
      exitScope();
      return false;
    }

    if (isKeyword("switch")) {
      next(true);
      if (isPunct("(")) {
        next(true);
        parseExpression(true);
        matchPunct(")", true);
      }
      matchPunct("{", true);
      enterScope("block");
      while (cur.type !== "EOF" && !isPunct("}")) {
        if (isKeyword("case")) {
          next(true);
          parseExpression(true);
          matchPunct(":", true);
        } else if (isKeyword("default")) {
          next(true);
          matchPunct(":", true);
        } else {
          parseStatement(false);
        }
      }
      matchPunct("}", true);
      exitScope();
      return false;
    }

    if (isKeyword("try")) {
      next(true);
      if (isPunct("{")) parseBlockStatement(true);
      if (isKeyword("catch")) {
        next(true);
        enterScope("block");
        if (isPunct("(")) {
          next(true);
          const pat = parsePattern(true);
          registerPatternBindings(pat, "catch");
          matchPunct(")", true);
        }
        if (isPunct("{")) parseBlockStatement(false);
        exitScope();
      }
      if (isKeyword("finally")) {
        next(true);
        if (isPunct("{")) parseBlockStatement(true);
      }
      return false;
    }

    if (isKeyword("with")) {
      next(true);
      if (isPunct("(")) {
        next(true);
        parseExpression(true);
        matchPunct(")", true);
      }
      parseStatement(false);
      return false;
    }

    if (isKeyword("return") || isKeyword("throw")) {
      next(true);
      if (
        !cur.lineBefore &&
        cur.type !== "EOF" &&
        !isPunct(";") &&
        !isPunct("}")
      ) {
        parseExpression(true);
      }
      const hadSemi = isPunct(";");
      consumeSemicolon();
      return !hadSemi;
    }

    if (isKeyword("break") || isKeyword("continue")) {
      next(true);
      if (!cur.lineBefore && cur.type === "IDENT") {
        // Label name: do NOT rewrite!
        next(false);
      }
      const hadSemi = isPunct(";");
      consumeSemicolon();
      return !hadSemi;
    }

    if (isKeyword("debugger")) {
      next(false);
      const hadSemi = isPunct(";");
      consumeSemicolon();
      return !hadSemi;
    }

    // Check labeled statement: `ident : stmt`
    if (cur.type === "IDENT") {
      const after = peekAfterCur(true);
      if (after.type === "PUNCT" && after.value === ":") {
        next(false); // label identifier (untouched)
        next(true);  // ':'
        return parseStatement(false);
      }
    }

    const beforePos = cur.start;
    parseExpression(true, prevEndedWithoutSemi);
    if (cur.start === beforePos && cur.type !== "EOF") {
      // Recovery if expression parser didn't advance on a stray punctuator (e.g. stray ')' or ']').
      next(true);
      return false;
    }
    const hadSemi = isPunct(";");
    consumeSemicolon();
    return !hadSemi;
    } finally {
      parseDepth -= 1;
    }
  }

  let prevEndedWithoutSemi = false;
  while (cur.type !== "EOF" && !depthExceeded) {
    const before = cur.start;
    prevEndedWithoutSemi = parseStatement(prevEndedWithoutSemi);
    if (cur.start === before && cur.type !== "EOF") {
      next(true);
    }
  }

  if (depthExceeded) return src;
  const rootEdits = editStack[0];
  if (rootEdits.length === 0) return src;
  return renderRange(src, 0, src.length, rootEdits, isShadowed);
}

markBuiltinJsRewriter(rewriteJs);
markBuiltinImportMapRewriter(rewriteImportMap);
