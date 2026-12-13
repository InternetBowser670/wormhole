// WebAssembly loader & JS <-> linear memory bridge for Wormhole's C++20 rewriter.
// - In Node.js, instantiates synchronously on module import via node:fs + WebAssembly.Instance.
// - In Browser / Service Worker, instantiates asynchronously via initRewriterWasm().
// - Exposes null-returning wrappers when WASM is not yet loaded so callers fall back cleanly.

const textEncoder = new TextEncoder();
const textDecoderUtf8 = new TextDecoder("utf-8");

const FLAG_XML = 1 << 0;
const FLAG_ENCODE_TARGET = 1 << 1;
const FLAG_JS_ENABLED = 1 << 2;
const FLAG_BUILTIN_JS = 1 << 3;
const FLAG_IMPORTMAP_ENABLED = 1 << 4;
const FLAG_BUILTIN_IMPORTMAP = 1 << 5;
const FLAG_IS_MODULE = 1 << 6;
const FLAG_BODY_IS_STRING = 1 << 7;
const FLAG_INLINE_EVENT = 1 << 8;

const MEDIA_TYPE_NAMES = [
  "",
  "text/html",
  "application/xhtml+xml",
  "text/css",
  "application/javascript",
  "text/javascript",
  "application/x-javascript",
  "text/ecmascript",
  "application/ecmascript",
];

const ENCODING_NAMES = [
  "",
  "utf-8",
  "windows-1252",
  "utf-16le",
  "utf-16be",
];

const BUILTIN_JS_MARK = Symbol("wormhole.builtinJsRewriter");
const BUILTIN_IMPORTMAP_MARK = Symbol("wormhole.builtinImportMapRewriter");

export function markBuiltinJsRewriter(fn) {
  if (typeof fn === "function") fn[BUILTIN_JS_MARK] = true;
  return fn;
}

export function markBuiltinImportMapRewriter(fn) {
  if (typeof fn === "function") fn[BUILTIN_IMPORTMAP_MARK] = true;
  return fn;
}

export function isBuiltinJsRewriter(fn) {
  return Boolean(typeof fn === "function" && fn[BUILTIN_JS_MARK]);
}

export function isBuiltinImportMapRewriter(fn) {
  return Boolean(typeof fn === "function" && fn[BUILTIN_IMPORTMAP_MARK]);
}

let wasmExports = null;
let memU8 = null;
let wasmReady = false;
let initPromise = null;

const hookStack = [];

function refreshMem() {
  if (wasmExports && wasmExports.memory) {
    memU8 = new Uint8Array(wasmExports.memory.buffer);
  }
}

function ensureMem() {
  if (!memU8 || memU8.buffer !== wasmExports.memory.buffer) {
    memU8 = new Uint8Array(wasmExports.memory.buffer);
  }
  return memU8;
}

function readUtf8(ptr, len) {
  if (len === 0) return "";
  const u8 = ensureMem();
  return textDecoderUtf8.decode(u8.subarray(ptr, ptr + len));
}

function writeHookResult(str) {
  const bytes = textEncoder.encode(str);
  const ptr = wasmExports.rw_hook_out_buf(bytes.length);
  if (bytes.length > 0) {
    ensureMem().set(bytes, ptr);
  }
}

function buildImports() {
  return {
    env: {
      emscripten_notify_memory_growth() {
        refreshMem();
      },
      __wh_script_hook(codePtr, codeLen, basePtr, baseLen, flags, attrsPtr, attrsLen) {
        const ctx = hookStack.length > 0 ? hookStack[hookStack.length - 1] : null;
        if (!ctx || typeof ctx.rewriteScript !== "function") return 0;
        const code = readUtf8(codePtr, codeLen);
        const baseUrl = readUtf8(basePtr, baseLen);
        let attrs = {};
        if (attrsLen > 0) {
          try {
            attrs = JSON.parse(readUtf8(attrsPtr, attrsLen));
          } catch {
            attrs = {};
          }
        }
        const meta = ctx.isStandalone
          ? {
              documentUrl: ctx.documentUrl,
              baseUrl,
              proxyBase: ctx.proxyBase,
              proxyPrefix: ctx.proxyPrefix,
              token: ctx.token,
              encodeTarget: ctx.encodeTarget,
              contentType: ctx.contentType,
              inline: false,
              isModule: Boolean(flags & 1),
            }
          : {
              documentUrl: ctx.documentUrl,
              baseUrl,
              proxyBase: ctx.proxyBase,
              proxyPrefix: ctx.proxyPrefix,
              token: ctx.token,
              encodeTarget: ctx.encodeTarget,
              attrs,
              inline: true,
              inlineEvent: Boolean(flags & 2),
              isModule: Boolean(flags & 1),
            };
        const out = ctx.rewriteScript(code, meta);
        if (typeof out === "string" && (ctx.isStandalone || out !== code)) {
          writeHookResult(out);
          return 1;
        }
        return 0;
      },
      __wh_importmap_hook(jsonPtr, jsonLen, basePtr, baseLen) {
        const ctx = hookStack.length > 0 ? hookStack[hookStack.length - 1] : null;
        if (!ctx) return 0;
        const jsonText = readUtf8(jsonPtr, jsonLen);
        const baseUrl = readUtf8(basePtr, baseLen);
        const fn =
          typeof ctx.rewriteImportMap === "function"
            ? ctx.rewriteImportMap
            : typeof ctx.fallbackImportMap === "function"
              ? ctx.fallbackImportMap
              : null;
        if (!fn) return 0;
        const out = fn(jsonText, {
          documentUrl: ctx.documentUrl,
          baseUrl,
          proxyBase: ctx.proxyBase,
          proxyPrefix: ctx.proxyPrefix,
          token: ctx.token,
          encodeTarget: ctx.encodeTarget,
        });
        if (typeof out === "string" && out !== jsonText) {
          writeHookResult(out);
          return 1;
        }
        return 0;
      },
    },
    wasi_snapshot_preview1: {
      fd_write() {
        return 0;
      },
      fd_close() {
        return 0;
      },
      fd_seek() {
        return 0;
      },
    },
  };
}

function finalizeInstance(instance) {
  wasmExports = instance.exports;
  if (typeof wasmExports._initialize === "function") {
    wasmExports._initialize();
  }
  refreshMem();
  wasmReady = true;
  return wasmExports;
}

function trySyncNodeLoad() {
  if (wasmReady) return wasmExports;
  if (
    typeof process === "undefined" ||
    !process.versions ||
    !process.versions.node ||
    typeof process.getBuiltinModule !== "function"
  ) {
    return null;
  }
  try {
    const fs = process.getBuiltinModule("node:fs");
    if (!fs || typeof fs.readFileSync !== "function") return null;
    const wasmBytes = fs.readFileSync(new URL("./rewriter-wasm.wasm", import.meta.url));
    const mod = new WebAssembly.Module(wasmBytes);
    const inst = new WebAssembly.Instance(mod, buildImports());
    return finalizeInstance(inst);
  } catch {
    return null;
  }
}

// Synchronous instantiation in Node.js on import.
trySyncNodeLoad();

export function isRewriterWasmReady() {
  return wasmReady;
}

export async function initRewriterWasm(wasmUrlOverride, fetchAsset = globalThis.fetch) {
  if (wasmReady) return wasmExports;
  if (trySyncNodeLoad()) return wasmExports;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    try {
      if (typeof fetchAsset !== "function" || typeof WebAssembly === "undefined") {
        return null;
      }
      const wasmUrl = wasmUrlOverride || new URL("./rewriter-wasm.wasm", import.meta.url).href;
      const imports = buildImports();
      let resp = await fetchAsset(wasmUrl);
      if (!resp || !resp.ok) return null;
      if (typeof WebAssembly.instantiateStreaming === "function" &&
          resp.headers?.get("content-type") === "application/wasm") {
        try {
          const result = await WebAssembly.instantiateStreaming(resp, imports);
          return finalizeInstance(result.instance);
        } catch {
          // A failed streaming compile may already have consumed the body.
          if (resp.bodyUsed) {
            resp = await fetchAsset(wasmUrl);
            if (!resp?.ok) return null;
          }
        }
      }
      const buf = await resp.arrayBuffer();
      const result = await WebAssembly.instantiate(buf, imports);
      return finalizeInstance(result.instance);
    } catch {
      return null;
    }
  })();

  const res = await initPromise;
  if (!res) initPromise = null;
  return res;
}

// Capture native fetch before the classic runtime installs its URL hooks.
// Only start a page-local instance when the page actually rewrites content.
const pageFetch = typeof fetch === "function" && globalThis.__wormholeConfig?.proxyBase
  ? fetch.bind(globalThis)
  : null;
let pageLoadStarted = false;
function startPageWasm() {
  if (pageLoadStarted || !pageFetch) return;
  pageLoadStarted = true;
  initRewriterWasm(undefined, pageFetch).catch(() => {});
}

// --- Contiguous argument packing helpers ---

function packStrings(strings) {
  let maxBytes = 0;
  for (let i = 0; i < strings.length; i += 1) {
    maxBytes += strings[i].length * 3;
  }
  const ptr = wasmExports.rw_acquire_in(maxBytes);
  const u8 = ensureMem();
  const lens = new Array(strings.length);
  let cursor = ptr;
  for (let i = 0; i < strings.length; i += 1) {
    const s = strings[i];
    if (s.length === 0) {
      lens[i] = 0;
    } else {
      const res = textEncoder.encodeInto(s, u8.subarray(cursor, cursor + s.length * 3));
      lens[i] = res.written;
      cursor += res.written;
    }
  }
  return { ptr, lens };
}

function packBytesAndStrings(bodyBytes, strings) {
  let maxBytes = bodyBytes.length;
  for (let i = 0; i < strings.length; i += 1) {
    maxBytes += strings[i].length * 3;
  }
  const ptr = wasmExports.rw_acquire_in(maxBytes);
  const u8 = ensureMem();
  u8.set(bodyBytes, ptr);
  const lens = new Array(strings.length);
  let cursor = ptr + bodyBytes.length;
  for (let i = 0; i < strings.length; i += 1) {
    const s = strings[i];
    if (s.length === 0) {
      lens[i] = 0;
    } else {
      const res = textEncoder.encodeInto(s, u8.subarray(cursor, cursor + s.length * 3));
      lens[i] = res.written;
      cursor += res.written;
    }
  }
  return { ptr, bodyLen: bodyBytes.length, lens };
}

function readSlotString(slot) {
  const ptr = wasmExports.rw_slot_ptr(slot);
  const len = wasmExports.rw_slot_len(slot);
  const out = readUtf8(ptr, len);
  wasmExports.rw_release_slot(slot);
  return out;
}

function readSlotBytesCopy(slot) {
  const ptr = wasmExports.rw_slot_ptr(slot);
  const len = wasmExports.rw_slot_len(slot);
  const meta = wasmExports.rw_slot_meta(slot);
  const copy = ensureMem().slice(ptr, ptr + len);
  wasmExports.rw_release_slot(slot);
  return { bytes: copy, meta };
}

function handleWasmError(err) {
  if (typeof WebAssembly !== "undefined" && err instanceof WebAssembly.RuntimeError) {
    wasmReady = false;
  }
}

// --- Public WASM-accelerated operations (return null when WASM unavailable) ---

export function wasmEncodeTargetUrl(str) {
  if (!wasmReady) return null;
  try {
    const { ptr, lens } = packStrings([str]);
    const slot = wasmExports.rw_encode_target_url(ptr, lens[0]);
    wasmExports.rw_release_in(ptr);
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return null;
  }
}

export function wasmDecodeTargetUrl(encoded) {
  if (!wasmReady) return undefined;
  try {
    const { ptr, lens } = packStrings([encoded]);
    const slot = wasmExports.rw_decode_target_url(ptr, lens[0]);
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return null;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return undefined;
  }
}

export function wasmResolveReference(raw, baseStr) {
  if (!wasmReady) return undefined;
  try {
    const { ptr, lens } = packStrings([raw, baseStr]);
    const slot = wasmExports.rw_resolve_reference(ptr, lens[0], lens[1]);
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return null;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return undefined;
  }
}

export function wasmRewriteUrl(rawUrl, docUrl, proxyBase, proxyPrefix, token, encodeTarget) {
  if (!wasmReady) return null;
  try {
    const flags = encodeTarget ? FLAG_ENCODE_TARGET : 0;
    const { ptr, lens } = packStrings([rawUrl, docUrl, proxyBase, proxyPrefix, token]);
    const slot = wasmExports.rw_rewrite_url(ptr, lens[0], lens[1], lens[2], lens[3], lens[4], flags);
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return rawUrl;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return null;
  }
}

export function wasmRewriteCss(cssText, docUrl, proxyBase, proxyPrefix, token, encodeTarget) {
  if (!wasmReady) {
    startPageWasm();
    return null;
  }
  try {
    const flags = encodeTarget ? FLAG_ENCODE_TARGET : 0;
    const { ptr, lens } = packStrings([cssText, docUrl, proxyBase, proxyPrefix, token]);
    const slot = wasmExports.rw_rewrite_css(ptr, lens[0], lens[1], lens[2], lens[3], lens[4], flags);
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return cssText;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return null;
  }
}

export function wasmRewriteJs(code, opts) {
  if (
    !opts.inlineEvent &&
    code.indexOf("\\u") === -1 &&
    code.indexOf("[") === -1 &&
    code.indexOf("location") === -1 &&
    code.indexOf("import") === -1 &&
    code.indexOf("eval") === -1 &&
    code.indexOf("top") === -1 &&
    code.indexOf("parent") === -1 &&
    code.indexOf("from") === -1
  ) {
    return code;
  }
  if (!wasmReady) {
    startPageWasm();
    return null;
  }
  try {
    let flags = 0;
    if (opts.encodeTarget) flags |= FLAG_ENCODE_TARGET;
    if (opts.isModule) flags |= FLAG_IS_MODULE;
    if (opts.inlineEvent) flags |= FLAG_INLINE_EVENT;

    const { ptr, lens } = packStrings([
      code,
      opts.runtimeName,
      opts.baseUrl,
      opts.proxyBase,
      opts.proxyPrefix,
      opts.token,
    ]);
    const slot = wasmExports.rw_rewrite_js(
      ptr,
      lens[0],
      lens[1],
      lens[2],
      lens[3],
      lens[4],
      lens[5],
      flags,
    );
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return code;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return null;
  }
}

export function wasmRewriteImportMap(jsonText, baseUrl, proxyBase, proxyPrefix, token, encodeTarget) {
  if (!wasmReady) {
    startPageWasm();
    return null;
  }
  try {
    const flags = encodeTarget ? FLAG_ENCODE_TARGET : 0;
    const { ptr, lens } = packStrings([jsonText, baseUrl, proxyBase, proxyPrefix, token]);
    const slot = wasmExports.rw_rewrite_import_map(
      ptr,
      lens[0],
      lens[1],
      lens[2],
      lens[3],
      lens[4],
      flags,
    );
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return jsonText;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return null;
  }
}

export function wasmRewriteHtml(htmlText, docUrl, opts) {
  if (!wasmReady) {
    startPageWasm();
    return null;
  }
  const rewriteScript = typeof opts.rewriteScript === "function" ? opts.rewriteScript : null;
  const rewriteImportMap = typeof opts.rewriteImportMap === "function" ? opts.rewriteImportMap : null;
  const builtinJs = rewriteScript ? isBuiltinJsRewriter(rewriteScript) : false;
  const builtinMap = rewriteImportMap ? isBuiltinImportMapRewriter(rewriteImportMap) : false;
  const importmapEnabled = Boolean(rewriteScript || rewriteImportMap);

  let flags = 0;
  if (opts.xml) flags |= FLAG_XML;
  if (opts.encodeTarget) flags |= FLAG_ENCODE_TARGET;
  if (rewriteScript) {
    flags |= FLAG_JS_ENABLED;
    if (builtinJs) flags |= FLAG_BUILTIN_JS;
  }
  if (importmapEnabled) {
    flags |= FLAG_IMPORTMAP_ENABLED;
    if (builtinMap) flags |= FLAG_BUILTIN_IMPORTMAP;
  }

  const needHook = (rewriteScript && !builtinJs) || (importmapEnabled && !builtinMap);
  if (needHook) {
    hookStack.push({
      isStandalone: false,
      rewriteScript,
      rewriteImportMap,
      fallbackImportMap: opts.fallbackImportMap || null,
      documentUrl: docUrl,
      proxyBase: opts.proxyBase,
      proxyPrefix: opts.proxyPrefix,
      token: opts.token,
      encodeTarget: opts.encodeTarget,
    });
  }
  try {
    const { ptr, lens } = packStrings([
      htmlText,
      docUrl,
      opts.proxyBase,
      opts.proxyPrefix,
      opts.token,
      opts.runtimeName || "__wh$",
      opts.bootstrapHtml || "",
    ]);
    const slot = wasmExports.rw_rewrite_html(
      ptr,
      lens[0],
      lens[1],
      lens[2],
      lens[3],
      lens[4],
      lens[5],
      lens[6],
      flags,
    );
    wasmExports.rw_release_in(ptr);
    if (slot < 0) return htmlText;
    return readSlotString(slot);
  } catch (err) {
    handleWasmError(err);
    return null;
  } finally {
    if (needHook) hookStack.pop();
  }
}

export function wasmRewriteDocument(input, decodeBodyBytesFallback) {
  if (!wasmReady) return null;

  const rewriteScript = typeof input.rewriteScript === "function" ? input.rewriteScript : null;
  const rewriteImportMap = typeof input.rewriteImportMap === "function" ? input.rewriteImportMap : null;
  const builtinJs = rewriteScript ? isBuiltinJsRewriter(rewriteScript) : false;
  const builtinMap = rewriteImportMap ? isBuiltinImportMapRewriter(rewriteImportMap) : false;
  const importmapEnabled = Boolean(rewriteScript || rewriteImportMap);

  const bodyIsStr = typeof input.body === "string";
  let rawBytes = null;
  if (!bodyIsStr) {
    rawBytes =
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
  }

  let flags = 0;
  if (input.encodeTarget) flags |= FLAG_ENCODE_TARGET;
  if (input.isModule) flags |= FLAG_IS_MODULE;
  if (bodyIsStr) flags |= FLAG_BODY_IS_STRING;
  if (rewriteScript) {
    flags |= FLAG_JS_ENABLED;
    if (builtinJs) flags |= FLAG_BUILTIN_JS;
  }
  if (importmapEnabled) {
    flags |= FLAG_IMPORTMAP_ENABLED;
    if (builtinMap) flags |= FLAG_BUILTIN_IMPORTMAP;
  }

  const ct = String(input.contentType ?? "");
  const mediaSemi = ct.indexOf(";");
  const mediaType = (mediaSemi === -1 ? ct : ct.slice(0, mediaSemi)).trim().toLowerCase();
  const rewriteable =
    mediaType === "text/html" ||
    mediaType === "application/xhtml+xml" ||
    mediaType === "text/css" ||
    ((mediaType === "application/javascript" ||
      mediaType === "text/javascript" ||
      mediaType === "application/x-javascript" ||
      mediaType === "text/ecmascript" ||
      mediaType === "application/ecmascript") &&
      rewriteScript);
  if (!rewriteable) return { passthrough: true };
  const cs = input.charset !== undefined && input.charset !== "" ? String(input.charset) : "";
  const docUrl = String(input.documentUrl ?? "");
  const proxyBase = String(input.proxyBase ?? "");
  const proxyPrefix = String(input.proxyPrefix ?? "/frame/v2");
  const token = String(input.token ?? "");
  const rt = String(input.runtimeName || "__wh$");
  const boot = typeof input.bootstrapHtml === "string" ? input.bootstrapHtml : "";

  const needHook = (rewriteScript && !builtinJs) || (importmapEnabled && !builtinMap);
  if (needHook) {
    // Determine if standalone JS content-type for hook metadata
    const semi = ct.indexOf(";");
    const mt = (semi === -1 ? ct : ct.slice(0, semi)).trim().toLowerCase();
    const isStandaloneJs =
      mt === "application/javascript" ||
      mt === "text/javascript" ||
      mt === "application/x-javascript" ||
      mt === "text/ecmascript" ||
      mt === "application/ecmascript";
    hookStack.push({
      isStandalone: isStandaloneJs,
      contentType: mt,
      rewriteScript,
      rewriteImportMap,
      fallbackImportMap: input.fallbackImportMap || null,
      documentUrl: docUrl,
      proxyBase,
      proxyPrefix,
      token,
      encodeTarget: Boolean(input.encodeTarget),
    });
  }

  try {
    let slot;
    if (bodyIsStr) {
      const { ptr, lens } = packStrings([
        input.body,
        ct,
        cs,
        docUrl,
        proxyBase,
        proxyPrefix,
        token,
        rt,
        boot,
      ]);
      slot = wasmExports.rw_rewrite_document(
        ptr,
        lens[0],
        lens[1],
        lens[2],
        lens[3],
        lens[4],
        lens[5],
        lens[6],
        lens[7],
        lens[8],
        flags,
      );
      wasmExports.rw_release_in(ptr);
    } else {
      const { ptr, bodyLen, lens } = packBytesAndStrings(rawBytes, [
        ct,
        cs,
        docUrl,
        proxyBase,
        proxyPrefix,
        token,
        rt,
        boot,
      ]);
      slot = wasmExports.rw_rewrite_document(
        ptr,
        bodyLen,
        lens[0],
        lens[1],
        lens[2],
        lens[3],
        lens[4],
        lens[5],
        lens[6],
        lens[7],
        flags,
      );
      wasmExports.rw_release_in(ptr);
    }

    if (slot < 0) {
      return { passthrough: true };
    }

    const { bytes, meta } = readSlotBytesCopy(slot);
    const mtId = (meta >>> 8) & 0xff;
    const encId = meta & 0xff;
    const mediaType = MEDIA_TYPE_NAMES[mtId] || "";
    const encoding = ENCODING_NAMES[encId] || "utf-8";

    let cachedBody = null;
    const result = {
      passthrough: false,
      bodyBytes: bytes,
      mediaType,
      encoding,
    };
    Object.defineProperty(result, "body", {
      enumerable: true,
      configurable: true,
      get() {
        if (cachedBody === null) {
          if (encoding === "utf-8") {
            cachedBody = textDecoderUtf8.decode(bytes);
          } else {
            const decoded = decodeBodyBytesFallback(bytes, encoding);
            cachedBody = decoded ? decoded.text : textDecoderUtf8.decode(bytes);
          }
        }
        return cachedBody;
      },
    });
    return result;
  } catch (err) {
    handleWasmError(err);
    return null;
  } finally {
    if (needHook) hookStack.pop();
  }
}
