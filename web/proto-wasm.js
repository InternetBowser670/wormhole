// Loader for the v2 cookie, HTTP framing, and WebSocket codec.
// Node instantiates synchronously. Browsers and service workers instantiate asynchronously.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");
const fatalDecoder = new TextDecoder("utf-8", { fatal: true });
const EMPTY = new Uint8Array(0);

let enabled = true;
let wasmExports = null;
let wasmU8 = null;
let initPromise = null;

const jarRegistry =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry((id) => {
        try {
          if (wasmExports) wasmExports.wh_jar_free(id);
        } catch {
          // The module may already have been torn down.
        }
      })
    : null;

const wsRegistry =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry((id) => {
        try {
          if (wasmExports) wasmExports.wh_ws_decoder_free(id);
        } catch {
          // The module may already have been torn down.
        }
      })
    : null;

function refresh() {
  if (!wasmExports) return;
  const buf = wasmExports.memory.buffer;
  if (!wasmU8 || wasmU8.buffer !== buf) wasmU8 = new Uint8Array(buf);
}

function bindInstance(instance) {
  const exp = instance.exports;
  if (typeof exp._initialize === "function") exp._initialize();
  wasmExports = exp;
  refresh();
  return true;
}

function makeImports() {
  return {
    env: {
      emscripten_notify_memory_growth() {
        wasmU8 = null;
      },
      wh_date_parse(ptr, len) {
        if (!len) return NaN;
        refresh();
        const text = textDecoder.decode(wasmU8.subarray(ptr, ptr + len));
        const ms = Date.parse(text);
        return Number.isNaN(ms) ? NaN : ms;
      },
    },
    wasi_snapshot_preview1: {
      proc_exit() {},
      fd_close() {
        return 0;
      },
      fd_write() {
        return 0;
      },
      fd_seek() {
        return 0;
      },
    },
  };
}

function tryLoadSyncNode() {
  try {
    if (
      typeof process === "undefined" ||
      !process.versions ||
      typeof process.versions.node !== "string" ||
      typeof process.getBuiltinModule !== "function"
    ) {
      return false;
    }
    const fs = process.getBuiltinModule("fs");
    if (!fs || typeof fs.readFileSync !== "function") return false;
    const wasmBytes = fs.readFileSync(new URL("./proto-wasm.wasm", import.meta.url));
    const mod = new WebAssembly.Module(wasmBytes);
    const instance = new WebAssembly.Instance(mod, makeImports());
    return bindInstance(instance);
  } catch {
    wasmExports = null;
    return false;
  }
}

tryLoadSyncNode();

export function isProtoWasmReady() {
  return enabled && wasmExports !== null;
}

export function setProtoWasmEnabled(on) {
  enabled = Boolean(on);
}

export async function initProtoWasm(source) {
  if (wasmExports !== null) return true;
  if (initPromise && source === undefined) return initPromise;

  const runner = (async () => {
    try {
      const imports = makeImports();
      if (source instanceof Uint8Array || source instanceof ArrayBuffer) {
        const res = await WebAssembly.instantiate(source, imports);
        return bindInstance(res.instance || res);
      }
      if (typeof fetch !== "function") return false;
      const url = source || new URL("./proto-wasm.wasm", import.meta.url);
      const resp = await fetch(url);
      if (!resp || !resp.ok) return false;
      if (typeof WebAssembly.instantiateStreaming === "function") {
        try {
          const res = await WebAssembly.instantiateStreaming(resp.clone(), imports);
          return bindInstance(res.instance);
        } catch {
          // ArrayBuffer instantiate covers a non-wasm Content-Type.
        }
      }
      const buf = await resp.arrayBuffer();
      const res = await WebAssembly.instantiate(buf, imports);
      return bindInstance(res.instance);
    } catch {
      return false;
    }
  })();

  if (source === undefined) initPromise = runner;
  return runner;
}

if (wasmExports === null && typeof fetch === "function") {
  initProtoWasm().catch(() => {});
}

function alloc(n) {
  const ptr = wasmExports.wh_alloc(n >>> 0);
  refresh();
  return ptr;
}

function readPtrLen(slot) {
  refresh();
  const u32 = new Uint32Array(wasmExports.memory.buffer);
  const base = slot >> 2;
  const ptr = u32[base];
  const len = u32[base + 1];
  let bytes = EMPTY;
  if (ptr && len) {
    refresh();
    bytes = wasmU8.slice(ptr, ptr + len);
  }
  if (ptr) wasmExports.wh_free(ptr);
  return bytes;
}

function decodeText(bytes) {
  if (!bytes || bytes.byteLength === 0) return "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    if (bytes[i] > 127) return textDecoder.decode(bytes);
  }
  if (bytes.byteLength <= 16384) return String.fromCharCode.apply(null, bytes);
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 16384) {
    out += String.fromCharCode.apply(null, bytes.subarray(i, i + 16384));
  }
  return out;
}

function writeAscii(target, offset, text) {
  for (let i = 0; i < text.length; i += 1) target[offset + i] = text.charCodeAt(i);
}

function headerBlob(headers) {
  const list = [];
  let ascii = true;
  for (const header of headers) {
    if (typeof header !== "string") continue;
    list.push(header);
    if (!ascii) continue;
    for (let i = 0; i < header.length; i += 1) {
      if (header.charCodeAt(i) > 127) {
        ascii = false;
        break;
      }
    }
  }
  if (ascii) {
    let chars = 0;
    for (const header of list) chars += header.length;
    const bytes = new Uint8Array(4 + list.length * 4 + chars);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, list.length, true);
    let offset = 4;
    for (const header of list) {
      view.setUint32(offset, header.length, true);
      offset += 4;
      writeAscii(bytes, offset, header);
      offset += header.length;
    }
    return bytes;
  }
  const encoded = list.map((header) => textEncoder.encode(header));
  let total = 4;
  for (const item of encoded) total += 4 + item.byteLength;
  const bytes = new Uint8Array(total);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, encoded.length, true);
  let offset = 4;
  for (const item of encoded) {
    view.setUint32(offset, item.byteLength, true);
    offset += 4;
    bytes.set(item, offset);
    offset += item.byteLength;
  }
  return bytes;
}

function copyText(text) {
  const bytes = new Uint8Array(text.length);
  writeAscii(bytes, 0, text);
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) > 127) return textEncoder.encode(text);
  }
  return bytes;
}

function withTexts(host, path, extra, fn) {
  const hostBytes = copyText(host || "");
  const pathBytes = copyText(path || "/");
  const extraBytes = extra || EMPTY;
  const total = hostBytes.byteLength + pathBytes.byteLength + extraBytes.byteLength;
  const ptr = alloc(total || 1);
  if (hostBytes.byteLength) wasmU8.set(hostBytes, ptr);
  if (pathBytes.byteLength) wasmU8.set(pathBytes, ptr + hostBytes.byteLength);
  if (extraBytes.byteLength) wasmU8.set(extraBytes, ptr + hostBytes.byteLength + pathBytes.byteLength);
  try {
    return fn(ptr, hostBytes.byteLength, ptr + hostBytes.byteLength, pathBytes.byteLength, ptr + hostBytes.byteLength + pathBytes.byteLength, extraBytes.byteLength);
  } finally {
    wasmExports.wh_free(ptr);
  }
}

export function bindProtoJar(jar, id) {
  if (jarRegistry && id) jarRegistry.register(jar, id);
}

export function wasmJarCreate(maxCookies) {
  if (!wasmExports) return 0;
  return wasmExports.wh_jar_create(maxCookies >>> 0) | 0;
}

export function wasmJarClear(id) {
  if (wasmExports && id) wasmExports.wh_jar_clear(id);
}

export function wasmJarSetMany(id, host, path, secure, headers, nowMs) {
  if (!wasmExports || !id) return -1;
  const blob = headerBlob(headers);
  return withTexts(host, path, blob, (hostPtr, hostLen, pathPtr, pathLen, blobPtr, blobLen) =>
    wasmExports.wh_jar_set_many(id, hostPtr, hostLen, pathPtr, pathLen, secure ? 1 : 0, blobPtr, blobLen, nowMs),
  );
}

export function wasmJarConsumeDirty(id) {
  if (!wasmExports || !id) return 0;
  return wasmExports.wh_jar_consume_dirty(id) | 0;
}

export function wasmJarHeader(id, host, path, secure, nowMs, includeHttpOnly) {
  if (!wasmExports || !id) return null;
  const slot = alloc(8);
  try {
    const rc = withTexts(host, path, null, (hostPtr, hostLen, pathPtr, pathLen) =>
      wasmExports.wh_jar_header(
        id,
        hostPtr,
        hostLen,
        pathPtr,
        pathLen,
        secure ? 1 : 0,
        nowMs,
        includeHttpOnly ? 1 : 0,
        slot,
        slot + 4,
      ),
    );
    if (rc < 0) return null;
    return decodeText(readPtrLen(slot));
  } finally {
    wasmExports.wh_free(slot);
  }
}

function decodeCookieRecords(bytes, includeCreated) {
  if (!bytes || bytes.byteLength < 4) return [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const count = view.getUint32(0, true);
  const out = [];
  let offset = 4;
  for (let i = 0; i < count; i += 1) {
    const flags = view.getUint32(offset, true);
    offset += 4;
    const expires = view.getFloat64(offset, true);
    offset += 8;
    const created = view.getFloat64(offset, true);
    offset += 8;
    const nameLen = view.getUint32(offset, true);
    offset += 4;
    const valueLen = view.getUint32(offset, true);
    offset += 4;
    const domainLen = view.getUint32(offset, true);
    offset += 4;
    const pathLen = view.getUint32(offset, true);
    offset += 4;
    const name = textDecoder.decode(bytes.subarray(offset, offset + nameLen));
    offset += nameLen;
    const value = textDecoder.decode(bytes.subarray(offset, offset + valueLen));
    offset += valueLen;
    const domain = textDecoder.decode(bytes.subarray(offset, offset + domainLen));
    offset += domainLen;
    const path = textDecoder.decode(bytes.subarray(offset, offset + pathLen));
    offset += pathLen;
    const same = (flags >>> 4) & 3;
    const cookie = {
      name,
      value,
      domain,
      hostOnly: (flags & 1) !== 0,
      path,
      expiresAt: (flags & 8) !== 0 ? expires : null,
      secure: (flags & 2) !== 0,
      httpOnly: (flags & 4) !== 0,
      sameSite: same === 1 ? "Strict" : same === 2 ? "None" : "Lax",
    };
    if (includeCreated) cookie.creationTime = created;
    out.push(cookie);
  }
  return out;
}

function readRecordBlob(slot, includeCreated) {
  const bytes = readPtrLen(slot);
  return decodeCookieRecords(bytes, includeCreated);
}

export function wasmJarMatch(id, host, path, secure, nowMs, includeHttpOnly) {
  if (!wasmExports || !id) return null;
  const slot = alloc(8);
  try {
    const rc = withTexts(host, path, null, (hostPtr, hostLen, pathPtr, pathLen) =>
      wasmExports.wh_jar_match(
        id,
        hostPtr,
        hostLen,
        pathPtr,
        pathLen,
        secure ? 1 : 0,
        nowMs,
        includeHttpOnly ? 1 : 0,
        slot,
        slot + 4,
      ),
    );
    if (rc < 0) return null;
    return readRecordBlob(slot, false);
  } finally {
    wasmExports.wh_free(slot);
  }
}

export function wasmJarDump(id, nowMs) {
  if (!wasmExports || !id) return null;
  const slot = alloc(8);
  try {
    const rc = wasmExports.wh_jar_dump(id, nowMs, slot, slot + 4);
    if (rc < 0) return null;
    return readRecordBlob(slot, true);
  } finally {
    wasmExports.wh_free(slot);
  }
}

export function wasmJarSize(id) {
  if (!wasmExports || !id) return 0;
  return wasmExports.wh_jar_size(id) | 0;
}

export function wasmJarLoad(id, name, value, domain, path, sameSite, flags, expiresAt, creationTime) {
  if (!wasmExports || !id) return;
  const parts = [name, value, domain, path, sameSite || "Lax"].map((part) => copyText(String(part)));
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const ptr = alloc(total || 1);
  let offset = 0;
  const starts = [];
  for (const part of parts) {
    starts.push(ptr + offset);
    if (part.byteLength) wasmU8.set(part, ptr + offset);
    offset += part.byteLength;
  }
  try {
    wasmExports.wh_jar_load(
      id,
      starts[0],
      parts[0].byteLength,
      starts[1],
      parts[1].byteLength,
      starts[2],
      parts[2].byteLength,
      starts[3],
      parts[3].byteLength,
      starts[4],
      parts[4].byteLength,
      flags >>> 0,
      expiresAt,
      creationTime,
    );
  } finally {
    wasmExports.wh_free(ptr);
  }
}

export function wasmChunkedCreate(maxBytes) {
  if (!wasmExports) return 0;
  return wasmExports.wh_chunked_create(maxBytes >>> 0) | 0;
}

export function wasmChunkedFree(id) {
  if (wasmExports && id) wasmExports.wh_chunked_free(id);
}

export function wasmChunkedFeed(id, bytes) {
  if (!wasmExports || !id) return null;
  const len = bytes ? bytes.byteLength : 0;
  const ptr = alloc(len || 1);
  if (len) wasmU8.set(bytes, ptr);
  const slot = alloc(4);
  try {
    const status = wasmExports.wh_chunked_feed(id, ptr, len, slot) | 0;
    refresh();
    const consumed = new Uint32Array(wasmExports.memory.buffer)[slot >> 2] >>> 0;
    return { status, consumed };
  } finally {
    wasmExports.wh_free(ptr);
    wasmExports.wh_free(slot);
  }
}

export function wasmChunkedEof(id) {
  if (!wasmExports || !id) return -1;
  return wasmExports.wh_chunked_eof(id) | 0;
}

export function wasmChunkedBody(id) {
  if (!wasmExports || !id) return EMPTY;
  const slot = alloc(8);
  try {
    wasmExports.wh_chunked_body(id, slot, slot + 4);
    return readPtrLen(slot);
  } finally {
    wasmExports.wh_free(slot);
  }
}

export function wasmChunkedError(id) {
  if (!wasmExports || !id) return { kind: 0, message: "" };
  const slot = alloc(12);
  try {
    wasmExports.wh_chunked_err(id, slot, slot + 4, slot + 8);
    refresh();
    const u32 = new Uint32Array(wasmExports.memory.buffer);
    const base = slot >> 2;
    const ptr = u32[base];
    const len = u32[base + 1];
    const kind = u32[base + 2] | 0;
    let message = "";
    if (ptr && len) {
      refresh();
      message = textDecoder.decode(wasmU8.subarray(ptr, ptr + len));
      wasmExports.wh_free(ptr);
    } else if (ptr) {
      wasmExports.wh_free(ptr);
    }
    return { kind, message };
  } finally {
    wasmExports.wh_free(slot);
  }
}

export function wasmContentLengthStatus(length, available, maxBytes) {
  if (!wasmExports) return 0;
  return wasmExports.wh_content_length_status(Number(length), Number(available), maxBytes >>> 0) | 0;
}

export function bindProtoWebSocket(decoder, id) {
  if (wsRegistry && id) wsRegistry.register(decoder, id);
}

export function wasmWsDecoderCreate(maxMessage) {
  if (!wasmExports) return 0;
  return wasmExports.wh_ws_decoder_create(maxMessage >>> 0) | 0;
}

export function wasmWsFail(id) {
  if (wasmExports && id) wasmExports.wh_ws_decoder_fail(id);
}

const WS_KIND = {
  1: "ping",
  2: "pong",
  3: "close",
  4: "text",
  5: "binary",
  6: "error",
};

export function wasmWsFeed(id, bytes) {
  if (!wasmExports || !id) return null;
  const len = bytes ? bytes.byteLength : 0;
  const ptr = alloc(len || 1);
  if (len) wasmU8.set(bytes, ptr);
  const slot = alloc(8);
  try {
    const rc = wasmExports.wh_ws_feed(id, ptr, len, slot, slot + 4) | 0;
    if (rc < 0) return null;
    const blob = readPtrLen(slot);
    return decodeWsEvents(id, blob, bytes);
  } finally {
    wasmExports.wh_free(ptr);
    wasmExports.wh_free(slot);
  }
}

function decodeWsEvents(id, blob, source) {
  if (!blob || blob.byteLength < 4) return [];
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const count = view.getUint32(0, true);
  const events = [];
  let offset = 4;
  for (let i = 0; i < count && offset + 8 <= blob.byteLength; i += 1) {
    const kind = blob[offset];
    const flags = blob[offset + 1];
    const code = view.getUint16(offset + 2, true);
    const len = view.getUint32(offset + 4, true);
    let payload;
    if (flags & 1) {
      const srcOff = view.getUint32(offset + 8, true);
      payload = source && len ? source.subarray(srcOff, srcOff + len) : EMPTY;
      offset += 12;
    } else {
      payload = blob.subarray(offset + 8, offset + 8 + len);
      offset += 8 + len;
    }
    const name = WS_KIND[kind];
    if (name === "ping" || name === "pong") {
      events.push({ kind: name, payload: payload.byteLength ? payload : EMPTY });
      continue;
    }
    if (name === "binary") {
      events.push({ kind: "binary", data: payload.byteLength ? payload : EMPTY });
      continue;
    }
    if (name === "text") {
      try {
        events.push({ kind: "text", data: payload.byteLength ? fatalDecoder.decode(payload) : "" });
      } catch {
        wasmWsFail(id);
        events.push({ kind: "error", code: 1007, reason: "Invalid UTF-8 in text frame" });
        break;
      }
      continue;
    }
    if (name === "close") {
      let reason = "";
      if (payload.byteLength) {
        try {
          reason = fatalDecoder.decode(payload);
        } catch {
          wasmWsFail(id);
          events.push({ kind: "error", code: 1007, reason: "Invalid UTF-8 in close reason" });
          break;
        }
      }
      events.push({ kind: "close", code, reason });
      continue;
    }
    if (name === "error") {
      events.push({ kind: "error", code, reason: textDecoder.decode(payload) });
      continue;
    }
  }
  return events;
}

export function wasmEncodeWsFrame(opcode, data, fin, masked, maskKey) {
  if (!wasmExports) return null;
  const len = data ? data.byteLength : 0;
  const maskLen = masked ? 4 : 0;
  const ptr = alloc(len + maskLen || 1);
  if (len) wasmU8.set(data, ptr);
  if (maskLen && maskKey) wasmU8.set(maskKey, ptr + len);
  const slot = alloc(8);
  try {
    const rc = wasmExports.wh_ws_encode(
      opcode >>> 0,
      ptr,
      len,
      fin ? 1 : 0,
      masked ? 1 : 0,
      maskLen ? ptr + len : 0,
      slot,
      slot + 4,
    );
    if (rc < 0) return null;
    return readPtrLen(slot);
  } finally {
    wasmExports.wh_free(ptr);
    wasmExports.wh_free(slot);
  }
}
