// Browser-side HTTP/1.1 client over WormholeTunnelStream (http://) and WormholeTlsStream (https://).
// Supports chunked transfer decoding, gzip/deflate decompression, redirect handling,
// browser-side WormholeCookieJar integration, and clean teardown on 1008 byte-limit closes.

import { WormholeCookieJar } from "./cookie-jar.js";
import { WormholeH2Error, WormholeH2Session } from "./h2-client.js";
import { initNetWasm, isNetWasmReady, wasmInflate } from "./net-wasm.js";
import {
  isProtoWasmReady,
  wasmChunkedBody,
  wasmChunkedCreate,
  wasmChunkedEof,
  wasmChunkedError,
  wasmChunkedFeed,
  wasmChunkedFree,
  wasmContentLengthStatus,
} from "./proto-wasm.js";
import { WormholeByteLimitError, WormholeTlsStream } from "./tls.js";

const EMPTY_BYTES = new Uint8Array(0);
const textEncoder = new TextEncoder();
const textDecoderUtf8 = new TextDecoder("utf-8");
const textDecoderLatin1 = new TextDecoder("latin1");

export class WormholeHttpError extends Error {
  constructor(code, message, cause) {
    super(message);
    this.name = "WormholeHttpError";
    this.code = code;
    if (cause !== undefined) {
      this.cause = cause;
    }
  }
}

export class WormholeHeaders {
  constructor(entries = []) {
    this._entries = [];
    this._index = new Map();
    for (const [k, v] of entries) {
      this.append(k, v);
    }
  }

  append(name, value) {
    const key = String(name);
    const val = String(value);
    const lower = key.toLowerCase();
    this._entries.push([key, val]);
    let bucket = this._index.get(lower);
    if (!bucket) {
      bucket = [val];
      this._index.set(lower, bucket);
    } else {
      bucket.push(val);
    }
  }

  get(name) {
    const bucket = this._index.get(String(name).toLowerCase());
    if (!bucket || bucket.length === 0) return null;
    return bucket.length === 1 ? bucket[0] : bucket.join(", ");
  }

  getAll(name) {
    const bucket = this._index.get(String(name).toLowerCase());
    return bucket ? bucket.slice() : [];
  }

  getSetCookie() {
    return this.getAll("set-cookie");
  }

  has(name) {
    return this._index.has(String(name).toLowerCase());
  }

  entries() {
    return this._entries[Symbol.iterator]();
  }

  [Symbol.iterator]() {
    return this.entries();
  }

  toObject() {
    const obj = {};
    for (const [lower, bucket] of this._index) {
      obj[lower] = bucket.length === 1 ? bucket[0] : bucket.join(", ");
    }
    return obj;
  }
}

function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) {
    if (arr) total += arr.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    if (!arr || arr.byteLength === 0) continue;
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

function toBodyBytes(body) {
  if (body === null || body === undefined) return null;
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof body === "string") return textEncoder.encode(body);
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    return textEncoder.encode(body.toString());
  }
  throw new TypeError("Unsupported HTTP request body type.");
}

function normalizeHeaderEntries(headers) {
  if (!headers) return [];
  if (headers instanceof WormholeHeaders) {
    return Array.from(headers.entries());
  }
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return Array.from(headers.entries());
  }
  if (Array.isArray(headers)) {
    return headers.map(([k, v]) => [String(k), String(v)]);
  }
  if (typeof headers === "object") {
    return Object.entries(headers).map(([k, v]) => [String(k), String(v)]);
  }
  return [];
}

export function assertNoCrLf(label, value) {
  if (/[\r\n\0]/.test(value)) {
    throw new WormholeHttpError("INVALID_HEADER", `Invalid control character in ${label}.`);
  }
}

export function formatHostHeader(parsedUrl) {
  const host = parsedUrl.hostname;
  const bare = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const isHttps = parsedUrl.protocol === "https:";
  const defaultPort = isHttps ? "443" : "80";
  if (parsedUrl.port && parsedUrl.port !== defaultPort) {
    return `${bare}:${parsedUrl.port}`;
  }
  return bare;
}

function findSequence(haystack, needle, start = 0) {
  const nLen = needle.length;
  if (nLen === 0) return start;
  const limit = haystack.byteLength - nLen;
  if (start > limit) return -1;
  const first = needle[0];
  if (nLen === 1) {
    return haystack.indexOf(first, start);
  }
  let pos = start;
  while (pos <= limit) {
    const idx = haystack.indexOf(first, pos);
    if (idx === -1 || idx > limit) return -1;
    let matched = true;
    for (let j = 1; j < nLen; j += 1) {
      if (haystack[idx + j] !== needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return idx;
    pos = idx + 1;
  }
  return -1;
}

export const CRLF = new Uint8Array([13, 10]);
export const CRLFCRLF = new Uint8Array([13, 10, 13, 10]);

export async function checkTunnelByteLimit(rawStream) {
  if (!rawStream) return;
  if (rawStream._closedInfo && (rawStream._closedInfo.byteLimitExceeded || rawStream._closedInfo.code === 1008)) {
    throw new WormholeByteLimitError(
      rawStream._closedInfo.reason || "Wormhole tunnel closed due to byte limit (1008).",
      rawStream._closedInfo,
    );
  }
  if (rawStream.state === "closed" && rawStream.closed) {
    const info = await rawStream.closed;
    if (info && (info.byteLimitExceeded || info.code === 1008)) {
      throw new WormholeByteLimitError(
        info.reason || "Wormhole tunnel closed due to byte limit (1008).",
        info,
      );
    }
  }
}

export class BufferedStreamReader {
  constructor(ioStream, rawTunnelStream) {
    this._io = ioStream;
    this._raw = rawTunnelStream;
    this._chunks = [];
    this._head = 0;
    this._offset = 0;
    this._available = 0;
    this._eof = false;
  }

  _compactIfNeeded() {
    if (this._head >= 32 && this._head * 2 >= this._chunks.length) {
      this._chunks = this._chunks.slice(this._head);
      this._head = 0;
    }
  }

  _byteAt(globalOffset) {
    let rem = globalOffset + this._offset;
    for (let i = this._head; i < this._chunks.length; i += 1) {
      const c = this._chunks[i];
      if (rem < c.byteLength) return c[rem];
      rem -= c.byteLength;
    }
    return -1;
  }

  _findInQueue(delimiter, startGlobal) {
    const dLen = delimiter.length;
    if (this._available < startGlobal + dLen) return -1;

    // Fast single-chunk path
    if (this._chunks.length - this._head === 1) {
      const c = this._chunks[this._head];
      const idx = findSequence(c, delimiter, this._offset + startGlobal);
      return idx === -1 ? -1 : idx - this._offset;
    }

    const firstByte = delimiter[0];
    const limitGlobal = this._available - dLen;
    let chunkIdx = this._head;
    let chunkStartGlobal = 0;
    let localOff = this._offset;

    // Skip to chunk containing startGlobal
    while (chunkIdx < this._chunks.length) {
      const c = this._chunks[chunkIdx];
      const cAvail = c.byteLength - localOff;
      if (startGlobal < chunkStartGlobal + cAvail) {
        break;
      }
      chunkStartGlobal += cAvail;
      chunkIdx += 1;
      localOff = 0;
    }

    let searchLocal = localOff + (startGlobal - chunkStartGlobal);
    while (chunkIdx < this._chunks.length && chunkStartGlobal <= limitGlobal) {
      const c = this._chunks[chunkIdx];
      let pos = searchLocal;
      while (pos < c.byteLength) {
        const idx = c.indexOf(firstByte, pos);
        if (idx === -1) break;
        const gIdx = chunkStartGlobal + (idx - localOff);
        if (gIdx > limitGlobal) return -1;

        if (idx + dLen <= c.byteLength) {
          let ok = true;
          for (let j = 1; j < dLen; j += 1) {
            if (c[idx + j] !== delimiter[j]) {
              ok = false;
              break;
            }
          }
          if (ok) return gIdx;
        } else {
          let ok = true;
          for (let j = 1; j < dLen; j += 1) {
            if (this._byteAt(gIdx + j) !== delimiter[j]) {
              ok = false;
              break;
            }
          }
          if (ok) return gIdx;
        }
        pos = idx + 1;
      }
      chunkStartGlobal += c.byteLength - localOff;
      chunkIdx += 1;
      localOff = 0;
      searchLocal = 0;
    }
    return -1;
  }

  _consumeBytes(count, copyToTight = false) {
    if (count === 0) return EMPTY_BYTES;
    if (this._chunks.length - this._head >= 1) {
      const c = this._chunks[this._head];
      const avail = c.byteLength - this._offset;
      if (avail >= count) {
        let out;
        if (this._offset === 0 && count === c.byteLength) {
          out = c;
        } else if (copyToTight && c.byteLength > 4096 && count < c.byteLength) {
          out = c.slice(this._offset, this._offset + count);
        } else {
          out = c.subarray(this._offset, this._offset + count);
        }
        this._offset += count;
        this._available -= count;
        if (this._offset === c.byteLength) {
          this._chunks[this._head] = undefined;
          this._head += 1;
          this._offset = 0;
          this._compactIfNeeded();
        }
        return out;
      }
    }

    const out = new Uint8Array(count);
    let written = 0;
    while (written < count) {
      const c = this._chunks[this._head];
      const avail = c.byteLength - this._offset;
      const take = Math.min(avail, count - written);
      out.set(c.subarray(this._offset, this._offset + take), written);
      written += take;
      this._offset += take;
      this._available -= take;
      if (this._offset === c.byteLength) {
        this._chunks[this._head] = undefined;
        this._head += 1;
        this._offset = 0;
      }
    }
    this._compactIfNeeded();
    return out;
  }

  _skipBytes(count) {
    let rem = count;
    while (rem > 0) {
      const c = this._chunks[this._head];
      const avail = c.byteLength - this._offset;
      if (avail > rem) {
        this._offset += rem;
        this._available -= rem;
        rem = 0;
      } else {
        rem -= avail;
        this._available -= avail;
        this._chunks[this._head] = undefined;
        this._head += 1;
        this._offset = 0;
      }
    }
    this._compactIfNeeded();
  }

  tryReadUntilSync(delimiter, maxBytes, searchFrom = 0) {
    const idx = this._findInQueue(delimiter, searchFrom);
    if (idx !== -1) {
      const result = this._consumeBytes(idx, false);
      this._skipBytes(delimiter.length);
      return result;
    }
    if (this._available > maxBytes) {
      throw new WormholeHttpError("HEADER_TOO_LARGE", `HTTP header block exceeded ${maxBytes} bytes.`);
    }
    return undefined;
  }

  tryReadExactSync(length) {
    if (length === 0) return EMPTY_BYTES;
    if (this._available < length) return undefined;
    return this._consumeBytes(length, true);
  }

  drainRemaining() {
    if (this._available <= 0) return EMPTY_BYTES;
    return this._consumeBytes(this._available, true);
  }

  async _fill() {
    if (this._eof) return false;
    const chunk = await this._io.read();
    if (chunk === null) {
      this._eof = true;
      await checkTunnelByteLimit(this._raw);
      return false;
    }
    if (chunk.byteLength > 0) {
      this._chunks.push(chunk);
      this._available += chunk.byteLength;
    }
    return true;
  }

  async readUntil(delimiter, maxBytes) {
    let searchFrom = 0;
    for (;;) {
      const res = this.tryReadUntilSync(delimiter, maxBytes, searchFrom);
      if (res !== undefined) return res;
      searchFrom = Math.max(0, this._available - delimiter.length + 1);
      const gotMore = await this._fill();
      if (!gotMore) {
        await checkTunnelByteLimit(this._raw);
        return null;
      }
    }
  }

  async readExact(length) {
    if (length === 0) return EMPTY_BYTES;
    const syncRes = this.tryReadExactSync(length);
    if (syncRes !== undefined) return syncRes;

    const chunks = [];
    let remaining = length;
    if (this._available > 0) {
      const take = this._available;
      chunks.push(this._consumeBytes(take, false));
      remaining -= take;
    }
    while (remaining > 0) {
      const chunk = await this._io.read();
      if (chunk === null) {
        await checkTunnelByteLimit(this._raw);
        throw new WormholeHttpError("TRUNCATED_BODY", `Unexpected EOF with ${remaining} bytes remaining.`);
      }
      if (chunk.byteLength === 0) continue;
      if (chunk.byteLength <= remaining) {
        chunks.push(chunk);
        remaining -= chunk.byteLength;
      } else {
        chunks.push(chunk.subarray(0, remaining));
        this._chunks.push(chunk);
        this._offset = remaining;
        this._available = chunk.byteLength - remaining;
        remaining = 0;
      }
    }
    return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
  }

  async readAvailable(maxBytes) {
    if (this._available === 0) {
      const more = await this._fill();
      if (!more || this._available === 0) return null;
    }
    const n = Math.min(this._available, maxBytes > 0 ? maxBytes : this._available);
    return this._consumeBytes(n, true);
  }

  async readToEof(maxBytes) {
    const chunks = [];
    let total = 0;
    if (this._available > 0) {
      if (this._available > maxBytes) {
        throw new WormholeHttpError("BODY_TOO_LARGE", `HTTP response body exceeded ${maxBytes} bytes.`);
      }
      total += this._available;
      chunks.push(this._consumeBytes(this._available, true));
    }
    for (;;) {
      const chunk = await this._io.read();
      if (chunk === null) {
        await checkTunnelByteLimit(this._raw);
        break;
      }
      if (chunk.byteLength === 0) continue;
      total += chunk.byteLength;
      if (total > maxBytes) {
        throw new WormholeHttpError("BODY_TOO_LARGE", `HTTP response body exceeded ${maxBytes} bytes.`);
      }
      chunks.push(chunk);
    }
    if (chunks.length === 0) return EMPTY_BYTES;
    return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
  }
}

export function parseResponseHead(headBytes) {
  const text = textDecoderLatin1.decode(headBytes);
  const lines = text.split("\r\n");
  if (lines.length === 0 || !lines[0]) {
    throw new WormholeHttpError("INVALID_RESPONSE", "Empty HTTP status line.");
  }
  const statusMatch = /^HTTP\/1\.([01])\s+(\d{3})(?:\s+(.*))?$/.exec(lines[0]);
  if (!statusMatch) {
    throw new WormholeHttpError("INVALID_RESPONSE", `Malformed HTTP status line: "${lines[0]}".`);
  }
  const httpMinor = Number(statusMatch[1]);
  const status = Number(statusMatch[2]);
  const statusText = statusMatch[3] || "";
  const headers = new WormholeHeaders();

  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) {
      throw new WormholeHttpError("INVALID_RESPONSE", `Malformed HTTP header line: "${line}".`);
    }
    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    headers.append(name, value);
  }

  return { httpMinor, status, statusText, headers };
}

function unreadBytes(reader, bytes) {
  if (!bytes || bytes.byteLength === 0) return;
  reader._chunks.push(bytes);
  reader._available += bytes.byteLength;
}

const CHUNK_ERROR_CODES = {
  1: "INVALID_CHUNKED",
  2: "HEADER_TOO_LARGE",
  3: "BODY_TOO_LARGE",
  4: "TRUNCATED_BODY",
};

function throwChunkedStatus(status) {
  const code = CHUNK_ERROR_CODES[status.kind] || "INVALID_CHUNKED";
  throw new WormholeHttpError(code, status.message || "Invalid chunked body.");
}

async function readChunkedBodyWasm(reader, maxBytes) {
  const id = wasmChunkedCreate(maxBytes);
  if (!id) return readChunkedBodyJs(reader, maxBytes);
  try {
    const take = (bytes) => {
      const fed = wasmChunkedFeed(id, bytes);
      if (!fed || fed.status < 0) throwChunkedStatus(wasmChunkedError(id));
      if (fed.status === 1) {
        if (fed.consumed < bytes.byteLength) unreadBytes(reader, bytes.subarray(fed.consumed));
        return wasmChunkedBody(id);
      }
      return null;
    };
    if (reader._available > 0) {
      const buffered = reader._consumeBytes(reader._available, false);
      const body = take(buffered);
      if (body) return body;
    }
    for (;;) {
      const chunk = await reader._io.read();
      if (chunk === null) {
        await checkTunnelByteLimit(reader._raw);
        const status = wasmChunkedEof(id);
        if (status === 1) return wasmChunkedBody(id);
        throwChunkedStatus(wasmChunkedError(id));
      }
      if (!chunk || chunk.byteLength === 0) continue;
      const body = take(chunk);
      if (body) return body;
    }
  } finally {
    wasmChunkedFree(id);
  }
}

async function readOneChunk(reader, state, maxBytes) {
  if (state.done) return null;
  let sizeLineBytes = reader.tryReadUntilSync(CRLF, 8192);
  if (sizeLineBytes === undefined) sizeLineBytes = await reader.readUntil(CRLF, 8192);
  if (sizeLineBytes === null) {
    throw new WormholeHttpError("INVALID_CHUNKED", "Unexpected EOF reading chunk size.");
  }
  const sizeLine = textDecoderLatin1.decode(sizeLineBytes).trim();
  const semi = sizeLine.indexOf(";");
  const hexPart = (semi === -1 ? sizeLine : sizeLine.slice(0, semi)).trim();
  if (!/^[0-9a-fA-F]+$/.test(hexPart)) {
    throw new WormholeHttpError("INVALID_CHUNKED", `Invalid chunk size: "${sizeLine}".`);
  }
  const chunkSize = parseInt(hexPart, 16);
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) {
    throw new WormholeHttpError("INVALID_CHUNKED", "Chunk size overflow.");
  }
  if (chunkSize === 0) {
    for (;;) {
      let trailerLine = reader.tryReadUntilSync(CRLF, 8192);
      if (trailerLine === undefined) trailerLine = await reader.readUntil(CRLF, 8192);
      if (trailerLine === null || trailerLine.byteLength === 0) break;
    }
    state.done = true;
    return null;
  }
  if (state.total + chunkSize > maxBytes) {
    throw new WormholeHttpError("BODY_TOO_LARGE", `Chunked HTTP response exceeded ${maxBytes} bytes.`);
  }
  let data = reader.tryReadExactSync(chunkSize);
  if (data === undefined) data = await reader.readExact(chunkSize);
  let term = reader.tryReadExactSync(2);
  if (term === undefined) term = await reader.readExact(2);
  if (term[0] !== 13 || term[1] !== 10) {
    throw new WormholeHttpError("INVALID_CHUNKED", "Missing CRLF after chunk payload.");
  }
  state.total += chunkSize;
  return data;
}

function encodingTokens(contentEncodingHeader) {
  if (!contentEncodingHeader) return [];
  return String(contentEncodingHeader)
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s && s !== "identity");
}

function canStreamDecode(contentEncodingHeader) {
  const encs = encodingTokens(contentEncodingHeader);
  return encs.length === 0 || (encs.length === 1 && (encs[0] === "gzip" || encs[0] === "x-gzip" || encs[0] === "deflate"));
}

function decodeByteStream(rawStream, contentEncodingHeader, maxBytes) {
  const encs = encodingTokens(contentEncodingHeader);
  let current = rawStream;
  if (encs.length === 1 && typeof DecompressionStream === "function") {
    current = rawStream.pipeThrough(new DecompressionStream(encs[0] === "deflate" ? "deflate" : "gzip"));
  }
  let total = 0;
  return current.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        total += chunk.byteLength;
        if (total > maxBytes) {
          controller.error(
            new WormholeHttpError("BODY_TOO_LARGE", `Decompressed response exceeded ${maxBytes} bytes.`),
          );
          return;
        }
        controller.enqueue(chunk);
      },
    }),
  );
}

async function readChunkedBody(reader, maxBytes) {
  if (isProtoWasmReady()) return readChunkedBodyWasm(reader, maxBytes);
  return readChunkedBodyJs(reader, maxBytes);
}

async function readChunkedBodyJs(reader, maxBytes) {
  const chunks = [];
  let total = 0;

  for (;;) {
    let sizeLineBytes = reader.tryReadUntilSync(CRLF, 8192);
    if (sizeLineBytes === undefined) {
      sizeLineBytes = await reader.readUntil(CRLF, 8192);
    }
    if (sizeLineBytes === null) {
      throw new WormholeHttpError("INVALID_CHUNKED", "Unexpected EOF reading chunk size.");
    }
    const sizeLine = textDecoderLatin1.decode(sizeLineBytes).trim();
    const semi = sizeLine.indexOf(";");
    const hexPart = (semi === -1 ? sizeLine : sizeLine.slice(0, semi)).trim();
    if (!/^[0-9a-fA-F]+$/.test(hexPart)) {
      throw new WormholeHttpError("INVALID_CHUNKED", `Invalid chunk size: "${sizeLine}".`);
    }
    const chunkSize = parseInt(hexPart, 16);
    if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) {
      throw new WormholeHttpError("INVALID_CHUNKED", "Chunk size overflow.");
    }
    if (chunkSize === 0) {
      // Read optional trailer headers until empty line.
      for (;;) {
        let trailerLine = reader.tryReadUntilSync(CRLF, 8192);
        if (trailerLine === undefined) {
          trailerLine = await reader.readUntil(CRLF, 8192);
        }
        if (trailerLine === null || trailerLine.byteLength === 0) {
          break;
        }
      }
      break;
    }
    if (total + chunkSize > maxBytes) {
      throw new WormholeHttpError("BODY_TOO_LARGE", `Chunked HTTP response exceeded ${maxBytes} bytes.`);
    }
    let data = reader.tryReadExactSync(chunkSize);
    if (data === undefined) {
      data = await reader.readExact(chunkSize);
    }
    let term = reader.tryReadExactSync(2);
    if (term === undefined) {
      term = await reader.readExact(2);
    }
    if (term[0] !== 13 || term[1] !== 10) {
      throw new WormholeHttpError("INVALID_CHUNKED", "Missing CRLF after chunk payload.");
    }
    chunks.push(data);
    total += chunkSize;
  }

  if (chunks.length === 0) return EMPTY_BYTES;
  return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
}

async function decompressSingle(bytes, format, maxBytes) {
  if (typeof DecompressionStream === "undefined") {
    throw new WormholeHttpError(
      "DECOMPRESSION_UNAVAILABLE",
      `DecompressionStream is required to decode "${format}" responses.`,
    );
  }
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = writer.write(bytes).then(() => writer.close());
  const chunks = [];
  let total = 0;

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new WormholeHttpError("BODY_TOO_LARGE", `Decompressed response exceeded ${maxBytes} bytes.`);
        }
        chunks.push(value);
      }
    }
    await writePromise;
  } catch (err) {
    writePromise.catch(() => {});
    throw err;
  }

  return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
}

export async function decodeContentEncoding(rawBytes, contentEncodingHeader, maxBytes = 16 * 1024 * 1024) {
  if (!rawBytes || rawBytes.byteLength === 0 || !contentEncodingHeader) {
    return rawBytes;
  }
  const encodings = String(contentEncodingHeader)
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s && s !== "identity");

  if (encodings.length === 0) return rawBytes;

  if (!isNetWasmReady()) {
    await initNetWasm();
  }
  const useWasm = isNetWasmReady();

  let current = rawBytes;
  for (let i = encodings.length - 1; i >= 0; i -= 1) {
    const enc = encodings[i];
    if (enc === "gzip" || enc === "x-gzip") {
      if (useWasm) {
        const res = wasmInflate("gzip", current, maxBytes);
        if (res) {
          if (res.ok) {
            current = res.data;
            continue;
          }
          if (res.tooBig) {
            throw new WormholeHttpError("BODY_TOO_LARGE", `Decompressed response exceeded ${maxBytes} bytes.`);
          }
          throw new WormholeHttpError("DECOMPRESSION_ERROR", "Corrupt gzip response stream.");
        }
      }
      current = await decompressSingle(current, "gzip", maxBytes);
    } else if (enc === "deflate") {
      if (useWasm) {
        const res = wasmInflate("deflate", current, maxBytes);
        if (res) {
          if (res.ok) {
            current = res.data;
            continue;
          }
          if (res.tooBig) {
            throw new WormholeHttpError("BODY_TOO_LARGE", `Decompressed response exceeded ${maxBytes} bytes.`);
          }
          throw new WormholeHttpError("DECOMPRESSION_ERROR", "Corrupt deflate response stream.");
        }
      }
      try {
        current = await decompressSingle(current, "deflate", maxBytes);
      } catch (err) {
        if (err instanceof WormholeHttpError && err.code === "BODY_TOO_LARGE") throw err;
        current = await decompressSingle(current, "deflate-raw", maxBytes);
      }
    } else {
      throw new WormholeHttpError("UNSUPPORTED_ENCODING", `Unsupported Content-Encoding "${enc}".`);
    }
  }
  return current;
}

function parseCharsetFromContentType(contentType) {
  if (!contentType) return "utf-8";
  const m = /;\s*charset\s*=\s*"?([^";\s]+)"?/i.exec(contentType);
  return m ? m[1].toLowerCase() : "utf-8";
}

function buildRequestBytes({ method, parsedUrl, headersList, bodyBytes, cookieHeader, userAgent, keepAlive }) {
  const upperMethod = String(method || "GET").toUpperCase();
  assertNoCrLf("HTTP method", upperMethod);

  const requestTarget = (parsedUrl.pathname || "/") + (parsedUrl.search || "");
  assertNoCrLf("request target", requestTarget);

  const hasHeader = (targetLower) =>
    headersList.some(([k]) => k.toLowerCase() === targetLower);

  const finalHeaders = [];
  if (!hasHeader("host")) {
    finalHeaders.push(["Host", formatHostHeader(parsedUrl)]);
  }
  if (!hasHeader("user-agent") && userAgent) {
    finalHeaders.push(["User-Agent", userAgent]);
  }
  if (!hasHeader("accept")) {
    finalHeaders.push(["Accept", "*/*"]);
  }
  if (!hasHeader("accept-encoding")) {
    finalHeaders.push(["Accept-Encoding", "gzip, deflate"]);
  }

  let explicitCookies = [];
  for (const [k, v] of headersList) {
    const lower = k.toLowerCase();
    if (lower === "connection" || lower === "content-length") continue;
    if (lower === "cookie") {
      explicitCookies.push(v);
      continue;
    }
    assertNoCrLf(`header "${k}"`, k);
    assertNoCrLf(`header "${k}" value`, v);
    finalHeaders.push([k, v]);
  }

  const combinedCookies = [];
  if (cookieHeader) combinedCookies.push(cookieHeader);
  for (const c of explicitCookies) {
    if (c) combinedCookies.push(c);
  }
  if (combinedCookies.length > 0) {
    const joined = combinedCookies.join("; ");
    assertNoCrLf("Cookie header", joined);
    finalHeaders.push(["Cookie", joined]);
  }

  if (bodyBytes !== null) {
    finalHeaders.push(["Content-Length", String(bodyBytes.byteLength)]);
  } else if (upperMethod === "POST" || upperMethod === "PUT" || upperMethod === "PATCH") {
    finalHeaders.push(["Content-Length", "0"]);
  }
  finalHeaders.push(["Connection", keepAlive ? "keep-alive" : "close"]);

  let head = `${upperMethod} ${requestTarget} HTTP/1.1\r\n`;
  for (const [k, v] of finalHeaders) {
    head += `${k}: ${v}\r\n`;
  }
  head += "\r\n";

  const headBytes = textEncoder.encode(head);
  return bodyBytes !== null ? concatBytes(headBytes, bodyBytes) : headBytes;
}

const TRUSTED_CERTS_IDS = new WeakMap();
let nextTrustedCertsId = 1;

function trustedCertsKey(tc) {
  if (!tc) return "0";
  if (typeof tc === "string") return `s:${tc.length}:${tc.slice(0, 64)}`;
  if (typeof tc === "object") {
    let id = TRUSTED_CERTS_IDS.get(tc);
    if (!id) {
      id = nextTrustedCertsId++;
      TRUSTED_CERTS_IDS.set(tc, id);
    }
    return `o:${id}`;
  }
  return String(tc);
}

function responseAllowsKeepAlive(parsedHead) {
  const connValues = parsedHead.headers.getAll("connection");
  let hasClose = false;
  let hasKeepAlive = false;
  for (const val of connValues) {
    const tokens = val.split(",");
    for (const tok of tokens) {
      const t = tok.trim().toLowerCase();
      if (t === "close") hasClose = true;
      else if (t === "keep-alive") hasKeepAlive = true;
    }
  }
  if (hasClose) return false;
  if (parsedHead.httpMinor === 0) return hasKeepAlive;
  return true;
}

export async function closeStreamPair(tlsStream, rawStream) {
  if (tlsStream) {
    await tlsStream.close(1000, "http-done").catch(() => {});
  }
  if (rawStream) {
    try {
      rawStream.close(1000, "http-done");
    } catch {
      // Ignore close error.
    }
    if (rawStream.closed && rawStream.state !== "closed") {
      await Promise.race([
        rawStream.closed.catch(() => {}),
        new Promise((resolve) => {
          const t = setTimeout(resolve, 250);
          if (t && typeof t.unref === "function") t.unref();
        }),
      ]);
    }
  }
}

export class WormholeHttpClient {
  constructor(options = {}) {
    if (!options.transport || typeof options.transport.openStream !== "function") {
      throw new TypeError("WormholeHttpClient requires a transport with openStream().");
    }
    this.transport = options.transport;
    this.cookieJar = options.cookieJar || new WormholeCookieJar({ now: options.now });
    this._trustedCerts =
      options.trustedCerts !== undefined
        ? options.trustedCerts
        : options.trustAnchors !== undefined
          ? options.trustAnchors
          : options.ca !== undefined
            ? options.ca
            : null;
    this._rejectUnauthorized = options.rejectUnauthorized !== false;
    this._tlsOptions = options.tlsOptions || {};
    this._maxRedirects = Number.isInteger(options.maxRedirects) ? options.maxRedirects : 10;
    this._maxBodyBytes = Number.isInteger(options.maxBodyBytes) ? options.maxBodyBytes : 16 * 1024 * 1024;
    this._maxHeaderBytes = Number.isInteger(options.maxHeaderBytes) ? options.maxHeaderBytes : 64 * 1024;
    this._userAgent =
      options.userAgent !== undefined ? options.userAgent : "Mozilla/5.0 (compatible; Wormhole/2.0)";
    this._now = typeof options.now === "function" ? options.now : () => Date.now();
    this._tlsSessionCache = new Map();
    this._keepAlive = options.keepAlive !== false;
    this._http2 = options.http2 !== false;
    this._maxPoolPerOrigin =
      Number.isInteger(options.maxPoolPerOrigin) && options.maxPoolPerOrigin > 0
        ? options.maxPoolPerOrigin
        : 4;
    this._maxPoolTotal =
      Number.isInteger(options.maxPoolTotal) && options.maxPoolTotal > 0 ? options.maxPoolTotal : 16;
    this._keepAliveTimeoutMs =
      Number.isInteger(options.keepAliveTimeoutMs) && options.keepAliveTimeoutMs >= 0
        ? options.keepAliveTimeoutMs
        : 30000;
    this._pool = new Map(); // poolKey -> Array<entry>
    this._totalPooled = 0;
    this._h2ByKey = new Map();
    this._alpnByKey = new Map();
    this._connectFlight = new Map();
    this._h1Active = new Map();
    this._h1Waiters = new Map();
  }

  async _takeH1(key) {
    const max = this._maxPoolPerOrigin;
    while ((this._h1Active.get(key) || 0) >= max) {
      await new Promise((resolve) => {
        let waiters = this._h1Waiters.get(key);
        if (!waiters) {
          waiters = [];
          this._h1Waiters.set(key, waiters);
        }
        waiters.push(resolve);
      });
    }
    this._h1Active.set(key, (this._h1Active.get(key) || 0) + 1);
  }

  _releaseH1(key) {
    const next = (this._h1Active.get(key) || 1) - 1;
    if (next <= 0) this._h1Active.delete(key);
    else this._h1Active.set(key, next);
    const waiters = this._h1Waiters.get(key);
    if (waiters && waiters.length > 0) {
      const wake = waiters.shift();
      if (waiters.length === 0) this._h1Waiters.delete(key);
      wake();
    }
  }

  _prunePool(nowMs = this._now()) {
    if (this._totalPooled === 0) return;
    for (const [key, list] of this._pool) {
      let writeIdx = 0;
      for (let i = 0; i < list.length; i += 1) {
        const entry = list[i];
        const alive =
          nowMs < entry.expiresAt &&
          entry.rawStream.state === "open" &&
          (!entry.tlsStream || (entry.tlsStream.state === "open" && !entry.tlsStream._eof));
        if (alive) {
          list[writeIdx++] = entry;
        } else {
          this._totalPooled -= 1;
          closeStreamPair(entry.tlsStream, entry.rawStream).catch(() => {});
        }
      }
      if (writeIdx === 0) {
        this._pool.delete(key);
      } else if (writeIdx < list.length) {
        list.length = writeIdx;
      }
    }
  }

  _acquirePooled(poolKey) {
    const nowMs = this._now();
    this._prunePool(nowMs);
    const list = this._pool.get(poolKey);
    if (!list || list.length === 0) return null;
    while (list.length > 0) {
      const entry = list.pop();
      this._totalPooled -= 1;
      if (list.length === 0) this._pool.delete(poolKey);
      if (
        nowMs < entry.expiresAt &&
        entry.rawStream.state === "open" &&
        (!entry.tlsStream || (entry.tlsStream.state === "open" && !entry.tlsStream._eof))
      ) {
        return entry;
      }
      closeStreamPair(entry.tlsStream, entry.rawStream).catch(() => {});
    }
    return null;
  }

  _releasePooled(poolKey, entry) {
    const nowMs = this._now();
    this._prunePool(nowMs);
    if (
      this._keepAliveTimeoutMs <= 0 ||
      entry.rawStream.state !== "open" ||
      (entry.tlsStream && (entry.tlsStream.state !== "open" || entry.tlsStream._eof))
    ) {
      closeStreamPair(entry.tlsStream, entry.rawStream).catch(() => {});
      return;
    }

    let list = this._pool.get(poolKey);
    if (list && list.length >= this._maxPoolPerOrigin) {
      const evicted = list.shift();
      this._totalPooled -= 1;
      closeStreamPair(evicted.tlsStream, evicted.rawStream).catch(() => {});
    }
    if (this._totalPooled >= this._maxPoolTotal) {
      // Evict oldest idle connection across all origins.
      let oldestKey = null;
      let oldestList = null;
      let oldestTime = Infinity;
      for (const [k, l] of this._pool) {
        if (l.length > 0 && l[0].lastUsedAt < oldestTime) {
          oldestTime = l[0].lastUsedAt;
          oldestKey = k;
          oldestList = l;
        }
      }
      if (oldestList) {
        const evicted = oldestList.shift();
        this._totalPooled -= 1;
        if (oldestList.length === 0) this._pool.delete(oldestKey);
        closeStreamPair(evicted.tlsStream, evicted.rawStream).catch(() => {});
      }
    }

    if (!list) {
      list = [];
      this._pool.set(poolKey, list);
    }
    entry.lastUsedAt = nowMs;
    entry.expiresAt = nowMs + this._keepAliveTimeoutMs;
    list.push(entry);
    this._totalPooled += 1;
  }

  async close() {
    const closers = [];
    for (const session of this._h2ByKey.values()) {
      try {
        session.close();
      } catch {
        // Ignore.
      }
    }
    this._h2ByKey.clear();
    for (const list of this._pool.values()) {
      for (const entry of list) {
        closers.push(closeStreamPair(entry.tlsStream, entry.rawStream));
      }
    }
    this._pool.clear();
    this._totalPooled = 0;
    await Promise.all(closers);
  }

  _requestAlpn(tlsOptions) {
    if (tlsOptions && tlsOptions.alpnProtocols !== undefined) return tlsOptions.alpnProtocols;
    if (this._tlsOptions && this._tlsOptions.alpnProtocols !== undefined) return this._tlsOptions.alpnProtocols;
    return undefined;
  }

  async _openTls(host, port, tlsOptions, alpnProtocols, effTrustedCerts, effRejectUnauthorized) {
    const rawStream = await this.transport.openStream({ host, port });
    let tlsStream = null;
    try {
      tlsStream = new WormholeTlsStream(rawStream, {
        sessionCache: this._tlsSessionCache,
        ...this._tlsOptions,
        ...tlsOptions,
        alpnProtocols,
        host,
        port,
        trustedCerts: effTrustedCerts,
        rejectUnauthorized: effRejectUnauthorized,
        now: (tlsOptions && tlsOptions.now) || this._now(),
      });
      await tlsStream.ready;
      return { rawStream, tlsStream };
    } catch (err) {
      if (tlsStream) {
        await tlsStream.close(1000, "tls-failed").catch(() => {});
      }
      try {
        rawStream.close(1000, "tls-failed");
      } catch {
        // Ignore.
      }
      if (rawStream.closed) {
        await Promise.race([
          rawStream.closed.catch(() => {}),
          new Promise((resolve) => {
            const timer = setTimeout(resolve, 250);
            if (typeof timer.unref === "function") timer.unref();
          }),
        ]);
      }
      throw err;
    }
  }

  async _acquireHttps(poolKey, host, port, tlsOptions, effTrustedCerts, effRejectUnauthorized) {
    const known = this._alpnByKey.get(poolKey);
    if (known === "h2") {
      const session = this._h2ByKey.get(poolKey);
      if (session && session.open && session.accepting) return { h2: session };
      this._h2ByKey.delete(poolKey);
    }
    if (known === "h1") {
      await this._takeH1(poolKey);
      try {
        const pooled = this._acquirePooled(poolKey);
        if (pooled) return { rawStream: pooled.rawStream, tlsStream: pooled.tlsStream, reused: true, h1Slot: true };
        const opened = await this._openTls(host, port, tlsOptions, ["http/1.1"], effTrustedCerts, effRejectUnauthorized);
        return { ...opened, reused: false, h1Slot: true };
      } catch (err) {
        this._releaseH1(poolKey);
        throw err;
      }
    }

    let flight = this._connectFlight.get(poolKey);
    const leader = !flight;
    if (!flight) {
      flight = this._openTls(host, port, tlsOptions, ["h2", "http/1.1"], effTrustedCerts, effRejectUnauthorized);
      this._connectFlight.set(poolKey, flight);
    }
    let opened;
    try {
      opened = await flight;
    } finally {
      if (leader) this._connectFlight.delete(poolKey);
    }
    if (opened.tlsStream.alpnProtocol === "h2") {
      if (leader) {
        const authority = formatHostHeader({ protocol: "https:", hostname: host, port: String(port === 443 ? "" : port) });
        const session = new WormholeH2Session(opened.tlsStream, { authority });
        this._h2ByKey.set(poolKey, session);
        this._alpnByKey.set(poolKey, "h2");
        return { h2: session };
      }
      const session = this._h2ByKey.get(poolKey);
      if (session && session.open && session.accepting) return { h2: session };
    }
    this._alpnByKey.set(poolKey, "h1");
    await this._takeH1(poolKey);
    if (leader) return { rawStream: opened.rawStream, tlsStream: opened.tlsStream, reused: false, h1Slot: true };
    try {
      const pooled = this._acquirePooled(poolKey);
      if (pooled) return { rawStream: pooled.rawStream, tlsStream: pooled.tlsStream, reused: true, h1Slot: true };
      const extra = await this._openTls(host, port, tlsOptions, ["http/1.1"], effTrustedCerts, effRejectUnauthorized);
      return { ...extra, reused: false, h1Slot: true };
    } catch (err) {
      this._releaseH1(poolKey);
      throw err;
    }
  }

  async _exchangeOnH2(session, parsedUrl, { method, headersList, bodyBytes, maxBodyBytes, useCookies, stream }) {
    const cookieHeader = useCookies ? this.cookieJar.getCookieHeader(parsedUrl, { nowMs: this._now() }) : "";
    const upperMethod = String(method || "GET").toUpperCase();
    const hasHeader = (name) => headersList.some(([k]) => k.toLowerCase() === name);
    const h2Headers = [];
    if (!hasHeader("user-agent") && this._userAgent) h2Headers.push(["user-agent", this._userAgent]);
    if (!hasHeader("accept")) h2Headers.push(["accept", "*/*"]);
    if (!hasHeader("accept-encoding")) h2Headers.push(["accept-encoding", "gzip, deflate"]);
    const explicitCookies = [];
    for (const [k, v] of headersList) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "connection" || lower === "content-length" || lower === "keep-alive") continue;
      if (lower === "cookie") {
        explicitCookies.push(v);
        continue;
      }
      h2Headers.push([k, v]);
    }
    const cookies = [];
    if (cookieHeader) cookies.push(cookieHeader);
    for (const c of explicitCookies) if (c) cookies.push(c);
    if (cookies.length > 0) h2Headers.push(["cookie", cookies.join("; ")]);
    if (
      (bodyBytes && bodyBytes.byteLength > 0) ||
      upperMethod === "POST" ||
      upperMethod === "PUT" ||
      upperMethod === "PATCH"
    ) {
      h2Headers.push(["content-length", String(bodyBytes ? bodyBytes.byteLength : 0)]);
    }
    const body = bodyBytes && bodyBytes.byteLength > 0 ? bodyBytes : null;
    const h2Path = (parsedUrl.pathname || "/") + (parsedUrl.search || "");
    if (stream) {
      const opened = await session.request({
        method: upperMethod,
        scheme: parsedUrl.protocol.replace(":", ""),
        authority: formatHostHeader(parsedUrl),
        path: h2Path,
        headers: h2Headers,
        body,
        maxBodyBytes,
        stream: true,
      });
      const headers = new WormholeHeaders(opened.headers.filter(([name]) => !name.startsWith(":")));
      if (useCookies) {
        const setCookies = headers.getSetCookie();
        if (setCookies.length > 0) this.cookieJar.setCookies(parsedUrl, setCookies, this._now());
      }
      const contentEncoding = headers.get("content-encoding");
      if (!canStreamDecode(contentEncoding)) {
        const reader = opened.body.getReader();
        const parts = [];
        let rawLen = 0;
        for (;;) {
          const next = await reader.read();
          if (next.done) break;
          rawLen += next.value.byteLength;
          if (rawLen > maxBodyBytes) {
            throw new WormholeHttpError("BODY_TOO_LARGE", `HTTP response body exceeded ${maxBodyBytes} bytes.`);
          }
          parts.push(next.value);
        }
        const rawBody = parts.length === 0 ? EMPTY_BYTES : parts.length === 1 ? parts[0] : concatBytes(...parts);
        const decoded = upperMethod === "HEAD" ? rawBody : await decodeContentEncoding(rawBody, contentEncoding, maxBodyBytes);
        return {
          streamed: false,
          status: opened.status,
          statusText: "",
          headers,
          body: decoded,
          rawBody,
          tls: {
            version: session.io.version || null,
            cipherSuite: session.io.cipherSuite || null,
            alpnProtocol: "h2",
            peerCertificate: session.io.peerCertificate || null,
          },
          bytesSent: 0,
          bytesReceived: rawBody.byteLength,
          framed: true,
        };
      }
      const decodedBody = decodeByteStream(opened.body, contentEncoding, maxBodyBytes);
      return {
        streamed: true,
        status: opened.status,
        statusText: "",
        headers,
        body: decodedBody,
        rawBody: EMPTY_BYTES,
        tls: {
          version: session.io.version || null,
          cipherSuite: session.io.cipherSuite || null,
          alpnProtocol: "h2",
          peerCertificate: session.io.peerCertificate || null,
        },
        bytesSent: 0,
        bytesReceived: 0,
        framed: true,
      };
    }
    let result;
    try {
      result = await session.request({
        method: upperMethod,
        scheme: parsedUrl.protocol.replace(":", ""),
        authority: formatHostHeader(parsedUrl),
        path: h2Path,
        headers: h2Headers,
        body,
        maxBodyBytes,
      });
    } catch (err) {
      if (err instanceof WormholeH2Error) {
        throw new WormholeHttpError("HTTP2_ERROR", err.message, err);
      }
      throw err;
    }
    const headers = new WormholeHeaders(result.headers.filter(([name]) => !name.startsWith(":")));
    if (useCookies) {
      const setCookies = headers.getSetCookie();
      if (setCookies.length > 0) this.cookieJar.setCookies(parsedUrl, setCookies, this._now());
    }
    const rawBody = result.body || EMPTY_BYTES;
    const contentEncoding = headers.get("content-encoding");
    const decoded = upperMethod === "HEAD" ? rawBody : await decodeContentEncoding(rawBody, contentEncoding, maxBodyBytes);
    return {
      status: result.status,
      statusText: "",
      headers,
      body: decoded,
      rawBody,
      tls: {
        version: session.io.version || null,
        cipherSuite: session.io.cipherSuite || null,
        alpnProtocol: "h2",
        peerCertificate: session.io.peerCertificate || null,
      },
      bytesSent: 0,
      bytesReceived: rawBody.byteLength,
      framed: true,
    };
  }

  async _executeSingleHop(parsedUrl, { method, headersList, bodyBytes, maxBodyBytes, tlsOptions, useCookies, keepAlive, stream }) {
    const isHttps = parsedUrl.protocol === "https:";
    const host = parsedUrl.hostname.startsWith("[") && parsedUrl.hostname.endsWith("]")
      ? parsedUrl.hostname.slice(1, -1)
      : parsedUrl.hostname;
    const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;

    const effTrustedCerts =
      tlsOptions && tlsOptions.trustedCerts !== undefined
        ? tlsOptions.trustedCerts
        : tlsOptions && tlsOptions.trustAnchors !== undefined
          ? tlsOptions.trustAnchors
          : tlsOptions && tlsOptions.ca !== undefined
            ? tlsOptions.ca
            : this._trustedCerts;
    const effRejectUnauthorized =
      tlsOptions && tlsOptions.rejectUnauthorized !== undefined
        ? tlsOptions.rejectUnauthorized
        : this._rejectUnauthorized;
    const sniOverride = (tlsOptions && (tlsOptions.servername || tlsOptions.host)) || "";
    const poolKey = keepAlive
      ? `${isHttps ? "https" : "http"}://${host}:${port}|${effRejectUnauthorized ? "1" : "0"}|${sniOverride}|${trustedCertsKey(effTrustedCerts)}`
      : null;

    const requestedAlpn = this._requestAlpn(tlsOptions);
    const allowH2 =
      isHttps &&
      Boolean(poolKey) &&
      this._http2 &&
      (requestedAlpn === undefined ||
        (Array.isArray(requestedAlpn) && requestedAlpn.includes("h2")));

    for (let attempt = 0; attempt < 2; attempt += 1) {
      let reused = false;
      let rawStream = null;
      let tlsStream = null;
      let keepConn = false;
      let h1Slot = false;
      let handedOff = false;
      if (allowH2) {
        const acquired = await this._acquireHttps(
          poolKey,
          host,
          port,
          tlsOptions,
          effTrustedCerts,
          effRejectUnauthorized,
        );
        if (acquired.h2) {
          try {
            return await this._exchangeOnH2(acquired.h2, parsedUrl, {
              method,
              headersList,
              bodyBytes,
              maxBodyBytes,
              useCookies,
              stream,
            });
          } catch (err) {
            if (attempt === 0 && !(err instanceof WormholeByteLimitError)) {
              try {
                acquired.h2.close();
              } catch {
                // Ignore.
              }
              if (this._h2ByKey.get(poolKey) === acquired.h2) this._h2ByKey.delete(poolKey);
              continue;
            }
            throw err;
          }
        }
        rawStream = acquired.rawStream;
        tlsStream = acquired.tlsStream;
        reused = Boolean(acquired.reused);
        h1Slot = Boolean(acquired.h1Slot);
      } else {
        if (poolKey) {
          await this._takeH1(poolKey);
          h1Slot = true;
        }
        const pooled = poolKey ? this._acquirePooled(poolKey) : null;
        reused = pooled !== null;
        rawStream = pooled ? pooled.rawStream : null;
        tlsStream = pooled ? pooled.tlsStream : null;
      }

      try {
        if (!rawStream) {
          rawStream = await this.transport.openStream({ host, port });
        }
        const startSent = rawStream.bytesSent || 0;
        const startReceived = rawStream.bytesReceived || 0;

        let ioStream = rawStream;
        if (isHttps) {
          if (!tlsStream) {
            tlsStream = new WormholeTlsStream(rawStream, {
              sessionCache: this._tlsSessionCache,
              ...this._tlsOptions,
              ...tlsOptions,
              host,
              port,
              trustedCerts: effTrustedCerts,
              rejectUnauthorized: effRejectUnauthorized,
              now: (tlsOptions && tlsOptions.now) || this._now(),
            });
            await tlsStream.ready;
          }
          ioStream = tlsStream;
        }

        const cookieHeader = useCookies ? this.cookieJar.getCookieHeader(parsedUrl, { nowMs: this._now() }) : "";
        const reqBytes = buildRequestBytes({
          method,
          parsedUrl,
          headersList,
          bodyBytes,
          cookieHeader,
          userAgent: this._userAgent,
          keepAlive,
        });

        await ioStream.send(reqBytes);

        const reader = new BufferedStreamReader(ioStream, rawStream);
        let parsedHead;
        for (;;) {
          const headBytes = await reader.readUntil(CRLFCRLF, this._maxHeaderBytes);
          if (headBytes === null) {
            throw new WormholeHttpError("UNEXPECTED_EOF", "Connection closed before HTTP response headers completed.");
          }
          parsedHead = parseResponseHead(headBytes);
          // Skip interim 1xx informational responses (e.g. 100 Continue, 103 Early Hints).
          if (parsedHead.status >= 100 && parsedHead.status < 200 && parsedHead.status !== 101) {
            continue;
          }
          break;
        }

        if (useCookies) {
          const setCookies = parsedHead.headers.getSetCookie();
          if (setCookies.length > 0) {
            this.cookieJar.setCookies(parsedUrl, setCookies, this._now());
          }
        }

        const upperMethod = String(method || "GET").toUpperCase();
        const contentEncodingEarly = parsedHead.headers.get("content-encoding");
        const emptyStatus =
          upperMethod === "HEAD" ||
          parsedHead.status === 204 ||
          parsedHead.status === 304 ||
          (parsedHead.status >= 100 && parsedHead.status < 200);
        if (stream && !emptyStatus && canStreamDecode(contentEncodingEarly)) {
          const teValues = parsedHead.headers.getAll("transfer-encoding");
          const teTokens = teValues
            .flatMap((v) => v.split(","))
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const isChunked = teTokens.length > 0 && teTokens[teTokens.length - 1] === "chunked";
          let contentLength = null;
          if (!isChunked) {
            const clValues = parsedHead.headers.getAll("content-length");
            if (clValues.length > 0) {
              const parsedLens = clValues.flatMap((v) => v.split(",")).map((s) => s.trim()).filter(Boolean);
              if (new Set(parsedLens).size !== 1 || !/^\d+$/.test(parsedLens[0])) {
                throw new WormholeHttpError("INVALID_CONTENT_LENGTH", "Invalid or conflicting Content-Length headers.");
              }
              contentLength = Number(parsedLens[0]);
              if (contentLength > maxBodyBytes) {
                throw new WormholeHttpError("BODY_TOO_LARGE", `Content-Length ${contentLength} exceeds ${maxBodyBytes} bytes.`);
              }
            }
          }
          handedOff = true;
          const chunkState = { total: 0, done: false };
          let finished = false;
          const finish = (err) => {
            if (finished) return;
            finished = true;
            if (!err && keepAlive && poolKey && (isChunked || contentLength !== null) && reader._available === 0 &&
                responseAllowsKeepAlive(parsedHead) && rawStream.state === "open" &&
                (!tlsStream || (tlsStream.state === "open" && !tlsStream._eof))) {
              this._releasePooled(poolKey, { rawStream, tlsStream, lastUsedAt: 0, expiresAt: 0 });
            } else {
              closeStreamPair(tlsStream, rawStream).catch(() => {});
            }
            if (h1Slot && poolKey) this._releaseH1(poolKey);
          };
          const rawBodyStream = new ReadableStream({
            async pull(controller) {
              try {
                let chunk = null;
                if (isChunked) {
                  chunk = await readOneChunk(reader, chunkState, maxBodyBytes);
                } else if (contentLength !== null) {
                  const remaining = contentLength - chunkState.total;
                  if (remaining > 0) {
                    chunk = await reader.readExact(Math.min(16384, remaining));
                    chunkState.total += chunk.byteLength;
                  }
                } else {
                  chunk = await reader.readAvailable(16384);
                  if (chunk) {
                    chunkState.total += chunk.byteLength;
                    if (chunkState.total > maxBodyBytes) {
                      throw new WormholeHttpError("BODY_TOO_LARGE", `HTTP response body exceeded ${maxBodyBytes} bytes.`);
                    }
                  }
                }
                if (!chunk || chunk.byteLength === 0) {
                  controller.close();
                  finish();
                  return;
                }
                controller.enqueue(chunk);
                const ended = isChunked
                  ? chunkState.done
                  : contentLength !== null && chunkState.total >= contentLength;
                if (ended) {
                  controller.close();
                  finish();
                }
              } catch (err) {
                finish(err);
                controller.error(err);
              }
            },
            cancel() {
              finish(new Error("cancelled"));
            },
          });
          return {
            streamed: true,
            status: parsedHead.status,
            statusText: parsedHead.statusText,
            headers: parsedHead.headers,
            body: decodeByteStream(rawBodyStream, contentEncodingEarly, maxBodyBytes),
            rawBody: EMPTY_BYTES,
            tls: tlsStream
              ? {
                  version: tlsStream.version,
                  cipherSuite: tlsStream.cipherSuite,
                  alpnProtocol: tlsStream.alpnProtocol,
                  peerCertificate: tlsStream.peerCertificate,
                }
              : null,
            bytesSent: Math.max(0, (rawStream.bytesSent || 0) - startSent),
            bytesReceived: Math.max(0, (rawStream.bytesReceived || 0) - startReceived),
          };
        }
        let rawBody;
        let framedBody = true;
        if (
          upperMethod === "HEAD" ||
          parsedHead.status === 204 ||
          parsedHead.status === 304 ||
          (parsedHead.status >= 100 && parsedHead.status < 200)
        ) {
          rawBody = EMPTY_BYTES;
        } else {
          const teValues = parsedHead.headers.getAll("transfer-encoding");
          const teTokens = teValues
            .flatMap((v) => v.split(","))
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const isChunked = teTokens.length > 0 && teTokens[teTokens.length - 1] === "chunked";

          if (isChunked) {
            rawBody = await readChunkedBody(reader, maxBodyBytes);
          } else {
            const clValues = parsedHead.headers.getAll("content-length");
            if (clValues.length > 0) {
              const parsedLens = clValues
                .flatMap((v) => v.split(","))
                .map((s) => s.trim())
                .filter(Boolean);
              const uniqueLens = new Set(parsedLens);
              if (uniqueLens.size !== 1 || !/^\d+$/.test(parsedLens[0])) {
                throw new WormholeHttpError("INVALID_CONTENT_LENGTH", "Invalid or conflicting Content-Length headers.");
              }
              const contentLength = Number(parsedLens[0]);
              if (isProtoWasmReady()) {
                const framed = wasmContentLengthStatus(contentLength, reader._available, maxBodyBytes);
                if (framed === 1) {
                  throw new WormholeHttpError(
                    "BODY_TOO_LARGE",
                    `Content-Length ${contentLength} exceeds ${maxBodyBytes} bytes.`,
                  );
                }
                if (framed === 2) {
                  throw new WormholeHttpError("INVALID_CONTENT_LENGTH", "Invalid or conflicting Content-Length headers.");
                }
              } else if (contentLength > maxBodyBytes) {
                throw new WormholeHttpError("BODY_TOO_LARGE", `Content-Length ${contentLength} exceeds ${maxBodyBytes} bytes.`);
              }
              rawBody = await reader.readExact(contentLength);
            } else {
              framedBody = false;
              rawBody = await reader.readToEof(maxBodyBytes);
            }
          }
        }

        const contentEncoding = parsedHead.headers.get("content-encoding");
        const body =
          upperMethod === "HEAD"
            ? rawBody
            : await decodeContentEncoding(rawBody, contentEncoding, maxBodyBytes);

        const tlsMeta = tlsStream
          ? {
              version: tlsStream.version,
              cipherSuite: tlsStream.cipherSuite,
              alpnProtocol: tlsStream.alpnProtocol,
              peerCertificate: tlsStream.peerCertificate,
            }
          : null;

        if (
          keepAlive &&
          poolKey &&
          framedBody &&
          reader._available === 0 &&
          responseAllowsKeepAlive(parsedHead) &&
          rawStream.state === "open" &&
          (!tlsStream || (tlsStream.state === "open" && !tlsStream._eof))
        ) {
          keepConn = true;
          this._releasePooled(poolKey, {
            rawStream,
            tlsStream,
            lastUsedAt: 0,
            expiresAt: 0,
          });
        }

        return {
          status: parsedHead.status,
          statusText: parsedHead.statusText,
          headers: parsedHead.headers,
          body,
          rawBody,
          tls: tlsMeta,
          bytesSent: Math.max(0, (rawStream.bytesSent || 0) - startSent),
          bytesReceived: Math.max(0, (rawStream.bytesReceived || 0) - startReceived),
        };
      } catch (err) {
        if (reused && attempt === 0 && !(err instanceof WormholeByteLimitError)) {
          // Stale pooled connection: discard and retry once on a fresh connection.
          await closeStreamPair(tlsStream, rawStream);
          continue;
        }
        throw err;
      } finally {
        if (!handedOff && h1Slot && poolKey) {
          this._releaseH1(poolKey);
          h1Slot = false;
        }
        if (!handedOff && !keepConn) {
          await closeStreamPair(tlsStream, rawStream);
        }
      }
    }
  }

  async fetch(rawUrl, options = {}) {
    let currentUrl;
    try {
      currentUrl = rawUrl instanceof URL ? new URL(rawUrl.href) : new URL(String(rawUrl));
    } catch {
      throw new WormholeHttpError("INVALID_URL", `Invalid URL: "${rawUrl}".`);
    }
    if (currentUrl.protocol !== "http:" && currentUrl.protocol !== "https:") {
      throw new WormholeHttpError("UNSUPPORTED_SCHEME", `Only http:// and https:// URLs are supported (got ${currentUrl.protocol}).`);
    }

    let method = String(options.method || "GET").toUpperCase();
    let headersList = normalizeHeaderEntries(options.headers);
    let bodyBytes = toBodyBytes(options.body);
    const redirectMode = options.redirect || "follow";
    const maxRedirects =
      Number.isInteger(options.maxRedirects) ? options.maxRedirects : this._maxRedirects;
    const maxBodyBytes =
      Number.isInteger(options.maxBodyBytes) ? options.maxBodyBytes : this._maxBodyBytes;
    const useCookies = options.useCookies !== false;
    const tlsOptions = {
      ...(options.tlsOptions || {}),
      ...(options.trustedCerts !== undefined ? { trustedCerts: options.trustedCerts } : {}),
      ...(options.rejectUnauthorized !== undefined
        ? { rejectUnauthorized: options.rejectUnauthorized }
        : {}),
    };

    const keepAlive =
      options.keepAlive !== undefined ? Boolean(options.keepAlive) : this._keepAlive;
    const redirectChain = [currentUrl.href];
    let totalSent = 0;
    let totalReceived = 0;

    for (let hops = 0; ; hops += 1) {
      const hop = await this._executeSingleHop(currentUrl, {
        method,
        headersList,
        bodyBytes,
        maxBodyBytes,
        tlsOptions,
        useCookies,
        keepAlive,
        stream: options.stream === true,
      });
      totalSent += hop.bytesSent;
      totalReceived += hop.bytesReceived;

      const isRedirectStatus =
        hop.status === 301 ||
        hop.status === 302 ||
        hop.status === 303 ||
        hop.status === 307 ||
        hop.status === 308;
      const location = isRedirectStatus ? hop.headers.get("location") : null;

      if (isRedirectStatus && location) {
        if (redirectMode === "error") {
          throw new WormholeHttpError("REDIRECT_DISALLOWED", `Redirect (${hop.status}) blocked by redirect: "error".`);
        }
        if (redirectMode === "follow") {
          if (hop.streamed && hop.body && typeof hop.body.cancel === "function") {
            await hop.body.cancel().catch(() => {});
          }
          if (hops >= maxRedirects) {
            throw new WormholeHttpError("TOO_MANY_REDIRECTS", `Exceeded maximum redirect count (${maxRedirects}).`);
          }
          let nextUrl;
          try {
            nextUrl = new URL(location, currentUrl);
          } catch {
            throw new WormholeHttpError("INVALID_REDIRECT", `Invalid redirect Location: "${location}".`);
          }
          if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
            throw new WormholeHttpError("UNSUPPORTED_SCHEME", `Redirect to unsupported scheme ${nextUrl.protocol}.`);
          }

          // RFC 9110 redirect method and body transitions.
          if (
            hop.status === 303 ||
            ((hop.status === 301 || hop.status === 302) && method === "POST")
          ) {
            if (method !== "HEAD") {
              method = "GET";
            }
            bodyBytes = null;
            headersList = headersList.filter(([k]) => {
              const l = k.toLowerCase();
              return l !== "content-type" && l !== "content-length" && l !== "transfer-encoding";
            });
          }

          // Strip sensitive headers on cross-origin redirect and always drop explicit Host.
          const crossOrigin = nextUrl.origin !== currentUrl.origin;
          headersList = headersList.filter(([k]) => {
            const l = k.toLowerCase();
            if (l === "host") return false;
            if (crossOrigin && (l === "authorization" || l === "cookie")) return false;
            return true;
          });

          currentUrl = nextUrl;
          redirectChain.push(currentUrl.href);
          continue;
        }
      }

      const contentType = hop.headers.get("content-type") || "";
      const charset = parseCharsetFromContentType(contentType);

      return {
        url: currentUrl.href,
        status: hop.status,
        statusText: hop.statusText,
        ok: hop.status >= 200 && hop.status < 300,
        headers: hop.headers,
        body: hop.body,
        rawBody: hop.rawBody,
        streamed: hop.streamed === true,
        redirected: redirectChain.length > 1,
        redirectChain,
        tls: hop.tls,
        bytesSent: totalSent,
        bytesReceived: totalReceived,
        text() {
          try {
            return new TextDecoder(charset).decode(hop.body);
          } catch {
            return textDecoderUtf8.decode(hop.body);
          }
        },
        json() {
          return JSON.parse(textDecoderUtf8.decode(hop.body));
        },
        arrayBuffer() {
          return hop.body.slice().buffer;
        },
      };
    }
  }
}
