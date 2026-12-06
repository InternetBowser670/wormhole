// Browser-side HTTP/1.1 client over WormholeTunnelStream (http://) and WormholeTlsStream (https://).
// Supports chunked transfer decoding, gzip/deflate decompression, redirect handling,
// browser-side WormholeCookieJar integration, and clean teardown on 1008 byte-limit closes.

import { WormholeCookieJar } from "./cookie-jar.js";
import { WormholeByteLimitError, WormholeTlsStream } from "./tls.js";

const textEncoder = new TextEncoder();
const textDecoderUtf8 = new TextDecoder("utf-8");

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
    for (const [k, v] of entries) {
      this.append(k, v);
    }
  }

  append(name, value) {
    this._entries.push([String(name), String(value)]);
  }

  get(name) {
    const lower = String(name).toLowerCase();
    const values = [];
    for (const [k, v] of this._entries) {
      if (k.toLowerCase() === lower) values.push(v);
    }
    return values.length > 0 ? values.join(", ") : null;
  }

  getAll(name) {
    const lower = String(name).toLowerCase();
    const values = [];
    for (const [k, v] of this._entries) {
      if (k.toLowerCase() === lower) values.push(v);
    }
    return values;
  }

  getSetCookie() {
    return this.getAll("set-cookie");
  }

  has(name) {
    const lower = String(name).toLowerCase();
    return this._entries.some(([k]) => k.toLowerCase() === lower);
  }

  entries() {
    return this._entries[Symbol.iterator]();
  }

  [Symbol.iterator]() {
    return this.entries();
  }

  toObject() {
    const obj = {};
    for (const [k, v] of this._entries) {
      const lower = k.toLowerCase();
      if (lower in obj) {
        obj[lower] = `${obj[lower]}, ${v}`;
      } else {
        obj[lower] = v;
      }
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

function assertNoCrLf(label, value) {
  if (/[\r\n\0]/.test(value)) {
    throw new WormholeHttpError("INVALID_HEADER", `Invalid control character in ${label}.`);
  }
}

function formatHostHeader(parsedUrl) {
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
  const limit = haystack.byteLength - needle.length;
  outer: for (let i = start; i <= limit; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

const CRLF = new Uint8Array([13, 10]);
const CRLFCRLF = new Uint8Array([13, 10, 13, 10]);

async function checkTunnelByteLimit(rawStream) {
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

class BufferedStreamReader {
  constructor(ioStream, rawTunnelStream) {
    this._io = ioStream;
    this._raw = rawTunnelStream;
    this._buf = new Uint8Array(0);
    this._eof = false;
  }

  async _fill() {
    if (this._eof) return false;
    const chunk = await this._io.read();
    if (chunk === null) {
      this._eof = true;
      await checkTunnelByteLimit(this._raw);
      return false;
    }
    this._buf = this._buf.byteLength === 0 ? chunk : concatBytes(this._buf, chunk);
    return true;
  }

  async readUntil(delimiter, maxBytes) {
    let searchFrom = 0;
    for (;;) {
      const idx = findSequence(this._buf, delimiter, searchFrom);
      if (idx !== -1) {
        const result = this._buf.subarray(0, idx);
        this._buf = this._buf.subarray(idx + delimiter.length);
        return result;
      }
      if (this._buf.byteLength > maxBytes) {
        throw new WormholeHttpError("HEADER_TOO_LARGE", `HTTP header block exceeded ${maxBytes} bytes.`);
      }
      searchFrom = Math.max(0, this._buf.byteLength - delimiter.length + 1);
      const gotMore = await this._fill();
      if (!gotMore) {
        await checkTunnelByteLimit(this._raw);
        return null;
      }
    }
  }

  async readExact(length) {
    if (length === 0) return new Uint8Array(0);
    const chunks = [];
    let remaining = length;
    if (this._buf.byteLength > 0) {
      const take = Math.min(remaining, this._buf.byteLength);
      chunks.push(this._buf.subarray(0, take));
      this._buf = this._buf.subarray(take);
      remaining -= take;
    }
    while (remaining > 0) {
      const chunk = await this._io.read();
      if (chunk === null) {
        await checkTunnelByteLimit(this._raw);
        throw new WormholeHttpError("TRUNCATED_BODY", `Unexpected EOF with ${remaining} bytes remaining.`);
      }
      if (chunk.byteLength <= remaining) {
        chunks.push(chunk);
        remaining -= chunk.byteLength;
      } else {
        chunks.push(chunk.subarray(0, remaining));
        this._buf = chunk.subarray(remaining);
        remaining = 0;
      }
    }
    return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
  }

  async readToEof(maxBytes) {
    const chunks = [];
    let total = 0;
    if (this._buf.byteLength > 0) {
      if (this._buf.byteLength > maxBytes) {
        throw new WormholeHttpError("BODY_TOO_LARGE", `HTTP response body exceeded ${maxBytes} bytes.`);
      }
      chunks.push(this._buf);
      total += this._buf.byteLength;
      this._buf = new Uint8Array(0);
    }
    for (;;) {
      const chunk = await this._io.read();
      if (chunk === null) {
        await checkTunnelByteLimit(this._raw);
        break;
      }
      total += chunk.byteLength;
      if (total > maxBytes) {
        throw new WormholeHttpError("BODY_TOO_LARGE", `HTTP response body exceeded ${maxBytes} bytes.`);
      }
      chunks.push(chunk);
    }
    return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
  }
}

function parseResponseHead(headBytes) {
  const text = new TextDecoder("latin1").decode(headBytes);
  const lines = text.split("\r\n");
  if (lines.length === 0 || !lines[0]) {
    throw new WormholeHttpError("INVALID_RESPONSE", "Empty HTTP status line.");
  }
  const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})(?:\s+(.*))?$/.exec(lines[0]);
  if (!statusMatch) {
    throw new WormholeHttpError("INVALID_RESPONSE", `Malformed HTTP status line: "${lines[0]}".`);
  }
  const status = Number(statusMatch[1]);
  const statusText = statusMatch[2] || "";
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

  return { status, statusText, headers };
}

async function readChunkedBody(reader, maxBytes) {
  const chunks = [];
  let total = 0;

  for (;;) {
    const sizeLineBytes = await reader.readUntil(CRLF, 8192);
    if (sizeLineBytes === null) {
      throw new WormholeHttpError("INVALID_CHUNKED", "Unexpected EOF reading chunk size.");
    }
    const sizeLine = new TextDecoder("latin1").decode(sizeLineBytes).trim();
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
        const trailerLine = await reader.readUntil(CRLF, 8192);
        if (trailerLine === null || trailerLine.byteLength === 0) {
          break;
        }
      }
      break;
    }
    if (total + chunkSize > maxBytes) {
      throw new WormholeHttpError("BODY_TOO_LARGE", `Chunked HTTP response exceeded ${maxBytes} bytes.`);
    }
    const data = await reader.readExact(chunkSize);
    const term = await reader.readExact(2);
    if (term[0] !== 13 || term[1] !== 10) {
      throw new WormholeHttpError("INVALID_CHUNKED", "Missing CRLF after chunk payload.");
    }
    chunks.push(data);
    total += chunkSize;
  }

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

  let current = rawBytes;
  for (let i = encodings.length - 1; i >= 0; i -= 1) {
    const enc = encodings[i];
    if (enc === "gzip" || enc === "x-gzip") {
      current = await decompressSingle(current, "gzip", maxBytes);
    } else if (enc === "deflate") {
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

function buildRequestBytes({ method, parsedUrl, headersList, bodyBytes, cookieHeader, userAgent }) {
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
  }
  finalHeaders.push(["Connection", "close"]);

  let head = `${upperMethod} ${requestTarget} HTTP/1.1\r\n`;
  for (const [k, v] of finalHeaders) {
    head += `${k}: ${v}\r\n`;
  }
  head += "\r\n";

  const headBytes = textEncoder.encode(head);
  return bodyBytes !== null ? concatBytes(headBytes, bodyBytes) : headBytes;
}

export class WormholeHttpClient {
  constructor(options = {}) {
    if (!options.transport || typeof options.transport.openStream !== "function") {
      throw new TypeError("WormholeHttpClient requires a transport with openStream().");
    }
    this.transport = options.transport;
    this.cookieJar = options.cookieJar || new WormholeCookieJar({ now: options.now });
    this._trustedCerts = options.trustedCerts || options.trustAnchors || options.ca || null;
    this._rejectUnauthorized = options.rejectUnauthorized !== false;
    this._tlsOptions = options.tlsOptions || {};
    this._maxRedirects = Number.isInteger(options.maxRedirects) ? options.maxRedirects : 10;
    this._maxBodyBytes = Number.isInteger(options.maxBodyBytes) ? options.maxBodyBytes : 16 * 1024 * 1024;
    this._maxHeaderBytes = Number.isInteger(options.maxHeaderBytes) ? options.maxHeaderBytes : 64 * 1024;
    this._userAgent =
      options.userAgent !== undefined ? options.userAgent : "Mozilla/5.0 (compatible; Wormhole/2.0)";
    this._now = typeof options.now === "function" ? options.now : () => Date.now();
  }

  async _executeSingleHop(parsedUrl, { method, headersList, bodyBytes, maxBodyBytes, tlsOptions, useCookies }) {
    const isHttps = parsedUrl.protocol === "https:";
    const host = parsedUrl.hostname.startsWith("[") && parsedUrl.hostname.endsWith("]")
      ? parsedUrl.hostname.slice(1, -1)
      : parsedUrl.hostname;
    const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;

    let rawStream = null;
    let tlsStream = null;
    try {
      rawStream = await this.transport.openStream({ host, port });

      let ioStream = rawStream;
      if (isHttps) {
        tlsStream = new WormholeTlsStream(rawStream, {
          ...this._tlsOptions,
          ...tlsOptions,
          host,
          port,
          trustedCerts:
            (tlsOptions && (tlsOptions.trustedCerts || tlsOptions.trustAnchors || tlsOptions.ca)) ||
            this._trustedCerts,
          rejectUnauthorized:
            tlsOptions && tlsOptions.rejectUnauthorized !== undefined
              ? tlsOptions.rejectUnauthorized
              : this._rejectUnauthorized,
          now: (tlsOptions && tlsOptions.now) || this._now(),
        });
        await tlsStream.ready;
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
      let rawBody;
      if (
        upperMethod === "HEAD" ||
        parsedHead.status === 204 ||
        parsedHead.status === 304 ||
        (parsedHead.status >= 100 && parsedHead.status < 200)
      ) {
        rawBody = new Uint8Array(0);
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
            if (contentLength > maxBodyBytes) {
              throw new WormholeHttpError("BODY_TOO_LARGE", `Content-Length ${contentLength} exceeds ${maxBodyBytes} bytes.`);
            }
            rawBody = await reader.readExact(contentLength);
          } else {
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

      return {
        status: parsedHead.status,
        statusText: parsedHead.statusText,
        headers: parsedHead.headers,
        body,
        rawBody,
        tls: tlsMeta,
        bytesSent: rawStream.bytesSent || 0,
        bytesReceived: rawStream.bytesReceived || 0,
      };
    } finally {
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
      ...(options.trustedCerts ? { trustedCerts: options.trustedCerts } : {}),
      ...(options.rejectUnauthorized !== undefined
        ? { rejectUnauthorized: options.rejectUnauthorized }
        : {}),
    };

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
