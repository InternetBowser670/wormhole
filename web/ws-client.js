// Browser-side RFC 6455 WebSocket client over WormholeTransport (/t/<token>/...)
// and WormholeTlsStream (wss://) / plain TCP tunnel (ws://).
// Zero third-party or Node-only dependencies.

import {
  assertNoCrLf,
  BufferedStreamReader,
  checkTunnelByteLimit,
  closeStreamPair,
  CRLFCRLF,
  formatHostHeader,
  parseResponseHead,
} from "./http-client.js";
import {
  bindProtoWebSocket,
  isProtoWasmReady,
  wasmEncodeWsFrame,
  wasmWsDecoderCreate,
  wasmWsFeed,
} from "./proto-wasm.js";
import { WormholeByteLimitError, WormholeTlsStream } from "./tls.js";
import { WormholeTransport } from "./tunnel.js";

export const WS_CONNECTING = 0;
export const WS_OPEN = 1;
export const WS_CLOSING = 2;
export const WS_CLOSED = 3;

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OPCODE_CONTINUATION = 0x0;
const OPCODE_TEXT = 0x1;
const OPCODE_BINARY = 0x2;
const OPCODE_CLOSE = 0x8;
const OPCODE_PING = 0x9;
const OPCODE_PONG = 0xa;

const EMPTY_BYTES = new Uint8Array(0);
const sharedWebSocketTlsSessions = new Map();
const textEncoder = new TextEncoder();
const textDecoderUtf8Fatal = new TextDecoder("utf-8", { fatal: true });
const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export class WormholeWebSocketError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = "WormholeWebSocketError";
    this.code = code;
    if (options.closeCode !== undefined) {
      this.closeCode = options.closeCode;
    }
    if (options.cause !== undefined) {
      this.cause = options.cause;
    }
  }
}

function makeSyntaxDomError(message) {
  if (typeof DOMException === "function") {
    return new DOMException(message, "SyntaxError");
  }
  return new SyntaxError(message);
}

function makeInvalidStateDomError(message) {
  if (typeof DOMException === "function") {
    return new DOMException(message, "InvalidStateError");
  }
  const err = new Error(message);
  err.name = "InvalidStateError";
  return err;
}

function makeInvalidAccessDomError(message) {
  if (typeof DOMException === "function") {
    return new DOMException(message, "InvalidAccessError");
  }
  const err = new Error(message);
  err.name = "InvalidAccessError";
  return err;
}

function getCrypto() {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new WormholeWebSocketError(
      "WEBCRYPTO_UNAVAILABLE",
      "WebCrypto crypto.subtle is required for WebSocket handshake.",
    );
  }
  return globalThis.crypto;
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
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

function toUint8(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Expected ArrayBuffer or TypedArray.");
}

function hasHeaderToken(headerValues, expectedToken) {
  const target = expectedToken.toLowerCase();
  for (const val of headerValues) {
    for (const part of String(val).split(",")) {
      if (part.trim().toLowerCase() === target) {
        return true;
      }
    }
  }
  return false;
}

function isValidServerCloseCode(code) {
  if (code >= 1000 && code <= 1003) return true;
  if (code >= 1007 && code <= 1014) return true;
  if (code >= 3000 && code <= 4999) return true;
  return false;
}

function makeEvent(type, props = {}) {
  if (type === "message" && typeof MessageEvent === "function") {
    try {
      return new MessageEvent("message", {
        data: props.data,
        origin: props.origin || "",
        lastEventId: "",
      });
    } catch {
      // Fall through to plain object.
    }
  }
  if (type === "close" && typeof CloseEvent === "function") {
    try {
      return new CloseEvent("close", {
        wasClean: Boolean(props.wasClean),
        code: typeof props.code === "number" ? props.code : 1005,
        reason: typeof props.reason === "string" ? props.reason : "",
      });
    } catch {
      // Fall through to plain object.
    }
  }
  if (typeof Event === "function") {
    try {
      const ev = new Event(type);
      for (const [k, v] of Object.entries(props)) {
        try {
          Object.defineProperty(ev, k, { value: v, enumerable: true, configurable: true });
        } catch {
          // Ignore readonly properties.
        }
      }
      return ev;
    } catch {
      // Fall through to plain object.
    }
  }
  return { type, ...props };
}

export function parseWebSocketUrl(rawUrl, baseUrl = undefined) {
  const rawStr = rawUrl instanceof URL ? rawUrl.href : String(rawUrl ?? "");
  if (rawStr.includes("#")) {
    throw makeSyntaxDomError(`The WebSocket URL '${rawStr}' contains a fragment identifier.`);
  }
  let parsed;
  try {
    parsed = baseUrl ? new URL(rawStr, baseUrl) : new URL(rawStr);
  } catch {
    throw makeSyntaxDomError(`The URL '${rawStr}' is invalid.`);
  }
  if (parsed.hash) {
    throw makeSyntaxDomError(`The WebSocket URL '${rawStr}' contains a fragment identifier.`);
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto === "http:") {
    parsed.protocol = "ws:";
  } else if (proto === "https:") {
    parsed.protocol = "wss:";
  } else if (proto !== "ws:" && proto !== "wss:") {
    throw makeSyntaxDomError(
      `The URL's scheme must be either 'ws', 'wss', 'http', or 'https' (got '${parsed.protocol}').`,
    );
  }
  if (!parsed.hostname) {
    throw makeSyntaxDomError(`The WebSocket URL '${rawStr}' is missing a host.`);
  }
  return parsed;
}

export function validateWebSocketProtocols(protocols) {
  if (protocols === undefined || protocols === null) {
    return [];
  }
  let list;
  if (typeof protocols === "string") {
    list = [protocols];
  } else if (typeof protocols[Symbol.iterator] === "function") {
    list = Array.from(protocols, (p) => String(p));
  } else {
    throw new TypeError("WebSocket protocols must be a string or an iterable of strings.");
  }

  const seen = new Set();
  for (const proto of list) {
    if (!proto || !TOKEN_RE.test(proto)) {
      throw makeSyntaxDomError(`The subprotocol '${proto}' is invalid.`);
    }
    if (seen.has(proto)) {
      throw makeSyntaxDomError(`The subprotocol '${proto}' was duplicated.`);
    }
    seen.add(proto);
  }
  return list;
}

export async function computeWebSocketAccept(secWebSocketKey) {
  const c = getCrypto();
  const input = textEncoder.encode(String(secWebSocketKey) + WS_GUID);
  const digest = await c.subtle.digest("SHA-1", input);
  return bytesToBase64(new Uint8Array(digest));
}

export function encodeWebSocketClosePayload(code, reason = "") {
  if (code === undefined) {
    if (reason !== undefined && reason !== "") {
      throw makeInvalidAccessDomError("Close reason requires a close code.");
    }
    return EMPTY_BYTES;
  }
  const numCode = Number(code);
  if (!Number.isInteger(numCode) || (numCode !== 1000 && (numCode < 3000 || numCode > 4999))) {
    throw makeInvalidAccessDomError(
      `The close code must be either 1000, or between 3000 and 4999 (got ${code}).`,
    );
  }
  const reasonBytes = textEncoder.encode(String(reason ?? ""));
  if (reasonBytes.byteLength > 123) {
    throw makeSyntaxDomError("The WebSocket close reason exceeds 123 UTF-8 bytes.");
  }
  const out = new Uint8Array(2 + reasonBytes.byteLength);
  out[0] = (numCode >> 8) & 0xff;
  out[1] = numCode & 0xff;
  out.set(reasonBytes, 2);
  return out;
}

export function encodeWebSocketFrame(opcode, payload = EMPTY_BYTES, options = {}) {
  const fin = options.fin !== false;
  const masked = options.masked !== false;
  const data = payload instanceof Uint8Array ? payload : toUint8(payload);
  if (isProtoWasmReady()) {
    const maskKey = masked
      ? options.maskKey instanceof Uint8Array && options.maskKey.byteLength === 4
        ? options.maskKey
        : getCrypto().getRandomValues(new Uint8Array(4))
      : null;
    const encoded = wasmEncodeWsFrame(opcode, data, fin, masked, maskKey);
    if (encoded) return encoded;
  }
  const len = data.byteLength;

  let headerSize = 2;
  if (len >= 126 && len <= 65535) headerSize += 2;
  else if (len > 65535) headerSize += 8;
  if (masked) headerSize += 4;

  const out = new Uint8Array(headerSize + len);
  out[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);

  let offset = 2;
  if (len < 126) {
    out[1] = (masked ? 0x80 : 0x00) | len;
  } else if (len <= 65535) {
    out[1] = (masked ? 0x80 : 0x00) | 126;
    out[2] = (len >> 8) & 0xff;
    out[3] = len & 0xff;
    offset = 4;
  } else {
    out[1] = (masked ? 0x80 : 0x00) | 127;
    const hi = Math.floor(len / 0x100000000);
    const lo = len >>> 0;
    out[2] = (hi >>> 24) & 0xff;
    out[3] = (hi >>> 16) & 0xff;
    out[4] = (hi >>> 8) & 0xff;
    out[5] = hi & 0xff;
    out[6] = (lo >>> 24) & 0xff;
    out[7] = (lo >>> 16) & 0xff;
    out[8] = (lo >>> 8) & 0xff;
    out[9] = lo & 0xff;
    offset = 10;
  }

  if (masked) {
    const maskKey = options.maskKey instanceof Uint8Array && options.maskKey.byteLength === 4
      ? options.maskKey
      : getCrypto().getRandomValues(new Uint8Array(4));
    out[offset] = maskKey[0];
    out[offset + 1] = maskKey[1];
    out[offset + 2] = maskKey[2];
    out[offset + 3] = maskKey[3];
    offset += 4;
    for (let i = 0; i < len; i += 1) {
      out[offset + i] = data[i] ^ maskKey[i & 3];
    }
  } else if (len > 0) {
    out.set(data, offset);
  }

  return out;
}

export class WebSocketFrameDecoder {
  constructor(options = {}) {
    this._maxMessageBytes =
      Number.isInteger(options.maxMessageBytes) && options.maxMessageBytes > 0
        ? options.maxMessageBytes
        : 16 * 1024 * 1024;
    this._buf = EMPTY_BYTES;
    this._off = 0;
    this._fragOpcode = 0;
    this._fragChunks = [];
    this._fragBytes = 0;
    this._failed = false;
    this._wasmId = 0;
    if (isProtoWasmReady()) {
      this._wasmId = wasmWsDecoderCreate(this._maxMessageBytes);
      if (this._wasmId) bindProtoWebSocket(this, this._wasmId);
    }
  }

  _compact() {
    if (this._off === 0) return;
    if (this._off >= this._buf.byteLength) {
      this._buf = EMPTY_BYTES;
      this._off = 0;
    } else if (this._off >= 32768) {
      this._buf = this._buf.slice(this._off);
      this._off = 0;
    }
  }

  feed(chunk) {
    if (this._wasmId && isProtoWasmReady()) {
      const events = wasmWsFeed(this._wasmId, toUint8(chunk));
      if (events) return events;
    }
    if (this._failed) return [];
    const bytes = toUint8(chunk);
    if (bytes.byteLength > 0) {
      if (this._off >= this._buf.byteLength) {
        this._buf = bytes;
        this._off = 0;
      } else {
        const remaining = this._buf.subarray(this._off);
        this._buf = concatBytes(remaining, bytes);
        this._off = 0;
      }
    }

    const events = [];
    for (;;) {
      const avail = this._buf.byteLength - this._off;
      if (avail < 2) break;

      const b0 = this._buf[this._off];
      const b1 = this._buf[this._off + 1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = (b0 >> 4) & 0x07;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      const len7 = b1 & 0x7f;

      if (rsv !== 0) {
        this._failed = true;
        events.push({ kind: "error", code: 1002, reason: "Unexpected reserved bits" });
        break;
      }
      if (masked) {
        this._failed = true;
        events.push({ kind: "error", code: 1002, reason: "Server frame must not be masked" });
        break;
      }
      const isControl = (opcode & 0x08) !== 0;
      if (
        opcode !== OPCODE_CONTINUATION &&
        opcode !== OPCODE_TEXT &&
        opcode !== OPCODE_BINARY &&
        opcode !== OPCODE_CLOSE &&
        opcode !== OPCODE_PING &&
        opcode !== OPCODE_PONG
      ) {
        this._failed = true;
        events.push({ kind: "error", code: 1002, reason: "Unsupported opcode" });
        break;
      }
      if (isControl && (!fin || len7 > 125)) {
        this._failed = true;
        events.push({ kind: "error", code: 1002, reason: "Invalid control frame" });
        break;
      }

      let headerLen = 2;
      let payloadLen = len7;
      if (len7 === 126) {
        if (avail < 4) break;
        headerLen = 4;
        payloadLen = (this._buf[this._off + 2] << 8) | this._buf[this._off + 3];
      } else if (len7 === 127) {
        if (avail < 10) break;
        headerLen = 10;
        const p = this._off + 2;
        if ((this._buf[p] & 0x80) !== 0) {
          this._failed = true;
          events.push({ kind: "error", code: 1002, reason: "Invalid 64-bit length" });
          break;
        }
        const hi =
          (this._buf[p] * 0x1000000) +
          ((this._buf[p + 1] << 16) | (this._buf[p + 2] << 8) | this._buf[p + 3]);
        const lo =
          (this._buf[p + 4] * 0x1000000) +
          ((this._buf[p + 5] << 16) | (this._buf[p + 6] << 8) | this._buf[p + 7]);
        payloadLen = hi * 0x100000000 + lo;
        if (!Number.isSafeInteger(payloadLen)) {
          this._failed = true;
          events.push({ kind: "error", code: 1009, reason: "Frame too large" });
          break;
        }
      }

      if (payloadLen > this._maxMessageBytes || (!isControl && this._fragBytes + payloadLen > this._maxMessageBytes)) {
        this._failed = true;
        events.push({ kind: "error", code: 1009, reason: "Message too big" });
        break;
      }

      if (avail < headerLen + payloadLen) break;

      const payload =
        payloadLen === 0
          ? EMPTY_BYTES
          : this._buf.slice(this._off + headerLen, this._off + headerLen + payloadLen);
      this._off += headerLen + payloadLen;

      if (opcode === OPCODE_PING) {
        events.push({ kind: "ping", payload });
        continue;
      }
      if (opcode === OPCODE_PONG) {
        events.push({ kind: "pong", payload });
        continue;
      }
      if (opcode === OPCODE_CLOSE) {
        if (payload.byteLength === 1) {
          this._failed = true;
          events.push({ kind: "error", code: 1002, reason: "Invalid close payload length" });
          break;
        }
        let code = 1005;
        let reason = "";
        if (payload.byteLength >= 2) {
          code = (payload[0] << 8) | payload[1];
          if (!isValidServerCloseCode(code)) {
            this._failed = true;
            events.push({ kind: "error", code: 1002, reason: "Invalid close code" });
            break;
          }
          if (payload.byteLength > 2) {
            try {
              reason = textDecoderUtf8Fatal.decode(payload.subarray(2));
            } catch {
              this._failed = true;
              events.push({ kind: "error", code: 1007, reason: "Invalid UTF-8 in close reason" });
              break;
            }
          }
        }
        events.push({ kind: "close", code, reason });
        continue;
      }

      if (opcode === OPCODE_CONTINUATION) {
        if (this._fragOpcode === 0) {
          this._failed = true;
          events.push({ kind: "error", code: 1002, reason: "Unexpected continuation frame" });
          break;
        }
        if (payload.byteLength > 0) {
          this._fragChunks.push(payload);
          this._fragBytes += payload.byteLength;
        }
        if (fin) {
          const full = this._fragChunks.length === 1 ? this._fragChunks[0] : concatBytes(...this._fragChunks);
          const msgOp = this._fragOpcode;
          this._fragOpcode = 0;
          this._fragChunks = [];
          this._fragBytes = 0;
          if (msgOp === OPCODE_TEXT) {
            try {
              events.push({ kind: "text", data: textDecoderUtf8Fatal.decode(full) });
            } catch {
              this._failed = true;
              events.push({ kind: "error", code: 1007, reason: "Invalid UTF-8 in text frame" });
              break;
            }
          } else {
            events.push({ kind: "binary", data: full });
          }
        }
        continue;
      }

      // OPCODE_TEXT or OPCODE_BINARY
      if (this._fragOpcode !== 0) {
        this._failed = true;
        events.push({ kind: "error", code: 1002, reason: "Expected continuation frame" });
        break;
      }
      if (!fin) {
        this._fragOpcode = opcode;
        this._fragChunks = payload.byteLength > 0 ? [payload] : [];
        this._fragBytes = payload.byteLength;
        continue;
      }
      if (opcode === OPCODE_TEXT) {
        try {
          events.push({ kind: "text", data: textDecoderUtf8Fatal.decode(payload) });
        } catch {
          this._failed = true;
          events.push({ kind: "error", code: 1007, reason: "Invalid UTF-8 in text frame" });
          break;
        }
      } else {
        events.push({ kind: "binary", data: payload });
      }
    }

    this._compact();
    return events;
  }
}

export class WormholeWebSocket {
  static CONNECTING = WS_CONNECTING;
  static OPEN = WS_OPEN;
  static CLOSING = WS_CLOSING;
  static CLOSED = WS_CLOSED;

  constructor(url, protocolsOrOptions, maybeOptions) {
    let protocols;
    let options;
    if (
      protocolsOrOptions &&
      typeof protocolsOrOptions === "object" &&
      !Array.isArray(protocolsOrOptions) &&
      typeof protocolsOrOptions[Symbol.iterator] !== "function"
    ) {
      protocols = protocolsOrOptions.protocols;
      options = protocolsOrOptions;
    } else {
      protocols = protocolsOrOptions;
      options = maybeOptions || {};
    }

    this._options = options || {};
    const parsedUrl = parseWebSocketUrl(url, this._options.baseUrl);
    const validatedProtocols = validateWebSocketProtocols(protocols);

    this._url = parsedUrl;
    this._offeredProtocols = validatedProtocols;
    this._readyState = WS_CONNECTING;
    this._bufferedAmount = 0;
    this._extensions = "";
    this._protocol = "";
    this._binaryType = "blob";

    this._listeners = new Map();
    this._onopen = null;
    this._onmessage = null;
    this._onerror = null;
    this._onclose = null;

    this._rawStream = null;
    this._tlsStream = null;
    this._ioStream = null;
    this._sendChain = Promise.resolve();
    this._closeSent = false;
    this._closeReceived = false;
    this._abortedBeforeOpen = false;
    this._closedSettled = false;
    this._pendingCloseCode = undefined;
    this._pendingCloseReason = "";
    this._errorEmitted = false;

    this.CONNECTING = WS_CONNECTING;
    this.OPEN = WS_OPEN;
    this.CLOSING = WS_CLOSING;
    this.CLOSED = WS_CLOSED;

    let resolveReady;
    let rejectReady;
    this._readyPromise = new Promise((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });
    this._resolveReady = resolveReady;
    this._rejectReady = rejectReady;
    // Prevent unhandled rejection when caller uses event handlers instead of awaiting ready.
    this._readyPromise.catch(() => {});

    let resolveClosed;
    this._closedPromise = new Promise((resolve) => {
      resolveClosed = resolve;
    });
    this._resolveClosed = resolveClosed;

    this._start();
  }

  get url() {
    return this._url.href;
  }

  get readyState() {
    return this._readyState;
  }

  get bufferedAmount() {
    return this._bufferedAmount;
  }

  get extensions() {
    return this._extensions;
  }

  get protocol() {
    return this._protocol;
  }

  get binaryType() {
    return this._binaryType;
  }

  set binaryType(val) {
    if (val === "blob" || val === "arraybuffer") {
      this._binaryType = val;
    }
  }

  get onopen() {
    return this._onopen;
  }
  set onopen(fn) {
    this._onopen = typeof fn === "function" ? fn : null;
  }

  get onmessage() {
    return this._onmessage;
  }
  set onmessage(fn) {
    this._onmessage = typeof fn === "function" ? fn : null;
  }

  get onerror() {
    return this._onerror;
  }
  set onerror(fn) {
    this._onerror = typeof fn === "function" ? fn : null;
  }

  get onclose() {
    return this._onclose;
  }
  set onclose(fn) {
    this._onclose = typeof fn === "function" ? fn : null;
  }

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
  }

  removeEventListener(type, listener) {
    const key = String(type);
    const list = this._listeners.get(key);
    if (!list) return;
    const next = list.filter((item) => item.listener !== listener);
    if (next.length === 0) {
      this._listeners.delete(key);
    } else {
      this._listeners.set(key, next);
    }
  }

  dispatchEvent(event) {
    if (!event || typeof event.type !== "string") return true;
    const key = event.type;
    const propHandler = this[`_on${key}`];
    if (typeof propHandler === "function") {
      try {
        propHandler.call(this, event);
      } catch {
        // Isolate listener error.
      }
    }
    const list = this._listeners.get(key);
    if (list && list.length > 0) {
      for (const entry of list.slice()) {
        if (entry.once) {
          this.removeEventListener(key, entry.listener);
        }
        try {
          entry.listener.call(this, event);
        } catch {
          // Isolate listener error.
        }
      }
    }
    return true;
  }

  _emitError(err) {
    if (this._errorEmitted) return;
    this._errorEmitted = true;
    this.dispatchEvent(makeEvent("error", { error: err, message: err && err.message ? err.message : "" }));
  }

  _finishClose(code, reason, wasClean, errorForReady) {
    if (this._closedSettled) return;
    this._closedSettled = true;
    const hadOpened = this._readyState === WS_OPEN || (this._readyState === WS_CLOSING && !this._abortedBeforeOpen);
    this._readyState = WS_CLOSED;

    if (!hadOpened) {
      const err = errorForReady || new WormholeWebSocketError("CONNECT_FAILED", reason || "WebSocket connection failed.", { closeCode: code });
      this._rejectReady(err);
    }

    const ev = makeEvent("close", {
      wasClean: Boolean(wasClean),
      code: typeof code === "number" ? code : 1006,
      reason: typeof reason === "string" ? reason : "",
    });
    this.dispatchEvent(ev);
    this._resolveClosed({
      wasClean: Boolean(wasClean),
      code: ev.code,
      reason: ev.reason,
    });
  }

  _resolveTransport(handshakeInit) {
    if (this._options.transport && typeof this._options.transport.openStream === "function") {
      return this._options.transport;
    }
    const proxyBase =
      (handshakeInit && handshakeInit.proxyBase) || this._options.proxyBase || "";
    const token =
      (handshakeInit && handshakeInit.token) || this._options.token || "";
    const encodeTarget =
      handshakeInit && handshakeInit.encodeTarget !== undefined
        ? Boolean(handshakeInit.encodeTarget)
        : Boolean(this._options.encodeTarget);
    const WebSocketImpl =
      this._options.WebSocketImpl ||
      (typeof WebSocket === "function" ? WebSocket : null);
    if (!proxyBase || !token) {
      throw new WormholeWebSocketError(
        "MISSING_TRANSPORT",
        "WormholeWebSocket requires a transport or proxyBase + token.",
      );
    }
    return new WormholeTransport({
      proxyBase,
      token,
      encodeTarget,
      mode: "v2",
      WebSocketImpl,
    });
  }

  _enqueueSend(byteCount, task) {
    this._bufferedAmount += byteCount;
    const next = this._sendChain.then(
      async () => {
        try {
          await task();
        } finally {
          this._bufferedAmount = Math.max(0, this._bufferedAmount - byteCount);
        }
      },
      async () => {
        try {
          await task();
        } finally {
          this._bufferedAmount = Math.max(0, this._bufferedAmount - byteCount);
        }
      },
    );
    this._sendChain = next.catch(() => {});
    return next;
  }

  _queueFrame(opcode, payloadBytes) {
    const frame = encodeWebSocketFrame(opcode, payloadBytes, { fin: true, masked: true });
    const io = this._ioStream;
    if (!io) return Promise.resolve();
    return Promise.resolve(io.send(frame));
  }

  send(data) {
    if (this._readyState === WS_CONNECTING) {
      throw makeInvalidStateDomError("Still in CONNECTING state.");
    }
    if (this._readyState === WS_CLOSING || this._readyState === WS_CLOSED) {
      return;
    }

    if (typeof data === "string") {
      const bytes = textEncoder.encode(data);
      this._enqueueSend(bytes.byteLength, async () => {
        if (this._readyState !== WS_OPEN || this._closeSent) return;
        await this._queueFrame(OPCODE_TEXT, bytes);
      });
      return;
    }

    if (typeof Blob !== "undefined" && data instanceof Blob) {
      const size = Number.isFinite(data.size) ? data.size : 0;
      this._enqueueSend(size, async () => {
        if (this._readyState !== WS_OPEN || this._closeSent) return;
        const buf = await data.arrayBuffer();
        if (this._readyState !== WS_OPEN || this._closeSent) return;
        await this._queueFrame(OPCODE_BINARY, new Uint8Array(buf));
      });
      return;
    }

    if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
      const view = toUint8(data);
      const copy = view.slice();
      this._enqueueSend(copy.byteLength, async () => {
        if (this._readyState !== WS_OPEN || this._closeSent) return;
        await this._queueFrame(OPCODE_BINARY, copy);
      });
      return;
    }

    const strBytes = textEncoder.encode(String(data));
    this._enqueueSend(strBytes.byteLength, async () => {
      if (this._readyState !== WS_OPEN || this._closeSent) return;
      await this._queueFrame(OPCODE_TEXT, strBytes);
    });
  }

  close(code, reason) {
    const closePayload = encodeWebSocketClosePayload(code, reason);

    if (this._readyState === WS_CLOSING || this._readyState === WS_CLOSED) {
      return;
    }

    if (this._readyState === WS_CONNECTING) {
      this._abortedBeforeOpen = true;
      this._readyState = WS_CLOSING;
      this._pendingCloseCode = code;
      this._pendingCloseReason = typeof reason === "string" ? reason : "";
      closeStreamPair(this._tlsStream, this._rawStream).catch(() => {});
      return;
    }

    this._readyState = WS_CLOSING;
    if (!this._closeSent) {
      this._closeSent = true;
      this._enqueueSend(0, async () => {
        if (!this._ioStream) return;
        try {
          await this._queueFrame(OPCODE_CLOSE, closePayload);
        } catch {
          // Ignore send failure during close.
        }
      });
    }
  }

  async _sendProtocolFailure(code, reason) {
    const err = new WormholeWebSocketError("PROTOCOL_ERROR", reason || "WebSocket protocol error.", {
      closeCode: code,
    });
    this._emitError(err);
    if (this._readyState === WS_OPEN && !this._closeSent && this._ioStream) {
      this._closeSent = true;
      this._readyState = WS_CLOSING;
      try {
        const reasonBytes = textEncoder.encode(String(reason || "").slice(0, 60));
        const payload = new Uint8Array(2 + reasonBytes.byteLength);
        payload[0] = (code >> 8) & 0xff;
        payload[1] = code & 0xff;
        payload.set(reasonBytes, 2);
        await this._enqueueSend(0, () => this._queueFrame(OPCODE_CLOSE, payload));
      } catch {
        // Ignore send errors on tear-down.
      }
    }
    await closeStreamPair(this._tlsStream, this._rawStream).catch(() => {});
    this._finishClose(code, reason || "", false, err);
  }

  async _start() {
    let rawStream = null;
    let tlsStream = null;
    let handshakeInit = null;

    try {
      if (typeof this._options.getHandshakeInit === "function") {
        handshakeInit = await this._options.getHandshakeInit(this._url);
      }
      if (this._abortedBeforeOpen) {
        this._finishClose(1006, "", false);
        return;
      }

      const transport = this._resolveTransport(handshakeInit);
      const isWss = this._url.protocol === "wss:";
      const host =
        this._url.hostname.startsWith("[") && this._url.hostname.endsWith("]")
          ? this._url.hostname.slice(1, -1)
          : this._url.hostname;
      const port = this._url.port ? Number(this._url.port) : isWss ? 443 : 80;

      rawStream = await transport.openStream({ host, port });
      this._rawStream = rawStream;

      if (this._abortedBeforeOpen) {
        await closeStreamPair(null, rawStream);
        this._finishClose(1006, "", false);
        return;
      }

      let ioStream = rawStream;
      if (isWss) {
        const effTrustedCerts =
          this._options.trustedCerts !== undefined
            ? this._options.trustedCerts
            : handshakeInit && handshakeInit.trustedCerts !== undefined
              ? handshakeInit.trustedCerts
              : null;
        const effRejectUnauthorized =
          this._options.rejectUnauthorized !== undefined
            ? this._options.rejectUnauthorized !== false
            : handshakeInit && handshakeInit.rejectUnauthorized !== undefined
              ? handshakeInit.rejectUnauthorized !== false
              : true;

        tlsStream = new WormholeTlsStream(rawStream, {
          sessionCache: this._options.sessionCache || sharedWebSocketTlsSessions,
          ...(this._options.tlsOptions || {}),
          host,
          port,
          alpnProtocols: ["http/1.1"],
          trustedCerts: effTrustedCerts,
          rejectUnauthorized: effRejectUnauthorized,
          now: this._options.now,
        });
        this._tlsStream = tlsStream;
        await tlsStream.ready;
        ioStream = tlsStream;
      }

      if (this._abortedBeforeOpen) {
        await closeStreamPair(tlsStream, rawStream);
        this._finishClose(1006, "", false);
        return;
      }
      this._ioStream = ioStream;

      const keyBytes = getCrypto().getRandomValues(new Uint8Array(16));
      const secKey = bytesToBase64(keyBytes);
      const expectedAccept = await computeWebSocketAccept(secKey);

      const reqTarget = (this._url.pathname || "/") + this._url.search;
      const hostHeader = formatHostHeader(this._url);
      assertNoCrLf("Host", hostHeader);

      const lines = [
        `GET ${reqTarget} HTTP/1.1`,
        `Host: ${hostHeader}`,
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Key: ${secKey}`,
        "Sec-WebSocket-Version: 13",
        "Pragma: no-cache",
        "Cache-Control: no-cache",
      ];

      const originHeader =
        this._options.origin !== undefined
          ? this._options.origin
          : handshakeInit && handshakeInit.origin !== undefined
            ? handshakeInit.origin
            : "";
      if (originHeader) {
        assertNoCrLf("Origin", String(originHeader));
        lines.push(`Origin: ${originHeader}`);
      }

      if (this._offeredProtocols.length > 0) {
        lines.push(`Sec-WebSocket-Protocol: ${this._offeredProtocols.join(", ")}`);
      }

      let cookieHeader = "";
      if (typeof this._options.cookieHeader === "string" && this._options.cookieHeader) {
        cookieHeader = this._options.cookieHeader;
      } else if (handshakeInit && typeof handshakeInit.cookies === "string" && handshakeInit.cookies) {
        cookieHeader = handshakeInit.cookies;
      } else if (this._options.cookieJar && typeof this._options.cookieJar.getCookieHeader === "function") {
        const nowMs = typeof this._options.now === "function" ? this._options.now() : Date.now();
        cookieHeader = this._options.cookieJar.getCookieHeader(this._url, { nowMs });
      }
      if (cookieHeader) {
        assertNoCrLf("Cookie", cookieHeader);
        lines.push(`Cookie: ${cookieHeader}`);
      }

      const userAgent =
        this._options.userAgent !== undefined
          ? this._options.userAgent
          : handshakeInit && handshakeInit.userAgent !== undefined
            ? handshakeInit.userAgent
            : "";
      if (userAgent) {
        assertNoCrLf("User-Agent", String(userAgent));
        lines.push(`User-Agent: ${userAgent}`);
      }

      if (this._options.headers) {
        const extraEntries = Array.isArray(this._options.headers)
          ? this._options.headers
          : Object.entries(this._options.headers);
        for (const [k, v] of extraEntries) {
          const name = String(k).trim();
          const val = String(v).trim();
          assertNoCrLf(name, name);
          assertNoCrLf(name, val);
          const lower = name.toLowerCase();
          if (
            lower === "host" ||
            lower === "upgrade" ||
            lower === "connection" ||
            lower === "sec-websocket-key" ||
            lower === "sec-websocket-version" ||
            lower === "sec-websocket-protocol" ||
            lower === "origin" ||
            lower === "cookie"
          ) {
            continue;
          }
          lines.push(`${name}: ${val}`);
        }
      }

      lines.push("", "");
      await ioStream.send(textEncoder.encode(lines.join("\r\n")));

      const maxHeaderBytes =
        Number.isInteger(this._options.maxHeaderBytes) && this._options.maxHeaderBytes > 0
          ? this._options.maxHeaderBytes
          : 64 * 1024;
      const reader = new BufferedStreamReader(ioStream, rawStream);
      const headBytes = await reader.readUntil(CRLFCRLF, maxHeaderBytes);
      if (headBytes === null) {
        throw new WormholeWebSocketError(
          "HANDSHAKE_EOF",
          "Connection closed before WebSocket handshake completed.",
          { closeCode: 1006 },
        );
      }

      const parsedHead = parseResponseHead(headBytes);
      if (parsedHead.status !== 101) {
        throw new WormholeWebSocketError(
          "HANDSHAKE_STATUS",
          `Unexpected HTTP status ${parsedHead.status} during WebSocket handshake.`,
          { closeCode: 1006 },
        );
      }

      if (!hasHeaderToken(parsedHead.headers.getAll("upgrade"), "websocket")) {
        throw new WormholeWebSocketError(
          "HANDSHAKE_UPGRADE",
          "Missing Upgrade: websocket header in handshake response.",
          { closeCode: 1006 },
        );
      }
      if (!hasHeaderToken(parsedHead.headers.getAll("connection"), "upgrade")) {
        throw new WormholeWebSocketError(
          "HANDSHAKE_CONNECTION",
          "Missing Connection: Upgrade header in handshake response.",
          { closeCode: 1006 },
        );
      }
      const acceptVal = (parsedHead.headers.get("sec-websocket-accept") || "").trim();
      if (acceptVal !== expectedAccept) {
        throw new WormholeWebSocketError(
          "HANDSHAKE_ACCEPT",
          "Invalid Sec-WebSocket-Accept header in handshake response.",
          { closeCode: 1006 },
        );
      }

      const extVal = (parsedHead.headers.get("sec-websocket-extensions") || "").trim();
      if (extVal) {
        throw new WormholeWebSocketError(
          "HANDSHAKE_EXTENSIONS",
          `Unexpected Sec-WebSocket-Extensions header: ${extVal}`,
          { closeCode: 1006 },
        );
      }

      const protoHeaders = parsedHead.headers.getAll("sec-websocket-protocol");
      if (this._offeredProtocols.length === 0) {
        if (protoHeaders.length > 0) {
          throw new WormholeWebSocketError(
            "HANDSHAKE_PROTOCOL",
            "Server returned Sec-WebSocket-Protocol when none was requested.",
            { closeCode: 1006 },
          );
        }
      } else {
        if (protoHeaders.length !== 1) {
          throw new WormholeWebSocketError(
            "HANDSHAKE_PROTOCOL",
            "Server did not negotiate a single Sec-WebSocket-Protocol.",
            { closeCode: 1006 },
          );
        }
        const selected = protoHeaders[0].trim();
        if (!selected || selected.includes(",") || !this._offeredProtocols.includes(selected)) {
          throw new WormholeWebSocketError(
            "HANDSHAKE_PROTOCOL",
            `Server selected unrequested subprotocol "${selected}".`,
            { closeCode: 1006 },
          );
        }
        this._protocol = selected;
      }

      const setCookies = parsedHead.headers.getSetCookie();
      if (setCookies.length > 0) {
        if (this._options.cookieJar && typeof this._options.cookieJar.setCookies === "function") {
          const nowMs = typeof this._options.now === "function" ? this._options.now() : Date.now();
          this._options.cookieJar.setCookies(this._url, setCookies, nowMs);
        }
        if (typeof this._options.onSetCookies === "function") {
          try {
            this._options.onSetCookies(this._url.href, setCookies);
          } catch {
            // Ignore cookie callback errors.
          }
        }
      }

      if (this._abortedBeforeOpen) {
        await closeStreamPair(tlsStream, rawStream);
        this._finishClose(1006, "", false);
        return;
      }

      this._readyState = WS_OPEN;
      this._resolveReady(this);
      this.dispatchEvent(makeEvent("open"));

      const decoder = new WebSocketFrameDecoder({
        maxMessageBytes: this._options.maxMessageBytes,
      });
      const targetOrigin = this._url.origin;

      const processChunk = async (chunk) => {
        const events = decoder.feed(chunk);
        for (const ev of events) {
          if (this._closedSettled) break;
          if (ev.kind === "text") {
            this.dispatchEvent(
              makeEvent("message", { data: ev.data, origin: targetOrigin }),
            );
            continue;
          }
          if (ev.kind === "binary") {
            let payloadData;
            if (this._binaryType === "arraybuffer" || typeof Blob === "undefined") {
              payloadData = ev.data.buffer.slice(
                ev.data.byteOffset,
                ev.data.byteOffset + ev.data.byteLength,
              );
            } else {
              payloadData = new Blob([ev.data]);
            }
            this.dispatchEvent(
              makeEvent("message", { data: payloadData, origin: targetOrigin }),
            );
            continue;
          }
          if (ev.kind === "ping") {
            if (this._readyState === WS_OPEN && !this._closeSent) {
              this._enqueueSend(0, async () => {
                if (this._readyState === WS_OPEN && !this._closeSent) {
                  await this._queueFrame(OPCODE_PONG, ev.payload);
                }
              });
            }
            continue;
          }
          if (ev.kind === "pong") {
            continue;
          }
          if (ev.kind === "error") {
            await this._sendProtocolFailure(ev.code, ev.reason);
            return false;
          }
          if (ev.kind === "close") {
            this._closeReceived = true;
            if (!this._closeSent) {
              this._closeSent = true;
              this._readyState = WS_CLOSING;
              const replyPayload =
                ev.code === 1005
                  ? EMPTY_BYTES
                  : encodeWebSocketClosePayload(
                      ev.code === 1000 || (ev.code >= 3000 && ev.code <= 4999) ? ev.code : 1000,
                      "",
                    );
              try {
                await this._enqueueSend(0, () => this._queueFrame(OPCODE_CLOSE, replyPayload));
              } catch {
                // Ignore close reply send failure.
              }
            }
            await closeStreamPair(tlsStream, rawStream).catch(() => {});
            this._finishClose(ev.code, ev.reason, true);
            return false;
          }
        }
        return true;
      };

      const leftover = reader.drainRemaining();
      if (leftover.byteLength > 0) {
        const cont = await processChunk(leftover);
        if (!cont) return;
      }

      while (!this._closedSettled) {
        const chunk = await ioStream.read();
        if (chunk === null) {
          await checkTunnelByteLimit(rawStream);
          break;
        }
        if (chunk.byteLength === 0) continue;
        const cont = await processChunk(chunk);
        if (!cont) return;
      }

      if (!this._closedSettled) {
        await closeStreamPair(tlsStream, rawStream).catch(() => {});
        this._finishClose(1006, "", false);
      }
    } catch (err) {
      await closeStreamPair(tlsStream, rawStream).catch(() => {});
      if (this._abortedBeforeOpen) {
        this._finishClose(1006, "", false);
        return;
      }
      if (err instanceof WormholeByteLimitError || (err && err.code === "BYTE_LIMIT")) {
        this._emitError(err);
        this._finishClose(1008, err.reason || "byte limit", false, err);
        return;
      }
      if (!this._closedSettled) {
        this._emitError(err);
        const closeCode = err && typeof err.closeCode === "number" ? err.closeCode : 1006;
        this._finishClose(closeCode, "", false, err);
      }
    }
  }
}

export async function connectWebSocket(url, protocolsOrOptions, maybeOptions) {
  const ws = new WormholeWebSocket(url, protocolsOrOptions, maybeOptions);
  await ws._readyPromise;
  return ws;
}
