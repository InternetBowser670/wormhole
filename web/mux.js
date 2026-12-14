// One WebSocket per browse token. Each upstream TCP connection is a stream on that socket.
// Records: type byte, big-endian u32 stream id, payload. The server never opens a stream.

import { buildMuxUrl } from "./url.js";

export const MUX_SUBPROTOCOL = "wormhole-tunnel-mux-v1";
export const MUX_WINDOW = 256 * 1024;
export const MUX_MAX_DATA = 64 * 1024;
export const MUX_IDLE_MS = 60_000;

const TYPE_OPEN = 1;
const TYPE_OPEN_OK = 2;
const TYPE_OPEN_ERR = 3;
const TYPE_DATA = 4;
const TYPE_WINDOW = 5;
const TYPE_CLOSE = 6;
const TYPE_RESET = 7;

function u16(n) {
  return [(n >> 8) & 0xff, n & 0xff];
}

function u32(n) {
  return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}

export function encodeMuxRecord(type, streamId, payload) {
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(0);
  const out = new Uint8Array(5 + body.byteLength);
  out[0] = type;
  out.set(u32(streamId >>> 0), 1);
  if (body.byteLength > 0) out.set(body, 5);
  return out;
}

export function decodeMuxRecord(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (buf.byteLength < 5) return null;
  const type = buf[0];
  if (type < TYPE_OPEN || type > TYPE_RESET) return null;
  const streamId = (buf[1] << 24) | (buf[2] << 16) | (buf[3] << 8) | buf[4];
  return { type, streamId: streamId >>> 0, payload: buf.subarray(5) };
}

export function encodeMuxOpen(streamId, port, host) {
  const hostBytes = new TextEncoder().encode(host);
  const payload = new Uint8Array(4 + hostBytes.byteLength);
  payload.set(u16(port), 0);
  payload.set(u16(hostBytes.byteLength), 2);
  payload.set(hostBytes, 4);
  return encodeMuxRecord(TYPE_OPEN, streamId, payload);
}

function encodeWindow(streamId, credit) {
  return encodeMuxRecord(TYPE_WINDOW, streamId, new Uint8Array(u32(credit >>> 0)));
}

function encodeReset(streamId, code, reason) {
  const reasonBytes = new TextEncoder().encode(String(reason || "").slice(0, 180));
  const payload = new Uint8Array(2 + reasonBytes.byteLength);
  payload.set(u16(code), 0);
  payload.set(reasonBytes, 2);
  return encodeMuxRecord(TYPE_RESET, streamId, payload);
}

function readU16(bytes, off) {
  return (bytes[off] << 8) | bytes[off + 1];
}

function readU32(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

// A stream may live for hours. Drop references as soon as each item is
// consumed and compact occasionally even when the queue never empties.
function advance(queue, head) {
  queue[head++] = undefined;
  if (head === queue.length) {
    queue.length = 0;
    return 0;
  }
  if (head >= 64 && head * 2 >= queue.length) {
    queue.splice(0, head);
    return 0;
  }
  return head;
}

class MuxStream {
  constructor(session, id, host, port) {
    this._session = session;
    this.id = id;
    this.host = host;
    this.port = port;
    this.hostPort = host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
    this.state = "connecting";
    this.bytesSent = 0;
    this.bytesReceived = 0;
    this._out = [];
    this._outHead = 0;
    this._readQueue = [];
    this._readQueueHead = 0;
    this._readWaiters = [];
    this._readWaitersHead = 0;
    this._dataListeners = new Set();
    this._closeListeners = new Set();
    this._errorListeners = new Set();
    this._closedInfo = null;
    this._sendCredit = 0;
    this._openedOnce = false;
    let resolveReady;
    let rejectReady;
    this.ready = new Promise((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });
    this._resolveReady = resolveReady;
    this._rejectReady = rejectReady;
    let resolveClosed;
    this.closed = new Promise((resolve) => {
      resolveClosed = resolve;
    });
    this._resolveClosed = resolveClosed;
  }

  send(data) {
    if (this.state === "closed" || this.state === "closing") {
      throw new Error(`Cannot send on tunnel in state "${this.state}".`);
    }
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    this._out.push(bytes);
    this._session._pump(this);
    return bytes.byteLength;
  }

  read() {
    if (this._readQueueHead < this._readQueue.length) {
      const chunk = this._readQueue[this._readQueueHead];
      this._readQueueHead = advance(this._readQueue, this._readQueueHead);
      return Promise.resolve(chunk);
    }
    if (this._closedInfo) return Promise.resolve(null);
    return new Promise((resolve) => {
      this._readWaiters.push(resolve);
    });
  }

  onData(listener) {
    this._dataListeners.add(listener);
    return () => this._dataListeners.delete(listener);
  }

  onClose(listener) {
    this._closeListeners.add(listener);
    if (this._closedInfo) {
      try {
        listener(this._closedInfo);
      } catch {
        // Isolate listener errors.
      }
    }
    return () => this._closeListeners.delete(listener);
  }

  onError(listener) {
    this._errorListeners.add(listener);
    return () => this._errorListeners.delete(listener);
  }

  close(code = 1000, reason = "") {
    if (this.state === "closed" || this.state === "closing") return;
    this.state = "closing";
    this._session._sendRecord(encodeMuxRecord(TYPE_CLOSE, this.id));
    this._finish(code, reason);
  }

  _deliver(chunk) {
    const byteLength = chunk.byteLength;
    this.bytesReceived += byteLength;
    if (this._readWaitersHead < this._readWaiters.length) {
      const waiter = this._readWaiters[this._readWaitersHead];
      this._readWaitersHead = advance(this._readWaiters, this._readWaitersHead);
      waiter(chunk);
    } else if (this._dataListeners.size === 0) {
      this._readQueue.push(chunk);
    }
    for (const fn of this._dataListeners) {
      try {
        fn(chunk);
      } catch {
        // Isolate listener errors.
      }
    }
    if (byteLength > 0) {
      this._session._sendRecord(encodeWindow(this.id, byteLength));
    }
  }

  _opened() {
    if (this.state !== "connecting") return;
    this.state = "open";
    this._openedOnce = true;
    this._sendCredit = MUX_WINDOW;
    this._resolveReady(this);
    this._session._pump(this);
  }

  _fail(code, reason) {
    this._finish(code, reason);
  }

  _finish(code, reason) {
    if (this._closedInfo) return;
    this.state = "closed";
    const info = {
      code: typeof code === "number" ? code : 1006,
      reason: typeof reason === "string" ? reason : "",
      byteLimitExceeded: code === 1008,
      bytesSent: this.bytesSent,
      bytesReceived: this.bytesReceived,
    };
    this._closedInfo = info;
    this._out.length = 0;
    this._outHead = 0;
    if (!this._openedOnce) {
      this._rejectReady(Object.assign(new Error(info.reason || "mux stream closed"), { code: info.code }));
    }
    while (this._readWaitersHead < this._readWaiters.length) {
      const waiter = this._readWaiters[this._readWaitersHead];
      this._readWaitersHead = advance(this._readWaiters, this._readWaitersHead);
      waiter(null);
    }
    for (const fn of this._closeListeners) {
      try {
        fn(info);
      } catch {
        // Isolate listener errors.
      }
    }
    this._resolveClosed(info);
    this._session._drop(this.id);
  }
}

export class WormholeMuxSession {
  constructor({ url, WebSocketImpl, idleMs = MUX_IDLE_MS } = {}) {
    this.url = url;
    this._WebSocketImpl = WebSocketImpl || (typeof WebSocket !== "undefined" ? WebSocket : null);
    this._idleMs = idleMs;
    this._ws = null;
    this._connecting = null;
    this._streams = new Map();
    this._nextId = 0;
    this._idleTimer = null;
  }

  openStream({ host, port }) {
    const id = ++this._nextId;
    const stream = new MuxStream(this, id, String(host || "").toLowerCase(), Number(port));
    this._streams.set(id, stream);
    this._armIdle();
    this._ensureSocket()
      .then(() => {
        if (stream.state !== "connecting") return;
        this._sendRecord(encodeMuxOpen(id, stream.port, stream.host));
      })
      .catch((err) => {
        stream._fail(1006, err && err.message ? err.message : "mux connect failed");
      });
    return stream;
  }

  _drop(id) {
    this._streams.delete(id);
    this._armIdle();
  }

  _armIdle() {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
    if (this._streams.size > 0 || !this._ws) return;
    this._idleTimer = setTimeout(() => {
      this._idleTimer = null;
      if (this._streams.size === 0 && this._ws) {
        try {
          this._ws.close(1000, "idle");
        } catch {
          // Already closing.
        }
        this._ws = null;
      }
    }, this._idleMs);
    if (this._idleTimer && typeof this._idleTimer.unref === "function") this._idleTimer.unref();
  }

  _ensureSocket() {
    if (this._ws && this._ws.readyState === 1) return Promise.resolve();
    if (this._connecting) return this._connecting;
    if (!this._WebSocketImpl) return Promise.reject(new Error("WebSocket is not available in this environment."));
    this._connecting = new Promise((resolve, reject) => {
      let ws;
      try {
        ws = new this._WebSocketImpl(this.url, MUX_SUBPROTOCOL);
      } catch (err) {
        this._connecting = null;
        reject(err);
        return;
      }
      try {
        ws.binaryType = "arraybuffer";
      } catch {
        // Shim may not allow the assignment.
      }
      const fail = (err) => {
        if (this._ws === ws) this._ws = null;
        this._connecting = null;
        reject(err);
      };
      ws.addEventListener("open", () => {
        this._ws = ws;
        this._connecting = null;
        resolve();
        this._armIdle();
      });
      ws.addEventListener("message", (event) => this._onMessage(event));
      ws.addEventListener("error", () => fail(new Error("mux socket error")));
      ws.addEventListener("close", (event) => {
        const code = event && typeof event.code === "number" ? event.code : 1006;
        const reason = event && typeof event.reason === "string" ? event.reason : "";
        if (this._connecting) fail(new Error(reason || `mux closed (${code})`));
        this._failAll(code, reason);
      });
    });
    return this._connecting;
  }

  _failAll(code, reason) {
    this._ws = null;
    for (const stream of Array.from(this._streams.values())) {
      stream._fail(code === 1008 ? 1008 : code || 1006, reason || "mux socket closed");
    }
  }

  _sendRecord(bytes) {
    if (!this._ws || this._ws.readyState !== 1) return;
    this._ws.send(bytes);
  }

  _pump(stream) {
    if (stream.state !== "open" || !this._ws || this._ws.readyState !== 1) return;
    while (stream._outHead < stream._out.length && stream._sendCredit > 0) {
      let chunk = stream._out[stream._outHead];
      if (chunk.byteLength > stream._sendCredit || chunk.byteLength > MUX_MAX_DATA) {
        const n = Math.min(stream._sendCredit, MUX_MAX_DATA);
        stream._out[stream._outHead] = chunk.subarray(n);
        chunk = chunk.subarray(0, n);
      } else {
        stream._outHead = advance(stream._out, stream._outHead);
      }
      stream._sendCredit -= chunk.byteLength;
      stream.bytesSent += chunk.byteLength;
      this._sendRecord(encodeMuxRecord(TYPE_DATA, stream.id, chunk));
    }
  }

  _onMessage(event) {
    const raw = event && event.data !== undefined ? event.data : event;
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    const rec = decodeMuxRecord(bytes);
    if (!rec) {
      this._sendRecord(encodeReset(0, 1002, "bad record"));
      try {
        this._ws.close(1002, "protocol error");
      } catch {
        // Ignore.
      }
      return;
    }
    const stream = this._streams.get(rec.streamId);
    if (!stream) return;
    if (rec.type === TYPE_OPEN_OK) {
      stream._opened();
      return;
    }
    if (rec.type === TYPE_OPEN_ERR) {
      const status = rec.payload.byteLength >= 2 ? readU16(rec.payload, 0) : 502;
      const reason = new TextDecoder().decode(rec.payload.subarray(2));
      const code = status === 403 && /byte limit/i.test(reason) ? 1008 : 1006;
      stream._fail(code, reason || `open failed (${status})`);
      return;
    }
    if (rec.type === TYPE_DATA) {
      if (rec.payload.byteLength > 0) stream._deliver(rec.payload.slice());
      return;
    }
    if (rec.type === TYPE_WINDOW) {
      if (rec.payload.byteLength !== 4) return;
      const credit = readU32(rec.payload, 0);
      const room = MUX_WINDOW - stream._sendCredit;
      const added = room > 0 ? Math.min(room, credit) : 0;
      if (added > 0) stream._sendCredit += added;
      if (added > 0 && typeof stream.onCredit === "function") {
        try {
          stream.onCredit(added);
        } catch {
          // Isolate bridge errors.
        }
      }
      this._pump(stream);
      return;
    }
    if (rec.type === TYPE_CLOSE) {
      stream._finish(1000, "");
      return;
    }
    if (rec.type === TYPE_RESET) {
      const code = rec.payload.byteLength >= 2 ? readU16(rec.payload, 0) : 1006;
      const reason = new TextDecoder().decode(rec.payload.subarray(2));
      stream._fail(code, reason);
    }
  }
}

export function createMuxTransport({ proxyBase, token, WebSocketImpl } = {}) {
  const built = buildMuxUrl(proxyBase, token);
  if (!built.ok) {
    throw new Error(`Invalid mux url: ${built.reason}`);
  }
  const session = new WormholeMuxSession({ url: built.url, WebSocketImpl });
  return {
    mux: true,
    async openStream(opts) {
      const stream = session.openStream(opts || {});
      await stream.ready;
      return stream;
    },
    closeAll(code = 1000, reason = "") {
      for (const stream of Array.from(session._streams.values())) stream.close(code, reason);
    },
  };
}
