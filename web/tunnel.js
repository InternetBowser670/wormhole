import { WormholeMuxSession } from "./mux.js";
import { buildMuxUrl, buildSessionProxyUrl, buildTunnelUrl, normalizeTunnelTarget } from "./url.js";

export const TUNNEL_SUBPROTOCOL = "wormhole-tunnel-v2";

function toUint8Array(data) {
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Tunnel payload must be an ArrayBuffer or TypedArray.");
}

export class WormholeTunnelStream {
  constructor(ws, meta) {
    this._ws = ws;
    this.url = meta.url;
    this.host = meta.host;
    this.port = meta.port;
    this.hostPort = meta.hostPort;
    this.state = "connecting";
    this.bytesSent = 0;
    this.bytesReceived = 0;

    this._dataListeners = new Set();
    this._closeListeners = new Set();
    this._errorListeners = new Set();
    this._readQueue = [];
    this._readQueueHead = 0;
    this._readWaiters = [];
    this._readWaitersHead = 0;
    this._closedInfo = null;

    try {
      this._ws.binaryType = "arraybuffer";
    } catch {
      // Some custom WebSocket shims set binaryType in constructor options.
    }

    let resolveReady;
    let rejectReady;
    this.ready = new Promise((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });

    let resolveClosed;
    this.closed = new Promise((resolve) => {
      resolveClosed = resolve;
    });

    let opened = false;

    const finishClose = (code, reason) => {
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
      while (this._readWaitersHead < this._readWaiters.length) {
        const waiter = this._readWaiters[this._readWaitersHead];
        this._readWaiters[this._readWaitersHead] = undefined;
        this._readWaitersHead += 1;
        waiter(null);
      }
      this._readWaiters.length = 0;
      this._readWaitersHead = 0;
      if (!opened) {
        rejectReady(new Error(info.reason || `Tunnel closed before open (${info.code})`));
      }
      for (const fn of this._closeListeners) {
        try {
          fn(info);
        } catch {
          // Isolate listener errors.
        }
      }
      resolveClosed(info);
    };

    const handleOpen = () => {
      opened = true;
      this.state = "open";
      resolveReady(this);
    };

    const handleMessage = (event) => {
      const raw = event && event.data !== undefined ? event.data : event;
      if (raw instanceof ArrayBuffer || ArrayBuffer.isView(raw)) {
        const chunk = toUint8Array(raw);
        this.bytesReceived += chunk.byteLength;
        if (this._readWaitersHead < this._readWaiters.length) {
          const waiter = this._readWaiters[this._readWaitersHead];
          this._readWaiters[this._readWaitersHead] = undefined;
          this._readWaitersHead += 1;
          if (this._readWaitersHead >= 64 && this._readWaitersHead * 2 >= this._readWaiters.length) {
            this._readWaiters = this._readWaiters.slice(this._readWaitersHead);
            this._readWaitersHead = 0;
          }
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
      } else if (typeof Blob !== "undefined" && raw instanceof Blob) {
        raw.arrayBuffer().then((buf) => handleMessage({ data: buf })).catch(() => {});
      }
    };

    const handleError = (event) => {
      const err = event instanceof Error ? event : new Error("Wormhole tunnel transport error");
      for (const fn of this._errorListeners) {
        try {
          fn(err);
        } catch {
          // Isolate listener errors.
        }
      }
      if (!opened) {
        rejectReady(err);
      }
    };

    const handleClose = (event) => {
      finishClose(event && event.code, event && event.reason);
    };

    if (typeof ws.addEventListener === "function") {
      ws.addEventListener("open", handleOpen);
      ws.addEventListener("message", handleMessage);
      ws.addEventListener("error", handleError);
      ws.addEventListener("close", handleClose);
    } else {
      ws.onopen = handleOpen;
      ws.onmessage = handleMessage;
      ws.onerror = handleError;
      ws.onclose = handleClose;
    }
  }

  static connect(options) {
    const {
      proxyBase,
      token,
      target,
      host,
      port,
      encodeTarget = false,
      WebSocketImpl = typeof WebSocket !== "undefined" ? WebSocket : null,
      subprotocol = TUNNEL_SUBPROTOCOL,
    } = options || {};

    if (!WebSocketImpl) {
      throw new Error("WebSocket is not available in this environment.");
    }
    const dest = target !== undefined && target !== null ? target : { host, port };
    const built = buildTunnelUrl(proxyBase, token, dest, { encodeTarget });
    if (!built.ok) {
      const err = new Error(`Invalid tunnel target: ${built.reason}`);
      err.reason = built.reason;
      throw err;
    }
    try {
      const proxyHost = new URL(proxyBase).hostname.toLowerCase();
      if (proxyHost && built.host === proxyHost) {
        const err = new Error("Refusing to tunnel to the proxy origin.");
        err.reason = "self-target";
        throw err;
      }
    } catch (err) {
      if (err && err.reason === "self-target") throw err;
    }
    const ws = subprotocol ? new WebSocketImpl(built.url, subprotocol) : new WebSocketImpl(built.url);
    return new WormholeTunnelStream(ws, built);
  }

  send(data) {
    if (this.state !== "open") {
      throw new Error(`Cannot send on tunnel in state "${this.state}".`);
    }
    const bytes = toUint8Array(data);
    this._ws.send(bytes);
    this.bytesSent += bytes.byteLength;
    return bytes.byteLength;
  }

  _dequeueRead() {
    if (this._readQueueHead >= this._readQueue.length) {
      return undefined;
    }
    const chunk = this._readQueue[this._readQueueHead];
    this._readQueue[this._readQueueHead] = undefined;
    this._readQueueHead += 1;
    if (this._readQueueHead >= 64 && this._readQueueHead * 2 >= this._readQueue.length) {
      this._readQueue = this._readQueue.slice(this._readQueueHead);
      this._readQueueHead = 0;
    }
    return chunk;
  }

  read() {
    if (this._readQueueHead < this._readQueue.length) {
      return Promise.resolve(this._dequeueRead());
    }
    if (this._closedInfo) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      this._readWaiters.push(resolve);
    });
  }

  async *[Symbol.asyncIterator]() {
    for (;;) {
      const chunk = await this.read();
      if (chunk === null) return;
      yield chunk;
    }
  }

  onData(listener) {
    this._dataListeners.add(listener);
    while (this._readQueueHead < this._readQueue.length) {
      const chunk = this._dequeueRead();
      try {
        listener(chunk);
      } catch {
        // Isolate listener errors.
      }
    }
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
    try {
      this._ws.close(code, reason);
    } catch {
      try {
        this._ws.close();
      } catch {
        // Already closing.
      }
    }
  }

  toWebStreams() {
    if (typeof ReadableStream === "undefined" || typeof WritableStream === "undefined") {
      throw new Error("Web Streams API is not available in this environment.");
    }
    const stream = this;
    const readable = new ReadableStream({
      async pull(controller) {
        const chunk = await stream.read();
        if (chunk === null) {
          controller.close();
        } else {
          controller.enqueue(chunk);
        }
      },
      cancel() {
        stream.close(1000, "cancelled");
      },
    });
    const writable = new WritableStream({
      async write(chunk) {
        await stream.ready;
        stream.send(chunk);
      },
      close() {
        stream.close(1000, "done");
      },
      abort() {
        stream.close(1000, "aborted");
      },
    });
    return { readable, writable };
  }
}

export class WormholeTransport {
  constructor({ proxyBase, token, encodeTarget = false, mode = "v1", mux = false, WebSocketImpl } = {}) {
    this.proxyBase = (typeof proxyBase === "string" ? proxyBase.trim() : "").replace(/\/+$/, "");
    this.token = typeof token === "string" ? token.trim() : "";
    this.encodeTarget = Boolean(encodeTarget);
    this.mode = mode === "v2" ? "v2" : "v1";
    this.mux = Boolean(mux);
    this._WebSocketImpl = WebSocketImpl;
    this._streams = new Set();
    this._muxSession = null;
  }

  buildHttpUrl(targetUrl) {
    return buildSessionProxyUrl(this.proxyBase, this.token, targetUrl, {
      encodeTarget: this.encodeTarget,
    });
  }

  buildTunnelUrl(targetOrHostPort) {
    return buildTunnelUrl(this.proxyBase, this.token, targetOrHostPort, {
      encodeTarget: this.encodeTarget,
    });
  }

  async openStream(targetOrOptions) {
    const opts =
      typeof targetOrOptions === "string"
        ? { target: targetOrOptions }
        : targetOrOptions || {};
    if (this.mux) {
      const dest = opts.target !== undefined && opts.target !== null ? opts.target : { host: opts.host, port: opts.port };
      const norm = normalizeTunnelTarget(dest);
      if (!norm.ok) {
        const err = new Error(`Invalid tunnel target: ${norm.reason}`);
        err.reason = norm.reason;
        throw err;
      }
      try {
        const proxyHost = new URL(this.proxyBase).hostname.toLowerCase();
        if (proxyHost && norm.host === proxyHost) {
          const err = new Error("Refusing to tunnel to the proxy origin.");
          err.reason = "self-target";
          throw err;
        }
      } catch (err) {
        if (err && err.reason === "self-target") throw err;
      }
      if (!this._muxSession) {
        const built = buildMuxUrl(this.proxyBase, this.token);
        if (!built.ok) {
          const err = new Error(`Invalid mux url: ${built.reason}`);
          err.reason = built.reason;
          throw err;
        }
        this._muxSession = new WormholeMuxSession({
          url: built.url,
          WebSocketImpl: opts.WebSocketImpl || this._WebSocketImpl,
        });
      }
      const stream = this._muxSession.openStream({ host: norm.host, port: norm.port });
      this._streams.add(stream);
      stream.onClose(() => {
        this._streams.delete(stream);
      });
      await stream.ready;
      return stream;
    }
    const stream = WormholeTunnelStream.connect({
      proxyBase: this.proxyBase,
      token: this.token,
      target: opts.target,
      host: opts.host,
      port: opts.port,
      encodeTarget: opts.encodeTarget !== undefined ? opts.encodeTarget : this.encodeTarget,
      WebSocketImpl: opts.WebSocketImpl || this._WebSocketImpl,
      subprotocol: opts.subprotocol !== undefined ? opts.subprotocol : TUNNEL_SUBPROTOCOL,
    });
    this._streams.add(stream);
    stream.onClose(() => {
      this._streams.delete(stream);
    });
    await stream.ready;
    return stream;
  }

  get activeStreamCount() {
    return this._streams.size;
  }

  closeAll(code = 1000, reason = "") {
    for (const stream of Array.from(this._streams)) {
      stream.close(code, reason);
    }
  }
}

export function attachTunnelBridge(win, transport, options = {}) {
  if (!win || typeof win.addEventListener !== "function" || !transport) {
    return () => {};
  }
  const allowedOrigins = Array.isArray(options.allowedOrigins) ? new Set(options.allowedOrigins) : null;
  const streams = new Map();

  const postTo = (source, origin, payload, transfer) => {
    if (!source || typeof source.postMessage !== "function") return;
    const targetOrigin = origin && origin !== "null" ? origin : "*";
    try {
      if (transfer && transfer.length > 0) {
        source.postMessage(payload, targetOrigin, transfer);
      } else {
        source.postMessage(payload, targetOrigin);
      }
    } catch {
      try {
        source.postMessage(payload, targetOrigin);
      } catch {
        // Parent window closed or inaccessible.
      }
    }
  };

  const onMessage = async (event) => {
    if (allowedOrigins && !allowedOrigins.has(event.origin)) return;
    const msg = event && event.data;
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;
    if (!msg.type.startsWith("wormhole:tunnel-")) return;

    const id = msg.id;
    const reply = (payload, transfer) => postTo(event.source, event.origin, payload, transfer);

    if (msg.type === "wormhole:tunnel-open") {
      if (id === undefined || id === null) return;
      if (streams.has(id)) {
        reply({ type: "wormhole:tunnel-error", id, reason: "duplicate-id", message: "Stream id already open." });
        return;
      }
      try {
        const stream = await transport.openStream({
          target: msg.target,
          host: msg.host,
          port: msg.port,
        });
        streams.set(id, stream);
        stream.onData((chunk) => {
          const isUnsharedFull =
            stream._dataListeners.size === 1 &&
            chunk.byteOffset === 0 &&
            chunk.byteLength === chunk.buffer.byteLength;
          const transferBuf = isUnsharedFull ? chunk.buffer : chunk.slice().buffer;
          reply({ type: "wormhole:tunnel-data", id, data: transferBuf }, [transferBuf]);
        });
        stream.onClose((info) => {
          streams.delete(id);
          reply({
            type: "wormhole:tunnel-closed",
            id,
            code: info.code,
            reason: info.reason,
            byteLimitExceeded: info.byteLimitExceeded,
            bytesSent: info.bytesSent,
            bytesReceived: info.bytesReceived,
          });
        });
        reply({
          type: "wormhole:tunnel-opened",
          id,
          host: stream.host,
          port: stream.port,
          hostPort: stream.hostPort,
        });
      } catch (err) {
        reply({
          type: "wormhole:tunnel-error",
          id,
          reason: (err && err.reason) || "connect-failed",
          message: err && err.message ? err.message : "Could not open tunnel stream.",
        });
      }
      return;
    }

    if (msg.type === "wormhole:tunnel-send") {
      const stream = streams.get(id);
      if (!stream) {
        reply({ type: "wormhole:tunnel-error", id, reason: "unknown-stream", message: "Stream is not open." });
        return;
      }
      try {
        stream.send(msg.data);
      } catch (err) {
        reply({
          type: "wormhole:tunnel-error",
          id,
          reason: "send-failed",
          message: err && err.message ? err.message : "Could not send on tunnel stream.",
        });
      }
      return;
    }

    if (msg.type === "wormhole:tunnel-close") {
      const stream = streams.get(id);
      if (stream) {
        streams.delete(id);
        stream.close(typeof msg.code === "number" ? msg.code : 1000, typeof msg.reason === "string" ? msg.reason : "");
      }
    }
  };

  win.addEventListener("message", onMessage);

  // Announce the frame's ready transport seam to the embedding parent window if embedded.
  if (win.parent && win.parent !== win) {
    postTo(win.parent, "*", {
      type: "wormhole:tunnel-ready",
      mode: transport.mode,
      proxyBase: transport.proxyBase,
      encodeTarget: transport.encodeTarget,
      subprotocol: TUNNEL_SUBPROTOCOL,
    });
  }

  return () => {
    win.removeEventListener("message", onMessage);
    for (const stream of streams.values()) {
      stream.close(1000, "bridge-detached");
    }
    streams.clear();
  };
}
