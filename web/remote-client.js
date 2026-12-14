import { buildRemoteWsUrl } from "./url.js";

export const REMOTE_SUBPROTOCOL = "wormhole-remote-v1";
export const REMOTE_FRAME_MAGIC_0 = 0x57; // 'W'
export const REMOTE_FRAME_MAGIC_1 = 0x48; // 'H'
export const REMOTE_FRAME_VERSION = 0x01;
export const REMOTE_FRAME_HEADER_BYTES = 12;

export const REMOTE_FRAME_FORMAT_JPEG = 1;
export const REMOTE_FRAME_FORMAT_PNG = 2;
export const REMOTE_FRAME_FORMAT_WEBP = 3;

const FORMAT_TO_MIME = new Map([
  [REMOTE_FRAME_FORMAT_JPEG, "image/jpeg"],
  [REMOTE_FRAME_FORMAT_PNG, "image/png"],
  [REMOTE_FRAME_FORMAT_WEBP, "image/webp"],
]);

function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return null;
}

export function parseRemoteFramePacket(arrayBuffer) {
  const bytes = toUint8Array(arrayBuffer);
  if (!bytes || bytes.byteLength < REMOTE_FRAME_HEADER_BYTES) {
    return null;
  }
  if (
    bytes[0] !== REMOTE_FRAME_MAGIC_0 ||
    bytes[1] !== REMOTE_FRAME_MAGIC_1 ||
    bytes[2] !== REMOTE_FRAME_VERSION
  ) {
    return null;
  }
  const format = bytes[3];
  const mimeType = FORMAT_TO_MIME.get(format);
  if (!mimeType) {
    return null;
  }
  const frameId =
    ((bytes[4] << 24) | (bytes[5] << 16) | (bytes[6] << 8) | bytes[7]) >>> 0;
  const width = (bytes[8] << 8) | bytes[9];
  const height = (bytes[10] << 8) | bytes[11];
  const payload = bytes.subarray(REMOTE_FRAME_HEADER_BYTES);
  return {
    version: REMOTE_FRAME_VERSION,
    format,
    mimeType,
    frameId,
    width,
    height,
    payload,
  };
}

export function encodeRemoteFramePacket({
  format = REMOTE_FRAME_FORMAT_JPEG,
  frameId = 1,
  width = 1280,
  height = 720,
  payload = new Uint8Array(0),
} = {}) {
  const body = toUint8Array(payload) || new Uint8Array(0);
  const out = new Uint8Array(REMOTE_FRAME_HEADER_BYTES + body.byteLength);
  out[0] = REMOTE_FRAME_MAGIC_0;
  out[1] = REMOTE_FRAME_MAGIC_1;
  out[2] = REMOTE_FRAME_VERSION;
  out[3] = format & 0xff;
  const id = frameId >>> 0;
  out[4] = (id >>> 24) & 0xff;
  out[5] = (id >>> 16) & 0xff;
  out[6] = (id >>> 8) & 0xff;
  out[7] = id & 0xff;
  out[8] = (width >>> 8) & 0xff;
  out[9] = width & 0xff;
  out[10] = (height >>> 8) & 0xff;
  out[11] = height & 0xff;
  if (body.byteLength > 0) {
    out.set(body, REMOTE_FRAME_HEADER_BYTES);
  }
  return out;
}

function getModifiers(ev) {
  if (!ev) return 0;
  return (
    (ev.altKey ? 1 : 0) |
    (ev.ctrlKey ? 2 : 0) |
    (ev.metaKey ? 4 : 0) |
    (ev.shiftKey ? 8 : 0)
  );
}

function mapMouseButton(button) {
  switch (button) {
    case 0:
      return "left";
    case 1:
      return "middle";
    case 2:
      return "right";
    default:
      return "none";
  }
}

export class WormholeRemoteClient {
  constructor(options = {}) {
    this.proxyBase = String(options.proxyBase || "").trim().replace(/\/+$/, "");
    this.token = String(options.token || "").trim();
    this.initialUrl = String(options.url || "").trim();
    this.returnMode = String(options.returnMode || "v2");
    this.cookies = Array.isArray(options.cookies) ? options.cookies : [];
    this.wsPath = typeof options.wsPath === "string" ? options.wsPath : "";

    this._WebSocketImpl =
      options.WebSocketImpl ||
      (typeof globalThis.WebSocket === "function" ? globalThis.WebSocket : null);
    this._ResizeObserverImpl =
      options.ResizeObserverImpl !== undefined
        ? options.ResizeObserverImpl
        : typeof globalThis.ResizeObserver === "function"
          ? globalThis.ResizeObserver
          : null;
    this._createImageBitmap =
      options.createImageBitmapImpl !== undefined
        ? options.createImageBitmapImpl
        : typeof globalThis.createImageBitmap === "function"
          ? globalThis.createImageBitmap.bind(globalThis)
          : null;
    this._ImageImpl =
      options.ImageImpl !== undefined
        ? options.ImageImpl
        : typeof globalThis.Image === "function"
          ? globalThis.Image
          : null;
    this._URLImpl =
      options.URLImpl !== undefined
        ? options.URLImpl
        : typeof globalThis.URL === "function"
          ? globalThis.URL
          : null;
    this._BlobImpl =
      options.BlobImpl !== undefined
        ? options.BlobImpl
        : typeof globalThis.Blob === "function"
          ? globalThis.Blob
          : null;
    this._win = options.win || (typeof window !== "undefined" ? window : null);

    this._canvas = null;
    this._ctx = null;
    this._ws = null;
    this._resizeObserver = null;
    this._detachCanvasListeners = null;
    this._rendering = false;
    this._pendingPacket = null;
    this._nextBinarySeq = 0;
    this._latestBinarySeq = -1;
    this._mouseMoveIntervalMs =
      typeof options.mouseMoveIntervalMs === "number" && options.mouseMoveIntervalMs >= 0
        ? options.mouseMoveIntervalMs
        : 16;
    this._lastMouseMoveSentAt = 0;
    this._lastMouseMoveKey = "";
    this._pendingMouseMove = null;
    this._mouseMoveTimer = null;
    this._resizeDebounceMs =
      typeof options.resizeDebounceMs === "number" && options.resizeDebounceMs >= 0
        ? options.resizeDebounceMs
        : 80;
    this._lastResizeSentAt = 0;
    this._pendingResize = null;
    this._resizeTimer = null;
    this._cookiesPromise =
      options.cookiesPromise && typeof options.cookiesPromise.then === "function"
        ? options.cookiesPromise
        : options.cookies && typeof options.cookies.then === "function"
          ? options.cookies
          : null;
    this._closed = false;
    this._connected = false;
    this._closedInfo = null;
    this._listeners = new Map();

    this.currentUrl = this.initialUrl;
    this.title = "";
    this.canGoBack = false;
    this.canGoForward = false;

    const initialSize = this._measureViewport(options.canvas || null, options);
    this._width = initialSize.width;
    this._height = initialSize.height;
    this._dpr = initialSize.dpr;

    this._callbacks = {
      onReady: typeof options.onReady === "function" ? options.onReady : null,
      onNav: typeof options.onNav === "function" ? options.onNav : null,
      onHandoff: typeof options.onHandoff === "function" ? options.onHandoff : null,
      onError: typeof options.onError === "function" ? options.onError : null,
      onClose: typeof options.onClose === "function" ? options.onClose : null,
      onFrame: typeof options.onFrame === "function" ? options.onFrame : null,
    };

    if (options.canvas) {
      this.attachCanvas(options.canvas);
    }
  }

  _measureViewport(canvas, overrides = {}) {
    const winDpr =
      this._win && typeof this._win.devicePixelRatio === "number" && this._win.devicePixelRatio > 0
        ? this._win.devicePixelRatio
        : 1;
    const dpr =
      typeof overrides.dpr === "number" && overrides.dpr > 0 ? overrides.dpr : winDpr;

    let width =
      typeof overrides.width === "number" && overrides.width > 0
        ? Math.round(overrides.width)
        : 0;
    let height =
      typeof overrides.height === "number" && overrides.height > 0
        ? Math.round(overrides.height)
        : 0;

    if ((!width || !height) && canvas) {
      const rect =
        typeof canvas.getBoundingClientRect === "function"
          ? canvas.getBoundingClientRect()
          : null;
      const cw = rect && rect.width > 0 ? rect.width : canvas.clientWidth || canvas.width || 0;
      const ch = rect && rect.height > 0 ? rect.height : canvas.clientHeight || canvas.height || 0;
      if (!width && cw > 0) width = Math.round(cw);
      if (!height && ch > 0) height = Math.round(ch);
    }
    if (!width && this._win && this._win.innerWidth > 0) {
      width = Math.round(this._win.innerWidth);
    }
    if (!height && this._win && this._win.innerHeight > 0) {
      height = Math.round(this._win.innerHeight);
    }
    return {
      width: Math.max(1, width || 1280),
      height: Math.max(1, height || 720),
      dpr,
    };
  }

  addEventListener(type, fn) {
    if (typeof fn !== "function") return;
    let set = this._listeners.get(type);
    if (!set) {
      set = new Set();
      this._listeners.set(type, set);
    }
    set.add(fn);
  }

  removeEventListener(type, fn) {
    const set = this._listeners.get(type);
    if (set) set.delete(fn);
  }

  _emit(type, payload) {
    const cbName =
      "on" + type.charAt(0).toUpperCase() + type.slice(1);
    const cb = this._callbacks[cbName];
    if (typeof cb === "function") {
      try {
        cb(payload);
      } catch {
        // Isolate callback errors.
      }
    }
    const set = this._listeners.get(type);
    if (set) {
      for (const fn of set) {
        try {
          fn(payload);
        } catch {
          // Isolate listener errors.
        }
      }
    }
  }

  _canvasPoint(ev) {
    if (!this._canvas || typeof this._canvas.getBoundingClientRect !== "function") {
      return {
        x: Math.max(0, Math.round(ev?.offsetX ?? ev?.clientX ?? 0)),
        y: Math.max(0, Math.round(ev?.offsetY ?? ev?.clientY ?? 0)),
      };
    }
    const rect = this._canvas.getBoundingClientRect();
    const rectW = rect && rect.width > 0 ? rect.width : this._width;
    const rectH = rect && rect.height > 0 ? rect.height : this._height;
    const rawX = (ev?.clientX ?? 0) - (rect?.left ?? 0);
    const rawY = (ev?.clientY ?? 0) - (rect?.top ?? 0);
    return {
      x: Math.max(0, Math.round((rawX * this._width) / rectW)),
      y: Math.max(0, Math.round((rawY * this._height) / rectH)),
    };
  }

  attachCanvas(canvas) {
    if (this._detachCanvasListeners) {
      this._detachCanvasListeners();
      this._detachCanvasListeners = null;
    }
    if (this._resizeObserver) {
      this._resizeObserver.disconnect?.();
      this._resizeObserver = null;
    }

    this._canvas = canvas || null;
    this._ctx =
      canvas && typeof canvas.getContext === "function"
        ? canvas.getContext("2d", { alpha: false })
        : null;
    if (!canvas) return;

    const measured = this._measureViewport(canvas, { dpr: this._dpr });
    this._width = measured.width;
    this._height = measured.height;
    this._dpr = measured.dpr;

    const onMouseMove = (ev) => {
      const pt = this._canvasPoint(ev);
      const buttons = Number(ev?.buttons || 0);
      const modifiers = getModifiers(ev);
      const key = `${pt.x},${pt.y},${buttons},${modifiers}`;
      const msg = {
        type: "mouse",
        action: "move",
        x: pt.x,
        y: pt.y,
        button: "none",
        buttons,
        clickCount: 0,
        modifiers,
      };
      if (this._mouseMoveIntervalMs === 0) {
        if (key === this._lastMouseMoveKey) return;
        this._lastMouseMoveKey = key;
        this.send(msg);
        return;
      }
      if (this._pendingMouseMove) {
        this._pendingMouseMove = msg;
        return;
      }
      if (key === this._lastMouseMoveKey) return;
      const now = Date.now();
      const elapsed = now - this._lastMouseMoveSentAt;
      if (elapsed >= this._mouseMoveIntervalMs) {
        this._lastMouseMoveSentAt = now;
        this._lastMouseMoveKey = key;
        this.send(msg);
        return;
      }
      this._pendingMouseMove = msg;
      const delay = Math.max(1, this._mouseMoveIntervalMs - elapsed);
      this._mouseMoveTimer = setTimeout(() => {
        this._mouseMoveTimer = null;
        this._flushMouseMove();
      }, delay);
      this._mouseMoveTimer.unref?.();
    };

    const onMouseDown = (ev) => {
      this._flushMouseMove();
      this._lastMouseMoveKey = "";
      if (typeof canvas.focus === "function") {
        try {
          canvas.focus({ preventScroll: true });
        } catch {
          canvas.focus();
        }
      }
      const pt = this._canvasPoint(ev);
      this.send({
        type: "mouse",
        action: "down",
        x: pt.x,
        y: pt.y,
        button: mapMouseButton(ev?.button),
        buttons: Number(ev?.buttons || 0),
        clickCount: typeof ev?.detail === "number" && ev.detail > 0 ? ev.detail : 1,
        modifiers: getModifiers(ev),
      });
    };

    const onMouseUp = (ev) => {
      this._flushMouseMove();
      this._lastMouseMoveKey = "";
      const pt = this._canvasPoint(ev);
      this.send({
        type: "mouse",
        action: "up",
        x: pt.x,
        y: pt.y,
        button: mapMouseButton(ev?.button),
        buttons: Number(ev?.buttons || 0),
        clickCount: typeof ev?.detail === "number" && ev.detail > 0 ? ev.detail : 1,
        modifiers: getModifiers(ev),
      });
    };

    const onContextMenu = (ev) => {
      ev?.preventDefault?.();
    };

    const onWheel = (ev) => {
      this._flushMouseMove();
      ev?.preventDefault?.();
      const pt = this._canvasPoint(ev);
      this.send({
        type: "wheel",
        x: pt.x,
        y: pt.y,
        deltaX: Number(ev?.deltaX || 0),
        deltaY: Number(ev?.deltaY || 0),
        modifiers: getModifiers(ev),
      });
    };

    const onKeyDown = (ev) => {
      const key = typeof ev?.key === "string" ? ev.key : "";
      const hasPrimaryMod = Boolean(ev?.ctrlKey || ev?.metaKey);
      // Let native paste event fire on Ctrl/Cmd+V without swallowing it.
      if (hasPrimaryMod && !ev?.altKey && key.toLowerCase() === "v") {
        return;
      }
      ev?.preventDefault?.();
      const text = !hasPrimaryMod && !ev?.altKey && key.length === 1 ? key : "";
      this.send({
        type: "key",
        action: "down",
        key,
        code: typeof ev?.code === "string" ? ev.code : "",
        text,
        keyCode: Number(ev?.keyCode || ev?.which || 0),
        modifiers: getModifiers(ev),
        repeat: Boolean(ev?.repeat),
      });
    };

    const onKeyUp = (ev) => {
      const key = typeof ev?.key === "string" ? ev.key : "";
      const hasPrimaryMod = Boolean(ev?.ctrlKey || ev?.metaKey);
      if (hasPrimaryMod && !ev?.altKey && key.toLowerCase() === "v") {
        return;
      }
      ev?.preventDefault?.();
      this.send({
        type: "key",
        action: "up",
        key,
        code: typeof ev?.code === "string" ? ev.code : "",
        text: "",
        keyCode: Number(ev?.keyCode || ev?.which || 0),
        modifiers: getModifiers(ev),
        repeat: false,
      });
    };

    const onPaste = (ev) => {
      const text =
        ev?.clipboardData && typeof ev.clipboardData.getData === "function"
          ? ev.clipboardData.getData("text/plain")
          : "";
      if (text) {
        ev?.preventDefault?.();
        this.sendText(text);
      }
    };

    const onCompositionEnd = (ev) => {
      if (typeof ev?.data === "string" && ev.data) {
        this.sendText(ev.data);
      }
    };

    const bindings = [
      ["mousemove", onMouseMove],
      ["mousedown", onMouseDown],
      ["mouseup", onMouseUp],
      ["contextmenu", onContextMenu],
      ["wheel", onWheel, { passive: false }],
      ["keydown", onKeyDown],
      ["keyup", onKeyUp],
      ["paste", onPaste],
      ["compositionend", onCompositionEnd],
    ];

    if (typeof canvas.addEventListener === "function") {
      for (const [type, fn, opts] of bindings) {
        canvas.addEventListener(type, fn, opts);
      }
      this._detachCanvasListeners = () => {
        if (typeof canvas.removeEventListener !== "function") return;
        for (const [type, fn, opts] of bindings) {
          canvas.removeEventListener(type, fn, opts);
        }
      };
    }

    if (typeof this._ResizeObserverImpl === "function") {
      const observer = new this._ResizeObserverImpl((entries) => {
        const entry = Array.isArray(entries) && entries[0];
        const box = entry && entry.contentRect ? entry.contentRect : null;
        const size = this._measureViewport(canvas, {
          width: box && box.width > 0 ? box.width : undefined,
          height: box && box.height > 0 ? box.height : undefined,
        });
        if (
          size.width === this._width &&
          size.height === this._height &&
          size.dpr === this._dpr
        ) {
          return;
        }
        if (!this._connected || this._resizeDebounceMs === 0) {
          this.resize(size.width, size.height, size.dpr);
          return;
        }
        const now = Date.now();
        const elapsed = now - this._lastResizeSentAt;
        if (!this._resizeTimer && elapsed >= this._resizeDebounceMs) {
          this._lastResizeSentAt = now;
          this.resize(size.width, size.height, size.dpr);
          return;
        }
        this._pendingResize = size;
        if (!this._resizeTimer) {
          const delay = Math.max(1, this._resizeDebounceMs - elapsed);
          this._resizeTimer = setTimeout(() => {
            this._resizeTimer = null;
            const next = this._pendingResize;
            this._pendingResize = null;
            if (
              !this._closed &&
              next &&
              (next.width !== this._width ||
                next.height !== this._height ||
                next.dpr !== this._dpr)
            ) {
              this._lastResizeSentAt = Date.now();
              this.resize(next.width, next.height, next.dpr);
            }
          }, delay);
          this._resizeTimer.unref?.();
        }
      });
      if (typeof observer.observe === "function") {
        observer.observe(canvas);
        this._resizeObserver = observer;
      }
    }
  }

  _flushMouseMove() {
    if (this._mouseMoveTimer) {
      clearTimeout(this._mouseMoveTimer);
      this._mouseMoveTimer = null;
    }
    const msg = this._pendingMouseMove;
    this._pendingMouseMove = null;
    if (!msg || this._closed) return;
    const key = `${msg.x},${msg.y},${msg.buttons},${msg.modifiers}`;
    if (key === this._lastMouseMoveKey) return;
    this._lastMouseMoveKey = key;
    this._lastMouseMoveSentAt = Date.now();
    this.send(msg);
  }

  _syncCanvasSize(width, height) {
    if (!this._canvas || width <= 0 || height <= 0) return;
    if (this._canvas.width !== width) {
      this._canvas.width = width;
    }
    if (this._canvas.height !== height) {
      this._canvas.height = height;
    }
  }

  async _renderPacket(packet) {
    if (this._closed) return;

    let drew = false;
    if (this._canvas && this._ctx && packet.payload.byteLength > 0 && this._BlobImpl) {
      const blob = new this._BlobImpl([packet.payload], { type: packet.mimeType });
      if (typeof this._createImageBitmap === "function") {
        let bitmap = null;
        try {
          bitmap = await this._createImageBitmap(blob);
          if (!this._closed && bitmap) {
            this._syncCanvasSize(packet.width, packet.height);
            this._ctx.drawImage(
              bitmap,
              0,
              0,
              this._canvas.width || packet.width,
              this._canvas.height || packet.height,
            );
            drew = true;
          }
        } catch {
          // Fall back or skip corrupt frame.
        } finally {
          bitmap?.close?.();
        }
      } else if (
        typeof this._ImageImpl === "function" &&
        this._URLImpl &&
        typeof this._URLImpl.createObjectURL === "function"
      ) {
        const objUrl = this._URLImpl.createObjectURL(blob);
        try {
          await new Promise((resolve) => {
            const img = new this._ImageImpl();
            img.onload = () => {
              if (!this._closed && this._ctx) {
                this._syncCanvasSize(packet.width, packet.height);
                this._ctx.drawImage(
                  img,
                  0,
                  0,
                  this._canvas.width || packet.width,
                  this._canvas.height || packet.height,
                );
                drew = true;
              }
              resolve();
            };
            img.onerror = () => resolve();
            img.src = objUrl;
          });
        } finally {
          this._URLImpl.revokeObjectURL?.(objUrl);
        }
      }
    }

    if (!this._closed) {
      this.send({ type: "ack", frameId: packet.frameId });
      this._emit("frame", { ...packet, rendered: drew });
    }
  }

  async _drainRenderLoop() {
    try {
      while (!this._closed && this._pendingPacket) {
        const packet = this._pendingPacket;
        this._pendingPacket = null;
        await this._renderPacket(packet);
      }
    } catch {
      // Isolate unexpected render errors.
    } finally {
      this._rendering = false;
      if (!this._closed && this._pendingPacket) {
        this._rendering = true;
        this._drainRenderLoop();
      }
    }
  }

  _handleBinaryMessage(raw, seq) {
    if (this._closed) return;
    if (typeof seq === "number") {
      if (seq < this._latestBinarySeq) return;
      this._latestBinarySeq = seq;
    }
    const packet = parseRemoteFramePacket(raw);
    if (!packet) return;
    this._pendingPacket = packet;
    if (!this._rendering) {
      this._rendering = true;
      this._drainRenderLoop();
    }
  }

  _handleJsonMessage(rawText) {
    let msg;
    try {
      msg = JSON.parse(rawText);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;
    switch (msg.type) {
      case "ready":
        if (typeof msg.url === "string" && msg.url) {
          this.currentUrl = msg.url;
        }
        this._emit("ready", msg);
        break;
      case "nav":
        if (typeof msg.url === "string" && msg.url) {
          this.currentUrl = msg.url;
        }
        if (typeof msg.title === "string") {
          this.title = msg.title;
        }
        this.canGoBack = Boolean(msg.canGoBack);
        this.canGoForward = Boolean(msg.canGoForward);
        this._emit("nav", msg);
        break;
      case "handoff":
        this._emit("handoff", msg);
        break;
      case "error":
        this._emit("error", {
          code: typeof msg.code === "string" ? msg.code : "remote_error",
          message: typeof msg.message === "string" ? msg.message : "Remote browser error.",
        });
        break;
      default:
        break;
    }
  }

  connect() {
    if (this._ws) {
      return this._connectPromise;
    }
    if (typeof this._WebSocketImpl !== "function") {
      return Promise.reject(new Error("WebSocket is not available in this environment."));
    }
    const target = buildRemoteWsUrl(this.proxyBase, this.token, { wsPath: this.wsPath });
    if (!target.ok) {
      return Promise.reject(new Error(`Invalid remote WebSocket target: ${target.reason}`));
    }

    const ws = new this._WebSocketImpl(target.url, REMOTE_SUBPROTOCOL);
    this._ws = ws;
    try {
      ws.binaryType = "arraybuffer";
    } catch {
      // Ignore read-only binaryType shims.
    }

    this._connectPromise = new Promise((resolve, reject) => {
      let settled = false;

      const sendInit = (cookies) => {
        if (this._closed) return;
        const size = this._measureViewport(this._canvas, {
          width: this._width,
          height: this._height,
          dpr: this._dpr,
        });
        this._width = size.width;
        this._height = size.height;
        this._dpr = size.dpr;
        this.send({
          type: "init",
          url: this.initialUrl,
          width: this._width,
          height: this._height,
          dpr: this._dpr,
          returnMode: this.returnMode,
          cookies: Array.isArray(cookies) ? cookies : [],
        });
        if (!settled) {
          settled = true;
          resolve(this);
        }
      };

      const onOpen = () => {
        this._connected = true;
        if (this._cookiesPromise) {
          Promise.resolve(this._cookiesPromise)
            .then((resolved) => {
              const list = Array.isArray(resolved) ? resolved : this.cookies;
              this.cookies = list;
              sendInit(list);
            })
            .catch(() => sendInit(this.cookies));
          return;
        }
        sendInit(this.cookies);
      };

      const onMessage = (event) => {
        const data = event && event.data !== undefined ? event.data : event;
        if (typeof data === "string") {
          this._handleJsonMessage(data);
          return;
        }
        if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
          const seq = this._nextBinarySeq++;
          this._handleBinaryMessage(data, seq);
          return;
        }
        if (data && typeof data.arrayBuffer === "function") {
          const seq = this._nextBinarySeq++;
          data
            .arrayBuffer()
            .then((buf) => this._handleBinaryMessage(buf, seq))
            .catch(() => {});
        }
      };

      const onError = () => {
        const err = new Error("Remote browser WebSocket error.");
        if (!settled) {
          settled = true;
          reject(err);
        }
        this._emit("error", { code: "ws_error", message: err.message });
      };

      const onClose = (ev) => {
        if (this._closedInfo) return;
        const code = typeof ev?.code === "number" ? ev.code : 1006;
        const reason = typeof ev?.reason === "string" ? ev.reason : "";
        const byteLimitExceeded = code === 1008;
        this._closed = true;
        this._connected = false;
        this._pendingPacket = null;
        this._closedInfo = { code, reason, byteLimitExceeded };
        this._cleanupListeners();
        if (!settled) {
          settled = true;
          reject(
            new Error(
              byteLimitExceeded
                ? "Session byte limit reached."
                : reason || `Remote browser closed (${code}).`,
            ),
          );
        }
        this._emit("close", this._closedInfo);
      };

      if (typeof ws.addEventListener === "function") {
        ws.addEventListener("open", onOpen);
        ws.addEventListener("message", onMessage);
        ws.addEventListener("error", onError);
        ws.addEventListener("close", onClose);
      } else {
        ws.onopen = onOpen;
        ws.onmessage = onMessage;
        ws.onerror = onError;
        ws.onclose = onClose;
      }
    });

    return this._connectPromise;
  }

  send(payload) {
    if (this._closed || !this._ws) return false;
    const readyState = this._ws.readyState;
    if (readyState !== undefined && readyState !== 1) return false;
    try {
      this._ws.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }

  navigate(url) {
    return this.send({ type: "navigate", url: String(url || "") });
  }

  back() {
    return this.send({ type: "back" });
  }

  forward() {
    return this.send({ type: "forward" });
  }

  reload() {
    return this.send({ type: "reload" });
  }

  requestHandoff() {
    return this.send({ type: "handoff_request" });
  }

  sendText(text) {
    return this.send({ type: "text", text: String(text ?? "") });
  }

  resize(width, height, dpr = this._dpr) {
    const w = Math.max(1, Math.round(Number(width) || this._width));
    const h = Math.max(1, Math.round(Number(height) || this._height));
    const d = Number(dpr) > 0 ? Number(dpr) : 1;
    this._width = w;
    this._height = h;
    this._dpr = d;
    return this.send({ type: "resize", width: w, height: h, dpr: d });
  }

  _cleanupListeners() {
    if (this._mouseMoveTimer) {
      clearTimeout(this._mouseMoveTimer);
      this._mouseMoveTimer = null;
    }
    this._pendingMouseMove = null;
    this._lastMouseMoveKey = "";
    if (this._resizeTimer) {
      clearTimeout(this._resizeTimer);
      this._resizeTimer = null;
    }
    this._pendingResize = null;
    if (this._detachCanvasListeners) {
      this._detachCanvasListeners();
      this._detachCanvasListeners = null;
    }
    if (this._resizeObserver) {
      this._resizeObserver.disconnect?.();
      this._resizeObserver = null;
    }
  }

  close(code = 1000, reason = "client-close") {
    if (this._closed && this._closedInfo) return;
    this._closed = true;
    this._connected = false;
    this._pendingPacket = null;
    this._cleanupListeners();
    if (this._ws && typeof this._ws.close === "function") {
      try {
        this._ws.close(code, reason);
      } catch {
        // Ignore close errors.
      }
    }
    if (!this._closedInfo) {
      this._closedInfo = {
        code,
        reason,
        byteLimitExceeded: code === 1008,
      };
      this._emit("close", this._closedInfo);
    }
  }
}
