import assert from "node:assert/strict";
import test from "node:test";
import {
  encodeRemoteFramePacket,
  parseRemoteFramePacket,
  REMOTE_FRAME_FORMAT_JPEG,
  REMOTE_FRAME_FORMAT_PNG,
  REMOTE_FRAME_FORMAT_WEBP,
  REMOTE_SUBPROTOCOL,
  WormholeRemoteClient,
} from "./remote-client.js";

class MockRemoteWebSocket {
  constructor(url, protocol) {
    this.url = url;
    this.protocol = protocol;
    this.binaryType = "";
    this.readyState = 0;
    this.sent = [];
    this.listeners = new Map();
    MockRemoteWebSocket.instances.push(this);
    queueMicrotask(() => {
      if (this.readyState === 0) {
        this.readyState = 1;
        this._emit("open", {});
      }
    });
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this.listeners.get(type)?.delete(fn);
  }
  send(data) {
    this.sent.push(typeof data === "string" ? JSON.parse(data) : data);
  }
  close(code = 1000, reason = "") {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this._emit("close", { code, reason });
  }
  _emit(type, ev) {
    for (const fn of this.listeners.get(type) || []) fn(ev);
  }
}
MockRemoteWebSocket.instances = [];

function createMockCanvas({ width = 1000, height = 600 } = {}) {
  const listeners = new Map();
  const drawCalls = [];
  const ctx = {
    drawImage(img, x, y, w, h) {
      drawCalls.push({ img, x, y, w, h });
    },
  };
  let focused = false;
  const canvas = {
    width,
    height,
    clientWidth: width,
    clientHeight: height,
    getBoundingClientRect: () => ({ left: 10, top: 20, width, height }),
    getContext: (kind) => (kind === "2d" ? ctx : null),
    focus: () => {
      focused = true;
    },
    addEventListener: (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener: (type, fn) => {
      listeners.get(type)?.delete(fn);
    },
    dispatch: (type, ev = {}) => {
      for (const fn of listeners.get(type) || []) fn(ev);
    },
    get listenerCount() {
      let n = 0;
      for (const set of listeners.values()) n += set.size;
      return n;
    },
    get focused() {
      return focused;
    },
    drawCalls,
  };
  return canvas;
}

test("parseRemoteFramePacket decodes 12-byte big-endian headers and validates format/magic", () => {
  for (const [format, mimeType] of [
    [REMOTE_FRAME_FORMAT_JPEG, "image/jpeg"],
    [REMOTE_FRAME_FORMAT_PNG, "image/png"],
    [REMOTE_FRAME_FORMAT_WEBP, "image/webp"],
  ]) {
    const payload = new Uint8Array([1, 2, 3, 4, 5]);
    const packet = encodeRemoteFramePacket({
      format,
      frameId: 0x80000042,
      width: 1440,
      height: 900,
      payload,
    });
    const parsed = parseRemoteFramePacket(packet.buffer);
    assert.ok(parsed);
    assert.equal(parsed.version, 1);
    assert.equal(parsed.format, format);
    assert.equal(parsed.mimeType, mimeType);
    assert.equal(parsed.frameId, 0x80000042);
    assert.equal(parsed.width, 1440);
    assert.equal(parsed.height, 900);
    assert.deepEqual(Array.from(parsed.payload), [1, 2, 3, 4, 5]);
  }

  assert.equal(parseRemoteFramePacket(new Uint8Array(11)), null);
  assert.equal(parseRemoteFramePacket(new Uint8Array([0x58, 0x48, 0x01, 1, 0, 0, 0, 1, 0, 1, 0, 1])), null);
  assert.equal(parseRemoteFramePacket(new Uint8Array([0x57, 0x48, 0x02, 1, 0, 0, 0, 1, 0, 1, 0, 1])), null);
  assert.equal(parseRemoteFramePacket(new Uint8Array([0x57, 0x48, 0x01, 9, 0, 0, 0, 1, 0, 1, 0, 1])), null);
  assert.equal(parseRemoteFramePacket("not-bytes"), null);
});

test("WormholeRemoteClient connects, sends init, renders frames with createImageBitmap and Blob/Image fallback, and sends ack", async () => {
  MockRemoteWebSocket.instances = [];
  const canvas = createMockCanvas({ width: 800, height: 600 });
  let bitmapClosed = 0;

  const client = new WormholeRemoteClient({
    proxyBase: "https://embedder.example/portal",
    token: "tok_remote_1",
    url: "https://accounts.google.com/v3/signin",
    canvas,
    dpr: 2,
    returnMode: "v2",
    cookies: [{ name: "sid", value: "abc", domain: "example.com", path: "/", secure: true, httpOnly: true, sameSite: "Lax", expires: 0 }],
    WebSocketImpl: MockRemoteWebSocket,
    createImageBitmapImpl: async (blob) => {
      assert.equal(blob.type, "image/jpeg");
      return {
        close() {
          bitmapClosed += 1;
        },
      };
    },
  });

  await client.connect();
  const ws = MockRemoteWebSocket.instances[0];
  assert.equal(ws.url, "wss://embedder.example/portal/r/tok_remote_1/ws");
  assert.equal(ws.protocol, REMOTE_SUBPROTOCOL);
  assert.equal(ws.binaryType, "arraybuffer");
  assert.deepEqual(ws.sent[0], {
    type: "init",
    url: "https://accounts.google.com/v3/signin",
    width: 800,
    height: 600,
    dpr: 2,
    returnMode: "v2",
    cookies: [{ name: "sid", value: "abc", domain: "example.com", path: "/", secure: true, httpOnly: true, sameSite: "Lax", expires: 0 }],
  });

  const frame1 = encodeRemoteFramePacket({
    format: REMOTE_FRAME_FORMAT_JPEG,
    frameId: 7,
    width: 1024,
    height: 768,
    payload: new Uint8Array([0xff, 0xd8, 0xff]),
  });
  ws._emit("message", { data: frame1.buffer });
  await new Promise((r) => setTimeout(r, 20));

  assert.equal(canvas.width, 1024);
  assert.equal(canvas.height, 768);
  assert.equal(canvas.drawCalls.length, 1);
  assert.equal(bitmapClosed, 1);
  assert.deepEqual(ws.sent[1], { type: "ack", frameId: 7 });
  client.close();

  // Blob + Image fallback when createImageBitmap is unavailable
  const fallbackCanvas = createMockCanvas({ width: 640, height: 480 });
  const revoked = [];
  class FakeImage {
    set src(val) {
      this._src = val;
      queueMicrotask(() => this.onload?.());
    }
  }
  const fallbackClient = new WormholeRemoteClient({
    proxyBase: "http://127.0.0.1:8080",
    token: "tok_remote_2",
    url: "https://accounts.google.com/",
    canvas: fallbackCanvas,
    WebSocketImpl: MockRemoteWebSocket,
    createImageBitmapImpl: null,
    ImageImpl: FakeImage,
    URLImpl: {
      createObjectURL: () => "blob:remote-frame-1",
      revokeObjectURL: (u) => revoked.push(u),
    },
  });
  await fallbackClient.connect();
  const ws2 = MockRemoteWebSocket.instances[1];
  assert.equal(ws2.url, "ws://127.0.0.1:8080/r/tok_remote_2/ws");

  const frame2 = encodeRemoteFramePacket({
    format: REMOTE_FRAME_FORMAT_PNG,
    frameId: 9,
    width: 640,
    height: 480,
    payload: new Uint8Array([0x89, 0x50, 0x4e, 0x47]),
  });
  ws2._emit("message", { data: frame2.buffer });
  await new Promise((r) => setTimeout(r, 20));

  assert.equal(fallbackCanvas.drawCalls.length, 1);
  assert.deepEqual(revoked, ["blob:remote-frame-1"]);
  assert.deepEqual(ws2.sent[1], { type: "ack", frameId: 9 });
  fallbackClient.close();
});

test("WormholeRemoteClient captures mouse, wheel, keyboard, paste, resize, control actions, server messages, and 1008 close", async () => {
  MockRemoteWebSocket.instances = [];
  const canvas = createMockCanvas({ width: 500, height: 400 });
  let resizeCb = null;
  let disconnected = false;
  class FakeResizeObserver {
    constructor(cb) {
      resizeCb = cb;
    }
    observe() {}
    disconnect() {
      disconnected = true;
    }
  }

  const events = [];
  const client = new WormholeRemoteClient({
    proxyBase: "https://wormhole.test",
    token: "tok_input",
    url: "https://accounts.google.com/",
    canvas,
    dpr: 1,
    WebSocketImpl: MockRemoteWebSocket,
    ResizeObserverImpl: FakeResizeObserver,
    onReady: (m) => events.push(["ready", m]),
    onNav: (m) => events.push(["nav", m]),
    onHandoff: (m) => events.push(["handoff", m]),
    onError: (m) => events.push(["error", m]),
    onClose: (m) => events.push(["close", m]),
  });
  await client.connect();
  const ws = MockRemoteWebSocket.instances[0];
  ws.sent.length = 0;

  // Mouse move / down / up + coordinate offset normalization
  canvas.dispatch("mousemove", { clientX: 110, clientY: 120, buttons: 0 });
  canvas.dispatch("mousedown", { clientX: 60, clientY: 70, button: 0, buttons: 1, detail: 1, shiftKey: true });
  canvas.dispatch("mouseup", { clientX: 60, clientY: 70, button: 0, buttons: 0, detail: 1 });
  assert.equal(canvas.focused, true);

  let wheelPrevented = false;
  canvas.dispatch("wheel", { clientX: 110, clientY: 120, deltaX: 0, deltaY: 120, preventDefault: () => { wheelPrevented = true; } });
  assert.equal(wheelPrevented, true);

  let keyPrevented = false;
  canvas.dispatch("keydown", { key: "a", code: "KeyA", keyCode: 65, repeat: false, preventDefault: () => { keyPrevented = true; } });
  assert.equal(keyPrevented, true);
  canvas.dispatch("keyup", { key: "a", code: "KeyA", keyCode: 65, preventDefault: () => {} });

  // Ctrl+V lets native paste fire instead of swallowing it
  let pasteKeyPrevented = false;
  canvas.dispatch("keydown", { key: "v", code: "KeyV", ctrlKey: true, preventDefault: () => { pasteKeyPrevented = true; } });
  assert.equal(pasteKeyPrevented, false);

  let pastePrevented = false;
  canvas.dispatch("paste", {
    clipboardData: { getData: (t) => (t === "text/plain" ? "user@example.com" : "") },
    preventDefault: () => { pastePrevented = true; },
  });
  assert.equal(pastePrevented, true);

  resizeCb([{ contentRect: { width: 900, height: 700 } }]);
  client.navigate("https://accounts.google.com/ServiceLogin");
  client.back();
  client.forward();
  client.reload();
  client.requestHandoff();

  assert.deepEqual(ws.sent, [
    { type: "mouse", action: "move", x: 100, y: 100, button: "none", buttons: 0, clickCount: 0, modifiers: 0 },
    { type: "mouse", action: "down", x: 50, y: 50, button: "left", buttons: 1, clickCount: 1, modifiers: 8 },
    { type: "mouse", action: "up", x: 50, y: 50, button: "left", buttons: 0, clickCount: 1, modifiers: 0 },
    { type: "wheel", x: 100, y: 100, deltaX: 0, deltaY: 120, modifiers: 0 },
    { type: "key", action: "down", key: "a", code: "KeyA", text: "a", keyCode: 65, modifiers: 0, repeat: false },
    { type: "key", action: "up", key: "a", code: "KeyA", text: "", keyCode: 65, modifiers: 0, repeat: false },
    { type: "text", text: "user@example.com" },
    { type: "resize", width: 900, height: 700, dpr: 1 },
    { type: "navigate", url: "https://accounts.google.com/ServiceLogin" },
    { type: "back" },
    { type: "forward" },
    { type: "reload" },
    { type: "handoff_request" },
  ]);

  ws._emit("message", { data: JSON.stringify({ type: "ready", url: "https://accounts.google.com/", width: 900, height: 700 }) });
  ws._emit("message", { data: JSON.stringify({ type: "nav", url: "https://accounts.google.com/signin", title: "Sign in", canGoBack: true, canGoForward: false }) });
  assert.equal(client.canGoBack, true);
  assert.equal(client.canGoForward, false);
  assert.equal(client.title, "Sign in");

  ws._emit("message", { data: JSON.stringify({ type: "handoff", url: "https://app.example/cb", title: "App", cookies: [{ name: "app", value: "1", domain: "app.example" }] }) });
  ws._emit("message", { data: JSON.stringify({ type: "error", code: "nav_failed", message: "Blocked" }) });
  ws._emit("close", { code: 1008, reason: "byte limit" });

  assert.equal(disconnected, true);
  assert.equal(canvas.listenerCount, 0);
  assert.deepEqual(events, [
    ["ready", { type: "ready", url: "https://accounts.google.com/", width: 900, height: 700 }],
    ["nav", { type: "nav", url: "https://accounts.google.com/signin", title: "Sign in", canGoBack: true, canGoForward: false }],
    ["handoff", { type: "handoff", url: "https://app.example/cb", title: "App", cookies: [{ name: "app", value: "1", domain: "app.example" }] }],
    ["error", { code: "nav_failed", message: "Blocked" }],
    ["close", { code: 1008, reason: "byte limit", byteLimitExceeded: true }],
  ]);
});
