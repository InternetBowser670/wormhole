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

test("WormholeRemoteClient coalesces pending binary frames, drops superseded frames, avoids mid-decode canvas clear, and cancels pending on close", async () => {
  MockRemoteWebSocket.instances = [];
  const canvas = createMockCanvas({ width: 800, height: 600 });
  const decodeCalls = [];
  let bitmapsClosed = 0;

  const client = new WormholeRemoteClient({
    proxyBase: "https://wormhole.test",
    token: "tok_coalesce",
    url: "https://accounts.google.com/",
    canvas,
    WebSocketImpl: MockRemoteWebSocket,
    createImageBitmapImpl: (blob) =>
      new Promise((resolve) => {
        decodeCalls.push({
          size: blob.size,
          resolve: (label) =>
            resolve({
              label,
              close() {
                bitmapsClosed += 1;
              },
            }),
        });
      }),
  });

  const frameEvents = [];
  client.addEventListener("frame", (ev) => frameEvents.push(ev.frameId));

  await client.connect();
  const ws = MockRemoteWebSocket.instances[0];
  ws.sent.length = 0;

  const mkFrame = (frameId, width, height, byteLen) =>
    encodeRemoteFramePacket({
      format: REMOTE_FRAME_FORMAT_JPEG,
      frameId,
      width,
      height,
      payload: new Uint8Array(byteLen).fill(frameId & 0xff),
    }).buffer;

  // Frame 1 starts decoding immediately.
  ws._emit("message", { data: mkFrame(1, 1024, 768, 10) });
  await Promise.resolve();
  assert.equal(decodeCalls.length, 1);
  // Canvas dimensions must stay 800x600 while frame 1 is still decoding (no blank-flash).
  assert.equal(canvas.width, 800);
  assert.equal(canvas.height, 600);

  // Frames 2, 3, and 4 arrive while frame 1 is still decoding; 2 and 3 must be dropped.
  ws._emit("message", { data: mkFrame(2, 1024, 768, 20) });
  ws._emit("message", { data: mkFrame(3, 1024, 768, 30) });
  ws._emit("message", { data: mkFrame(4, 1280, 900, 40) });
  assert.equal(decodeCalls.length, 1);

  // Finish frame 1 decode: canvas resizes, draws frame 1, acks 1, and skips straight to frame 4.
  decodeCalls[0].resolve("bmp1");
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(canvas.width, 1024);
  assert.equal(canvas.height, 768);
  assert.equal(decodeCalls.length, 2);
  assert.equal(decodeCalls[1].size, 40);
  assert.deepEqual(ws.sent, [{ type: "ack", frameId: 1 }]);

  // Finish frame 4 decode: draws frame 4 and sends cumulative ack for frameId 4.
  decodeCalls[1].resolve("bmp4");
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(canvas.width, 1280);
  assert.equal(canvas.height, 900);
  assert.equal(canvas.drawCalls.length, 2);
  assert.equal(canvas.drawCalls[0].img.label, "bmp1");
  assert.equal(canvas.drawCalls[1].img.label, "bmp4");
  assert.equal(bitmapsClosed, 2);
  assert.deepEqual(frameEvents, [1, 4]);
  assert.deepEqual(ws.sent, [
    { type: "ack", frameId: 1 },
    { type: "ack", frameId: 4 },
  ]);

  // Out-of-order Blob.arrayBuffer() resolution cannot regress to an older frame.
  let resolveBlob5;
  let resolveBlob6;
  ws._emit("message", { data: { arrayBuffer: () => new Promise((r) => { resolveBlob5 = r; }) } });
  ws._emit("message", { data: { arrayBuffer: () => new Promise((r) => { resolveBlob6 = r; }) } });
  resolveBlob6(mkFrame(6, 1280, 900, 60));
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(decodeCalls.length, 3);
  assert.equal(decodeCalls[2].size, 60);
  resolveBlob5(mkFrame(5, 1280, 900, 50));
  await Promise.resolve();
  await Promise.resolve();
  decodeCalls[2].resolve("bmp6");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(decodeCalls.length, 3, "stale Blob 5 must be ignored after Blob 6");
  assert.deepEqual(frameEvents, [1, 4, 6]);

  // Closing while a frame is decoding + another is pending drops pending frame and skips draw/ack.
  ws._emit("message", { data: mkFrame(7, 1280, 900, 70) });
  await Promise.resolve();
  assert.equal(decodeCalls.length, 4);
  ws._emit("message", { data: mkFrame(8, 1280, 900, 80) });
  client.close();
  decodeCalls[3].resolve("bmp7");
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(decodeCalls.length, 4, "frame 8 must never decode after close");
  assert.equal(canvas.drawCalls.length, 3, "frame 7 must not draw after close");
  assert.equal(bitmapsClosed, 4, "in-flight bitmap must still be closed on cancel");
  assert.deepEqual(frameEvents, [1, 4, 6]);
});

test("WormholeRemoteClient coalesces mousemove bursts, flushes before click/wheel, and debounces rapid ResizeObserver updates", async () => {
  MockRemoteWebSocket.instances = [];
  const canvas = createMockCanvas({ width: 500, height: 400 });
  let resizeCb = null;
  class FakeResizeObserver {
    constructor(cb) {
      resizeCb = cb;
    }
    observe() {}
    disconnect() {}
  }

  const client = new WormholeRemoteClient({
    proxyBase: "https://wormhole.test",
    token: "tok_throttle",
    url: "https://accounts.google.com/",
    canvas,
    dpr: 1,
    mouseMoveIntervalMs: 30,
    resizeDebounceMs: 40,
    WebSocketImpl: MockRemoteWebSocket,
    ResizeObserverImpl: FakeResizeObserver,
  });
  await client.connect();
  const ws = MockRemoteWebSocket.instances[0];
  ws.sent.length = 0;

  // First move sends immediately; identical move is deduplicated; burst moves coalesce to latest.
  canvas.dispatch("mousemove", { clientX: 20, clientY: 30, buttons: 0 });
  canvas.dispatch("mousemove", { clientX: 20, clientY: 30, buttons: 0 });
  canvas.dispatch("mousemove", { clientX: 30, clientY: 40, buttons: 0 });
  canvas.dispatch("mousemove", { clientX: 40, clientY: 50, buttons: 0 });
  canvas.dispatch("mousemove", { clientX: 50, clientY: 60, buttons: 0 });
  assert.equal(ws.sent.length, 1);
  assert.deepEqual(ws.sent[0], {
    type: "mouse",
    action: "move",
    x: 10,
    y: 10,
    button: "none",
    buttons: 0,
    clickCount: 0,
    modifiers: 0,
  });

  // mousedown flushes the latest pending move (50,60 -> canvas 40,40) before sending down.
  canvas.dispatch("mousedown", { clientX: 50, clientY: 60, button: 0, buttons: 1, detail: 1 });
  assert.equal(ws.sent.length, 3);
  assert.deepEqual(ws.sent[1], {
    type: "mouse",
    action: "move",
    x: 40,
    y: 40,
    button: "none",
    buttons: 0,
    clickCount: 0,
    modifiers: 0,
  });
  assert.equal(ws.sent[2].action, "down");

  // Rapid mousemove burst after interval sends leading move immediately and delivers trailing latest move.
  await new Promise((r) => setTimeout(r, 35));
  ws.sent.length = 0;
  canvas.dispatch("mousemove", { clientX: 70, clientY: 80, buttons: 0 });
  canvas.dispatch("mousemove", { clientX: 80, clientY: 90, buttons: 0 });
  canvas.dispatch("mousemove", { clientX: 90, clientY: 100, buttons: 0 });
  assert.equal(ws.sent.length, 1);
  await new Promise((r) => setTimeout(r, 45));
  assert.equal(ws.sent.length, 2);
  assert.equal(ws.sent[1].x, 80);
  assert.equal(ws.sent[1].y, 80);

  // Rapid ResizeObserver callbacks send leading resize immediately and coalesce burst to final size.
  ws.sent.length = 0;
  resizeCb([{ contentRect: { width: 600, height: 500 } }]);
  resizeCb([{ contentRect: { width: 650, height: 520 } }]);
  resizeCb([{ contentRect: { width: 700, height: 540 } }]);
  resizeCb([{ contentRect: { width: 750, height: 560 } }]);
  assert.deepEqual(ws.sent, [{ type: "resize", width: 600, height: 500, dpr: 1 }]);
  await new Promise((r) => setTimeout(r, 60));
  assert.deepEqual(ws.sent, [
    { type: "resize", width: 600, height: 500, dpr: 1 },
    { type: "resize", width: 750, height: 560, dpr: 1 },
  ]);

  client.close();
});
