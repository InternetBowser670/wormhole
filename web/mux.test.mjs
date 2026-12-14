import assert from "node:assert/strict";
import test from "node:test";

import { isEngineAssetPath, ENGINE_CACHE_NAME } from "./frame/sw.js";
import {
  decodeMuxRecord,
  encodeMuxOpen,
  encodeMuxRecord,
  MUX_SUBPROTOCOL,
  WormholeMuxSession,
} from "./mux.js";
import { buildMuxUrl } from "./url.js";

test("engine asset paths skip proxied documents", () => {
  assert.equal(isEngineAssetPath("/rewriter-wasm.wasm"), true);
  assert.equal(isEngineAssetPath("/prefix/net-wasm.wasm"), true);
  assert.equal(isEngineAssetPath("/net-wasm-simd.wasm"), true);
  assert.equal(isEngineAssetPath("/frame/v2-runtime.js"), true);
  assert.equal(isEngineAssetPath("/prefix/frame/v2-runtime.js"), true);
  assert.equal(isEngineAssetPath("/frame/v2/tok/https://example.com/rewriter-wasm.wasm"), false);
  assert.match(ENGINE_CACHE_NAME, /^wormhole-engine-/);
});

test("buildMuxUrl points at /t/<token>/mux", () => {
  assert.equal(buildMuxUrl("https://wormhole.test", "abc").url, "wss://wormhole.test/t/abc/mux");
  assert.equal(buildMuxUrl("http://127.0.0.1:8080", "abc").url, "ws://127.0.0.1:8080/t/abc/mux");
});

test("mux records round-trip and two streams share one socket", async () => {
  const sockets = [];
  class MockWebSocket {
    constructor(url, protocol) {
      this.url = url;
      this.protocol = protocol;
      this.readyState = 0;
      this.sent = [];
      this.listeners = new Map();
      sockets.push(this);
      queueMicrotask(() => {
        this.readyState = 1;
        this._emit("open", {});
      });
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type).add(fn);
    }
    send(data) {
      this.sent.push(new Uint8Array(data));
    }
    close() {
      this.readyState = 3;
      this._emit("close", { code: 1000, reason: "idle" });
    }
    _emit(type, ev) {
      for (const fn of this.listeners.get(type) || []) fn(ev);
    }
  }

  const session = new WormholeMuxSession({
    url: "ws://wormhole.test/t/abc/mux",
    WebSocketImpl: MockWebSocket,
  });
  const aReady = session.openStream({ host: "example.com", port: 443 });
  const bReady = session.openStream({ host: "cdn.example", port: 443 });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].url, "ws://wormhole.test/t/abc/mux");
  assert.equal(sockets[0].protocol, MUX_SUBPROTOCOL);

  const reply = (record) => sockets[0]._emit("message", { data: record.buffer });
  reply(encodeMuxRecord(2, 1));
  reply(encodeMuxRecord(3, 2, Uint8Array.of(0x01, 0xf6, ..."refused".split("").map((c) => c.charCodeAt(0)))));
  const a = await aReady.ready;
  await assert.rejects(bReady.ready);
  assert.equal(a.state, "open");

  const open = decodeMuxRecord(sockets[0].sent[0]);
  assert.equal(open.type, 1);
  assert.equal(open.streamId, 1);
  const opened = encodeMuxOpen(1, 443, "example.com");
  assert.equal(decodeMuxRecord(opened).type, 1);

  a.send(new Uint8Array([1, 2, 3, 4]));
  const data = decodeMuxRecord(sockets[0].sent.at(-1));
  assert.equal(data.type, 4);
  assert.deepEqual(data.payload, new Uint8Array([1, 2, 3, 4]));

  reply(encodeMuxRecord(4, 1, new Uint8Array([9, 8])));
  assert.deepEqual(await a.read(), new Uint8Array([9, 8]));

  // Fill the credit window, leave a split chunk queued, then drain a backlog.
  a.send(new Uint8Array(256 * 1024).fill(42));
  for (let i = 0; i < 200; i++) a.send(Uint8Array.of(i));
  const first = sockets[0].sent.length;
  reply(encodeMuxRecord(5, 1, Uint8Array.of(0, 0, 1, 0)));
  const sent = sockets[0].sent.slice(first).flatMap(buf => [...decodeMuxRecord(buf).payload]);
  assert.deepEqual(sent, [42, 42, 42, 42, ...Array.from({ length: 200 }, (_, i) => i)]);
  assert.equal(a._out.length, 0);
  for (let i = 0; i < 200; i++) reply(encodeMuxRecord(4, 1, Uint8Array.of(i)));
  for (let i = 0; i < 200; i++) assert.deepEqual(await a.read(), Uint8Array.of(i));
  assert.equal(a._readQueue.length, 0);
  const reads = Array.from({ length: 200 }, () => a.read());
  for (let i = 0; i < 200; i++) reply(encodeMuxRecord(4, 1, Uint8Array.of(i)));
  for (let i = 0; i < 200; i++) assert.deepEqual(await reads[i], Uint8Array.of(i));
  assert.equal(a._readWaiters.length, 0);
  a.send(new Uint8Array(1024));
  reply(encodeMuxRecord(7, 1, Uint8Array.of(0x03, 0xf0, ..."byte limit".split("").map((c) => c.charCodeAt(0)))));
  const closed = await a.closed;
  assert.equal(a._out.length, 0);
  assert.equal(closed.code, 1008);
  assert.equal(closed.byteLimitExceeded, true);
  assert.equal(sockets[0].readyState, 1);
});

test("mux stream sends full WINDOW credit even when onData transfers/detaches chunk buffer", async () => {
  const sockets = [];
  class MockWebSocket {
    constructor(url, protocol) {
      this.url = url;
      this.protocol = protocol;
      this.readyState = 0;
      this.sent = [];
      this.listeners = new Map();
      sockets.push(this);
      queueMicrotask(() => {
        this.readyState = 1;
        this._emit("open", {});
      });
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type).add(fn);
    }
    send(data) {
      this.sent.push(new Uint8Array(data));
    }
    close() {
      this.readyState = 3;
      this._emit("close", { code: 1000, reason: "idle" });
    }
    _emit(type, ev) {
      for (const fn of this.listeners.get(type) || []) fn(ev);
    }
  }

  const session = new WormholeMuxSession({
    url: "ws://wormhole.test/t/abc/mux",
    WebSocketImpl: MockWebSocket,
  });
  const pending = session.openStream({ host: "gateway.discord.gg", port: 443 });
  await new Promise((resolve) => setTimeout(resolve, 0));
  const reply = (record) => sockets[0]._emit("message", { data: record.buffer });
  reply(encodeMuxRecord(2, 1));
  const stream = await pending.ready;

  const ch = new MessageChannel();
  const received = [];
  ch.port2.onmessage = (ev) => {
    received.push(new Uint8Array(ev.data).byteLength);
  };
  stream.onData((chunk) => {
    // Mirrors sw.js attachMuxPort: transferring chunk.buffer detaches chunk in place!
    ch.port1.postMessage(chunk.buffer, [chunk.buffer]);
  });

  const before = sockets[0].sent.length;
  const payloadLen = 16384;
  reply(encodeMuxRecord(4, 1, new Uint8Array(payloadLen).fill(7)));
  await new Promise((resolve) => setTimeout(resolve, 10));

  const winRecs = sockets[0].sent.slice(before).map((b) => decodeMuxRecord(b)).filter((r) => r.type === 5);
  assert.equal(winRecs.length, 1);
  const credit =
    ((winRecs[0].payload[0] << 24) |
      (winRecs[0].payload[1] << 16) |
      (winRecs[0].payload[2] << 8) |
      winRecs[0].payload[3]) >>>
    0;
  assert.equal(credit, payloadLen);
  assert.equal(stream.bytesReceived, payloadLen);
  assert.deepEqual(received, [payloadLen]);

  ch.port1.close();
  ch.port2.close();
  stream.close(1000, "done");
});
