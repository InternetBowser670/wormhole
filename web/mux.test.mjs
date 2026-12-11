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

  reply(encodeMuxRecord(7, 1, Uint8Array.of(0x03, 0xf0, ..."byte limit".split("").map((c) => c.charCodeAt(0)))));
  const closed = await a.closed;
  assert.equal(closed.code, 1008);
  assert.equal(closed.byteLimitExceeded, true);
  assert.equal(sockets[0].readyState, 1);
});
