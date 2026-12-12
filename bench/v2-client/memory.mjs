// node --expose-gc bench/v2-client/memory.mjs [web directory]
// Keep a real mux stream open. The socket sink returns flow-control credit
// after each send and holds no copies of its own.
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { setImmediate } from "node:timers/promises";

const { WormholeMuxSession, encodeMuxRecord } =
  await import(pathToFileURL(resolve(process.argv[2] || "web", "mux.js")));
let socket;
class Sink extends EventTarget {
  constructor() {
    super();
    socket = this;
    this.readyState = 1;
    queueMicrotask(() => this.dispatchEvent(new Event("open")));
  }
  send() {}
  reply(data) {
    this.dispatchEvent(new MessageEvent("message", { data }));
  }
}
const session = new WormholeMuxSession({ url: "ws://fixture.local", WebSocketImpl: Sink });
const stream = session.openStream({ host: "fixture.local", port: 443 });
await setImmediate();
socket.reply(encodeMuxRecord(2, stream.id));
await stream.ready;
const credit = encodeMuxRecord(5, stream.id, Uint8Array.of(0, 0, 64, 0));
async function buffers() {
  for (let i = 0; i < 3; i++) {
    global.gc();
    await setImmediate();
  }
  return process.memoryUsage().arrayBuffers;
}
const before = await buffers();
for (let i = 0; i < 1024; i++) {
  stream.send(new Uint8Array(16384).fill(i));
  socket.reply(credit);
}
const after = await buffers();
assert.equal(stream.bytesSent, 16 * 1024 * 1024);
assert.equal(stream.state, "open");
console.log({ sent: stream.bytesSent, retainedArrayBufferDelta: after - before });
