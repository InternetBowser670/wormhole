import assert from "node:assert/strict";
import test from "node:test";

import { initProtoWasm, wasmChunkedCreate, wasmChunkedFree } from "./proto-wasm.js";

test("a second chunked free does not alias two later decoders", async () => {
  assert.equal(await initProtoWasm(), true);
  const first = wasmChunkedCreate(1024);
  assert.notEqual(first, 0);
  wasmChunkedFree(first);
  wasmChunkedFree(first);
  const again = wasmChunkedCreate(1024);
  const other = wasmChunkedCreate(1024);
  assert.notEqual(again, 0);
  assert.notEqual(other, 0);
  assert.notEqual(again, other);
  wasmChunkedFree(again);
  wasmChunkedFree(other);
});
