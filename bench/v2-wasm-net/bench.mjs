// Method: v2-wasm-net
// One sample = open one AES-128-GCM context with key 000102030405060708090a0b0c0d0e0f,
// then 20 wasmAesGcmEncrypt calls of a 16384-byte plaintext (byte i is (i * 131) & 255),
// nonce 000000000000000000000001, AAD 17030300000000000000000001, using production exports
// from web/net-wasm.js. Decrypt each ciphertext with wasmAesGcmDecrypt and throw on mismatch.
// Then wasmAesGcmClose.
// Warmup: 3 samples, not counted. Counted samples: 7. Median is sorted index 3.
//
// Method: v2-wasm-net-instantiate
// One sample = one production init (WebAssembly.instantiate of the module bytes, then
// _initialize when present, then wh_alloc(16384), matching web/net-wasm.js bindInstance)
// of the module the selector actually picks. The selector picks web/net-wasm-simd.wasm
// when that file exists and WebAssembly.validate accepts it, otherwise web/net-wasm.wasm.
// When both files exist, a second figure times the same init of the module that was not picked.
// Warmup: 1 sample, not counted. Counted samples: 7. Median is sorted index 3.

import { existsSync, readFileSync, statSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  isNetWasmReady,
  wasmAesGcmClose,
  wasmAesGcmDecrypt,
  wasmAesGcmEncrypt,
  wasmAesGcmOpen,
} from "../../web/net-wasm.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "../..");
const scalarPath = join(root, "web", "net-wasm.wasm");
const simdPath = join(root, "web", "net-wasm-simd.wasm");

const KEY = Uint8Array.of(
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
  0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
);
const NONCE = Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
const AAD = Uint8Array.of(0x17, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
const PLAIN = new Uint8Array(16384);
for (let i = 0; i < PLAIN.length; i += 1) PLAIN[i] = (i * 131) & 255;

function median7(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[3];
}

function sameBytes(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function throughputSample() {
  if (!isNetWasmReady()) throw new Error("net-wasm is not ready");
  const started = performance.now();
  const ctx = wasmAesGcmOpen(KEY);
  if (!ctx) throw new Error("wasmAesGcmOpen failed");
  try {
    for (let n = 0; n < 20; n += 1) {
      const sealed = wasmAesGcmEncrypt(ctx, NONCE, AAD, PLAIN);
      if (!sealed) throw new Error("wasmAesGcmEncrypt failed");
      const opened = wasmAesGcmDecrypt(ctx, NONCE, AAD, sealed);
      if (!sameBytes(opened, PLAIN)) throw new Error("decrypt mismatch");
    }
  } finally {
    wasmAesGcmClose(ctx);
  }
  return performance.now() - started;
}

function productionImports() {
  return {
    env: {
      emscripten_notify_memory_growth() {},
    },
    wasi_snapshot_preview1: {
      proc_exit() {},
      fd_close() {
        return 0;
      },
      fd_write() {
        return 0;
      },
      fd_seek() {
        return 0;
      },
    },
  };
}

function productionInit(bytes) {
  const started = performance.now();
  const module = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(module, productionImports());
  const exp = instance.exports;
  if (typeof exp._initialize === "function") exp._initialize();
  const scratch = exp.wh_alloc(16384);
  if (!scratch) throw new Error("wh_alloc failed");
  return performance.now() - started;
}

function selectModules() {
  const scalarBytes = readFileSync(scalarPath);
  const shipped = [{ name: "net-wasm.wasm", bytes: scalarBytes.byteLength }];
  let selectedName = "net-wasm.wasm";
  let selectedBytes = scalarBytes;
  let other = null;
  if (existsSync(simdPath)) {
    const simdBytes = readFileSync(simdPath);
    shipped.push({ name: "net-wasm-simd.wasm", bytes: simdBytes.byteLength });
    if (WebAssembly.validate(simdBytes)) {
      selectedName = "net-wasm-simd.wasm";
      selectedBytes = simdBytes;
      other = { name: "net-wasm.wasm", bytes: scalarBytes };
    } else {
      other = { name: "net-wasm-simd.wasm", bytes: simdBytes };
    }
  }
  return { shipped, selectedName, selectedBytes, other };
}

function runCounted(sample, warmup, counted) {
  for (let i = 0; i < warmup; i += 1) sample();
  const samples = [];
  for (let i = 0; i < counted; i += 1) samples.push(sample());
  return { samples, median: median7(samples) };
}

function formatMs(samples) {
  return samples.map((ms) => ms.toFixed(3)).join(",");
}

const selection = selectModules();

const throughput = runCounted(throughputSample, 3, 7);
console.log("method v2-wasm-net");
console.log(`samples_ms ${formatMs(throughput.samples)}`);
console.log(`median_ms ${throughput.median.toFixed(3)}`);
for (const file of selection.shipped) {
  console.log(`wasm_bytes ${file.name} ${file.bytes}`);
}
console.log(`stat_bytes net-wasm.wasm ${statSync(scalarPath).size}`);
if (existsSync(simdPath)) {
  console.log(`stat_bytes net-wasm-simd.wasm ${statSync(simdPath).size}`);
}

const selectedInit = runCounted(() => productionInit(selection.selectedBytes), 1, 7);
console.log("method v2-wasm-net-instantiate");
console.log(`selected ${selection.selectedName}`);
console.log(`selected_samples_ms ${formatMs(selectedInit.samples)}`);
console.log(`selected_median_ms ${selectedInit.median.toFixed(3)}`);
if (selection.other) {
  const otherInit = runCounted(() => productionInit(selection.other.bytes), 1, 7);
  console.log(`other ${selection.other.name}`);
  console.log(`other_samples_ms ${formatMs(otherInit.samples)}`);
  console.log(`other_median_ms ${otherInit.median.toFixed(3)}`);
}
