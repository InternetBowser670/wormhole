// Synchronous Node + async Browser/SW loader and bindings for net-wasm.wasm.
// Provides X25519, SHA-256/384, HMAC, HKDF, TLS 1.2 PRF, and RFC 1951/1952 inflate/gunzip.

const textEncoder = new TextEncoder();

const SCRATCH_SIZE = 16384;

let wasmExports = null;
let wasmU8 = null;
let wasmU32 = null;
let scratchPtr = 0;
let initPromise = null;

function refreshViews() {
  if (!wasmExports) return;
  const buf = wasmExports.memory.buffer;
  if (!wasmU8 || wasmU8.buffer !== buf) {
    wasmU8 = new Uint8Array(buf);
    wasmU32 = new Uint32Array(buf);
  }
}

function bindInstance(instance) {
  const exp = instance.exports;
  if (typeof exp._initialize === "function") {
    exp._initialize();
  }
  wasmExports = exp;
  refreshViews();
  scratchPtr = exp.wh_alloc(SCRATCH_SIZE);
  refreshViews();
  return true;
}

function makeImports() {
  return {
    env: {
      emscripten_notify_memory_growth() {
        wasmU8 = null;
        wasmU32 = null;
      },
    },
    wasi_snapshot_preview1: {
      proc_exit() {},
      fd_close() { return 0; },
      fd_write() { return 0; },
      fd_seek() { return 0; },
    },
  };
}

function tryLoadSyncNode() {
  try {
    if (
      typeof process === "undefined" ||
      !process.versions ||
      typeof process.versions.node !== "string" ||
      typeof process.getBuiltinModule !== "function"
    ) {
      return false;
    }
    const fs = process.getBuiltinModule("fs");
    if (!fs || typeof fs.readFileSync !== "function") return false;
    const wasmBytes = fs.readFileSync(new URL("./net-wasm.wasm", import.meta.url));
    const mod = new WebAssembly.Module(wasmBytes);
    const instance = new WebAssembly.Instance(mod, makeImports());
    return bindInstance(instance);
  } catch {
    wasmExports = null;
    return false;
  }
}

// Synchronously instantiate in Node.js on module import.
tryLoadSyncNode();

export function isNetWasmReady() {
  return wasmExports !== null;
}

export async function initNetWasm(source) {
  if (wasmExports !== null) return true;
  if (initPromise && source === undefined) return initPromise;

  const runner = (async () => {
    try {
      const imports = makeImports();
      if (source instanceof Uint8Array || source instanceof ArrayBuffer) {
        const res = await WebAssembly.instantiate(source, imports);
        return bindInstance(res.instance || res);
      }
      if (typeof fetch !== "function") {
        return false;
      }
      const url = source || new URL("./net-wasm.wasm", import.meta.url);
      const resp = await fetch(url);
      if (!resp || !resp.ok) return false;
      if (typeof WebAssembly.instantiateStreaming === "function") {
        try {
          const res = await WebAssembly.instantiateStreaming(resp.clone(), imports);
          return bindInstance(res.instance);
        } catch {
          // Fall back to arrayBuffer instantiate when Content-Type isn't application/wasm.
        }
      }
      const buf = await resp.arrayBuffer();
      const res = await WebAssembly.instantiate(buf, imports);
      return bindInstance(res.instance);
    } catch {
      return false;
    }
  })();

  if (source === undefined) {
    initPromise = runner;
  }
  return runner;
}

// In Browser/SW, start loading WASM eagerly in the background.
if (wasmExports === null && typeof fetch === "function") {
  initNetWasm().catch(() => {});
}

function algId(hashName) {
  return hashName === "SHA-384" ? 1 : 0;
}

function hashLenFor(hashName) {
  return hashName === "SHA-384" ? 48 : 32;
}

function toBytesMaybe(v) {
  if (v === null || v === undefined) return new Uint8Array(0);
  if (typeof v === "string") return textEncoder.encode(v);
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  return textEncoder.encode(String(v));
}

function withScratch(totalBytes, fn) {
  if (totalBytes <= SCRATCH_SIZE) {
    refreshViews();
    return fn(scratchPtr);
  }
  const ptr = wasmExports.wh_alloc(totalBytes);
  refreshViews();
  try {
    return fn(ptr);
  } finally {
    wasmExports.wh_free(ptr);
  }
}

export function wasmX25519(scalarBytes, uCoordBytes) {
  if (!wasmExports) return null;
  if (scalarBytes.byteLength !== 32 || uCoordBytes.byteLength !== 32) {
    return null;
  }
  return withScratch(96, (base) => {
    const pScalar = base;
    const pU = base + 32;
    const pOut = base + 64;
    wasmU8.set(scalarBytes, pScalar);
    wasmU8.set(uCoordBytes, pU);
    wasmExports.wh_x25519(pScalar, pU, pOut);
    return wasmU8.slice(pOut, pOut + 32);
  });
}

export function wasmHash(hashName, data) {
  if (!wasmExports) return null;
  const bytes = toBytesMaybe(data);
  const outLen = hashLenFor(hashName);
  return withScratch(bytes.byteLength + outLen, (base) => {
    const pIn = base;
    const pOut = base + bytes.byteLength;
    if (bytes.byteLength > 0) wasmU8.set(bytes, pIn);
    wasmExports.wh_hash(algId(hashName), pIn, bytes.byteLength, pOut);
    return wasmU8.slice(pOut, pOut + outLen);
  });
}

export function wasmHmac(hashName, keyBytes, data) {
  if (!wasmExports) return null;
  const key = toBytesMaybe(keyBytes);
  const msg = toBytesMaybe(data);
  const outLen = hashLenFor(hashName);
  return withScratch(key.byteLength + msg.byteLength + outLen, (base) => {
    const pKey = base;
    const pMsg = base + key.byteLength;
    const pOut = pMsg + msg.byteLength;
    if (key.byteLength > 0) wasmU8.set(key, pKey);
    if (msg.byteLength > 0) wasmU8.set(msg, pMsg);
    wasmExports.wh_hmac(algId(hashName), pKey, key.byteLength, pMsg, msg.byteLength, pOut);
    return wasmU8.slice(pOut, pOut + outLen);
  });
}

export function wasmHkdfExtract(hashName, salt, ikm) {
  if (!wasmExports) return null;
  const s = toBytesMaybe(salt);
  const k = toBytesMaybe(ikm);
  const outLen = hashLenFor(hashName);
  return withScratch(s.byteLength + k.byteLength + outLen, (base) => {
    const pSalt = base;
    const pIkm = base + s.byteLength;
    const pOut = pIkm + k.byteLength;
    if (s.byteLength > 0) wasmU8.set(s, pSalt);
    if (k.byteLength > 0) wasmU8.set(k, pIkm);
    wasmExports.wh_hkdf_extract(algId(hashName), pSalt, s.byteLength, pIkm, k.byteLength, pOut);
    return wasmU8.slice(pOut, pOut + outLen);
  });
}

export function wasmHkdfExpand(hashName, prk, info, length) {
  if (!wasmExports) return null;
  const p = toBytesMaybe(prk);
  const i = toBytesMaybe(info);
  return withScratch(p.byteLength + i.byteLength + length, (base) => {
    const pPrk = base;
    const pInfo = base + p.byteLength;
    const pOut = pInfo + i.byteLength;
    if (p.byteLength > 0) wasmU8.set(p, pPrk);
    if (i.byteLength > 0) wasmU8.set(i, pInfo);
    wasmExports.wh_hkdf_expand(algId(hashName), pPrk, p.byteLength, pInfo, i.byteLength, pOut, length);
    return wasmU8.slice(pOut, pOut + length);
  });
}

export function wasmHkdfExpandLabel(hashName, secret, label, context, length) {
  if (!wasmExports) return null;
  const sec = toBytesMaybe(secret);
  const lbl = toBytesMaybe(label);
  const ctx = toBytesMaybe(context);
  return withScratch(sec.byteLength + lbl.byteLength + ctx.byteLength + length, (base) => {
    const pSec = base;
    const pLbl = pSec + sec.byteLength;
    const pCtx = pLbl + lbl.byteLength;
    const pOut = pCtx + ctx.byteLength;
    if (sec.byteLength > 0) wasmU8.set(sec, pSec);
    if (lbl.byteLength > 0) wasmU8.set(lbl, pLbl);
    if (ctx.byteLength > 0) wasmU8.set(ctx, pCtx);
    wasmExports.wh_hkdf_expand_label(
      algId(hashName),
      pSec,
      sec.byteLength,
      pLbl,
      lbl.byteLength,
      pCtx,
      ctx.byteLength,
      pOut,
      length,
    );
    return wasmU8.slice(pOut, pOut + length);
  });
}

export function wasmDeriveSecret(hashName, secret, label, transcript) {
  if (!wasmExports) return null;
  const sec = toBytesMaybe(secret);
  const lbl = toBytesMaybe(label);
  const tr = toBytesMaybe(transcript);
  const outLen = hashLenFor(hashName);
  return withScratch(sec.byteLength + lbl.byteLength + tr.byteLength + outLen, (base) => {
    const pSec = base;
    const pLbl = pSec + sec.byteLength;
    const pTr = pLbl + lbl.byteLength;
    const pOut = pTr + tr.byteLength;
    if (sec.byteLength > 0) wasmU8.set(sec, pSec);
    if (lbl.byteLength > 0) wasmU8.set(lbl, pLbl);
    if (tr.byteLength > 0) wasmU8.set(tr, pTr);
    wasmExports.wh_derive_secret(
      algId(hashName),
      pSec,
      sec.byteLength,
      pLbl,
      lbl.byteLength,
      pTr,
      tr.byteLength,
      pOut,
    );
    return wasmU8.slice(pOut, pOut + outLen);
  });
}

export function wasmTls12Prf(hashName, secret, label, seed, length) {
  if (!wasmExports) return null;
  const sec = toBytesMaybe(secret);
  const lbl = toBytesMaybe(label);
  const sd = toBytesMaybe(seed);
  return withScratch(sec.byteLength + lbl.byteLength + sd.byteLength + length, (base) => {
    const pSec = base;
    const pLbl = pSec + sec.byteLength;
    const pSd = pLbl + lbl.byteLength;
    const pOut = pSd + sd.byteLength;
    if (sec.byteLength > 0) wasmU8.set(sec, pSec);
    if (lbl.byteLength > 0) wasmU8.set(lbl, pLbl);
    if (sd.byteLength > 0) wasmU8.set(sd, pSd);
    wasmExports.wh_tls12_prf(
      algId(hashName),
      pSec,
      sec.byteLength,
      pLbl,
      lbl.byteLength,
      pSd,
      sd.byteLength,
      pOut,
      length,
    );
    return wasmU8.slice(pOut, pOut + length);
  });
}

export function wasmInflate(mode, srcBytes, maxBytes = 16 * 1024 * 1024) {
  if (!wasmExports) return null;
  const src = toBytesMaybe(srcBytes);
  const modeId =
    mode === "raw" || mode === "deflate-raw"
      ? 0
      : mode === "zlib"
        ? 1
        : mode === "gzip" || mode === "x-gzip"
          ? 2
          : 3; // "deflate" auto (zlib with raw fallback)

  const clampedMax = maxBytes >= 0xffffffff ? 0xffffffff : Math.max(0, Math.floor(maxBytes));
  const totalAlloc = src.byteLength + 8;

  return withScratch(totalAlloc, (base) => {
    const pOutPtr = base; // 4-byte aligned? Ensure 4-byte aligned!
    const pOutLen = base + 4;
    const pSrc = base + 8;
    // Actually align base to 4 bytes? scratchPtr from malloc is 8/16-byte aligned.
    if (src.byteLength > 0) {
      wasmU8.set(src, pSrc);
    }
    const status = wasmExports.wh_inflate(modeId, pSrc, src.byteLength, clampedMax, pOutPtr, pOutLen);
    refreshViews();
    if (status !== 0) {
      return { ok: false, tooBig: status === 1, data: null };
    }
    const outPtr = wasmU32[pOutPtr >>> 2];
    const outLen = wasmU32[pOutLen >>> 2];
    const outCopy = outLen > 0 ? wasmU8.slice(outPtr, outPtr + outLen) : new Uint8Array(0);
    if (outPtr !== 0) {
      wasmExports.wh_free(outPtr);
    }
    return { ok: true, tooBig: false, data: outCopy };
  });
}
