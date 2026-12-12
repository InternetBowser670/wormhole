// Synchronous Node + async Browser/SW loader and bindings for net-wasm.
// Uses net-wasm-simd.wasm when WebAssembly.validate accepts it, otherwise net-wasm.wasm.
// Provides X25519, SHA-256/384, HMAC, HKDF, TLS 1.2 PRF, and RFC 1951/1952 inflate/gunzip.

const textEncoder = new TextEncoder();

const SCRATCH_SIZE = 65536;

const SIMD_PROBE = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0x0a,
  0x17, 0x01, 0x15, 0x00, 0xfd, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1a, 0x0b,
]);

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

function engineHasSimd() {
  try {
    return WebAssembly.validate(SIMD_PROBE);
  } catch {
    return false;
  }
}

function scalarWasmUrl() {
  return new URL("./net-wasm.wasm", import.meta.url);
}

function simdWasmUrl() {
  return new URL("./net-wasm-simd.wasm", import.meta.url);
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
    let wasmBytes = null;
    if (engineHasSimd()) {
      try {
        const simdBytes = fs.readFileSync(simdWasmUrl());
        if (WebAssembly.validate(simdBytes)) wasmBytes = simdBytes;
      } catch {
        wasmBytes = null;
      }
    }
    if (!wasmBytes) wasmBytes = fs.readFileSync(scalarWasmUrl());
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

export async function initNetWasm(source, fetchAsset = globalThis.fetch) {
  if (wasmExports !== null) return true;
  if (initPromise && source === undefined) return initPromise;

  const runner = (async () => {
    try {
      const imports = makeImports();
      if (source instanceof Uint8Array || source instanceof ArrayBuffer) {
        const res = await WebAssembly.instantiate(source, imports);
        return bindInstance(res.instance || res);
      }
      if (typeof fetchAsset !== "function") {
        return false;
      }
      const loadUrl = async (url) => {
        const resp = await fetchAsset(url);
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
        if (!WebAssembly.validate(buf)) return false;
        const res = await WebAssembly.instantiate(buf, imports);
        return bindInstance(res.instance);
      };
      if (source === undefined) {
        if (engineHasSimd()) {
          try {
            if (await loadUrl(simdWasmUrl())) return true;
          } catch {
            wasmExports = null;
          }
        }
        return loadUrl(scalarWasmUrl());
      }
      return loadUrl(source);
    } catch {
      return false;
    }
  })();

  if (source === undefined) {
    initPromise = runner;
  }
  return runner;
}

// The service worker starts this with its versioned cache loader.
if (wasmExports === null && typeof fetch === "function" && typeof ServiceWorkerGlobalScope === "undefined") {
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

function readU32(ptr) {
  refreshViews();
  return wasmU32[ptr >>> 2];
}

export function wasmAesGcmOpen(keyBytes) {
  if (!wasmExports || typeof wasmExports.wh_aes_gcm_open !== "function") return 0;
  const key = toBytesMaybe(keyBytes);
  if (key.byteLength !== 16 && key.byteLength !== 32) return 0;
  return withScratch(key.byteLength, (base) => {
    wasmU8.set(key, base);
    const id = wasmExports.wh_aes_gcm_open(base, key.byteLength);
    refreshViews();
    return id | 0;
  });
}

export function wasmAesGcmClose(ctx) {
  if (!wasmExports || !ctx || typeof wasmExports.wh_aes_gcm_close !== "function") return;
  wasmExports.wh_aes_gcm_close(ctx | 0);
}

export function wasmAesGcmEncrypt(ctx, nonce, aad, plaintext) {
  if (!wasmExports || !ctx) return null;
  const n = toBytesMaybe(nonce);
  const a = toBytesMaybe(aad);
  const p = toBytesMaybe(plaintext);
  const outLen = p.byteLength + 16;
  return withScratch(n.byteLength + a.byteLength + p.byteLength + outLen, (base) => {
    let cursor = base;
    const pNonce = cursor;
    cursor += n.byteLength;
    const pAad = cursor;
    cursor += a.byteLength;
    const pPt = cursor;
    cursor += p.byteLength;
    const pOut = cursor;
    if (n.byteLength) wasmU8.set(n, pNonce);
    if (a.byteLength) wasmU8.set(a, pAad);
    if (p.byteLength) wasmU8.set(p, pPt);
    const rc = wasmExports.wh_aes_gcm_encrypt(ctx, pNonce, n.byteLength, pAad, a.byteLength, pPt, p.byteLength, pOut);
    refreshViews();
    if (rc !== 0) return null;
    return wasmU8.slice(pOut, pOut + outLen);
  });
}

export function wasmAesGcmDecrypt(ctx, nonce, aad, ciphertextAndTag) {
  if (!wasmExports || !ctx) return null;
  const n = toBytesMaybe(nonce);
  const a = toBytesMaybe(aad);
  const c = toBytesMaybe(ciphertextAndTag);
  if (c.byteLength < 16) return null;
  const outLen = c.byteLength - 16;
  return withScratch(n.byteLength + a.byteLength + c.byteLength + outLen, (base) => {
    let cursor = base;
    const pNonce = cursor;
    cursor += n.byteLength;
    const pAad = cursor;
    cursor += a.byteLength;
    const pIn = cursor;
    cursor += c.byteLength;
    const pOut = cursor;
    if (n.byteLength) wasmU8.set(n, pNonce);
    if (a.byteLength) wasmU8.set(a, pAad);
    wasmU8.set(c, pIn);
    const rc = wasmExports.wh_aes_gcm_decrypt(ctx, pNonce, n.byteLength, pAad, a.byteLength, pIn, c.byteLength, pOut);
    refreshViews();
    if (rc !== 0) return null;
    return outLen === 0 ? new Uint8Array(0) : wasmU8.slice(pOut, pOut + outLen);
  });
}

function align4(ptr) {
  return (ptr + 3) & ~3;
}

export function wasmTls13SealApp(ctx, iv, seqHi, seqLo, plaintext) {
  if (!wasmExports || !ctx) return null;
  const ivBytes = toBytesMaybe(iv);
  const pt = toBytesMaybe(plaintext);
  if (ivBytes.byteLength !== 12) return null;
  const records = Math.max(1, Math.ceil(pt.byteLength / 16384));
  const outCap = pt.byteLength + records * 22;
  const bytes = 16 + 12 + pt.byteLength + outCap;
  return withScratch(bytes, (base) => {
    const pSeq = align4(base);
    const pOutLen = pSeq + 8;
    const pIv = pOutLen + 4;
    const pPt = pIv + 12;
    const pOut = pPt + pt.byteLength;
    wasmU32[pSeq >>> 2] = seqHi >>> 0;
    wasmU32[(pSeq + 4) >>> 2] = seqLo >>> 0;
    wasmU8.set(ivBytes, pIv);
    if (pt.byteLength) wasmU8.set(pt, pPt);
    const rc = wasmExports.wh_tls13_seal_app(ctx, pIv, pSeq, pPt, pt.byteLength, pOut, outCap, pOutLen);
    refreshViews();
    if (rc !== 0) return null;
    const n = readU32(pOutLen);
    return {
      bytes: wasmU8.slice(pOut, pOut + n),
      seqHi: readU32(pSeq),
      seqLo: readU32(pSeq + 4),
    };
  });
}

export function wasmTls12SealApp(ctx, implicitIv, seqHi, seqLo, plaintext) {
  if (!wasmExports || !ctx) return null;
  const ivBytes = toBytesMaybe(implicitIv);
  const pt = toBytesMaybe(plaintext);
  if (ivBytes.byteLength !== 4) return null;
  const records = Math.max(1, Math.ceil(pt.byteLength / 16384));
  const outCap = pt.byteLength + records * 29;
  const bytes = 16 + 4 + pt.byteLength + outCap;
  return withScratch(bytes, (base) => {
    const pSeq = align4(base);
    const pOutLen = pSeq + 8;
    const pIv = pOutLen + 4;
    const pPt = pIv + 4;
    const pOut = pPt + pt.byteLength;
    wasmU32[pSeq >>> 2] = seqHi >>> 0;
    wasmU32[(pSeq + 4) >>> 2] = seqLo >>> 0;
    wasmU8.set(ivBytes, pIv);
    if (pt.byteLength) wasmU8.set(pt, pPt);
    const rc = wasmExports.wh_tls12_seal_app(ctx, pIv, pSeq, pPt, pt.byteLength, pOut, outCap, pOutLen);
    refreshViews();
    if (rc !== 0) return null;
    const n = readU32(pOutLen);
    return {
      bytes: wasmU8.slice(pOut, pOut + n),
      seqHi: readU32(pSeq),
      seqLo: readU32(pSeq + 4),
    };
  });
}

export function wasmTls13OpenRecords(ctx, iv, seqHi, seqLo, records) {
  if (!wasmExports || !ctx) return null;
  const ivBytes = toBytesMaybe(iv);
  const input = toBytesMaybe(records);
  if (ivBytes.byteLength !== 12) return null;
  const maxRecords = Math.min(1024, Math.ceil(input.byteLength / 21) + 1);
  const outCap = input.byteLength;
  const metaBytes = maxRecords * 8;
  const bytes = 32 + 12 + input.byteLength + outCap + metaBytes;
  return withScratch(bytes, (base) => {
    const pSeq = align4(base);
    const pConsumed = pSeq + 8;
    const pIv = pConsumed + 4;
    const pIn = pIv + 12;
    const pOut = pIn + input.byteLength;
    const pMeta = align4(pOut + outCap);
    wasmU32[pSeq >>> 2] = seqHi >>> 0;
    wasmU32[(pSeq + 4) >>> 2] = seqLo >>> 0;
    wasmU8.set(ivBytes, pIv);
    if (input.byteLength) wasmU8.set(input, pIn);
    const rc = wasmExports.wh_tls13_open_records(
      ctx,
      pIv,
      pSeq,
      pIn,
      input.byteLength,
      pOut,
      outCap,
      pMeta,
      maxRecords,
      pConsumed,
    );
    refreshViews();
    if (rc < 0) return { ok: false, authFail: rc === -1, overflow: rc === -2 };
    const count = rc;
    const types = new Array(count);
    const lengths = new Array(count);
    let plainLen = 0;
    for (let i = 0; i < count; i += 1) {
      types[i] = wasmU32[(pMeta >>> 2) + i * 2];
      lengths[i] = wasmU32[(pMeta >>> 2) + i * 2 + 1];
      plainLen += lengths[i];
    }
    return {
      ok: true,
      count,
      types,
      lengths,
      plain: plainLen > 0 ? wasmU8.slice(pOut, pOut + plainLen) : new Uint8Array(0),
      consumed: readU32(pConsumed),
      seqHi: readU32(pSeq),
      seqLo: readU32(pSeq + 4),
    };
  });
}

export function wasmTls12OpenRecords(ctx, implicitIv, seqHi, seqLo, records) {
  if (!wasmExports || !ctx) return null;
  const ivBytes = toBytesMaybe(implicitIv);
  const input = toBytesMaybe(records);
  if (ivBytes.byteLength !== 4) return null;
  const maxRecords = Math.min(1024, Math.ceil(input.byteLength / 29) + 1);
  const outCap = input.byteLength;
  const metaBytes = maxRecords * 8;
  const bytes = 32 + 4 + input.byteLength + outCap + metaBytes;
  return withScratch(bytes, (base) => {
    const pSeq = align4(base);
    const pConsumed = pSeq + 8;
    const pIv = pConsumed + 4;
    const pIn = pIv + 4;
    const pOut = pIn + input.byteLength;
    const pMeta = align4(pOut + outCap);
    wasmU32[pSeq >>> 2] = seqHi >>> 0;
    wasmU32[(pSeq + 4) >>> 2] = seqLo >>> 0;
    wasmU8.set(ivBytes, pIv);
    if (input.byteLength) wasmU8.set(input, pIn);
    const rc = wasmExports.wh_tls12_open_records(
      ctx,
      pIv,
      pSeq,
      pIn,
      input.byteLength,
      pOut,
      outCap,
      pMeta,
      maxRecords,
      pConsumed,
    );
    refreshViews();
    if (rc < 0) return { ok: false, authFail: rc === -1, overflow: rc === -2 };
    const count = rc;
    const types = new Array(count);
    const lengths = new Array(count);
    let plainLen = 0;
    for (let i = 0; i < count; i += 1) {
      types[i] = wasmU32[(pMeta >>> 2) + i * 2];
      lengths[i] = wasmU32[(pMeta >>> 2) + i * 2 + 1];
      plainLen += lengths[i];
    }
    return {
      ok: true,
      count,
      types,
      lengths,
      plain: plainLen > 0 ? wasmU8.slice(pOut, pOut + plainLen) : new Uint8Array(0),
      consumed: readU32(pConsumed),
      seqHi: readU32(pSeq),
      seqLo: readU32(pSeq + 4),
    };
  });
}
