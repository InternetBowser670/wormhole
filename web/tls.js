// Browser-compatible TLS 1.3 (RFC 8446) and TLS 1.2 (RFC 5246) client stream
// built on top of WormholeTunnelStream using standard WebCrypto (crypto.subtle).
// Zero third-party or Node-only runtime dependencies.

import {
  initNetWasm,
  isNetWasmReady,
  wasmAesGcmClose,
  wasmAesGcmDecrypt,
  wasmAesGcmEncrypt,
  wasmAesGcmOpen,
  wasmDeriveSecret,
  wasmHash,
  wasmHkdfExpand,
  wasmHkdfExpandLabel,
  wasmHkdfExtract,
  wasmHmac,
  wasmTls12OpenRecords,
  wasmTls12Prf,
  wasmTls12SealApp,
  wasmTls13OpenRecords,
  wasmTls13SealApp,
  wasmX25519,
} from "./net-wasm.js";
import { isIpLiteral, verifyCertificateChain, verifyTlsSignature, X509Error } from "./x509.js";

const CONTENT_CHANGE_CIPHER_SPEC = 20;
const CONTENT_ALERT = 21;
const CONTENT_HANDSHAKE = 22;
const CONTENT_APPLICATION_DATA = 23;

const HS_CLIENT_HELLO = 1;
const HS_SERVER_HELLO = 2;
const HS_NEW_SESSION_TICKET = 4;
const HS_ENCRYPTED_EXTENSIONS = 8;
const HS_CERTIFICATE = 11;
const HS_SERVER_KEY_EXCHANGE = 12;
const HS_CERTIFICATE_REQUEST = 13;
const HS_SERVER_HELLO_DONE = 14;
const HS_CERTIFICATE_VERIFY = 15;
const HS_CLIENT_KEY_EXCHANGE = 16;
const HS_FINISHED = 20;
const HS_CERTIFICATE_STATUS = 22;
const HS_KEY_UPDATE = 24;

const EXT_SERVER_NAME = 0x0000;
const EXT_STATUS_REQUEST = 0x0005;
const EXT_SUPPORTED_GROUPS = 0x000a;
const EXT_EC_POINT_FORMATS = 0x000b;
const EXT_SIGNATURE_ALGORITHMS = 0x000d;
const EXT_ALPN = 0x0010;
const EXT_SIGNED_CERTIFICATE_TIMESTAMP = 0x0012;
const EXT_PADDING = 0x0015;
const EXT_EXTENDED_MASTER_SECRET = 0x0017;
const EXT_SESSION_TICKET = 0x0023;
const EXT_SUPPORTED_VERSIONS = 0x002b;
const EXT_COOKIE = 0x002c;
const EXT_PSK_KEY_EXCHANGE_MODES = 0x002d;
const EXT_PRE_SHARED_KEY = 0x0029;
const EXT_KEY_SHARE = 0x0033;
const EXT_RENEGOTIATION_INFO = 0xff01;

// RFC 8701 GREASE values
const GREASE_VALUES = [
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
  0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
  0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
  0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const GROUP_SECP256R1 = 0x0017;
const GROUP_SECP384R1 = 0x0018;
const GROUP_X25519 = 0x001d;

const CIPHER_TLS13_AES_128_GCM_SHA256 = 0x1301;
const CIPHER_TLS13_AES_256_GCM_SHA384 = 0x1302;
const CIPHER_TLS12_ECDHE_ECDSA_AES_128_GCM_SHA256 = 0xc02b;
const CIPHER_TLS12_ECDHE_ECDSA_AES_256_GCM_SHA384 = 0xc02c;
const CIPHER_TLS12_ECDHE_RSA_AES_128_GCM_SHA256 = 0xc02f;
const CIPHER_TLS12_ECDHE_RSA_AES_256_GCM_SHA384 = 0xc030;

const CIPHER_INFO = {
  [CIPHER_TLS13_AES_128_GCM_SHA256]: { name: "TLS_AES_128_GCM_SHA256", tls13: true, hash: "SHA-256", hashLen: 32, keyLen: 16 },
  [CIPHER_TLS13_AES_256_GCM_SHA384]: { name: "TLS_AES_256_GCM_SHA384", tls13: true, hash: "SHA-384", hashLen: 48, keyLen: 32 },
  [CIPHER_TLS12_ECDHE_ECDSA_AES_128_GCM_SHA256]: { name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", tls13: false, hash: "SHA-256", hashLen: 32, keyLen: 16 },
  [CIPHER_TLS12_ECDHE_ECDSA_AES_256_GCM_SHA384]: { name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", tls13: false, hash: "SHA-384", hashLen: 48, keyLen: 32 },
  [CIPHER_TLS12_ECDHE_RSA_AES_128_GCM_SHA256]: { name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", tls13: false, hash: "SHA-256", hashLen: 32, keyLen: 16 },
  [CIPHER_TLS12_ECDHE_RSA_AES_256_GCM_SHA384]: { name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", tls13: false, hash: "SHA-384", hashLen: 48, keyLen: 32 },
};

const HRR_RANDOM = new Uint8Array([
  0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
  0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

// RFC 8446 §4.1.3 downgrade sentinel when server negotiates TLS 1.2 with a TLS 1.3-capable server.
const DOWNGRADE_TLS12_SENTINEL = new Uint8Array([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]);
const DOWNGRADE_TLS11_SENTINEL = new Uint8Array([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]);

const MAX_TLS_PLAINTEXT = 16384;
const MAX_TLS_RECORD_CIPHERTEXT = 16384 + 256;

const EMPTY_BYTES = new Uint8Array(0);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

export class WormholeByteLimitError extends Error {
  constructor(message = "Wormhole tunnel closed: byte limit exceeded (1008).", info = {}) {
    super(message);
    this.name = "WormholeByteLimitError";
    this.code = "BYTE_LIMIT";
    this.closeCode = 1008;
    this.byteLimitExceeded = true;
    this.reason = typeof info.reason === "string" ? info.reason : "byte limit";
    this.bytesSent = info.bytesSent || 0;
    this.bytesReceived = info.bytesReceived || 0;
  }
}

export class WormholeTlsError extends Error {
  constructor(code, message, cause) {
    super(message);
    this.name = "WormholeTlsError";
    this.code = code;
    if (cause !== undefined) {
      this.cause = cause;
    }
  }
}

function getCrypto() {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new WormholeTlsError("WEBCRYPTO_UNAVAILABLE", "WebCrypto crypto.subtle is required for browser-side TLS.");
  }
  return globalThis.crypto;
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  getCrypto().getRandomValues(out);
  return out;
}

function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) {
    if (arr) total += arr.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    if (!arr || arr.byteLength === 0) continue;
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function toUint8(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data === "string") return textEncoder.encode(data);
  throw new TypeError("Expected Uint8Array, ArrayBuffer, TypedArray, or string.");
}

function u16(v) {
  return new Uint8Array([(v >> 8) & 0xff, v & 0xff]);
}

function u24(v) {
  return new Uint8Array([(v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff]);
}

function writeU64BeParts(out, offset, hi, lo) {
  out[offset] = (hi >>> 24) & 0xff;
  out[offset + 1] = (hi >>> 16) & 0xff;
  out[offset + 2] = (hi >>> 8) & 0xff;
  out[offset + 3] = hi & 0xff;
  out[offset + 4] = (lo >>> 24) & 0xff;
  out[offset + 5] = (lo >>> 16) & 0xff;
  out[offset + 6] = (lo >>> 8) & 0xff;
  out[offset + 7] = lo & 0xff;
}

function xorU64BeParts(out, offset, iv, hi, lo) {
  out[offset] = iv[offset] ^ ((hi >>> 24) & 0xff);
  out[offset + 1] = iv[offset + 1] ^ ((hi >>> 16) & 0xff);
  out[offset + 2] = iv[offset + 2] ^ ((hi >>> 8) & 0xff);
  out[offset + 3] = iv[offset + 3] ^ (hi & 0xff);
  out[offset + 4] = iv[offset + 4] ^ ((lo >>> 24) & 0xff);
  out[offset + 5] = iv[offset + 5] ^ ((lo >>> 16) & 0xff);
  out[offset + 6] = iv[offset + 6] ^ ((lo >>> 8) & 0xff);
  out[offset + 7] = iv[offset + 7] ^ (lo & 0xff);
}

function vec8(bytes) {
  return concatBytes(new Uint8Array([bytes.byteLength]), bytes);
}

function vec16(bytes) {
  return concatBytes(u16(bytes.byteLength), bytes);
}

function vec24(bytes) {
  return concatBytes(u24(bytes.byteLength), bytes);
}

function makeHandshakeMessage(type, body) {
  return concatBytes(new Uint8Array([type]), u24(body.byteLength), body);
}

function makeRecord(type, version, payload) {
  return concatBytes(new Uint8Array([type, (version >> 8) & 0xff, version & 0xff]), u16(payload.byteLength), payload);
}

// --- Pure-JS RFC 7748 X25519 (Curve25519) ---
const X25519_P = (1n << 255n) - 19n;
const X25519_A24 = 121665n;

function modP(x) {
  const r = x % X25519_P;
  return r >= 0n ? r : r + X25519_P;
}

function modPowP(base, exp) {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % X25519_P;
    b = (b * b) % X25519_P;
    e >>= 1n;
  }
  return result;
}

function decodeLe25519(bytes) {
  let v = 0n;
  for (let i = 31; i >= 0; i -= 1) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function encodeLe25519(n) {
  const out = new Uint8Array(32);
  let v = modP(n);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function x25519(scalarBytes, uCoordBytes) {
  if (scalarBytes.byteLength !== 32 || uCoordBytes.byteLength !== 32) {
    throw new WormholeTlsError("KEY_EXCHANGE_ERROR", "X25519 inputs must be 32 bytes.");
  }
  const wasmOut = wasmX25519(scalarBytes, uCoordBytes);
  if (wasmOut) {
    return wasmOut;
  }
  const kBytes = new Uint8Array(scalarBytes);
  kBytes[0] &= 248;
  kBytes[31] &= 127;
  kBytes[31] |= 64;
  const k = decodeLe25519(kBytes);

  const uBytes = new Uint8Array(uCoordBytes);
  uBytes[31] &= 127;
  const u = decodeLe25519(uBytes) % X25519_P;

  let x1 = u;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = u;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t -= 1) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const A = modP(x2 + z2);
    const AA = modP(A * A);
    const B = modP(x2 - z2);
    const BB = modP(B * B);
    const E = modP(AA - BB);
    const C = modP(x3 + z3);
    const D = modP(x3 - z3);
    const DA = modP(D * A);
    const CB = modP(C * B);
    x3 = modP((DA + CB) * (DA + CB));
    z3 = modP(x1 * modP((DA - CB) * (DA - CB)));
    x2 = modP(AA * BB);
    z2 = modP(E * modP(AA + modP(X25519_A24 * E)));
  }

  if (swap) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const res = modP(x2 * modPowP(z2, X25519_P - 2n));
  return encodeLe25519(res);
}

const X25519_BASEPOINT = new Uint8Array(32);
X25519_BASEPOINT[0] = 9;

async function generateKeyPairForGroup(group) {
  if (group === GROUP_X25519) {
    const privateKey = randomBytes(32);
    const publicKey = x25519(privateKey, X25519_BASEPOINT);
    return { group, privateKey, publicKey };
  }
  const namedCurve = group === GROUP_SECP256R1 ? "P-256" : group === GROUP_SECP384R1 ? "P-384" : null;
  if (!namedCurve) {
    throw new WormholeTlsError("KEY_EXCHANGE_ERROR", `Unsupported ECDHE group 0x${group.toString(16)}.`);
  }
  const subtle = getCrypto().subtle;
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve }, true, ["deriveBits"]);
  const pubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  return { group, namedCurve, privateKey: kp.privateKey, publicKey: pubRaw };
}

async function computeSharedSecret(keyPair, peerPublicBytes) {
  if (keyPair.group === GROUP_X25519) {
    const secret = x25519(keyPair.privateKey, peerPublicBytes);
    let nonZero = 0;
    for (let i = 0; i < secret.length; i += 1) nonZero |= secret[i];
    if (nonZero === 0) {
      throw new WormholeTlsError("KEY_EXCHANGE_ERROR", "X25519 produced an all-zero shared secret.");
    }
    return secret;
  }
  const subtle = getCrypto().subtle;
  const peerKey = await subtle.importKey(
    "raw",
    peerPublicBytes,
    { name: "ECDH", namedCurve: keyPair.namedCurve },
    false,
    [],
  );
  const bitsLen = keyPair.namedCurve === "P-256" ? 256 : 384;
  return new Uint8Array(
    await subtle.deriveBits({ name: "ECDH", public: peerKey }, keyPair.privateKey, bitsLen),
  );
}

// --- WASM-first (with WebCrypto fallback) Hash, HMAC, HKDF, TLS 1.2 PRF, and AES-GCM helpers ---

async function hashDigest(hashName, data) {
  const w = wasmHash(hashName, data);
  if (w) return w;
  return new Uint8Array(await getCrypto().subtle.digest(hashName, data));
}

async function hmacSign(hashName, keyBytes, data) {
  const w = wasmHmac(hashName, keyBytes, data);
  if (w) return w;
  const subtle = getCrypto().subtle;
  const hashLen = hashName === "SHA-384" ? 48 : 32;
  const usableKey = keyBytes.byteLength > 0 ? keyBytes : new Uint8Array(hashLen);
  const key = await subtle.importKey("raw", usableKey, { name: "HMAC", hash: hashName }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", key, data));
}

async function hkdfExtract(hashName, salt, ikm) {
  const w = wasmHkdfExtract(hashName, salt, ikm);
  if (w) return w;
  const hashLen = hashName === "SHA-384" ? 48 : 32;
  const actualSalt = salt && salt.byteLength > 0 ? salt : new Uint8Array(hashLen);
  return hmacSign(hashName, actualSalt, ikm);
}

async function hkdfExpand(hashName, prk, info, length) {
  const w = wasmHkdfExpand(hashName, prk, info, length);
  if (w) return w;
  const hashLen = hashName === "SHA-384" ? 48 : 32;
  const blocks = [];
  let prev = new Uint8Array(0);
  let total = 0;
  let counter = 1;
  while (total < length) {
    const input = concatBytes(prev, info, new Uint8Array([counter++]));
    prev = await hmacSign(hashName, prk, input);
    blocks.push(prev);
    total += hashLen;
  }
  return concatBytes(...blocks).subarray(0, length);
}

async function hkdfExpandLabel(hashName, secret, label, context, length) {
  const w = wasmHkdfExpandLabel(hashName, secret, label, context, length);
  if (w) return w;
  const fullLabel = textEncoder.encode("tls13 " + label);
  const ctx = context || EMPTY_BYTES;
  const hkdfLabel = concatBytes(u16(length), vec8(fullLabel), vec8(ctx));
  return hkdfExpand(hashName, secret, hkdfLabel, length);
}

async function deriveSecret(hashName, secret, label, transcriptBytes) {
  const w = wasmDeriveSecret(hashName, secret, label, transcriptBytes);
  if (w) return w;
  const hashLen = hashName === "SHA-384" ? 48 : 32;
  const hashed = await hashDigest(hashName, transcriptBytes);
  return hkdfExpandLabel(hashName, secret, label, hashed, hashLen);
}

async function tls12Prf(hashName, secret, label, seed, length) {
  const w = wasmTls12Prf(hashName, secret, label, seed, length);
  if (w) return w;
  const labelSeed = concatBytes(textEncoder.encode(label), seed);
  const chunks = [];
  let total = 0;
  let a = await hmacSign(hashName, secret, labelSeed);
  while (total < length) {
    const out = await hmacSign(hashName, secret, concatBytes(a, labelSeed));
    chunks.push(out);
    total += out.byteLength;
    if (total < length) {
      a = await hmacSign(hashName, secret, a);
    }
  }
  return concatBytes(...chunks).subarray(0, length);
}

async function importAesGcmKey(rawKey) {
  return getCrypto().subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function dropCipher(cipher) {
  if (cipher && typeof cipher.dispose === "function") cipher.dispose();
}

class Tls13CipherState {
  constructor(cryptoKey, iv, trafficSecret, wasmCtx = 0) {
    this.key = cryptoKey;
    this.iv = iv;
    this.trafficSecret = trafficSecret;
    this._wasmCtx = wasmCtx || 0;
    this.seqHi = 0;
    this.seqLo = 0;
    this._nonceScratch = new Uint8Array(12);
    this._headerScratch = new Uint8Array(5);
    this._innerScratch = new Uint8Array(MAX_TLS_PLAINTEXT + 1);
  }

  static async fromTrafficSecret(hashName, keyLen, trafficSecret) {
    const rawKey = await hkdfExpandLabel(hashName, trafficSecret, "key", EMPTY_BYTES, keyLen);
    const iv = await hkdfExpandLabel(hashName, trafficSecret, "iv", EMPTY_BYTES, 12);
    const wasmCtx = wasmAesGcmOpen(rawKey);
    const key = wasmCtx ? null : await importAesGcmKey(rawKey);
    return new Tls13CipherState(key, iv, trafficSecret, wasmCtx);
  }

  dispose() {
    if (this._wasmCtx) {
      wasmAesGcmClose(this._wasmCtx);
      this._wasmCtx = 0;
    }
  }

  sealApplication(plaintext) {
    const sealed = wasmTls13SealApp(this._wasmCtx, this.iv, this.seqHi, this.seqLo, plaintext);
    if (!sealed) {
      throw new WormholeTlsError("RECORD_ERROR", "WASM TLS 1.3 seal failed.");
    }
    this.seqHi = sealed.seqHi;
    this.seqLo = sealed.seqLo;
    return sealed.bytes;
  }

  _nextNonce() {
    const nonce = this._nonceScratch;
    nonce[0] = this.iv[0];
    nonce[1] = this.iv[1];
    nonce[2] = this.iv[2];
    nonce[3] = this.iv[3];
    xorU64BeParts(nonce, 4, this.iv, this.seqHi, this.seqLo);
    this.seqLo = (this.seqLo + 1) >>> 0;
    if (this.seqLo === 0) {
      this.seqHi = (this.seqHi + 1) >>> 0;
    }
    return nonce;
  }

  encryptRecord(innerContentType, plaintext) {
    if (this._wasmCtx) return this._encryptWasm(innerContentType, plaintext);
    return this._encryptWebCrypto(innerContentType, plaintext);
  }

  _encryptWasm(innerContentType, plaintext) {
    const innerLen = plaintext.byteLength + 1;
    let inner;
    if (innerLen <= this._innerScratch.byteLength) {
      this._innerScratch.set(plaintext, 0);
      this._innerScratch[plaintext.byteLength] = innerContentType;
      inner = this._innerScratch.subarray(0, innerLen);
    } else {
      inner = new Uint8Array(innerLen);
      inner.set(plaintext, 0);
      inner[plaintext.byteLength] = innerContentType;
    }
    const ciphertextLen = innerLen + 16;
    const header = this._headerScratch;
    header[0] = CONTENT_APPLICATION_DATA;
    header[1] = 0x03;
    header[2] = 0x03;
    header[3] = (ciphertextLen >> 8) & 0xff;
    header[4] = ciphertextLen & 0xff;
    const nonce = this._nextNonce();
    const ct = wasmAesGcmEncrypt(this._wasmCtx, nonce.slice(), header.slice(), inner);
    if (!ct) {
      throw new WormholeTlsError("RECORD_ERROR", "WASM AES-GCM encrypt failed.");
    }
    const out = new Uint8Array(5 + ct.byteLength);
    out.set(header, 0);
    out.set(ct, 5);
    return out;
  }

  async _encryptWebCrypto(innerContentType, plaintext) {
    const innerLen = plaintext.byteLength + 1;
    let inner;
    if (innerLen <= this._innerScratch.byteLength) {
      this._innerScratch.set(plaintext, 0);
      this._innerScratch[plaintext.byteLength] = innerContentType;
      inner = this._innerScratch.subarray(0, innerLen);
    } else {
      inner = new Uint8Array(innerLen);
      inner.set(plaintext, 0);
      inner[plaintext.byteLength] = innerContentType;
    }
    const ciphertextLen = innerLen + 16;
    const header = this._headerScratch;
    header[0] = CONTENT_APPLICATION_DATA;
    header[1] = 0x03;
    header[2] = 0x03;
    header[3] = (ciphertextLen >> 8) & 0xff;
    header[4] = ciphertextLen & 0xff;
    const nonce = this._nextNonce();
    const ct = new Uint8Array(
      await getCrypto().subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: header, tagLength: 128 },
        this.key,
        inner,
      ),
    );
    const out = new Uint8Array(5 + ct.byteLength);
    out.set(header, 0);
    out.set(ct, 5);
    return out;
  }

  decryptRecord(header5, payload) {
    if (this._wasmCtx) return this._decryptWasm(header5, payload);
    return this._decryptWebCrypto(header5, payload);
  }

  _decryptWasm(header5, payload) {
    if (payload.byteLength < 17) {
      throw new WormholeTlsError("RECORD_ERROR", "TLS 1.3 encrypted record is too short.");
    }
    const nonce = this._nextNonce();
    const inner = wasmAesGcmDecrypt(this._wasmCtx, nonce.slice(), header5.slice(), payload);
    if (!inner) {
      throw new WormholeTlsError("BAD_RECORD_MAC", "TLS 1.3 record decryption/authentication failed.");
    }
    let idx = inner.byteLength - 1;
    while (idx >= 0 && inner[idx] === 0) idx -= 1;
    if (idx < 0) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", "TLS 1.3 inner plaintext had no content type.");
    }
    return { contentType: inner[idx], data: inner.subarray(0, idx) };
  }

  async _decryptWebCrypto(header5, payload) {
    if (payload.byteLength < 17) {
      throw new WormholeTlsError("RECORD_ERROR", "TLS 1.3 encrypted record is too short.");
    }
    const nonce = this._nextNonce();
    let inner;
    try {
      inner = new Uint8Array(
        await getCrypto().subtle.decrypt(
          { name: "AES-GCM", iv: nonce, additionalData: header5, tagLength: 128 },
          this.key,
          payload,
        ),
      );
    } catch (err) {
      throw new WormholeTlsError("BAD_RECORD_MAC", "TLS 1.3 record decryption/authentication failed.", err);
    }
    let idx = inner.byteLength - 1;
    while (idx >= 0 && inner[idx] === 0) {
      idx -= 1;
    }
    if (idx < 0) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", "TLS 1.3 inner plaintext had no content type.");
    }
    return {
      contentType: inner[idx],
      data: inner.subarray(0, idx),
    };
  }
}

class Tls12CipherState {
  constructor(cryptoKey, implicitIv, wasmCtx = 0) {
    this.key = cryptoKey;
    this.implicitIv = implicitIv; // 4 bytes
    this._wasmCtx = wasmCtx || 0;
    this.seqHi = 0;
    this.seqLo = 0;
    this._ivScratch = new Uint8Array(12);
    this._ivScratch.set(implicitIv, 0);
    this._aadScratch = new Uint8Array(13);
  }

  static async create(rawKey, implicitIv) {
    const wasmCtx = wasmAesGcmOpen(rawKey);
    const key = wasmCtx ? null : await importAesGcmKey(rawKey);
    return new Tls12CipherState(key, implicitIv, wasmCtx);
  }

  dispose() {
    if (this._wasmCtx) {
      wasmAesGcmClose(this._wasmCtx);
      this._wasmCtx = 0;
    }
  }

  sealApplication(plaintext) {
    const sealed = wasmTls12SealApp(this._wasmCtx, this.implicitIv, this.seqHi, this.seqLo, plaintext);
    if (!sealed) {
      throw new WormholeTlsError("RECORD_ERROR", "WASM TLS 1.2 seal failed.");
    }
    this.seqHi = sealed.seqHi;
    this.seqLo = sealed.seqLo;
    return sealed.bytes;
  }

  _nextSeq(aadBuf, ivBuf) {
    const hi = this.seqHi;
    const lo = this.seqLo;
    writeU64BeParts(aadBuf, 0, hi, lo);
    if (ivBuf) {
      writeU64BeParts(ivBuf, 4, hi, lo);
    }
    this.seqLo = (lo + 1) >>> 0;
    if (this.seqLo === 0) {
      this.seqHi = (hi + 1) >>> 0;
    }
  }

  encryptRecord(contentType, plaintext) {
    if (this._wasmCtx) return this._encryptWasm(contentType, plaintext);
    return this._encryptWebCrypto(contentType, plaintext);
  }

  _encryptWasm(contentType, plaintext) {
    const iv = this._ivScratch;
    const aad = this._aadScratch;
    this._nextSeq(aad, iv);
    const ptLen = plaintext.byteLength;
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = (ptLen >> 8) & 0xff;
    aad[12] = ptLen & 0xff;
    const out = new Uint8Array(5 + 8 + ptLen + 16);
    out[0] = contentType;
    out[1] = 0x03;
    out[2] = 0x03;
    const payloadLen = 8 + ptLen + 16;
    out[3] = (payloadLen >> 8) & 0xff;
    out[4] = payloadLen & 0xff;
    out.set(iv.subarray(4, 12), 5);
    const ct = wasmAesGcmEncrypt(this._wasmCtx, iv.slice(), aad.slice(), plaintext);
    if (!ct) {
      throw new WormholeTlsError("RECORD_ERROR", "WASM AES-GCM encrypt failed.");
    }
    out.set(ct, 13);
    return out;
  }

  async _encryptWebCrypto(contentType, plaintext) {
    const iv = this._ivScratch;
    const aad = this._aadScratch;
    this._nextSeq(aad, iv);
    const ptLen = plaintext.byteLength;
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = (ptLen >> 8) & 0xff;
    aad[12] = ptLen & 0xff;
    // Copy explicit nonce before awaiting subtle.encrypt
    const out = new Uint8Array(5 + 8 + ptLen + 16);
    out[0] = contentType;
    out[1] = 0x03;
    out[2] = 0x03;
    const payloadLen = 8 + ptLen + 16;
    out[3] = (payloadLen >> 8) & 0xff;
    out[4] = payloadLen & 0xff;
    out.set(iv.subarray(4, 12), 5);
    const ct = new Uint8Array(
      await getCrypto().subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        this.key,
        plaintext,
      ),
    );
    out.set(ct, 13);
    return out;
  }

  decryptRecord(contentType, payload) {
    if (this._wasmCtx) return this._decryptWasm(contentType, payload);
    return this._decryptWebCrypto(contentType, payload);
  }

  _decryptWasm(contentType, payload) {
    if (payload.byteLength < 24) {
      throw new WormholeTlsError("RECORD_ERROR", "TLS 1.2 AES-GCM record is too short.");
    }
    const explicitNonce = payload.subarray(0, 8);
    const ct = payload.subarray(8);
    const ptLen = ct.byteLength - 16;
    const iv = this._ivScratch;
    const aad = this._aadScratch;
    iv.set(explicitNonce, 4);
    this._nextSeq(aad, null);
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = (ptLen >> 8) & 0xff;
    aad[12] = ptLen & 0xff;
    const pt = wasmAesGcmDecrypt(this._wasmCtx, iv.slice(), aad.slice(), ct);
    if (!pt) {
      throw new WormholeTlsError("BAD_RECORD_MAC", "TLS 1.2 record decryption/authentication failed.");
    }
    return { contentType, data: pt };
  }

  async _decryptWebCrypto(contentType, payload) {
    if (payload.byteLength < 24) {
      throw new WormholeTlsError("RECORD_ERROR", "TLS 1.2 AES-GCM record is too short.");
    }
    const explicitNonce = payload.subarray(0, 8);
    const ct = payload.subarray(8);
    const ptLen = ct.byteLength - 16;
    const iv = this._ivScratch;
    const aad = this._aadScratch;
    iv.set(explicitNonce, 4);
    this._nextSeq(aad, null);
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = (ptLen >> 8) & 0xff;
    aad[12] = ptLen & 0xff;
    try {
      const pt = new Uint8Array(
        await getCrypto().subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
          this.key,
          ct,
        ),
      );
      return { contentType, data: pt };
    } catch (err) {
      throw new WormholeTlsError("BAD_RECORD_MAC", "TLS 1.2 record decryption/authentication failed.", err);
    }
  }
}

function buildExtension(type, data) {
  return concatBytes(u16(type), u16(data.byteLength), data);
}

function pickDistinctGrease(count) {
  const pool = GREASE_VALUES.slice();
  const rand = randomBytes(count);
  const chosen = [];
  for (let i = 0; i < count; i += 1) {
    const idx = i + (rand[i] % (pool.length - i));
    const tmp = pool[i];
    pool[i] = pool[idx];
    pool[idx] = tmp;
    chosen.push(pool[i]);
  }
  return chosen;
}

function shuffleInPlace(arr) {
  if (arr.length <= 1) return arr;
  const rand = randomBytes(arr.length);
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = rand[i] % (i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

async function buildClientHello({
  sniHost,
  clientRandom,
  sessionId,
  cipherSuites,
  supportedVersions,
  keyShares,
  alpnProtocols,
  cookie,
  pskTicket,
  nowMs,
  grease = null,
  isHrr = false,
  padTo512 = true,
  permuteExtensions = true,
}) {
  const suitesBuf = new Uint8Array(cipherSuites.length * 2);
  for (let i = 0; i < cipherSuites.length; i += 1) {
    suitesBuf[i * 2] = (cipherSuites[i] >> 8) & 0xff;
    suitesBuf[i * 2 + 1] = cipherSuites[i] & 0xff;
  }

  const offersTls13 = supportedVersions.includes(0x0304);
  const middleExts = [];

  // SNI (RFC 6066 §3: DNS hostnames only, never IP literals)
  if (sniHost && !isIpLiteral(sniHost)) {
    const hostBytes = textEncoder.encode(sniHost.toLowerCase());
    const entry = concatBytes(new Uint8Array([0x00]), u16(hostBytes.byteLength), hostBytes);
    middleExts.push(buildExtension(EXT_SERVER_NAME, vec16(entry)));
  }

  // Extended Master Secret & Renegotiation Info (TLS 1.2 security extensions)
  middleExts.push(buildExtension(EXT_EXTENDED_MASTER_SECRET, EMPTY_BYTES));
  middleExts.push(buildExtension(EXT_RENEGOTIATION_INFO, new Uint8Array([0x00])));

  // supported_groups (with leading GREASE group per RFC 8701)
  const groups = grease
    ? [grease.group, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]
    : [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1];
  const groupsBuf = new Uint8Array(groups.length * 2);
  for (let i = 0; i < groups.length; i += 1) {
    groupsBuf[i * 2] = (groups[i] >> 8) & 0xff;
    groupsBuf[i * 2 + 1] = groups[i] & 0xff;
  }
  middleExts.push(buildExtension(EXT_SUPPORTED_GROUPS, vec16(groupsBuf)));

  // ec_point_formats (for TLS 1.2)
  middleExts.push(buildExtension(EXT_EC_POINT_FORMATS, new Uint8Array([0x01, 0x00])));

  // session_ticket (RFC 5077 empty ticket advertisement)
  middleExts.push(buildExtension(EXT_SESSION_TICKET, EMPTY_BYTES));

  // ALPN
  if (Array.isArray(alpnProtocols) && alpnProtocols.length > 0) {
    const alpnParts = alpnProtocols.map((p) => vec8(textEncoder.encode(p)));
    middleExts.push(buildExtension(EXT_ALPN, vec16(concatBytes(...alpnParts))));
  }

  // status_request (OCSP stapling, RFC 6066 §8)
  middleExts.push(buildExtension(EXT_STATUS_REQUEST, new Uint8Array([0x01, 0x00, 0x00, 0x00, 0x00])));

  // signature_algorithms (Chrome order)
  const sigAlgs = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0804, // rsa_pss_rsae_sha256
    0x0401, // rsa_pkcs1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0805, // rsa_pss_rsae_sha384
    0x0501, // rsa_pkcs1_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0601, // rsa_pkcs1_sha512
    0x0603, // ecdsa_secp521r1_sha512
  ];
  const sigBuf = new Uint8Array(sigAlgs.length * 2);
  for (let i = 0; i < sigAlgs.length; i += 1) {
    sigBuf[i * 2] = (sigAlgs[i] >> 8) & 0xff;
    sigBuf[i * 2 + 1] = sigAlgs[i] & 0xff;
  }
  middleExts.push(buildExtension(EXT_SIGNATURE_ALGORITHMS, vec16(sigBuf)));

  // signed_certificate_timestamp (RFC 6962)
  middleExts.push(buildExtension(EXT_SIGNED_CERTIFICATE_TIMESTAMP, EMPTY_BYTES));

  // supported_versions (with leading GREASE version when TLS 1.3 offered)
  const wireVersions =
    grease && offersTls13 ? [grease.version, ...supportedVersions] : supportedVersions;
  const verBuf = new Uint8Array(wireVersions.length * 2);
  for (let i = 0; i < wireVersions.length; i += 1) {
    verBuf[i * 2] = (wireVersions[i] >> 8) & 0xff;
    verBuf[i * 2 + 1] = wireVersions[i] & 0xff;
  }
  middleExts.push(buildExtension(EXT_SUPPORTED_VERSIONS, vec8(verBuf)));

  // key_share (only when TLS 1.3 offered; include 1-byte GREASE key_share on initial CH)
  if (offersTls13 && keyShares.length > 0) {
    const ksEntries = [];
    if (grease && !isHrr) {
      ksEntries.push(concatBytes(u16(grease.group), vec16(new Uint8Array([0x00]))));
    }
    for (const kp of keyShares) {
      ksEntries.push(concatBytes(u16(kp.group), vec16(kp.publicKey)));
    }
    middleExts.push(buildExtension(EXT_KEY_SHARE, vec16(concatBytes(...ksEntries))));
  }

  // psk_key_exchange_modes: always send psk_dhe_ke (1) whenever TLS 1.3 is offered
  if (offersTls13) {
    middleExts.push(buildExtension(EXT_PSK_KEY_EXCHANGE_MODES, new Uint8Array([0x01, 0x01])));
  }

  if (cookie && cookie.byteLength > 0) {
    middleExts.push(buildExtension(EXT_COOKIE, vec16(cookie)));
  }

  if (permuteExtensions) {
    shuffleInPlace(middleExts);
  }

  const orderedExts = [];
  if (grease) {
    orderedExts.push(buildExtension(grease.ext1, EMPTY_BYTES));
  }
  orderedExts.push(...middleExts);
  if (grease) {
    orderedExts.push(buildExtension(grease.ext2, new Uint8Array([0x00])));
  }

  let bindersTotalLen = 0;
  let pskExtBytes = EMPTY_BYTES;
  if (pskTicket && offersTls13) {
    const ageMs = Math.max(0, Math.floor((nowMs || Date.now()) - pskTicket.receivedAt));
    const obfuscatedAge = (ageMs + (pskTicket.ticketAgeAdd >>> 0)) >>> 0;
    const ageBytes = new Uint8Array([
      (obfuscatedAge >>> 24) & 0xff,
      (obfuscatedAge >>> 16) & 0xff,
      (obfuscatedAge >>> 8) & 0xff,
      obfuscatedAge & 0xff,
    ]);
    const identities = vec16(concatBytes(vec16(pskTicket.ticket), ageBytes));
    const binderEntryLen = 1 + pskTicket.hashLen;
    bindersTotalLen = 2 + binderEntryLen;
    const placeholderBinders = new Uint8Array(bindersTotalLen);
    placeholderBinders[0] = (binderEntryLen >> 8) & 0xff;
    placeholderBinders[1] = binderEntryLen & 0xff;
    placeholderBinders[2] = pskTicket.hashLen;
    // pre_shared_key MUST be the last extension in ClientHello (RFC 8446 §4.2.11)
    pskExtBytes = buildExtension(EXT_PRE_SHARED_KEY, concatBytes(identities, placeholderBinders));
  }

  const prePadExtsBytes = concatBytes(...orderedExts);
  const unpaddedMsgLen =
    4 +
    2 +
    clientRandom.byteLength +
    1 +
    sessionId.byteLength +
    2 +
    suitesBuf.byteLength +
    2 +
    2 +
    prePadExtsBytes.byteLength +
    pskExtBytes.byteLength;

  if (padTo512 && unpaddedMsgLen < 512) {
    const padDataLen = Math.max(0, 512 - 4 - unpaddedMsgLen);
    orderedExts.push(buildExtension(EXT_PADDING, new Uint8Array(padDataLen)));
  }
  if (pskExtBytes.byteLength > 0) {
    orderedExts.push(pskExtBytes);
  }

  const body = concatBytes(
    u16(0x0303), // legacy_version = TLS 1.2
    clientRandom,
    vec8(sessionId),
    vec16(suitesBuf),
    new Uint8Array([0x01, 0x00]), // legacy_compression_methods = [null]
    vec16(concatBytes(...orderedExts)),
  );
  const chMsg = makeHandshakeMessage(HS_CLIENT_HELLO, body);

  if (pskTicket && bindersTotalLen > 0) {
    const truncated = chMsg.subarray(0, chMsg.byteLength - bindersTotalLen);
    const binderHash = await hashDigest(pskTicket.hash, truncated);
    const binder = await hmacSign(pskTicket.hash, pskTicket.binderFinishedKey, binderHash);
    chMsg.set(binder, chMsg.byteLength - pskTicket.hashLen);
  }

  return chMsg;
}

function parseExtensionsMap(bytes, offset, end) {
  const map = new Map();
  let pos = offset;
  while (pos < end) {
    if (pos + 4 > end) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "Truncated TLS extension header.");
    }
    const type = (bytes[pos] << 8) | bytes[pos + 1];
    const len = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (pos + len > end) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "Truncated TLS extension payload.");
    }
    map.set(type, bytes.subarray(pos, pos + len));
    pos += len;
  }
  return map;
}

function parseServerHello(body) {
  if (body.byteLength < 38) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "ServerHello too short.");
  }
  let pos = 0;
  const legacyVersion = (body[pos] << 8) | body[pos + 1];
  pos += 2;
  const random = body.subarray(pos, pos + 32);
  pos += 32;
  const sidLen = body[pos++];
  if (pos + sidLen + 3 > body.byteLength) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "ServerHello session_id truncated.");
  }
  const sessionId = body.subarray(pos, pos + sidLen);
  pos += sidLen;
  const cipherSuite = (body[pos] << 8) | body[pos + 1];
  pos += 2;
  const compression = body[pos++];
  if (compression !== 0) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "Unsupported TLS compression method.");
  }
  let extensions = new Map();
  if (pos < body.byteLength) {
    if (pos + 2 > body.byteLength) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "ServerHello extensions length truncated.");
    }
    const extLen = (body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (pos + extLen > body.byteLength) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "ServerHello extensions truncated.");
    }
    extensions = parseExtensionsMap(body, pos, pos + extLen);
  }
  return { legacyVersion, random, sessionId, cipherSuite, extensions };
}

function parseAlpnExtension(extBytes) {
  if (!extBytes || extBytes.byteLength < 3) return null;
  const listLen = (extBytes[0] << 8) | extBytes[1];
  if (2 + listLen > extBytes.byteLength || listLen < 2) return null;
  const protoLen = extBytes[2];
  if (3 + protoLen > 2 + listLen) return null;
  return textDecoder.decode(extBytes.subarray(3, 3 + protoLen));
}

function alertDescriptionName(desc) {
  const names = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
  };
  return names[desc] || `alert(${desc})`;
}

export class WormholeTlsStream {
  constructor(transportStream, options = {}) {
    if (!transportStream || typeof transportStream.send !== "function" || typeof transportStream.read !== "function") {
      throw new TypeError("WormholeTlsStream requires an underlying stream with send() and read().");
    }
    this._transport = transportStream;
    this.host = options.servername || options.host || transportStream.host || "";
    this.port = options.port || transportStream.port || 443;
    this._options = options;

    this.state = "connecting";
    this.version = null;
    this.cipherSuite = null;
    this.cipherSuiteId = null;
    this.alpnProtocol = null;
    this.peerCertificate = null;
    this.peerCertificates = [];
    this.bytesSent = 0;
    this.bytesReceived = 0;

    this._rawChunks = [];
    this._rawHead = 0;
    this._rawOffset = 0;
    this._rawAvailable = 0;
    this._recHdrScratch = new Uint8Array(5);
    this._hsBuffer = EMPTY_BYTES;
    this._appReadQueue = [];
    this._appReadHead = 0;
    this._pendingPostHandshake = [];
    this._readCipher = null;
    this._writeCipher = null;
    this._cipherInfo = null;
    this._isTls13 = false;
    this._resumptionMasterSecret = null;
    this._sessionCache = options.sessionCache instanceof Map ? options.sessionCache : null;
    this._sessionCacheKey = null;
    this._eof = false;
    this._closedInfo = null;
    this._closeNotifySent = false;

    let resolveClosed;
    this.closed = new Promise((resolve) => {
      resolveClosed = resolve;
    });
    this._resolveClosed = resolveClosed;

    this.ready = this._performHandshake().then(
      () => {
        this.state = "open";
        return this;
      },
      (err) => {
        this._finishClose(err);
        try {
          this._transport.close(1000, "tls-handshake-failed");
        } catch {
          // Ignore close errors.
        }
        throw err;
      },
    );
  }

  _finishClose(error = null) {
    if (this._closedInfo) return;
    this.state = "closed";
    this._eof = true;
    dropCipher(this._readCipher);
    dropCipher(this._writeCipher);
    this._readCipher = null;
    this._writeCipher = null;
    const info = {
      error,
      byteLimitExceeded: Boolean(error && error.byteLimitExceeded),
      bytesSent: this.bytesSent,
      bytesReceived: this.bytesReceived,
    };
    this._closedInfo = info;
    this._resolveClosed(info);
  }

  async _checkUnderlyingByteLimit() {
    if (this._transport._closedInfo && (this._transport._closedInfo.byteLimitExceeded || this._transport._closedInfo.code === 1008)) {
      throw new WormholeByteLimitError(
        this._transport._closedInfo.reason || "Wormhole tunnel closed due to byte limit (1008).",
        this._transport._closedInfo,
      );
    }
    if (this._transport.state === "closed" && this._transport.closed) {
      const info = await this._transport.closed;
      if (info && (info.byteLimitExceeded || info.code === 1008)) {
        throw new WormholeByteLimitError(
          info.reason || "Wormhole tunnel closed due to byte limit (1008).",
          info,
        );
      }
    }
  }

  _consumeRawInto(dest, length) {
    let written = 0;
    while (written < length) {
      const chunk = this._rawChunks[this._rawHead];
      const avail = chunk.byteLength - this._rawOffset;
      const take = Math.min(avail, length - written);
      dest.set(chunk.subarray(this._rawOffset, this._rawOffset + take), written);
      written += take;
      this._rawOffset += take;
      this._rawAvailable -= take;
      if (this._rawOffset === chunk.byteLength) {
        this._rawChunks[this._rawHead] = undefined;
        this._rawHead += 1;
        this._rawOffset = 0;
      }
    }
    if (this._rawHead >= 32 && this._rawHead * 2 >= this._rawChunks.length) {
      this._rawChunks = this._rawChunks.slice(this._rawHead);
      this._rawHead = 0;
    }
  }

  async _readExactRaw(length, targetBuf = null) {
    if (length === 0) return EMPTY_BYTES;
    while (this._rawAvailable < length) {
      const chunk = await this._transport.read();
      if (chunk === null) {
        await this._checkUnderlyingByteLimit();
        return null;
      }
      if (chunk.byteLength > 0) {
        this._rawChunks.push(chunk);
        this._rawAvailable += chunk.byteLength;
      }
    }
    if (targetBuf) {
      this._consumeRawInto(targetBuf, length);
      return targetBuf;
    }
    const headChunk = this._rawChunks[this._rawHead];
    const headAvail = headChunk.byteLength - this._rawOffset;
    if (headAvail >= length) {
      let out;
      if (this._rawOffset === 0 && length === headChunk.byteLength) {
        out = headChunk;
      } else if (headChunk.byteLength > 4096 && length < headChunk.byteLength) {
        // Avoid retaining a large backing ArrayBuffer for a small slice.
        out = headChunk.slice(this._rawOffset, this._rawOffset + length);
      } else {
        out = headChunk.subarray(this._rawOffset, this._rawOffset + length);
      }
      this._rawOffset += length;
      this._rawAvailable -= length;
      if (this._rawOffset === headChunk.byteLength) {
        this._rawChunks[this._rawHead] = undefined;
        this._rawHead += 1;
        this._rawOffset = 0;
        if (this._rawHead >= 32 && this._rawHead * 2 >= this._rawChunks.length) {
          this._rawChunks = this._rawChunks.slice(this._rawHead);
          this._rawHead = 0;
        }
      }
      return out;
    }
    const out = new Uint8Array(length);
    this._consumeRawInto(out, length);
    return out;
  }

  async _sendRaw(bytes) {
    await this._checkUnderlyingByteLimit();
    try {
      this._transport.send(bytes);
    } catch (err) {
      await this._checkUnderlyingByteLimit();
      throw err;
    }
  }

  async _readRecord() {
    const header = await this._readExactRaw(5, this._recHdrScratch);
    if (header === null) {
      return null;
    }
    const contentType = header[0];
    const recordVersion = (header[1] << 8) | header[2];
    const length = (header[3] << 8) | header[4];
    if (length > MAX_TLS_RECORD_CIPHERTEXT) {
      throw new WormholeTlsError("RECORD_OVERFLOW", `TLS record length ${length} exceeds maximum.`);
    }
    const payload = length > 0 ? await this._readExactRaw(length) : EMPTY_BYTES;
    if (payload === null) {
      throw new WormholeTlsError("UNEXPECTED_EOF", "Connection closed mid-TLS record.");
    }

    if (this._readCipher) {
      if (this._isTls13) {
        // RFC 8446 §5: ignore unencrypted legacy ChangeCipherSpec records.
        if (contentType === CONTENT_CHANGE_CIPHER_SPEC) {
          return this._readRecord();
        }
        // Unencrypted alerts may still arrive before handshake completes.
        if (contentType === CONTENT_ALERT) {
          return { contentType, recordVersion, data: payload };
        }
        if (contentType !== CONTENT_APPLICATION_DATA) {
          throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected TLS 1.3 ciphertext record, got type ${contentType}.`);
        }
        const dec = await this._readCipher.decryptRecord(header, payload);
        return { contentType: dec.contentType, recordVersion, data: dec.data };
      }
      // TLS 1.2 encrypted record
      const dec = await this._readCipher.decryptRecord(contentType, payload);
      return { contentType: dec.contentType, recordVersion, data: dec.data };
    }

    return { contentType, recordVersion, data: payload };
  }

  _handleAlert(alertBytes) {
    if (alertBytes.byteLength < 2) {
      throw new WormholeTlsError("ALERT_RECEIVED", "Malformed TLS alert.");
    }
    const level = alertBytes[0];
    const desc = alertBytes[1];
    if (desc === 0) {
      // close_notify
      this._eof = true;
      return "close_notify";
    }
    if (level === 1) {
      // Non-fatal warning alert (other than close_notify)
      return "warning";
    }
    throw new WormholeTlsError(
      "TLS_ALERT",
      `TLS peer sent fatal alert: ${alertDescriptionName(desc)} (${desc}).`,
    );
  }

  async _readHandshakeMessage() {
    for (;;) {
      if (this._hsBuffer.byteLength >= 4) {
        const hsType = this._hsBuffer[0];
        const hsLen = (this._hsBuffer[1] << 16) | (this._hsBuffer[2] << 8) | this._hsBuffer[3];
        if (this._hsBuffer.byteLength >= 4 + hsLen) {
          const raw = this._hsBuffer.slice(0, 4 + hsLen);
          const body = raw.subarray(4);
          const remaining = this._hsBuffer.byteLength - (4 + hsLen);
          this._hsBuffer = remaining === 0 ? EMPTY_BYTES : this._hsBuffer.slice(4 + hsLen);
          return { type: hsType, body, raw };
        }
      }

      const rec = await this._readRecord();
      if (rec === null) {
        throw new WormholeTlsError("UNEXPECTED_EOF", "TLS connection closed during handshake.");
      }
      if (rec.contentType === CONTENT_ALERT) {
        const kind = this._handleAlert(rec.data);
        if (kind === "close_notify") {
          throw new WormholeTlsError("UNEXPECTED_EOF", "TLS peer sent close_notify during handshake.");
        }
        continue;
      }
      if (rec.contentType === CONTENT_CHANGE_CIPHER_SPEC) {
        // Middlebox compatibility CCS in TLS 1.3 or unexpected CCS
        continue;
      }
      if (rec.contentType !== CONTENT_HANDSHAKE) {
        throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected Handshake record (22), got ${rec.contentType}.`);
      }
      this._hsBuffer =
        this._hsBuffer.byteLength === 0 ? rec.data : concatBytes(this._hsBuffer, rec.data);
    }
  }

  async _performHandshake() {
    if (this._transport.ready) {
      await this._transport.ready;
    }
    if (!isNetWasmReady()) {
      await initNetWasm();
    }
    const minVersion = this._options.minVersion || "TLSv1.2";
    const maxVersion = this._options.maxVersion || "TLSv1.3";
    const allowTls13 = maxVersion === "TLSv1.3";
    const allowTls12 = minVersion === "TLSv1.2";

    const useGrease = this._options.grease !== false;
    const grease = useGrease
      ? (() => {
          const [cipher, group, version, ext1, ext2] = pickDistinctGrease(5);
          return { cipher, group, version, ext1, ext2 };
        })()
      : null;

    const supportedVersions = [];
    const cipherSuites = [];
    if (grease) {
      cipherSuites.push(grease.cipher);
    }
    if (allowTls13) {
      supportedVersions.push(0x0304);
      cipherSuites.push(CIPHER_TLS13_AES_128_GCM_SHA256, CIPHER_TLS13_AES_256_GCM_SHA384);
    }
    if (allowTls12) {
      supportedVersions.push(0x0303);
      cipherSuites.push(
        CIPHER_TLS12_ECDHE_ECDSA_AES_128_GCM_SHA256,
        CIPHER_TLS12_ECDHE_RSA_AES_128_GCM_SHA256,
        CIPHER_TLS12_ECDHE_ECDSA_AES_256_GCM_SHA384,
        CIPHER_TLS12_ECDHE_RSA_AES_256_GCM_SHA384,
      );
    }
    if (supportedVersions.length === 0) {
      throw new WormholeTlsError("PROTOCOL_VERSION", "No supported TLS versions enabled.");
    }

    const clientRandom = randomBytes(32);
    const sessionId = randomBytes(32);
    const keyPairMap = new Map();
    const initialKeyShares = [];
    if (allowTls13) {
      // Defer P-256 ECDH keygen unless explicitly requested or server asks via HelloRetryRequest.
      const shareGroups = Array.isArray(this._options.keyShareGroups) && this._options.keyShareGroups.length > 0
        ? this._options.keyShareGroups
        : [GROUP_X25519];
      for (const grp of shareGroups) {
        const kp = await generateKeyPairForGroup(grp);
        keyPairMap.set(grp, kp);
        initialKeyShares.push(kp);
      }
    }

    const alpnProtocols =
      this._options.alpnProtocols !== undefined ? this._options.alpnProtocols : ["http/1.1"];

    const nowMs = this._options.now instanceof Date
      ? this._options.now.getTime()
      : typeof this._options.now === "number"
        ? this._options.now
        : Date.now();
    const alpnKey = Array.isArray(alpnProtocols) ? alpnProtocols.join(",") : "";
    this._sessionCacheKey = `${String(this.host || "").toLowerCase()}:${this.port}:${alpnKey}`;

    let offeredPsk = null;
    if (allowTls13 && this._sessionCache && this._options.enableSessionResumption !== false) {
      const cached = this._sessionCache.get(this._sessionCacheKey);
      if (cached) {
        if (nowMs < cached.expiresAt) {
          offeredPsk = cached;
        } else {
          this._sessionCache.delete(this._sessionCacheKey);
        }
      }
    }

    const padTo512 = this._options.padClientHello !== false;
    const permuteExtensions = this._options.permuteExtensions !== false;
    let ch1 = await buildClientHello({
      sniHost: this.host,
      clientRandom,
      sessionId,
      cipherSuites,
      supportedVersions,
      keyShares: initialKeyShares,
      alpnProtocols,
      pskTicket: offeredPsk,
      nowMs,
      grease,
      isHrr: false,
      padTo512,
      permuteExtensions,
    });

    const transcript = [ch1];
    await this._sendRaw(makeRecord(CONTENT_HANDSHAKE, 0x0301, ch1));

    let shMsg = await this._readHandshakeMessage();
    if (shMsg.type !== HS_SERVER_HELLO) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected ServerHello (2), got ${shMsg.type}.`);
    }
    let sh = parseServerHello(shMsg.body);

    // Handle TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.4)
    if (constantTimeEqual(sh.random, HRR_RANDOM)) {
      if (!allowTls13) {
        throw new WormholeTlsError("PROTOCOL_VERSION", "Received HelloRetryRequest when TLS 1.3 is disabled.");
      }
      offeredPsk = null;
      const hrrCipher = CIPHER_INFO[sh.cipherSuite];
      if (!hrrCipher || !hrrCipher.tls13) {
        throw new WormholeTlsError("UNSUPPORTED_CIPHER", `Unsupported HRR cipher suite 0x${sh.cipherSuite.toString(16)}.`);
      }
      const ksExt = sh.extensions.get(EXT_KEY_SHARE);
      if (!ksExt || ksExt.byteLength !== 2) {
        throw new WormholeTlsError("HANDSHAKE_ERROR", "HelloRetryRequest missing selected key_share group.");
      }
      const reqGroup = (ksExt[0] << 8) | ksExt[1];
      let kp = keyPairMap.get(reqGroup);
      if (!kp) {
        kp = await generateKeyPairForGroup(reqGroup);
        keyPairMap.set(reqGroup, kp);
      }
      const cookieExt = sh.extensions.get(EXT_COOKIE);
      let cookie = null;
      if (cookieExt && cookieExt.byteLength >= 2) {
        const cLen = (cookieExt[0] << 8) | cookieExt[1];
        cookie = cookieExt.subarray(2, 2 + cLen);
      }

      // Replace CH1 in transcript with synthetic message_hash (RFC 8446 §4.4.1)
      const ch1Hash = await hashDigest(hrrCipher.hash, ch1);
      const messageHash = concatBytes(new Uint8Array([0xfe, 0x00, 0x00, ch1Hash.byteLength]), ch1Hash);
      transcript.length = 0;
      transcript.push(messageHash, shMsg.raw);

      const ch2 = await buildClientHello({
        sniHost: this.host,
        clientRandom,
        sessionId,
        cipherSuites,
        supportedVersions,
        keyShares: [kp],
        alpnProtocols,
        cookie,
        grease,
        isHrr: true,
        padTo512,
        permuteExtensions,
      });
      transcript.push(ch2);
      await this._sendRaw(makeRecord(CONTENT_HANDSHAKE, 0x0303, ch2));

      shMsg = await this._readHandshakeMessage();
      if (shMsg.type !== HS_SERVER_HELLO) {
        throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected second ServerHello (2), got ${shMsg.type}.`);
      }
      sh = parseServerHello(shMsg.body);
      if (constantTimeEqual(sh.random, HRR_RANDOM)) {
        throw new WormholeTlsError("UNEXPECTED_MESSAGE", "Received second HelloRetryRequest.");
      }
    }

    transcript.push(shMsg.raw);

    const svExt = sh.extensions.get(EXT_SUPPORTED_VERSIONS);
    const negotiatedVersion =
      svExt && svExt.byteLength === 2 ? (svExt[0] << 8) | svExt[1] : sh.legacyVersion;

    const cipherInfo = CIPHER_INFO[sh.cipherSuite];
    if (!cipherInfo) {
      throw new WormholeTlsError("UNSUPPORTED_CIPHER", `Server selected unsupported cipher suite 0x${sh.cipherSuite.toString(16)}.`);
    }
    this._cipherInfo = cipherInfo;
    this.cipherSuite = cipherInfo.name;
    this.cipherSuiteId = sh.cipherSuite;

    if (negotiatedVersion === 0x0304) {
      if (!allowTls13 || !cipherInfo.tls13) {
        throw new WormholeTlsError("PROTOCOL_VERSION", "Server negotiated TLS 1.3 with incompatible cipher or policy.");
      }
      this.version = "TLSv1.3";
      this._isTls13 = true;
      await this._finishTls13Handshake(sh, keyPairMap, transcript, cipherInfo, offeredPsk);
    } else if (negotiatedVersion === 0x0303) {
      if (!allowTls12 || cipherInfo.tls13) {
        throw new WormholeTlsError("PROTOCOL_VERSION", "Server negotiated TLS 1.2 with incompatible cipher or policy.");
      }
      // RFC 8446 §4.1.3 downgrade detection
      if (allowTls13) {
        const tail = sh.random.subarray(24, 32);
        if (constantTimeEqual(tail, DOWNGRADE_TLS12_SENTINEL) || constantTimeEqual(tail, DOWNGRADE_TLS11_SENTINEL)) {
          throw new WormholeTlsError("DOWNGRADE_DETECTED", "Detected TLS 1.3 to TLS 1.2 downgrade sentinel in ServerHello.random.");
        }
      }
      this.version = "TLSv1.2";
      this._isTls13 = false;
      await this._finishTls12Handshake(sh, clientRandom, transcript, cipherInfo);
    } else {
      throw new WormholeTlsError("PROTOCOL_VERSION", `Unsupported negotiated TLS version 0x${negotiatedVersion.toString(16)}.`);
    }
  }

  async _finishTls13Handshake(sh, keyPairMap, transcript, cipherInfo, offeredPsk = null) {
    const ksExt = sh.extensions.get(EXT_KEY_SHARE);
    if (!ksExt || ksExt.byteLength < 4) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.3 ServerHello missing key_share extension.");
    }
    const serverGroup = (ksExt[0] << 8) | ksExt[1];
    const keyLen = (ksExt[2] << 8) | ksExt[3];
    if (4 + keyLen > ksExt.byteLength) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "Truncated TLS 1.3 server key_share.");
    }
    const serverPub = ksExt.subarray(4, 4 + keyLen);
    const clientKp = keyPairMap.get(serverGroup);
    if (!clientKp) {
      throw new WormholeTlsError("KEY_EXCHANGE_ERROR", `Server selected unoffered group 0x${serverGroup.toString(16)}.`);
    }

    const { hash, hashLen, keyLen: aesKeyLen } = cipherInfo;

    const pskExt = sh.extensions.get(EXT_PRE_SHARED_KEY);
    let pskAccepted = false;
    if (pskExt !== undefined) {
      if (!offeredPsk || pskExt.byteLength !== 2) {
        throw new WormholeTlsError("HANDSHAKE_ERROR", "Unexpected or malformed pre_shared_key extension in ServerHello.");
      }
      const selectedIdentity = (pskExt[0] << 8) | pskExt[1];
      if (selectedIdentity !== 0) {
        throw new WormholeTlsError("HANDSHAKE_ERROR", `Server selected invalid PSK identity ${selectedIdentity}.`);
      }
      if (offeredPsk.hash !== hash) {
        throw new WormholeTlsError("HANDSHAKE_ERROR", "Server selected PSK with mismatched hash algorithm.");
      }
      pskAccepted = true;
      // Single-use ticket: consume on acceptance.
      if (this._sessionCache && this._sessionCacheKey) {
        if (this._sessionCache.get(this._sessionCacheKey) === offeredPsk) {
          this._sessionCache.delete(this._sessionCacheKey);
        }
      }
    }

    const sharedSecret = await computeSharedSecret(clientKp, serverPub);
    const zeros = new Uint8Array(hashLen);
    const earlySecret = pskAccepted
      ? await hkdfExtract(hash, zeros, offeredPsk.psk)
      : await hkdfExtract(hash, zeros, zeros);
    const derived1 = await deriveSecret(hash, earlySecret, "derived", EMPTY_BYTES);
    const handshakeSecret = await hkdfExtract(hash, derived1, sharedSecret);

    const chToSh = concatBytes(...transcript);
    const clientHsSecret = await deriveSecret(hash, handshakeSecret, "c hs traffic", chToSh);
    const serverHsSecret = await deriveSecret(hash, handshakeSecret, "s hs traffic", chToSh);

    const hsRead = await Tls13CipherState.fromTrafficSecret(hash, aesKeyLen, serverHsSecret);
    const hsWrite = await Tls13CipherState.fromTrafficSecret(hash, aesKeyLen, clientHsSecret);
    dropCipher(this._readCipher);
    dropCipher(this._writeCipher);
    this._readCipher = hsRead;
    this._writeCipher = hsWrite;

    // 1. EncryptedExtensions
    const eeMsg = await this._readHandshakeMessage();
    if (eeMsg.type !== HS_ENCRYPTED_EXTENSIONS) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected EncryptedExtensions (8), got ${eeMsg.type}.`);
    }
    transcript.push(eeMsg.raw);
    if (eeMsg.body.byteLength >= 2) {
      const eeLen = (eeMsg.body[0] << 8) | eeMsg.body[1];
      const eeExts = parseExtensionsMap(eeMsg.body, 2, Math.min(2 + eeLen, eeMsg.body.byteLength));
      const alpnExt = eeExts.get(EXT_ALPN);
      if (alpnExt) {
        this.alpnProtocol = parseAlpnExtension(alpnExt);
      }
    }

    let sfMsg;
    if (pskAccepted) {
      this.peerCertificate = offeredPsk.peerCertificate || null;
      this.peerCertificates = offeredPsk.peerCertificates || [];
      sfMsg = await this._readHandshakeMessage();
    } else {
      // 2. Optional CertificateRequest, then Certificate
      let nextMsg = await this._readHandshakeMessage();
      let certRequested = false;
      let certRequestContext = EMPTY_BYTES;
      if (nextMsg.type === HS_CERTIFICATE_REQUEST) {
        certRequested = true;
        if (nextMsg.body.byteLength >= 1) {
          const ctxLen = nextMsg.body[0];
          certRequestContext = nextMsg.body.subarray(1, 1 + ctxLen);
        }
        transcript.push(nextMsg.raw);
        nextMsg = await this._readHandshakeMessage();
      }

      if (nextMsg.type !== HS_CERTIFICATE) {
        throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected Certificate (11), got ${nextMsg.type}.`);
      }
      transcript.push(nextMsg.raw);

      const derCerts = parseTls13CertificateList(nextMsg.body);
      let verifyResult;
      try {
        const explicitTrustedCerts =
          this._options.trustedCerts !== undefined
            ? this._options.trustedCerts
            : this._options.trustAnchors !== undefined
              ? this._options.trustAnchors
              : this._options.ca;
        verifyResult = await verifyCertificateChain(derCerts, {
          hostname: this.host,
          trustedCerts: explicitTrustedCerts,
          rejectUnauthorized: this._options.rejectUnauthorized !== false,
          checkHostname: this._options.checkHostname !== false,
          now: this._options.now,
        });
      } catch (err) {
        if (err instanceof X509Error) {
          throw new WormholeTlsError(err.code, err.message, err);
        }
        throw err;
      }
      this.peerCertificate = verifyResult.leaf;
      this.peerCertificates = verifyResult.chain;

      // 3. CertificateVerify
      const cvMsg = await this._readHandshakeMessage();
      if (cvMsg.type !== HS_CERTIFICATE_VERIFY) {
        throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected CertificateVerify (15), got ${cvMsg.type}.`);
      }
      if (cvMsg.body.byteLength < 4) {
        throw new WormholeTlsError("HANDSHAKE_ERROR", "CertificateVerify too short.");
      }
      const sigScheme = (cvMsg.body[0] << 8) | cvMsg.body[1];
      const sigLen = (cvMsg.body[2] << 8) | cvMsg.body[3];
      if (4 + sigLen > cvMsg.body.byteLength) {
        throw new WormholeTlsError("HANDSHAKE_ERROR", "Truncated CertificateVerify signature.");
      }
      const signature = cvMsg.body.subarray(4, 4 + sigLen);

      const transcriptBeforeCvHash = await hashDigest(hash, concatBytes(...transcript));
      const cvContent = concatBytes(
        new Uint8Array(64).fill(0x20),
        textEncoder.encode("TLS 1.3, server CertificateVerify"),
        new Uint8Array([0x00]),
        transcriptBeforeCvHash,
      );
      const cvValid = await verifyTlsSignature(
        verifyResult.leaf.subjectPublicKeyInfo,
        sigScheme,
        cvContent,
        signature,
      );
      if (!cvValid) {
        throw new WormholeTlsError("CERT_VERIFY_FAILED", "TLS 1.3 CertificateVerify signature verification failed.");
      }
      transcript.push(cvMsg.raw);
      sfMsg = await this._readHandshakeMessage();
      this._pendingCertRequest = certRequested ? certRequestContext : null;
    }

    // 4. Server Finished
    if (sfMsg.type !== HS_FINISHED) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected Server Finished (20), got ${sfMsg.type}.`);
    }
    const serverFinishedKey = await hkdfExpandLabel(hash, serverHsSecret, "finished", EMPTY_BYTES, hashLen);
    const transcriptBeforeSfHash = await hashDigest(hash, concatBytes(...transcript));
    const expectedServerVerifyData = await hmacSign(hash, serverFinishedKey, transcriptBeforeSfHash);
    if (!constantTimeEqual(sfMsg.body, expectedServerVerifyData)) {
      throw new WormholeTlsError("BAD_FINISHED", "TLS 1.3 Server Finished verification failed.");
    }
    transcript.push(sfMsg.raw);

    // Derive application traffic secrets using transcript(CH..ServerFinished)
    const chToSf = concatBytes(...transcript);
    const derived2 = await deriveSecret(hash, handshakeSecret, "derived", EMPTY_BYTES);
    const masterSecret = await hkdfExtract(hash, derived2, zeros);
    const clientAppSecret = await deriveSecret(hash, masterSecret, "c ap traffic", chToSf);
    const serverAppSecret = await deriveSecret(hash, masterSecret, "s ap traffic", chToSf);

    // Send compatibility CCS + optional empty Certificate + Client Finished
    const flight = [makeRecord(CONTENT_CHANGE_CIPHER_SPEC, 0x0303, new Uint8Array([0x01]))];
    if (this._pendingCertRequest) {
      const emptyCert = makeHandshakeMessage(HS_CERTIFICATE, concatBytes(vec8(this._pendingCertRequest), u24(0)));
      this._pendingCertRequest = null;
      transcript.push(emptyCert);
      flight.push(await this._writeCipher.encryptRecord(CONTENT_HANDSHAKE, emptyCert));
    }

    const clientFinishedKey = await hkdfExpandLabel(hash, clientHsSecret, "finished", EMPTY_BYTES, hashLen);
    const transcriptBeforeCfHash = await hashDigest(hash, concatBytes(...transcript));
    const clientVerifyData = await hmacSign(hash, clientFinishedKey, transcriptBeforeCfHash);
    const cfMsg = makeHandshakeMessage(HS_FINISHED, clientVerifyData);
    transcript.push(cfMsg);
    flight.push(await this._writeCipher.encryptRecord(CONTENT_HANDSHAKE, cfMsg));
    await this._sendRaw(concatBytes(...flight));

    // Derive resumption_master_secret using transcript(CH..ClientFinished) for NewSessionTicket
    if (this._sessionCache && this._options.enableSessionResumption !== false) {
      this._resumptionMasterSecret = await deriveSecret(hash, masterSecret, "res master", concatBytes(...transcript));
    }

    // Switch to application traffic keys
    const appRead = await Tls13CipherState.fromTrafficSecret(hash, aesKeyLen, serverAppSecret);
    const appWrite = await Tls13CipherState.fromTrafficSecret(hash, aesKeyLen, clientAppSecret);
    dropCipher(this._readCipher);
    dropCipher(this._writeCipher);
    this._readCipher = appRead;
    this._writeCipher = appWrite;
  }

  async _finishTls12Handshake(sh, clientRandom, transcript, cipherInfo) {
    const useExtendedMasterSecret = sh.extensions.has(EXT_EXTENDED_MASTER_SECRET);
    const alpnExt = sh.extensions.get(EXT_ALPN);
    if (alpnExt) {
      this.alpnProtocol = parseAlpnExtension(alpnExt);
    }

    // 1. Certificate
    const certMsg = await this._readHandshakeMessage();
    if (certMsg.type !== HS_CERTIFICATE) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected TLS 1.2 Certificate (11), got ${certMsg.type}.`);
    }
    transcript.push(certMsg.raw);

    const derCerts = parseTls12CertificateList(certMsg.body);
    let verifyResult;
    try {
      const explicitTrustedCerts =
        this._options.trustedCerts !== undefined
          ? this._options.trustedCerts
          : this._options.trustAnchors !== undefined
            ? this._options.trustAnchors
            : this._options.ca;
      verifyResult = await verifyCertificateChain(derCerts, {
        hostname: this.host,
        trustedCerts: explicitTrustedCerts,
        rejectUnauthorized: this._options.rejectUnauthorized !== false,
        checkHostname: this._options.checkHostname !== false,
        now: this._options.now,
      });
    } catch (err) {
      if (err instanceof X509Error) {
        throw new WormholeTlsError(err.code, err.message, err);
      }
      throw err;
    }
    this.peerCertificate = verifyResult.leaf;
    this.peerCertificates = verifyResult.chain;

    // 2. Optional CertificateStatus (RFC 6066), then ServerKeyExchange (ECDHE)
    let skeMsg = await this._readHandshakeMessage();
    if (skeMsg.type === HS_CERTIFICATE_STATUS) {
      transcript.push(skeMsg.raw);
      skeMsg = await this._readHandshakeMessage();
    }
    if (skeMsg.type !== HS_SERVER_KEY_EXCHANGE) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected ServerKeyExchange (12), got ${skeMsg.type}.`);
    }
    transcript.push(skeMsg.raw);

    const ske = skeMsg.body;
    if (ske.byteLength < 8 || ske[0] !== 3) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "Unsupported TLS 1.2 ServerKeyExchange curve_type.");
    }
    const namedCurve = (ske[1] << 8) | ske[2];
    const pubLen = ske[3];
    const paramsEnd = 4 + pubLen;
    if (paramsEnd + 4 > ske.byteLength) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "Truncated TLS 1.2 ServerKeyExchange.");
    }
    const serverPub = ske.subarray(4, paramsEnd);
    const sigScheme = (ske[paramsEnd] << 8) | ske[paramsEnd + 1];
    const sigLen = (ske[paramsEnd + 2] << 8) | ske[paramsEnd + 3];
    if (paramsEnd + 4 + sigLen > ske.byteLength) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "Truncated TLS 1.2 ServerKeyExchange signature.");
    }
    const signature = ske.subarray(paramsEnd + 4, paramsEnd + 4 + sigLen);

    const signedParams = concatBytes(clientRandom, sh.random, ske.subarray(0, paramsEnd));
    const skeValid = await verifyTlsSignature(
      verifyResult.leaf.subjectPublicKeyInfo,
      sigScheme,
      signedParams,
      signature,
    );
    if (!skeValid) {
      throw new WormholeTlsError("CERT_VERIFY_FAILED", "TLS 1.2 ServerKeyExchange signature verification failed.");
    }

    // 3. Optional CertificateRequest, then ServerHelloDone
    let certRequested = false;
    let nextMsg = await this._readHandshakeMessage();
    if (nextMsg.type === HS_CERTIFICATE_REQUEST) {
      certRequested = true;
      transcript.push(nextMsg.raw);
      nextMsg = await this._readHandshakeMessage();
    }
    if (nextMsg.type !== HS_SERVER_HELLO_DONE) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected ServerHelloDone (14), got ${nextMsg.type}.`);
    }
    transcript.push(nextMsg.raw);

    // 4. Client ephemeral ECDHE key + ClientKeyExchange
    const clientKp = await generateKeyPairForGroup(namedCurve);
    const preMasterSecret = await computeSharedSecret(clientKp, serverPub);

    const flight = [];
    if (certRequested) {
      const emptyCert = makeHandshakeMessage(HS_CERTIFICATE, u24(0));
      transcript.push(emptyCert);
      flight.push(makeRecord(CONTENT_HANDSHAKE, 0x0303, emptyCert));
    }

    const ckeMsg = makeHandshakeMessage(HS_CLIENT_KEY_EXCHANGE, vec8(clientKp.publicKey));
    transcript.push(ckeMsg);
    flight.push(makeRecord(CONTENT_HANDSHAKE, 0x0303, ckeMsg));

    // Derive master_secret and key_block
    const { hash, keyLen: aesKeyLen } = cipherInfo;
    let masterSecret;
    if (useExtendedMasterSecret) {
      const sessionHash = await hashDigest(hash, concatBytes(...transcript));
      masterSecret = await tls12Prf(hash, preMasterSecret, "extended master secret", sessionHash, 48);
    } else {
      masterSecret = await tls12Prf(
        hash,
        preMasterSecret,
        "master secret",
        concatBytes(clientRandom, sh.random),
        48,
      );
    }

    const keyBlockLen = aesKeyLen * 2 + 8;
    const keyBlock = await tls12Prf(
      hash,
      masterSecret,
      "key expansion",
      concatBytes(sh.random, clientRandom),
      keyBlockLen,
    );
    const clientWriteKey = keyBlock.subarray(0, aesKeyLen);
    const serverWriteKey = keyBlock.subarray(aesKeyLen, aesKeyLen * 2);
    const clientWriteIv = keyBlock.subarray(aesKeyLen * 2, aesKeyLen * 2 + 4);
    const serverWriteIv = keyBlock.subarray(aesKeyLen * 2 + 4, aesKeyLen * 2 + 8);

    const clientWriteCipher = await Tls12CipherState.create(clientWriteKey, clientWriteIv);
    dropCipher(this._writeCipher);
    this._writeCipher = clientWriteCipher;
    const pendingReadCipher = await Tls12CipherState.create(serverWriteKey, serverWriteIv);

    // ChangeCipherSpec + Encrypted Client Finished
    flight.push(makeRecord(CONTENT_CHANGE_CIPHER_SPEC, 0x0303, new Uint8Array([0x01])));
    const cfHash = await hashDigest(hash, concatBytes(...transcript));
    const clientVerifyData = await tls12Prf(hash, masterSecret, "client finished", cfHash, 12);
    const cfMsg = makeHandshakeMessage(HS_FINISHED, clientVerifyData);
    transcript.push(cfMsg);
    flight.push(await this._writeCipher.encryptRecord(CONTENT_HANDSHAKE, cfMsg));
    await this._sendRaw(concatBytes(...flight));

    // Read server ChangeCipherSpec (skipping any optional NewSessionTicket)
    for (;;) {
      const rec = await this._readRecord();
      if (rec === null) {
        throw new WormholeTlsError("UNEXPECTED_EOF", "Connection closed before server ChangeCipherSpec.");
      }
      if (rec.contentType === CONTENT_ALERT) {
        const kind = this._handleAlert(rec.data);
        if (kind === "close_notify") {
          throw new WormholeTlsError("UNEXPECTED_EOF", "Server sent close_notify before ChangeCipherSpec.");
        }
        continue;
      }
      if (rec.contentType === CONTENT_HANDSHAKE) {
        // Optional RFC 5077 NewSessionTicket arrives before ChangeCipherSpec
        this._hsBuffer =
          this._hsBuffer.byteLength === 0 ? rec.data : concatBytes(this._hsBuffer, rec.data);
        while (this._hsBuffer.byteLength >= 4) {
          const t = this._hsBuffer[0];
          const l = (this._hsBuffer[1] << 16) | (this._hsBuffer[2] << 8) | this._hsBuffer[3];
          if (this._hsBuffer.byteLength < 4 + l) break;
          const raw = this._hsBuffer.subarray(0, 4 + l);
          this._hsBuffer = this._hsBuffer.subarray(4 + l);
          if (t !== HS_NEW_SESSION_TICKET) {
            throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Unexpected handshake message ${t} before ChangeCipherSpec.`);
          }
          transcript.push(raw);
        }
        continue;
      }
      if (rec.contentType === CONTENT_CHANGE_CIPHER_SPEC) {
        break;
      }
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected ChangeCipherSpec (20), got ${rec.contentType}.`);
    }

    // Activate server read cipher and verify Server Finished
    dropCipher(this._readCipher);
    this._readCipher = pendingReadCipher;
    const sfMsg = await this._readHandshakeMessage();
    if (sfMsg.type !== HS_FINISHED) {
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Expected TLS 1.2 Server Finished (20), got ${sfMsg.type}.`);
    }
    const sfHash = await hashDigest(hash, concatBytes(...transcript));
    const expectedServerVerifyData = await tls12Prf(hash, masterSecret, "server finished", sfHash, 12);
    if (!constantTimeEqual(sfMsg.body, expectedServerVerifyData)) {
      throw new WormholeTlsError("BAD_FINISHED", "TLS 1.2 Server Finished verification failed.");
    }
  }

  async _handleNewSessionTicket(body) {
    if (!this._isTls13 || !this._resumptionMasterSecret || !this._sessionCache || !this._sessionCacheKey) {
      return;
    }
    if (body.byteLength < 13) return;
    let pos = 0;
    const lifetimeSec = ((body[0] << 24) | (body[1] << 16) | (body[2] << 8) | body[3]) >>> 0;
    const ageAdd = ((body[4] << 24) | (body[5] << 16) | (body[6] << 8) | body[7]) >>> 0;
    pos = 8;
    const nonceLen = body[pos++];
    if (pos + nonceLen + 2 > body.byteLength) return;
    const ticketNonce = body.subarray(pos, pos + nonceLen);
    pos += nonceLen;
    const ticketLen = (body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (ticketLen === 0 || pos + ticketLen + 2 > body.byteLength) return;
    const ticket = body.slice(pos, pos + ticketLen);
    if (lifetimeSec === 0) return;

    const { hash, hashLen } = this._cipherInfo;
    const psk = await hkdfExpandLabel(hash, this._resumptionMasterSecret, "resumption", ticketNonce, hashLen);
    const zeros = new Uint8Array(hashLen);
    const earlySecret = await hkdfExtract(hash, zeros, psk);
    const binderKey = await deriveSecret(hash, earlySecret, "res binder", EMPTY_BYTES);
    const binderFinishedKey = await hkdfExpandLabel(hash, binderKey, "finished", EMPTY_BYTES, hashLen);

    const nowMs = this._options.now instanceof Date
      ? this._options.now.getTime()
      : typeof this._options.now === "number"
        ? this._options.now
        : Date.now();
    const cappedLifetimeMs = Math.min(lifetimeSec, 604800) * 1000;

    // Cap session cache size cleanly
    if (this._sessionCache.size >= 128 && !this._sessionCache.has(this._sessionCacheKey)) {
      const oldest = this._sessionCache.keys().next().value;
      if (oldest !== undefined) this._sessionCache.delete(oldest);
    }
    this._sessionCache.set(this._sessionCacheKey, {
      ticket,
      ticketAgeAdd: ageAdd,
      receivedAt: nowMs,
      expiresAt: nowMs + cappedLifetimeMs,
      hash,
      hashLen,
      psk,
      binderFinishedKey,
      peerCertificate: this.peerCertificate,
      peerCertificates: this.peerCertificates,
    });
  }

  async _handlePostHandshake(hsData) {
    this._hsBuffer =
      this._hsBuffer.byteLength === 0 ? hsData : concatBytes(this._hsBuffer, hsData);
    while (this._hsBuffer.byteLength >= 4) {
      const hsType = this._hsBuffer[0];
      const hsLen = (this._hsBuffer[1] << 16) | (this._hsBuffer[2] << 8) | this._hsBuffer[3];
      if (this._hsBuffer.byteLength < 4 + hsLen) break;
      const body = this._hsBuffer.slice(4, 4 + hsLen);
      const remaining = this._hsBuffer.byteLength - (4 + hsLen);
      this._hsBuffer = remaining === 0 ? EMPTY_BYTES : this._hsBuffer.slice(4 + hsLen);

      if (hsType === HS_NEW_SESSION_TICKET) {
        await this._handleNewSessionTicket(body);
        continue;
      }
      if (hsType === HS_KEY_UPDATE && this._isTls13) {
        if (body.byteLength !== 1 || (body[0] !== 0 && body[0] !== 1)) {
          throw new WormholeTlsError("ILLEGAL_PARAMETER", "Invalid TLS 1.3 KeyUpdate message.");
        }
        const { hash, hashLen, keyLen } = this._cipherInfo;
        const nextServerSecret = await hkdfExpandLabel(
          hash,
          this._readCipher.trafficSecret,
          "traffic upd",
          new Uint8Array(0),
          hashLen,
        );
        const nextRead = await Tls13CipherState.fromTrafficSecret(hash, keyLen, nextServerSecret);
        dropCipher(this._readCipher);
        this._readCipher = nextRead;

        if (body[0] === 1) {
          const kuMsg = makeHandshakeMessage(HS_KEY_UPDATE, new Uint8Array([0]));
          const rec = await this._writeCipher.encryptRecord(CONTENT_HANDSHAKE, kuMsg);
          await this._sendRaw(rec);
          const nextClientSecret = await hkdfExpandLabel(
            hash,
            this._writeCipher.trafficSecret,
            "traffic upd",
            new Uint8Array(0),
            hashLen,
          );
          const nextWrite = await Tls13CipherState.fromTrafficSecret(hash, keyLen, nextClientSecret);
          dropCipher(this._writeCipher);
          this._writeCipher = nextWrite;
        }
      }
    }
  }

  async send(data) {
    if (this.state !== "open") {
      await this._checkUnderlyingByteLimit();
      throw new WormholeTlsError("STREAM_CLOSED", `Cannot send on TLS stream in state "${this.state}".`);
    }
    const bytes = toUint8(data);
    if (bytes.byteLength === 0) return 0;

    if (this._writeCipher._wasmCtx && typeof this._writeCipher.sealApplication === "function") {
      const wire = this._writeCipher.sealApplication(bytes);
      if (this._transport.state === "closed") await this._checkUnderlyingByteLimit();
      this._transport.send(wire);
      this.bytesSent += bytes.byteLength;
      return bytes.byteLength;
    }
    for (let offset = 0; offset < bytes.byteLength; offset += MAX_TLS_PLAINTEXT) {
      const slice = bytes.subarray(offset, Math.min(offset + MAX_TLS_PLAINTEXT, bytes.byteLength));
      const record = await this._writeCipher.encryptRecord(CONTENT_APPLICATION_DATA, slice);
      await this._sendRaw(record);
    }
    this.bytesSent += bytes.byteLength;
    return bytes.byteLength;
  }

  _bufferRaw(chunk) {
    if (chunk && chunk.byteLength > 0) {
      this._rawChunks.push(chunk);
      this._rawAvailable += chunk.byteLength;
    }
  }

  _discardRaw(length) {
    let left = length;
    while (left > 0) {
      const chunk = this._rawChunks[this._rawHead];
      const avail = chunk.byteLength - this._rawOffset;
      const take = Math.min(avail, left);
      this._rawOffset += take;
      this._rawAvailable -= take;
      left -= take;
      if (this._rawOffset === chunk.byteLength) {
        this._rawChunks[this._rawHead] = undefined;
        this._rawHead += 1;
        this._rawOffset = 0;
      }
    }
    if (this._rawHead >= 32 && this._rawHead * 2 >= this._rawChunks.length) {
      this._rawChunks = this._rawChunks.slice(this._rawHead);
      this._rawHead = 0;
    }
  }

  _snapshotRaw() {
    if (this._rawAvailable === 0) return EMPTY_BYTES;
    const head = this._rawChunks[this._rawHead];
    const headAvail = head.byteLength - this._rawOffset;
    if (headAvail === this._rawAvailable) return head.subarray(this._rawOffset);
    const out = new Uint8Array(this._rawAvailable);
    let written = 0;
    for (let i = this._rawHead; i < this._rawChunks.length && written < out.length; i += 1) {
      const chunk = this._rawChunks[i];
      const off = i === this._rawHead ? this._rawOffset : 0;
      const slice = chunk.subarray(off);
      out.set(slice, written);
      written += slice.length;
    }
    return out;
  }

  _dispatchDecrypted(type, data) {
    if (type === CONTENT_APPLICATION_DATA) {
      if (data.byteLength === 0) return;
      this.bytesReceived += data.byteLength;
      this._appReadQueue.push(data.byteLength === data.buffer.byteLength ? data : data.slice());
      return;
    }
    if (type === CONTENT_HANDSHAKE) {
      this._pendingPostHandshake.push(data.byteLength === data.buffer.byteLength ? data : data.slice());
      return;
    }
    if (type === CONTENT_ALERT) {
      const kind = this._handleAlert(data);
      if (kind === "close_notify") this._eof = true;
      return;
    }
    if (type === CONTENT_CHANGE_CIPHER_SPEC && this._isTls13) return;
    throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Unexpected TLS record type ${type}.`);
  }

  _openBufferedWasm() {
    const cipher = this._readCipher;
    if (!cipher || !cipher._wasmCtx || this._rawAvailable < 5) return false;
    const snap = this._snapshotRaw();
    const opened = this._isTls13
      ? wasmTls13OpenRecords(cipher._wasmCtx, cipher.iv, cipher.seqHi, cipher.seqLo, snap)
      : wasmTls12OpenRecords(cipher._wasmCtx, cipher.implicitIv, cipher.seqHi, cipher.seqLo, snap);
    if (!opened) return false;
    if (!opened.ok) {
      throw new WormholeTlsError("BAD_RECORD_MAC", "TLS record decryption/authentication failed.");
    }
    if (!opened.consumed) return false;
    cipher.seqHi = opened.seqHi;
    cipher.seqLo = opened.seqLo;
    this._discardRaw(opened.consumed);
    let off = 0;
    for (let i = 0; i < opened.count; i += 1) {
      const len = opened.lengths[i];
      const data = len === 0 ? EMPTY_BYTES : opened.plain.subarray(off, off + len);
      off += len;
      this._dispatchDecrypted(opened.types[i], data);
    }
    return true;
  }

  async _readWasm() {
    for (;;) {
      if (this._pendingPostHandshake.length > 0) {
        const batch = this._pendingPostHandshake;
        this._pendingPostHandshake = [];
        for (const hs of batch) await this._handlePostHandshake(hs);
      }
      if (this._appReadQueue.length > 0) return this._appReadQueue.shift();
      if (this._eof) return null;
      const before = this._rawAvailable;
      if (before >= 5) this._openBufferedWasm();
      if (
        this._pendingPostHandshake.length > 0 ||
        this._appReadQueue.length > 0 ||
        this._eof
      ) {
        continue;
      }
      if (this._rawAvailable !== before) continue;
      const chunk = await this._transport.read();
      if (chunk === null) {
        await this._checkUnderlyingByteLimit();
        this._finishClose(null);
        return null;
      }
      this._bufferRaw(chunk);
    }
  }

  async read() {
    if (this._appReadQueue.length > 0) {
      return this._appReadQueue.shift();
    }
    if (this._eof) {
      return null;
    }
    if (this._readCipher && this._readCipher._wasmCtx) {
      return this._readWasm();
    }

    for (;;) {
      const rec = await this._readRecord();
      if (rec === null) {
        this._finishClose(null);
        return null;
      }
      if (rec.contentType === CONTENT_APPLICATION_DATA) {
        if (rec.data.byteLength === 0) continue;
        this.bytesReceived += rec.data.byteLength;
        return rec.data;
      }
      if (rec.contentType === CONTENT_HANDSHAKE) {
        await this._handlePostHandshake(rec.data);
        continue;
      }
      if (rec.contentType === CONTENT_ALERT) {
        const kind = this._handleAlert(rec.data);
        if (kind === "close_notify") {
          this._finishClose(null);
          return null;
        }
        continue;
      }
      if (rec.contentType === CONTENT_CHANGE_CIPHER_SPEC && this._isTls13) {
        continue;
      }
      throw new WormholeTlsError("UNEXPECTED_MESSAGE", `Unexpected TLS record type ${rec.contentType}.`);
    }
  }

  async *[Symbol.asyncIterator]() {
    for (;;) {
      const chunk = await this.read();
      if (chunk === null) return;
      yield chunk;
    }
  }

  async close(code = 1000, reason = "") {
    if (this.state === "closed" || this.state === "closing") return;
    this.state = "closing";
    if (!this._closeNotifySent && this._writeCipher && this._transport.state === "open") {
      this._closeNotifySent = true;
      try {
        const alertRec = await this._writeCipher.encryptRecord(CONTENT_ALERT, new Uint8Array([1, 0]));
        await this._sendRaw(alertRec);
      } catch {
        // Ignore send errors while tearing down.
      }
    }
    try {
      this._transport.close(code, reason);
    } catch {
      // Ignore underlying close errors.
    }
    if (this._transport.closed && this._transport.state !== "closed") {
      await Promise.race([
        this._transport.closed.catch(() => {}),
        new Promise((resolve) => {
          const t = setTimeout(resolve, 250);
          if (t && typeof t.unref === "function") t.unref();
        }),
      ]);
    }
    this._finishClose(null);
  }
}

function parseTls13CertificateList(body) {
  if (body.byteLength < 4) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.3 Certificate message too short.");
  }
  let pos = 0;
  const ctxLen = body[pos++];
  pos += ctxLen;
  if (pos + 3 > body.byteLength) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.3 Certificate list length truncated.");
  }
  const listLen = (body[pos] << 16) | (body[pos + 1] << 8) | body[pos + 2];
  pos += 3;
  const end = pos + listLen;
  if (end > body.byteLength) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.3 Certificate list truncated.");
  }
  const certs = [];
  while (pos < end) {
    if (pos + 3 > end) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.3 Certificate entry truncated.");
    }
    const certLen = (body[pos] << 16) | (body[pos + 1] << 8) | body[pos + 2];
    pos += 3;
    if (pos + certLen + 2 > end) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.3 Certificate bytes truncated.");
    }
    certs.push(body.subarray(pos, pos + certLen));
    pos += certLen;
    const extLen = (body[pos] << 8) | body[pos + 1];
    pos += 2 + extLen;
  }
  return certs;
}

function parseTls12CertificateList(body) {
  if (body.byteLength < 3) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.2 Certificate message too short.");
  }
  const listLen = (body[0] << 16) | (body[1] << 8) | body[2];
  let pos = 3;
  const end = pos + listLen;
  if (end > body.byteLength) {
    throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.2 Certificate list truncated.");
  }
  const certs = [];
  while (pos < end) {
    if (pos + 3 > end) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.2 Certificate entry truncated.");
    }
    const certLen = (body[pos] << 16) | (body[pos + 1] << 8) | body[pos + 2];
    pos += 3;
    if (pos + certLen > end) {
      throw new WormholeTlsError("HANDSHAKE_ERROR", "TLS 1.2 Certificate bytes truncated.");
    }
    certs.push(body.subarray(pos, pos + certLen));
    pos += certLen;
  }
  return certs;
}

export async function connectTls(transportOrStream, options = {}) {
  let rawStream = transportOrStream;
  if (transportOrStream && typeof transportOrStream.openStream === "function") {
    rawStream = await transportOrStream.openStream({
      host: options.host,
      port: options.port ?? 443,
      target: options.target,
      encodeTarget: options.encodeTarget,
    });
  }
  const tlsStream = new WormholeTlsStream(rawStream, options);
  await tlsStream.ready;
  return tlsStream;
}
