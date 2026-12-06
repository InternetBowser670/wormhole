// Wormhole x402 v2 top-up handshake helper, browser wallet signer, and local dev signer.
// Mirrors web/dashboard/topup.js for the standalone Next.js site.
// Used ONLY by the dashboard UI and tests; never imported by <WormholeFrame>.

export type X402PaymentRequirements = {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds?: number;
  extra?: {
    name?: string;
    version?: string;
    plan?: string;
    bytesPerUnit?: number;
    creditBytes?: number;
  };
};

export type X402PaymentRequired = {
  x402Version: number;
  error?: string;
  resource?: {
    url: string;
    description?: string;
    mimeType?: string;
  };
  accepts: X402PaymentRequirements[];
};

export type X402Authorization = {
  from: string;
  to: string;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: string;
};

export type X402PaymentPayload = {
  x402Version: number;
  accepted: X402PaymentRequirements;
  payload: {
    signature: string;
    authorization: X402Authorization;
  };
};

export type X402PaymentResponse = {
  success: boolean;
  transaction: string;
  network: string;
  payer?: string;
  errorReason?: string;
};

export type X402SignOptions = {
  nowSec?: number;
  to?: string;
  amount?: string;
  validAfter?: number | string;
  validBefore?: number | string;
  nonce?: string;
  signingRequirement?: X402PaymentRequirements;
};

export type X402Signer = {
  kind: "dev" | "wallet";
  address?: string;
  privateKeyHex?: string;
  signPayment: (
    requirement: X402PaymentRequirements,
    options?: X402SignOptions,
  ) => Promise<X402PaymentPayload>;
};

export type X402TopupBody = {
  success: boolean;
  creditedBytes: number;
  balance: number;
  amount: string;
  bytesPerUnit: number;
  plan: string;
  network: string;
  asset: string;
  payTo: string;
  payer: string;
  transaction: string;
};

export type PerformTopupResult =
  | {
      ok: true;
      status: 200;
      quote: X402PaymentRequired;
      paymentPayload: X402PaymentPayload;
      paymentResponse: X402PaymentResponse;
      body: X402TopupBody | null;
    }
  | {
      ok: false;
      status: number;
      code?: string;
      error: string;
      quote?: X402PaymentRequired;
      paymentPayload?: X402PaymentPayload;
      paymentResponse?: X402PaymentResponse;
      body?: unknown;
    };

type Eip1193Provider = {
  request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
};

const MASK64 = (BigInt(1) << BigInt(64)) - BigInt(1);
const SECP_P = BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
const SECP_N = BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
const SECP_HALF_N = SECP_N >> BigInt(1);
const SECP_GX = BigInt("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
const SECP_GY = BigInt("0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");

const KECCAK_RC: readonly bigint[] = [
  "0x0000000000000001", "0x0000000000008082", "0x800000000000808a", "0x8000000080008000",
  "0x000000000000808b", "0x0000000080000001", "0x8000000080008081", "0x8000000000008009",
  "0x000000000000008a", "0x0000000000000088", "0x0000000080008009", "0x000000008000000a",
  "0x000000008000808b", "0x800000000000008b", "0x8000000000008089", "0x8000000000008003",
  "0x8000000000008002", "0x8000000000000080", "0x000000000000800a", "0x800000008000000a",
  "0x8000000080008081", "0x8000000000008080", "0x0000000080000001", "0x8000000080008008",
].map((v) => BigInt(v));

const KECCAK_ROT: readonly bigint[] = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
].map((v) => BigInt(v));

const KECCAK_PILN: readonly number[] = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(x: bigint, n: bigint): bigint {
  return ((x << n) | (x >> (BigInt(64) - n))) & MASK64;
}

function keccakF1600(st: bigint[]): void {
  const bc: bigint[] = new Array<bigint>(5);
  for (let r = 0; r < 24; r += 1) {
    for (let i = 0; i < 5; i += 1) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i += 1) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], BigInt(1));
      for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    let t = st[1];
    for (let i = 0; i < 24; i += 1) {
      const j = KECCAK_PILN[i];
      const tmp = st[j];
      st[j] = rotl64(t, KECCAK_ROT[i]);
      t = tmp;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i += 1) bc[i] = st[j + i];
      for (let i = 0; i < 5; i += 1) st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
    }
    st[0] ^= KECCAK_RC[r];
  }
}

export function keccak256(input: string | Uint8Array): Uint8Array {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const rate = 136;
  const st = new Array<bigint>(25).fill(BigInt(0));
  let off = 0;
  while (data.length - off >= rate) {
    for (let i = 0; i < rate / 8; i += 1) {
      let lane = BigInt(0);
      for (let b = 0; b < 8; b += 1) {
        lane |= BigInt(data[off + i * 8 + b]) << BigInt(8 * b);
      }
      st[i] ^= lane;
    }
    keccakF1600(st);
    off += rate;
  }
  const block = new Uint8Array(rate);
  const rem = data.length - off;
  if (rem > 0) block.set(data.subarray(off), 0);
  block[rem] ^= 0x01;
  block[rate - 1] ^= 0x80;
  for (let i = 0; i < rate / 8; i += 1) {
    let lane = BigInt(0);
    for (let b = 0; b < 8; b += 1) {
      lane |= BigInt(block[i * 8 + b]) << BigInt(8 * b);
    }
    st[i] ^= lane;
  }
  keccakF1600(st);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i += 1) {
    for (let b = 0; b < 8; b += 1) {
      out[i * 8 + b] = Number((st[i] >> BigInt(8 * b)) & BigInt(0xff));
    }
  }
  return out;
}

function bytesToHex(bytes: Uint8Array, prefix = true): string {
  let s = prefix ? "0x" : "";
  for (let i = 0; i < bytes.length; i += 1) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

function hexToBytes(hex: string, expectedLen: number): Uint8Array {
  const clean = String(hex || "").replace(/^0x/i, "");
  if (clean.length !== expectedLen * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Expected ${expectedLen}-byte 0x hex string`);
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bigIntToBytes32(val: bigint): Uint8Array {
  if (val < BigInt(0)) throw new Error("Expected unsigned integer");
  const out = new Uint8Array(32);
  let cur = val;
  for (let i = 31; i >= 0; i -= 1) {
    out[i] = Number(cur & BigInt(0xff));
    cur >>= BigInt(8);
  }
  if (cur !== BigInt(0)) throw new Error("uint256 overflow");
  return out;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = BigInt(0);
  for (let i = 0; i < bytes.length; i += 1) {
    v = (v << BigInt(8)) | BigInt(bytes[i]);
  }
  return v;
}

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= BigInt(0) ? r : r + m;
}

function modInv(a: bigint, m: bigint): bigint {
  let t = BigInt(0);
  let newT = BigInt(1);
  let r = m;
  let newR = mod(a, m);
  while (newR !== BigInt(0)) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== BigInt(1)) throw new Error("Scalar is not invertible");
  return t < BigInt(0) ? t + m : t;
}

type EcPoint = [bigint, bigint] | null;

function pointAdd(p1: EcPoint, p2: EcPoint): EcPoint {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (y1 !== y2 || y1 === BigInt(0)) return null;
    const lam = mod(BigInt(3) * x1 * x1 * modInv(BigInt(2) * y1, SECP_P), SECP_P);
    const x3 = mod(lam * lam - BigInt(2) * x1, SECP_P);
    const y3 = mod(lam * (x1 - x3) - y1, SECP_P);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(x2 - x1, SECP_P), SECP_P);
  const x3 = mod(lam * lam - x1 - x2, SECP_P);
  const y3 = mod(lam * (x1 - x3) - y1, SECP_P);
  return [x3, y3];
}

function scalarMul(k: bigint, pt: EcPoint): EcPoint {
  let res: EcPoint = null;
  let addend = pt;
  let scalar = k;
  while (scalar > BigInt(0)) {
    if ((scalar & BigInt(1)) === BigInt(1)) res = pointAdd(res, addend);
    addend = pointAdd(addend, addend);
    scalar >>= BigInt(1);
  }
  return res;
}

function randomBytes32(): Uint8Array {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

export function randomNonceHex(): string {
  return bytesToHex(randomBytes32(), true);
}

export function encodeBase64Json(value: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Json<T = unknown>(headerValue: string): T {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    throw new Error("Missing base64 JSON header");
  }
  const binary = atob(headerValue.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as T;
}

export function parseChainId(network: string): number {
  const m = /^eip155:([1-9]\d*)$/.exec(String(network || ""));
  if (!m) throw new Error(`Unsupported x402 network: ${network}`);
  return Number(m[1]);
}

export function buildEip712TypedData(
  requirement: X402PaymentRequirements,
  authorization: X402Authorization,
) {
  const chainId = parseChainId(requirement.network);
  const name = requirement.extra?.name || "USDC";
  const version = requirement.extra?.version || "2";
  return {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    primaryType: "TransferWithAuthorization",
    domain: {
      name,
      version,
      chainId,
      verifyingContract: requirement.asset,
    },
    message: {
      from: authorization.from,
      to: authorization.to,
      value: authorization.value,
      validAfter: authorization.validAfter,
      validBefore: authorization.validBefore,
      nonce: authorization.nonce,
    },
  };
}

const DOMAIN_TYPEHASH = keccak256(
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
);
const TRANSFER_TYPEHASH = keccak256(
  "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
);

export function computeEip712Digest(
  requirement: X402PaymentRequirements,
  authorization: X402Authorization,
): Uint8Array {
  const chainId = BigInt(parseChainId(requirement.network));
  const name = requirement.extra?.name || "USDC";
  const version = requirement.extra?.version || "2";
  const assetBytes = hexToBytes(requirement.asset, 20);
  const fromBytes = hexToBytes(authorization.from, 20);
  const toBytes = hexToBytes(authorization.to, 20);
  const nonceBytes = hexToBytes(authorization.nonce, 32);

  const domainBuf = new Uint8Array(5 * 32);
  domainBuf.set(DOMAIN_TYPEHASH, 0);
  domainBuf.set(keccak256(name), 32);
  domainBuf.set(keccak256(version), 64);
  domainBuf.set(bigIntToBytes32(chainId), 96);
  domainBuf.set(assetBytes, 128 + 12);
  const domainSeparator = keccak256(domainBuf);

  const structBuf = new Uint8Array(7 * 32);
  structBuf.set(TRANSFER_TYPEHASH, 0);
  structBuf.set(fromBytes, 32 + 12);
  structBuf.set(toBytes, 64 + 12);
  structBuf.set(bigIntToBytes32(BigInt(authorization.value)), 96);
  structBuf.set(bigIntToBytes32(BigInt(authorization.validAfter)), 128);
  structBuf.set(bigIntToBytes32(BigInt(authorization.validBefore)), 160);
  structBuf.set(nonceBytes, 192);
  const structHash = keccak256(structBuf);

  const preimage = new Uint8Array(66);
  preimage[0] = 0x19;
  preimage[1] = 0x01;
  preimage.set(domainSeparator, 2);
  preimage.set(structHash, 34);
  return keccak256(preimage);
}

function addressFromPrivateKey(priv: bigint): string {
  const pub = scalarMul(priv, [SECP_GX, SECP_GY]);
  if (!pub) throw new Error("Invalid secp256k1 private key");
  const uncompressed = new Uint8Array(64);
  uncompressed.set(bigIntToBytes32(pub[0]), 0);
  uncompressed.set(bigIntToBytes32(pub[1]), 32);
  const h = keccak256(uncompressed);
  return bytesToHex(h.subarray(12, 32), true);
}

function signDigestSecp256k1(priv: bigint, digestBytes: Uint8Array): string {
  const e = bytesToBigInt(digestBytes) % SECP_N;
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const k = bytesToBigInt(randomBytes32());
    if (k === BigInt(0) || k >= SECP_N) continue;
    const R = scalarMul(k, [SECP_GX, SECP_GY]);
    if (!R || R[0] >= SECP_N) continue;
    const r = R[0];
    if (r === BigInt(0)) continue;
    let recid = (R[1] & BigInt(1)) === BigInt(1) ? 1 : 0;
    const kInv = modInv(k, SECP_N);
    let s = mod(kInv * mod(e + mod(r * priv, SECP_N), SECP_N), SECP_N);
    if (s === BigInt(0)) continue;
    if (s > SECP_HALF_N) {
      s = SECP_N - s;
      recid ^= 1;
    }
    const sig = new Uint8Array(65);
    sig.set(bigIntToBytes32(r), 0);
    sig.set(bigIntToBytes32(s), 32);
    sig[64] = 27 + recid;
    return bytesToHex(sig, true);
  }
  throw new Error("Could not generate ECDSA signature");
}

function buildAuthorization(
  fromAddress: string,
  requirement: X402PaymentRequirements,
  options: X402SignOptions = {},
): X402Authorization {
  const nowSec = typeof options.nowSec === "number" ? options.nowSec : Math.floor(Date.now() / 1000);
  const timeout = Number(requirement.maxTimeoutSeconds) > 0 ? Number(requirement.maxTimeoutSeconds) : 300;
  return {
    from: fromAddress,
    to: options.to || requirement.payTo,
    value: String(options.amount !== undefined ? options.amount : requirement.amount),
    validAfter: String(options.validAfter !== undefined ? options.validAfter : Math.max(0, nowSec - 60)),
    validBefore: String(options.validBefore !== undefined ? options.validBefore : nowSec + timeout),
    nonce: options.nonce || randomNonceHex(),
  };
}

export function createDevSigner(privateKeyHex?: string): X402Signer {
  let priv = BigInt(0);
  if (privateKeyHex) {
    priv = bytesToBigInt(hexToBytes(privateKeyHex, 32));
    if (priv === BigInt(0) || priv >= SECP_N) throw new Error("Invalid secp256k1 private key");
  } else {
    while (priv === BigInt(0) || priv >= SECP_N) {
      priv = bytesToBigInt(randomBytes32());
    }
  }
  const address = addressFromPrivateKey(priv);
  const keyHex = bytesToHex(bigIntToBytes32(priv), true);

  return {
    kind: "dev",
    address,
    privateKeyHex: keyHex,
    async signPayment(requirement, options = {}) {
      const authorization = buildAuthorization(address, requirement, options);
      const signingReq = options.signingRequirement || requirement;
      const digest = computeEip712Digest(signingReq, authorization);
      const signature = signDigestSecp256k1(priv, digest);
      return {
        x402Version: 2,
        accepted: requirement,
        payload: {
          signature,
          authorization,
        },
      };
    },
  };
}

export function hasBrowserWallet(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as { ethereum?: Eip1193Provider };
  return Boolean(w.ethereum && typeof w.ethereum.request === "function");
}

export function createBrowserWalletSigner(provider?: Eip1193Provider): X402Signer {
  const eth =
    provider ||
    (typeof window !== "undefined"
      ? (window as unknown as { ethereum?: Eip1193Provider }).ethereum
      : undefined);
  if (!eth || typeof eth.request !== "function") {
    throw new Error("No EVM browser wallet (window.ethereum) detected.");
  }
  return {
    kind: "wallet",
    async signPayment(requirement, options = {}) {
      const accounts = await eth.request({ method: "eth_requestAccounts" });
      if (!Array.isArray(accounts) || !accounts[0]) {
        throw new Error("Wallet did not provide an account.");
      }
      const from = String(accounts[0]);
      const authorization = buildAuthorization(from, requirement, options);
      const typedData = buildEip712TypedData(requirement, authorization);
      const signature = await eth.request({
        method: "eth_signTypedData_v4",
        params: [from, JSON.stringify(typedData)],
      });
      return {
        x402Version: 2,
        accepted: requirement,
        payload: {
          signature: String(signature),
          authorization,
        },
      };
    },
  };
}

export async function performTopup({
  origin,
  plan = "operator",
  gigabytes = 1,
  csrf = "",
  secret = "",
  signer,
  fetchImpl = globalThis.fetch,
  signOptions = {},
}: {
  origin: string;
  plan?: "operator" | "overage";
  gigabytes?: number;
  csrf?: string;
  secret?: string;
  signer: X402Signer;
  fetchImpl?: typeof fetch;
  signOptions?: X402SignOptions;
}): Promise<PerformTopupResult> {
  const cleanOrigin = String(origin || "").replace(/\/+$/, "");
  const url = `${cleanOrigin}/v1/topup`;
  const reqBody = JSON.stringify(plan === "overage" ? { plan: "overage", gigabytes } : { plan: "operator" });

  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (secret) {
    baseHeaders.Authorization = `Bearer ${secret}`;
  } else if (csrf) {
    baseHeaders["X-CSRF-Token"] = csrf;
  }

  const fetchOpts = (extraHeaders: Record<string, string>): RequestInit => ({
    method: "POST",
    credentials: secret ? "omit" : "include",
    cache: "no-store",
    headers: { ...baseHeaders, ...extraHeaders },
    body: reqBody,
  });

  let quoteRes: Response;
  try {
    quoteRes = await fetchImpl(url, fetchOpts({}));
  } catch {
    return { ok: false, status: 0, code: "NETWORK_ERROR", error: "Could not reach the Wormhole API server." };
  }

  if (quoteRes.status !== 402) {
    let errJson: Record<string, unknown> | null = null;
    try {
      errJson = (await quoteRes.json()) as Record<string, unknown>;
    } catch {
      errJson = null;
    }
    return {
      ok: false,
      status: quoteRes.status,
      code: typeof errJson?.code === "string" ? errJson.code : "UNEXPECTED_STATUS",
      error:
        typeof errJson?.message === "string"
          ? errJson.message
          : typeof errJson?.error === "string"
            ? errJson.error
            : `Expected HTTP 402 quote, got ${quoteRes.status}.`,
    };
  }

  const requiredHeader = quoteRes.headers.get("PAYMENT-REQUIRED") || quoteRes.headers.get("payment-required");
  if (!requiredHeader) {
    return { ok: false, status: 402, code: "MISSING_PAYMENT_REQUIRED", error: "Missing PAYMENT-REQUIRED header." };
  }

  let quote: X402PaymentRequired;
  try {
    quote = decodeBase64Json<X402PaymentRequired>(requiredHeader);
  } catch (err) {
    return {
      ok: false,
      status: 402,
      code: "INVALID_PAYMENT_REQUIRED",
      error: err instanceof Error ? err.message : String(err),
    };
  }

  if (quote.x402Version !== 2 || !Array.isArray(quote.accepts) || quote.accepts.length === 0) {
    return { ok: false, status: 402, code: "INVALID_QUOTE", error: "Server returned invalid x402 v2 quote." };
  }
  const requirement = quote.accepts[0];
  if (requirement.scheme !== "exact") {
    return {
      ok: false,
      status: 402,
      code: "UNSUPPORTED_SCHEME",
      error: `Unsupported scheme: ${requirement.scheme}`,
    };
  }

  let paymentPayload: X402PaymentPayload;
  try {
    paymentPayload = await signer.signPayment(requirement, signOptions);
  } catch (err) {
    return {
      ok: false,
      status: 0,
      code: "SIGNER_ERROR",
      error: err instanceof Error ? err.message : String(err),
      quote,
    };
  }

  const signatureHeader = encodeBase64Json(paymentPayload);
  let paidRes: Response;
  try {
    paidRes = await fetchImpl(url, fetchOpts({ "PAYMENT-SIGNATURE": signatureHeader }));
  } catch {
    return {
      ok: false,
      status: 0,
      code: "NETWORK_ERROR",
      error: "Could not reach the Wormhole API server to submit payment.",
      quote,
      paymentPayload,
    };
  }

  let bodyJson: unknown = null;
  try {
    bodyJson = await paidRes.json();
  } catch {
    bodyJson = null;
  }

  if (paidRes.status !== 200) {
    const rec = typeof bodyJson === "object" && bodyJson !== null ? (bodyJson as Record<string, unknown>) : null;
    return {
      ok: false,
      status: paidRes.status,
      code: typeof rec?.code === "string" ? rec.code : "PAYMENT_REJECTED",
      error:
        typeof rec?.message === "string"
          ? rec.message
          : typeof rec?.error === "string"
            ? rec.error
            : `Payment rejected with HTTP ${paidRes.status}.`,
      quote,
      paymentPayload,
      body: bodyJson,
    };
  }

  const responseHeader = paidRes.headers.get("PAYMENT-RESPONSE") || paidRes.headers.get("payment-response");
  if (!responseHeader) {
    return {
      ok: false,
      status: 200,
      code: "MISSING_PAYMENT_RESPONSE",
      error: "Server returned 200 without PAYMENT-RESPONSE header.",
      quote,
      paymentPayload,
      body: bodyJson,
    };
  }

  let paymentResponse: X402PaymentResponse;
  try {
    paymentResponse = decodeBase64Json<X402PaymentResponse>(responseHeader);
  } catch (err) {
    return {
      ok: false,
      status: 200,
      code: "INVALID_PAYMENT_RESPONSE",
      error: err instanceof Error ? err.message : String(err),
      quote,
      paymentPayload,
      body: bodyJson,
    };
  }

  if (paymentResponse.success !== true) {
    return {
      ok: false,
      status: 200,
      code: "SETTLEMENT_NOT_SUCCESS",
      error: paymentResponse.errorReason || "PAYMENT-RESPONSE did not indicate success.",
      quote,
      paymentPayload,
      paymentResponse,
      body: bodyJson,
    };
  }

  return {
    ok: true,
    status: 200,
    quote,
    paymentPayload,
    paymentResponse,
    body: (bodyJson as X402TopupBody | null) ?? null,
  };
}
