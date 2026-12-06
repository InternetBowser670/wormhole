// Browser-compatible ASN.1/DER and X.509v3 certificate parser & verifier.
// Uses standard WebCrypto (crypto.subtle) with zero Node-only dependencies.

const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
const OID_SHA1_WITH_RSA = "1.2.840.113549.1.1.5";
const OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA = "1.2.840.113549.1.1.13";

const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4";

const OID_P256 = "1.2.840.10045.3.1.7";
const OID_P384 = "1.3.132.0.34";
const OID_P521 = "1.3.132.0.35";

const OID_ED25519 = "1.3.101.112";

const OID_SHA1 = "1.3.14.3.2.26";
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const OID_SHA384 = "2.16.840.1.101.3.4.2.2";
const OID_SHA512 = "2.16.840.1.101.3.4.2.3";

const OID_COMMON_NAME = "2.5.4.3";
const OID_EXT_KEY_USAGE = "2.5.29.15";
const OID_EXT_SAN = "2.5.29.17";
const OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_EXT_EKU = "2.5.29.37";
const OID_EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
const OID_EKU_ANY = "2.5.29.37.0";

const textDecoderUtf8 = new TextDecoder("utf-8");
const textDecoderLatin1 = new TextDecoder("latin1");

export class X509Error extends Error {
  constructor(code, message) {
    super(message);
    this.name = "X509Error";
    this.code = code;
  }
}

function getSubtle() {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new X509Error("WEBCRYPTO_UNAVAILABLE", "WebCrypto crypto.subtle is required for certificate verification.");
  }
  return globalThis.crypto.subtle;
}

export function bytesEqual(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new X509Error("CERT_PARSE_ERROR", "Expected binary certificate bytes.");
}

const B64_LUT = new Uint8Array(256).fill(0xff);
for (let i = 0; i < 26; i += 1) {
  B64_LUT[65 + i] = i;      // A-Z
  B64_LUT[97 + i] = 26 + i; // a-z
}
for (let i = 0; i < 10; i += 1) {
  B64_LUT[48 + i] = 52 + i; // 0-9
}
B64_LUT[43] = 62; // '+'
B64_LUT[47] = 63; // '/'

export function decodeBase64(b64) {
  const str = String(b64 || "");
  const len = str.length;
  // Pass 1: count valid non-whitespace base64 chars and trailing '=' padding.
  let validCount = 0;
  let pad = 0;
  for (let i = 0; i < len; i += 1) {
    const c = str.charCodeAt(i);
    if (c <= 32) continue;
    if (c === 61) { // '='
      pad += 1;
      validCount += 1;
    } else {
      if (pad > 0 || c >= 256 || B64_LUT[c] === 0xff) {
        throw new X509Error("CERT_PARSE_ERROR", "Invalid base64 character in certificate.");
      }
      validCount += 1;
    }
  }
  if (validCount === 0) return new Uint8Array(0);
  if ((validCount & 3) !== 0 || pad > 2) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid base64 length in certificate.");
  }

  const outLen = ((validCount >> 2) * 3) - pad;
  const out = new Uint8Array(outLen);
  let outPos = 0;
  let acc = 0;
  let bits = 0;

  for (let i = 0; i < len; i += 1) {
    const c = str.charCodeAt(i);
    if (c <= 32 || c === 61) continue;
    acc = (acc << 6) | B64_LUT[c];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (outPos < outLen) {
        out[outPos++] = (acc >> bits) & 0xff;
      }
    }
  }
  return out;
}

export function parsePemCertificates(pemText) {
  if (typeof pemText !== "string") {
    throw new X509Error("CERT_PARSE_ERROR", "PEM input must be a string.");
  }
  const certs = [];
  const regex = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  let match;
  while ((match = regex.exec(pemText)) !== null) {
    certs.push(decodeBase64(match[1]));
  }
  return certs;
}

export function parseAsn1(bytes, offset = 0, limit = bytes.length) {
  if (offset >= limit) {
    throw new X509Error("CERT_PARSE_ERROR", "Unexpected end of ASN.1 input.");
  }
  const start = offset;
  const firstTag = bytes[offset++];
  const tagClass = (firstTag >> 6) & 0x03;
  const constructed = (firstTag & 0x20) !== 0;
  let tagNumber = firstTag & 0x1f;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let count = 0;
    while (offset < limit) {
      const b = bytes[offset++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      count += 1;
      if ((b & 0x80) === 0) break;
      if (count > 4) {
        throw new X509Error("CERT_PARSE_ERROR", "ASN.1 tag number too large.");
      }
    }
  }

  if (offset >= limit) {
    throw new X509Error("CERT_PARSE_ERROR", "Truncated ASN.1 length.");
  }

  const lenByte = bytes[offset++];
  let length = 0;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + numOctets > limit) {
      throw new X509Error("CERT_PARSE_ERROR", "Unsupported or truncated ASN.1 length.");
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = (length * 256) + bytes[offset++];
    }
  }

  const end = offset + length;
  if (end > limit) {
    throw new X509Error("CERT_PARSE_ERROR", "ASN.1 element extends past input boundary.");
  }

  const value = bytes.subarray(offset, end);
  const raw = bytes.subarray(start, end);
  let children = null;
  if (constructed) {
    children = [];
    let pos = offset;
    while (pos < end) {
      const child = parseAsn1(bytes, pos, end);
      children.push(child);
      pos = child.end;
    }
  }

  return {
    tag: firstTag,
    tagClass,
    constructed,
    tagNumber,
    start,
    headerEnd: offset,
    end,
    raw,
    value,
    children,
  };
}

export function decodeOid(bytes) {
  if (!bytes || bytes.length === 0) {
    throw new X509Error("CERT_PARSE_ERROR", "Empty OID.");
  }
  const first = bytes[0];
  const arcs = [Math.floor(first / 40), first % 40];
  let value = 0;
  let inArc = false;
  for (let i = 1; i < bytes.length; i += 1) {
    const b = bytes[i];
    value = value * 128 + (b & 0x7f);
    inArc = true;
    if ((b & 0x80) === 0) {
      arcs.push(value);
      value = 0;
      inArc = false;
    }
  }
  if (inArc) {
    throw new X509Error("CERT_PARSE_ERROR", "Truncated OID arc.");
  }
  return arcs.join(".");
}

function decodeBitString(node) {
  if (node.tag !== 0x03 || node.value.length < 1) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid BIT STRING.");
  }
  const unusedBits = node.value[0];
  if (unusedBits > 7) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid BIT STRING unused bits.");
  }
  return {
    unusedBits,
    bytes: node.value.subarray(1),
  };
}

function decodeIntegerNumber(node) {
  if (node.tag !== 0x02 || node.value.length === 0 || node.value.length > 6) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid small ASN.1 INTEGER.");
  }
  let v = 0;
  for (let i = 0; i < node.value.length; i += 1) {
    v = v * 256 + node.value[i];
  }
  return v;
}

function decodeTime(node) {
  const str = textDecoderLatin1.decode(node.value);
  if (node.tag === 0x17) {
    // UTCTime: YYMMDDHHMMSSZ
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(str);
    if (!m) {
      throw new X509Error("CERT_PARSE_ERROR", `Invalid UTCTime: ${str}`);
    }
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])));
  }
  if (node.tag === 0x18) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(str);
    if (!m) {
      throw new X509Error("CERT_PARSE_ERROR", `Invalid GeneralizedTime: ${str}`);
    }
    return new Date(
      Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])),
    );
  }
  throw new X509Error("CERT_PARSE_ERROR", "Unsupported X.509 time tag.");
}

function decodeStringNode(node) {
  if (node.tag === 0x0c) {
    return textDecoderUtf8.decode(node.value);
  }
  if (node.tag === 0x1e) {
    // BMPString (UCS-2 BE)
    let out = "";
    for (let i = 0; i + 1 < node.value.length; i += 2) {
      out += String.fromCharCode((node.value[i] << 8) | node.value[i + 1]);
    }
    return out;
  }
  return textDecoderLatin1.decode(node.value);
}

function parseName(node) {
  if (node.tag !== 0x30 || !node.children) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid X.509 Name.");
  }
  const commonNames = [];
  const attributes = [];
  for (const rdn of node.children) {
    if (!rdn.children) continue;
    for (const atv of rdn.children) {
      if (!atv.children || atv.children.length < 2) continue;
      const oid = decodeOid(atv.children[0].value);
      const val = decodeStringNode(atv.children[1]);
      attributes.push({ oid, value: val });
      if (oid === OID_COMMON_NAME) {
        commonNames.push(val);
      }
    }
  }
  return {
    raw: node.raw,
    commonNames,
    attributes,
  };
}

function oidToHashName(oid) {
  switch (oid) {
    case OID_SHA1:
      return "SHA-1";
    case OID_SHA256:
      return "SHA-256";
    case OID_SHA384:
      return "SHA-384";
    case OID_SHA512:
      return "SHA-512";
    default:
      return null;
  }
}

function hashByteLength(hashName) {
  switch (hashName) {
    case "SHA-1":
      return 20;
    case "SHA-256":
      return 32;
    case "SHA-384":
      return 48;
    case "SHA-512":
      return 64;
    default:
      return 32;
  }
}

function parseAlgorithmIdentifier(node) {
  if (node.tag !== 0x30 || !node.children || node.children.length < 1 || node.children[0].tag !== 0x06) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid AlgorithmIdentifier.");
  }
  const oid = decodeOid(node.children[0].value);
  const params = node.children.length > 1 ? node.children[1] : null;
  const info = { oid, params };

  if (oid === OID_RSASSA_PSS) {
    let hashName = "SHA-1";
    let saltLength = 20;
    if (params && params.tag === 0x30 && params.children) {
      for (const field of params.children) {
        if (field.tagClass === 2 && field.tagNumber === 0 && field.children && field.children[0]) {
          const hashAlg = parseAlgorithmIdentifier(field.children[0]);
          const mapped = oidToHashName(hashAlg.oid);
          if (mapped) {
            hashName = mapped;
            saltLength = hashByteLength(mapped);
          }
        } else if (field.tagClass === 2 && field.tagNumber === 2 && field.children && field.children[0]) {
          saltLength = decodeIntegerNumber(field.children[0]);
        }
      }
    }
    info.pss = { hashName, saltLength };
  }
  return info;
}

function parseSpki(node) {
  if (node.tag !== 0x30 || !node.children || node.children.length < 2) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid SubjectPublicKeyInfo.");
  }
  const alg = parseAlgorithmIdentifier(node.children[0]);
  const pubKeyBits = decodeBitString(node.children[1]).bytes;
  let keyType = "UNKNOWN";
  let namedCurve = null;

  if (alg.oid === OID_RSA_ENCRYPTION || alg.oid === OID_RSASSA_PSS) {
    keyType = "RSA";
  } else if (alg.oid === OID_EC_PUBLIC_KEY) {
    keyType = "EC";
    if (alg.params && alg.params.tag === 0x06) {
      const curveOid = decodeOid(alg.params.value);
      if (curveOid === OID_P256) namedCurve = "P-256";
      else if (curveOid === OID_P384) namedCurve = "P-384";
      else if (curveOid === OID_P521) namedCurve = "P-521";
    }
  } else if (alg.oid === OID_ED25519) {
    keyType = "Ed25519";
  }

  return {
    raw: node.raw,
    algorithmOid: alg.oid,
    keyType,
    namedCurve,
    publicKeyBytes: pubKeyBits,
  };
}

function parseExtensions(extSeqNode) {
  const extensions = {
    san: { dnsNames: [], ipAddresses: [] },
    hasSan: false,
    basicConstraints: null,
    keyUsage: null,
    extendedKeyUsage: null,
  };
  if (!extSeqNode || extSeqNode.tag !== 0x30 || !extSeqNode.children) {
    return extensions;
  }
  for (const ext of extSeqNode.children) {
    if (ext.tag !== 0x30 || !ext.children || ext.children.length < 2) continue;
    const oid = decodeOid(ext.children[0].value);
    const valNode = ext.children[ext.children.length - 1];
    if (valNode.tag !== 0x04) continue;
    const inner = valNode.value;

    if (oid === OID_EXT_SAN) {
      extensions.hasSan = true;
      const gnSeq = parseAsn1(inner);
      if (gnSeq.tag === 0x30 && gnSeq.children) {
        for (const gn of gnSeq.children) {
          if (gn.tagClass === 2 && gn.tagNumber === 2) {
            extensions.san.dnsNames.push(textDecoderLatin1.decode(gn.value).toLowerCase());
          } else if (gn.tagClass === 2 && gn.tagNumber === 7) {
            extensions.san.ipAddresses.push(gn.value);
          }
        }
      }
    } else if (oid === OID_EXT_BASIC_CONSTRAINTS) {
      const bc = parseAsn1(inner);
      let isCA = false;
      let pathLenConstraint = null;
      if (bc.tag === 0x30 && bc.children) {
        for (const child of bc.children) {
          if (child.tag === 0x01 && child.value.length === 1) {
            isCA = child.value[0] !== 0;
          } else if (child.tag === 0x02) {
            pathLenConstraint = decodeIntegerNumber(child);
          }
        }
      }
      extensions.basicConstraints = { isCA, pathLenConstraint };
    } else if (oid === OID_EXT_KEY_USAGE) {
      const kuNode = parseAsn1(inner);
      const { bytes } = decodeBitString(kuNode);
      const b0 = bytes.length > 0 ? bytes[0] : 0;
      extensions.keyUsage = {
        digitalSignature: (b0 & 0x80) !== 0,
        contentCommitment: (b0 & 0x40) !== 0,
        keyEncipherment: (b0 & 0x20) !== 0,
        dataEncipherment: (b0 & 0x10) !== 0,
        keyAgreement: (b0 & 0x08) !== 0,
        keyCertSign: (b0 & 0x04) !== 0,
        cRLSign: (b0 & 0x02) !== 0,
      };
    } else if (oid === OID_EXT_EKU) {
      const ekuNode = parseAsn1(inner);
      const oids = [];
      if (ekuNode.tag === 0x30 && ekuNode.children) {
        for (const item of ekuNode.children) {
          if (item.tag === 0x06) oids.push(decodeOid(item.value));
        }
      }
      extensions.extendedKeyUsage = oids;
    }
  }
  return extensions;
}

export function parseX509Certificate(input) {
  if (input && input._isParsedX509) {
    return input;
  }
  const der = toBytes(input);
  const root = parseAsn1(der);
  if (root.tag !== 0x30 || !root.children || root.children.length < 3) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid X.509 Certificate SEQUENCE.");
  }

  const tbs = root.children[0];
  const sigAlgNode = root.children[1];
  const sigBitNode = root.children[2];
  if (tbs.tag !== 0x30 || !tbs.children || tbs.children.length < 6) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid TBSCertificate.");
  }

  let idx = 0;
  let version = 1;
  if (tbs.children[idx].tagClass === 2 && tbs.children[idx].tagNumber === 0) {
    const verNode = tbs.children[idx].children && tbs.children[idx].children[0];
    version = verNode ? decodeIntegerNumber(verNode) + 1 : 1;
    idx += 1;
  }

  const serialNumber = tbs.children[idx++].value;
  const tbsSigAlg = parseAlgorithmIdentifier(tbs.children[idx++]);
  const issuer = parseName(tbs.children[idx++]);
  const validityNode = tbs.children[idx++];
  if (!validityNode || validityNode.tag !== 0x30 || !validityNode.children || validityNode.children.length < 2) {
    throw new X509Error("CERT_PARSE_ERROR", "Invalid Validity field.");
  }
  const notBefore = decodeTime(validityNode.children[0]);
  const notAfter = decodeTime(validityNode.children[1]);
  const subject = parseName(tbs.children[idx++]);
  const subjectPublicKeyInfo = parseSpki(tbs.children[idx++]);

  let extensions = {
    san: { dnsNames: [], ipAddresses: [] },
    hasSan: false,
    basicConstraints: null,
    keyUsage: null,
    extendedKeyUsage: null,
  };
  while (idx < tbs.children.length) {
    const field = tbs.children[idx++];
    if (field.tagClass === 2 && field.tagNumber === 3 && field.children && field.children[0]) {
      extensions = parseExtensions(field.children[0]);
    }
  }

  const signatureAlgorithm = parseAlgorithmIdentifier(sigAlgNode);
  const signatureValue = decodeBitString(sigBitNode).bytes;

  return {
    _isParsedX509: true,
    der,
    version,
    serialNumber,
    tbsCertificate: tbs.raw,
    tbsSignatureAlgorithm: tbsSigAlg,
    signatureAlgorithm,
    signatureValue,
    issuer,
    subject,
    notBefore,
    notAfter,
    subjectPublicKeyInfo,
    extensions,
  };
}

export function derEcdsaToP1363(derSig, coordLen) {
  const seq = parseAsn1(toBytes(derSig));
  if (seq.tag !== 0x30 || !seq.children || seq.children.length !== 2) {
    throw new X509Error("CERT_SIGNATURE_INVALID", "Invalid DER ECDSA signature.");
  }
  const out = new Uint8Array(coordLen * 2);
  for (let i = 0; i < 2; i += 1) {
    const intNode = seq.children[i];
    if (intNode.tag !== 0x02 || intNode.value.length === 0) {
      throw new X509Error("CERT_SIGNATURE_INVALID", "Invalid DER ECDSA integer.");
    }
    let bytes = intNode.value;
    if ((bytes[0] & 0x80) !== 0) {
      throw new X509Error("CERT_SIGNATURE_INVALID", "Negative ECDSA signature integer.");
    }
    while (bytes.length > 1 && bytes[0] === 0) {
      bytes = bytes.subarray(1);
    }
    if (bytes.length > coordLen) {
      throw new X509Error("CERT_SIGNATURE_INVALID", "ECDSA signature integer exceeds curve size.");
    }
    out.set(bytes, (i + 1) * coordLen - bytes.length);
  }
  return out;
}

function ecCoordLen(namedCurve) {
  if (namedCurve === "P-256") return 32;
  if (namedCurve === "P-384") return 48;
  if (namedCurve === "P-521") return 66;
  return 0;
}

async function getCachedVerifyKey(spki, cacheTag, subtle, algorithm) {
  let cache = spki._keyCache;
  if (!cache) {
    cache = new Map();
    spki._keyCache = cache;
  }
  let keyPromise = cache.get(cacheTag);
  if (!keyPromise) {
    keyPromise = subtle.importKey("spki", spki.raw, algorithm, false, ["verify"]).then(
      (key) => {
        spki._cryptoKey = key;
        return key;
      },
      (err) => {
        cache.delete(cacheTag);
        throw err;
      },
    );
    cache.set(cacheTag, keyPromise);
  }
  return keyPromise;
}

export async function verifySignatureWithSpki(spki, sigAlg, data, signature) {
  const subtle = getSubtle();
  const oid = sigAlg.oid;

  if (oid === OID_ECDSA_SHA256 || oid === OID_ECDSA_SHA384 || oid === OID_ECDSA_SHA512) {
    if (spki.keyType !== "EC" || !spki.namedCurve) return false;
    const hash =
      oid === OID_ECDSA_SHA256 ? "SHA-256" : oid === OID_ECDSA_SHA384 ? "SHA-384" : "SHA-512";
    const coordLen = ecCoordLen(spki.namedCurve);
    let rawSig;
    try {
      rawSig = derEcdsaToP1363(signature, coordLen);
    } catch {
      return false;
    }
    const key = await getCachedVerifyKey(
      spki,
      `ECDSA:${spki.namedCurve}`,
      subtle,
      { name: "ECDSA", namedCurve: spki.namedCurve },
    );
    return subtle.verify({ name: "ECDSA", hash }, key, rawSig, data);
  }

  if (
    oid === OID_SHA256_WITH_RSA ||
    oid === OID_SHA384_WITH_RSA ||
    oid === OID_SHA512_WITH_RSA ||
    oid === OID_SHA1_WITH_RSA
  ) {
    if (spki.keyType !== "RSA") return false;
    const hash =
      oid === OID_SHA256_WITH_RSA
        ? "SHA-256"
        : oid === OID_SHA384_WITH_RSA
          ? "SHA-384"
          : oid === OID_SHA512_WITH_RSA
            ? "SHA-512"
            : "SHA-1";
    const key = await getCachedVerifyKey(
      spki,
      `RSASSA-PKCS1-v1_5:${hash}`,
      subtle,
      { name: "RSASSA-PKCS1-v1_5", hash },
    );
    return subtle.verify("RSASSA-PKCS1-v1_5", key, signature, data);
  }

  if (oid === OID_RSASSA_PSS) {
    if (spki.keyType !== "RSA") return false;
    const hash = (sigAlg.pss && sigAlg.pss.hashName) || "SHA-256";
    const saltLength = (sigAlg.pss && sigAlg.pss.saltLength) ?? hashByteLength(hash);
    const key = await getCachedVerifyKey(
      spki,
      `RSA-PSS:${hash}`,
      subtle,
      { name: "RSA-PSS", hash },
    );
    return subtle.verify({ name: "RSA-PSS", saltLength }, key, signature, data);
  }

  if (oid === OID_ED25519) {
    if (spki.keyType !== "Ed25519") return false;
    const key = await getCachedVerifyKey(spki, "Ed25519", subtle, { name: "Ed25519" });
    return subtle.verify("Ed25519", key, signature, data);
  }

  return false;
}

// Verify a TLS SignatureScheme (RFC 8446 §4.2.3 / RFC 5246 §7.4.1.4.1) using a parsed cert's SPKI.
export async function verifyTlsSignature(spki, scheme, data, signature) {
  const subtle = getSubtle();
  switch (scheme) {
    case 0x0403: // ecdsa_secp256r1_sha256
    case 0x0503: // ecdsa_secp384r1_sha384
    case 0x0603: // ecdsa_secp521r1_sha512
    {
      if (spki.keyType !== "EC" || !spki.namedCurve) return false;
      const hash = scheme === 0x0403 ? "SHA-256" : scheme === 0x0503 ? "SHA-384" : "SHA-512";
      const coordLen = ecCoordLen(spki.namedCurve);
      let rawSig;
      try {
        rawSig = derEcdsaToP1363(signature, coordLen);
      } catch {
        return false;
      }
      const key = await getCachedVerifyKey(
        spki,
        `ECDSA:${spki.namedCurve}`,
        subtle,
        { name: "ECDSA", namedCurve: spki.namedCurve },
      );
      return subtle.verify({ name: "ECDSA", hash }, key, rawSig, data);
    }
    case 0x0804: // rsa_pss_rsae_sha256
    case 0x0805: // rsa_pss_rsae_sha384
    case 0x0806: // rsa_pss_rsae_sha512
    case 0x0809: // rsa_pss_pss_sha256
    case 0x080a: // rsa_pss_pss_sha384
    case 0x080b: // rsa_pss_pss_sha512
    {
      if (spki.keyType !== "RSA") return false;
      const hash =
        scheme === 0x0804 || scheme === 0x0809
          ? "SHA-256"
          : scheme === 0x0805 || scheme === 0x080a
            ? "SHA-384"
            : "SHA-512";
      const saltLength = hashByteLength(hash);
      const key = await getCachedVerifyKey(
        spki,
        `RSA-PSS:${hash}`,
        subtle,
        { name: "RSA-PSS", hash },
      );
      return subtle.verify({ name: "RSA-PSS", saltLength }, key, signature, data);
    }
    case 0x0401: // rsa_pkcs1_sha256
    case 0x0501: // rsa_pkcs1_sha384
    case 0x0601: // rsa_pkcs1_sha512
    {
      if (spki.keyType !== "RSA") return false;
      const hash = scheme === 0x0401 ? "SHA-256" : scheme === 0x0501 ? "SHA-384" : "SHA-512";
      const key = await getCachedVerifyKey(
        spki,
        `RSASSA-PKCS1-v1_5:${hash}`,
        subtle,
        { name: "RSASSA-PKCS1-v1_5", hash },
      );
      return subtle.verify("RSASSA-PKCS1-v1_5", key, signature, data);
    }
    case 0x0807: // ed25519
    {
      if (spki.keyType !== "Ed25519") return false;
      const key = await getCachedVerifyKey(spki, "Ed25519", subtle, { name: "Ed25519" });
      return subtle.verify("Ed25519", key, signature, data);
    }
    default:
      return false;
  }
}

export function parseIpBytes(rawHost) {
  const host = String(rawHost || "").trim();
  if (!host) return null;
  const unwrapped = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;

  // IPv4
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(unwrapped)) {
    const parts = unwrapped.split(".").map(Number);
    if (parts.every((p) => p >= 0 && p <= 255)) {
      return new Uint8Array(parts);
    }
    return null;
  }

  // IPv6
  if (!unwrapped.includes(":")) return null;
  const halves = unwrapped.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(":");
    const groups = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok.includes(".") && i === tokens.length - 1) {
        const v4 = parseIpBytes(tok);
        if (!v4 || v4.length !== 4) return null;
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        groups.push(parseInt(tok, 16));
      }
    }
    return groups;
  };

  const left = parseSide(halves[0]);
  const right = halves.length === 2 ? parseSide(halves[1]) : [];
  if (!left || !right) return null;

  let groups;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    groups = left;
  } else {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  }

  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    out[i * 2] = (groups[i] >> 8) & 0xff;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

export function isIpLiteral(host) {
  return parseIpBytes(host) !== null;
}

function dnsNameMatches(pattern, hostname) {
  const p = String(pattern || "").trim().toLowerCase().replace(/\.$/, "");
  const h = String(hostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (!p || !h) return false;
  if (p === h) return true;

  // Wildcard matching per RFC 6125 / RFC 9525: leftmost label must be exact "*"
  // and at least two domain labels must follow (e.g. *.example.com, never *.com).
  if (!p.includes("*")) return false;
  const pLabels = p.split(".");
  const hLabels = h.split(".");
  if (pLabels.length !== hLabels.length || pLabels.length < 3) return false;
  if (pLabels[0] !== "*") return false;
  if (!hLabels[0] || hLabels[0].includes("*")) return false;
  for (let i = 1; i < pLabels.length; i += 1) {
    if (pLabels[i].includes("*") || pLabels[i] !== hLabels[i]) {
      return false;
    }
  }
  return true;
}

export function verifyHostname(certOrDer, hostname) {
  const cert = parseX509Certificate(certOrDer);
  const target = String(hostname || "").trim();
  if (!target) return false;

  const ipBytes = parseIpBytes(target);
  if (ipBytes) {
    return cert.extensions.san.ipAddresses.some((addr) => bytesEqual(addr, ipBytes));
  }

  const normalizedHost = target.toLowerCase().replace(/\.$/, "");
  const hasSanEntries =
    cert.extensions.san.dnsNames.length > 0 || cert.extensions.san.ipAddresses.length > 0;

  if (hasSanEntries) {
    return cert.extensions.san.dnsNames.some((pattern) => dnsNameMatches(pattern, normalizedHost));
  }

  // Only fall back to Subject CN when no SAN DNS/IP entries exist.
  return cert.subject.commonNames.some((cn) => dnsNameMatches(cn, normalizedHost));
}

const TRUST_BUNDLE_WEAK_CACHE = new WeakMap();
const TRUST_BUNDLE_STR_LRU = new Map();
const MAX_TRUST_STR_CACHE = 32;

function nameKey(rawBytes) {
  return textDecoderLatin1.decode(rawBytes);
}

function indexTrustAnchors(anchors) {
  const bySubjectKey = new Map();
  const byDerKey = new Map();
  for (const anchor of anchors) {
    const sk = nameKey(anchor.subject.raw);
    let list = bySubjectKey.get(sk);
    if (!list) {
      list = [];
      bySubjectKey.set(sk, list);
    }
    list.push(anchor);
    byDerKey.set(nameKey(anchor.der), anchor);
  }
  return { anchors, bySubjectKey, byDerKey };
}

const EMPTY_TRUST_BUNDLE = indexTrustAnchors([]);

let defaultTrustBundle = null;
let defaultTrustBundlePromise = null;

function tryLoadDefaultTrustBundleSyncNode() {
  try {
    if (
      typeof process === "undefined" ||
      !process.versions ||
      typeof process.versions.node !== "string" ||
      typeof process.getBuiltinModule !== "function"
    ) {
      return null;
    }
    const fs = process.getBuiltinModule("fs");
    if (!fs || typeof fs.readFileSync !== "function") return null;
    const pem = fs.readFileSync(new URL("./ca-roots.pem", import.meta.url), "utf8");
    const bundle = normalizeTrustedCerts(pem);
    return bundle.anchors.length > 0 ? bundle : null;
  } catch {
    return null;
  }
}

export function getDefaultTrustedCerts() {
  return defaultTrustBundle ? defaultTrustBundle.anchors : null;
}

export async function initDefaultTrustedCerts(source) {
  if (source === undefined && defaultTrustBundle !== null) {
    return defaultTrustBundle;
  }
  if (source === undefined && defaultTrustBundlePromise !== null) {
    return defaultTrustBundlePromise;
  }

  const runner = (async () => {
    try {
      if (source === undefined) {
        const nodeBundle = tryLoadDefaultTrustBundleSyncNode();
        if (nodeBundle) {
          defaultTrustBundle = nodeBundle;
          return nodeBundle;
        }
      }
      if (typeof source === "string" && source.includes("-----BEGIN CERTIFICATE-----")) {
        const bundle = normalizeTrustedCerts(source);
        return bundle.anchors.length > 0 ? bundle : null;
      }
      if (typeof fetch !== "function") {
        return null;
      }
      const url = source || new URL("./ca-roots.pem", import.meta.url);
      const resp = await fetch(url);
      if (!resp || !resp.ok) return null;
      const pem = await resp.text();
      const bundle = normalizeTrustedCerts(pem);
      if (bundle.anchors.length > 0) {
        if (source === undefined) {
          defaultTrustBundle = bundle;
        }
        return bundle;
      }
      return null;
    } catch {
      return null;
    } finally {
      if (source === undefined && defaultTrustBundle === null) {
        defaultTrustBundlePromise = null;
      }
    }
  })();

  if (source === undefined) {
    defaultTrustBundlePromise = runner;
  }
  return runner;
}

function normalizeTrustedCerts(trustedCerts) {
  if (!trustedCerts) return EMPTY_TRUST_BUNDLE;

  if (typeof trustedCerts === "string") {
    const cached = TRUST_BUNDLE_STR_LRU.get(trustedCerts);
    if (cached) {
      // Refresh LRU order
      TRUST_BUNDLE_STR_LRU.delete(trustedCerts);
      TRUST_BUNDLE_STR_LRU.set(trustedCerts, cached);
      return cached;
    }
  } else if (typeof trustedCerts === "object") {
    const cached = TRUST_BUNDLE_WEAK_CACHE.get(trustedCerts);
    if (cached) return cached;
  }

  const items = Array.isArray(trustedCerts) ? trustedCerts : [trustedCerts];
  const parsed = [];
  for (const item of items) {
    if (!item) continue;
    if (typeof item === "string") {
      for (const der of parsePemCertificates(item)) {
        parsed.push(parseX509Certificate(der));
      }
    } else if (item._isParsedX509) {
      parsed.push(item);
    } else {
      parsed.push(parseX509Certificate(item));
    }
  }

  const bundle = indexTrustAnchors(parsed);
  if (typeof trustedCerts === "string") {
    if (TRUST_BUNDLE_STR_LRU.size >= MAX_TRUST_STR_CACHE) {
      const oldestKey = TRUST_BUNDLE_STR_LRU.keys().next().value;
      if (oldestKey !== undefined) TRUST_BUNDLE_STR_LRU.delete(oldestKey);
    }
    TRUST_BUNDLE_STR_LRU.set(trustedCerts, bundle);
  } else if (typeof trustedCerts === "object") {
    TRUST_BUNDLE_WEAK_CACHE.set(trustedCerts, bundle);
  }
  return bundle;
}

function checkValidity(cert, nowMs) {
  const nb = cert.notBefore.getTime();
  const na = cert.notAfter.getTime();
  if (nowMs < nb) {
    throw new X509Error(
      "CERT_NOT_YET_VALID",
      `Certificate is not valid before ${cert.notBefore.toISOString()}.`,
    );
  }
  if (nowMs > na) {
    throw new X509Error(
      "CERT_EXPIRED",
      `Certificate expired at ${cert.notAfter.toISOString()}.`,
    );
  }
}

function checkCaConstraints(caCert, intermediatesBelow) {
  const bc = caCert.extensions.basicConstraints;
  if (caCert.version >= 3) {
    if (!bc || !bc.isCA) {
      throw new X509Error("CERT_CONSTRAINT_INVALID", "Issuer certificate is not a valid CA (BasicConstraints.cA is false).");
    }
    if (bc.pathLenConstraint !== null && intermediatesBelow > bc.pathLenConstraint) {
      throw new X509Error("CERT_CONSTRAINT_INVALID", "Certificate chain exceeds CA pathLenConstraint.");
    }
  }
  if (caCert.extensions.keyUsage && !caCert.extensions.keyUsage.keyCertSign) {
    throw new X509Error("CERT_CONSTRAINT_INVALID", "Issuer certificate KeyUsage does not permit keyCertSign.");
  }
}

export async function verifyCertificateChain(derCerts, options = {}) {
  if (!Array.isArray(derCerts) || derCerts.length === 0) {
    throw new X509Error("CERT_EMPTY", "Server presented no certificates.");
  }

  const chain = derCerts.map((c) => parseX509Certificate(c));
  const leaf = chain[0];
  const nowDate = options.now instanceof Date ? options.now : new Date(options.now ?? Date.now());
  const nowMs = nowDate.getTime();
  const rejectUnauthorized = options.rejectUnauthorized !== false;
  const checkHostname = options.checkHostname !== false;

  // Leaf validity & EKU & hostname checks.
  checkValidity(leaf, nowMs);

  if (leaf.extensions.extendedKeyUsage && leaf.extensions.extendedKeyUsage.length > 0) {
    const allowed =
      leaf.extensions.extendedKeyUsage.includes(OID_EKU_SERVER_AUTH) ||
      leaf.extensions.extendedKeyUsage.includes(OID_EKU_ANY);
    if (!allowed) {
      throw new X509Error("CERT_EKU_INVALID", "Leaf certificate ExtendedKeyUsage does not allow TLS serverAuth.");
    }
  }

  if (checkHostname && options.hostname) {
    if (!verifyHostname(leaf, options.hostname)) {
      throw new X509Error(
        "HOSTNAME_MISMATCH",
        `Certificate does not match hostname "${options.hostname}".`,
      );
    }
  }

  if (!rejectUnauthorized) {
    return { ok: true, leaf, chain, trusted: false };
  }

  const explicitTrustInput =
    options.trustedCerts !== undefined
      ? options.trustedCerts
      : options.trustAnchors !== undefined
        ? options.trustAnchors
        : options.ca !== undefined
          ? options.ca
          : null;
  const hasExplicitTrust = explicitTrustInput !== null && explicitTrustInput !== undefined;
  const trustBundle = hasExplicitTrust
    ? normalizeTrustedCerts(explicitTrustInput)
    : defaultTrustBundle || (await initDefaultTrustedCerts()) || EMPTY_TRUST_BUNDLE;
  if (trustBundle.anchors.length === 0) {
    throw new X509Error(
      "CERT_UNTRUSTED",
      "No trusted CA certificates configured (pass trustedCerts or set rejectUnauthorized: false for dev).",
    );
  }

  const intermediates = chain.slice(1);
  let current = leaf;
  const visited = new Set([leaf]);
  let intermediatesBelow = 0;
  let lastChainError = null;

  for (let depth = 0; depth < 16; depth += 1) {
    // 1. Direct trust match (e.g. pinned leaf or pinned CA in chain).
    const directAnchor = trustBundle.byDerKey.get(nameKey(current.der));
    if (directAnchor && bytesEqual(directAnchor.der, current.der)) {
      checkValidity(directAnchor, nowMs);
      return { ok: true, leaf, chain, trusted: true, anchor: directAnchor };
    }

    // 2. Signed directly by a trust anchor.
    const matchingAnchors = trustBundle.bySubjectKey.get(nameKey(current.issuer.raw)) || [];
    let sawBadSig = false;
    for (const anchor of matchingAnchors) {
      let anchorErr = null;
      try {
        checkValidity(anchor, nowMs);
        if (anchor.version >= 3 && anchor.extensions.basicConstraints) {
          checkCaConstraints(anchor, intermediatesBelow);
        }
      } catch (err) {
        anchorErr = err;
      }
      if (anchorErr) {
        lastChainError = anchorErr;
        continue;
      }
      const validSig = await verifySignatureWithSpki(
        anchor.subjectPublicKeyInfo,
        current.signatureAlgorithm,
        current.tbsCertificate,
        current.signatureValue,
      );
      if (validSig) {
        return { ok: true, leaf, chain, trusted: true, anchor };
      }
      sawBadSig = true;
    }

    // 3. Otherwise, find an intermediate issuer in the peer-supplied chain.
    const issuerCandidates = intermediates.filter(
      (cand) => !visited.has(cand) && bytesEqual(cand.subject.raw, current.issuer.raw),
    );
    let nextIssuer = null;
    for (const cand of issuerCandidates) {
      let candErr = null;
      try {
        checkValidity(cand, nowMs);
        checkCaConstraints(cand, intermediatesBelow);
      } catch (err) {
        candErr = err;
      }
      if (candErr) {
        lastChainError = candErr;
        continue;
      }
      const validSig = await verifySignatureWithSpki(
        cand.subjectPublicKeyInfo,
        current.signatureAlgorithm,
        current.tbsCertificate,
        current.signatureValue,
      );
      if (validSig) {
        nextIssuer = cand;
        break;
      }
      sawBadSig = true;
    }

    if (!nextIssuer) {
      // Check if an anchor or intermediate matched the issuer name but failed signature verification.
      if (sawBadSig) {
        throw new X509Error("CERT_SIGNATURE_INVALID", "Certificate signature verification failed.");
      }
      if (lastChainError) {
        throw lastChainError;
      }
      throw new X509Error("CERT_UNTRUSTED", "Certificate chain does not terminate at a trusted root CA.");
    }

    visited.add(nextIssuer);
    current = nextIssuer;
    intermediatesBelow += 1;
  }

  throw new X509Error("CERT_CONSTRAINT_INVALID", "Certificate chain exceeded maximum depth.");
}
