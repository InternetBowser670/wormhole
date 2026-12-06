// Wormhole x402 v2 top-up handshake helper, browser wallet signer, and local dev signer.
// Used ONLY by dashboard UI and tests. Never imported by web/embed or <WormholeFrame>.
(function (root) {
  if (!root || typeof root !== "object") return;

  var MASK64 = (BigInt(1) << BigInt(64)) - BigInt(1);
  var SECP_P = BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
  var SECP_N = BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
  var SECP_HALF_N = SECP_N >> BigInt(1);
  var SECP_GX = BigInt("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  var SECP_GY = BigInt("0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");

  var KECCAK_RC = [
    "0x0000000000000001", "0x0000000000008082", "0x800000000000808a", "0x8000000080008000",
    "0x000000000000808b", "0x0000000080000001", "0x8000000080008081", "0x8000000000008009",
    "0x000000000000008a", "0x0000000000000088", "0x0000000080008009", "0x000000008000000a",
    "0x000000008000808b", "0x800000000000008b", "0x8000000000008089", "0x8000000000008003",
    "0x8000000000008002", "0x8000000000000080", "0x000000000000800a", "0x800000008000000a",
    "0x8000000080008081", "0x8000000000008080", "0x0000000080000001", "0x8000000080008008",
  ].map(function (v) { return BigInt(v); });

  var KECCAK_ROT = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
  ].map(function (v) { return BigInt(v); });

  var KECCAK_PILN = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
  ];

  function rotl64(x, n) {
    return ((x << n) | (x >> (BigInt(64) - n))) & MASK64;
  }

  function keccakF1600(st) {
    var bc = new Array(5);
    for (var r = 0; r < 24; r += 1) {
      for (var i = 0; i < 5; i += 1) {
        bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      }
      for (var i2 = 0; i2 < 5; i2 += 1) {
        var t1 = bc[(i2 + 4) % 5] ^ rotl64(bc[(i2 + 1) % 5], BigInt(1));
        for (var j1 = 0; j1 < 25; j1 += 5) st[j1 + i2] ^= t1;
      }
      var t = st[1];
      for (var i3 = 0; i3 < 24; i3 += 1) {
        var j2 = KECCAK_PILN[i3];
        var tmp = st[j2];
        st[j2] = rotl64(t, KECCAK_ROT[i3]);
        t = tmp;
      }
      for (var j3 = 0; j3 < 25; j3 += 5) {
        for (var i4 = 0; i4 < 5; i4 += 1) bc[i4] = st[j3 + i4];
        for (var i5 = 0; i5 < 5; i5 += 1) st[j3 + i5] ^= (~bc[(i5 + 1) % 5] & MASK64) & bc[(i5 + 2) % 5];
      }
      st[0] ^= KECCAK_RC[r];
    }
  }

  function keccak256(input) {
    var data = typeof input === "string" ? new TextEncoder().encode(input) : input;
    var rate = 136;
    var st = new Array(25);
    for (var s = 0; s < 25; s += 1) st[s] = BigInt(0);
    var off = 0;
    while (data.length - off >= rate) {
      for (var i = 0; i < rate / 8; i += 1) {
        var lane = BigInt(0);
        for (var b = 0; b < 8; b += 1) {
          lane |= BigInt(data[off + i * 8 + b]) << BigInt(8 * b);
        }
        st[i] ^= lane;
      }
      keccakF1600(st);
      off += rate;
    }
    var block = new Uint8Array(rate);
    var rem = data.length - off;
    if (rem > 0) block.set(data.subarray(off), 0);
    block[rem] ^= 0x01;
    block[rate - 1] ^= 0x80;
    for (var i2 = 0; i2 < rate / 8; i2 += 1) {
      var lane2 = BigInt(0);
      for (var b2 = 0; b2 < 8; b2 += 1) {
        lane2 |= BigInt(block[i2 * 8 + b2]) << BigInt(8 * b2);
      }
      st[i2] ^= lane2;
    }
    keccakF1600(st);

    var out = new Uint8Array(32);
    for (var i3 = 0; i3 < 4; i3 += 1) {
      for (var b3 = 0; b3 < 8; b3 += 1) {
        out[i3 * 8 + b3] = Number((st[i3] >> BigInt(8 * b3)) & BigInt(0xff));
      }
    }
    return out;
  }

  function bytesToHex(bytes, prefix) {
    var str = prefix === false ? "" : "0x";
    for (var i = 0; i < bytes.length; i += 1) {
      str += bytes[i].toString(16).padStart(2, "0");
    }
    return str;
  }

  function hexToBytes(hex, expectedLen) {
    var clean = String(hex || "").replace(/^0x/i, "");
    if (clean.length !== expectedLen * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error("Expected " + expectedLen + "-byte 0x hex string");
    }
    var out = new Uint8Array(expectedLen);
    for (var i = 0; i < expectedLen; i += 1) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bigIntToBytes32(val) {
    if (val < BigInt(0)) throw new Error("Expected unsigned integer");
    var out = new Uint8Array(32);
    var cur = val;
    for (var i = 31; i >= 0; i -= 1) {
      out[i] = Number(cur & BigInt(0xff));
      cur >>= BigInt(8);
    }
    if (cur !== BigInt(0)) throw new Error("uint256 overflow");
    return out;
  }

  function bytesToBigInt(bytes) {
    var v = BigInt(0);
    for (var i = 0; i < bytes.length; i += 1) {
      v = (v << BigInt(8)) | BigInt(bytes[i]);
    }
    return v;
  }

  function mod(a, m) {
    var r = a % m;
    return r >= BigInt(0) ? r : r + m;
  }

  function modInv(a, m) {
    var t = BigInt(0);
    var newT = BigInt(1);
    var r = m;
    var newR = mod(a, m);
    while (newR !== BigInt(0)) {
      var q = r / newR;
      var tmpT = t - q * newT;
      t = newT;
      newT = tmpT;
      var tmpR = r - q * newR;
      r = newR;
      newR = tmpR;
    }
    if (r !== BigInt(1)) throw new Error("Scalar is not invertible");
    return t < BigInt(0) ? t + m : t;
  }

  function pointAdd(p1, p2) {
    if (p1 === null) return p2;
    if (p2 === null) return p1;
    var x1 = p1[0];
    var y1 = p1[1];
    var x2 = p2[0];
    var y2 = p2[1];
    var lam;
    if (x1 === x2) {
      if (y1 !== y2 || y1 === BigInt(0)) return null;
      lam = mod(BigInt(3) * x1 * x1 * modInv(BigInt(2) * y1, SECP_P), SECP_P);
      var x3d = mod(lam * lam - BigInt(2) * x1, SECP_P);
      var y3d = mod(lam * (x1 - x3d) - y1, SECP_P);
      return [x3d, y3d];
    }
    lam = mod((y2 - y1) * modInv(x2 - x1, SECP_P), SECP_P);
    var x3 = mod(lam * lam - x1 - x2, SECP_P);
    var y3 = mod(lam * (x1 - x3) - y1, SECP_P);
    return [x3, y3];
  }

  function scalarMul(k, pt) {
    var res = null;
    var addend = pt;
    var scalar = k;
    while (scalar > BigInt(0)) {
      if ((scalar & BigInt(1)) === BigInt(1)) res = pointAdd(res, addend);
      addend = pointAdd(addend, addend);
      scalar >>= BigInt(1);
    }
    return res;
  }

  function randomBytes32() {
    var buf = new Uint8Array(32);
    var c = root.crypto || (typeof crypto !== "undefined" ? crypto : null);
    if (!c || typeof c.getRandomValues !== "function") {
      throw new Error("Web Crypto getRandomValues is unavailable");
    }
    c.getRandomValues(buf);
    return buf;
  }

  function randomNonceHex() {
    return bytesToHex(randomBytes32(), true);
  }

  function encodeBase64Json(value) {
    var bytes = new TextEncoder().encode(JSON.stringify(value));
    var binary = "";
    for (var i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function decodeBase64Json(headerValue) {
    if (typeof headerValue !== "string" || !headerValue.trim()) {
      throw new Error("Missing base64 JSON header");
    }
    var binary = atob(headerValue.trim());
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  }

  function parseChainId(network) {
    var m = /^eip155:([1-9]\d*)$/.exec(String(network || ""));
    if (!m) throw new Error("Unsupported x402 network: " + network);
    return Number(m[1]);
  }

  function buildEip712TypedData(acceptItem, authorization) {
    var chainId = parseChainId(acceptItem.network);
    var name = (acceptItem.extra && acceptItem.extra.name) || "USDC";
    var version = (acceptItem.extra && acceptItem.extra.version) || "2";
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
        name: name,
        version: version,
        chainId: chainId,
        verifyingContract: acceptItem.asset,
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

  var DOMAIN_TYPEHASH = null;
  var TRANSFER_TYPEHASH = null;

  function ensureTypeHashes() {
    if (!DOMAIN_TYPEHASH) {
      DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
      );
      TRANSFER_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
      );
    }
  }

  function computeEip712Digest(acceptItem, authorization) {
    ensureTypeHashes();
    var chainId = BigInt(parseChainId(acceptItem.network));
    var name = (acceptItem.extra && acceptItem.extra.name) || "USDC";
    var version = (acceptItem.extra && acceptItem.extra.version) || "2";
    var assetBytes = hexToBytes(acceptItem.asset, 20);
    var fromBytes = hexToBytes(authorization.from, 20);
    var toBytes = hexToBytes(authorization.to, 20);
    var nonceBytes = hexToBytes(authorization.nonce, 32);

    var domainBuf = new Uint8Array(5 * 32);
    domainBuf.set(DOMAIN_TYPEHASH, 0);
    domainBuf.set(keccak256(name), 32);
    domainBuf.set(keccak256(version), 64);
    domainBuf.set(bigIntToBytes32(chainId), 96);
    domainBuf.set(assetBytes, 128 + 12);
    var domainSeparator = keccak256(domainBuf);

    var structBuf = new Uint8Array(7 * 32);
    structBuf.set(TRANSFER_TYPEHASH, 0);
    structBuf.set(fromBytes, 32 + 12);
    structBuf.set(toBytes, 64 + 12);
    structBuf.set(bigIntToBytes32(BigInt(authorization.value)), 96);
    structBuf.set(bigIntToBytes32(BigInt(authorization.validAfter)), 128);
    structBuf.set(bigIntToBytes32(BigInt(authorization.validBefore)), 160);
    structBuf.set(nonceBytes, 192);
    var structHash = keccak256(structBuf);

    var preimage = new Uint8Array(66);
    preimage[0] = 0x19;
    preimage[1] = 0x01;
    preimage.set(domainSeparator, 2);
    preimage.set(structHash, 34);
    return keccak256(preimage);
  }

  function addressFromPrivateKey(priv) {
    var pub = scalarMul(priv, [SECP_GX, SECP_GY]);
    if (!pub) throw new Error("Invalid secp256k1 private key");
    var uncompressed = new Uint8Array(64);
    uncompressed.set(bigIntToBytes32(pub[0]), 0);
    uncompressed.set(bigIntToBytes32(pub[1]), 32);
    var h = keccak256(uncompressed);
    return bytesToHex(h.subarray(12, 32), true);
  }

  function signDigestSecp256k1(priv, digestBytes) {
    var e = bytesToBigInt(digestBytes) % SECP_N;
    for (var attempt = 0; attempt < 64; attempt += 1) {
      var k = bytesToBigInt(randomBytes32());
      if (k === BigInt(0) || k >= SECP_N) continue;
      var R = scalarMul(k, [SECP_GX, SECP_GY]);
      if (!R || R[0] >= SECP_N) continue;
      var r = R[0];
      if (r === BigInt(0)) continue;
      var recid = (R[1] & BigInt(1)) === BigInt(1) ? 1 : 0;
      var kInv = modInv(k, SECP_N);
      var s = mod(kInv * mod(e + mod(r * priv, SECP_N), SECP_N), SECP_N);
      if (s === BigInt(0)) continue;
      if (s > SECP_HALF_N) {
        s = SECP_N - s;
        recid ^= 1;
      }
      var sig = new Uint8Array(65);
      sig.set(bigIntToBytes32(r), 0);
      sig.set(bigIntToBytes32(s), 32);
      sig[64] = 27 + recid;
      return bytesToHex(sig, true);
    }
    throw new Error("Could not generate ECDSA signature");
  }

  function buildAuthorization(fromAddress, acceptItem, options) {
    var opts = options || {};
    var nowSec = typeof opts.nowSec === "number" ? opts.nowSec : Math.floor(Date.now() / 1000);
    var timeout = Number(acceptItem.maxTimeoutSeconds) > 0 ? Number(acceptItem.maxTimeoutSeconds) : 300;
    return {
      from: fromAddress,
      to: opts.to || acceptItem.payTo,
      value: String(opts.amount !== undefined ? opts.amount : acceptItem.amount),
      validAfter: String(opts.validAfter !== undefined ? opts.validAfter : Math.max(0, nowSec - 60)),
      validBefore: String(opts.validBefore !== undefined ? opts.validBefore : nowSec + timeout),
      nonce: opts.nonce || randomNonceHex(),
    };
  }

  function createDevSigner(privateKeyHex) {
    var priv = BigInt(0);
    if (privateKeyHex) {
      priv = bytesToBigInt(hexToBytes(privateKeyHex, 32));
      if (priv === BigInt(0) || priv >= SECP_N) throw new Error("Invalid secp256k1 private key");
    } else {
      while (priv === BigInt(0) || priv >= SECP_N) {
        priv = bytesToBigInt(randomBytes32());
      }
    }
    var address = addressFromPrivateKey(priv);
    var keyHex = bytesToHex(bigIntToBytes32(priv), true);

    return {
      kind: "dev",
      address: address,
      privateKeyHex: keyHex,
      signPayment: function (acceptItem, options) {
        var opts = options || {};
        var authorization = buildAuthorization(address, acceptItem, opts);
        var signingItem = opts.signingItem || acceptItem;
        var digest = computeEip712Digest(signingItem, authorization);
        var signature = signDigestSecp256k1(priv, digest);
        return Promise.resolve({
          x402Version: 2,
          accepted: acceptItem,
          payload: {
            signature: signature,
            authorization: authorization,
          },
        });
      },
    };
  }

  function createBrowserWalletSigner(provider) {
    var eth = provider || root.ethereum || null;
    if (!eth || typeof eth.request !== "function") {
      throw new Error("No EVM browser wallet (window.ethereum) detected.");
    }
    return {
      kind: "wallet",
      signPayment: function (acceptItem, options) {
        return eth.request({ method: "eth_requestAccounts" }).then(function (accounts) {
          if (!Array.isArray(accounts) || !accounts[0]) {
            throw new Error("Wallet did not provide an account.");
          }
          var from = String(accounts[0]);
          var authorization = buildAuthorization(from, acceptItem, options || {});
          var typedData = buildEip712TypedData(acceptItem, authorization);
          return eth
            .request({
              method: "eth_signTypedData_v4",
              params: [from, JSON.stringify(typedData)],
            })
            .then(function (signature) {
              return {
                x402Version: 2,
                accepted: acceptItem,
                payload: {
                  signature: String(signature),
                  authorization: authorization,
                },
              };
            });
        });
      },
    };
  }

  function performTopup(params) {
    var cfg = params || {};
    var signer = cfg.signer;
    var fetchFn = cfg.fetchImpl || root.fetch || (typeof fetch !== "undefined" ? fetch : null);
    if (!signer || typeof signer.signPayment !== "function") {
      return Promise.resolve({ ok: false, status: 0, error: "A payment signer is needed." });
    }
    if (typeof fetchFn !== "function") {
      return Promise.resolve({ ok: false, status: 0, error: "fetch is unavailable." });
    }

    var cleanOrigin = String(cfg.origin || "").replace(/\/+$/, "");
    var url = cleanOrigin + "/v1/topup";
    var plan = cfg.plan === "overage" ? "overage" : "operator";
    var gigabytes = Number(cfg.gigabytes) > 0 ? Number(cfg.gigabytes) : 1;
    var reqBody = JSON.stringify(plan === "overage" ? { plan: "overage", gigabytes: gigabytes } : { plan: "operator" });

    var baseHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (cfg.secret) {
      baseHeaders.Authorization = "Bearer " + cfg.secret;
    } else if (cfg.csrf) {
      baseHeaders["X-CSRF-Token"] = cfg.csrf;
    }

    function makeInit(extra) {
      var headers = Object.assign({}, baseHeaders, extra || {});
      return {
        method: "POST",
        credentials: cfg.secret ? "omit" : "include",
        cache: "no-store",
        headers: headers,
        body: reqBody,
      };
    }

    var headerReqName = "PAYMENT-" + "REQUIRED";
    var headerSigName = "PAYMENT-SIGNATURE";
    var headerResName = "PAYMENT-RESPONSE";

    return fetchFn(url, makeInit({})).then(function (quoteRes) {
      if (quoteRes.status !== 402) {
        return quoteRes.json().catch(function () { return null; }).then(function (errJson) {
          return {
            ok: false,
            status: quoteRes.status,
            code: (errJson && errJson.code) || "UNEXPECTED_STATUS",
            error: (errJson && (errJson.message || errJson.error)) || ("Expected HTTP 402 quote, got " + quoteRes.status + "."),
          };
        });
      }

      var headerVal = quoteRes.headers.get(headerReqName) || quoteRes.headers.get(headerReqName.toLowerCase());
      if (!headerVal) {
        return { ok: false, status: 402, code: "MISSING_PAYMENT_QUOTE", error: "Missing " + headerReqName + " header." };
      }

      var quote;
      try {
        quote = decodeBase64Json(headerVal);
      } catch (err) {
        return { ok: false, status: 402, code: "INVALID_PAYMENT_QUOTE", error: String(err && err.message ? err.message : err) };
      }

      if (quote.x402Version !== 2 || !Array.isArray(quote.accepts) || quote.accepts.length === 0) {
        return { ok: false, status: 402, code: "INVALID_QUOTE", error: "Server returned invalid x402 v2 quote." };
      }
      var acceptItem = quote.accepts[0];
      if (acceptItem.scheme !== "exact") {
        return { ok: false, status: 402, code: "UNSUPPORTED_SCHEME", error: "Unsupported scheme: " + acceptItem.scheme };
      }

      return Promise.resolve()
        .then(function () {
          return signer.signPayment(acceptItem, cfg.signOptions || {});
        })
        .then(function (paymentPayload) {
          var sigHeader = encodeBase64Json(paymentPayload);
          var paidHeaders = {};
          paidHeaders[headerSigName] = sigHeader;
          return fetchFn(url, makeInit(paidHeaders)).then(function (paidRes) {
            return paidRes.json().catch(function () { return null; }).then(function (bodyJson) {
              if (paidRes.status !== 200) {
                return {
                  ok: false,
                  status: paidRes.status,
                  code: (bodyJson && bodyJson.code) || "PAYMENT_REJECTED",
                  error: (bodyJson && (bodyJson.message || bodyJson.error)) || ("Payment rejected with HTTP " + paidRes.status + "."),
                  quote: quote,
                  paymentPayload: paymentPayload,
                  body: bodyJson,
                };
              }
              var resHeader = paidRes.headers.get(headerResName) || paidRes.headers.get(headerResName.toLowerCase());
              if (!resHeader) {
                return {
                  ok: false,
                  status: 200,
                  code: "MISSING_PAYMENT_RESPONSE",
                  error: "Server returned 200 without " + headerResName + " header.",
                  quote: quote,
                  paymentPayload: paymentPayload,
                  body: bodyJson,
                };
              }
              var paymentResponse;
              try {
                paymentResponse = decodeBase64Json(resHeader);
              } catch (err2) {
                return {
                  ok: false,
                  status: 200,
                  code: "INVALID_PAYMENT_RESPONSE",
                  error: String(err2 && err2.message ? err2.message : err2),
                  quote: quote,
                  paymentPayload: paymentPayload,
                  body: bodyJson,
                };
              }
              if (paymentResponse.success !== true) {
                return {
                  ok: false,
                  status: 200,
                  code: "SETTLEMENT_NOT_SUCCESS",
                  error: paymentResponse.errorReason || (headerResName + " did not indicate success."),
                  quote: quote,
                  paymentPayload: paymentPayload,
                  paymentResponse: paymentResponse,
                  body: bodyJson,
                };
              }
              return {
                ok: true,
                status: 200,
                quote: quote,
                paymentPayload: paymentPayload,
                paymentResponse: paymentResponse,
                body: bodyJson,
              };
            });
          });
        })
        .catch(function (signErr) {
          return {
            ok: false,
            status: 0,
            code: "SIGNER_ERROR",
            error: String(signErr && signErr.message ? signErr.message : signErr),
            quote: quote,
          };
        });
    });
  }

  root.WormholeTopup = {
    keccak256: keccak256,
    randomNonceHex: randomNonceHex,
    encodeBase64Json: encodeBase64Json,
    decodeBase64Json: decodeBase64Json,
    parseChainId: parseChainId,
    buildEip712TypedData: buildEip712TypedData,
    computeEip712Digest: computeEip712Digest,
    createDevSigner: createDevSigner,
    createBrowserWalletSigner: createBrowserWalletSigner,
    performTopup: performTopup,
  };
})(typeof window !== "undefined" ? window : globalThis);
