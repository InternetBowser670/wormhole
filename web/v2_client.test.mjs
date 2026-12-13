import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import crypto from "node:crypto";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import {
  canonicalHost,
  defaultPath,
  domainMatches,
  pathMatches,
  WormholeCookieJar,
} from "./cookie-jar.js";
import { WormholeH2Session } from "./h2-client.js";
import { WormholeHttpClient, WormholeHttpError } from "./http-client.js";
import { wasmAesGcmClose, wasmAesGcmDecrypt, wasmAesGcmEncrypt, wasmAesGcmOpen } from "./net-wasm.js";
import { connectTls, WormholeByteLimitError, WormholeTlsError, x25519 } from "./tls.js";
import { WormholeTransport } from "./tunnel.js";
import {
  getDefaultTrustedCerts,
  initDefaultTrustedCerts,
  parsePemCertificates,
  parseX509Certificate,
  verifyCertificateChain,
  verifyHostname,
  X509Error,
} from "./x509.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WEB_DIR = path.join(REPO_ROOT, "web");
const WORMHOLE_BIN = path.join(
  REPO_ROOT,
  "server",
  "src",
  "http",
  process.platform === "win32" ? "wormhole.exe" : "wormhole",
);

function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function runOpenssl(args, cwd) {
  execFileSync("openssl", args, { cwd, stdio: "pipe" });
}

function generateTestPki(tmpDir) {
  // 1. Root CA (ECDSA P-256)
  const caKey = path.join(tmpDir, "ca.key");
  const caCert = path.join(tmpDir, "ca.crt");
  runOpenssl(
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      caKey,
      "-out",
      caCert,
      "-days",
      "10",
      "-subj",
      "/CN=Wormhole Test Root CA",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
    ],
    tmpDir,
  );

  // 2. ECDSA P-256 leaf signed by CA (SAN: fixture.local, *.fixture.local, 127.0.0.1)
  const ecKey = path.join(tmpDir, "leaf-ec.key");
  const ecCsr = path.join(tmpDir, "leaf-ec.csr");
  const ecCert = path.join(tmpDir, "leaf-ec.crt");
  const ecExt = path.join(tmpDir, "leaf-ec.ext");
  writeFileSync(
    ecExt,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=DNS:fixture.local,DNS:*.fixture.local,IP:127.0.0.1,IP:::1",
    ].join("\n"),
  );
  runOpenssl(
    [
      "req",
      "-new",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      ecKey,
      "-out",
      ecCsr,
      "-subj",
      "/CN=fixture.local",
    ],
    tmpDir,
  );
  runOpenssl(
    [
      "x509",
      "-req",
      "-in",
      ecCsr,
      "-CA",
      caCert,
      "-CAkey",
      caKey,
      "-CAcreateserial",
      "-out",
      ecCert,
      "-days",
      "5",
      "-extfile",
      ecExt,
    ],
    tmpDir,
  );

  // 3. RSA-2048 leaf signed by CA (SAN: rsa.fixture.local, fixture.local)
  const rsaKey = path.join(tmpDir, "leaf-rsa.key");
  const rsaCsr = path.join(tmpDir, "leaf-rsa.csr");
  const rsaCert = path.join(tmpDir, "leaf-rsa.crt");
  const rsaExt = path.join(tmpDir, "leaf-rsa.ext");
  writeFileSync(
    rsaExt,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=DNS:rsa.fixture.local,DNS:fixture.local",
    ].join("\n"),
  );
  runOpenssl(
    [
      "req",
      "-new",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      rsaKey,
      "-out",
      rsaCsr,
      "-subj",
      "/CN=rsa.fixture.local",
    ],
    tmpDir,
  );
  runOpenssl(
    [
      "x509",
      "-req",
      "-in",
      rsaCsr,
      "-CA",
      caCert,
      "-CAkey",
      caKey,
      "-CAcreateserial",
      "-out",
      rsaCert,
      "-days",
      "5",
      "-extfile",
      rsaExt,
    ],
    tmpDir,
  );

  // 4. Separate untrusted self-signed cert (for negative trust check)
  const untrustedKey = path.join(tmpDir, "untrusted.key");
  const untrustedCert = path.join(tmpDir, "untrusted.crt");
  runOpenssl(
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      untrustedKey,
      "-out",
      untrustedCert,
      "-days",
      "1",
      "-subj",
      "/CN=fixture.local",
      "-addext",
      "subjectAltName=DNS:fixture.local",
    ],
    tmpDir,
  );

  return {
    caPem: readFileSync(caCert, "utf8"),
    ecKeyPem: readFileSync(ecKey, "utf8"),
    ecCertPem: readFileSync(ecCert, "utf8"),
    rsaKeyPem: readFileSync(rsaKey, "utf8"),
    rsaCertPem: readFileSync(rsaCert, "utf8"),
    untrustedKeyPem: readFileSync(untrustedKey, "utf8"),
    untrustedCertPem: readFileSync(untrustedCert, "utf8"),
  };
}

function startWormhole(args) {
  return new Promise((resolve, reject) => {
    const proc = spawn(WORMHOLE_BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        proc.kill();
        reject(new Error(`wormhole timed out waiting to listen: ${stderr}`));
      }
    }, 10000);

    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    proc.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      const nl = stdout.indexOf("\n");
      if (!settled && nl !== -1) {
        const line = stdout.slice(0, nl).trim();
        if (line.startsWith("listening ")) {
          settled = true;
          clearTimeout(timer);
          const parts = line.split(/\s+/);
          resolve({ proc, host: parts[1], port: Number(parts[2]) });
        } else {
          settled = true;
          clearTimeout(timer);
          proc.kill();
          reject(new Error(`unexpected wormhole stdout: ${line} (stderr: ${stderr})`));
        }
      }
    });
    proc.on("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`wormhole exited early (${code}): ${stderr}`));
      }
    });
  });
}

function stopProc(proc) {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null) {
      resolve();
      return;
    }
    proc.once("exit", () => resolve());
    proc.kill();
    setTimeout(() => {
      try {
        proc.kill("SIGKILL");
      } catch {
        // Already dead.
      }
      resolve();
    }, 3000).unref();
  });
}

// Local dual-protocol (TLS + plain HTTP) test fixture that peeks the first byte:
// 0x16 (TLS ClientHello) -> wraps socket in tls.TLSSocket; otherwise handles plain HTTP/1.1.
function createDualHttpTlsFixture(pki, options = {}) {
  const seenSni = [];
  const seenRequests = [];

  const tlsContexts = {
    ec: tls.createSecureContext({
      key: pki.ecKeyPem,
      cert: pki.ecCertPem + "\n" + pki.caPem,
      minVersion: options.minVersion || "TLSv1.2",
      maxVersion: options.maxVersion || "TLSv1.3",
    }),
    rsa: tls.createSecureContext({
      key: pki.rsaKeyPem,
      cert: pki.rsaCertPem + "\n" + pki.caPem,
      minVersion: options.minVersion || "TLSv1.2",
      maxVersion: options.maxVersion || "TLSv1.3",
    }),
    untrusted: tls.createSecureContext({
      key: pki.untrustedKeyPem,
      cert: pki.untrustedCertPem,
      minVersion: options.minVersion || "TLSv1.2",
      maxVersion: options.maxVersion || "TLSv1.3",
    }),
  };

  const httpServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const reqBody = Buffer.concat(chunks).toString("utf8");
      const isTls = Boolean(req.socket && req.socket.encrypted);
      seenRequests.push({
        method: req.method,
        url: req.url,
        host: req.headers.host || "",
        cookie: req.headers.cookie || "",
        authorization: req.headers.authorization || "",
        isTls,
        body: reqBody,
      });

      if (req.url === "/hello") {
        const payload = JSON.stringify({
          ok: true,
          scheme: isTls ? "https" : "http",
          host: req.headers.host,
          cookie: req.headers.cookie || "",
          secret: "wormhole-v2-e2e-ciphertext-only",
        });
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": Buffer.byteLength(payload),
        });
        res.end(payload);
        return;
      }

      if (req.url === "/plain") {
        const body = "plain-http-over-v2-tunnel";
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "Content-Length": Buffer.byteLength(body),
        });
        res.end(body);
        return;
      }

      if (req.url === "/chunked") {
        res.writeHead(200, {
          "Content-Type": "text/plain; charset=utf-8",
          "Transfer-Encoding": "chunked",
        });
        res.write("chunk-one|");
        setTimeout(() => {
          res.write("chunk-two|");
          res.end("chunk-three");
        }, 15);
        return;
      }

      if (req.url === "/gzip") {
        const gz = zlib.gzipSync(Buffer.from("compressed-gzip-payload-1234567890".repeat(8)));
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "Content-Encoding": "gzip",
          "Content-Length": gz.length,
        });
        res.end(gz);
        return;
      }

      if (req.url === "/deflate") {
        const def = zlib.deflateSync(Buffer.from("compressed-deflate-payload-abcdef".repeat(6)));
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "Content-Encoding": "deflate",
          "Content-Length": def.length,
        });
        res.end(def);
        return;
      }

      if (req.url === "/deflate-raw") {
        const rawDef = zlib.deflateRawSync(Buffer.from("compressed-raw-deflate-payload"));
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "Content-Encoding": "deflate",
          "Content-Length": rawDef.length,
        });
        res.end(rawDef);
        return;
      }

      if (req.url === "/echo" && req.method === "POST") {
        const out = JSON.stringify({ method: req.method, received: reqBody, cookie: req.headers.cookie || "" });
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(out),
        });
        res.end(out);
        return;
      }

      if (req.url === "/no-content") {
        res.writeHead(204, { "X-Empty": "yes" });
        res.end();
        return;
      }

      if (req.url === "/login") {
        res.writeHead(302, {
          Location: "/account/profile",
          "Set-Cookie": [
            "sid=browser_secret_sid_99; Path=/; Secure; HttpOnly",
            "scope_only=acct_val; Path=/account; Domain=fixture.local; Max-Age=3600",
            "other_path=nope; Path=/admin",
          ],
        });
        res.end("redirecting");
        return;
      }

      if (req.url === "/account/profile") {
        const out = JSON.stringify({
          path: req.url,
          cookie: req.headers.cookie || "",
          isTls,
        });
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(out),
        });
        res.end(out);
        return;
      }

      if (req.url === "/http-to-https") {
        res.writeHead(302, {
          Location: "https://fixture.local/account/profile",
          "Set-Cookie": "plain_hop=from_http; Path=/",
        });
        res.end();
        return;
      }

      if (req.url === "/post-307") {
        res.writeHead(307, { Location: "/echo" });
        res.end();
        return;
      }

      if (req.url === "/post-303") {
        res.writeHead(303, { Location: "/hello" });
        res.end();
        return;
      }

      if (req.url === "/loop") {
        res.writeHead(302, { Location: "/loop" });
        res.end();
        return;
      }

      if (req.url === "/bulk") {
        const buf = Buffer.alloc(16384, 0x42);
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": buf.length,
        });
        res.end(buf);
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
    });
  });

  const tlsServer = tls.createServer(
    {
      secureContext: tlsContexts[options.defaultCert || "ec"],
      minVersion: options.minVersion || "TLSv1.2",
      maxVersion: options.maxVersion || "TLSv1.3",
      SNICallback(servername, cb) {
        seenSni.push(servername);
        if (options.useUntrusted) {
          cb(null, tlsContexts.untrusted);
        } else if (servername === "rsa.fixture.local" || options.defaultCert === "rsa") {
          cb(null, tlsContexts.rsa);
        } else {
          cb(null, tlsContexts.ec);
        }
      },
    },
    (tlsSock) => {
      tlsSock.on("error", () => {});
      httpServer.emit("connection", tlsSock);
    },
  );
  tlsServer.on("tlsClientError", () => {});

  const tcpServer = net.createServer((rawSock) => {
    rawSock.once("readable", () => {
      const first = rawSock.read(1);
      if (!first) return;
      rawSock.unshift(first);
      if (first[0] === 0x16) {
        tlsServer.emit("connection", rawSock);
      } else {
        httpServer.emit("connection", rawSock);
      }
    });
    rawSock.on("error", () => {});
  });

  return new Promise((resolve) => {
    tcpServer.listen(0, "127.0.0.1", () => {
      resolve({
        port: tcpServer.address().port,
        seenSni,
        seenRequests,
        close() {
          return new Promise((done) => {
            tcpServer.close(() => done());
          });
        },
      });
    });
  });
}

// =========================================================================
// 1. Unit tests: RFC 7748 X25519
// =========================================================================

test("x25519 matches RFC 7748 section 6.1 test vectors", () => {
  const alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const alicePubExpected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
  const bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const bobPubExpected = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
  const sharedExpected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

  const basepoint = new Uint8Array(32);
  basepoint[0] = 9;

  const alicePub = x25519(alicePriv, basepoint);
  const bobPub = x25519(bobPriv, basepoint);
  assert.equal(bytesToHex(alicePub), alicePubExpected);
  assert.equal(bytesToHex(bobPub), bobPubExpected);

  const sharedA = x25519(alicePriv, bobPub);
  const sharedB = x25519(bobPriv, alicePub);
  assert.equal(bytesToHex(sharedA), sharedExpected);
  assert.equal(bytesToHex(sharedB), sharedExpected);
});

// =========================================================================
// 2. Unit tests: X.509 parsing, SAN/CN hostname matching, and chain verify
// =========================================================================

test("web/x509.js parses certificates, validates ECDSA & RSA chains, hostnames, and failure cases", async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-x509-"));
  try {
    const pki = generateTestPki(tmpDir);
    const ecDer = parsePemCertificates(pki.ecCertPem)[0];
    const rsaDer = parsePemCertificates(pki.rsaCertPem)[0];
    const untrustedDer = parsePemCertificates(pki.untrustedCertPem)[0];

    const ecCert = parseX509Certificate(ecDer);
    assert.equal(ecCert.version, 3);
    assert.equal(ecCert.subjectPublicKeyInfo.keyType, "EC");
    assert.equal(ecCert.subjectPublicKeyInfo.namedCurve, "P-256");

    // Hostname & IP SAN checks
    assert.equal(verifyHostname(ecCert, "fixture.local"), true);
    assert.equal(verifyHostname(ecCert, "FIXTURE.LOCAL."), true);
    assert.equal(verifyHostname(ecCert, "app.fixture.local"), true);
    assert.equal(verifyHostname(ecCert, "a.b.fixture.local"), false);
    assert.equal(verifyHostname(ecCert, "evil.local"), false);
    assert.equal(verifyHostname(ecCert, "127.0.0.1"), true);
    assert.equal(verifyHostname(ecCert, "::1"), true);
    assert.equal(verifyHostname(ecCert, "127.0.0.2"), false);

    // Valid ECDSA chain anchored in CA
    const ecOk = await verifyCertificateChain([ecDer], {
      hostname: "sub.fixture.local",
      trustedCerts: pki.caPem,
    });
    assert.equal(ecOk.ok, true);
    assert.equal(ecOk.trusted, true);

    // Valid RSA chain anchored in CA
    const rsaOk = await verifyCertificateChain([rsaDer], {
      hostname: "rsa.fixture.local",
      trustedCerts: pki.caPem,
    });
    assert.equal(rsaOk.ok, true);
    assert.equal(rsaOk.leaf.subjectPublicKeyInfo.keyType, "RSA");

    // Hostname mismatch
    await assert.rejects(
      verifyCertificateChain([ecDer], { hostname: "wrong.example", trustedCerts: pki.caPem }),
      (err) => err instanceof X509Error && err.code === "HOSTNAME_MISMATCH",
    );

    // Untrusted CA
    await assert.rejects(
      verifyCertificateChain([untrustedDer], { hostname: "fixture.local", trustedCerts: pki.caPem }),
      (err) => err instanceof X509Error && err.code === "CERT_UNTRUSTED",
    );

    // Expired certificate (simulated future clock)
    await assert.rejects(
      verifyCertificateChain([ecDer], {
        hostname: "fixture.local",
        trustedCerts: pki.caPem,
        now: new Date(Date.now() + 365 * 24 * 3600 * 1000),
      }),
      (err) => err instanceof X509Error && err.code === "CERT_EXPIRED",
    );

    // Tampered signature on leaf cert
    const tampered = new Uint8Array(ecDer);
    tampered[tampered.length - 3] ^= 0xff;
    await assert.rejects(
      verifyCertificateChain([tampered], { hostname: "fixture.local", trustedCerts: pki.caPem }),
      (err) => err instanceof X509Error && err.code === "CERT_SIGNATURE_INVALID",
    );

    // Default bundled root CA store loads automatically when trustedCerts is omitted/null
    const defaultBundle = await initDefaultTrustedCerts();
    assert.ok(defaultBundle && defaultBundle.anchors.length >= 100);
    assert.equal(getDefaultTrustedCerts().length, defaultBundle.anchors.length);
    await assert.rejects(
      verifyCertificateChain([ecDer], { hostname: "fixture.local" }),
      (err) =>
        err instanceof X509Error &&
        err.code === "CERT_UNTRUSTED" &&
        /does not terminate at a trusted root CA/.test(err.message),
    );
    await assert.rejects(
      verifyCertificateChain([ecDer], { hostname: "fixture.local", trustedCerts: null }),
      (err) =>
        err instanceof X509Error &&
        err.code === "CERT_UNTRUSTED" &&
        /does not terminate at a trusted root CA/.test(err.message),
    );
    // Explicit empty trustedCerts still fails with "No trusted CA certificates configured"
    await assert.rejects(
      verifyCertificateChain([ecDer], { hostname: "fixture.local", trustedCerts: [] }),
      (err) =>
        err instanceof X509Error &&
        err.code === "CERT_UNTRUSTED" &&
        /No trusted CA certificates configured/.test(err.message),
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =========================================================================
// 3. Unit tests: Browser-side WormholeCookieJar (RFC 6265)
// =========================================================================

test("WormholeCookieJar enforces Domain, Path, Expires/Max-Age, Secure, prefixes, HttpOnly, and storage", () => {
  let now = 1_700_000_000_000;
  const backing = new Map();
  const fakeStorage = {
    getItem: (k) => (backing.has(k) ? backing.get(k) : null),
    setItem: (k, v) => backing.set(k, v),
  };

  assert.equal(canonicalHost("EXAMPLE.COM:443"), "example.com");
  assert.equal(domainMatches("sub.example.com", "example.com"), true);
  assert.equal(domainMatches("notexample.com", "example.com"), false);
  assert.equal(defaultPath("/a/b/c"), "/a/b");
  assert.equal(defaultPath("/top"), "/");
  assert.equal(pathMatches("/app/settings", "/app"), true);
  assert.equal(pathMatches("/apple", "/app"), false);

  const jar = new WormholeCookieJar({ now: () => now, storage: fakeStorage });

  // Host-only vs Domain cookie
  assert.equal(jar.setCookie("https://app.example.com/dir/page", "host_c=1"), true);
  assert.equal(jar.setCookie("https://app.example.com/dir/page", "dom_c=2; Domain=.example.com; Path=/"), true);
  // Reject cross-domain and single-label domain cookies
  assert.equal(jar.setCookie("https://app.example.com/", "bad=x; Domain=other.com"), false);
  assert.equal(jar.setCookie("https://app.example.com/", "tld=x; Domain=com"), false);

  // Path specificity ordering: /dir before /
  assert.equal(jar.getCookieHeader("https://app.example.com/dir/sub"), "host_c=1; dom_c=2");
  // Subdomain receives Domain=example.com cookie, NOT host-only cookie
  assert.equal(jar.getCookieHeader("https://other.example.com/dir/sub"), "dom_c=2");

  // Secure + HttpOnly + __Secure- / __Host- prefixes
  assert.equal(jar.setCookie("https://app.example.com/", "sec=s1; Path=/; Secure; HttpOnly"), true);
  assert.equal(jar.setCookie("http://app.example.com/", "__Secure-bad=1; Secure"), false);
  assert.equal(jar.setCookie("https://app.example.com/", "__Secure-ok=1; Path=/; Secure"), true);
  assert.equal(jar.setCookie("https://app.example.com/", "__Host-bad=1; Domain=app.example.com; Path=/; Secure"), false);
  assert.equal(jar.setCookie("https://app.example.com/", "__Host-ok=1; Path=/; Secure"), true);

  // Secure cookies sent over https, withheld over http
  assert.match(jar.getCookieHeader("https://app.example.com/"), /sec=s1/);
  assert.doesNotMatch(jar.getCookieHeader("http://app.example.com/"), /sec=s1/);
  // HttpOnly hidden when includeHttpOnly: false (for future document.cookie)
  assert.doesNotMatch(jar.getCookieHeader("https://app.example.com/", { includeHttpOnly: false }), /sec=s1/);

  // Max-Age precedence over Expires and expiry pruning
  assert.equal(
    jar.setCookie("https://app.example.com/", "short=live; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Max-Age=10"),
    true,
  );
  assert.match(jar.getCookieHeader("https://app.example.com/"), /short=live/);
  now += 11_000;
  assert.doesNotMatch(jar.getCookieHeader("https://app.example.com/"), /short=live/);

  // Max-Age=0 deletes existing cookie
  assert.equal(jar.setCookie("https://app.example.com/", "dom_c=; Domain=example.com; Path=/; Max-Age=0"), true);
  assert.doesNotMatch(jar.getCookieHeader("https://other.example.com/"), /dom_c=/);

  // Persistence round-trip via browser Storage adapter
  const restored = new WormholeCookieJar({ now: () => now, storage: fakeStorage });
  assert.match(restored.getCookieHeader("https://app.example.com/"), /__Host-ok=1/);
});

// =========================================================================
// 4. End-to-End tests: Live compiled Wormhole binary + v2 tunnel + TLS + HTTP + CookieJar
// =========================================================================

test("End-to-end TLS 1.3, TLS 1.2, plain HTTP, chunked, gzip/deflate, redirects, browser cookie jar, and 1008 byte-limit over live Wormhole v2 tunnel", async () => {
  assert.equal(
    existsSync(WORMHOLE_BIN),
    true,
    `Expected compiled Wormhole binary at ${WORMHOLE_BIN} (run make -C server/src/http first)`,
  );

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-v2-e2e-"));
  const dbPath = path.join(tmpDir, "wormhole.sqlite");
  const pki = generateTestPki(tmpDir);

  const fixtureMain = await createDualHttpTlsFixture(pki, { minVersion: "TLSv1.2", maxVersion: "TLSv1.3" });
  const fixtureTls12 = await createDualHttpTlsFixture(pki, { minVersion: "TLSv1.2", maxVersion: "TLSv1.2" });
  const fixtureUntrusted = await createDualHttpTlsFixture(pki, { useUntrusted: true });

  const serverMain = await startWormhole([
    "--listen",
    "127.0.0.1:0",
    "--public-origin",
    "http://127.0.0.1:0",
    "--db",
    dbPath,
    "--web",
    WEB_DIR,
    "--allow",
    "https://fixture.local/page",
    "--allow",
    "https://rsa.fixture.local/page",
    "--allow",
    "https://sub.fixture.local/page",
    "--allow",
    "http://fixture.local/page",
    "--allow",
    "http://fixture.local/plain",
    "--session",
    "v2main,u_main,emb_main,500000",
    "--session",
    "v2tiny,u_tiny,emb_tiny,3200",
    "--fixture-upstream",
    `http://127.0.0.1:${fixtureMain.port}`,
  ]);

  const serverTls12 = await startWormhole([
    "--listen",
    "127.0.0.1:0",
    "--public-origin",
    "http://127.0.0.1:0",
    "--db",
    path.join(tmpDir, "tls12.sqlite"),
    "--web",
    WEB_DIR,
    "--allow",
    "https://fixture.local/page",
    "--allow",
    "https://rsa.fixture.local/page",
    "--session",
    "v2tls12,u_12,emb_12,500000",
    "--fixture-upstream",
    `http://127.0.0.1:${fixtureTls12.port}`,
  ]);

  const serverUntrusted = await startWormhole([
    "--listen",
    "127.0.0.1:0",
    "--public-origin",
    "http://127.0.0.1:0",
    "--db",
    path.join(tmpDir, "untrusted.sqlite"),
    "--web",
    WEB_DIR,
    "--allow",
    "https://fixture.local/page",
    "--session",
    "v2untrusted,u_ut,emb_ut,500000",
    "--fixture-upstream",
    `http://127.0.0.1:${fixtureUntrusted.port}`,
  ]);

  try {
    const proxyBaseMain = `http://${serverMain.host}:${serverMain.port}`;
    const transportMain = new WormholeTransport({
      proxyBase: proxyBaseMain,
      token: "v2main",
      mode: "v2",
    });
    const jar = new WormholeCookieJar();
    const client = new WormholeHttpClient({
      transport: transportMain,
      cookieJar: jar,
      trustedCerts: pki.caPem,
    });

    // (A) HTTPS over TLS 1.3 (ECDSA P-256 leaf signed by CA) + SNI check
    const rHello = await client.fetch("https://fixture.local/hello");
    assert.equal(rHello.status, 200);
    assert.equal(rHello.ok, true);
    assert.equal(rHello.tls.version, "TLSv1.3");
    assert.equal(rHello.json().secret, "wormhole-v2-e2e-ciphertext-only");
    assert.equal(rHello.json().scheme, "https");
    assert.ok(fixtureMain.seenSni.includes("fixture.local"));
    assert.equal(transportMain.activeStreamCount, 1);

    // (B) HTTPS over TLS 1.3 with RSA-2048 leaf cert (RSA-PSS CertificateVerify)
    const rRsa13 = await client.fetch("https://rsa.fixture.local/hello");
    assert.equal(rRsa13.status, 200);
    assert.equal(rRsa13.tls.version, "TLSv1.3");
    assert.equal(rRsa13.tls.peerCertificate.subjectPublicKeyInfo.keyType, "RSA");
    assert.ok(fixtureMain.seenSni.includes("rsa.fixture.local"));

    // (C) HTTPS over TLS 1.2 (both ECDSA P-256 and RSA-2048 certs)
    const transport12 = new WormholeTransport({
      proxyBase: `http://${serverTls12.host}:${serverTls12.port}`,
      token: "v2tls12",
      mode: "v2",
    });
    const client12 = new WormholeHttpClient({
      transport: transport12,
      trustedCerts: pki.caPem,
    });
    const rEc12 = await client12.fetch("https://fixture.local/hello");
    assert.equal(rEc12.status, 200);
    assert.equal(rEc12.tls.version, "TLSv1.2");
    assert.equal(rEc12.json().secret, "wormhole-v2-e2e-ciphertext-only");

    const rRsa12 = await client12.fetch("https://rsa.fixture.local/hello");
    assert.equal(rRsa12.status, 200);
    assert.equal(rRsa12.tls.version, "TLSv1.2");
    assert.equal(rRsa12.tls.peerCertificate.subjectPublicKeyInfo.keyType, "RSA");

    // (D) Plain HTTP (non-TLS) directly over WormholeTunnelStream
    const rPlain = await client.fetch("http://fixture.local/plain");
    assert.equal(rPlain.status, 200);
    assert.equal(rPlain.tls, null);
    assert.equal(rPlain.text(), "plain-http-over-v2-tunnel");

    // (E) Chunked transfer encoding, gzip, zlib deflate, raw deflate, POST, HEAD, 204
    const rChunked = await client.fetch("https://fixture.local/chunked");
    assert.equal(rChunked.status, 200);
    assert.equal(rChunked.text(), "chunk-one|chunk-two|chunk-three");

    const rGzip = await client.fetch("https://fixture.local/gzip");
    assert.equal(rGzip.status, 200);
    assert.equal(rGzip.text(), "compressed-gzip-payload-1234567890".repeat(8));
    assert.ok(rGzip.rawBody.byteLength < rGzip.body.byteLength);

    const rDeflate = await client.fetch("https://fixture.local/deflate");
    assert.equal(rDeflate.status, 200);
    assert.equal(rDeflate.text(), "compressed-deflate-payload-abcdef".repeat(6));

    const rDeflateRaw = await client.fetch("https://fixture.local/deflate-raw");
    assert.equal(rDeflateRaw.status, 200);
    assert.equal(rDeflateRaw.text(), "compressed-raw-deflate-payload");

    const rPost = await client.fetch("https://fixture.local/echo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hello: "v2" }),
    });
    assert.equal(rPost.status, 200);
    assert.equal(rPost.json().received, JSON.stringify({ hello: "v2" }));

    const rHead = await client.fetch("https://fixture.local/hello", { method: "HEAD" });
    assert.equal(rHead.status, 200);
    assert.equal(rHead.body.byteLength, 0);

    const r204 = await client.fetch("https://fixture.local/no-content");
    assert.equal(r204.status, 204);
    assert.equal(r204.headers.get("x-empty"), "yes");
    assert.equal(r204.body.byteLength, 0);

    // (F) Browser-side cookie jar + 302 redirect round-trip (target cookies stay in browser)
    const rLogin = await client.fetch("https://fixture.local/login");
    assert.equal(rLogin.status, 200);
    assert.equal(rLogin.redirected, true);
    assert.equal(rLogin.url, "https://fixture.local/account/profile");
    const prof = rLogin.json();
    // /account/profile receives both Path=/account (longer path first!) and Path=/ cookies, NOT Path=/admin.
    assert.equal(prof.cookie, "scope_only=acct_val; sid=browser_secret_sid_99");

    // Verify Secure cookie (sid) is NOT sent over http:// while non-secure cookie is sent over http->https redirect.
    const rUpgrade = await client.fetch("http://fixture.local/http-to-https");
    assert.equal(rUpgrade.status, 200);
    assert.equal(rUpgrade.url, "https://fixture.local/account/profile");
    assert.match(rUpgrade.json().cookie, /plain_hop=from_http/);
    assert.match(rUpgrade.json().cookie, /sid=browser_secret_sid_99/);
    const httpHopReq = fixtureMain.seenRequests.find((r) => r.url === "/http-to-https" && !r.isTls);
    assert.ok(httpHopReq);
    assert.doesNotMatch(httpHopReq.cookie, /sid=browser_secret_sid_99/);

    // Subdomain receives Domain=fixture.local cookie on /account, NOT host-only sid cookie.
    const rSub = await client.fetch("https://sub.fixture.local/account/profile");
    assert.equal(rSub.status, 200);
    assert.equal(rSub.json().cookie, "scope_only=acct_val");

    // Verify Wormhole's server-side SQLite cookies table stored ZERO cookies for v2 requests.
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db.prepare("SELECT COUNT(*) AS cnt FROM cookies WHERE user_id = ?").get("u_main");
      assert.equal(row.cnt, 0, "v2 target cookies must stay in the visitor browser, not Wormhole's server DB");
    } finally {
      db.close();
    }

    // Manual redirect mode returns 302 directly without following
    const rManual = await client.fetch("https://fixture.local/login", { redirect: "manual" });
    assert.equal(rManual.status, 302);
    assert.equal(rManual.headers.get("location"), "/account/profile");

    // 307 preserves POST + body; 303 downgrades POST -> GET
    const r307 = await client.fetch("https://fixture.local/post-307", {
      method: "POST",
      body: "keep-my-post-body",
    });
    assert.equal(r307.status, 200);
    assert.equal(r307.json().method, "POST");
    assert.equal(r307.json().received, "keep-my-post-body");

    const r303 = await client.fetch("https://fixture.local/post-303", {
      method: "POST",
      body: "drop-me",
    });
    assert.equal(r303.status, 200);
    assert.equal(r303.url, "https://fixture.local/hello");

    // Redirect loop hits maxRedirects
    await assert.rejects(
      client.fetch("https://fixture.local/loop", { maxRedirects: 2 }),
      (err) => err instanceof WormholeHttpError && err.code === "TOO_MANY_REDIRECTS",
    );

    // (G) Encoded target tunnel (/t/<token>/e/<base64url>) + direct connectTls()
    const encodedTransport = new WormholeTransport({
      proxyBase: proxyBaseMain,
      token: "v2main",
      mode: "v2",
      encodeTarget: true,
    });
    const directTls = await connectTls(encodedTransport, {
      host: "fixture.local",
      port: 443,
      trustedCerts: pki.caPem,
    });
    assert.equal(directTls.version, "TLSv1.3");
    await directTls.send("GET /hello HTTP/1.1\r\nHost: fixture.local\r\nConnection: close\r\n\r\n");
    const rawChunks = [];
    for await (const c of directTls) rawChunks.push(c);
    await directTls.close();
    const rawText = Buffer.concat(rawChunks).toString("utf8");
    assert.match(rawText, /wormhole-v2-e2e-ciphertext-only/);
    assert.equal(encodedTransport.activeStreamCount, 0);

    // (H) Negative TLS verification over real tunnel: untrusted cert & hostname mismatch
    const transportUntrusted = new WormholeTransport({
      proxyBase: `http://${serverUntrusted.host}:${serverUntrusted.port}`,
      token: "v2untrusted",
      mode: "v2",
    });
    const clientUntrusted = new WormholeHttpClient({
      transport: transportUntrusted,
      trustedCerts: pki.caPem,
    });
    await assert.rejects(
      clientUntrusted.fetch("https://fixture.local/hello"),
      (err) => err instanceof WormholeTlsError && err.code === "CERT_UNTRUSTED",
    );
    assert.equal(transportUntrusted.activeStreamCount, 0);

    // Hostname mismatch: connecting with servername override "wrong.example" against fixture.local cert.
    // Warm HTTP/2 and keep-alive tunnels stay open. The failed handshake must not add another.
    const openBeforeMismatch = transportMain.activeStreamCount;
    await assert.rejects(
      client.fetch("https://fixture.local/hello", {
        tlsOptions: { servername: "wrong.example" },
      }),
      (err) => err instanceof WormholeTlsError && err.code === "HOSTNAME_MISMATCH",
    );
    assert.equal(transportMain.activeStreamCount, openBeforeMismatch);

    // (I) 1008 Byte-Limit close: tiny-budget session requesting 16 KiB HTTPS body closes cleanly with WormholeByteLimitError
    const transportTiny = new WormholeTransport({
      proxyBase: proxyBaseMain,
      token: "v2tiny",
      mode: "v2",
    });
    const clientTiny = new WormholeHttpClient({
      transport: transportTiny,
      trustedCerts: pki.caPem,
    });
    await assert.rejects(
      clientTiny.fetch("https://fixture.local/bulk"),
      (err) =>
        err instanceof WormholeByteLimitError &&
        err.code === "BYTE_LIMIT" &&
        err.closeCode === 1008 &&
        err.byteLimitExceeded === true,
    );
    assert.equal(transportTiny.activeStreamCount, 0);

    // (J) Verify Wormhole's v1 /p/* and static /tls.js routes remain intact alongside v2
    const v1Resp = await fetch(`${proxyBaseMain}/p/v2main/http://fixture.local/plain`);
    assert.equal(v1Resp.status, 200);
    assert.equal(await v1Resp.text(), "plain-http-over-v2-tunnel");

    const staticTls = await fetch(`${proxyBaseMain}/tls.js`);
    assert.equal(staticTls.status, 200);
    assert.match(await staticTls.text(), /class WormholeTlsStream/);
  } finally {
    await Promise.all([
      stopProc(serverMain.proc),
      stopProc(serverTls12.proc),
      stopProc(serverUntrusted.proc),
      fixtureMain.close(),
      fixtureTls12.close(),
      fixtureUntrusted.close(),
    ]);
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("WormholeHttpClient sends Content-Length: 0 on empty-body POST, PUT, and PATCH", async () => {
  for (const method of ["POST", "PUT", "PATCH"]) {
    let sentRaw = "";
    let readDone = false;
    const responseBytes = Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    const client = new WormholeHttpClient({
      transport: {
        async openStream() {
          return {
            async send(chunk) {
              sentRaw += Buffer.from(chunk).toString("latin1");
            },
            async read() {
              if (readDone) return null;
              readDone = true;
              return new Uint8Array(responseBytes);
            },
            async close() {},
          };
        },
      },
    });
    const resp = await client.fetch("http://www.google.com/recaptcha/api2/reload?k=abc", {
      method,
      headers: { "X-Same-Domain": "1" },
    });
    assert.equal(resp.status, 200);
    assert.match(sentRaw, /\r\nContent-Length: 0\r\n/i, `${method} must include Content-Length: 0`);
    assert.match(sentRaw, /\r\nX-Same-Domain: 1\r\n/i);
  }
});

test("WASM AES-GCM matches Node crypto for AES-128 and AES-256", () => {
  function check(keyLen, ptLen, aadLen) {
    const key = crypto.randomBytes(keyLen);
    const nonce = crypto.randomBytes(12);
    const pt = crypto.randomBytes(ptLen);
    const aad = crypto.randomBytes(aadLen);
    const algo = keyLen === 16 ? "aes-128-gcm" : "aes-256-gcm";
    const cipher = crypto.createCipheriv(algo, key, nonce);
    if (aadLen > 0) cipher.setAAD(aad);
    const expected = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]);
    const ctx = wasmAesGcmOpen(key);
    assert.ok(ctx > 0);
    const out = wasmAesGcmEncrypt(ctx, nonce, aad, pt);
    assert.equal(Buffer.from(out).toString("hex"), expected.toString("hex"));
    const back = wasmAesGcmDecrypt(ctx, nonce, aad, out);
    assert.equal(Buffer.from(back).toString("hex"), Buffer.from(pt).toString("hex"));
    const bad = new Uint8Array(out);
    bad[bad.length - 1] ^= 1;
    assert.equal(wasmAesGcmDecrypt(ctx, nonce, aad, bad), null);
    wasmAesGcmClose(ctx);
  }
  check(16, 0, 0);
  check(16, 1000, 5);
  check(16, 20000, 13);
  check(32, 64, 0);
});

test("HTTPS fetches to one origin share a single HTTP/2 connection", async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-h2-"));
  const pki = generateTestPki(tmpDir);
  let sessions = 0;
  const server = http2.createSecureServer(
    { key: pki.ecKeyPem, cert: pki.ecCertPem, allowHTTP1: true },
    (req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "set-cookie": "sid=abc; Path=/" });
      res.end(req.url || "/");
    },
  );
  server.on("session", () => {
    sessions += 1;
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;

  function openStream() {
    return new Promise((resolve, reject) => {
      const socket = net.connect(port, "127.0.0.1");
      const queue = [];
      const waiters = [];
      let closed = false;
      socket.on("data", (buf) => {
        const copy = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).slice();
        if (waiters.length > 0) waiters.shift()(copy);
        else queue.push(copy);
      });
      socket.on("error", (err) => {
        if (!closed) reject(err);
      });
      socket.on("close", () => {
        closed = true;
        while (waiters.length > 0) waiters.shift()(null);
      });
      socket.once("connect", () => {
        const stream = {
          get state() {
            return closed || socket.destroyed ? "closed" : "open";
          },
          bytesSent: 0,
          bytesReceived: 0,
          ready: Promise.resolve(),
          send(data) {
            const bytes = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
            stream.bytesSent += bytes.length;
            socket.write(bytes);
            return bytes.length;
          },
          read() {
            if (queue.length > 0) return Promise.resolve(queue.shift());
            if (closed) return Promise.resolve(null);
            return new Promise((res) => waiters.push(res));
          },
          close() {
            closed = true;
            socket.end();
          },
        };
        resolve(stream);
      });
    });
  }

  const client = new WormholeHttpClient({
    transport: { openStream() { return openStream(); } },
    trustedCerts: pki.caPem,
    rejectUnauthorized: true,
  });
  try {
    const paths = ["/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h"];
    const responses = await Promise.all(
      paths.map((p) => client.fetch(`https://fixture.local:${port}${p}`)),
    );
    assert.equal(sessions, 1);
    for (let i = 0; i < paths.length; i += 1) {
      assert.equal(responses[i].status, 200);
      assert.equal(responses[i].text(), paths[i]);
      assert.equal(responses[i].tls.alpnProtocol, "h2");
    }
    const again = await client.fetch(`https://fixture.local:${port}/again`);
    assert.equal(again.text(), "/again");
    assert.equal(sessions, 1);
    const streamed = await client.fetch(`https://fixture.local:${port}/streamed`, { stream: true });
    assert.equal(streamed.streamed, true);
    assert.equal(streamed.status, 200);
    const reader = streamed.body.getReader();
    const parts = [];
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      parts.push(next.value);
    }
    const streamedText = new TextDecoder().decode(
      parts.length === 1 ? parts[0] : Buffer.concat(parts.map((p) => Buffer.from(p))),
    );
    assert.equal(streamedText, "/streamed");
    assert.equal(sessions, 1);
  } finally {
    await client.close();
    await new Promise((resolve) => server.close(resolve));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

function isGreaseValue(v) {
  return (v & 0x0f0f) === 0x0a0a && ((v >> 8) & 0xf0) === (v & 0xf0);
}

function parseClientHelloRecord(recordBytes) {
  assert.equal(recordBytes[0], 22, "expected TLS Handshake record");
  const recLen = (recordBytes[3] << 8) | recordBytes[4];
  const hs = recordBytes.subarray(5, 5 + recLen);
  assert.equal(hs[0], 1, "expected ClientHello handshake type");
  const hsLen = (hs[1] << 16) | (hs[2] << 8) | hs[3];
  assert.equal(hs.byteLength, 4 + hsLen);
  let pos = 4;
  const legacyVersion = (hs[pos] << 8) | hs[pos + 1];
  pos += 2 + 32; // legacy_version + random
  const sidLen = hs[pos++];
  pos += sidLen;
  const suitesLen = (hs[pos] << 8) | hs[pos + 1];
  pos += 2;
  const cipherSuites = [];
  for (let i = 0; i < suitesLen; i += 2) {
    cipherSuites.push((hs[pos + i] << 8) | hs[pos + i + 1]);
  }
  pos += suitesLen;
  const compLen = hs[pos++];
  pos += compLen;
  const extsLen = (hs[pos] << 8) | hs[pos + 1];
  pos += 2;
  const extsEnd = pos + extsLen;
  const extensions = [];
  while (pos < extsEnd) {
    const type = (hs[pos] << 8) | hs[pos + 1];
    const len = (hs[pos + 2] << 8) | hs[pos + 3];
    pos += 4;
    extensions.push({ type, data: hs.subarray(pos, pos + len) });
    pos += len;
  }
  assert.equal(pos, hs.byteLength);
  return { hsLen: hs.byteLength, legacyVersion, cipherSuites, extensions };
}

test("WormholeTlsStream sends Chrome-style TLS 1.3 ClientHello (GREASE, extensions, 512B padding) and supports resumption", async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-tls-fp-"));
  const pki = generateTestPki(tmpDir);
  const capturedClientHellos = [];

  const tlsServer = tls.createServer(
    {
      key: pki.ecKeyPem,
      cert: pki.ecCertPem + "\n" + pki.caPem,
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.3",
      ALPNProtocols: ["h2", "http/1.1"],
    },
    (tlsSock) => {
      tlsSock.on("error", () => {});
      tlsSock.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    },
  );
  const tcpServer = net.createServer((sock) => {
    sock.once("data", (firstChunk) => {
      capturedClientHellos.push(new Uint8Array(firstChunk));
      sock.pause();
      sock.unshift(firstChunk);
      tlsServer.emit("connection", sock);
    });
    sock.on("error", () => {});
  });
  await new Promise((resolve) => tcpServer.listen(0, "127.0.0.1", resolve));
  const port = tcpServer.address().port;

  function openRawStream() {
    return new Promise((resolve, reject) => {
      const sock = net.connect(port, "127.0.0.1");
      const queue = [];
      const waiters = [];
      let closed = false;
      sock.on("data", (buf) => {
        const copy = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).slice();
        if (waiters.length > 0) waiters.shift()(copy);
        else queue.push(copy);
      });
      sock.on("error", (err) => {
        if (!closed) reject(err);
      });
      sock.on("close", () => {
        closed = true;
        while (waiters.length > 0) waiters.shift()(null);
      });
      sock.once("connect", () => {
        resolve({
          get state() {
            return closed || sock.destroyed ? "closed" : "open";
          },
          host: "fixture.local",
          port,
          bytesSent: 0,
          bytesReceived: 0,
          ready: Promise.resolve(),
          send(data) {
            const bytes = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
            sock.write(bytes);
            return bytes.length;
          },
          read() {
            if (queue.length > 0) return Promise.resolve(queue.shift());
            if (closed) return Promise.resolve(null);
            return new Promise((res) => waiters.push(res));
          },
          close() {
            closed = true;
            sock.end();
          },
        });
      });
    });
  }

  try {
    const transport = { openStream: openRawStream };
    const sessionCache = new Map();
    const s1 = await connectTls(transport, {
      host: "fixture.local",
      port,
      trustedCerts: pki.caPem,
      alpnProtocols: ["h2", "http/1.1"],
      sessionCache,
    });
    assert.equal(s1.version, "TLSv1.3");
    assert.equal(s1.alpnProtocol, "h2");
    for await (const _chunk of s1) {
      // Drain response + NewSessionTicket post-handshake messages
    }
    await s1.close();

    // Inspect initial ClientHello
    assert.equal(capturedClientHellos.length, 1);
    const ch1 = parseClientHelloRecord(capturedClientHellos[0]);
    assert.equal(ch1.hsLen, 512, "ClientHello handshake message should be padded to 512 bytes");
    assert.equal(isGreaseValue(ch1.cipherSuites[0]), true, "leading cipher suite should be GREASE");
    assert.ok(ch1.cipherSuites.includes(0x1301));
    assert.ok(ch1.cipherSuites.includes(0x1302));

    const extTypes = ch1.extensions.map((e) => e.type);
    assert.equal(isGreaseValue(extTypes[0]), true, "first extension should be GREASE");
    assert.equal(ch1.extensions[0].data.byteLength, 0);

    for (const requiredExt of [0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0015, 0x0017, 0x0023, 0x002b, 0x002d, 0x0033, 0xff01]) {
      assert.ok(extTypes.includes(requiredExt), `missing extension 0x${requiredExt.toString(16)}`);
    }

    const greaseExts = ch1.extensions.filter((e) => isGreaseValue(e.type));
    assert.equal(greaseExts.length, 2, "expected 2 distinct GREASE extensions");
    assert.notEqual(greaseExts[0].type, greaseExts[1].type);
    assert.deepEqual(Array.from(greaseExts[1].data), [0]);

    const sgExt = ch1.extensions.find((e) => e.type === 0x000a);
    const firstGroup = (sgExt.data[2] << 8) | sgExt.data[3];
    assert.equal(isGreaseValue(firstGroup), true, "supported_groups should start with GREASE");

    const ksExt = ch1.extensions.find((e) => e.type === 0x0033);
    const firstKsGroup = (ksExt.data[2] << 8) | ksExt.data[3];
    const firstKsLen = (ksExt.data[4] << 8) | ksExt.data[5];
    assert.equal(firstKsGroup, firstGroup, "key_share GREASE group should match supported_groups");
    assert.equal(firstKsLen, 1);

    const svExt = ch1.extensions.find((e) => e.type === 0x002b);
    const firstSv = (svExt.data[1] << 8) | svExt.data[2];
    assert.equal(isGreaseValue(firstSv), true, "supported_versions should start with GREASE");

    // Second connection should offer PSK if NewSessionTicket arrived, with pre_shared_key last
    const s2 = await connectTls(transport, {
      host: "fixture.local",
      port,
      trustedCerts: pki.caPem,
      alpnProtocols: ["h2", "http/1.1"],
      sessionCache,
    });
    assert.equal(s2.version, "TLSv1.3");
    for await (const _chunk of s2) {
      // Drain
    }
    await s2.close();
    const ch2 = parseClientHelloRecord(capturedClientHellos[1]);
    assert.ok(ch2.hsLen >= 512);
    const pskIdx = ch2.extensions.findIndex((e) => e.type === 0x0029);
    if (pskIdx !== -1) {
      assert.equal(pskIdx, ch2.extensions.length - 1, "pre_shared_key must be the last extension");
    }
  } finally {
    await new Promise((resolve) => tcpServer.close(resolve));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("WormholeH2Session emits Chrome SETTINGS, WINDOW_UPDATE, and :method,:authority,:scheme,:path pseudo-header order", async () => {
  const sentChunks = [];
  let readClosed = false;
  const readWaiters = [];
  const io = {
    send(bytes) {
      sentChunks.push(new Uint8Array(bytes));
    },
    read() {
      if (readClosed) return Promise.resolve(null);
      return new Promise((resolve) => readWaiters.push(resolve));
    },
    close() {
      readClosed = true;
      while (readWaiters.length > 0) readWaiters.shift()(null);
    },
  };

  const session = new WormholeH2Session(io, { authority: "accounts.google.com" });
  const reqPromise = session.request({
    method: "GET",
    scheme: "https",
    authority: "accounts.google.com",
    path: "/v3/signin/identifier",
    headers: [["accept", "text/html"]],
  });
  reqPromise.catch(() => {});
  await new Promise((r) => queueMicrotask(r));

  const wire = Buffer.concat(sentChunks.map((c) => Buffer.from(c)));
  const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  assert.equal(wire.subarray(0, preface.length).toString("latin1"), preface);

  let pos = preface.length;
  const frames = [];
  while (pos + 9 <= wire.length) {
    const len = (wire[pos] << 16) | (wire[pos + 1] << 8) | wire[pos + 2];
    const type = wire[pos + 3];
    const flags = wire[pos + 4];
    const streamId = wire.readUInt32BE(pos + 5) & 0x7fffffff;
    const payload = wire.subarray(pos + 9, pos + 9 + len);
    frames.push({ type, flags, streamId, payload });
    pos += 9 + len;
  }

  // Frame 0: Chrome SETTINGS
  assert.equal(frames[0].type, 4);
  assert.equal(frames[0].streamId, 0);
  const settings = [];
  for (let i = 0; i < frames[0].payload.length; i += 6) {
    settings.push([frames[0].payload.readUInt16BE(i), frames[0].payload.readUInt32BE(i + 2)]);
  }
  assert.deepEqual(settings, [
    [1, 65536],
    [2, 0],
    [4, 6291456],
    [6, 262144],
  ]);

  // Frame 1: Chrome connection WINDOW_UPDATE (15663105)
  assert.equal(frames[1].type, 8);
  assert.equal(frames[1].streamId, 0);
  assert.equal(frames[1].payload.readUInt32BE(0) & 0x7fffffff, 15663105);

  // Frame 2: HEADERS with Chrome pseudo-header order (:method, :authority, :scheme, :path)
  assert.equal(frames[2].type, 1);
  assert.equal(frames[2].streamId, 1);
  const headerBlock = frames[2].payload;
  // First 4 pseudo-headers:
  // :method GET -> static index 2 (0x82)
  // :authority accounts.google.com -> literal incremental name idx 1 (0x41)
  // :scheme https -> static index 7 (0x87)
  // :path /v3/signin/identifier -> literal incremental name idx 4 (0x44)
  assert.equal(headerBlock[0], 0x82, "first pseudo-header must be :method GET (0x82)");
  assert.equal(headerBlock[1], 0x41, "second pseudo-header must be :authority (0x41)");
  const authLen = headerBlock[2] & 0x7f;
  const schemePos = 3 + authLen;
  assert.equal(headerBlock[schemePos], 0x87, "third pseudo-header must be :scheme https (0x87)");
  assert.equal(headerBlock[schemePos + 1], 0x44, "fourth pseudo-header must be :path (0x44)");

  session.close();
});

test("WormholeHttpClient handles HTTP/2 103 Early Hints before 200 response", async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-h2-103-"));
  const pki = generateTestPki(tmpDir);
  const server = http2.createSecureServer(
    { key: pki.ecKeyPem, cert: pki.ecCertPem },
    (req, res) => {
      if (typeof res.writeEarlyHints === "function") {
        res.writeEarlyHints({ link: "</style.css>; rel=preload; as=style" });
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("final-after-103");
    },
  );
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;

  const client = new WormholeHttpClient({
    transport: {
      openStream() {
        return new Promise((resolve, reject) => {
          const sock = net.connect(port, "127.0.0.1");
          const q = [];
          const w = [];
          let closed = false;
          sock.on("data", (b) => {
            const c = new Uint8Array(b.buffer, b.byteOffset, b.byteLength).slice();
            if (w.length) w.shift()(c);
            else q.push(c);
          });
          sock.on("error", (err) => { if (!closed) reject(err); });
          sock.on("close", () => { closed = true; while (w.length) w.shift()(null); });
          sock.once("connect", () => resolve({
            get state() { return closed || sock.destroyed ? "closed" : "open"; },
            bytesSent: 0,
            bytesReceived: 0,
            ready: Promise.resolve(),
            send(d) { sock.write(Buffer.from(d.buffer, d.byteOffset, d.byteLength)); return d.byteLength; },
            read() { return q.length ? Promise.resolve(q.shift()) : closed ? Promise.resolve(null) : new Promise((r) => w.push(r)); },
            close() { closed = true; sock.end(); },
          }));
        });
      },
    },
    trustedCerts: pki.caPem,
    rejectUnauthorized: true,
  });

  try {
    const res = await client.fetch(`https://fixture.local:${port}/hints`);
    assert.equal(res.status, 200);
    assert.equal(res.text(), "final-after-103");
  } finally {
    await client.close();
    await new Promise((resolve) => server.close(resolve));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
