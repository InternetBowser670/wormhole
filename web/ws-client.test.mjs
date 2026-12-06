import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

import { WormholeCookieJar } from "./cookie-jar.js";
import { WormholeTransport } from "./tunnel.js";
import {
  connectWebSocket,
  encodeWebSocketFrame,
  parseWebSocketUrl,
  validateWebSocketProtocols,
  WebSocketFrameDecoder,
  WormholeWebSocket,
} from "./ws-client.js";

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

function generatePki(tmpDir) {
  const caKey = path.join(tmpDir, "ca.key");
  const caCert = path.join(tmpDir, "ca.crt");
  execFileSync(
    "openssl",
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
      "/CN=Wormhole WS Test CA",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
    ],
    { cwd: tmpDir, stdio: "pipe" },
  );

  const leafKey = path.join(tmpDir, "leaf.key");
  const leafCsr = path.join(tmpDir, "leaf.csr");
  const leafCert = path.join(tmpDir, "leaf.crt");
  const leafExt = path.join(tmpDir, "leaf.ext");
  writeFileSync(
    leafExt,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=DNS:fixture.local,DNS:*.fixture.local",
    ].join("\n"),
  );
  execFileSync(
    "openssl",
    [
      "req",
      "-new",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      leafKey,
      "-out",
      leafCsr,
      "-subj",
      "/CN=fixture.local",
    ],
    { cwd: tmpDir, stdio: "pipe" },
  );
  execFileSync(
    "openssl",
    [
      "x509",
      "-req",
      "-in",
      leafCsr,
      "-CA",
      caCert,
      "-CAkey",
      caKey,
      "-CAcreateserial",
      "-out",
      leafCert,
      "-days",
      "5",
      "-extfile",
      leafExt,
    ],
    { cwd: tmpDir, stdio: "pipe" },
  );

  return {
    caPem: readFileSync(caCert, "utf8"),
    keyPem: readFileSync(leafKey, "utf8"),
    certPem: readFileSync(leafCert, "utf8"),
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
        reject(new Error(`wormhole timed out: ${stderr}`));
      }
    }, 10000);
    proc.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    proc.stdout.on("data", (d) => {
      stdout += d.toString("utf8");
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
          reject(new Error(`unexpected stdout: ${line} (${stderr})`));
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
        // Already exited.
      }
      resolve();
    }, 3000).unref();
  });
}

function encodeServerWsFrame(opcode, payload = Buffer.alloc(0), fin = true) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

// Dual TLS/TCP RFC 6455 WebSocket fixture server for end-to-end testing.
function createDualWsFixture(pki) {
  const seenUpgrades = [];
  const seenPongs = [];
  const seenCloses = [];
  const secureContext = tls.createSecureContext({
    key: pki.keyPem,
    cert: pki.certPem + "\n" + pki.caPem,
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.3",
  });

  const httpServer = http.createServer((_req, res) => {
    res.writeHead(426, { "Content-Type": "text/plain" });
    res.end("upgrade required");
  });

  httpServer.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    const url = req.url || "/";
    seenUpgrades.push({
      url,
      host: req.headers.host || "",
      origin: req.headers.origin || "",
      cookie: req.headers.cookie || "",
      userAgent: req.headers["user-agent"] || "",
      protocol: req.headers["sec-websocket-protocol"] || "",
      isTls: Boolean(socket.encrypted),
      sni: socket.servername || "",
      alpn: socket.alpnProtocol || "",
    });

    if (url === "/forbidden") {
      socket.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    if (url === "/bad-proto") {
      const accept = createHash("sha1")
        .update(String(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n` +
          "Sec-WebSocket-Protocol: evil-proto\r\n\r\n",
      );
      return;
    }

    const accept = createHash("sha1")
      .update(String(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    const offered = String(req.headers["sec-websocket-protocol"] || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const headers = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
      "Set-Cookie: ws_http=secret_ws_cookie; Path=/; HttpOnly; Secure",
      "Set-Cookie: ws_js=visible_ws_cookie; Path=/",
    ];
    if (offered.length > 0) {
      headers.push(`Sec-WebSocket-Protocol: ${offered[0]}`);
    }
    headers.push("", "");

    if (url === "/early-frame") {
      // Send 101 + first WebSocket frame in the exact same packet.
      const early = encodeServerWsFrame(0x1, Buffer.from("early-hello", "utf8"), true);
      socket.write(Buffer.concat([Buffer.from(headers.join("\r\n"), "latin1"), early]));
    } else {
      socket.write(headers.join("\r\n"));
    }

    if (url === "/ping-me") {
      socket.write(encodeServerWsFrame(0x9, Buffer.from("hb-1", "utf8"), true));
    }

    if (url === "/fragmented") {
      socket.write(encodeServerWsFrame(0x1, Buffer.from("hello ", "utf8"), false));
      socket.write(encodeServerWsFrame(0x9, Buffer.from("mid-ping", "utf8"), true));
      socket.write(encodeServerWsFrame(0x0, Buffer.from("fragmented", "utf8"), true));
    }

    if (url === "/masked-from-server") {
      const bad = Buffer.from([0x81, 0x82, 1, 2, 3, 4, 0x61 ^ 1, 0x62 ^ 2]);
      socket.write(bad);
    }

    if (url === "/flood") {
      const chunk = Buffer.alloc(4096, 0x42);
      const timer = setInterval(() => {
        if (!socket.writable || socket.destroyed) {
          clearInterval(timer);
          return;
        }
        socket.write(encodeServerWsFrame(0x2, chunk, true));
      }, 10);
      socket.once("close", () => clearInterval(timer));
    }

    let buf = Buffer.alloc(0);
    let fragOp = 0;
    let fragParts = [];
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const b0 = buf[0];
        const b1 = buf[1];
        const fin = (b0 & 0x80) !== 0;
        const op = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          off = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < off + maskLen + len) return;
        let payload = buf.subarray(off + maskLen, off + maskLen + len);
        if (masked) {
          const mask = buf.subarray(off, off + 4);
          const unmasked = Buffer.alloc(len);
          for (let i = 0; i < len; i += 1) {
            unmasked[i] = payload[i] ^ mask[i & 3];
          }
          payload = unmasked;
        }
        buf = buf.subarray(off + maskLen + len);

        if (op === 0xa) {
          seenPongs.push(payload.toString("utf8"));
          continue;
        }
        if (op === 0x9) {
          socket.write(encodeServerWsFrame(0xa, payload, true));
          continue;
        }
        if (op === 0x8) {
          const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
          const reason = payload.length > 2 ? payload.subarray(2).toString("utf8") : "";
          seenCloses.push({ code, reason });
          socket.write(encodeServerWsFrame(0x8, payload, true));
          socket.end();
          return;
        }
        if (op === 0x1 || op === 0x2 || op === 0x0) {
          if (!fin) {
            if (op !== 0x0) fragOp = op;
            fragParts.push(payload);
            continue;
          }
          let full = payload;
          let fullOp = op;
          if (op === 0x0) {
            fragParts.push(payload);
            full = Buffer.concat(fragParts);
            fullOp = fragOp;
            fragOp = 0;
            fragParts = [];
          }
          if (fullOp === 0x1) {
            const text = full.toString("utf8");
            if (text === "__close_from_server__") {
              const cp = Buffer.alloc(2 + 4);
              cp.writeUInt16BE(4001, 0);
              cp.write("bye!", 2, "utf8");
              socket.write(encodeServerWsFrame(0x8, cp, true));
              socket.end();
              return;
            }
            socket.write(encodeServerWsFrame(0x1, Buffer.from("echo:" + text, "utf8"), true));
          } else {
            socket.write(encodeServerWsFrame(0x2, full, true));
          }
        }
      }
    });
    socket.on("error", () => {});
  });

  const server = net.createServer((sock) => {
    sock.once("readable", () => {
      const first = sock.read(1);
      if (!first) {
        sock.destroy();
        return;
      }
      sock.unshift(first);
      if (first[0] === 0x16) {
        const tlsSock = new tls.TLSSocket(sock, {
          isServer: true,
          secureContext,
          ALPNProtocols: ["http/1.1"],
        });
        tlsSock.on("error", () => {});
        httpServer.emit("connection", tlsSock);
      } else {
        httpServer.emit("connection", sock);
      }
    });
    sock.on("error", () => {});
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: server.address().port,
        seenUpgrades,
        seenPongs,
        seenCloses,
        close: () =>
          new Promise((resClose) => {
            httpServer.close(() => {});
            server.close(() => resClose());
          }),
      });
    });
  });
}

test("parseWebSocketUrl, validateWebSocketProtocols, and WebSocketFrameDecoder enforce RFC 6455 & WHATWG rules", () => {
  assert.equal(parseWebSocketUrl("https://example.com/ws?a=1").href, "wss://example.com/ws?a=1");
  assert.equal(parseWebSocketUrl("/chat", "https://app.example/dir/index.html").href, "wss://app.example/chat");
  assert.equal(parseWebSocketUrl("http://[::1]:8080/ws").href, "ws://[::1]:8080/ws");
  assert.throws(() => parseWebSocketUrl("wss://example.com/ws#frag"), /fragment/i);
  assert.throws(() => parseWebSocketUrl("ftp://example.com/ws"), /scheme/i);

  assert.deepEqual(validateWebSocketProtocols(undefined), []);
  assert.deepEqual(validateWebSocketProtocols("chat"), ["chat"]);
  assert.deepEqual(validateWebSocketProtocols(["chat", "v2"]), ["chat", "v2"]);
  assert.throws(() => validateWebSocketProtocols(["chat", "chat"]), /duplicated/i);
  assert.throws(() => validateWebSocketProtocols(["bad proto"]), /invalid/i);
  assert.throws(() => validateWebSocketProtocols([""]), /invalid/i);

  // Client-to-server encoding always sets MASK=1 and round-trips length headers.
  const maskedFrame = encodeWebSocketFrame(0x1, new TextEncoder().encode("hi"));
  assert.equal(maskedFrame[0], 0x81);
  assert.equal(maskedFrame[1] & 0x80, 0x80);
  assert.equal(maskedFrame[1] & 0x7f, 2);

  // Server-to-client decoding handles 16-bit, fragmented + interleaved ping, and rejects masked/invalid UTF-8.
  const dec = new WebSocketFrameDecoder({ maxMessageBytes: 1024 });
  const ping = encodeServerWsFrame(0x9, Buffer.from("p"), true);
  const f1 = encodeServerWsFrame(0x1, Buffer.from("hel"), false);
  const f2 = encodeServerWsFrame(0x0, Buffer.from("lo"), true);
  const combined = Buffer.concat([f1, ping, f2]);
  const evs = dec.feed(combined);
  assert.deepEqual(evs.map((e) => e.kind), ["ping", "text"]);
  assert.equal(evs[1].data, "hello");

  const maskedServer = new WebSocketFrameDecoder();
  assert.equal(maskedServer.feed(Buffer.from([0x81, 0x81, 0, 0, 0, 0, 0x41]))[0].code, 1002);

  const badUtf8 = new WebSocketFrameDecoder();
  assert.equal(badUtf8.feed(encodeServerWsFrame(0x1, Buffer.from([0xff, 0xfe]), true))[0].code, 1007);

  const tooBig = new WebSocketFrameDecoder({ maxMessageBytes: 4 });
  assert.equal(tooBig.feed(encodeServerWsFrame(0x2, Buffer.from("12345"), true))[0].code, 1009);
});

test("WormholeWebSocket works end-to-end over live wss:// and ws:// through wormhole C++ /t/<token>/...", async () => {
  assert.equal(
    existsSync(WORMHOLE_BIN),
    true,
    `Expected compiled Wormhole binary at ${WORMHOLE_BIN} (run make -C server/src/http first)`,
  );

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-ws-e2e-"));
  const dbPath = path.join(tmpDir, "wormhole.sqlite");
  const pki = generatePki(tmpDir);
  const wsFixture = await createDualWsFixture(pki);

  const server = await startWormhole([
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
    "http://fixture.local/page",
    "--session",
    "wstok,u_ws,emb_ws,1000000",
    "--session",
    "wstiny,u_wstiny,emb_wstiny,4500",
    "--fixture-upstream",
    `http://127.0.0.1:${wsFixture.port}`,
  ]);

  try {
    const proxyBase = `http://${server.host}:${server.port}`;
    const transport = new WormholeTransport({
      proxyBase,
      token: "wstok",
      mode: "v2",
    });
    const cookieJar = new WormholeCookieJar();
    cookieJar.setCookie("https://fixture.local/", "pre_ws=hello_cookie; Path=/; Secure");

    // 1. wss:// connection with TLS verification, SNI, ALPN http/1.1, Origin, Cookie, Set-Cookie, subprotocol, text + binary + blob + close
    const ws = await connectWebSocket("wss://fixture.local/chat?room=1", ["chat", "v2"], {
      transport,
      cookieJar,
      trustedCerts: pki.caPem,
      origin: "https://fixture.local",
      userAgent: "WormholeWSTest/1.0",
    });
    assert.equal(ws.readyState, WormholeWebSocket.OPEN);
    assert.equal(ws.protocol, "chat");
    assert.equal(ws.url, "wss://fixture.local/chat?room=1");
    assert.equal(cookieJar.getCookieHeader("https://fixture.local/"), "pre_ws=hello_cookie; ws_http=secret_ws_cookie; ws_js=visible_ws_cookie");

    const up = wsFixture.seenUpgrades.at(-1);
    assert.equal(up.isTls, true);
    assert.equal(up.sni, "fixture.local");
    assert.equal(up.alpn, "http/1.1");
    assert.equal(up.origin, "https://fixture.local");
    assert.equal(up.cookie, "pre_ws=hello_cookie");
    assert.equal(up.userAgent, "WormholeWSTest/1.0");
    assert.equal(up.protocol, "chat, v2");

    // Text echo
    const textReply = new Promise((resolve) => ws.addEventListener("message", (e) => resolve(e), { once: true }));
    ws.send("hello websocket");
    const msgEv = await textReply;
    assert.equal(msgEv.data, "echo:hello websocket");
    assert.equal(msgEv.origin, "wss://fixture.local");

    // Binary echo as ArrayBuffer + large > 64 KiB payload
    ws.binaryType = "arraybuffer";
    const big = new Uint8Array(70000);
    for (let i = 0; i < big.length; i += 1) big[i] = i & 0xff;
    const binReply = new Promise((resolve) => ws.addEventListener("message", (e) => resolve(e.data), { once: true }));
    ws.send(big);
    const gotBuf = await binReply;
    assert.ok(gotBuf instanceof ArrayBuffer);
    assert.deepEqual(new Uint8Array(gotBuf), big);

    // Blob send + Blob receive
    ws.binaryType = "blob";
    const blobReply = new Promise((resolve) => ws.addEventListener("message", (e) => resolve(e.data), { once: true }));
    ws.send(new Blob([new Uint8Array([1, 2, 3, 4])]));
    const gotBlob = await blobReply;
    assert.ok(gotBlob instanceof Blob);
    assert.deepEqual(new Uint8Array(await gotBlob.arrayBuffer()), new Uint8Array([1, 2, 3, 4]));

    // Clean close handshake
    const closedEv = new Promise((resolve) => ws.addEventListener("close", (e) => resolve(e), { once: true }));
    ws.close(1000, "done");
    const ce = await closedEv;
    assert.equal(ce.wasClean, true);
    assert.equal(ce.code, 1000);
    assert.equal(ce.reason, "done");
    assert.deepEqual(wsFixture.seenCloses.at(-1), { code: 1000, reason: "done" });

    // 2. Plain ws:// connection with encoded target (/t/<token>/e/<base64url>), early-frame in 101 packet, Ping->Pong, and server-initiated close
    const encTransport = new WormholeTransport({
      proxyBase,
      token: "wstok",
      encodeTarget: true,
      mode: "v2",
    });
    assert.ok(encTransport.buildTunnelUrl("ws://fixture.local/early-frame").url.includes("/e/"));

    const earlyMessages = [];
    const wsEarly = new WormholeWebSocket("ws://fixture.local/early-frame", {
      transport: encTransport,
    });
    wsEarly.addEventListener("message", (e) => earlyMessages.push(e.data));
    await new Promise((resolve) => wsEarly.addEventListener("open", resolve, { once: true }));
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(earlyMessages[0], "early-hello");
    wsEarly.close(1000);
    await new Promise((resolve) => wsEarly.addEventListener("close", resolve, { once: true }));

    // 3. Ping -> automatic masked Pong + fragmented message with interleaved Ping
    const wsFrag = await connectWebSocket("wss://fixture.local/fragmented", {
      transport,
      trustedCerts: pki.caPem,
    });
    const fragText = await new Promise((resolve) =>
      wsFrag.addEventListener("message", (e) => resolve(e.data), { once: true }),
    );
    assert.equal(fragText, "hello fragmented");
    await new Promise((r) => setTimeout(r, 40));
    assert.ok(wsFixture.seenPongs.includes("mid-ping"));

    // Server-initiated close
    const srvClosePromise = new Promise((resolve) =>
      wsFrag.addEventListener("close", (e) => resolve(e), { once: true }),
    );
    wsFrag.send("__close_from_server__");
    const srvClose = await srvClosePromise;
    assert.equal(srvClose.wasClean, true);
    assert.equal(srvClose.code, 4001);
    assert.equal(srvClose.reason, "bye!");

    // 4. Negative checks: untrusted CA, non-101 403, mismatched subprotocol, masked server frame
    await assert.rejects(
      () => connectWebSocket("wss://fixture.local/chat", { transport }),
      /Certificate|CERT|CONNECT_FAILED|WebSocket/i,
    );
    await assert.rejects(
      () => connectWebSocket("wss://fixture.local/forbidden", { transport, trustedCerts: pki.caPem }),
      /403|CONNECT_FAILED|WebSocket/,
    );
    await assert.rejects(
      () =>
        connectWebSocket("wss://fixture.local/bad-proto", ["chat"], {
          transport,
          trustedCerts: pki.caPem,
        }),
      /subprotocol|CONNECT_FAILED|WebSocket/,
    );
    const wsMasked = await connectWebSocket("wss://fixture.local/masked-from-server", {
      transport,
      trustedCerts: pki.caPem,
    });
    const maskedClose = await new Promise((resolve) =>
      wsMasked.addEventListener("close", (e) => resolve(e), { once: true }),
    );
    assert.equal(maskedClose.wasClean, false);
    assert.equal(maskedClose.code, 1002);

    // 5. Byte limit exhaustion (1008) closes cleanly with code 1008 and bills SQLite
    const tinyTransport = new WormholeTransport({
      proxyBase,
      token: "wstiny",
      mode: "v2",
    });
    const wsTiny = await connectWebSocket("wss://fixture.local/flood", {
      transport: tinyTransport,
      trustedCerts: pki.caPem,
    });
    let sawTinyError = false;
    wsTiny.addEventListener("error", () => {
      sawTinyError = true;
    });
    const tinyClose = await new Promise((resolve) =>
      wsTiny.addEventListener("close", (e) => resolve(e), { once: true }),
    );
    assert.equal(sawTinyError, true);
    assert.equal(tinyClose.wasClean, false);
    assert.equal(tinyClose.code, 1008);

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db.prepare("SELECT remaining, consumed FROM users WHERE id = ?").get("u_wstiny");
      assert.equal(row.remaining, 0);
      assert.ok(row.consumed >= 4500);
    } finally {
      db.close();
    }

    // 6. Custom-domain allowlist serves /ws-client.js
    const dbWrite = new DatabaseSync(dbPath);
    try {
      dbWrite
        .prepare(
          "UPDATE embedders SET custom_domain_mode='subdomain', custom_domain_scheme='https', custom_domain_host='ws.embedder.test', custom_domain_verified=1 WHERE id='emb_ws'",
        )
        .run();
    } finally {
      dbWrite.close();
    }
    const customStatic = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: server.host,
          port: server.port,
          path: "/ws-client.js",
          headers: { Host: "ws.embedder.test" },
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () =>
            resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }),
          );
        },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(customStatic.status, 200);
    assert.match(customStatic.body, /WormholeWebSocket/);
  } finally {
    await Promise.all([stopProc(server.proc), wsFixture.close()]);
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
