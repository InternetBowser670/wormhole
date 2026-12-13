import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { buildFrameNavigationUrl, ensureV2ServiceWorker, initFrame } from "./frame.js";
import { installWormholeRuntime } from "../js-runtime.js";
import { encodeRemoteFramePacket, REMOTE_FRAME_FORMAT_JPEG, REMOTE_SUBPROTOCOL } from "../remote-client.js";
import { buildV2ProxyUrl, encodeTargetUrl } from "../url.js";
import { createV2Runtime } from "./sw.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const WEB_DIR = path.join(REPO_ROOT, "web");
const GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth?client_id=fixture&scope=openid+email" +
  "&redirect_uri=https%3A%2F%2Ffixture.local%2Foauth%2Fcallback&state=test%2Fstate&code_challenge=challenge";
const WORMHOLE_BIN = path.join(
  REPO_ROOT,
  "server",
  "src",
  "http",
  process.platform === "win32" ? "wormhole.exe" : "wormhole",
);

function generateTlsPki(tmpDir) {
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
      "/CN=Wormhole Frame v2 Test CA",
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

function createTlsHtmlFixture(pki) {
  const seenRequests = [];
  const secureContext = tls.createSecureContext({
    key: pki.keyPem,
    cert: pki.certPem + "\n" + pki.caPem,
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.3",
  });

  const httpServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seenRequests.push({
        method: req.method,
        url: req.url,
        host: req.headers.host || "",
        origin: req.headers.origin || "",
        acceptLanguage: req.headers["accept-language"] || "",
        userAgent: req.headers["user-agent"] || "",
        secFetchSite: req.headers["sec-fetch-site"] || "",
        secFetchMode: req.headers["sec-fetch-mode"] || "",
        secFetchDest: req.headers["sec-fetch-dest"] || "",
        contentLength: req.headers["content-length"] || "",
        xSameDomain: req.headers["x-same-domain"] || "",
        xGoogApiKey: req.headers["x-goog-api-key"] || "",
        cookie: req.headers.cookie || "",
        referer: req.headers.referer || "",
        body,
      });

      if (req.url === "/page") {
        const html =
          "<!DOCTYPE html><html><head>" +
          '<meta charset="utf-8">' +
          '<meta http-equiv="refresh" content="30; url=/refreshed">' +
          '<link rel="stylesheet" href="/style.css">' +
          "<style>@import '/extra.css'; .inline{background:url(bg.png)}</style>" +
          "</head><body>" +
          '<a id="login-link" href="/login">Sign in</a>' +
          '<img src="hero.png" srcset="hero-1x.png 1x, hero-2x.png 2x">' +
          '<video poster="poster.png"></video>' +
          '<form action="/echo" method="post"><input name="msg"></form>' +
          '<div style="background: url(card.png)"></div>' +
          '<base href="https://cdn.fixture.local/assets/">' +
          '<img id="based" src="logo.png">' +
          '<script>window.__rawScript = "https://fixture.local/untouched";</script>' +
          '<a href="/next" onclick="track(\'https://fixture.local/click\')">Next</a>' +
          "</body></html>";
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Length": Buffer.byteLength(html),
          "X-Frame-Options": "DENY",
          "Content-Security-Policy": "default-src 'none'",
        });
        res.end(html);
        return;
      }

      if (req.url === "/js-page") {
        const html =
          "<!DOCTYPE html><html><head>" +
          '<meta charset="utf-8">' +
          '<meta http-equiv="Content-Security-Policy" content="script-src \'none\'">' +
          '<meta name="referrer" content="origin">' +
          '<link rel="stylesheet" href="/style.css" integrity="sha384-test">' +
          '<script src="/app.js" integrity="sha256-test"></script>' +
          '<script type="application/json">{"location":"stay"}</script>' +
          '<script type="importmap">{"imports":{"pkg":"/vendor/pkg.js","bare":"bare-pkg"}}</script>' +
          '<script>var cur = location.href; location = "/after-js";</script>' +
          "</head><body>" +
          '<button onclick="location=\'/btn\'">Btn</button>' +
          '<a href="javascript:location=\'/jslink\'">JS</a>' +
          "</body></html>";
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Length": Buffer.byteLength(html),
          "Referrer-Policy": "origin",
          "Clear-Site-Data": '"cookies"',
        });
        res.end(html);
        return;
      }

      if (req.url === "/worker.js") {
        const js = "var loc = location.href; postMessage(loc);";
        res.writeHead(200, {
          "Content-Type": "application/javascript; charset=utf-8",
          "Content-Length": Buffer.byteLength(js),
        });
        res.end(js);
        return;
      }

      if (req.url === "/bad.js") {
        const js = "function broken( {";
        res.writeHead(200, {
          "Content-Type": "application/javascript; charset=utf-8",
          "Content-Length": Buffer.byteLength(js),
        });
        res.end(js);
        return;
      }

      if (req.url === "/style.css") {
        const css = 'body { background: url("/img/bg.png"); } @import "fonts/face.css";';
        res.writeHead(200, {
          "Content-Type": "text/css; charset=utf-8",
          "Content-Length": Buffer.byteLength(css),
        });
        res.end(css);
        return;
      }

      if (req.url === "/login") {
        res.writeHead(302, {
          Location: "/account/profile",
          "Set-Cookie": "v2_sid=secret_cookie_42; Path=/; HttpOnly; Secure",
        });
        res.end();
        return;
      }

      if (req.url === "/oauth/google") {
        res.writeHead(302, {
          Location: GOOGLE_AUTH,
          "Set-Cookie": "google_attempt=started; Path=/oauth/google; HttpOnly; Secure; SameSite=Lax",
        });
        res.end();
        return;
      }

      if (req.url === "/oauth/authorize") {
        res.writeHead(302, {
          Location: "/oauth/callback?code=a%2Bb&state=test%2Fstate",
          "Set-Cookie": "oauth_state=fixture; Path=/oauth; HttpOnly; Secure; SameSite=Lax",
        });
        res.end();
        return;
      }

      if (req.url?.startsWith("/oauth/callback?")) {
        const url = new URL(req.url, "https://fixture.local");
        const authorized = url.searchParams.get("code") === "a+b" &&
          url.searchParams.get("state") === "test/state" &&
          (req.headers.cookie || "").includes("oauth_state=fixture");
        if (!authorized) {
          res.writeHead(403);
          res.end();
          return;
        }
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Set-Cookie": "app_session=member; Path=/member; HttpOnly; Secure; SameSite=Lax",
        });
        res.end(JSON.stringify({
          code: url.searchParams.get("code"),
          state: url.searchParams.get("state"),
          cookie: req.headers.cookie || "",
        }));
        return;
      }

      if (req.url === "/member") {
        const member = (req.headers.cookie || "").includes("app_session=member");
        res.writeHead(member ? 200 : 401, { "Content-Type": "text/plain" });
        res.end(member ? "Fixture member" : "Signed out");
        return;
      }

      if (req.url === "/account/profile") {
        const payload = JSON.stringify({
          ok: true,
          cookie: req.headers.cookie || "",
        });
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": Buffer.byteLength(payload),
        });
        res.end(payload);
        return;
      }

      if (req.url === "/echo") {
        const payload = JSON.stringify({ method: req.method, body });
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": Buffer.byteLength(payload),
        });
        res.end(payload);
        return;
      }

      if (req.url === "/recaptcha-like") {
        const payload = JSON.stringify({
          ok: true,
          method: req.method,
          origin: req.headers.origin || "",
          acceptLanguage: req.headers["accept-language"] || "",
          secFetchSite: req.headers["sec-fetch-site"] || "",
          secFetchMode: req.headers["sec-fetch-mode"] || "",
          secFetchDest: req.headers["sec-fetch-dest"] || "",
          contentLength: req.headers["content-length"] || "",
          xSameDomain: req.headers["x-same-domain"] || "",
          xGoogApiKey: req.headers["x-goog-api-key"] || "",
          cookie: req.headers.cookie || "",
        });
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": Buffer.byteLength(payload),
          "Set-Cookie": [
            "_GRECAPTCHA=http_only_tok_1; Path=/; HttpOnly; Secure",
            "rc_vis=client_vis_2; Path=/; Secure",
          ],
        });
        res.end(payload);
        return;
      }

      if (req.url === "/empty") {
        res.writeHead(204, { "X-Empty": "1" });
        res.end();
        return;
      }

      if (req.url === "/bulk") {
        const big = Buffer.alloc(16 * 1024, 0x41);
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "Content-Length": big.length,
        });
        res.end(big);
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not-found");
    });
  });

  httpServer.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(String(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    seenRequests.push({
      method: "UPGRADE",
      url: req.url,
      host: req.headers.host || "",
      origin: req.headers.origin || "",
      userAgent: req.headers["user-agent"] || "",
      cookie: req.headers.cookie || "",
      protocol: req.headers["sec-websocket-protocol"] || "",
      alpn: socket.alpnProtocol || "",
    });
    const headers = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
      "Set-Cookie: ws_sid=ws_secret_99; Path=/; HttpOnly; Secure",
    ];
    if (req.headers["sec-websocket-protocol"]) {
      headers.push(`Sec-WebSocket-Protocol: ${String(req.headers["sec-websocket-protocol"]).split(",")[0].trim()}`);
    }
    headers.push("", "");
    socket.write(headers.join("\r\n"));

    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const op = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < off + maskLen + len) return;
        let payload = buf.subarray(off + maskLen, off + maskLen + len);
        if (masked) {
          const mask = buf.subarray(off, off + 4);
          const unmasked = Buffer.alloc(len);
          for (let i = 0; i < len; i += 1) unmasked[i] = payload[i] ^ mask[i & 3];
          payload = unmasked;
        }
        buf = buf.subarray(off + maskLen + len);
        if (op === 0x8) {
          const replyHdr = Buffer.from([0x88, payload.length]);
          socket.write(Buffer.concat([replyHdr, payload]));
          socket.end();
          return;
        }
        if (op === 0x1) {
          const out = Buffer.from("ws-echo:" + payload.toString("utf8"), "utf8");
          const hdr = Buffer.from([0x81, out.length]);
          socket.write(Buffer.concat([hdr, out]));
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
        seenRequests,
        close: () =>
          new Promise((resClose) => {
            httpServer.close(() => {});
            server.close(() => resClose());
          }),
      });
    });
  });
}

function createFakeDom(search) {
  const elements = new Map();
  const makeEl = (id) => {
    const listeners = new Map();
    const el = {
      id,
      hidden: false,
      value: "",
      textContent: "",
      addEventListener: (type, fn) => {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      dispatchSubmit: async () => {
        const ev = { preventDefault() {} };
        for (const fn of listeners.get("submit") || []) {
          await fn(ev);
        }
      },
    };
    elements.set(id, el);
    return el;
  };

  for (const id of ["#demo-mode", "#session-mode", "#result", "#open-fixture", "#browse-form", "#target-url"]) {
    makeEl(id);
  }

  const assignedUrls = [];
  const loc = {
    protocol: "http:",
    origin: "http://127.0.0.1:0",
    pathname: "/frame/",
    search,
    assign: (url) => assignedUrls.push(url),
    replace: (url) => assignedUrls.push(url),
  };

  const doc = {
    querySelector: (sel) => elements.get(sel) || null,
  };
  const win = {
    addEventListener: () => {},
    removeEventListener: () => {},
  };

  return { doc, loc, win, elements, assignedUrls };
}

function createMockServiceWorkerBridge(runtime) {
  const registrations = [];
  const worker = {
    postMessage(msg, ports = []) {
      if (msg && msg.type === "wormhole:v2-mux-open" && ports && ports[0] && typeof runtime.attachMuxPort === "function") {
        runtime.attachMuxPort(msg, ports[0]);
        return;
      }
      const reply = runtime.handleMessage(msg);
      if (reply && typeof reply.then === "function") {
        reply.then((resolved) => {
          if (resolved && ports && ports[0]) ports[0].postMessage(resolved);
        });
      } else if (reply && ports && ports[0]) {
        ports[0].postMessage(reply);
      }
    },
  };
  const container = {
    controller: worker,
    ready: Promise.resolve({ active: worker }),
    register: async (swUrl, opts) => {
      registrations.push({ swUrl, opts });
      return { active: worker };
    },
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  return { container, registrations, worker };
}

test("v2 normalizes embedded iframe navigations to sec-fetch-dest document and synthesizes cross-origin CORS GET Origin", async () => {
  const proxyBase = "https://embedder.test/portal";
  const runtime = createV2Runtime({ persistState: false });
  const session = runtime.configureSession({ proxyBase, token: "browse", encodeTarget: false });
  const seen = [];
  session.httpClient.fetch = async (target, opts) => {
    const hdrMap = Object.fromEntries(
      (opts.headers || []).map(([k, v]) => [String(k).toLowerCase(), String(v)]),
    );
    seen.push({ target, method: opts.method, headers: hdrMap });
    return new Response("ok", { status: 200, headers: { "Content-Type": "text/plain" } });
  };

  // Account documents stop before any HTTP client call, even in encoded popups.
  for (const encodeTarget of [false, true]) {
    const accountUrl = buildV2ProxyUrl(proxyBase, "browse", GOOGLE_AUTH, { encodeTarget }).url;
    const response = await runtime.handleRequest({
      url: accountUrl.replace("/browse/", "/browse/popup/"),
      method: "POST", mode: "navigate", destination: "iframe", headers: new Headers(),
      get body() { throw new Error("Sign-in body must not be read"); },
    });
    assert.equal(response.status, 303);
    assert.equal(response.headers.get("location"), proxyBase + "/frame/?token=browse#google=" + encodeTargetUrl(GOOGLE_AUTH));
    assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  }
  assert.equal(seen.length, 0);

  const search = "https://www.google.com/search?q=fixture";
  const navUrl = buildV2ProxyUrl(proxyBase, "browse", search).url;
  const navRes = await runtime.handleRequest({
    url: navUrl,
    method: "GET",
    mode: "navigate",
    destination: "iframe",
    headers: new Headers({
      referer: buildV2ProxyUrl(proxyBase, "browse", "https://app.example.com/login?secret=1").url,
      "sec-fetch-dest": "iframe",
    }),
  });
  assert.equal(navRes.status, 200);
  assert.equal(seen[0].target, search);
  assert.equal(seen[0].headers["sec-fetch-dest"], "document");
  assert.equal(seen[0].headers["sec-fetch-mode"], "navigate");
  assert.equal(seen[0].headers["sec-fetch-site"], "cross-site");
  assert.equal(seen[0].headers["sec-fetch-user"], "?1");
  // Cross-origin Referer applies strict-origin-when-cross-origin (no path/query leak)
  assert.equal(seen[0].headers.referer, "https://app.example.com/");
  assert.equal(seen[0].headers["upgrade-insecure-requests"], "1");
  assert.match(seen[0].headers.accept, /^text\/html,/);

  // 2. Cross-origin CORS GET (e.g. accounts.google.com/gsi/status) synthesizes Origin
  const gsiUrl = "https://accounts.google.com/gsi/status?client_id=fixture";
  const gsiRes = await runtime.handleRequest({
    url: buildV2ProxyUrl(proxyBase, "browse", gsiUrl).url,
    method: "GET",
    mode: "cors",
    destination: "",
    headers: new Headers({
      referer: buildV2ProxyUrl(proxyBase, "browse", "https://app.example.com/login").url,
    }),
  });
  assert.equal(gsiRes.status, 200);
  assert.equal(seen[1].target, gsiUrl);
  assert.equal(seen[1].headers.origin, "https://app.example.com");
  assert.equal(seen[1].headers["sec-fetch-site"], "cross-site");
  assert.equal(seen[1].headers["sec-fetch-mode"], "cors");
  assert.equal(seen[1].headers.referer, "https://app.example.com/");
  assert.equal(seen[1].headers["upgrade-insecure-requests"], undefined);
});

test("v2 SW synthesizes Chrome Client Hints (low-entropy + Accept-CH high-entropy) on HTTPS and persists across restarts", async () => {
  const proxyBase = "https://embedder.test/portal";
  const savedSessions = new Map();
  const sessionStore = {
    get: async (k) => savedSessions.get(k) || null,
    put: async (rec) => {
      savedSessions.set(rec.key, structuredClone(rec));
    },
  };
  const uaData = {
    brands: [
      { brand: "Google Chrome", version: "131" },
      { brand: "Chromium", version: "131" },
      { brand: "Not_A Brand", version: "24" },
    ],
    mobile: false,
    platform: "Windows",
    async getHighEntropyValues() {
      return {
        architecture: "x86",
        bitness: "64",
        formFactors: ["Desktop"],
        fullVersionList: [
          { brand: "Google Chrome", version: "131.0.6778.205" },
          { brand: "Chromium", version: "131.0.6778.205" },
          { brand: "Not_A Brand", version: "24.0.0.0" },
        ],
        model: "",
        platformVersion: "15.0.0",
        uaFullVersion: "131.0.6778.205",
        wow64: false,
      };
    },
  };
  const runtime = createV2Runtime({
    proxyBase,
    sessionStore,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    userAgentData: uaData,
  });
  const session = runtime.configureSession({ proxyBase, token: "ch_tok" });
  const seen = [];
  const attachMockClient = (s) => {
    s.httpClient.fetch = async (target, opts) => {
      const hdrMap = Object.fromEntries(
        (opts.headers || []).map(([k, v]) => [String(k).toLowerCase(), String(v)]),
      );
      seen.push({ target, method: opts.method, headers: hdrMap });
      return new Response("<html><head></head><body>ok</body></html>", {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Accept-CH": "Sec-CH-UA-Arch, Sec-CH-UA-Bitness, Sec-CH-UA-Full-Version, Sec-CH-UA-Full-Version-List, Sec-CH-UA-Model, Sec-CH-UA-Platform-Version, Sec-CH-UA-WoW64, Sec-CH-UA-Form-Factors",
          "Cross-Origin-Resource-Policy": "same-site",
        },
      });
    };
  };
  attachMockClient(session);

  // 1. Initial HTTPS navigation sends low-entropy hints + Upgrade-Insecure-Requests, strips Accept-CH & CORP
  const navRes = await runtime.handleRequest({
    url: buildV2ProxyUrl(proxyBase, "ch_tok", "https://fixture.example/page").url,
    method: "GET",
    mode: "navigate",
    destination: "iframe",
    headers: new Headers(),
  });
  assert.equal(navRes.status, 200);
  assert.equal(navRes.headers.get("accept-ch"), null);
  assert.equal(navRes.headers.get("cross-origin-resource-policy"), null);
  assert.equal(seen[0].headers["sec-ch-ua"], '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"');
  assert.equal(seen[0].headers["sec-ch-ua-mobile"], "?0");
  assert.equal(seen[0].headers["sec-ch-ua-platform"], '"Windows"');
  assert.equal(seen[0].headers["sec-ch-ua-arch"], undefined);
  assert.equal(seen[0].headers["upgrade-insecure-requests"], "1");

  // 2. Subsequent request after SW restart sends persisted Accept-CH high-entropy hints
  const restarted = createV2Runtime({
    proxyBase,
    sessionStore,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    userAgentData: uaData,
  });
  const restoredSess = await restarted.restoreSession(proxyBase, "ch_tok");
  assert.ok(restoredSess, "expected session to restore from sessionStore");
  attachMockClient(restoredSess);
  const batchRes = await restarted.handleRequest({
    url: buildV2ProxyUrl(proxyBase, "ch_tok", "https://fixture.example/api").url,
    method: "POST",
    mode: "same-origin",
    destination: "empty",
    headers: new Headers({
      referer: buildV2ProxyUrl(proxyBase, "ch_tok", "https://fixture.example/page").url,
    }),
    body: null,
  });
  assert.equal(batchRes.status, 200);
  assert.equal(seen[1].headers["sec-ch-ua-arch"], '"x86"');
  assert.equal(seen[1].headers["sec-ch-ua-bitness"], '"64"');
  assert.equal(seen[1].headers["sec-ch-ua-full-version"], '"131.0.6778.205"');
  assert.equal(seen[1].headers["sec-ch-ua-full-version-list"], '"Google Chrome";v="131.0.6778.205", "Chromium";v="131.0.6778.205", "Not_A Brand";v="24.0.0.0"');
  assert.equal(seen[1].headers["sec-ch-ua-model"], '""');
  assert.equal(seen[1].headers["sec-ch-ua-platform-version"], '"15.0.0"');
  assert.equal(seen[1].headers["sec-ch-ua-wow64"], "?0");
  assert.equal(seen[1].headers["sec-ch-ua-form-factors"], '"Desktop"');

  // 3. Plain HTTP request never sends Sec-CH-UA* headers
  await restarted.handleRequest({
    url: buildV2ProxyUrl(proxyBase, "ch_tok", "http://example.com/login").url,
    method: "GET",
    mode: "navigate",
    headers: new Headers(),
  });
  assert.equal(seen[2].headers["sec-ch-ua"], undefined);
  assert.equal(seen[2].headers["sec-ch-ua-platform"], undefined);

  // 4. Fallback without navigator.userAgentData derives Client Hints from Chrome userAgent
  const uaOnlyRuntime = createV2Runtime({
    proxyBase,
    persistState: false,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    userAgentData: null,
  });
  const uaOnlySess = uaOnlyRuntime.configureSession({ proxyBase, token: "ua_only" });
  attachMockClient(uaOnlySess);
  await uaOnlyRuntime.handleRequest({
    url: buildV2ProxyUrl(proxyBase, "ua_only", "https://fixture.example/").url,
    method: "GET",
    mode: "navigate",
    headers: new Headers(),
  });
  assert.equal(seen[3].headers["sec-ch-ua"], '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"');
  assert.equal(seen[3].headers["sec-ch-ua-mobile"], "?0");
  assert.equal(seen[3].headers["sec-ch-ua-platform"], '"Windows"');
});

test("buildFrameNavigationUrl and initFrame route v2 via Service Worker and fall back cleanly to v1", async () => {
  assert.deepEqual(
    buildFrameNavigationUrl({
      proxyBase: "https://wormhole.test",
      token: "tok_1",
      targetUrl: "https://example.com/a",
      transportMode: "v2",
    }),
    {
      ok: true,
      url: "https://wormhole.test/frame/v2/tok_1/https://example.com/a",
      target: "https://example.com/a",
    },
  );
  assert.deepEqual(
    buildFrameNavigationUrl({
      proxyBase: "https://wormhole.test",
      token: "tok_1",
      targetUrl: "https://example.com/a",
      transportMode: "v1",
    }),
    {
      ok: true,
      url: "https://wormhole.test/p/tok_1/https://example.com/a",
      target: "https://example.com/a",
    },
  );

  // v1 fallback does not touch Service Worker and navigates to /p/<token>/...
  const domV1 = createFakeDom("?token=tok_v1&transport=v1");
  domV1.loc.origin = "https://wormhole.test";
  domV1.loc.protocol = "https:";
  let swRegisterCalled = 0;
  initFrame({
    doc: domV1.doc,
    loc: domV1.loc,
    win: domV1.win,
    nav: {
      serviceWorker: {
        register: () => {
          swRegisterCalled += 1;
        },
      },
    },
  });
  domV1.elements.get("#target-url").value = "https://example.com/v1";
  await domV1.elements.get("#browse-form").dispatchSubmit();
  assert.equal(swRegisterCalled, 0);
  assert.deepEqual(domV1.assignedUrls, ["https://wormhole.test/p/tok_v1/https://example.com/v1"]);

  // Default (no transport query param) uses v2 when Service Worker is available,
  // and falls back cleanly to v1 when Service Worker is unavailable.
  const domNoSw = createFakeDom("?token=tok_nosw");
  domNoSw.loc.origin = "https://wormhole.test";
  domNoSw.loc.protocol = "https:";
  const noSwState = initFrame({
    doc: domNoSw.doc,
    loc: domNoSw.loc,
    win: domNoSw.win,
    nav: {},
  });
  assert.equal(noSwState.transportMode, "v1");
  domNoSw.elements.get("#target-url").value = "https://example.com/nosw";
  await domNoSw.elements.get("#browse-form").dispatchSubmit();
  assert.deepEqual(domNoSw.assignedUrls, ["https://wormhole.test/p/tok_nosw/https://example.com/nosw"]);

  const runtimeDefault = createV2Runtime();
  const bridgeDefault = createMockServiceWorkerBridge(runtimeDefault);
  const domDefault = createFakeDom("?token=tok_default");
  domDefault.loc.origin = "https://wormhole.test";
  domDefault.loc.protocol = "https:";
  const defaultState = initFrame({
    doc: domDefault.doc,
    loc: domDefault.loc,
    win: domDefault.win,
    nav: { serviceWorker: bridgeDefault.container },
  });
  assert.equal(defaultState.transportMode, "v2");
  domDefault.elements.get("#target-url").value = "https://example.com/default-v2";
  await domDefault.elements.get("#browse-form").dispatchSubmit();
  assert.deepEqual(domDefault.assignedUrls, [
    "https://wormhole.test/frame/v2/tok_default/https://example.com/default-v2",
  ]);

  // ensureV2ServiceWorker registers /frame/sw.js with /frame/ scope and posts init message.
  const runtime = createV2Runtime();
  const bridge = createMockServiceWorkerBridge(runtime);
  await ensureV2ServiceWorker({
    proxyBase: "https://embedder.example/portal",
    token: "tok_v2",
    encodeTarget: true,
    serviceWorkerContainer: bridge.container,
  });
  assert.deepEqual(bridge.registrations, [
    {
      swUrl: "https://embedder.example/portal/frame/sw.js",
      opts: { type: "module", scope: "https://embedder.example/portal/frame/" },
    },
  ]);
  assert.equal(runtime.sessions.size, 1);
});

test("v2 frame end-to-end navigation, subresource CSS, redirects, and cookie jar over live TLS fixture and /t/<token>/...", async () => {
  assert.equal(
    existsSync(WORMHOLE_BIN),
    true,
    `Expected compiled Wormhole binary at ${WORMHOLE_BIN} (run make -C server/src/http first)`,
  );

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "wh-v2-frame-e2e-"));
  const dbPath = path.join(tmpDir, "wormhole.sqlite");
  const pki = generateTlsPki(tmpDir);
  const tlsFixture = await createTlsHtmlFixture(pki);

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
    "--session",
    "v2frame,u_frame,emb_frame,500000",
    "--session",
    "v2tiny,u_tiny,emb_tiny,3200",
    "--fixture-upstream",
    `http://127.0.0.1:${tlsFixture.port}`,
  ]);

  try {
    const proxyBase = `http://${server.host}:${server.port}`;
    let runtimeFetchCount = 0;
    const savedSessions = new Map();
    const sessionStore = {
      get: (key) => savedSessions.get(key),
      async put(record) {
        const snapshot = structuredClone(record);
        // Like IndexedDB, committing a response cookie takes another turn.
        await new Promise((resolve) => setImmediate(resolve));
        savedSessions.set(snapshot.key, snapshot);
      },
    };
    const runtime = createV2Runtime({
      proxyBase,
      sessionStore,
      fetchImpl: async (url, init) => {
        runtimeFetchCount += 1;
        return fetch(url, init);
      },
    });
    const swBridge = createMockServiceWorkerBridge(runtime);

    // 1. Wire web/frame/frame.js with ?transport=v2
    const dom = createFakeDom("?token=v2frame&transport=v2");
    dom.loc.origin = proxyBase;
    const frameState = initFrame({
      doc: dom.doc,
      loc: dom.loc,
      win: dom.win,
      nav: { serviceWorker: swBridge.container },
      trustedCerts: pki.caPem,
    });
    assert.equal(frameState.transportMode, "v2");
    assert.equal(dom.win.wormholeHttpClient, frameState.httpClient);
    assert.equal(typeof dom.win.wormholeHttpClient.fetch, "function");

    // 2. Submit target URL in the frame form -> navigates to local /frame/v2/<token>/...
    dom.elements.get("#target-url").value = "https://fixture.local/page";
    await dom.elements.get("#browse-form").dispatchSubmit();
    assert.equal(dom.assignedUrls.length, 1);
    const navUrl = dom.assignedUrls[0];
    assert.equal(navUrl, `${proxyBase}/frame/v2/v2frame/https://fixture.local/page`);

    // 3. Service Worker handles navigation through WormholeHttpClient -> TLS -> /t/v2frame/fixture.local:443
    const pageResp = await runtime.handleRequest({
      url: navUrl, method: "GET", mode: "navigate", headers: new Headers(),
    });
    assert.equal(pageResp.status, 200);
    assert.equal(pageResp.headers.get("x-frame-options"), null);
    assert.equal(pageResp.headers.get("content-security-policy"), null);
    assert.ok(pageResp.headers.get("link").includes(`<${proxyBase}/frame/v2-runtime.js>; rel=preload; as=script`));
    const pageHtml = await pageResp.text();

    // Verify HTML/CSS/URL rewriter rules (including bootstrapHtml, <base>, meta refresh, srcset, inline style, <style>, and safe <script>)
    assert.ok(pageHtml.includes('<head><script data-wormhole-config="1">window.__wormholeConfig='));
    assert.ok(pageHtml.includes(`<script data-wormhole-runtime="1" src="${proxyBase}/frame/v2-runtime.js"></script>`));
    assert.ok(pageHtml.includes(`content="30; url=${proxyBase}/frame/v2/v2frame/https://fixture.local/refreshed"`));
    assert.ok(pageHtml.includes(`href="${proxyBase}/frame/v2/v2frame/https://fixture.local/style.css"`));
    assert.ok(pageHtml.includes(`@import '${proxyBase}/frame/v2/v2frame/https://fixture.local/extra.css'`));
    assert.ok(pageHtml.includes(`url(${proxyBase}/frame/v2/v2frame/https://fixture.local/bg.png)`));
    assert.ok(pageHtml.includes(`srcset="${proxyBase}/frame/v2/v2frame/https://fixture.local/hero-1x.png 1x, ${proxyBase}/frame/v2/v2frame/https://fixture.local/hero-2x.png 2x"`));
    assert.ok(pageHtml.includes(`poster="${proxyBase}/frame/v2/v2frame/https://fixture.local/poster.png"`));
    assert.ok(pageHtml.includes(`action="${proxyBase}/frame/v2/v2frame/https://fixture.local/echo"`));
    assert.ok(pageHtml.includes(`style="background: url(${proxyBase}/frame/v2/v2frame/https://fixture.local/card.png)"`));
    assert.ok(pageHtml.includes(`<base href="${proxyBase}/frame/v2/v2frame/https://cdn.fixture.local/assets/">`));
    assert.ok(pageHtml.includes(`id="based" src="${proxyBase}/frame/v2/v2frame/https://cdn.fixture.local/assets/logo.png"`));
    assert.ok(pageHtml.includes(`window.__rawScript = "https://fixture.local/untouched";`));
    assert.ok(pageHtml.includes(`onclick="track('https://fixture.local/click')"`));

    // 4. Fetch rewritten subresource stylesheet via Service Worker (including unwrapped Referer)
    const cssUrl = `${proxyBase}/frame/v2/v2frame/https://fixture.local/style.css`;
    const cssResp = await runtime.handleRequest(
      new Request(cssUrl, { headers: { Referer: navUrl } }),
    );
    assert.equal(cssResp.status, 200);
    const cssText = await cssResp.text();
    assert.ok(cssText.includes(`url("${proxyBase}/frame/v2/v2frame/https://fixture.local/img/bg.png")`));
    assert.ok(cssText.includes(`@import "${proxyBase}/frame/v2/v2frame/https://fixture.local/fonts/face.css"`));
    const cssReqSeen = tlsFixture.seenRequests.find((r) => r.url === "/style.css");
    assert.equal(cssReqSeen.referer, "https://fixture.local/page");

    // 5. Follow rewritten login link -> 302 redirect rewritten to /frame/v2/... + Set-Cookie kept in browser jar
    const loginUrl = `${proxyBase}/frame/v2/v2frame/https://fixture.local/login`;
    const loginResp = await runtime.handleRequest(new Request(loginUrl));
    assert.equal(loginResp.status, 302);
    assert.equal(loginResp.headers.get("set-cookie"), null);
    const redirectLocation = loginResp.headers.get("location");
    assert.equal(redirectLocation, `${proxyBase}/frame/v2/v2frame/https://fixture.local/account/profile`);

    // 6. Follow 302 Location through Service Worker -> sends browser cookie to upstream
    const profileResp = await runtime.handleRequest(new Request(redirectLocation));
    assert.equal(profileResp.status, 200);
    const profileJson = await profileResp.json();
    assert.equal(profileJson.cookie, "v2_sid=secret_cookie_42");

    // 6b. Persist the app cookie, then send the popup to the local handoff.
    const googleStart = new Request(`${proxyBase}/frame/v2/v2frame/popup/https://fixture.local/oauth/google`);
    Object.defineProperty(googleStart, "mode", { value: "navigate" });
    const googleResponse = await runtime.handleRequest(googleStart);
    assert.equal(googleResponse.status, 303);
    assert.equal(googleResponse.headers.get("set-cookie"), null);
    assert.equal(
      googleResponse.headers.get("location"),
      `${proxyBase}/frame/?token=v2frame#google=${encodeTargetUrl(GOOGLE_AUTH)}`,
    );
    assert.match(runtime.getOrCreateSession(proxyBase, "v2frame").cookieJar.getCookieHeader(
      "https://fixture.local/oauth/google"), /google_attempt=started/);

    // 6c. In-proxy OAuth callback persists HttpOnly app session cookie across Service Worker restart
    const member = new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/member`);
    assert.equal((await runtime.handleRequest(member)).status, 401);
    const authorize = new Request(`${proxyBase}/frame/v2/v2frame/popup/https://fixture.local/oauth/authorize`);
    Object.defineProperty(authorize, "mode", { value: "navigate" });
    const authRedirect = await runtime.handleRequest(authorize);
    assert.equal(authRedirect.status, 302);
    assert.equal(authRedirect.headers.get("set-cookie"), null);
    const callback = authRedirect.headers.get("location");
    assert.equal(callback,
      `${proxyBase}/frame/v2/v2frame/popup/https://fixture.local/oauth/callback?code=a%2Bb&state=test%2Fstate`);
    const callbackRequest = new Request(callback);
    Object.defineProperty(callbackRequest, "mode", { value: "navigate" });
    const authResult = await runtime.handleRequest(callbackRequest);
    assert.equal(authResult.status, 200);
    assert.equal(authResult.headers.get("set-cookie"), null);
    const restarted = createV2Runtime({ proxyBase, sessionStore });
    const memberResponse = await restarted.handleRequest(member);
    assert.equal(memberResponse.status, 200);
    assert.equal(await memberResponse.text(), "Fixture member");
    assert.deepEqual(await authResult.json(), {
      code: "a+b",
      state: "test/state",
      cookie: "oauth_state=fixture; v2_sid=secret_cookie_42",
    });
    const jar = restarted.getOrCreateSession(proxyBase, "v2frame").cookieJar;
    assert.doesNotMatch(jar.getCookieHeader("https://fixture.local/member", { includeHttpOnly: false }), /app_session/);
    assert.doesNotMatch(jar.getCookieHeader("https://other.example/member"), /app_session/);

    // Confirm Wormhole server SQLite cookies table stored ZERO cookies for the v2 user
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db.prepare("SELECT COUNT(*) AS cnt FROM cookies WHERE user_id = ?").get("u_frame");
      assert.equal(row.cnt, 0);
    } finally {
      db.close();
    }

    // 7. POST form submission, HEAD, and 204 null-body responses via Service Worker
    const postResp = await runtime.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/echo`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "msg=hello-sw-v2",
      }),
    );
    assert.equal(postResp.status, 200);
    assert.deepEqual(await postResp.json(), { method: "POST", body: "msg=hello-sw-v2" });

    const headResp = await runtime.handleRequest(new Request(navUrl, { method: "HEAD" }));
    assert.equal(headResp.status, 200);
    assert.equal((await headResp.arrayBuffer()).byteLength, 0);

    const emptyResp = await runtime.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/empty`),
    );
    assert.equal(emptyResp.status, 204);
    assert.equal(emptyResp.headers.get("x-empty"), "1");

    // 8. Encoded target mode (?token=v2frame&transport=v2&enc=1) hides target hostname in URLs
    const domEnc = createFakeDom("?token=v2frame&transport=v2&enc=1");
    domEnc.loc.origin = proxyBase;
    initFrame({
      doc: domEnc.doc,
      loc: domEnc.loc,
      win: domEnc.win,
      nav: { serviceWorker: swBridge.container },
      trustedCerts: pki.caPem,
    });
    domEnc.elements.get("#target-url").value = "https://fixture.local/page";
    await domEnc.elements.get("#browse-form").dispatchSubmit();
    const encNavUrl = domEnc.assignedUrls[0];
    assert.ok(encNavUrl.startsWith(`${proxyBase}/frame/v2/v2frame/e/`));
    assert.equal(encNavUrl.includes("fixture.local"), false);
    const encPageResp = await runtime.handleRequest(new Request(encNavUrl));
    assert.equal(encPageResp.status, 200);
    const encHtml = await encPageResp.text();
    assert.equal(encHtml.includes("https://fixture.local/style.css"), false);
    assert.ok(encHtml.includes(`${proxyBase}/frame/v2/v2frame/e/`));

    // 9. Depleted budget (1008 byte limit) surfaces clean 403 HTML response from Service Worker
    runtime.configureSession({
      proxyBase,
      token: "v2tiny",
      trustedCerts: pki.caPem,
    });
    const tinyResp = await runtime.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2tiny/https://fixture.local/bulk`),
    );
    assert.equal(tinyResp.status, 403);
    assert.match(await tinyResp.text(), /Byte limit reached/);

    // 10. Static serving of /rewriter.js, /js-rewriter.js, /js-runtime.js, /runtime-bundle.js, /frame/sw.js plus v1 /p/* route
    const swStatic = await fetch(`${proxyBase}/frame/sw.js`);
    assert.equal(swStatic.status, 200);
    assert.match(await swStatic.text(), /createV2Runtime/);

    const rewriterStatic = await fetch(`${proxyBase}/rewriter.js`);
    assert.equal(rewriterStatic.status, 200);
    assert.match(await rewriterStatic.text(), /rewriteDocument/);

    const caRootsStatic = await fetch(`${proxyBase}/ca-roots.pem`);
    assert.equal(caRootsStatic.status, 200);
    assert.match(caRootsStatic.headers.get("content-type") || "", /application\/x-pem-file/);
    assert.match(await caRootsStatic.text(), /-----BEGIN CERTIFICATE-----/);

    const jsRewriterStatic = await fetch(`${proxyBase}/js-rewriter.js`);
    assert.equal(jsRewriterStatic.status, 200);
    assert.match(await jsRewriterStatic.text(), /rewriteJs/);

    const jsRuntimeStatic = await fetch(`${proxyBase}/js-runtime.js`);
    assert.equal(jsRuntimeStatic.status, 200);
    assert.match(await jsRuntimeStatic.text(), /installWormholeRuntime/);

    const bundleStatic = await fetch(`${proxyBase}/runtime-bundle.js`);
    assert.equal(bundleStatic.status, 200);
    assert.match(await bundleStatic.text(), /buildClassicRuntimeBundle/);

    const v1Static = await fetch(`${proxyBase}/p/v2frame/https://fixture.local/page`);
    assert.equal(v1Static.status, 200);
    assert.match(await v1Static.text(), /https:\/\/fixture\.local\/style\.css/);

    // 11. JS rewriting, importmap, SRI/CSP stripping, on*/javascript:, Worker bootstrap, /frame/v2-runtime.js caching, cookie sync, and opt-out
    runtime.configureSession({
      proxyBase,
      token: "v2frame",
      encodeTarget: false,
      trustedCerts: pki.caPem,
    });
    runtime.handleMessage({
      type: "wormhole:v2-cookie-set",
      proxyBase,
      token: "v2frame",
      url: "https://fixture.local/page",
      cookie: "js_c=hello_from_page; Path=/",
    });

    const jsPageUrl = `${proxyBase}/frame/v2/v2frame/https://fixture.local/js-page`;
    const jsPageResp = await runtime.handleRequest(new Request(jsPageUrl));
    assert.equal(jsPageResp.status, 200);
    assert.equal(jsPageResp.headers.get("referrer-policy"), null);
    assert.equal(jsPageResp.headers.get("clear-site-data"), null);
    const jsPageHtml = await jsPageResp.text();
    assert.ok(jsPageHtml.includes('<head><script data-wormhole-config="1">window.__wormholeConfig='));
    assert.ok(jsPageHtml.includes('"cookies":"js_c=hello_from_page"'));
    assert.equal(jsPageHtml.includes("secret_cookie_42"), false);
    assert.equal(jsPageHtml.includes("integrity="), false);
    assert.equal(jsPageHtml.includes('http-equiv="Content-Security-Policy"'), false);
    assert.equal(jsPageHtml.includes('name="referrer"'), false);
    assert.ok(jsPageHtml.includes('data-wormhole-csp-disabled="Content-Security-Policy"'));
    assert.ok(jsPageHtml.includes('data-wormhole-referrer-disabled="referrer"'));

    // Origin, request.referrer, sec-fetch-site, and User-Agent forwarding/rewriting in sw.js
    const browserSwRuntime = createV2Runtime({
      proxyBase,
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    });
    browserSwRuntime.configureSession({ proxyBase, token: "v2frame", trustedCerts: pki.caPem });
    const originPostReq = {
      url: `${proxyBase}/frame/v2/v2frame/https://fixture.local/echo`,
      method: "POST",
      referrer: `${proxyBase}/frame/v2/v2frame/https://fixture.local/sorry/index`,
      headers: new Headers({
        origin: proxyBase,
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
      }),
      body: "a=1",
      arrayBuffer: async () => new TextEncoder().encode("a=1").buffer,
    };
    const originPostResp = await browserSwRuntime.handleRequest(originPostReq);
    assert.equal(originPostResp.status, 200);
    const lastEcho = tlsFixture.seenRequests.filter((r) => r.url === "/echo").at(-1);
    assert.equal(lastEcho.origin, "https://fixture.local");
    assert.equal(lastEcho.referer, "https://fixture.local/sorry/index");
    assert.equal(lastEcho.secFetchSite, "same-origin");
    assert.equal(lastEcho.userAgent, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0");
    assert.ok(jsPageHtml.includes('<script type="application/json">{"location":"stay"}</script>'));
    assert.ok(jsPageHtml.includes(`${proxyBase}/frame/v2/v2frame/https://fixture.local/vendor/pkg.js`));
    assert.ok(jsPageHtml.includes('"bare":"bare-pkg"'));
    assert.ok(jsPageHtml.includes("__wh$.checkLoc(location)"));
    assert.ok(jsPageHtml.includes("__wh$.setLocHref("));
    assert.ok(jsPageHtml.includes(`onclick="`));
    assert.ok(jsPageHtml.includes(`href="javascript:`));

    // Subsequent upstream request carries both HttpOnly v2_sid and JS-synced js_c
    const profileAfterCookie = await runtime.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/account/profile`),
    );
    const profileAfterJson = await profileAfterCookie.json();
    assert.match(profileAfterJson.cookie, /v2_sid=secret_cookie_42/);
    assert.match(profileAfterJson.cookie, /js_c=hello_from_page/);

    // /frame/v2-runtime.js served & cached across calls
    const rtResp1 = await runtime.handleRequest(new Request(`${proxyBase}/frame/v2-runtime.js`));
    assert.equal(rtResp1.status, 200);
    assert.equal(rtResp1.headers.get("content-type"), "text/javascript; charset=utf-8");
    const rtBody1 = await rtResp1.text();
    assert.ok(rtBody1.includes("WormholeLocation"));
    assert.equal(rtBody1, readFileSync(path.join(WEB_DIR, "frame/v2-runtime.js"), "utf8"));
    assert.equal(runtimeFetchCount, 1);

    const rtResp2 = await runtime.handleRequest(new Request(`${proxyBase}/frame/v2-runtime.js`));
    assert.equal(rtResp2.status, 200);
    assert.equal(await rtResp2.text(), rtBody1);
    const etag = rtResp1.headers.get("etag");
    assert.match(etag, /^"[0-9a-f]{64}"$/);
    const conditional = await runtime.handleRequest(new Request(`${proxyBase}/frame/v2-runtime.js`, {
      headers: { "If-None-Match": etag },
    }));
    assert.equal(conditional.status, 304);
    const head = await runtime.handleRequest(new Request(`${proxyBase}/frame/v2-runtime.js`, { method: "HEAD" }));
    assert.equal(head.headers.get("etag"), etag);
    assert.equal(head.body, null);
    assert.equal(runtimeFetchCount, 1);

    // Worker script request prepends synchronous worker runtime bootstrap
    const workerResp = await runtime.handleRequest({
      url: `${proxyBase}/frame/v2/v2frame/https://fixture.local/worker.js`,
      method: "GET",
      headers: new Headers(),
      body: null,
      destination: "worker",
    });
    assert.equal(workerResp.status, 200);
    const workerText = await workerResp.text();
    assert.ok(workerText.startsWith("self.__wormholeConfig="));
    assert.ok(workerText.includes(`importScripts("${proxyBase}/frame/v2-runtime.js")`));
    assert.ok(workerText.includes("__wh$.checkLoc(location)"));

    // Malformed upstream JS falls back cleanly without crashing
    const badJsResp = await runtime.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/bad.js`),
    );
    assert.equal(badJsResp.status, 200);
    assert.equal(await badJsResp.text(), "function broken( {");

    // Opt-out via enableJsRewriting: false leaves scripts, SRI, CSP, and handlers untouched
    const noJsRuntime = createV2Runtime({ proxyBase, enableJsRewriting: false });
    noJsRuntime.configureSession({ proxyBase, token: "v2frame", trustedCerts: pki.caPem });
    const noJsResp = await noJsRuntime.handleRequest(new Request(jsPageUrl));
    assert.equal(noJsResp.status, 200);
    const noJsHtml = await noJsResp.text();
    assert.equal(noJsHtml.includes("data-wormhole-config"), false);
    assert.equal(noJsHtml.includes("v2-runtime.js"), false);
    assert.ok(noJsHtml.includes('integrity="sha384-test"'));
    assert.ok(noJsHtml.includes('http-equiv="Content-Security-Policy"'));
    assert.ok(noJsHtml.includes('var cur = location.href; location = "/after-js";'));

    // 12. Custom-domain static allowlist serves /js-rewriter.js, /js-runtime.js, and /runtime-bundle.js
    const dbWrite = new DatabaseSync(dbPath);
    try {
      dbWrite
        .prepare(
          "UPDATE embedders SET custom_domain_mode='subdomain', custom_domain_scheme='https', custom_domain_host='proxy.embedder.test', custom_domain_verified=1 WHERE id='emb_tiny'",
        )
        .run();
    } finally {
      dbWrite.close();
    }
    const fetchWithCustomHost = (reqPath) =>
      new Promise((resolve, reject) => {
        const req = http.request(
          {
            host: server.host,
            port: server.port,
            path: reqPath,
            headers: { Host: "proxy.embedder.test" },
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

    for (const staticPath of ["/js-rewriter.js", "/js-runtime.js", "/runtime-bundle.js", "/ca-roots.pem"]) {
      const hit = await fetchWithCustomHost(staticPath);
      assert.equal(hit.status, 200, `Expected 200 for custom-domain ${staticPath}`);
    }
    const blockedDash = await fetchWithCustomHost("/dashboard/");
    assert.equal(blockedDash.status, 403);

    // 13. Free-demo session token works with /frame/?autonav=1&bridge=1 and /t/<token>/... v2 tunnel
    const freeToken = "free_demo_v2_tok";
    const freeHash = createHash("sha256").update(freeToken).digest("hex");
    const nowNs = BigInt(Date.now()) * 1000000n;
    const expiryNs = nowNs + 600n * 1000000000n;
    const dbDemo = new DatabaseSync(dbPath);
    try {
      dbDemo
        .prepare("INSERT INTO free_demo_sessions (token_hash, embedder_id, expiry_ns) VALUES (?, 'emb_tiny', ?)")
        .run(freeHash, expiryNs);
    } finally {
      dbDemo.close();
    }

    const frameDemoResp = await fetch(`${proxyBase}/frame/?token=${freeToken}&url=${encodeURIComponent("https://fixture.local/js-page")}&autonav=1&bridge=1`);
    assert.equal(frameDemoResp.status, 200);

    const freeSwRuntime = createV2Runtime({ proxyBase });
    const freeSwBridge = createMockServiceWorkerBridge(freeSwRuntime);
    const domAuto = createFakeDom(`?token=${freeToken}&url=${encodeURIComponent("https://fixture.local/js-page")}&autonav=1&bridge=1`);
    domAuto.loc.origin = proxyBase;
    const parentMsgs = [];
    domAuto.win.parent = { postMessage: (msg) => parentMsgs.push(msg) };
    domAuto.loc.replace = (u) => domAuto.assignedUrls.push(u);
    const autoState = initFrame({
      doc: domAuto.doc,
      loc: domAuto.loc,
      win: domAuto.win,
      nav: { serviceWorker: freeSwBridge.container },
      trustedCerts: pki.caPem,
    });
    assert.equal(autoState.transportMode, "v2");
    assert.equal(autoState.autoNav, true);
    assert.equal(autoState.bridge, true);
    await autoState.autoNavPromise;
    assert.deepEqual(domAuto.assignedUrls, [`${proxyBase}/frame/v2/${freeToken}/https://fixture.local/js-page`]);
    const loadingMsg = parentMsgs.find((m) => m.type === "wormhole:loading");
    assert.ok(loadingMsg, "expected wormhole:loading message to parent");
    assert.equal(loadingMsg.url, "https://fixture.local/js-page");

    const freePageResp = await freeSwRuntime.handleRequest(new Request(domAuto.assignedUrls[0]));
    assert.equal(freePageResp.status, 200);
    const freePageHtml = await freePageResp.text();
    assert.ok(freePageHtml.includes('"bridge":true'));

    // Burst 12 concurrent requests on free_demo (session_inflight_cap = 6); SW queuing prevents 503 BUSY.
    const burst = await Promise.all(
      Array.from({ length: 12 }, () =>
        freeSwRuntime.handleRequest(
          new Request(`${proxyBase}/frame/v2/${freeToken}/https://fixture.local/style.css`),
        ),
      ),
    );
    for (const r of burst) {
      assert.equal(r.status, 200);
      await r.arrayBuffer();
    }

    // Close free-demo tunnel and verify free_demo_quotas recorded bytes and 1 request
    freeSwRuntime.closeAll(1000, "done");
    await new Promise((r) => setTimeout(r, 400));
    const dbQuotaCheck = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const q = dbQuotaCheck.prepare("SELECT bytes_used, requests_used FROM free_demo_quotas WHERE embedder_id = 'emb_tiny'").get();
      assert.ok(q && q.bytes_used > 0, "expected free_demo_quotas bytes_used > 0");
      assert.ok(q.requests_used >= 1, "expected free_demo_quotas requests_used >= 1");
    } finally {
      dbQuotaCheck.close();
    }

    // 14. Proxied WebSocket via installWormholeRuntime + /ws-client.js + SW handshake cookie sync
    const wsStatic = await fetch(`${proxyBase}/ws-client.js`);
    assert.equal(wsStatic.status, 200);
    assert.match(await wsStatic.text(), /WormholeWebSocket/);

    const wsPageWin = {
      location: { href: `${proxyBase}/frame/v2/v2frame/https://fixture.local/page`, origin: proxyBase },
      navigator: { serviceWorker: swBridge.container, userAgent: "WormholeFrameE2E/1.0" },
      WebSocket: globalThis.WebSocket,
      MessageChannel: globalThis.MessageChannel,
      Event: globalThis.Event,
      MessageEvent: globalThis.MessageEvent,
      CloseEvent: globalThis.CloseEvent,
      DOMException: globalThis.DOMException,
      document: { URL: `${proxyBase}/frame/v2/v2frame/https://fixture.local/page`, cookie: "" },
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    wsPageWin.self = wsPageWin;
    wsPageWin.window = wsPageWin;
    installWormholeRuntime(wsPageWin, {
      proxyBase,
      token: "v2frame",
      documentUrl: "https://fixture.local/page",
    });

    const proxiedWs = new wsPageWin.WebSocket("/ws-chat", ["chat"]);
    const wsMsg = await new Promise((resolve, reject) => {
      proxiedWs.addEventListener("open", () => proxiedWs.send("hi-from-page"));
      proxiedWs.addEventListener("message", (ev) => resolve({ data: ev.data, origin: ev.origin }));
      proxiedWs.addEventListener("error", () => reject(new Error("proxied ws error")));
    });
    assert.deepEqual(wsMsg, { data: "ws-echo:hi-from-page", origin: "wss://fixture.local" });
    const wsUpgradeSeen = tlsFixture.seenRequests.filter((r) => r.method === "UPGRADE").at(-1);
    assert.match(wsUpgradeSeen.cookie, /v2_sid=secret_cookie_42/);
    assert.equal(wsUpgradeSeen.origin, "https://fixture.local");
    assert.equal(wsUpgradeSeen.protocol, "chat");
    proxiedWs.close(1000, "bye");
    await new Promise((resolve) => proxiedWs.addEventListener("close", resolve, { once: true }));

    // 101 Set-Cookie persisted into SW WormholeCookieJar (visible to next HTTP request)
    const afterWsProfile = await runtime.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/account/profile`),
    );
    const afterWsJson = await afterWsProfile.json();
    assert.match(afterWsJson.cookie, /ws_sid=ws_secret_99/);

    // 15. CAPTCHA / anti-bot fidelity: custom headers, synthesized Origin/Sec-Fetch/Accept-Language,
    // empty-body Content-Length: 0, non-HttpOnly Set-Cookie sync, and session/cookie restore across SW restart
    const persistedStore = new Map();
    const sharedStore = {
      async get(k) {
        return persistedStore.has(k) ? persistedStore.get(k) : null;
      },
      async put(record) {
        persistedStore.set(record.key, record);
      },
      async del(k) {
        persistedStore.delete(k);
      },
    };
    const cookieSyncEvents = [];
    const capSw = createV2Runtime({
      proxyBase,
      sessionStore: sharedStore,
      onCookieSync: (ev) => cookieSyncEvents.push(ev),
    });
    capSw.configureSession({
      proxyBase,
      token: "v2frame",
      trustedCerts: pki.caPem,
    });

    // Simulate Chromium SW Request where forbidden Origin, Accept-Language, and Sec-Fetch-* were stripped,
    // while custom X-Same-Domain and X-Goog-Api-Key headers are present on an empty-body POST.
    const recaptchaResp = await capSw.handleRequest({
      url: `${proxyBase}/frame/v2/v2frame/https://fixture.local/recaptcha-like`,
      method: "POST",
      headers: new Headers({
        "X-Same-Domain": "1",
        "X-Goog-Api-Key": "test-key-xyz",
      }),
      referrer: `${proxyBase}/frame/v2/v2frame/https://fixture.local/page`,
      destination: "empty",
      mode: "cors",
      body: null,
    });
    assert.equal(recaptchaResp.status, 200);
    const rcJson = await recaptchaResp.json();
    assert.equal(rcJson.origin, "https://fixture.local");
    assert.ok(rcJson.acceptLanguage.length > 0, "expected synthesized Accept-Language");
    assert.equal(rcJson.secFetchSite, "same-origin");
    assert.equal(rcJson.secFetchMode, "cors");
    assert.equal(rcJson.secFetchDest, "empty");
    assert.equal(rcJson.contentLength, "0");
    assert.equal(rcJson.xSameDomain, "1");
    assert.equal(rcJson.xGoogApiKey, "test-key-xyz");

    // Non-HttpOnly Set-Cookie triggers wormhole:v2-cookie-sync without leaking HttpOnly _GRECAPTCHA
    assert.equal(cookieSyncEvents.length, 1);
    assert.deepEqual(cookieSyncEvents[0].cookies, ["rc_vis=client_vis_2; Path=/; Secure"]);

    // Recreate a fresh SW runtime after simulated termination using only the persisted sessionStore
    const restartedSw = createV2Runtime({
      proxyBase,
      sessionStore: sharedStore,
    });
    const afterRestartResp = await restartedSw.handleRequest(
      new Request(`${proxyBase}/frame/v2/v2frame/https://fixture.local/account/profile`),
    );
    assert.equal(afterRestartResp.status, 200);
    const afterRestartJson = await afterRestartResp.json();
    assert.match(afterRestartJson.cookie, /_GRECAPTCHA=http_only_tok_1/);
    assert.match(afterRestartJson.cookie, /rc_vis=client_vis_2/);
  } finally {
    await Promise.all([stopProc(server.proc), tlsFixture.close()]);
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

function encodeWsServerFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    throw new Error("payload too large for test helper");
  }
  return Buffer.concat([hdr, payloadBuf]);
}

function attachMockWsFrameReader(socket, onMessage, onClose) {
  let buf = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const op = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      let payload = buf.subarray(off + maskLen, off + maskLen + len);
      if (masked) {
        const mask = buf.subarray(off, off + 4);
        const unmasked = Buffer.alloc(len);
        for (let i = 0; i < len; i += 1) unmasked[i] = payload[i] ^ mask[i & 3];
        payload = unmasked;
      }
      buf = buf.subarray(off + maskLen + len);
      if (op === 0x8) {
        socket.write(encodeWsServerFrame(0x8, payload.subarray(0, 2)));
        socket.end();
        onClose?.();
        return;
      }
      if (op === 0x1) {
        onMessage(payload.toString("utf8"));
      }
    }
  });
}

test("Hybrid Remote Chromium: capabilities routing, js-runtime popup routing, real WS frame/ack/handoff, and persisted SW cookie import", async () => {
  const seenCapabilitiesCalls = [];
  const receivedWsMessages = [];
  let activeWsSocket = null;
  let capabilitiesEnabled = true;

  const mockRemoteServer = http.createServer((req, res) => {
    if (req.url === "/r/rc_tok/capabilities") {
      seenCapabilitiesCalls.push(req.url);
      if (!capabilitiesEnabled) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not enabled" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        enabled: true,
        origins: ["accounts.google.com", "auth.example.test"],
        stayOrigins: ["accounts.google.com"],
        wsPath: "/r/rc_tok/ws",
        maxWidth: 1920,
        maxHeight: 1080,
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  mockRemoteServer.on("upgrade", (req, socket) => {
    if (req.url !== "/r/rc_tok/ws" || req.headers["sec-websocket-protocol"] !== REMOTE_SUBPROTOCOL) {
      socket.destroy();
      return;
    }
    const accept = createHash("sha1")
      .update(String(req.headers["sec-websocket-key"]) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write([
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
      `Sec-WebSocket-Protocol: ${REMOTE_SUBPROTOCOL}`,
      "",
      "",
    ].join("\r\n"));
    activeWsSocket = socket;
    attachMockWsFrameReader(socket, (text) => {
      const msg = JSON.parse(text);
      receivedWsMessages.push(msg);
      if (msg.type === "init") {
        socket.write(encodeWsServerFrame(0x1, Buffer.from(JSON.stringify({
          type: "ready",
          url: msg.url,
          width: msg.width,
          height: msg.height,
        }))));
        const pkt = encodeRemoteFramePacket({
          format: REMOTE_FRAME_FORMAT_JPEG,
          frameId: 11,
          width: 1280,
          height: 720,
          payload: new Uint8Array([0xff, 0xd8, 0xff, 0xd9]),
        });
        socket.write(encodeWsServerFrame(0x2, Buffer.from(pkt)));
        socket.write(encodeWsServerFrame(0x1, Buffer.from(JSON.stringify({
          type: "nav",
          url: msg.url,
          title: "Sign in - Google Accounts",
          canGoBack: false,
          canGoForward: false,
        }))));
      } else if (msg.type === "ack" && msg.frameId === 11) {
        socket.write(encodeWsServerFrame(0x1, Buffer.from(JSON.stringify({
          type: "handoff",
          url: "https://app.example.test/oauth/done?code=ok",
          title: "App Home",
          cookies: [
            {
              name: "app_auth_session",
              value: "rc_secret_session_1",
              domain: "app.example.test",
              path: "/",
              secure: true,
              httpOnly: true,
              sameSite: "Lax",
              expires: Math.floor(Date.now() / 1000) + 3600,
            },
            {
              name: "app_vis",
              value: "visible_user_1",
              domain: ".example.test",
              path: "/",
              secure: true,
              httpOnly: false,
              sameSite: "Lax",
              expires: 0,
            },
          ],
        }))));
      }
    });
  });

  await new Promise((resolve) => mockRemoteServer.listen(0, "127.0.0.1", resolve));
  const port = mockRemoteServer.address().port;
  const proxyBase = `http://127.0.0.1:${port}`;

  try {
    // 1. When capabilities return 404 / disabled, sw.js preserves #google= fallback
    capabilitiesEnabled = false;
    const disabledSw = createV2Runtime({ proxyBase, persistState: false });
    disabledSw.configureSession({ proxyBase, token: "rc_tok", bridge: true, encodeTarget: true });
    const fallbackRes = await disabledSw.handleRequest({
      url: buildV2ProxyUrl(proxyBase, "rc_tok", GOOGLE_AUTH, { encodeTarget: true }).url,
      method: "GET",
      mode: "navigate",
      headers: new Headers(),
    });
    assert.equal(fallbackRes.status, 303);
    assert.equal(
      fallbackRes.headers.get("location"),
      `${proxyBase}/frame/?token=rc_tok#google=${encodeTargetUrl(GOOGLE_AUTH)}`,
    );

    // 2. When capabilities return enabled=true, sw.js caches capabilities and redirects to #remote=
    capabilitiesEnabled = true;
    const savedSessions = new Map();
    const sessionStore = {
      get: async (k) => savedSessions.get(k) || null,
      put: async (rec) => {
        await new Promise((r) => setImmediate(r));
        savedSessions.set(rec.key, structuredClone(rec));
      },
    };
    const sw = createV2Runtime({ proxyBase, sessionStore });
    const sess = sw.configureSession({ proxyBase, token: "rc_tok", bridge: true, encodeTarget: true });
    sess.cookieJar.setCookie("https://app.example.test/login", "pre_auth=tok_before; Path=/; HttpOnly; Secure");

    seenCapabilitiesCalls.length = 0;
    const remoteAuthRes = await sw.handleRequest({
      url: buildV2ProxyUrl(proxyBase, "rc_tok", GOOGLE_AUTH, { encodeTarget: true }).url,
      method: "GET",
      mode: "navigate",
      headers: new Headers(),
    });
    assert.equal(remoteAuthRes.status, 303);
    assert.equal(
      remoteAuthRes.headers.get("location"),
      `${proxyBase}/frame/?token=rc_tok&bridge=1&enc=1#remote=${encodeTargetUrl(GOOGLE_AUTH)}`,
    );

    // Custom remote origin also redirects to #remote= and caches capabilities per runtime instance
    const customAuthRes = await sw.handleRequest({
      url: buildV2ProxyUrl(proxyBase, "rc_tok", "https://auth.example.test/sso", { encodeTarget: true }).url,
      method: "GET",
      mode: "navigate",
      headers: new Headers(),
    });
    assert.equal(customAuthRes.status, 303);
    assert.equal(
      customAuthRes.headers.get("location"),
      `${proxyBase}/frame/?token=rc_tok&bridge=1&enc=1#remote=${encodeTargetUrl("https://auth.example.test/sso")}`,
    );
    assert.equal(seenCapabilitiesCalls.length, 1);

    // 3. js-runtime window.open routes remote origins into #remote= when enabled, #google= when disabled
    const popupSources = [];
    function makeMockDomForPopup() {
      const makeNode = (tag) => {
        const attrs = new Map();
        const children = [];
        return {
          tagName: tag.toUpperCase(),
          nodeType: 1,
          children,
          isConnected: true,
          contentWindow: { location: { href: "about:blank" }, postMessage() {} },
          setAttribute(k, v) {
            attrs.set(k, String(v));
            if (tag === "iframe" && k === "src") popupSources.push(String(v));
          },
          getAttribute: (k) => attrs.get(k) || null,
          appendChild: (c) => children.push(c),
          addEventListener() {},
          style: {},
        };
      };
      const body = makeNode("body");
      return { body, documentElement: body, createElement: makeNode, querySelector: () => null };
    }

    const remoteWin = {
      location: { href: `${proxyBase}/frame/v2/rc_tok/https://app.example.test/`, origin: proxyBase },
      navigator: { userAgent: "Test" },
      document: makeMockDomForPopup(),
      open: () => null,
      addEventListener() {},
      removeEventListener() {},
    };
    remoteWin.self = remoteWin;
    remoteWin.window = remoteWin;
    installWormholeRuntime(remoteWin, {
      proxyBase,
      token: "rc_tok",
      encodeTarget: true,
      documentUrl: "https://app.example.test/",
      remoteChromium: { enabled: true, origins: ["accounts.google.com", "auth.example.test"] },
    });
    remoteWin.open("https://auth.example.test/sso?p=1", "ssoPopup", "width=500,height=600");
    assert.equal(popupSources.length, 1);
    assert.equal(
      popupSources[0],
      `${proxyBase}/frame/?token=rc_tok&enc=1&popup=1#remote=${encodeTargetUrl("https://auth.example.test/sso?p=1")}`,
    );

    // 4. Full frame.js -> SW cookie export -> real WS Remote Chromium -> frame/ack -> handoff -> SW cookie import -> v2 navigation
    const swBridge = createMockServiceWorkerBridge(sw);
    const parentMsgs = [];
    const frameNavs = [];
    const makeRemoteDomEl = (id) => {
      const listeners = new Map();
      return {
        id,
        hidden: true,
        disabled: false,
        textContent: "",
        title: "",
        value: "",
        width: 1280,
        height: 720,
        clientWidth: 1280,
        clientHeight: 720,
        getBoundingClientRect: () => ({ left: 0, top: 0, width: 1280, height: 720 }),
        getContext: () => ({ drawImage() {} }),
        addEventListener(t, fn) {
          if (!listeners.has(t)) listeners.set(t, []);
          listeners.get(t).push(fn);
        },
        removeEventListener() {},
        removeAttribute(k) { delete this[k]; },
      };
    };
    const els = Object.fromEntries([
      "#demo-mode", "#session-mode", "#result", "#browse-form", "#target-url",
      "#google-accounts", "#google-link", "#open-fixture", "#remote-viewport",
      "#remote-back", "#remote-forward", "#remote-reload", "#remote-return",
      "#remote-status", "#remote-url", "#remote-banner", "#remote-canvas",
    ].map((id) => [id, makeRemoteDomEl(id)]));

    let handoffNavResolve;
    const handoffNavPromise = new Promise((r) => { handoffNavResolve = r; });

    const remoteFrameState = initFrame({
      doc: {
        title: "Browse | Wormhole",
        documentElement: { dataset: {} },
        querySelector: (s) => els[s] || null,
      },
      loc: {
        protocol: "http:",
        origin: `http://127.0.0.1:${port}`,
        pathname: "/frame/",
        search: "?token=rc_tok&bridge=1&enc=1",
        hash: "#remote=" + encodeTargetUrl(GOOGLE_AUTH),
        assign: (u) => { frameNavs.push(u); handoffNavResolve(u); },
        replace: (u) => { frameNavs.push(u); handoffNavResolve(u); },
      },
      win: {
        innerWidth: 1280,
        innerHeight: 720,
        devicePixelRatio: 1,
        parent: { postMessage: (m) => parentMsgs.push(m) },
        addEventListener() {},
        removeEventListener() {},
      },
      nav: { serviceWorker: swBridge.container },
      WebSocketImpl: globalThis.WebSocket,
    });

    await remoteFrameState.remotePromise;
    const handoffUrl = await handoffNavPromise;
    assert.equal(
      handoffUrl,
      `${proxyBase}/frame/v2/rc_tok/e/${encodeTargetUrl("https://app.example.test/oauth/done?code=ok")}`,
    );

    // Verify init received pre_auth HttpOnly cookie and ack was sent for binary frameId 11
    const initMsg = receivedWsMessages.find((m) => m.type === "init");
    assert.ok(initMsg);
    assert.equal(initMsg.url, GOOGLE_AUTH);
    assert.equal(initMsg.cookies.some((c) => c.name === "pre_auth" && c.value === "tok_before" && c.httpOnly === true), true);
    assert.equal(receivedWsMessages.some((m) => m.type === "ack" && m.frameId === 11), true);
    assert.equal(parentMsgs.some((m) => m.type === "wormhole:navigated" && m.title === "Sign in - Google Accounts"), true);

    // Verify persisted cookie import across a fresh Service Worker runtime instance
    const restartedSw = createV2Runtime({ proxyBase, sessionStore });
    const restoredSession = await restartedSw.restoreSession(proxyBase, "rc_tok", true);
    const cookieHeader = restoredSession.cookieJar.getCookieHeader("https://app.example.test/oauth/done", { includeHttpOnly: true });
    assert.match(cookieHeader, /pre_auth=tok_before/);
    assert.match(cookieHeader, /app_auth_session=rc_secret_session_1/);
    assert.match(cookieHeader, /app_vis=visible_user_1/);
    assert.doesNotMatch(
      restoredSession.cookieJar.getCookieHeader("https://app.example.test/oauth/done", { includeHttpOnly: false }),
      /app_auth_session/,
    );
  } finally {
    activeWsSocket?.destroy();
    await new Promise((resolve) => mockRemoteServer.close(resolve));
  }
});
