import assert from "node:assert/strict";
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
import { buildFrameNavigationUrl, ensureV2ServiceWorker, initFrame } from "./frame.js";
import { createV2Runtime } from "./sw.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const WEB_DIR = path.join(REPO_ROOT, "web");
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
      if (msg && msg.type === "wormhole:v2-init") {
        const configured = runtime.configureSession(msg);
        if (ports && ports[0]) {
          ports[0].postMessage({
            type: "wormhole:v2-ready",
            ok: Boolean(configured),
          });
        }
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
    const runtime = createV2Runtime({ proxyBase });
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

    // 2. Submit target URL in the frame form -> navigates to local /frame/v2/<token>/...
    dom.elements.get("#target-url").value = "https://fixture.local/page";
    await dom.elements.get("#browse-form").dispatchSubmit();
    assert.equal(dom.assignedUrls.length, 1);
    const navUrl = dom.assignedUrls[0];
    assert.equal(navUrl, `${proxyBase}/frame/v2/v2frame/https://fixture.local/page`);

    // 3. Service Worker handles navigation through WormholeHttpClient -> TLS -> /t/v2frame/fixture.local:443
    const pageResp = await runtime.handleRequest(new Request(navUrl));
    assert.equal(pageResp.status, 200);
    assert.equal(pageResp.headers.get("x-frame-options"), null);
    assert.equal(pageResp.headers.get("content-security-policy"), null);
    const pageHtml = await pageResp.text();

    // Verify HTML/CSS/URL rewriter rules (including <base>, meta refresh, srcset, inline style, <style>, and unchanged <script>)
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

    // 10. Static serving of /rewriter.js and /frame/sw.js plus v1 /p/* route remain intact
    const swStatic = await fetch(`${proxyBase}/frame/sw.js`);
    assert.equal(swStatic.status, 200);
    assert.match(await swStatic.text(), /createV2Runtime/);

    const rewriterStatic = await fetch(`${proxyBase}/rewriter.js`);
    assert.equal(rewriterStatic.status, 200);
    assert.match(await rewriterStatic.text(), /rewriteDocument/);

    const v1Static = await fetch(`${proxyBase}/p/v2frame/https://fixture.local/page`);
    assert.equal(v1Static.status, 200);
    assert.match(await v1Static.text(), /https:\/\/fixture\.local\/style\.css/);
  } finally {
    await Promise.all([stopProc(server.proc), tlsFixture.close()]);
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
