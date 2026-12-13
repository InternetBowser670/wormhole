import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  buildSessionProxyUrl,
  buildTunnelUrl,
  decodeTargetUrl,
  encodeTargetUrl,
  normalizeTunnelTarget,
} from "../url.js";
import {
  attachTunnelBridge,
  TUNNEL_SUBPROTOCOL,
  WormholeTransport,
  WormholeTunnelStream,
} from "../tunnel.js";
import {
  formatSessionError,
  initFrame,
  parseFrameParams,
  parseTransportMode,
  resolveProxyBase,
  resolveProxyOrigin,
} from "./frame.js";

const origin = "https://wormhole.test";
const token = "sess_0123456789abcdef";

test("buildSessionProxyUrl accepts valid https and http URLs", () => {
  assert.deepEqual(
    buildSessionProxyUrl(origin, token, "https://example.com/page"),
    {
      ok: true,
      url: "https://wormhole.test/p/sess_0123456789abcdef/https://example.com/page",
      target: "https://example.com/page",
    },
  );

  assert.deepEqual(
    buildSessionProxyUrl(origin + "/", token, "  http://example.com/path  "),
    {
      ok: true,
      url: "https://wormhole.test/p/sess_0123456789abcdef/http://example.com/path",
      target: "http://example.com/path",
    },
  );
});

test("buildSessionProxyUrl preserves query strings and fragments", () => {
  const res = buildSessionProxyUrl(
    origin,
    token,
    "https://example.com/docs/search?q=wormhole&page=2#results",
  );
  assert.deepEqual(res, {
    ok: true,
    url: "https://wormhole.test/p/sess_0123456789abcdef/https://example.com/docs/search?q=wormhole&page=2#results",
    target: "https://example.com/docs/search?q=wormhole&page=2#results",
  });
});

test("buildSessionProxyUrl normalizes bare domains and host:port inputs to https", () => {
  assert.deepEqual(
    buildSessionProxyUrl(origin, token, "example.com"),
    {
      ok: true,
      url: "https://wormhole.test/p/sess_0123456789abcdef/https://example.com/",
      target: "https://example.com/",
    },
  );

  assert.deepEqual(
    buildSessionProxyUrl(origin, token, "example.com/docs?tab=1#top"),
    {
      ok: true,
      url: "https://wormhole.test/p/sess_0123456789abcdef/https://example.com/docs?tab=1#top",
      target: "https://example.com/docs?tab=1#top",
    },
  );

  assert.deepEqual(
    buildSessionProxyUrl(origin, token, "example.com:8443/app"),
    {
      ok: true,
      url: "https://wormhole.test/p/sess_0123456789abcdef/https://example.com:8443/app",
      target: "https://example.com:8443/app",
    },
  );
});

test("buildSessionProxyUrl rejects non-http(s) schemes", () => {
  for (const input of [
    "javascript:alert(1)",
    "JavaScript:void(0)",
    "data:text/html,<h1>x</h1>",
    "file:///etc/passwd",
    "blob:https://example.com/uuid",
    "mailto:ops@example.com",
    "ftp://example.com/archive.tar.gz",
  ]) {
    assert.deepEqual(
      buildSessionProxyUrl(origin, token, input),
      { ok: false, reason: "bad-scheme" },
      `expected bad-scheme for ${input}`,
    );
  }
});

test("buildSessionProxyUrl validates empty input, missing origin, missing token, and invalid URLs", () => {
  assert.deepEqual(buildSessionProxyUrl(origin, token, ""), {
    ok: false,
    reason: "empty",
  });
  assert.deepEqual(buildSessionProxyUrl(origin, token, "   "), {
    ok: false,
    reason: "empty",
  });
  assert.deepEqual(buildSessionProxyUrl("", token, "https://example.com"), {
    ok: false,
    reason: "missing-origin",
  });
  assert.deepEqual(buildSessionProxyUrl("/", token, "https://example.com"), {
    ok: false,
    reason: "missing-origin",
  });
  assert.deepEqual(buildSessionProxyUrl(origin, "", "https://example.com"), {
    ok: false,
    reason: "missing-token",
  });
  assert.deepEqual(buildSessionProxyUrl(origin, token, "not a url"), {
    ok: false,
    reason: "invalid-url",
  });
  assert.deepEqual(buildSessionProxyUrl(origin, token, "singleword"), {
    ok: false,
    reason: "invalid-url",
  });
  assert.deepEqual(buildSessionProxyUrl(origin, token, "https://"), {
    ok: false,
    reason: "invalid-url",
  });
});

test("buildSessionProxyUrl encodes special characters in token", () => {
  const res = buildSessionProxyUrl(origin, "tok/a+b?c", "https://example.com/");
  assert.deepEqual(res, {
    ok: true,
    url: "https://wormhole.test/p/tok%2Fa%2Bb%3Fc/https://example.com/",
    target: "https://example.com/",
  });
});

test("parseFrameParams distinguishes demo mode from live session mode", () => {
  assert.deepEqual(parseFrameParams(""), {
    token: "demo",
    isLiveSession: false,
    initialUrl: "",
    encodeTarget: false,
    autoNav: false,
    bridge: false,
    bridgeOrigin: "",
  });
  assert.deepEqual(parseFrameParams("?token=demo"), {
    token: "demo",
    isLiveSession: false,
    initialUrl: "",
    encodeTarget: false,
    autoNav: false,
    bridge: false,
    bridgeOrigin: "",
  });
  assert.deepEqual(
    parseFrameParams("?token=live_tok_123&url=https%3A%2F%2Fexample.com%2Fstart"),
    {
      token: "live_tok_123",
      isLiveSession: true,
      initialUrl: "https://example.com/start",
      encodeTarget: false,
      autoNav: false,
      bridge: false,
      bridgeOrigin: "",
    },
  );
  assert.deepEqual(
    parseFrameParams("?token=live_tok_123&enc=1&autonav=1&bridge=1&bridge_origin=https%3A%2F%2Fsite.example"),
    {
      token: "live_tok_123",
      isLiveSession: true,
      initialUrl: "",
      encodeTarget: true,
      autoNav: true,
      bridge: true,
      bridgeOrigin: "https://site.example",
    },
  );
});

test("resolveProxyOrigin prefers http(s) location.origin and falls back to backendOrigin", () => {
  assert.equal(
    resolveProxyOrigin(
      { protocol: "https:", origin: "https://proxy.embedder.example", pathname: "/frame/" },
      "https://wormhole-api.internetbowser.com",
    ),
    "https://proxy.embedder.example",
  );
  assert.equal(
    resolveProxyBase(
      { protocol: "https:", origin: "https://embedder.example", pathname: "/portal/frame/" },
      "https://wormhole-api.internetbowser.com",
    ),
    "https://embedder.example/portal",
  );
  assert.equal(
    resolveProxyBase(
      { protocol: "https:", origin: "https://embedder.example", pathname: "/a/b/frame/index.html" },
      "https://wormhole-api.internetbowser.com",
    ),
    "https://embedder.example/a/b",
  );
  assert.equal(
    resolveProxyOrigin(
      { protocol: "file:", origin: "null" },
      "https://wormhole-api.internetbowser.com/",
    ),
    "https://wormhole-api.internetbowser.com",
  );
});

test("buildSessionProxyUrl supports path-rewrite prefixes and base64url encoded targets", () => {
  const target = "https://hidden-site.example/docs?q=1&p=2";
  const encoded = encodeTargetUrl(target);
  assert.ok(!encoded.includes("hidden-site"));
  assert.ok(!encoded.includes("="));
  assert.equal(decodeTargetUrl(encoded), target);
  assert.equal(decodeTargetUrl("!!!bad!!!"), null);
  assert.equal(decodeTargetUrl("YR"), null);
  assert.equal(decodeTargetUrl("YWF"), null);
  assert.equal(decodeTargetUrl("_w"), null); // Invalid UTF-8.

  const res = buildSessionProxyUrl(
    "https://embedder.example/portal",
    token,
    target + "#section",
    { encodeTarget: true },
  );
  assert.deepEqual(res, {
    ok: true,
    url: `https://embedder.example/portal/p/${token}/e/${encoded}#section`,
    target: target + "#section",
  });
});

test("formatSessionError returns clear messages for every error reason", () => {
  for (const reason of ["empty", "missing-origin", "missing-token", "bad-scheme", "invalid-url"]) {
    const msg = formatSessionError(reason);
    assert.equal(typeof msg, "string");
    assert.ok(msg.length > 0);
  }
});

test("frame shell HTML preserves demo controls and exposes live session form", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  const css = readFileSync(new URL("./frame.css", import.meta.url), "utf8");
  assert.match(html, /id="open-fixture"/);
  assert.match(html, /https:\/\/fixture\.local\/page/);
  assert.match(html, /id="browse-form"/);
  assert.match(html, /id="target-url"/);
  assert.match(html, /id="result"/);
  assert.match(html, /dataset\.autonav\s*=\s*"1"/);
  assert.match(css, /:root\[data-autonav="1"\]\s+#demo-mode/);
  assert.match(css, /:root\[data-autonav="1"\]\s+#session-mode/);
});

test("initFrame keeps #demo-mode and #session-mode hidden when autonav=1 has an initial URL", async () => {
  function makeEl() {
    return {
      hidden: false,
      value: "",
      textContent: "",
      dataset: {},
      addEventListener: () => {},
    };
  }
  function setup(search) {
    const els = {
      "#demo-mode": makeEl(),
      "#session-mode": makeEl(),
      "#result": makeEl(),
      "#browse-form": makeEl(),
      "#target-url": makeEl(),
      "#open-fixture": makeEl(),
    };
    const doc = {
      documentElement: { dataset: {} },
      querySelector: (s) => els[s] || null,
    };
    const loc = {
      origin: "https://wormhole.test",
      pathname: "/frame/",
      search,
      assign: () => {},
      replace: () => {},
    };
    const win = { addEventListener: () => {} };
    const state = initFrame({ doc, loc, win, nav: {} });
    return { els, doc, state };
  }

  const auto = setup("?token=tok&url=https%3A%2F%2Fexample.com%2F&autonav=1&transport=v1");
  assert.equal(auto.els["#demo-mode"].hidden, true);
  assert.equal(auto.els["#session-mode"].hidden, true);
  assert.equal(auto.doc.documentElement.dataset.autonav, "1");
  await auto.state.autoNavPromise;

  const manual = setup("?token=tok&transport=v1");
  assert.equal(manual.els["#demo-mode"].hidden, true);
  assert.equal(manual.els["#session-mode"].hidden, false);
  assert.equal(manual.doc.documentElement.dataset.autonav, undefined);
});

test("Google Accounts uses a validated external link without posting OAuth data or navigating automatically", async () => {
  const auth = "https://accounts.google.com/o/oauth2/v2/auth?scope=openid+email&state=a%2Fb";
  function setup(search, hash = "") {
    const handlers = {};
    const els = Object.fromEntries(["#demo-mode", "#session-mode", "#result", "#browse-form",
      "#target-url", "#google-accounts", "#google-link", "#open-fixture"].map((id) => [id, {
        hidden: true, addEventListener(name, fn) { handlers[name] = fn; },
        removeAttribute(name) { delete this[name]; },
      }]));
    const calls = [];
    const record = (value) => calls.push(value);
    const loc = { origin, pathname: "/portal/frame/", search, hash, assign: record, replace: record };
    const state = initFrame({
      doc: { documentElement: { dataset: {} }, querySelector: (id) => els[id] },
      loc, win: { parent: { postMessage: record }, addEventListener(name, fn) { handlers[name] = fn; } }, nav: {},
    });
    return { els, calls, state, handlers, loc };
  }
  const auto = setup("?token=live&bridge=1&autonav=1&url=" + encodeURIComponent(auth));
  await auto.state.autoNavPromise;
  assert.equal(auto.els["#google-link"].href, auth);
  assert.equal(auto.els["#google-accounts"].hidden, false);
  assert.deepEqual(auto.calls, [{
    type: "wormhole:tunnel-ready", mode: "v1", proxyBase: auto.state.proxyBase,
    encodeTarget: false, subprotocol: TUNNEL_SUBPROTOCOL,
  }]);
  const manual = setup("?token=live&transport=v1");
  manual.els["#target-url"].value = "accounts.google.com/v3/signin/rejected?idnf=private&continue=https://other.example";
  await manual.handlers.submit({ preventDefault() {} });
  assert.equal(manual.els["#google-link"].href, "https://accounts.google.com/");
  assert.deepEqual(manual.calls, auto.calls);
  const fragment = "#google=" + encodeTargetUrl(auth);
  const popup = setup("?token=live", fragment);
  assert.equal(popup.els["#google-link"].href, auth);
  popup.loc.hash = "#google=" + encodeTargetUrl(auth + "&prompt=consent");
  popup.handlers.hashchange();
  assert.equal(popup.els["#google-link"].href, auth + "&prompt=consent");
  popup.loc.hash = "#other";
  popup.handlers.hashchange();
  assert.equal(popup.els["#google-link"].href, undefined);
  assert.equal(popup.els["#google-accounts"].hidden, true);
  assert.equal(setup("?token=demo", fragment).els["#google-accounts"].hidden, true);
  for (const bad of ["", "https://accounts.google.com.evil.example/", "https://evil@accounts.google.com/",
    "https://accounts.google.com:8888/", "http://accounts.google.com/", "javascript:alert(1)"]) {
    const invalid = setup("?token=live", "#google=" + encodeTargetUrl(bad));
    assert.equal(invalid.els["#google-link"].href, undefined);
    assert.match(invalid.els["#result"].textContent, /Invalid/);
    assert.deepEqual(invalid.calls, []);
  }
});

test("buildTunnelUrl and normalizeTunnelTarget support cleartext, encoded, IPv6, and URL inputs", () => {
  assert.deepEqual(buildTunnelUrl("https://wormhole.test", token, "example.com:443"), {
    ok: true,
    url: `wss://wormhole.test/t/${token}/example.com:443`,
    host: "example.com",
    port: 443,
    hostPort: "example.com:443",
  });

  assert.deepEqual(buildTunnelUrl("http://127.0.0.1:8080", token, "https://Example.COM/path?q=1"), {
    ok: true,
    url: `ws://127.0.0.1:8080/t/${token}/example.com:443`,
    host: "example.com",
    port: 443,
    hostPort: "example.com:443",
  });

  assert.deepEqual(
    buildTunnelUrl("https://embedder.example/portal", token, "[2606:4700::1]:8443", { encodeTarget: true }),
    {
      ok: true,
      url: `wss://embedder.example/portal/t/${token}/e/${encodeTargetUrl("[2606:4700::1]:8443")}`,
      host: "2606:4700::1",
      port: 8443,
      hostPort: "[2606:4700::1]:8443",
    },
  );

  assert.deepEqual(normalizeTunnelTarget("javascript:alert(1)"), { ok: false, reason: "bad-scheme" });
  assert.deepEqual(normalizeTunnelTarget("example.com:0"), { ok: false, reason: "invalid-target" });
  assert.deepEqual(normalizeTunnelTarget("example.com:70000"), { ok: false, reason: "invalid-target" });
  assert.deepEqual(buildTunnelUrl("", token, "example.com:443"), { ok: false, reason: "missing-origin" });
  assert.deepEqual(buildTunnelUrl(origin, "", "example.com:443"), { ok: false, reason: "missing-token" });
  assert.deepEqual(
    buildTunnelUrl("https://wormhole-api.internetbowser.com", token, "https://wormhole-api.internetbowser.com/frame/"),
    { ok: false, reason: "self-target" },
  );
  assert.deepEqual(
    buildTunnelUrl("https://wormhole-api.internetbowser.com", token, "wormhole-api.internetbowser.com:8443", {
      encodeTarget: true,
    }),
    { ok: false, reason: "self-target" },
  );
});

test("parseTransportMode defaults to v2 and allows explicit v1 opt-out", () => {
  assert.equal(parseTransportMode(""), "v2");
  assert.equal(parseTransportMode("?token=abc"), "v2");
  assert.equal(parseTransportMode("?token=abc&transport=v2"), "v2");
  assert.equal(parseTransportMode("?token=abc&mode=tunnel"), "v2");
  assert.equal(parseTransportMode("?token=abc&transport=v1"), "v1");
  assert.equal(parseTransportMode("?token=abc&mode=v1"), "v1");
  assert.equal(parseTransportMode("?token=abc&transport=http"), "v1");
});

class MockWebSocket {
  constructor(url, protocol) {
    this.url = url;
    this.protocol = protocol;
    this.binaryType = "";
    this.sent = [];
    this.listeners = new Map();
    MockWebSocket.instances.push(this);
    queueMicrotask(() => this._emit("open", {}));
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  send(data) {
    this.sent.push(new Uint8Array(data));
  }
  close(code = 1000, reason = "") {
    this._emit("close", { code, reason });
  }
  _emit(type, ev) {
    for (const fn of this.listeners.get(type) || []) fn(ev);
  }
}
MockWebSocket.instances = [];

test("WormholeTransport, WormholeTunnelStream, and attachTunnelBridge relay binary ciphertext and coexist with v1", async () => {
  MockWebSocket.instances = [];
  const transport = new WormholeTransport({
    proxyBase: "https://wormhole.test",
    token,
    mode: "v2",
    WebSocketImpl: MockWebSocket,
  });

  // v1 URL builder stays intact alongside v2.
  const v1 = transport.buildHttpUrl("https://example.com/page");
  assert.equal(v1.ok, true);
  assert.equal(v1.url, `https://wormhole.test/p/${token}/https://example.com/page`);

  // Open a v2 binary stream and exchange ciphertext chunks.
  const stream = await transport.openStream({ host: "example.com", port: 443 });
  assert.equal(transport.activeStreamCount, 1);
  const sock = MockWebSocket.instances[0];
  assert.equal(sock.url, `wss://wormhole.test/t/${token}/example.com:443`);
  assert.equal(sock.protocol, TUNNEL_SUBPROTOCOL);
  assert.equal(sock.binaryType, "arraybuffer");

  const clientHello = new Uint8Array([0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4]);
  stream.send(clientHello);
  assert.equal(stream.bytesSent, clientHello.byteLength);
  assert.deepEqual(sock.sent[0], clientHello);

  const serverHello = new Uint8Array([0x16, 0x03, 0x03, 0x00, 0x02, 9, 8]);
  sock._emit("message", { data: serverHello.buffer });
  const got = await stream.read();
  assert.deepEqual(got, serverHello);
  assert.equal(stream.bytesReceived, serverHello.byteLength);

  // Close with 1008 sets byteLimitExceeded=true and removes stream from active set.
  sock._emit("close", { code: 1008, reason: "byte limit" });
  const closed = await stream.closed;
  assert.equal(closed.byteLimitExceeded, true);
  assert.equal(closed.code, 1008);
  assert.equal(transport.activeStreamCount, 0);

  // Verify postMessage bridge relays open/send/data/close cleanly.
  const posted = [];
  const listeners = new Set();
  const fakeParent = { postMessage: (data) => posted.push(data) };
  const fakeWin = {
    parent: fakeParent,
    addEventListener: (_t, fn) => listeners.add(fn),
    removeEventListener: (_t, fn) => listeners.delete(fn),
  };
  const detach = attachTunnelBridge(fakeWin, transport, { allowedOrigins: ["https://operator.example"] });
  assert.equal(posted[0].type, "wormhole:tunnel-ready");

  for (const fn of listeners) {
    await fn({
      origin: "https://operator.example",
      source: fakeParent,
      data: { type: "wormhole:tunnel-open", id: "s1", target: "example.com:443" },
    });
  }
  assert.equal(posted.some((m) => m.type === "wormhole:tunnel-opened" && m.id === "s1"), true);

  const bridgeSock = MockWebSocket.instances[1];
  bridgeSock._emit("message", { data: new Uint8Array([0xaa, 0xbb]).buffer });
  const dataMsg = posted.find((m) => m.type === "wormhole:tunnel-data" && m.id === "s1");
  assert.ok(dataMsg && new Uint8Array(dataMsg.data)[0] === 0xaa);

  detach();
  assert.equal(transport.activeStreamCount, 0);
});
