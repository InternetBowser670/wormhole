import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  buildSessionProxyUrl,
  decodeTargetUrl,
  encodeTargetUrl,
} from "../url.js";
import {
  formatSessionError,
  parseFrameParams,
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
  });
  assert.deepEqual(parseFrameParams("?token=demo"), {
    token: "demo",
    isLiveSession: false,
    initialUrl: "",
    encodeTarget: false,
  });
  assert.deepEqual(
    parseFrameParams("?token=live_tok_123&url=https%3A%2F%2Fexample.com%2Fstart"),
    {
      token: "live_tok_123",
      isLiveSession: true,
      initialUrl: "https://example.com/start",
      encodeTarget: false,
    },
  );
  assert.deepEqual(
    parseFrameParams("?token=live_tok_123&enc=1"),
    {
      token: "live_tok_123",
      isLiveSession: true,
      initialUrl: "",
      encodeTarget: true,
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
  assert.match(html, /id="open-fixture"/);
  assert.match(html, /https:\/\/fixture\.local\/page/);
  assert.match(html, /id="browse-form"/);
  assert.match(html, /id="target-url"/);
  assert.match(html, /id="result"/);
});
