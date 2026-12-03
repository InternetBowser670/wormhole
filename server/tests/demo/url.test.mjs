import assert from "node:assert/strict";
import test from "node:test";
import { buildProxyUrl, proxyCall } from "../../../web/url.js";

const origin = "https://wormhole.test";
const token = "demo";

test("builds the proxy URL for the fixture", () => {
  assert.deepEqual(buildProxyUrl(origin, token, "https://fixture.local/page"), {
    ok: true,
    url: "https://wormhole.test/p/demo/https://fixture.local/page",
  });
});

test("rejects other https URLs", () => {
  assert.equal(buildProxyUrl(origin, token, "https://example.com/").ok, false);
});

test("rejects javascript URLs", () => {
  assert.equal(buildProxyUrl(origin, token, "javascript:alert(1)").ok, false);
});

test("does not navigate when backend origin is empty", () => {
  assert.deepEqual(proxyCall("", token), { ok: false, reason: "missing-origin" });
});

test("calls the deployed origin for the fixture", () => {
  assert.deepEqual(proxyCall("https://wormhole.test/", token), {
    ok: true,
    url: "https://wormhole.test/p/demo/https://fixture.local/page",
  });
});
