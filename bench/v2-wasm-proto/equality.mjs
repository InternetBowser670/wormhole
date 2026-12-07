// Equality check for v2-wasm-proto. Not part of the timed samples.
// Compares production WASM output with the production JS fallback.

import { WormholeCookieJar } from "../../web/cookie-jar.js";
import { WormholeHttpClient } from "../../web/http-client.js";
import { encodeWebSocketFrame, WebSocketFrameDecoder } from "../../web/ws-client.js";
import { isProtoWasmReady, setProtoWasmEnabled } from "../../web/proto-wasm.js";

const NOW_MS = 1_700_000_000_000;
const COOKIE_URL = "https://example.com/app/index";

function bytesEqual(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function cookieHeader(enabled) {
  setProtoWasmEnabled(enabled);
  const jar = new WormholeCookieJar({ now: () => NOW_MS });
  jar.setCookie(COOKIE_URL, "session=abc; Domain=example.com; Path=/app; Secure; Max-Age=120", NOW_MS);
  return jar.getCookieHeader(COOKIE_URL);
}

function chunkedResponse() {
  const encoder = new TextEncoder();
  const payload = encoder.encode("hello-chunked-body");
  const parts = [
    encoder.encode("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"),
    encoder.encode(`${payload.byteLength.toString(16)};ext=1\r\n`),
    payload,
    encoder.encode("\r\n0\r\n\r\n"),
  ];
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return { bytes: out, payload };
}

async function decodeChunked(enabled, responseBytes) {
  setProtoWasmEnabled(enabled);
  const client = new WormholeHttpClient({
    transport: {
      async openStream() {
        let sent = false;
        return {
          async send() {},
          async read() {
            if (sent) return null;
            sent = true;
            return responseBytes;
          },
          close() {},
        };
      },
    },
    now: () => NOW_MS,
  });
  const response = await client.fetch("http://example.com/app/index");
  return response.rawBody;
}

function frameRoundTrip(enabled) {
  setProtoWasmEnabled(enabled);
  const payload = new Uint8Array([0, 1, 2, 127, 128, 255, 65, 66]);
  const maskKey = new Uint8Array([9, 8, 7, 6]);
  const masked = encodeWebSocketFrame(0x2, payload, { masked: true, maskKey, fin: true });
  const server = encodeWebSocketFrame(0x2, payload, { masked: false, fin: true });
  const decoded = new WebSocketFrameDecoder().feed(server);
  return { masked, server, decoded };
}

const issues = [];
if (!isProtoWasmReady()) issues.push("wasm module did not instantiate");

const wasmCookies = cookieHeader(true);
const jsCookies = cookieHeader(false);
if (wasmCookies !== jsCookies) issues.push(`cookie header mismatch wasm=${wasmCookies} js=${jsCookies}`);

const chunk = chunkedResponse();
const wasmBody = await decodeChunked(true, chunk.bytes);
const jsBody = await decodeChunked(false, chunk.bytes);
if (!bytesEqual(wasmBody, jsBody) || !bytesEqual(wasmBody, chunk.payload)) {
  issues.push("chunked body mismatch");
}

const wasmFrame = frameRoundTrip(true);
const jsFrame = frameRoundTrip(false);
if (!bytesEqual(wasmFrame.masked, jsFrame.masked)) issues.push("masked frame mismatch");
if (!bytesEqual(wasmFrame.server, jsFrame.server)) issues.push("unmasked frame mismatch");
if (wasmFrame.decoded.length !== 1 || jsFrame.decoded.length !== 1) issues.push("frame decode event count mismatch");
else if (wasmFrame.decoded[0].kind !== "binary" || jsFrame.decoded[0].kind !== "binary") issues.push("frame decode kind mismatch");
else if (!bytesEqual(wasmFrame.decoded[0].data, jsFrame.decoded[0].data) || !bytesEqual(wasmFrame.decoded[0].data, new Uint8Array([0, 1, 2, 127, 128, 255, 65, 66]))) {
  issues.push("frame round-trip payload mismatch");
}

setProtoWasmEnabled(true);
if (issues.length) {
  console.log(`equality: ISSUES ${issues.join("; ")}`);
  process.exit(1);
}
console.log("equality: PASS");
