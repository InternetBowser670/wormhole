// Method: v2-wasm-proto
// One sample = cookie store+select, one chunked HTTP body decode, one WebSocket frame decode.
// Fixture is built once. Warmup samples are not counted. Median is sample index 3 of 7 sorted times.

import { performance } from "node:perf_hooks";
import { WormholeCookieJar } from "../../web/cookie-jar.js";
import { WormholeHttpClient } from "../../web/http-client.js";
import { WebSocketFrameDecoder } from "../../web/ws-client.js";

const NOW_MS = 1_700_000_000_000;
const COOKIE_URL = "https://example.com/app/index";
const HTTP_URL = "http://example.com/app/index";
const BODY_BYTES = 64 * 1024;
const CHUNK_BYTES = 64;
const WS_FRAMES = 16;

function buildSetCookieHeaders() {
  const headers = [];
  for (let i = 0; i < 200; i += 1) {
    const kind = i % 4;
    if (kind === 0) {
      headers.push(`c${i}=v${i}; Domain=example.com; Path=/app`);
    } else if (kind === 1) {
      headers.push(`c${i}=v${i}; Path=/app/index; Max-Age=3600`);
    } else if (kind === 2) {
      headers.push(`c${i}=v${i}; Secure; Path=/`);
    } else {
      headers.push(`c${i}=v${i}; Domain=.example.com; Path=/app; Secure; Max-Age=7200`);
    }
  }
  return headers;
}

function concatBytes(parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function buildPayload() {
  const payload = new Uint8Array(BODY_BYTES);
  for (let i = 0; i < payload.length; i += 1) payload[i] = i & 0xff;
  return payload;
}

function buildChunkedResponse(payload) {
  const encoder = new TextEncoder();
  const parts = [
    encoder.encode("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"),
  ];
  for (let offset = 0; offset < payload.byteLength; offset += CHUNK_BYTES) {
    const n = Math.min(CHUNK_BYTES, payload.byteLength - offset);
    parts.push(encoder.encode(`${n.toString(16)}\r\n`));
    parts.push(payload.subarray(offset, offset + n));
    parts.push(encoder.encode("\r\n"));
  }
  parts.push(encoder.encode("0\r\n\r\n"));
  return concatBytes(parts);
}

function buildServerFrames(payload) {
  const frameBytes = payload.byteLength / WS_FRAMES;
  const parts = [];
  for (let i = 0; i < WS_FRAMES; i += 1) {
    const slice = payload.subarray(i * frameBytes, (i + 1) * frameBytes);
    const header = new Uint8Array(4);
    header[0] = 0x82;
    header[1] = 126;
    header[2] = (slice.byteLength >> 8) & 0xff;
    header[3] = slice.byteLength & 0xff;
    parts.push(header, slice);
  }
  return concatBytes(parts);
}

function bytesEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function makeTransport(responseBytes) {
  return {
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
  };
}

const setCookieHeaders = buildSetCookieHeaders();
const payload = buildPayload();
const responseBytes = buildChunkedResponse(payload);
const wsBytes = buildServerFrames(payload);
const client = new WormholeHttpClient({
  transport: makeTransport(responseBytes),
  now: () => NOW_MS,
});

function storeAndSelectCookies() {
  const jar = new WormholeCookieJar({ now: () => NOW_MS });
  jar.setCookies(COOKIE_URL, setCookieHeaders, NOW_MS);
  return jar.getCookieHeader(COOKIE_URL);
}

async function decodeChunkedBody() {
  const response = await client.fetch(HTTP_URL);
  return response.rawBody;
}

function decodeWebSocketPayload() {
  const decoder = new WebSocketFrameDecoder();
  const events = decoder.feed(wsBytes);
  const out = new Uint8Array(BODY_BYTES);
  let offset = 0;
  for (const event of events) {
    if (event.kind !== "binary") {
      throw new Error(`expected binary websocket event, got ${event.kind}`);
    }
    out.set(event.data, offset);
    offset += event.data.byteLength;
  }
  if (offset !== BODY_BYTES) {
    throw new Error(`websocket payload length ${offset}`);
  }
  return out;
}

async function sample() {
  const cookieHeader = storeAndSelectCookies();
  const body = await decodeChunkedBody();
  const wsPayload = decodeWebSocketPayload();
  return { cookieHeader, body, wsPayload };
}

function assertSample(result) {
  if (!result.cookieHeader || result.cookieHeader.length < 200) {
    throw new Error("cookie header was empty");
  }
  if (!bytesEqual(result.body, payload)) {
    throw new Error("chunked body did not match the fixture payload");
  }
  if (!bytesEqual(result.wsPayload, payload)) {
    throw new Error("websocket payload did not match the fixture payload");
  }
}

const warmup = await sample();
assertSample(warmup);
for (let i = 1; i < 5; i += 1) {
  const result = await sample();
  if (result.cookieHeader !== warmup.cookieHeader) {
    throw new Error("cookie header changed across samples");
  }
  assertSample(result);
}

const samples = [];
for (let i = 0; i < 7; i += 1) {
  const start = performance.now();
  const result = await sample();
  const elapsed = performance.now() - start;
  if (result.cookieHeader.length !== warmup.cookieHeader.length || result.body.byteLength !== BODY_BYTES) {
    throw new Error("sample output changed");
  }
  samples.push(elapsed);
}

const ordered = samples.slice().sort((a, b) => a - b);
const median = ordered[3];

console.log("method: v2-wasm-proto");
console.log(`samples_ms: ${samples.map((n) => n.toFixed(6)).join(",")}`);
console.log(`median_ms: ${median.toFixed(6)}`);
