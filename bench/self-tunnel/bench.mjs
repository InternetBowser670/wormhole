// Counts proxy-origin tunnel targets produced by a second HTML rewrite
// (the innerHTML / DOMParser path) and turns that count into a load-time model.
//
// One sample is one document: 24 same-origin subresources, rewritten once as a
// v2 response, then rewritten again the way innerHTML does. Sample count is 1
// for the URL inventory and 50 for the rewrite CPU timing.
//
// Network times use a fixed 40ms RTT. A self-tunnel is a new WebSocket to the
// proxy (about 2 RTT) plus a TLS handshake back to that same host (about 2 RTT)
// plus the request (1 RTT). A normal origin pays that handshake once, then one
// RTT, because HTTP/2 multiplexes the rest. Six browser sockets run at once.

import { performance } from "node:perf_hooks";
import { rewriteHtml } from "../../web/rewriter.js";
import { parseV2ProxyUrl } from "../../web/url.js";

const proxyBase = "https://wormhole-api.internetbowser.com";
const token = "tok";
const docUrl = "https://news.example/world/page";
const RTT_MS = 40;
const SELF_HOPS = 5;
const HANDSHAKE_HOPS = 4;
const PARALLEL = 6;
const CPU_SAMPLES = 50;

function resourceHtml() {
  const parts = ["<!DOCTYPE html><html><head>"];
  for (let i = 0; i < 8; i += 1) parts.push(`<link rel="stylesheet" href="/a${i}.css">`);
  for (let i = 0; i < 8; i += 1) parts.push(`<script src="/b${i}.js"></script>`);
  parts.push("</head><body>");
  for (let i = 0; i < 8; i += 1) parts.push(`<img src="/c${i}.png">`);
  parts.push("</body></html>");
  return parts.join("");
}

function classify(html) {
  const urls = [];
  const re = /\b(?:href|src)="([^"]+)"/g;
  let match;
  while ((match = re.exec(html))) urls.push(match[1]);
  let self = 0;
  let foreign = 0;
  const origins = new Set();
  for (const url of urls) {
    const parsed = parseV2ProxyUrl(url, proxyBase);
    if (!parsed.ok) continue;
    let target;
    try {
      target = new URL(parsed.targetWithoutFragment);
    } catch {
      continue;
    }
    if (target.origin === proxyBase) self += 1;
    else {
      foreign += 1;
      origins.add(target.origin);
    }
  }
  return { urls: urls.length, self, foreign, origins: origins.size };
}

function modelMs(inventory) {
  const selfWaves = inventory.self === 0 ? 0 : Math.ceil(inventory.self / PARALLEL);
  const selfMs = selfWaves * SELF_HOPS * RTT_MS;
  const foreignMs =
    inventory.origins === 0 ? 0 : inventory.origins * (HANDSHAKE_HOPS * RTT_MS + RTT_MS);
  return { selfMs, foreignMs, totalMs: selfMs + foreignMs };
}

const original = resourceHtml();
const first = rewriteHtml(original, docUrl, { proxyBase, proxyPrefix: "/frame/v2", token });
const second = rewriteHtml(first, docUrl, { proxyBase, proxyPrefix: "/frame/v2", token });
const third = rewriteHtml(second, docUrl, { proxyBase, proxyPrefix: "/frame/v2", token });

const t0 = performance.now();
for (let i = 0; i < CPU_SAMPLES; i += 1) {
  rewriteHtml(first, docUrl, { proxyBase, proxyPrefix: "/frame/v2", token });
}
const cpuMs = (performance.now() - t0) / CPU_SAMPLES;

const pass1 = classify(first);
const pass2 = classify(second);
const pass3 = classify(third);
const report = {
  sha: "a2d1c4a191c0ddde74900e9fea65d5f1c11fb95c",
  method: "rewrite-pass-tunnel-inventory",
  sample: "one HTML document with 24 same-origin subresources",
  cpuSamples: CPU_SAMPLES,
  rttMs: RTT_MS,
  pass1,
  pass2,
  pass3,
  pass2Model: modelMs(pass2),
  cpuMsPerSecondRewrite: Number(cpuMs.toFixed(3)),
};

console.log(JSON.stringify(report, null, 2));
