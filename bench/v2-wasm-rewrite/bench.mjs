// Locked method: v2-wasm-rewrite
//
// Fixture, generated here, identical before and after: a deterministic HTML string
// of 64 concatenations of one fixed ~4 KiB page (about 256 KiB) with a doctype,
// 40 absolute https://example.com/... URLs in href/src/srcset, one <style> block
// with 10 url() values, and one <script> whose body is
// `var location = window.location; location.href = "/next";`.
// Calls production rewriteHtml from web/rewriter.js with proxyBase
// https://wormhole.example, token tok, document URL https://example.com/page.
//
// Separate script fixture: that same statement concatenated to 64 KiB.
// Calls production rewriteJs from web/js-rewriter.js.
//
// One HTML sample = 50 calls, wall time with performance.now(), milliseconds.
// One JS sample = 50 calls of rewriteJs.
// Warmup: 5 calls, not counted.
// Samples: 7. Report median ms for HTML and for JS.
// Headline speedup = baseline_html_median_ms / after_html_median_ms.
//
// --js forces the JS fallback (bench-only loader). Used on the after build for
// wasm_vs_js = JS-fallback HTML median / WASM HTML median.

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";

const METHOD = "v2-wasm-rewrite";
const DOC_URL = "https://example.com/page";
const PROXY_BASE = "https://wormhole.example";
const TOKEN = "tok";
const HTML_OPTS = { proxyBase: PROXY_BASE, token: TOKEN };
const STMT = 'var location = window.location; location.href = "/next";';
const PAGE_BYTES = 4096;
const PAGE_COPIES = 64;
const JS_BYTES = 64 * 1024;
const CALLS = 50;
const WARMUP = 5;
const SAMPLES = 7;

function buildPage() {
  let css = "";
  for (let i = 0; i < 10; i += 1) {
    css += `.c${i}{background:url(https://example.com/c/${i}.png)}\n`;
  }
  let body = "";
  for (let i = 0; i < 16; i += 1) {
    body += `<a href="https://example.com/h/${i}">L${i}</a>\n`;
  }
  for (let i = 0; i < 12; i += 1) {
    body += `<img src="https://example.com/i/${i}" alt="a${i}">\n`;
  }
  for (let i = 0; i < 6; i += 1) {
    body += `<img srcset="https://example.com/s/${i}a 1x, https://example.com/s/${i}b 2x" alt="s${i}">\n`;
  }
  const page =
    "<!DOCTYPE html>\n" +
    "<html><head><title>Bench</title><style>\n" +
    css +
    "</style></head><body>\n" +
    body +
    "<script>" +
    STMT +
    "</script>\n" +
    "</body></html>\n";
  if (page.length > PAGE_BYTES) {
    throw new Error(`page is ${page.length} bytes, expected <= ${PAGE_BYTES}`);
  }
  const commentOpen = "<!--";
  const commentClose = "-->";
  const pad = PAGE_BYTES - page.length - commentOpen.length - commentClose.length;
  if (pad < 0) throw new Error("page padding underflow");
  const fixed = page + commentOpen + "x".repeat(pad) + commentClose;
  if (fixed.length !== PAGE_BYTES) {
    throw new Error(`page length ${fixed.length} != ${PAGE_BYTES}`);
  }
  let href = 0;
  let src = 0;
  let srcset = 0;
  const re = /https:\/\/example\.com\/[^"'\s)]+/g;
  const urls = fixed.match(re) || [];
  for (const u of urls) {
    if (u.includes("/h/")) href += 1;
    else if (u.includes("/i/")) src += 1;
    else if (u.includes("/s/")) srcset += 1;
  }
  const attrUrls = href + src + srcset;
  if (attrUrls !== 40) throw new Error(`expected 40 href/src/srcset urls, got ${attrUrls}`);
  if ((fixed.match(/url\(https:\/\/example\.com\//g) || []).length !== 10) {
    throw new Error("expected 10 css url() values");
  }
  if (!fixed.includes("<!DOCTYPE html>")) throw new Error("missing doctype");
  if (!fixed.includes("<script>" + STMT + "</script>")) throw new Error("missing script");
  return fixed;
}

function buildFixtures() {
  const page = buildPage();
  const html = page.repeat(PAGE_COPIES);
  const js = STMT.repeat(Math.ceil(JS_BYTES / STMT.length)).slice(0, JS_BYTES);
  if (js.length !== JS_BYTES) throw new Error("js fixture length");
  return { page, html, js };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[(sorted.length - 1) >> 1];
}

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

async function ensureJsFallbackHook() {
  if (!process.argv.includes("--js")) return false;
  if (process.env.WORMHOLE_BENCH_JS_HOOK === "1") {
    globalThis.__WH_FORCE_JS = true;
    return true;
  }
  const registerUrl = new URL("./force-js-register.mjs", import.meta.url);
  const result = spawnSync(
    process.execPath,
    ["--import", registerUrl.href, ...process.argv.slice(1)],
    {
      stdio: "inherit",
      env: { ...process.env, WORMHOLE_BENCH_JS_HOOK: "1" },
    },
  );
  process.exit(result.status === null ? 1 : result.status);
}

function timeSample(fn) {
  for (let i = 0; i < WARMUP; i += 1) fn();
  let sink = 0;
  const t0 = performance.now();
  for (let i = 0; i < CALLS; i += 1) sink += fn();
  const ms = performance.now() - t0;
  if (sink <= 0) throw new Error("rewrite produced an empty result");
  return ms;
}

const forceJs = await ensureJsFallbackHook();
const htmlOnly = process.argv.includes("--html-only");
const jsOnly = process.argv.includes("--js-only");

const { rewriteHtml } = await import("../../web/rewriter.js");
const { rewriteJs } = await import("../../web/js-rewriter.js");
const { isRewriterWasmReady } = await import("../../web/rewriter-wasm.js");

const { html, js } = buildFixtures();
const wasmReady = isRewriterWasmReady();
if (forceJs && wasmReady) {
  const probe = rewriteHtml('<a href="https://example.com/h/0"></a>', DOC_URL, HTML_OPTS);
  if (!probe.includes("/frame/v2/")) {
    throw new Error("fallback probe did not rewrite");
  }
}

const htmlOut = rewriteHtml(html, DOC_URL, HTML_OPTS);
const jsOut = rewriteJs(js);
if (typeof htmlOut !== "string" || htmlOut.length === 0) throw new Error("html rewrite failed");
if (typeof jsOut !== "string" || jsOut.length === 0) throw new Error("js rewrite failed");

const htmlSamples = [];
const jsSamples = [];
if (!jsOnly) {
  for (let s = 0; s < SAMPLES; s += 1) {
    const ms = timeSample(() => rewriteHtml(html, DOC_URL, HTML_OPTS).length);
    htmlSamples.push(ms);
    console.error(`html sample ${s + 1}/${SAMPLES} ${ms.toFixed(3)} ms`);
  }
}
if (!htmlOnly) {
  for (let s = 0; s < SAMPLES; s += 1) {
    const ms = timeSample(() => rewriteJs(js).length);
    jsSamples.push(ms);
    console.error(`js sample ${s + 1}/${SAMPLES} ${ms.toFixed(3)} ms`);
  }
}

const htmlMedian = htmlSamples.length ? median(htmlSamples) : null;
const jsMedian = jsSamples.length ? median(jsSamples) : null;

const report = {
  method: METHOD,
  mode: forceJs ? "js-fallback" : "wasm",
  wasmReady,
  forceJs,
  htmlBytes: html.length,
  jsBytes: js.length,
  htmlOutBytes: htmlOut.length,
  jsOutBytes: jsOut.length,
  htmlSha256: sha256(htmlOut),
  jsSha256: sha256(jsOut),
  htmlSamplesMs: htmlSamples,
  jsSamplesMs: jsSamples,
  htmlMedianMs: htmlMedian,
  jsMedianMs: jsMedian,
};

console.log(JSON.stringify(report, null, 2));
