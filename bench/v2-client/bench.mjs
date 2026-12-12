// Run from the repository root after building wormhole. Requires playwright-core
// on NODE_PATH (or locally installed) and CHROME_PATH pointing at Chromium.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const { chromium } = createRequire(import.meta.url)("playwright-core");
const web = resolve(process.argv[2] || "web");
const binary = process.argv[3] || "server/src/http/wormhole" + (process.platform === "win32" ? ".exe" : "");
const dir = mkdtempSync(join(tmpdir(), "wh-client-"));
function firstContentfulPaint(page) {
  return page.evaluate(() => new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      observer.disconnect();
      reject(new Error("No first contentful paint within 10 seconds"));
    }, 10000);
    const observer = new PerformanceObserver(list => {
      const paint = list.getEntriesByName("first-contentful-paint")[0];
      if (paint) {
        clearTimeout(timer);
        observer.disconnect();
        resolve(paint.startTime);
      }
    });
    observer.observe({ type: "paint", buffered: true });
  }));
}

const fixture = createServer((req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Set-Cookie", Array.from({ length: 12 }, (_, i) => `item${i}=value; Path=/`));
  res.end(`<!doctype html><title>Client benchmark</title><body>${"<div>text</div>".repeat(3000)}<div id="done"></div>`);
});
fixture.listen(0, "127.0.0.1");
await once(fixture, "listening");
const server = spawn(binary, [
  "--listen", "127.0.0.1:0", "--public-origin", "http://127.0.0.1:0",
  "--db", join(dir, "bench.sqlite"), "--web", web, "--allow", "http://fixture.local/page",
  "--fixture-upstream", `http://127.0.0.1:${fixture.address().port}`,
  "--session", "bench,user,embedder,100000000",
], { stdio: ["ignore", "pipe", "inherit"] });
let browser;
try {
  const lines = createInterface({ input: server.stdout });
  const [line] = await Promise.race([
    once(lines, "line"), once(server, "exit").then(() => { throw Error("Server exited"); }),
  ]);
  const base = "http://127.0.0.1:" + line.match(/^listening \S+ (\d+)/)[1];
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
  console.log(browser.version(), web);
  const samples = [];
  for (let run = 0; run <= Number(process.env.SAMPLES || 9); run++) {
    const context = await browser.newContext();
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("Emulation.setCPUThrottlingRate", { rate: Number(process.env.CPU_RATE || 4) });
    const scripts = [];
    const assets = [];
    let pageRewriterRequests = 0;
    page.on("request", request => {
      if (new URL(request.url()).pathname.endsWith("/rewriter-wasm.wasm")) pageRewriterRequests++;
    });
    // Include the worker's imports and cache fills, but never count a
    // synthetic response to the controlled page a second time.
    context.on("response", response => {
      if (response.url().startsWith(base + "/") && !response.fromServiceWorker()) {
        assets.push(Number(response.headers()["content-length"]));
      }
    });
    page.on("response", response => {
      if (response.url().endsWith(".js") && !response.fromServiceWorker()) {
        scripts.push(Number(response.headers()["content-length"]));
      }
    });
    page.on("pageerror", error => console.error(error.message));
    const start = performance.now();
    await page.goto(base + "/frame/?token=bench&autonav=1&url=http://fixture.local/page", { waitUntil: "commit" });
    await page.waitForURL("**/frame/v2/bench/**", { waitUntil: "load", timeout: 10000 });
    const coldMs = performance.now() - start;
    assert.equal(await page.locator("#done").count(), 1);
    // Measure a plain reload separately from the one following the DOM workload.
    if (process.env.RELOAD_ONLY) {
      const start = performance.now();
      await page.reload({ waitUntil: "load" });
      const reloadMs = performance.now() - start;
      const sample = { reloadMs, pageRewriterRequests };
      if (process.env.PAINT) sample.reloadFcpMs = await firstContentfulPaint(page);
      assert.equal(await page.locator("#done").count(), 1);
      if (run) samples.push(sample);
      console.log(run, JSON.stringify(sample));
      await context.close();
      continue;
    }
    const result = await page.evaluate(() => {
      const runtime = window.__wh$;
      const anchor = document.createElement("a");
      const div = document.createElement("div");
      if (!runtime || !document.cookie.includes("item11=value")) throw Error("Missing runtime or cookies");
      const loops = 1000;
      function timed(fn) {
        const start = performance.now();
        for (let i = 0; i < loops; i++) fn(i);
        return performance.now() - start;
      }
      const urls = i => { anchor.href = "./item/" + i; };
      const style = i => { div.style.cssText = "opacity:0.5;padding:" + i + "px"; };
      const cookie = () => document.cookie;
      for (let i = 0; i < 100; i++) { urls(i); style(i); cookie(); }
      const urlMs = timed(urls);
      const styleMs = timed(style);
      const cookieMs = timed(cookie);
      if (anchor.href !== "http://fixture.local/item/999" || div.style.padding !== "999px") {
        throw Error("Unexpected DOM result " + anchor.href);
      }
      const base = document.createElement("base");
      base.href = "http://fixture.local/one/";
      document.head.append(base);
      urls(1);
      if (anchor.href !== "http://fixture.local/one/item/1") throw Error("Inserted base");
      base.href = "http://fixture.local/two/";
      urls(2);
      if (anchor.href !== "http://fixture.local/two/item/2") throw Error("Updated base");
      base.remove();
      urls(3);
      if (anchor.href !== "http://fixture.local/item/3") throw Error("Removed base");
      return { urlMs, styleMs, cookieMs };
    });
    assert.ok(assets.every(Number.isFinite));
    const sample = {
      coldMs, ...result,
      shellScripts: scripts.length, shellJsBytes: scripts.reduce((a, b) => a + b, 0),
      responses: assets.length, responseBytes: assets.reduce((a, b) => a + b, 0),
    };
    const warmStart = performance.now();
    await page.reload({ waitUntil: "load" });
    sample.reloadMs = performance.now() - warmStart;
    if (process.env.PAINT) sample.reloadFcpMs = await firstContentfulPaint(page);
    assert.equal(await page.locator("#done").count(), 1);
    sample.pageRewriterRequests = pageRewriterRequests;
    if (run) samples.push(sample);
    console.log(run, JSON.stringify(sample));
    await context.close();
  }
  for (const key of Object.keys(samples[0])) {
    const values = samples.map(s => s[key]).sort((a,b) => a-b);
    console.log(key, "median", values[Math.floor(values.length / 2)]);
  }
} finally {
  await browser?.close();
  if (server.exitCode === null && server.signalCode === null) {
    server.kill();
    await once(server, "exit");
  }
  fixture.close();
  rmSync(dir, { recursive: true, force: true });
}
