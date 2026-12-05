import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import net from "node:net";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close(() => reject(new Error("Could not allocate ephemeral port")));
        return;
      }
      const { port } = address;
      server.close(() => resolve(port));
    });
  });
}

async function waitForServer(baseUrl, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/openapi.json`, {
        signal: AbortSignal.timeout(1500),
      });
      if (res.status === 200) return;
    } catch {
      // Server still booting
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for Next.js server at ${baseUrl}`);
}

function extractMainText(html) {
  const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
  const fragment = mainMatch ? mainMatch[1] : html;
  return fragment
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ")
    .trim();
}

function extractHeadingLevels(html) {
  const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
  const fragment = mainMatch ? mainMatch[1] : html;
  const levels = [];
  const re = /<h([1-6])\b/gi;
  let match = re.exec(fragment);
  while (match !== null) {
    levels.push(Number(match[1]));
    match = re.exec(fragment);
  }
  return levels;
}

function hasVaryAccept(varyHeader) {
  if (!varyHeader) return false;
  return varyHeader
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .includes("accept");
}

function assertStructuredErrorJson(payload, expectedStatus) {
  assert.equal(typeof payload.error, "string");
  assert.ok(payload.error.length > 0);
  assert.equal(typeof payload.code, "string");
  assert.ok(payload.code.length > 0);
  assert.equal(typeof payload.message, "string");
  assert.ok(payload.message.length >= 10);
  assert.equal(typeof payload.hint, "string");
  assert.ok(payload.hint.length >= 10);
  assert.equal(payload.status, expectedStatus);
  assert.equal(typeof payload.docs, "string");
  assert.ok(payload.docs.startsWith("https://"));
}

describe("Wormhole site agent readiness (live built Next.js server)", () => {
  let proc = null;
  let baseUrl = "";
  let logs = "";

  before(async () => {
    const port = await getFreePort();
    baseUrl = `http://127.0.0.1:${port}`;
    const nextBin = path.join(SITE_DIR, "node_modules", "next", "dist", "bin", "next");

    proc = spawn(process.execPath, [nextBin, "start", "-H", "127.0.0.1", "-p", String(port)], {
      cwd: SITE_DIR,
      env: {
        ...process.env,
        NODE_ENV: "production",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    proc.stdout.on("data", (chunk) => {
      logs += String(chunk);
    });
    proc.stderr.on("data", (chunk) => {
      logs += String(chunk);
    });

    await waitForServer(baseUrl);
  });

  after(async () => {
    if (!proc || proc.exitCode !== null) return;
    proc.kill("SIGTERM");
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (proc && proc.exitCode === null) proc.kill("SIGKILL");
        resolve();
      }, 4000);
      proc.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  });

  test("1. Raw SSR HTML serves meaningful JS-free content and valid heading hierarchy on homepage and inner pages", async () => {
    const routes = ["/", "/dashboard", "/demo", "/docs", "/changelog"];

    for (const route of routes) {
      const res = await fetch(`${baseUrl}${route}`, {
        headers: { Accept: "text/html" },
      });
      assert.equal(res.status, 200, `${route} expected 200, got ${res.status}\n${logs}`);
      assert.match(res.headers.get("content-type") ?? "", /^text\/html\b/i);

      const html = await res.text();
      const text = extractMainText(html);
      assert.ok(
        text.length >= 500,
        `${route} raw HTML main text too short (${text.length} chars): ${text.slice(0, 200)}`,
      );

      const levels = extractHeadingLevels(html);
      const h1Count = levels.filter((lvl) => lvl === 1).length;
      assert.equal(h1Count, 1, `${route} expected exactly 1 H1, got ${h1Count} (${levels.join(",")})`);
      for (let i = 1; i < levels.length; i++) {
        assert.ok(
          levels[i] <= levels[i - 1] + 1,
          `${route} skipped heading level: H${levels[i - 1]} -> H${levels[i]} (${levels.join(",")})`,
        );
      }
    }
  });

  test("2. Nonexistent paths return HTTP 404 with Markdown error body for Accept: text/markdown", async () => {
    for (const probePath of [
      "/__ora-404-probe-1399c6jk",
      "/some-path-that-does-not-exist",
      "/docs/nonexistent-page-probe",
    ]) {
      const mdRes = await fetch(`${baseUrl}${probePath}`, {
        headers: { Accept: "text/markdown" },
        redirect: "follow",
      });
      assert.equal(mdRes.status, 404, `${probePath} expected 404`);
      assert.match(
        mdRes.headers.get("content-type") ?? "",
        /^text\/markdown\b/i,
        `${probePath} expected text/markdown content-type`,
      );
      assert.ok(
        hasVaryAccept(mdRes.headers.get("vary")),
        `${probePath} Vary header missing Accept: ${mdRes.headers.get("vary")}`,
      );
      const body = await mdRes.text();
      assert.ok(body.length >= 20, `${probePath} Markdown 404 body too short`);
      assert.match(body, /404/i);
      assert.match(body, /\/docs/);
      assert.match(body, /\/llms\.txt/);
      assert.match(body, /\/sitemap\.xml/);

      const htmlRes = await fetch(`${baseUrl}${probePath}`, {
        headers: { Accept: "text/html" },
        redirect: "follow",
      });
      assert.equal(htmlRes.status, 404, `${probePath} HTML expected 404`);
      assert.match(htmlRes.headers.get("content-type") ?? "", /^text\/html\b/i);

      const jsonRes = await fetch(`${baseUrl}${probePath}`, {
        headers: { Accept: "application/json" },
        redirect: "follow",
      });
      assert.equal(jsonRes.status, 404, `${probePath} JSON expected 404`);
      assert.match(jsonRes.headers.get("content-type") ?? "", /^application\/json\b/i);
      assertStructuredErrorJson(await jsonRes.json(), 404);
    }
  });

  test("3. OpenAPI 3.1 spec, RFC 9727 API catalog, sitemap, robots, and llms.txt discovery links are published", async () => {
    const specRes = await fetch(`${baseUrl}/openapi.json`);
    assert.equal(specRes.status, 200);
    assert.match(specRes.headers.get("content-type") ?? "", /^application\/json\b/i);
    const spec = await specRes.json();
    assert.equal(spec.openapi, "3.1.0");
    assert.equal(spec.info.title, "Wormhole HTTP API");
    assert.ok(typeof spec.info.version === "string" && spec.info.version.length > 0);
    assert.ok(spec.paths["/v1/users"]?.post);
    assert.ok(spec.paths["/v1/sessions"]?.post);
    assert.ok(spec.paths["/status"]?.get);
    assert.ok(spec.paths["/api/status"]?.get);
    assert.ok(spec.components?.schemas?.ErrorResponse);

    const catalogRes = await fetch(`${baseUrl}/.well-known/api-catalog`);
    assert.equal(catalogRes.status, 200);
    assert.match(catalogRes.headers.get("content-type") ?? "", /^application\/linkset\+json\b/i);
    const catalog = await catalogRes.json();
    assert.ok(Array.isArray(catalog.linkset) && catalog.linkset.length >= 2);
    assert.equal(
      catalog.linkset[0]["service-desc"][0].href,
      "https://wormhole.internetbowser.com/openapi.json",
    );

    const llmsRes = await fetch(`${baseUrl}/llms.txt`);
    assert.equal(llmsRes.status, 200);
    const llmsTxt = await llmsRes.text();
    assert.match(llmsTxt, /\/openapi\.json/);
    assert.match(llmsTxt, /\/\.well-known\/api-catalog/);

    const sitemapRes = await fetch(`${baseUrl}/sitemap.xml`);
    assert.equal(sitemapRes.status, 200);
    const sitemapXml = await sitemapRes.text();
    assert.match(sitemapXml, /https:\/\/wormhole\.internetbowser\.com\/docs/);

    const robotsRes = await fetch(`${baseUrl}/robots.txt`);
    assert.equal(robotsRes.status, 200);
    const robotsTxt = await robotsRes.text();
    assert.match(robotsTxt, /Sitemap: https:\/\/wormhole\.internetbowser\.com\/sitemap\.xml/i);
  });

  test("4. API routes return structured JSON error responses with code, message, and hint", async () => {
    const apiIndexRes = await fetch(`${baseUrl}/api`);
    assert.equal(apiIndexRes.status, 200);
    const apiIndex = await apiIndexRes.json();
    assert.equal(apiIndex.openapi, "https://wormhole.internetbowser.com/openapi.json");

    const postStatusRes = await fetch(`${baseUrl}/api/status`, { method: "POST" });
    assert.equal(postStatusRes.status, 405);
    assert.match(postStatusRes.headers.get("content-type") ?? "", /^application\/json\b/i);
    assert.equal(postStatusRes.headers.get("allow"), "GET, HEAD");
    const postStatusJson = await postStatusRes.json();
    assertStructuredErrorJson(postStatusJson, 405);
    assert.equal(postStatusJson.code, "METHOD_NOT_ALLOWED");

    const unknownApiRes = await fetch(`${baseUrl}/api/nonexistent-endpoint`);
    assert.equal(unknownApiRes.status, 404);
    assert.match(unknownApiRes.headers.get("content-type") ?? "", /^application\/json\b/i);
    const unknownApiJson = await unknownApiRes.json();
    assertStructuredErrorJson(unknownApiJson, 404);
    assert.equal(unknownApiJson.code, "API_ENDPOINT_NOT_FOUND");

    const wrongHostV1Res = await fetch(`${baseUrl}/v1/users`, { method: "POST" });
    assert.equal(wrongHostV1Res.status, 404);
    assert.match(wrongHostV1Res.headers.get("content-type") ?? "", /^application\/json\b/i);
    const wrongHostV1Json = await wrongHostV1Res.json();
    assertStructuredErrorJson(wrongHostV1Json, 404);
    assert.equal(wrongHostV1Json.code, "WRONG_API_HOST");
    assert.match(wrongHostV1Json.hint, /wormhole-api\.internetbowser\.com/);

    const topupRes = await fetch(`${baseUrl}/v1/topup`, { method: "POST" });
    assert.equal(topupRes.status, 404);
    const topupJson = await topupRes.json();
    assertStructuredErrorJson(topupJson, 404);
    assert.equal(topupJson.code, "TOPUP_UNMOUNTED");
  });

  test("5. Homepage and public routes support Accept: text/markdown negotiation with Vary: Accept while keeping HTML for Accept: text/html", async () => {
    // Homepage: Accept: text/markdown
    const homeMdRes = await fetch(`${baseUrl}/`, {
      headers: { Accept: "text/markdown" },
    });
    assert.equal(homeMdRes.status, 200);
    assert.match(homeMdRes.headers.get("content-type") ?? "", /^text\/markdown\b/i);
    assert.ok(
      hasVaryAccept(homeMdRes.headers.get("vary")),
      `Homepage Markdown Vary header missing Accept: ${homeMdRes.headers.get("vary")}`,
    );
    const homeMd = await homeMdRes.text();
    assert.ok(homeMd.length >= 500, "Homepage Markdown body unexpectedly short");
    assert.match(homeMd, /^# Wormhole/m);
    assert.match(homeMd, /\/openapi\.json/);

    // Homepage: Accept: text/html
    const homeHtmlRes = await fetch(`${baseUrl}/`, {
      headers: { Accept: "text/html" },
    });
    assert.equal(homeHtmlRes.status, 200);
    assert.match(homeHtmlRes.headers.get("content-type") ?? "", /^text\/html\b/i);
    assert.match(homeHtmlRes.headers.get("link") ?? "", /\/openapi\.json/);
    const homeHtml = await homeHtmlRes.text();
    assert.match(homeHtml, /<!DOCTYPE html>/i);

    // Quality-factor tie-breaking
    const qMdRes = await fetch(`${baseUrl}/`, {
      headers: { Accept: "text/markdown, text/html;q=0.8" },
    });
    assert.equal(qMdRes.status, 200);
    assert.match(qMdRes.headers.get("content-type") ?? "", /^text\/markdown\b/i);

    const qHtmlRes = await fetch(`${baseUrl}/`, {
      headers: { Accept: "text/html, text/markdown;q=0.5" },
    });
    assert.equal(qHtmlRes.status, 200);
    assert.match(qHtmlRes.headers.get("content-type") ?? "", /^text\/html\b/i);

    // Default curl Accept: */* stays HTML
    const starRes = await fetch(`${baseUrl}/`, {
      headers: { Accept: "*/*" },
    });
    assert.equal(starRes.status, 200);
    assert.match(starRes.headers.get("content-type") ?? "", /^text\/html\b/i);

    // Inner pages also negotiate Markdown cleanly
    for (const route of ["/docs", "/docs/api", "/dashboard", "/demo", "/changelog"]) {
      const res = await fetch(`${baseUrl}${route}`, {
        headers: { Accept: "text/markdown" },
      });
      assert.equal(res.status, 200, `${route} Markdown expected 200`);
      assert.match(res.headers.get("content-type") ?? "", /^text\/markdown\b/i);
      assert.ok(hasVaryAccept(res.headers.get("vary")), `${route} Vary missing Accept`);
      const text = await res.text();
      assert.ok(text.length >= 200, `${route} Markdown body unexpectedly short`);
      assert.match(text, /^# /m);
    }
  });
});
