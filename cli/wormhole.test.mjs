import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.join(__dirname, "bin", "wormhole.mjs");

function runCli(args, envOverrides = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], {
      env: {
        ...process.env,
        ...envOverrides,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("error", reject);
    child.on("close", (status) => {
      resolve({ status, stdout, stderr });
    });
  });
}

describe("Wormhole CLI", () => {
  let server = null;
  let baseUrl = "";
  let draining = false;
  let lastAuthHeader = "";
  let lastRequestBody = null;

  before(async () => {
    server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) {
        chunks.push(chunk);
      }
      const rawBody = Buffer.concat(chunks).toString("utf8");
      lastAuthHeader = req.headers.authorization ?? "";
      lastRequestBody = rawBody ? JSON.parse(rawBody) : null;

      if (req.method === "GET" && req.url === "/status") {
        if (draining) {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, status: "draining", version: "1.3.1" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, version: "1.3.1" }));
        return;
      }

      if (req.method === "POST" && req.url === "/v1/users") {
        if (lastAuthHeader !== "Bearer whk_test_secret") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "unauthorized",
              code: "UNAUTHORIZED",
              message: "Invalid embedder API secret.",
              hint: "Generate a valid whk_ secret in /dashboard.",
              status: 401,
            }),
          );
          return;
        }
        const remainingBytes =
          typeof lastRequestBody?.remainingBytes === "number"
            ? lastRequestBody.remainingBytes
            : 1048576;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: "usr_mock123456",
            embedderId: "emb_mock",
            remainingBytes,
            consumedBytes: 0,
          }),
        );
        return;
      }

      if (req.method === "POST" && req.url === "/v1/sessions") {
        if (lastAuthHeader !== "Bearer whk_test_secret") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized", code: "UNAUTHORIZED" }));
          return;
        }
        if (lastRequestBody?.userId !== "usr_mock123456") {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "user_not_found",
              code: "USER_NOT_FOUND",
              message: "User not found.",
              hint: "Create a user first via POST /v1/users.",
              status: 404,
            }),
          );
          return;
        }
        const ttl = lastRequestBody?.ttlSeconds ?? 3600;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            token: "tok_mock_64hex",
            userId: "usr_mock123456",
            expiresAt: "2026-12-06T00:00:00Z",
            expiresIn: ttl,
            iframeUrl: `${baseUrl}/frame/?token=tok_mock_64hex`,
          }),
        );
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });

    await new Promise((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (!server) return;
    await new Promise((resolve) => server.close(resolve));
  });

  test("prints help and version", async () => {
    const help = await runCli(["--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /wormhole status/);
    assert.match(help.stdout, /wormhole users create/);
    assert.match(help.stdout, /wormhole sessions create/);

    const ver = await runCli(["--version"]);
    assert.equal(ver.status, 0);
    assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);
  });

  test("status probes /status and handles 200 and 503 draining", async () => {
    draining = false;
    const ok = await runCli(["status", "--origin", baseUrl, "--json"]);
    assert.equal(ok.status, 0, ok.stderr);
    const parsedOk = JSON.parse(ok.stdout);
    assert.equal(parsedOk.ok, true);
    assert.equal(parsedOk.version, "1.3.1");

    draining = true;
    const drain = await runCli(["status", "--origin", baseUrl, "--json"]);
    assert.equal(drain.status, 1);
    const parsedDrain = JSON.parse(drain.stdout);
    assert.equal(parsedDrain.ok, false);
    assert.equal(parsedDrain.status, "draining");
    draining = false;
  });

  test("users create requires secret and posts remainingBytes", async () => {
    const missing = await runCli(["users", "create", "--origin", baseUrl], {
      WORMHOLE_API_SECRET: "",
    });
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /Missing embedder API secret/);

    const created = await runCli(
      ["users", "create", "--origin", baseUrl, "--remaining-bytes", "2097152", "--json"],
      { WORMHOLE_API_SECRET: "whk_test_secret" },
    );
    assert.equal(created.status, 0, created.stderr);
    const user = JSON.parse(created.stdout);
    assert.equal(user.id, "usr_mock123456");
    assert.equal(user.remainingBytes, 2097152);
    assert.equal(lastAuthHeader, "Bearer whk_test_secret");
  });

  test("sessions create mints iframeUrl and validates ttl range", async () => {
    const badTtl = await runCli(
      ["sessions", "create", "--user", "usr_mock123456", "--ttl", "10", "--origin", baseUrl],
      { WORMHOLE_API_SECRET: "whk_test_secret" },
    );
    assert.equal(badTtl.status, 1);
    assert.match(badTtl.stderr, /between 60 and 86400/);

    const minted = await runCli(
      [
        "sessions",
        "create",
        "--user",
        "usr_mock123456",
        "--ttl",
        "1800",
        "--origin",
        baseUrl,
        "--json",
      ],
      { WORMHOLE_API_SECRET: "whk_test_secret" },
    );
    assert.equal(minted.status, 0, minted.stderr);
    const session = JSON.parse(minted.stdout);
    assert.equal(session.token, "tok_mock_64hex");
    assert.equal(session.expiresIn, 1800);
    assert.equal(session.iframeUrl, `${baseUrl}/frame/?token=tok_mock_64hex`);
  });

  test("proxy-url formats valid http/https target URLs and rejects invalid schemes", async () => {
    const ok = await runCli([
      "proxy-url",
      "--origin",
      "https://wormhole-api.internetbowser.com/",
      "--token",
      "demo",
      "--json",
      "https://example.com/path?a=1#frag",
    ]);
    assert.equal(ok.status, 0, ok.stderr);
    const payload = JSON.parse(ok.stdout);
    assert.equal(
      payload.proxyUrl,
      "https://wormhole-api.internetbowser.com/p/demo/https://example.com/path?a=1#frag",
    );

    const bad = await runCli([
      "proxy-url",
      "--token",
      "demo",
      "javascript:alert(1)",
    ]);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /http or https/);
  });
});
