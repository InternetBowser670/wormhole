#!/usr/bin/env node
/**
 * Official Wormhole CLI.
 * Zero external npm dependencies (Node >= 18).
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_PATH = path.resolve(__dirname, "..", "package.json");
const LB_BIN_PATH = path.resolve(__dirname, "..", "..", "scripts", "lb", "bin", "wormhole-lb.mjs");

const DEFAULT_API_ORIGIN = "https://wormhole-api.internetbowser.com";

function readCliVersion() {
  try {
    const raw = fs.readFileSync(PKG_PATH, "utf8");
    const parsed = JSON.parse(raw);
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      return parsed.version.trim();
    }
  } catch {
    // Fallback below
  }
  return "1.3.2";
}

function normalizeOrigin(rawOrigin) {
  const candidate = (rawOrigin || process.env.WORMHOLE_API_ORIGIN || DEFAULT_API_ORIGIN).trim();
  const stripped = candidate.replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(stripped);
  } catch {
    throw new Error(`Invalid API origin URL: ${candidate}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`API origin must use http or https: ${candidate}`);
  }
  return parsed.origin;
}

function usage() {
  const version = readCliVersion();
  console.log(`wormhole v${version} — official CLI for the Wormhole hosted web proxy API

Usage:
  wormhole status [--origin <url>] [--json]
  wormhole users create [--remaining-bytes <bytes>] [--origin <url>] [--secret <whk_...>] [--json]
  wormhole sessions create --user <usr_...> [--ttl <seconds>] [--origin <url>] [--secret <whk_...>] [--json]
  wormhole proxy-url --token <token> [--origin <url>] [--json] <target-url>
  wormhole lb <args...>

Environment Variables:
  WORMHOLE_API_ORIGIN    API origin (default: ${DEFAULT_API_ORIGIN})
  WORMHOLE_API_SECRET    Embedder Bearer secret (whk_..., required for /v1/* mutations)

Options:
  --origin <url>         Override WORMHOLE_API_ORIGIN
  --secret <whk_...>     Override WORMHOLE_API_SECRET
  --json                 Emit machine-readable JSON output
  -h, --help             Show this help message
  -v, --version          Print CLI version

Docs & Reference:
  CLI guide:             https://wormhole.internetbowser.com/cli
  API docs:              https://wormhole.internetbowser.com/docs/api
  OpenAPI 3.1:           https://wormhole.internetbowser.com/openapi.json
`);
}

function fail(message, jsonMode = false, extra = undefined) {
  if (jsonMode) {
    console.error(JSON.stringify({ ok: false, error: message, ...extra }, null, 2));
  } else {
    console.error(`error: ${message}`);
    if (extra?.hint) {
      console.error(`hint: ${extra.hint}`);
    }
  }
  process.exit(1);
}

function takeValue(args, index, flag) {
  if (index + 1 >= args.length) {
    throw new Error(`Missing value for ${flag}`);
  }
  return args[index + 1];
}

function parseCommonFlags(args, allowPositional = false) {
  let origin = "";
  let secret = process.env.WORMHOLE_API_SECRET || "";
  let json = false;
  let remainingBytes = undefined;
  let userId = "";
  let ttlSeconds = undefined;
  let token = "";
  const positionals = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "-h" || arg === "--help") {
      return { help: true };
    }
    if (arg === "--json") {
      json = true;
    } else if (arg === "--origin") {
      origin = takeValue(args, i, arg);
      i += 1;
    } else if (arg === "--secret") {
      secret = takeValue(args, i, arg);
      i += 1;
    } else if (arg === "--remaining-bytes") {
      const raw = takeValue(args, i, arg);
      i += 1;
      if (!/^\d+$/.test(raw)) {
        throw new Error(`--remaining-bytes must be a non-negative integer, got: ${raw}`);
      }
      remainingBytes = Number.parseInt(raw, 10);
    } else if (arg === "--user") {
      userId = takeValue(args, i, arg);
      i += 1;
    } else if (arg === "--ttl") {
      const raw = takeValue(args, i, arg);
      i += 1;
      if (!/^\d+$/.test(raw)) {
        throw new Error(`--ttl must be an integer between 60 and 86400, got: ${raw}`);
      }
      ttlSeconds = Number.parseInt(raw, 10);
      if (ttlSeconds < 60 || ttlSeconds > 86400) {
        throw new Error(`--ttl must be between 60 and 86400 seconds, got: ${ttlSeconds}`);
      }
    } else if (arg === "--token") {
      token = takeValue(args, i, arg);
      i += 1;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else if (allowPositional) {
      positionals.push(arg);
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }

  return {
    help: false,
    origin: normalizeOrigin(origin),
    secret: secret.trim(),
    json,
    remainingBytes,
    userId: userId.trim(),
    ttlSeconds,
    token: token.trim(),
    positionals,
  };
}

async function runStatus(args) {
  const opts = parseCommonFlags(args);
  if (opts.help) {
    usage();
    return;
  }

  const startedAt = Date.now();
  let res;
  try {
    res = await fetch(`${opts.origin}/status`, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
    });
  } catch (err) {
    fail(`Failed to reach ${opts.origin}/status: ${err instanceof Error ? err.message : String(err)}`, opts.json);
  }
  const latencyMs = Date.now() - startedAt;

  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }

  const ok = res.status === 200 && body?.ok === true;
  const payload = {
    ok,
    origin: opts.origin,
    httpStatus: res.status,
    version: typeof body?.version === "string" ? body.version : null,
    status: typeof body?.status === "string" ? body.status : ok ? "online" : "error",
    latencyMs,
  };

  if (opts.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(
      `origin=${payload.origin} status=${payload.status} http=${payload.httpStatus} version=${payload.version ?? "unknown"} latency=${payload.latencyMs}ms`,
    );
  }

  if (!ok) {
    process.exit(1);
  }
}

async function callAuthenticatedPost(opts, pathname, bodyPayload) {
  if (!opts.secret) {
    fail(
      "Missing embedder API secret. Pass --secret <whk_...> or set WORMHOLE_API_SECRET.",
      opts.json,
      {
        hint: "Generate an API secret in https://wormhole.internetbowser.com/dashboard",
      },
    );
  }

  let res;
  try {
    res = await fetch(`${opts.origin}${pathname}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${opts.secret}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(bodyPayload),
      signal: AbortSignal.timeout(10000),
    });
  } catch (err) {
    fail(`Request to ${opts.origin}${pathname} failed: ${err instanceof Error ? err.message : String(err)}`, opts.json);
  }

  const rawText = await res.text();
  let parsed = null;
  try {
    parsed = rawText ? JSON.parse(rawText) : null;
  } catch {
    parsed = null;
  }

  if (!res.ok) {
    const message =
      (typeof parsed?.message === "string" && parsed.message) ||
      (typeof parsed?.error === "string" && parsed.error) ||
      `HTTP ${res.status}`;
    fail(message, opts.json, {
      httpStatus: res.status,
      code: parsed?.code,
      hint: parsed?.hint,
    });
  }

  return parsed;
}

async function runUsers(args) {
  const [subcommand, ...rest] = args;
  if (!subcommand || subcommand === "-h" || subcommand === "--help") {
    usage();
    return;
  }
  if (subcommand !== "create") {
    throw new Error(`Unknown users subcommand: ${subcommand}. Expected "create".`);
  }

  const opts = parseCommonFlags(rest);
  if (opts.help) {
    usage();
    return;
  }

  const payload =
    opts.remainingBytes !== undefined ? { remainingBytes: opts.remainingBytes } : {};
  const user = await callAuthenticatedPost(opts, "/v1/users", payload);

  if (opts.json) {
    console.log(JSON.stringify(user, null, 2));
  } else {
    console.log(`id: ${user.id}`);
    console.log(`embedderId: ${user.embedderId}`);
    console.log(`remainingBytes: ${user.remainingBytes}`);
    console.log(`consumedBytes: ${user.consumedBytes}`);
  }
}

async function runSessions(args) {
  const [subcommand, ...rest] = args;
  if (!subcommand || subcommand === "-h" || subcommand === "--help") {
    usage();
    return;
  }
  if (subcommand !== "create") {
    throw new Error(`Unknown sessions subcommand: ${subcommand}. Expected "create".`);
  }

  const opts = parseCommonFlags(rest);
  if (opts.help) {
    usage();
    return;
  }
  if (!opts.userId) {
    throw new Error("Missing required flag --user <usr_...> for sessions create.");
  }

  const payload = { userId: opts.userId };
  if (opts.ttlSeconds !== undefined) {
    payload.ttlSeconds = opts.ttlSeconds;
  }
  const session = await callAuthenticatedPost(opts, "/v1/sessions", payload);

  if (opts.json) {
    console.log(JSON.stringify(session, null, 2));
  } else {
    console.log(`token: ${session.token}`);
    console.log(`userId: ${session.userId}`);
    console.log(`expiresAt: ${session.expiresAt}`);
    console.log(`expiresIn: ${session.expiresIn}`);
    console.log(`iframeUrl: ${session.iframeUrl}`);
  }
}

function runProxyUrl(args) {
  const opts = parseCommonFlags(args, true);
  if (opts.help) {
    usage();
    return;
  }
  if (!opts.token) {
    throw new Error("Missing required flag --token <token> for proxy-url.");
  }
  if (opts.positionals.length !== 1) {
    throw new Error("Expected exactly one <target-url> argument.");
  }

  const rawTarget = opts.positionals[0].trim();
  let parsedTarget;
  try {
    parsedTarget = new URL(rawTarget);
  } catch {
    throw new Error(`Invalid target URL: ${rawTarget}`);
  }
  if (parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") {
    throw new Error(`Target URL must use http or https scheme, got: ${parsedTarget.protocol}`);
  }

  const proxyUrl = `${opts.origin}/p/${encodeURIComponent(opts.token)}/${parsedTarget.toString()}`;
  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          origin: opts.origin,
          token: opts.token,
          targetUrl: parsedTarget.toString(),
          proxyUrl,
        },
        null,
        2,
      ),
    );
  } else {
    console.log(proxyUrl);
  }
}

function runLb(args) {
  if (!fs.existsSync(LB_BIN_PATH)) {
    fail(
      "scripts/lb/bin/wormhole-lb.mjs is not available in standalone CLI installs. Clone https://github.com/InternetBowser670/wormhole and run `npm run vm:add` or `npm --prefix scripts/lb exec wormhole-lb`.",
    );
  }
  const result = spawnSync(process.execPath, [LB_BIN_PATH, ...args], {
    stdio: "inherit",
  });
  process.exit(result.status ?? 1);
}

async function main() {
  const args = process.argv.slice(2);
  const [command, ...rest] = args;

  if (!command || command === "-h" || command === "--help" || command === "help") {
    usage();
    return;
  }
  if (command === "-v" || command === "--version" || command === "version") {
    console.log(readCliVersion());
    return;
  }

  try {
    if (command === "status") {
      await runStatus(rest);
    } else if (command === "users") {
      await runUsers(rest);
    } else if (command === "sessions") {
      await runSessions(rest);
    } else if (command === "proxy-url") {
      runProxyUrl(rest);
    } else if (command === "lb") {
      runLb(rest);
    } else {
      throw new Error(`Unknown command: ${command}`);
    }
  } catch (err) {
    const jsonMode = args.includes("--json");
    fail(err instanceof Error ? err.message : String(err), jsonMode);
  }
}

main();
