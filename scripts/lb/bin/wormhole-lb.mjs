#!/usr/bin/env node
/**
 * wormhole-lb: Provision a fresh Ubuntu/Debian VM as a Wormhole backend and
 * wire it into your existing Caddy or Oracle Cloud load balancer.
 *
 * Zero external npm dependencies (Node >= 18).
 * Install globally:  npm install -g ./scripts/lb
 * Or run from root:  npm run vm:add -- ubuntu@10.0.0.12 --origin https://api.example.com
 */

import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ADD_BACKEND_SH = path.join(__dirname, "..", "add-backend.sh");

function usage() {
  console.log(`wormhole-lb — hook up a Wormhole backend VM to your cluster

Usage:
  wormhole-lb add <user@host> --origin <public-origin> [options]
  wormhole-lb status [url...]

Commands:
  add <user@host>           Provision a VM over SSH, build Wormhole, start systemd,
                            and optionally register it with your load balancer.
  status [url...]           Probe GET /status on one or more backends (or WORMHOLE_BACKENDS).

Options for "add":
  --origin <url>            Public API origin (e.g. https://wormhole-api.example.com)
  --key <file>              SSH private key path (e.g. ~/.ssh/wormhole_oci)
  --ref <branch>            Git branch/tag to build (default: main)
  --lb-cidr <cidr>          CIDR allowed to reach port 8080 (default: 10.0.0.0/16)
  --db-url <postgres://..>  Shared PostgreSQL URL (or set WORMHOLE_DB_URL)
  --private-ip <ip>         Backend IP to register with LB (auto-detected if omitted)
  --lb-host <user@host>     Caddy LB host to update over SSH (adds <ip>:8080 & reloads)
  --lb-caddy <path>         Caddyfile path on --lb-host (default: /etc/caddy/Caddyfile)
  --oci-lb-id <ocid>        Oracle Cloud LB OCID to register <ip>:8080 into
  --oci-backend-set <name>  OCI LB backend set name (default: wormhole)
  --dry-run                 Print commands without running them
  -- <flags...>             Extra flags appended to WORMHOLE_FLAGS in /etc/wormhole.env

Examples:
  # 1. Provision a new VM and connect it to your shared Postgres + Caddy LB:
  wormhole-lb add ubuntu@10.0.0.12 \\
    --origin https://wormhole-api.example.com \\
    --key ~/.ssh/wormhole_oci \\
    --db-url "postgresql://user:pass@db.host/wormhole?sslmode=require" \\
    --lb-host ubuntu@10.0.0.5

  # 2. Provision and register into an Oracle Cloud Flexible Load Balancer:
  wormhole-lb add ubuntu@10.0.0.12 \\
    --origin https://wormhole-api.example.com \\
    --key ~/.ssh/wormhole_oci \\
    --db-url "$WORMHOLE_DB_URL" \\
    --oci-lb-id ocid1.loadbalancer.oc1...

  # 3. Check live health of all backends:
  WORMHOLE_BACKENDS="Primary=https://api.example.com,Node-2=http://10.0.0.12:8080" wormhole-lb status
`);
}

function fail(msg) {
  console.error(`error: ${msg}`);
  process.exit(1);
}

function parseAddArgs(args) {
  const opts = {
    target: "",
    origin: process.env.WORMHOLE_PUBLIC_ORIGIN || "",
    key: "",
    ref: "main",
    lbCidr: "10.0.0.0/16",
    dbUrl: process.env.WORMHOLE_DB_URL || "",
    privateIp: "",
    lbHost: "",
    lbCaddy: "/etc/caddy/Caddyfile",
    ociLbId: "",
    ociBackendSet: "wormhole",
    dryRun: false,
    extra: [],
  };

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      opts.extra = args.slice(i + 1);
      break;
    }
    const next = () => {
      if (i + 1 >= args.length) fail(`missing value for ${a}`);
      return args[++i];
    };
    if (a === "--origin") opts.origin = next();
    else if (a === "--key") opts.key = next();
    else if (a === "--ref") opts.ref = next();
    else if (a === "--lb-cidr") opts.lbCidr = next();
    else if (a === "--db-url") opts.dbUrl = next();
    else if (a === "--private-ip") opts.privateIp = next();
    else if (a === "--lb-host") opts.lbHost = next();
    else if (a === "--lb-caddy") opts.lbCaddy = next();
    else if (a === "--oci-lb-id") opts.ociLbId = next();
    else if (a === "--oci-backend-set") opts.ociBackendSet = next();
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "-h" || a === "--help") {
      usage();
      process.exit(0);
    } else if (!a.startsWith("-") && !opts.target) {
      opts.target = a;
    } else {
      fail(`unknown argument: ${a}`);
    }
  }

  if (!opts.target) fail("missing <user@host> target");
  if (!opts.origin) fail("missing --origin <public-origin>");
  return opts;
}

function runCmd(cmd, args, opts = {}) {
  if (opts.dryRun) {
    console.log(`[dry-run] ${cmd} ${args.join(" ")}`);
    return "";
  }
  const res = spawnSync(cmd, args, {
    stdio: opts.capture ? ["ignore", "pipe", "inherit"] : "inherit",
    encoding: "utf8",
  });
  if (res.error) fail(`${cmd}: ${res.error.message}`);
  if (res.status !== 0) process.exit(res.status ?? 1);
  return (res.stdout || "").trim();
}

function sshArgs(key, target, remoteCmd) {
  const args = ["-o", "StrictHostKeyChecking=accept-new"];
  if (key) args.push("-i", key);
  args.push(target, remoteCmd);
  return args;
}

function cmdAdd(args) {
  const opts = parseAddArgs(args);

  if (!fs.existsSync(ADD_BACKEND_SH)) {
    fail(`missing helper script: ${ADD_BACKEND_SH}`);
  }

  const shArgs = [ADD_BACKEND_SH, opts.target, opts.origin, "--ref", opts.ref, "--lb-cidr", opts.lbCidr];
  if (opts.key) shArgs.push("--key", opts.key);
  if (opts.dbUrl) shArgs.push("--db-url", opts.dbUrl);
  if (opts.extra.length > 0) shArgs.push("--", ...opts.extra);

  console.log(`==> Provisioning Wormhole backend on ${opts.target}...`);
  runCmd("bash", shArgs, { dryRun: opts.dryRun });

  // Determine backend IP for LB registration
  let backendIp = opts.privateIp;
  if (!backendIp && (opts.lbHost || opts.ociLbId)) {
    if (opts.dryRun) {
      backendIp = "<detected-private-ip>";
    } else {
      const out = execFileSync(
        "ssh",
        sshArgs(opts.key, opts.target, "hostname -I | awk '{print $1}'"),
        { encoding: "utf8" }
      ).trim();
      backendIp = out || opts.target.split("@").pop();
    }
  }

  if (opts.lbHost) {
    const endpoint = `${backendIp}:8080`;
    console.log(`==> Registering ${endpoint} in Caddy on ${opts.lbHost} (${opts.lbCaddy})...`);
    const remoteScript = `sudo python3 - <<'PY'
import pathlib, re, sys
p = pathlib.Path(${JSON.stringify(opts.lbCaddy)})
text = p.read_text()
ep = ${JSON.stringify(endpoint)}
if ep in text:
    print("already in Caddyfile:", ep)
    sys.exit(0)
m = re.search(r'(reverse_proxy\\s+)([^\\n{]+)', text)
if not m:
    raise SystemExit("could not find reverse_proxy line in " + str(p))
updated = text[:m.end(2)] + " " + ep + text[m.end(2):]
p.write_text(updated)
print("added", ep)
PY
sudo caddy validate --config ${JSON.stringify(opts.lbCaddy)} && sudo systemctl reload caddy`;
    runCmd("ssh", sshArgs(opts.key, opts.lbHost, remoteScript), { dryRun: opts.dryRun });
  }

  if (opts.ociLbId) {
    console.log(`==> Registering ${backendIp}:8080 in OCI LB ${opts.ociLbId} (${opts.ociBackendSet})...`);
    runCmd(
      "oci",
      [
        "lb",
        "backend",
        "create",
        "--load-balancer-id",
        opts.ociLbId,
        "--backend-set-name",
        opts.ociBackendSet,
        "--ip-address",
        backendIp,
        "--port",
        "8080",
        "--weight",
        "1",
        "--backup",
        opts.dbUrl ? "false" : "true",
        "--wait-for-state",
        "SUCCEEDED",
      ],
      { dryRun: opts.dryRun }
    );
  }

  const hostPart = backendIp || opts.target.split("@").pop();
  console.log(`\nDone. To show this VM on your /status page, include it in WORMHOLE_BACKENDS:`);
  console.log(`  WORMHOLE_BACKENDS="Primary=${opts.origin},${hostPart}=http://${hostPart}:8080"`);
}

function parseBackendsEnv(raw) {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed);
    return parsed.map((item, idx) => ({
      name: item.name || `node-${idx + 1}`,
      url: String(item.url || "").replace(/\/$/, ""),
    }));
  }
  return trimmed
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((entry, idx) => {
      const eq = entry.indexOf("=");
      if (eq > 0 && !entry.slice(0, eq).includes("://")) {
        return {
          name: entry.slice(0, eq).trim(),
          url: entry.slice(eq + 1).trim().replace(/\/$/, ""),
        };
      }
      return { name: `node-${idx + 1}`, url: entry.replace(/\/$/, "") };
    });
}

async function cmdStatus(args) {
  const targets =
    args.length > 0
      ? args.map((u, i) => ({ name: `node-${i + 1}`, url: u.replace(/\/$/, "") }))
      : parseBackendsEnv(process.env.WORMHOLE_BACKENDS || "");

  if (targets.length === 0) {
    fail("provide backend URLs as arguments or set WORMHOLE_BACKENDS");
  }

  const results = await Promise.all(
    targets.map(async (t) => {
      const started = Date.now();
      try {
        const res = await fetch(`${t.url}/status`, {
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(5000),
        });
        const ms = Date.now() - started;
        let json = null;
        try {
          json = await res.json();
        } catch {
          // ignore non-json
        }
        const state =
          res.ok && json?.ok === true
            ? "online"
            : json?.status === "draining"
              ? "draining"
              : res.status >= 500
                ? "offline"
                : "degraded";
        return { ...t, state, http: res.status, ms, version: json?.version || "-" };
      } catch (err) {
        return {
          ...t,
          state: "offline",
          http: "-",
          ms: Date.now() - started,
          version: err?.name === "TimeoutError" ? "timeout" : "unreachable",
        };
      }
    })
  );

  for (const r of results) {
    console.log(
      `${r.state.padEnd(9)} ${r.name.padEnd(18)} ${String(r.http).padEnd(4)} ${String(r.ms + "ms").padEnd(7)} ${r.version.padEnd(10)} ${r.url}`
    );
  }
  const anyDown = results.some((r) => r.state !== "online");
  process.exit(anyDown ? 1 : 0);
}

const args = process.argv.slice(2);
if (args.length === 0 || args[0] === "-h" || args[0] === "--help" || args[0] === "help") {
  usage();
  process.exit(0);
}

const sub = args[0];
if (sub === "add") {
  cmdAdd(args.slice(1));
} else if (sub === "status") {
  await cmdStatus(args.slice(1));
} else if (sub.includes("@")) {
  cmdAdd(args);
} else {
  fail(`unknown subcommand: ${sub} (try --help)`);
}
