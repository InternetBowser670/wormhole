import { once } from "node:events";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const windows = process.platform === "win32";
const env = { ...process.env };
const msysBin = "C:\\msys64\\ucrt64\\bin";
const msysMake = join(msysBin, "mingw32-make.exe");
const make = windows && existsSync(msysMake) ? msysMake : "make";
if (make === msysMake) env.Path = msysBin + delimiter + (env.Path ?? env.PATH ?? "");

const next = join(root, "site", "node_modules", "next", "dist", "bin", "next");
if (!existsSync(next)) throw new Error("Install site dependencies with npm ci --prefix site first.");

const children = new Set();
function start(command, args, options = {}) {
  const child = spawn(command, args, { cwd: root, env, stdio: "inherit", ...options });
  const exited = once(child, "exit").then(([code, signal]) => ({ code, signal }));
  exited.catch(() => {});
  children.add(child);
  child.once("close", () => children.delete(child));
  return { child, exited };
}

async function build(command, args) {
  const { code } = await start(command, args).exited;
  if (code !== 0) throw new Error(`Build failed (${command}, exit ${code}).`);
}

let stopping = false;
function stop() {
  stopping = true;
  for (const child of children) child.kill();
}
process.on("SIGINT", stop);
process.on("SIGTERM", stop);

let temp;
let dbPath;
try {
  await build(process.execPath, ["scripts/build-runtime.mjs"]);
  await build(make, ["-C", "server/src/http"]);

  temp = mkdtempSync(join(tmpdir(), "wormhole-dev-"));
  dbPath = join(temp, "dev.sqlite");
  const token = randomBytes(24).toString("hex");
  const proxyArgs = [
    "--demo", "--listen", "127.0.0.1:0", "--public-origin", "http://127.0.0.1:0",
    "--dashboard-origin", "http://127.0.0.1:3000", "--db", dbPath, "--web", "web",
    "--session", `${token},local-dev,local-dev,536870912`, "--no-topup",
  ];
  if (env.WORMHOLE_DEV_REMOTE_CHROMIUM !== "0") proxyArgs.push("--remote-chromium");
  const proxy = start(join(root, "server", "src", "http", windows ? "wormhole.exe" : "wormhole"), proxyArgs, {
    stdio: ["ignore", "pipe", "inherit"],
    env: { ...env, GOOGLE_CLIENT_ID: "", GOOGLE_CLIENT_SECRET: "" },
  });

  const lines = createInterface({ input: proxy.child.stdout });
  let port;
  for await (const line of lines) {
    console.log(line);
    const match = /^listening 127\.0\.0\.1 (\d+)$/.exec(line);
    if (match) {
      port = Number(match[1]);
      break;
    }
  }
  if (!port) {
    await proxy.exited;
    throw new Error("The local proxy exited before it could listen.");
  }
  proxy.child.stdout.resume();

  // Match a normal minted browse session in this run's disposable ledger, so CDN
  // host changes do not require an allowlist update. The address guard still applies.
  const db = new DatabaseSync(dbPath);
  try {
    const hash = createHash("sha256").update(token).digest("hex");
    const result = db.prepare("UPDATE sessions SET unrestricted = 1 WHERE token_hash = ?").run(hash);
    if (result.changes !== 1) throw new Error("The local browse session was not seeded.");
  } finally {
    db.close();
  }

  const origin = `http://127.0.0.1:${port}`;
  const site = start(process.execPath, [next, "dev", "--hostname", "127.0.0.1", "--port", "3000"], {
    cwd: join(root, "site"),
    env: { ...env, NEXT_PUBLIC_BACKEND_ORIGIN: origin, WORMHOLE_DEV_BROWSE_TOKEN: token },
  });
  const { code } = await Promise.race([site.exited, proxy.exited]);
  if (!stopping) process.exitCode = code || 1;
} catch (error) {
  if (!stopping) {
    console.error(error);
    process.exitCode = 1;
  }
} finally {
  const running = [...children].map(child => once(child, "close").catch(() => {}));
  stop();
  await Promise.all(running);
  if (temp) {
    for (const suffix of ["", "-shm", "-wal", "-journal"]) rmSync(dbPath + suffix, { force: true });
    rmdirSync(temp);
  }
}
