---
title: Local Development on Windows (WSL)
description: Install WSL 2 with Ubuntu on Windows and run the Wormhole C++20 proxy server, full test suite, and Next.js site locally.
eyebrow: Reference & Operations
---

Wormhole's production proxy binary targets Linux (`epoll`, OpenSSL, and SQLite WAL). On Windows, running inside **WSL 2 (Ubuntu)** gives you the exact same C++20 toolchain, `Makefile` targets, and CI commands (`sh scripts/start.sh test`) used in production and GitHub Actions — without MSYS2 path issues or Windows application-control blocks.

## 1. Install WSL 2 and Ubuntu on Windows

Open **PowerShell as Administrator** and run:

```powershell title="Administrator PowerShell"
wsl --install -d Ubuntu
```

This enables **Virtual Machine Platform** and **Windows Subsystem for Linux**, installs the WSL 2 kernel, and registers Ubuntu.

1. **Restart Windows** when the installer finishes so the virtualization features activate.
2. Launch **Ubuntu** from the Start menu (or run `wsl` in PowerShell) to finish first-boot setup and create your Linux username and password.
3. Confirm WSL 2 is active from PowerShell:

```powershell title="Verify WSL 2"
wsl --list --verbose
#   NAME      STATE           VERSION
# * Ubuntu    Running         2
```

:::tip Existing WSL 1 distro?
If `VERSION` shows `1`, upgrade it with `wsl --set-version Ubuntu 2` and set WSL 2 as default with `wsl --set-default-version 2`.
:::

## 2. Clone into the Linux filesystem (recommended)

Inside your Ubuntu terminal, clone the repository into your Linux home directory (`~/wormhole`) rather than building directly from `/mnt/c/...`:

```bash title="Ubuntu (WSL)"
git config --global core.autocrlf input
git clone https://github.com/InternetBowser670/wormhole.git ~/wormhole
cd ~/wormhole
```

:::info Why clone into `~/wormhole` instead of `/mnt/c/...`?
- **Speed:** Compiling C++20 and running `npm ci` / `next dev` on WSL's native ext4 filesystem is many times faster than across the `/mnt/c` Windows bridge.
- **No mixed binaries:** Windows builds leave PE/COFF `.o`/`.exe` files in `server/src/*/build/` and Windows native binaries (such as `@next/swc-win32-*`) in `node_modules/`. Keeping a Linux checkout in `~/wormhole` prevents linker and SWC collisions.
- **Editor support:** Open `~/wormhole` directly in VS Code / Cursor with the **WSL** extension (`code .` from inside Ubuntu), or browse it from Windows Explorer at `\\wsl$\Ubuntu\home\<user>\wormhole`.

If you prefer to reuse your existing Windows checkout at `/mnt/c/Users/<you>/...`, run `make clean` in each `server/src/*` folder and re-run `npm ci` inside WSL before building.
:::

## 3. Install dependencies and build everything

::::tabs
:::tab One-shot script (Recommended)
Run the repository's WSL bootstrap script from the repo root. It installs all Ubuntu packages (`g++`, `make`, `libsqlite3-dev`, `libssl-dev`, `libpq-dev`, `postgresql`, `sqlite3`, `python3`, `curl`, `ca-certificates`, `git`), installs Node.js 22 LTS if needed, cleans stale C++ build artifacts, compiles `server/src/http/wormhole`, installs `web/react` and `site` npm packages, and runs the full test suite when `--test` is passed:

```bash title="Bootstrap WSL and verify everything"
bash scripts/wsl-setup.sh --test
```

To re-run clean/build/tests later without re-running `apt-get`:

```bash title="Re-verify without apt-get"
bash scripts/wsl-setup.sh --skip-apt --test
```
:::
:::tab Manual setup
Install the C++20 toolchain, SQLite, OpenSSL, Python 3, and Node.js 22 LTS manually:

```bash title="Install Ubuntu packages & Node.js 22 LTS"
sudo apt-get update
sudo apt-get install -y g++ make libsqlite3-dev libssl-dev libpq-dev postgresql sqlite3 python3 curl ca-certificates git

curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs
```

Then build the C++ server and install the JS/TS packages:

```bash title="Build server & install npm packages"
make -C server/src/http -j"$(nproc)"
(cd web/react && npm ci)
(cd site && npm ci)
```
:::
::::

## 4. Run Wormhole locally from WSL

WSL 2 forwards `localhost` / `127.0.0.1` ports automatically, so servers started inside Ubuntu open directly in your Windows browser.

### Option A — Local C++ proxy demo (`127.0.0.1:8080`)

Start the C++20 proxy server with the built-in fixture demo:

```bash title="Start C++ proxy server"
sh scripts/start.sh
```

Then open in your Windows browser:

- `http://127.0.0.1:8080/status` — JSON health and version (`{"ok":true,"version":"{{VERSION}}"}`)
- `http://127.0.0.1:8080/demo/` — static demo page
- `http://127.0.0.1:8080/react/` — React `<WormholeFrame>` demo page
- `http://127.0.0.1:8080/dashboard/` — single-host static dashboard

### Option B — Full stack (C++ API + Next.js site)

Run the C++ server in one Ubuntu terminal with `--dashboard-origin http://localhost:3000`:

```bash title="Terminal 1 — C++ API server (127.0.0.1:8080)"
./server/src/http/wormhole \
  --demo \
  --listen 127.0.0.1:8080 \
  --public-origin http://127.0.0.1:8080 \
  --dashboard-origin http://localhost:3000 \
  --db wormhole.sqlite \
  --web web
```

Add `--google-client-id <id> --google-client-secret <secret>` if you want to test Google OAuth sign-in locally (add `http://127.0.0.1:8080/auth/google/callback` to your Google OAuth client's Authorized Redirect URIs, and seed your admin row with `sqlite3 wormhole.sqlite "INSERT INTO admins (entry) VALUES ('you@example.com');"`).

In a second Ubuntu terminal, start the Next.js site pointed at your local C++ backend:

```bash title="Terminal 2 — Next.js site (localhost:3000)"
cd site
NEXT_PUBLIC_BACKEND_ORIGIN=http://127.0.0.1:8080 npm run dev
```

Open `http://localhost:3000` (and `/docs`, `/status`, `/dashboard`, `/demo`) in your Windows browser.

## 5. Run the full test suite

These are the same checks GitHub Actions runs on Ubuntu for every push and pull request:

```bash title="Run all C++, proxy, Node, and site checks"
# 1. C++ library unit tests
make -C server/src/rewriter test
make -C server/src/guard test
make -C server/src/jar test
make -C server/src/store test
make -C server/src/session test

# 2. C++ server proxy, auth, free-demo, and v1 API integration suite + smoke test
sh scripts/start.sh test

# 3. JavaScript / CLI / iframe / React tests
npm --prefix scripts/lb test
node --test server/tests/demo/url.test.mjs
node --test web/frame/frame.test.mjs
(cd web/react && node --test WormholeFrame.test.mjs)

# 4. Next.js lint, typecheck, & production build
(cd site && npm run lint && npx next typegen && npx tsc --noEmit && npm run build)
```

## Troubleshooting

### `file format not recognized` or `@next/swc` platform errors

This happens when a repository directory under `/mnt/c/...` still contains Windows `.o` files or Windows `node_modules`. Either clone fresh into `~/wormhole` (recommended) or clean and reinstall inside WSL:

```bash title="Clean mixed Windows/Linux artifacts"
for dir in rewriter guard jar store session auth http; do
  make -C "server/src/$dir" clean
done
rm -rf web/react/node_modules site/node_modules
(cd web/react && npm ci)
(cd site && npm ci)
```

### Shell scripts fail with `\r: command not found`

Git on Windows checked out CRLF line endings. Configure `git config --global core.autocrlf input` inside WSL, or strip CR bytes from scripts:

```bash title="Normalize line endings"
sed -i 's/\r$//' scripts/*.sh
```

### Windows browser cannot reach `127.0.0.1:8080` or `localhost:3000`

Check that the server printed `listening 127.0.0.1 8080` (or Next.js printed `Ready`). If WSL localhost forwarding stopped responding after sleep/hibernate, restart WSL from PowerShell with `wsl --shutdown` and reopen Ubuntu.
