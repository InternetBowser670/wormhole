# Deploy

Operator guide for a Linux server you already have. One C++ process and one SQLite file. Build on the server. Do not copy `wormhole.exe` from Windows.

Node is not installed on this machine. The marketing site is separate. This process does not use it.

## Packages

```
sudo apt install g++ make libsqlite3-dev libssl-dev libpq-dev zlib1g-dev
```

The process links OpenSSL for identity-assertion checks, outbound OAuth token and JWKS fetches, and outbound `https` upstream proxy fetches (with SNI and peer/hostname verification against the system trust store).

## Build

From the repository root:

```
make -C server/src/http
```

That produces `server/src/http/wormhole`.

## Run

Create the database directory, then start from the repository root:

```
sudo mkdir -p /var/lib/wormhole
./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web
```

`--public-origin` has no trailing slash. The process prints `listening <host> <port>`.

`--demo` allowlists only the built-in fixture (`https://fixture.local/page`, its follow-up `https://fixture.local/next`, and its stylesheet `https://fixture.local/style.css`) for the anonymous `demo` token, with a 256 KiB body, 1 in-flight fetch, and a 1 MiB balance for ten years. Those fixture resources are synthesized and are not dialed. Real upstream fetches support both `http` and `https` (via OpenSSL TLS with SNI/hostname verification and `Transfer-Encoding: chunked` decoding while enforcing per-response body caps), guarded by the SSRF address guard on targets and redirects. Signed-in embedders can generate or rotate an API secret (`whk_...`) via `/dashboard` (`POST /dashboard/secret`) and call `POST /v1/users` and `POST /v1/sessions` to mint unrestricted browse sessions for arbitrary public `http`/`https` targets; see [docs/embedders.md](docs/embedders.md). There is no payment (`POST /v1/topup` is not mounted in v1) and no email login. Visitors do not get a Wormhole password. Demo flags still work without Google flags. On a single-host deploy, the dashboard is static HTML, CSS, and JS at `/dashboard/`, served by this process. When `--public-origin` uses an `api.` or `*-api.` subdomain (or `--dashboard-origin` is set), `/dashboard/` on the API host redirects to `<dashboard-origin>/dashboard`, Google OAuth redirects back there, and the main Next.js site serves the live dashboard backed by this server's JSON endpoints and SQLite ledger. Pass `--dashboard-origin self` to keep `/dashboard/` on the API host. Embedders sign in with Google. The client id and secret come from `--google-client-id` and `--google-client-secret`, not from the repo. Admin is a row in the SQLite `admins` table, a Google subject or email, not a process flag. After the file exists, `INSERT INTO admins (entry) VALUES ('operator@example.com');` adds one. Sign-in does not add someone who is not already listed. The signed-in admin page lists that admin list, saved embedder accounts, and end users. That admin can grant or revoke admin, grant or revoke unlimited embed, edit a stored embedder's remaining byte balance (`POST /dashboard/balance`), and set a stored end user's remaining bytes (`POST /dashboard/users`). Other signed-in embedders do not see the directory. An allowlist is required.

Listen on `127.0.0.1` only.

## systemd

Save this as `/etc/systemd/system/wormhole.service`. `WorkingDirectory` is the repository root, the directory that contains `web/`. `ExecStart` uses the same flags as the run command above, and it listens on `127.0.0.1` only.

```
[Unit]
Description=Wormhole
After=network.target

[Service]
Restart=on-failure
LimitNOFILE=65536
WorkingDirectory=/opt/wormhole
ExecStart=/opt/wormhole/server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin https://your.host --db /var/lib/wormhole/wormhole.sqlite --web web

[Install]
WantedBy=multi-user.target
```

Replace `/opt/wormhole` with the repository root. Replace `https://your.host` with the public origin, and do not add a trailing slash. The service account must be able to create the SQLite file in `/var/lib/wormhole`.

```
sudo systemctl daemon-reload
sudo systemctl enable --now wormhole
```

## Caddy

Open 80 and 443. Do not expose 8080.

```
your.host {
	reverse_proxy 127.0.0.1:8080
}
```

## Backup

Copy the SQLite file while the service is stopped:

```
sudo systemctl stop wormhole
sudo cp -a /var/lib/wormhole/wormhole.sqlite /var/backups/wormhole.sqlite
sudo systemctl start wormhole
```

Cookies are in `/var/lib/wormhole/wormhole.sqlite.jar`, next to that file. Copy it the same way, while the service is stopped.

## After it is up

`/demo/` and `/react/` are served by this process. It generates `/backend.js` with the public origin, so those pages call this server.

## Checks

`scripts/start.sh` and `scripts/start.ps1` start the foreground demo on `127.0.0.1:8080` and keep `wormhole.sqlite` in the current directory. Pass `test` to run the proxy suite, then smoke the same flags against a temporary database. The smoke requests the fixture and `/backend.js`, then stops the process and deletes that database.

GitHub Actions (`.github/workflows/ci.yml`) runs `sh scripts/start.sh test` on Ubuntu for every push and pull request, then the Node tests for the demo URL builder and the React frame.

## Auto-redeploy on push

On every push to `main` (and on manual `workflow_dispatch`), once the `test` job in `.github/workflows/ci.yml` passes, the `deploy` job SSHes to the backend host using a dedicated restricted `deploy` account whose `authorized_keys` forces `sudo -n /usr/local/bin/wormhole-deploy`.

That wrapper locks `/var/lock/wormhole-deploy.lock`, fetches and resets `/opt/wormhole` to `origin/main`, and runs `scripts/deploy.sh --apply <prev-head>`:

- Rebuilds `server/src/http/wormhole.next` incrementally (`server/src/http/build/*.o` with RAM-aware parallel `-j`) when `server/src/` or `scripts/deploy.sh` changed (or on manual re-deploy), swaps it atomically into `server/src/http/wormhole`, and restarts `wormhole.service`.
- Verifies `wormhole.service` is active and `http://127.0.0.1:8080/backend.js` responds; on build or health-check failure it rolls back the checkout and previous binary so the running service stays up.

Required repository secrets: `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_SSH_KEY`, and `DEPLOY_KNOWN_HOSTS`.

The Next site is already connected to this GitHub repository in Vercel. The project root directory is `site`, and the production branch is `main`. A push to `main` deploys that site. Actions does not deploy it again. The C++ process stays on the Linux host, updated by the `deploy` job above.

## Load balancing

Run the same build on each host and put a load balancer in front, probing `GET /status` (200 = ready). On `SIGTERM` the process answers `503` on `/status`, keeps serving in-flight requests, and exits when idle or after `--drain-seconds` (default 10). For systemd, set `TimeoutStopSec` above `--drain-seconds`.

Reference configs: `scripts/lb/Caddyfile` (Caddy `reverse_proxy` with active health checks) and `scripts/lb/oci-lb.sh` (Oracle Cloud Always Free flexible load balancer, 10 Mbps). With private SQLite files run active/standby (`lb_policy first`, OCI `backup` backends). With a hosted PostgreSQL (below) run active/active with `ip_hash`. Open backend port 8080 to the load balancer subnet only.

### Add another VM

Any fresh Ubuntu/Debian VM with SSH access becomes a backend with one command from the repo root:

```
scripts/lb/add-backend.sh ubuntu@<vm-ip> https://your-api.host --key ~/.ssh/key --lb-cidr 10.0.0.0/16
```

It installs the build packages, clones and builds Wormhole, writes `/etc/wormhole.env` (edit `WORMHOLE_FLAGS` there, then `sudo systemctl restart wormhole`), installs the systemd unit with `--drain-seconds 15`, allows port 8080 only from `--lb-cidr`, and checks `/status`. Rerun it to upgrade (`--ref <branch>`). Then add `<vm-private-ip>:8080` to the `reverse_proxy` line in `scripts/lb/Caddyfile` or to the OCI backend set. Open port 8080 in the cloud security group from the load balancer only. With private SQLite files the new VM is a standby; with a shared PostgreSQL (`--db-url`) it is an active peer.

### Add another VM (npm CLI or bash)

You can hook up any fresh Ubuntu/Debian VM over SSH using the zero-dependency `wormhole-lb` npm CLI (either `npm run vm:add` from the repo root or `npm install -g ./scripts/lb`):

```
npm run vm:add -- ubuntu@<vm-ip> --origin https://your-api.host --key ~/.ssh/key --db-url "$WORMHOLE_DB_URL" --lb-host ubuntu@<lb-ip>
```

Or run the underlying shell script directly:

```
scripts/lb/add-backend.sh ubuntu@<vm-ip> https://your-api.host --key ~/.ssh/key --lb-cidr 10.0.0.0/16 --db-url "$WORMHOLE_DB_URL"
```

It installs the build packages (including `libpq-dev`), clones and builds Wormhole, writes `/etc/wormhole.env` (mode 600, storing `WORMHOLE_DB_URL` if provided), installs the systemd unit with `--drain-seconds 15`, opens port 8080 only from `--lb-cidr`, checks `/status`, and—when `--lb-host` or `--oci-lb-id` is passed—registers the new backend with Caddy or Oracle Cloud LB automatically.

### Hosted database (shared ledger)

Pass a PostgreSQL URL instead of a file to share one ledger across hosts: embedders, the admin list, end users and balances, browse and dashboard sessions, OAuth state, and free-demo quotas. The schema is created on startup (guarded by an advisory lock, so hosts can start together), and the byte debit locks the user and embedder rows, so concurrent hosts add up exactly and floor at 0.

```
export WORMHOLE_DB_URL='postgresql://user:password@host/dbname?sslmode=require'
./server/src/http/wormhole --demo --listen 0.0.0.0:8080 --public-origin https://your.host --web web
```

Prefer `WORMHOLE_DB_URL` (or `EnvironmentFile=/etc/wormhole.env`, mode 600) to `--db postgres://...` so the password stays out of the process list. Any managed PostgreSQL works (Neon, Supabase, Oracle, RDS, or a VM you run).

The cookie jar is still a local file per host (`--jar`, default `wormhole.jar` when `--db` is a URL), so use `ip_hash` affinity at the load balancer: a visitor's target-site cookies live on the host that served them. `SHARED_DB=1 scripts/lb/oci-lb.sh ...` and the sample `Caddyfile` do this. Back up the hosted database with your provider's tools instead of copying a file.

### Multi-VM status page

On the Next.js site, set `WORMHOLE_BACKENDS` (e.g. `Primary=https://api.example.com,Node-2=http://10.0.0.12:8080` or a JSON array `[{"id":"vm-1","name":"Chicago A1 #1","region":"us-chicago-1","url":"https://..."}]`) so `/status` and `/api/status` probe and display each backend VM's live online/draining/offline state, version, and latency. When unset, `/status` displays the primary `backendOrigin()` as a single node.
