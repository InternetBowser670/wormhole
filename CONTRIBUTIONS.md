# Contributions

Changes land in this repository. The project is under the [PolyForm Strict License 1.0.0](LICENSE). Noncommercial use is allowed. Copies, changes, and forks are not. The text in `LICENSE` is the published license, plus the copyright line. Leave that text as published.

[PLAN.md](PLAN.md) is the product contract. [AGENTS.md](AGENTS.md) is how to implement it. A behavior change updates both files in the same change. [README.md](README.md) stays a short description of the product. [DEPLOY.md](DEPLOY.md) is the operator guide for the Linux server.

## Changelog

A shipped change increments the version in the changelog. In [site/lib/release.ts](site/lib/release.ts):

- Add a release at the top of `releases` with the new `version`. `VERSION` is derived directly from `releases[0].version`, and the site header, footer, changelog, Markdown docs (`{{VERSION}}`), `/llms*.txt`, and the C++ server binary (`GET /status`) all read from that single source of truth automatically.
- `date` is `YYYY-MM-DD`. `displayDate` is that day written out, as in `2 December 2026`.
- `summary` is one sentence. `notes` are the user-visible changes. Each note has an `id`, a `title`, and a `body`.

Versioning starts at `0.1.0`.

## What a change includes

A behavior change updates [PLAN.md](PLAN.md) and [AGENTS.md](AGENTS.md) before the code that implements it. When a milestone starts, add its procedure to [AGENTS.md](AGENTS.md) and add the behavior to [PLAN.md](PLAN.md).

A user-visible change also increments the changelog, as above.

Tests drive the shipped function or the shipped server binary. A test does not reimplement the rewriter, the meter, or the signature check, and it does not replace the server with a handler written in the test.

v1 does not bill. Leave `POST /v1/topup` unmounted in v1. The operator price and the v2 encrypted tunnel are in [PLAN.md](PLAN.md).

The hot path stays C++20: accept, budget check, upstream fetch, rewrite, byte count. React calls the server. The production machine does not run Node. The site in `site/` is separate and deploys on Vercel from `main`.

Write new proxy code in this repo. Scramjet and other Mercury Workshop proxy code stay out of the tree.

## Build

From the repo root:

```
make -C server/src/http
```

That produces `server/src/http/wormhole` (`wormhole.exe` on Windows). On Windows, put `C:\msys64\ucrt64\bin` on `PATH` so `g++` and `python` are the UCRT64 tools. `scripts/start.ps1` prepends that directory when it is present.

## Tests

GitHub Actions runs these on push and on pull request:

```
sh scripts/start.sh test
node --test server/tests/demo/url.test.mjs
```

It also runs `npm ci` in `web/react`, then `node --test WormholeFrame.test.mjs` there.

`scripts/start.sh test` and `scripts/start.ps1 test` build the server, run `make -C server/src/http test`, and smoke the demo flags. `make -C server/src/http test` boots `wormhole` against a local fixture.

On Windows, a library change also runs that library's check. These makefiles use the UCRT64 g++:

```
make -C server/src/rewriter test
make -C server/src/guard test
make -C server/src/jar test
make -C server/src/store test
```

The store check covers the ledger and the meter. CI on Ubuntu runs the proxy suite, the demo URL test, and the React frame test.

## Local demo

`scripts/start.sh` or `scripts/start.ps1` serves the demo in the foreground. The process listens on `127.0.0.1:8080`. `--demo` allowlists only `https://fixture.local/page`. That fixture page is synthesized in the process and is not dialed.

## Site

From `site/`:

```
npm install
npm run dev
npm run lint
npm run build
```

`npm run dev` is the local site. Vercel deploys that site from `main`. `NEXT_PUBLIC_BACKEND_ORIGIN` overrides the default Wormhole API origin (`https://wormhole-api.internetbowser.com`).
