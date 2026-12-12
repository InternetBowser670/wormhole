#!/usr/bin/env bash
# Bootstrap a WSL (Ubuntu/Debian) environment to build, test, and run all of Wormhole:
# the C++20 proxy server, C++ library tests, Node tests, and the Next.js site.
#
# Usage:
#   bash scripts/wsl-setup.sh           # install toolchain + deps and build the C++ server
#   bash scripts/wsl-setup.sh --test    # also run the full C++, proxy, Node, and site checks
#   bash scripts/wsl-setup.sh --skip-apt --test
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

RUN_TESTS=0
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --test) RUN_TESTS=1 ;;
    --skip-apt) SKIP_APT=1 ;;
    -h|--help)
      sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: bash scripts/wsl-setup.sh [--test] [--skip-apt]" >&2
      exit 2
      ;;
  esac
done

case "$REPO_ROOT" in
  /mnt/*)
    echo "Note: running from a Windows mount ($REPO_ROOT)."
    echo "      Cloning into Linux home (e.g. ~/wormhole) gives much faster builds"
    echo "      and avoids mixing Windows and Linux build/node_modules artifacts."
    ;;
esac

if [ "$SKIP_APT" -eq 0 ]; then
  echo "==> Installing C++20, SQLite, OpenSSL, PostgreSQL, Python, and build packages..."
  sudo apt-get update
  sudo apt-get install -y \
    g++ \
    make \
    libsqlite3-dev \
    libssl-dev \
    libpq-dev \
    zlib1g-dev \
    postgresql \
    sqlite3 \
    python3 \
    curl \
    ca-certificates \
    git

  NODE_MAJOR=0
  if command -v node >/dev/null 2>&1; then
    NODE_MAJOR="$(node -p 'parseInt(process.versions.node.split(".")[0], 10)' 2>/dev/null || echo 0)"
  fi
  if [ "$NODE_MAJOR" -lt 20 ]; then
    echo "==> Installing Node.js 22 LTS (current major: ${NODE_MAJOR})..."
    curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
    sudo apt-get install -y nodejs
  else
    echo "==> Node.js $(node -v) already installed."
  fi
fi

echo "==> Cleaning any stale C++ build artifacts..."
for dir in rewriter guard jar store session auth http; do
  make -C "server/src/$dir" clean >/dev/null 2>&1 || true
done

echo "==> Building C++20 Wormhole server..."
make -C server/src/http -j"$(nproc)"

echo "==> Installing npm packages for web/react and site..."
(cd web/react && npm ci)
(cd site && npm ci)

if [ "$RUN_TESTS" -eq 1 ]; then
  echo "==> Running C++ library tests..."
  make -C server/src/rewriter test
  make -C server/src/guard test
  make -C server/src/jar test
  make -C server/src/store test
  make -C server/src/session test

  echo "==> Running proxy, auth, demo, and v1 API integration tests..."
  sh scripts/start.sh test

  echo "==> Running Node tests..."
  if [ -f scripts/lb/package.json ]; then
    npm --prefix scripts/lb test
  fi
  node --test server/tests/demo/url.test.mjs
  node --test web/frame/frame.test.mjs
  (cd web/react && node --test WormholeFrame.test.mjs)

  echo "==> Verifying Next.js site lint, typecheck, and production build..."
  (cd site && npm run lint && npx next typegen && npx tsc --noEmit && npm run build)
fi

echo ""
echo "WSL setup complete!"
echo "  Run C++ demo server:   sh scripts/start.sh"
echo "  Run Next.js site:      cd site && NEXT_PUBLIC_BACKEND_ORIGIN=http://127.0.0.1:8080 npm run dev"
echo "  Run all checks:        bash scripts/wsl-setup.sh --skip-apt --test"
