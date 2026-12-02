#!/bin/sh
# Usage: scripts/start.sh [run|test]
# run (default) serves the local demo in the foreground.
# test runs the proxy suite, then a short smoke of the same demo flags.
set -eu
cd "$(dirname "$0")/.."

run_demo() {
  if [ ! -f server/src/http/wormhole ]; then
    make -C server/src/http
  fi
  exec ./server/src/http/wormhole \
    --demo \
    --listen 127.0.0.1:8080 \
    --public-origin http://127.0.0.1:8080 \
    --db wormhole.sqlite \
    --web web
}

smoke() {
  make -C server/src/http test
  tmp=$(mktemp -d)
  log="$tmp/server.log"
  pid=""
  cleanup() {
    status=$?
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
    exit "$status"
  }
  trap cleanup EXIT INT TERM
  ./server/src/http/wormhole \
    --demo \
    --listen 127.0.0.1:8080 \
    --public-origin http://127.0.0.1:8080 \
    --db "$tmp/wormhole.sqlite" \
    --web web >"$log" 2>&1 &
  pid=$!
  i=0
  while [ "$i" -lt 30 ]; do
    if grep -q '^listening ' "$log" 2>/dev/null; then
      break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "server exited before listening" >&2
      cat "$log" >&2
      exit 1
    fi
    i=$((i + 1))
    sleep 1
  done
  if ! grep -q '^listening ' "$log"; then
    echo "timed out waiting for the server" >&2
    cat "$log" >&2
    exit 1
  fi
  python3 - <<'PY'
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def fetch(url):
    return opener.open(url, timeout=5).read().decode("utf-8")

page = fetch("http://127.0.0.1:8080/p/demo/https://fixture.local/page")
if "fixture-ok" not in page or "/p/demo/https://fixture.local/next" not in page:
    raise SystemExit("fixture response was not rewritten")
js = fetch("http://127.0.0.1:8080/backend.js")
if "http://127.0.0.1:8080" not in js:
    raise SystemExit("backend.js did not publish the local origin")
print("smoke ok")
PY
}

mode=${1:-run}
case "$mode" in
  run) run_demo ;;
  test) smoke ;;
  *)
    echo "usage: scripts/start.sh [run|test]" >&2
    exit 2
    ;;
esac
