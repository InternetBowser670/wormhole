#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ ! -f server/src/http/wormhole ]; then
  make -C server/src/http
fi
exec ./server/src/http/wormhole --demo --listen 127.0.0.1:8080 --public-origin http://127.0.0.1:8080 --db wormhole.sqlite --web web
