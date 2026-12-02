#!/bin/sh
# Usage: scripts/deploy.sh [--apply [prev-head]]
# Pulls origin/main into /opt/wormhole, rebuilds the C++ binary when needed,
# atomically swaps it in, restarts wormhole.service, and verifies health.
set -eu
umask 022

REPO_DIR="${WORMHOLE_REPO_DIR:-/opt/wormhole}"
BRANCH="${WORMHOLE_BRANCH:-main}"
SERVICE="${WORMHOLE_SERVICE:-wormhole}"
HEALTH_URL="${WORMHOLE_HEALTH_URL:-http://127.0.0.1:8080/backend.js}"
STATUS_URL="${WORMHOLE_STATUS_URL:-http://127.0.0.1:8080/status}"
LOCK_FILE="${WORMHOLE_LOCK_FILE:-/var/lock/wormhole-deploy.lock}"

git_repo() {
  git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" "$@"
}

if [ "${1:-}" != "--apply" ]; then
  if [ "${WORMHOLE_DEPLOY_LOCKED:-0}" != "1" ]; then
    export WORMHOLE_DEPLOY_LOCKED=1
    exec flock -w 300 "$LOCK_FILE" "$0" "$@"
  fi
  git_repo fetch --prune origin "$BRANCH"
  PREV_HEAD="$(git_repo rev-parse HEAD)"
  NEW_HEAD="$(git_repo rev-parse "origin/$BRANCH")"
  echo "wormhole-deploy: ${PREV_HEAD} -> ${NEW_HEAD} (${BRANCH})"
  git_repo reset --hard "origin/$BRANCH"
  exec /bin/sh "$REPO_DIR/scripts/deploy.sh" --apply "$PREV_HEAD"
fi

PREV_HEAD="${2:-}"
NEW_HEAD="$(git_repo rev-parse HEAD)"
BIN="$REPO_DIR/server/src/http/wormhole"
STAGE="$REPO_DIR/server/src/http/wormhole.next"
PREV_BIN="$REPO_DIR/server/src/http/wormhole.prev"

need_build=0
if [ ! -x "$BIN" ] || [ "${FORCE_REBUILD:-0}" = "1" ] || [ -z "$PREV_HEAD" ] || [ "$PREV_HEAD" = "$NEW_HEAD" ]; then
  need_build=1
elif ! git_repo diff --quiet "$PREV_HEAD" "$NEW_HEAD" -- server/ scripts/deploy.sh; then
  need_build=1
fi

rollback_git() {
  if [ -n "$PREV_HEAD" ] && [ "$PREV_HEAD" != "$NEW_HEAD" ]; then
    echo "wormhole-deploy: rolling back checkout to ${PREV_HEAD}" >&2
    git_repo reset --hard "$PREV_HEAD" >&2 || true
  fi
}

rebuilt=0
if [ "$need_build" = "1" ]; then
  echo "wormhole-deploy: building server/src/http/wormhole.next"
  rm -f "$STAGE"
  if ! make -C "$REPO_DIR/server/src/http" EXE=.next; then
    rm -f "$STAGE"
    rollback_git
    echo "wormhole-deploy: build failed; running service untouched" >&2
    exit 1
  fi
  chmod 0755 "$STAGE"
  if [ -f "$BIN" ]; then
    cp -a "$BIN" "$PREV_BIN"
  fi
  mv -f "$STAGE" "$BIN"
  rebuilt=1
  echo "wormhole-deploy: restarting ${SERVICE}.service"
  systemctl restart "$SERVICE"
else
  echo "wormhole-deploy: no server/ changes; skipping C++ rebuild"
  if ! systemctl is-active --quiet "$SERVICE"; then
    echo "wormhole-deploy: ${SERVICE}.service was inactive; starting"
    systemctl start "$SERVICE"
  fi
fi

healthy=0
i=0
while [ "$i" -lt 20 ]; do
  if systemctl is-active --quiet "$SERVICE" && curl -fsS --max-time 3 "$HEALTH_URL" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  i=$((i + 1))
  sleep 1
done

if [ "$healthy" != "1" ]; then
  echo "wormhole-deploy: health check failed (${HEALTH_URL})" >&2
  journalctl -u "$SERVICE" -n 40 --no-pager >&2 || true
  if [ "$rebuilt" = "1" ] && [ -f "$PREV_BIN" ]; then
    echo "wormhole-deploy: restoring previous binary" >&2
    mv -f "$PREV_BIN" "$BIN"
    rollback_git
    systemctl restart "$SERVICE" || true
  fi
  exit 1
fi

rm -f "$PREV_BIN"

SHORT_HEAD="$(git_repo rev-parse --short HEAD)"
SUBJECT="$(git_repo log -1 --pretty=%s HEAD)"
echo "wormhole-deploy: ok at ${SHORT_HEAD} (${SUBJECT})"
if status_body="$(curl -fsS --max-time 3 "$STATUS_URL" 2>/dev/null)"; then
  echo "wormhole-deploy: /status -> ${status_body}"
fi
