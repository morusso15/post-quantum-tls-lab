#!/usr/bin/env bash
# In-container loopback smoke/negative test: backend + direct client on 127.0.0.1.
# Emits JSONL events from both processes. Exits with the client exit code.
set -uo pipefail

MODE="${1:-hybrid}"
case "$MODE" in
  classical) DEFAULT_GROUPS="X25519" ;;
  hybrid) DEFAULT_GROUPS="X25519MLKEM768" ;;
  *) echo "usage: $0 [classical|hybrid]" >&2; exit 2 ;;
esac

PORT="${PQ_PORT:-18443}"
SERVER_GROUPS="${PQ_SERVER_GROUPS:-$DEFAULT_GROUPS}"
CLIENT_GROUPS="${PQ_CLIENT_GROUPS:-$DEFAULT_GROUPS}"
SERVER_NAME="${PQ_SERVER_NAME:-localhost}"
SERVER_CERT="${PQ_SERVER_CERT:-/fixtures/certs/server.crt}"
SERVER_KEY="${PQ_SERVER_KEY:-/fixtures/certs/server.key}"
CLIENT_CA="${PQ_CLIENT_CA:-/fixtures/certs/ca.crt}"
TIMEOUT_MS="${PQ_TIMEOUT_MS:-4000}"
REQ_ID="${PQ_REQUEST_ID:-$(cat /proc/sys/kernel/random/uuid)}"

export PQ_CERT="$SERVER_CERT" PQ_KEY="$SERVER_KEY" PQ_GROUPS="$SERVER_GROUPS"
export PQ_BIND="127.0.0.1" PQ_PORT="$PORT" PQ_SUPPRESS_OBSERVATION="0"
backend &
SERVER_PID=$!
cleanup() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    exec 3>&- 3<&- 2>/dev/null || true
    break
  fi
  sleep 0.1
done

PQ_EDGE_HOST="127.0.0.1" PQ_EDGE_PORT="$PORT" PQ_SERVER_NAME="$SERVER_NAME" \
  PQ_GROUPS="$CLIENT_GROUPS" PQ_CA="$CLIENT_CA" PQ_REQUEST_ID="$REQ_ID" \
  PQ_TIMEOUT_MS="$TIMEOUT_MS" \
  client
RC=$?
cleanup
trap - EXIT
exit "$RC"
