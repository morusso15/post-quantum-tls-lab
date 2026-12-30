#!/usr/bin/env bash
# Run one one-shot TLS pair through the synthetic middlebox inside the interop
# image: server on the backend port, middlebox on the front port, client to
# the middlebox. Emits peer and middlebox JSONL events on stdout. No host
# mounts, no published ports, no external network.
set -uo pipefail

CLIENT_STACK="${1:-}"
SERVER_STACK="${2:-}"
FRONT_PORT="${PQ_PORT:-19443}"
BACKEND_PORT="${PQ_BACKEND_PORT:-19543}"

usage() {
  echo "usage: $0 <client-stack> <server-stack>" >&2
  exit 2
}

bin_for() {
  case "$1" in
    openssl) printf '%s\n' "/usr/local/bin/interop-openssl" ;;
    go) printf '%s\n' "/usr/local/bin/interop-go" ;;
    rustls) printf '%s\n' "/usr/local/bin/interop-rustls" ;;
    boringssl) printf '%s\n' "/usr/local/bin/interop-boringssl" ;;
    *) return 1 ;;
  esac
}

wait_port() {
  local port="$1" pid="$2" port_hex
  port_hex="$(printf '%04X' "$port")"
  for _ in $(seq 1 250); do
    while read -r _ local _ state _; do
      if [ "$state" = "0A" ] && [[ "$local" == *":$port_hex" ]]; then
        return 0
      fi
    done < /proc/net/tcp 2>/dev/null || true
    if ! kill -0 "$pid" 2>/dev/null; then
      return 1
    fi
    sleep 0.01
  done
  return 1
}

[ -n "$CLIENT_STACK" ] && [ -n "$SERVER_STACK" ] || usage
CLIENT_BIN="$(bin_for "$CLIENT_STACK")" || usage
SERVER_BIN="$(bin_for "$SERVER_STACK")" || usage
[ -x /usr/local/bin/middlebox ] || {
  echo "middlebox binary missing" >&2
  exit 127
}

export PQ_BIND="127.0.0.1"
PQ_PORT="$BACKEND_PORT" "$SERVER_BIN" server &
SERVER_PID=$!
if ! wait_port "$BACKEND_PORT" "$SERVER_PID"; then
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  echo "backend listener did not start" >&2
  exit 125
fi

PQ_MB_PORT="$FRONT_PORT" PQ_MB_TARGET_PORT="$BACKEND_PORT" \
  /usr/local/bin/middlebox &
MIDDLEBOX_PID=$!
if ! wait_port "$FRONT_PORT" "$MIDDLEBOX_PID"; then
  kill "$MIDDLEBOX_PID" "$SERVER_PID" 2>/dev/null || true
  wait "$MIDDLEBOX_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  echo "middlebox listener did not start" >&2
  exit 125
fi

PQ_HOST="127.0.0.1" PQ_PORT="$FRONT_PORT" "$CLIENT_BIN" client
CLIENT_RC=$?

wait_pid() {
  local pid="$1" rc=0
  for _ in $(seq 1 300); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid"
      return $?
    fi
    sleep 0.01
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  return 124
}

SERVER_RC=0
if kill -0 "$SERVER_PID" 2>/dev/null; then
  wait_pid "$SERVER_PID"
  SERVER_RC=$?
else
  wait "$SERVER_PID"
  SERVER_RC=$?
fi
MIDDLEBOX_RC=0
if kill -0 "$MIDDLEBOX_PID" 2>/dev/null; then
  wait_pid "$MIDDLEBOX_PID"
  MIDDLEBOX_RC=$?
else
  wait "$MIDDLEBOX_PID"
  MIDDLEBOX_RC=$?
fi

if [ "$CLIENT_RC" -ne 0 ]; then
  exit "$CLIENT_RC"
fi
if [ "$SERVER_RC" -ne 0 ]; then
  exit "$SERVER_RC"
fi
exit "$MIDDLEBOX_RC"
