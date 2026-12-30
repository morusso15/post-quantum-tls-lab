#!/usr/bin/env bash
# Run one one-shot interop pair inside the interop image: server in background,
# client in foreground, both on loopback. Emits the JSONL events of both peers
# on stdout. No host mounts, no published ports, no external network.
set -uo pipefail

CLIENT_STACK="${1:-}"
SERVER_STACK="${2:-}"
PORT="${PQ_PORT:-19443}"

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

[ -n "$CLIENT_STACK" ] && [ -n "$SERVER_STACK" ] || usage
CLIENT_BIN="$(bin_for "$CLIENT_STACK")" || usage
SERVER_BIN="$(bin_for "$SERVER_STACK")" || usage

# Both peers write single JSONL lines to stdout. Start the server and wait
# until its listening socket appears in /proc/net/tcp (no probe connection:
# the server accepts exactly one TLS connection).
"$SERVER_BIN" server &
SERVER_PID=$!

port_hex="$(printf '%04X' "$PORT")"
LISTENING=0
for _ in $(seq 1 250); do
  while read -r _ local _ state _; do
    if [ "$state" = "0A" ] && [[ "$local" == *":$port_hex" ]]; then
      LISTENING=1
      break
    fi
  done < /proc/net/tcp 2>/dev/null || true
  if [ "$LISTENING" -eq 1 ]; then
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    break
  fi
  sleep 0.01
done

"$CLIENT_BIN" client
CLIENT_RC=$?

# Let the server finish on its own after the client closes the connection.
SERVER_RC=0
for _ in $(seq 1 100); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    break
  fi
  sleep 0.02
done
if kill -0 "$SERVER_PID" 2>/dev/null; then
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_RC=124
else
  wait "$SERVER_PID"
  SERVER_RC=$?
fi

if [ "$CLIENT_RC" -ne 0 ]; then
  exit "$CLIENT_RC"
fi
exit "$SERVER_RC"
