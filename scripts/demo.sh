#!/usr/bin/env bash
# One-command local demo: doctor, five-case live matrix, self-contained HTML,
# baseline save and diff against the committed lab baseline.
# No public targets, no host mounts, no published ports, no secrets.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  cat <<'EOF'
Usage: ./scripts/demo.sh [--no-open]

Runs the local two-hop PQ cutover demo:
  1. doctor (prerequisites, pinned image, live group proofs)
  2. matrix (five live scenarios, fresh Compose project per case)
  3. self-contained HTML report
  4. baseline save
  5. baseline diff against baselines/lab-baseline.json
Outputs go to reports/demo/. Use --no-open to skip opening the report.
EOF
}

OPEN_REPORT=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-open) OPEN_REPORT=0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

pick_python() {
  if [ -n "${PYTHON:-}" ]; then
    printf '%s\n' "$PYTHON"
    return
  fi
  if command -v python3.12 >/dev/null 2>&1; then
    command -v python3.12
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    command -v python3
    return
  fi
  printf '\n'
}

PY="$(pick_python)"
if [ -z "$PY" ]; then
  echo "demo: python3.11+ not found; set PYTHON=/path/to/python3.12" >&2
  exit 2
fi
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "demo: $PY is older than Python 3.11; set PYTHON=/path/to/python3.12" >&2
  "$PY" --version >&2 || true
  exit 2
fi

DEMO_DIR="reports/demo"
OUT_JSON="$DEMO_DIR/run.json"
OUT_HTML="$DEMO_DIR/run.html"
OUT_BASELINE="$DEMO_DIR/baseline.json"
COMMITTED_BASELINE="baselines/lab-baseline.json"

echo "=============================================================="
echo " Post-Quantum TLS Lab - local live demo"
echo " python: $("$PY" --version 2>&1)"
echo " scope: local synthetic fixtures, pinned OpenSSL, no public ports"
echo "=============================================================="
echo
echo "== [1/5] doctor: prerequisites and pinned runtime =="
"$PY" -m pqcutover doctor
echo
echo "== [2/5] live two-hop matrix: five scenarios =="
"$PY" -m pqcutover matrix --output "$OUT_JSON"
echo
echo "== [3/5] self-contained HTML report =="
"$PY" -m pqcutover html --report "$OUT_JSON" --output "$OUT_HTML"
echo
echo "== [4/5] save baseline snapshot =="
"$PY" -m pqcutover baseline save --report "$OUT_JSON" --output "$OUT_BASELINE"
echo
echo "== [5/5] diff against committed lab baseline =="
DIFF_RC=0
"$PY" -m pqcutover baseline diff --baseline "$COMMITTED_BASELINE" --report "$OUT_JSON" || DIFF_RC=$?
if [ "$DIFF_RC" -eq 0 ]; then
  echo "Result: demo run matches the committed lab baseline."
elif [ "$DIFF_RC" -eq 1 ]; then
  echo "Result: baseline differences found above. Inspect the report before trusting this run." >&2
  echo "  html: $OUT_HTML" >&2
  echo "  json: $OUT_JSON" >&2
  exit 1
else
  echo "Result: baseline diff failed (exit $DIFF_RC)." >&2
  exit "$DIFF_RC"
fi

echo
echo "Demo complete."
echo "  report:  $OUT_JSON"
echo "  html:    $OUT_HTML"
echo "  events:  $DEMO_DIR/evidence/"
echo "  baseline snapshot: $OUT_BASELINE"

if [ "$OPEN_REPORT" -eq 1 ] && [ -t 1 ]; then
  if command -v open >/dev/null 2>&1; then
    open "$OUT_HTML" >/dev/null 2>&1 || true
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$OUT_HTML" >/dev/null 2>&1 || true
  fi
fi
