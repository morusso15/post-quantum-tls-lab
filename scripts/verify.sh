#!/usr/bin/env bash
# Verify Post-Quantum TLS Lab: lint/compile, unit tests, pinned image, doctor,
# live matrix, integration and negative tests, teardown checks, cutover gate.
set -euo pipefail

PY="${PYTHON:-python3}"
cd "$(dirname "$0")/.."

echo "== python version =="
"$PY" --version
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'

echo "== python compile (lint) =="
"$PY" -m compileall -q pqcutover tests

echo "== unit tests =="
"$PY" -m unittest discover -s tests/unit -t . -v

echo "== build pinned image =="
docker build -t pqcutover:local .

echo "== build pinned nginx proxy image =="
docker build -t pqcutover-proxy:local -f Dockerfile.proxy .

echo "== doctor =="
"$PY" -m pqcutover doctor

echo "== live matrix =="
"$PY" -m pqcutover matrix --output reports/run.json

echo "== policy check on verified case =="
"$PY" -m pqcutover check --report reports/run.json --scenario hybrid-hybrid --require-hybrid

echo "== self-contained html report =="
"$PY" -m pqcutover html --report reports/run.json --output reports/run.html

echo "== baseline diff against committed lab baseline =="
"$PY" -m pqcutover baseline diff --baseline baselines/lab-baseline.json --report reports/run.json

echo "== build pinned interop image =="
docker build -t pqcutover-interop:local -f Dockerfile.interop .

echo "== cross-library interop matrix =="
"$PY" -m pqcutover interop --output reports/interop.json

echo "== middlebox and packet-size matrix =="
"$PY" -m pqcutover middlebox --output reports/middlebox.json

echo "== multi-hop chain matrix =="
"$PY" -m pqcutover chain --output reports/chains.json

echo "== policy check on verified 3-hop chain =="
"$PY" -m pqcutover check --report reports/chains.json --scenario chain3-hybrid --require-hybrid

echo "== nginx TLS proxy matrix =="
"$PY" -m pqcutover proxy --output reports/proxy.json

echo "== policy check on verified nginx proxy case =="
"$PY" -m pqcutover check --report reports/proxy.json --scenario proxy-hybrid-hybrid --require-hybrid

echo "== integration and negative tests =="
"$PY" -m unittest discover -s tests/integration -t . -v

echo "== teardown and exposure checks =="
if docker ps -a --format '{{.Names}}' | grep -q '^pqcutover-'; then
  echo "leftover pqcutover containers found" >&2
  docker ps -a --format '{{.Names}}' | grep '^pqcutover-' >&2
  exit 1
fi
if docker network ls --format '{{.Name}}' | grep -q '^pqcutover-'; then
  echo "leftover pqcutover networks found" >&2
  exit 1
fi
if docker compose -f compose.yaml config | grep -q 'published:'; then
  echo "published port found in compose config" >&2
  exit 1
fi
if docker compose --profile client -f compose.chain.yaml config | grep -q 'published:'; then
  echo "published port found in chain compose config" >&2
  exit 1
fi
if docker compose --profile client -f compose.proxy.yaml config | grep -q 'published:'; then
  echo "published port found in proxy compose config" >&2
  exit 1
fi
echo "teardown clean, no published ports"

echo "== cutover gate: record hash-chained evidence =="
"$PY" -m pqcutover gate record --chain reports/evidence-chain.json

echo "== cutover gate: offline verify (hash chain, freshness, policy) =="
"$PY" -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24

echo "== portfolio summary page =="
"$PY" -m pqcutover portfolio --output reports/index.html

echo "== verify complete =="
