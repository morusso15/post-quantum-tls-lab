# PQ Cutover Lab

A green public TLS edge does not prove that private upstream traffic negotiates
a hybrid post-quantum key exchange. This local lab measures the **actual
negotiated key-exchange group** on both hops of a real request:

```
 client  --TLS 1.3 hop A-->  edge  --TLS 1.3 hop B-->  backend
   \________ observe A _______/  \____ observe B _______/
```

It runs entirely on local synthetic fixtures with pinned OpenSSL 3.5.6 and
Python stdlib. No cloud, no API keys, no published ports, no public targets.

**Scope:** negotiated key exchange only. No claims about PQ signatures,
certificate authentication, compliance, or production scanning.

## Quick start (3 commands)

Requires Python 3.11+ and Docker with Compose. Use `python3.12` if your
default `python3` is older.

```sh
python3.12 -m pqcutover doctor
python3.12 -m pqcutover matrix --output reports/run.json
python3.12 -m pqcutover check --report reports/run.json --scenario hybrid-hybrid --require-hybrid
```

`doctor` builds the pinned image if needed and proves X25519 and
X25519MLKEM768 with live loopback handshakes. `matrix` runs all five cases in
fresh Compose projects and tears each one down. The full check script is:

```sh
PYTHON=python3.12 ./scripts/verify.sh
```

## One-command demo

```sh
./scripts/demo.sh            # opens the HTML report when run in a terminal
./scripts/demo.sh --no-open  # keep the terminal only
```

The demo runs `doctor`, the five live scenarios, writes a self-contained HTML
report, saves a baseline snapshot, and diffs the run against the committed
lab baseline. Local outputs go to `reports/demo/` (ignored by Git):

- `reports/demo/run.json` and `reports/demo/evidence/*.jsonl` — measured data
- `reports/demo/run.html` — single-file report, inline CSS, no scripts or
  external assets
- `reports/demo/baseline.json` — normalized snapshot of this run

The committed example report is `reports/run.html`, generated from
`reports/run.json`. `baselines/lab-baseline.json` is the committed normalized
baseline. A demo run fails if its measured behavior differs from the baseline.

## HTML report and baseline diff

```sh
python3.12 -m pqcutover html --report reports/run.json --output reports/run.html
python3.12 -m pqcutover baseline save --report reports/run.json --output baselines/lab-baseline.json
python3.12 -m pqcutover baseline diff --baseline baselines/lab-baseline.json --report reports/run.json
```

The baseline keeps only behavior: policy result, transport status, fixture
match, reasons, fixture expectations, and per-hop group, evidence status, TLS
version and source. Run IDs, request IDs, timestamps, and runtime identity are
ignored so two fresh runs compare equal. `baseline diff` exits `0` when there
are no changes, `1` when behavior changed, and `2` on invalid input.

## Scenario matrix

Example table (format only; generated evidence is in `reports/run.md`):

```
Scenario             Hop A (client-edge)       Hop B (edge-backend)      Result           Match
-------------------  ------------------------  ------------------------  ---------------  -----
classical-classical  X25519 (TLSv1.3)          X25519 (TLSv1.3)          NOT_READY        True
hybrid-classical     X25519MLKEM768 (TLSv1.3)  X25519 (TLSv1.3)          NOT_READY        True
classical-hybrid     X25519 (TLSv1.3)          X25519MLKEM768 (TLSv1.3)  NOT_READY        True
hybrid-hybrid        X25519MLKEM768 (TLSv1.3)  X25519MLKEM768 (TLSv1.3)  VERIFIED_HYBRID  True
hybrid-unobserved    X25519MLKEM768 (TLSv1.3)  UNKNOWN (missing)         UNKNOWN          True
```

Actual measured result on 2026-12-29 (native arm64, Docker 29.10.1, Compose
v5.8.1, Python 3.12.14, OpenSSL 3.5.6): all five cases matched expectations.
The reproduced table is in `reports/run.md`; per-hop JSONL events are in
`reports/evidence/`.

## Migration lesson

Migrating only the public edge flips hop A to `X25519MLKEM768` while hop B can
stay classical: that is `hybrid-classical`, and the policy result is
`NOT_READY`. Migrating only the backend is `classical-hybrid`, also
`NOT_READY`. A full cutover needs measured hybrid negotiation on **every**
required hop on the actual request path. If evidence for a hop is missing, the
correct answer is `UNKNOWN`, never "probably hybrid".

## Negative cases covered

Wrong CA, hostname mismatch, no common groups, missing/duplicate request ID,
ID/body mismatch, contradictory side observations, unexpected group (`P-256`),
unexpected TLS version, absent backend response, edge upstream CA failure,
duplicate observation, and transport failure. All fail closed as `ERROR`,
`NOT_READY`, or `UNKNOWN`; none is reported as `VERIFIED_HYBRID`.

## Downgrade and session-resumption tests

Live security tests in `tests/integration/test_security.py` cover real
negotiation downgrades and opt-in TLS 1.3 session resumption:

- Client offers `X25519MLKEM768:X25519`, edge hop A supports only `X25519`:
  the measured hop A group is `X25519` and the policy result is `NOT_READY`.
- Edge offers both groups upstream, backend supports only `X25519`: the
  measured hop B group is `X25519` and the result is `NOT_READY`.
- Client lists classical first but edge requires hybrid: hop A still selects
  `X25519MLKEM768`.
- Pinned OpenSSL 3.5.6 measured behavior: listing classical first on the edge
  did not force classical when the client offered hybrid first. The policy
  still reports the actual selected group.
- With resumption enabled for the test, two fresh connections reuse the
  session on both hops. Both requests stay `VERIFIED_HYBRID`, and the second
  request records `session_reused: true` on both hops.
- A resumed classical session stays `NOT_READY`; resumption does not hide the
  negotiated group.
- If servers issue no tickets, the second handshake falls back to a full
  handshake. The client rejects that fallback with `session_not_reused` and a
  nonzero exit, and the report is `ERROR`.

Default behavior is unchanged: no tickets, no session cache, and a fresh
connection for every request. Resumption is opt-in with test-only environment
flags (`PQ_CLIENT_SESSION_RESUME`, `PQ_CLIENT_SESSION_REQUESTS`,
`PQ_EDGE_TICKETS`, `PQ_BACKEND_TICKETS`, `PQ_UPSTREAM_RESUME`). These tests
cover session resumption only, not 0-RTT early data.

## Repository layout

- `src/` — C17 TLS fixture binaries (`client`, `edge`, `backend`, shared TLS code)
- `pqcutover/` — Python orchestration, validation, policy, reporting, HTML and baseline
- `fixtures/scenarios.json` — expected groups and results per scenario
- `baselines/lab-baseline.json` — committed normalized behavior baseline
- `tests/unit`, `tests/integration` — pure tests, live matrix/negative tests and live downgrade/resumption security tests
- `compose.yaml`, `Dockerfile` — isolated fixture image and network
- `scripts/demo.sh` — one-command local demo
- `scripts/verify.sh` — full build, unit, doctor, matrix and live test run
- `docs/` — architecture/decision record, verification, limitations, references
- `reports/` — generated measured JSON, Markdown, HTML and sanitized JSONL evidence (`reports/demo/` is ignored)
- `REVIEW.md`, `PROGRESS.md` — evidence summary and per-task journal

## Repository layout

- `src/` — C17 TLS fixture binaries (`client`, `edge`, `backend`, shared TLS code)
- `pqcutover/` — Python orchestration, validation, policy, reporting, HTML and baseline
- `fixtures/scenarios.json` — expected groups and results per scenario
- `baselines/lab-baseline.json` — committed normalized behavior baseline
- `tests/unit`, `tests/integration` — pure classification/showcase tests and live tests
- `compose.yaml`, `Dockerfile` — isolated fixture image and network
- `scripts/demo.sh` — one-command local demo
- `scripts/verify.sh` — full build, unit, doctor, matrix and live test run
- `docs/` — architecture/decision record, verification, limitations, references
- `reports/` — generated measured JSON, Markdown, HTML and sanitized JSONL evidence (`reports/demo/` is ignored)
- `REVIEW.md`, `PROGRESS.md` — evidence summary and per-task journal

## Platform status

Linux arm64 containers on Apple Silicon were verified locally. CI is
configured for Linux amd64 on GitHub Actions but was not run locally, so amd64
is not claimed as verified here. See `docs/limitations.md`.

License: MIT (`LICENSE`). Repository publishing is left to the owner.
