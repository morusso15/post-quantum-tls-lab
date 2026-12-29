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

## Repository layout

- `src/` — C17 TLS fixture binaries (`client`, `edge`, `backend`, shared TLS code)
- `pqcutover/` — Python orchestration, validation, policy and reporting
- `fixtures/scenarios.json` — expected groups and results per scenario
- `tests/unit`, `tests/integration` — pure classification tests and live tests
- `compose.yaml`, `Dockerfile` — isolated fixture image and network
- `scripts/verify.sh` — full build, unit, doctor, matrix and live test run
- `docs/` — architecture/decision record, verification, limitations, references
- `reports/` — generated measured JSON, Markdown and sanitized JSONL evidence
- `REVIEW.md`, `PROGRESS.md` — evidence summary and per-task journal

## Platform status

Linux arm64 containers on Apple Silicon were verified locally. CI is
configured for Linux amd64 on GitHub Actions but was not run locally, so amd64
is not claimed as verified here. See `docs/limitations.md`.

License: MIT (`LICENSE`). Repository publishing is left to the owner.
