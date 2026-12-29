# Verification

## Prerequisites

- Python 3.11 or newer
- Docker with the Compose plugin (v2+ / v5 tested)
- Enough disk for the OpenSSL source build (about 1 GiB free)

The pinned image is built by `python -m pqcutover doctor` if it is missing.
Use `PYTHON=/path/to/python3.12` when the default `python3` is older than 3.11.

## One-command verification

```sh
PYTHON=python3.12 ./scripts/verify.sh
```

This runs in order:

1. Python version check and `compileall` compile/lint check.
2. Unit tests (`tests/unit`): event parsing and all policy classifications.
3. `docker build -t pqcutover:local .` (pinned OpenSSL 3.5.6, C17 `-Werror`).
4. `python -m pqcutover doctor` (prerequisites, pinned OpenSSL version, live
   loopback proofs for X25519 and X25519MLKEM768).
5. `python -m pqcutover matrix --output reports/run.json` (five live cases,
   each in a fresh Compose project).
6. `python -m pqcutover check --report reports/run.json --scenario hybrid-hybrid --require-hybrid`.
7. `python -m pqcutover html` writes `reports/run.html`; `baseline diff` confirms
   the fresh matrix still matches `baselines/lab-baseline.json`.
8. Integration and negative live tests (`tests/integration`), including
   `tests/integration/test_security.py` downgrade and resumption tests.
9. Teardown checks: no leftover `pqcutover-` containers or networks and no
   published ports in the Compose config.

## One-command demo

```sh
./scripts/demo.sh --no-open
```

Runs `doctor`, the live matrix, writes a self-contained HTML report, saves a
normalized baseline snapshot, and diffs the fresh run against
`baselines/lab-baseline.json`. Outputs go to `reports/demo/` (ignored by Git).
Without `--no-open`, an interactive terminal opens the HTML report with the
local system viewer.

## Individual commands

```sh
python3.12 -m pqcutover doctor
python3.12 -m pqcutover run --scenario hybrid-classical --json
python3.12 -m pqcutover matrix --output reports/run.json
python3.12 -m pqcutover check --report reports/run.json --scenario hybrid-hybrid --require-hybrid
python3.12 -m pqcutover html --report reports/run.json --output reports/run.html
python3.12 -m pqcutover baseline save --report reports/run.json --output baselines/lab-baseline.json
python3.12 -m pqcutover baseline diff --baseline baselines/lab-baseline.json --report reports/run.json
```

Exit status: `matrix` returns nonzero if any fixture behavior differs from
expectations or execution fails. Expected `NOT_READY` cases are not failures.
`check --require-hybrid` returns zero only for a case whose observed hops are
all verified hybrid. `baseline diff` returns `0` when the normalized behavior
matches, `1` when it differs, and `2` on invalid input. `html` escapes all
report values and uses inline CSS only; it fails with status `2` on bad input.

## Test inventory

Unit tests (`tests/unit/test_events.py`, `tests/unit/test_report.py`,
`tests/unit/test_showcase.py`):

- Event parser rejects noise, wrong schema, unknown type or side; sanitizer
  drops non-schema fields.
- All five scenario classifications, fixture matching, and policy checks.
- Group contradiction between sides, duplicate observations, duplicate
  observation IDs, mismatched/malformed/missing request IDs, unknown group
  (`P-256`), unexpected TLS version (`TLSv1.2`), transport failure, edge
  rejection, missing hop A or B evidence, and extra runner failure reasons.
- `UNKNOWN` stays `UNKNOWN`; never becomes verified.
- Baseline snapshot drops volatile IDs/timestamps; diff detects changed hop
  group, policy result, missing evidence, reasons, and added/removed
  scenarios; invalid baselines and duplicate scenarios are rejected.
- CLI baseline save/diff works and returns 0/1/2 as documented.
- HTML report contains measured values, handles missing evidence and failed
  transport, escapes untrusted report strings, works for single cases, and
  contains no scripts, links, imports, or external URLs.
- Optional `session_reused` event field parses only as a boolean; reports
  propagate it, flag contradictions between sides as `ERROR`, baselines diff
  it, and HTML marks resumed/full handshakes.

Live integration and negative tests (`tests/integration/test_live.py`):

- Loopback classical and hybrid: real handshake, actual group from the API,
  same request ID from both sides, TLS 1.3.
- Wrong CA (`server-wrongca.crt`), hostname mismatch (`wronghost.crt`), and no
  common groups (`X25519` server vs `X25519MLKEM768` client): client fails
  closed with a handshake transport error and no observation.
- Five live Compose scenarios in fresh projects: expected groups and policy,
  raw JSONL evidence, clean teardown.
- Edge request rejection: missing ID, duplicate ID header, ID/body mismatch.
- Backend wrong CA (edge upstream verification fails), absent backend
  response, and unexpected group `P-256` (classified `ERROR`).
- `check` CLI returns 0 only for `hybrid-hybrid`, nonzero for the other cases
  and for a missing report.
- Compose config has no published ports, no host networking, no volumes, no
  privileged containers, no Docker socket, and an internal network.
- No leftover containers/networks after runs.
- `doctor` fails with an actionable message when Docker is missing from PATH.

Live downgrade and session-resumption tests (`tests/integration/test_security.py`):

- Client offers hybrid first but edge hop A supports only classical ->
  measured hop A `X25519`, policy `NOT_READY`.
- Edge offers both upstream but backend supports only classical -> measured
  hop B `X25519`, policy `NOT_READY`.
- Client lists classical first but edge requires hybrid -> hop A
  `X25519MLKEM768`.
- Pinned OpenSSL 3.5.6 behavior: server listing classical first did not force
  classical when the client offered hybrid first -> hop A `X25519MLKEM768`.
- Resumed hybrid sessions: two fresh connections, request 1 full handshake,
  request 2 resumed on both hops, both per-request reports
  `VERIFIED_HYBRID`.
- Resumed classical sessions: request 2 resumed on both hops but groups stay
  `X25519`, both per-request reports `NOT_READY`.
- Missing tickets: second handshake falls back to full handshake, client emits
  `transport_error` stage `resumption` reason `session_not_reused`, exit 10,
  combined report `ERROR`.

## Measured evidence

Measured on this Mac (native arm64, Docker 29.10.1, Docker Compose v5.8.1,
Python 3.12.14) on 2026-12-29. Raw reports are in `reports/run.json`,
`reports/run.md`, and `reports/evidence/*.jsonl`.

```
Scenario             Hop A (client-edge)       Hop B (edge-backend)      Result           Expected         Match
-------------------  ------------------------  ------------------------  ---------------  ---------------  -----
classical-classical  X25519 (TLSv1.3)          X25519 (TLSv1.3)          NOT_READY        NOT_READY        True
hybrid-classical     X25519MLKEM768 (TLSv1.3)  X25519 (TLSv1.3)          NOT_READY        NOT_READY        True
classical-hybrid     X25519 (TLSv1.3)          X25519MLKEM768 (TLSv1.3)  NOT_READY        NOT_READY        True
hybrid-hybrid        X25519MLKEM768 (TLSv1.3)  X25519MLKEM768 (TLSv1.3)  VERIFIED_HYBRID  VERIFIED_HYBRID  True
hybrid-unobserved    X25519MLKEM768 (TLSv1.3)  UNKNOWN (missing)         UNKNOWN          UNKNOWN          True
```

Runtime recorded in the report: `OpenSSL 3.5.6 7 Apr 2026`, platform
`linux/aarch64`, image architecture `arm64`.

Full verification after follow-up step 2 (2026-12-29):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: 46 unit tests OK, doctor OK, matrix 5/5 fixture matches, policy
check PASS, `reports/run.html` generated, baseline diff no changes, 21
integration tests OK in 217.485 s (14 original + 7 downgrade/resumption), clean
teardown, no published ports.

## Clean checkout check

Verified by cloning the committed tree into a temporary directory outside the
repository, then running the same build, unit, doctor, matrix and integration
steps there. The image build regenerates synthetic certificates inside the
image; no generated keys are stored in Git. See `PROGRESS.md` for the exact
command, exit code and commit tested.

## Platform status

- Linux arm64 (Docker Desktop on Apple Silicon): verified locally.
- Linux amd64: configured in `.github/workflows/ci.yml` (ubuntu-latest); not
  run in this local session, so it is not claimed as locally verified.
