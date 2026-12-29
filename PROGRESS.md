# PQ Cutover Lab progress

Status: **complete locally** for PQ-01 through PQ-07 on native arm64
(Docker Desktop, Linux arm64 containers). Linux amd64 is configured in CI but
not executed locally, so it is labeled untested here.

Scope and acceptance criteria: `PQ-Cutover-Lab-SPEC.md`.

- [x] PQ-01 Bootstrap and verified runtime
- [x] PQ-02 Strict TLS negotiation fixture
- [x] PQ-03 Actual two-hop forwarding and request correlation
- [x] PQ-04 Evidence validation and policy classification
- [x] PQ-05 Compose matrix and negative integration tests
- [x] PQ-06 Reproducibility and CI
- [x] PQ-07 README, evidence, review and limitations

Environment checked at start: macOS arm64, Docker 29.10.1 (daemon was stopped;
started Docker Desktop locally), Docker Compose v5.8.1, Python 3.12.14 via
`/opt/homebrew/bin/python3.12` (system `python3` is 3.9.6), ~12 GiB free disk.
No sudo, no system settings, no external services, no secrets, no public
targets.

## Task journal

### PQ-01 Bootstrap and verified runtime — commit `8cf83c9`

- Pinned OpenSSL 3.5.6 tarball SHA-256
  `deae7c80cba99c4b4f940ecadb3c3338b13cb77418409238e57d7f31f2a3b736`.
- `docker build -t pqcutover:local .` — eventual exit 0 after fixing
  `no-apps`, library path, empty config and missing include errors during
  bring-up. Runtime `openssl version`:
  `OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026)`.
- `python3.12 -m pqcutover doctor` — exit 0; live loopback proved `X25519` and
  `X25519MLKEM768` with TLS 1.3. First run failed because OpenSSL reports
  classical group as `x25519`; fixed by canonicalizing recognized names for
  classification while keeping raw JSONL values.
- Doctor missing-prerequisite test: `PATH=/nonexistent python3.12 -m
  pqcutover doctor` — nonzero, prints `[FAIL] docker CLI` and actionable
  install message (covered in integration suite).
- Decision record/threat model: `docs/architecture.md`.

### PQ-02 Strict TLS negotiation fixture — commit `2937eb4`

- C17 fixture built with `-Wall -Wextra -Werror`; strict CA + hostname
  checks; fresh connections, tickets and session cache disabled; group read
  from the request `SSL` object after handshake.
- Loopback classical/hybrid: exit 0, client and backend observations matched
  with same request ID and TLS 1.3 (`docker run --rm --network none
  pqcutover:local /usr/local/bin/loopback-smoke.sh classical|hybrid`).
- Negative loopback: wrong CA (`server-wrongca.crt`), hostname mismatch
  (`wronghost.crt`), and no common groups (`X25519` server vs
  `X25519MLKEM768` client) — all nonzero, handshake transport error, no
  client observation.
- Evidence: `tests/integration/test_live.py` loopback tests, all passed in the
  full run (14/14).

### PQ-03 Actual two-hop forwarding and request correlation — commit `579fb78`

- Edge validates fixed endpoint, bounded headers/body, single UUID ID, and
  ID/body match; opens fresh upstream TLS connection per request; verifies
  echoed body; emits hop A and hop B observations.
- Negative live rejection tests: missing ID (`missing_request_id`), duplicate
  ID (`duplicate_request_id`), ID/body mismatch (`request_id_body_mismatch`).
- Compose config verified: internal `labnet`, no published ports, no host
  networking, no volumes, no privileged containers, no Docker socket.
- Evidence: integration tests `test_negative_edge_request_rejections`,
  `test_compose_has_no_published_ports_and_internal_network`.

### PQ-04 Evidence validation and policy classification — commit `4fc2e3d`

- Pure unit tests in `tests/unit/test_events.py` and
  `tests/unit/test_report.py`.
- `python3.12 -m unittest discover -s tests/unit -t . -v` — exit 0, **26
  tests** covering all five classifications, contradictions, duplicates,
  mismatched/malformed/missing IDs, unknown group, unexpected version,
  transport failure, edge reject, missing hop evidence and fixture mismatch.
- Unknown/missing evidence remains `UNKNOWN`; never promoted to hybrid.

### PQ-05 Compose matrix and negative integration tests — commit `c06b078`

- `python3.12 -m pqcutover matrix --output reports/run.json` — exit 0,
  5/5 fixture matches:
  - `classical-classical`: NOT_READY (X25519 / X25519)
  - `hybrid-classical`: NOT_READY (X25519MLKEM768 / X25519)
  - `classical-hybrid`: NOT_READY (X25519 / X25519MLKEM768)
  - `hybrid-hybrid`: VERIFIED_HYBRID (X25519MLKEM768 / X25519MLKEM768)
  - `hybrid-unobserved`: UNKNOWN (hop B missing, transport ok)
- `python3.12 -m pqcutover check --report reports/run.json --scenario
  hybrid-hybrid --require-hybrid` — exit 0; other cases nonzero.
- Live negative tests: backend wrong CA, absent backend response, unexpected
  group `P-256`, edge rejections — all `ERROR`, none verified.
- Evidence: `reports/run.json`, `reports/run.md`,
  `reports/evidence/*.jsonl` (4/4/4/4/2 events).
- Teardown: `test_teardown_leaves_no_project_containers_or_networks` passed;
  `verify.sh` teardown/exposure checks passed.

### PQ-06 Reproducibility and CI — commit `3c33d21`

- Full verification: `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh`
  — exit **0** (`Ran 26 tests ... OK`, doctor OK, matrix exit 0,
  `Ran 14 tests in 133.849s ... OK`, clean teardown).
- Clean checkout: cloned committed tree to `/tmp/pq-clean-check` (no host
  certs present), ran `docker build --no-cache -t pqcutover:local .` — exit
  **0**; ran `verify.sh` there — exit **0** (26 unit, 14 integration, matrix
  5/5, clean teardown). Clone removed.
- CI: `.github/workflows/ci.yml` runs the same script on `ubuntu-latest`
  (Linux amd64) with Python 3.12, no secrets or paid services. Not executed
  locally; amd64 remains untested locally.
- Docs: `docs/verification.md`, `docs/limitations.md`, `docs/references.md`
  (NIST IR 8547 final 27 Oct 2026 and RFC 10024 checked 2026-12-29).

### PQ-07 README, evidence, review and limitations — final docs commit

- `README.md`: problem, diagram, 3-command quick start, example table labeled
  as format-only, actual measured result summarized, migration lesson.
- `LICENSE`: MIT proposed; publishing decision left to Mo.
- `REVIEW.md`: diff summary, measured evidence, remaining issues.
- No fake badges, benchmarks, screenshots, publication, push or deployment.
- Limitations recorded: key-exchange scope only, synthetic certs, arm64
  verified locally, amd64 CI configured but not locally executed.
