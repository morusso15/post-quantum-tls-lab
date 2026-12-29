# PQ Cutover Lab review

Date: 2026-12-29. Local review only. Nothing was pushed, published, deployed,
scanned externally, or given credentials.

## Change summary

Commits on `master`:

- `8cf83c9` PQ-01 bootstrap: pinned OpenSSL 3.5.6 multi-stage image (SHA-256
  verified), synthetic certificate generator, loopback smoke script, ignore
  rules, architecture/threat-model decision record.
- `2937eb4` PQ-02 strict TLS fixture: shared TLS 1.3 context setup, strict CA
  and hostname verification, no tickets/session cache, real group capture via
  `SSL_get_negotiated_group` + `SSL_group_to_name`, bounded HTTP parser,
  client and backend binaries.
- `579fb78` PQ-03 forwarding: edge strict request validation, fresh upstream
  TLS connection per request, ID and body correlation, internal Compose
  network with no published ports, read-only non-root containers.
- `4fc2e3d` PQ-04 evidence: JSONL parser/sanitizer, schema validation, policy
  classification and unit tests for every classification and failure mode.
- `c06b078` PQ-05 runner/matrix: `doctor`, `run`, `matrix`, `check`, five
  scenario fixtures, fresh-project teardown, live loopback and two-hop
  negative tests, measured report and sanitized event evidence.
- `3c33d21` PQ-06 reproducibility: CI workflow for Linux amd64 without
  secrets, verification, limitations and reference docs.
- Final PQ-07 commit: README, LICENSE (MIT proposed), this review and
  PROGRESS journal.
- `7bfb4c1` showcase step 1: one-command `scripts/demo.sh`, self-contained
  HTML report (`pqcutover/showcase.py`, `html` CLI), normalized baseline
  save/diff (`baseline save|diff` CLI), 15 new unit tests, committed
  `baselines/lab-baseline.json` and `reports/run.html`.
- `ffd9e8c` showcase step 2: opt-in TLS 1.3 session resumption in the C
  fixtures (off by default), optional `session_reused` evidence through
  events/report/baseline/HTML, 7 live downgrade and resumption tests in
  `tests/integration/test_security.py`, and 5 new unit tests.

## Actual evidence

- `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh` — exit **0**.
  - C build: `gcc -std=c17 -O2 -Wall -Wextra -Werror`; OpenSSL
    `3.5.6 7 Apr 2026`; SHA-256 checked at build time.
  - Unit tests: **26 passed, 0 failed**.
  - Doctor: all checks passed, including live loopback `X25519` and
    `X25519MLKEM768` negotiation with TLS 1.3.
  - Matrix: **5/5** fixture matches; exit 0.
  - Policy check `hybrid-hybrid --require-hybrid`: PASS.
  - Integration/negative tests: **14 passed, 0 failed** (133.849 s).
  - Teardown check: no leftover `pqcutover-` containers or networks, no
    published ports in Compose config.
- Clean checkout: cloned the committed tree to `/tmp/pq-clean-check` (no
  `fixtures/certs/` present), ran `docker build --no-cache -t pqcutover:local .`
  — exit **0**; ran `verify.sh` — exit **0** (26 unit, 14 integration,
  matrix 5/5, clean teardown). Clone removed afterwards.
- Negative evidence: wrong CA, hostname mismatch, no common groups, missing /
  duplicate / body-mismatched request ID, edge upstream CA failure, absent
  backend response, unexpected group `P-256`, duplicate observation,
  contradictory sides, unexpected TLS version, and transport errors all
  returned `ERROR`/non-verified, never `VERIFIED_HYBRID`.
- Runtime metadata recorded in `reports/run.json`: OpenSSL 3.5.6, platform
  `linux/aarch64`, image architecture `arm64`. Base commit at report
  generation was `d983395`; reports were regenerated during verification.

Raw evidence: `reports/run.json`, `reports/run.md`,
`reports/evidence/*.jsonl` (4 events per normal case, 2 for the suppressed
`hybrid-unobserved` hop B).

- Follow-up step 1 demo: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/demo.sh --no-open` — exit **0**; doctor 9/9 PASS, matrix 5/5,
  self-contained HTML written, baseline saved, diff reported
  `no changes (5 scenario(s) unchanged)`.
- Follow-up step 1 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **41 unit tests** (26 existing + 15 new)
  OK, matrix 5/5, policy check PASS, `reports/run.html` generated, baseline
  diff 0 changes, **14 integration tests** OK (134.092 s), teardown clean, no
  published ports.
- Follow-up step 2 targeted security tests: `python3.12 -m unittest
  tests.integration.test_security -v` — exit **0**, **7 tests** OK (84.172 s):
  hop A and hop B downgrade selection (`X25519`, `NOT_READY`), classical-first
  offer still selects hybrid when required, server preference-order probe,
  resumed hybrid sessions (`VERIFIED_HYBRID` per request; second request
  `session_reused=true` on both hops), resumed classical sessions stay
  `NOT_READY`, and missing tickets fail closed with exit 10 and
  `transport_client_resumption_session_not_reused`.
- Follow-up step 2 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **46 unit tests** OK, matrix 5/5, policy
  check PASS, `reports/run.html` generated, baseline diff 0 changes, **21
  integration tests** OK (217.485 s), teardown clean, no published ports.

## Remaining issues and limits

- Linux amd64 was not executed locally. CI is configured for it but no CI run
  is claimed here.
- Scope is key exchange only; no PQ signature or certificate-authentication
  claims are made.
- `hybrid-unobserved` is intentionally `UNKNOWN`; no hybrid result is inferred
  for the suppressed hop.
- Pinned OpenSSL 3.5.6 reports classical group name `x25519`; JSONL keeps raw
  names and reports normalize recognized names to `X25519` /
  `X25519MLKEM768`.
- Container image contains synthetic fixture private keys by design for
  self-contained runs; they must never be treated as secrets or reused.
- Publishing the repository and choosing the final license remain decisions
  for Mo.
- The generated HTML report (`reports/run.html`) was checked by unit tests
  (escaping, no scripts/links/external URLs, missing-evidence rendering) and
  generated successfully, but it was not viewed in a browser during
  verification.
- Session resumption tests are opt-in only; 0-RTT early data and resumption
  across a server restart are not tested. The two-request resumption probe is
  classified per request from raw events; the aggregate single-request report
  is `ERROR` (`mismatched_request_id`), which is fail-closed.
- Server group preference was measured only on pinned OpenSSL 3.5.6; other
  stacks or versions may select differently.
- Follow-up showcase steps 3 to 7 (cross-library interop, middlebox/packet-size
  measurements, multi-hop chains, cutover gate, portfolio findings/write-up)
  are planned but not started.
