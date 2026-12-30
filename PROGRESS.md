# Post-Quantum TLS Lab progress

Status: **complete locally** for PQ-01 through PQ-07 and follow-up showcase
steps 1 to 7 on native arm64 (Docker Desktop, Linux arm64 containers):
one-command demo/HTML/baseline, downgrade and session-resumption tests, the
pinned cross-library interop matrix, middlebox/packet-size tests with cost
measurements, multi-hop TLS chains with per-hop evidence, the cutover gate
with hash-chained evidence and freshness checks, and the findings note,
portfolio write-up and demo recording, plus the real nginx proxy layer and
generated portfolio summary page. Linux amd64 is verified by CI runs
`52819854001` and `52853363798` on GitHub-hosted Linux amd64 on 2026-12-30;
local runs are native arm64.

Scope and acceptance criteria: `PQ-Cutover-Lab-SPEC.md`.

- [x] PQ-01 Bootstrap and verified runtime
- [x] PQ-02 Strict TLS negotiation fixture
- [x] PQ-03 Actual two-hop forwarding and request correlation
- [x] PQ-04 Evidence validation and policy classification
- [x] PQ-05 Compose matrix and negative integration tests
- [x] PQ-06 Reproducibility and CI
- [x] PQ-07 README, evidence, review and limitations

Follow-up showcase plan (beyond the current spec):

- [x] Step 1: one-command demo, self-contained HTML report, baseline save/diff
- [x] Step 2: downgrade and session-resumption tests
- [x] Step 3: cross-library interop matrix
- [x] Step 4: middlebox and packet-size tests with cost measurements
- [x] Step 5: multi-hop chains
- [x] Step 6: cutover gate (hash chain, freshness, CI)
- [x] Step 7: findings note, portfolio write-up and demo recording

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

### Follow-up step 1: demo, HTML report, baseline save/diff — commit `7bfb4c1`

- Added `pqcutover/showcase.py`: normalized baseline snapshots; diff of
  policy result, transport, fixture match/expectation, reasons, and per-hop
  group/evidence status/TLS version/source; self-contained HTML renderer with
  inline CSS and HTML escaping, no scripts or external assets.
- Added CLI commands `html`, `baseline save`, `baseline diff` (exit 0 same,
  1 changed, 2 invalid input); updated `scripts/verify.sh` to generate
  `reports/run.html` and diff against the committed baseline.
- Added `scripts/demo.sh` (doctor, five live cases, HTML report, baseline
  save, baseline diff against `baselines/lab-baseline.json`; outputs under
  ignored `reports/demo/`; opens the HTML report only in an interactive
  terminal unless `--no-open`).
- Committed `baselines/lab-baseline.json` saved from measured
  `reports/run.json`; committed `reports/run.html` generated from the same
  report. New unit tests in `tests/unit/test_showcase.py` (15 tests).
- Demo command: `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/demo.sh --no-open`
  — exit **0**; doctor 9/9 PASS, matrix 5/5 fixture matches, HTML written,
  baseline saved, diff `no changes (5 scenario(s) unchanged)`.
- Full verification: `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh`
  — exit **0**; 41 unit tests OK, doctor OK, matrix 5/5, policy check PASS,
  HTML generated, baseline diff 0 changes, 14 integration tests OK (134.092 s),
  teardown clean, no published ports.
- Evidence paths: `reports/run.html`, `baselines/lab-baseline.json`,
  regenerated `reports/run.json`, `reports/run.md`, `reports/evidence/*.jsonl`;
  local demo outputs `reports/demo/run.json`, `reports/demo/run.html`,
  `reports/demo/evidence/*.jsonl` (ignored).
- The HTML report was checked by unit tests (escaping, no scripts/links/
  external URLs, single-case and missing-evidence rendering) and generated
  successfully; it was not opened in a browser during verification.

### Follow-up step 2: downgrade and session-resumption tests — commit `ffd9e8c`

- Added opt-in TLS 1.3 session resumption support to the C fixtures (default
  behavior unchanged: no tickets, no session cache, fresh connection per
  request): `PQ_CLIENT_SESSION_RESUME=1`, `PQ_CLIENT_SESSION_REQUESTS=2`,
  `PQ_EDGE_TICKETS=1`, `PQ_BACKEND_TICKETS=1`, `PQ_UPSTREAM_RESUME=1`.
  Client makes two fresh connections, reuses the saved session on the second,
  and exits 10 with `transport_error` stage `resumption` reason
  `session_not_reused` if reuse does not happen.
- Added optional boolean `session_reused` to JSONL events and report hops
  (from `SSL_session_reused` on the actual socket). Report flags contradictory
  side values as `ERROR`; baseline diff and HTML render it when present.
- Added `tests/integration/test_security.py` with 7 live tests: downgrade on
  hop A (hybrid offered, edge only classical -> selected `X25519`, `NOT_READY`),
  downgrade on hop B (edge offers both, backend only classical -> selected
  `X25519`, `NOT_READY`), classical-first client offer still selects hybrid
  when edge requires it, server group order probe, resumed hybrid sessions on
  both hops (`VERIFIED_HYBRID` per request, second request
  `session_reused=true`), resumed classical sessions stay `NOT_READY`, and
  missing tickets fail closed instead of accepting full-handshake fallback.
  Unit tests added for event parsing, report propagation/contradiction, and
  baseline/HTML handling; unit total 46.
- Targeted command: `/opt/homebrew/bin/python3.12 -m unittest
  tests.integration.test_security -v` — exit **0**, 7 tests OK (84.172 s).
- Full verification: `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh`
  — exit **0**; 46 unit tests OK, doctor OK, default matrix 5/5, policy check
  PASS, `reports/run.html` generated, baseline diff 0 changes, 21 integration
  tests OK in 217.485 s, teardown clean, no published ports.
- Measured findings on pinned OpenSSL 3.5.6: server group-list order
  (`X25519:X25519MLKEM768`) did not force classical when the client offered
  `X25519MLKEM768:X25519`; selection followed the actual offer/requirement.
  Resumed connections still negotiated the actual group (`X25519MLKEM768`
  hybrid, `X25519` classical), and the policy read that group.
- Limits kept explicit: resumption is test-only opt-in; 0-RTT early data and
  resumption across a server restart are not tested. The two-request probe   is `ERROR` in the single-request aggregate report (`mismatched_request_id`) and
  is classified per request from raw events.

### Follow-up step 3: cross-library interop matrix — commit `bb73746`

- Added `Dockerfile.interop` (based on `pqcutover:local`) and four one-shot
  loopback peers with pinned TLS stacks:
  - OpenSSL 3.5.6 (`src/interop_openssl.c`): existing tarball SHA-256 pin.
  - Go 1.27.5 (`interop/go`): official linux-amd64 and linux-arm64 tarballs
    verified by SHA-256
    (`174b28ea...fff91`, `6646f0fc...ebbdb`); stdlib `crypto/tls` only.
  - rustls 0.23.49 (`interop/rustls`): Rust 1.94.0 toolchain via
    SHA-256-pinned rustup-init (`dd881cd2...3c13` amd64,
    `62688ed6...9125` arm64); committed `Cargo.lock` pins rustls 0.23.49,
    rustls-pemfile 2.2.0 and aws-lc-rs 1.20.0; build uses
    `cargo fetch --locked` and `cargo build --release --locked --offline`.
  - BoringSSL commit `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`
    (`interop/boringssl`): source archive SHA-256
    `289e4feb...32a1ef`; release static libraries built with CMake/Ninja.
- Each peer enforces TLS 1.3 only, strict CA and hostname verification on the
  client (BoringSSL uses SAN matching with the CN fallback disabled and an
  explicit hostname length), no tickets, a fresh connection, the fixed
  `POST /probe` request with UUID and `PQPROBE <id>` body echo, and emits
  `pqcutover.interop.event.v1` JSONL events with the actual negotiated group
  from the request socket (`SSL_get_negotiated_group`+`SSL_group_to_name`,
  Go `ConnectionState().CurveID`, rustls
  `negotiated_key_exchange_group()`, BoringSSL `SSL_get_group_id`+
  `SSL_get_group_name`).
- Added `pqcutover/interop.py` and CLI `python -m pqcutover interop --output
  reports/interop.json`; fixture `fixtures/interop.json` defines the four
  stacks and hybrid-only (`X25519MLKEM768` -> `VERIFIED_HYBRID`) and
  classical-only (`X25519` -> `NOT_READY`) modes. Every ordered pair (16) runs
  in both modes (32 cases), each in a fresh `--network none --read-only`
  container as UID 10001 with all capabilities dropped and no host mounts or
  published ports. Both-side evidence must agree on group, TLS version,
  request ID and stack; missing evidence stays `UNKNOWN`, all failures
  `ERROR`.
- Added unit tests `tests/unit/test_interop.py` (25 tests) and live tests
  `tests/integration/test_interop.py` (10 tests): runtime pin check, hybrid
  cycle across all four stacks as client and server, classical pairs, wrong CA
  for every client stack, hostname mismatch for every client stack, no common
  groups, hybrid-first offer against a classical-only server -> `NOT_READY`,
  hybrid-required server with a dual-group client -> `VERIFIED_HYBRID`, and
  sanitized evidence.
- Targeted command: `/opt/homebrew/bin/python3.12 -m unittest
  tests.integration.test_interop -v` — exit **0**, 10 tests OK (3.499 s).
- Matrix command: `/opt/homebrew/bin/python3.12 -m pqcutover interop --output
  reports/interop.json` — exit **0**, **32/32** fixture matches: 16/16 ordered
  pairs negotiated `X25519MLKEM768` (TLS 1.3) with `VERIFIED_HYBRID`, and
  16/16 negotiated `X25519` (TLS 1.3) with `NOT_READY`. Runtime reported by
  the image: OpenSSL 3.5.6, go1.27.5, rustls 0.23.49 with aws-lc-rs 1.20.0,
  BoringSSL `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`, platform
  `linux/aarch64`.
- Full verification: `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh`
  — exit **0**; 71 unit tests OK (2.948 s: 46 existing + 25 interop), doctor
  OK, two-hop matrix 5/5, policy check PASS, `reports/run.html` generated,
  baseline diff 0 changes, pinned interop image built, interop matrix exit 0
  (32/32), 31 integration tests OK (225.430 s: 14 original + 7 security + 10
  interop), teardown clean, no published ports.
- Evidence paths: `reports/interop.json`, `reports/interop.md`,
  `reports/interop-evidence/*.jsonl` (32 files, 2 sanitized events each);
  regenerated main `reports/run.{json,md,html}` and `reports/evidence/*.jsonl`.
  Local images: `pqcutover:local`, `pqcutover-interop:local`.
- Limits kept explicit: the interop matrix is direct one-hop probes, not a
  multi-stack edge implementation; matrix cases allow one group per side, and
  Go ignores `CurvePreferences` order; cross-stack session resumption and
  0-RTT are not tested; BoringSSL is pinned to a commit; amd64 CI remains
  configured but not run locally.

### Follow-up step 4: middlebox and packet-size tests with cost measurements — commit `557d21b`

- Added `src/middlebox.c` (`pqcutover-middlebox 1`), a standalone C17 loopback
  TCP relay built into `pqcutover:local` with `-Wall -Wextra -Werror` and
  copied to `/usr/local/bin/middlebox`; `scripts/middlebox-pair.sh` is copied
  into `pqcutover-interop:local`. No new external dependency.
- The relay parses only the first TLS record header/payload and ClientHello
  handshake header, then applies one deterministic mode: `pass`,
  `limit-reject` or `limit-drop` (close or hold oversized ClientHello),
  `fragment` (chunk bytes + delay), or `drop-after` (truncate first flight). It
  counts measured ClientHello message and first-record bytes, forwarded bytes
  and chunks per direction, and monotonic `duration_ms`, `client_hello_ms`,
  `first_server_byte_ms`, emitting one sanitized
  `pqcutover.middlebox.event.v1` JSONL event. It never logs payload, keys, or
  certificates. Each case runs in a fresh container with `--network none
  --read-only --user 10001:10001 --cap-drop ALL
  --security-opt no-new-privileges:true`, no host mounts, no published ports.
- Added `pqcutover/middlebox.py`, CLI `python -m pqcutover middlebox --output
  reports/middlebox.json`, and `fixtures/middlebox.json` (25 cases). Image
  setup checks and rebuilds base and interop assets if the relay or pair
  script is missing; runtime check validates interop pins plus
  `pqcutover-middlebox 1`. Classification combines the relay measurement with
  the existing two-sided peer report; missing/malformed relay events,
  mismatched request IDs, wrong actions, inconsistent sizes or timing, or
  peer observations in expected blocked cases fail closed.
- Fixture matrix: 8-case cross-stack size survey (4 clients x
  hybrid/classical, OpenSSL server; OpenSSL pass baselines x5 repeats),
  8-case 1200-byte limit survey across all four client stacks, 4-case
  2048-byte high-limit control, 2 fragment cases x5 repeats (64 bytes, 1 ms),
  128-byte classical negative control, 1200-byte silent-drop hybrid case
  (800 ms wait, 500 ms timeouts), and 64-byte truncated hybrid case.
- Targeted tests: `python3.12 -m unittest tests.unit.test_middlebox -v` — exit
  0, 30 tests OK; `python3.12 -m unittest tests.integration.test_middlebox -v`
  — exit 0, 10 tests OK in 10.215 s.
- Matrix command: `python3.12 -m pqcutover middlebox --output
  reports/middlebox.json` — exit 0, **25/25** fixture matches on the final
  verified run (first measured run also 25/25). Measured packet sizes
  (ClientHello message / first TLS record bytes): OpenSSL hybrid 1402/1407,
  classical 226/231; Go hybrid 1426/1431, classical 242/247; rustls hybrid
  1399/1404, classical 215/220; BoringSSL hybrid 1376/1381, classical
  192/197. Hybrid records were 1,381-1,431 bytes; classical 197-247 bytes.
- Measured middlebox behavior: limit 1200 rejected hybrid for all four client
  stacks (`ERROR`, `reject_oversize`, 0 bytes forwarded, both peer
  observations missing, exit 4) and allowed classical (`NOT_READY`); limit
  2048 allowed hybrid for all four stacks (`VERIFIED_HYBRID`); limit 128
  rejected classical (`ERROR`); silent drop of oversized hybrid waited 801 ms
  then failed closed (`drop_oversize`); truncation after 64 bytes forwarded
  only 64 bytes and failed closed (`drop_after_bytes`).
- Measured cost, 5 fresh runs OpenSSL-to-OpenSSL: pass hybrid median relay
  duration 47 ms (min 43, max 49; median total bytes 3814), classical 45 ms
  (43-49; 1550 bytes); 64-byte/1 ms fragment hybrid 122 ms (119-129; +75 ms;
  median first server byte 28 ms; median chunks 29/34) and classical 79 ms
  (73-85; +34 ms; first server byte 4 ms; chunks 11/18). Forwarded byte
  medians stayed 3814 hybrid and 1550 classical.
- Full verification: `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh`
  — exit **0**; 101 unit tests OK (71 existing + 30 middlebox), doctor OK,
  two-hop matrix 5/5, policy check PASS, `reports/run.html` generated,
  baseline diff 0 changes, pinned interop image built, interop matrix 32/32,
  middlebox matrix 25/25, 41 integration tests OK in 233.883 s (31 existing +
  10 middlebox), teardown clean, no published ports.
- Note: the first step-4 verify attempt failed in the live matrix:
  `hybrid-hybrid` hit `client_run_failed: command timed out after 25s` under
  host load (the Compose client command itself normally takes ~0.3 s; manual
  rerun of the same scenario passed in 12.3 s, dominated by 10.3 s Compose
  teardown). That failed run had overwritten `reports/run.json`, which made
  the committed-baseline unit test fail until the main matrix was regenerated
  (61.7 s, exit 0). No expectations or timeouts were changed; the subsequent
  full verify passed.
- Evidence paths: `reports/middlebox.json`, `reports/middlebox.md`,
  `reports/middlebox-evidence/*.jsonl` (25 files: 15 lines for five-repeat
  cases, 3 lines for others); regenerated main/interop reports and evidence.
  Local images: `pqcutover:local`, `pqcutover-interop:local`.
- Limits kept explicit: the middlebox is a userspace TCP stream relay on
  loopback, not IP fragmentation, `netem`, packet loss, firewall/NAT, or MTU
  discovery; TLS record size is not IP packet size; timing includes the tiny
  HTTP probe and close behavior and is not a benchmark; limits are calibrated
  to pinned fixtures; amd64 CI remains configured but not run locally.

### Follow-up step 5: multi-hop chains — commit `545ef93`

- Added `src/chain_node.c` (`pqcutover-chain-node 1`), a C17 binary built with
  `-Wall -Wextra -Werror` into `pqcutover:local`, with `client`, `relay` and
  `backend` roles. Relays terminate inbound TLS 1.3, open one fresh outbound
  TLS 1.3 connection to the next node, strictly verify CA and hostname,
  validate the fixed HTTP probe and echoed body, and emit sanitized
  `pqcutover.chain.event.v1` events (`chain_hop_observation`,
  `chain_transport_error`). Tickets/session cache stay off; no payload, keys or
  certificates are logged.
- Added `compose.chain.yaml` (services `backend`, `gateway1`, `gateway2`,
  `edge`, one-shot `client`; internal `chainnet`; read-only, UID 10001,
  capabilities dropped, `no-new-privileges`, no privileged mode, host
  networking, mounts or published ports). The runner starts only the services
  for the selected topology (three-hop omits `gateway2`) in a fresh
  `pqcutover-chain-` Compose project and tears it down in `finally`.
- Synthetic certificate generator now includes `gateway1` and `gateway2` in
  the server and wrong-CA SAN lists (certificates are generated in the image
  build; no keys are stored in Git).
- Added `fixtures/chains.json` with fixed `three-hop` (A client->edge,
  B edge->gateway1, C gateway1->backend) and `four-hop` (+ C
  gateway1->gateway2, D gateway2->backend) topologies and 6 cases:
  `chain3-hybrid`, `chain3-classical-first`, `chain3-classical-middle`,
  `chain3-unobserved-middle`, `chain4-hybrid`, `chain4-classical-middle`.
  Every hop expectation is checked, not only the overall result.
- Added `pqcutover/chain.py` and CLI `python -m pqcutover chain --output
  reports/chains.json`: strict chain event parser/sanitizer, per-hop
  classification combining observations from both endpoints, fail-closed
  validation (missing or partial hop -> `UNKNOWN`; contradiction, duplicate,
  bad side/endpoint/hop, malformed event, transport or runner error ->
  `ERROR`; all observed hybrid -> `VERIFIED_HYBRID`; any classical ->
  `NOT_READY`), runtime pin checks (`OpenSSL 3.5.6`,
  `pqcutover-chain-node 1`, Linux), image asset check and table/Markdown
  reports. Existing `check --require-hybrid` works on chain reports.
- Added `tests/unit/test_chain.py` (33 tests) and
  `tests/integration/test_chain.py` (8 tests); updated `scripts/verify.sh` to
  run the chain matrix + chain policy check and to check both Compose configs
  for published ports.
- Commands and exits:
  * `python3.12 -m unittest tests.unit.test_chain -v` — exit 0, 33 tests OK.
  * `python3.12 -m unittest tests.integration.test_chain -v` — exit 0, 8
    tests OK in 40.367 s.
  * `python3.12 -m pqcutover chain --output reports/chains.json` — exit 0,
    6/6 fixture matches; 6 chain-evidence JSONL files (6 lines for observed
    cases, 4 for the unobserved middle case, 8 for four-hop cases).
  * `python3.12 -m pqcutover check --report reports/chains.json --scenario
    chain3-hybrid --require-hybrid` — exit 0 PASS; the same command for
    `chain3-classical-middle` ("hop B is X25519") and
    `chain3-unobserved-middle` ("hop B is unobserved") — exit 1 FAIL.
  * Full `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh` — exit
    **0**; 134 unit tests OK in 8.964 s (101 existing + 33 chain), doctor OK,
    two-hop matrix 5/5, policy check PASS, `reports/run.html` generated,
    baseline diff 0 changes, pinned interop image built, interop matrix
    32/32, middlebox matrix 25/25, chain matrix 6/6, chain policy check PASS,
    49 integration tests OK in 275.694 s (41 existing + 8 chain), teardown
    clean, no published ports.
- Measured chain results: `chain3-hybrid` all 3 hops `X25519MLKEM768` with
  both endpoint observations (6 events); `chain3-classical-first` A `X25519`,
  B/C hybrid, `NOT_READY`; `chain3-classical-middle` A/C hybrid, middle hop B
  `X25519`, `NOT_READY`; `chain3-unobserved-middle` A/C hybrid, hop B
  missing, `UNKNOWN`, 4 events; `chain4-hybrid` all 4 hops hybrid (8 events),
  `VERIFIED_HYBRID`; `chain4-classical-middle` A/B/D hybrid, hop C `X25519`,
  `NOT_READY`.
- This full verify also refreshed the middlebox timing report: pass hybrid
  median 45 ms / 3834 bytes, classical 45 ms / 1569 bytes; fragment hybrid
  115 ms (+70 ms, first server byte 25 ms, chunks 29/35), classical 74 ms
  (+29 ms, chunks 11/18); silent drop 802 ms. README and docs measured values
  were updated to match the committed reports.
- Evidence paths: `reports/chains.json`, `reports/chains.md`,
  `reports/chain-evidence/*.jsonl` (6 files), plus refreshed `reports/run.*`,
  `reports/evidence/*`, `reports/interop.*`, `reports/interop-evidence/*`,
  `reports/middlebox.*` and `reports/middlebox-evidence/*`.
- Limits: chain nodes are synthetic OpenSSL 3.5.6 fixtures on fixed 3-hop and
  4-hop topology names (length selected per case, no arbitrary graphs); hops
  are OpenSSL-only, fresh TLS without resumption/0-RTT, no client
  certificates, fixed HTTP probe not a general proxy; one-sided evidence is
  partial -> `UNKNOWN`; no latency/performance claims; amd64 CI still not run
  locally.

### Follow-up step 6: cutover gate (hash chain, freshness, CI) — commit `44aa3d7`

- Added `pqcutover/gate.py` and CLI commands `gate record` / `gate verify`.
  Fixed report set in order: `two-hop` (`reports/run.json`,
  `reports/evidence`, 5 cases), `interop` (`reports/interop.json`,
  `reports/interop-evidence`, 32), `middlebox` (`reports/middlebox.json`,
  `reports/middlebox-evidence`, 25), `chains` (`reports/chains.json`,
  `reports/chain-evidence`, 6).
- Ledger `reports/evidence-chain.json` (default `--chain`): kind
  `pqcutover.evidence.chain.v1`, `schema_version` 1, SHA-256, 64-zero genesis
  hash, append-only entries with `seq`, `recorded_at`, report path/kind/run
  ID/`generated_at`, raw report SHA-256, evidence file count and digest over
  sorted `name\0sha256(bytes)\n`, `previous_hash`, and `entry_hash` over
  canonical JSON. `gate record` validates an existing chain before appending
  and rejects malformed, missing or symlink inputs without repair.
- `gate verify` checks full chain structure/links/entry hashes, latest entry
  matches current report and evidence digests, freshness (default 24 h for
  report `generated_at`, every case `observed_at` and latest chain
  `recorded_at`; future timestamps more than 300 s rejected), pinned
  runtimes/image digest/Linux platform, and fixture/policy semantics
  independently of boolean flags. Options `--root`, `--chain`, `--now`,
  `--max-age-hours`, `--expect-head`. Exit codes: verify 0 pass, 1 blocked
  (missing, malformed, stale, future, tampered, hash/policy/runtime
  failure), 2 invalid input/options; record 0 success, 2 invalid input or
  existing chain.
- Trust model: unkeyed hash chain is tamper-evident, not tamper-proof; trust
  anchor is committed Git history plus optional out-of-band `--expect-head`.
  No signing keys or secrets.
- Added `tests/unit/test_gate.py` (26 tests): linked chain and append
  refreshes, tamper (report, evidence, entry, previous hash, missing
  report/evidence, symlink), freshness stale/future/options, policy and
  runtime checks after re-record, CLI roundtrip/tampered exit 1/bad options
  exit 2, and committed chain verify. Test fixture copies committed report
  JSONs with small synthetic JSONL evidence for speed; the committed-chain
  test verifies the real reports and evidence.
- `scripts/verify.sh` records and offline-verifies the gate after teardown
  checks; `.github/workflows/ci.yml` adds a separate final `gate verify` step.
- Commands and exits:
  * `python3.12 -m unittest tests.unit.test_gate -v` — exit 0, 26 tests OK in
    0.219 s after the ledger existed (targeted run before recording: 26
    tests, 1 skipped).
  * Full `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh` — exit
    **0**; 160 unit tests OK in 7.574 s (134 existing + 26 gate; committed
    chain test skipped in this first run because the ledger is recorded later
    in the script), doctor OK, two-hop matrix 5/5, policy check PASS,
    `reports/run.html` generated, baseline diff 0 changes, pinned interop
    image built, interop matrix 32/32, middlebox matrix 25/25, chain matrix
    6/6, chain policy check PASS, 49 integration tests OK in 274.524 s,
    teardown clean, no published ports, gate record appended 4 entries
    (seq 1-4), gate verify PASS at `2026-12-30T15:17:31Z` (max age 24 h).
  * Note: the first step-6 full verify attempt exited 1 before recording the
    gate: one gate test hit a transient host disk timeout
    (`shutil.Error ... [Errno 60] Operation timed out`) copying evidence into
    the temp fixture. Fixed the test fixture to create small synthetic
    evidence files per report set (no gate logic or assertion changed); the
    committed-chain test still checks the real reports and evidence. The
    retry passed.
- Gate ledger: 4 entries recorded at `2026-12-30T15:16:19Z`:
  * seq 1 `two-hop`: 5 files, report sha256 `5cddda88e191...`, evidence
    `921a6d705148...`
  * seq 2 `interop`: 32 files, report `8d311ee49cde...`, evidence
    `b897b9930a85...`
  * seq 3 `middlebox`: 25 files, report `c3203a36c3e6...`, evidence
    `ce21934f20bd...`
  * seq 4 `chains`: 6 files, report `1d3066bd3a4f...`, evidence
    `34d8bbd9ddcb...`
  * Head: `009c332bcfa01caa666b327ad7af084aa28863a3ee14061abd69b533e75b442c`.
- Manual `gate verify --chain reports/evidence-chain.json
  --max-age-hours 24` — exit 0, `gate verify: PASS`, 4 entries, all reports
  `[OK]` at `2026-12-30T15:17:59Z`. Stale negative check with
  `--now 2026-12-31T16:16:19Z` (25 h later) — exit 1, `gate verify: FAIL`,
  stale evidence reasons for all four reports.
- This full verify refreshed evidence: middlebox pass hybrid median 44 ms /
  3834 bytes, classical 45 ms / 1570 bytes; fragment hybrid 114 ms (+70 ms,
  first server byte 25 ms, chunks 29/35), classical 75 ms (+30 ms, chunks
  11/18); silent drop 801 ms. README and docs measured values were updated
  to match the committed reports.
- Evidence paths: `reports/evidence-chain.json`; refreshed
  `reports/run.{json,md,html}`, `reports/interop.{json,md}`,
  `reports/middlebox.{json,md}`, `reports/chains.{json,md}`, and all four
  evidence directories.
- Limits: unkeyed hash chain is tamper-evident, not tamper-proof (trust
  anchor: committed Git history / `--expect-head`); freshness uses the host
  UTC clock; offline verifier checks report fields and hashes raw JSONL but
  does not re-run sockets or reclassify every raw event; ledger grows without
  pruning; no signing keys/secrets; amd64 CI still configured but not run
  locally.

### Follow-up step 7: findings note, portfolio write-up and demo recording — commit `2b979c3`

- Added `docs/findings.md`: measured findings and non-claims from the two-hop
  matrix (5/5), interop (32/32), middlebox/packet size (25/25), multi-hop
  chains (6/6) and cutover gate, with exact measured values, evidence paths
  and reproduction commands. No claims beyond the committed reports.
- Added `docs/portfolio.md`: portfolio write-up of the problem, build,
  measured results, engineering decisions, repository tour and run commands.
- Added `docs/media/demo.mp4`: silent 58.03 s (shortened from 96 s on
  2026-12-30), 1920x1080, 30 fps H.264 demo walkthrough (4,806,961 bytes;
  SHA-256
  `adc841d243e9b2e6ba2e887b0e787e0f9f986f4ba4315d6a2d8ac6b1f793ae49`), built
  from the output of a real local demo run with ASD-STE100-style wording. The audio track is silent
  (max volume -91.0 dB); no speech, secrets, keys or user paths. Checked by
  rendering frames in the editor (title, problem, live demo table, interop,
  middlebox, chains/gate, closing) and with `ffprobe`. It is a produced
  walkthrough showing real output excerpts, not an unedited screen capture.
- Updated `README.md` (links to findings, portfolio and demo; layout;
  refreshed measured gate result and middlebox values) and
  `docs/verification.md` (step 7 full verification, demo recording
  description, refreshed middlebox timing values).
- Commands and exits:
  * Demo used for recording: `PYTHON=/opt/homebrew/bin/python3.12
    ./scripts/demo.sh --no-open` — exit **0**; doctor 9/9 PASS, matrix 5/5
    fixture matches, HTML written, baseline saved, diff `no changes
    (5 scenario(s) unchanged)`, `Result: demo run matches the committed lab
    baseline.` Outputs in ignored `reports/demo/`.
  * `ffprobe docs/media/demo.mp4` — duration 58.03 s, 1920x1080, 30 fps,
    H.264 video plus silent AAC audio, 4,806,961 bytes; `ffmpeg
    volumedetect` max/mean volume -91.0 dB.
  * Full `PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh` — exit
    **0**; 160 unit tests OK in 70.462 s (134 existing + 26 gate; no skips,
    committed chain verified during the unit phase), doctor OK, two-hop
    matrix 5/5, policy check PASS, `reports/run.html` generated, baseline
    diff 0 changes, pinned interop image built, interop matrix 32/32,
    middlebox matrix 25/25, chain matrix 6/6, chain policy check PASS, 49
    integration tests OK in 281.471 s, teardown clean, no published ports,
    gate record appended 4 entries (seq 5-8), gate verify PASS at
    `2026-12-30T15:54:39Z` (max age 24 h).
- Gate ledger now has 8 entries (seq 1-8): seq 5 `two-hop` (5 files, report
  sha256 `bdaba131b5b8...`, evidence `b401bafa2857...`), seq 6 `interop` (32,
  `753c3b9d9d84...` / `a40fa77b526b...`), seq 7 `middlebox` (25,
  `6e5dd13adf0d...` / `fdbaf75f4d37...`), seq 8 `chains` (6,
  `554301725c40...` / `2f49cd2b5cce...`), all recorded at
  `2026-12-30T15:53:22Z`. Head:
  `f6344822f201923f9307166897d06a5f8d9986bc1bc9c780d39ab27906801930`.
- This full verify refreshed evidence: middlebox pass hybrid median 44 ms /
  3834 bytes, classical 45 ms / 1571 bytes; fragment hybrid 116 ms (+72 ms,
  first server byte 25 ms, chunks 29/35), classical 76 ms (+31 ms, chunks
  11/18); silent drop 801 ms. README, docs and findings values were updated
  to match the committed reports.
- Evidence paths: `docs/findings.md`, `docs/portfolio.md`,
  `docs/media/demo.mp4`; refreshed `reports/run.{json,md,html}`,
  `reports/interop.{json,md}`, `reports/middlebox.{json,md}`,
  `reports/chains.{json,md}`, all four evidence directories, and
  `reports/evidence-chain.json`.
- Limits: the demo recording is a produced 58 s walkthrough (silent, no
  narration), not a raw screen capture; it shows excerpts of real demo
  output from 2026-12-30. Findings and portfolio assert only committed
  report values. Linux amd64 CI still configured and not run locally.

### Follow-up: shortened demo video (2026-12-30)

- Shortened the video artifact "PQ Cutover Lab — demo walkthrough" from 96 s
  to 58 s and rewrote the on-screen wording in ASD-STE100 style (short
  sentences, active voice, one idea per sentence). All measured values and
  real demo output excerpts are unchanged. The old timeline was removed from
  the video artifact.
- Exported the new MP4 and replaced `docs/media/demo.mp4`: 58.03 s,
  1920x1080, 30 fps, H.264 plus silent AAC audio (max/mean volume -91.0 dB),
  4,806,961 bytes, SHA-256
  `adc841d243e9b2e6ba2e887b0e787e0f9f986f4ba4315d6a2d8ac6b1f793ae49`.
  Checked with rendered frames at each section (0.5, 9, 19, 29, 38, 47, 55,
  57.5 s) and `ffprobe`.
- Updated `README.md`, `docs/verification.md`, `docs/portfolio.md`,
  `PROGRESS.md` and `REVIEW.md` to show the new duration.

### Follow-up: project name and private GitHub repository (2026-12-30)

- Renamed the visible project name from "PQ Cutover Lab" to
  "Post-Quantum TLS Lab". The code name `pqcutover`, the command
  `python -m pqcutover`, the `pqcutover/` package, the folder and
  `PQ-Cutover-Lab-SPEC.md` are unchanged. Earlier entries in this file keep
  the old name as history.
- Updated the name in `README.md`, `REVIEW.md`, `docs/portfolio.md`,
  `PROGRESS.md`, `Dockerfile`, `scripts/demo.sh`, `scripts/verify.sh`,
  `scripts/generate-fixture-certs.sh`, report titles in
  `pqcutover/__init__.py`, `pqcutover/report.py`, `pqcutover/interop.py`,
  `pqcutover/middlebox.py`, `pqcutover/chain.py`, `pqcutover/showcase.py`,
  the committed report headings in `reports/*.md` and `reports/run.html`,
  and the `tests/unit/test_middlebox.py` and `tests/unit/test_showcase.py`
  assertions that check the title.
- Checks: `python3.12 -m unittest tests.unit.test_middlebox
  tests.unit.test_showcase` OK (47 tests, exit 0); `compileall` exit 0;
  `gate verify --max-age-hours 24` PASS at `2026-12-30T16:58:23Z` (8
  entries, head
  `f6344822f201923f9307166897d06a5f8d9986bc1bc9c780d39ab27906801930`);
  regenerated `reports/run.html` and the four Markdown reports match the
  committed files byte-for-byte. Report JSON and JSONL evidence are
  unchanged, so the evidence hash chain still verifies.
- Created private GitHub repository `morusso15/post-quantum-tls-lab` with
  branch `main`, for later publishing as a portfolio project.

### Follow-up: README review path and stale publishing notes (2026-12-30)

- Added a "Review in 5 minutes (no Docker)" block at the top of `README.md`.
  It states the claim, 4 measured key numbers, links to `docs/findings.md`,
  `reports/run.html`, `docs/portfolio.md` and `docs/limitations.md`, and two
  offline commands: the unit tests and `gate verify` pinned with
  `--now 2026-12-30T15:53:22Z` (the gate rejects old evidence by design).
- Replaced the stale "publishing is left to the owner" notes in `README.md`,
  `docs/portfolio.md` and `REVIEW.md` with the private GitHub repository and
  the MIT license. Changed the `master` branch reference in `REVIEW.md` to
  `main`. Historical entries earlier in this file keep the old wording.
- Checks: `python3.12 -m unittest discover -s tests/unit -q` — exit **0**,
  **160 tests** OK in 80.411 s; `python3.12 -m pqcutover gate verify
  --chain reports/evidence-chain.json --now 2026-12-30T15:53:22Z
  --max-age-hours 24` — exit **0**, PASS (8 entries, head
  `f6344822f201923f9307166897d06a5f8d9986bc1bc9c780d39ab27906801930`).
- Pushed to `origin/main` on the private repository.

### Follow-up: README shortened and CI queue blocked (2026-12-30)

- Shortened `README.md` by about 75%: 387 lines / 2,767 words to 96 lines /
  609 words. The new layout has the claim, 4 key numbers, links, "What I
  built", the Docker-free review path, live-lab commands, a short repository
  tour, platform status and license. The text uses simple STE-style wording.
  Commands and links were checked; earlier unit tests (160) and the pinned
  gate check (PASS) still match, and no code changed.
- CI on the private `post-quantum-tls-lab` repo never started on Linux amd64.
  Runs `52797598089`, `52801347720`, `52803314370` and `52803716485` stayed
  `queued` with no runner assigned. Actions is enabled; permissions match
  `security-portfolio` (private, workflow succeeded 2026-12-26); December
  usage is about 3 minutes; GitHub status is operational (Actions incident
  "Delays in Actions runner group updates" resolved 16:21 UTC).
- Tried cancel and rerun, an explicit `ubuntu-24.04` runner label, and
  toggling repo Actions off and on. The job stayed queued, so the runner label
  change was reverted. Result: amd64 is still not verified; no CI badge was
  added, and README/docs keep the amd64 caveat.

### Follow-up: stable README platform status (2026-12-30)

- Replaced the transient "queued in GitHub Actions" wording in the
  `README.md` Platform status with a stable line: CI is configured for Linux
  amd64, but amd64 is not verified yet. No other doc used the queued wording.
  No code changed, so the earlier unit tests (160) and pinned gate check
  (PASS) still match.

### Follow-up: CI re-check (2026-12-30)

- Re-checked the private repo: runs `52818833655` (commit `f80a88d`) and
  `52805852064` (commit `836d29f`) were still `queued` with no runner
  assigned (`runner_name: null`, labels `["ubuntu-latest"]`). The old run was
  cancelled; the new run stayed queued after 60 s. GitHub status has no open
  incident (the 16:21 UTC runner-group update delay is resolved).
- Result: amd64 is still not verified. No CI badge was added and the amd64
  caveat stays in README and docs.

### Follow-up: Linux amd64 CI passed (2026-12-30)

- Run `52819854001` attempt 2 (commit `6240cbe`, job `163511254040`)
  completed `success` on GitHub-hosted Linux amd64 (Ubuntu 26.04 runner image,
  `ubuntu-latest`, x64). Steps: 160 unit tests OK; doctor 9/9 PASS (live
  X25519 and X25519MLKEM768 loopback proofs); live matrix exit 0; 49 live
  integration/negative tests OK in 446.667 s; `verify.sh` gate verify PASS
  (12 entries, head `030b40b4...`); separate gate verify step PASS.
- Added the CI badge to `README.md` and updated the amd64 status in
  `README.md`, `REVIEW.md`, `docs/limitations.md`, `docs/verification.md`,
  `docs/findings.md`, `docs/portfolio.md` and the status line above.
  Historical entries in this file keep the old wording. No code changed, so
  the   earlier local unit tests (160) and pinned gate check (PASS) still match.

### Follow-up: repository made public (2026-12-30)

- Pre-publication checks: `git status` clean and `HEAD` matched
  `origin/main` (`02a8cd9`); no keys, `.env` files or history secrets found
  (searched for tokens, private keys, `/Users/` paths and personal emails);
  commit author email is the GitHub noreply address; no Actions secrets,
  deploy keys, webhooks or extra collaborators; README already links the
  repository and CI badge; license is MIT.
- Made `morusso15/post-quantum-tls-lab` public with `gh repo edit
  --visibility public --accept-visibility-change-consequences`. Verified
  `visibility: PUBLIC`, repository page HTTP 200 and CI badge URL HTTP 200.
- Updated `REVIEW.md` to say the repository is public. No code changed, so
  the earlier local unit tests (160) and gate results still match.

### Follow-up: GitHub Pages and real nginx TLS proxy layer (2026-12-30)

- Enabled GitHub Pages for `morusso15/post-quantum-tls-lab` with workflow
  build type (`gh api --method POST .../pages -f build_type=workflow`); Pages
  URL is `https://morusso15.github.io/post-quantum-tls-lab/`. Added
  `.github/workflows/pages.yml` (checkout, copy `reports/run.html` to
  `_site/index.html`, configure/upload/deploy Pages) and linked the live
  report in `README.md`.
- Added the real nginx proxy layer: pinned nginx **1.30.9** source archive
  SHA-256 `ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039`
  built against the pinned OpenSSL 3.5.6 in `Dockerfile.proxy`, non-root
  runtime, `scripts/nginx-proxy-entrypoint.sh` (edge/backend configs, TLS 1.3
  only, single group via `ssl_ecdh_curve`, `proxy_ssl_conf_command Groups`,
  strict upstream CA/hostname verification, session reuse off, per-request
  `PQPROXY` access log with `$ssl_curve`), `compose.proxy.yaml` (isolated
  internal network, read-only, UID 10001, caps dropped, tmpfs `/tmp`, no
  published ports), `fixtures/proxy.json` (5 cases), `pqcutover/proxy.py`,
  `proxy` CLI, and tests in `tests/unit/test_proxy.py` (18) and
  `tests/integration/test_proxy.py` (4).
- Fixed two issues found by live runs: nginx configure needed
  `--without-http_gzip_module` (no zlib in base), and the entrypoint used the
  Bash special read-only array `GROUPS` for the group list (renamed to
  `IN_GROUPS`). `src/tls_common.c` now accepts standard `Server` and `Date`
  response headers from real HTTP proxies; response header validation stays
  bounded and rejects unknown headers. The gate `REPORT_SPECS` added `proxy`
  (5 cases) and `_policy_proxy` requires nginx edge log evidence for hop A
  and backend log evidence for hop B; gate tests updated from 4 to 5 report
  sets; `verify.sh` builds the proxy image, runs the proxy matrix, checks
  policy, checks proxy Compose isolation and includes proxy tests.
- Proxy matrix: `python3.12 -m pqcutover proxy --output reports/proxy.json` —
  exit **0**, **5/5** fixture matches (hybrid-hybrid `VERIFIED_HYBRID`;
  hybrid-classical, classical-hybrid and classical-classical `NOT_READY`;
  hybrid-unobserved `UNKNOWN` with `hop_b_observation_missing`). Runtime:
  `nginx/1.30.9`, built with OpenSSL 3.5.6, platform `linux/aarch64`.
  `check --report reports/proxy.json --scenario proxy-hybrid-hybrid
  --require-hybrid` — exit **0**, PASS. Targeted tests: proxy unit 18 OK;
  live proxy integration 4 OK in 11.804 s.
- Manual pre-refresh `gate record` appended **5 entries** (seq 9–13 at
  `2026-12-30T22:11:52Z`, head
  `8481657881323ac3b9c9d1f6ddf8f529f46eb4dfd0550b45f54ecef015a0a32a`), and
  `gate verify --now 2026-12-30T22:12:00Z` PASS (13 entries).
- Full verify after the proxy follow-up: `PYTHON=python3.12 ./scripts/verify.sh`
  — exit **0**: **178 unit tests** OK (160 existing + 18 proxy), doctor 9/9
  PASS, two-hop matrix 5/5, interop 32/32, middlebox 25/25, chains 6/6,
  nginx proxy 5/5, chain and proxy policy checks PASS, **53 integration
  tests** OK in 301.223 s (49 existing + 4 proxy), teardown clean, no
  published ports, gate record appended **5 entries** (seq 14–18 at
  `2026-12-30T22:20:49Z`), gate verify PASS at `2026-12-30T22:22:06Z` with
  **18 entries** and head
  `8f0873258109dbaabcd539539fb1d76f0b81b396cc17c8a896bc4d086d44615d`. Report
  SHA-256 prefixes seq 14–18: `dae91fe2a204`, `94fb9a777314`,
  `85c5d0d93df7`, `c0aa9f445066`, `f7eff4c7bcf0`. Pinned README gate verify
  with `--now 2026-12-30T22:22:06Z` — exit **0**, PASS.
- Updated `README.md`, `REVIEW.md`, `docs/architecture.md`, `docs/findings.md`,
  `docs/verification.md`, `docs/portfolio.md`, `docs/limitations.md` and
  `docs/references.md`. No code changed after the verify run. CI and Pages
  runs start after this milestone is pushed; the nginx proxy layer and Pages
  workflow are not yet amd64-verified.

### Follow-up: portfolio summary page, HTML restyle and CI status sync (2026-12-30)

- Synced the platform status with CI run `52853363798` (commit `f4d279c`,
  completed `2026-12-30T22:47:27Z`): passed on GitHub-hosted Linux amd64
  (`ubuntu-latest`, x64) with 178 unit tests OK, doctor OK, matrices 5/5,
  32/32, 25/25, 6/6 and 5/5, 53 live tests OK in 493.769 s, teardown clean,
  gate record seq 19–23, and gate verify PASS in the script and in the
  separate offline step. Pages workflow run `52853363726` completed success.
- Added `pqcutover/portfolio.py` and the `portfolio` CLI. The generator reads
  the five committed reports and `reports/evidence-chain.json`, replays
  `verify_gate` at the latest ledger time, fails closed on mismatch and writes
  a self-contained HTML page with inline CSS only. `reports/index.html` now
  summarizes all five report sets (73/73 matched cases), the nginx proxy path,
  verdict policy, findings and gate state; it has no scripts, external fonts,
  images or tracking, and the only external URL is the repository link.
- Restyled `reports/run.html` and the portfolio page with a shared light
  editorial layout using serif headings, system fonts, a paper background,
  muted status colours and dark-mode support. Fixed the report's `TLS
  TLSv1.3` detail label and `case(s)` pluralization. Regenerated
  `reports/run.html` from the committed report.
- `.github/workflows/pages.yml` now copies `reports/index.html` to
  `_site/index.html` and `reports/run.html` to `_site/run.html`.
  `scripts/verify.sh` regenerates `reports/index.html` after gate verify.
- Added `tests/unit/test_portfolio.py` (8 tests: committed page matches
  generator, all five sets/proxy cases/gate details present, no scripts or
  external assets, HTML escaping, malformed bundle rejection, tampered report
  fails closed, CLI write and bad-input status). Total unit tests: **186**.
- Validation: `python3.12 -m compileall -q pqcutover tests` exit 0;
  `python3.12 -m pqcutover portfolio --output reports/index.html` exit 0
  (gate PASS); `html` regeneration exit 0; focused tests (portfolio +
  showcase) 25 OK; full unit suite 186 OK; pinned README gate verify
  (`--now 2026-12-30T22:22:06Z`) exit 0 PASS. Both pages were viewed in the
  local Chromium preview in light mode; the portfolio page was also viewed in
  dark mode. Links were not clicked.
- Corrected the classical ClientHello record range in README and docs from
  192-247 to 197-247 bytes (192 is the BoringSSL handshake message size; the
  first TLS record is 197 bytes). No lab code or live evidence changed in this
  milestone; the full live suite is rerun by CI after push.
