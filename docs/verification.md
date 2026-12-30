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
4. `docker build -t pqcutover-proxy:local -f Dockerfile.proxy .` (pinned
   nginx 1.30.9 built against the same OpenSSL 3.5.6).
5. `python -m pqcutover doctor` (prerequisites, pinned OpenSSL version, live
   loopback proofs for X25519 and X25519MLKEM768).
6. `python -m pqcutover matrix --output reports/run.json` (five live cases,
   each in a fresh Compose project).
7. `python -m pqcutover check --report reports/run.json --scenario hybrid-hybrid --require-hybrid`.
8. `python -m pqcutover html` writes `reports/run.html`; `baseline diff` confirms
   the fresh matrix still matches `baselines/lab-baseline.json`.
9. Pinned interop image build (`Dockerfile.interop`, based on
   `pqcutover:local`) and the 32-case cross-library interop matrix
   (`python -m pqcutover interop --output reports/interop.json`).
10. Middlebox and packet-size matrix
    (`python -m pqcutover middlebox --output reports/middlebox.json`), 25 cases
    with packet-size checks, expected failure controls and repeated cost
    measurements.
11. Multi-hop chain matrix (`python -m pqcutover chain --output
    reports/chains.json`), 6 cases across three-hop and four-hop topologies,
    followed by `check --require-hybrid --scenario chain3-hybrid` on the chain
    matrix.
12. nginx TLS proxy matrix (`python -m pqcutover proxy --output
    reports/proxy.json`), 5 cases with the C client fixture, nginx edge and
    nginx backend, followed by `check --require-hybrid --scenario
    proxy-hybrid-hybrid` on the proxy matrix.
13. Integration and negative live tests (`tests/integration`), including
    `tests/integration/test_security.py` downgrade and resumption tests,
    `tests/integration/test_interop.py` cross-library probes,
    `tests/integration/test_middlebox.py` middlebox cases,
    `tests/integration/test_chain.py` multi-hop chain cases and
    `tests/integration/test_proxy.py` nginx proxy cases.
14. Teardown checks: no leftover `pqcutover-` containers or networks and no
    published ports in any Compose config (`compose.yaml`,
    `compose.chain.yaml`, `compose.proxy.yaml`).
15. Cutover gate record: `python -m pqcutover gate record --chain
    reports/evidence-chain.json` appends hashes of all five reports and their
    JSONL evidence directories to the hash chain.
16. Cutover gate offline verify: `python -m pqcutover gate verify --chain
    reports/evidence-chain.json --max-age-hours 24` checks chain links/hashes,
    report and evidence digests, freshness, pinned runtimes and fixture/policy
    expectations without Docker or network access.
17. Portfolio summary page: `python -m pqcutover portfolio --output
    reports/index.html` replays the gate check at the latest ledger time and
    writes the self-contained portfolio page published by GitHub Pages.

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
docker build -t pqcutover-interop:local -f Dockerfile.interop .
docker build -t pqcutover-proxy:local -f Dockerfile.proxy .
python3.12 -m pqcutover interop --output reports/interop.json
python3.12 -m pqcutover middlebox --output reports/middlebox.json
python3.12 -m pqcutover chain --output reports/chains.json
python3.12 -m pqcutover check --report reports/chains.json --scenario chain3-hybrid --require-hybrid
python3.12 -m pqcutover proxy --output reports/proxy.json
python3.12 -m pqcutover check --report reports/proxy.json --scenario proxy-hybrid-hybrid --require-hybrid
python3.12 -m pqcutover gate record --chain reports/evidence-chain.json
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --expect-head <64-hex-head>
python3.12 -m pqcutover portfolio --output reports/index.html
```

Exit status: `matrix`, `interop`, `middlebox`, `chain` and `proxy` return
nonzero if any fixture behavior differs from expectations or execution fails.
Expected `NOT_READY` and `UNKNOWN` cases are not failures when they match the
fixture. `check --require-hybrid` returns zero only for a case whose observed
hops are all verified hybrid; it works on `reports/run.json`,
`reports/chains.json` and `reports/proxy.json`. `baseline diff` returns `0` when the normalized behavior
matches, `1` when it differs, and `2` on invalid input. `html` escapes all
report values and uses inline CSS only; it fails with status `2` on bad input.
`gate record` exits `0` after appending five entries and `2` if a report,
evidence directory or existing chain is invalid; `gate verify` exits `0` on
pass, `1` when blocked by missing/stale/future/tampered/mismatched evidence or
runtime/policy failure, and `2` on invalid options. `portfolio` exits `0` after
writing the page and `2` on invalid or gate-failing evidence. `--now` sets a fixed UTC
time, `--root` verifies an offline copied bundle, and `--expect-head` pins the
chain head. Freshness defaults to 24 hours; timestamps more than 300 seconds
in the future are rejected.

## Test inventory

Unit tests (`tests/unit/test_events.py`, `tests/unit/test_report.py`,
`tests/unit/test_showcase.py`, `tests/unit/test_portfolio.py`):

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

Portfolio unit tests (`tests/unit/test_portfolio.py`, 8 tests):

- Committed `reports/index.html` matches the generator output byte for byte.
- The page includes all five report sets, all five nginx proxy cases, policy
  names, toolchain details and gate results.
- No scripts, iframes, external assets or external URLs except the repository
  link; untrusted report values are escaped.
- A tampered report fails closed; missing bundle data and bad CLI input return
  errors; the CLI writes the page and reports gate PASS.

Interop unit tests (`tests/unit/test_interop.py`):

- Interop event parser/sanitizer accepts only the interop schema, side, stack
  and event type; drops extra fields.
- Classification for hybrid and classical agreement, OpenSSL raw `x25519`
  canonicalization, missing client/server evidence (`UNKNOWN`, never
  verified), contradictory groups, unknown group, unexpected TLS version,
  mismatched request ID, duplicate side observation, duplicate observation
  ID, stack mismatch, transport errors/nonzero exit, fixture mismatch, and
  runner failure (`ERROR`).
- Pinned runtime validation rejects unpinned/missing OpenSSL, Go, rustls,
  aws-lc-rs and BoringSSL values and checks committed build pins and
  `Cargo.lock`.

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

Middlebox unit tests (`tests/unit/test_middlebox.py`):

- Fixture validation and expansion to 25 cases (size survey, 1200-byte limit
  survey, 2048-byte positive control, 128-byte negative control, fragment,
  silent drop, truncated flight), build pin checks for `src/middlebox.c` and
  `middlebox-pair.sh`.
- Middlebox event parser/sanitizer accepts only the schema/type/mode/action
  and typed numeric fields; rejects malformed, negative, boolean or missing
  fields and drops extra fields.
- Sample classification for pass, classical, fragment, oversize reject, silent
  drop, truncated flight; missing/duplicate/mismatched request ID or missing
  middlebox event fails closed; mode/limit/action/size/timing/chunk
  inconsistencies fail; expected failure with observed peers or expected
  success with failed peers or contradictory observations fails.
- Repeated-sample aggregation stats, inconsistent ClientHello sizes, sample
  count mismatch, mixed actions and extra runner failures; runtime pin checks
  including the middlebox version marker; table and Markdown rendering from
  measured values.

Live middlebox tests (`tests/integration/test_middlebox.py`):

- Runtime pins and `pqcutover-middlebox 1` version marker inside the image.
- Cross-stack pass runs for all four client stacks in hybrid and classical
  modes: actual groups, record size equals ClientHello + 5 bytes, hybrid
  record > 1200, classical record < 1200, and hybrid bytes > classical bytes.
- 1200-byte limit rejects hybrid for every client stack (`ERROR`,
  `reject_oversize`, zero forwarded bytes, missing observations) while
  classical passes (`NOT_READY`).
- 2048-byte limit allows hybrid for every client stack; 128-byte limit blocks
  classical too.
- 64-byte/1 ms fragmentation preserves negotiated groups, increases chunk
  counts, and adds measured first-server-byte and duration cost.
- Silent drop waits ~800 ms then fails closed; truncation after 64 bytes fails
  closed; evidence events contain only sanitized fields; no leftover
  `pqcutover-middlebox-` containers remain.

Proxy unit tests (`tests/unit/test_proxy.py`, 18 tests):

- Fixture validation for the five nginx proxy cases and rejection of bad
  schema, case sets, expectations or environment values.
- Build pin checks for nginx 1.30.9 and its source SHA-256 in
  `Dockerfile.proxy`, OpenSSL 3.5.6 linkage, entrypoint group logging with
  `$ssl_curve`, upstream verification and isolation/no-published-ports checks
  on `compose.proxy.yaml`.
- `PQPROXY` access-log parser/sanitizer accepts edge and backend lines and
  rejects noise, wrong roles, bad UUIDs, empty TLS/group fields and bad status.
- Runtime pin validation rejects wrong nginx/OpenSSL versions, non-Linux
  platforms, bad image digests and bad git hashes.
- Classification of all five cases from client/edge/backend events; mixed
  groups `NOT_READY`; missing backend log `UNKNOWN`; contradictory client and
  edge groups, unknown group, wrong request ID and duplicate backend log
  `ERROR`; gate policy rejects changed observations or missing nginx log
  evidence.

Live nginx proxy tests (`tests/integration/test_proxy.py`, 4 tests):

- Runtime pins: nginx/1.30.9 built with OpenSSL 3.5.6, Linux platform and
  sha256 proxy image digest.
- Hybrid-hybrid live case: `VERIFIED_HYBRID`, hop A from client+edge, hop B
  from backend access log, 3 sanitized events with unique observation IDs,
  evidence file written, clean teardown and no leftover containers.
- Hybrid-classical live case: `NOT_READY` with hop B `X25519`; unobserved
  backend log case: `UNKNOWN` with missing hop B, fixture match true and
  `--require-hybrid` fails closed.

Gate unit tests (`tests/unit/test_gate.py`):

- Record validation: linked hash chain (genesis, contiguous seq, previous
  hashes, canonical entry hashes), appended refreshes link across snapshots,
  malformed reports/evidence/existing chain rejected, symlink evidence
  rejected.
- Tamper detection: edited report, edited JSONL evidence, deleted report,
  deleted evidence file, edited chain entry, broken previous hash, missing,
  malformed or empty chain all fail closed; `--expect-head` enforces the
  anchored head and rejects invalid head input.
- Freshness: reports and latest chain entries older than `--max-age-hours` are
  rejected (default 24 h and tighter override), chain or case timestamps far in
  the future are rejected, and invalid max-age/time options fail with a gate
  error.
- Policy after re-record: falsified `fixture_match`, unpinned runtime version,
  changed hop observation and changed chain topology are rejected even when
  the hash chain itself matches the modified report, proving policy/runtime
  checks are independent of the digests.
- CLI: record/verify roundtrip on a copied offline bundle (`--root`) prints
  head and per-report status, anchored head works, tampered evidence exits 1,
  invalid options or record input exit 2; committed evidence chain verifies
  against committed reports when present.

Chain unit tests (`tests/unit/test_chain.py`):

- Fixture validation for the three-hop and four-hop topologies and six cases,
  including rejection of bad schema, topology, hop endpoints, groups, duplicate
  cases, malformed expectations and inconsistent unobserved hops.
- Chain event parser/sanitizer accepts only the chain schema, known node sides,
  hop labels and event types; drops extra fields and rejects noise.
- Pure classifier tests for all-hybrid 3-hop and 4-hop chains, classical first
  and middle hops (`NOT_READY`), unobserved or partially observed hops
  (`UNKNOWN`), contradictory sides, duplicate observations or IDs, mismatched
  or malformed request IDs, wrong sides/endpoints/hops, unknown groups,
  unexpected TLS versions, transport errors, runner failures, nonzero client
  exit, per-hop fixture mismatches and OpenSSL raw `x25519` canonicalization.
- `check` CLI and `check_policy` behavior on chain reports (only complete
  all-hybrid cases pass `--require-hybrid`; missing/partial/error cases fail
  fail closed), runtime pin validation (`OpenSSL 3.5.6`,
  `pqcutover-chain-node 1`, Linux platform), build pins for `chain_node.c`,
  `compose.chain.yaml` isolation and gateway certificate SANs, and table /
  Markdown rendering of every hop.

Live multi-hop chain tests (`tests/integration/test_chain.py`):

- Runtime pins and `pqcutover-chain-node 1` inside the pinned image.
- Three-hop hybrid run: 3 hops, both endpoint observations per hop, 6
  sanitized events with unique observation IDs, valid evidence file, clean
  teardown and no new containers.
- Three-hop classical middle hop: all 3 hops reported, middle `X25519`,
  `NOT_READY`, fixture match true, `--require-hybrid` policy fails.
- Three-hop unobserved middle hop: 4 events, middle hop missing, `UNKNOWN`,
  fixture match true, never verified.
- Four-hop hybrid and four-hop classical middle: 4 hops, 8 events, expected
  groups and policy results.
- Wrong CA on the edge outbound hop: fails closed as `ERROR` with the edge
  upstream handshake error, partial hop A evidence, missing middle/final hops
  and nonzero client exit.
- `compose.chain.yaml` isolation check (internal network, read-only, UID
  10001, capabilities dropped, no ports/volumes/privileged/Docker socket) and
  no leftover chain containers or networks.

Live cross-library interop tests (`tests/integration/test_interop.py`):

- Runtime pin check: OpenSSL 3.5.6, Go 1.27.5, rustls 0.23.49 with aws-lc-rs
  1.20.0, and the pinned BoringSSL commit are reported by the image; Linux
  platform recorded.
- Hybrid cycle across all four stacks as client and server
  (`openssl->go`, `go->rustls`, `rustls->boringssl`, `boringssl->openssl`):
  both sides observe `X25519MLKEM768` with TLS 1.3, same request ID and two
  events, policy `VERIFIED_HYBRID`.
- Classical pairs (`go->rustls`, `boringssl->openssl`) observe `X25519` and
  classify `NOT_READY`.
- Wrong CA and hostname mismatch fail closed for every client stack
  (`ERROR`, no observations, handshake error).
- No common groups fail closed (`ERROR`, no observations).
- Hybrid-first offer against a classical-only server selects `X25519` and
  classifies `NOT_READY` (`openssl->go`, `rustls->boringssl`).
- Hybrid-required server with a client allowing both groups still selects
  `X25519MLKEM768` (`go->openssl`, `boringssl->rustls`).
- Evidence files contain only schema fields and valid observation IDs.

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

Cross-library interop matrix measured on the same machine (2026-12-29):

```sh
python3.12 -m pqcutover interop --output reports/interop.json
```

Exit **0**: 32/32 fixture matches. Runtime: OpenSSL 3.5.6, Go 1.27.5, rustls
0.23.49 with aws-lc-rs 1.20.0, BoringSSL
`f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`, platform `linux/arm64`.

- Hybrid mode: 16/16 ordered stack pairs negotiated `X25519MLKEM768`
  (TLS 1.3) on both sides, policy `VERIFIED_HYBRID`.
- Classical mode: 16/16 ordered stack pairs negotiated `X25519` (TLS 1.3) on
  both sides, policy `NOT_READY`.

Full reports: `reports/interop.json`, `reports/interop.md`; raw sanitized
JSONL evidence: `reports/interop-evidence/*.jsonl` (32 files, 2 events each).
Targeted interop tests:

```sh
python3.12 -m unittest tests.integration.test_interop -v
```

Exit **0**, 10 tests OK in 3.499 s.

Full verification after follow-up step 3 (2026-12-29):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: **71 unit tests** OK (46 existing + 25 interop), doctor OK, live two-hop
matrix 5/5 fixture matches, policy check PASS, `reports/run.html` generated,
baseline diff 0 changes, pinned interop image built, cross-library interop
matrix 32/32 fixture matches, **31 integration tests** OK in 225.430 s (14
original + 7 downgrade/resumption + 10 interop), clean teardown, no published
ports.

Middlebox matrix measured on the same machine (2026-12-29; refreshed
2026-12-30):

```sh
python3.12 -m pqcutover middlebox --output reports/middlebox.json
```

Exit **0**: **25/25** fixture matches in the first measured run (targeted live
tests: 10 tests OK in 10.215 s; unit tests: 30 OK). Runtime pins: OpenSSL
3.5.6, Go 1.27.5, rustls 0.23.49 with aws-lc-rs 1.20.0, BoringSSL
`f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`, middlebox
`pqcutover-middlebox 1`, platform `linux/aarch64`.

- Packet-size survey (ClientHello bytes / first TLS record bytes): OpenSSL
  hybrid 1402/1407, classical 226/231; Go hybrid 1426/1431, classical
  242/247; rustls hybrid 1399/1404, classical 215/220; BoringSSL hybrid
  1376/1381, classical 192/197.
- Cost measurements (five repeats, OpenSSL to OpenSSL): pass hybrid median
  relay duration 44 ms (total bytes median 3834), classical 45 ms (1571 bytes);
  64-byte/1 ms fragment hybrid 116 ms (+72 ms; first server byte median 25 ms,
  chunk median 29/35) and classical 76 ms (+31 ms; first server byte 4 ms,
  chunk median 11/18).
- Limit 1200 bytes rejected hybrid for all four client stacks (`ERROR`,
  `reject_oversize`, 0 bytes forwarded) and allowed classical (`NOT_READY`);
  limit 2048 allowed hybrid for all four stacks; limit 128 rejected classical;
  silent drop waited 801 ms then failed closed; truncation after 64 bytes
  failed closed.

Full reports: `reports/middlebox.json`, `reports/middlebox.md`; raw sanitized
JSONL evidence: `reports/middlebox-evidence/*.jsonl` (25 files).

Full verification after follow-up step 4 (2026-12-29):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: **101 unit tests** OK (71 existing + 30 middlebox), doctor OK, live
two-hop matrix 5/5 fixture matches, policy check PASS, `reports/run.html`
generated, baseline diff 0 changes, pinned interop image built, cross-library
interop matrix 32/32 fixture matches, middlebox matrix 25/25 fixture matches,
**41 integration tests** OK in 233.883 s (31 existing + 10 middlebox), clean
teardown, no published ports.

Multi-hop chain matrix measured on the same machine (2026-12-29):

```sh
python3.12 -m pqcutover chain --output reports/chains.json
python3.12 -m pqcutover check --report reports/chains.json --scenario chain3-hybrid --require-hybrid
```

Exit **0**: **6/6** fixture matches (targeted live tests: 8 tests OK in
40.367 s; unit tests: 33 OK). Runtime pins: OpenSSL 3.5.6,
`pqcutover-chain-node 1`, platform `linux/aarch64`.

- `chain3-hybrid`: 3/3 hops `X25519MLKEM768`, both endpoint observations per
  hop (6 events), `VERIFIED_HYBRID`; `check --require-hybrid` passes.
- `chain3-classical-first`: hop A `X25519`, hops B/C hybrid, `NOT_READY`.
- `chain3-classical-middle`: hops A/C hybrid, middle hop B `X25519`,
  `NOT_READY`; `check --require-hybrid` fails.
- `chain3-unobserved-middle`: hop B missing on both sides (4 events),
  `UNKNOWN` with `hop_b_observation_missing`; `check --require-hybrid` fails.
- `chain4-hybrid`: 4/4 hops `X25519MLKEM768`, both endpoint observations per
  hop (8 events), `VERIFIED_HYBRID`.
- `chain4-classical-middle`: hops A/B/D hybrid, hop C `X25519`, `NOT_READY`.

Full reports: `reports/chains.json`, `reports/chains.md`; raw sanitized JSONL
evidence: `reports/chain-evidence/*.jsonl` (6 files).

Full verification after follow-up step 5 (2026-12-29):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: **134 unit tests** OK in 8.964 s (101 existing + 33 chain), doctor
OK, live two-hop matrix 5/5 fixture matches, policy check PASS,
`reports/run.html` generated, baseline diff 0 changes, pinned interop image
built, cross-library interop matrix 32/32 fixture matches, middlebox matrix
25/25 fixture matches, multi-hop chain matrix 6/6 fixture matches, chain
policy check PASS, **49 integration tests** OK in 275.694 s (41 existing + 8
chain), clean teardown, no published ports.

Nginx TLS proxy matrix measured on the same machine (2026-12-30):

```sh
python3.12 -m pqcutover proxy --output reports/proxy.json
python3.12 -m pqcutover check --report reports/proxy.json --scenario proxy-hybrid-hybrid --require-hybrid
```

Exit **0**: **5/5** fixture matches. Runtime pins: nginx/1.30.9 built with
OpenSSL 3.5.6, base image OpenSSL 3.5.6, platform `linux/aarch64`.

- `proxy-hybrid-hybrid`: hop A `X25519MLKEM768` from client+edge, hop B
  `X25519MLKEM768` from backend log, `VERIFIED_HYBRID`;
  `check --require-hybrid` passes.
- `proxy-hybrid-classical`: hop A `X25519MLKEM768`, hop B `X25519`,
  `NOT_READY`.
- `proxy-classical-hybrid`: hop A `X25519`, hop B `X25519MLKEM768`,
  `NOT_READY`.
- `proxy-classical-classical`: hop A `X25519`, hop B `X25519`, `NOT_READY`.
- `proxy-hybrid-unobserved`: hop A `X25519MLKEM768`, hop B missing (backend
  access log off), `UNKNOWN` with `hop_b_observation_missing`.

Full reports: `reports/proxy.json`, `reports/proxy.md`; raw sanitized JSONL
evidence: `reports/proxy-evidence/*.jsonl` (5 files, 3 events each except the
unobserved case with 2). Targeted tests: proxy unit tests 18 OK; live proxy
integration tests 4 OK in 11.804 s. Gate integration adds the `proxy` report
set (5 cases) and `reports/proxy-evidence/` to the fixed hash-chained evidence
set.

Full verification after the portfolio follow-up (2026-12-30):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: **178 unit tests** OK in 0.268 s (160 existing + 18 proxy), doctor
9/9 PASS, live two-hop matrix 5/5 fixture matches, policy check PASS,
`reports/run.html` generated, baseline diff 0 changes, pinned interop image
built, cross-library interop matrix 32/32 fixture matches, middlebox matrix
25/25 fixture matches, multi-hop chain matrix 6/6 fixture matches, chain
policy check PASS, nginx proxy matrix 5/5 fixture matches, proxy policy check
PASS, **53 integration tests** OK in 301.223 s (49 existing + 4 proxy), clean
teardown, no published ports, gate record appended **5 entries** (seq 14–18,
ledger now 18 entries), gate verify PASS at `2026-12-30T22:22:06Z` (max age
24 h) with head
`8f0873258109dbaabcd539539fb1d76f0b81b396cc17c8a896bc4d086d44615d`. Report
SHA-256 prefixes for seq 14–18: two-hop `dae91fe2a204`, interop
`94fb9a777314`, middlebox `85c5d0d93df7`, chains `c0aa9f445066`, proxy
`f7eff4c7bcf0`. Earlier `gate record` entries 9–13 (at
`2026-12-30T22:11:52Z`) already included the first proxy record; entries 1–8
predate the proxy layer.

Full verification after follow-up step 6 (2026-12-30):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: **160 unit tests** OK in 7.574 s (134 existing + 26 gate; the
committed-chain test skipped in this first run because the ledger was recorded
later in the same script), doctor OK, live two-hop matrix 5/5 fixture matches,
policy check PASS, `reports/run.html` generated, baseline diff 0 changes,
pinned interop image built, cross-library interop matrix 32/32 fixture
matches, middlebox matrix 25/25 fixture matches, multi-hop chain matrix 6/6
fixture matches, chain policy check PASS, **49 integration tests** OK in
274.524 s (41 existing + 8 chain), clean teardown, no published ports, gate
record appended **4 entries** (seq 1–4), gate verify PASS at
`2026-12-30T15:17:31Z` (max age 24 h).

Cutover gate measured on the same machine (2026-12-30):

```sh
python3.12 -m pqcutover gate record --chain reports/evidence-chain.json
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24 --now 2026-12-31T16:16:19Z
python3.12 -m unittest tests.unit.test_gate -v
```

- `gate record` — exit **0**, appended **4 entries** (seq 1–4): `two-hop`
  (`reports/run.json`, 5 JSONL files), `interop` (`reports/interop.json`, 32),
  `middlebox` (`reports/middlebox.json`, 25), `chains` (`reports/chains.json`,
  6); all recorded at `2026-12-30T15:16:19Z`. Report SHA-256 prefixes:
  `5cddda88e191`, `8d311ee49cde`, `c3203a36c3e6`, `1d3066bd3a4f`. Evidence
  digest prefixes: `921a6d705148`, `b897b9930a85`, `ce21934f20bd`,
  `34d8bbd9ddcb`. Chain head:
  `009c332bcfa01caa666b327ad7af084aa28863a3ee14061abd69b533e75b442c`.
- `gate verify` — exit **0**, `gate verify: PASS`, 4 entries, all four reports
  `[OK]` with matching chain entry numbers (1–4), evaluated at
  `2026-12-30T15:17:59Z` (max age 24 h).
- Stale negative check (`--now 2026-12-31T16:16:19Z`, 25 h after recording) —
  exit **1**, `gate verify: FAIL`, every report failed with `stale evidence`
  reasons for report `generated_at`, case `observed_at` and chain timestamps.
- Gate unit tests — exit **0**, **26 tests** OK in 0.219 s (including
  `test_committed_evidence_chain_verifies` against the committed reports and
  evidence). Targeted run before the ledger existed: 26 tests, 1 skipped.

The committed ledger is `reports/evidence-chain.json`.

Full verification after follow-up step 7 (2026-12-30):

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
```

Exit **0**: **160 unit tests** OK in 70.462 s (134 existing + 26 gate, no
skips: the committed-chain test passes during the unit phase), doctor OK,
live two-hop matrix 5/5 fixture matches, policy check PASS,
`reports/run.html` generated, baseline diff 0 changes, pinned interop image
built, cross-library interop matrix 32/32 fixture matches, middlebox matrix
25/25 fixture matches, multi-hop chain matrix 6/6 fixture matches, chain
policy check PASS, **49 integration tests** OK in 281.471 s, clean teardown,
no published ports, gate record appended **4 entries** (seq 5–8, ledger now 8
entries), gate verify PASS at `2026-12-30T15:54:39Z` (max age 24 h) with head
`f6344822f201923f9307166897d06a5f8d9986bc1bc9c780d39ab27906801930`. This
verify refreshed middlebox timing evidence: pass hybrid 44 ms / 3834 bytes,
classical 45 ms / 1571 bytes; fragment hybrid 116 ms (+72 ms), classical
76 ms (+31 ms); silent drop 801 ms. README, findings and portfolio values
were updated to match the committed reports.

Findings note, portfolio write-up and demo recording (2026-12-30):

- `docs/findings.md` and `docs/portfolio.md` summarize the committed
  measured evidence; they assert no measurements beyond the reports.
- `docs/media/demo.mp4` is a 58 s, 1920x1080, 30 fps, H.264 demo walkthrough
  built from the output of a real `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/demo.sh --no-open` run (exit **0**; doctor OK, 5/5 matrix
  fixture matches, baseline diff `no changes`). The on-screen wording follows
  ASD-STE100 style. The video has no speech audio, no keys or secrets, and no
  local user paths. It was shortened from 96 s to 58 s on 2026-12-30 and
  checked with rendered frames and `ffprobe` (duration 58.03 s, 1920x1080,
  H.264, 4,806,961 bytes).

## Portfolio summary page and CI sync (2026-12-30)

- Added `pqcutover/portfolio.py` and the `portfolio` CLI. The generator reads
  the five committed reports and `reports/evidence-chain.json`, replays
  `verify_gate` at the latest ledger time, fails closed on any mismatch and
  renders a self-contained HTML page with inline CSS only.
- Generated `reports/index.html` (portfolio summary) and refreshed
  `reports/run.html` (two-hop report) with the shared light editorial layout,
  system fonts and dark-mode support. Both pages were viewed in the local
  Chromium preview in light mode; the portfolio page was also viewed in dark
  mode. No scripts, external fonts or tracking are present; the only external
  URL is the repository link.
- `.github/workflows/pages.yml` now copies `reports/index.html` to
  `_site/index.html` and `reports/run.html` to `_site/run.html`.
- `scripts/verify.sh` regenerates `reports/index.html` after gate verify.
- Focused tests: `python3.12 -m unittest tests.unit.test_portfolio
  tests.unit.test_showcase -v` — 25 tests OK. Full unit suite — 186 tests OK.
  Pinned README gate verify (`--now 2026-12-30T22:22:06Z`) — PASS. No live
  containers or lab code changed; the live suite is rerun by CI on push.

## Clean checkout check

Verified by cloning the committed tree into a temporary directory outside the
repository, then running the same build, unit, doctor, matrix and integration
steps there. The image build regenerates synthetic certificates inside the
image; no generated keys are stored in Git. See `PROGRESS.md` for the exact
command, exit code and commit tested.

## Platform status

- Linux arm64 (Docker Desktop on Apple Silicon): verified locally, including
  the nginx 1.30.9 proxy layer and 5-report gate.
- Linux amd64: CI run `52853363798` (commit `f4d279c`, completed
  2026-12-30T22:47:27Z) passed the full five-layer suite on GitHub-hosted
  Linux amd64 (`ubuntu-latest`, x64): full verify exit 0, 178 unit tests, 53
  live tests in 493.769 s, gate record appended seq 19–23 and gate verify
  PASS (in the script and in the separate offline verify step). Pages run
  `52853363726` completed with success.
- GitHub Pages: `.github/workflows/pages.yml` publishes `reports/index.html`
  (portfolio summary) as the site index and `reports/run.html` as `/run.html`
  at <https://morusso15.github.io/post-quantum-tls-lab/> on each push to
  `main`.
