# Post-Quantum TLS Lab review

Date: 2026-12-29 (updated 2026-12-30 for steps 6 and 7, the rename to
Post-Quantum TLS Lab, the public GitHub repository, CI runs `52819854001`
and `52853363798` on GitHub-hosted Linux amd64, GitHub Pages hosting, the
real nginx 1.30.9 proxy layer, and the generated portfolio summary page
with restyled HTML reports). Local evidence is from arm64 runs; nothing was
scanned externally, or given credentials.

## Change summary

Commits on `main`:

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
- `bb73746` showcase step 3: pinned cross-library interop matrix across
  OpenSSL 3.5.6, Go 1.27.5, rustls 0.23.49/aws-lc-rs 1.20.0 and BoringSSL
  commit `f24cd3c`; one-shot loopback peers, `Dockerfile.interop`,
  `fixtures/interop.json`, `pqcutover/interop.py`, `interop` CLI, 25 unit and
  10 live interop tests, and 32 committed interop evidence files.
- `557d21b` showcase step 4: synthetic C17 loopback middlebox relay
  (`src/middlebox.c`), `scripts/middlebox-pair.sh`, 25-case middlebox and
  packet-size matrix (`fixtures/middlebox.json`, `pqcutover/middlebox.py`,
  `middlebox` CLI), 30 new unit tests and 10 live middlebox tests, measured
  packet-size and cost evidence under `reports/middlebox.json`,
  `reports/middlebox.md` and `reports/middlebox-evidence/`.
- `545ef93` showcase step 5: three-hop and four-hop multi-hop TLS chain fixture
  (`src/chain_node.c`, `compose.chain.yaml`, `fixtures/chains.json`,
  `pqcutover/chain.py`, `chain` CLI), gateway SANs in the synthetic
  certificate generator, 33 unit tests and 8 live chain tests,   per-hop sanitized evidence under `reports/chains.json`, `reports/chains.md` and
  `reports/chain-evidence/`.
- `44aa3d7` showcase step 6: cutover gate (`pqcutover/gate.py`, `gate
  record|verify` CLI) with an append-only SHA-256 evidence chain
  (`reports/evidence-chain.json`), freshness/runtime/policy verification, 26
  gate unit tests, gate steps in `verify.sh` and CI, refreshed evidence and
  measured docs.
- `2b979c3` showcase step 7: findings note (`docs/findings.md`), portfolio
  write-up (`docs/portfolio.md`), silent demo recording
  (`docs/media/demo.mp4`; later shortened to 58-second) built from a real
  demo run, README/verification links, and refreshed evidence/chain from the
  step 7 full verify.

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
- Follow-up step 3 targeted interop tests: `python3.12 -m unittest
  tests.integration.test_interop -v` — exit **0**, **10 tests** OK (3.499 s):
  pinned runtime versions; hybrid cycle across all four stacks as client and
  server (`VERIFIED_HYBRID`, both sides `X25519MLKEM768`, TLS 1.3); classical
  pairs (`NOT_READY`, both sides `X25519`); wrong CA and hostname mismatch
  fail closed for every client stack; no common groups fail closed; hybrid
  offer downgraded to a classical-only server (`X25519`, `NOT_READY`);
  hybrid-required server selects hybrid with a dual-group client; sanitized
  evidence.
- Follow-up step 3 interop matrix: `python3.12 -m pqcutover interop --output
  reports/interop.json` — exit **0**, **32/32** fixture matches: 16/16 ordered
  stack pairs negotiated `X25519MLKEM768` with TLS 1.3 in hybrid mode, and
  16/16 negotiated `X25519` with TLS 1.3 in classical mode. Runtime reported:
  OpenSSL 3.5.6, go1.27.5, rustls 0.23.49 with aws-lc-rs 1.20.0, BoringSSL
  `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`, platform `linux/aarch64`.
- Follow-up step 3 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **71 unit tests** OK (46 existing + 25
  interop), doctor OK, two-hop matrix 5/5, policy check PASS,
  `reports/run.html` generated, baseline diff 0 changes, pinned interop image
  built, interop matrix 32/32, **31 integration tests** OK (225.430 s: 14
  original + 7 security + 10 interop), teardown clean, no published ports.
  Raw interop evidence: `reports/interop.json`, `reports/interop.md`,
  `reports/interop-evidence/*.jsonl` (32 files, 2 events each).
- Follow-up step 4 targeted middlebox tests: `python3.12 -m unittest
  tests.unit.test_middlebox -v` — exit **0**, **30 tests** OK;
  `python3.12 -m unittest tests.integration.test_middlebox -v` — exit **0**,
  **10 tests** OK in 10.215 s: pinned runtime and relay version marker;
  cross-stack pass sizes/groups; 1200-byte limit blocks hybrid for all four
  stacks and allows classical; 2048-byte limit allows hybrid; 128-byte limit
  blocks classical; 64-byte/1 ms fragmentation preserves groups and adds
  chunks/cost; silent drop and truncation fail closed; evidence sanitized; no
  leftover containers.
- Follow-up step 4 middlebox matrix: `python3.12 -m pqcutover middlebox
  --output reports/middlebox.json` — exit **0**, **25/25** fixture matches.
  ClientHello message/first TLS record sizes: OpenSSL hybrid 1402/1407,
  classical 226/231; Go hybrid 1426/1431, classical 242/247; rustls hybrid
  1399/1404, classical 215/220; BoringSSL hybrid 1376/1381, classical
  192/197. Limit 1200 rejected hybrid for every client stack (`ERROR`,
  `reject_oversize`, 0 bytes forwarded) and allowed classical; limit 2048
  allowed hybrid; limit 128 rejected classical; silent drop cost 801 ms before
  failing closed; truncation after 64 bytes failed closed. Five-repeat cost
  medians (OpenSSL to OpenSSL): pass hybrid 47 ms / 3814 bytes, classical
  45 ms / 1550 bytes; fragment hybrid 122 ms (+75 ms, first server byte 28 ms,
  chunks 29/34), classical 79 ms (+34 ms, first server byte 4 ms, chunks
  11/18).
- Follow-up step 4 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **101 unit tests** OK (71 existing + 30
  middlebox), doctor OK, two-hop matrix 5/5, policy check PASS,
  `reports/run.html` generated, baseline diff 0 changes, pinned interop image
  built, interop matrix 32/32, middlebox matrix 25/25, **41 integration
  tests** OK in 233.883 s (31 existing + 10 middlebox), teardown clean, no
  published ports. Raw middlebox evidence: `reports/middlebox.json`,
  `reports/middlebox.md`, `reports/middlebox-evidence/*.jsonl` (25 files).
- One step-4 verification attempt hit a transient `client_run_failed: command
  timed out after 25s` on `hybrid-hybrid` in the live matrix under host load;
  a manual rerun of the same scenario passed in 12.3 s and the next full
  verify passed. No test expectation or timeout was changed.
- Follow-up step 5 targeted chain tests: `python3.12 -m unittest
  tests.unit.test_chain -v` — exit **0**, **33 tests** OK;
  `python3.12 -m unittest tests.integration.test_chain -v` — exit **0**,
  **8 tests** OK in 40.367 s: pinned runtime and `pqcutover-chain-node 1`;
  three-hop hybrid all 3 hops with 6 sanitized events and clean teardown;
  classical middle hop `NOT_READY`; unobserved middle hop `UNKNOWN` with 4
  events; four-hop hybrid and classical middle; wrong CA on the edge outbound
  hop fails closed as `ERROR` with partial hop A and missing later hops;
  Compose chain isolation; no leftover chain containers or networks.
- Follow-up step 5 chain matrix: `python3.12 -m pqcutover chain --output
  reports/chains.json` — exit **0**, **6/6** fixture matches:
  `chain3-hybrid` (3/3 hybrid, 6 events, `VERIFIED_HYBRID`),
  `chain3-classical-first` (`NOT_READY`), `chain3-classical-middle` (hop B
  `X25519`, `NOT_READY`), `chain3-unobserved-middle` (hop B missing,
  `UNKNOWN`), `chain4-hybrid` (4/4 hybrid, 8 events, `VERIFIED_HYBRID`) and
  `chain4-classical-middle` (hop C `X25519`, `NOT_READY`).
  `check --require-hybrid` passes `chain3-hybrid` and fails
  `chain3-classical-middle` ("hop B is X25519") and
  `chain3-unobserved-middle` ("hop B is unobserved"). Raw evidence:
  `reports/chains.json`, `reports/chains.md`,
  `reports/chain-evidence/*.jsonl` (6 files).
- Follow-up step 5 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **134 unit tests** OK in 8.964 s (101
  existing + 33 chain), doctor OK, two-hop matrix 5/5, policy check PASS,
  `reports/run.html` generated, baseline diff 0 changes, pinned interop image
  built, interop matrix 32/32, middlebox matrix 25/25, chain matrix 6/6, chain
  policy check PASS, **49 integration tests** OK in 275.694 s (41 existing + 8
  chain), teardown clean, no published ports. This verify refreshed the
  middlebox timing evidence (pass hybrid 45 ms / 3834 bytes, classical 45 ms /
  1569 bytes; fragment hybrid 115 ms, classical 74 ms; silent drop 802 ms);
  README/docs measured values were updated to match the committed reports.
- Follow-up step 6 targeted gate tests: `python3.12 -m unittest
  tests.unit.test_gate -v` — exit **0**, **26 tests** OK in 0.219 s
  (including `test_committed_evidence_chain_verifies` against the committed
  reports and evidence; the first targeted run before the ledger existed
  skipped that test).
- Follow-up step 6 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **160 unit tests** OK in 7.574 s (134
  existing + 26 gate; the committed-chain test skipped in this first run
  before the ledger was recorded), doctor OK, two-hop matrix 5/5, policy
  check PASS, `reports/run.html` generated, baseline diff 0 changes, pinned
  interop image built, interop matrix 32/32, middlebox matrix 25/25, chain
  matrix 6/6, chain policy check PASS, **49 integration tests** OK in
  274.524 s, teardown clean, no published ports, gate record appended **4
  entries** (seq 1–4), gate verify PASS at `2026-12-30T15:17:31Z` (max age
  24 h).
- Follow-up step 6 gate ledger: `reports/evidence-chain.json` — kind
  `pqcutover.evidence.chain.v1`, 4 entries at `2026-12-30T15:16:19Z` in order
  `two-hop` (5 evidence files), `interop` (32), `middlebox` (25), `chains`
  (6); head
  `009c332bcfa01caa666b327ad7af084aa28863a3ee14061abd69b533e75b442c`.
  Manual `gate verify` — exit **0**, PASS at `2026-12-30T15:17:59Z`; stale
  negative check with `--now 2026-12-31T16:16:19Z` — exit **1**, FAIL with
  stale evidence reasons for all four reports.
- The first step-6 full verify attempt exited **1**: one gate test hit a
  transient host disk timeout (`shutil.Error ... [Errno 60] Operation timed
  out`) copying evidence into the temp fixture. The fixture now creates small
  synthetic JSONL evidence files per report set; no gate logic or assertion
  was changed and the committed-chain test still verifies the real reports
  and evidence. The retry passed.
- The step-6 verify refreshed middlebox timing evidence: pass hybrid 44 ms /
  3834 bytes, classical 45 ms / 1570 bytes; fragment hybrid 114 ms (+70 ms,
  chunks 29/35), classical 75 ms (+30 ms, chunks 11/18); silent drop 801 ms;
  README and docs measured values were updated to match.
- Follow-up step 7 demo recording: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/demo.sh --no-open` — exit **0**; doctor 9/9 PASS, matrix 5/5
  fixture matches, HTML written, baseline saved, diff `no changes (5
  scenario(s) unchanged)`. `docs/media/demo.mp4` is 58.03 s (shortened from
  96 s on 2026-12-30 with ASD-STE100-style on-screen wording), 1920x1080,
  30 fps, H.264 with silent AAC audio (`ffmpeg` max/mean volume -91.0 dB),
  4,806,961 bytes, SHA-256
  `adc841d243e9b2e6ba2e887b0e787e0f9f986f4ba4315d6a2d8ac6b1f793ae49`; frames
  were rendered and checked at each section.
- Follow-up step 7 full verify: `PYTHON=/opt/homebrew/bin/python3.12
  ./scripts/verify.sh` — exit **0**; **160 unit tests** OK in 70.462 s
  (134 existing + 26 gate, no skips), doctor OK, two-hop matrix 5/5, policy
  check PASS, `reports/run.html` generated, baseline diff 0 changes, pinned
  interop image built, interop matrix 32/32, middlebox matrix 25/25, chain
  matrix 6/6, chain policy check PASS, **49 integration tests** OK in
  281.471 s, teardown clean, no published ports, gate record appended **4
  entries** (seq 5–8), gate verify PASS at `2026-12-30T15:54:39Z`.
- Follow-up step 7 gate ledger: 8 entries (seq 1–8); latest recorded
  `2026-12-30T15:53:22Z`, head
  `f6344822f201923f9307166897d06a5f8d9986bc1bc9c780d39ab27906801930`;
  entries 5–8 cover two-hop (5 files), interop (32), middlebox (25), chains
  (6). Refreshed middlebox timings: pass hybrid 44 ms / 3834 bytes,
  classical 45 ms / 1571 bytes; fragment hybrid 116 ms (+72 ms), classical
  76 ms (+31 ms); silent drop 801 ms; README/docs/findings updated.
- Step 7 docs and recording: `docs/findings.md` and `docs/portfolio.md`
  summarize committed measured evidence only; `docs/media/demo.mp4` is a
  produced silent walkthrough from actual demo output (not an unedited
  screen capture), with no speech, secrets, keys or user paths.

- Portfolio follow-up: `.github/workflows/pages.yml` publishes
  `reports/run.html` to GitHub Pages as <https://morusso15.github.io/post-quantum-tls-lab/>;
  GitHub Pages was enabled with workflow build type on 2026-12-30. Added the
  real nginx 1.30.9 proxy layer: `Dockerfile.proxy` (nginx source SHA-256
  pinned, built with OpenSSL 3.5.6), `scripts/nginx-proxy-entrypoint.sh`,
  `compose.proxy.yaml`, `fixtures/proxy.json`, `pqcutover/proxy.py`, the
  `proxy` CLI command, 18 unit tests and 4 live tests. The client response
  parser now accepts standard `Server` and `Date` headers from real proxies.
  `reports/proxy.json` has **5/5** fixture matches; the cutover gate now
  covers five report sets. Full verify exited **0**: **178 unit tests** OK,
  **53 integration tests** OK in 301.223 s, gate record appended **5
  entries** (seq 14–18 at `2026-12-30T22:20:49Z`), gate verify PASS at
  `2026-12-30T22:22:06Z` with 18 entries and head
  `8f0873258109dbaabcd539539fb1d76f0b81b396cc17c8a896bc4d086d44615d`.
  README pinned gate command uses `--now 2026-12-30T22:22:06Z` and passes.
  Targeted proxy tests: 18 unit OK; 4 live OK in 11.804 s.
- Portfolio page follow-up (2026-12-30): added `pqcutover/portfolio.py`, the
  `portfolio` CLI and 8 unit tests in `tests/unit/test_portfolio.py`;
  generated `reports/index.html` as a self-contained portfolio summary of
  all five report sets, the nginx proxy path, verdict policy and gate
  state; regenerated `reports/run.html`. Both pages use a light editorial
  layout with system fonts, inline CSS only, dark-mode support and no
  scripts or external assets; the report also lost the `TLS TLSv1.3` label
  and `case(s)` wording. Updated `.github/workflows/pages.yml` to publish
  `index.html` and `run.html`, added portfolio generation to `verify.sh`,
  and synced README/docs/REVIEW with CI run `52853363798` (full five-layer
  suite on GitHub-hosted Linux amd64, commit `f4d279c`, completed
  2026-12-30T22:47:27Z: 178 unit tests OK, doctor OK, matrices 5/5, 32/32,
  25/25, 6/6 and 5/5, 53 live tests OK in 493.769 s, clean teardown, gate
  record seq 19–23, gate verify PASS in the script and in the separate
  offline step) and with Pages run `52853363726` (completed success). Also
  corrected the middlebox classical record range in docs to 197-247 bytes.
- Local portfolio page checks: `python3.12 -m pqcutover portfolio --output
  reports/index.html` — exit **0**, gate PASS; `python3.12 -m pqcutover html
  --report reports/run.json --output reports/run.html` — exit **0**.
  Focused unit tests: 25 OK (8 portfolio + 17 showcase). Full unit suite:
  186 tests OK. Pinned README gate verify (`--now 2026-12-30T22:22:06Z`) —
  exit **0**, PASS. Both pages were viewed in the local Chromium preview in
  light mode (portfolio also in dark mode); links were not clicked. No live
  containers or lab code changed; full live verify is left to CI on push.

## Remaining issues and limits

- Local live runs remain on arm64. CI run `52853363798` passed the full
  five-layer suite on GitHub-hosted Linux amd64 (`ubuntu-latest`, x64) on
  2026-12-30: full verify, 178 unit tests, 53 live tests and gate verify.
  Pages workflow run `52853363726` also passed. The portfolio page adds 7
  unit tests (186 total, passing locally) and changes docs/HTML only; CI
  runs the full suite on each push.
- Scope is key exchange only; no PQ signature or certificate-authentication
  claims are made.
- `hybrid-unobserved` is intentionally `UNKNOWN`; no hybrid result is inferred
  for the suppressed hop.
- Pinned OpenSSL 3.5.6 reports classical group name `x25519`; JSONL keeps raw
  names and reports normalize recognized names to `X25519` /
  `X25519MLKEM768`.
- Container image contains synthetic fixture private keys by design for
  self-contained runs; they must never be treated as secrets or reused.
- The repository is public on GitHub
  (`morusso15/post-quantum-tls-lab`, branch `main`, public since 2026-12-30).
  The license is MIT (`LICENSE`). GitHub Pages publishes `reports/index.html`
  (portfolio summary) as the site root and `reports/run.html` (two-hop detail)
  as `/run.html` through `.github/workflows/pages.yml` (snapshots of the
  committed pages; refreshed on each push to `main`).
- The generated HTML report and portfolio summary are covered by unit tests
  (escaping, no scripts/external assets, generator match, gate-failing
  evidence rejection) and were viewed in the local Chromium preview in light
  mode (portfolio page also in dark mode). Links were not clicked.
- Session resumption tests are opt-in only; 0-RTT early data and resumption
  across a server restart are not tested. The two-request resumption probe is
  classified per request from raw events; the aggregate single-request report
  is `ERROR` (`mismatched_request_id`), which is fail-closed.
- Server group preference was measured only on pinned OpenSSL 3.5.6; other
  stacks or versions may select differently.
- The cross-library interop matrix covers direct one-hop probes only; the
  two-hop client-edge-backend fixture, the multi-hop chain fixture and the
  nginx proxy fixture remain OpenSSL 3.5.6-only. Matrix cases use one allowed
  group per side (Go ignores `CurvePreferences` order), and cross-stack
  resumption/0-RTT are not tested. BoringSSL is pinned to a commit source
  archive; the amd64 pins are exercised by CI run `52853363798` on
  GitHub-hosted Linux amd64.
- The nginx proxy layer uses pinned nginx 1.30.9 built with OpenSSL 3.5.6 as
  both edge and backend; the client is the existing C fixture. Hop A is
  observed by the client and nginx edge access log; hop B is observed only by
  the nginx backend access log because nginx does not expose the upstream
  group in `$ssl_*` variables. Evidence comes from `$ssl_curve` in access log
  lines, evaluated by the common parser/classifier, not a custom in-process
  socket event like the C fixtures. Each hop uses one configured group, TLS
  1.3 only, no session tickets, fixed `POST /probe` endpoint and synthetic
  certificates; other proxy products, workloads and cross-stack proxy hops
  are not tested. Disabling the backend log gives missing hop B evidence and
  `UNKNOWN`.
- The middlebox tests use a synthetic userspace TCP stream relay on loopback;
  they do not inject real IP fragments, packet loss, `netem`, firewall/NAT
  rules, or MTU discovery, and TLS record size is not IP packet size.
  Middlebox limits are calibrated to the pinned stacks/fixtures; other stacks
  or versions will produce different ClientHello sizes. Timing is
  point-in-time within one container, includes the tiny HTTP probe and
  TLS/TCP close behavior, and is not a benchmark. 0-RTT and multi-hop chains
  are not covered by the middlebox matrix.
- Multi-hop chains use synthetic `pqcutover-chain-node 1` on pinned OpenSSL
  3.5.6 with fixed `three-hop` and `four-hop` topology shapes; arbitrary
  graphs and cross-stack chain hops are not supported. Each hop uses fresh
  TLS 1.3 without resumption/0-RTT or client certificates and the fixed HTTP
  probe. One-sided hop evidence is `partial` and classifies as `UNKNOWN`,
  never `VERIFIED_HYBRID` or `NOT_READY`; chain timing is not measured or
  claimed as a performance result.
- The runner bounds each live Compose client at 25 s; one step-4 verification
  attempt hit that timeout on `hybrid-hybrid` under host load while the same
  scenario normally completes in ~12 s (dominated by Compose teardown). A
  failed matrix run also overwrites `reports/run.json`, which the committed
  baseline unit test then detects until the matrix is rerun successfully.
- The cutover gate is an offline verifier over the fixed five report sets
  (two-hop, interop, middlebox, chains and nginx proxy), recorded as 18 chain
  entries in `reports/evidence-chain.json` (head
  `8f0873258109dbaabcd539539fb1d76f0b81b396cc17c8a896bc4d086d44615d`): the hash chain is
  unkeyed (tamper-evident, not tamper-proof; trust anchor is committed Git
  history or out-of-band `--expect-head`), freshness uses the host UTC clock
  and expires old evidence by design, and the verifier hashes raw JSONL and
  checks report/fixture semantics but does not re-run containers, re-open
  sockets or reclassify every raw event.
- The demo recording `docs/media/demo.mp4` is a silent 58 s produced
  walkthrough built from actual 2026-12-30 demo output excerpts, not a raw
  screen capture or narrated video; it shows synthetic lab data only.
  Findings and portfolio values match the committed reports at that date;
  re-running matrices refreshes timings and the gate ledger.
- Follow-up showcase step 6 (cutover gate) is complete at `44aa3d7`; step 7
  (findings note, portfolio write-up and demo recording) is complete at
  `2b979c3`. Portfolio follow-ups after step 7: repository made public at
  `7e5e24b`; GitHub Pages report hosting and the nginx 1.30.9 proxy layer at
  `f4d279c`; the portfolio summary page, HTML restyle and CI doc sync in the
  following commit. The repository is public on GitHub
  (`morusso15/post-quantum-tls-lab`, branch `main`).
