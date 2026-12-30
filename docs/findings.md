# Findings note: does a TLS edge really use hybrid key exchange?

Date: 2026-12-30. Platform: macOS arm64 host, Linux arm64 containers
(`linux/aarch64`), Docker 29.10.1, Docker Compose v5.8.1, Python 3.12.14.

This note summarizes local lab measurements on synthetic fixtures. Nothing
was scanned, deployed or tested against public infrastructure. Raw evidence
is in `reports/`; the five report sets are covered by the hash chain in
`reports/evidence-chain.json`.

## Short version

1. A green public TLS edge proves only the first hop (`client -> edge`). The
   upstream hop (`edge -> backend`) can stay classical. In the five-case
   two-hop matrix, `hybrid-classical` and `classical-hybrid` stay `NOT_READY`;
   only `hybrid-hybrid` is `VERIFIED_HYBRID` (5/5 fixture matches).
2. Missing evidence is `UNKNOWN`, never inferred as hybrid
   (`hybrid-unobserved`).
3. Four pinned TLS stacks agree: 16/16 ordered hybrid pairs negotiated
   `X25519MLKEM768` with TLS 1.3, and 16/16 classical pairs negotiated
   `X25519` (32/32 fixture matches).
4. Hybrid ClientHello records are about 1.4 KB (1,381-1,431 bytes) versus
   197-247 bytes classical. A 1200-byte limit rejected hybrid for all four
   client stacks while classical still passed (25/25 fixture matches).
5. In three-hop and four-hop chains, one classical hop makes the whole path
   `NOT_READY`; missing middle-hop evidence stays `UNKNOWN` (6/6 fixture
   matches).
6. A real nginx 1.30.9 edge and nginx 1.30.9 backend, both built with OpenSSL
   3.5.6, match all five proxy cases: only both-hybrid is `VERIFIED_HYBRID`;
   mixed or classical hops are `NOT_READY`; missing backend log evidence is
   `UNKNOWN` (5/5 fixture matches).
7. The cutover gate records SHA-256 digests of all five reports and their
   JSONL evidence in an append-only hash chain. It fails closed on missing,
   stale, tampered or policy/runtime-mismatched evidence.

## 1. Two-hop matrix: the edge is not the path

Measured on pinned OpenSSL 3.5.6 with the C17 fixtures. Each session is
TLS 1.3 with strict CA and hostname checks, a fresh connection per request
and no session tickets. The group is read from the request socket with
`SSL_get_negotiated_group` / `SSL_group_to_name`.

| Scenario | Hop A (client-edge) | Hop B (edge-backend) | Result | Match |
|---|---|---|---|---|
| classical-classical | X25519 | X25519 | NOT_READY | True |
| hybrid-classical | X25519MLKEM768 | X25519 | NOT_READY | True |
| classical-hybrid | X25519 | X25519MLKEM768 | NOT_READY | True |
| hybrid-hybrid | X25519MLKEM768 | X25519MLKEM768 | VERIFIED_HYBRID | True |
| hybrid-unobserved | X25519MLKEM768 | missing | UNKNOWN | True |

Migration lesson: migrating only the public edge flips hop A but leaves hop
B classical. That is still `NOT_READY`. A full cutover needs measured hybrid
negotiation on every required hop of the actual request path.

Negative and downgrade evidence (live tests and unit tests):

- Wrong CA, hostname mismatch, no common groups, missing/duplicate/mismatched
  request ID, ID/body mismatch, contradictory side observations, unexpected
  group (`P-256`), unexpected TLS version (`TLSv1.2`), absent backend
  response, edge upstream CA failure and transport failure all fail closed.
  None is reported as `VERIFIED_HYBRID`.
- A hybrid-capable client against a classical-only edge (or backend) selects
  `X25519` and reports `NOT_READY`. A hybrid-required edge still selects
  `X25519MLKEM768` when the client offers both groups.
- Pinned OpenSSL 3.5.6 server group list order (`X25519:X25519MLKEM768`) did
  not force classical when the client offered hybrid first. The policy uses
  the measured selected group, not configuration order.
- Opt-in TLS 1.3 session resumption keeps the measured group: resumed hybrid
  requests stay `VERIFIED_HYBRID` with `session_reused: true`; resumed
  classical requests stay `NOT_READY`. When servers issue no tickets, the
  fallback full handshake is rejected as `session_not_reused` and the report
  is `ERROR`.

Evidence: `reports/run.json`, `reports/run.md`, `reports/run.html`,
`reports/evidence/*.jsonl` (5 files); tests in
`tests/unit/test_events.py`, `tests/unit/test_report.py`,
`tests/integration/test_live.py` and `tests/integration/test_security.py`.

## 2. Cross-stack interop

Pinned stacks: OpenSSL 3.5.6, Go 1.27.5 (`crypto/tls`), rustls 0.23.49 with
aws-lc-rs 1.20.0 and rustls-pemfile 2.2.0, and BoringSSL commit
`f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`.

- **32/32** fixture matches: 16 ordered pairs in hybrid mode negotiated
  `X25519MLKEM768` with TLS 1.3 (`VERIFIED_HYBRID`), and 16 ordered pairs in
  classical mode negotiated `X25519` with TLS 1.3 (`NOT_READY`).
- Both client and server observations agree on the group, TLS version,
  request ID and stack. Wrong CA, hostname mismatch and no common groups fail
  closed for every client stack. A hybrid offer to a classical-only server
  downgrades to `X25519` and `NOT_READY`; a hybrid-required server still
  selects hybrid when the client allows both groups.

Evidence: `reports/interop.json`, `reports/interop.md`,
`reports/interop-evidence/*.jsonl` (32 files); tests in
`tests/unit/test_interop.py` and `tests/integration/test_interop.py`.

## 3. Middlebox and packet-size findings

ClientHello size measured on each pinned stack (handshake message bytes /
first TLS record bytes):

| Client stack | Hybrid | Classical |
|---|---|---|
| OpenSSL 3.5.6 | 1402 / 1407 | 226 / 231 |
| Go 1.27.5 | 1426 / 1431 | 242 / 247 |
| rustls 0.23.49 | 1399 / 1404 | 215 / 220 |
| BoringSSL `f24cd3c` | 1376 / 1381 | 192 / 197 |

Hybrid first TLS records are 1,381-1,431 bytes; classical records are
197-247 bytes.

Observed behavior through the synthetic loopback relay (25/25 fixture
matches):

- **1200-byte limit:** hybrid failed closed for all four client stacks
  (`ERROR`, `reject_oversize`, zero bytes forwarded, no peer observations),
  while classical passed for every stack (`NOT_READY`). The limit is below
  every hybrid record and above every classical record.
- **2048-byte limit (positive control):** hybrid passed for all four stacks
  (`VERIFIED_HYBRID`).
- **128-byte limit (negative control):** classical failed closed too.
- **Silent drop of an oversized hybrid record:** waited 801 ms, then failed
  closed.
- **Truncation after 64 bytes:** 64 bytes forwarded, then failed closed.
- **64-byte chunks with 1 ms delay (five repeats, OpenSSL to OpenSSL):**
  negotiated groups did not change. Median relay duration: pass hybrid 44 ms
  (3834 bytes) versus fragment hybrid 116 ms (+72 ms; median first server
  byte 25 ms, chunks 29/35); pass classical 45 ms (1571 bytes) versus
  fragment classical 76 ms (+31 ms; chunks 11/18).

Interpretation: hybrid key exchange adds about 1.2 KB to the ClientHello. A
path that blocks or fragments records around 1200-1400 bytes can break
hybrid while classical still works, so packet-size behavior needs its own
check.

Limits: the middlebox is a userspace TCP stream relay on loopback, not IP
fragmentation, `netem`, packet loss, firewall/NAT rules or MTU discovery.
TLS record size is not IP packet size. Timings are point-in-time lab
measurements that include the tiny HTTP probe and TLS/TCP close, not
benchmarks.

Evidence: `reports/middlebox.json`, `reports/middlebox.md`,
`reports/middlebox-evidence/*.jsonl` (25 files); tests in
`tests/unit/test_middlebox.py` and `tests/integration/test_middlebox.py`.

## 4. Multi-hop chains

All hops are pinned OpenSSL 3.5.6 (`pqcutover-chain-node 1`); each hop needs
observations from both endpoints. Six fixture matches:

| Scenario | Hop A | Hop B | Hop C | Hop D | Result |
|---|---|---|---|---|---|
| chain3-hybrid | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | - | VERIFIED_HYBRID |
| chain3-classical-first | X25519 | X25519MLKEM768 | X25519MLKEM768 | - | NOT_READY |
| chain3-classical-middle | X25519MLKEM768 | X25519 | X25519MLKEM768 | - | NOT_READY |
| chain3-unobserved-middle | X25519MLKEM768 | missing | X25519MLKEM768 | - | UNKNOWN |
| chain4-hybrid | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | VERIFIED_HYBRID |
| chain4-classical-middle | X25519MLKEM768 | X25519MLKEM768 | X25519 | X25519MLKEM768 | NOT_READY |

A single classical hop makes the whole path `NOT_READY`. When both sides of
the middle hop are suppressed, the case stays `UNKNOWN` with
`hop_b_observation_missing`; it is never treated as hybrid or classical.
`check --require-hybrid` passes only complete all-hybrid chains.

Evidence: `reports/chains.json`, `reports/chains.md`,
`reports/chain-evidence/*.jsonl` (6 files); tests in
`tests/unit/test_chain.py` and `tests/integration/test_chain.py`.

## 5. Real nginx TLS proxy path

The nginx layer uses pinned nginx 1.30.9 built with OpenSSL 3.5.6 as both the
TLS edge and the TLS backend. The existing C client fixture connects to the
nginx edge; nginx terminates hop A, verifies the backend certificate and
hostname on hop B, and forwards the fixed request. Both nginx roles use TLS
1.3 only, a single configured group, no session tickets and `$ssl_curve` in
the per-request access log. Hop A is observed from the client and the nginx
edge log; hop B is observed from the nginx backend log.

| Scenario | Hop A (client-nginx edge) | Hop B (nginx edge-nginx backend) | Result | Match |
|---|---|---|---|---|
| proxy-hybrid-hybrid | X25519MLKEM768 | X25519MLKEM768 | VERIFIED_HYBRID | True |
| proxy-hybrid-classical | X25519MLKEM768 | X25519 | NOT_READY | True |
| proxy-classical-hybrid | X25519 | X25519MLKEM768 | NOT_READY | True |
| proxy-classical-classical | X25519 | X25519 | NOT_READY | True |
| proxy-hybrid-unobserved | X25519MLKEM768 | missing (backend log off) | UNKNOWN | True |

All five cases match (`reports/proxy.json`). The observed groups come from
nginx `$ssl_curve` values for the actual request, not from configuration.
When the backend access log is disabled, the request still succeeds but hop B
is missing and the result stays `UNKNOWN`. Runtime: `nginx/1.30.9`, built with
OpenSSL 3.5.6, platform `linux/aarch64`.

Limits: both hops use nginx and OpenSSL 3.5.6 (the client is the C fixture);
hops use one configured group per side; hop B is observed only by the backend
access log because nginx does not report the upstream group in `$ssl_*`
variables; the fixture uses the fixed lab endpoint, not a general web
workload. Evidence: `reports/proxy.json`, `reports/proxy.md`,
`reports/proxy-evidence/*.jsonl` (5 files); tests in
`tests/unit/test_proxy.py` and `tests/integration/test_proxy.py`.

## 6. Cutover gate

The gate records each of the five report sets (two-hop 5 cases, interop 32,
middlebox 25, chains 6, nginx proxy 5) and its JSONL evidence directory in
`reports/evidence-chain.json`:

- Each entry links to the previous entry hash (genesis is 64 zero hex
  digits) and hashes canonical JSON of the entry fields.
- `gate verify` checks chain links and entry hashes, requires the latest
  entry to match the current report and evidence digests, checks freshness
  (default 24 h, future skew over 300 s rejected), checks pinned runtimes and
  platforms, and re-checks fixture/policy semantics instead of trusting
  boolean fields.
- Missing, stale, future, tampered, policy-failing or runtime-mismatched
  evidence blocks the gate (exit 1); invalid input or options exit 2.

The committed ledger has 18 entries (seq 1-18; latest recorded at
`2026-12-30T22:20:49Z`) with head
`8f0873258109dbaabcd539539fb1d76f0b81b396cc17c8a896bc4d086d44615d`, and
`gate verify` passes at `2026-12-30T22:22:06Z`. Entries 14-18 cover the five
report sets: two-hop (5 evidence files), interop (32), middlebox (25), chains
(6) and nginx proxy (5). Measured behavior: fresh five-report records and
verifies passed; a check 25 hours later failed with stale evidence for every
report; edited reports, edited or removed evidence, edited chain entries,
broken back-links, missing reports/evidence, symlinked evidence and
policy/runtime mismatches after re-record were all rejected. Gate policy also
rejects a proxy report whose hop A lacks the nginx edge log or whose hop B
lacks the nginx backend log.

Trust model: the chain is unkeyed and tamper-evident, not tamper-proof.
Anyone who can rewrite the whole ledger can recompute it. The trust anchor
is the committed Git history plus the optional `--expect-head` pin. No
signing keys, certificates or secrets are used by the gate.

Evidence: `reports/evidence-chain.json`; implementation in
`pqcutover/gate.py`; tests in `tests/unit/test_gate.py`.

## 7. What this does not show

- Scope is negotiated key exchange only. The lab makes no claims about
  post-quantum signatures, certificate authentication, data retention,
  regulatory readiness, whole-network coverage or resistance to a quantum
  computer.
- All certificates, keys and services are synthetic lab fixtures. Do not
  reuse the fixture keys.
- Only the pinned versions and fixtures above were measured. Other stacks,
  versions or middleboxes may behave differently. Local verification was on
  native arm64; CI run `52853363798` passed the full five-layer suite on
  Linux amd64 on 2026-12-30, including the nginx proxy layer and the
  five-report gate.
- The nginx proxy layer uses nginx 1.30.9 with OpenSSL 3.5.6 for both hops
  and the C client fixture. Hop B is observed only from the nginx backend
  access log, not from an in-process upstream socket event; the fixed lab
  endpoint and one configured group per side are used.
- The middlebox is a synthetic userspace relay, not real network impairment,
  and its timings are not a benchmark.
- The offline gate verifier hashes raw JSONL evidence and checks report
  fields and fixture semantics, but it does not re-run containers, re-open
  TLS sockets or reclassify every raw event.

## 8. Reproduce

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/demo.sh --no-open
python3.12 -m pqcutover proxy --output reports/proxy.json
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24
python3.12 -m pqcutover portfolio --output reports/index.html
```

See `docs/verification.md` for the full evidence inventory and test list,
`docs/limitations.md` for limits, and `docs/portfolio.md` for the portfolio
write-up.
