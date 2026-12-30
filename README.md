# Post-Quantum TLS Lab

**Claim:** A green public TLS edge does not prove that private upstream traffic
uses a hybrid post-quantum key exchange. This local lab measures the **actual
negotiated key-exchange group** on each hop of a real request:

```
 client  --TLS 1.3 hop A-->  edge  --TLS 1.3 hop B-->  backend
   \________ observe A _______/  \____ observe B _______/
```

It runs entirely on local synthetic fixtures with pinned OpenSSL 3.5.6,
optional pinned Go/rustls/BoringSSL interop peers, and Python stdlib. No cloud,
no API keys, no published ports, no public targets.

**Key numbers (measured, native arm64, 2026-12-30):**

| Check | Measured result |
|---|---|
| Two-hop matrix | **5/5** match. Only both hops hybrid is `VERIFIED_HYBRID`. Mixed paths are `NOT_READY`; missing evidence is `UNKNOWN`. |
| Cross-library interop | **32/32** match. OpenSSL, Go, rustls and BoringSSL agree on the selected group in all 16 hybrid and 16 classical pairs. |
| Middlebox and size limit | **25/25** match. Hybrid ClientHello records are 1,381-1,431 bytes; classical are 192-247 bytes. A 1200-byte limit blocks hybrid for all four libraries; classical passes. |
| Chains and gate | **6/6** match. One classical hop makes a chain `NOT_READY`. The offline gate verifies the hash-chained evidence: **PASS**. |

**Links:** [findings note](docs/findings.md) · [measured HTML report](reports/run.html) · [portfolio write-up](docs/portfolio.md) · [limitations](docs/limitations.md)

**Scope:** negotiated key exchange only. No claims about PQ signatures,
certificate authentication, compliance, or production scanning.

## Review in 5 minutes (no Docker)

You need only Python 3.11+ and this checkout. No container and no network are
needed.

```sh
python3.12 -m unittest discover -s tests/unit -q
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --now 2026-12-30T15:53:22Z --max-age-hours 24
```

The first command runs the pure unit tests, including a check of the committed
evidence chain. The second command checks the committed reports and JSONL
evidence against the hash chain, pinned runtimes and policy at the time the
ledger was recorded. The gate rejects old evidence by design, so this command
pins `--now` to the last ledger time. A live run records fresh evidence.

For the live lab with Docker, see [Quick start](#quick-start-3-commands).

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

## Cross-library interop matrix

Hybrid negotiation is only useful if independent TLS stacks agree on the
selected group. The interop matrix runs direct one-hop TLS 1.3 requests between
pinned client and server stacks and reads the negotiated group from both ends:

```sh
python3.12 -m pqcutover interop --output reports/interop.json
```

Pinned stacks (verified at runtime against each peer's `--version` output):

- OpenSSL 3.5.6 (existing C peer)
- Go 1.27.5 (`crypto/tls`)
- rustls 0.23.49 with `aws-lc-rs` 1.20.0
- BoringSSL commit `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`

Every ordered pair (16) runs twice: hybrid-only (`X25519MLKEM768`, expected
`VERIFIED_HYBRID`) and classical-only (`X25519`, expected `NOT_READY`). Each
case uses a fresh container on container loopback (`--network none`,
read-only, non-root, capabilities dropped), strict CA and hostname
verification, TLS 1.3 only, no session tickets, and a fresh connection. A new
image holds the extra peers and builds on `pqcutover:local`:

```sh
docker build -t pqcutover-interop:local -f Dockerfile.interop .
```

Measured result on 2026-12-29 (native arm64): all **32/32** cases matched
expectations: 16/16 ordered pairs negotiated `X25519MLKEM768` with TLS 1.3 in
hybrid mode, and 16/16 negotiated `X25519` in classical mode. Both sides
reported the same group and request ID. The table is in `reports/interop.md`,
the JSON in `reports/interop.json`, and raw JSONL events in
`reports/interop-evidence/`.

This matrix is a separate one-hop probe set. The original two-hop
client-edge-backend fixture stays OpenSSL-only; the interop matrix proves the
negotiated group across stacks, not edge forwarding in every stack. Live
tests in `tests/integration/test_interop.py` also cover wrong CA and hostname
mismatch for every client stack, no common groups, a hybrid offer downgraded
to a classical-only server (`NOT_READY`), and a hybrid-required server when
the client allows both groups.

## Middlebox and packet-size tests

Hybrid key exchange makes the TLS ClientHello much larger than a classical
ClientHello. A middlebox, firewall, or small-MTU path that limits or drops
oversized ClientHello records can fail hybrid while classical still works.
The middlebox matrix sends the same fixed TLS 1.3 probe through a synthetic
TCP relay in a fresh container:

```sh
python3.12 -m pqcutover middlebox --output reports/middlebox.json
```

The relay (`src/middlebox.c`, `scripts/middlebox-pair.sh`) runs between pinned
client and server stacks on loopback with the same isolation as the interop
cases: `--network none`, read-only root filesystem, UID 10001, capabilities
dropped, no host mounts, no published ports. It parses only the first TLS
record and ClientHello header, then applies one deterministic condition:

- pass (no impairment)
- `limit-reject` or `limit-drop` at 1200 bytes: close or silently hold
  oversized ClientHello records
- positive control at 2048 bytes, and negative control at 128 bytes
- fragment with 64-byte chunks and 1 ms delay between chunks
- drop-after 64 bytes (truncated ClientHello)

For each case it records the measured ClientHello message and first TLS
record sizes, forwarded bytes in each direction, chunk counts, and monotonic
timings (relay duration, ClientHello receive time, time to first server
byte). Both peers still report the actual negotiated group. Blocked cases
must be `ERROR` with missing observations, never `VERIFIED_HYBRID`.

Measured result (refreshed 2026-12-30; native arm64, pinned OpenSSL 3.5.6,
Go 1.27.5, rustls 0.23.49 with aws-lc-rs 1.20.0, BoringSSL `f24cd3c`):
**25/25** cases matched. The packet-size survey measured hybrid ClientHello
records at **1,381-1,431 bytes** and classical ClientHello records at
**197-247 bytes** across all four client stacks. At a 1200-byte limit, hybrid
failed closed (`ERROR`, `reject_oversize`, zero bytes forwarded) for all four
stacks while classical passed (`NOT_READY`); at 2048 bytes hybrid passed, and
at 128 bytes classical also failed. Fragmented 64-byte/1 ms hybrid traffic
still negotiated `X25519MLKEM768` with a measured median relay duration of
116 ms versus 44 ms for pass (+72 ms; median first server byte 25 ms, chunks
29/35); classical fragment duration was 76 ms versus 45 ms (+31 ms; chunks
11/18). Silent drop of an oversized hybrid ClientHello cost 801 ms before
failure; truncating the ClientHello after 64 bytes also failed closed. Full tables are in
`reports/middlebox.md`, JSON in `reports/middlebox.json`, and sanitized JSONL
events in `reports/middlebox-evidence/`.

Limits: this is a synthetic TCP stream relay on loopback, not real IP
fragmentation, packet loss, `netem`, or an MTU discovery test. TLS record size
is not IP packet size. Timings are point-in-time lab measurements that include
the tiny HTTP probe and TLS/TCP close, not benchmarks.

## Multi-hop chain tests

Real traffic can cross more than two TLS hops. The chain fixture runs a
configurable three-hop topology (`client -> edge -> gateway1 -> backend`) and
four-hop topology (`client -> edge -> gateway1 -> gateway2 -> backend`) with
pinned OpenSSL 3.5.6 and `pqcutover-chain-node 1`:

```sh
python3.12 -m pqcutover chain --output reports/chains.json
```

`src/chain_node.c` implements `client`, `relay` and `backend` roles. Each relay
terminates inbound TLS, opens a fresh outbound TLS connection to the next
node, verifies the outbound certificate and hostname, checks the fixed HTTP
probe and echoed body, and emits one sanitized event per side of each hop
(`schema: pqcutover.chain.event.v1`). Each case runs in a fresh Compose
project on an internal network with read-only filesystems, UID 10001, all
capabilities dropped, no host mounts and no published ports. Synthetic
certificate SANs include `gateway1` and `gateway2`.

Measured result on 2026-12-29 (native arm64, OpenSSL 3.5.6,
`pqcutover-chain-node 1`, Linux/aarch64): **6/6** cases matched:

- `chain3-hybrid`: all 3 hops `X25519MLKEM768`, `VERIFIED_HYBRID`.
- `chain3-classical-first`: hop A `X25519`, hops B/C hybrid, `NOT_READY`.
- `chain3-classical-middle`: hops A/C hybrid, middle hop B `X25519`,
  `NOT_READY`.
- `chain3-unobserved-middle`: middle hop B evidence suppressed on both sides,
  `UNKNOWN` with `hop_b_observation_missing` (never verified).
- `chain4-hybrid`: all 4 hops `X25519MLKEM768`, `VERIFIED_HYBRID`.
- `chain4-classical-middle`: hop C `X25519`, hops A/B/D hybrid, `NOT_READY`.

Every hop is reported with both endpoint observations in `reports/chains.md`,
`reports/chains.json` and `reports/chain-evidence/*.jsonl` (6 files). A hop
needs both sides to be treated as observed; partial or missing evidence is
`UNKNOWN`. The existing `check --require-hybrid` command works on the chain
matrix and fails for the classical-middle and unobserved-middle cases. Limits:
the chain nodes are OpenSSL-only synthetic fixtures, the topology names are
fixed to the 3-hop and 4-hop shapes, and the chain does not test client
certificates, 0-RTT or cross-stack chain hops.

## Cutover gate: hash-chained evidence and freshness

A fresh report is still not a cutover decision by itself. The gate records
SHA-256 digests of all four evidence reports and their raw JSONL evidence
directories in an append-only hash chain, then verifies the chain, hashes,
freshness, pinned runtimes, fixture expectations and policy **offline**:

```sh
python3.12 -m pqcutover gate record --chain reports/evidence-chain.json
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24
```

`gate record` appends four entries in fixed order (`two-hop`, `interop`,
`middlebox`, `chains`) to `reports/evidence-chain.json` (the default). Each
entry carries the report path, kind, run ID and `generated_at`, the SHA-256 of
the raw report bytes, the evidence directory's file count and digest
(sorted file name + SHA-256 of each JSONL file), the previous entry hash and
its own hash over canonical JSON. The first entry links to 64 zero hex digits.
`gate verify` checks the sequence, back-links and entry hashes; requires the
latest entry for each report to match the current report and evidence digests;
rejects stale evidence (`generated_at`, every case `observed_at`, and the
latest chain `recorded_at` must be no older than `--max-age-hours`, default 24)
or timestamps more than 300 seconds in the future; checks pinned runtime
versions/image digest/Linux platform; and checks every fixture expectation,
observed group and `fixture_match`. It exits `0` on pass, `1` when blocked
(stale, tampered, missing, hash mismatch or policy failure), and `2` on invalid
input/options. It uses no Docker, network, keys or secrets. `--expect-head`
pins a known 64-hex chain head; `--root` verifies a copied evidence bundle;
`--now` sets a fixed UTC time for deterministic checks.

Measured result on 2026-12-30 (native arm64): full `scripts/verify.sh` exit
**0** — **160 unit tests** OK (including **26 gate tests**), **49 integration
tests** OK, gate record appended **4 entries** (seq 5–8; the ledger now has 8
entries, 5/32/25/6 evidence files each), and `gate verify: PASS` with head
`f6344822f201923f9307166897d06a5f8d9986bc1bc9c780d39ab27906801930`. The
committed ledger is `reports/evidence-chain.json`; a stale-evidence check
(`--now` 25 h later) exits `1`.

The gate covers the fixed four local reports only. An unkeyed hash chain is
tamper-evident, not tamper-proof: an attacker who can rewrite the whole ledger
can recompute it, so the trust anchor is the committed Git history or an
out-of-band `--expect-head`. CI runs `verify.sh` (which records and verifies)
and then repeats the offline `gate verify` step. Stale or old evidence is
rejected by design; re-run the matrices and record fresh evidence before a
cutover.

## Findings note, portfolio write-up and demo recording

- [`docs/findings.md`](docs/findings.md) — measured findings and non-claims
  from the two-hop, interop, middlebox, chain and gate evidence.
- [`docs/portfolio.md`](docs/portfolio.md) — portfolio write-up of the
  problem, build, results and engineering choices.
- [`docs/media/demo.mp4`](docs/media/demo.mp4) — silent 58-second demo
  walkthrough built from actual local `./scripts/demo.sh --no-open` output,
  with ASD-STE100-style on-screen wording (recorded 2026-12-30; 1920x1080,
  H.264, no speech).

## Repository layout

- `src/` — C17 TLS fixture binaries and synthetic middlebox relay (`client`, `edge`, `backend`, `chain_node`, OpenSSL interop peer, `middlebox`, shared TLS code)
- `interop/` — pinned Go, rustls and BoringSSL interop peers
- `pqcutover/` — Python orchestration, validation, policy, reporting, HTML, baseline, interop, middlebox, multi-hop chain matrix and cutover gate
- `fixtures/scenarios.json` — expected groups and results for the two-hop scenarios
- `fixtures/interop.json` — stacks, groups and expected results for the interop matrix
- `fixtures/middlebox.json` — packet-size limits, fragmentation and failure cases
- `fixtures/chains.json` — three-hop and four-hop chain topologies and cases
- `baselines/lab-baseline.json` — committed normalized behavior baseline
- `reports/evidence-chain.json` — committed append-only hash chain over the four evidence reports and their JSONL evidence directories
- `tests/unit`, `tests/integration` — pure classification/gate tests and live matrix, negative, security, interop, middlebox and chain tests
- `compose.yaml`, `compose.chain.yaml`, `Dockerfile`, `Dockerfile.interop` — isolated fixture topologies and images (the interop image includes the synthetic middlebox)
- `scripts/demo.sh` — one-command local demo
- `scripts/verify.sh` — full build, unit, doctor, matrices, live tests, teardown checks and cutover gate
- `docs/` — architecture/decision record, verification, limitations, references, findings note, portfolio write-up and `media/demo.mp4` demo recording
- `reports/` — measured JSON, Markdown, HTML and sanitized JSONL evidence (`reports/demo/` is ignored)
- `REVIEW.md`, `PROGRESS.md` — evidence summary and per-task journal

## Platform status

Linux arm64 containers on Apple Silicon were verified locally, including the
interop image, its 32-case matrix, the 25-case middlebox and packet-size
matrix, and the 6-case multi-hop chain matrix. CI is configured for Linux
amd64 on GitHub Actions (with amd64 pins for Go, Rust and BoringSSL), but was
not run locally, so amd64 is not claimed as verified here. See
`docs/limitations.md`.

License: MIT (`LICENSE`). Repository: [morusso15/post-quantum-tls-lab](https://github.com/morusso15/post-quantum-tls-lab).
