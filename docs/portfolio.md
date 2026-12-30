# Post-Quantum TLS Lab — portfolio write-up

**A local, self-contained lab that measures whether a TLS 1.3 cutover really
uses hybrid post-quantum key exchange (`X25519MLKEM768`) on every hop of a
real request.**

Built with C17 and OpenSSL 3.5.6 fixtures, real nginx 1.30.9 proxy roles,
Python 3.12 standard library orchestration, and Docker Compose. All traffic stays on local synthetic
fixtures. No cloud, API keys, public targets, published ports or paid
services. Verified locally on native arm64 with Linux arm64 containers. CI
run `52853363798` also passed the five-layer suite on GitHub-hosted Linux
amd64 on 2026-12-30. The live portfolio summary is at
<https://morusso15.github.io/post-quantum-tls-lab/>; the detailed two-hop
report is at <https://morusso15.github.io/post-quantum-tls-lab/run.html>.

## The problem

A public TLS edge can show a green padlock and negotiate a hybrid group with
the browser while the private hop from that edge to the backend still uses
classical `X25519`. Configuration files and advertised group lists do not
prove what was selected. A cutover decision needs evidence from the actual
request sockets on every required hop.

## What I built

- **Strict C17 TLS 1.3 fixtures:** client, edge, backend, multi-hop chain
  nodes and a synthetic middlebox relay. Every connection uses strict CA and
  hostname verification, TLS 1.3 only, a fresh connection per request and no
  session tickets. The negotiated group is read from the request socket
  after the handshake (`SSL_get_negotiated_group` / `SSL_group_to_name`),
  then tied to a UUID request and echoed body. No value is copied from
  scenario configuration.
- **Fail-closed evidence pipeline:** structured JSONL events, a sanitizer
  that drops non-schema fields, and a classifier with four results:
  `VERIFIED_HYBRID`, `NOT_READY`, `UNKNOWN`, `ERROR`. Missing, partial,
  duplicate, contradictory or malformed evidence never becomes
  `VERIFIED_HYBRID`.
- **Isolated Compose matrices:** each case runs in a fresh project with an
  internal network, read-only non-root containers (UID 10001), capabilities
  dropped, no host mounts and no published ports; teardown is verified after
  every run.
- **Seven evidence layers:**
  1. Five-case two-hop matrix with negative controls.
  2. Downgrade and opt-in TLS 1.3 session-resumption tests.
  3. 32-case cross-library interop matrix across OpenSSL 3.5.6, Go 1.27.5,
     rustls 0.23.49 (aws-lc-rs 1.20.0) and BoringSSL `f24cd3c`.
  4. 25-case middlebox and packet-size matrix with byte and timing cost
     measurements.
  5. Five-case real nginx 1.30.9 proxy matrix: the client fixture goes through
     nginx as TLS edge and nginx as TLS backend, with `$ssl_curve` in the
     per-request access log, strict upstream verification and TLS 1.3 only.
  6. Six-case three-hop and four-hop chain matrix with per-hop evidence.
  7. Cutover gate: an append-only SHA-256 hash chain over all five reports
     and their JSONL evidence, with freshness, runtime-pin and policy checks
     that run offline.
- **Recruiter-friendly workflow:** one-command verification and demo, a
  generated self-contained portfolio summary (`reports/index.html`) and
  two-hop HTML report (`reports/run.html`), normalized baseline save/diff,
  Markdown and JSON reports, a portfolio write-up, a findings note and a
  silent demo video. The editorial layout uses only inline CSS and system
  fonts, with no scripts or external assets.

## Measured results

Measured on 2026-12-30 on native arm64 (Linux arm64 containers, pinned
versions above). CI run `52853363798` passed the full five-layer suite on
GitHub-hosted Linux amd64 on 2026-12-30, including the nginx proxy layer and
five-report gate. Raw evidence is committed under `reports/`.

| Check | Measured result |
|---|---|
| Two-hop matrix | **5/5** fixture matches; only `hybrid-hybrid` is `VERIFIED_HYBRID`; mixed paths are `NOT_READY`; missing hop is `UNKNOWN` |
| Cross-library interop | **32/32** matches; 16/16 hybrid pairs `X25519MLKEM768`, 16/16 classical pairs `X25519`, both sides agree |
| Middlebox and packet size | **25/25** matches; hybrid ClientHello records 1,381-1,431 bytes vs 197-247 bytes classical; a 1200-byte limit blocks hybrid for all four stacks while classical passes |
| Fragmentation cost | 64-byte/1 ms chunks keep groups; median relay duration +72 ms hybrid (44 -> 116 ms) and +31 ms classical (45 -> 76 ms) |
| nginx proxy path | **5/5** matches with nginx 1.30.9 edge and backend built on OpenSSL 3.5.6; only both-hybrid is `VERIFIED_HYBRID`; missing backend log evidence is `UNKNOWN` |
| Multi-hop chains | **6/6** matches; one classical middle hop gives `NOT_READY`; missing middle hop gives `UNKNOWN` |
| Cutover gate | 5-report SHA-256 hash chain recorded and verified offline; stale, tampered, missing or policy/runtime-mismatched evidence fails closed |
| Test suite | 178 unit tests and 53 live tests passed in the full verify; 8 portfolio unit tests added (186 total, passing locally) |

Key engineering findings:

- Migrating only the public edge is not enough: hop A can be hybrid while hop
  B stays classical, and the policy correctly returns `NOT_READY`.
- Hybrid adds about 1.2 KB to the ClientHello, so paths that limit or drop
  records around 1200-1400 bytes can break hybrid while classical passes.
- A single classical hop breaks a multi-hop path; missing evidence must stay
  `UNKNOWN`.
- Independent stacks agree on `X25519MLKEM768` with TLS 1.3, so the lab
  result is not an OpenSSL-only artifact.

## Engineering decisions

- **Real sockets, not simulation:** the result comes from the actual `SSL`
  object used for the request. Fixtures deliberately include wrong-CA,
  wrong-hostname, no-common-group, duplicate/missing-ID, unexpected-group
  and transport-failure cases to prove the classifier fails closed.
- **Pinned and local:** OpenSSL 3.5.6, nginx 1.30.9, Go 1.27.5, Rust 1.94.0,
  rustls 0.23.49, aws-lc-rs 1.20.0 and BoringSSL `f24cd3c` are pinned and
  checked at build and runtime. No secrets, no external services, no system
  changes.
- **Defense in depth for evidence:** JSONL parser and sanitizer, schema and
  fixture validation, two-sided observation matching, a separate policy
  checker, then a hash-chained cutover gate with freshness and runtime/pin
  validation.
- **Honest limits:** the gate uses an unkeyed hash chain, so it is
  tamper-evident, not tamper-proof; trust anchors are the committed Git
  history and optional `--expect-head`. The gate verifies report semantics
  and raw evidence digests offline; it does not re-run containers or sockets.
  See `docs/limitations.md`.

## What this demonstrates

Protocol-level C17 systems work with OpenSSL group APIs; strict certificate
and hostname validation; evidence-driven classification; cross-implementation
test harnesses (OpenSSL, Go, Rust/rustls, BoringSSL); container isolation and
teardown discipline; fail-closed design; reproducibility, CI configuration
and clear technical writing.

## Repository tour

- `src/`, `interop/` — pinned TLS fixtures and cross-stack peers.
- `Dockerfile.proxy`, `compose.proxy.yaml` — real nginx 1.30.9 edge and
  backend fixture.
- `pqcutover/` — CLI, runner, event/report/policy modules, interop,
  middlebox, nginx proxy, chain and gate.
- `tests/unit/`, `tests/integration/` — pure tests and live sockets.
- `reports/` — measured JSON/Markdown/HTML and sanitized JSONL evidence,
  covered by `reports/evidence-chain.json`.
- `docs/findings.md` — measured findings and non-claims.
- `docs/architecture.md`, `docs/verification.md`, `docs/limitations.md`,
  `docs/references.md` — design, verification and limits.
- `docs/media/demo.mp4` — silent 58-second demo walkthrough built from actual
  local demo output, with ASD-STE100-style on-screen wording.

## Run it locally

Requires Python 3.11+ and Docker with Compose. Use `python3.12` if your
default `python3` is older.

```sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/verify.sh
PYTHON=/opt/homebrew/bin/python3.12 ./scripts/demo.sh --no-open
python3.12 -m pqcutover proxy --output reports/proxy.json
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --max-age-hours 24
```

See `docs/verification.md` for the full command list and evidence, and
`docs/findings.md` for the findings note. This is a local research lab, not a
production scanner or a compliance certification. The license is MIT
(`LICENSE`). The repository is
[`morusso15/post-quantum-tls-lab`](https://github.com/morusso15/post-quantum-tls-lab)
on GitHub.
