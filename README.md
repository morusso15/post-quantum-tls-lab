# Post-Quantum TLS Lab

[![ci](https://github.com/morusso15/post-quantum-tls-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/morusso15/post-quantum-tls-lab/actions/workflows/ci.yml)

**Claim:** A secure public TLS edge does not prove that every TLS link uses
hybrid post-quantum key exchange. This lab reads the key-exchange method from
the real TLS sockets on each hop. A hop is one TLS link. All fixtures are
local and synthetic.

```
 client  --TLS 1.3 hop A-->  edge  --TLS 1.3 hop B-->  backend
   \________ observe A _______/  \____ observe B _______/
```

**Scope:** key exchange only. The lab makes no claims about post-quantum
signatures, certificate authentication, compliance or production scanning.

**Links:** [findings](docs/findings.md) · [live portfolio summary](https://morusso15.github.io/post-quantum-tls-lab/) ·
[live two-hop report](https://morusso15.github.io/post-quantum-tls-lab/run.html) ·
[portfolio page source](reports/index.html) · [portfolio write-up](docs/portfolio.md) ·
[demo video](docs/media/demo.mp4) · [limits](docs/limitations.md)

**Key numbers (measured, 2026-12-30):**

| Check | Result |
|---|---|
| Two-hop matrix | **5/5** match. `VERIFIED_HYBRID` needs both hops hybrid. |
| Cross-library interop | **32/32** match across OpenSSL, Go, rustls and BoringSSL. |
| Middlebox size limit | **25/25** match. Hybrid ClientHello records are 1,381-1,431 bytes; classical are 197-247 bytes. A 1200-byte limit blocks hybrid for all four libraries; classical passes. |
| nginx proxy path | **5/5** match. A client fixture goes through nginx 1.30.9 as edge and nginx 1.30.9 as backend. Only both-hybrid is `VERIFIED_HYBRID`. |
| Chains | **6/6** match. |
| Cutover gate | **PASS** over five report sets: two-hop, interop, middlebox, nginx proxy and chains. |

## What I built

- **C17 TLS 1.3 fixtures:** client, edge, backend and chain nodes on OpenSSL
  3.5.6. Each role checks certificates and hostnames. Each request uses a fresh
  connection. The lab reads the group from the request socket.
- **Interop peers:** pinned OpenSSL, Go 1.27.5, rustls 0.23.49 and BoringSSL.
- **Real nginx proxy layer:** pinned nginx 1.30.9 built against OpenSSL 3.5.6
  is both the TLS edge and the TLS backend. The nginx access log records the
  negotiated group with `$ssl_curve`. The edge verifies the backend
  certificate and hostname.
- **Synthetic middlebox:** a C relay that limits, drops, fragments or truncates
  TLS records. It measures record sizes and time cost.
- **Seven evidence layers:** two-hop matrix (5 cases), downgrade and
  session-resumption tests, interop matrix (32 cases), middlebox matrix (25
  cases), nginx proxy matrix (5 cases), chain matrix (6 cases), and a cutover
  gate. The gate hashes the five reports and their JSONL evidence in a
  SHA-256 chain. It checks freshness, pinned runtimes and policy offline.
- **Fail-closed policy:** `VERIFIED_HYBRID`, `NOT_READY`, `UNKNOWN`, `ERROR`.
  Missing, stale or tampered evidence never becomes `VERIFIED_HYBRID`.
- **Isolation:** each case runs in a fresh Compose project. Containers are
  read-only, non-root and have no capabilities, host mounts or published ports.

## Review in 5 minutes (no Docker)

You need Python 3.11+ and this checkout. No container and no network are needed.

```sh
python3.12 -m unittest discover -s tests/unit -q
python3.12 -m pqcutover gate verify --chain reports/evidence-chain.json --now 2026-12-30T22:22:06Z --max-age-hours 24
```

The first command runs 186 pure unit tests. The second checks the committed
reports and JSONL evidence against the hash chain, pinned runtimes and policy
at the ledger time. The gate rejects old evidence by design, so this command
pins `--now`. A live run records new evidence. The generated
`reports/index.html` is a portfolio summary of all five report sets, and
`reports/run.html` is the detailed two-hop report.

## Run the live lab (needs Docker)

You need Python 3.11+ and Docker with Compose.

```sh
python3.12 -m pqcutover doctor
python3.12 -m pqcutover matrix --output reports/run.json
python3.12 -m pqcutover check --report reports/run.json --scenario hybrid-hybrid --require-hybrid
python3.12 -m pqcutover proxy --output reports/proxy.json
```

For the full check, run `PYTHON=python3.12 ./scripts/verify.sh`. It builds the
images, runs 186 unit tests and 53 live tests, runs all matrices, checks
teardown, verifies the gate and regenerates the portfolio summary. For the
demo, run `./scripts/demo.sh --no-open`. It writes a self-contained HTML
report and compares the run with the committed baseline.

## Repository tour

- `src/`, `interop/`: C17 fixtures and the Go, rustls and BoringSSL peers.
- `Dockerfile.proxy`, `compose.proxy.yaml`, `scripts/nginx-proxy-entrypoint.sh`:
  the pinned nginx 1.30.9 proxy edge and backend fixtures.
- `pqcutover/`: CLI, runner, policy, reports, HTML/portfolio, interop,
  middlebox, nginx proxy, chain and gate modules.
- `reports/`: measured JSON, Markdown, HTML (`reports/index.html` portfolio
  summary and `reports/run.html` two-hop report) and JSONL evidence, plus
  `reports/evidence-chain.json`.
- `docs/`: [architecture](docs/architecture.md),
  [verification](docs/verification.md), [findings](docs/findings.md),
  [portfolio](docs/portfolio.md), [limitations](docs/limitations.md).
- `REVIEW.md`, `PROGRESS.md`: evidence summary and task journal.

## Platform status

Local runs used Linux arm64 containers on Apple Silicon, including the
nginx 1.30.9 proxy layer and the five-report gate. CI run `52853363798`
passed the full five-layer suite on GitHub-hosted Linux amd64
(`ubuntu-latest`) on 2026-12-30: full verify, 178 unit tests, 53 live tests
and gate PASS. Pages run `52853363726` deployed the site successfully. The
portfolio summary adds 8 unit tests (186 total, passing locally); CI runs
the full suite on each push. The lab uses pinned versions only and is not a
production scanner or compliance certificate.

License: MIT (`LICENSE`). Repository:
[morusso15/post-quantum-tls-lab](https://github.com/morusso15/post-quantum-tls-lab).
