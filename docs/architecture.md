# Architecture and decision record

## Problem

A public-facing TLS edge can negotiate a post-quantum hybrid key exchange while
its private connection to the upstream backend still uses a classical group.
Configuration screens and public scans cannot prove what the private hop does.
This lab measures the negotiated key-exchange group on the actual request
sockets for both hops.

```
 client container          edge container           backend container
 +---------------+  hop A  +---------------+  hop B  +---------------+
 | /usr/local/   |-------->| /usr/local/   |-------->| /usr/local/   |
 | bin/client    |  TLS1.3 | bin/edge      |  TLS1.3 | bin/backend   |
 +---------------+         +---------------+         +---------------+
   observe hop A             observe hop A             observe hop B
   (SSL object)              observe hop B             (SSL object)
```

All three services run from one image on an internal Compose network.
No ports are published and no host volumes are mounted.

## Components

- `src/tls_common.{h,c}`: OpenSSL context setup (TLS 1.3 only, explicit group
  list, strict peer/hostname verification; tickets and session cache off by
  default, with opt-in helpers for resumption tests), group observation with
  `SSL_get_negotiated_group` + `SSL_group_to_name`, UUID helpers, bounded
  HTTP request/response parser, JSONL event writer.
- `src/client.c`: generates or uses the request ID, opens a fresh TLS
  connection to the edge, sends `POST /probe` with the ID and a fixed 44-byte
  body, validates status and echoed body, then emits its hop A observation.
  In opt-in resumption test mode it makes two sequential fresh connections,
  reuses the saved TLS 1.3 session on the second, and fails closed if the
  second handshake does not resume.
- `src/edge.c`: terminates hop A, rejects malformed requests with 400, opens a
  fresh upstream TLS connection for each request, forwards the same ID and
  body, validates the backend response, returns it to the client, and emits
  hop A and hop B observations. Resumption tickets and upstream session reuse
  are opt-in test flags; default remains a fresh full handshake.
- `src/backend.c`: terminates hop B, validates the request, echoes the body,
  and emits its hop B observation. It can intentionally suppress observation
  for the `hybrid-unobserved` scenario. Session tickets are opt-in for tests.
- `pqcutover/`: Python 3.11+ stdlib orchestration (`doctor`, `run`, `matrix`,
  `check`), JSONL event parsing, schema validation, policy classification and
  report rendering.
- `Dockerfile`: multi-stage build of OpenSSL 3.5.6 from source with SHA-256
  verification, C binaries built with `-Wall -Wextra -Werror`, synthetic
  certificates generated in the build stage, non-root runtime.
- `compose.yaml`: backend, edge and one-shot client service on an internal
  network with read-only filesystems, dropped capabilities and no ports.

## Evidence flow

1. Python runner generates one UUID request ID, starts `backend` and `edge`
   in a fresh Compose project and waits for health.
2. The client sends that ID and `PQPROBE <id>` to the edge.
3. Each process captures group and TLS version immediately after its own
   handshake succeeds, on the same `SSL` object used for the request. No
   separate probe connection is made.
4. Events are JSON lines on stdout with `schema: pqcutover.event.v1`:
   `hop_observation`, `transport_error`, or `edge_reject`. Events carry the
   request ID and an observation ID, never keys or request payloads. When the
   opt-in resumption test mode is active, an observation also carries
   `session_reused` (boolean) from `SSL_session_reused` on the actual socket.
5. The runner collects client stdout and `docker compose logs` for edge and
   backend, writes sanitized events to `reports/evidence/<scenario>.jsonl`,
   classifies policy, checks observed groups against the fixture expectation,
   and tears the project down in a `finally` block.

## Policy classification

- `VERIFIED_HYBRID`: both hops have at least one valid observation, both sides
  agree where both are present, all observations are TLS 1.3 with group
  `X25519MLKEM768`.
- `NOT_READY`: both hops observed, at least one is classical `X25519`.
- `UNKNOWN`: transport completed but at least one hop has no observation.
  Missing evidence is never converted to classical or hybrid.
- `ERROR`: transport failure, edge rejection, mismatched or duplicate request
  IDs or observations, duplicate observation IDs, unknown group, unexpected
  TLS version, contradictory sides, contradictory `session_reused` flags,
  or runner failures.
- `fixture_match` compares the observed groups and result with
  `fixtures/scenarios.json`. Fixture values are never copied into observed
  fields.

## PQ-01 threat model and decisions

Assets: integrity of measurements and evidence, isolation of the host, and
avoidance of accidental trust in test data. This is a synthetic research lab,
not a scanner or production service.

Trust boundaries and threats considered:

- **Public network exposure**: mitigated by no published ports, an internal
  Compose network, and no connections to external targets. Only the image
  build downloads the pinned OpenSSL tarball over HTTPS.
- **Host compromise via container**: containers run as UID 10001, read-only
  root filesystem, all capabilities dropped, `no-new-privileges`, no
  privileged mode, no host networking, no host mounts, no Docker socket.
- **Real key material or secrets**: none used. Certificates are synthetic and
  generated inside the image build stage. Host-side generation via
  `scripts/generate-fixture-certs.sh` writes to ignored `fixtures/certs/`.
- **False green from configuration**: group is read from the actual `SSL`
  object after handshake. Fixture configuration is used only for comparison.
- **Verification bypass**: the client always sets `SSL_VERIFY_PEER` and a
  hostname check. Certificate verification is never disabled.
- **Connection reuse**: by default tickets are disabled, session cache is
  disabled, and every request uses fresh TCP and TLS connections. The optional
  resumption test mode is the only path that enables tickets and session
  reuse; it still verifies certificates and hostnames, reads the actual
  negotiated group on the resumed socket, and fails closed if resumption does
  not happen when required.
- **Unbounded input**: fixed header/body limits, strict header allowlist,
  duplicate header rejection, bounded timeouts, tiny fixed endpoint and body.

Decisions:

- Pin OpenSSL **3.5.6** (source SHA-256
  `deae7c80cba99c4b4f940ecadb3c3338b13cb77418409238e57d7f31f2a3b736`).
- C17 for the three minimal binaries, Python 3.11+ stdlib for orchestration.
- MIT license proposed; publication is reserved for Mo.
- Pinned OpenSSL returns `x25519` for the classical group name; JSONL keeps
  raw API values and the report normalizes recognized names to `X25519` and
  `X25519MLKEM768` for classification and display.

## Downgrade and resumption tests

`tests/integration/test_security.py` runs seven live cases:

- Downgrade on hop A: client offers `X25519MLKEM768:X25519`, edge supports
  only `X25519`; the measured selected group is `X25519`, policy `NOT_READY`.
- Downgrade on hop B: edge offers both upstream, backend supports only
  `X25519`; the measured selected group is `X25519`, policy `NOT_READY`.
- Upgrade enforcement: client lists `X25519` first but also offers hybrid,
  edge requires hybrid; the measured hop A group is `X25519MLKEM768`.
- Preference-order probe: client offers hybrid first, edge lists classical
  first; pinned OpenSSL 3.5.6 selected `X25519MLKEM768`, so server list order
  did not override the hybrid offer. This is a measured behavior of the pinned
  version, not a general claim about all TLS stacks.
- Resumption positive: with opt-in tickets and session reuse on both hops,
  two fresh connections negotiate hybrid; request 1 is a full handshake and
  request 2 has `session_reused: true` on both hops. Each request classifies as
  `VERIFIED_HYBRID` when built separately from its own events.
- Resumption does not hide classical: the same resumption probe with classical
  groups reused the session on request 2, and each request classifies as
  `NOT_READY` with `X25519`.
- Silent fallback detection: client requests resumption but servers issue no
  tickets; the second handshake is a full handshake, client emits
  `transport_error` stage `resumption` reason `session_not_reused`, exits
  nonzero, and the report is `ERROR`.

The normal runner still builds one report per request ID, so the two-request
resumption probe fails aggregate classification with `mismatched_request_id`;
its tests split the sanitized events by request ID and classify each request
separately. 0-RTT early data and resumption across a server restart are not
tested.

## Cross-library interop matrix

Hybrid key exchange is only useful if separate TLS implementations agree on
it. The interop matrix runs direct one-hop TLS 1.3 requests between pinned
client and server stacks, each in a fresh container on container loopback
(`--network none`, read-only root filesystem, UID 10001, all capabilities
dropped, no host mounts, no published ports). It is separate from the
original two-hop OpenSSL fixture.

Pinned stacks and build inputs:

- OpenSSL 3.5.6 (`src/interop_openssl.c`, built in the base image): existing
  tarball pin and SHA-256; uses `SSL_get_negotiated_group` +
  `SSL_group_to_name`.
- Go 1.27.5 (`interop/go`): official linux-amd64 and linux-arm64 tarballs
  verified by SHA-256; stdlib `crypto/tls` only; reads
  `ConnectionState().CurveID`.
- rustls 0.23.49 with `aws_lc_rs` (`interop/rustls`): Rust 1.94.0 toolchain
  installed via a SHA-256-pinned rustup-init, `Cargo.lock` pins rustls
  0.23.49, rustls-pemfile 2.2.0 and aws-lc-rs 1.20.0; build uses
  `--locked --offline` after fetch; reads
  `negotiated_key_exchange_group()`.
- BoringSSL commit `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`
  (`interop/boringssl`): source archive verified by SHA-256; CMake/Ninja
  release static libraries; reads `SSL_get_group_id` + `SSL_get_group_name`.

Each peer is one-shot (`client` or `server`) and implements the same contract:
TLS 1.3 only, strict CA and hostname verification on the client, no session
tickets, a fresh connection, the fixed `POST /probe` request with a UUID
request ID and `PQPROBE <id>` body, and a strict echoed response. Both sides
emit `schema: pqcutover.interop.event.v1` JSONL events with `side`, `stack`,
`request_id`, `observation_id`, actual `tls_version` and `group`,
`observed_at`, or `transport_error` with `stage`/`reason`.

`scripts/interop-pair.sh` (inside the image) starts the server peer, waits for
its listener in `/proc/net/tcp` without opening a probe connection, runs the
client peer, and emits both peers' JSONL lines on stdout. The Python runner
starts one fresh container per case with `--network none` and strict flags,
sanitizes events to schema fields only, writes
`reports/interop-evidence/<scenario>.jsonl`, and classifies both-side evidence:

- `VERIFIED_HYBRID`: both sides observed, same request ID, TLS 1.3, agreeing
  group `X25519MLKEM768`, exit code 0, no transport errors.
- `NOT_READY`: the same with agreeing `X25519`.
- `UNKNOWN`: transport completed but a side is missing evidence.
- `ERROR`: handshake/transport errors, nonzero exit, missing/malformed/
  duplicate/mismatched evidence, wrong stack or request ID, contradictory
  sides, unknown group, unexpected TLS version, or runner failure. Missing or
  bad evidence never becomes verified.

The fixture `fixtures/interop.json` defines the four stacks and the two modes:
hybrid-only (`X25519MLKEM768`, expected `VERIFIED_HYBRID`) and classical-only
(`X25519`, expected `NOT_READY`). The matrix runs every ordered pair (16) in
both modes (32 cases). Runtime metadata captures each peer's `--version`
output; the runner fails closed unless OpenSSL 3.5.6, Go 1.27.5, rustls
0.23.49 with aws-lc-rs 1.20.0, and the pinned BoringSSL commit are all
reported.

## Middlebox and packet-size tests

Hybrid key exchange makes the first client TLS flight much larger. The
middlebox tests measure that size difference and show what happens when a
synthetic middlebox limits, fragments, drops, or truncates the ClientHello.
They use the same pinned stacks and isolated container pattern as interop:
one fresh `--network none` container per case, read-only root filesystem, UID
10001, all capabilities dropped, no host mounts, no published ports.

`src/middlebox.c` is a standalone C17 loopback TCP relay built into the base
image (`-Wall -Wextra -Werror`) and is exposed through
`/usr/local/bin/middlebox` and `scripts/middlebox-pair.sh` in the interop
image. It never logs payload bytes, keys, or certificate contents. For each
connection it:

1. Reads the first client TLS record header and payload (bounded at 16384
   bytes of record payload) and parses the handshake header to record the
   actual ClientHello message size and first-record size.
2. Applies one deterministic condition from `PQ_MB_MODE`:
   - `pass`: forward unchanged.
   - `limit-reject`: if the first record is larger than `PQ_MB_LIMIT_BYTES`,
     close both sides without forwarding and emit `reject_oversize`.
   - `limit-drop`: if oversized, hold both sides open for
     `PQ_MB_DROP_WAIT_MS` (the client and server time out/fail), then close
     and emit `drop_oversize`.
   - `fragment`: forward in chunks of `PQ_MB_CHUNK_BYTES` with
     `PQ_MB_CHUNK_DELAY_MS` between chunks in each direction.
   - `drop-after`: forward at most `PQ_MB_DROP_AFTER_CLIENT_BYTES` of the first
     record, then close and emit `drop_after_bytes`.
3. Relays until both directions close, counting forwarded bytes and chunks per
   direction and monotonic timings (relay duration, ClientHello receive time,
   first server byte time), then emits one sanitized JSONL event with schema
   `pqcutover.middlebox.event.v1`.

The middlebox script starts the pinned server on an internal backend port,
starts the relay on the front port (waiting for listener readiness through
`/proc/net/tcp`, with no probe connection), runs the pinned client against the
relay, and emits all peer and relay events on stdout. `pqcutover/middlebox.py`
sanitizes events to schema fields only, checks the relay event against the
configured condition and the measured ClientHello/record sizes, and combines
it with the existing two-sided peer classifier (`build_interop_report`).
Blocked cases must show peer `ERROR`, missing observations, zero forwarded
bytes, and the expected relay action; if the relay event is missing or
inconsistent, the sample fails closed as `ERROR`. Successful cases require
both peers to observe the same expected group on TLS 1.3 and the relay to
report `forwarded`.

`fixtures/middlebox.json` defines 25 cases: a cross-stack ClientHello size
survey (4 client stacks x hybrid/classical through the OpenSSL server, with
five repeats for the OpenSSL pass baselines), a 1200-byte limit survey across
all four client stacks in both modes, a 2048-byte high-limit positive control,
64-byte/1 ms fragmentation for hybrid and classical (five repeats each), and
failure controls (128-byte limit on classical, silent drop of oversized
hybrid, and 64-byte truncated hybrid ClientHello). `middlebox` CLI writes
`reports/middlebox.json`, `reports/middlebox.md`, and sanitized per-case JSONL
under `reports/middlebox-evidence/`.

Measurement limits: the relay is a userspace TCP stream proxy on container
loopback, not raw IP packet capture, IP fragmentation, `netem`, or a real
firewall/NAT/MTU discovery test. `client_hello_record_bytes` is the first TLS
record size, not IP packet size. Timing is point-in-time and includes the
fixed HTTP probe and connection close; it is used only for same-run cost
comparisons, not as a network benchmark.

## Multi-hop chains

Real traffic can cross more than the original client-edge-backend path. The
chain fixture adds two selectable topologies, both using pinned OpenSSL 3.5.6:

- `three-hop`: `client -> edge -> gateway1 -> backend`, hops A (client-edge),
  B (edge-gateway1), C (gateway1-backend).
- `four-hop`: `client -> edge -> gateway1 -> gateway2 -> backend`, hops A, B,
  C (gateway1-gateway2), D (gateway2-backend).

`src/chain_node.c` is one C17 binary (`pqcutover-chain-node 1`) built with
`-Wall -Wextra -Werror` into `pqcutover:local`. It has three roles:

- `client`: opens one fresh TLS 1.3 connection to the entry node, verifies the
  certificate and hostname, sends the fixed HTTP probe, checks status 200 and
  the echoed body, then emits its observation of the first hop.
- `relay`: terminates inbound TLS, reads and validates the fixed request,
  emits its observation of the inbound hop unless suppressed, opens one fresh
  outbound TLS 1.3 connection to the next node, verifies certificate and
  hostname, emits its observation of the outbound hop unless suppressed,
  forwards the same request ID and body, validates the echoed response, and
  returns it upstream. Default contexts keep TLS 1.3 only, tickets and session
  cache off, and a full handshake per hop. No payload, key or certificate is
  logged.
- `backend`: terminates the final hop, validates the request, emits its final
  hop observation, and echoes the body.

`compose.chain.yaml` defines services `backend`, `gateway1`, `gateway2`,
`edge` and a one-shot `client` on an internal `chainnet` network. The runner
starts only the services needed for the selected topology (omitting `gateway2`
for a three-hop chain), with the same restrictions as the original fixture:
read-only root filesystem, UID 10001, all capabilities dropped,
`no-new-privileges`, no privileged mode, no host networking, no mounts, and no
published ports. Each case runs in a fresh `pqcutover-chain-` Compose project
and is removed with `down --remove-orphans --volumes` in a `finally` block.
Synthetic fixture certificate SANs include `gateway1` and `gateway2` so strict
hostname verification works on every internal hop.

Each endpoint emits JSONL with `schema: pqcutover.chain.event.v1`:
`chain_hop_observation` events carry `hop`, `side` (the observing node),
`from`, `to`, `request_id`, a unique `observation_id`, actual `tls_version`
and `group`; `chain_transport_error` events carry `hop`, `side`, `from`,
`to`, `request_id` when known, `stage` and `reason`. `pqcutover/chain.py`
parses only this schema, sanitizes events to schema fields, writes
`reports/chain-evidence/<case>.jsonl`, and classifies from measured evidence:

- `VERIFIED_HYBRID`: every configured hop has both endpoint observations, both
  sides agree on TLS 1.3 and `X25519MLKEM768`, transport is ok and the client
  exited 0.
- `NOT_READY`: the same complete evidence, with at least one hop observed as
  classical `X25519` (for example a classical middle hop).
- `UNKNOWN`: transport completed but a hop is missing both observations, or
  only one endpoint was observed (partial evidence). Missing evidence is never
  inferred from configuration.
- `ERROR`: transport error, nonzero client exit, runner/teardown failure,
  malformed, duplicate, mismatched or contradictory events, wrong hop
  endpoints or sides, unknown group, unexpected TLS version, or unexpected
  hops.

`fixtures/chains.json` fixes the two topology shapes and defines six cases:
`chain3-hybrid` (`VERIFIED_HYBRID`), `chain3-classical-first`,
`chain3-classical-middle`, `chain3-unobserved-middle` (`UNKNOWN`, both sides
of hop B suppressed), `chain4-hybrid` (`VERIFIED_HYBRID`) and
`chain4-classical-middle` (`NOT_READY`). The runner checks observed groups
against every hop expectation as well as the overall result. The existing
`check --require-hybrid` policy command works on the chain matrix because each
case has the same `hops`, `policy_result`, `fixture_match` and
`transport_status` fields. The matrix writes `reports/chains.json`,
`reports/chains.md` and sanitized JSONL under `reports/chain-evidence/`.

Limits: chain nodes are synthetic OpenSSL-only fixtures on fixed 3-hop and
4-hop topology names; they do not test cross-stack chains, client certificates,
0-RTT or session resumption across hops. They use the fixed HTTP probe, not a
general proxy, and make no latency or performance claims.

## Real nginx TLS proxy layer

A second two-hop fixture replaces both the synthetic TLS edge and the
synthetic TLS backend with one real TLS proxy: nginx 1.30.9 built from a
SHA-256-pinned source archive against the same pinned OpenSSL 3.5.6. The
existing C client fixture connects to the nginx edge; the edge forwards the
fixed `POST /probe` request over a fresh verified TLS 1.3 connection to the
nginx backend. Both nginx roles run in fresh Compose projects on an internal
network with read-only root filesystems, a small `/tmp` tmpfs, UID 10001, all
capabilities dropped, `no-new-privileges` and no published ports.

`Dockerfile.proxy` builds nginx with `--with-http_ssl_module` against
`/opt/openssl` and installs the entrypoint script
`scripts/nginx-proxy-entrypoint.sh`. The entrypoint renders the nginx config
from environment variables for the `edge` or `backend` role. Both roles use
TLS 1.3 only, a single configured group (`ssl_ecdh_curve`), no session tickets
and no session cache. The edge uses `proxy_ssl_protocols TLSv1.3`,
`proxy_ssl_conf_command Groups ...`, `proxy_ssl_verify on` with the synthetic
CA and `proxy_ssl_name backend`, and `proxy_ssl_session_reuse off` for a fresh
handshake per request. The backend validates `POST /probe` and returns the
fixed echoed body.

nginx does not expose upstream TLS group state in `$ssl_*` variables, so the
layer records hop A on both sides and hop B on the backend side:

- nginx logs one `PQPROXY` JSON line per request with `role`, the
  `X-Request-ID` header, `$ssl_protocol`, `$ssl_curve` and `$status`. For the
  edge log line, `$ssl_curve` is the group selected on the inbound client-edge
  socket (hop A); for the backend log line, it is the group selected on the
  inbound edge-backend socket (hop B).
- `pqcutover/proxy.py` sanitizes those log lines into the common
  `pqcutover.event.v1` hop observation schema, assigns an observation ID, and
  combines them with the C client's own hop A event. It validates the
  observation with the same fail-closed report classifier.
- `fixtures/proxy.json` defines five cases (`proxy-hybrid-hybrid`,
  `proxy-hybrid-classical`, `proxy-classical-hybrid`,
  `proxy-classical-classical`, `proxy-hybrid-unobserved`). The last case
  disables the backend access log so hop B has no observation and stays
  `UNKNOWN` while the request still succeeds.
- `compose.proxy.yaml` uses only the synthetic fixtures; `compose` isolation
  and teardown are checked in `scripts/verify.sh` and integration tests.

The nginx proxy matrix writes `reports/proxy.json`, `reports/proxy.md` and
sanitized JSONL under `reports/proxy-evidence/`. It is part of the fixed
evidence set verified by the cutover gate. Limits: both hops use nginx and
OpenSSL 3.5.6 only (the client is the C fixture), the fixed lab endpoint is
not a general web workload, hop B is observed only from the backend access
log, and the access log is the evidence source rather than a custom
per-socket event from the nginx process itself. A missing or malformed proxy
log line fails closed as missing/error evidence.

## Cutover gate evidence chain

`pqcutover/gate.py` turns the measured evidence into a fail-closed cutover
gate. It is pure local code: no Docker, network, keys or secrets. The fixed
report set is `reports/run.json` (two-hop, 5 cases), `reports/interop.json`
(32), `reports/middlebox.json` (25), `reports/chains.json` (6) and
`reports/proxy.json` (nginx proxy, 5), each with its JSONL evidence directory
(`reports/evidence`, `reports/interop-evidence`,
`reports/middlebox-evidence`, `reports/chain-evidence`,
`reports/proxy-evidence`).

`python -m pqcutover gate record` reads the current reports and evidence and
appends five entries to `reports/evidence-chain.json` (configurable with
`--chain`). The ledger has schema kind `pqcutover.evidence.chain.v1`,
`schema_version: 1`, `hash_algorithm: "sha256"`, a 64-zero genesis hash and an
`entries` list. Each entry has a contiguous `seq`, `recorded_at`, the report
set/path/kind/run ID/generation time, `report_sha256` over the raw report
bytes, the evidence directory path/file count/`evidence_sha256`, the previous
entry hash, and `entry_hash` = SHA-256 of canonical JSON (`sort_keys=True`,
compact separators, ASCII) of the entry without `entry_hash`. The evidence
digest hashes each sorted JSONL file's name, NUL, SHA-256 of its bytes and a
newline. Opening an existing chain validates every link and hash before
appending; a malformed chain or malformed/missing report or evidence input is
rejected instead of repaired.

`python -m pqcutover gate verify` is the offline verifier:

1. Load and validate the whole chain (schema, contiguous sequence, prior-hash
   links, entry hashes, fixed report path/kind mapping).
2. Inspect each current report and evidence directory (no symlinks, non-empty
   JSONL, strict UTC timestamps, fixed case count, matching case runtime) and
   require the latest entry for that report to match its report SHA-256,
   evidence digest/file count and report metadata.
3. Reject stale or future evidence: report `generated_at`, every case
   `observed_at`, and the latest chain `recorded_at` must be within
   `--max-age-hours` (default 24) of the current UTC time, and no timestamp
   may be more than 300 seconds in the future. Historical chain entries may be
   older; only their hashes/links are checked.
4. Validate pinned runtimes: OpenSSL 3.5.6 and `pqcutover-chain-node 1`, Go
   1.27.5, rustls 0.23.49/aws-lc-rs 1.20.0, BoringSSL commit, middlebox marker,
   nginx 1.30.9 built with OpenSSL 3.5.6, Linux platform, image architecture
   and `sha256:` image digests.
5. Check fixture/policy semantics against the committed fixtures rather than
   trusting boolean flags alone: exact scenario sets, fixture expectations,
   observed hop/group/TLS version fields, policy results, middlebox actions and
   sample counts, interop both-side observations, nginx edge/backend log
   evidence on the expected hops, and `--require-hybrid` for the verified
   hybrid two-hop, nginx proxy and chain cases.

Exit status is `0` for pass, `1` for any blocked gate (missing, malformed,
stale, future, tampered, hash mismatch or policy/runtime failure), and `2` for
invalid CLI input/options or `gate record` input errors. `--expect-head`
requires the current chain head to equal a known 64-hex digest; `--root`
verifies an offline copied evidence bundle; `--now` fixes the UTC evaluation
time for tests and offline checks.

Trust model: the chain is an unkeyed SHA-256 ledger. It detects edits to
reports, evidence files or middle entries, truncation, reordering and replayed
old entries unless the attacker rewrites the entire ledger. Its trust anchor
is the committed Git history plus optional out-of-band `--expect-head`; there
are no signing keys or secrets in the lab. Freshness makes old evidence expire
by design, so a cutover must re-run the matrices and re-record. The verifier
checks report semantics and hashes raw JSONL files; it does not re-run live
sockets or reclassify every raw event. `scripts/verify.sh` records and
verifies the gate after live tests and teardown checks; CI runs the same
script and repeats the offline gate verify in a separate step.
