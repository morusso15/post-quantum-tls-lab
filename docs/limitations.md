# Limitations

- Scope is **negotiated key exchange only**. The lab makes no claim about
  post-quantum signatures, certificate authentication, data retention,
  regulatory readiness, whole-network coverage, or resistance to a quantum
  computer.
- Certificates are synthetic test fixtures. The CA and server keys exist only
  in the local image build and are not secrets. Never reuse them.
- This is a local research lab, not a production scanner or certification.
  It connects only to its own Compose network and loopback.
- The HTTP exchange is a minimal fixed-endpoint protocol, not a general proxy.
  It accepts only `POST /probe`, a UUID request ID, a fixed 44-byte body and
  bounded headers.
- The edge does not require client certificates. Server certificates and
  hostnames are strictly verified on hop A (client) and hop B (edge to
  backend).
- Measurements are point-in-time handshake observations from the pinned
  OpenSSL 3.5.6 build. No performance or benchmark claims are made.
- `hybrid-unobserved` intentionally suppresses both edge-side and backend-side
  hop B evidence. The upstream connection still happens and the response is
  verified, but the policy result is `UNKNOWN`, not hybrid.
- Session resumption is an opt-in test mode only. Default fixtures keep
  tickets and session cache disabled and use a fresh connection per request.
  Resumption tests cover TLS 1.3 session tickets, the actual negotiated group
  on resumed sockets, and full-handshake fallback when tickets are missing.
  They do not cover 0-RTT early data or resumption across a server restart.
- The two-request resumption probe intentionally produces two request IDs.
  The single-request report classifier marks the combined run `ERROR`
  (`mismatched_request_id`); tests split sanitized events by request ID and
  classify each request separately.
- Group preference behavior is specific to pinned OpenSSL 3.5.6 and the test
  setup. In this lab, server group-list order did not override a hybrid offer
  when both groups were allowed; other TLS stacks or versions may select
  differently. The policy always uses the measured selected group.
- Pinned OpenSSL 3.5.6 reports the classical group name as `x25519`. JSONL
  evidence keeps the raw value; the report normalizes recognized names to
  `X25519` / `X25519MLKEM768` for classification and display.
- Local verification ran on Linux arm64 containers on Apple Silicon. CI run
  `52853363798` also passed the full five-layer suite on GitHub-hosted Linux
  amd64 (`ubuntu-latest`) on 2026-12-30, including the nginx proxy layer and
  five-report gate. Pages workflow run `52853363726` deployed successfully.
- Docker Desktop was started locally only to run the fixture. No global Docker
  prune or system setting change was performed.
- The cross-library interop matrix is a set of direct one-hop probes, not a
  multi-stack edge implementation. The original two-hop fixture does
  client-edge-backend forwarding, and the multi-hop chain fixture does 3-hop
  and 4-hop forwarding; both use OpenSSL 3.5.6 only for every role.
- Interop hybrid and classical matrix cases allow exactly one group per side
  so expectations are deterministic across stacks. Go ignores the order of
  `CurvePreferences` and chooses from the allowed set with its own preference
  order; multi-group order behavior is not claimed as interoperable. The
  downgrade tests exercise a hybrid-plus-classical offer against a
  classical-only server and a hybrid-required server against a hybrid-plus-
  classical client.
- Interop probes use the same synthetic certificates, fixed HTTP probe, fresh
  connection, TLS 1.3 only, and no client certificates. Session resumption and
  0-RTT are not tested across stacks.
- BoringSSL is pinned to a commit (it has no tagged releases). Its hostname
  check uses subjectAltName matching with the deprecated CN fallback disabled.
  rustls uses the aws-lc-rs crypto provider; results are for that provider only.
  The interop image build downloads pinned official sources (Go, Rust toolchain
  via rustup, crates.io locked by Cargo.lock, BoringSSL archive) and verifies
  the pinned tarball/archive SHA-256 values at build time.
- The interop build and 32-case live matrix were verified locally on Linux
  arm64 containers, and CI run `52819854001` also passed them on Linux amd64
  with the amd64 pins for Go and Rust on 2026-12-30.
- Interop results are point-in-time handshake observations, not performance,
  compliance, or production-readiness claims.
- The middlebox tests use a synthetic userspace TCP relay on container
  loopback. They do not inject real IP fragments, packet loss, `netem` delay,
  firewalls, NAT, or MTU discovery, and they do not observe IP packet sizes.
  `client_hello_record_bytes` is the size of the first TLS record that carries
  the ClientHello; `client_hello_bytes` is the handshake message size. The
  relay parses only the first TLS record and ClientHello header and never logs
  payload bytes, keys, or certificates.
- Middlebox limits (1200, 2048, 128 bytes) are calibrated to the pinned stacks
  and fixtures in this repository. Different TLS stacks, certificate chains,
  extensions, or versions produce different ClientHello sizes, so these exact
  byte counts are not general claims. Blocked cases are expected `ERROR`
  outcomes with missing peer observations (the relay blocked the handshake),
  not lab failures; `fixture_match` checks the expected action, size
  relationship, and absence of peer observations.
- Middlebox timing values (relay duration, ClientHello receive time, first
  server byte time) are point-in-time measurements inside one container. They
  include the fixed tiny HTTP probe and TLS/TCP close behavior (which differs
  by client stack), so only medians from the same run and scenario should be
  compared. They are cost indicators, not latency benchmarks or performance
  claims. Fragmentation is application-chunk pacing, not the same as IP-level
  fragmentation.
- Multi-hop chain tests use the synthetic `pqcutover-chain-node 1` fixture on
  pinned OpenSSL 3.5.6 and fixed topology shapes (`three-hop` and `four-hop`).
  The chain length and per-hop group allow-lists are selectable through
  `fixtures/chains.json`, but the node names and Compose services are fixed;
  arbitrary topology graphs are not supported. Every hop uses a fresh TLS 1.3
  connection with no session resumption or 0-RTT, no client certificates and
  the same fixed HTTP probe. Chain hops are not cross-library; the interop
  matrix stays single-hop.
- A chain hop counts as observed only when both endpoint events are valid and
  agree. One-sided evidence is `partial` and classifies as `UNKNOWN`, not
  `VERIFIED_HYBRID` or `NOT_READY`. `chain3-unobserved-middle` suppresses both
  hop B observations while the TLS handshake and response validation still
  happen; it must stay `UNKNOWN`. Chain timing is not measured or claimed as a
  performance result; a four-hop chain adds two extra TLS handshakes compared
  with the two-hop fixture.
- The nginx proxy layer uses pinned nginx 1.30.9 built with pinned OpenSSL
  3.5.6 as both the edge and the backend; the client is the existing C
  fixture. Both hops use a single configured group per side, TLS 1.3 only, no
  session tickets and the fixed `POST /probe` endpoint, not a general web
  workload or production proxy configuration. Hop A is observed by the client
  and the nginx edge access log; hop B is observed only by the nginx backend
  access log because nginx does not expose the upstream group in `$ssl_*`
  variables. The evidence source is the access log with `$ssl_curve`, not a
  custom in-process socket event. Disabling the backend access log produces
  missing evidence and `UNKNOWN`, never verification. The upstream is
  verified with the synthetic CA and hostname `backend`, and session reuse is
  disabled. Cross-stack proxy roles and other proxy products are not tested.
- The cutover gate covers only the fixed five committed report sets and their
  evidence directories (`reports/run.json`, `reports/interop.json`,
  `reports/middlebox.json`, `reports/chains.json`, `reports/proxy.json`). It
  is not a general artifact store, signature service, or access-control
  system.
- The evidence chain is an unkeyed SHA-256 hash chain. It detects accidental
  or partial tampering and stale/mismatched evidence, but it is not
  tamper-proof: anyone who can rewrite the entire ledger can recompute the
  hashes. Trust rests on the committed Git history and optional out-of-band
  `--expect-head`; no signing keys, certificates or secrets are used.
- Freshness uses the host UTC clock and defaults to 24 hours for report
  `generated_at`, all case `observed_at` values and the latest chain entry;
  timestamps more than 300 seconds in the future are rejected. Old evidence is
  rejected by design and requires re-running the matrices and re-recording.
  `--now` exists for deterministic tests/offline checks and can override the
  clock when explicitly supplied.
- The offline verifier checks report fields and fixture semantics and hashes
  the raw JSONL evidence files; it does not re-run containers, re-open TLS
  sockets, parse/reclassify every raw JSONL event against the report, verify
  certificate chains, or prove that the pinned images were built from a
  trusted source. Image pins are checked from report metadata, which is itself
  hash-chained and freshness-checked.
- Each `gate record` appends five entries to the chain; the ledger grows without
  pruning and retains historical entries. Historical entries are checked for
  hash/link integrity but not for current freshness; only each report's latest
  entry and current report timestamps must be fresh.
- The portfolio summary (`reports/index.html`) is a static page generated from
  the committed reports and ledger. Generation fails closed if the offline
  gate replay at the latest ledger time fails, but the page is a snapshot and
  does not run live tests.
