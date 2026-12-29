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
