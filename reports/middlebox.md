# PQ Cutover Lab middlebox and packet-size tests

Generated: 2026-12-30T04:07:46Z
Matrix run ID: b7a6038c-2ad9-4520-a281-a3e97ff5138a

- OpenSSL: OpenSSL 3.5.6 7 Apr 2026
- Go: go1.27.5
- rustls: rustls-peer 0.1.0 (rustls 0.23.49, aws-lc-rs 1.20.0, rustls-pemfile 2.2.0)
- BoringSSL: BoringSSL f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3
- Middlebox: pqcutover-middlebox 1
- Platform: linux/aarch64

Each case sends the fixed TLS 1.3 probe through a synthetic TCP
middlebox on loopback in a fresh container. `Hello` is the ClientHello
handshake message size; `Record` is the first TLS record that carries
it; `TotalB` is the median forwarded bytes in both directions; `MedMs`
is the median relay duration from first client read to close, including
the tiny HTTP probe. These are point-in-time lab measurements, not
network benchmarks or IP-level packet captures.

## All cases

| Scenario | Hello | Record | TotalB | MedMs | Middlebox action | Policy result | Expected | Match |
|---|---|---|---|---|---|---|---|---|
| size-hybrid-openssl-to-openssl | 1402 | 1407 | 3814 | 47 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-openssl-to-openssl | 226 | 231 | 1550 | 45 | forwarded | NOT_READY | NOT_READY | True |
| size-hybrid-go-to-openssl | 1426 | 1431 | 3805 | 1 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-go-to-openssl | 242 | 247 | 1534 | 0 | forwarded | NOT_READY | NOT_READY | True |
| size-hybrid-rustls-to-openssl | 1399 | 1404 | 3811 | 48 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-rustls-to-openssl | 215 | 220 | 1539 | 47 | forwarded | NOT_READY | NOT_READY | True |
| size-hybrid-boringssl-to-openssl | 1376 | 1381 | 3756 | 44 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-boringssl-to-openssl | 192 | 197 | 1484 | 46 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-openssl-to-openssl | 1402 | 1407 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-openssl-to-openssl | 226 | 231 | 1549 | 46 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-go-to-openssl | 1426 | 1431 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-go-to-openssl | 242 | 247 | 1533 | 2 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-rustls-to-openssl | 1399 | 1404 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-rustls-to-openssl | 215 | 220 | 1538 | 52 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-boringssl-to-openssl | 1376 | 1381 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-boringssl-to-openssl | 192 | 197 | 1483 | 50 | forwarded | NOT_READY | NOT_READY | True |
| limit2048-hybrid-openssl-to-openssl | 1402 | 1407 | 3814 | 44 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| limit2048-hybrid-go-to-openssl | 1426 | 1431 | 3807 | 3 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| limit2048-hybrid-rustls-to-openssl | 1399 | 1404 | 3812 | 52 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| limit2048-hybrid-boringssl-to-openssl | 1376 | 1381 | 3755 | 52 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| fragment-hybrid-openssl-to-openssl | 1402 | 1407 | 3814 | 122 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| fragment-classical-openssl-to-openssl | 226 | 231 | 1550 | 79 | forwarded | NOT_READY | NOT_READY | True |
| limit128-classical-openssl-to-openssl | 226 | 231 | 0 | 1 | reject_oversize | ERROR | ERROR | True |
| limit1200-drop-hybrid-openssl-to-openssl | 1402 | 1407 | 0 | 801 | drop_oversize | ERROR | ERROR | True |
| truncate64-hybrid-openssl-to-openssl | 1402 | 1407 | 64 | 0 | drop_after_bytes | ERROR | ERROR | True |

## Packet-size survey

| Scenario | Client | Mode | ClientHello bytes | TLS record bytes | Median total bytes | Median ms | Result |
|---|---|---|---|---|---|---|---|
| size-hybrid-openssl-to-openssl | openssl | hybrid | 1402 | 1407 | 3814 | 47 | VERIFIED_HYBRID |
| size-classical-openssl-to-openssl | openssl | classical | 226 | 231 | 1550 | 45 | NOT_READY |
| size-hybrid-go-to-openssl | go | hybrid | 1426 | 1431 | 3805 | 1 | VERIFIED_HYBRID |
| size-classical-go-to-openssl | go | classical | 242 | 247 | 1534 | 0 | NOT_READY |
| size-hybrid-rustls-to-openssl | rustls | hybrid | 1399 | 1404 | 3811 | 48 | VERIFIED_HYBRID |
| size-classical-rustls-to-openssl | rustls | classical | 215 | 220 | 1539 | 47 | NOT_READY |
| size-hybrid-boringssl-to-openssl | boringssl | hybrid | 1376 | 1381 | 3756 | 44 | VERIFIED_HYBRID |
| size-classical-boringssl-to-openssl | boringssl | classical | 192 | 197 | 1484 | 46 | NOT_READY |

## Cost measurements

Repeated pass and 64-byte/1 ms fragment cases:

| Scenario | Repeats | Median duration ms | Median first server byte ms | Median ClientHello ms | Median total bytes | Median chunks (client/server) |
|---|---|---|---|---|---|---|
| size-hybrid-openssl-to-openssl | 5 | 47 | 0 | 0 | 3814 | 4/3 |
| size-classical-openssl-to-openssl | 5 | 45 | 0 | 0 | 1550 | 4/3 |
| fragment-hybrid-openssl-to-openssl | 5 | 122 | 28 | 0 | 3814 | 29/34 |
| fragment-classical-openssl-to-openssl | 5 | 79 | 4 | 0 | 1550 | 11/18 |

Measured deltas from pass to fragment (median values):

- `hybrid`: median relay duration 47 ms -> 122 ms (+75 ms); median total bytes 3814 -> 3814.
- `classical`: median relay duration 45 ms -> 79 ms (+34 ms); median total bytes 1550 -> 1550.

## Blocked and failure cases

| Scenario | Middlebox action | Limit / drop setting | ClientHello record bytes | Forwarded total bytes | Median ms | Exit code | Policy result | Match |
|---|---|---|---|---|---|---|---|---|
| limit1200-hybrid-openssl-to-openssl | reject_oversize | limit 1200 bytes | 1407 | 0 | 0 | 4 | ERROR | True |
| limit1200-hybrid-go-to-openssl | reject_oversize | limit 1200 bytes | 1431 | 0 | 0 | 4 | ERROR | True |
| limit1200-hybrid-rustls-to-openssl | reject_oversize | limit 1200 bytes | 1404 | 0 | 0 | 4 | ERROR | True |
| limit1200-hybrid-boringssl-to-openssl | reject_oversize | limit 1200 bytes | 1381 | 0 | 0 | 4 | ERROR | True |
| limit128-classical-openssl-to-openssl | reject_oversize | limit 128 bytes | 231 | 0 | 1 | 4 | ERROR | True |
| limit1200-drop-hybrid-openssl-to-openssl | drop_oversize | limit 1200 bytes, drop wait 800 ms | 1407 | 0 | 801 | 4 | ERROR | True |
| truncate64-hybrid-openssl-to-openssl | drop_after_bytes | drop after 64 bytes | 1407 | 64 | 0 | 4 | ERROR | True |

## Reasons and evidence

- **size-hybrid-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/size-hybrid-openssl-to-openssl.jsonl`, repeats `5`, exit samples `[0, 0, 0, 0, 0]`, reasons: none
- **size-classical-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/size-classical-openssl-to-openssl.jsonl`, repeats `5`, exit samples `[0, 0, 0, 0, 0]`, reasons: none
- **size-hybrid-go-to-openssl**: request metadata in `reports/middlebox-evidence/size-hybrid-go-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **size-classical-go-to-openssl**: request metadata in `reports/middlebox-evidence/size-classical-go-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **size-hybrid-rustls-to-openssl**: request metadata in `reports/middlebox-evidence/size-hybrid-rustls-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **size-classical-rustls-to-openssl**: request metadata in `reports/middlebox-evidence/size-classical-rustls-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **size-hybrid-boringssl-to-openssl**: request metadata in `reports/middlebox-evidence/size-hybrid-boringssl-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **size-classical-boringssl-to-openssl**: request metadata in `reports/middlebox-evidence/size-classical-boringssl-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit1200-hybrid-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-hybrid-openssl-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_client_handshake_handshake_failed, transport_server_handshake_handshake_failed, exit_4
- **limit1200-classical-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-classical-openssl-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit1200-hybrid-go-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-hybrid-go-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_client_handshake_handshake_failed, transport_server_handshake_handshake_failed, exit_4
- **limit1200-classical-go-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-classical-go-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit1200-hybrid-rustls-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-hybrid-rustls-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_client_handshake_handshake_failed, transport_server_handshake_handshake_failed, exit_4
- **limit1200-classical-rustls-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-classical-rustls-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit1200-hybrid-boringssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-hybrid-boringssl-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_client_handshake_handshake_failed, transport_server_handshake_handshake_failed, exit_4
- **limit1200-classical-boringssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-classical-boringssl-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit2048-hybrid-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit2048-hybrid-openssl-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit2048-hybrid-go-to-openssl**: request metadata in `reports/middlebox-evidence/limit2048-hybrid-go-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit2048-hybrid-rustls-to-openssl**: request metadata in `reports/middlebox-evidence/limit2048-hybrid-rustls-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **limit2048-hybrid-boringssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit2048-hybrid-boringssl-to-openssl.jsonl`, repeats `1`, exit samples `[0]`, reasons: none
- **fragment-hybrid-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/fragment-hybrid-openssl-to-openssl.jsonl`, repeats `5`, exit samples `[0, 0, 0, 0, 0]`, reasons: none
- **fragment-classical-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/fragment-classical-openssl-to-openssl.jsonl`, repeats `5`, exit samples `[0, 0, 0, 0, 0]`, reasons: none
- **limit128-classical-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit128-classical-openssl-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_client_handshake_handshake_failed, transport_server_handshake_handshake_failed, exit_4
- **limit1200-drop-hybrid-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/limit1200-drop-hybrid-openssl-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_server_handshake_handshake_failed, transport_client_handshake_handshake_failed, exit_4
- **truncate64-hybrid-openssl-to-openssl**: request metadata in `reports/middlebox-evidence/truncate64-hybrid-openssl-to-openssl.jsonl`, repeats `1`, exit samples `[4]`, reasons: client_observation_missing, server_observation_missing, transport_server_handshake_handshake_failed, transport_client_handshake_handshake_failed, exit_4

Raw sanitized JSONL evidence is under `reports/middlebox-evidence/`.
