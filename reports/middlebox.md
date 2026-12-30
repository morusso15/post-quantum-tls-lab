# Post-Quantum TLS Lab middlebox and packet-size tests

Generated: 2026-12-30T22:14:51Z
Matrix run ID: 57b6931c-58eb-4e71-8356-f96fe06364c2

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
| size-hybrid-openssl-to-openssl | 1402 | 1407 | 3834 | 45 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-openssl-to-openssl | 226 | 231 | 1570 | 44 | forwarded | NOT_READY | NOT_READY | True |
| size-hybrid-go-to-openssl | 1426 | 1431 | 3825 | 1 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-go-to-openssl | 242 | 247 | 1554 | 1 | forwarded | NOT_READY | NOT_READY | True |
| size-hybrid-rustls-to-openssl | 1399 | 1404 | 3831 | 46 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-rustls-to-openssl | 215 | 220 | 1559 | 41 | forwarded | NOT_READY | NOT_READY | True |
| size-hybrid-boringssl-to-openssl | 1376 | 1381 | 3776 | 42 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| size-classical-boringssl-to-openssl | 192 | 197 | 1504 | 42 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-openssl-to-openssl | 1402 | 1407 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-openssl-to-openssl | 226 | 231 | 1570 | 42 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-go-to-openssl | 1426 | 1431 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-go-to-openssl | 242 | 247 | 1554 | 1 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-rustls-to-openssl | 1399 | 1404 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-rustls-to-openssl | 215 | 220 | 1560 | 47 | forwarded | NOT_READY | NOT_READY | True |
| limit1200-hybrid-boringssl-to-openssl | 1376 | 1381 | 0 | 0 | reject_oversize | ERROR | ERROR | True |
| limit1200-classical-boringssl-to-openssl | 192 | 197 | 1503 | 42 | forwarded | NOT_READY | NOT_READY | True |
| limit2048-hybrid-openssl-to-openssl | 1402 | 1407 | 3834 | 43 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| limit2048-hybrid-go-to-openssl | 1426 | 1431 | 3826 | 0 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| limit2048-hybrid-rustls-to-openssl | 1399 | 1404 | 3832 | 42 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| limit2048-hybrid-boringssl-to-openssl | 1376 | 1381 | 3776 | 42 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| fragment-hybrid-openssl-to-openssl | 1402 | 1407 | 3834 | 117 | forwarded | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| fragment-classical-openssl-to-openssl | 226 | 231 | 1570 | 74 | forwarded | NOT_READY | NOT_READY | True |
| limit128-classical-openssl-to-openssl | 226 | 231 | 0 | 1 | reject_oversize | ERROR | ERROR | True |
| limit1200-drop-hybrid-openssl-to-openssl | 1402 | 1407 | 0 | 801 | drop_oversize | ERROR | ERROR | True |
| truncate64-hybrid-openssl-to-openssl | 1402 | 1407 | 64 | 0 | drop_after_bytes | ERROR | ERROR | True |

## Packet-size survey

| Scenario | Client | Mode | ClientHello bytes | TLS record bytes | Median total bytes | Median ms | Result |
|---|---|---|---|---|---|---|---|
| size-hybrid-openssl-to-openssl | openssl | hybrid | 1402 | 1407 | 3834 | 45 | VERIFIED_HYBRID |
| size-classical-openssl-to-openssl | openssl | classical | 226 | 231 | 1570 | 44 | NOT_READY |
| size-hybrid-go-to-openssl | go | hybrid | 1426 | 1431 | 3825 | 1 | VERIFIED_HYBRID |
| size-classical-go-to-openssl | go | classical | 242 | 247 | 1554 | 1 | NOT_READY |
| size-hybrid-rustls-to-openssl | rustls | hybrid | 1399 | 1404 | 3831 | 46 | VERIFIED_HYBRID |
| size-classical-rustls-to-openssl | rustls | classical | 215 | 220 | 1559 | 41 | NOT_READY |
| size-hybrid-boringssl-to-openssl | boringssl | hybrid | 1376 | 1381 | 3776 | 42 | VERIFIED_HYBRID |
| size-classical-boringssl-to-openssl | boringssl | classical | 192 | 197 | 1504 | 42 | NOT_READY |

## Cost measurements

Repeated pass and 64-byte/1 ms fragment cases:

| Scenario | Repeats | Median duration ms | Median first server byte ms | Median ClientHello ms | Median total bytes | Median chunks (client/server) |
|---|---|---|---|---|---|---|
| size-hybrid-openssl-to-openssl | 5 | 45 | 0 | 0 | 3834 | 4/3 |
| size-classical-openssl-to-openssl | 5 | 44 | 0 | 0 | 1570 | 4/3 |
| fragment-hybrid-openssl-to-openssl | 5 | 117 | 25 | 0 | 3834 | 29/35 |
| fragment-classical-openssl-to-openssl | 5 | 74 | 4 | 0 | 1570 | 11/18 |

Measured deltas from pass to fragment (median values):

- `hybrid`: median relay duration 45 ms -> 117 ms (+72 ms); median total bytes 3834 -> 3834.
- `classical`: median relay duration 44 ms -> 74 ms (+30 ms); median total bytes 1570 -> 1570.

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
