# PQ Cutover Lab cross-library interop matrix

Generated: 2026-12-30T04:07:34Z
Matrix run ID: 188ea914-9530-40ec-9993-b87970dabcc4

- OpenSSL: OpenSSL 3.5.6 7 Apr 2026
- Go: go1.27.5
- rustls: rustls-peer 0.1.0 (rustls 0.23.49, aws-lc-rs 1.20.0, rustls-pemfile 2.2.0)
- BoringSSL: BoringSSL f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3
- Platform: linux/aarch64

Each case is a direct one-hop TLS 1.3 request between a client stack and a
server stack on loopback in a fresh container. Both sides read the actual
negotiated group from the request socket. Hybrid mode allows only
`X25519MLKEM768`; classical mode allows only `X25519`.

| Scenario | Client | Server | Client observed | Server observed | Policy result | Expected | Fixture match |
|---|---|---|---|---|---|---|---|
| hybrid-openssl-to-openssl | openssl | openssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-openssl-to-go | openssl | go | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-openssl-to-rustls | openssl | rustls | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-openssl-to-boringssl | openssl | boringssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-go-to-openssl | go | openssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-go-to-go | go | go | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-go-to-rustls | go | rustls | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-go-to-boringssl | go | boringssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-rustls-to-openssl | rustls | openssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-rustls-to-go | rustls | go | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-rustls-to-rustls | rustls | rustls | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-rustls-to-boringssl | rustls | boringssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-boringssl-to-openssl | boringssl | openssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-boringssl-to-go | boringssl | go | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-boringssl-to-rustls | boringssl | rustls | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-boringssl-to-boringssl | boringssl | boringssl | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| classical-openssl-to-openssl | openssl | openssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-openssl-to-go | openssl | go | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-openssl-to-rustls | openssl | rustls | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-openssl-to-boringssl | openssl | boringssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-go-to-openssl | go | openssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-go-to-go | go | go | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-go-to-rustls | go | rustls | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-go-to-boringssl | go | boringssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-rustls-to-openssl | rustls | openssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-rustls-to-go | rustls | go | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-rustls-to-rustls | rustls | rustls | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-rustls-to-boringssl | rustls | boringssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-boringssl-to-openssl | boringssl | openssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-boringssl-to-go | boringssl | go | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-boringssl-to-rustls | boringssl | rustls | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-boringssl-to-boringssl | boringssl | boringssl | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |

## Reasons and evidence

- **hybrid-openssl-to-openssl**: request_id `565958e2-0f21-4ffe-80fe-5db0f3c56af3`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-go**: request_id `f9fa9e4f-1089-4f3f-82c6-a4361cabafa6`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-rustls**: request_id `6d2df6e8-c650-4906-a031-84585ed315da`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-boringssl**: request_id `bd18f66c-933b-4182-a3bd-271420293dcb`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-openssl**: request_id `98619c7d-c6f3-43ff-a73c-a7f14bc215f7`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-go**: request_id `1266e535-5bcf-48f4-93c4-3b02db867859`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-rustls**: request_id `4c8d046c-ff06-4ad3-bb4f-4660642ac374`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-boringssl**: request_id `029adddb-a2ef-49c1-852d-f2999e382647`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-openssl**: request_id `f9e1aa0a-ec95-402c-8ddd-4a6b78d45a01`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-go**: request_id `0526c455-4798-45dc-9d50-1a40b4d9cd4f`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-rustls**: request_id `ff3dc2c4-6730-4691-b3d9-c0fdbd6952be`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-boringssl**: request_id `9d70ca1c-e044-471f-95d7-7cbaa782b0c5`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-openssl**: request_id `34d8e554-9587-4202-8de3-25527009a8ed`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-go**: request_id `c4c05212-3392-4a4c-9ed5-afeeb7d27ec0`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-rustls**: request_id `846f4f65-7686-4cf1-bdbc-9071a7c5fa4f`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-boringssl**: request_id `becc04c8-7515-44b4-a1e7-936f5d351459`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-openssl**: request_id `ddd709cd-8646-4c8d-84e3-6e342ef22296`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-go**: request_id `c2203fb6-2cfd-4fa4-8826-29288f9f1bc2`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-rustls**: request_id `6d2b9189-25e6-42b9-8cb6-b68896a6bef7`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-boringssl**: request_id `6013d4d9-082f-4911-b1a8-b3e7ab6e2187`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-openssl**: request_id `6f94d6ad-0ad3-4d2a-9d90-35cd941f430f`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-go**: request_id `0fd1912c-1699-4ad6-8280-6c660682b68f`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-rustls**: request_id `745b0943-7bb9-49a1-a276-9d2e973466d2`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-boringssl**: request_id `88f2571d-1e81-4412-840c-cf1271f0ec9f`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-openssl**: request_id `a4a04873-15bd-4634-83ba-3ec0bd9a7e05`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-go**: request_id `9d4c66f7-e225-4df5-99d9-f2ec3bec1eee`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-rustls**: request_id `a7e874b4-56cb-430b-aa72-0594c1ea0113`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-boringssl**: request_id `cb771d88-0441-49bc-9653-8f35ec1dcd51`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-openssl**: request_id `c931bb6f-85d0-4707-8231-6c30196853cd`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-go**: request_id `4e0fe06c-478e-4338-90d2-1f5bd23480b5`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-rustls**: request_id `5b54deb9-e876-4add-a529-8aef3be91388`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-boringssl**: request_id `b7a27030-ddac-4a31-b184-5248716a8582`, exit `0`, transport `ok`, reasons: none

Raw JSONL event evidence is stored under `reports/interop-evidence/`.
