# Post-Quantum TLS Lab cross-library interop matrix

Generated: 2026-12-30T15:47:26Z
Matrix run ID: 4607f531-da4c-49c1-a54a-92a06db714d8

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

- **hybrid-openssl-to-openssl**: request_id `7ecd836a-9e82-4c44-95c4-9aac6cdfe4df`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-go**: request_id `0e1dd10c-b7de-4795-8a1b-01b4e3db2eca`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-rustls**: request_id `0db366cf-05d5-4204-b0f3-ce7424d70824`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-boringssl**: request_id `c9657204-486a-492e-8906-8dba4ce4fd8d`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-openssl**: request_id `14c9402e-2952-4768-936b-47a1e12767e4`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-go**: request_id `6f356a8f-8e15-4cfe-a1c8-0df421e451e8`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-rustls**: request_id `8be91131-5468-4017-a836-3b4bc8bc81b7`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-boringssl**: request_id `6f092b2e-c73c-4ea7-a569-e6fe98ee3316`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-openssl**: request_id `78a3b23d-581c-47a4-9e01-81f9545a2a8c`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-go**: request_id `f91ea399-7f68-4435-bcee-1912e0c0b782`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-rustls**: request_id `72e8c256-677e-400a-a5fa-941e66884cbf`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-boringssl**: request_id `9f3b3693-5ec1-4054-8ac8-d842e6e2e512`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-openssl**: request_id `461efacb-e49b-4c2a-b456-a4a768cc96e6`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-go**: request_id `bcec696b-57cc-4f5c-85a1-67236455ddae`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-rustls**: request_id `844e608b-005c-4a49-944f-5dbaa781718c`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-boringssl**: request_id `79d4bc04-40af-4067-b9cf-1cf7fd982071`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-openssl**: request_id `5d5b9356-c68d-4d3e-b8f0-5245d7157160`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-go**: request_id `7b6b52d5-408f-4bed-bdf8-b44847617a64`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-rustls**: request_id `cd52848b-0e93-4e4f-b73d-4334b92ab862`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-boringssl**: request_id `3f52d08c-17f4-4730-9803-9a5dd7852df4`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-openssl**: request_id `57f53120-6034-41a8-91e8-3ce71809aba2`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-go**: request_id `8ad4d901-1b50-47e3-8b2a-ba622b818d24`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-rustls**: request_id `f732c949-855d-42e9-b8bd-f229265c7434`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-boringssl**: request_id `e9faa203-0379-431b-a45c-d94baeefeae1`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-openssl**: request_id `6bf155b4-0416-4ed4-b5f5-7df6e7f73ea8`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-go**: request_id `604ed621-4d8e-4968-b4da-757175368385`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-rustls**: request_id `cb836740-fcfa-4ea4-9680-220458407756`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-boringssl**: request_id `bedd4a1e-0dc5-4877-8a99-2a81558c72f7`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-openssl**: request_id `d4d5e66f-5181-4ace-b6e2-1e6cbba9d623`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-go**: request_id `6670c27d-d9a4-440b-8677-0b9645e88202`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-rustls**: request_id `ff0a5aee-2ead-4c74-8c58-8c4899dff055`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-boringssl**: request_id `7b70708f-4edb-4957-90e4-fe6d2e98a04b`, exit `0`, transport `ok`, reasons: none

Raw JSONL event evidence is stored under `reports/interop-evidence/`.
