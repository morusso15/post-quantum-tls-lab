# PQ Cutover Lab cross-library interop matrix

Generated: 2026-12-30T04:43:36Z
Matrix run ID: 3f837973-5968-4209-a414-4bde7aa7602e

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

- **hybrid-openssl-to-openssl**: request_id `b616a25d-a192-4b35-9d0b-2d0e2146afb8`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-go**: request_id `749c0a52-feb9-4764-a214-b5a0d7f4fc7c`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-rustls**: request_id `815e5a3c-498f-4276-910c-bd762b5f7f5f`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-boringssl**: request_id `8a219df1-7d48-46ad-926b-21bae7b9c8e0`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-openssl**: request_id `8bf92bf8-88f0-4903-896d-a38c4718914c`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-go**: request_id `e9eea7b5-b6fa-4270-8ebe-8e508923c7ed`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-rustls**: request_id `1273cba6-dce7-43cf-95e5-1717d1a5c047`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-boringssl**: request_id `dc8e0fd5-b78d-4bea-965d-131eadbeaf29`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-openssl**: request_id `b4ad163e-fc86-455e-82f9-dd934f252d6e`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-go**: request_id `0871953d-6669-4887-a390-375eeb4a80cd`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-rustls**: request_id `543b2afb-75e8-4ed4-a84b-121d087dbe97`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-boringssl**: request_id `1c2f13aa-c08e-49f0-92c2-0b7c902de7dd`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-openssl**: request_id `cbe3c6c9-3e69-49df-8fa9-294b07de95b4`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-go**: request_id `baf8693d-5a56-4725-a644-78375acc99ef`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-rustls**: request_id `5682fc7d-f6f9-4daf-946b-6075d72d8606`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-boringssl**: request_id `e3fd50bb-11e7-4ede-8aff-a4f9ce30cfd9`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-openssl**: request_id `e2b7cc09-a7f2-4b93-82de-5b8abd9ef8b7`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-go**: request_id `9f7b767c-9bdb-40e1-988d-84bec3f1d816`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-rustls**: request_id `f51f3daf-443a-4e6f-843e-dd2547ae382e`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-boringssl**: request_id `5f7ef57a-7df1-4ede-8600-99682bac8466`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-openssl**: request_id `eb1b7f40-1663-4158-98fb-34881b6c96d2`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-go**: request_id `7b6a20ec-d2b3-436c-9ed5-f56176779222`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-rustls**: request_id `d9cb8fa2-f623-4430-980c-4f9110992aee`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-boringssl**: request_id `bb01efb4-2f3d-4b30-be5d-a7f52acc966c`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-openssl**: request_id `1a12d51e-6bd9-4359-bcb0-8f28811f86f0`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-go**: request_id `352170b8-8921-4291-837a-0263c29e1460`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-rustls**: request_id `12a4522f-8a67-4d06-b5a2-b0f283ca080d`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-boringssl**: request_id `ce56f5d0-495b-4556-a753-3f65870e7439`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-openssl**: request_id `df38cfb9-9f1e-403e-9a59-290608b052e8`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-go**: request_id `e88f142b-a6f5-4ebc-a377-d214f9fb30ca`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-rustls**: request_id `11db96de-f228-4cb7-b8ee-c3025a2c8307`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-boringssl**: request_id `306efa17-6b24-42b6-8337-905139075743`, exit `0`, transport `ok`, reasons: none

Raw JSONL event evidence is stored under `reports/interop-evidence/`.
