# PQ Cutover Lab cross-library interop matrix

Generated: 2026-12-30T00:39:29Z
Matrix run ID: 8509e61d-eb7a-4891-bd99-f13497675526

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

- **hybrid-openssl-to-openssl**: request_id `b875dfac-d3ca-4ee1-b541-7dd33ff7d94d`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-go**: request_id `5fe6272c-52cf-4e9b-8981-c4f6dc36d4a9`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-rustls**: request_id `cc5aecaf-df9a-4b74-be90-db6cc9df0462`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-boringssl**: request_id `02b6939b-e12c-4171-a1d4-fe56c8a24be5`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-openssl**: request_id `ba463d1f-de61-441b-966f-06447af1179e`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-go**: request_id `81266cb3-8dc4-47ad-b296-b46bb6904e26`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-rustls**: request_id `95d56a0c-fc00-4af3-8503-7abb82f0d18e`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-boringssl**: request_id `bb1d34c3-2094-4a01-9eee-138bf34da44d`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-openssl**: request_id `281c3f23-1673-4bfe-8f10-f9815299a203`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-go**: request_id `2a3ac55c-e5c3-4f00-8585-b5846986ba21`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-rustls**: request_id `7c6074f8-c73f-4442-a79b-741be13b28c9`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-boringssl**: request_id `ff2b86ac-3644-4d0f-b0d9-4b7233adbbeb`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-openssl**: request_id `df2547d0-3d74-4f30-b1f8-cf88c28a844e`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-go**: request_id `e228c239-3177-4eeb-be6f-08bb03853cbf`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-rustls**: request_id `be97b1b3-3225-4b48-a9a6-b9dc009e999c`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-boringssl**: request_id `34a07417-7c6d-4bec-b7c1-dffa688bd844`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-openssl**: request_id `60b82e62-3149-494d-b0a0-cb8ca05d76f9`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-go**: request_id `262dde1e-e6e7-4328-857b-96d362ed66a9`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-rustls**: request_id `7b016651-5b1c-40c8-9c27-deacbfc6dad1`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-boringssl**: request_id `7e27f7bd-d2b0-4c20-acbb-51a3078ede80`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-openssl**: request_id `10066fee-362d-43cb-9383-f125811946c8`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-go**: request_id `9cfe48fd-2892-4540-877e-94b479068934`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-rustls**: request_id `6f3f79e8-beeb-4423-b1ad-419d08195c9f`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-boringssl**: request_id `781f5355-8b3a-462d-a559-4831398fbb22`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-openssl**: request_id `a230814c-69f6-4e7c-a33c-55df61a0440a`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-go**: request_id `dfb2245a-e82e-463b-94be-1d7b2821e09e`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-rustls**: request_id `2537c5ed-17b6-4343-ad80-48e6ca3f3b28`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-boringssl**: request_id `4acafec9-e352-4495-8d2b-075bb6114a52`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-openssl**: request_id `bc54fcae-971d-4122-b94a-ba3c0e6aa88c`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-go**: request_id `7264a98d-b0ee-4411-a67f-625be4bd68b2`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-rustls**: request_id `d8b8cc4c-1c1c-4da5-b1fa-e9415f7b4b81`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-boringssl**: request_id `cfcee566-dbfd-40f5-8f00-655410cd1917`, exit `0`, transport `ok`, reasons: none

Raw JSONL event evidence is stored under `reports/interop-evidence/`.
