# Post-Quantum TLS Lab cross-library interop matrix

Generated: 2026-12-30T22:14:40Z
Matrix run ID: cc5940ee-ab33-45f0-8ab4-a8713b971951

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

- **hybrid-openssl-to-openssl**: request_id `a25b1058-3136-4dea-9854-2005275d01e1`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-go**: request_id `e885441b-c2b4-451f-ab7c-3ebb62489805`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-rustls**: request_id `bf8b9a57-c0b8-41d9-8b44-bb1c214efd1c`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-boringssl**: request_id `b404d588-846d-4135-947d-1880fac56c75`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-openssl**: request_id `6010abb9-0812-4b11-b258-d8280fc95d38`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-go**: request_id `765cddb2-7d0c-4ed7-89d5-378abc7cd169`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-rustls**: request_id `68aac21b-d6c7-49a7-b64f-c6afbbeef6f1`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-boringssl**: request_id `30d391e7-cde5-405a-a551-fb5e5089a3de`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-openssl**: request_id `72bbeb0c-c6c1-44fd-b0d5-1f5988e12d5a`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-go**: request_id `63ffdaf4-416f-46f5-844d-ca5fe5a78c88`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-rustls**: request_id `d1c7b8c9-a739-4579-9f17-e286dc55a979`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-boringssl**: request_id `2c5200f4-f1fd-4312-9cb6-49596e80f443`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-openssl**: request_id `91578a93-f6e0-40e7-9e52-68a8e0c2efb1`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-go**: request_id `60facc8e-1eac-4c3a-a5eb-b3ed40630bf3`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-rustls**: request_id `1f66694c-059b-443e-9343-4085ce8531c0`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-boringssl**: request_id `6d4f27ae-a48e-460a-9c54-0bd98439a95d`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-openssl**: request_id `037564ad-06e7-4fec-981c-81f4f40fefbe`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-go**: request_id `ab046d96-50a2-485a-843c-b7ce1e61d4ba`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-rustls**: request_id `76a4b3bc-5adf-43fe-a8a4-8e566f343e41`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-boringssl**: request_id `4e8fb63f-fc7f-432b-a7cd-d797c830cfba`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-openssl**: request_id `e5feacac-7369-41ef-9e2b-2fc4540f11bc`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-go**: request_id `0fc5926d-53d9-491f-a664-d132a8f838c2`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-rustls**: request_id `62730ee9-61a6-472d-966a-73532dac457d`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-boringssl**: request_id `0fbfa948-134e-4e5e-937b-581a843bd865`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-openssl**: request_id `5d283c5a-2f73-4d33-aa78-d741e8c76b0f`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-go**: request_id `974138b7-42b6-441e-93d8-12cbabd3801f`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-rustls**: request_id `08f0c975-96f0-4ba1-8b1d-c9cb839c20db`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-boringssl**: request_id `725f2c95-f5c3-45d5-84e7-036b18f3a2d3`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-openssl**: request_id `c2eb0ed7-ee91-4888-bd79-234fce773f16`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-go**: request_id `91d185f4-3c56-4a65-8e46-84f8b8ebd4fe`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-rustls**: request_id `963df142-96b5-4f35-a4d3-ee2a22cce460`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-boringssl**: request_id `7417a336-0ffe-45cd-b222-fd2b132883ec`, exit `0`, transport `ok`, reasons: none

Raw JSONL event evidence is stored under `reports/interop-evidence/`.
