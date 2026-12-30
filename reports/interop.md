# PQ Cutover Lab cross-library interop matrix

Generated: 2026-12-30T15:10:10Z
Matrix run ID: 27f578b0-87ce-49c0-85ce-53f729fb6a6d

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

- **hybrid-openssl-to-openssl**: request_id `dbe83cfc-ae88-4d8e-81a5-e5ecdef97065`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-go**: request_id `f79ef6f2-4cc9-48dc-a9a8-aac7cf677f89`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-rustls**: request_id `2f15d851-2951-4299-9686-e30379d47915`, exit `0`, transport `ok`, reasons: none
- **hybrid-openssl-to-boringssl**: request_id `3f3b2387-bac2-4dd6-985f-c618203e50d5`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-openssl**: request_id `830a2f08-afb2-4179-93e3-071f12ba488f`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-go**: request_id `00737165-579b-4ff7-a8f0-16483bd15cb0`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-rustls**: request_id `8f32ead4-c3d8-48bd-86a8-25aaddc2f057`, exit `0`, transport `ok`, reasons: none
- **hybrid-go-to-boringssl**: request_id `657b9723-a042-4d6f-bef7-6999f536f363`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-openssl**: request_id `2a3561eb-3b2f-4228-b469-c226c374f4de`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-go**: request_id `d24e1e68-95de-4a9a-b207-50d0d54362eb`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-rustls**: request_id `523f7f29-3070-4bd6-998a-87ed75728690`, exit `0`, transport `ok`, reasons: none
- **hybrid-rustls-to-boringssl**: request_id `359e94e3-0c08-438b-8bdb-77a9f35c23fa`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-openssl**: request_id `aaaf1f55-20f3-463f-aa6f-a25c4c21d35a`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-go**: request_id `68078300-a6d6-42a1-9399-c218f15bc2e9`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-rustls**: request_id `04bb4cc3-2b0e-486b-9886-adfdf265fe12`, exit `0`, transport `ok`, reasons: none
- **hybrid-boringssl-to-boringssl**: request_id `6c57cb93-5154-4737-ab66-0c2b72084bc7`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-openssl**: request_id `c5e0486b-d765-4251-96d5-a0281878a931`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-go**: request_id `30d91d95-f2f5-46ca-8160-510836ea2ccc`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-rustls**: request_id `b99e94e3-6c01-41d7-823d-01899ec92eb6`, exit `0`, transport `ok`, reasons: none
- **classical-openssl-to-boringssl**: request_id `5db1a367-cc19-401c-a053-fe4cc330a96b`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-openssl**: request_id `efeb28bb-3aff-4d3b-8359-da957c8445bb`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-go**: request_id `180b1abd-d576-4444-840c-89297d2e9399`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-rustls**: request_id `27b17ed3-7c59-489c-b8ef-cc77dae9f314`, exit `0`, transport `ok`, reasons: none
- **classical-go-to-boringssl**: request_id `517c52ec-987a-40a7-a9b3-d95c616c98b8`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-openssl**: request_id `e5701685-5c0c-4255-bc63-8859db1c1d4e`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-go**: request_id `1ac12b90-e147-471b-b99f-e32f55797aa6`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-rustls**: request_id `885a30dd-365c-4967-8afa-2f73d98483a2`, exit `0`, transport `ok`, reasons: none
- **classical-rustls-to-boringssl**: request_id `fa10d771-7a74-4e33-ad9c-899c1894dab0`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-openssl**: request_id `6d48cfcd-8558-480f-adcb-753146b2af08`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-go**: request_id `76dc16fb-c27c-422c-a726-3b77991080f5`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-rustls**: request_id `072d502a-67f4-483e-9d1e-c3b86c9d8a27`, exit `0`, transport `ok`, reasons: none
- **classical-boringssl-to-boringssl**: request_id `7516a7e2-71e1-4f6f-abb8-bc20f8262fa8`, exit `0`, transport `ok`, reasons: none

Raw JSONL event evidence is stored under `reports/interop-evidence/`.
