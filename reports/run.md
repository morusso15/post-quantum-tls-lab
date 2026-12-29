# PQ Cutover Lab matrix report

Generated: 2026-12-29T03:23:02Z
Matrix run ID: b11be869-aff2-4f63-b49f-ce2a6bf633fb

OpenSSL: OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026)
Platform: linux/aarch64

| Scenario | Hop A (client-edge) | Hop B (edge-backend) | Policy result | Expected | Fixture match |
|---|---|---|---|---|---|
| classical-classical | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| hybrid-classical | X25519MLKEM768 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| classical-hybrid | X25519 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | NOT_READY | NOT_READY | True |
| hybrid-hybrid | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| hybrid-unobserved | X25519MLKEM768 (TLSv1.3) | UNKNOWN (missing) | UNKNOWN | UNKNOWN | True |

## Reasons and evidence

- **classical-classical**: request_id `93fdaecb-008f-4356-95f6-b6278d967d6c`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `476d1fa8-91a1-403b-ba9e-b64211aefbd8`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `71b6d489-5f88-45f4-b93e-18d548ec2e0b`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `c2659186-d7c7-4be4-8a73-db081aba0abb`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `c16fb13a-6b65-47d1-bfc9-9a9c44534e00`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
