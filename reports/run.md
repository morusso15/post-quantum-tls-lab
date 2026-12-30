# PQ Cutover Lab matrix report

Generated: 2026-12-30T04:42:47Z
Matrix run ID: 5c4f9f07-5694-4833-9624-67d4c9f559eb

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

- **classical-classical**: request_id `f3ac86a8-bd53-413e-93e6-7650e8e43347`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `56a8bc2a-d0b9-438b-81bb-ed592c746b22`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `bb1375d7-b261-4b0d-b19d-3be5d5e6a00a`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `35e92b11-697e-48ce-adf9-1501afa6a0fb`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `028b3504-ccde-4bee-a269-724656c21f61`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
