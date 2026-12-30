# PQ Cutover Lab matrix report

Generated: 2026-12-30T15:08:56Z
Matrix run ID: 007fb702-0be4-4715-b5e3-8a2a7f206c34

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

- **classical-classical**: request_id `a85c0668-fe54-418a-8a3a-65b34c8f140d`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `042b246c-d4f1-4efd-8d7a-c0acf51cef5a`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `2ed60f42-b6b2-4ffa-a183-cc56295fae5b`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `19bea865-ee5e-422f-84f6-eb9b0d52fd36`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `37a19d45-2a76-41b2-8ad9-d98651ba343a`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
