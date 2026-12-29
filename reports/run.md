# PQ Cutover Lab matrix report

Generated: 2026-12-29T04:10:13Z
Matrix run ID: 1454e79f-6f37-4788-8794-c67c178a940b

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

- **classical-classical**: request_id `3becd945-1fbd-4122-833d-819ebff79330`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `4fdc9401-58ff-40a6-ae6a-126b0be0f0ac`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `fac24a3e-8e1c-450b-a877-e2cc9911c4b4`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `2ad67a07-7378-4d8d-ba35-de942e897de5`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `d4afcddc-6dfd-4ed3-b0af-cc6af426c6e9`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
