# PQ Cutover Lab matrix report

Generated: 2026-12-30T00:39:19Z
Matrix run ID: c4e44edb-5d6c-483e-9cc3-c4adb2ffe2d2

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

- **classical-classical**: request_id `11f959db-84f1-4c2c-b019-1a4e7db4b047`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `2d082700-3847-4c12-b5b3-12345e6db243`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `9683c74f-8b4d-4e33-9e20-5ca029dce29a`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `8dd8401f-fdd7-4640-b229-85b14d82f645`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `b0ebf36e-5c96-4c07-95ac-f09e517acbae`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
