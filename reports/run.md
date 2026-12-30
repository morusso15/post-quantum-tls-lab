# PQ Cutover Lab matrix report

Generated: 2026-12-30T04:06:22Z
Matrix run ID: 4b657d6d-6e86-474e-a24f-8e7ece2295ab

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

- **classical-classical**: request_id `a75e7696-f8fd-45c7-ae59-a9b53e29d8a9`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `ff1b6192-9967-4c8f-8e9e-df074ff8c576`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `cf247a44-efd3-4dc7-815b-600a9e8f62b5`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `6623733c-c9fa-4f3d-bd5a-a976dd32669a`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `8f2a3ff1-e332-45d2-8c21-92c5f60cae19`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
