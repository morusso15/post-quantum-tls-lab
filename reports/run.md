# PQ Cutover Lab matrix report

Generated: 2026-12-29T04:35:22Z
Matrix run ID: eb9a3771-54b3-4ddf-b121-c3a009c377ea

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

- **classical-classical**: request_id `1828020f-e50c-4157-a02b-3e88125cb8d9`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `0d833544-4629-4900-8e8c-e40da27fad34`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `ad7af615-4698-43ed-9b40-eec84ad2804a`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `4fa39e9d-e3d2-487a-8c75-38425abd1602`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `e7542a9a-aacd-4bb3-8976-ea01ffaf97b0`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
