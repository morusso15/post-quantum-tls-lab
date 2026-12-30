# Post-Quantum TLS Lab matrix report

Generated: 2026-12-30T22:14:25Z
Matrix run ID: 32cd64fc-3024-4141-81b6-6a3a87dd8874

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

- **classical-classical**: request_id `8ee51aeb-fb1b-4c24-9fa9-c4c706986a42`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `ed9957dc-2e1e-4e11-b1d1-03d32fc1cefd`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `ab4a35da-862f-44ed-95ac-82997e4d2d98`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `0edbb718-8fac-48fa-949a-3a03c70b4e88`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `3bf0f777-27b2-442f-9bd5-f3093302621f`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
