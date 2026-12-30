# Post-Quantum TLS Lab matrix report

Generated: 2026-12-30T15:46:37Z
Matrix run ID: 60d40a3a-09da-44b7-8fee-d2abd13dfa55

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

- **classical-classical**: request_id `27edcc1d-866e-4f1e-bfc5-2d2c691c4812`, transport `ok`, reasons: none
- **hybrid-classical**: request_id `098db83a-4f70-4bb5-a7bb-0fa531fc4c61`, transport `ok`, reasons: none
- **classical-hybrid**: request_id `23a49d73-4da5-4dcc-8461-4b18ed9a87af`, transport `ok`, reasons: none
- **hybrid-hybrid**: request_id `6fb8d6e1-862e-42b3-b76f-ca13d847916e`, transport `ok`, reasons: none
- **hybrid-unobserved**: request_id `9aabbd05-9d7c-4cbb-b56b-dc492be81fd6`, transport `ok`, reasons: hop_b_observation_missing

Raw JSONL event evidence is stored under `reports/evidence/`.
