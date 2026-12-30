# Post-Quantum TLS Lab nginx proxy report

Generated: 2026-12-30T22:15:45Z
Matrix run ID: 88d5b1a4-54e7-41b5-a7c5-850e7ed4d91f
OpenSSL: OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026)
nginx: nginx/1.30.9 (built with OpenSSL 3.5.6)
Platform: linux/aarch64

Topology: C client fixture -> nginx edge -> nginx backend.

| Scenario | Hop A (client-nginx edge) | Hop B (nginx edge-nginx backend) | Policy result | Expected | Fixture match |
|---|---|---|---|---|---|
| proxy-hybrid-hybrid | X25519MLKEM768 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| proxy-hybrid-classical | X25519MLKEM768 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| proxy-classical-hybrid | X25519 (TLSv1.3) | X25519MLKEM768 (TLSv1.3) | NOT_READY | NOT_READY | True |
| proxy-classical-classical | X25519 (TLSv1.3) | X25519 (TLSv1.3) | NOT_READY | NOT_READY | True |
| proxy-hybrid-unobserved | X25519MLKEM768 (TLSv1.3) | UNKNOWN (missing) | UNKNOWN | UNKNOWN | True |

## Reasons and evidence

- **proxy-hybrid-hybrid**: request_id `610ef476-38d6-4e42-821a-be50abbdee93`, transport `ok`, reasons: none
- **proxy-hybrid-classical**: request_id `1b99381c-29b6-4bce-ad18-1fbe5f9d2a7a`, transport `ok`, reasons: none
- **proxy-classical-hybrid**: request_id `61267373-1ff5-48db-928c-ffd7c9428d04`, transport `ok`, reasons: none
- **proxy-classical-classical**: request_id `77b31213-fd36-432b-b8a3-0b342ed509f8`, transport `ok`, reasons: none
- **proxy-hybrid-unobserved**: request_id `ffa3bb1c-8dbc-4957-b5ba-7e85631ae843`, transport `ok`, reasons: hop_b_observation_missing

Raw sanitized JSONL event evidence is stored under `reports/proxy-evidence/`.
