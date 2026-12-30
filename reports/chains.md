# PQ Cutover Lab multi-hop chain report

Generated: 2026-12-30T04:44:37Z
Matrix run ID: 21be1cc8-7da9-42d2-8dee-241007c80a7d
OpenSSL: OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026)
Chain node: pqcutover-chain-node 1
Platform: linux/aarch64

## Topologies

- **three-hop** (3 hops): client -> edge -> gateway1 -> backend (A: client->edge, B: edge->gateway1, C: gateway1->backend)
- **four-hop** (4 hops): client -> edge -> gateway1 -> gateway2 -> backend (A: client->edge, B: edge->gateway1, C: gateway1->gateway2, D: gateway2->backend)

## Results

| Scenario | Chain | Hop A | Hop B | Hop C | Hop D | Policy result | Expected | Fixture match |
|---|---|---|---|---|---|---|---|---|
| chain3-hybrid | three-hop | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | - | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| chain3-classical-first | three-hop | X25519 | X25519MLKEM768 | X25519MLKEM768 | - | NOT_READY | NOT_READY | True |
| chain3-classical-middle | three-hop | X25519MLKEM768 | X25519 | X25519MLKEM768 | - | NOT_READY | NOT_READY | True |
| chain3-unobserved-middle | three-hop | X25519MLKEM768 | UNKNOWN (missing) | X25519MLKEM768 | - | UNKNOWN | UNKNOWN | True |
| chain4-hybrid | four-hop | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | VERIFIED_HYBRID | VERIFIED_HYBRID | True |
| chain4-classical-middle | four-hop | X25519MLKEM768 | X25519MLKEM768 | X25519 | X25519MLKEM768 | NOT_READY | NOT_READY | True |

## Hop details

### chain3-hybrid (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `1b56b77f-07e8-420d-ac94-f8b114d5db15`, `4daffbd6-d265-4207-a17c-4b513cf58ac0`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `363dd752-afc1-4306-9652-86f91123040b`, `c919e884-caa0-402d-bd5b-e0f46959032c`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `90cb7bf5-5908-40a7-8b5a-18e8bfac1ba8`, `64884bca-3e28-4083-9051-f76b5b07c455`

### chain3-classical-first (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519`, TLS `TLSv1.3`, evidence `client+edge`, observations `1b8e839e-ad97-48eb-b3c8-7473a1135586`, `a8f40edd-371f-4468-8e71-7bcd29a738dd`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `045335ac-6911-4f2d-adb2-3e43aa6b9368`, `e2ec58f8-f7fe-4c38-996b-fb6db2570a9d`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `8fd761f6-41cb-4fb5-8ba2-8fb371780c96`, `74f46fcc-3ac9-4bf1-afed-466dfc894048`

### chain3-classical-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `13376992-6a8f-469d-a44e-088255223c15`, `09ada035-3f2b-4ee3-aa38-3fd409a508d9`
- **Hop B** (edge -> gateway1): observed, group `X25519`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `365c2ace-a322-47e2-96ee-590793caa69b`, `06346909-7342-44cf-9bb5-69a6992e2bb5`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `2a8808cf-d811-4687-adc6-a14e9770d16a`, `5df4a174-b217-4ddf-b08e-62b839a7d0a3`

### chain3-unobserved-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `d3de645c-3cea-419f-8af9-9511faa926a3`, `b574b6e2-b26c-48b5-a3a2-ecc88671279a`
- **Hop B** (edge -> gateway1): missing, group `UNKNOWN`, TLS `unknown`, evidence `none`, observations none
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `343eec46-f949-40a0-82a2-336522b3998e`, `ca5391b7-bd62-4c4c-ac51-1f40ebe98b5f`

### chain4-hybrid (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `43f89990-cb93-4278-b07b-a8d59558b9d9`, `a0dd56fd-c53f-45da-9a21-7bc24a1bf22a`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `4719f2cc-e0e1-49bd-af53-9e0032a0b525`, `092d6739-c013-430b-84c4-c0308baac1f4`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `73d0ec58-08bf-4974-8b2a-13d8acfe7e44`, `9fa218d7-40f6-454a-8f0b-fbb46d2bcc62`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `46193885-e1a4-4f69-a66a-cdc090741f4b`, `06bef9d0-a652-4d3b-a93a-f2b7eec6273e`

### chain4-classical-middle (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `44647f16-58bb-43c8-9508-7b5f6311b789`, `292784b1-9b0e-4060-9cc4-3333851e8d5a`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `6ff2249d-f46b-4b5d-ad71-89d63acec5da`, `3ef26710-6452-4e28-b16e-6c92b56d8918`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `4c05b2c6-a0f6-46ca-aca5-23747d6659cc`, `5c8fe477-8df4-4627-89ae-3467f8b5ad76`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `e00cd683-1752-403d-bdb2-91ca7b4cfde4`, `4a22c681-cc31-43b7-b4ef-f694debb7a29`

## Reasons and evidence

- **chain3-hybrid**: request_id `79cf1bf4-309a-4652-b76f-986d705c9dcf`, transport `ok`, reasons: none
- **chain3-classical-first**: request_id `69a5ea7e-e53e-48c9-87b7-99f9dfc14303`, transport `ok`, reasons: none
- **chain3-classical-middle**: request_id `6b758bc2-24ef-49b9-a59c-9a773c0c158b`, transport `ok`, reasons: none
- **chain3-unobserved-middle**: request_id `618bf3bc-e4d9-4174-a34b-392bc1b1e4a7`, transport `ok`, reasons: hop_b_observation_missing
- **chain4-hybrid**: request_id `04cb3bf6-619a-4bcc-8456-74cc027cb481`, transport `ok`, reasons: none
- **chain4-classical-middle**: request_id `f3f4bfda-c9a9-42c7-83e9-aafc62a34c52`, transport `ok`, reasons: none

Raw sanitized JSONL event evidence is stored under `reports/chain-evidence/`.
