# Post-Quantum TLS Lab multi-hop chain report

Generated: 2026-12-30T22:15:33Z
Matrix run ID: 27b95114-590a-48e1-9f40-b37065f5d9f4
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

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `624343c4-7bf9-4236-86ba-7d6acfe7298d`, `5fec3b4e-ccaf-4a83-98c9-8e14d15d5991`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `cd83591a-b165-462a-8851-35e606db4cb7`, `ebb257c4-fc31-4e1b-b56f-23e58da9e914`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `9976ac71-d254-4acc-99b0-2eff43fb59a4`, `2c331d4c-d786-4181-9d8b-8d541b953e9b`

### chain3-classical-first (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519`, TLS `TLSv1.3`, evidence `client+edge`, observations `92ea648b-91c9-4de2-a017-347c696685c6`, `1b7eef3a-5454-4b33-9bb7-8dd4f0e27928`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `489212a9-e0e0-4e7b-b748-5c942a48fe62`, `43f960cf-e502-49e9-9a9d-0a6ee16ec390`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `144dd575-8201-4b09-87ea-b57650098f60`, `f37bafa0-ad28-463d-a4c7-e84c9990f20a`

### chain3-classical-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `c2f17d21-0032-4d0e-8b7f-1748008357f9`, `0767397f-4ce3-418c-b179-fb8ff987f190`
- **Hop B** (edge -> gateway1): observed, group `X25519`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `756cd413-9ad1-41d2-a00f-9dc05dd53587`, `f0f98834-9f4e-435b-a108-73539cd02ce6`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `e5779cb1-c3e4-49b5-baf2-9e103b0fd071`, `0ca16020-4e37-4620-924a-f9ef2cf21460`

### chain3-unobserved-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `92a3c6be-8d62-471e-9afc-1ca98c06acd2`, `e3529004-9555-4da3-bc17-65fcd8dfa5aa`
- **Hop B** (edge -> gateway1): missing, group `UNKNOWN`, TLS `unknown`, evidence `none`, observations none
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `96b35d7b-301f-4c39-b8e3-c1523fa6d4f6`, `a636488e-4756-47fd-9f24-77788af0b6b2`

### chain4-hybrid (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `073afcd6-7ced-4f43-b686-e9124d55361e`, `2472170c-d1be-4d60-970e-e485be385f0c`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `de253543-501f-471b-8941-4e68f5a0e93b`, `933778d6-7248-478d-969c-2a07f15eccf6`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `4d281753-930b-4188-83ea-0c83a5cb86b8`, `2e7c2e22-9031-429d-9a48-9925e3dd5bbe`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `ed80f8c8-065e-41b5-89e1-40b068df9c05`, `10881a5d-3c26-425e-94d6-59dca19dca5c`

### chain4-classical-middle (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `a60bf6f2-2702-41d0-9484-3b4d702fed7c`, `fd86534c-5803-4c47-9b3a-0fabc4045080`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `b748e59a-de9c-4c31-8664-3b4292f9cdbf`, `5a9e65f9-806d-4ed8-846a-f769d42b8a8d`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `02177e53-3bdc-4cc9-97cc-76f708e6c624`, `8ff72075-2ed4-460b-a713-463190ed2066`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `4a4f1552-7f8a-4ee3-a0c6-52c08c7c69fc`, `6aa55458-41de-424a-8655-72d07b6cc827`

## Reasons and evidence

- **chain3-hybrid**: request_id `21d25ef2-a41f-4e6e-a491-62e99332c111`, transport `ok`, reasons: none
- **chain3-classical-first**: request_id `b30abdfe-a1f3-47a0-9fd8-26f4fb13f92e`, transport `ok`, reasons: none
- **chain3-classical-middle**: request_id `b3cc60fd-8eae-44d9-8d02-80be63a41bbe`, transport `ok`, reasons: none
- **chain3-unobserved-middle**: request_id `0339e3fa-91e4-485c-bdff-63f896adb2f2`, transport `ok`, reasons: hop_b_observation_missing
- **chain4-hybrid**: request_id `f4682bb2-0ee0-425f-9c29-2a4382dc4af1`, transport `ok`, reasons: none
- **chain4-classical-middle**: request_id `640966e9-eeff-48af-9fb3-33c9e2588bad`, transport `ok`, reasons: none

Raw sanitized JSONL event evidence is stored under `reports/chain-evidence/`.
