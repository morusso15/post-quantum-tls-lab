# Post-Quantum TLS Lab multi-hop chain report

Generated: 2026-12-30T15:48:20Z
Matrix run ID: a3434b49-054a-4b3b-a581-800845006578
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

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `19232cf7-60c0-49cf-a4ae-73563fe9591e`, `67463231-1a38-4be9-895a-e70109bbccf0`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `cabf6683-113f-4012-a37f-b59b288194e7`, `86347afc-7778-4d05-8ca0-51fc274d2f0e`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `bba572db-7dfb-472e-8cf0-20c90e3927cf`, `18335336-e4c9-49c3-9d4d-f0bdcf178687`

### chain3-classical-first (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519`, TLS `TLSv1.3`, evidence `client+edge`, observations `957baa49-fc07-4c78-b1e9-1eea2c9ae690`, `f9edc866-e466-4066-933a-690b8e2e5360`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `f49d10cf-d45e-468e-a2d4-10d703a74eba`, `89078958-000e-46d7-871e-6241980dad2c`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `e386861e-6c4e-4be0-b024-8b177eac812f`, `2b9d81e4-f304-4b10-a229-6a9aa70917e4`

### chain3-classical-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `e06c16dd-393d-46d3-a584-0220e77acd2b`, `546d50f3-170e-4998-9473-31837f464bdf`
- **Hop B** (edge -> gateway1): observed, group `X25519`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `67616461-74ed-4c83-a730-046f7c2429d1`, `8bef1745-6470-44e2-94f4-703ec73d4302`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `c3ebaaa8-10df-4a04-91c7-163c69553a37`, `a814200a-c11c-46e1-bf8f-93b1b131e50f`

### chain3-unobserved-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `8abc08af-5a16-4c39-9473-85fa62f24e8c`, `9bc3b425-a361-4ca3-876e-370c7030c6c2`
- **Hop B** (edge -> gateway1): missing, group `UNKNOWN`, TLS `unknown`, evidence `none`, observations none
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `69a4ed13-6d61-461d-8c3e-2bbd941619b0`, `cfc94afc-44b5-481a-8f64-3e6789053d4f`

### chain4-hybrid (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `063f57b6-4dfa-4bff-8aea-d4c60ac2032f`, `735e1f2e-d406-48a0-bef3-365b53bde69b`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `9d4a05bf-49a6-4ec6-90d3-f6c069d36c03`, `aac07b26-4d98-4fa8-939f-e23288872e5a`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `0d4f0f65-2e20-43fa-b56a-029a1ad51bcb`, `75d46e38-25e4-4d9e-915a-40e3f90259c5`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `78ad1be0-1c38-4894-b9e0-7cc37b772f72`, `c4dc87ec-bc4c-4519-8de3-6456d19c307c`

### chain4-classical-middle (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `68a7a655-b667-4b2d-81f2-309687fe50d6`, `0b1a141a-059f-4e53-a6ef-b0c7d7ed001a`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `fb57ba5d-828b-4a65-b2b4-35ac61d4cbe4`, `2716ed89-95da-4ae6-b022-06b4ee639ab4`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `9e0c331c-8170-4f1e-b134-f26ea924cb5e`, `8bccbce8-af58-4def-9a78-bc43592589c1`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `f1748e78-8fcf-4af4-87bb-405b98e3e885`, `70b31e22-ac52-4a54-a642-7080f7ff22bd`

## Reasons and evidence

- **chain3-hybrid**: request_id `b7dc9572-3ee7-447c-aefc-d525e82206f0`, transport `ok`, reasons: none
- **chain3-classical-first**: request_id `bb19dc7c-ff6f-4a67-ac3b-c2af627add47`, transport `ok`, reasons: none
- **chain3-classical-middle**: request_id `5028ab99-44aa-4ac9-a91c-ac75642ae383`, transport `ok`, reasons: none
- **chain3-unobserved-middle**: request_id `7acbb11f-0278-4d58-ba45-ecbf79e421ec`, transport `ok`, reasons: hop_b_observation_missing
- **chain4-hybrid**: request_id `d2dd3ebf-c388-4e26-aaca-f53cd0ff130c`, transport `ok`, reasons: none
- **chain4-classical-middle**: request_id `e0ea7607-6908-4e33-9d52-2621a901e4f4`, transport `ok`, reasons: none

Raw sanitized JSONL event evidence is stored under `reports/chain-evidence/`.
