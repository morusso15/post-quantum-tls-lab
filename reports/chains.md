# PQ Cutover Lab multi-hop chain report

Generated: 2026-12-30T15:11:23Z
Matrix run ID: 62f8ec66-a2a2-4fca-a74e-10e68550c43e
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

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `80c1d1fb-0cc5-4148-b909-79b85c23634a`, `0c7bff71-b1f9-44ab-a7b4-006a60c84d9e`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `0dbdb912-abfa-4952-8356-a001d1112079`, `ed1cbd26-04c0-4294-9857-ec2388221146`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `b78ecb38-2fc9-47ab-8e84-8f38fb47d50d`, `a7ff3353-7f4d-4ba8-962a-eef68d964465`

### chain3-classical-first (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519`, TLS `TLSv1.3`, evidence `client+edge`, observations `bd8db664-3113-4deb-9b28-7bc55fee4f26`, `e761cb2a-2e90-4abc-85a0-d89a44e7142c`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `8eadfb81-33bc-4d9a-a57e-1ced8e4eced4`, `95160377-8a80-4ec5-9fb1-9adf73a1c00e`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `080ff9c8-a664-4cd6-8126-bbd5724aefb1`, `7c4e12eb-3d57-4d76-bf97-ad5c62526bcd`

### chain3-classical-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `d403b2ec-1acf-4e05-95ff-1f516ae6adb9`, `0c1b859f-0302-4256-8fdf-c485ca6dc6a1`
- **Hop B** (edge -> gateway1): observed, group `X25519`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `e13ea4ed-5e61-4e3a-8c77-07434f92673d`, `a77e9315-69ea-4688-bf0d-ae351b54dce0`
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `15da67bb-f5a8-485c-97c0-297c82579b46`, `40cb2419-18a3-4977-bf14-ead43419dc57`

### chain3-unobserved-middle (three-hop, 3 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `1867aaa5-4826-4c3e-85de-55377d9ee045`, `8bb258b2-7e03-4bf2-9acf-050fc8c72168`
- **Hop B** (edge -> gateway1): missing, group `UNKNOWN`, TLS `unknown`, evidence `none`, observations none
- **Hop C** (gateway1 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+backend`, observations `84fd698a-8766-43bf-b8b3-f164c7e02600`, `f4eb4460-bf8f-4fee-94c8-f53404809ed0`

### chain4-hybrid (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `085d524c-e9a3-4686-ae0e-bf00ea30c9d6`, `10008da7-c12b-48f0-b65b-68f64ae4f6ff`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `8287363e-5669-4750-8ba2-edf1ddd6bff2`, `07614db7-6297-428d-8d67-2e042cb96ddd`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `00b6f652-38d5-46ad-819d-b7f0663ecdf2`, `977efc8d-66ca-47db-8221-91dd492be9b1`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `bf52d75d-e07f-495f-bea0-56bd66eb9925`, `783adad4-c90f-44b5-94d2-bc2fa7a1645b`

### chain4-classical-middle (four-hop, 4 hops)

- **Hop A** (client -> edge): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `client+edge`, observations `cae4ebb9-ca61-491c-a15e-d1ae40a7f1f8`, `3be7bb2f-0f1d-4d4f-9f45-f90338d0bab7`
- **Hop B** (edge -> gateway1): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `edge+gateway1`, observations `f737faf4-156d-485d-ac7d-b0219a1647fa`, `074d4eed-fa2c-418f-b5d6-3a0be9462219`
- **Hop C** (gateway1 -> gateway2): observed, group `X25519`, TLS `TLSv1.3`, evidence `gateway1+gateway2`, observations `96b73a8a-5b90-47db-8b86-10f7a7d8ac1c`, `aa15f1a6-347f-492c-96ba-ee0a9fb63fc2`
- **Hop D** (gateway2 -> backend): observed, group `X25519MLKEM768`, TLS `TLSv1.3`, evidence `gateway2+backend`, observations `db65911d-3d11-4993-892b-ee0a9283de12`, `2e7ee4fb-0eb9-4740-b5f8-f7fed1d851fa`

## Reasons and evidence

- **chain3-hybrid**: request_id `49d7395f-56ac-40c2-9877-0f35d42d941d`, transport `ok`, reasons: none
- **chain3-classical-first**: request_id `71461007-70c3-4adb-938d-b459e007f933`, transport `ok`, reasons: none
- **chain3-classical-middle**: request_id `55829909-c8b6-46e6-84ae-e373001e25d0`, transport `ok`, reasons: none
- **chain3-unobserved-middle**: request_id `051ec561-25c4-4caa-ade9-c9c4053e8f4f`, transport `ok`, reasons: hop_b_observation_missing
- **chain4-hybrid**: request_id `6f2b7160-23d6-468f-88ab-109c52da9e93`, transport `ok`, reasons: none
- **chain4-classical-middle**: request_id `2cdf7120-2ffe-4fbc-8a7a-047d9ed958b4`, transport `ok`, reasons: none

Raw sanitized JSONL event evidence is stored under `reports/chain-evidence/`.
