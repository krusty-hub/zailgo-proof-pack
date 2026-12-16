# ZAILGO (edward-04) completion proof pack | Plutonium

Verifiable completion proofs, solvers, and receipts for [25519.ai](https://25519.info/guide/) ZAILGO, the eight-chapter applied cryptography challenge played over SSH. Chapters 01 to 05 are cleared on one key: Chapters 01 to 04 with server-signed certificates, Chapter 05 with a fully recomputable receipt chain. Repository: https://github.com/krusty-hub/zailgo-proof-pack

Start with the verification below, then browse `tools/` for the solvers and `receipts/` for the per-stage proof trail. Chapters 06 to 08 are still sealed; their proofs and solvers land here as each chapter clears, with a final update at the end of the event.

Proof pack built 2026-12-16 09:57 WAT.

## Player

- Name: Plutonium
- Player ID: `20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e`
- SSH public key: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOggggyg4+X6nDJXLESsyKuq+mq43+bXwdEi/PDquiId`
- Key fingerprint: `SHA256:ICmczQPrWvuN/pdZRyE7oBeMGq2daG6pSsTttYmRCE4`
- Server: `25519.ai`, host fingerprint `SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0`
- Certificate seal key: `e41ef0260e9bed03aa7307e1cd9bda9f9bfafd2e564bdc3f8f0dfeb252e37381`
- Repository: https://github.com/krusty-hub/zailgo-proof-pack

## Clears at a glance

| Chapter | Door | Cleared (WAT) | Finale receipt | Certificate | Hall |
|---|---|---|---|---|---|
| 01 Edward | `ssh 25519.ai` | 2026-12-15 00:11:42 WAT | `937436ed96f4f9c7...` | verified | opted in |
| 02 Shamir | `ssh -tt shamir@25519.ai` | 2026-12-15 00:21:01 WAT | `a48e02048d251d52...` | verified | opted in |
| 03 Alice | `ssh -tt alice@25519.ai` | 2026-12-15 01:15:53 WAT | `certificate issued` | verified | opted in |
| 04 Bob | `ssh -tt bob@25519.ai` | 2026-12-15 11:09:37 WAT | `eab02a7d8fe55dbc...` | verified | opted in |
| 05 Rivest | `ssh -tt rivest@25519.ai` | 2026-12-16 09:53:03 WAT | `4d59493ed5492163...` | receipt chain | opted in |

## How to verify in 60 seconds

Run the checker in this folder. It recomputes the player ID from the public key, verifies every Chapter 01 to 04 certificate signature under the seal key above, confirms each certificate binds this player ID and the act receipts listed below, and for Chapter 05 recomputes every STEP from its FRAME and re-verifies the signature triage verdicts.

```
pip install cryptography
python3 verify_proof_pack.py
```

Expected result: PASS on all five chapters. Full fields, bodies, and signatures sit in `certs.json`. Chapter 01 uses a signed message format; Chapters 02 to 04 sign NUL-joined certificate fields; Chapter 05 recomputes from embedded FRAME data. The checker handles all three.

## Chapter 01 Edward

- Door: `ssh 25519.ai`
- Stages: Intake I-II, Vault, Optics, Witness, Gates, Finale
- Cleared: 2026-12-14T23:11:42.073Z (2026-12-15 00:11:42 WAT)
- Finale seal: `937436ed96f4f9c7d6b6181f48380c957b37461c9b4e8b2c6dde764ba84e089a`
- Hall: opted in

Techniques used:

- Ed25519 nonce-reuse key recovery from journal signature pairs
- Winternitz one-time signature chain handling in the Vault cover search
- Visual XOR stacking to recover the Optics payload
- Merkle bisection with cryptographic liar detection (witness-beta at leaf 35)
- Broken Schnorr gate forgery and a Shamir-shared finale seal

Receipts:

- Vault receipt: `19e3cb15228dee014505a0eef3121b7e65f6daf9bda12e8128878d51aecced7e`
- Optics seal: `c9ece85086047139a25b196f3250cea3189ff3b4a1dc88f9a0563b67da54cabc`
- Witness seal: `d3e19f0022f4a844b9391c970ad4767e5b3bd49dc48c7d5b7490982b65a938b2`

Certificate message: `endgame/v2/cert/20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e/1797289902073`

Certificate signature: `33c160f4174affc62c63bb61de0bc89d3f635e443c5e680828dce71d696bb1487f28676a33ac7d25db5fbede50c12a76d93c96c2f12c131807b9d582c7646101`

Zero alarms, zero cooldowns, attempts untouched at 3/3.

## Chapter 02 Shamir

- Door: `ssh -tt shamir@25519.ai`
- Stages: Ledger, Oracle, Custodians, Envelope, Finale
- Cleared: 2026-12-14T23:21:01.127Z (2026-12-15 00:21:01 WAT)
- Finale receipt: `a48e02048d251d5203c1a3b4413fb23a6bd9c6e8923c1f20d93f6b16762ceb98`
- Hall: opted in

Techniques used:

- HMAC STEP ratchet sessions with per-turn digest chaining
- Tampered ledger reconstruction anchored under root.pub (real signer decided by anchor, framing cutover and rotated segment recovery)
- Hadamard oracle secret recovery from 8 calibrated queries
- Custodian liar detection by pair cross-terms at both coordinates (honest pair B, L)
- HKDF and AES-GCM envelope canonicalization across TLV, KV, and JSON engines, each validated against live SAMPLE output

Receipts:

- Act 1 receipt: `41c0f2c394f758abee9077f06e0c5286788393a0fdcbd69f9c26911367615a0f`
- Act 2 receipt: `e80dd9c9674cba208e7d6e4e062887157fc1222e1a6d1af37a6f24bd812b0602`
- Act 3 receipt: `13903a19c2badf3d47624e795c89b831b2214e00ffb891dafd4d1a97b11b06cd`
- Act 4 receipt: `c8750c903d379f1f04f4af00562b9a234d316d8c23054db6db46c46498131434`

Certificate fields bound by the signature:

- `endgame/ch02/cert/v1`
- `06b63c4f5229978924692762a963f412244c2a477052fa9aab9ce9d76cc32256`
- `20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e`
- `13903a19c2badf3d47624e795c89b831b2214e00ffb891dafd4d1a97b11b06cd`
- `c8750c903d379f1f04f4af00562b9a234d316d8c23054db6db46c46498131434`
- `2026-12-14T23:21:01.127Z`

Certificate signature: `2a718e9d45ef945f7044644dc308187764e3506490d79697871b1d6d99ccc87980c2440d3322510b105fbd0de67ac0835efc3372156ad66e62e43746d3522608`

Clean run, no hard-locks and no bad submissions. Certificate binds the Act 3 and Act 4 receipts.

## Chapter 03 Alice

- Door: `ssh -tt alice@25519.ai`
- Stages: Hash, Circuit, Beacon, Tower, Finale
- Cleared: 2026-12-15T00:15:53.004Z (2026-12-15 01:15:53 WAT)
- Finale (SETTLE accepted, certificate issued)
- Hall: opted in

Techniques used:

- Constructive steering collision for an 18-round SHA-256 variant (t=3, found at trial 7)
- Reversible Toffoli circuit synthesis, exhaustively verified over all inputs (125 gates, volume 952)
- Fermat factoring of a 512-bit beacon modulus and packed commitments, three consecutive round wins
- Binary-field GHASH tower folding over 16 root-signed witness rows, decoy signers rejected
- Wesolowski VDF at T=2,500,000 plus 40D lattice CVP (dist2 174,366 against a 259,281 bound)

Receipts:

- Act 1 receipt: `3f828ec26b6d289fd7217835857bf8c7063ccd3fbf6a89abe4ca5089b9beb504`
- Act 2 receipt: `a75e48d3666ce02e48016137afb1005730daa4896820d65281f079e0b13e4ab4`
- Act 3 receipt: `998707e6c988d7c7e282f716bde028a45d1c35609616d8fa02994b94bad9d641`
- Act 4 receipt: `ee762f4a4944fc56a4412f9d66fd31b425aad31e72fdf7822781a5e2cb98179b`

Certificate fields bound by the signature:

- `endgame/ch03/cert/v1`
- `06b63c4f5229978924692762a963f412244c2a477052fa9aab9ce9d76cc32256`
- `20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e`
- `998707e6c988d7c7e282f716bde028a45d1c35609616d8fa02994b94bad9d641`
- `ee762f4a4944fc56a4412f9d66fd31b425aad31e72fdf7822781a5e2cb98179b`
- `27dbb2f9568d4bb2c43af5d7bde63f0855b241d71ec4bd6aafc0bbb12835fd31b237ec089cd6039c35a0b5720acaa9ee1f0151d36690fc6b1b1a28a10e963a26199eeb95c8c03d88c931b5258722e2c1566f4d0d97a97dc5bc7f529e91584594735ef86ffd5370dc3a74aef88009a2691d4ed4a5e567d67c288e73dd0186f8aa8e851d832796b8d5679d8297955ff88f3ae3361533f4cee92ae53ffa3c2629a7dd71ac396955c7319bfb4d9764027e31227bb6dd5c4f32b852c4b0adfa6c47c431c51a05c2d52b57ea2d79d4a9c745798df848a17631374c0540091bf3e2799faa1db6937630504d52b332d659dba93169227d0c3762952051283149d5d37097`
- `2026-12-15T00:15:53.004Z`

Certificate signature: `79ff64aaa30fcd8a2a2b2e57d7394ac03d55b30c429a4441021ca7be56a4e8c166f47f6a6e34886cffc607ba5548fa30821fcf83d9d3e53deb9ce6c46a560c06`

Certificate binds the Act 3 and Act 4 receipts and the VDF output y. One VDF submission was rejected for a prime-derivation variant, corrected to counter iteration, then accepted. No act hard-locked.

## Chapter 04 Bob

- Door: `ssh -tt bob@25519.ai`
- Stages: Layer-0, Penrose, Torus, Relay, Core, Topdoor
- Cleared: 2026-12-15T10:09:37.166Z (2026-12-15 11:09:37 WAT)
- Topdoor finale receipt: `eab02a7d8fe55dbc8de552b3d3447f8f1ea8f6862d2ea1b423cfc2b090999dbb`
- Hall: opted in

Techniques used:

- 16-QAM audio knock decoding with parity-checked frames
- RISC-V Keccak sponge VM reversing (mirror.rv64), circuit proven with a custom emulator before submission, accepted first try
- Imaginary quadratic class-group index calculus: C relation sieve (1,105 verified relations), modular HNF, exact CVP with error norms 381 and 65
- ML-KEM-768 decapsulation oracle secret recovery from 8 crafted probes, secret verified with max error 2
- 96D phason lattice traversal across 4 hops with BKZ reduction and drift-canceling targets
- Four 45,000,000-step Wesolowski VDFs and a hybrid post-quantum age BIND and UNLOCK finale

Receipts:

- Stratum 1 receipt: `58f1280d1b69b74540922a077375f1a6fb99bdb5e69538bff8c0ba732c2b0a12`
- Stratum 2 receipt: `3b022bc0a1aec236bf2a9e77a8db6c710af7bba5cee022b1f48f090804c9436c`
- Stratum 3 receipt: `a553322d672ed79659d6ac43bc2aa3152e5579231f301b4c8800556045633635`
- Stratum 4 receipt: `170d6cd86b51e21237fc6263e29498b523a25c09f2cf347f507c474577297115`

Certificate fields bound by the signature:

- `endgame/ch04/cert/v1`
- `06b63c4f5229978924692762a963f412244c2a477052fa9aab9ce9d76cc32256`
- `20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e`
- `a553322d672ed79659d6ac43bc2aa3152e5579231f301b4c8800556045633635`
- `170d6cd86b51e21237fc6263e29498b523a25c09f2cf347f507c474577297115`
- `73d43005ea6ffb967c3ecf355b411413db728ca51d1f3fd800c41f82803351a2`
- `2026-12-15T10:09:37.166Z`

Certificate signature: `e578ef8707e0dc149e772bf372098226bd592a620403227e3894fccfb94adb1b0b97725ce04a3287ca2a6136e4a641ac4925141af0c4a7de185c9f1a030a370c`

Certificate binds the Stratum III and IV receipts and the post-quantum recipient hash. No act hard-locked and no paid reset was used in any chapter.

## Chapter 05 Rivest

- Door: `ssh -tt rivest@25519.ai`
- Stages: Teaser QAM, Signed Board 00, VT520 Scope, Stereo Tape, SB-12 WPM
- Cleared: 2026-12-16T08:53:03Z (2026-12-16 09:53:03 WAT)
- CLEAR receipt: `4d59493ed5492163b8e76117a2fd8e546f805687b51bc2410274a3b0d2b686f7`
- Hall: opted in

Techniques used:

- 4x16-QAM broadcast demodulation by two independent methods (768 of 768 data nibbles agree, parity 192 of 192)
- Ed25519 signature triage under root.pub: anchor, Board 00, and calibration trace verify; the http-418 trace is a forged decoy
- Kinetic snow scope decoding by inter-frame drift correlation, exposing the tape path
- Stereo L-R phase cancellation to recover the line-card number and desk word beneath the intercept decoy
- RV64IM QMF reversing: filter taps extracted from binary memory, receiver proven against a custom emulator on every round
- Depth-6 wavelet packet pruning and synthesis: 32 wholly clear tiles per round, TX energy 1, jammed energy near zero

Receipts:

- Round 1 OK receipt: `9aee5abe653df72897b36b6d9bdbe30a674bc7eca16e3d2d218a544cd21fd678`
- Round 2 OK receipt: `c0170df22b4400a4ac1bc407f097c50ad98fc61f8c4b69f1ecff984cc322be71`
- Round 3 OK receipt: `4d59493ed5492163b8e76117a2fd8e546f805687b51bc2410274a3b0d2b686f7`

Server-issued receipt chain (no certificate is issued for this chapter; every STEP below recomputes exactly from its FRAME):

- Round 1: token `6cc7e160575cf19011fbfa7b788be2d84f3615c0bb427d2cfe04aae39efed9c7`, slots `1320`, nonce `398c7438776ecddddfe6687ff6d78726`, mask `000034048071879f`, OK receipt `9aee5abe653df72897b36b6d9bdbe30a674bc7eca16e3d2d218a544cd21fd678`
- Round 2: token `cb7bc5fb73cfc3074ed307ff7ef1d1ca3e2039528aea55f2b5641d2a6ff2c919`, slots `3201`, nonce `62403cd38526b3d48bebe541e3333444`, mask `08000001e086e9ef`, OK receipt `c0170df22b4400a4ac1bc407f097c50ad98fc61f8c4b69f1ecff984cc322be71`
- Round 3: token `0c2674f37d3f891d53380d1f37e275fc452c5c7857a1a39d04addc82f0b175d9`, slots `2013`, nonce `dc89a1053025cbc6bf7c668fb0c19e70`, mask `000054010070869f`, OK receipt `4d59493ed5492163b8e76117a2fd8e546f805687b51bc2410274a3b0d2b686f7`
- CLEAR receipt: `4d59493ed5492163b8e76117a2fd8e546f805687b51bc2410274a3b0d2b686f7`
- Replay: Fresh session re-OPEN 2026-12-16 replayed CLEAR 4d59493ed5492163b8e76117a2fd8e546f805687b51bc2410274a3b0d2b686f7 and OK HALL ON (ch05/cert_hunt_transcript.log).

Signature triage under root.pub `9f792edc0b3a206f187ad888f8bb13ee4b4e55b055f7b406508c4db9e908ee77`: anchor, Board 00, and calibration trace verify; http-418 trace fails (forged decoy). The checker re-verifies all four verdicts from data embedded in certs.json.

Cleared on the first attempt with zero of 6 credits spent: one OPEN and three STEPs, each verified offline and cross-checked against the RV64 emulator before sending. The server issues no certificate for this chapter, so the proof is the receipt chain above: every STEP recomputes exactly from its FRAME, and a fresh re-OPEN replayed the same CLEAR receipt. No Chapter 05 arena was announced.

## Run integrity

- Every final answer was verified offline before submission, so no act hard-locked in any chapter and no paid reset was used.
- Chapter 05 spent zero of its 6 credits: one OPEN and three STEPs, each verified offline and cross-checked against the RV64 emulator before sending.
- Decoy files signed by rogue keys were rejected by verifying material under each chapter root.pub before trusting it.
- Progress is key-bound by design: parameters, receipts, and secrets derive from the player key, so these clears cannot be copied from another player's answers.

## Context, stated plainly

- Chapters 01 to 05 had public guides and prior community clears before these runs. The proof here is independent completion on this key, not first-clear credit.
- The 140D Arena (2026-12-07T23:11Z to 2026-12-09T23:11Z, 11 participants) and the 160D Arena (2026-12-12T00:02:57Z to 2026-12-14T00:02:57Z, 10 participants) both closed before these clears, so no arena entries are claimed.
- Chapter 05 broke overnight on 2026-12-16 and was cleared the same morning at the frontier; no Chapter 05 arena was announced. Chapters 06 to 08 remain sealed (5 of 8 seals broken).

## What this demonstrates

- Signature attacks and defenses: nonce reuse, Schnorr forgery, Winternitz chains, anchor-verified trust decisions
- Oracle abuse and secret recovery: Hadamard queries, ML-KEM decapsulation probes, custodian cross-term detection
- Lattice work: BKZ reduction, HNF, exact and embedded CVP in up to 96 dimensions
- Hash and VDF engineering: steering collisions, Wesolowski proofs up to 45,000,000 steps
- Binary reversing: stripped RISC-V VMs, custom emulation, proof before submission
- Signal processing: 4x16-QAM demodulation, kinetic-drift scope decoding, stereo phase cancellation, wavelet packet synthesis under a jammer grid
- Post-quantum practice: ML-KEM-768, hybrid age key exchange, post-quantum SSH key exchange

## Repository contents

- `certs.json` and `verify_proof_pack.py`: machine-readable certificates and the offline checker
- `PROOF_PACK.html`: the same proof pack as a standalone page
- `tools/`: authored solvers, drivers, and helpers for Chapters 01 to 05 (Python and C)
- `receipts/`: per-stage receipts and completion records for Chapters 01 to 05
- `docs/STATE.md`: chapter scoreboard, completion records, and live lessons
- `docs/RUNBOOK.md`: operating rules for chapter runs
- `ROADMAP.md`: what lands here as Chapters 05 to 08 clear

Private keys, per-player state files, and server binaries are intentionally not published. Puzzle parameters bind to the player key, so published receipts and solvers cannot be replayed as answers on another key.

## Reproducing the tooling

Solvers target Python 3.12 with `cryptography`, `numpy`, `gmpy2`, `fpylll`, `sympy`, and `z3-solver`. The C helpers (`vdf_solve.c`, `torus_sieve.c`, `hnf_mod.c`) build against GMP. The Chapter 04 finale used `age` v1.3.1 with hybrid post-quantum keys. The fplll BKZ strategies file comes from the fplll project defaults.
