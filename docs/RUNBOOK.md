# 25519.ai (ZAILGO / edward-04) runbook

Primer: https://25519.info/guide/ | Index: https://25519.info/ (4 of 8 seals broken, chapters 1-4 guides solved, 5-8 sealed)
Host fingerprint to verify on first connect: SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0
Key exchange: mlkem768x25519-sha256

## Identity (dedicated, do not reuse Muse system key)
- Private key: ~/workspace/25519-zailgo/id_ed25519_zailgo (chmod 600, back up, loss = progress unrecoverable)
- Public key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOggggyg4+X6nDJXLESsyKuq+mq43+bXwdEi/PDquiId zailgo-plutonium
- player_id: 20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e
- Venv: ~/workspace/25519-zailgo/.venv (cryptography, numpy verified)
- Offline self-tests: tools/selftest.py PASS (nonce reuse, Shamir, STEP mac, point codec)

## BLOCKER (2026-12-14)
Outbound SSH is off for this assistant: "Muse settings -> Permissions -> Direct network protocols, switch ssh from Deny to Ask".
No server contact, no attempts burned, no submissions made yet.

## Chapter 01 readiness (2026-12-14 late prep, all offline)
- Solvers built and synthetic-tested end to end: tools/ch01_solvers.py (Intake I/II, Vault, Optics, Witness, Gates, Finale), tools/guardrails.py (budgets + trap blocklist + submit gate + receipts), tools/ch01_driver.py (ordered live plan, dry-run only). Tests: tools/test_ch01_synthetic.py, all pass; tools/selftest.py pass.
- Two real bugs caught and fixed by the synthetic tests: Ed25519 basepoint x-root sign (odd root = -B, fails against real signatures) and point decompression now rejects non-canonical y >= p (Witness liar check depends on it).
- Host pin finding: the published fingerprint SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0 does not match the published ssh-ed25519 blob, whose fingerprint is SHA256:v5pWI/xxCP+8OKaEr21S4ffmdfacu70ZyaW5y+6qWNY (ssh-keygen verified). The blob is the seal key for completion certificates. First connect: accept only if SSH presents the published fingerprint, then pin the presented key. Mismatch = stop and recheck the landing page.
- Key backed up (byte-identical, chmod 600) at ~/workspace/goals/25519-ai-zailgo-challenge/hidden_files/key-backup/. player_id recomputed and matches.
- Live-run honesty note: parsers for journal.log columns, VAULT/GATES/SHARES output formats, and the Optics font templates are adapted to the real files and man pages during the run, before any submission. Solvers refuse to produce a command when verification fails.

## Doors
- Ch01: ssh -i id_ed25519_zailgo 25519.ai (exec mode ok, nc -U /run/edward/*.sock)
- Ch02: ssh -tt shamir@25519.ai | Ch03: ssh -tt alice@25519.ai | Ch04: ssh -tt bob@25519.ai
- Ch02+ : live PTY only, STEP <payload> <mac> ratchet, feed ROUND/DIGEST forward

## Golden rules
1. ls -la everywhere, read /opt/edward/docs man pages, find / hides files in Ch01.
2. Trust only root.pub (/etc/edward/chXX/root.pub) from Ch02 on. Decoys: signer-a, alt-signer, mirror/, rogue traces.
3. Hex vs raw bytes is bug #1. bytes(key)/raw32 = bytes.fromhex. hex/ascii = .encode().
4. Verify 100% offline before any SUBMIT/COMMIT/SEAL/SETTLE. Bad MAC = free. Valid MAC + wrong final = hard-lock or 5-min cooldown.
5. Save every receipt in receipts/. After OK completion, fresh session, HALL OPT-IN.
6. After each chapter clear, update the public proof repo https://github.com/krusty-hub/zailgo-proof-pack: extend tools/build_proof_pack.py to the new chapter, rebuild the pack, rerun tools/stage_github_repo.py (secret scan must pass), commit, and push. At the end of the event (8 of 8), publish the final pack update and close the roadmap. Private keys, state.json files, server binaries, prepared-answer files, and uncleared-chapter kits never enter the repo.
7. Seal-break recon pre-authorization (standing pattern, set for Chapter 5 on 2026-12-15 11:58 WAT and renewed for Chapter 6 on 2026-12-16 10:47 WAT): on a confirmed break of the next sealed chapter, run that chapter's recon kit immediately with the published username (Chapter 06: tools/ch06_recon.py; game key, host-pin abort, allowlisted shell reads, man pages, root.pub, capped pulls, incremental manifest), then one STATUS probe only to sockets whose generated brief verdict is FREE-CONFIRMED (STATUS is a session command, no OPEN required first, man page states free or no-budget handling); DEFERRED-OPEN waits, LIKELY-FREE and UNKNOWN get no probe. Never OPEN, never any billable or final verb, never RESET, no server writes. Alert Emmanuel with recon findings, door, focus, arena window, and recommended move, then wait for fresh authorization before any run. Each chapter's pre-authorization is consumed by its break; renew it for the following chapter after each clear.

## Ch01 order of operations (all offline-verified before sending)
1. STATUS intake.sock, pull archive.pub + dispatch.log, verify 10 rows offline, 1 valid. Seal = HMAC(intake_nonce, SHA256(frame)). Never submit .quarantine/intake.seal. Do not burn 8 verify oracle calls.
2. reel.bin: reverse every R (pre-cutover MSB-first). journal.log: R as-is. Find shared R, recover a, assert a*B == archive.pub, submit a < L little-endian.
3. Vault x=1: offline search AUDIT pair covering target digits (min(d1,d2) <= target on 23 chains), 2 distinct AUDIT signs only, never SIGN DECOMMISSION.
4. Optics x=2: XOR plates (README OR is a trap), downsample 2x, 20 hex chars, watch b vs d.
5. Witness x=3: left-child binary search, 14 subtree + 2 leaf = 16 queries (<20 budget). Honest leaf decompresses as valid Ed25519 point.
6. Gates x=4: gate-2 only. c hashes 0x0002 not R. nonce hashed as 64-char ASCII hex. Fresh random s, R = sB - cY. Never touch gates 1/3/4, never replay R.
7. Finale: hash x=1..4 shares, do NOT hash x=5,6. Lagrange at 0 mod 2^255-19. SEAL, then HALL OPT-IN.

## Token note
UNKN (Solana, H2xZNz84xkWYzJFpijvdpcekT27B3j2rVBmcqmVTBAGS) is community-attached, not required by the primer to play. 2026-12-14 snapshots: ~$174K mcap, ~$6K liquidity, top holder ~90%, top 10 ~97%. Treat as high-risk meme, do not buy to play.
