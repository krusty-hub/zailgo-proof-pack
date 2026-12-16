#!/usr/bin/env python3
"""Stage the public GitHub proof repo from local ZAILGO work.

Copies only public-safe material: proof pack, authored solvers and
drivers for cleared chapters, receipts, and run records. Private keys,
state files with secrets, server binaries, prepared-answer files, and
the Chapter 05 launch kit stay out until their chapters clear.
Re-run after each future chapter clear, then commit and push.
"""
import re
import shutil
from pathlib import Path

ROOT = Path.home() / "workspace/25519-zailgo"
PACK = Path.home() / "workspace/goals/25519-ai-zailgo-challenge/files/zailgo-proof-pack"
STAGE = ROOT / "repo-export/zailgo-proof-pack"
REPO_URL = "https://github.com/krusty-hub/zailgo-proof-pack"

HOLD_TOOLS = {"ch06_recon.py", "ch06_brief.py", "test_ch06_recon.py"}  # Chapter 06 kit held until Chapter 6 clears (Chapter 05 cleared 2026-12-16; its kit is publishable)

if STAGE.exists():
    for child in STAGE.iterdir():
        if child.name == ".git":
            continue
        shutil.rmtree(child) if child.is_dir() else child.unlink()
STAGE.mkdir(parents=True, exist_ok=True)

# Proof pack at root
for name in ["certs.json", "verify_proof_pack.py", "VERIFICATION_LOG.txt", "PROOF_PACK.html"]:
    shutil.copy2(PACK / name, STAGE / name)

# README from the proof pack, with repo framing
pack_md = (PACK / "PROOF_PACK.md").read_text()
intro = f"""# ZAILGO (edward-04) completion proof pack | Plutonium

Verifiable completion proofs, solvers, and receipts for [25519.ai](https://25519.info/guide/) ZAILGO, the eight-chapter applied cryptography challenge played over SSH. Chapters 01 to 05 are cleared on one key: Chapters 01 to 04 with server-signed certificates, Chapter 05 with a fully recomputable receipt chain. Repository: {REPO_URL}

Start with the verification below, then browse `tools/` for the solvers and `receipts/` for the per-stage proof trail. Chapters 06 to 08 are still sealed; their proofs and solvers land here as each chapter clears, with a final update at the end of the event.

"""
body = pack_md.split("\n", 1)[1].lstrip("\n")
body = body.replace("Five chapters cleared on one key. Chapters 01 to 04 carry server-signed completion certificates; Chapter 05 issues no certificate, so its proof is a fully recomputable FRAME and STEP receipt chain. Built ",
                    "Proof pack built ")
tail = """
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
"""
(STAGE / "README.md").write_text(intro + body + tail)

# Docs
(STAGE / "docs").mkdir()
shutil.copy2(ROOT / "STATE.md", STAGE / "docs/STATE.md")
shutil.copy2(ROOT / "RUNBOOK.md", STAGE / "docs/RUNBOOK.md")

# Tools (authored code for cleared chapters)
(STAGE / "tools").mkdir()
for p in sorted((ROOT / "tools").glob("*.py")):
    if p.name in HOLD_TOOLS:
        continue
    shutil.copy2(p, STAGE / "tools" / p.name)
for p in sorted((ROOT / "tools").glob("*.c")):
    shutil.copy2(p, STAGE / "tools" / p.name)

# Receipts (proof trail, prepared-answer files excluded)
(STAGE / "receipts").mkdir()
for p in sorted((ROOT / "receipts").glob("*.json")):
    if "-prepared-" in p.name:
        continue
    shutil.copy2(p, STAGE / "receipts" / p.name)

(STAGE / "ROADMAP.md").write_text("""# Roadmap

Chapters 01 to 05 are cleared and published here with certificates or receipt chains, receipts, and solvers.

Chapters 06 to 08 are sealed as of 2026-12-16. As each chapter clears, this repository gains:

- The chapter completion certificate in `certs.json`, with the verifier extended to cover it
- Per-stage receipts under `receipts/`
- The chapter solvers and drivers under `tools/`
- Updated scoreboard and lessons in `docs/STATE.md`

A final update at the end of the event closes the pack at 8 of 8. Each future chapter's recon kit joins the repository with its clear.
""")

(STAGE / ".gitignore").write_text("""*.key
*.bak
id_ed25519*
state.json
*-prepared-*.json
.venv/
__pycache__/
bin/
sysroot/
""")

# Safety scan: fail loudly on anything private
bad_patterns = [r"BEGIN [A-Z ]*PRIVATE" + r" KEY", "AGE" + "-SECRET-KEY", "eadisa" + "970", "emmanuel" + "adisa79"]
hits = []
for p in STAGE.rglob("*"):
    if p.is_file() and ".git" not in p.parts:
        text = p.read_text(errors="ignore")
        for pat in bad_patterns:
            if re.search(pat, text):
                hits.append((str(p.relative_to(STAGE)), pat))
if hits:
    raise SystemExit(f"SECRET SCAN FAILED: {hits}")
files = sorted(str(p.relative_to(STAGE)) for p in STAGE.rglob("*") if p.is_file() and ".git" not in p.parts)
print(f"STAGED {len(files)} files, secret scan clean")
for f in files:
    print(" ", f)
