#!/usr/bin/env python3
"""Build the ZAILGO proof pack from saved state and receipts.

Extracts the four completion certificates, re-verifies every Ed25519
signature offline under the server seal key, and writes certs.json,
PROOF_PACK.md, and PROOF_PACK.html. Aborts if any check fails.
"""
import base64
import hashlib
import html
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

ROOT = Path.home() / "workspace/25519-zailgo"
OUT = Path.home() / "workspace/goals/25519-ai-zailgo-challenge/files/zailgo-proof-pack"
SEAL_KEY = "e41ef0260e9bed03aa7307e1cd9bda9f9bfafd2e564bdc3f8f0dfeb252e37381"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"
HOST_FP = "SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"
WAT = timezone(timedelta(hours=1))

pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(SEAL_KEY))


def verify(sig_hex: str, msg: bytes) -> bool:
    try:
        pub.verify(bytes.fromhex(sig_hex), msg)
        return True
    except InvalidSignature:
        return False


def load(p):
    return json.loads((ROOT / p).read_text())


def wat(utc_iso: str) -> str:
    dt = datetime.fromisoformat(utc_iso.replace("Z", "+00:00"))
    return dt.astimezone(WAT).strftime("%Y-%m-%d %H:%M:%S WAT")


def short(h: str) -> str:
    return h[:16] + "..." if len(h) > 20 else h


# Player key material (public only)
publine = (ROOT / "id_ed25519_zailgo.pub").read_text().split()
wire = base64.b64decode(publine[1])
assert hashlib.sha256(wire).hexdigest() == PLAYER_ID, "player_id mismatch"
fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode().rstrip("=")
assert fingerprint == "SHA256:ICmczQPrWvuN/pdZRyE7oBeMGq2daG6pSsTttYmRCE4", fingerprint
ssh_pubkey = " ".join(publine[:2])

chapters = []

# Chapter 01
c1 = load("receipts/ch01-completion-20261215T001200.json")["data"]
msg1 = c1["cert_msg"]
ts1_ms = int(msg1.rsplit("/", 1)[1])
utc1 = datetime.fromtimestamp(ts1_ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
body1 = msg1.encode()
ok1 = verify(c1["cert_sig"], body1)
assert ok1 and c1["cert_key"] == SEAL_KEY
chapters.append({
    "chapter": "01", "name": "Edward", "door": "ssh 25519.ai",
    "stages": ["Intake I-II", "Vault", "Optics", "Witness", "Gates", "Finale"],
    "techniques": [
        "Ed25519 nonce-reuse key recovery from journal signature pairs",
        "Winternitz one-time signature chain handling in the Vault cover search",
        "Visual XOR stacking to recover the Optics payload",
        "Merkle bisection with cryptographic liar detection (witness-beta at leaf 35)",
        "Broken Schnorr gate forgery and a Shamir-shared finale seal",
    ],
    "cleared_at_utc": utc1, "cleared_at_wat": wat(utc1),
    "finale_receipt": c1["finale_seal"], "finale_label": "Finale seal",
    "act_receipts": {
        "Vault receipt": c1["answers"]["x1_vault_receipt"],
        "Optics seal": c1["answers"]["x2_optical_seal"],
        "Witness seal": c1["answers"]["x3_witness_seal"],
    },
    "hall_opt_in": True,
    "cert": {"format": "signed message", "cert_msg": msg1,
             "body_hex": body1.hex(), "sig_hex": c1["cert_sig"], "verified": ok1},
    "notes": "Zero alarms, zero cooldowns, attempts untouched at 3/3.",
})

# Chapter 02
d2 = load("ch02/state.json")
body2 = bytes.fromhex(d2["cert_body"])
ok2 = verify(d2["cert_sig"], body2)
assert ok2 and d2["cert_fields"][2] == PLAYER_ID and "opted_in=1" in d2["hall_reply"]
chapters.append({
    "chapter": "02", "name": "Shamir", "door": "ssh -tt shamir@25519.ai",
    "stages": ["Ledger", "Oracle", "Custodians", "Envelope", "Finale"],
    "techniques": [
        "HMAC STEP ratchet sessions with per-turn digest chaining",
        "Tampered ledger reconstruction anchored under root.pub (real signer decided by anchor, framing cutover and rotated segment recovery)",
        "Hadamard oracle secret recovery from 8 calibrated queries",
        "Custodian liar detection by pair cross-terms at both coordinates (honest pair B, L)",
        "HKDF and AES-GCM envelope canonicalization across TLV, KV, and JSON engines, each validated against live SAMPLE output",
    ],
    "cleared_at_utc": d2["cert_fields"][-1], "cleared_at_wat": wat(d2["cert_fields"][-1]),
    "finale_receipt": d2["finale_receipt"], "finale_label": "Finale receipt",
    "act_receipts": {f"Act {i} receipt": d2[f"receipt_{i}"] for i in range(1, 5)},
    "hall_opt_in": True,
    "cert": {"format": "NUL-joined fields", "fields": d2["cert_fields"],
             "body_hex": d2["cert_body"], "sig_hex": d2["cert_sig"], "verified": ok2},
    "notes": "Clean run, no hard-locks and no bad submissions. Certificate binds the Act 3 and Act 4 receipts.",
})

# Chapter 03
d3 = load("ch03/state.json")
body3 = "\x00".join(d3["cert_fields"]).encode()
ok3 = verify(d3["cert_sig"], body3)
assert ok3 and d3["cert_fields"][2] == PLAYER_ID and "opted_in=1" in d3["hall_reply"]
comp3 = load("receipts/ch03-completion-20261215T011559.json")["data"]
assert comp3["y"] == d3["cert_fields"][5]
chapters.append({
    "chapter": "03", "name": "Alice", "door": "ssh -tt alice@25519.ai",
    "stages": ["Hash", "Circuit", "Beacon", "Tower", "Finale"],
    "techniques": [
        "Constructive steering collision for an 18-round SHA-256 variant (t=3, found at trial 7)",
        "Reversible Toffoli circuit synthesis, exhaustively verified over all inputs (125 gates, volume 952)",
        "Fermat factoring of a 512-bit beacon modulus and packed commitments, three consecutive round wins",
        "Binary-field GHASH tower folding over 16 root-signed witness rows, decoy signers rejected",
        "Wesolowski VDF at T=2,500,000 plus 40D lattice CVP (dist2 174,366 against a 259,281 bound)",
    ],
    "cleared_at_utc": d3["cert_fields"][-1], "cleared_at_wat": wat(d3["cert_fields"][-1]),
    "finale_receipt": None, "finale_label": "Finale (SETTLE accepted, certificate issued)",
    "act_receipts": {f"Act {i} receipt": d3[f"receipt_{i}"] for i in range(1, 5)},
    "hall_opt_in": True,
    "cert": {"format": "NUL-joined fields", "fields": d3["cert_fields"],
             "body_hex": body3.hex(), "sig_hex": d3["cert_sig"], "verified": ok3},
    "notes": "Certificate binds the Act 3 and Act 4 receipts and the VDF output y. One VDF submission was rejected for a prime-derivation variant, corrected to counter iteration, then accepted. No act hard-locked.",
})

# Chapter 04
d4 = load("ch04/state.json")
kv = {}
for line in d4["topdoor_unlock_reply"].splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()
body4 = bytes.fromhex(kv["cert_body"])
ok4 = verify(kv["cert_sig"], body4)
assert ok4 and kv["cert_pubkey"] == SEAL_KEY and "opted_in=1" in d4["topdoor_hall_reply"]
assert body4.decode().split("\x00") == d4["topdoor_cert_fields"]
chapters.append({
    "chapter": "04", "name": "Bob", "door": "ssh -tt bob@25519.ai",
    "stages": ["Layer-0", "Penrose", "Torus", "Relay", "Core", "Topdoor"],
    "techniques": [
        "16-QAM audio knock decoding with parity-checked frames",
        "RISC-V Keccak sponge VM reversing (mirror.rv64), circuit proven with a custom emulator before submission, accepted first try",
        "Imaginary quadratic class-group index calculus: C relation sieve (1,105 verified relations), modular HNF, exact CVP with error norms 381 and 65",
        "ML-KEM-768 decapsulation oracle secret recovery from 8 crafted probes, secret verified with max error 2",
        "96D phason lattice traversal across 4 hops with BKZ reduction and drift-canceling targets",
        "Four 45,000,000-step Wesolowski VDFs and a hybrid post-quantum age BIND and UNLOCK finale",
    ],
    "cleared_at_utc": kv["completed_at"], "cleared_at_wat": wat(kv["completed_at"]),
    "finale_receipt": kv["receipt"], "finale_label": "Topdoor finale receipt",
    "act_receipts": {f"Stratum {i} receipt": d4[f"stratum{i}_receipt"] for i in range(1, 5)},
    "hall_opt_in": True,
    "cert": {"format": "NUL-joined fields", "fields": d4["topdoor_cert_fields"],
             "body_hex": kv["cert_body"], "sig_hex": kv["cert_sig"], "verified": ok4},
    "notes": "Certificate binds the Stratum III and IV receipts and the post-quantum recipient hash. No act hard-locked and no paid reset was used in any chapter.",
})

pack = {
    "title": "ZAILGO (edward-04) completion proof pack",
    "player": {"name": "Plutonium", "player_id": PLAYER_ID,
               "ssh_pubkey": ssh_pubkey, "key_fingerprint": fingerprint},
    "server": {"host": "25519.ai", "host_fingerprint": HOST_FP,
               "seal_cert_pubkey_hex": SEAL_KEY,
               "primer": "https://25519.info/guide/"},
    "built_at_wat": datetime.now(WAT).strftime("%Y-%m-%d %H:%M WAT"),
    "repository": "https://github.com/krusty-hub/zailgo-proof-pack",
    "chapters": chapters,
}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "certs.json").write_text(json.dumps(pack, indent=2) + "\n")

# Markdown
md = []
md.append("# ZAILGO (edward-04) completion proof pack | Plutonium")
md.append("")
md.append("Four chapters cleared on one key, each with a server-signed completion certificate that verifies offline. Built " + pack["built_at_wat"] + ".")
md.append("")
md.append("## Player")
md.append("")
md.append("- Name: Plutonium")
md.append(f"- Player ID: `{PLAYER_ID}`")
md.append(f"- SSH public key: `{ssh_pubkey}`")
md.append(f"- Key fingerprint: `{fingerprint}`")
md.append(f"- Server: `25519.ai`, host fingerprint `{HOST_FP}`")
md.append(f"- Certificate seal key: `{SEAL_KEY}`")
md.append("- Repository: https://github.com/krusty-hub/zailgo-proof-pack")
md.append("")
md.append("## Clears at a glance")
md.append("")
md.append("| Chapter | Door | Cleared (WAT) | Finale receipt | Certificate | Hall |")
md.append("|---|---|---|---|---|---|")
for c in chapters:
    fr = short(c["finale_receipt"]) if c["finale_receipt"] else "certificate issued"
    md.append(f"| {c['chapter']} {c['name']} | `{c['door']}` | {c['cleared_at_wat']} | `{fr}` | verified | opted in |")
md.append("")
md.append("## How to verify in 60 seconds")
md.append("")
md.append("Run the checker in this folder. It recomputes the player ID from the public key, verifies every certificate signature under the seal key above, and confirms each certificate binds this player ID and the act receipts listed below.")
md.append("")
md.append("```")
md.append("pip install cryptography")
md.append("python3 verify_proof_pack.py")
md.append("```")
md.append("")
md.append("Expected result: PASS on all four chapters. Full fields, bodies, and signatures sit in `certs.json`. Chapter 01 uses a signed message format; Chapters 02 to 04 sign NUL-joined certificate fields. The checker handles both.")
md.append("")
for c in chapters:
    md.append(f"## Chapter {c['chapter']} {c['name']}")
    md.append("")
    md.append(f"- Door: `{c['door']}`")
    md.append(f"- Stages: {', '.join(c['stages'])}")
    md.append(f"- Cleared: {c['cleared_at_utc']} ({c['cleared_at_wat']})")
    if c["finale_receipt"]:
        md.append(f"- {c['finale_label']}: `{c['finale_receipt']}`")
    else:
        md.append(f"- {c['finale_label']}")
    md.append("- Hall: opted in")
    md.append("")
    md.append("Techniques used:")
    md.append("")
    for t in c["techniques"]:
        md.append(f"- {t}")
    md.append("")
    md.append("Receipts:")
    md.append("")
    for k, v in c["act_receipts"].items():
        md.append(f"- {k}: `{v}`")
    md.append("")
    cert = c["cert"]
    if "fields" in cert:
        md.append("Certificate fields bound by the signature:")
        md.append("")
        for f in cert["fields"]:
            md.append(f"- `{f}`")
        md.append("")
    else:
        md.append(f"Certificate message: `{cert['cert_msg']}`")
        md.append("")
    md.append(f"Certificate signature: `{cert['sig_hex']}`")
    md.append("")
    md.append(c["notes"])
    md.append("")
md.append("## Run integrity")
md.append("")
md.append("- Every final answer was verified offline before submission, so no act hard-locked in any chapter and no paid reset was used.")
md.append("- Decoy files signed by rogue keys were rejected by verifying material under each chapter root.pub before trusting it.")
md.append("- Progress is key-bound by design: parameters, receipts, and secrets derive from the player key, so these clears cannot be copied from another player's answers.")
md.append("")
md.append("## Context, stated plainly")
md.append("")
md.append("- Chapters 01 to 04 had public guides and prior community clears before these runs. The proof here is independent completion on this key, not first-clear credit.")
md.append("- The 140D Arena (2026-12-07T23:11Z to 2026-12-09T23:11Z, 11 participants) and the 160D Arena (2026-12-12T00:02:57Z to 2026-12-14T00:02:57Z, 10 participants) both closed before these clears, so no arena entries are claimed.")
md.append("- Chapters 05 to 08 were still sealed at the last check on 2026-12-15 11:24 WAT (4 of 8 seals broken). This key sits at the frontier for the next break.")
md.append("")
md.append("## What this demonstrates")
md.append("")
md.append("- Signature attacks and defenses: nonce reuse, Schnorr forgery, Winternitz chains, anchor-verified trust decisions")
md.append("- Oracle abuse and secret recovery: Hadamard queries, ML-KEM decapsulation probes, custodian cross-term detection")
md.append("- Lattice work: BKZ reduction, HNF, exact and embedded CVP in up to 96 dimensions")
md.append("- Hash and VDF engineering: steering collisions, Wesolowski proofs up to 45,000,000 steps")
md.append("- Binary reversing: stripped RISC-V VMs, custom emulation, proof before submission")
md.append("- Post-quantum practice: ML-KEM-768, hybrid age key exchange, post-quantum SSH key exchange")
md.append("")
(OUT / "PROOF_PACK.md").write_text("\n".join(md))

# HTML
rows = "".join(
    f"<tr><td>{c['chapter']} {html.escape(c['name'])}</td><td><code>{html.escape(c['door'])}</code></td>"
    f"<td>{c['cleared_at_wat']}</td><td><code>{short(c['finale_receipt']) if c['finale_receipt'] else 'certificate issued'}</code></td>"
    f"<td>PASS</td><td>opted in</td></tr>" for c in chapters)
sections = ""
for c in chapters:
    tech = "".join(f"<li>{html.escape(t)}</li>" for t in c["techniques"])
    recs = "".join(f"<li>{html.escape(k)}: <code>{v}</code></li>" for k, v in c["act_receipts"].items())
    cert = c["cert"]
    if "fields" in cert:
        bound = "".join(f"<li><code>{html.escape(f)}</code></li>" for f in cert["fields"])
        bound_html = f"<p>Certificate fields bound by the signature:</p><ul>{bound}</ul>"
    else:
        bound_html = f"<p>Certificate message: <code>{html.escape(cert['cert_msg'])}</code></p>"
    fr = f"<p>{c['finale_label']}: <code>{c['finale_receipt']}</code></p>" if c["finale_receipt"] else f"<p>{c['finale_label']}</p>"
    sections += f"""<section><h2>Chapter {c['chapter']} {html.escape(c['name'])}</h2>
<p>Door <code>{html.escape(c['door'])}</code> | Stages: {html.escape(', '.join(c['stages']))} | Cleared {c['cleared_at_utc']} ({c['cleared_at_wat']}) | Hall opted in</p>
{fr}<h3>Techniques used</h3><ul>{tech}</ul><h3>Receipts</h3><ul>{recs}</ul>{bound_html}
<p>Certificate signature: <code>{cert['sig_hex']}</code></p><p>{html.escape(c['notes'])}</p></section>"""
page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZAILGO completion proof pack | Plutonium</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0d1117;color:#e6edf3}}
main{{max-width:920px;margin:0 auto;padding:32px 20px 64px}}
h1{{font-size:28px;line-height:1.2}} h2{{margin-top:40px;border-bottom:1px solid #30363d;padding-bottom:8px}}
h3{{margin-top:20px}} code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;word-break:break-all;background:#161b22;padding:1px 4px;border-radius:4px}}
table{{width:100%;border-collapse:collapse;margin:16px 0}} th,td{{border:1px solid #30363d;padding:8px;text-align:left;vertical-align:top}}
th{{background:#161b22}} .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin:16px 0}}
pre{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px;overflow-x:auto}}
</style></head><body><main>
<h1>ZAILGO (edward-04) completion proof pack | Plutonium</h1>
<p>Four chapters cleared on one key, each with a server-signed completion certificate that verifies offline. Built {pack['built_at_wat']}.</p>
<div class="card"><p><strong>Player:</strong> Plutonium<br>
<strong>Player ID:</strong> <code>{PLAYER_ID}</code><br>
<strong>SSH public key:</strong> <code>{html.escape(ssh_pubkey)}</code><br>
<strong>Key fingerprint:</strong> <code>{fingerprint}</code><br>
<strong>Server:</strong> 25519.ai, host fingerprint <code>{HOST_FP}</code><br>
<strong>Certificate seal key:</strong> <code>{SEAL_KEY}</code><br>
<strong>Repository:</strong> <a href="https://github.com/krusty-hub/zailgo-proof-pack" style="color:#58a6ff">github.com/krusty-hub/zailgo-proof-pack</a></p></div>
<h2>Clears at a glance</h2>
<table><tr><th>Chapter</th><th>Door</th><th>Cleared (WAT)</th><th>Finale receipt</th><th>Certificate</th><th>Hall</th></tr>{rows}</table>
<h2>How to verify in 60 seconds</h2>
<p>Run the checker in this folder. It recomputes the player ID from the public key, verifies every certificate signature under the seal key above, and confirms each certificate binds this player ID and the act receipts listed below.</p>
<pre>pip install cryptography
python3 verify_proof_pack.py</pre>
<p>Expected result: PASS on all four chapters. Full fields, bodies, and signatures sit in certs.json.</p>
{sections}
<h2>Run integrity</h2>
<ul><li>Every final answer was verified offline before submission, so no act hard-locked in any chapter and no paid reset was used.</li>
<li>Decoy files signed by rogue keys were rejected by verifying material under each chapter root.pub before trusting it.</li>
<li>Progress is key-bound by design, so these clears cannot be copied from another player's answers.</li></ul>
<h2>Context, stated plainly</h2>
<ul><li>Chapters 01 to 04 had public guides and prior community clears before these runs. The proof here is independent completion on this key, not first-clear credit.</li>
<li>The 140D and 160D arenas both closed before these clears, so no arena entries are claimed.</li>
<li>Chapters 05 to 08 were still sealed at the last check on 2026-12-15 11:24 WAT. This key sits at the frontier for the next break.</li></ul>
</main></body></html>
"""
(OUT / "PROOF_PACK.html").write_text(page)
print("WROTE", OUT)
for c in chapters:
    print(c["chapter"], c["name"], "verified", c["cert"]["verified"], c["cleared_at_utc"])
