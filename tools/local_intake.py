"""Intake pipeline for the local-terminal ZAILGO route.

Emmanuel runs local-kit/recon.sh on his own device and sends back
zailgo-recon.txt. This tool parses that bundle, runs the offline
solvers, and prints the next verified command for him to send, with
the proof. It never connects anywhere.

Usage: python local_intake.py path/to/zailgo-recon.txt [--state state.json]

Round 1 output: Intake I SUBMIT command (after nonce-stability check),
Optics payload read, Vault AUDIT pair plan, Gates format check, and
the round-2 recon commands to run after Intake I clears.
"""
import base64
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ch01_solvers as S
from guardrails import GuardrailError, assert_command_allowed, save_receipt

HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def parse_bundle(text):
    sections = {}
    current = None
    buffer = []
    for line in text.splitlines():
        if line.startswith("===SECTION "):
            current = line[len("===SECTION ") :].rstrip("=").strip()
            buffer = []
        elif line.strip() == "===END===" and current:
            sections[current] = "\n".join(buffer)
            current = None
        elif current:
            buffer.append(line)
    return sections


def extract_nonce(status_text):
    candidates = HEX64_RE.findall(status_text or "")
    return candidates[0].lower() if candidates else None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    bundle_path = pathlib.Path(sys.argv[1])
    sections = parse_bundle(bundle_path.read_text())
    state = {"sections_seen": sorted(sections)}
    print(f"Sections parsed: {', '.join(sorted(sections))}\n")

    # ---- Intake I
    archive_pub = S.normalize_pubkey_hex(sections.get("archive-pub", ""))
    rows = S.parse_dispatch_log(sections.get("dispatch-log", ""))
    nonce1 = extract_nonce(sections.get("intake-status-1", ""))
    nonce2 = extract_nonce(sections.get("intake-status-2", ""))
    if not nonce1:
        raise GuardrailError("no 64-hex nonce found in intake STATUS output; inspect the raw section")
    nonce_stable = nonce1 == nonce2
    print(f"Intake nonce stable across connections: {nonce_stable}")
    act1 = S.intake_act1(rows, archive_pub, nonce1)
    assert_command_allowed(act1["command"])
    state["intake1"] = {"row_id": act1["row_id"], "seal": act1["seal"], "nonce_stable": nonce_stable}
    print(f"Intake I: valid row {act1['row_id']}, seal verified offline.")
    if nonce_stable:
        print(f"NEXT COMMAND (send exactly this):\n  nc -U /run/edward/intake.sock \"{act1['command']}\"\n")
    else:
        print(
            "Nonce rotates per connection. Run STATUS and SUBMIT in ONE ssh session:\n"
            "  ssh 25519.ai  then inside: nc -U /run/edward/intake.sock \"STATUS\"\n"
            "  Send Pluto the fresh nonce first; the seal must be recomputed for it.\n"
        )

    # ---- Optics
    try:
        plate_a = S.parse_pbm(base64.b64decode(sections["plate-a-b64"]))
        plate_b = S.parse_pbm(base64.b64decode(sections["plate-b-b64"]))
        grid = S.optics_downsample(plate_a, plate_b)
        payload, glyphs, distances = S.optics_read(grid)
        print("Optics glyphs (visual check, watch b vs d):")
        print(S.render_glyphs(glyphs))
        print(f"Optics payload read: {payload} (template distances: {distances})")
        if all(d == 0 for d in distances):
            optics = S.optics_seal(payload, glyphs, distances, visually_confirmed=False)
            assert_command_allowed(optics["command"])
            state["optics"] = optics
            print(f"Optics seal verified. Command when ready: nc -U /run/edward/custody.sock \"{optics['command']}\"\n")
        else:
            state["optics"] = {"payload_candidate": payload, "distances": distances}
            print("Some glyphs do not match templates exactly. Pluto confirms the read visually before any MOIRE.\n")
    except (KeyError, ValueError, GuardrailError) as exc:
        print(f"Optics not solved from this bundle: {exc}\n")

    # ---- Vault plan (format recon; final values re-fetched live)
    vault_text = sections.get("vault-query", "")
    hexes = HEX64_RE.findall(vault_text)
    print(f"Vault query returned {len(hexes)} hex64 tokens (epoch/pubseed/endpoints parsed live in round 2).")
    state["vault_tokens"] = len(hexes)

    # ---- Gates format check
    gates_text = sections.get("gates-query", "")
    print(f"Gates query captured: {'gate-2' in gates_text} (gate-2 present in output)\n")

    # ---- Round 2 recon (after Intake I returns OK archive opened)
    print("ROUND 2 recon, run only after Intake I replies OK archive opened:")
    print("  ssh 25519.ai 'ls -la /srv/archive; ls -la /srv/archive/pre-cutover; ls -la /srv/archive/post-cutover'")
    print("  ssh 25519.ai 'base64 /srv/archive/pre-cutover/reel.bin'")
    print("  ssh 25519.ai 'cat /srv/archive/post-cutover/journal.log'")
    print("  Send those outputs back; Pluto returns the verified SUBMIT SCALAR command.\n")

    receipt = save_receipt("local-intake-round1", state)
    print(f"State saved: {receipt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
