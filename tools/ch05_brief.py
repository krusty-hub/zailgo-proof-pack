"""Recon brief generator for ZAILGO Chapter 05.

Reads a recon folder produced by ch05_recon.py (manifest.json, man
pages, command outputs) and writes three local files:

- BRIEF.md: stages, sockets, STEP verbs, budgets, session TTLs,
  hard-lock triggers, decoy warnings, arena state, and a per-socket
  verdict on whether a free STATUS probe is allowed under Emmanuel's
  read-only pre-authorization (2026-12-15 11:58 WAT).
- ALERT.txt: the break alert text for Emmanuel, ready to send with
  door, focus, budgets, arena state, and the authorization ask.
- CHATGPT_REFUTE_PROMPT.txt: a sanitized refutation prompt built
  from stage structure only (names, verbs, budgets, TTLs). It holds
  no per-player values, no receipts, no key material, so it can go
  to the ChatGPT thinking partner under the standing sanitized-facts
  rule before any attempt-limited submission.

STATUS verdicts, conservative by design:
- FREE-CONFIRMED: STATUS is a session command, the socket needs no
  OPEN first, and the man page states free actions or no-budget
  handling. Phase 2 may send one raw STATUS and stop on any ERR or
  budget change.
- DEFERRED-OPEN: STATUS exists but the socket requires OPEN first.
  OPEN rotated traversal state in Chapter 04 and is forbidden under
  the pre-authorization, so STATUS waits for run authorization.
- LIKELY-FREE: STATUS is a session command outside the billable
  STEP verbs but the page never says free. Agent judgment with the
  quoted lines in the brief; default is to wait.
- UNKNOWN: no STATUS defined. No probe.

Pure local parsing. No network, no server contact. Fixture mode:
point build_brief at any folder holding man pages named *.1 or
opt__edward__docs__chXX__*.1 (the Chapter 04 pages are the test
fixture).
"""
import json
import pathlib
import re

STAGE_RE = re.compile(r"^([A-Z][A-Z0-9_-]*)\(1\)", re.M)
SOCKET_RE = re.compile(r"Socket\s+(\S+)")
HEX64_RE = re.compile(r"\b[0-9a-f]{64}\b")


def _lines_with(text, *needles):
    out = []
    for line in text.splitlines():
        low = line.lower()
        if any(n.lower() in low for n in needles):
            out.append(line.strip())
    return out


def parse_man_page(text, filename):
    stage_match = STAGE_RE.search(text)
    stage = stage_match.group(1).title() if stage_match else pathlib.Path(filename).stem
    socket_match = SOCKET_RE.search(text)
    socket = socket_match.group(1) if socket_match else ""

    step_verbs = []
    for line in _lines_with(text, "STEP verbs:"):
        tail = line.split(":", 1)[1] if ":" in line else line
        step_verbs += re.findall(r"\b[A-Z][A-Z0-9-]{2,}\b", tail)
    # Many pages name verbs inline: "accepts STEP OBSERVE (free...),
    # STEP HOP <step>..." Capture those too.
    step_verbs += re.findall(r"STEP\s+([A-Z][A-Z0-9-]{2,})\b", text)
    step_verbs = [v for v in step_verbs if v not in ("STEP", "PAYLOAD", "MAC")]

    session_commands = []
    for line in _lines_with(text, "Session commands:"):
        tail = line.split(":", 1)[1] if ":" in line else line
        session_commands += [c.strip() for c in tail.replace(".", "").split(",") if c.strip()]

    budget_lines = _lines_with(text, "Budget:", "billable", "cost")
    ttl_lines = _lines_with(text, "Session TTL:")
    hard_lock_lines = _lines_with(text, "hard-lock", "hard lock")
    status_lines = _lines_with(text, "STATUS")
    arena_lines = _lines_with(text, "arena", "cutoff", "window")
    decoy_lines = [
        line for line in _lines_with(text, "decoy", "rogue", "verify", "root.pub")
        if not line.startswith("Budget:")
    ]
    prereq_lines = _lines_with(text, "Requires", "unlock")
    free_lines = _lines_with(text, "free", "without budget", "no budget", "rate limited")

    open_required = bool(
        re.search(r"requires[^\n]*\bOPEN\b", text)
        or re.search(r"initial OPEN", text)
        or re.search(r"OPEN[^\n]*clearance", text)
    )
    has_status = any(c.upper().startswith("STATUS") for c in session_commands) or bool(status_lines)

    if not has_status:
        verdict = "UNKNOWN"
        verdict_reason = "No STATUS verb defined on this page."
    elif open_required:
        verdict = "DEFERRED-OPEN"
        verdict_reason = "Socket requires OPEN first; OPEN is forbidden under the pre-authorization."
    elif free_lines:
        verdict = "FREE-CONFIRMED"
        verdict_reason = "STATUS is a session command and the page states free or no-budget handling."
    else:
        verdict = "LIKELY-FREE"
        verdict_reason = "STATUS sits outside the billable STEP verbs but the page never says free."

    return {
        "stage": stage,
        "file": filename,
        "socket": socket,
        "step_verbs": sorted(set(step_verbs)),
        "session_commands": session_commands,
        "budget_lines": budget_lines,
        "ttl_lines": ttl_lines,
        "hard_lock_lines": hard_lock_lines,
        "status_lines": status_lines,
        "arena_lines": arena_lines,
        "decoy_lines": decoy_lines,
        "prereq_lines": prereq_lines,
        "free_lines": free_lines,
        "open_required": open_required,
        "status_verdict": verdict,
        "status_verdict_reason": verdict_reason,
    }


def find_man_pages(recon_dir):
    recon_dir = pathlib.Path(recon_dir)
    pages = []
    for path in sorted(recon_dir.iterdir()):
        if path.is_file() and (path.suffix == ".1" or "__docs__" in path.name):
            pages.append(path)
    return pages


def extract_root_pub(recon_dir, manifest):
    recon_dir = pathlib.Path(recon_dir)
    candidates = []
    for entry in (manifest or {}).get("files", []):
        if entry.get("remote", "").endswith("root.pub"):
            candidates.append(recon_dir / entry["saved_as"])
    candidates += list(recon_dir.glob("*root.pub*"))
    candidates += list(recon_dir.glob("*cat*.txt"))
    for path in candidates:
        if path.is_file():
            match = HEX64_RE.search(path.read_text(errors="replace"))
            if match:
                return match.group(0)
    return ""


def build_brief(recon_dir):
    recon_dir = pathlib.Path(recon_dir)
    manifest = {}
    manifest_path = recon_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text())

    stages = []
    for path in find_man_pages(recon_dir):
        stages.append(parse_man_page(path.read_text(errors="replace"), path.name))
    # Arena last: it is the post-finale stage, not part of the run order.
    stages.sort(key=lambda s: (s["stage"].lower() == "arena", s["file"]))

    root_pub = extract_root_pub(recon_dir, manifest)
    username = manifest.get("username", "")
    arena_stages = [s for s in stages if s["arena_lines"] or s["stage"].lower() == "arena"]

    brief = {
        "username": username,
        "root_pub": root_pub,
        "stages": stages,
        "files_captured": len(manifest.get("files", [])),
        "files_skipped": manifest.get("skipped", []),
        "errors": manifest.get("errors", []),
    }

    md = []
    md.append("# Chapter 05 recon brief")
    md.append("")
    md.append(f"Door: `ssh -tt {username}@25519.ai`" if username else "Door: see manifest username")
    md.append(f"root.pub: `{root_pub}`" if root_pub else "root.pub: not captured, pull it before trusting any material")
    md.append(f"Files captured: {brief['files_captured']}, skipped: {len(brief['files_skipped'])}, errors: {len(brief['errors'])}")
    md.append("")
    md.append("## Stages")
    for s in stages:
        md.append("")
        md.append(f"### {s['stage']}")
        if s["socket"]:
            md.append(f"- Socket: `{s['socket']}`")
        if s["step_verbs"]:
            md.append(f"- STEP verbs: {', '.join(s['step_verbs'])}")
        for line in s["prereq_lines"]:
            md.append(f"- Prerequisite: {line}")
        for line in s["budget_lines"]:
            md.append(f"- Budget: {line}")
        for line in s["ttl_lines"]:
            md.append(f"- TTL: {line}")
        for line in s["hard_lock_lines"]:
            md.append(f"- Hard-lock: {line}")
        md.append(f"- STATUS verdict: **{s['status_verdict']}**. {s['status_verdict_reason']}")
        for line in s["status_lines"]:
            md.append(f"  - STATUS line: {line}")
        for line in s["free_lines"]:
            md.append(f"  - Free line: {line}")
        for line in s["decoy_lines"]:
            md.append(f"- Verify: {line}")
    md.append("")
    md.append("## Arena")
    if arena_stages:
        for s in arena_stages:
            for line in s["arena_lines"]:
                md.append(f"- {s['stage']}: {line}")
    else:
        md.append("- No arena page captured. Check the guide and the finale man page for a timed window.")
    md.append("- Pattern from Chapters 03 and 04: the arena ran exactly 48 hours from the community first clear. Entering likely needs the finale cleared inside the window.")
    md.append("")
    md.append("## Phase 2 STATUS plan (pre-authorized, read-only)")
    md.append("Locked-stage STATUS replies before their prerequisite clears are expected and still useful: they confirm budgets and arena state while spending nothing.")
    for s in stages:
        if s["status_verdict"] == "FREE-CONFIRMED":
            md.append(f"- {s['stage']} (`{s['socket']}`): send one raw STATUS, capture budgets and arena state, stop on any ERR or budget change.")
        elif s["status_verdict"] == "DEFERRED-OPEN":
            md.append(f"- {s['stage']} (`{s['socket']}`): STATUS deferred. Socket needs OPEN first, and OPEN waits for run authorization.")
        elif s["status_verdict"] == "LIKELY-FREE":
            md.append(f"- {s['stage']} (`{s['socket']}`): STATUS likely free but unconfirmed. Default wait; probe only with the quoted lines reviewed.")
        else:
            md.append(f"- {s['stage']}: no STATUS defined. No probe.")
    md.append("")
    md.append("## Run discipline carried from Chapters 01 to 04")
    md.append("- Verify every signed artifact under root.pub before trusting it. Decoy signers were planted in every chapter from Ch02 on.")
    md.append("- Hex text versus raw bytes is bug number one. Check every boundary.")
    md.append("- Verify every final answer 100% offline before sending. A valid MAC with a wrong answer can hard-lock an act.")
    md.append("- Long solves run with STATUS keepalives every 20 seconds; the server drops idle connections.")
    md.append("- Save every receipt. Later acts bind to earlier receipts.")
    md.append("- After OK completion: fresh OPEN, HALL OPT-IN, capture certificate body and signature, verify offline, then arena entry if the window is open.")
    md.append("- Extend FINAL_VERBS in tools/step_client.py from the man pages before the first submission if Chapter 05 adds a billable verb.")
    if brief["files_skipped"]:
        md.append("")
        md.append("## Skipped during recon (pull during the authorized run)")
        for entry in brief["files_skipped"]:
            md.append(f"- `{entry.get('remote', '')}`: {entry.get('reason', '')}")
    if brief["errors"]:
        md.append("")
        md.append("## Recon errors")
        for entry in brief["errors"]:
            md.append(f"- {entry}")

    brief_path = recon_dir / "BRIEF.md"
    brief_path.write_text("\n".join(md) + "\n")
    (recon_dir / "brief.json").write_text(json.dumps(brief, indent=2) + "\n")

    stage_summary = "; ".join(
        f"{s['stage']} ({', '.join(s['step_verbs']) if s['step_verbs'] else 'verbs in brief'})"
        for s in stages
    ) or "stages in brief"
    free_sockets = [s["stage"] for s in stages if s["status_verdict"] == "FREE-CONFIRMED"]
    deferred = [s["stage"] for s in stages if s["status_verdict"] == "DEFERRED-OPEN"]
    alert = [
        "Chapter 5 seal broke, Emmanuel. Read-only recon is done and the launch kit is warm.",
        "",
        f"Door: ssh -tt {username}@25519.ai" if username else "Door: see the guide for the published username",
        f"Stages: {stage_summary}",
        f"root.pub captured: {'yes' if root_pub else 'no, pull before trusting material'}",
        f"STATUS probes cleared as free: {', '.join(free_sockets) if free_sockets else 'none yet'}",
        f"STATUS deferred behind OPEN: {', '.join(deferred) if deferred else 'none'}",
        "Arena: both past arenas ran exactly 48 hours from the community first clear, so the clock likely starts at the first Chapter 5 clear. Full budgets, TTLs, and decoy warnings are in the recon brief.",
        "",
        "Recommended move: authorize the Chapter 5 run now so the finale lands inside any arena window. Nothing billable has been sent.",
    ]
    (recon_dir / "ALERT.txt").write_text("\n".join(alert) + "\n")

    prompt = [
        "You are my thinking partner for an attempt-limited applied cryptography challenge. Refute my solver plan before I spend any attempts. Work only from the stage structure below; I have included no per-player values, receipts, or key material, and every puzzle binds to my key so copied answers do not exist.",
        "",
        "Standing traps from earlier chapters: decoy signers planted every chapter (verify under the chapter root.pub), hex text versus raw bytes confusion, valid-MAC wrong answers hard-locking acts, decoy submissions costing double budget, session TTLs dropping idle connections, and primer details sometimes inverted versus the live binary (man pages win).",
        "",
        "Chapter 05 stage structure from the server man pages:",
    ]
    for s in stages:
        prompt.append(f"- {s['stage']}: socket {s['socket'] or 'n/a'}, STEP verbs {', '.join(s['step_verbs']) or 'n/a'}, session commands {', '.join(s['session_commands']) or 'n/a'}.")
        for line in s["budget_lines"] + s["ttl_lines"] + s["hard_lock_lines"]:
            prompt.append(f"  - {line}")
    prompt += [
        "",
        "My planned approach per stage: [fill in before sending]",
        "",
        "For each stage, tell me: (1) the most likely trap or decoy, (2) what to verify offline before the first billable submission, (3) a cheaper probe order that preserves budget, and (4) any assumption in my plan that the man page wording does not support. Be specific and adversarial. If a stage looks underdetermined from this structure alone, say exactly which live file settles it.",
    ]
    (recon_dir / "CHATGPT_REFUTE_PROMPT.txt").write_text("\n".join(prompt) + "\n")

    brief["brief_path"] = str(brief_path)
    return brief


if __name__ == "__main__":
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else str(pathlib.Path(__file__).parent.parent / "ch05" / "recon")
    result = build_brief(target)
    print(f"brief saved: {result['brief_path']} ({len(result['stages'])} stages)")
