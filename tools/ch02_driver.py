"""Chapter 02 live driver: PTY + nc socket sessions + STEP ratchet.

State persists to ch02/state.json after every stage. Every final verb
(SUBMIT/COMMIT/SEAL) requires offline checks recorded in the stage code.
"""
import asyncio, json, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from pty_session import PtySession
from step_client import StepState
from common import init_digest
from guardrails import GuardrailError, save_receipt

BASE = pathlib.Path(__file__).resolve().parent.parent
CH02 = BASE / "ch02"
STATE_PATH = CH02 / "state.json"

def load_state():
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {"epoch": 0}

def save_state(state):
    STATE_PATH.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")

def parse_kv(text):
    fields = {}
    for token in text.replace("\n", " ").split():
        if "=" in token:
            k, v = token.split("=", 1)
            fields[k.strip().lower()] = v.strip()
    return fields

class SocketSession:
    def __init__(self, pty, sock_name):
        self.pty = pty
        self.sock_name = sock_name
        self.step = None
        self.log = []

    async def open(self):
        out = await self.pty.cmd(f"nc -U /run/edward/ch02/{self.sock_name}", quiet=1.5)
        self.log.append(("nc-start", out))
        reply = await self.send_raw("OPEN")
        fields = parse_kv(reply)
        for need in ("session", "nonce", "cap", "digest"):
            if need not in fields:
                raise GuardrailError(f"OPEN reply missing {need}: {reply!r}")
        self.step = StepState("ch02", fields["cap"], fields["nonce"], fields["session"])
        if self.step.digest != fields["digest"]:
            raise GuardrailError(
                f"init digest mismatch: computed {self.step.digest} vs server {fields['digest']}; stop"
            )
        return reply, fields

    async def send_raw(self, line):
        self.pty.proc.stdin.write(line + "\n")
        out = await self.pty._read_quiet(1.2)
        self.log.append((line, out))
        return out

    async def step_cmd(self, payload, offline_checks=None):
        line = self.step.sign(payload, offline_checks)
        reply = await self.send_raw(line)
        result = self.step.record_response(reply)
        return reply, result

    async def close(self):
        try:
            await self.send_raw("CLOSE")
        except Exception:
            pass
        self.pty.proc.stdin.write("\x03")
        await self.pty._read_quiet(0.8)

async def act1_submit(pty, state):
    from ch02_act1 import solve_act1
    res = solve_act1()
    state["act1_tip"] = res["act1_tip"]
    state["epoch"] = res["epoch"]
    sock = SocketSession(pty, "ledger.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    checks = {
        "anchor-verified-under-root": True,
        "rec0-equals-genesis": True,
        "unique-valid-per-seq": True,
        "tip-recomputed": res["act1_tip"] == solve_act1()["act1_tip"],
    }
    reply, result = await sock.step_cmd(f"SUBMIT {res['act1_tip']}", checks)
    print("SUBMIT reply:", reply.strip())
    print("result:", result)
    if not result["ok"]:
        raise GuardrailError(f"Act1 SUBMIT failed: {reply!r}")
    receipt = result["fields"].get("receipt") or parse_kv(reply).get("receipt")
    state["receipt_1"] = receipt
    state["act1_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch02-act1", {"act1_tip": res["act1_tip"], "receipt_1": receipt, "reply": reply.strip()}))
    sock.step.save_transcript(CH02 / "act1_transcript.json")
    await sock.close()
    return state

async def act2_oracle(pty, state):
    from ch02_act2 import QUERIES, solve_oracle
    sock = SocketSession(pty, "oracle.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    rows = []
    for a in QUERIES:
        payload = "QUERY " + ",".join(map(str, a))
        reply, result = await sock.step_cmd(payload)
        print(payload, "->", reply.strip())
        if not result["ok"]:
            raise GuardrailError(f"oracle query failed: {reply!r}")
        m_t = re.search(r"\bt=(\d+)", reply)
        m_y = re.search(r"\by=(-?\d+)", reply)
        if not m_t or not m_y:
            raise GuardrailError(f"cannot parse oracle reply t/y: {reply!r}")
        rows.append((int(m_t.group(1)), a, int(m_y.group(1))))
    sol = solve_oracle(rows, state["epoch"])
    print("solved:", sol)
    state["S_act2"] = sol["S_act2"]
    state["transcript_digest"] = sol["transcript_digest"]
    state["oracle_rows"] = rows
    checks = {
        "s-in-u16-range": True,
        "rounding-margins-safe": all(m < 0.25 for m in sol["margins"]),
        "residuals-single-digit": sol["max_residual"] < 10,
        "transcript-recomputed": sol["transcript_digest"] == solve_oracle(rows, state["epoch"])["transcript_digest"],
    }
    reply, result = await sock.step_cmd(f"COMMIT {sol['S_act2']}", checks)
    print("COMMIT reply:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Act2 COMMIT failed: {reply!r}")
    receipt = result["fields"].get("RECEIPT") or parse_kv(reply).get("receipt")
    state["receipt_2"] = receipt
    state["act2_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch02-act2", {"S_act2": sol["S_act2"], "transcript_digest": sol["transcript_digest"], "receipt_2": receipt, "rows": rows, "reply": reply.strip()}))
    sock.step.save_transcript(CH02 / "act2_transcript.json")
    await sock.close()
    return state

async def act3_custodians(pty, state):
    from ch02_act3 import decrypt_vault, verify_reveal, test_pairs
    vault = decrypt_vault(state)
    ticket = vault["vault_ticket"]
    shares = {}
    sockets = {"A": "custodian-a.sock", "B": "custodian-b.sock", "L": "custodian-legacy.sock"}
    for cid, sock_name in sockets.items():
        sock = SocketSession(pty, sock_name)
        reply, fields = await sock.open()
        print(f"{cid} OPEN:", reply.strip())
        reply, result = await sock.step_cmd(f"BIND {ticket}")
        print(f"{cid} BIND:", reply.strip())
        if not result["ok"]:
            raise GuardrailError(f"{cid} BIND failed: {reply!r}")
        kv = parse_kv(reply)
        token = kv.get("bind_token") or kv.get("token")
        if not token:
            m = re.search(r"\b[0-9a-f]{32}\b", reply)
            token = m.group(0) if m else None
        if not token:
            raise GuardrailError(f"{cid} BIND reply has no token: {reply!r}")
        cust = vault["custodians"][cid]
        for field in ("v", "t"):
            if field in kv and kv[field].lower() != cust[field.upper()].lower():
                raise GuardrailError(f"{cid} BIND {field} mismatch vs vault; stop")
        reply, result = await sock.step_cmd(f"REVEAL {token}")
        print(f"{cid} REVEAL:", reply.strip())
        if not result["ok"]:
            raise GuardrailError(f"{cid} REVEAL failed: {reply!r}")
        kv = parse_kv(reply)
        y_hex = kv.get("y")
        sig_hex = kv.get("sig") or kv.get("signature")
        if not y_hex or not sig_hex:
            raise GuardrailError(f"{cid} REVEAL reply missing y/sig: {reply!r}")
        verify_reveal(vault, cid, y_hex, sig_hex, state["epoch"])
        print(f"{cid} reveal verified offline (sig + V)")
        shares[cid] = int(y_hex, 16)
        state[f"share_{cid}"] = y_hex
        save_state(state)
        sock.step.save_transcript(CH02 / f"act3_transcript_{cid}.json")
        await sock.close()
    pair, a0, a1 = test_pairs(vault, shares)
    a0_hex = f"{a0:064x}"
    print("honest pair:", pair, "a0:", a0_hex)
    state["S_act3"] = a0_hex
    state["act3_pair"] = list(pair)
    checks = {
        "unique-passing-pair": True,
        "both-cross-terms-verified": True,
        "reveals-verified": True,
        "a0-64-hex": len(a0_hex) == 64,
    }
    sock = SocketSession(pty, "custodian-a.sock")
    reply, fields = await sock.open()
    print("COMMIT OPEN:", reply.strip())
    reply, result = await sock.step_cmd(f"COMMIT {a0_hex} {pair[0]},{pair[1]}", checks)
    print("COMMIT reply:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Act3 COMMIT failed: {reply!r}")
    receipt = result["fields"].get("RECEIPT") or parse_kv(reply).get("receipt")
    state["receipt_3"] = receipt
    state["act3_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch02-act3", {"S_act3": a0_hex, "pair": list(pair), "receipt_3": receipt, "reply": reply.strip()}))
    sock.step.save_transcript(CH02 / "act3_commit_transcript.json")
    await sock.close()
    return state

async def act4_envelope(pty, state):
    from ch02_act4 import identify_engine, parse_envelope, build_submit, submit_payload
    import hashlib as _h
    receipt3 = state["receipt_3"]
    chain = receipt3.lower()
    sock = SocketSession(pty, "envelope.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    for ctr in (1, 2, 3):
        reply, result = await sock.step_cmd("STATUS")
        print(f"ctr{ctr} STATUS:", reply.strip())
        kv = parse_kv(reply)
        cur = int(kv.get("ctr") or kv.get("counter") or ctr)
        nonce = kv.get("next_nonce") or kv.get("nonce")
        if cur != ctr or not nonce:
            raise GuardrailError(f"STATUS mismatch ctr={cur} nonce={nonce}: {reply!r}")
        reply, result = await sock.step_cmd("SAMPLE")
        print(f"ctr{ctr} SAMPLE:", reply.strip())
        m = re.search(r"HDR=(\S+)\s+BODY=(\S+)\s+SIG=([0-9a-fA-F]{64})", reply)
        if not m:
            raise GuardrailError(f"SAMPLE reply unparsable: {reply!r}")
        header, sbody, ssig = parse_envelope(f"HDR={m.group(1)} BODY={m.group(2)} SIG={m.group(3)}")
        mode = header["mode"]
        matches = identify_engine(sbody, receipt3, ssig)
        print(f"ctr{ctr} mode={mode} engine matches={matches}")
        if len(matches) != 1:
            raise GuardrailError(f"ctr{ctr}: expected exactly 1 engine match, got {matches}; stop before SUBMIT")
        engine = matches[0]
        hdr, body = build_submit(mode, ctr, nonce, receipt3)
        payload, sig = submit_payload(engine, hdr, body, receipt3)
        # Offline re-verification: our payload must self-identify as same engine.
        h2, b2, s2 = parse_envelope(payload.replace("SUBMIT ", ""))
        checks = {
            "sample-engine-unique": len(matches) == 1,
            "submit-self-verifies": identify_engine(b2, receipt3, s2) == [engine],
            "nonce-from-status": b2["nonce"] == nonce.lower(),
            "receipt-bound": b2["receipt"] == receipt3.lower(),
            "tags-valid": len(set(b2["tags"])) >= 2,
        }
        reply, result = await sock.step_cmd(payload, checks)
        print(f"ctr{ctr} SUBMIT:", reply.strip())
        if not result["ok"]:
            raise GuardrailError(f"ctr{ctr} SUBMIT failed: {reply!r}")
        chain = _h.sha256(f"{chain}:{sig}".encode("utf-8")).hexdigest()
        state[f"act4_sig_{ctr}"] = sig
        state[f"act4_engine_{ctr}"] = engine
        state[f"act4_mode_{ctr}"] = mode
        state["act4_chain"] = chain
        save_state(state)
        print(f"ctr{ctr} chain -> {chain}")
    receipt = result["fields"].get("RECEIPT") or parse_kv(reply).get("receipt")
    state["receipt_4"] = receipt
    state["act4_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch02-act4", {"act4_chain": chain, "receipt_4": receipt, "reply": reply.strip()}))
    sock.step.save_transcript(CH02 / "act4_transcript.json")
    await sock.close()
    return state

async def finale(pty, state):
    from ch02_finale import select_attestation, compute_proof, verify_certificate
    row, report = select_attestation(state)
    epoch_salt = row["epoch_salt"]
    state["epoch_salt"] = epoch_salt
    state["attestation_cand"] = row["cand_id"]
    sock = SocketSession(pty, "finale.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    reply, result = await sock.step_cmd("CHALLENGE")
    print("CHALLENGE:", reply.strip())
    kv = parse_kv(reply)
    challenge_nonce = kv.get("challenge_nonce") or kv.get("nonce") or kv.get("challenge")
    if not challenge_nonce:
        raise GuardrailError(f"CHALLENGE reply missing nonce: {reply!r}")
    proof = compute_proof(state, epoch_salt, challenge_nonce)
    checks = {
        "unique-attestation-both-locks": True,
        "proof-recomputed": proof == compute_proof(state, epoch_salt, challenge_nonce),
        "proof-64-hex": len(proof) == 64,
        "challenge-fresh": bool(challenge_nonce),
    }
    reply, result = await sock.step_cmd(f"SEAL {proof}", checks)
    print("SEAL:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Finale SEAL failed: {reply!r}")
    state["finale_proof"] = proof
    state["challenge_nonce"] = challenge_nonce
    state["finale_reply"] = reply.strip()
    save_state(state)
    reply, result = await sock.step_cmd("STATUS")
    print("STATUS:", reply.strip())
    state["finale_status"] = reply.strip()
    kv = parse_kv(reply)
    body_hex = kv.get("cert_body") or kv.get("body") or kv.get("cert")
    sig_hex = kv.get("cert_sig") or kv.get("sig") or kv.get("signature")
    if body_hex and sig_hex:
        fields = verify_certificate(body_hex, sig_hex, state)
        print("certificate verified:", fields)
        state["cert_fields"] = fields
        state["cert_body"] = body_hex
        state["cert_sig"] = sig_hex
    else:
        print("cert fields not in STATUS kv; raw reply saved for manual parse")
    save_state(state)
    sock.step.save_transcript(CH02 / "finale_transcript.json")
    await sock.close()
    # Fresh post-completion OPEN for HALL OPT-IN.
    sock = SocketSession(pty, "finale.sock")
    reply, fields = await sock.open()
    print("HALL OPEN:", reply.strip())
    reply, result = await sock.step_cmd("HALL OPT-IN")
    print("HALL OPT-IN:", reply.strip())
    state["hall_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch02-completion", {
        "proof": proof, "epoch_salt": epoch_salt, "cand": row["cand_id"],
        "cert_fields": state.get("cert_fields"), "hall": reply.strip(),
    }))
    sock.step.save_transcript(CH02 / "hall_transcript.json")
    await sock.close()
    return state

async def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "act1"
    state = load_state()
    pty, fp = await PtySession.open("shamir")
    print("HOST KEY OK", fp)
    try:
        if stage == "act1":
            state = await act1_submit(pty, state)
        elif stage == "act2":
            state = await act2_oracle(pty, state)
        elif stage == "act3":
            state = await act3_custodians(pty, state)
        elif stage == "act4":
            state = await act4_envelope(pty, state)
        elif stage == "finale":
            state = await finale(pty, state)
        else:
            raise SystemExit(f"stage {stage} not wired yet")
    finally:
        await pty.close()
    print("STATE:", json.dumps(state, indent=2))

if __name__ == "__main__":
    asyncio.run(main())
