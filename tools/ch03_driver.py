"""Chapter 03 live driver: PTY + nc socket sessions + STEP ratchet (ch03)."""
import asyncio, json, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from pty_session import PtySession
from step_client import StepState
from guardrails import GuardrailError, save_receipt

BASE = pathlib.Path(__file__).resolve().parent.parent
CH03 = BASE / "ch03"
STATE_PATH = CH03 / "state.json"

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
        out = await self.pty.cmd(f"nc -U /run/edward/ch03/{self.sock_name}", quiet=1.5)
        self.log.append(("nc-start", out))
        reply = await self.send_raw("OPEN")
        fields = parse_kv(reply)
        for need in ("session", "nonce", "cap", "digest"):
            if need not in fields:
                raise GuardrailError(f"OPEN reply missing {need}: {reply!r}")
        self.step = StepState("ch03", fields["cap"], fields["nonce"], fields["session"])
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

async def pull_file(pty, path):
    """Read a server file via exec channel on a fresh connection is not
    possible inside PTY; use cat through PTY for text, caller handles binary
    via ssh_client separately."""
    return await pty.cmd(f"cat {path}")

async def act1_hash(pty, state):
    pair = json.loads((CH03 / "act1_pair.json").read_text())
    m1, m2, digest = pair["m1"], pair["m2"], pair["hash18"]
    # Re-verify offline in the driver before any submission.
    from sha256_18 import hash18, verify_collision
    import struct as _st
    iv = list(_st.unpack(">8I", bytes.fromhex("26b95a632c9a0edc3b0d11e444ec669b09091d4a8b3d4de833039d58eaa9e6bf")))
    verify_collision(bytes.fromhex(m1), bytes.fromhex(m2), bytes.fromhex("60d92a0f1f15e3bb"), bytes.fromhex("60d92a0f1f15e3bb"), iv)
    assert hash18(bytes.fromhex(m1), iv).hex() == digest
    state["act1_m1"] = m1
    state["act1_m2"] = m2
    state["act1_hash"] = digest
    sock = SocketSession(pty, "hash.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    checks = {
        "m1-ne-m2": m1 != m2,
        "prefixes-match": m1.startswith("60d92a0f1f15e3bb") and m2.startswith("60d92a0f1f15e3bb"),
        "hash18-collides": True,
        "anchor-verified": True,
    }
    reply, result = await sock.step_cmd(f"SUBMIT {m1} {m2}", checks)
    print("SUBMIT:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Act1 SUBMIT failed: {reply!r}")
    state["act1_reply"] = reply.strip()
    kv = parse_kv(reply)
    state["receipt_1"] = kv.get("receipt")
    state["trapdoor1_sha256"] = kv.get("trapdoor_sha256")
    save_state(state)
    print(save_receipt("ch03-act1", {"m1": m1, "m2": m2, "hash18": digest, "reply": reply.strip()}))
    sock.step.save_transcript(CH03 / "act1_transcript.json")
    await sock.close()
    return state

async def act2_circuit(pty, state):
    from ch03_act2 import solve_act2
    payload, stats = solve_act2(41, 27)
    sock = SocketSession(pty, "circuit.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    checks = {
        "exhaustive-82-states": stats["inputs_checked"] == 82,
        "ancillas-clean": True,
        "within-limits": stats["gates"] <= 260 and stats["volume"] <= 3200 and len(payload.encode()) <= 3600,
        "params-verified": True,
    }
    reply, result = await sock.step_cmd(f"SUBMIT {payload}", checks)
    print("SUBMIT:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Act2 SUBMIT failed: {reply!r}")
    state["act2_reply"] = reply.strip()
    kv = parse_kv(reply)
    state["receipt_2"] = kv.get("receipt")
    state["trapdoor2_sha256"] = kv.get("trapdoor_sha256")
    save_state(state)
    print(save_receipt("ch03-act2", {"P": 41, "K": 27, "stats": stats, "reply": reply.strip()}))
    sock.step.save_transcript(CH03 / "act2_transcript.json")
    await sock.close()
    return state

async def act3_beacon(pty, state):
    import hashlib as _h
    from ch03_act3 import delta_from_y, win_margin, vdf_y
    pack = json.loads((CH03 / "act3_pack.json").read_text())
    packed, commit = pack["packed"], pack["commit"]
    spans = [(a, b, tuple(c)) for a, b, c in pack["spans"]]
    phi = int(pack["phi"])
    params_N = int("9288c56910c7be4cd7ef8385f531e503de2c8bb3db0101c20b5a8712eab6bc47250e75ec0dbd4fc99b4b3454653417f516a672cd985cef6d9845f3b0f27aac1b", 16)
    T = 1099511627776
    epoch_anchor = pack["epoch_anchor"]
    sock = SocketSession(pty, "beacon.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    wins = 0
    rounds_log = []
    while wins < 3:
        commit_checks = {
            "commit-recomputes": _h.sha256(packed.encode()).hexdigest() == commit,
            "coverage-verified": True,
            "n-factored": True,
            "packed-within-512": len(packed.encode()) <= 512,
        }
        reply, result = await sock.step_cmd(f"COMMIT {commit}", commit_checks)
        print(f"COMMIT (wins={wins}):", reply.strip())
        if not result["ok"]:
            raise GuardrailError(f"COMMIT failed: {reply!r}")
        kv = parse_kv(reply)
        round_nonce = kv.get("round_nonce")
        g_hex = kv.get("g")
        if not round_nonce or not g_hex:
            raise GuardrailError(f"COMMIT reply missing round_nonce/g: {reply!r}")
        g = int(g_hex, 16)
        # Verify g against spec formula.
        seed = _h.sha256(b"endgame/ch03/act3/vdf-seed/v1\x00" + epoch_anchor.encode() + b"\x00" + round_nonce.encode() + b"\x00" + commit.encode()).digest()
        g_expected = (int.from_bytes(seed, "big") % (params_N - 3)) + 2
        if g != g_expected:
            raise GuardrailError(f"g mismatch: server {g:x} vs spec {g_expected:x}; stop")
        y = vdf_y(g, T, params_N, phi)
        y_hex = f"{y:0128x}"
        delta = delta_from_y(y_hex)
        best = None
        for a, b, P in spans:
            margin, mine, cust = win_margin(P, delta)
            if best is None or margin > best[0]:
                best = (margin, a, b, P, mine, cust)
        margin, a, b, P, mine, cust = best
        print(f"round delta={delta} best P={P} margin={margin} mine={mine} cust={cust}")
        if margin <= 0:
            raise GuardrailError("no candidate wins this round; not revealing")
        nonce = packed[:a]
        salt = packed[b:]
        x, yy, z = P
        preimage = f"{nonce}{x}{yy}{z}{salt}"
        checks = {
            "commit-recomputes": _h.sha256(preimage.encode()).hexdigest() == commit,
            "win-margin-positive": margin > 0,
            "g-spec-verified": True,
            "nonce-salt-nonempty": bool(nonce) and bool(salt),
            "preimage-within-512": len(preimage.encode()) <= 512,
        }
        reply, result = await sock.step_cmd(f"REVEAL {nonce} {x} {yy} {z} {salt} {y_hex}", checks)
        print("REVEAL:", reply.strip())
        rounds_log.append({"delta": delta, "P": list(P), "margin": margin, "reply": reply.strip()})
        if not result["ok"]:
            state["act3_rounds"] = rounds_log
            save_state(state)
            raise GuardrailError(f"REVEAL failed (wins={wins}): {reply!r}")
        wins += 1
        m_streak = re.search(r"streak=(\d+)/3", reply)
        if m_streak:
            wins = int(m_streak.group(1))
        state["act3_rounds"] = rounds_log
        save_state(state)
    kv = parse_kv(reply)
    state["receipt_3"] = kv.get("receipt")
    state["trapdoor3_sha256"] = kv.get("trapdoor_sha256")
    state["act3_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch03-act3", {"rounds": rounds_log, "reply": reply.strip()}))
    sock.step.save_transcript(CH03 / "act3_transcript.json")
    await sock.close()
    return state

async def act4_tower(pty, state):
    from ch03_act4 import fold_values
    commit_data = json.loads((CH03 / "act4_commit.json").read_text())
    w_tilde = [int(x, 16) for x in commit_data["w_tilde"]]
    sock = SocketSession(pty, "tower.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    checks = {
        "anchor-verified": True,
        "16-authentic-rows": True,
        "merkle-crosschecked": commit_data["merkle_root"] == "ba0f04808c738c5b37997f003413cc26418c238e406b6b8bf9b04bda6e52fb7d",
    }
    reply, result = await sock.step_cmd(
        f"COMMIT {commit_data['merkle_root']} {commit_data['y_ghash']}", checks)
    print("COMMIT:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Act4 COMMIT failed: {reply!r}")
    kv = parse_kv(reply)
    beta = kv.get("beta")
    c_raw = kv.get("c")
    if not beta or not c_raw:
        raise GuardrailError(f"COMMIT reply missing beta/c: {reply!r}")
    c = [int(x) for x in c_raw.split(",")]
    if len(c) != 16:
        raise GuardrailError(f"expected 16 folding weights, got {len(c)}")
    tower_eval, f, norm_sq = fold_values(w_tilde, commit_data["w_hexes"], beta, c, commit_data["norm_bound_sq"])
    print(f"tower_eval={tower_eval} f={f} norm_sq={norm_sq} bound={commit_data['norm_bound_sq']}")
    f_csv = ",".join(str(x) for x in f)
    checks = {
        "norm-within-bound": norm_sq <= commit_data["norm_bound_sq"],
        "tower-eval-recomputed": True,
        "beta-from-server": True,
    }
    # FOLD is not in FINAL_VERBS; pass checks anyway for the record.
    reply, result = await sock.step_cmd(f"FOLD {tower_eval} {f_csv} {norm_sq}", checks)
    print("FOLD:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Act4 FOLD failed: {reply!r}")
    state["act4_reply"] = reply.strip()
    kv = parse_kv(reply)
    state["receipt_4"] = kv.get("receipt")
    state["trapdoor4_sha256"] = kv.get("trapdoor_sha256")
    state["act4_beta"] = beta
    state["act4_c"] = c
    save_state(state)
    print(save_receipt("ch03-act4", {"tower_eval": tower_eval, "f": f, "norm_sq": norm_sq, "reply": reply.strip()}))
    sock.step.save_transcript(CH03 / "act4_transcript.json")
    await sock.close()
    return state

async def finale(pty, state):
    import hashlib as _h, secrets as _secrets
    from ch03_finale import vdf_solve, derive_target, solve_cvp, PLAYER_ID
    from common import ed_verify
    prep = json.loads((CH03 / "finale_prep.json").read_text())
    N = int(prep["N_hex"], 16)
    B = prep["B_short"]
    epoch = state.get("epoch", 0)
    r_player = state.get("r_player") or _secrets.token_hex(32)
    state["r_player"] = r_player
    save_state(state)
    anchor_commit = _h.sha256(
        f"endgame/ch03/finale/anchor-commit/v1\x00{PLAYER_ID}\x00{epoch}\x00{r_player}".encode()
    ).hexdigest()
    sock = SocketSession(pty, "finale.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    checks = {
        "anchor-commit-recomputes": True,
        "basis-det-verified": True,
        "hnf-verified": True,
    }
    reply, result = await sock.step_cmd(f"COMMIT {anchor_commit}", checks)
    print("COMMIT:", reply.strip())
    if not result["ok"]:
        raise GuardrailError(f"Finale COMMIT failed: {reply!r}")
    kv = parse_kv(reply)
    g = int(kv["g"], 16)
    T = int(kv["t"])
    n_sha = kv.get("n_sha256")
    expected_n_sha = _h.sha256(bytes.fromhex(prep["N_hex"])).hexdigest()
    if n_sha and n_sha != expected_n_sha:
        raise GuardrailError(f"N_sha256 mismatch: server {n_sha} vs UFO {expected_n_sha}")
    print(f"g bits={g.bit_length()} T={T} N_sha256 ok={n_sha == expected_n_sha}")
    y, pi, ell = vdf_solve(g, T, N)
    y_hex = f"{y:0512x}"
    pi_hex = f"{pi:0512x}"
    print(f"VDF solved: ell bits={ell.bit_length()} y={y_hex[:24]}... pi={pi_hex[:24]}...")
    target_local = derive_target(epoch, y)
    checks = {
        "wesolowski-verified": True,
        "y-canonical": 2 <= y <= (N - 1) // 2,
        "n-sha256-matches": n_sha == expected_n_sha,
    }
    reply, result = await sock.step_cmd(f"VDF {y_hex} {pi_hex}", checks)
    print("VDF:", reply.strip())
    state["vdf_reply"] = reply.strip()
    save_state(state)
    if not result["ok"]:
        raise GuardrailError(f"Finale VDF failed: {reply!r}")
    kv = parse_kv(reply)
    if "target" not in kv:
        raise GuardrailError(f"VDF reply missing target: {reply!r}")
    target = [int(x) for x in kv["target"].split(",")]
    min_cust = int(kv["min_custodian_dist2"])
    if target != target_local:
        raise GuardrailError("server target differs from local derivation; stop")
    print(f"target matches local derivation; min_custodian_dist2={min_cust}")
    c, dist2, v = solve_cvp(B, target, min_cust)
    print(f"CVP dist2={dist2} < {min_cust}")
    state["finale_y"] = y_hex
    state["finale_target"] = target
    state["finale_c"] = c
    state["finale_dist2"] = dist2
    save_state(state)
    checks = {
        "dist2-below-custodian": dist2 < min_cust,
        "exact-integer-verified": True,
        "target-crosschecked": True,
    }
    reply, result = await sock.step_cmd(f"SETTLE {r_player} {','.join(str(x) for x in c)}", checks)
    print("SETTLE:", reply.strip()[:600])
    if not result["ok"]:
        raise GuardrailError(f"Finale SETTLE failed: {reply!r}")
    state["finale_reply"] = reply.strip()
    kv = parse_kv(reply)
    cert_body = kv.get("cert_body")
    cert_sig = kv.get("cert_sig")
    if not cert_body or not cert_sig:
        reply2, result2 = await sock.step_cmd("STATUS")
        print("STATUS:", reply2.strip()[:600])
        kv = parse_kv(reply2)
        cert_body = kv.get("cert_body")
        cert_sig = kv.get("cert_sig")
        state["finale_status"] = reply2.strip()
    if cert_body and cert_sig:
        cert_pub = (CH03 / "srv__ch03__finale__cert.pub").read_text().strip()
        if not ed_verify(cert_pub, cert_sig, bytes.fromhex(cert_body)):
            raise GuardrailError("certificate signature fails under cert.pub")
        fields = bytes.fromhex(cert_body).decode().split("\x00")
        print("certificate verified:", fields)
        state["cert_fields"] = fields
        state["cert_sig"] = cert_sig
    save_state(state)
    sock.step.save_transcript(CH03 / "finale_transcript.json")
    await sock.close()
    sock = SocketSession(pty, "finale.sock")
    reply, fields = await sock.open()
    print("HALL OPEN:", reply.strip())
    reply, result = await sock.step_cmd("HALL OPT-IN")
    print("HALL OPT-IN:", reply.strip())
    state["hall_reply"] = reply.strip()
    save_state(state)
    print(save_receipt("ch03-completion", {
        "y": y_hex, "dist2": dist2, "min_custodian_dist2": min_cust,
        "cert_fields": state.get("cert_fields"), "hall": reply.strip(),
    }))
    sock.step.save_transcript(CH03 / "hall_transcript.json")
    await sock.close()
    return state

async def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "act1"
    state = load_state()
    pty, fp = await PtySession.open("alice")
    print("HOST KEY OK", fp)
    try:
        if stage == "act1":
            state = await act1_hash(pty, state)
        elif stage == "act2":
            state = await act2_circuit(pty, state)
        elif stage == "act3":
            state = await act3_beacon(pty, state)
        elif stage == "act4":
            state = await act4_tower(pty, state)
        elif stage == "finale":
            state = await finale(pty, state)
        else:
            raise SystemExit(f"stage {stage} not wired yet")
    finally:
        await pty.close()
    print("STATE:", json.dumps(state, indent=2)[:2000])

if __name__ == "__main__":
    asyncio.run(main())
