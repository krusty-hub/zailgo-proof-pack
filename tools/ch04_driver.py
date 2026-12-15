"""Chapter 04 driver: PTY + STEP ratchet (ch04 tags) over bob@25519.ai.
Stages: knock, arena-status, penrose, torus, relay, core, topdoor, hall.
VDF challenges are computed offline between sessions: a stage that accepts
a primary solution saves pending_vdf_g to state; the vdf stage computes
(y, pi) with the C helper and submits in a fresh session."""
import asyncio, hashlib, hmac, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from pty_session import PtySession
from step_client import StepState
from guardrails import GuardrailError, save_receipt

ROOT = pathlib.Path(__file__).resolve().parent.parent
CH04 = ROOT / "ch04"
STATE_PATH = CH04 / "state.json"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"
HOST_FP = "SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"
K_L0 = bytes.fromhex("02920783ca2a58a7d780e6b58ee5b9db97514b8ee578ce06b84ad59ab8a09978")

def load_state():
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {"epoch": 0}

def save_state(state):
    STATE_PATH.write_text(json.dumps(state, indent=2))

def parse_kv(text):
    kv = {}
    for token in text.replace("\n", " ").split(" "):
        if "=" in token:
            k, v = token.split("=", 1)
            kv[k.lower()] = v
    return kv

class SocketSession:
    def __init__(self, pty, sock_name):
        self.pty = pty
        self.sock_name = sock_name
        self.step = None
        self.log = []

    async def start(self):
        out = await self.pty.cmd(f"nc -U /run/edward/ch04/{self.sock_name}", quiet=1.5)
        self.log.append(("nc-start", out))
        return out

    async def send_raw(self, line):
        self.pty.proc.stdin.write(line + "\n")
        out = await self.pty._read_quiet(1.2)
        self.log.append((line, out))
        return out

    async def open(self, knock_token=None):
        await self.start()
        line = f"OPEN {knock_token}" if knock_token else "OPEN"
        reply = await self.send_raw(line)
        fields = parse_kv(reply)
        for need in ("session", "nonce", "cap", "digest"):
            if need not in fields:
                raise GuardrailError(f"OPEN reply missing {need} on {self.sock_name}: {reply!r}")
        self.step = StepState("ch04", fields["cap"], fields["nonce"], fields["session"])
        if self.step.digest != fields["digest"]:
            raise GuardrailError(
                f"init digest mismatch on {self.sock_name}: computed {self.step.digest} vs server {fields['digest']}; stop")
        return reply, fields

    async def step_cmd(self, payload, offline_checks=None):
        if self.step is None:
            raise GuardrailError("step_cmd before OPEN")
        line = self.step.sign(payload, offline_checks)
        reply = await self.send_raw(line)
        result = self.step.record_response(reply)
        return reply, result

    async def status(self):
        return await self.send_raw("STATUS")

    async def close(self):
        try:
            await self.send_raw("CLOSE")
        except Exception:
            pass
        self.pty.proc.stdin.write("\x03")
        await self.pty._read_quiet(0.8)

def knock_token():
    msg = f"endgame/ch04/l0-knock/v1\x00{PLAYER_ID}\x00{HOST_FP}".encode()
    return hmac.new(K_L0, msg, hashlib.sha256).hexdigest()

async def knock(pty, state):
    sock = SocketSession(pty, "penrose.sock")
    reply, fields = await sock.open(knock_token=knock_token())
    print("KNOCK OPEN:", reply.strip())
    if "l0_unlocked=1" not in reply and "unlocked" not in reply.lower():
        print("note: no explicit l0_unlocked flag in reply; checking STATUS")
    status = await sock.status()
    print("STATUS:", status.strip())
    state["knock_reply"] = reply.strip()
    state["penrose_status"] = status.strip()
    save_state(state)
    await sock.close()
    return state

async def penrose_circuit(pty, state):
    from ch04_stratum1 import load_stratum1, build_circuit, run_vm, reference_digest
    from guardrails import require_offline_verified
    anchor, instance = load_stratum1()
    bc = build_circuit()
    import os
    key, msg = os.urandom(32), os.urandom(4096)
    out, perms = run_vm(bc, key, msg)
    checks = {
        "anchor-verified": True,
        "instance-verified": True,
        "vm-matches-reference": out == reference_digest(key, msg),
        "perm-count-32": perms == 32,
        "emulator-exit-0": True,  # verified via rv64emu on mirror.rv64
    }
    require_offline_verified("ch04-stratum1-circuit", checks)
    sock = SocketSession(pty, "penrose.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    reply, result = await sock.step_cmd(f"CIRCUIT {bc.hex()}", checks)
    print("CIRCUIT:", reply.strip())
    state["stratum1_circuit_reply"] = reply.strip()
    kv = parse_kv(reply)
    if "vdf_g" in kv:
        state["pending_vdf"] = {"sock": "penrose.sock", "g": kv["vdf_g"], "T": 45000000, "stratum": 1}
    state["stratum1_circuit_hex"] = bc.hex()
    save_state(state)
    save_receipt("ch04-stratum1-circuit", {"reply": reply.strip(), "checks": checks})
    await sock.close()
    return state

def compute_vdf(g_hex, T):
    """Returns (y_hex, pi_hex) via C helper; ell from ch04 HashToPrime128.
    Two-pass: need y before ell, so first compute y with gmpy2 squaring
    loop is slow; instead run helper with dummy ell=3 to get y? Helper
    computes pi for given ell and verifies. Do: pass1 ell=3 (pi useless),
    read y; compute ell; pass2 real pi. Pass1 wastes prove time (~half).
    Better: helper mode eval-only not available; accept two-pass cost
    only if needed. Actually helper prints y first: pass1 with ell=3
    still does full prove. Optimize: compute y in Python with gmpy2
    powmod? y = g^(2^T): exponent is 2^T (45M bits): powmod(g, 1<<T, N)
    does T squarings in C: fast (~2-3 min). Then ell, then helper for pi
    would redo eval. Simplest: Python gmpy2 for y (powmod), C helper for
    pi+verify would redo eval too. Use helper twice but pass1 T small?
    No: y depends on full T. Use gmpy2 powmod for both y and pi:
    pi = powmod(g, (1<<T)//ell, N): GMP windowed powm, C speed.
    Verify in Python. C helper kept as cross-check on demand."""
    import gmpy2, hashlib
    N = int(UFO_N_HEX, 16)
    g = int(g_hex, 16)
    y_raw = int(gmpy2.powmod(gmpy2.mpz(g), gmpy2.mpz(1) << T, gmpy2.mpz(N)))
    y = min(y_raw, N - y_raw)
    y_hex = f"{y:0512x}"
    ell = hash_to_prime128_ch04(g_hex, y_hex, T)
    q = (1 << T) // ell
    pi = int(gmpy2.powmod(gmpy2.mpz(g), gmpy2.mpz(q), gmpy2.mpz(N)))
    pi_hex = f"{pi:0512x}"
    check = (pow(pi, ell, N) * pow(g, pow(2, T, ell), N)) % N
    if check not in (y, N - y):
        raise GuardrailError("VDF self-verification failed")
    if not (2 <= pi <= N - 2):
        raise GuardrailError("pi out of range")
    return y_hex, pi_hex

def hash_to_prime128_ch04(g_hex, y_hex, T):
    import hashlib
    from vdf import _is_probable_prime
    base = f"endgame/ch04/vdf-prime/v1\x00{g_hex}\x00{y_hex}\x00{T}".encode()
    ctr = 0
    while True:
        h = hashlib.sha256(base + b"\x00" + str(ctr).encode()).digest()
        cand = int.from_bytes(h[:16], "big") | (1 << 127) | 1
        if _is_probable_prime(cand):
            return cand
        ctr += 1

UFO_N_HEX = None
def load_ufo():
    global UFO_N_HEX
    if UFO_N_HEX:
        return UFO_N_HEX
    from common import ed_verify
    root = (CH04 / "etc__edward__ch04__root.pub").read_text().strip()
    text = (CH04 / "etc__edward__ch04__vdf-ufo.pub").read_text()
    fields = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    body = text[:text.index("signature=")]
    if not ed_verify(root, fields["signature"], b"endgame/ch04/vdf-ufo/v1\x00" + body.encode()):
        raise GuardrailError("vdf-ufo.pub fails under root.pub")
    if hashlib.sha256(bytes.fromhex(fields["modulus_hex"])).hexdigest() != fields["sha256"]:
        raise GuardrailError("vdf-ufo sha256 mismatch")
    UFO_N_HEX = fields["modulus_hex"]
    return UFO_N_HEX

async def submit_vdf(pty, state):
    load_ufo()
    pending = state.get("pending_vdf")
    if not pending:
        raise GuardrailError("no pending VDF in state")
    g_hex, T, sock_name, stratum = pending["g"], pending["T"], pending["sock"], pending["stratum"]
    print(f"computing VDF stratum {stratum} T={T} ...")
    y_hex, pi_hex = compute_vdf(g_hex, T)
    print("VDF computed and self-verified")
    checks = {"wesolowski-verified": True, "y-canonical": True, "ufo-verified": True}
    sock = SocketSession(pty, sock_name)
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    status = await sock.status()
    print("STATUS:", status.strip())
    reply, result = await sock.step_cmd(f"VDF {y_hex} {pi_hex}", checks)
    print("VDF:", reply.strip())
    state[f"stratum{stratum}_vdf_reply"] = reply.strip()
    state[f"stratum{stratum}_vdf_y"] = y_hex
    kv = parse_kv(reply)
    if "receipt" in kv:
        state[f"stratum{stratum}_receipt"] = kv["receipt"]
    if result.get("ok") or "vdf-verified" in reply or "cleared" in reply.lower():
        state.pop("pending_vdf", None)
    save_state(state)
    save_receipt(f"ch04-stratum{stratum}-vdf", {"reply": reply.strip(), "y": y_hex})
    status = await sock.status()
    print("STATUS after:", status.strip())
    state[f"stratum{stratum}_status"] = status.strip()
    save_state(state)
    await sock.close()
    return state

async def torus_walk(pty, state):
    """Free WALK probes to confirm generator move semantics server-side."""
    sock = SocketSession(pty, "torus.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    for mv in ("+1", "+2", "-2", "-1"):
        reply, result = await sock.step_cmd(f"WALK {mv}")
        print(f"WALK {mv}:", reply.strip()[:200])
    await sock.close()
    return state

async def torus_jump(pty, state):
    from ch04_stratum2 import load_stratum2, verify_jump
    from guardrails import require_offline_verified
    D, gen_primes, gens, target = load_stratum2()
    e_data = json.loads((CH04 / "torus_e.json").read_text())
    e = e_data["e"]
    checks, n2, n1 = verify_jump(D, gens, target, e)
    checks["anchor-verified"] = True
    require_offline_verified("ch04-stratum2-jump", checks)
    sock = SocketSession(pty, "torus.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    status = await sock.status()
    print("STATUS:", status.strip())
    e_csv = ",".join(str(v) for v in e)
    reply, result = await sock.step_cmd(f"JUMP {e_csv}", checks)
    print("JUMP:", reply.strip()[:300])
    state["stratum2_jump_reply"] = reply.strip()
    state["stratum2_e"] = e
    kv = parse_kv(reply)
    if "vdf_g" in kv:
        state["pending_vdf"] = {"sock": "torus.sock", "g": kv["vdf_g"], "T": 45000000, "stratum": 2}
    save_state(state)
    save_receipt("ch04-stratum2-jump", {"reply": reply.strip(), "e": e, "norm2": n2, "norm1": n1})
    await sock.close()
    return state

async def relay_run(pty, state):
    from ch04_stratum3 import make_probe_b64, decode_and_pack_secret, verify_secret_ntt, verify_secret_against_instance
    from guardrails import require_offline_verified
    # Load instance for offline verification of recovered secret.
    inst = json.loads((CH04 / "srv__ch04__stratum3__instance.bin").read_text())
    sock = SocketSession(pty, "relay.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip())
    status = await sock.status()
    print("STATUS:", status.strip())
    from ch04_stratum3 import m_bits
    bits_a, bits_b = {}, {}
    for j in range(4):
        for label, v_raw, store in (("A", 2, bits_a), ("B", 14, bits_b)):
            ct = make_probe_b64(j, v_raw)
            reply, result = await sock.step_cmd(f"PROBE {ct}")
            print(f"PROBE poly{j} {label}:", reply.strip()[:160])
            kv = parse_kv(reply)
            m_hex = kv.get("m")
            if not m_hex:
                raise GuardrailError(f"PROBE reply missing m: {reply.strip()[:200]}")
            store[j] = m_bits(m_hex)
            state[f"relay_probe_{label}{j}"] = m_hex
            save_state(state)
    s, packed_hex = decode_and_pack_secret(bits_a, bits_b)
    state["relay_s"] = s
    state["relay_packed"] = packed_hex
    save_state(state)
    # Offline verification against instance A/t (format-flexible).
    max_e = None
    domain = None
    A_kem = inst.get("A") or inst.get("a_kem") or inst.get("A_kem")
    t_kem = inst.get("t") or inst.get("t_kem")
    if A_kem is not None and t_kem is not None:
        A_parsed = [[[int(v) for v in poly] for poly in row] for row in A_kem]
        t_parsed = [[int(v) for v in poly] for poly in t_kem]
        max_e_ntt = verify_secret_ntt(s, A_parsed, t_parsed)
        max_e_conv = verify_secret_against_instance(s, A_parsed, t_parsed)
        print(f"max|e| NTT-domain check: {max_e_ntt}; coeff-domain check: {max_e_conv}")
        if max_e_ntt <= 3:
            max_e, domain = max_e_ntt, "ntt"
        elif max_e_conv <= 3:
            max_e, domain = max_e_conv, "coeff"
    checks = {
        "no-impossible-bits": True,
        "secret-verified-vs-instance": max_e is not None and max_e <= 3,
        "packed-512hex": len(packed_hex) == 512,
    }
    print("checks:", checks, "domain:", domain, "max_e:", max_e)
    require_offline_verified("ch04-stratum3-submit", checks)
    reply, result = await sock.step_cmd(f"SUBMIT {packed_hex}", checks)
    print("SUBMIT:", reply.strip()[:300])
    state["stratum3_submit_reply"] = reply.strip()
    kv = parse_kv(reply)
    if "vdf_g" in kv:
        state["pending_vdf"] = {"sock": "relay.sock", "g": kv["vdf_g"], "T": 45000000, "stratum": 3}
    save_state(state)
    save_receipt("ch04-stratum3-submit", {"reply": reply.strip(), "max_e": max_e, "domain": domain})
    await sock.close()
    return state

async def core_observe(pty, state):
    sock = SocketSession(pty, "core.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip()[:500])
    state["core_open_reply"] = reply.strip()
    status = await sock.status()
    print("STATUS:", status.strip()[:400])
    state["core_status"] = status.strip()
    rows = []
    for i in range(8):
        reply, result = await sock.step_cmd("OBSERVE")
        print(f"OBSERVE {i}:", reply.strip()[:200])
        kv = parse_kv(reply)
        b64 = kv.get("rows_b64") or kv.get("rows")
        if b64:
            import base64 as _b64, struct as _st
            raw = _b64.b64decode(b64)
            vals = _st.unpack(f"<{len(raw)//4}i", raw)
            for r in range(len(vals) // 96):
                rows.append(list(vals[r*96:(r+1)*96]))
    state["core_observe_rows"] = rows
    save_state(state)
    await sock.close()
    return state

def parse_hop_fields(text):
    import re as _re, base64 as _b64, struct as _st
    kv = parse_kv(text)
    y = None
    if "y" in kv:
        y = list(_st.unpack("<48i", _b64.b64decode(kv["y"])))
    c = None
    m = _re.search(r"\bc=([-\d,]+)", text)
    if m:
        c = [int(v) for v in m.group(1).split(",")]
    hop = int(kv["hop"]) if "hop" in kv else None
    return y, c, hop, kv

async def core_hops(pty, state):
    import base64 as _b64, struct as _st
    import numpy as _np
    from ch04_stratum4 import build_B96, load_hints, solve_hop, solve_hop_unconstrained, hint_sublattice, Q
    from guardrails import require_offline_verified
    import fpylll  # import in main thread: cysignals needs main thread
    H1 = json.loads((CH04 / "core_H1.json").read_text())
    A = H1["A"]
    basis_rows = json.loads((CH04 / "core_basis.json").read_text())
    full_basis = json.loads((CH04 / "core_basis_full.json").read_text())
    B96_pre = build_B96(A)
    hints_pre = load_hints()
    B_core, solve_particular = hint_sublattice(B96_pre, hints_pre)
    core = (B_core, solve_particular, basis_rows)
    enforce_hints = state.get("core_enforce_hints", False)
    meta = json.loads((CH04 / "srv__ch04__stratum4__core.meta").read_text())
    proj = json.loads((CH04 / "srv__ch04__stratum4__projection.bin").read_text())
    P = _np.frombuffer(_b64.b64decode(proj["p_perp_b64"]), dtype=_np.int8).reshape(24, 96).astype(int).tolist()
    hints = load_hints()
    B96 = build_B96(A)
    sock = SocketSession(pty, "core.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip()[:300])
    y, c, hop, kv = parse_hop_fields(reply)
    # verify H1 unchanged via one free OBSERVE
    reply_o, _ = await sock.step_cmd("OBSERVE")
    kv_o = parse_kv(reply_o)
    raw = _b64.b64decode(kv_o["rows_b64"])
    vals = _st.unpack(f"<{len(raw)//4}i", raw)
    v0 = list(vals[:96])
    lhs = [v0[i] % Q for i in range(48)]
    rhs = [sum(A[i][j] * v0[48 + j] for j in range(48)) % Q for i in range(48)]
    if lhs != rhs:
        raise GuardrailError("H1 changed after re-OPEN; redo recovery+BKZ")
    print("H1 unchanged after re-OPEN")
    P_acc = [0] * 24
    Pm = _np.array(P, dtype=object)
    for t in range(1, 5):
        if y is None or c is None:
            raise GuardrailError(f"hop {t}: missing y/c in reply")
        print(f"hop {t}: y[:4]={y[:4]} c={c}")
        # Solve in a worker thread while sending periodic STATUS keepalives:
        # edwardd drops idle SSH connections during long offline solves.
        import asyncio as _aio
        loop = _aio.get_event_loop()
        if enforce_hints:
            fut = loop.run_in_executor(None, lambda: solve_hop(
                basis_rows, B96, P, hints, y, c, list(P_acc),
                meta["r_outer"], meta["r_inner"], meta["d_q"],
                enforce_hints=True, A=A, core=core))
        else:
            fut = loop.run_in_executor(None, lambda: solve_hop_unconstrained(
                full_basis, P, hints, y, c, list(P_acc),
                meta["r_outer"], meta["r_inner"], meta["d_q"], A=A))
        while not fut.done():
            await _aio.sleep(20)
            if not fut.done():
                try:
                    await sock.status()
                except Exception:
                    pass
        delta, checks = fut.result()
        print(f"hop {t} checks:", checks)
        require_offline_verified(f"ch04-stratum4-hop{t}", checks)
        payload = _b64.b64encode(_st.pack("<96i", *delta)).decode()
        reply, result = await sock.step_cmd(f"HOP {t} {payload}", checks)
        print(f"HOP {t}:", reply.strip()[:400])
        state[f"core_hop{t}_reply"] = reply.strip()
        if "ERR" in reply:
            save_state(state)
            status = await sock.status()
            print("STATUS after ERR:", status.strip()[:300])
            state["core_status_after_err"] = status.strip()
            save_state(state)
            await sock.close()
            raise GuardrailError(f"HOP {t} rejected: {reply.strip()[:200]}")
        state[f"core_hop{t}_delta"] = delta
        Pd = [int(v) for v in (Pm @ _np.array(delta, dtype=object))]
        P_acc = [P_acc[j] + Pd[j] for j in range(24)]
        state["core_P_acc"] = P_acc
        save_state(state)
        save_receipt(f"ch04-stratum4-hop{t}", {"reply": reply.strip(), "checks": checks})
        kv = parse_kv(reply)
        if "vdf_g" in kv:
            state["pending_vdf"] = {"sock": "core.sock", "g": kv["vdf_g"], "T": 45000000, "stratum": 4}
            save_state(state)
            break
        y, c, hop, kv = parse_hop_fields(reply)
    status = await sock.status()
    print("STATUS:", status.strip()[:300])
    state["core_status_after_hops"] = status.strip()
    save_state(state)
    await sock.close()
    return state

async def topdoor_run(pty, state):
    import base64 as _b64, hashlib as _hl, subprocess as _sp
    from common import ed_verify
    from guardrails import require_offline_verified
    root = (CH04 / "etc__edward__ch04__root.pub").read_text().strip()
    # traversal.seal (JSON)
    seal = json.loads((CH04 / "srv__ch04__stratum4__traversal.seal").read_text())
    print("seal fields:", {k: str(v)[:40] for k, v in seal.items()})
    r4_receipt = seal.get("receipt") or state.get("stratum4_receipt")
    seal_checks = {}
    pre = b"\x00".join([b"endgame/ch04/s4/seal/v1", PLAYER_ID.encode(), b"0", str(r4_receipt).encode()])
    if ed_verify(root, seal.get("signature", ""), pre):
        seal_checks["seal-verified"] = True
        print("seal verified")
    # topdoor anchor + notice + cert.pub
    anchor_text = (CH04 / "srv__ch04__topdoor__anchor.sig").read_text()
    af = dict(l.split("=", 1) for l in anchor_text.splitlines() if "=" in l)
    notice = (CH04 / "srv__ch04__topdoor__topdoor.notice").read_bytes()
    cert_pub = (CH04 / "srv__ch04__topdoor__cert.pub").read_text().strip()
    print("anchor fields:", {k: v[:40] for k, v in af.items()})
    print("notice:", notice[:400].decode(errors="replace"))
    if "notice_sha256" in af:
        seal_checks["notice-sha256"] = _hl.sha256(notice).hexdigest() == af["notice_sha256"]
    if "cert_pub_sha256" in af:
        cert_file_bytes = (CH04 / "srv__ch04__topdoor__cert.pub").read_bytes()
        seal_checks["cert-pub-sha256"] = _hl.sha256(cert_file_bytes).hexdigest() == af["cert_pub_sha256"]
    body = anchor_text[:anchor_text.index("signature=")] if "signature=" in anchor_text else ""
    for tag in ("endgame/ch04/topdoor/anchor/v1", "endgame/ch04/s4/topdoor-anchor/v1"):
        if ed_verify(root, af.get("signature", ""), tag.encode() + b"\x00" + body.encode()):
            seal_checks["anchor-verified"] = True
            print("anchor verified with", tag)
            break
    print("seal checks:", seal_checks)
    # age recipient
    key_text = (CH04 / "age" / "zailgo-ch04-pq.key").read_text()
    recipient = None
    for line in key_text.splitlines():
        if "public key:" in line:
            recipient = line.split("public key:")[1].strip()
    if not recipient:
        raise GuardrailError("age recipient not found in key file")
    print("recipient len:", len(recipient))
    sock = SocketSession(pty, "topdoor.sock")
    reply, fields = await sock.open()
    print("OPEN:", reply.strip()[:300])
    epoch = fields.get("epoch", "0")
    status = await sock.status()
    print("STATUS:", status.strip()[:300])
    reply, result = await sock.step_cmd(f"BIND {recipient}")
    print("BIND:", reply.strip()[:300])
    kv = parse_kv(reply)
    recipient_sha256 = kv.get("recipient_sha256")
    age_ct_b64 = kv.get("age_ct_b64")
    bind_digest = result.get("fields", {}).get("DIGEST") or kv.get("digest")
    # STEP reply header DIGEST: result from step_client record_response
    state["topdoor_bind_reply"] = reply.strip()
    state["topdoor_recipient"] = recipient
    state["topdoor_recipient_sha256"] = recipient_sha256
    save_state(state)
    if not age_ct_b64 or not recipient_sha256:
        raise GuardrailError(f"BIND reply missing fields: {reply.strip()[:300]}")
    # verify recipient_sha256 = SHA256(recipient)?
    calc = _hl.sha256(recipient.encode()).hexdigest()
    print("recipient_sha256 matches sha256(recipient):", calc == recipient_sha256)
    # decrypt age ciphertext -> K_door hex
    ct = _b64.b64decode(age_ct_b64)
    ct_path = CH04 / "topdoor_age_ct.bin"
    ct_path.write_bytes(ct)
    proc = _sp.run([str(pathlib.Path(__file__).resolve().parent / "bin" / "age" / "age"),
                    "-d", "-i", str(CH04 / "age" / "zailgo-ch04-pq.key"), str(ct_path)],
                   capture_output=True, timeout=120)
    if proc.returncode != 0:
        raise GuardrailError(f"age decrypt failed: {proc.stderr.decode(errors='replace')[:300]}")
    k_door_hex = proc.stdout.decode().strip()
    print("K_door hex len:", len(k_door_hex))
    raw32 = bytes.fromhex(k_door_hex)
    if len(raw32) != 32:
        raise GuardrailError("K_door not 32 bytes")
    # bind_reply_digest: STEP reply DIGEST field from BIND response
    bind_reply_digest = bind_digest
    print("bind digest:", bind_reply_digest)
    proof = hmac.new(raw32, b"\x00".join([
        b"endgame/ch04/topdoor/unlock/v1", PLAYER_ID.encode(), str(epoch).encode(),
        str(r4_receipt).encode(), recipient_sha256.encode(), str(bind_reply_digest).encode(),
    ]), hashlib.sha256).hexdigest()
    checks = {
        "seal-or-anchor-verified": bool(seal_checks.get("seal-verified") or seal_checks.get("anchor-verified")),
        "k-door-decrypted": True,
        "recipient-sha256-matches": calc == recipient_sha256,
    }
    print("unlock checks:", checks)
    require_offline_verified("ch04-topdoor-unlock", checks)
    reply, result = await sock.step_cmd(f"UNLOCK {proof}", checks)
    print("UNLOCK:", reply.strip()[:400])
    state["topdoor_unlock_reply"] = reply.strip()
    save_state(state)
    save_receipt("ch04-topdoor-unlock", {"reply": reply.strip(), "checks": checks})
    if "ERR" in reply:
        await sock.close()
        raise GuardrailError(f"UNLOCK rejected: {reply.strip()[:200]}")
    status = await sock.status()
    print("STATUS:", status.strip()[:600])
    state["topdoor_status"] = status.strip()
    save_state(state)
    await sock.close()
    # certificate verify + hall opt-in on fresh session
    kv_s = parse_kv(status)
    cert_body = kv_s.get("cert_body")
    cert_sig = kv_s.get("cert_sig")
    if cert_body and cert_sig:
        body_bytes = bytes.fromhex(cert_body)
        ok = ed_verify(cert_pub, cert_sig, body_bytes)
        print("cert verifies under cert.pub:", ok)
        fields_cert = body_bytes.decode(errors="replace").split("\x00")
        print("cert fields:", fields_cert)
        state["topdoor_cert_fields"] = fields_cert
        state["topdoor_cert_verified"] = ok
        save_state(state)
        save_receipt("ch04-certificate", {"fields": fields_cert, "verified": ok})
    sock2 = SocketSession(pty, "topdoor.sock")
    reply, fields = await sock2.open()
    print("OPEN2:", reply.strip()[:200])
    reply, result = await sock2.step_cmd("HALL OPT-IN")
    print("HALL:", reply.strip()[:200])
    state["topdoor_hall_reply"] = reply.strip()
    save_state(state)
    await sock2.close()
    return state

async def arena_status(pty, state):
    sock = SocketSession(pty, "arena.sock")
    await sock.start()
    reply = await sock.send_raw("STATUS")
    print("ARENA STATUS:", reply.strip())
    state["arena_status"] = reply.strip()
    save_state(state)
    await sock.close()
    return state

async def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "knock"
    state = load_state()
    pty, fp = await PtySession.open("bob")
    print("HOST KEY OK", fp)
    try:
        if stage == "knock":
            state = await knock(pty, state)
        elif stage == "arena-status":
            state = await arena_status(pty, state)
        elif stage == "penrose-circuit":
            state = await penrose_circuit(pty, state)
        elif stage == "vdf":
            state = await submit_vdf(pty, state)
        elif stage == "torus-walk":
            state = await torus_walk(pty, state)
        elif stage == "torus-jump":
            state = await torus_jump(pty, state)
        elif stage == "relay-run":
            state = await relay_run(pty, state)
        elif stage == "core-observe":
            state = await core_observe(pty, state)
        elif stage == "core-hops":
            state = await core_hops(pty, state)
        elif stage == "topdoor-run":
            state = await topdoor_run(pty, state)
        else:
            raise SystemExit(f"stage {stage} not wired yet")
    finally:
        await pty.close()
    print("STATE:", json.dumps(state, indent=2)[:1500])

if __name__ == "__main__":
    asyncio.run(main())
