#!/usr/bin/env python3
"""Verify the ZAILGO proof pack offline.

Reads certs.json beside this script and checks:
1. The player ID equals SHA-256 of the SSH public key wire bytes.
2. Chapters 01 to 04: certificate signature verifies under the server
   seal key, binds this player ID, and every bound receipt is listed.
3. Chapter 05 (the server issues no certificate): every STEP recomputes
   from its FRAME with a standalone QMF/WPM implementation (nonce, mask,
   TX waveform, energy, jammed energy, self-decode), the receipt chain
   is consistent, and the signature triage verdicts under the chapter
   root.pub re-verify (anchor, Board 00, calibration trace pass; the
   http-418 trace fails as a forged decoy).

Requires: pip install cryptography
Exit code 0 means every check passed.
"""
import base64
import hashlib
import json
import math
import struct
import sys
from functools import lru_cache
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:
    print("Missing dependency. Run: pip install cryptography")
    sys.exit(2)

HERE = Path(__file__).resolve().parent
pack = json.loads((HERE / "certs.json").read_text())
player = pack["player"]
seal = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pack["server"]["seal_cert_pubkey_hex"]))

failures = 0


def check(label, ok, extra=""):
    global failures
    print(f"{label}: {'PASS' if ok else 'FAIL'}{extra}")
    failures += 0 if ok else 1
    return ok


wire = base64.b64decode(player["ssh_pubkey"].split()[1])
derived = hashlib.sha256(wire).hexdigest()
check("player_id derivation", derived == player["player_id"], f" ({derived})")

# ---- Chapter 05 standalone QMF/WPM recomputation (stdlib only) ----
H = [0.71125146008587858, 0.68943360454644365, -0.042206995823725495,
     0.061932782854698602, 0.07050520914355704, -0.077729188068627553,
     -0.032442892219162439, 0.033469581854032794]
G = [((-1) ** k) * H[7 - k] for k in range(8)]
AMP = 1.0 / math.sqrt(128.0)


def ana(x):
    n = len(x)
    half = n // 2
    lo = [sum(H[k] * x[(2 * i + k) % n] for k in range(8)) for i in range(half)]
    hi = [sum(G[k] * x[(2 * i + k) % n] for k in range(8)) for i in range(half)]
    return lo, hi


def syn(lo, hi):
    half = len(lo)
    n = 2 * half
    x = [0.0] * n
    for i in range(half):
        for k in range(8):
            x[(2 * i + k) % n] += H[k] * lo[i] + G[k] * hi[i]
    return x


def rx_nonce(rx_bytes):
    x = list(struct.unpack("<4096f", rx_bytes))
    lo, _ = ana(x)
    lo, _ = ana(lo)
    lo, _ = ana(lo)
    _, hi = ana(lo)
    out = bytearray(16)
    for i, v in enumerate(hi[:128]):
        if v > 0:
            out[i // 8] |= 1 << (7 - (i % 8))
    return bytes(out)


def solve5(slots, grid_bytes, rx_bytes):
    grid = [[(grid_bytes[r * 8 + (c // 8)] >> (c % 8)) & 1 for c in range(64)] for r in range(64)]
    ps = [[0] * 65 for _ in range(65)]
    for r in range(64):
        row = 0
        for c in range(64):
            row += grid[r][c]
            ps[r + 1][c + 1] = ps[r][c + 1] + row

    def rect(r0, r1, c0, c1):
        return ps[r1][c1] - ps[r0][c1] - ps[r1][c0] + ps[r0][c0]

    @lru_cache(None)
    def dp(d, c0):
        w = 64 >> d
        t = 1 << d
        clear = sum(1 for tt in range(w) if rect(tt * t, (tt + 1) * t, c0, c0 + w) == 0)
        if d == 6:
            return clear, False
        l = dp(d + 1, c0)[0]
        r = dp(d + 1, c0 + w // 2)[0]
        return (l + r, True) if (l + r > clear) else (clear, False)

    total, _ = dp(0, 0)
    mask = [0]

    def build(idx, d, c0):
        if dp(d, c0)[1]:
            mask[0] |= 1 << idx
            build(2 * idx + 1, d + 1, c0)
            build(2 * idx + 2, d + 1, c0 + (64 >> d) // 2)

    build(0, 0, 0)
    mask = mask[0]

    def leaves():
        out = []

        def rec(idx, d, c0):
            w = 64 >> d
            if d < 6 and ((mask >> idx) & 1):
                rec(2 * idx + 1, d + 1, c0)
                rec(2 * idx + 2, d + 1, c0 + w // 2)
            else:
                out.append((d, c0, w))

        rec(0, 0, 0)
        return out

    def tile_clear(d, c0, t):
        w = 64 >> d
        tt = 1 << d
        return rect(t * tt, (t + 1) * tt, c0, c0 + w) == 0

    def tile_occ(d, c0, t):
        w = 64 >> d
        tt = 1 << d
        return rect(t * tt, (t + 1) * tt, c0, c0 + w) / (tt * w)

    nonce = rx_nonce(rx_bytes)
    blocks = []
    for s_ch in slots:
        q = int(s_ch)
        qb = nonce[4 * q:4 * q + 4]
        bits = [(qb[i // 8] >> (7 - (i % 8))) & 1 for i in range(32)]
        vecs = []
        pos = 0
        for d, c0, w in leaves():
            v = [0.0] * w
            for t in range(w):
                if tile_clear(d, c0, t):
                    v[t] = AMP if bits[pos] else -AMP
                    pos += 1
            vecs.append(v)
        it = iter(vecs)

        def rec(idx, d):
            if d < 6 and ((mask >> idx) & 1):
                return syn(rec(2 * idx + 1, d + 1), rec(2 * idx + 2, d + 1))
            return next(it)

        blocks.append(rec(0, 0))
    tx = [v for b in blocks for v in b]
    tx_bytes = struct.pack("<256d", *tx)
    tx2 = list(struct.unpack("<256d", tx_bytes))
    energy = sum(v * v for v in tx2)
    rec_nonce = bytearray(16)
    jam_e = 0.0
    min_mag = 1e9

    def analyze(block):
        out = []

        def rec2(vec, idx, d, c0):
            w = len(vec)
            if d < 6 and ((mask >> idx) & 1):
                lo, hi = ana(vec)
                rec2(lo, 2 * idx + 1, d + 1, c0)
                rec2(hi, 2 * idx + 2, d + 1, c0 + w // 2)
            else:
                out.append((d, c0, w, vec))

        rec2(block, 0, 0, 0)
        return out

    for b_idx, s_ch in enumerate(slots):
        q = int(s_ch)
        rec_bits = []
        for d, c0, w, vec in analyze(tx2[64 * b_idx:64 * (b_idx + 1)]):
            for t in range(w):
                occ = tile_occ(d, c0, t)
                jam_e += occ * vec[t] ** 2
                if occ == 0.0:
                    min_mag = min(min_mag, abs(vec[t]))
                    rec_bits.append(1 if vec[t] > 0 else 0)
        for i, b in enumerate(rec_bits):
            if b:
                rec_nonce[4 * q + (i // 8)] |= 1 << (7 - (i % 8))
    return {
        "nonce_hex": nonce.hex(), "mask_hex": f"{mask:016x}",
        "tx_bytes": tx_bytes, "clear_tiles": total,
        "energy": energy, "jammed_energy": jam_e, "min_clear_mag": min_mag,
        "self_decode_ok": bytes(rec_nonce) == nonce,
        "mask_bit63_zero": (mask >> 63) == 0,
    }


def verify_ch05(ch):
    label = f"Chapter {ch['chapter']} {ch['name']}"
    cert = ch["cert"]
    tri = cert["triage"]
    root = Ed25519PublicKey.from_public_bytes(bytes.fromhex(tri["root_pub_hex"]))

    def vfy(sig, msg):
        try:
            root.verify(sig, msg)
            return True
        except InvalidSignature:
            return False

    anc_lines = tri["anchor_sig_text"].encode().splitlines(keepends=True)
    anc_sig = bytes.fromhex(anc_lines[2].decode().split("=", 1)[1].strip())
    check(f"{label} triage anchor.sig", vfy(anc_sig, b"endgame/ch05/host-anchor/v1\x00" + anc_lines[0] + anc_lines[1]))
    b00 = base64.b64decode(tri["board00_json_b64"])
    b00_lines = tri["board00_sig_text"].splitlines()
    sha_ok = hashlib.sha256(b00).hexdigest() == b00_lines[0].split("=", 1)[1].strip()
    b00_ok = vfy(bytes.fromhex(b00_lines[1].split("=", 1)[1].strip()), b"endgame/ch05/bbs-board00/v1\x00" + b00)
    check(f"{label} triage bbs-board00", sha_ok and b00_ok)
    cal_ok = vfy(base64.b64decode(tri["cal_sig_b64"]), base64.b64decode(tri["cal_trace_b64"]))
    check(f"{label} triage sb12-cal.trace genuine", cal_ok)
    forged_ok = vfy(base64.b64decode(tri["forged_sig_b64"]), base64.b64decode(tri["forged_trace_b64"]))
    check(f"{label} triage http-418.trace forged (must fail)", not forged_ok)

    receipts = set(ch["act_receipts"].values())
    for r in cert["rounds"]:
        rl = f"{label} round {r['round']}"
        sol = solve5(r["slots"], base64.b64decode(r["grid_b64"]), base64.b64decode(r["rx_b64"]))
        check(f"{rl} nonce recomputes", sol["nonce_hex"] == r["nonce_hex"])
        check(f"{rl} mask recomputes", sol["mask_hex"] == r["mask_hex"] and sol["mask_bit63_zero"])
        stored_tx = base64.b64decode(r["tx_b64"])
        mine = struct.unpack("<256d", sol["tx_bytes"])
        theirs = struct.unpack("<256d", stored_tx)
        maxdiff = max(abs(a - b) for a, b in zip(mine, theirs))
        check(f"{rl} TX waveform recomputes", maxdiff < 1e-9, f" (max diff {maxdiff:.2e})")
        check(f"{rl} solver gates", sol["clear_tiles"] == 32 and abs(sol["energy"] - 1.0) < 1e-6
              and sol["jammed_energy"] < 0.01 and sol["min_clear_mag"] > 0.08 and sol["self_decode_ok"])
        step = f"STEP {r['token']} {r['nonce_hex']} {r['mask_hex']} {r['tx_b64']}"
        check(f"{rl} STEP line hash", hashlib.sha256(step.encode()).hexdigest() == r["step_line_sha256"])
        check(f"{rl} OK receipt listed", r["ok_receipt"] in receipts)
    check(f"{label} CLEAR equals round 3 receipt", cert["clear_receipt"] == cert["rounds"][2]["ok_receipt"]
          and ch["finale_receipt"] == cert["clear_receipt"])
    check(f"{label} HALL ON recorded", cert["hall_reply"] == "OK HALL ON" and ch["hall_opt_in"])
    print(f"{label} cleared {ch['cleared_at_utc']} | hall opted in: {ch['hall_opt_in']}")


for ch in pack["chapters"]:
    cert = ch["cert"]
    label = f"Chapter {ch['chapter']} {ch['name']}"
    if cert.get("format", "").startswith("receipt chain"):
        verify_ch05(ch)
        continue
    body = bytes.fromhex(cert["body_hex"])
    try:
        seal.verify(bytes.fromhex(cert["sig_hex"]), body)
        sig_ok = True
    except InvalidSignature:
        sig_ok = False
    check(f"{label} signature", sig_ok)

    if "fields" in cert:
        fields = body.decode("utf-8").split("\x00")
        check(f"{label} fields match signed body", fields == cert["fields"])
        bind_ok = player["player_id"] in fields
        receipts = set(ch["act_receipts"].values())
        if ch["finale_receipt"]:
            receipts.add(ch["finale_receipt"])
        bound = [f for f in fields if len(f) == 64 and all(c in "0123456789abcdef" for c in f)]
        unknown = [b for b in bound if b != player["player_id"] and b not in receipts
                   and b != pack["server"]["seal_cert_pubkey_hex"]]
        # Bundle id and recipient hash are server-bound values, not act receipts.
        allowed_extra = {"06b63c4f5229978924692762a963f412244c2a477052fa9aab9ce9d76cc32256",
                         "73d43005ea6ffb967c3ecf355b411413db728ca51d1f3fd800c41f82803351a2"}
        unknown = [b for b in unknown if b not in allowed_extra]
        check(f"{label} binds player_id", bind_ok)
        check(f"{label} bound receipts all listed", not unknown,
              f" {unknown}" if unknown else "")
    else:
        check(f"{label} binds player_id", player["player_id"] in cert["cert_msg"])

    print(f"{label} cleared {ch['cleared_at_utc']} | hall opted in: {ch['hall_opt_in']}")

print()
if failures:
    print(f"RESULT: FAIL ({failures} check(s) failed)")
    sys.exit(1)
print("RESULT: PASS, Chapters 01 to 04 certificates verify under the seal key and Chapter 05 receipt chain recomputes exactly")
