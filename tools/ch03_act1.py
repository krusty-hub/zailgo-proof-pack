"""Chapter 03 Act 1 (Hash): find an 18-round SHA-256 collision via Z3 local
collision at t=3 (symbolic W3..W8, W11; state equal after round 11, so
rounds 12-17 stay identical since W9, W10, W12..W15 and hence W16, W17
are equal). Verified offline with the independent sha256_18 implementation
before any submission."""
import struct, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import z3
from sha256_18 import K, hash18, verify_collision
from guardrails import GuardrailError, require_offline_verified

IV_HEX = "26b95a632c9a0edc3b0d11e444ec669b09091d4a8b3d4de833039d58eaa9e6bf"
PREFIX0 = 0x60d92a0f
PREFIX1 = 0x1f15e3bb

def _rotr(x, n):
    return z3.RotateRight(x, n)

def _round(state, w, t):
    a, b, c, d, e, f, g, h = state
    s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
    ch = (e & f) ^ (~e & g)
    t1 = h + s1 + ch + z3.BitVecVal(K[t], 32) + w
    s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
    maj = (a & b) ^ (a & c) ^ (b & c)
    t2 = s0 + maj
    return (t1 + t2, a, b, c, d + t1, e, f, g)

def find_collision(m1_words, timeout_ms=600000):
    iv = [z3.BitVecVal(v, 32) for v in struct.unpack(">8I", bytes.fromhex(IV_HEX))]
    # m1 states (constants)
    state1 = iv
    states1 = []
    for t in range(12):
        state1 = _round(state1, z3.BitVecVal(m1_words[t], 32), t)
        states1.append(state1)
    target = [z3.simplify(x) for x in states1[11]]
    # m2: symbolic W3..W8, W11
    sym = {t: z3.BitVec(f"W{t}", 32) for t in (3, 4, 5, 6, 7, 8, 11)}
    state2 = iv
    for t in range(12):
        w = sym[t] if t in sym else z3.BitVecVal(m1_words[t], 32)
        state2 = _round(state2, w, t)
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    for x, y in zip(state2, target):
        solver.add(x == y)
    solver.add(sym[3] != m1_words[3])
    res = solver.check()
    if res != z3.sat:
        raise GuardrailError(f"Z3 local collision search: {res}")
    model = solver.model()
    m2_words = list(m1_words)
    for t, var in sym.items():
        m2_words[t] = model[var].as_long()
    return m2_words

def solve_act1():
    # m1: sample-b m1 words (valid prefix carrier; W2..W15 arbitrary)
    m1_hex = "60d92a0f1f15e3bbfd48fe270216fe038c4880f83717ed7af542e83733365118e7dc6357db970dc0941e2623f5538f981eca45c97782997f1c0ffeae1ae0e5b5"
    m1_words = list(struct.unpack(">16I", bytes.fromhex(m1_hex)))
    m2_words = find_collision(m1_words)
    m1 = bytes.fromhex(m1_hex)
    m2 = struct.pack(">16I", *m2_words)
    iv = list(struct.unpack(">8I", bytes.fromhex(IV_HEX)))
    digest = verify_collision(m1, m2, bytes.fromhex("60d92a0f1f15e3bb"), bytes.fromhex("60d92a0f1f15e3bb"), iv)
    require_offline_verified("ch03-act1", {
        "m1-ne-m2": m1 != m2,
        "prefixes-match": m1[:8] == m2[:8] == bytes.fromhex("60d92a0f1f15e3bb"),
        "hash18-collides": hash18(m1, iv) == hash18(m2, iv),
        "w9-w10-equal": m1_words[9] == m2_words[9] and m1_words[10] == m2_words[10],
    })
    return m1.hex(), m2.hex(), digest.hex()

if __name__ == "__main__":
    m1, m2, digest = solve_act1()
    print("m1:", m1)
    print("m2:", m2)
    print("hash18:", digest)
