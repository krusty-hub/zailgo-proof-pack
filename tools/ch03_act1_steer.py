"""Constructive 9-step local collision for SHA256_18 at t=3.

Steering: m2 differs at W3 by delta=2^31. For rounds 4..8 and 11 choose
W' so the e-difference produced that round is 0. Rounds 9,10 keep W equal.
Success iff the full state difference after round 11 is zero; then rounds
12..17 are identical because W12..W17 are equal. Search over m1 W2/W3
base words until the bit conditions on the trajectory hold.
"""
import random, struct, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from sha256_18 import K, _rotr, hash18, verify_collision
from guardrails import require_offline_verified

MASK = 0xFFFFFFFF
IV_HEX = "26b95a632c9a0edc3b0d11e444ec669b09091d4a8b3d4de833039d58eaa9e6bf"
IV = list(struct.unpack(">8I", bytes.fromhex(IV_HEX)))
P0, P1 = 0x60d92a0f, 0x1f15e3bb

def _S1(e): return _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
def _S0(a): return _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
def _Ch(e, f, g): return (e & f) ^ ((~e & MASK) & g)
def _Maj(a, b, c): return (a & b) ^ (a & c) ^ (b & c)

def _step(state, w, t):
    a, b, c, d, e, f, g, h = state
    t1 = (h + _S1(e) + _Ch(e, f, g) + K[t] + w) & MASK
    t2 = (_S0(a) + _Maj(a, b, c)) & MASK
    return ((t1 + t2) & MASK, a, b, c, (d + t1) & MASK, e, f, g)

def try_steer(m1_words):
    """Return m2_words or None. m2: W3 ^= 2^31; steer rounds 4..8,11."""
    s1 = tuple(IV)
    s2 = tuple(IV)
    m2 = list(m1_words)
    m2[3] = m1_words[3] ^ 0x80000000
    for t in range(12):
        if t in (4, 5, 6, 7, 8, 11):
            # choose W' so e2' == e1' (zero e-diff produced this round)
            a1, b1, c1, d1, e1, f1, g1, h1 = s1
            a2, b2, c2, d2, e2, f2, g2, h2 = s2
            t1_1 = (h1 + _S1(e1) + _Ch(e1, f1, g1) + K[t] + m1_words[t]) & MASK
            e1_next = (d1 + t1_1) & MASK
            base2 = (h2 + _S1(e2) + _Ch(e2, f2, g2) + K[t]) & MASK
            m2[t] = (e1_next - d2 - base2) & MASK
        s1 = _step(s1, m1_words[t], t)
        s2 = _step(s2, m2[t], t)
    if s1 == s2:
        return m2
    return None

def search(trials=2000000, seed=1):
    rng = random.Random(seed)
    base = [P0, P1, 0, 0, 0, 0, 0, 0, 0, 0x11111111, 0x22222222, 0, 0x33333333, 0x44444444, 0x55555555, 0x66666666]
    for trial in range(trials):
        m1 = list(base)
        m1[2] = rng.getrandbits(32)
        m1[3] = rng.getrandbits(32)
        m1[4] = rng.getrandbits(32)
        m2 = try_steer(m1)
        if m2 is not None:
            print(f"found at trial {trial}")
            return m1, m2
        if trial % 200000 == 199999:
            print(f"...{trial + 1} trials")
    return None, None

if __name__ == "__main__":
    m1w, m2w = search()
    if m1w is None:
        raise SystemExit("no collision found in trial budget")
    m1 = struct.pack(">16I", *m1w)
    m2 = struct.pack(">16I", *m2w)
    digest = verify_collision(m1, m2, bytes.fromhex("60d92a0f1f15e3bb"), bytes.fromhex("60d92a0f1f15e3bb"), IV)
    require_offline_verified("ch03-act1", {
        "m1-ne-m2": m1 != m2,
        "hash18-collides": hash18(m1, IV) == hash18(m2, IV),
        "w9-w10-equal": m1w[9] == m2w[9] and m1w[10] == m2w[10],
    })
    print("m1:", m1.hex())
    print("m2:", m2.hex())
    print("hash18:", digest.hex())
