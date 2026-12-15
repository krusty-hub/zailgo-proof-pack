"""Constructive 9-step local collision, strategy 2 (mixed steering).

delta = 2^31 at W3. Steering per round:
  r4: zero alpha_4 (a-diff)   r5: zero eps_5   r6: zero eps_6
  r7: zero alpha_7 via T1=0   r8: zero eps_8   r11: W' = W - delta
Bit conditions on m1 states (each ~1/2): a31==c31 at r5, a31==b31 at r6,
e31==0 at r9, e31==1 at r10. Search over m1 W2 until all hold; success is
proven by full state equality after round 11 plus hash18 collision check.
"""
import random, struct, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from sha256_18 import K, _rotr, hash18, verify_collision
from guardrails import require_offline_verified

MASK = 0xFFFFFFFF
IV_HEX = "26b95a632c9a0edc3b0d11e444ec669b09091d4a8b3d4de833039d58eaa9e6bf"
IV = list(struct.unpack(">8I", bytes.fromhex(IV_HEX)))
P0, P1 = 0x60d92a0f, 0x1f15e3bb
DELTA = 0x80000000

def _S1(e): return _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
def _S0(a): return _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
def _Ch(e, f, g): return (e & f) ^ ((~e & MASK) & g)
def _Maj(a, b, c): return (a & b) ^ (a & c) ^ (b & c)

def _t1(state, w, t):
    a, b, c, d, e, f, g, h = state
    return (h + _S1(e) + _Ch(e, f, g) + K[t] + w) & MASK

def _t2(state):
    a, b, c, d, e, f, g, h = state
    return (_S0(a) + _Maj(a, b, c)) & MASK

def _step(state, w, t):
    a, b, c, d, e, f, g, h = state
    t1 = _t1(state, w, t)
    t2 = _t2(state)
    return ((t1 + t2) & MASK, a, b, c, (d + t1) & MASK, e, f, g)

def try_steer(m1):
    s1 = tuple(IV)
    s2 = tuple(IV)
    m2 = list(m1)
    m2[3] = m1[3] ^ DELTA
    for t in range(12):
        if t == 4:
            # zero alpha_4: T1_2 + T2_2 == T1_1 + T2_1 (a-next equal)
            want_a = (s1[3] + _t1(s1, m1[t], t))  # not used; compute directly below
            a1_next = (_t1(s1, m1[t], t) + _t2(s1)) & MASK
            base2 = (s2[7] + _S1(s2[4]) + _Ch(s2[4], s2[5], s2[6]) + K[t]) & MASK
            m2[t] = (a1_next - _t2(s2) - base2) & MASK
        elif t in (5, 6, 8):
            # zero eps_t: e-next equal
            e1_next = (s1[3] + _t1(s1, m1[t], t)) & MASK
            base2 = (s2[7] + _S1(s2[4]) + _Ch(s2[4], s2[5], s2[6]) + K[t]) & MASK
            m2[t] = (e1_next - s2[3] - base2) & MASK
        elif t == 7:
            # T1_2 == T1_1 (alpha_7 = 0 given T2 diff 0)
            t1_1 = _t1(s1, m1[t], t)
            base2 = (s2[7] + _S1(s2[4]) + _Ch(s2[4], s2[5], s2[6]) + K[t]) & MASK
            m2[t] = (t1_1 - base2) & MASK
        elif t == 11:
            m2[t] = (m1[t] - DELTA) & MASK
        s1 = _step(s1, m1[t], t)
        s2 = _step(s2, m2[t], t)
    if s1 == s2:
        return m2
    return None

def search(trials=100000, seed=3):
    rng = random.Random(seed)
    base = [P0, P1, 0, 0x0216fe03, 0x8c4880f8, 0x3717ed7a, 0xf542e837, 0x33365118,
            0xe7dc6357, 0xdb970dc0, 0x941e2623, 0xf5538f98, 0x1eca45c9, 0x7782997f, 0x1c0ffeae, 0x1ae0e5b5]
    for trial in range(trials):
        m1 = list(base)
        m1[2] = rng.getrandbits(32)
        m2 = try_steer(m1)
        if m2 is not None:
            print(f"found at trial {trial}")
            return m1, m2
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
    pathlib.Path("../ch03/act1_pair.json").write_text(
        __import__("json").dumps({"m1": m1.hex(), "m2": m2.hex(), "hash18": digest.hex()}, indent=2))
    print("m1:", m1.hex())
    print("m2:", m2.hex())
    print("hash18:", digest.hex())
