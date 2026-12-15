"""Truncated SHA-256 (18 rounds) for ZAILGO Chapter 03 Act 1 (Hash).

Hand-rolled compression function with a round-count parameter, message
schedule access, and state diffing, so the t=3 local-collision pattern
from the primer can be constructed and proven offline: two distinct
64-byte blocks with fixed prefixes whose 18-round hashes collide, with
W[9] and W[10] difference-free so rounds 12-17 stay identical.

The live IV and fixed prefix words come from anchor.sig under the ch03
root.pub; the standard IV below is only the default for testing. At 64
rounds this implementation must reproduce hashlib.sha256 exactly, which
the synthetic test asserts.
"""

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
MASK = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def message_schedule(block):
    if len(block) != 64:
        raise ValueError("block must be 64 bytes")
    w = [int.from_bytes(block[i * 4 : i * 4 + 4], "big") for i in range(16)]
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & MASK)
    return w


def compress(block, rounds=18, iv=None, trace=False):
    """Run `rounds` SHA-256 rounds over one 64-byte block.

    Returns the 8-word state after feed-forward (state + iv), matching
    the standard compression output at 64 rounds. With trace=True also
    returns per-round (a..h) states before feed-forward.
    """
    state = list(iv or IV)
    w = message_schedule(block)
    states = []
    a, b, c, d, e, f, g, h = state
    for t in range(rounds):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        temp1 = (h + s1 + ch + K[t] + w[t]) & MASK
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + temp1) & MASK, c, b, a, (temp1 + temp2) & MASK
        states.append((a, b, c, d, e, f, g, h))
    out = [(x + y) & MASK for x, y in zip((a, b, c, d, e, f, g, h), state)]
    if trace:
        return out, states, w
    return out


def hash18(block, iv=None):
    return b"".join(word.to_bytes(4, "big") for word in compress(block, rounds=18, iv=iv))


def state_diff(block_a, block_b, rounds=18, iv=None):
    """Per-round XOR differences of the working state (collision tooling)."""
    _, states_a, w_a = compress(block_a, rounds=rounds, iv=iv, trace=True)
    _, states_b, w_b = compress(block_b, rounds=rounds, iv=iv, trace=True)
    diffs = []
    for t, (sa, sb) in enumerate(zip(states_a, states_b)):
        diffs.append(
            {
                "round": t,
                "w_diff": w_a[t] ^ w_b[t],
                "state_diff": tuple(x ^ y for x, y in zip(sa, sb)),
            }
        )
    return diffs


def verify_collision(block_a, block_b, prefix_a, prefix_b, iv=None):
    """Offline gate for Act 1 SUBMIT: distinct blocks, fixed prefixes, equal 18-round hash."""
    if block_a == block_b:
        raise ValueError("blocks must differ")
    if not block_a.startswith(prefix_a) or not block_b.startswith(prefix_b):
        raise ValueError("blocks do not carry the fixed prefixes")
    ha, hb = hash18(block_a, iv), hash18(block_b, iv)
    if ha != hb:
        raise ValueError("18-round hashes differ; not a collision")
    return ha
