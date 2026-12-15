"""Offline self-tests: proves the Chapter 1 math works before touching the server."""
import hashlib, secrets, sys
sys.path.insert(0, ".")
from common import *

# 1) Nonce-reuse recovery on a synthetic key
a = secrets.randbelow(L - 1) + 1
A = encode_point(scalarmult(B, a))
r = secrets.randbelow(L - 1) + 1
R = encode_point(scalarmult(B, r))
def sign(M):
    k = int.from_bytes(hashlib.sha512(R + A + M).digest(), "little") % L
    s = (r + k * a) % L
    return s.to_bytes(32, "little")
rec = recover_scalar_nonce_reuse(R, A, b"msg-one", sign(b"msg-one"), b"msg-two", sign(b"msg-two"))
assert int.from_bytes(bytes.fromhex(rec), "little") == a
print("PASS nonce-reuse scalar recovery + a*B check")

# 2) Shamir finale interpolation (degree-5, 6 points)
coeffs = [secrets.randbelow(P_FIELD) for _ in range(6)]
pts = [(x, sum(c * pow(x, i, P_FIELD) for i, c in enumerate(coeffs)) % P_FIELD) for x in range(1, 7)]
assert lagrange_at_zero(pts) == coeffs[0]
print("PASS Shamir P(0) interpolation")

# 3) STEP mac is deterministic and chapter-bound
m1 = sign_step("ch02", "ab"*32, "nonce", 0, "digest", "QUERY 1,2,3,4")
assert m1 == sign_step("ch02", "ab"*32, "nonce", 0, "digest", "QUERY 1,2,3,4")
assert m1 != sign_step("ch03", "ab"*32, "nonce", 0, "digest", "QUERY 1,2,3,4")
print("PASS STEP mac helper")

# 4) Point encode/decode roundtrip
assert decode_point(encode_point(scalarmult(B, 12345))) == scalarmult(B, 12345)
print("PASS Ed25519 point codec")
print("ALL SELF-TESTS PASS")
