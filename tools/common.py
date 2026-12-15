"""Shared helpers for 25519.ai (ZAILGO / edward-04). Offline-first: verify everything locally before any SUBMIT."""
import base64, hashlib, hmac, pathlib, struct

L = 2**252 + 27742317777372353535851937790883648493  # Ed25519 group order
P_FIELD = 2**255 - 19  # Curve25519 prime field
HOST_FP = "SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"
HOST_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOQe8CYOm+0DqnMH4c2b2p+b+v0uVkvcP48N/rJS43OB"

def player_id(pub_path="id_ed25519_zailgo.pub"):
    pub = pathlib.Path(pub_path).read_text().strip()
    wire = base64.b64decode(pub.split()[1])
    return hashlib.sha256(wire).hexdigest()

def sign_step(chapter, cap_hex, nonce, round_num, digest, payload):
    """STEP mac for ch02/ch03/ch04. chapter like 'ch02'."""
    key = bytes.fromhex(cap_hex)
    msg = "\x00".join([f"endgame/{chapter}/step/v1", nonce, str(round_num), digest, payload]).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()

def init_digest(chapter, session, nonce, cap):
    return hashlib.sha256(f"endgame/{chapter}/init/v1\x00{session}\x00{nonce}\x00{cap}".encode()).hexdigest()

def ed_verify(pub_hex, sig_hex, msg_bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig_hex), msg_bytes)
        return True
    except InvalidSignature:
        return False

# --- Pure-python Ed25519 point math (for nonce-reuse check + Schnorr gate-2) ---
_d = (-121665 * pow(121666, -1, P_FIELD)) % P_FIELD
_I = pow(2, (P_FIELD - 1) // 4, P_FIELD)
By = (4 * pow(5, -1, P_FIELD)) % P_FIELD
Bx = (pow((By*By - 1) * pow(_d*By*By + 1, -1, P_FIELD) % P_FIELD, (P_FIELD + 3) // 8, P_FIELD))
if (Bx*Bx - (By*By - 1) * pow(_d*By*By + 1, -1, P_FIELD)) % P_FIELD != 0:
    Bx = Bx * _I % P_FIELD
# The standard Ed25519 basepoint has even x (encoded 58 66...66). The raw
# square root above lands on the odd root, i.e. -B, which is self-consistent
# in isolation but fails against real signatures. Pin the even root.
if Bx & 1:
    Bx = P_FIELD - Bx
B = (Bx % P_FIELD, By)
assert Bx % 2 == 0, "basepoint x must be even"

def _add(Pt, Qt):
    x1, y1 = Pt; x2, y2 = Qt
    t = _d * x1 * x2 * y1 * y2 % P_FIELD
    return ((x1*y2 + x2*y1) * pow(1 + t, -1, P_FIELD) % P_FIELD,
            (y1*y2 + x1*x2) * pow(1 - t, -1, P_FIELD) % P_FIELD)

def scalarmult(Pt, e):
    Q = (0, 1)
    while e:
        if e & 1: Q = _add(Q, Pt)
        Pt = _add(Pt, Pt); e >>= 1
    return Q

def encode_point(Pt):
    x, y = Pt
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))

assert encode_point(B).hex() == "58" + "66" * 31, "basepoint encoding mismatch"

def decode_point(bts):
    if len(bts) != 32:
        return None
    y = int.from_bytes(bts, "little") & ((1 << 255) - 1)
    if y >= P_FIELD:
        return None  # non-canonical y: not a valid compressed point
    sign = (bts[31] >> 7) & 1
    u = (y*y - 1) * pow(_d*y*y + 1, -1, P_FIELD) % P_FIELD
    x = pow(u, (P_FIELD + 3) // 8, P_FIELD)
    if (x*x - u) % P_FIELD != 0: x = x * _I % P_FIELD
    if (x*x - u) % P_FIELD != 0: return None
    if x == 0 and sign == 1: return None  # invalid encoding per RFC 8032
    if (x & 1) != sign: x = P_FIELD - x
    return (x, y)

def recover_scalar_nonce_reuse(R_bytes, A_bytes, M1, s1_bytes, M2, s2_bytes):
    k1 = int.from_bytes(hashlib.sha512(R_bytes + A_bytes + M1).digest(), "little") % L
    k2 = int.from_bytes(hashlib.sha512(R_bytes + A_bytes + M2).digest(), "little") % L
    s1 = int.from_bytes(s1_bytes, "little"); s2 = int.from_bytes(s2_bytes, "little")
    a = ((s1 - s2) * pow((k1 - k2) % L, -1, L)) % L
    assert encode_point(scalarmult(B, a)) == A_bytes, "a*B != A, do not submit"
    assert a < L
    return a.to_bytes(32, "little").hex()

def lagrange_at_zero(points, p=P_FIELD):
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = num * (-xj) % p; den = den * (xi - xj) % p
        total = (total + yi * num * pow(den, -1, p)) % p
    return total
