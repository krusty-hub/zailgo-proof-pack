"""Stratum III Relay solver: raw ML-KEM K-PKE decrypt oracle.

k=4, q=3329. Ciphertext 1408 bytes: u = 4 polys x 256 coeffs, 10 bits
each (320 bytes/poly, decompress floor((3329*raw+512)/1024)); v = 256
coeffs, 4 bits each (128 bytes, low nibble = even coeff, decompress
floor((3329*raw+8)/16)).

PROBE returns m=<64hex>: bit i = 1 iff centered w_i close to q/2
(thresholds 833/2496), w = v - <s,u> mod q.

Secret s ternary (1024 coeffs). Per poly j: u_j constant raw 300
(decompresses d=975), other polys 0.
  Probe A: v_raw=2 (v=416): bitA=1 iff s=-1.
  Probe B: v_raw=14 (v=2913): bitB=1 iff s=+1.
  (1,1) impossible: sanity check.
SUBMIT packs 2 bits/coeff (0->00, +1->01, -1->11), LSB-first,
256 bytes = 512 hex.

Offline verification before SUBMIT: load A_kem, t_kem from instance;
e = t - A*s mod 3329 centered; assert max|e| <= 3.
"""
import base64
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

BASE = pathlib.Path(__file__).resolve().parent.parent
CH04 = BASE / "ch04"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"
Q = 3329
K = 4
N = 256


def decompress_u(raw):
    return (Q * raw + 512) // 1024


def decompress_v(raw):
    return (Q * raw + 8) // 16


def pack_u_poly(coeffs_raw):
    """256 raw 10-bit values -> 320 bytes (little-endian bit packing)."""
    out = bytearray()
    acc = 0
    bits = 0
    for v in coeffs_raw:
        acc |= (v & 0x3FF) << bits
        bits += 10
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if bits:
        out.append(acc & 0xFF)
    assert len(out) == 320, len(out)
    return bytes(out)


def pack_v_poly(coeffs_raw):
    """256 raw 4-bit values -> 128 bytes, low nibble = even coeff."""
    out = bytearray()
    for i in range(0, 256, 2):
        out.append((coeffs_raw[i] & 0xF) | ((coeffs_raw[i + 1] & 0xF) << 4))
    assert len(out) == 128
    return bytes(out)


def make_probe_b64(poly_j, v_raw):
    """Probe ciphertext: u_poly_j = constant polynomial with raw coeff0
    300 (decompresses to 975), other u polys 0, v constant v_raw
    (all coeffs). Then <s,u>_i = 975 * s_i for poly j."""
    u = bytearray()
    for j in range(K):
        if j == poly_j:
            u += pack_u_poly([300] + [0] * (N - 1))
        else:
            u += pack_u_poly([0] * N)
    v = pack_v_poly([v_raw] * N)
    ct = bytes(u) + v
    assert len(ct) == 1408, len(ct)
    return base64.b64encode(ct).decode()


def m_bits(m_hex):
    """m hex -> list of 256 bits: coeff i = byte i//8, bit i%8
    (verified against relay-200.trace)."""
    data = bytes.fromhex(m_hex)
    return [(data[i // 8] >> (i % 8)) & 1 for i in range(N)]


def decode_and_pack_secret(bits_a, bits_b):
    """bits_a[j], bits_b[j]: lists of 256 bits from probes A/B.
    Returns (s list of 1024 ternary, packed_hex 512)."""
    s = []
    for j in range(K):
        for i in range(N):
            a = bits_a[j][i]
            b = bits_b[j][i]
            if a and b:
                raise GuardrailError(f"impossible (1,1) probe bits at poly {j} coeff {i}")
            if a:
                s.append(-1)
            elif b:
                s.append(1)
            else:
                s.append(0)
    packed = bytearray(256)
    for idx, val in enumerate(s):
        code = {0: 0b00, 1: 0b01, -1: 0b11}[val]
        packed[idx // 4] |= code << (2 * (idx % 4))
    return s, packed.hex()


def verify_secret_against_instance(s, A_kem, t_kem):
    """e = t - A*s mod q centered; return max|e|.
    A_kem: 4x4 polys (each 256 coeffs) in NTT or coefficient domain?
    ML-KEM A is in NTT domain; t = A*s + e computed via NTT multiplication.
    If instance gives A in coefficient domain, use negacyclic convolution.
    Caller determines domain from instance format; this helper does
    negacyclic convolution (x^256 + 1)."""
    max_e = 0
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            conv = negacyclic_mul(A_kem[i][j], s[j * N:(j + 1) * N])
            acc = [(a + b) % Q for a, b in zip(acc, conv)]
        for k in range(N):
            e = (t_kem[i][k] - acc[k]) % Q
            if e > Q // 2:
                e -= Q
            max_e = max(max_e, abs(e))
    return max_e


def negacyclic_mul(a, b):
    res = [0] * N
    for i in range(N):
        if a[i] == 0:
            continue
        for j in range(N):
            if b[j] == 0:
                continue
            k = i + j
            if k < N:
                res[k] = (res[k] + a[i] * b[j]) % Q
            else:
                res[k - N] = (res[k - N] - a[i] * b[j]) % Q
    return res


# ML-KEM NTT (FIPS 203) for instance verification if A is NTT-domain.
def _bitrev7(x):
    return int(format(x, "07b")[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]


def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        start = 0
        while start < 256:
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
            start += 2 * length
        length //= 2
    return f


def ntt_mul(a_hat, b_hat):
    """Pointwise NTT multiplication with base-case (FIPS 203 Algorithm 11)."""
    res = [0] * 256
    gammas = []
    # gamma_i = zeta^{2*bitrev7(i)+1}
    def bitrev7(x):
        return int(format(x, "07b")[::-1], 2)
    for i in range(128):
        gammas.append(pow(17, 2 * bitrev7(i) + 1, Q))
    for i in range(128):
        a0, a1 = a_hat[2 * i], a_hat[2 * i + 1]
        b0, b1 = b_hat[2 * i], b_hat[2 * i + 1]
        g = gammas[i]
        res[2 * i] = (a0 * b0 + a1 * b1 * g) % Q
        res[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return res


def intt(f_hat):
    f = list(f_hat)
    i = 127
    length = 2
    while length <= 128:
        start = 0
        while start < 256:
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
            start += 2 * length
        length *= 2
    inv128 = pow(128, -1, Q)
    return [(v * inv128) % Q for v in f]


def verify_secret_ntt(s, A_hat, t_hat):
    """t_hat = A_hat * NTT(s) + NTT(e): check e small via INTT."""
    s_hat = [ntt(s[j * N:(j + 1) * N]) for j in range(K)]
    max_e = 0
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            prod = ntt_mul(A_hat[i][j], s_hat[j])
            acc = [(a + b) % Q for a, b in zip(acc, prod)]
        e_hat = [(t_hat[i][k] - acc[k]) % Q for k in range(N)]
        e = intt(e_hat)
        for v in e:
            if v > Q // 2:
                v -= Q
            max_e = max(max_e, abs(v))
    return max_e
