"""GF(2^k) carryless arithmetic for ZAILGO Chapter 03 Act 4 (Tower).

Standard polynomial basis, bit k = (val >> k) & 1. The legacy trace on
the server uses reflected bit order and is a trap; this module never
reflects. Moduli from the primer: GF(2^128) x^128+x^7+x^2+x+1 and
GF(2^162) x^162+x^27+1. Confirm against the live anchor before use.
"""

GF128_MOD = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1
GF162_MOD = (1 << 162) | (1 << 27) | 1


def gf_mul(a, b, mod):
    """Carryless multiply then reduce modulo the given polynomial."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
    degree = mod.bit_length() - 1
    while result.bit_length() - 1 >= degree:
        result ^= mod << (result.bit_length() - 1 - degree)
    return result


def gf_pow(a, exponent, mod):
    result = 1
    base = a
    while exponent:
        if exponent & 1:
            result = gf_mul(result, base, mod)
        base = gf_mul(base, base, mod)
        exponent >>= 1
    return result


def gf128_mul(a, b):
    return gf_mul(a, b, GF128_MOD)


def gf162_mul(a, b):
    return gf_mul(a, b, GF162_MOD)


def ghash(alphas, witnesses):
    """y = XOR of alpha_i * w_i in GF(2^128) (Tower COMMIT value)."""
    if len(alphas) != len(witnesses):
        raise ValueError("alpha/witness length mismatch")
    acc = 0
    for alpha, w in zip(alphas, witnesses):
        acc ^= gf128_mul(alpha, w)
    return acc


def lift_to_gf162(w, basis_vectors):
    """Lift a 128-bit witness into GF(2^162): XOR basis[i] for each set bit.

    basis_vectors are the 128 SHAKE-derived 162-bit vectors from the live
    anchor seed; bit i of w selects basis_vectors[i] (standard basis).
    """
    if len(basis_vectors) != 128:
        raise ValueError("need exactly 128 basis vectors")
    acc = 0
    for i in range(128):
        if (w >> i) & 1:
            acc ^= basis_vectors[i]
    return acc
