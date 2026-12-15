"""Wesolowski VDF helper for ZAILGO Chapter 03 Finale and Chapter 04 Strata.

y = g^(2^T) mod N over a 2048-bit unknown-order modulus, canonicalized to
min(y, N-y). Proof pi = g^floor(2^T / ell) mod N for a 128-bit prime ell;
verification checks pi^ell * g^(2^T mod ell) mod N in (y, N-y).

The exact HashToPrime128 seed/domain comes from the live signed params
(vdf-ufo.pub under root.pub); hash_to_prime128 here implements the
standard construction (expand seed with SHA-256 counters, force a
128-bit odd candidate with the top bit set, Miller-Rabin with the first
12 primes, step by 2). Confirm the seed format against the live man page
before submitting a proof.

Uses gmpy2 when available for the squaring loop, pure Python otherwise.
"""
import hashlib

try:
    import gmpy2

    _HAS_GMPY2 = True
except ImportError:
    gmpy2 = None
    _HAS_GMPY2 = False

_FIRST_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


def _is_probable_prime(n):
    if n < 2:
        return False
    for p in _FIRST_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in _FIRST_PRIMES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def hash_to_prime128(seed_bytes):
    """Deterministic 128-bit prime from a seed (confirm seed format live)."""
    counter = 0
    while True:
        material = hashlib.sha256(seed_bytes + counter.to_bytes(4, "big")).digest()
        candidate = int.from_bytes(material[:16], "big")
        candidate |= (1 << 127) | 1  # 128-bit, odd
        while candidate < (1 << 128):
            if _is_probable_prime(candidate):
                return candidate
            candidate += 2
        counter += 1


def vdf_eval(g, T, N):
    """y = g^(2^T) mod N by repeated squaring; returns canonical y."""
    if _HAS_GMPY2:
        y = gmpy2.mpz(g) % N
        n = gmpy2.mpz(N)
        for _ in range(T):
            y = (y * y) % n
        y = int(y)
    else:
        y = g % N
        for _ in range(T):
            y = (y * y) % N
    return min(y, N - y)


def vdf_prove(g, T, N, ell):
    """pi = g^floor(2^T / ell) mod N."""
    q = (1 << T) // ell
    return pow(g % N, q, N)


def vdf_verify(g, T, N, ell, y, pi):
    lhs = pow(pi, ell, N) * pow(g % N, (1 << T) % ell, N) % N
    return lhs == y % N or lhs == (N - y) % N


def vdf_solve(g, T, N, ell):
    """Evaluate, prove, and self-verify. Raises if verification fails."""
    y = vdf_eval(g, T, N)
    pi = vdf_prove(g, T, N, ell)
    if not vdf_verify(g, T, N, ell, y, pi):
        raise RuntimeError("VDF proof failed self-verification; do not submit")
    return y, pi
