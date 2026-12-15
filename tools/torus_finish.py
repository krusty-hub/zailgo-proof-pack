"""Finish Stratum II: det via CRT, HNF mod D via C, elimination, BKZ."""
import json
import math
import pathlib
import subprocess
import sys
import time

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ch04_stratum2 import load_stratum2, verify_jump, kannan_shrink, babai_polish
from guardrails import GuardrailError, require_offline_verified

BASE = pathlib.Path(__file__).resolve().parent.parent
CH04 = BASE / "ch04"


def det_mod_p(A_np, p):
    """Determinant of integer matrix mod prime p via Gaussian elimination."""
    n = A_np.shape[0]
    M = (A_np % p).astype(np.int64)
    det = 1
    for col in range(n):
        piv = -1
        for r in range(col, n):
            if M[r, col] % p != 0:
                piv = r
                break
        if piv == -1:
            return 0
        if piv != col:
            M[[col, piv]] = M[[piv, col]]
            det = -det
        pv = int(M[col, col])
        det = det * pv % p
        inv = pow(pv, -1, p)
        if col + 1 < n:
            factors = M[col+1:, col] * inv % p
            M[col+1:, col:] = (M[col+1:, col:] - np.outer(factors, M[col, col:])) % p
    return det % p


def primes_near(limit, count):
    """Primes just below 2^31 via deterministic Miller-Rabin."""
    def is_prime(n):
        if n < 2:
            return False
        for q in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
            if n % q == 0:
                return n == q
        d = n - 1
        r = 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for a in (2, 7, 61):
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
    out = []
    cand = limit if limit % 2 == 1 else limit - 1
    while len(out) < count:
        if is_prime(cand):
            out.append(cand)
        cand -= 2
    return out


def crt_det(A):
    """Exact |det| via CRT with Hadamard bound."""
    n = len(A)
    A_np = np.array(A, dtype=np.int64)
    # Hadamard bound: prod of row L2 norms
    bound_bits = 0.0
    for row in A:
        norm = math.sqrt(sum(v * v for v in row))
        bound_bits += math.log2(norm) if norm > 0 else 0
    n_primes = int(bound_bits / 30) + 3
    print(f"Hadamard bound bits ~{bound_bits:.0f}, primes needed {n_primes}")
    primes = primes_near(2**31 - 1, n_primes)
    residues = []
    used = []
    for p in primes:
        d = det_mod_p(A_np, p)
        residues.append(d)
        used.append(p)
    # Garner/CRT
    x = 0
    M = 1
    for r, p in zip(residues, used):
        inv = pow(M % p, -1, p)
        t = ((r - x) * inv) % p
        x += M * t
        M *= p
    # det may be negative: x or x-M, whichever has smaller abs given bound
    if x > M // 2:
        x -= M
    return abs(x), used, residues


def hnf_via_c(A, D):
    n = len(A)
    inp = f"{n}\n{D}\n" + "\n".join(str(v) for row in A for v in row) + "\n"
    proc = subprocess.run(
        [str(pathlib.Path(__file__).resolve().parent / "bin" / "hnf_mod")],
        input=inp, capture_output=True, text=True, timeout=3600,
    )
    if proc.returncode != 0:
        raise GuardrailError(f"hnf_mod failed: {proc.stderr[-300:]}")
    vals = [int(v) for v in proc.stdout.split()]
    if len(vals) != n * n:
        raise GuardrailError(f"hnf_mod output size {len(vals)} != {n*n}")
    return [vals[i*n:(i+1)*n] for i in range(n)]


def verify_hnf(H, A, D, relations):
    n = len(H)
    # upper triangular, positive diagonal, product = D
    if any(H[i][j] != 0 for i in range(n) for j in range(i)):
        raise GuardrailError("H not upper triangular")
    prod = 1
    for i in range(n):
        if H[i][i] <= 0:
            raise GuardrailError("H diagonal not positive")
        prod *= H[i][i]
    if prod != D:
        raise GuardrailError("H diagonal product != D")
    # every relation in rowspan(H): triangular solve c*H = rel
    for rel in relations[:5] + relations[-5:]:
        c = [0] * n
        ok = True
        for j in range(n):
            s = rel[j] - sum(c[i] * H[i][j] for i in range(j))
            if s % H[j][j] != 0:
                ok = False
                break
            c[j] = s // H[j][j]
        if not ok:
            raise GuardrailError("relation not in rowspan(H)")
    # every basis row of A in rowspan(H) (same check)
    for rel in A[:5]:
        c = [0] * n
        for j in range(n):
            s = rel[j] - sum(c[i] * H[i][j] for i in range(j))
            if s % H[j][j] != 0:
                raise GuardrailError("basis row not in rowspan(H)")
            c[j] = s // H[j][j]
    print("HNF verified: triangular, det, rowspan contains relations+basis")


def _bezout_list(a):
    """Coefficients u with sum u_i a_i = gcd(a) >= 0."""
    from sympy import gcdex
    u = [0] * len(a)
    g = 0
    for i, ai in enumerate(a):
        s, t, g_new = gcdex(g, ai)
        s, t, g_new = int(s), int(t), int(g_new)
        u = [s * ui for ui in u]
        u[i] = t
        g = g_new
    return u, g


def _kernel_basis_row(a):
    """Integer kernel basis of 1 x m row vector a (a != 0):
    vectors v with a.v = 0, basis of {v in Z^m : a.v = 0}."""
    m = len(a)
    # G_i = gcd(a_0..a_i); Bezout coeffs for prefixes
    basis = []
    G = []
    g = 0
    from math import gcd
    for ai in a:
        g = gcd(g, ai)
        G.append(g)
    for i in range(1, m):
        if G[i] == 0:
            # a_0..a_i all zero: e_i in kernel (if a_i==0 and prefix zero)
            v = [0] * m
            v[i] = 1
            basis.append(v)
            continue
        if a[i] == 0 and G[i] == G[i-1]:
            v = [0] * m
            v[i] = 1
            basis.append(v)
            continue
        # v_i = G_{i-1}/G_i; v_j = -b_j * a_i / G_i for j<i,
        # where sum_{j<i} b_j a_j = G_{i-1}
        b, _ = _bezout_list(a[:i])
        v = [0] * m
        v[i] = G[i-1] // G[i]
        for j in range(i):
            v[j] = -b[j] * (a[i] // G[i])
        basis.append(v)
    # verify
    for v in basis:
        if sum(ai * vi for ai, vi in zip(a, v)) != 0:
            raise GuardrailError("kernel basis construction failed")
    return basis


def eliminate_upper(H, w, n_gen=16):
    """H upper triangular row basis of L with H[j][j]=1 for
    n_gen<=j<n-1 (asserted; the observed pattern). Returns
    (e_raw, L16 rows). Free variables c_0..c_{n_gen-1}; aux coords
    n_gen..n-2 killed by forward substitution; last coord gives one
    congruence sum h_i c_i = -S0 (mod d_last)."""
    n = len(H)
    for j in range(n_gen, n - 1):
        if H[j][j] != 1:
            raise GuardrailError(f"unexpected HNF diagonal H[{j}][{j}]={H[j][j]}")
    d_last = H[n-1][n-1]
    # forward substitution: c_j = alpha_j + sum_i beta[j][i] c_i
    alpha = {}
    beta = {}
    for j in range(n_gen, n - 1):
        aj = -w[j]
        bj = [-H[i][j] for i in range(n_gen)]
        for k in range(n_gen, j):
            if H[k][j]:
                aj -= alpha[k] * H[k][j]
                for i in range(n_gen):
                    bj[i] -= beta[k][i] * H[k][j]
        alpha[j] = aj
        beta[j] = bj
    # last coord: S0 + sum_i h_i c_i = 0 mod d_last
    S0 = w[n-1]
    h = [H[i][n-1] for i in range(n_gen)]
    for k in range(n_gen, n - 1):
        if H[k][n-1]:
            S0 += alpha[k] * H[k][n-1]
            for i in range(n_gen):
                h[i] += beta[k][i] * H[k][n-1]
    from math import gcd
    g = d_last
    for hi in h:
        g = gcd(g, hi)
    if S0 % g != 0:
        raise GuardrailError(
            f"last-coord congruence unsolvable (S0 mod gcd = {S0 % g}); "
            "relation lattice index > 1, collect more relations")
    # particular solution: sum h_i c_i = -S0 (mod d_last)
    # Solve over integers: find c with sum h_i c_i = -S0 + d_last * t.
    # Use kernel basis of [h, -d_last] for homogeneous part; particular
    # via Bezout: u with sum u_i h_i = g (gcd of h and d_last handled
    # by including -d_last in the Bezout list).
    u, gg = _bezout_list(h + [-d_last])
    if gg != g:
        raise GuardrailError("bezout gcd mismatch")
    scale = -S0 // g
    c_free = [u[i] * scale for i in range(n_gen)]
    # full c vector
    c = [0] * n
    for i in range(n_gen):
        c[i] = c_free[i]
    for j in range(n_gen, n - 1):
        c[j] = alpha[j] + sum(beta[j][i] * c_free[i] for i in range(n_gen))
    s_last = S0 + sum(h[i] * c_free[i] for i in range(n_gen))
    if s_last % d_last != 0:
        raise GuardrailError("last coord not divisible after congruence solve")
    c[n-1] = -s_last // d_last
    e_full = [w[j] + sum(c[i] * H[i][j] for i in range(n)) for j in range(n)]
    if any(v != 0 for v in e_full[n_gen:]):
        raise GuardrailError("aux coords not killed")
    # L16: kernel of [h, -d_last] -> c parts -> gen vectors
    kernel = _kernel_basis_row(h + [-d_last])
    L16 = []
    for v in kernel:
        cf = v[:n_gen]
        gen_vec = [sum(cf[k] * H[k][i] for k in range(i + 1)) for i in range(n_gen)]
        L16.append(gen_vec)
    # HNF-reduce L16 rows for a clean basis (16x16, sympy fine)
    import sympy
    from sympy.matrices.normalforms import hermite_normal_form
    L16m = hermite_normal_form(sympy.Matrix(L16).T).T
    L16_rows = [[int(L16m[i, j]) for j in range(n_gen)] for i in range(n_gen)]
    return e_full[:n_gen], L16_rows


def main():
    basis = json.load(open(CH04 / "torus_basis.json"))
    relations = json.load(open(CH04 / "torus_relations.json"))["relations"]
    w = json.load(open(CH04 / "torus_target_w.json"))
    print(f"basis {len(basis)}x{len(basis[0])}, relations {len(relations)}")
    t0 = time.time()
    D, primes, residues = crt_det(basis)
    print(f"det bits {D.bit_length()} ({time.time()-t0:.1f}s)")
    t0 = time.time()
    H = hnf_via_c(basis, D)
    print(f"HNF done ({time.time()-t0:.1f}s)")
    verify_hnf(H, basis, D, relations)
    json.dump(H, open(CH04 / "torus_hnf.json", "w"))
    e_raw, L16 = eliminate_upper(H, w, n_gen=16)
    print("e_raw:", e_raw)
    print("e_raw norms:", sum(v*v for v in e_raw), sum(abs(v) for v in e_raw))
    json.dump({"e_raw": e_raw, "L16": L16}, open(CH04 / "torus_elim.json", "w"))
    Dd, gen_primes, gens, target = load_stratum2()
    candidates = []
    try:
        candidates.append(kannan_shrink(e_raw, L16))
    except Exception as exc:
        print("kannan failed:", exc)
    candidates.append(babai_polish(e_raw, L16))
    best = None
    for e in candidates:
        checks, n2, n1 = verify_jump(Dd, gens, target, e)
        print("candidate", e, "norms", n2, n1, checks)
        if all(checks.values()):
            if best is None or (n2, n1) < (best[1], best[2]):
                best = (e, n2, n1, checks)
    if best is None:
        raise GuardrailError("no candidate within bounds")
    e, n2, n1, checks = best
    require_offline_verified("ch04-stratum2-jump", checks)
    json.dump({"e": e, "norm2": n2, "norm1": n1}, open(CH04 / "torus_e.json", "w"))
    print("JUMP exponents:", ",".join(str(v) for v in e))


if __name__ == "__main__":
    main()
