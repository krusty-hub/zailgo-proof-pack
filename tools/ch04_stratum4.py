"""Stratum IV Core solver: 96D cut-and-project phason traversal.

q = 1048583. H1 is 48x96 mod q (unknown, recovered via OBSERVE).
P is 24x96 int8 with P P^T = d_q I24, d_q = 9792.
Hop t: given syndrome y (48 values mod q) and hint inner products c
(12 values, <h_i, delta>), find delta in Z^96 with:
  H1 delta = y (mod q)
  ||delta||2 < r_outer
  ||P delta|| / sqrt(d_q) < r_inner   (single hop)
  ||P_acc + P delta|| / sqrt(d_q) < r_inner  (cumulative)
  (hint equations <h_i, delta> = c_i if enforced; verify live)

Recovery: OBSERVE returns rows_b64 (8x96 int32) from homogeneous
lattice {v : H1 v = 0 mod q}. RREF mod q on swapped rows
[r[48:] + r[:48]] (64 rows, rank 48) gives A^T with H1 = [I48 | -A].
Basis B96 rows: q*e_j (j<48) and [A^T_i | e_i] (i<48), so
delta = z0 - v with z0 = [y, 0_48], v in B96 lattice.

Weighted embedding: basis [[100*B96 | 1000*(B96 P^T)]] (96x120),
BKZ-30 pre-reduced once. Per hop: target [100*z0 | 1000*(P z0 + P_acc)],
Babai nearest plane + polishing; delta = z0 - v; P_acc += P delta.
Hint equations: incorporate as extra weighted coordinates if enforced:
append 1000*<h_i, .> rows? Hints are weight-2 sparse: <h_i, delta> = c_i
is one linear equation per hint over Z (not mod q): enforce by
embedding: target includes 1000*c_i in hint coordinates of basis
[[100*B96 | 1000*B96 P^T | 1000*B96 H_hints^T]] and target
[100*z0 | 1000*(P z0 + P_acc) | 1000*(H_hints z0 - c)]... sign care:
want H_hints delta = c: delta = z0 - v: H_hints v = H_hints z0 - c.
Weighted target coordinate: 1000*(H_hints z0 - c) with basis rows
1000*(H_hints B96^T)... basis row i: [100*B96_i | 1000*(P B96_i) |
1000*(H_hints B96_i)]: v = sum coeff * basis: hint coord of v =
1000 * H_hints v_actual. Target hint coord = 1000*(H_hints z0 - c).
Babai minimizes weighted distance: hint mismatch penalized heavily.
Verify all constraints exactly offline before each HOP.
"""
import base64
import hashlib
import json
import pathlib
import struct
import sys

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

BASE = pathlib.Path(__file__).resolve().parent.parent
CH04 = BASE / "ch04"

_STRATEGIES = None


def bkz_param(block_size):
    """BKZ.Param with fplll default strategies loaded from workspace
    (the venv's DEFAULT_STRATEGY path points at an ephemeral location)."""
    global _STRATEGIES
    from fpylll import BKZ
    from fpylll.fplll.bkz_param import load_strategies_json
    if _STRATEGIES is None:
        _STRATEGIES = load_strategies_json(str(pathlib.Path(__file__).resolve().parent / "fplll_strategies.json"))
    return BKZ.Param(block_size=block_size, strategies=_STRATEGIES)
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"
Q = 1048583


def load_hints():
    """Load hints_1..3.bin (12 vectors, indices 1..12). Verify player."""
    hints = {}
    for stratum in (1, 2, 3):
        path = CH04 / f"srv__ch04__stratum{stratum}__hints_{stratum}.bin"
        d = json.loads(path.read_text())
        if d["player_id"] != PLAYER_ID:
            raise GuardrailError(f"hints_{stratum} player mismatch")
        for idx, vec in zip(d["indices"], d["vectors"]):
            if len(vec) != 96:
                raise GuardrailError("hint vector length != 96")
            hints[idx] = vec
    if sorted(hints.keys()) != list(range(1, 13)):
        raise GuardrailError(f"hint indices incomplete: {sorted(hints.keys())}")
    return [hints[i] for i in range(1, 13)]


def rref_mod(rows, q):
    """RREF over GF(q) of list of row lists. Returns (rref_rows, pivots)."""
    M = [[v % q for v in row] for row in rows]
    nrows = len(M)
    ncols = len(M[0])
    pivots = []
    r = 0
    for c in range(ncols):
        piv = -1
        for i in range(r, nrows):
            if M[i][c] % q != 0:
                piv = i
                break
        if piv == -1:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], -1, q)
        M[r] = [(v * inv) % q for v in M[r]]
        for i in range(nrows):
            if i != r and M[i][c] != 0:
                f = M[i][c]
                M[i] = [(a - f * b) % q for a, b in zip(M[i], M[r])]
        pivots.append(c)
        r += 1
        if r == nrows:
            break
    return M, pivots


def recover_H1(observe_rows):
    """observe_rows: list of 96-int rows spanning ker(H1) mod q.
    Returns A (48x48 mod q) with H1 = [I48 | -A], verified: every
    observe row v satisfies H1 v = 0 mod q.
    Method: RREF of observe matrix (rows = kernel vectors): pivot
    columns P, free columns F. Kernel basis vectors from RREF give
    relations; H1 rows = left nullspace: compute nullspace of the
    transpose system via RREF on observe matrix augmented: H1 basis =
    vectors h with h.v = 0 for all v: solve via RREF of observe_rows
    matrix M (64x96): nullspace of M (right nullspace) is 48-dim =
    row space of H1 transposed... M v = 0 for v in ker(M): ker(M) is
    48-dim: H1 rows span ker(M)?? No: observe rows span ker(H1):
    rowspace(M) = ker(H1) (48-dim in F^96). H1 row space = orthogonal
    complement of ker(H1) under standard dot product? H1 v = 0 means
    each H1 row is orthogonal to every v in ker(H1): H1 rows span
    ker(H1)^perp = rowspace(M)^perp = left nullspace of M^T... Compute
    directly: RREF of M gives pivot/free structure of ker(H1): kernel
    vectors v: v[pivot_i] = -sum_{f in F} R[i][f] v[f]. H1 = [I|-A]
    form: choose pivot set = first 48 coords if RREF pivots are
    0..47 after column permutation... General: compute H1 basis as
    nullspace of M^T (96x64): vectors h (96) with M h = 0: hmm M h=0
    means h orthogonal to all observe rows: h in ker(H1)^perp: span of
    such h = row space of H1 (48-dim). Compute basis via RREF of M:
    RREF(M) rows R_i (i<48): relations among coordinates: for each
    free col f: kernel vector has v[f]=1, v[pivot_i] = -R[i][f].
    H1 rows: for each pivot i: h_i = e_{pivot_i} + sum_f R[i][f] e_f
    satisfies h_i . v = v[pivot_i] + sum_f R[i][f] v[f] = 0 for v in
    ker. So H1 basis rows h_i as above (48 rows). Then convert to
    [I|-A]: partition h_i into left (cols 0..47) and right (48..95):
    H1 = [HL | HR]: A = -HL^{-1} HR."""
    R, pivots = rref_mod(observe_rows, Q)
    if len(pivots) != 48:
        raise GuardrailError(f"observe rank {len(pivots)} != 48; need more OBSERVE rows")
    pivot_set = set(pivots)
    free = [c for c in range(96) if c not in pivot_set]
    # H1 rows span ker(M) (right nullspace): basis per free column f0:
    # h[f0]=1, h[pivot_i] = -R[i][f0], other free coords 0.
    H1 = []
    for f0 in free:
        h = [0] * 96
        h[f0] = 1
        for i, pc in enumerate(pivots):
            h[pc] = (-R[i][f0]) % Q
        H1.append(h)
    HL = [row[:48] for row in H1]
    HR = [row[48:] for row in H1]
    HLinv = invert_mod(HL, Q)
    # A = -HL^{-1} HR
    A = [[(-sum(HLinv[i][k] * HR[k][j] for k in range(48))) % Q for j in range(48)] for i in range(48)]
    for v in observe_rows:
        lhs = [v[i] % Q for i in range(48)]
        rhs = [sum(A[i][j] * v[48 + j] for j in range(48)) % Q for i in range(48)]
        if lhs != rhs:
            raise GuardrailError("H1 recovery verification failed on observe row")
    return A


def invert_mod(M, q):
    n = len(M)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]
    R, pivots = rref_mod(aug, q)
    if pivots != list(range(n)):
        raise GuardrailError("matrix not invertible mod q")
    return [row[n:] for row in R]


def build_B96(A):
    """Basis rows of {v in Z^96 : H1 v = 0 mod q}, H1=[I|-A].
    Rows: q*e_j (j<48); [A^T_i | e_i] where A^T_i = column i of A."""
    B = []
    for j in range(48):
        row = [0] * 96
        row[j] = Q
        B.append(row)
    for i in range(48):
        row = [A[j][i] for j in range(48)] + [1 if k == i else 0 for k in range(48)]
        B.append(row)
    return B


def build_weighted_basis(B96, P, hints, w_amb=200, w_phason=1000, w_hint=1000):
    """Rows: [w_amb*B | w_phason*(B P^T) | w_hint*(B H^T)] (96 x (96+24+12))."""
    B = np.array(B96, dtype=object)
    Pm = np.array(P, dtype=object)
    Hm = np.array(hints, dtype=object)
    phason = B @ Pm.T
    hintc = B @ Hm.T
    rows = []
    for i in range(96):
        row = [int(w_amb * B[i, j]) for j in range(96)]
        row += [int(w_phason * phason[i, j]) for j in range(24)]
        row += [int(w_hint * hintc[i, j]) for j in range(12)]
        rows.append(row)
    return rows


def bkz_reduce(rows, block_size=30):
    from fpylll import IntegerMatrix, BKZ, LLL
    n = len(rows)
    m = len(rows[0])
    M = IntegerMatrix(n, m)
    for i in range(n):
        for j in range(m):
            M[i, j] = int(rows[i][j])
    LLL.reduction(M)
    BKZ.reduction(M, bkz_param(block_size))
    return [[M[i, j] for j in range(m)] for i in range(n)]


def babai(basis_rows, target):
    """Babai nearest plane with exact rational Gram-Schmidt.
    Safe for huge target entries (particular solutions can be large)."""
    from fractions import Fraction
    B = [[Fraction(v) for v in row] for row in basis_rows]
    n = len(B)
    dim = len(target)
    G = []
    Gnorm = []
    for i in range(n):
        v = B[i][:]
        for u, un in zip(G, Gnorm):
            if un == 0:
                continue
            mu = sum(v[k] * u[k] for k in range(dim)) / un
            if mu:
                v = [v[k] - mu * u[k] for k in range(dim)]
        G.append(v)
        Gnorm.append(sum(t * t for t in v))
    coeffs = [0] * n
    resid = [Fraction(v) for v in target]
    for i in range(n - 1, -1, -1):
        if Gnorm[i] == 0:
            continue
        mu = sum(resid[k] * G[i][k] for k in range(dim)) / Gnorm[i]
        c = int(mu + Fraction(1, 2)) if mu >= 0 else -int(-mu + Fraction(1, 2))
        coeffs[i] = c
        if c:
            resid = [resid[k] - c * B[i][k] for k in range(dim)]
    return coeffs


def hint_sublattice(B96, hints):
    """Returns (B_core, solve_particular).
    B_core: 84 basis vectors of {v in B96 lattice : H_hints v = 0}.
    solve_particular(rhs): x coeffs (len 96) with Hb x = rhs, where
    Hb = H_hints @ B96^T (12x96); v_p = sum x_j B96_j has
    H_hints v_p = rhs. Via column HNF of Hb with transform U:
    Hb @ U = [H | 0], H 12x12 upper triangular."""
    from sympy import gcdex
    B = np.array(B96, dtype=object)
    Hm = np.array(hints, dtype=object)
    Hb = [[int(v) for v in row] for row in (Hm @ B.T)]
    # Row HNF with transform on Hb.T (96x12): U_r @ Hb.T = [H; 0],
    # H 12x12 upper triangular. Kernel of Hb = rows 12..95 of U_r.
    M = [[Hb[j][i] for j in range(12)] for i in range(96)]  # Hb.T
    U = [[1 if i == j else 0 for j in range(96)] for i in range(96)]

    def row_transform(r1, r2, u, v, s, t):
        for k in range(12):
            cj = u * M[r1][k] + v * M[r2][k]
            ck = s * M[r1][k] + t * M[r2][k]
            M[r1][k], M[r2][k] = cj, ck
        for k in range(96):
            cj = u * U[r1][k] + v * U[r2][k]
            ck = s * U[r1][k] + t * U[r2][k]
            U[r1][k], U[r2][k] = cj, ck

    for j in range(12):
        for r in range(j + 1, 96):
            if M[r][j] == 0:
                continue
            u, v, g = gcdex(M[j][j], M[r][j])
            u, v, g = int(u), int(v), int(g)
            s = -M[r][j] // g
            t = M[j][j] // g
            row_transform(j, r, u, v, s, t)
        if M[j][j] < 0:
            row_transform(j, j, -1, 0, 0, 1)
        for i in range(j):
            if M[i][j] != 0:
                q = M[i][j] // M[j][j]
                if q:
                    row_transform(i, j, 1, -q, 0, 1)
    H = [row[:] for row in M[:12]]
    if any(M[r][k] != 0 for r in range(12, 96) for k in range(12)):
        raise GuardrailError("hint HNF failed to zero tail rows")
    if any(H[i][j] != 0 for i in range(12) for j in range(i)):
        raise GuardrailError("hint HNF block not upper triangular")
    # kernel basis: rows 12..95 of U (coeff vectors x with Hb x = 0)
    B_core = []
    for kk in range(12, 96):
        coeffs = U[kk][:]
        vec = [sum(coeffs[j] * B96[j][t] for j in range(96)) for t in range(96)]
        B_core.append(vec)
    # verify kernel
    for vec in B_core:
        hv = [sum(hints[r][t] * vec[t] for t in range(96)) for r in range(12)]
        if any(v != 0 for v in hv):
            raise GuardrailError("core basis vector violates hint kernel")

    def solve_particular(rhs):
        # Hb x = rhs: U @ Hb.T = [H;0] => Hb.T = U^{-1} [H;0]:
        # x = U^T y with H y = rhs (y = xp padded with zeros)
        xp = [0] * 12
        for j in range(11, -1, -1):
            s = rhs[j] - sum(H[j][k] * xp[k] for k in range(j + 1, 12))
            if s % H[j][j] != 0:
                raise GuardrailError("hint particular solution not integral")
            xp[j] = s // H[j][j]
        x = [sum(U[k][i] * xp[k] for k in range(12)) for i in range(96)]
        # verify
        chk = [sum(Hb[r][j] * x[j] for j in range(96)) for r in range(12)]
        if chk != list(rhs):
            raise GuardrailError("hint particular solution verification failed")
        return x

    return B_core, solve_particular


def solve_hop(basis_rows, B96, P, hints, y, c_hints, P_acc,
              r_outer, r_inner, d_q, enforce_hints=True, A=None, core=None):
    """Returns delta (96 ints) satisfying all hop constraints, verified.
    core: (B_core, solve_particular, reduced_core_basis) precomputed.
    delta = z0 - v_p - v_core with H_hints v_p = H_hints z0 - c and
    v_core in hint-kernel sublattice: hints exact by construction."""
    yc = [v - Q if v > Q // 2 else v for v in y]
    z0 = list(yc) + [0] * 48
    Pm = np.array(P, dtype=object)
    Hm = np.array(hints, dtype=object)
    z0v = np.array(z0, dtype=object)
    Pz0 = [int(v) for v in (Pm @ z0v)]
    Hz0 = [int(v) for v in (Hm @ z0v)]
    B_core, solve_particular, core_basis = core
    rhs = [Hz0[j] - c_hints[j] for j in range(12)] if enforce_hints else [0] * 12
    x = solve_particular(rhs) if enforce_hints else [0] * 96
    v_p = [sum(x[j] * B96[j][t] for j in range(96)) for t in range(96)]
    # CVP: find v_core in core lattice minimizing weighted distance to
    # (z0 - v_p) with phason target P(z0 - v_p) + P_acc.
    base = [z0[t] - v_p[t] for t in range(96)]
    Pbase = [int(v) for v in (Pm @ np.array(base, dtype=object))]
    target = [200 * v for v in base]
    target += [1000 * (Pbase[j] + P_acc[j]) for j in range(24)]
    amb_vecs = [[core_basis[i][j] // 200 for j in range(96)] for i in range(len(core_basis))]
    # Babai pre-reduction of target, then Kannan embedding BKZ.
    coeffs = babai(core_basis, target)
    target_r = list(target)
    for i, ci in enumerate(coeffs):
        if ci:
            for j in range(len(target)):
                target_r[j] -= ci * core_basis[i][j]
    v_core_babai = [0] * 96
    for i, ci in enumerate(coeffs):
        if ci:
            for j in range(96):
                v_core_babai[j] += ci * (core_basis[i][j] // 200)
    delta_babai = [base[j] - v_core_babai[j] for j in range(96)]
    candidates = [polish(delta_babai, amb_vecs, P, hints, c_hints, P_acc,
                         r_outer, r_inner, d_q, enforce_hints)]
    from fpylll import IntegerMatrix, BKZ
    n = len(core_basis)
    dim = len(core_basis[0])
    for W in (1500000, 2500000, 3500000, 5000000):
        M = IntegerMatrix(n + 1, dim + 1)
        for i in range(n):
            for j in range(dim):
                M[i, j] = int(core_basis[i][j])
            M[i, dim] = 0
        for j in range(dim):
            M[n, j] = int(target_r[j])
        M[n, dim] = W
        BKZ.reduction(M, bkz_param(50))
        for i in range(n + 1):
            if abs(M[i, dim]) == W:
                sgn = 1 if M[i, dim] == W else -1
                delta_w = [sgn * int(M[i, j]) for j in range(dim)]
                delta = [delta_w[j] // 200 for j in range(96)]
                candidates.append(polish(delta, amb_vecs, P, hints, c_hints, P_acc,
                                         r_outer, r_inner, d_q, enforce_hints))
        # stop early if a candidate passes
        for delta in candidates:
            checks = verify_hop(delta, P, hints, y, c_hints, P_acc, r_outer, r_inner, d_q, enforce_hints, A=A)
            if all(checks.values()):
                return delta, checks
    best = None
    for delta in candidates:
        checks = verify_hop(delta, P, hints, y, c_hints, P_acc, r_outer, r_inner, d_q, enforce_hints, A=A)
        obj = hop_objective(delta, P, hints, c_hints, P_acc, enforce_hints)
        if best is None or obj < best[0]:
            best = (obj, delta, checks)
    return best[1], best[2]


def solve_hop_unconstrained(full_basis, P, hints, y, c_hints, P_acc,
                            r_outer, r_inner, d_q, A=None):
    """CVP in full B96 lattice (hints not enforced): embedding BKZ.
    Returns (delta, checks) with checks from verify_hop(enforce=False)
    plus hint diffs reported separately by caller."""
    from fpylll import IntegerMatrix, BKZ
    yc = [v - Q if v > Q // 2 else v for v in y]
    z0 = list(yc) + [0] * 48
    Pm = np.array(P, dtype=object)
    Pz0 = [int(v) for v in (Pm @ np.array(z0, dtype=object))]
    target = [200 * v for v in z0] + [1000 * (Pz0[j] + P_acc[j]) for j in range(24)]
    coeffs = babai(full_basis, target)
    target_r = list(target)
    for i, ci in enumerate(coeffs):
        if ci:
            for j in range(len(target)):
                target_r[j] -= ci * full_basis[i][j]
    amb_vecs = [[full_basis[k][j] // 200 for j in range(96)] for k in range(len(full_basis))]
    n = len(full_basis)
    dim = len(full_basis[0])
    candidates = []
    v_babai = [0] * 96
    for i, ci in enumerate(coeffs):
        if ci:
            for j in range(96):
                v_babai[j] += ci * (full_basis[i][j] // 200)
    candidates.append(polish([z0[j] - v_babai[j] for j in range(96)], amb_vecs,
                             P, hints, c_hints, P_acc, r_outer, r_inner, d_q, False))
    for W in (1500000, 2500000, 3500000, 5000000):
        M = IntegerMatrix(n + 1, dim + 1)
        for i in range(n):
            for j in range(dim):
                M[i, j] = int(full_basis[i][j])
            M[i, dim] = 0
        for j in range(dim):
            M[n, j] = int(target_r[j])
        M[n, dim] = W
        BKZ.reduction(M, bkz_param(50))
        for i in range(n + 1):
            if abs(M[i, dim]) == W:
                sgn = 1 if M[i, dim] == W else -1
                delta = [sgn * int(M[i, j]) // 200 for j in range(96)]
                candidates.append(polish(delta, amb_vecs, P, hints, c_hints, P_acc,
                                         r_outer, r_inner, d_q, False))
        for delta in candidates:
            checks = verify_hop(delta, P, hints, y, c_hints, P_acc, r_outer, r_inner, d_q, False, A=A)
            if all(checks.values()):
                return delta, checks
    best = None
    for delta in candidates:
        checks = verify_hop(delta, P, hints, y, c_hints, P_acc, r_outer, r_inner, d_q, False, A=A)
        obj = hop_objective(delta, P, hints, c_hints, P_acc, False)
        if best is None or obj < best[0]:
            best = (obj, delta, checks)
    return best[1], best[2]


def hop_objective(delta, P, hints, c_hints, P_acc, enforce_hints):
    Pm = np.array(P, dtype=object)
    dv = np.array(delta, dtype=object)
    Pd = [int(v) for v in (Pm @ dv)]
    amb = sum(v * v for v in delta)
    ph = sum((Pd[j] + P_acc[j]) ** 2 for j in range(24))
    ph_single = sum(v * v for v in Pd)
    obj = amb + 30 * ph + 30 * ph_single
    if enforce_hints:
        Hm = np.array(hints, dtype=object)
        Hd = [int(v) for v in (Hm @ dv)]
        obj += 1000000000000 * sum((Hd[j] - c_hints[j]) ** 2 for j in range(12))
    return obj


def polish(delta, amb_vecs, P, hints, c_hints, P_acc, r_outer, r_inner, d_q, enforce_hints):
    cur = hop_objective(delta, P, hints, c_hints, P_acc, enforce_hints)
    improved = True
    rounds = 0
    while improved and rounds < 500:
        improved = False
        rounds += 1
        for row in amb_vecs:
            for s in (1, -1):
                cand = [delta[j] - s * row[j] for j in range(96)]
                obj = hop_objective(cand, P, hints, c_hints, P_acc, enforce_hints)
                if obj < cur:
                    delta = cand
                    cur = obj
                    improved = True
    return delta


def verify_hop(delta, P, hints, y, c_hints, P_acc, r_outer, r_inner, d_q, enforce_hints, A=None):
    Pm = np.array(P, dtype=object)
    dv = np.array(delta, dtype=object)
    Pd = [int(v) for v in (Pm @ dv)]
    amb2 = sum(v * v for v in delta)
    ph_single2 = sum(v * v for v in Pd)
    ph_cum2 = sum((Pd[j] + P_acc[j]) ** 2 for j in range(24))
    checks = {
        "ambient-within-r-outer": amb2 < r_outer * r_outer,
        "phason-single-within": ph_single2 < r_inner * r_inner * d_q,
        "phason-cumulative-within": ph_cum2 < r_inner * r_inner * d_q,
    }
    if A is not None:
        lhs = [delta[i] % Q for i in range(48)]
        rhs = [sum(A[i][j] * delta[48 + j] for j in range(48)) % Q for i in range(48)]
        syn = [(lhs[i] - rhs[i]) % Q for i in range(48)]
        checks["syndrome-matches"] = syn == [v % Q for v in y]
    if enforce_hints:
        Hm = np.array(hints, dtype=object)
        Hd = [int(v) for v in (Hm @ dv)]
        checks["hints-satisfied"] = Hd == list(c_hints)
    return checks
