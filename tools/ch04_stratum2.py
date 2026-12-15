"""Stratum II Torus solver: class-group index calculus.

Steps:
1. load_stratum2(): verify anchor + instance hashes under ch04 root.pub.
2. build_fb(limit): split primes <= limit with canonical prime forms.
   The first 16 FB entries are the instance generator primes, with prime
   forms identical to instance generators (sign chosen to match).
3. Relations from torus_sieve (C): each verified with qfb compose
   (product of prime forms with relation exponents == identity).
4. Target relation: random walk multiplying T by FB prime forms until
   the reduced a-coefficient is FB-smooth.
5. HNF elimination (sympy): relation lattice -> e_raw with aux coords 0
   and L16 period lattice basis.
6. Kannan embedding BKZ (fpylll) to shrink e_raw into bounds.
7. Final verification: prod g_i^e_i == T, ||e||2^2<=784, ||e||1<=112.
"""
import hashlib
import json
import pathlib
import random
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import ed_verify
from qfb import compose, disc, form_pow, identity_form, inverse_form, is_reduced, reduce_form
from guardrails import GuardrailError, require_offline_verified

BASE = pathlib.Path(__file__).resolve().parent.parent
CH04 = BASE / "ch04"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"


def load_stratum2():
    root = (CH04 / "etc__edward__ch04__root.pub").read_text().strip()
    anchor_text = (CH04 / "srv__ch04__stratum2__anchor.sig").read_text()
    af = dict(l.split("=", 1) for l in anchor_text.splitlines() if "=" in l)
    inst_bytes = (CH04 / "srv__ch04__stratum2__instance.bin").read_bytes()
    torus_bytes = (CH04 / "srv__ch04__stratum2__torus.rv64").read_bytes()
    if hashlib.sha256(inst_bytes).hexdigest() != af["instance_sha256"]:
        raise GuardrailError("stratum2 instance sha256 mismatch vs anchor")
    if hashlib.sha256(torus_bytes).hexdigest() != af["binary_sha256"]:
        raise GuardrailError("stratum2 torus.rv64 sha256 mismatch vs anchor")
    pre = b"\x00".join([
        b"endgame/ch04/stratum2/anchor/v1", PLAYER_ID.encode(), b"0",
        af["instance_sha256"].encode(), af["binary_sha256"].encode(),
    ])
    if not ed_verify(root, af["signature"], pre):
        raise GuardrailError("stratum2 anchor signature fails under root.pub")
    inst = json.loads(inst_bytes)
    if inst["player_id"] != PLAYER_ID:
        raise GuardrailError("stratum2 instance player_id mismatch")
    D = int(inst["delta"])
    gens = [(int(g["a"]), int(g["b"]), int(g["c"])) for g in inst["generators"]]
    target = (int(inst["target"]["a"]), int(inst["target"]["b"]), int(inst["target"]["c"]))
    for g in gens:
        if disc(g) != D or not is_reduced(g):
            raise GuardrailError("generator form invalid")
    if disc(target) != D or not is_reduced(target):
        raise GuardrailError("target form invalid")
    if [g[0] for g in gens] != inst["primes"]:
        raise GuardrailError("generator a-values do not match primes list")
    return D, inst["primes"], gens, target


def kronecker_split(D, p):
    """True iff prime p splits in Q(sqrt(D)) (D fundamental, D<0)."""
    if p == 2:
        return D % 8 in (1, 7)  # (D/2)=1 iff D = +-1 mod 8
    if D % p == 0:
        return False
    return pow(D % p, (p - 1) // 2, p) == 1


def sqrt_mod_p(D, p):
    """Root r with r^2 = D mod p, 0<=r<p. Brute force for small p."""
    Dm = D % p
    for r in range(p):
        if (r * r) % p == Dm:
            return r
    raise ValueError(f"no sqrt of D mod {p}")


def prime_form(D, p, r):
    """Reduced prime form (p, b, c) with b = r (mod p), b^2 = D (mod 4p),
    b odd (D odd), |b| <= p. Two choices (b, -b) are inverses; the sign
    is fixed by requiring b mod p == r with r in [0, p)."""
    # candidates: b = r or r+p (parity flip), then center into (-p, p]
    b = r if (r % 2 == 1) else r + p  # D odd => b odd
    if b > p:
        b -= 2 * p
    if (b * b - D) % (4 * p) != 0:
        # try the other root representative
        b = -b
        if (b * b - D) % (4 * p) != 0:
            raise ValueError(f"prime form construction failed p={p}")
    c = (b * b - D) // (4 * p)
    form = (p, b, c)
    if not is_reduced(form):
        form = reduce_form(form)
        if form[0] != p:
            raise ValueError(f"prime form reduced away from p={p}: {form}")
    return form


def build_fb(D, gen_primes, gens, limit=5000):
    """FB entries: (p, r, form). First 16: generator primes with forms
    identical to instance generators. Then all split primes <= limit."""
    fb = []
    seen = set()
    for p, g in zip(gen_primes, gens):
        r = g[1] % p
        form = prime_form(D, p, r)
        if form != g:
            raise GuardrailError(f"prime form mismatch for generator p={p}: {form} vs {g}")
        fb.append((p, r, form))
        seen.add(p)
    # sieve primes up to limit
    sieve = [True] * (limit + 1)
    sieve[0] = sieve[1] = False
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            for j in range(i * i, limit + 1, i):
                sieve[j] = False
    for p in range(2, limit + 1):
        if not sieve[p] or p in seen:
            continue
        if not kronecker_split(D, p):
            continue
        r = sqrt_mod_p(D, p)
        fb.append((p, r, prime_form(D, p, r)))
    return fb


def write_fb_file(D, fb, path):
    with open(path, "w") as f:
        f.write(f"{D}\n{len(fb)}\n")
        for p, r, _ in fb:
            f.write(f"{p} {r}\n")


def parse_relation_line(line, fb, D):
    """Parse one REL line -> (vector over FB, large_prime or None, lp_sign).
    Relation: prod p_j^{alpha_j - beta_j} = (LP form)^{lp_sign} or 1.
    Returns (vec, lp, lp_sign) where prod p_j^{vec_j} = LP^{lp_sign}
    (lp None means identity)."""
    parts = line.split()
    assert parts[0] == "REL"
    a_idx = [int(v) for v in parts[1].split(",")]
    Bv = int(parts[2])
    x = int(parts[3])
    fac = {}
    if parts[4] != "-":
        for pair in parts[4].split(","):
            j, e = pair.split(":")
            fac[int(j)] = int(e)
    cofactor = int(parts[5])
    vec = [0] * len(fb)
    for j in a_idx:
        vec[j] += 1  # alpha: B = r_j mod p_j by CRT construction
    Bp = Bv + 2 * x * _A_of(a_idx, fb)
    lp = None
    lp_sign = 0
    # (A,B,C) ~ (Q(x), -Bp, A) via shift+swap, so prod p^alpha equals
    # prod p^{beta'} with beta' signs from -Bp: vec = alpha + beta(Bp).
    for j, e in fac.items():
        p, r, _ = fb[j]
        m = Bp % p
        if m == r:
            vec[j] += e
        elif m == (-r) % p:
            vec[j] -= e
        else:
            raise GuardrailError(f"root mismatch in relation: p={p} Bp%p={m} r={r}")
    if cofactor > 1:
        lp = cofactor
        # Equivalent form is (Q(x), -Bp, A): LP root is (-Bp) mod lp.
        # Relation: prod p^{vec} = (LP form with root lp_sign)^{-1}... in
        # vec terms: alpha + beta(Bp) + beta_lp = 0 where beta_lp uses
        # root (-Bp) mod lp: store that root; combining two partials with
        # roots r0, r1: LP forms equal iff b0 = b1 (mod 2lp) with
        # b = root lifted to odd; then vec0 - vec1 kills LP... vec holds
        # alpha+beta with LP term excluded: prod p^vec = LPform^{-1}:
        # equal LP forms => vec0 - vec1 = 0 in group; inverse => sum.
        lp_sign = (-Bp) % lp
    return vec, lp, lp_sign


def _A_of(a_idx, fb):
    A = 1
    for j in a_idx:
        A *= fb[j][0]
    return A


def verify_relation(vec, fb, D):
    """prod fb_form_j^{vec_j} == identity (full relations only)."""
    result = identity_form(D)
    for j, e in enumerate(vec):
        if e:
            result = compose(result, form_pow(fb[j][2], e))
    return result == identity_form(D)


def collect_relations(D, fb, target_count, sieve_bin, seed=88172645463325252):
    """Run C sieve, combine partials, verify every full relation."""
    fb_path = CH04 / "torus_fb.txt"
    write_fb_file(D, fb, fb_path)
    # request extra raw relations to absorb partials
    raw_target = target_count * 60
    proc = subprocess.run(
        [str(sieve_bin), str(fb_path), str(raw_target), str(seed)],
        capture_output=True, text=True, timeout=3600,
    )
    if proc.returncode != 0:
        raise GuardrailError(f"torus_sieve failed: {proc.stderr[-500:]}")
    relations = []
    partials = {}  # lp -> (vec, root)
    n_full = n_partial = n_combined = 0
    seen_lines = set()
    for line in proc.stdout.splitlines():
        if not line.startswith("REL"):
            continue
        if line in seen_lines:
            continue
        seen_lines.add(line)
        vec, lp, root = parse_relation_line(line, fb, D)
        if lp is None:
            if verify_relation(vec, fb, D):
                relations.append(vec)
                n_full += 1
            else:
                raise GuardrailError("full relation failed qfb verification")
        else:
            n_partial += 1
            if lp in partials:
                vec0, root0 = partials.pop(lp)
                # LP forms: defined by root Bp mod lp. Same lp with roots
                # root0, root: forms equal iff root0 == root (mod lp) after
                # centering parity; inverses iff root0 == -root.
                # LP prime form uses b with b = root (mod lp), b odd.
                # b0 == b1 (mod 2lp) -> same form; b0 == -b1 -> inverse.
                b0 = root0 if root0 % 2 == 1 else root0 + lp
                b1 = root if root % 2 == 1 else root + lp
                if b0 % (2 * lp) == b1 % (2 * lp):
                    combined = [a - b for a, b in zip(vec0, vec)]
                elif (b0 + b1) % (2 * lp) == 0:
                    combined = [a + b for a, b in zip(vec0, vec)]
                else:
                    partials[lp] = (vec0, root0)
                    continue
                if all(v == 0 for v in combined):
                    continue
                if verify_relation(combined, fb, D):
                    relations.append(combined)
                    n_combined += 1
                else:
                    raise GuardrailError("combined partial relation failed verification")
            else:
                partials[lp] = (vec, root)
        if len(relations) >= target_count:
            break
    print(f"relations: {len(relations)} (full {n_full}, combined {n_combined}, "
          f"partials seen {n_partial}, unmatched {len(partials)})")
    return relations


def factor_over_fb(n, fb):
    """Trial-divide n over FB primes. Returns (exponents dict, cofactor)."""
    exps = {}
    for j, (p, r, form) in enumerate(fb):
        if n == 1:
            break
        while n % p == 0:
            n //= p
            exps[j] = exps.get(j, 0) + 1
    return exps, n


def target_relation(D, fb, target, max_trials=2000000, seed=12345):
    """Find w over FB with prod p_j^{w_j} = target.
    Random walk: multiply target by random small FB products until the
    reduced a-coefficient is FB-smooth; then w = beta - walk_vec where
    beta are signed exponents of the smooth a (signs from b mod p)."""
    rng = random.Random(seed)
    ident = identity_form(D)
    for trial in range(max_trials):
        # random walk vector: 6 random FB steps
        walk = {}
        form = target
        for _ in range(6):
            j = rng.randrange(len(fb))
            e = rng.choice([1, -1])
            walk[j] = walk.get(j, 0) + e
            form = compose(form, fb[j][2] if e == 1 else inverse_form(fb[j][2]))
        a, b, c = form
        exps, cof = factor_over_fb(a, fb)
        if cof != 1:
            continue
        # form = prod p_j^{beta_j}: sign by b mod p vs r
        w = [0] * len(fb)
        ok = True
        for j, e in exps.items():
            p, r, _ = fb[j]
            m = b % p
            if m == r:
                w[j] += e
            elif m == (-r) % p:
                w[j] -= e
            else:
                ok = False
                break
        if not ok:
            continue
        for j, e in walk.items():
            w[j] -= e
        # verify: prod p_j^{w_j} == target
        result = ident
        for j, e in enumerate(w):
            if e:
                result = compose(result, form_pow(fb[j][2], e))
        if result == target:
            print(f"target relation found at trial {trial}")
            return w
        raise GuardrailError("target relation candidate failed verification")
    raise GuardrailError("target relation not found within trial budget")


def hnf_eliminate(relations, w, n_gen=16):
    """Relation lattice HNF -> (e_raw, L16 basis rows).

    Hb = HNF(R.T).T is a lower-triangular basis of the relation lattice
    (rows span rowspan(R)). With generator primes in the first n_gen
    coordinates:
    - L16 basis = gen parts of Hb rows 0..n_gen-1 (their aux parts are
      zero by triangularity, and det(L16) * prod(aux diagonal) = det(L)).
    - e_raw: back-substitution c_i (i = B-1 .. n_gen) killing aux
      coordinates: c_i = -(w_i + sum_{k>i} c_k Hb[k,i]) / Hb[i,i].
      Exact divisibility at every step is the index-1 condition on the
      relation lattice; failure means more relations are needed.
    """
    import sympy
    from sympy.matrices.normalforms import hermite_normal_form
    B = len(w)
    # LLL-reduce relation rows first: sympy HNF on raw relations blows up
    # memory; on an LLL basis (small entries) it is fast.
    from fpylll import IntegerMatrix, LLL
    M = IntegerMatrix(len(relations), B)
    for i, r in enumerate(relations):
        for j, v in enumerate(r):
            M[i, j] = int(v)
    LLL.reduction(M)
    basis = []
    for i in range(len(relations)):
        row = [M[i, j] for j in range(B)]
        if any(v != 0 for v in row):
            basis.append(row)
    if len(basis) < B:
        raise GuardrailError(f"relation lattice rank {len(basis)} < {B}; need more relations")
    R = sympy.Matrix(basis)
    Hb = hermite_normal_form(R.T).T
    if Hb.shape != (B, B):
        raise GuardrailError(f"HNF shape {Hb.shape} != ({B},{B})")
    if any(Hb[i, j] != 0 for i in range(B) for j in range(i + 1, B)):
        raise GuardrailError("HNF basis not lower triangular")
    if any(int(Hb[i, i]) == 0 for i in range(B)):
        raise GuardrailError("relation lattice rank deficient; need more relations")
    # verify relations lie in rowspan(Hb)
    sol = Hb.T.gauss_jordan_solve(R[0, :].T)[0]
    if any(v.q != 1 for v in sol):
        raise GuardrailError("relation not in HNF row lattice")
    L16_rows = [[int(Hb[i, j]) for j in range(n_gen)] for i in range(n_gen)]
    c = [0] * B
    for i in range(B - 1, n_gen - 1, -1):
        s = w[i] + sum(c[k] * int(Hb[k, i]) for k in range(i + 1, B))
        d = int(Hb[i, i])
        if s % d != 0:
            raise GuardrailError(
                f"aux elimination divisibility fails at coord {i} (s={s}, d={d}); "
                "relation lattice index > 1, collect more relations")
        c[i] = -s // d
    e_full = [w[j] + sum(c[k] * int(Hb[k, j]) for k in range(B)) for j in range(B)]
    if any(v != 0 for v in e_full[n_gen:]):
        raise GuardrailError("aux coords not killed after elimination")
    return e_full[:n_gen], L16_rows


def kannan_shrink(e_raw, L16_rows):
    """Kannan embedding + BKZ to find short e in e_raw + L16."""
    from fpylll import IntegerMatrix, BKZ
    n = len(e_raw)
    best = None
    for W in (1, 2, 5, 10, 15, 20):
        M = IntegerMatrix(n + 1, n + 1)
        for i in range(n):
            for j in range(n):
                M[i, j] = int(L16_rows[i][j])
            M[i, n] = 0
        for j in range(n):
            M[n, j] = int(e_raw[j])
        M[n, n] = W
        BKZ.reduction(M, BKZ.Param(block_size=n + 1, strategies=BKZ.DEFAULT_STRATEGY))
        for i in range(n + 1):
            if abs(M[i, n]) == W:
                cand = [M[i, j] if M[i, n] == W else -M[i, j] for j in range(n)]
                # embedding row = combo: e_cand = sum c_i L_i + e_raw (sign)
                # Row with last coord W equals (v, W) where v in e_raw + L16
                # up to sign convention: verify by checking v - e_raw in L16
                # via rational solve; simpler: try both cand and -cand+2e_raw?
                for e_cand in (cand, [2 * e_raw[j] - cand[j] for j in range(n)]):
                    if _in_coset(e_cand, e_raw, L16_rows):
                        score = (sum(v * v for v in e_cand), sum(abs(v) for v in e_cand))
                        if best is None or score < best[0]:
                            best = (score, e_cand)
    if best is None:
        raise GuardrailError("Kannan embedding found no coset vector")
    return best[1]


def _in_coset(e_cand, e_raw, L16_rows):
    import sympy
    diff = sympy.Matrix([e_cand[j] - e_raw[j] for j in range(len(e_raw))])
    L = sympy.Matrix(L16_rows).T
    sol = L.gauss_jordan_solve(diff)[0]
    return all(v.q == 1 for v in sol)


def babai_polish(e_raw, L16_rows):
    """Babai nearest plane + coordinate local search (fallback/complement)."""
    import sympy
    n = len(e_raw)
    L = sympy.Matrix(L16_rows)
    # Babai via Gram-Schmidt on rows
    B = [[float(L[i, j]) for j in range(n)] for i in range(n)]
    # Gram-Schmidt
    G = []
    for i in range(n):
        v = B[i][:]
        for u in G:
            denom = sum(t * t for t in u)
            if denom == 0:
                continue
            mu = sum(v[k] * u[k] for k in range(n)) / denom
            v = [v[k] - mu * u[k] for k in range(n)]
        G.append(v)
    target = [float(v) for v in e_raw]
    coeffs = [0] * n
    resid = target[:]
    for i in range(n - 1, -1, -1):
        denom = sum(t * t for t in G[i])
        mu = sum(resid[k] * G[i][k] for k in range(n)) / denom
        c = round(mu)
        coeffs[i] = c
        resid = [resid[k] - c * B[i][k] for k in range(n)]
    e = [e_raw[j] - sum(coeffs[i] * L16_rows[i][j] for i in range(n)) for j in range(n)]
    # local search: try adding/subtracting L16 rows and combos of 2
    def score(v):
        return (sum(t * t for t in v), sum(abs(t) for t in v))
    improved = True
    while improved:
        improved = False
        for i in range(n):
            for s in (1, -1):
                cand = [e[j] + s * L16_rows[i][j] for j in range(n)]
                if score(cand) < score(e):
                    e = cand
                    improved = True
    return e


def verify_jump(D, gens, target, e):
    result = identity_form(D)
    for g, ei in zip(gens, e):
        if ei:
            result = compose(result, form_pow(g, ei))
    n2 = sum(v * v for v in e)
    n1 = sum(abs(v) for v in e)
    checks = {
        "product-equals-target": result == target,
        "norm2-within-784": n2 <= 784,
        "norm1-within-112": n1 <= 112,
    }
    return checks, n2, n1


def main():
    D, gen_primes, gens, target = load_stratum2()
    print(f"D bits {abs(D).bit_length()}, gens {len(gens)}")
    fb = build_fb(D, gen_primes, gens, limit=5000)
    print(f"FB size {len(fb)}")
    sieve_bin = pathlib.Path(__file__).resolve().parent / "bin" / "torus_sieve"
    relations = collect_relations(D, fb, target_count=len(fb) + 40, sieve_bin=sieve_bin)
    rel_path = CH04 / "torus_relations.json"
    rel_path.write_text(json.dumps({"fb_primes": [p for p, _, _ in fb], "relations": relations}))
    w = target_relation(D, fb, target)
    (CH04 / "torus_target_w.json").write_text(json.dumps(w))
    e_raw, L16 = hnf_eliminate(relations, w, n_gen=16)
    print("e_raw:", e_raw)
    print("e_raw norms:", sum(v * v for v in e_raw), sum(abs(v) for v in e_raw))
    candidates = []
    try:
        candidates.append(kannan_shrink(e_raw, L16))
    except Exception as exc:
        print("kannan failed:", exc)
    candidates.append(babai_polish(e_raw, L16))
    best = None
    for e in candidates:
        checks, n2, n1 = verify_jump(D, gens, target, e)
        print("candidate", e, "norms", n2, n1, checks)
        if all(checks.values()):
            if best is None or (n2, n1) < (best[1], best[2]):
                best = (e, n2, n1, checks)
    if best is None:
        raise GuardrailError("no candidate within bounds")
    e, n2, n1, checks = best
    require_offline_verified("ch04-stratum2-jump", checks)
    (CH04 / "torus_e.json").write_text(json.dumps({"e": e, "norm2": n2, "norm1": n1}))
    print("JUMP exponents:", ",".join(str(v) for v in e))


if __name__ == "__main__":
    main()
