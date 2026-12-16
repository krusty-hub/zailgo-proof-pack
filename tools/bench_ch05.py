"""Compute benchmarks for ZAILGO Chapter 05 arena planning.

Chapter 05 will likely raise the lattice dimension past the 160D
arena and keep VDF gates. This measures, on this VM, BKZ-40 tours
to convergence at 160D/200D/240D, time for BKZ tours plus Babai to
recover a planted 200D CVP exactly at block sizes 30/40/50, how
long Wesolowski VDFs take at the Chapter 03 (T=2.5M) and Chapter 04
(T=45M) scales, and the raw SHA-256 rate as a collision-search
proxy. Numbers feed the sprint note so arena strategy is set before
the seal breaks, not during the 48-hour window.

Local only. No network, no server contact.
"""
import hashlib
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

RESULTS = {}


def _first_norm(A):
    from fpylll import GSO

    gso = GSO.Mat(A)
    gso.update_gso()
    return float(gso.get_r(0, 0) ** 0.5)


def bench_bkz():
    """BKZ-40 tours to convergence at arena-scale dimensions."""
    from fpylll import BKZ, IntegerMatrix, LLL
    from fpylll.fplll.bkz_param import load_strategies_json

    strategies = load_strategies_json(str(pathlib.Path(__file__).parent / "fplll_strategies.json"))
    rows = []
    for dim in (160, 200, 240):
        A = IntegerMatrix.random(dim, "uniform", bits=20)
        LLL.reduction(A)
        param = BKZ.Param(block_size=40, strategies=strategies, max_loops=1)
        tours = []
        prev = _first_norm(A)
        total = 0.0
        for tour in range(1, 11):
            start = time.time()
            BKZ.reduction(A, param)
            total += time.time() - start
            norm = _first_norm(A)
            tours.append({"tour": tour, "cumulative_seconds": round(total, 2),
                          "first_vector_norm": round(norm, 1)})
            if prev > 0 and (prev - norm) / prev < 0.0005:
                break
            prev = norm
        rows.append({"dim": dim, "block": 40, "tours": tours})
        print(f"BKZ-40 dim={dim}: converged in {len(tours)} tours, {total:.2f}s total, "
              f"|b1|={tours[-1]['first_vector_norm']}")
    RESULTS["bkz40_convergence"] = rows


def bench_cvp():
    """Planted CVP at 200D: time for BKZ tours + Babai to recover exact."""
    from fpylll import BKZ, CVP, IntegerMatrix, LLL
    from fpylll.fplll.bkz_param import load_strategies_json
    import random

    strategies = load_strategies_json(str(pathlib.Path(__file__).parent / "fplll_strategies.json"))
    dim = 200
    rng = random.Random(20261215)
    rows = []
    for block in (30, 40, 50):
        A = IntegerMatrix.random(dim, "uniform", bits=20)
        LLL.reduction(A)
        coeffs = [rng.randint(-3, 3) for _ in range(dim)]
        error = [rng.randint(-4, 4) for _ in range(dim)]
        target = [sum(coeffs[j] * A[j, i] for j in range(dim)) + error[i] for i in range(dim)]
        planted_norm2 = sum(e * e for e in error)
        param = BKZ.Param(block_size=block, strategies=strategies, max_loops=1)
        total = 0.0
        recovered_norm2 = None
        tours_used = 0
        for tour in range(1, 7):
            start = time.time()
            BKZ.reduction(A, param)
            closest = CVP.babai(A, tuple(target))
            total += time.time() - start
            tours_used = tour
            recovered_norm2 = sum((target[i] - closest[i]) ** 2 for i in range(dim))
            if recovered_norm2 == planted_norm2:
                break
        exact = recovered_norm2 == planted_norm2
        rows.append({"dim": dim, "block": block, "tours": tours_used,
                     "seconds_to_exact": round(total, 2) if exact else None,
                     "planted_dist2": planted_norm2, "recovered_dist2": recovered_norm2})
        print(f"CVP dim={dim} BKZ-{block}: tours={tours_used}, {total:.2f}s, "
              f"planted dist2={planted_norm2}, recovered dist2={recovered_norm2}")
    RESULTS["cvp200"] = rows


def bench_vdf():
    import gmpy2
    from sympy import nextprime

    ufo_path = pathlib.Path(__file__).parent.parent / "ch04" / "etc__edward__ch04__vdf-ufo.pub"
    modulus_hex = ""
    for line in ufo_path.read_text().splitlines():
        if line.startswith("modulus_hex="):
            modulus_hex = line.split("=", 1)[1].strip()
    assert modulus_hex, "modulus_hex not found in UFO file"
    N = gmpy2.mpz(int(modulus_hex, 16))
    g = gmpy2.mpz(2)
    rows = []
    for T in (2_500_000, 45_000_000):
        start = time.time()
        y = gmpy2.powmod(g, 1 << T, N)
        y_seconds = time.time() - start
        # HashToPrime128, counter iteration only (Chapter 03 lesson:
        # stepping by 2 was rejected with ERR bad-vdf).
        ctr = 0
        while True:
            digest = hashlib.sha256(
                gmpy2.to_binary(g) + gmpy2.to_binary(y) + T.to_bytes(8, "big") + ctr.to_bytes(4, "big")
            ).digest()
            candidate = int.from_bytes(digest[:16], "big")
            ell = int(nextprime(candidate))
            if ell.bit_length() == 128:
                break
            ctr += 1
        start = time.time()
        pi = gmpy2.powmod(g, (1 << T) // ell, N)
        pi_seconds = time.time() - start
        r = (1 << T) % ell
        ok = (gmpy2.powmod(pi, ell, N) * gmpy2.powmod(g, r, N)) % N == y
        rows.append({"T": T, "y_seconds": round(y_seconds, 2), "pi_seconds": round(pi_seconds, 2),
                     "verify_ok": bool(ok)})
        print(f"VDF T={T}: y {y_seconds:.2f}s, pi {pi_seconds:.2f}s, verify={ok}")
    RESULTS["vdf"] = rows


def bench_sha():
    start = time.time()
    count = 0
    data = b"zailgo-bench"
    while time.time() - start < 2.0:
        data = hashlib.sha256(data).digest()
        count += 1
    rate = count / (time.time() - start)
    RESULTS["sha256_per_second"] = round(rate)
    print(f"SHA-256 chained rate: {rate:,.0f}/s (full SHA-256 proxy; truncated-round variants run faster)")


if __name__ == "__main__":
    bench_bkz()
    bench_cvp()
    bench_vdf()
    bench_sha()
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "bench_ch05_results.json"
    out.write_text(json.dumps(RESULTS, indent=2) + "\n")
    print(f"results saved: {out}")
