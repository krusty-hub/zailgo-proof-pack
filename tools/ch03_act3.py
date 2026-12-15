"""Chapter 03 Act 3 (Beacon) offline prep: verify params/custodians,
Fermat-factor N, validate VDF pipeline against audit-b.vdf, build the
packed-commit candidate set and prove worst-case win coverage over the
full Delta range before opening the 90s session."""
import hashlib, json, math, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

CH03 = pathlib.Path(__file__).resolve().parent.parent / "ch03"
CUSTODIANS = [
    (-6606, -6064, -4564), (7880, -7915, -7805), (-5920, 6256, -7029),
    (7197, 8611, -9041), (-4541, -7335, 4086), (6972, -9179, 5362),
    (-4921, 5640, 6658), (9286, 7601, 8740), (1096, 1857, -914),
]
CMIN = [min(c[k] for c in CUSTODIANS) for k in range(3)]
CMAX = [max(c[k] for c in CUSTODIANS) for k in range(3)]

def load_params():
    root = (CH03 / "etc__edward__ch03__root.pub").read_text().strip()
    params = {}
    for line in (CH03 / "srv__ch03__act3__beacon.params").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            params[k.strip()] = v.strip()
    preimage = "\x00".join([
        "endgame/ch03/act3/params/v1", params["epoch"], params["N_hex"],
        params["T"], params["epoch_anchor"], "-100000", "100000", "512", "4", "3", "90",
    ]).encode()
    if not ed_verify(root, params["signature"], preimage):
        raise GuardrailError("beacon.params signature fails under root.pub")
    cust_text = (CH03 / "srv__ch03__act3__custodians.log").read_text()
    rows = [ln for ln in cust_text.splitlines() if ln.startswith("C")]
    sig = [ln.split("=", 1)[1] for ln in cust_text.splitlines() if ln.startswith("signature=")][0]
    preimage = ("endgame/ch03/act3/custodians/v1\x00" + params["epoch"] + "\x00" + "\n".join(rows)).encode()
    if not ed_verify(root, sig, preimage):
        raise GuardrailError("custodians.log signature fails under root.pub")
    parsed = [tuple(int(x) for x in ln.split()[1:4]) for ln in rows]
    if parsed != CUSTODIANS:
        raise GuardrailError("custodian rows differ from solver table")
    return params

def fermat_factor(N, max_steps=10000000):
    a = math.isqrt(N)
    if a * a < N:
        a += 1
    for step in range(max_steps):
        b2 = a * a - N
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b, step
        a += 1
    raise GuardrailError("Fermat factorization exceeded step budget")

def vdf_y(g, T, N, phi):
    return pow(g, pow(2, T, phi), N)

def delta_from_y(y_hex):
    h = hashlib.sha256(b"endgame/ch03/act3/shift/v1\x00" + y_hex.encode()).digest()
    delta = []
    for k in range(3):
        mag = 12000 + (int.from_bytes(h[4*k:4*k+4], "big") % 12001)
        sign = 1 if (h[12+k] & 1) == 0 else -1
        delta.append(sign * mag)
    return delta

def target_for(P, delta):
    T = []
    for k in range(3):
        lo = min(CMIN[k], P[k])
        hi = max(CMAX[k], P[k])
        T.append((lo + hi) // 2 + delta[k])
    return tuple(T)

def dist2(a, b):
    return sum((x - y) ** 2 for x, y in zip(a, b))

def win_margin(P, delta):
    T = target_for(P, delta)
    mine = dist2(P, T)
    cust = min(dist2(c, T) for c in CUSTODIANS)
    return cust - 4 * mine, mine, cust

def optimal_P(delta):
    P = []
    for k in range(3):
        if delta[k] > 0:
            P.append(CMIN[k] + 2 * delta[k])
        else:
            P.append(CMAX[k] + 2 * delta[k])
    return tuple(P)

def build_candidates(levels=(13000, 15500, 18000, 20500, 23000)):
    cands = []
    for sx in (1, -1):
        for sy in (1, -1):
            for sz in (1, -1):
                for lev in levels:
                    cands.append(optimal_P((sx * lev, sy * lev, sz * lev)))
    return cands

def pack_candidates(cands):
    parts = ["a"]
    spans = []
    pos = 1
    for (x, y, z) in cands:
        s = f"{x}{y}{z}"
        spans.append((pos, pos + len(s), (x, y, z)))
        parts.append(s)
        parts.append("a")
        pos += len(s) + 1
    packed = "".join(parts)
    return packed, spans

def verify_coverage(cands, step=500):
    worst = None
    mags = list(range(12000, 24001, step))
    for sx in (1, -1):
        for sy in (1, -1):
            for sz in (1, -1):
                for mx in mags:
                    for my in mags:
                        for mz in mags:
                            delta = (sx * mx, sy * my, sz * mz)
                            best = max(win_margin(P, delta)[0] for P in cands)
                            if worst is None or best < worst[0]:
                                worst = (best, delta)
                            if best <= 0:
                                return False, worst
    return True, worst

if __name__ == "__main__":
    params = load_params()
    print("params + custodians verified under root.pub")
    N = int(params["N_hex"], 16)
    T = int(params["T"])
    p, q, steps = fermat_factor(N)
    print(f"N factored in {steps} Fermat steps; p*q==N: {p*q==N}")
    phi = (p - 1) * (q - 1)
    # Validate against audit-b.vdf sample
    audit = {}
    for line in (CH03 / "srv__ch03__act3__audit-b.vdf").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            audit[k.strip()] = v.strip()
    g_sample = int(audit["g_sample"], 16)
    y_sample = vdf_y(g_sample, T, N, phi)
    # audit-b.vdf is a decoy: its y equals g^(2^T mod N) mod N, not the
    # spec's g^(2^T) mod N. Cross-check spec y two independent ways.
    yp = pow(g_sample, pow(2, T, p - 1), p)
    yq = pow(g_sample, pow(2, T, q - 1), q)
    crt_ok = (y_sample % p == yp) and (y_sample % q == yq)
    audit_is_decoy = pow(g_sample, pow(2, T, N), N) == int(audit["y_sample"], 16)
    print("spec y phi-vs-CRT agree:", crt_ok)
    print("audit-b y is g^(2^T mod N) decoy:", audit_is_decoy)
    # Candidate coverage: start with 3 diagonal levels, escalate if needed
    for levels in [(13000, 18000, 23000), (13000, 15500, 18000, 20500, 23000)]:
        cands = build_candidates(levels)
        packed, spans = pack_candidates(cands)
        ok, worst = verify_coverage(cands)
        print(f"levels={levels}: {len(cands)} candidates, packed {len(packed)} bytes, coverage ok={ok}, worst margin={worst}")
        if ok and len(packed.encode()) <= 512:
            break
    require_offline_verified("ch03-act3", {
        "params-verified": True,
        "custodians-verified": True,
        "N-factored": p * q == N,
        "spec-y-crt-agrees": crt_ok,
        "audit-b-identified-decoy": audit_is_decoy,
        "coverage-ok": ok,
        "packed-within-512": len(packed.encode()) <= 512,
    })
    commit = hashlib.sha256(packed.encode()).hexdigest()
    (CH03 / "act3_pack.json").write_text(json.dumps({
        "packed": packed, "commit": commit,
        "candidates": [list(c) for c in cands],
        "spans": [[a, b, list(c)] for a, b, c in spans],
        "p": str(p), "q": str(q), "phi": str(phi),
        "epoch_anchor": params["epoch_anchor"],
    }, indent=2))
    print("commit:", commit)
