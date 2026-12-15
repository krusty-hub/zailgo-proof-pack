"""Chapter 02 Act 2 (Oracle) solver: Hadamard +/-16 pairs, least-squares fit
with offset+drift, integer rounding with margin checks, pair-difference
cross-check, transcript digest per oracle.1."""
import hashlib, struct
import numpy as np
from guardrails import GuardrailError, require_offline_verified

QUERIES = [
    [16, 16, 16, 16], [-16, -16, -16, -16],
    [16, -16, 16, -16], [-16, 16, -16, 16],
    [16, 16, -16, -16], [-16, -16, 16, 16],
    [16, -16, -16, 16], [-16, 16, 16, -16],
]

def solve_oracle(rows, epoch):
    """rows: list of (t, a_list, y). Returns S_act2 hex + transcript digest."""
    if len(rows) != 8:
        raise GuardrailError(f"oracle needs exactly 8 rows, got {len(rows)}")
    X = np.array([a + [1, t] for t, a, y in rows], dtype=float)
    Y = np.array([y for _, _, y in rows], dtype=float)
    params, *_ = np.linalg.lstsq(X, Y, rcond=None)
    s_float = params[:4]
    s = [int(round(v)) for v in s_float]
    margins = [abs(v - round(v)) for v in s_float]
    residuals = [abs(y - (sum(ai * si for ai, si in zip(a, s)) + params[4] + params[5] * t))
                 for t, a, y in rows]
    # Pair-difference cross-check: (y_plus - y_minus) / 32 gives Hadamard combos.
    combos = []
    for i in range(0, 8, 2):
        combos.append((rows[i][2] - rows[i + 1][2]) / 32.0)
    # combos: s0+s1+s2+s3, s0-s1+s2-s3, s0+s1-s2-s3, s0-s1-s2+s3 (approx, drift ~c1/32)
    s_pair = [
        (combos[0] + combos[1] + combos[2] + combos[3]) / 4,
        (combos[0] - combos[1] + combos[2] - combos[3]) / 4,
        (combos[0] + combos[1] - combos[2] - combos[3]) / 4,
        (combos[0] - combos[1] - combos[2] + combos[3]) / 4,
    ]
    require_offline_verified("ch02-act2", {
        "s-in-u16-range": all(0 <= v <= 65535 for v in s),
        "rounding-margins-safe": all(m < 0.25 for m in margins),
        "residuals-single-digit": max(residuals) < 10,
        "pair-crosscheck-agrees": all(abs(s_pair[i] - s[i]) < 0.5 for i in range(4)),
    })
    s_hex = struct.pack(">HHHH", *s).hex()
    lines = [f"{t}:{','.join(map(str, a))}:{y}" for t, a, y in sorted(rows)]
    preimage = "\x00".join([
        "endgame/ch02/act2/transcript/v1", str(epoch), "\n".join(lines),
    ]).encode("utf-8")
    digest = hashlib.sha256(preimage).hexdigest()
    return {
        "s": s, "S_act2": s_hex, "transcript_digest": digest,
        "margins": margins, "max_residual": max(residuals),
        "offset": params[4], "drift": params[5],
    }
