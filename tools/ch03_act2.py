"""Chapter 03 Act 2 (Circuit): reversible (c,y) -> (c, (y+c*K) mod P).

Wires: q0=c, q1..q6=y (LSB q1), q7..q11 carries, q12 flag, q13 temp.
Blueprint: controlled comparator flag = c & (y >= P-K); controlled add K;
controlled add (64-P) on c&flag; uncompute flag via y_new < K comparator.
Every carry chain is uncomputed; exhaustive simulation over all 2*P inputs
gates the submission.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from toffoli import verify_circuit

C = 0
def Y(i): return 1 + i
def CAR(i): return 6 + i  # carry into bit i, i=1..5 -> q7..q11
FLAG = 12
TEMP = 13

def _maj_into(gates, y_wire, a_bit, carry_wire, target):
    """target ^= maj(y, a_bit, carry); carry_wire None means constant 0."""
    if a_bit == 0:
        if carry_wire is not None:
            gates.append(("CCX", y_wire, carry_wire, target))
    else:
        gates.append(("CX", y_wire, target))
        if carry_wire is not None:
            gates.append(("CX", carry_wire, target))
            gates.append(("CCX", y_wire, carry_wire, target))

def _comparator_ge(gates, T, use_temp):
    """Compute temp = (y >= T), run use_temp(gates), then uncompute temp
    and all carries. y is not modified."""
    A = (64 - T) % 64
    bits = [(A >> i) & 1 for i in range(6)]
    carry_gates = []
    for i in range(5):
        _maj_into(carry_gates, Y(i), bits[i], CAR(i) if i > 0 else None, CAR(i + 1))
    gates.extend(carry_gates)
    _maj_into(gates, Y(5), bits[5], CAR(5), TEMP)
    use_temp(gates)
    _maj_into(gates, Y(5), bits[5], CAR(5), TEMP)
    gates.extend(reversed(carry_gates))

def _controlled_add(gates, A, ctrl):
    """y = (y + A) mod 64 if ctrl==1, carries uncomputed."""
    bits = [(A >> i) & 1 for i in range(6)]
    # compute carries C1..C5
    for i in range(5):
        tgt = CAR(i + 1)
        if bits[i] == 0:
            if i > 0:
                gates.append(("CCX", Y(i), CAR(i), tgt))
        else:
            gates.append(("CCX", Y(i), ctrl, tgt))
            if i > 0:
                gates.append(("CCX", CAR(i), Y(i), tgt))
                gates.append(("CCX", CAR(i), ctrl, tgt))
    # update y bits
    for i in range(6):
        if i > 0:
            gates.append(("CX", CAR(i), Y(i)))
        if bits[i] == 1:
            gates.append(("CX", ctrl, Y(i)))
    # uncompute carries, reverse order
    for i in range(4, -1, -1):
        tgt = CAR(i + 1)
        if bits[i] == 0:
            if i > 0:
                gates.append(("CCX", Y(i), CAR(i), tgt))
                gates.append(("CX", CAR(i), tgt))
        else:
            gates.append(("CCX", Y(i), ctrl, tgt))
            if i > 0:
                gates.append(("CCX", CAR(i), ctrl, tgt))
            gates.append(("CX", ctrl, tgt))
            if i > 0:
                gates.append(("CCX", CAR(i), Y(i), tgt))
                gates.append(("CX", CAR(i), tgt))

def build_circuit(P, K):
    gates = []
    if K % P == 0:
        gates.append(("CCX", 0, 1, 7))
        gates.append(("CCX", 0, 1, 7))
        return gates
    # 1. flag = c & (y >= P-K)
    def set_flag(g):
        g.append(("CCX", C, TEMP, FLAG))
    _comparator_ge(gates, P - K, set_flag)
    # 2. add K if c
    _controlled_add(gates, K, C)
    # 3. subtract P (add 64-P) if c & flag
    gates.append(("CCX", C, FLAG, TEMP))
    _controlled_add(gates, (64 - P) % 64, TEMP)
    gates.append(("CCX", C, FLAG, TEMP))
    # 4. uncompute flag: flip iff c & (y_new < K)
    def clear_flag(g):
        g.append(("CX", C, FLAG))
        g.append(("CCX", C, TEMP, FLAG))
    _comparator_ge(gates, K, clear_flag)
    return gates

def circuit_payload(gates):
    parts = []
    for g in gates:
        parts.append(" ".join([g[0]] + [str(x) for x in g[1:]]))
    return ";".join(parts)

def solve_act2(P, K):
    gates = build_circuit(P, K)
    stats = verify_circuit(gates, P, K, C, [Y(i) for i in range(6)], [CAR(i) for i in range(1, 6)] + [FLAG, TEMP])
    payload = circuit_payload(gates)
    if len(payload.encode()) > 3600:
        raise ValueError(f"payload {len(payload.encode())} bytes exceeds 3600")
    return payload, stats

if __name__ == "__main__":
    for P, K in [(47, 10), (64, 7), (63, 62), (33, 1), (50, 49), (17, 5)]:
        payload, stats = solve_act2(P, K)
        print(f"P={P} K={K}: {stats} payload_bytes={len(payload.encode())}")
