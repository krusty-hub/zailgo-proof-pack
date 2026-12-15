"""Reversible X/CX/CCX circuit simulator for ZAILGO Chapter 03 Act 2.

The live task: a circuit over at most 16 wires computing
(control, y) -> (control, y + control*K mod P), ancilla returning to 0,
within 260 gates / 3600 bytes / toffoli_count * peak_qubits <= 3200.
This module simulates candidate circuits exhaustively over all 2*P
inputs so a submission is proven before it is sent. Gate list format:
("X", target), ("CX", control, target), ("CCX", c1, c2, target).
"""

LIMITS = {"max_gates": 260, "max_bytes": 3600, "max_volume": 3200}


def simulate(gates, wires):
    """Run gates on a wire-value list (0/1 ints), return final values."""
    state = list(wires)
    for gate in gates:
        op = gate[0]
        if op == "X":
            state[gate[1]] ^= 1
        elif op == "CX":
            if state[gate[1]]:
                state[gate[2]] ^= 1
        elif op == "CCX":
            if state[gate[1]] and state[gate[2]]:
                state[gate[3]] ^= 1
        else:
            raise ValueError(f"unknown gate {op!r}")
    return state


def to_qasm(gates, n_wires):
    lines = [f"qreg q[{n_wires}];"]
    for gate in gates:
        if gate[0] == "X":
            lines.append(f"x q[{gate[1]}];")
        elif gate[0] == "CX":
            lines.append(f"cx q[{gate[1]}],q[{gate[2]}];")
        elif gate[0] == "CCX":
            lines.append(f"ccx q[{gate[1]}],q[{gate[2]}],q[{gate[3]}];")
    return "\n".join(lines) + "\n"


def verify_circuit(gates, P, K, control_wire, y_wires, ancilla_wires):
    """Exhaustive proof over all (control, y) inputs. Returns stats dict.

    y_wires are little-endian (y_wires[0] is the 1s bit). Raises on the
    first failing input so a bad circuit never reaches the server.
    """
    n_wires = max([control_wire] + list(y_wires) + list(ancilla_wires)) + 1
    toffoli_count = sum(1 for g in gates if g[0] == "CCX")
    qasm = to_qasm(gates, n_wires)
    stats = {
        "gates": len(gates),
        "toffoli": toffoli_count,
        "bytes": len(qasm.encode()),
        "volume": toffoli_count * n_wires,
    }
    if stats["gates"] > LIMITS["max_gates"]:
        raise ValueError(f"gate count {stats['gates']} exceeds {LIMITS['max_gates']}")
    if stats["bytes"] > LIMITS["max_bytes"]:
        raise ValueError(f"qasm size {stats['bytes']} exceeds {LIMITS['max_bytes']}")
    if stats["volume"] > LIMITS["max_volume"]:
        raise ValueError(f"toffoli volume {stats['volume']} exceeds {LIMITS['max_volume']}")
    if toffoli_count == 0:
        raise ValueError("circuit must contain at least one Toffoli")
    for control in (0, 1):
        for y in range(P):
            wires = [0] * n_wires
            wires[control_wire] = control
            for i, w in enumerate(y_wires):
                wires[w] = (y >> i) & 1
            out = simulate(gates, wires)
            expected = (y + control * K) % P
            got = sum(out[w] << i for i, w in enumerate(y_wires))
            if got != expected:
                raise ValueError(f"control={control} y={y}: got {got}, expected {expected}")
            if out[control_wire] != control:
                raise ValueError(f"control={control} y={y}: control wire changed")
            if any(out[w] != 0 for w in ancilla_wires):
                raise ValueError(f"control={control} y={y}: ancilla not returned to 0")
    stats["inputs_checked"] = 2 * P
    return stats
