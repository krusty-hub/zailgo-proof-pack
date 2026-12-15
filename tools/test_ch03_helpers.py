"""Synthetic tests for Chapter 03 forward helpers (VDF, GF(2^k), Toffoli)."""
import sys
import time

sys.path.insert(0, ".")
import gf2
import toffoli
import vdf


def check(name, condition):
    assert condition, f"FAIL {name}"
    print(f"PASS {name}")


# VDF on a small modulus, then a timing probe at 2048-bit scale
N = (2**127 - 1) * (2**107 - 1)
ell = vdf.hash_to_prime128(b"zailgo-test-seed")
check("hash_to_prime128 is 128-bit prime", ell.bit_length() == 128 and vdf._is_probable_prime(ell))
y, pi = vdf.vdf_solve(g=5, T=200, N=N, ell=ell)
check("VDF solve self-verifies", vdf.vdf_verify(5, 200, N, ell, y, pi))
check("VDF canonical y", y == min(y, N - y))

big_n = (1 << 2048) - 159  # odd 2048-bit timing modulus (not a real VDF modulus)
start = time.time()
probe = 123456789
for _ in range(20000):
    probe = (probe * probe) % big_n
elapsed = time.time() - start
per_step_us = elapsed / 20000 * 1e6
print(f"INFO 2048-bit squaring: {per_step_us:.2f} us/step, "
      f"2.5M steps ~{per_step_us * 2.5:.1f}s, 45M steps ~{per_step_us * 45:.1f}s "
      f"(gmpy2 available: {vdf._HAS_GMPY2})")

# GF(2^k) arithmetic
check("GF mul by 1", gf2.gf128_mul(0xDEADBEEF, 1) == 0xDEADBEEF)
small_mod = 0b10011  # x^4 + x + 1
check("GF small mul no reduction", gf2.gf_mul(0b101, 0b011, small_mod) == 0b1111)
check("GF small mul reduces x^4", gf2.gf_mul(0b1000, 0b0010, small_mod) == 0b0011)
check("GF pow identity", gf2.gf_pow(0x1234, 0, gf2.GF128_MOD) == 1)
check("GF162 mul by x shifts", gf2.gf162_mul(1, 2) == 2)
basis = [(1 << (i % 162)) ^ (i * 2654435761 % (1 << 162)) for i in range(128)]
check("lift zero witness", gf2.lift_to_gf162(0, basis) == 0)
check("lift bit 3 picks basis 3", gf2.lift_to_gf162(0b1000, basis) == basis[3])

# Toffoli simulator + exhaustive verifier on P=4, K=1
# wires: 0=control, 1=y bit0, 2=y bit1
circuit = [("CCX", 0, 1, 2), ("CX", 0, 1)]
stats = toffoli.verify_circuit(circuit, P=4, K=1, control_wire=0, y_wires=[1, 2], ancilla_wires=[])
check("controlled increment mod 4 verifies", stats["inputs_checked"] == 8)
try:
    toffoli.verify_circuit([("CX", 0, 1)], P=4, K=1, control_wire=0, y_wires=[1, 2], ancilla_wires=[])
    raise AssertionError("circuit without Toffoli was accepted")
except ValueError:
    print("PASS missing-Toffoli circuit rejected")
try:
    toffoli.verify_circuit([("CCX", 0, 1, 2)], P=4, K=1, control_wire=0, y_wires=[1, 2], ancilla_wires=[])
    raise AssertionError("wrong circuit was accepted")
except ValueError:
    print("PASS wrong circuit rejected by exhaustive check")

print("ALL CHAPTER 03 HELPER TESTS PASS")
