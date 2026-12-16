"""Offline tests for the Chapter 05 WPM solver and ch05 verb gating.

No network, no server contact, no billable sends.
"""
import base64
import pathlib
import sys

import numpy as np

sys.path.insert(0, ".")
from ch05_wpm import (
    leaves_of, parse_trace, prune_tree, rx_nonce, solve_frame, unpack_grid,
)
from guardrails import GuardrailError
from step_client import FINAL_VERBS_CH05, StepState

CH05 = pathlib.Path(__file__).resolve().parent.parent / "ch05"
CAP = "ab" * 32
NONCE = "0123456789abcdef"
SESSION = "sess-05"


def test_receiver_matches_trace():
    tid, nonce, rx, grid = parse_trace(CH05 / "sb12-cal.trace")
    assert tid == b"SB12"
    assert rx_nonce(rx) == nonce
    tid2, nonce2, rx2, _ = parse_trace(CH05 / "http-418.trace")
    assert rx_nonce(rx2) == nonce2
    print("PASS receiver reproduces both trace nonces")


def test_cal_roundtrip_all_slots():
    _, nonce, rx, grid = parse_trace(CH05 / "sb12-cal.trace")
    g = unpack_grid(grid)
    assert int(g.sum()) == 2048
    mask, clear = prune_tree(g)
    assert clear == 32
    assert (mask >> 63) == 0
    for slots in ("0123", "2031", "3210", "1032", "2301"):
        n_hex, m_hex, tx_b64, rep = solve_frame(slots, grid, rx)
        assert n_hex == nonce.hex()
        assert len(base64.b64decode(tx_b64)) == 2048
        assert rep["self_decode_ok"] and rep["min_clear_mag"] > 0.08
        assert abs(rep["energy_serialized"] - 1.0) < 1e-6
        assert rep["jammed_energy"] < 0.01
    print("PASS cal roundtrip: 32 clear, energy 1, jammed <1%, self-decode exact")


def test_mask_hygiene():
    _, _, _, grid = parse_trace(CH05 / "sb12-cal.trace")
    mask, _ = prune_tree(unpack_grid(grid))
    split = {i for i in range(63) if (mask >> i) & 1}
    for i in split:
        if i > 0:
            assert ((i - 1) // 2) in split, f"bit {i} set under unsplit parent"
    leaves = leaves_of(mask)
    assert sum(W for _, _, W in leaves) == 64
    print("PASS mask hygiene: bit 63 zero, no split under unsplit parent, leaves tile 64")


def test_step_line_format():
    _, _, rx, grid = parse_trace(CH05 / "sb12-cal.trace")
    token = "ab" * 32
    n_hex, m_hex, tx_b64, _ = solve_frame("2031", grid, rx)
    line = f"STEP {token} {n_hex} {m_hex} {tx_b64}"
    parts = line.split(" ")
    assert parts[0] == "STEP" and len(parts) == 5
    assert len(parts[1]) == 64 and len(parts[2]) == 32 and len(parts[3]) == 16
    assert len(parts[4]) == 2732
    print(f"PASS STEP line format: 5 fields, {len(line)} chars")


def test_random_grids_robustness():
    rng = np.random.default_rng(20261216)
    # Unstructured random grids have no wholly clear tile at any depth:
    # server grids are constructed (cal grid proves it). DP must say 0.
    for _ in range(8):
        cells = rng.choice(4096, size=2048, replace=False)
        g = np.zeros((64, 64), dtype=np.uint8)
        g.flat[cells] = 1
        _, clear = prune_tree(g)
        assert clear == 0, f"random grid unexpectedly has {clear} clear tiles"
    # Constructed grids: random tree, plant exactly 32 clear tiles
    # (2048 clear cells), jam the rest. DP must recover 32 and the
    # full solve must roundtrip.
    _, nonce, rx, _ = parse_trace(CH05 / "sb12-cal.trace")
    for trial in range(6):
        tiles = []

        def split(d, c0):
            W = 64 >> d
            if d == 6 or (d >= 2 and rng.random() < 0.45):
                tiles.append((d, c0, W))
                return
            split(d + 1, c0)
            split(d + 1, c0 + W // 2)

        split(0, 0)
        all_tiles = [(d, c0, W, t) for d, c0, W in tiles for t in range(W)]
        assert len(all_tiles) >= 32
        chosen = [all_tiles[i] for i in rng.choice(len(all_tiles), size=32, replace=False)]
        g = np.ones((64, 64), dtype=np.uint8)
        for d, c0, W, t in chosen:
            T = 1 << d
            g[t * T:(t + 1) * T, c0:c0 + W] = 0
        assert int(g.sum()) == 2048
        grid_bytes = np.packbits(g.reshape(64, 8, 8)[:, :, ::-1].reshape(64, 64), axis=1).tobytes()
        assert (unpack_grid(grid_bytes) == g).all()
        n_hex, _, _, rep = solve_frame("2031", grid_bytes, rx)
        assert n_hex == nonce.hex() and rep["clear_tiles"] == 32 and rep["self_decode_ok"]
    print("PASS robustness: random grids give 0 clear (constructed-grid dependence), "
          "6 planted grids solve to 32 with exact roundtrip")


def test_ch05_verbs_gated():
    for verb in ("OPEN", "STEP", "CLEAR", "HALL"):
        assert verb in FINAL_VERBS_CH05
        st = StepState("ch05", CAP, NONCE, SESSION)
        try:
            st.sign(f"{verb} deadbeef")
        except GuardrailError:
            continue
        raise AssertionError(f"ch05 {verb} must require offline checks")
    # OPEN stays free in ch04
    st = StepState("ch04", CAP, NONCE, SESSION)
    assert st.sign("OPEN").startswith("STEP OPEN ")
    print("PASS ch05 OPEN/STEP/CLEAR/HALL gated; ch04 OPEN stays free")


if __name__ == "__main__":
    test_receiver_matches_trace()
    test_cal_roundtrip_all_slots()
    test_mask_hygiene()
    test_step_line_format()
    test_random_grids_robustness()
    test_ch05_verbs_gated()
    print("ALL CH05 WPM TESTS PASS")
