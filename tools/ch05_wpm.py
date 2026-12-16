"""Chapter 05 SB-12 WPM solver: QMF analysis/synthesis, depth-6 tree
pruning, TX synthesis, and offline verification.

Receiver (nonce from RX): 3-level Mallat DWT with the exact 8-tap
periodic QMF extracted from tec-fmodem.rv64 memory (H at 0x01008628,
G = mirror), then nonce bits = sign bits of hi(lo3)[:128], MSB-first
packing. Verified byte-exact against sb12-cal.trace and against the
RV64 emulator on http-418.trace RX.

Synthesis: DP-prune the depth-6 packet tree to maximize wholly clear
tiles (must equal 32), place +-1/sqrt(128) on clear tiles in leaf
then time order, synthesize 4 blocks with np.add.at (N<8 wraparound
safe), verify on the final serialized float64 bytes: total energy 1
within 1e-6, clear magnitudes > 0.08, weighted jammed energy < 1%,
self-decode recovers the exact nonce.
"""
import base64
from functools import lru_cache

import numpy as np

H = np.array([
    0.71125146008587858, 0.68943360454644365,
    -0.042206995823725495, 0.061932782854698602,
    0.07050520914355704, -0.077729188068627553,
    -0.032442892219162439, 0.033469581854032794,
], dtype=np.float64)
G = np.array([((-1) ** k) * H[7 - k] for k in range(8)], dtype=np.float64)
AMP = 1.0 / np.sqrt(128.0)


def qmf_ana(x):
    N = len(x)
    half = N // 2
    idx = (2 * np.arange(half)[:, None] + np.arange(8)[None, :]) % N
    return x[idx] @ H, x[idx] @ G


def qmf_syn(lo, hi):
    half = len(lo)
    N = 2 * half
    x = np.zeros(N, dtype=np.float64)
    for i in range(half):
        idx = (2 * i + np.arange(8)) % N
        np.add.at(x, idx, H * lo[i] + G * hi[i])
    return x


def rx_nonce(rx_bytes: bytes) -> bytes:
    assert len(rx_bytes) == 16384, f"RX must be 16384 bytes, got {len(rx_bytes)}"
    x = np.frombuffer(rx_bytes, dtype="<f4").astype(np.float64)
    lo, _ = qmf_ana(x)
    lo, _ = qmf_ana(lo)
    lo, _ = qmf_ana(lo)
    _, hi4 = qmf_ana(lo)
    bits = (hi4[:128] > 0).astype(np.uint8)
    return np.packbits(bits).tobytes()


def unpack_grid(grid_bytes: bytes) -> np.ndarray:
    assert len(grid_bytes) == 512, f"grid must be 512 bytes, got {len(grid_bytes)}"
    g = np.frombuffer(grid_bytes, dtype=np.uint8)
    grid = np.zeros((64, 64), dtype=np.uint8)
    for r in range(64):
        for c in range(64):
            grid[r, c] = (g[r * 8 + (c // 8)] >> (c % 8)) & 1
    return grid


def prune_tree(grid: np.ndarray):
    """Bottom-up DP maximizing wholly clear tiles. Returns (mask, clear_count).
    Mask bits: BFS index (root 0, low 2i+1, high 2i+2), bits 0..62 only;
    descendants of leaves and bit 63 stay zero by construction."""
    @lru_cache(None)
    def dp(d, c0):
        W = 64 >> d
        T = 1 << d
        clear_here = sum(1 for t in range(W) if grid[t * T:(t + 1) * T, c0:c0 + W].sum() == 0)
        if d == 6:
            return clear_here, False
        l, _ = dp(d + 1, c0)
        r, _ = dp(d + 1, c0 + W // 2)
        return (l + r, True) if (l + r > clear_here) else (clear_here, False)

    total, _ = dp(0, 0)
    mask = [0]

    def build(idx, d, c0):
        W = 64 >> d
        if dp(d, c0)[1]:
            mask[0] |= 1 << idx
            build(2 * idx + 1, d + 1, c0)
            build(2 * idx + 2, d + 1, c0 + W // 2)

    build(0, 0, 0)
    m = mask[0]
    assert (m >> 63) == 0, "mask bit 63 must be zero"
    # unreachable-node hygiene: every set bit's ancestors must be set
    for idx in range(63):
        if (m >> idx) & 1 and idx > 0:
            assert (m >> ((idx - 1) // 2)) & 1, f"mask bit {idx} set under unsplit parent"
    return m, total


def leaves_of(mask):
    out = []

    def rec(idx, d, c0):
        W = 64 >> d
        if d < 6 and ((mask >> idx) & 1):
            rec(2 * idx + 1, d + 1, c0)
            rec(2 * idx + 2, d + 1, c0 + W // 2)
        else:
            out.append((d, c0, W))

    rec(0, 0, 0)
    return out


def tile_clear(grid, d, c0, t):
    W = 64 >> d
    T = 1 << d
    return grid[t * T:(t + 1) * T, c0:c0 + W].sum() == 0


def tile_occupancy(grid, d, c0, t):
    W = 64 >> d
    T = 1 << d
    return float(grid[t * T:(t + 1) * T, c0:c0 + W].mean())


def synthesize_block(bits32, grid, mask):
    leaf_vecs = []
    pos = [0]
    for d, c0, W in leaves_of(mask):
        v = np.zeros(W, dtype=np.float64)
        for t in range(W):
            if tile_clear(grid, d, c0, t):
                v[t] = AMP if bits32[pos[0]] else -AMP
                pos[0] += 1
        leaf_vecs.append(v)
    assert pos[0] == 32, f"expected 32 clear tiles, placed {pos[0]}"
    it = iter(leaf_vecs)

    def rec(idx, d):
        if d < 6 and ((mask >> idx) & 1):
            return qmf_syn(rec(2 * idx + 1, d + 1), rec(2 * idx + 2, d + 1))
        return next(it)

    return rec(0, 0)


def analyze_block(block, mask):
    out = []

    def rec(vec, idx, d, c0):
        W = len(vec)
        if d < 6 and ((mask >> idx) & 1):
            lo, hi = qmf_ana(vec)
            rec(lo, 2 * idx + 1, d + 1, c0)
            rec(hi, 2 * idx + 2, d + 1, c0 + W // 2)
        else:
            out.append((d, c0, W, vec))

    rec(block, 0, 0, 0)
    return out


def solve_frame(slots: str, grid_bytes: bytes, rx_bytes: bytes):
    """Returns (nonce_hex, mask_hex, tx_b64, report dict). All checks
    run on the final serialized TX bytes before returning."""
    assert len(slots) == 4 and sorted(slots) == ["0", "1", "2", "3"], f"bad slots {slots!r}"
    nonce = rx_nonce(rx_bytes)
    grid = unpack_grid(grid_bytes)
    jam = int(grid.sum())
    mask, clear_count = prune_tree(grid)
    assert clear_count == 32, f"expected 32 wholly clear tiles, DP found {clear_count}"
    blocks = []
    for s_ch in slots:
        q = int(s_ch)
        qbytes = nonce[4 * q:4 * q + 4]
        bits = [(qbytes[i // 8] >> (7 - (i % 8))) & 1 for i in range(32)]
        blocks.append(synthesize_block(bits, grid, mask))
    tx = np.concatenate(blocks).astype("<f8")
    tx_bytes = tx.tobytes()
    tx_b64 = base64.b64encode(tx_bytes).decode("ascii")
    # Verify on final serialized samples (decode base64 back)
    tx2 = np.frombuffer(base64.b64decode(tx_b64), dtype="<f8")
    assert tx2.tobytes() == tx_bytes
    energy = float(np.sum(tx2 ** 2))
    assert abs(energy - 1.0) < 1e-6, f"TX energy {energy} outside 1e-6"
    rec = bytearray(16)
    jam_e = 0.0
    min_mag = 1e9
    max_jam_mag = 0.0
    for b_idx, s_ch in enumerate(slots):
        q = int(s_ch)
        rec_bits = []
        for d, c0, W, vec in analyze_block(tx2[64 * b_idx:64 * (b_idx + 1)], mask):
            for t in range(W):
                occ = tile_occupancy(grid, d, c0, t)
                jam_e += occ * float(vec[t] ** 2)
                if occ == 0.0:
                    min_mag = min(min_mag, abs(float(vec[t])))
                    rec_bits.append(1 if vec[t] > 0 else 0)
                else:
                    max_jam_mag = max(max_jam_mag, abs(float(vec[t])))
        assert len(rec_bits) == 32
        for i, b in enumerate(rec_bits):
            if b:
                rec[4 * q + (i // 8)] |= 1 << (7 - (i % 8))
    assert bytes(rec) == nonce, "self-decode nonce mismatch"
    assert min_mag > 0.08, f"clear magnitude {min_mag} <= 0.08"
    assert jam_e < 0.01, f"jammed energy {jam_e} >= 1%"
    report = {
        "jam_cells": jam,
        "clear_tiles": clear_count,
        "mask_hex": f"{mask:016x}",
        "energy_serialized": energy,
        "jammed_energy": jam_e,
        "min_clear_mag": min_mag,
        "max_jammed_mag": max_jam_mag,
        "tx_bytes": len(tx_bytes),
        "tx_b64_len": len(tx_b64),
        "nonce_hex": nonce.hex(),
        "self_decode_ok": True,
    }
    return nonce.hex(), f"{mask:016x}", tx_b64, report


def parse_trace(path):
    data = open(path, "rb").read()
    assert len(data) == 16916, f"trace must be 16916 bytes, got {len(data)}"
    return data[:4], data[4:20], data[20:20 + 16384], data[20 + 16384:]


if __name__ == "__main__":
    import json
    import pathlib

    ch05 = pathlib.Path(__file__).resolve().parent.parent / "ch05"
    tid, nonce, rx, grid = parse_trace(ch05 / "sb12-cal.trace")
    print("trace id", tid, "nonce", nonce.hex())
    assert rx_nonce(rx) == nonce
    print("receiver: Python nonce == trace nonce")
    for slots in ("0123", "2031", "3210", "1032"):
        n_hex, m_hex, tx_b64, rep = solve_frame(slots, grid, rx)
        print(f"slots={slots} mask={m_hex} " + json.dumps(rep))
    print("CAL ROUNDTRIP PASS")
