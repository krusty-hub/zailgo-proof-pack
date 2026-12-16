"""4x16-QAM demodulator for ZAILGO Ch05 launch broadcast (CH-B PHY).
Spec (guide Ch05 + Ch04 CH-B): sr 48000, 30 baud (1600 samples/symbol),
carriers 1350/2100/2850/3600 Hz (45/70/95/120 cycles/symbol).
Preamble 32 symbols: BARKER13*(2+2i), pilots (2,2i,-2,-2i), SIGIL15.
Data 192 frames. Constellation z = sum_k (2*b_k-1) w^k, w=exp(2pi i/5),
per carrier nibble; carrier 3 nibble = n0^n1^n2 parity.
Method A: boxcar DFT bins via cumulative baseband sums.
Method B: FIR lowpass (windowed sinc) baseband + center sampling.
Both must agree on every nibble; parity must pass 192/192.
"""
import itertools
import json
import pathlib
import wave

import numpy as np

BASE = pathlib.Path(__file__).resolve().parent.parent
CH05 = BASE / "ch05"
SR = 48000
SPS = 1600
CARRIERS = [1350, 2100, 2850, 3600]
BARKER13 = [1, 1, 1, 1, 1, -1, -1, 1, 1, -1, 1, -1, 1]
PILOTS = [2 + 0j, 2j, -2 + 0j, -2j]
W = np.exp(2j * np.pi / 5)
CONST = {}
for bits in itertools.product([0, 1], repeat=4):
    CONST[bits] = sum((2 * b - 1) * (W ** k) for k, b in enumerate(bits))


def load_audio():
    w = wave.open(str(CH05 / "broadcast_audio.wav"), "rb")
    x = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(np.float64) / 32768.0
    return x


def find_onset(x):
    # silence 67-69s; burst onset = first |x|>0.05 after 68.0s
    start = int(68.0 * SR)
    idx = np.argmax(np.abs(x[start:]) > 0.05)
    return start + int(idx)


def baseband_cumsum(x):
    n = np.arange(len(x))
    cums = []
    for f in CARRIERS:
        bb = x * np.exp(-2j * np.pi * f * n / SR)
        cums.append(np.concatenate([[0j], np.cumsum(bb)]))
    return cums


def symbols_boxcar(cums, tau, nsym):
    out = np.zeros((nsym, 4), dtype=complex)
    for c in range(4):
        cs = cums[c]
        for j in range(nsym):
            a = tau + j * SPS
            out[j, c] = (cs[a + SPS] - cs[a]) * 2.0 / SPS
    return out


def symbols_fir(x, tau, nsym):
    # windowed-sinc lowpass, cutoff 60 Hz (symbol rate 30 baud, carriers
    # orthogonal); sample at symbol centers. Independent of boxcar.
    n = np.arange(len(x))
    taps = 4801
    t = np.arange(taps) - taps // 2
    fc = 60.0 / SR
    h = 2 * fc * np.sinc(2 * fc * t) * np.hanning(taps)
    h /= np.sum(h)
    out = np.zeros((nsym, 4), dtype=complex)
    for c, f in enumerate(CARRIERS):
        bb = x * np.exp(-2j * np.pi * f * n / SR)
        y = np.convolve(bb, h, mode="same") * 2.0
        for j in range(nsym):
            center = tau + j * SPS + SPS // 2
            out[j, c] = y[center]
    return out


def timing_search(cums, onset):
    # carrier energy starts ~69.75s; search tau in [69.60, 69.95]s
    taus = np.arange(int(69.60 * SR), int(69.95 * SR))
    score = np.zeros(len(taus))
    barker = np.array(BARKER13, dtype=float)
    pilots = np.array(PILOTS, dtype=complex)
    for c in range(4):
        cs = cums[c]
        idx = taus[:, None] + np.arange(17)[None, :] * SPS
        vals = (cs[idx + SPS] - cs[idx]) * 2.0 / SPS
        s = np.abs(np.sum(vals[:, :13] * barker[None, :] / (2 + 2j), axis=1))
        p = np.abs(np.sum(vals[:, 13:17] * np.conj(pilots)[None, :], axis=1)) / 2.0
        score += s + p
    k = int(np.argmax(score))
    return int(taus[k]), float(score[k])


def gains(syms):
    g = np.zeros(4, dtype=complex)
    for c in range(4):
        num = sum(syms[j, c] * np.conj(BARKER13[j] * (2 + 2j)) for j in range(13))
        num += sum(syms[13 + j, c] * np.conj(PILOTS[j]) for j in range(4))
        den = sum(abs(BARKER13[j] * (2 + 2j)) ** 2 for j in range(13)) + sum(abs(p) ** 2 for p in PILOTS)
        g[c] = num / den
    return g


def decide(syms, g):
    nibbles = []
    dists = []
    for j in range(syms.shape[0]):
        row = []
        for c in range(4):
            z = syms[j, c] / g[c]
            best_bits, best_d = None, 1e18
            for bits, pt in CONST.items():
                d = abs(z - pt)
                if d < best_d:
                    best_d, best_bits = d, bits
            row.append(best_bits)
            dists.append(best_d)
        nibbles.append(row)
    return nibbles, dists


def nibble_val(bits, order):
    if order == "b0lsb":
        return sum(b << k for k, b in enumerate(bits))
    return sum(b << (3 - k) for k, b in enumerate(bits))


def pack_text(nibbles_data, order, bitorder):
    bits_stream = []
    for row in nibbles_data:
        for c in range(3):
            b = row[c]
            seq = b if bitorder == "b0first" else tuple(reversed(b))
            bits_stream.extend(seq)
    out = bytearray()
    for i in range(0, len(bits_stream) - 7, 8):
        byte = 0
        for bit in bits_stream[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def main():
    x = load_audio()
    onset = find_onset(x)
    print(f"onset sample {onset} t={onset/SR:.4f}s")
    cums = baseband_cumsum(x)
    tau, score = timing_search(cums, onset)
    print(f"timing tau={tau} (onset{tau-onset:+d}) score={score:.2f} burst_start_t={tau/SR:.4f}s")
    nsym = 224
    syms_a = symbols_boxcar(cums, tau, nsym)
    g_a = gains(syms_a)
    print("gains A:", [f"{abs(v):.3f}@{np.angle(v, deg=True):.1f}deg" for v in g_a])
    # preamble sanity: decided preamble symbols vs expected
    nib_a, dist_a = decide(syms_a, g_a)
    pre_ok = 0
    for j in range(13):
        expect = (2 + 2j) * BARKER13[j]
        for c in range(4):
            z = syms_a[j, c] / g_a[c]
            if abs(z - expect) < 0.35:
                pre_ok += 1
    print(f"barker symbols within 0.35 of expected: {pre_ok}/52")
    print(f"decision distance A: mean={np.mean(dist_a):.4f} max={np.max(dist_a):.4f}")
    syms_b = symbols_fir(x, tau, nsym)
    g_b = gains(syms_b)
    nib_b, dist_b = decide(syms_b, g_b)
    print(f"decision distance B: mean={np.mean(dist_b):.4f} max={np.max(dist_b):.4f}")
    agree = sum(1 for j in range(nsym) for c in range(4) if nib_a[j][c] == nib_b[j][c])
    print(f"method agreement: {agree}/{nsym*4} nibbles")
    data_a = nib_a[32:]
    print(f"data frames: {len(data_a)}")
    # parity under both nibble orders
    for order in ("b0lsb", "b0msb"):
        ok = 0
        for row in data_a:
            n = [nibble_val(row[c], order) for c in range(4)]
            if n[3] == (n[0] ^ n[1] ^ n[2]):
                ok += 1
        print(f"parity {order}: {ok}/192")
    # packing variants
    for order in ("b0lsb", "b0msb"):
        for bitorder in ("b0first", "b3first"):
            txt = pack_text(data_a, order, bitorder)
            printable = sum(1 for b in txt if 32 <= b < 127 or b in (10,))
            print(f"pack {order}/{bitorder}: printable {printable}/{len(txt)} head={txt[:40]!r}")
    # save intermediates
    inter = {
        "onset": onset, "tau": tau,
        "nibbles_a": [[list(b) for b in row] for row in nib_a],
        "nibbles_b": [[list(b) for b in row] for row in nib_b],
        "agreement": agree,
    }
    (CH05 / "qam_intermediates.json").write_text(json.dumps(inter))
    # best packing: choose variant with max printable
    best = None
    for order in ("b0lsb", "b0msb"):
        for bitorder in ("b0first", "b3first"):
            txt = pack_text(data_a, order, bitorder)
            printable = sum(1 for b in txt if 32 <= b < 127 or b in (10,))
            if best is None or printable > best[0]:
                best = (printable, order, bitorder, txt)
    print(f"\nBEST {best[1]}/{best[2]} printable={best[0]}")
    print(best[3].decode("ascii", "replace"))
    (CH05 / "qam_text.txt").write_bytes(best[3])


if __name__ == "__main__":
    main()
