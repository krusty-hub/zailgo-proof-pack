"""Decode VT520 kinetic snow scope capture -> tape gateway path.
Two independent methods:
 A) guide method: backward+forward agreement max, threshold 0.42
 B) shift-search method: per-frame best dx in -3..3 by match count;
    foreground = cells disagreeing with both neighbors under their
    best shifts; threshold by agreement rate
Frames grouped by >20ms inter-chunk pauses.
"""
import base64
import json
import pathlib
import re
import sys

import numpy as np

BASE = pathlib.Path(__file__).resolve().parent.parent
CH05 = BASE / "ch05"


def load_frames(path):
    chunks = [(c["t"], base64.b64decode(c["b64"])) for c in json.loads(path.read_text())]
    # find scope region: after CONNECT 9600/SB12-SCOPE marker
    raw_all = b"".join(c for _, c in chunks)
    marker = raw_all.find(b"SB12-SCOPE")
    print("scope marker at byte", marker, "of", len(raw_all))
    # rebuild chunk list from marker onward
    pos = 0
    scoped = []
    for t, c in chunks:
        end = pos + len(c)
        if end > marker:
            scoped.append((t, c[max(0, marker - pos):]))
        pos = end
    # group by >20ms pauses
    groups = []
    cur = bytearray()
    last_t = None
    for t, c in scoped:
        if last_t is not None and t - last_t > 0.020 and cur:
            groups.append(bytes(cur))
            cur = bytearray()
        cur += c
        last_t = t
    if cur:
        groups.append(bytes(cur))
    grid = np.full((24, 80), 32, dtype=np.uint8)
    frames = []
    pat = re.compile(rb"\x1b\[(\d+);(\d+)H(.)", re.S)
    for raw in groups:
        hits = 0
        for m in pat.finditer(raw):
            r, c, ch = int(m.group(1)) - 1, int(m.group(2)) - 1, m.group(3)[0]
            if 0 <= r < 24 and 0 <= c < 80:
                grid[r, c] = ch
                hits += 1
        if hits > 50:
            frames.append(grid.copy())
    return frames


def best_dx(cur, prev):
    best, bestn = 0, -1
    for dx in range(-3, 4):
        n = int(np.sum(cur == np.roll(prev, dx, axis=1)))
        if n > bestn:
            best, bestn = dx, n
    return best, bestn


def render(score, thresh, label):
    print(f"--- {label} (thresh {thresh}) ---")
    lines = []
    for y in range(24):
        line = "".join("#" if score[y, x] < thresh else " " for x in range(80)).rstrip()
        lines.append(line)
        if line.strip():
            print(f"{y:02d}|{line}")
    return lines


def main():
    src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else CH05 / "modem_chunks.json"
    frames = load_frames(src)
    print(f"frames: {len(frames)}")
    if len(frames) < 10:
        print("TOO FEW FRAMES")
        return
    # Method A (guide)
    acc_bwd = np.zeros((24, 80))
    acc_fwd = np.zeros((24, 80))
    dxs = []
    for t in range(1, len(frames) - 1):
        d1 = -1 if np.sum(frames[t] == np.roll(frames[t - 1], -1, axis=1)) >= np.sum(frames[t] == np.roll(frames[t - 1], -2, axis=1)) else -2
        d2 = -1 if np.sum(frames[t + 1] == np.roll(frames[t], -1, axis=1)) >= np.sum(frames[t + 1] == np.roll(frames[t], -2, axis=1)) else -2
        dxs.append(d1)
        acc_bwd += (frames[t] == np.roll(frames[t - 1], d1, axis=1))
        acc_fwd += (frames[t] == np.roll(frames[t + 1], -d2, axis=1))
    score_a = np.maximum(acc_bwd, acc_fwd) / (len(frames) - 2)
    render(score_a, 0.42, "Method A guide")
    # Method B (shift search -3..3)
    agree = np.zeros((24, 80))
    counts = np.zeros((24, 80))
    for t in range(1, len(frames) - 1):
        db, _ = best_dx(frames[t], frames[t - 1])
        df, _ = best_dx(frames[t + 1], frames[t])
        b = (frames[t] == np.roll(frames[t - 1], db, axis=1)).astype(float)
        f = (frames[t] == np.roll(frames[t + 1], -df, axis=1)).astype(float)
        agree += np.maximum(b, f)
        counts += 1
    score_b = agree / np.maximum(counts, 1)
    render(score_b, 0.42, "Method B shift-search")
    print("dx distribution (method A):", {d: dxs.count(d) for d in sorted(set(dxs))})
    np.savez(CH05 / "scope_scores.npz", score_a=score_a, score_b=score_b)


if __name__ == "__main__":
    main()
