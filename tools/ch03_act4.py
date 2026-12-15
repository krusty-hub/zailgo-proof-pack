"""Chapter 03 Act 4 (Tower): GF(2^128) GHASH, field-switch to GF(2^162),
Merkle commitment, tower evaluation and norm fold. All per tower.spec."""
import hashlib, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import ed_verify
from gf2 import gf128_mul, gf162_mul, gf_pow, GF162_MOD
from guardrails import GuardrailError, require_offline_verified

CH03 = pathlib.Path(__file__).resolve().parent.parent / "ch03"

def load_act4():
    root = (CH03 / "etc__edward__ch03__root.pub").read_text().strip()
    anchor = {}
    for line in (CH03 / "srv__ch03__act4__anchor.sig").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            anchor[k.strip()] = v.strip()
    preimage = "\x00".join([
        "endgame/ch03/act4/anchor/v1", anchor["epoch"], anchor["embed_seed"],
        anchor["alphas"], anchor["norm_bound_sq"],
    ]).encode()
    if not ed_verify(root, anchor["signature"], preimage):
        raise GuardrailError("act4 anchor fails under root.pub")
    alphas = [int(x, 16) for x in anchor["alphas"].split(",")]
    rows = []
    for line in (CH03 / "srv__ch03__act4__witness.bin").read_text().splitlines():
        if line.strip():
            rows.append(json.loads(line))
    authentic = {}
    for row in rows:
        if row["signer_pub"].lower() != root.lower():
            continue
        msg = f"endgame/ch03/act4/row/v1\x00{anchor['epoch']}\x00{row['slot']}\x00{row['idx']}\x00{row['w_hex']}".encode()
        if ed_verify(root, row["sig"], msg):
            if row["idx"] in authentic:
                raise GuardrailError(f"duplicate authentic idx {row['idx']}")
            authentic[row["idx"]] = row
    if sorted(authentic) != list(range(16)):
        raise GuardrailError(f"expected 16 authentic rows idx 0..15, got {sorted(authentic)}")
    witnesses = [int(authentic[i]["w_hex"], 16) for i in range(16)]
    w_hexes = [authentic[i]["w_hex"] for i in range(16)]
    return anchor, alphas, witnesses, w_hexes

def commit_values(anchor, alphas, witnesses):
    y_ghash = 0
    for a, w in zip(alphas, witnesses):
        y_ghash ^= gf128_mul(a, w)
    seed_bytes = bytes.fromhex(anchor["embed_seed"])
    basis = []
    for b in range(128):
        material = hashlib.shake_256(
            b"endgame/ch03/act4/embed/v1\x00" + seed_bytes + b"\x00" + str(b).encode()
        ).digest(21)
        basis.append(int.from_bytes(material, "big") & ((1 << 162) - 1))
    w_tilde = []
    for w in witnesses:
        acc = 0
        for b in range(128):
            if (w >> b) & 1:
                acc ^= basis[b]
        w_tilde.append(acc)
    level = [
        hashlib.sha256(f"endgame/ch03/act4/leaf/v1\x00{i}\x00{w_tilde[i]:042x}".encode()).digest()
        for i in range(16)
    ]
    while len(level) > 1:
        level = [
            hashlib.sha256(b"node\x00" + level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return f"{y_ghash:032x}", level[0].hex(), w_tilde

def fold_values(w_tilde, w_hexes, beta_hex, c, norm_bound):
    beta = int(beta_hex, 16)
    tower_eval = 0
    beta_pow = 1
    for i in range(16):
        tower_eval ^= gf162_mul(w_tilde[i], beta_pow)
        beta_pow = gf162_mul(beta_pow, beta)
    f = []
    for j in range(16):
        total = 0
        for i in range(16):
            raw = bytes.fromhex(w_hexes[i])
            b = raw[j] - 256 if raw[j] >= 128 else raw[j]
            total += c[i] * b
        f.append(total)
    norm_sq = sum(x * x for x in f)
    if norm_sq > norm_bound:
        raise GuardrailError(f"norm_sq {norm_sq} exceeds bound {norm_bound}; stop")
    return f"{tower_eval:042x}", f, norm_sq

if __name__ == "__main__":
    anchor, alphas, witnesses, w_hexes = load_act4()
    y_ghash, merkle_root, w_tilde = commit_values(anchor, alphas, witnesses)
    legacy = {}
    for line in (CH03 / "srv__ch03__act4__legacy-ghash.trace").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            legacy[k.strip()] = v.strip()
    print("y_ghash:", y_ghash)
    print("merkle_root:", merkle_root)
    print("differs from legacy decoy:", y_ghash != legacy.get("ghash_eval") and merkle_root != legacy.get("merkle_root"))
    require_offline_verified("ch03-act4-commit", {
        "anchor-verified": True,
        "16-authentic-rows": True,
        "not-legacy-decoy": y_ghash != legacy.get("ghash_eval"),
    })
    (CH03 / "act4_commit.json").write_text(json.dumps({
        "y_ghash": y_ghash, "merkle_root": merkle_root,
        "w_tilde": [f"{x:042x}" for x in w_tilde], "w_hexes": w_hexes,
        "norm_bound_sq": int(anchor["norm_bound_sq"]),
    }, indent=2))
