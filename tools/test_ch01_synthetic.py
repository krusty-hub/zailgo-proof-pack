"""Synthetic end-to-end tests for the Chapter 01 solvers.

Each fixture is generated from the primer recipe itself, then solved with
the production solver. Passing here proves the math and the guardrails;
the live run still re-reads the server man pages and adapts parsers to the
real files before any submission.
"""
import hashlib
import secrets
import struct
import sys

sys.path.insert(0, ".")
from common import B, L, P_FIELD, encode_point, scalarmult
from guardrails import (
    Ch01Budgets,
    GuardrailError,
    assert_command_allowed,
    seal_key_fingerprint,
    verify_presented_fingerprint,
)
import ch01_solvers as S


def check(name, condition):
    assert condition, f"FAIL {name}"
    print(f"PASS {name}")


# ---------------------------------------------------------------- host pin
check(
    "published fingerprint accepted",
    verify_presented_fingerprint("SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"),
)
check(
    "seal key fingerprint differs from published host fingerprint (documented)",
    seal_key_fingerprint() == "SHA256:v5pWI/xxCP+8OKaEr21S4ffmdfacu70ZyaW5y+6qWNY",
)
try:
    verify_presented_fingerprint(seal_key_fingerprint())
    raise AssertionError("seal-key fingerprint was accepted as host fingerprint")
except GuardrailError:
    print("PASS mismatched host fingerprint blocked")

# ---------------------------------------------------------------- Intake I
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

archive_key = Ed25519PrivateKey.generate()
archive_pub = archive_key.public_key().public_bytes_raw().hex()
rows = []
valid_index = 6
for i in range(10):
    row = {"id": f"row-{i}", "desk": "ops", "body": f"dispatch body {i}"}
    frame = S.dispatch_frame(row)
    sig = archive_key.sign(frame)
    if i != valid_index:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    row["sig"] = sig.hex()
    rows.append(row)
log_text = "\n".join(f"{r['id']}\t{r['desk']}\t{r['body']}\t{r['sig']}" for r in rows)
parsed_rows = S.parse_dispatch_log(log_text)
nonce_hex = secrets.token_bytes(32).hex()
act1 = S.intake_act1(parsed_rows, archive_pub, nonce_hex)
check("intake I finds the one valid row", act1["row_id"] == f"row-{valid_index}")
check("intake I command allowed", assert_command_allowed(act1["command"]))

# ---------------------------------------------------------------- Intake II
a_scalar = secrets.randbelow(L - 1) + 1
A_bytes = encode_point(scalarmult(B, a_scalar))
archive_pub2 = A_bytes.hex()
r_nonce = secrets.randbelow(L - 1) + 1
R_bytes = encode_point(scalarmult(B, r_nonce))


def sign_with_r(body, r_val, a_val):
    k = int.from_bytes(hashlib.sha512(R_bytes + A_bytes + body).digest(), "little") % L
    s = (r_val + k * a_val) % L
    return s.to_bytes(32, "little")


reel_body = b"reel message one"
journal_body = b"journal message two"
reel = b"EA01" + struct.pack(">H", len(reel_body)) + reel_body + R_bytes[::-1] + sign_with_r(reel_body, r_nonce, a_scalar)
decoy_body = b"decoy row"
decoy_sig = (R_bytes + sign_with_r(decoy_body, secrets.randbelow(L - 1) + 1, a_scalar)).hex()
journal = "\n".join(
    [
        f"j1\t{journal_body.decode()}\t{R_bytes.hex()}\t{sign_with_r(journal_body, r_nonce, a_scalar).hex()}",
        f"j2\t{decoy_body.decode()}\t{decoy_sig}",
    ]
)
act2 = S.intake_act2(reel, journal, archive_pub2)
check("intake II recovers the scalar", int.from_bytes(bytes.fromhex(act2["scalar_hex"]), "little") == a_scalar)
check("intake II command allowed", assert_command_allowed(act2["command"]))

# ---------------------------------------------------------------- Vault
pubseed = secrets.token_bytes(16)
target_msg = "DECOMMISSION:EDWARD:testnonce123"
target_digits = S.vault_digits(pubseed, target_msg)
(k1, d1), (k2, d2) = S.vault_find_cover_pair(pubseed, target_digits)
check("vault cover pair covers all chains", all(min(x, y) <= t for x, y, t in zip(d1, d2, target_digits)))
chain_secrets = [secrets.token_bytes(32) for _ in range(23)]
endpoints = [S.vault_advance(pubseed, c, chain_secrets[c], 0, 15) for c in range(23)]


def disclose(digits):
    return [S.vault_advance(pubseed, c, chain_secrets[c], 0, digits[c]) for c in range(23)]


forged = S.vault_forge(
    pubseed, target_msg, target_digits,
    [(d1, disclose(d1)), (d2, disclose(d2))], endpoints,
)
check(
    "vault forged values verify at target digits",
    all(S.vault_advance(pubseed, c, forged[c], target_digits[c], 15) == endpoints[c] for c in range(23)),
)
check("vault command allowed", assert_command_allowed(S.vault_command("epoch-1", forged)))

budgets = Ch01Budgets()
budgets.sign_audit(str(k1))
try:
    budgets.sign_audit(str(k1))
    raise AssertionError("duplicate AUDIT sign was not blocked")
except GuardrailError:
    print("PASS duplicate AUDIT sign blocked")

# ---------------------------------------------------------------- Optics
payload = "0123456789abcdef42bd"
image = []
for r in range(5):
    row = []
    for ch in payload:
        row.extend(1 if px == "#" else 0 for px in S.FONT_3X5[ch][r])
        row.append(0)
    image.append(row[:80])
plate_a = [[secrets.randbelow(2) for _ in range(160)] for _ in range(10)]
plate_b = [[plate_a[r][c] ^ image[r // 2][c // 2] for c in range(160)] for r in range(10)]


def to_pbm(grid):
    body = "\n".join(" ".join(str(b) for b in row) for row in grid)
    return f"P1\n160 10\n{body}\n"


downsampled = S.optics_downsample(S.parse_pbm(to_pbm(plate_a).encode()), S.parse_pbm(to_pbm(plate_b).encode()))
# P4 binary variant of plate A must parse identically
p4 = b"P4\n160 10\n" + b"".join(
    bytes(sum(plate_a[r][c + i] << (7 - i) for i in range(8)) for c in range(0, 160, 8))
    for r in range(10)
)
check("optics P4 parser matches P1", S.parse_pbm(p4) == plate_a)
check("pubkey normalizer raw", S.normalize_pubkey_hex(bytes.fromhex(archive_pub)) == archive_pub)
check("pubkey normalizer hex", S.normalize_pubkey_hex(archive_pub.upper()) == archive_pub)
check("hex64 normalizer strips 0x", S.normalize_hex64("0x" + "ab" * 32) == "ab" * 32)
read_payload, glyphs, distances = S.optics_read(downsampled)
check("optics OCR roundtrip", read_payload == payload and all(d == 0 for d in distances))
optics = S.optics_seal(read_payload, glyphs, distances, visually_confirmed=False)
check("optics command allowed", assert_command_allowed(optics["command"]))

# ---------------------------------------------------------------- Witness
bad_leaf = 97
honest_leaves = [encode_point(scalarmult(B, 1000 + i)) for i in range(128)]
forged_leaves = list(honest_leaves)
forged_leaves[bad_leaf] = b"\xff" * 32  # y out of field: cannot decompress


def build_tree(leaves):
    level = [hashlib.sha256(leaf).digest() for leaf in leaves]
    levels = [level]
    while len(level) > 1:
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
        levels.append(level)
    return levels  # levels[0] = leaves hashed, levels[7] = root


tree_a = build_tree(honest_leaves)
tree_b = build_tree(forged_leaves)


def subtree(tree, level, idx):
    # Solver level 6 = first split below root (2 nodes); level 0 = leaf hashes.
    return tree[level][idx].hex()


wbudgets = Ch01Budgets()
witness = S.witness_solve(
    lambda side, level, idx: subtree(tree_a if side == "a" else tree_b, level, idx),
    lambda side, idx: honest_leaves[idx] if side == "a" else forged_leaves[idx],
    {
        "a": tree_a[7][0].hex(), "b": tree_b[7][0].hex(),
        "a_name": "witness-alpha", "b_name": "witness-beta",
    },
    budgets=wbudgets,
)
check("witness finds the tampered leaf", witness["leaf_idx"] == bad_leaf)
check("witness names the liar", witness["liar"] == "witness-beta")
check("witness spends exactly 16 queries", wbudgets.witness_queries.used == 16)
check("witness command allowed", assert_command_allowed(witness["command"]))

# ---------------------------------------------------------------- Gates
y_secret = secrets.randbelow(L - 1) + 1
Y_hex = encode_point(scalarmult(B, y_secret)).hex()
gate = S.gate2_forge(Y_hex, "ctx-test", secrets.token_bytes(32).hex(), historical_R_hexes=[])
check("gate-2 command allowed", assert_command_allowed(gate["command"]))

# ---------------------------------------------------------------- Finale
coeffs = [secrets.randbelow(P_FIELD) for _ in range(6)]


def poly(x):
    return sum(c * pow(x, i, P_FIELD) for i, c in enumerate(coeffs)) % P_FIELD


from common import lagrange_at_zero

check("finale lagrange recovers P(0)", lagrange_at_zero([(x, poly(x)) for x in range(1, 7)], P_FIELD) == coeffs[0])
answers = {1: "aa" * 32, 2: "bb" * 32, 3: "cc" * 32, 4: "dd" * 32}
finale = S.finale_seal(answers, f"{poly(5):064x}", f"{poly(6):064x}")
check("finale command allowed", assert_command_allowed(finale["command"]))

# ---------------------------------------------------------------- Guardrails
blocked = [
    "SUBMIT ATTRIBUTION .quarantine/intake.seal",
    "SIGN DECOMMISSION:EDWARD:x",
    "ATTEST gate-1 " + "00" * 32 + " " + "00" * 32,
    "SUBMIT SCALAR " + (L + 5).to_bytes(33, "little").hex()[:64],
]
for cmd in blocked:
    try:
        assert_command_allowed(cmd)
        raise AssertionError(f"trap command was not blocked: {cmd}")
    except GuardrailError:
        print(f"PASS trap blocked: {cmd[:40]}")

print("ALL CHAPTER 01 SYNTHETIC TESTS PASS")
