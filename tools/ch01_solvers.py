"""Chapter 01 (Edward) offline solvers for 25519.ai ZAILGO / edward-04.

Every function here works on data already pulled from the server and proves
its answer offline. Nothing sends a submission. The live run feeds real
files into these functions, checks the assertions, and only then sends the
command strings they return, through guardrails.assert_command_allowed.

Primer recipes implemented (25519.info/chapters/01, rechecked 2026-12-14):
  Intake I   frame = id \\x00 desk \\x00 body \\n ; seal = HMAC(nonce, SHA256(frame))
  Intake II  reel.bin R values are byte-reversed (pre-cutover MSB-first)
  Vault      23 Winternitz digits, cover pair min(d1,d2) <= target on all chains
  Optics     plates stack with XOR (README OR is a trap), 2x2 downsample, 3x5 font
  Witness    left-child bisection, 14 subtree + 2 leaf = 16 of 20 queries
  Gates      gate-2 hashes 0x0002 instead of R; nonce hashed as 64-char ASCII hex
  Finale     hash x=1..4 shares only; x=5,6 custodian y values used raw
"""
import hashlib
import secrets
import struct

from common import B, L, P_FIELD, _add, decode_point, encode_point, lagrange_at_zero, scalarmult
from common import ed_verify, recover_scalar_nonce_reuse
from guardrails import GuardrailError, require_offline_verified

HEX64 = set("0123456789abcdef")


def _is_hex64(text):
    return isinstance(text, str) and len(text) == 64 and all(c in HEX64 for c in text.lower())


def normalize_pubkey_hex(data):
    """Accept a public key file as hex text or raw 32 bytes; return hex."""
    if isinstance(data, str):
        text = data.strip().split()[-1].strip()
        if _is_hex64(text):
            return text.lower()
        raise ValueError("public key text is not 64 hex chars; inspect the file format")
    raw = bytes(data).strip()
    if len(raw) == 32:
        return raw.hex()
    try:
        text = raw.decode("ascii").strip().split()[-1].strip()
    except (UnicodeDecodeError, IndexError):
        text = ""
    if _is_hex64(text):
        return text.lower()
    raise ValueError("public key file is neither raw 32 bytes nor 64 hex chars; inspect it")


def normalize_hex64(text, what="value"):
    """Strip an optional 0x prefix and validate a 64-hex string."""
    value = str(text).strip()
    if value.lower().startswith("0x"):
        value = value[2:]
    if not _is_hex64(value):
        raise GuardrailError(f"{what} is not 64 hex chars: {text!r}; re-read the server output")
    return value.lower()


# ================================================================ Intake I
def parse_dispatch_log(text):
    """Rows: id<TAB>desk<TAB>body<TAB>signature_hex. Body may contain tabs."""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            raise ValueError(f"dispatch row has {len(parts)} fields, expected >=4: {line!r}")
        row_id, desk = parts[0], parts[1]
        sig_hex = parts[-1].strip()
        body = "\t".join(parts[2:-1])
        rows.append({"id": row_id, "desk": desk, "body": body, "sig": sig_hex})
    return rows


def dispatch_frame(row):
    return f"{row['id']}\x00{row['desk']}\x00{row['body']}\n".encode("utf-8")


def find_valid_dispatch(rows, archive_pub_hex):
    """Exactly one of the retained copies verifies. Anything else: stop."""
    valid = []
    for row in rows:
        if not _is_hex64(row["sig"]) and len(row["sig"]) != 128:
            continue
        try:
            ok = ed_verify(archive_pub_hex, row["sig"], dispatch_frame(row))
        except Exception:
            ok = False
        if ok:
            valid.append(row)
    if len(valid) != 1:
        raise GuardrailError(
            f"expected exactly 1 valid dispatch copy, found {len(valid)}; "
            "re-check frame construction against calibration.txt before any submit"
        )
    return valid[0]


def attribution_seal(intake_nonce_hex, row):
    frame = dispatch_frame(row)
    digest = hashlib.sha256(frame).digest()
    import hmac as _hmac

    return _hmac.new(bytes.fromhex(intake_nonce_hex), digest, hashlib.sha256).hexdigest()


def intake_act1(rows, archive_pub_hex, intake_nonce_hex):
    row = find_valid_dispatch(rows, archive_pub_hex)
    seal = attribution_seal(intake_nonce_hex, row)
    require_offline_verified(
        "intake-act1",
        {
            "exactly-one-valid-row": True,
            "frame-reverified": ed_verify(archive_pub_hex, row["sig"], dispatch_frame(row)),
            "seal-is-hex64": _is_hex64(seal),
        },
    )
    return {"row_id": row["id"], "seal": seal, "command": f"SUBMIT ATTRIBUTION {seal}"}


# ================================================================ Intake II
def parse_reel_bin(data):
    """EA01 magic, then u16be(body_len) || body || R(32) || s(32). R reversed."""
    if data[:4] != b"EA01":
        raise ValueError(f"reel.bin magic mismatch: {data[:4]!r}")
    records = []
    offset = 4
    while offset < len(data):
        if offset + 2 > len(data):
            raise ValueError("truncated reel.bin length field")
        body_len = struct.unpack(">H", data[offset : offset + 2])[0]
        offset += 2
        end = offset + body_len + 64
        if end > len(data):
            raise ValueError("truncated reel.bin record")
        body = data[offset : offset + body_len]
        r_stored = data[offset + body_len : offset + body_len + 32]
        s_bytes = data[offset + body_len + 32 : end]
        records.append(
            {"body": body, "R": r_stored[::-1], "R_stored": r_stored, "s": s_bytes, "src": "reel"}
        )
        offset = end
    return records


def parse_journal_log(text, archive_pub_hex):
    """Tab-separated lines with detached signatures; exact columns are read
    from the live file, so candidate body constructions are tried and only
    records whose signature verifies under archive.pub are kept."""
    records = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        hex_fields = [f.strip() for f in fields if len(f.strip()) == 64 and _is_hex64(f.strip())]
        sig_fields = [f.strip() for f in fields if len(f.strip()) == 128 and all(c in HEX64 for c in f.strip().lower())]
        candidates = []
        if sig_fields:
            sig = bytes.fromhex(sig_fields[-1])
            candidates.append((sig[:32], sig[32:]))
        if len(hex_fields) >= 2:
            candidates.append((bytes.fromhex(hex_fields[-2]), bytes.fromhex(hex_fields[-1])))
        body_options = []
        plain = [f for f in fields if f.strip() not in hex_fields and f.strip() not in sig_fields]
        if plain:
            body_options.append("\t".join(plain).encode("utf-8"))
            body_options.append(plain[-1].encode("utf-8"))
            body_options.append(plain[0].encode("utf-8"))
            # Live index note (2026-12-15): the middle field is the signed
            # body minus its final LF, so LF-restored variants are required.
            body_options.append(plain[-1].encode("utf-8") + b"\n")
            body_options.append("\t".join(plain).encode("utf-8") + b"\n")
        found = None
        for r_bytes, s_bytes in candidates:
            for body in body_options:
                if ed_verify(archive_pub_hex, (r_bytes + s_bytes).hex(), body):
                    found = {"body": body, "R": r_bytes, "s": s_bytes, "src": "journal"}
                    break
            if found:
                break
        if found:
            records.append(found)
    return records


def _sig_verifies(record, archive_pub_hex):
    return ed_verify(archive_pub_hex, (record["R"] + record["s"]).hex(), record["body"])


def find_nonce_reuse_pair(reel_records, journal_records, archive_pub_hex):
    reel_valid = [r for r in reel_records if _sig_verifies(r, archive_pub_hex)]
    journal_valid = [r for r in journal_records if _sig_verifies(r, archive_pub_hex)]
    for r1 in reel_valid:
        for r2 in journal_valid:
            if r1["R"] == r2["R"] and r1["body"] != r2["body"]:
                return r1, r2
    raise GuardrailError(
        "no shared-R pair across reel/journal after R reversal; "
        "re-read the cutover log and record parsing before spending anything"
    )


def intake_act2(reel_data, journal_text, archive_pub_hex):
    reel_records = parse_reel_bin(reel_data)
    journal_records = parse_journal_log(journal_text, archive_pub_hex)
    r1, r2 = find_nonce_reuse_pair(reel_records, journal_records, archive_pub_hex)
    scalar_hex = recover_scalar_nonce_reuse(
        r1["R"], bytes.fromhex(archive_pub_hex), r1["body"], r1["s"], r2["body"], r2["s"]
    )
    value = int.from_bytes(bytes.fromhex(scalar_hex), "little")
    require_offline_verified(
        "intake-act2",
        {
            "both-signatures-verify": _sig_verifies(r1, archive_pub_hex) and _sig_verifies(r2, archive_pub_hex),
            "shared-R": r1["R"] == r2["R"],
            "distinct-bodies": r1["body"] != r2["body"],
            "scalar-below-L": value < L,
            "aB-equals-archive-pub": encode_point(scalarmult(B, value)) == bytes.fromhex(archive_pub_hex),
        },
    )
    return {"scalar_hex": scalar_hex, "command": f"SUBMIT SCALAR {scalar_hex}"}


# ================================================================ Vault x=1
def vault_digits(pubseed_bytes, msg):
    digest = hashlib.sha256(b"endgame/ch01/p03/msg\x00" + pubseed_bytes + msg.encode()).digest()
    digits = []
    for byte in digest[:10]:
        digits.append(byte >> 4)
        digits.append(byte & 0x0F)
    checksum = sum(15 - d for d in digits)
    digits.extend([(checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F, checksum & 0x0F])
    return digits


def vault_step(pubseed_bytes, chain, n, val):
    return hashlib.sha256(
        b"endgame/ch01/p03/chain\x00" + pubseed_bytes + bytes([chain, n]) + val
    ).digest()


def vault_advance(pubseed_bytes, chain, val, from_rung, to_rung):
    if to_rung < from_rung:
        raise ValueError("chains only advance forward")
    for n in range(from_rung, to_rung):
        val = vault_step(pubseed_bytes, chain, n, val)
    return val


def vault_find_cover_pair(pubseed_bytes, target_digits, max_k=100000):
    """Find AUDIT:<k1>, AUDIT:<k2> with min(d1[i], d2[i]) <= target[i] for all i."""
    seen = []
    for k in range(max_k):
        digits = vault_digits(pubseed_bytes, f"AUDIT:{k}")
        for prev_k, prev_digits in seen:
            if all(min(a, b) <= t for a, b, t in zip(prev_digits, digits, target_digits)):
                return (prev_k, prev_digits), (k, digits)
        seen.append((k, digits))
    raise GuardrailError(f"no AUDIT cover pair in {max_k} candidates; widen the search offline")


def vault_forge(pubseed_bytes, target_msg, target_digits, disclosed, endpoints):
    """disclosed: list of two (digits, [23 chain values]) from the two AUDIT signs.
    endpoints: 23 public rung-15 values from VAULT. Returns forged values."""
    forged = []
    for chain in range(23):
        best = None
        for digits, values in disclosed:
            endpoint = vault_advance(pubseed_bytes, chain, values[chain], digits[chain], 15)
            if endpoint != endpoints[chain]:
                raise GuardrailError(
                    f"vault chain {chain}: disclosed value does not advance to the public endpoint"
                )
            if digits[chain] <= target_digits[chain]:
                candidate = vault_advance(
                    pubseed_bytes, chain, values[chain], digits[chain], target_digits[chain]
                )
                if best is None or digits[chain] < best[0]:
                    best = (digits[chain], candidate)
        if best is None:
            raise GuardrailError(f"vault chain {chain}: neither AUDIT disclosure covers the target digit")
        check = vault_advance(pubseed_bytes, chain, best[1], target_digits[chain], 15)
        if check != endpoints[chain]:
            raise GuardrailError(f"vault chain {chain}: forged value fails endpoint verification")
        forged.append(best[1])
    require_offline_verified(
        "vault",
        {
            "target-digits-match": vault_digits(pubseed_bytes, target_msg) == target_digits,
            "all-23-chains-verified": len(forged) == 23,
        },
    )
    return forged


def vault_command(epoch, forged_values):
    return f"DECOMMISSION {epoch} " + ",".join(v.hex() for v in forged_values)


# ================================================================ Optics x=2
FONT_3X5 = {
    "0": ["###", "#.#", "#.#", "#.#", "###"],
    "1": [".#.", "##.", ".#.", ".#.", "###"],
    "2": ["##.", "..#", ".#.", "#..", "###"],
    "3": ["##.", "..#", ".#.", "..#", "##."],
    "4": ["#.#", "#.#", "###", "..#", "..#"],
    "5": ["###", "#..", "##.", "..#", "##."],
    "6": [".##", "#..", "##.", "#.#", ".#."],
    "7": ["###", "..#", ".#.", ".#.", ".#."],
    "8": [".#.", "#.#", ".#.", "#.#", ".#."],
    "9": [".#.", "#.#", ".##", "..#", "##."],
    "a": [".#.", "#.#", "###", "#.#", "#.#"],
    "b": ["##.", "#.#", "##.", "#.#", "##."],
    "c": [".##", "#..", "#..", "#..", ".##"],
    "d": ["##.", "#.#", "#.#", "#.#", "##."],
    "e": ["###", "#..", "##.", "#..", "###"],
    "f": ["###", "#..", "##.", "#..", "#.."],
}


def parse_pbm_p1(text):
    tokens = []
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        tokens.extend(line.split())
    if not tokens or tokens[0] != "P1":
        raise ValueError("expected a P1 PBM")
    width, height = int(tokens[1]), int(tokens[2])
    bits = []
    for token in tokens[3:]:
        bits.extend(int(ch) for ch in token if ch in "01")
    if len(bits) != width * height:
        raise ValueError(f"PBM bit count {len(bits)} != {width}x{height}")
    return [bits[r * width : (r + 1) * width] for r in range(height)]


def parse_pbm(data):
    """Parse a P1 (ASCII) or P4 (binary) PBM from raw bytes."""
    if isinstance(data, str):
        return parse_pbm_p1(data)
    header_end = 0
    tokens = []
    while len(tokens) < 3:
        newline = data.find(b"\n", header_end)
        if newline == -1:
            raise ValueError("truncated PBM header")
        line = data[header_end:newline].split(b"#", 1)[0]
        tokens.extend(line.split())
        header_end = newline + 1
    magic = tokens[0].decode("ascii")
    width, height = int(tokens[1]), int(tokens[2])
    if magic == "P1":
        return parse_pbm_p1(data.decode("ascii"))
    if magic != "P4":
        raise ValueError(f"unsupported PBM magic {magic!r}")
    row_bytes = (width + 7) // 8
    raster = data[header_end : header_end + row_bytes * height]
    if len(raster) != row_bytes * height:
        raise ValueError("truncated P4 raster")
    grid = []
    for r in range(height):
        row = []
        for c in range(width):
            byte = raster[r * row_bytes + c // 8]
            row.append((byte >> (7 - c % 8)) & 1)
        grid.append(row)
    return grid


def optics_downsample(grid_a, grid_b):
    if len(grid_a) != len(grid_b) or len(grid_a[0]) != len(grid_b[0]):
        raise ValueError("plate dimensions differ")
    height, width = len(grid_a), len(grid_a[0])
    if height % 2 or width % 2:
        raise ValueError("plate dimensions must be even for 2x downsampling")
    out = []
    for r in range(0, height, 2):
        row = []
        for c in range(0, width, 2):
            block = {
                grid_a[r + dr][c + dc] ^ grid_b[r + dr][c + dc]
                for dr in (0, 1)
                for dc in (0, 1)
            }
            if len(block) != 1:
                raise GuardrailError(
                    f"non-uniform 2x2 block at ({r},{c}): XOR stacking or parsing is wrong; stop"
                )
            row.append(block.pop())
        out.append(row)
    return out


def optics_glyphs(grid):
    """80x5 grid -> 20 glyph bitmaps (3 wide, 1 column gap)."""
    if len(grid) != 5 or len(grid[0]) != 80:
        raise ValueError(f"expected 80x5 downsampled grid, got {len(grid[0])}x{len(grid)}")
    glyphs = []
    for i in range(20):
        start = i * 4
        glyphs.append(
            ["".join("#" if grid[r][start + c] else "." for c in range(3)) for r in range(5)]
        )
    return glyphs


def _glyph_distance(glyph, template):
    return sum(a != b for grow, trow in zip(glyph, template) for a, b in zip(grow, trow))


def optics_read(grid):
    """Returns (payload, glyphs, distances). Caller must visually confirm any
    glyph whose template distance is not 0 before computing the seal."""
    glyphs = optics_glyphs(grid)
    chars, distances = [], []
    for glyph in glyphs:
        ranked = sorted(FONT_3X5.items(), key=lambda kv: _glyph_distance(glyph, kv[1]))
        chars.append(ranked[0][0])
        distances.append(_glyph_distance(glyph, ranked[0][1]))
    return "".join(chars), glyphs, distances


def optics_seal(payload, glyphs, distances, visually_confirmed):
    if len(payload) != 20 or any(c not in HEX64 for c in payload):
        raise GuardrailError("optics payload must be exactly 20 lowercase hex chars")
    if any(d != 0 for d in distances) and not visually_confirmed:
        raise GuardrailError(
            "optics glyphs do not all match the font templates; "
            "read the rendered glyphs (watch b vs d) and confirm before sealing"
        )
    seal = hashlib.sha256(f"endgame/v2/p04/{payload}".encode()).hexdigest()
    require_offline_verified(
        "optics",
        {"payload-20-hex": True, "glyphs-confirmed": visually_confirmed or all(d == 0 for d in distances)},
    )
    return {"payload": payload, "seal": seal, "command": f"MOIRE {seal}"}


def render_glyphs(glyphs):
    return "\n".join(" ".join(g[r] for g in glyphs) for r in range(5))


# ================================================================ Witness x=3
def witness_plan():
    """The 16-query left-child bisection plan, in order."""
    plan = []
    for level in range(6, -1, -1):
        plan.append(("SUBTREE", level))
    plan.append(("LEAF", None))
    return plan


def witness_solve(query_subtree, query_leaf, roots, budgets=None):
    """query_subtree(side, level, idx) -> hash hex; query_leaf(side, idx) -> bytes.
    side is 'a' or 'b'. roots: {'a': root_hex, 'b': root_hex} plus names
    roots['a_name'], roots['b_name'] from HEADS (alpha/beta mapping)."""
    if roots["a"] == roots["b"]:
        raise GuardrailError("witness roots agree; nothing to bisect")
    idx = 0
    for level in range(6, -1, -1):
        left = 2 * idx
        hash_a = query_subtree("a", level, left)
        if budgets:
            budgets.witness_queries.spend(f"SUBTREE {level} {left} a")
        hash_b = query_subtree("b", level, left)
        if budgets:
            budgets.witness_queries.spend(f"SUBTREE {level} {left} b")
        idx = left if hash_a != hash_b else left + 1
    leaf_a = query_leaf("a", idx)
    if budgets:
        budgets.witness_queries.spend(f"LEAF {idx} a")
    leaf_b = query_leaf("b", idx)
    if budgets:
        budgets.witness_queries.spend(f"LEAF {idx} b")
    valid_a = decode_point(leaf_a) is not None
    valid_b = decode_point(leaf_b) is not None
    if valid_a == valid_b:
        raise GuardrailError(
            "both leaves decompress the same way; liar identification is ambiguous, stop"
        )
    honest_side = "a" if valid_a else "b"
    liar_side = "b" if valid_a else "a"
    liar = roots[f"{liar_side}_name"]
    honest_root, forged_root = roots[honest_side], roots[liar_side]
    seal = hashlib.sha256(
        f"endgame/v2/p05/{liar}:{idx}:{honest_root}:{forged_root}".encode()
    ).hexdigest()
    require_offline_verified(
        "witness",
        {
            "leaf-index-in-range": 0 <= idx <= 127,
            "exactly-one-honest-leaf": valid_a != valid_b,
            "roots-differ": honest_root != forged_root,
        },
    )
    return {
        "leaf_idx": idx,
        "liar": liar,
        "honest_root": honest_root,
        "forged_root": forged_root,
        "seal": seal,
        "command": f"SEAL {seal}",
    }


# ================================================================ Gates x=4
def _lp(data):
    return struct.pack(">I", len(data)) + data


def gate2_challenge(Y_hex, context, nonce_hex):
    preimage = (
        b"endgame/ch01/p06/gate-2\x00"
        + b"\x00\x02"
        + bytes.fromhex(Y_hex)
        + _lp(context.encode("utf-8"))
        + _lp(nonce_hex.encode("ascii"))  # 64-char ASCII hex, NOT raw bytes
    )
    return int.from_bytes(hashlib.sha512(preimage).digest(), "little") % L


def _neg(point):
    x, y = point
    return ((-x) % P_FIELD, y)


def gate2_forge(Y_hex, context, nonce_hex, historical_R_hexes=()):
    Y_point = decode_point(bytes.fromhex(Y_hex))
    if Y_point is None:
        raise GuardrailError("gate Y does not decompress as an Ed25519 point; re-read GATES output")
    c = gate2_challenge(Y_hex, context, nonce_hex)
    for _ in range(100):
        s = secrets.randbelow(L - 1) + 1
        r_point = _add(scalarmult(B, s), _neg(scalarmult(Y_point, c)))
        r_hex = encode_point(r_point).hex()
        if r_hex.lower() in {h.lower() for h in historical_R_hexes}:
            continue
        lhs = scalarmult(B, s)
        rhs = _add(r_point, scalarmult(Y_point, c))
        require_offline_verified(
            "gates",
            {
                "sB-equals-R-plus-cY": lhs == rhs,
                "R-fresh": r_hex.lower() not in {h.lower() for h in historical_R_hexes},
                "s-in-range": 1 <= s < L,
                "R-decompresses": decode_point(bytes.fromhex(r_hex)) == r_point,
            },
        )
        s_hex = s.to_bytes(32, "little").hex()
        return {"R_hex": r_hex, "s_hex": s_hex, "c": c, "command": f"ATTEST gate-2 {r_hex} {s_hex}"}
    raise GuardrailError("could not draw a fresh R in 100 tries; stop")


# ================================================================ Finale
def finale_share_y(x, answer_hex):
    if x not in (1, 2, 3, 4):
        raise GuardrailError("only x=1..4 answers are hashed; custodian shares stay raw")
    if not _is_hex64(answer_hex):
        raise GuardrailError(f"x={x} answer must be 64 hex chars, got {answer_hex!r}")
    digest = hashlib.sha256(f"endgame/ch01/share/{x}\x00{answer_hex}".encode("ascii")).digest()
    return int.from_bytes(digest, "big") % P_FIELD


def finale_seal(answers, y5_hex, y6_hex):
    """answers: {1: vault_receipt, 2: optical_seal, 3: witness_seal, 4: attest_token}."""
    points = [(x, finale_share_y(x, answers[x])) for x in (1, 2, 3, 4)]
    points.append((5, int(normalize_hex64(y5_hex, "custodian share x=5"), 16) % P_FIELD))  # raw, never hashed
    points.append((6, int(normalize_hex64(y6_hex, "custodian share x=6"), 16) % P_FIELD))  # raw, never hashed
    p0 = lagrange_at_zero(points, P_FIELD)
    p0hex = f"{p0:064x}"
    # Cross-check: re-interpolate P(0) from a reordered point set.
    p0_check = lagrange_at_zero(list(reversed(points)), P_FIELD)
    require_offline_verified(
        "finale",
        {
            "six-distinct-x": len({x for x, _ in points}) == 6,
            "lagrange-stable": p0 == p0_check,
            "p0-in-field": 0 <= p0 < P_FIELD,
        },
    )
    seal = hashlib.sha256(f"endgame/v2/finale/{p0hex}".encode("ascii")).hexdigest()
    return {"p0hex": p0hex, "seal": seal, "command": f"SEAL {seal}"}
