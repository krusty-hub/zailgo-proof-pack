"""Chapter 02 Act 3 (Custodians) offline parts: vault decrypt, reveal
verification, pair cross-term test."""
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

CH02 = pathlib.Path(__file__).resolve().parent.parent / "ch02"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"

def decrypt_vault(state):
    raw = (CH02 / "act3__vault.enc").read_bytes()
    iv, tag, ct = raw[:12], raw[12:28], raw[28:]
    key = HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=bytes.fromhex(state["receipt_2"]),
        info=b"endgame/ch02/act3-vault/v1",
    ).derive(bytes.fromhex(state["S_act2"]) + bytes.fromhex(state["transcript_digest"]))
    aad = f"endgame/ch02/act3-vault/v1\x00{PLAYER_ID}\x00{state['epoch']}".encode("utf-8")
    vault = json.loads(AESGCM(key).decrypt(iv, ct + tag, aad))
    return vault

def verify_reveal(vault, custodian_id, y_hex, sig_hex, epoch):
    cust = vault["custodians"][custodian_id]
    pub = cust["sig_pub"]
    msg = f"endgame/ch02/act3/reveal/v1\x00{epoch}\x00{custodian_id}\x00{y_hex}".encode("utf-8")
    if not ed_verify(pub, sig_hex, msg):
        raise GuardrailError(f"custodian {custodian_id} reveal signature fails; stop")
    P = int(cust["P"], 16); g = int(cust["g"], 16)
    V = int(cust["V"], 16)
    if pow(g, int(y_hex, 16), P) != V:
        raise GuardrailError(f"custodian {custodian_id} V commitment fails; stop")
    return True

def test_pairs(vault, shares):
    """shares: {id: y_int}. Each custodian has its own group (P,q,g,h);
    the cross-term T_i = h_i^(a0*a1 mod q_i) mod P_i must hold at BOTH
    coordinates of the honest pair. Returns (pair_ids, a0, a1)."""
    passing = []
    for id1, id2 in [("A", "B"), ("A", "L"), ("B", "L")]:
        c1, c2 = vault["custodians"][id1], vault["custodians"][id2]
        x1, y1 = c1["x"], shares[id1]
        x2, y2 = c2["x"], shares[id2]
        dx, dy = x2 - x1, y2 - y1
        if dy % dx != 0:
            continue
        a1 = dy // dx
        a0 = y1 - a1 * x1
        ok1 = pow(int(c1["h"], 16), (a0 * a1) % int(c1["q"], 16), int(c1["P"], 16)) == int(c1["T"], 16)
        ok2 = pow(int(c2["h"], 16), (a0 * a1) % int(c2["q"], 16), int(c2["P"], 16)) == int(c2["T"], 16)
        if ok1 and ok2:
            passing.append(((id1, id2), a0, a1))
    if len(passing) != 1:
        raise GuardrailError(f"expected exactly 1 passing pair, got {len(passing)}; stop")
    (pair, a0, a1) = passing[0]
    require_offline_verified("ch02-act3", {
        "unique-passing-pair": True,
        "a0-nonnegative": a0 >= 0,
    })
    return pair, a0, a1

if __name__ == "__main__":
    state = json.loads((CH02 / "state.json").read_text())
    vault = decrypt_vault(state)
    print(json.dumps(vault, indent=2)[:4000])
