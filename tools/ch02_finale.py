"""Chapter 02 finale offline parts: attestation filtering (both locks),
proof computation, certificate verification."""
import hashlib, hmac, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

CH02 = pathlib.Path(__file__).resolve().parent.parent / "ch02"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"

def select_attestation(state):
    root_pub = (CH02 / "etc__edward__ch02__root.pub").read_text().strip()
    rows = [json.loads(line) for line in (CH02 / "finale__attestations.log").read_text().splitlines() if line.strip()]
    passing = []
    report = []
    for row in rows:
        signer_ok = row["signer_pub"].lower() == root_pub.lower()
        preimage = "\x00".join([
            "endgame/ch02/finale/attest/v1", str(row["epoch"]), row["cand_id"],
            row["epoch_salt"], state["act1_tip"], state["receipt_3"],
            state["act4_chain"], state["receipt_4"],
        ]).encode("utf-8")
        sig_ok = signer_ok and ed_verify(root_pub, row["header_sig"], preimage)
        tag_expected = hmac.new(
            bytes.fromhex(state["S_act3"]),
            f"endgame/ch02/finale/tag/v1\x00{row['epoch_salt']}\x00{state['S_act2']}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        tag_ok = tag_expected == row["vault_tag"].lower()
        report.append((row["cand_id"], signer_ok, sig_ok, tag_ok))
        if sig_ok and tag_ok:
            passing.append(row)
    if len(passing) != 1:
        raise GuardrailError(f"expected exactly 1 attestation passing both locks, got {len(passing)}; report={report}")
    require_offline_verified("ch02-finale", {
        "unique-attestation-both-locks": True,
        "signer-is-root": True,
    })
    return passing[0], report

def compute_proof(state, epoch_salt, challenge_nonce):
    fields = [
        "endgame/ch02/finale/v1", PLAYER_ID, str(state["epoch"]), epoch_salt,
        challenge_nonce, state["act1_tip"], state["S_act2"], state["S_act3"],
        state["receipt_3"], state["act4_chain"], state["receipt_4"],
    ]
    return hashlib.sha256("\x00".join(fields).encode("utf-8")).hexdigest()

def verify_certificate(cert_body_hex, cert_sig_hex, state):
    cert_pub = (CH02 / "finale__cert.pub").read_text().strip()
    body = bytes.fromhex(cert_body_hex)
    if not ed_verify(cert_pub, cert_sig_hex, body):
        raise GuardrailError("certificate signature fails under cert.pub; stop")
    fields = body.decode("utf-8").split("\x00")
    return fields

if __name__ == "__main__":
    state = json.loads((CH02 / "state.json").read_text())
    row, report = select_attestation(state)
    print("report (cand, signer_ok, sig_ok, tag_ok):", report)
    print("selected:", row["cand_id"], "epoch_salt:", row["epoch_salt"])
