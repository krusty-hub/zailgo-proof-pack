"""Synthetic tests for the STEP ratchet state machine (Chapters 02-04)."""
import sys

sys.path.insert(0, ".")
from common import sign_step
from guardrails import GuardrailError
from step_client import StepState, verify_under_root


def check(name, condition):
    assert condition, f"FAIL {name}"
    print(f"PASS {name}")


cap = "ab" * 32
state = StepState("ch02", cap, nonce="nonce-1", session="sess-1")
line = state.sign("QUERY 1,2,3")
expected_mac = sign_step("ch02", cap, "nonce-1", 0, state.digest, "QUERY 1,2,3")
check("STEP line carries the ratchet MAC", line == f"STEP QUERY 1,2,3 {expected_mac}")

try:
    state.sign("QUERY 4,5,6")
    raise AssertionError("second sign without response was allowed")
except GuardrailError:
    print("PASS pending STEP blocks re-signing")

result = state.record_response("OK ROUND=1 DIGEST=deadbeefcafe")
check("response advances ratchet", result["ok"] and state.round_num == 1 and state.digest == "deadbeefcafe")

line2 = state.sign("QUERY 4,5,6")
check("next MAC binds new round/digest", line2.endswith(sign_step("ch02", cap, "nonce-1", 1, "deadbeefcafe", "QUERY 4,5,6")))
result = state.record_response("ERR bad-mac")
check("bad-mac does not advance ratchet", result["bad_mac"] and state.round_num == 1)

try:
    state.sign("SUBMIT final-answer")
    raise AssertionError("final verb without offline checks was allowed")
except GuardrailError:
    print("PASS final verb requires offline checks")

state.sign("SUBMIT final-answer", offline_checks={"answer-recomputed": True, "root-verified": True})
print("PASS final verb signs with checks recorded")
state.record_response("OK ROUND=2 DIGEST=0123abcd")

# root.pub verification: a decoy-signed file must be rejected
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

root_key = Ed25519PrivateKey.generate()
rogue_key = Ed25519PrivateKey.generate()
root_pub = root_key.public_key().public_bytes_raw().hex()
msg = b"custodian share data"
good_sig = root_key.sign(msg).hex()
bad_sig = rogue_key.sign(msg).hex()
check("root-signed material verifies", verify_under_root(root_pub, good_sig, msg))
try:
    verify_under_root(root_pub, bad_sig, msg, what="mirror/share")
    raise AssertionError("rogue-signed material was trusted")
except GuardrailError:
    print("PASS rogue-signed decoy rejected")

print("ALL STEP CLIENT TESTS PASS")
