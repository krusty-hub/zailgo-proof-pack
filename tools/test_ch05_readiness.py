"""Offline readiness tests for the Chapter 05 launch kit.

Covers the two stalls found on 2026-12-15: StepState rejected ch05,
and its final-verb gate missed the Ch04 billable verbs. Also pins the
recon allowlist so a recon run can never drift into a submission.
No network, no server contact.
"""
import sys

sys.path.insert(0, ".")
from step_client import FINAL_VERBS, StepState
from guardrails import GuardrailError
from ch05_recon import RECON_COMMANDS, check_command

CAP = "ab" * 32
NONCE = "0123456789abcdef"
SESSION = "sess-05"


def test_ch05_step_state():
    st = StepState("ch05", CAP, NONCE, SESSION)
    line = st.sign("STATUS")
    assert line.startswith("STEP STATUS ")
    mac = line.rsplit(" ", 1)[1]
    assert len(mac) == 64 and all(c in "0123456789abcdef" for c in mac)
    print("PASS ch05 StepState signs with the ch05 domain tag")


def test_ch05_rejects_unknown_chapter():
    try:
        StepState("ch09", CAP, NONCE, SESSION)
    except ValueError:
        print("PASS unknown chapter still rejected")
        return
    raise AssertionError("ch09 must be rejected")


def test_final_verbs_gated():
    for verb in ("SUBMIT", "CIRCUIT", "JUMP", "HOP", "UNLOCK", "VDF"):
        assert verb in FINAL_VERBS, verb
        st = StepState("ch05", CAP, NONCE, SESSION)
        try:
            st.sign(f"{verb} deadbeef")
        except GuardrailError:
            continue
        raise AssertionError(f"{verb} must require offline checks")
    print("PASS Ch04 billable verbs are gated behind offline checks")


def test_recon_allowlist():
    for command in RECON_COMMANDS:
        check_command(command)
    for bad in (
        "nc -U /run/edward/ch05.sock STATUS",
        "cat /etc/passwd; ls",
        "ls -la > /tmp/x",
        "STEP SUBMIT abc",
        "rm -rf /",
    ):
        try:
            check_command(bad)
        except ValueError:
            continue
        raise AssertionError(f"recon must refuse: {bad!r}")
    print("PASS recon allowlist accepts reads and refuses submissions")


if __name__ == "__main__":
    test_ch05_step_state()
    test_ch05_rejects_unknown_chapter()
    test_final_verbs_gated()
    test_recon_allowlist()
    print("ALL CH05 READINESS TESTS PASS")
