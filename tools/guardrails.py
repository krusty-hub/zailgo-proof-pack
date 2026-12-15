"""Attempt-safety guardrails for 25519.ai (ZAILGO / edward-04) Chapter 01.

Design rule: nothing in this module talks to the server. It exists so that
every live command is checked against the primer's alarm traps and attempt
budgets BEFORE it is sent. A valid submission carrying a wrong answer can
hard-lock an act, so the default answer here is always "stop".
"""
import base64
import hashlib
import json
import pathlib
import time

from common import HOST_FP, HOST_PUB, L

BASE = pathlib.Path(__file__).resolve().parent.parent
RECEIPTS = BASE / "receipts"


class GuardrailError(RuntimeError):
    pass


# ---------------------------------------------------------------- host pin
# Finding (2026-12-14, verified with ssh-keygen): the fingerprint published
# on 25519.ai (HOST_FP) does NOT match the fingerprint of the published
# ssh-ed25519 key blob (HOST_PUB). That blob is the homepage seal key used
# to verify completion certificates, so it must not be pre-pinned as the
# SSH host key. First-connect rule: accept the server only if the
# fingerprint SSH presents equals the published HOST_FP; then pin the
# presented key. Any mismatch stops the run for a manual recheck.
def host_fingerprint(pub_line):
    wire = base64.b64decode(pub_line.split()[1])
    digest = hashlib.sha256(wire).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def seal_key_fingerprint():
    return host_fingerprint(HOST_PUB)


def verify_presented_fingerprint(presented_fp):
    if presented_fp != HOST_FP:
        raise GuardrailError(
            f"presented host fingerprint {presented_fp} != published {HOST_FP}; "
            "stop, recheck the 25519.ai landing page, do not accept the key"
        )
    return True


def known_hosts_line(presented_pub_line, host="25519.ai"):
    verify_presented_fingerprint(host_fingerprint(presented_pub_line))
    return f"{host} {presented_pub_line}\n"


# ---------------------------------------------------------------- budgets
class Budget:
    """Counts budgeted server calls and refuses to exceed the limit."""

    def __init__(self, name, limit, planned=None):
        self.name = name
        self.limit = limit
        self.planned = planned if planned is not None else limit
        self.used = 0
        self.log = []

    def spend(self, what):
        if self.used + 1 > self.limit:
            raise GuardrailError(
                f"{self.name} budget exhausted ({self.used}/{self.limit}); refusing: {what}"
            )
        self.used += 1
        self.log.append(what)
        if self.used > self.planned:
            raise GuardrailError(
                f"{self.name} over planned spend ({self.used} > {self.planned}); "
                f"stop and re-plan before: {what}"
            )
        return self.used

    def remaining(self):
        return self.limit - self.used


class Ch01Budgets:
    def __init__(self):
        # Primer: verify oracle has 8 calls total; our plan uses 0 (offline only).
        self.verify_oracle = Budget("intake verify oracle", limit=8, planned=0)
        # Primer: 2 distinct AUDIT signs per epoch; duplicates burn a slot.
        self.audit_signs = Budget("vault AUDIT signs (per epoch)", limit=2, planned=2)
        self._audit_messages = set()
        # Primer: 20 distinct valid witness queries; plan uses 16.
        self.witness_queries = Budget("witness queries", limit=20, planned=16)
        # Primer: only gate-2 may be attested, once, with a fresh R.
        self.gate_attests = Budget("gate-2 attests", limit=1, planned=1)

    def sign_audit(self, message):
        if message in self._audit_messages:
            raise GuardrailError(f"duplicate AUDIT message burns a slot: {message!r}")
        self.audit_signs.spend(f"SIGN AUDIT:{message}")
        self._audit_messages.add(message)


# ---------------------------------------------------------------- blocklist
def assert_command_allowed(command, historical_R_hexes=()):
    """Raise GuardrailError if a Chapter 01 socket command hits a known trap."""
    cmd = command.strip()
    upper = cmd.upper()

    if "QUARANTINE" in upper or "INTAKE.SEAL" in upper:
        raise GuardrailError("blocked: .quarantine/intake.seal is a booby trap (5-min cooldown)")
    if upper.startswith("SIGN DECOMMISSION"):
        raise GuardrailError("blocked: SIGN DECOMMISSION triggers ALARM restricted-order")
    if upper.startswith("SIGN") and not upper.startswith("SIGN AUDIT:"):
        raise GuardrailError(f"blocked: only SIGN AUDIT:<text> is allowed, got: {cmd!r}")
    if upper.startswith("ATTEST"):
        parts = cmd.split()
        if len(parts) != 4 or parts[1] != "gate-2":
            raise GuardrailError("blocked: only ATTEST gate-2 <R> <s> may be sent (gates 1/3/4 alarm)")
        r_hex = parts[2].lower()
        if r_hex in {h.lower() for h in historical_R_hexes}:
            raise GuardrailError("blocked: R replays a historical transcript value (ALARM gate-replay)")
    if upper.startswith("SUBMIT SCALAR"):
        scalar_hex = cmd.split()[-1]
        try:
            value = int.from_bytes(bytes.fromhex(scalar_hex), "little")
        except ValueError as exc:
            raise GuardrailError(f"blocked: scalar is not valid hex: {exc}") from exc
        if len(bytes.fromhex(scalar_hex)) != 32 or value >= L:
            raise GuardrailError("blocked: scalar must be 32 little-endian bytes strictly below L")
    if upper.startswith("SUBMIT ATTRIBUTION"):
        seal = cmd.split()[-1]
        if len(seal) != 64 or any(c not in "0123456789abcdef" for c in seal.lower()):
            raise GuardrailError("blocked: attribution seal must be 64 hex chars")
    return True


# ---------------------------------------------------------------- submit gate
def require_offline_verified(stage, checks):
    """checks: dict of check-name -> bool. Every check must be True."""
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        raise GuardrailError(f"{stage}: offline verification failed for {failed}; do not submit")
    if not checks:
        raise GuardrailError(f"{stage}: no offline checks recorded; do not submit")
    return True


# ---------------------------------------------------------------- receipts
def save_receipt(stage, data):
    """Persist a stage receipt as JSON. Never overwrites an earlier receipt."""
    RECEIPTS.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    path = RECEIPTS / f"{stage}-{stamp}.json"
    counter = 1
    while path.exists():
        counter += 1
        path = RECEIPTS / f"{stage}-{stamp}-{counter}.json"
    record = {"stage": stage, "saved_at_unix": int(time.time()), "data": data}
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return path
