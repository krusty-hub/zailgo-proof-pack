"""STEP ratchet client state machine for ZAILGO Chapters 02-08.

Chapters 02-04 are live-verified. Chapters 05-08 are pre-armed with the
same domain-tag pattern (endgame/chXX/init/v1, endgame/chXX/step/v1);
the Chapter 05 man pages are authoritative, so confirm the tag format,
verb list, and budgets from /opt/edward/docs/ch05/ before the first
submission and adjust FINAL_VERBS if the chapter adds a billable verb.

Chapters 02+ run over a live PTY (ssh -tt) and every socket command is
wrapped as STEP <payload> <mac>. Each accepted STEP returns a new ROUND
and DIGEST that must feed the next turn. This module owns that state so
the live run cannot desync the ratchet: it refuses to sign with stale
state, logs every turn to a transcript, and verifies server files against
root.pub before trusting them (decoy signers are planted from Ch02 on).

It performs no I/O. The live driver feeds it raw server lines and sends
the STEP lines it returns, through guardrails where applicable.
"""
import hashlib
import json
import pathlib
import time

from common import ed_verify, init_digest, sign_step
from guardrails import GuardrailError, require_offline_verified

# Verbs that spend budget or can hard-lock/cooldown on a wrong answer.
# Ch02-04 live set: SUBMIT/COMMIT/SEAL/SETTLE (Ch02-03) plus CIRCUIT,
# JUMP, HOP, UNLOCK, VDF (Ch04). Free or recon verbs observed live
# (STATUS, OPEN, OBSERVE, PROBE, SAMPLE, QUERY, WALK, BIND, REVEAL)
# stay ungated here but still need offline checks in the driver.
# Extend this tuple from the Chapter 05 man pages before first use.
FINAL_VERBS = (
    "SUBMIT", "COMMIT", "SEAL", "SETTLE",
    "CIRCUIT", "JUMP", "HOP", "UNLOCK", "VDF",
)

# Chapter 05 (modem.1, 2026-12-16): the SB-12 line card spends credits
# on OPEN (wrong knock/word) and STEP (wrong signal); CLEAR finalizes
# the run and HALL records the mark. Gated for ch05 only: OPEN is a
# free verb in Ch04 and must stay ungated there.
FINAL_VERBS_CH05 = ("OPEN", "STEP", "CLEAR", "HALL")

STEP_CHAPTERS = ("ch02", "ch03", "ch04", "ch05", "ch06", "ch07", "ch08")


class StepState:
    def __init__(self, chapter, cap_hex, nonce, session):
        if chapter not in STEP_CHAPTERS:
            raise ValueError(f"STEP chapters are ch02-ch08, got {chapter}")
        self.chapter = chapter
        self.cap_hex = cap_hex
        self.nonce = nonce
        self.session = session
        self.round_num = 0
        self.digest = init_digest(chapter, session, nonce, cap_hex)
        self.transcript = []
        self._pending = None

    def sign(self, payload, offline_checks=None):
        """Return the STEP line for payload. Final verbs require checks."""
        verb = payload.strip().split()[0].upper() if payload.strip() else ""
        gated = FINAL_VERBS + (FINAL_VERBS_CH05 if self.chapter == "ch05" else ())
        if verb in gated:
            require_offline_verified(
                f"{self.chapter} {verb}", offline_checks or {}
            )
        if self._pending is not None:
            raise GuardrailError(
                "previous STEP has no recorded server response; "
                "ratchet state is unknown, re-sync before signing again"
            )
        mac = sign_step(
            self.chapter, self.cap_hex, self.nonce, self.round_num, self.digest, payload
        )
        line = f"STEP {payload} {mac}"
        self._pending = {"round": self.round_num, "payload": payload, "mac": mac}
        return line

    def record_response(self, response_text):
        """Record a server response; advance ROUND/DIGEST when present.

        Returns dict with parsed fields. ERR bad-mac costs no budget and
        does not advance the ratchet; the pending turn is cleared so the
        payload can be re-signed after fixing the cause. Any other ERR
        clears pending too but is flagged for the driver to stop on.
        """
        if self._pending is None:
            raise GuardrailError("server response with no pending STEP; transcript desync")
        entry = dict(self._pending)
        entry["response"] = response_text.strip()
        entry["at_unix"] = int(time.time())
        self.transcript.append(entry)
        self._pending = None

        fields = {}
        for token in response_text.replace("\n", " ").split():
            if "=" in token:
                key, value = token.split("=", 1)
                key = key.strip()
                # Ratchet ROUND/DIGEST are uppercase; payload fields like
                # beacon round=3 must never overwrite them.
                if key in ("ROUND", "DIGEST"):
                    fields[key] = value.strip()
                elif key.upper() not in ("ROUND", "DIGEST"):
                    fields[key.upper()] = value.strip()
        if "ERR BAD-MAC" in response_text.upper():
            return {"ok": False, "bad_mac": True, "fields": fields}
        if response_text.strip().upper().startswith("ERR"):
            return {"ok": False, "bad_mac": False, "fields": fields}
        if "ROUND" in fields and "DIGEST" in fields:
            new_round = int(fields["ROUND"])
            if new_round <= self.round_num and self.round_num != 0:
                raise GuardrailError(
                    f"ROUND did not advance ({self.round_num} -> {new_round}); stop and re-sync"
                )
            self.round_num = new_round
            self.digest = fields["DIGEST"]
        return {"ok": True, "bad_mac": False, "fields": fields}

    def save_transcript(self, path):
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.transcript, indent=2) + "\n")
        return path


def verify_under_root(root_pub_hex, sig_hex, message_bytes, what="file"):
    """From Ch02 on, only root.pub-verified material is trusted."""
    if not ed_verify(root_pub_hex, sig_hex, message_bytes):
        raise GuardrailError(
            f"{what} does not verify under root.pub; treat as decoy and stop"
        )
    return True


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()
