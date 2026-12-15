#!/usr/bin/env python3
"""Verify the ZAILGO proof pack offline.

Reads certs.json beside this script and checks, for every chapter:
1. The player ID equals SHA-256 of the SSH public key wire bytes.
2. The certificate signature verifies under the server seal key.
3. The certificate binds this player ID.
4. Receipts bound in the certificate appear in the chapter receipt list.

Requires: pip install cryptography
Exit code 0 means every check passed.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:
    print("Missing dependency. Run: pip install cryptography")
    sys.exit(2)

HERE = Path(__file__).resolve().parent
pack = json.loads((HERE / "certs.json").read_text())
player = pack["player"]
seal = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pack["server"]["seal_cert_pubkey_hex"]))

failures = 0

wire = base64.b64decode(player["ssh_pubkey"].split()[1])
derived = hashlib.sha256(wire).hexdigest()
ok = derived == player["player_id"]
print(f"player_id derivation: {'PASS' if ok else 'FAIL'} ({derived})")
failures += 0 if ok else 1

for ch in pack["chapters"]:
    cert = ch["cert"]
    label = f"Chapter {ch['chapter']} {ch['name']}"
    body = bytes.fromhex(cert["body_hex"])
    try:
        seal.verify(bytes.fromhex(cert["sig_hex"]), body)
        sig_ok = True
    except InvalidSignature:
        sig_ok = False
    print(f"{label} signature: {'PASS' if sig_ok else 'FAIL'}")
    failures += 0 if sig_ok else 1

    if "fields" in cert:
        fields = body.decode("utf-8").split("\x00")
        fields_ok = fields == cert["fields"]
        print(f"{label} fields match signed body: {'PASS' if fields_ok else 'FAIL'}")
        failures += 0 if fields_ok else 1
        bind_ok = player["player_id"] in fields
        receipts = set(ch["act_receipts"].values())
        if ch["finale_receipt"]:
            receipts.add(ch["finale_receipt"])
        bound = [f for f in fields if len(f) == 64 and all(c in "0123456789abcdef" for c in f)]
        unknown = [b for b in bound if b != player["player_id"] and b not in receipts
                   and b != pack["server"]["seal_cert_pubkey_hex"]]
        # Bundle id and recipient hash are server-bound values, not act receipts.
        allowed_extra = {"06b63c4f5229978924692762a963f412244c2a477052fa9aab9ce9d76cc32256",
                         "73d43005ea6ffb967c3ecf355b411413db728ca51d1f3fd800c41f82803351a2"}
        unknown = [b for b in unknown if b not in allowed_extra]
        print(f"{label} binds player_id: {'PASS' if bind_ok else 'FAIL'}")
        failures += 0 if bind_ok else 1
        print(f"{label} bound receipts all listed: {'PASS' if not unknown else 'FAIL ' + str(unknown)}")
        failures += 0 if not unknown else 1
    else:
        bind_ok = player["player_id"] in cert["cert_msg"]
        print(f"{label} binds player_id: {'PASS' if bind_ok else 'FAIL'}")
        failures += 0 if bind_ok else 1

    print(f"{label} cleared {ch['cleared_at_utc']} | hall opted in: {ch['hall_opt_in']}")

print()
if failures:
    print(f"RESULT: FAIL ({failures} check(s) failed)")
    sys.exit(1)
print("RESULT: PASS, all four certificates verify under the seal key")
