"""Phase A signature verification for ZAILGO Chapter 05.
Exact preimages per modem.1:
- trace .sig: raw 64-byte Ed25519 sig over raw .trace bytes
- bbs-board00.sig: hex sig over b"endgame/ch05/bbs-board00/v1\\x00" + exact JSON bytes;
  first line sha256= covers JSON alone
- anchor.sig: hex sig over b"endgame/ch05/host-anchor/v1\\x00" + first two lines incl LFs;
  fingerprint line must match /etc/edward/anchor fingerprint and published pin
Hex vs raw bytes is bug number one: text sigs are hex, trace sigs are raw.
"""
import hashlib
import pathlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CH05 = pathlib.Path(__file__).resolve().parent.parent / "ch05"
PIN = "SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"

root_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex((CH05 / "root.pub").read_text().strip()))
print("root.pub:", (CH05 / "root.pub").read_text().strip())

results = {}

# anchor.sig
anc_raw = (CH05 / "anchor.sig").read_bytes()
anc_lines = anc_raw.splitlines(keepends=True)
anc_sig = bytes.fromhex(anc_lines[2].decode().split("=", 1)[1].strip())
anc_fp = anc_lines[0].decode().split("=", 1)[1].strip()
anc_root = anc_lines[1].decode().split("=", 1)[1].strip()
try:
    root_pub.verify(anc_sig, b"endgame/ch05/host-anchor/v1\x00" + anc_lines[0] + anc_lines[1])
    results["anchor.sig"] = "PASS"
except InvalidSignature:
    results["anchor.sig"] = "FAIL"
print("anchor.sig:", results["anchor.sig"], "| fingerprint line:", anc_fp, "| root_pub line matches root.pub:", anc_root == (CH05 / "root.pub").read_text().strip())

anchor_file = (CH05 / "anchor").read_text().splitlines()
anchor_fp = [ln.split("=", 1)[1] for ln in anchor_file if ln.startswith("fingerprint=")][0]
print("/etc/edward/anchor fingerprint:", anchor_fp, "| equals anchor.sig line:", anchor_fp == anc_fp, "| equals published pin:", anchor_fp == PIN)

# bbs-board00
b00 = (CH05 / "bbs-board00.json").read_bytes()
b00_sig_lines = (CH05 / "bbs-board00.sig").read_text().splitlines()
b00_sha_line = b00_sig_lines[0].split("=", 1)[1].strip()
b00_sha_actual = hashlib.sha256(b00).hexdigest()
print("bbs-board00 sha256 line matches JSON:", b00_sha_line == b00_sha_actual, b00_sha_actual)
try:
    root_pub.verify(bytes.fromhex(b00_sig_lines[1].split("=", 1)[1].strip()), b"endgame/ch05/bbs-board00/v1\x00" + b00)
    results["bbs-board00.json"] = "PASS"
except InvalidSignature:
    results["bbs-board00.json"] = "FAIL"
print("bbs-board00.json:", results["bbs-board00.json"])

# traces: raw sig over raw bytes; also try hex-decoded misread to prove raw is correct form
for name in ("sb12-cal.trace", "http-418.trace"):
    data = (CH05 / name).read_bytes()
    sig = (CH05 / f"{name}.sig").read_bytes()
    print(f"{name}: {len(data)} bytes, sig {len(sig)} bytes, id={data[:4].hex()}, nonce={data[4:20].hex()}, rx_bytes={len(data[20:20+16384])}, grid_bytes={len(data[20+16384:])}")
    try:
        root_pub.verify(sig, data)
        results[name] = "PASS (genuine)"
    except InvalidSignature:
        results[name] = "FAIL (forged)"
    print(f"  raw-sig verify: {results[name]}")

print("\nSUMMARY:", results)
