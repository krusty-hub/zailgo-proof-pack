"""Chapter 02 Act 4 (Envelope) canonicalization engines E_JSON/E_KV/E_TLV,
implemented from envelope.spec and validated against SAMPLE/example SIGs
before any SUBMIT."""
import base64, hashlib, hmac, json, pathlib, struct, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from guardrails import GuardrailError, require_offline_verified

CH02 = pathlib.Path(__file__).resolve().parent.parent / "ch02"

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def load_key():
    return bytes.fromhex((CH02 / "act4__envelope.key").read_text().strip())

def _folded_body(body, fold):
    out = dict(body)
    if fold == "upper":
        out["nonce"] = out["nonce"].upper()
        out["receipt"] = out["receipt"].upper()
    else:
        out["nonce"] = out["nonce"].lower()
        out["receipt"] = out["receipt"].lower()
    return out

def e_json(body, receipt3):
    b = _folded_body(body, "lower")
    packed = json.dumps(b, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    return b"J1\x00" + receipt3.lower().encode() + b"\x00" + str(b["ctr"]).encode() + b"\x00" + packed

def e_kv(body, receipt3):
    b = _folded_body(body, "upper")
    values = {
        "act": b["act"], "ctr": str(b["ctr"]), "kind": b["kind"],
        "nonce": b["nonce"], "receipt": b["receipt"],
        "tags": ",".join(sorted(b["tags"])),
    }
    packed = "".join(f"{k}={values[k]}\r\n" for k in sorted(values)).encode("utf-8")
    return b"K2\x00" + receipt3.lower().encode() + b"\x00" + str(b["ctr"]).encode() + b"\x00" + packed

def e_tlv(body, receipt3):
    b = _folded_body(body, "lower")
    values = {
        "act": b["act"].encode(), "ctr": str(b["ctr"]).encode(), "kind": b["kind"].encode(),
        "nonce": b["nonce"].encode(), "receipt": b["receipt"].encode(),
        "tags": b"\x1f".join(t.encode() for t in sorted(set(b["tags"]))),
    }
    packed = b""
    for k in sorted(values):
        kb = k.encode(); vb = values[k]
        packed += struct.pack(">H", len(kb)) + kb + struct.pack(">H", len(vb)) + vb
    return b"T3\x00" + bytes.fromhex(receipt3) + struct.pack(">I", b["ctr"]) + packed

ENGINES = {"E_JSON": e_json, "E_KV": e_kv, "E_TLV": e_tlv}

def sign(engine_name, body, receipt3, key=None):
    key = key or load_key()
    preimage = ENGINES[engine_name](body, receipt3)
    return hmac.new(key, preimage, hashlib.sha256).hexdigest()

def identify_engine(body, receipt3, expected_sig):
    matches = [name for name in ENGINES if sign(name, body, receipt3) == expected_sig.lower()]
    return matches

def parse_envelope(text):
    fields = {}
    for token in text.replace("\n", " ").split():
        if "=" in token:
            k, v = token.split("=", 1)
            fields[k.strip().upper()] = v.strip()
    header = json.loads(b64url_decode(fields["HDR"]))
    body = json.loads(b64url_decode(fields["BODY"]))
    return header, body, fields["SIG"]

def build_submit(mode, ctr, nonce, receipt3, tags=("alpha", "beta")):
    header = {"mode": mode, "ctr": ctr}
    body = {
        "act": "act4", "ctr": ctr, "kind": "commit",
        "nonce": nonce.lower(), "receipt": receipt3.lower(),
        "tags": list(tags),
    }
    return header, body

def submit_payload(engine_name, header, body, receipt3):
    sig = sign(engine_name, body, receipt3)
    hdr = b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    bod = b64url(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    return f"SUBMIT HDR={hdr} BODY={bod} SIG={sig}", sig

if __name__ == "__main__":
    state = json.loads((CH02 / "state.json").read_text())
    receipt3 = state["receipt_3"]
    for name in ("act4__examples__raw-envelope.ex", "act4__examples__unbound-envelope.ex"):
        header, body, sig = parse_envelope((CH02 / name).read_text())
        print(name, header, body)
        print("  matches:", identify_engine(body, receipt3, sig))
