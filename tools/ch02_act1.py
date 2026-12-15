"""Chapter 02 Act 1 (Ledger) offline solver. Verifies anchor under root.pub,
walks the 12-record chain with the seq=6 framing cutover, requires a unique
valid record per seq and rec_0 == genesis before producing act1_tip."""
import gzip, hashlib, pathlib, struct, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

CH02 = pathlib.Path(__file__).resolve().parent.parent / "ch02"

def parse_anchor(text):
    fields = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    return fields

def verify_anchor(root_pub_hex):
    anchor = parse_anchor((CH02 / "srv__ch02__act1__anchor.sig").read_text())
    msg = "\x00".join([
        "endgame/ch02/act1/anchor/v1", anchor["epoch"], anchor["count"],
        anchor["genesis"], anchor["ledger_pub"],
    ]).encode("utf-8")
    if not ed_verify(root_pub_hex, anchor["signature"], msg):
        raise GuardrailError("anchor.sig does not verify under root.pub; stop")
    return anchor

def parse_appends(text):
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        seq_s, body, sig = line.split("\t")
        rows.append((int(seq_s), body.encode("utf-8"), bytes.fromhex(sig.strip()), "appends"))
    return rows

def parse_rotated(data):
    raw = gzip.decompress(data)
    if raw[:4] != b"LG02":
        raise GuardrailError(f"rotated.seg magic mismatch: {raw[:4]!r}")
    rows = []
    off = 4
    while off < len(raw):
        seq = struct.unpack(">I", raw[off:off+4])[0]; off += 4
        blen = struct.unpack(">H", raw[off:off+2])[0]; off += 2
        body = raw[off:off+blen]; off += blen
        sig = raw[off:off+64]; off += 64
        rows.append((seq, body, sig, "rotated"))
    return rows

def frame_for(seq, body):
    if seq < 6:
        return struct.pack(">H", len(body)) + body
    return body + b"\n"

def solve_act1():
    root_pub = (CH02 / "etc__edward__ch02__root.pub").read_text().strip()
    anchor = verify_anchor(root_pub)
    epoch = int(anchor["epoch"]); count = int(anchor["count"])
    ledger_pub = anchor["ledger_pub"]; genesis = anchor["genesis"]
    candidates = parse_appends((CH02 / "srv__ch02__act1__appends.log").read_text())
    candidates += parse_rotated((CH02 / "srv__ch02__act1__rotated.seg.gz").read_bytes())
    prev = b"\x00" * 32
    recs = []
    chosen = []
    for seq in range(count):
        valid = []
        for cseq, body, sig, src in candidates:
            if cseq != seq:
                continue
            rec = hashlib.sha256(
                b"endgame/ch02/act1/rec/v1\x00" + struct.pack(">I", seq) + prev + frame_for(seq, body)
            ).digest()
            sigmsg = b"endgame/ch02/act1/sig/v1\x00" + struct.pack(">I", epoch) + rec
            if ed_verify(ledger_pub, sig.hex(), sigmsg):
                valid.append((rec, body, src))
        # rotated.seg.gz duplicates early records; uniqueness is per rec value.
        distinct = {rec: (rec, body, src) for rec, body, src in valid}
        valid = list(distinct.values())
        if len(valid) != 1:
            raise GuardrailError(f"seq {seq}: expected exactly 1 distinct valid rec, found {len(valid)}; stop")
        rec, body, src = valid[0]
        recs.append(rec)
        chosen.append((seq, src, body.decode("utf-8", "replace")))
        prev = rec
    require_offline_verified("ch02-act1", {
        "anchor-verified-under-root": True,
        "rec0-equals-genesis": recs[0].hex() == genesis,
        "unique-valid-per-seq": len(recs) == count,
    })
    tip = hashlib.sha256(b"endgame/ch02/act1/chain/v1\x00" + b"".join(recs)).hexdigest()
    return {"epoch": epoch, "act1_tip": tip, "chosen": chosen, "recs": [r.hex() for r in recs]}

if __name__ == "__main__":
    res = solve_act1()
    for seq, src, body in res["chosen"]:
        print(seq, src, body)
    print("epoch:", res["epoch"])
    print("act1_tip:", res["act1_tip"])
