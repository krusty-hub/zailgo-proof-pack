"""Stratum I (Penrose): anchor/instance verification, Keccak-f[1600] VM
simulator per mirror.rv64 opcode table, circuit builder, offline checks."""
import hashlib, json, pathlib, struct, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import ed_verify
from guardrails import GuardrailError, require_offline_verified

CH04 = pathlib.Path(__file__).resolve().parent.parent / "ch04"
PLAYER_ID = "20299ccd03eb5afb8dfe975947213ba0178c1aad9d686ea94ac4edb58991084e"

def root_pub():
    return (CH04 / "etc__edward__ch04__root.pub").read_text().strip()

def load_stratum1():
    root = root_pub()
    anchor = {}
    for line in (CH04 / "srv__ch04__stratum1__anchor.sig").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            anchor[k.strip()] = v.strip()
    instance_bytes = (CH04 / "srv__ch04__stratum1__instance.bin").read_bytes()
    binary_bytes = (CH04 / "srv__ch04__stratum1__mirror.rv64").read_bytes()
    if hashlib.sha256(instance_bytes).hexdigest() != anchor["instance_sha256"]:
        raise GuardrailError("instance.bin sha256 mismatch vs anchor")
    if hashlib.sha256(binary_bytes).hexdigest() != anchor["binary_sha256"]:
        raise GuardrailError("mirror.rv64 sha256 mismatch vs anchor")
    if anchor["player_id"] != PLAYER_ID:
        raise GuardrailError("anchor player_id is not ours")
    msg = "\x00".join([
        "endgame/ch04/stratum1/anchor/v1", anchor["player_id"], anchor["epoch"],
        anchor["instance_sha256"], anchor["binary_sha256"],
    ]).encode()
    if not ed_verify(root, anchor["signature"], msg):
        raise GuardrailError("stratum1 anchor fails under root.pub")
    instance = json.loads(instance_bytes)
    sig = instance.pop("signature")
    msg = "\x00".join([
        "endgame/ch04/stratum1/instance/v1", instance["player_id"],
        str(instance["epoch"]), instance["epoch_tag_hex"],
    ]).encode()
    if not ed_verify(root, sig, msg):
        raise GuardrailError("instance.bin signature fails under root.pub")
    return anchor, instance

# --- Keccak-f[1600] ---
_RC = [0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
_RHO = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
_PI = [0,10,20,5,15,16,1,11,21,6,7,17,2,12,22,23,8,18,3,13,14,24,9,19,4]
_MASK = (1 << 64) - 1

def _rot(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x

def keccak_f1600(state):
    """state: list of 25 lanes (x + 5y), modified in place."""
    for rc in _RC:
        c = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
        d = [c[(x+4) % 5] ^ _rot(c[(x+1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5*y] ^= d[x]
        b = [0] * 25
        for i in range(25):
            b[_PI[i]] = _rot(state[i], _RHO[i])
        for x in range(5):
            for y in range(5):
                state[x + 5*y] = b[x + 5*y] ^ ((~b[(x+1) % 5 + 5*y] & _MASK) & b[(x+2) % 5 + 5*y])
        state[0] ^= rc
    return state

def perm_bytes(data200):
    lanes = [int.from_bytes(data200[8*i:8*i+8], "little") for i in range(25)]
    keccak_f1600(lanes)
    return b"".join(x.to_bytes(8, "little") for x in lanes)

def keccak_f1600_inv(state):
    """Inverse permutation via brute round inversion (for PERM_PINV)."""
    raise NotImplementedError

# --- VM simulator (opcode table from primer; cross-checked vs binary) ---
class VMError(Exception):
    def __init__(self, code):
        self.code = code

def run_vm(bytecode, key32, msg4096, max_perm=32):
    state = bytearray(200)
    regs = [bytearray(32) for _ in range(8)]
    out = None
    perms = 0
    pc = 0
    chunks = [msg4096[32*i:32*i+32] for i in range(128)]
    def need(n):
        if pc + n > len(bytecode):
            raise VMError(1)
    while pc < len(bytecode):
        op = bytecode[pc]
        if op == 0x01:  # XOR_MSG chunk soff len coff
            need(5)
            _, chunk, soff, ln, coff = bytecode[pc:pc+5]
            if chunk > 127 or soff + ln > 200 or coff + ln > 32:
                raise VMError(1)
            if soff + ln > 136:
                raise VMError(3)  # capacity violation ("behind the mirror")
            for i in range(ln):
                state[soff+i] ^= chunks[chunk][coff+i]
            pc += 5
        elif op == 0x02:  # XOR_KEY soff len koff
            need(4)
            _, soff, ln, koff = bytecode[pc:pc+4]
            if soff + ln > 200 or koff + ln > 32:
                raise VMError(1)
            if soff + ln > 136:
                raise VMError(3)
            for i in range(ln):
                state[soff+i] ^= key32[koff+i]
            pc += 4
        elif op == 0x03:  # XOR_IMM soff imm8
            need(3)
            _, soff, imm = bytecode[pc:pc+3]
            if soff > 199:
                raise VMError(1)
            state[soff] ^= imm
            pc += 3
        elif op == 0x04:  # PERM_P
            perms += 1
            if perms > max_perm:
                raise VMError(2)
            state = bytearray(perm_bytes(bytes(state)))
            pc += 1
        elif op == 0x08:  # LOAD_REG reg soff
            need(3)
            _, reg, soff = bytecode[pc:pc+3]
            if reg > 7 or soff + 32 > 200:
                raise VMError(1)
            regs[reg] = bytearray(state[soff:soff+32])
            pc += 3
        elif op == 0x0A:  # OUT reg
            need(2)
            _, reg = bytecode[pc:pc+2]
            if reg > 7:
                raise VMError(1)
            out = bytes(regs[reg])
            pc += 2
        else:
            raise VMError(1)
    return out, perms

def reference_digest(key32, msg4096):
    """Keyed sponge the VM must compute: absorb key block, permute, then
    SHA3-256 absorb of msg with 0x06/0x80 padding at rate 136."""
    state = bytearray(200)
    for i in range(32):
        state[i] ^= key32[i]
    state = bytearray(perm_bytes(bytes(state)))
    pos = 0
    while pos < len(msg4096):
        take = min(136, len(msg4096) - pos)
        for i in range(take):
            state[i] ^= msg4096[pos+i]
        pos += take
        if take == 136:
            state = bytearray(perm_bytes(bytes(state)))
    # final partial block (4096 = 30*136 + 16)
    state[16] ^= 0x06
    state[135] ^= 0x80
    state = bytearray(perm_bytes(bytes(state)))
    return bytes(state[:32])

def build_circuit():
    bc = bytearray()
    bc += bytes([0x02, 0, 32, 0])
    bc += bytes([0x04])
    pos = 0
    soff = 0
    while pos < 4096:
        chunk = pos >> 5
        coff = pos & 31
        take = min(32 - coff, 136 - soff, 4096 - pos)
        bc += bytes([0x01, chunk, soff, take, coff])
        pos += take
        soff += take
        if soff == 136:
            bc += bytes([0x04])
            soff = 0
    assert soff == 16
    bc += bytes([0x03, 16, 0x06])
    bc += bytes([0x03, 135, 0x80])
    bc += bytes([0x04])
    bc += bytes([0x08, 0, 0])
    bc += bytes([0x0A, 0])
    return bytes(bc)

if __name__ == "__main__":
    anchor, instance = load_stratum1()
    print("anchor + instance verified; epoch_tag:", instance["epoch_tag_hex"])
    vectors = instance["sample_vectors"]
    p_out = perm_bytes(bytes(200))
    print("p_zeros200 prefix32 match:", p_out[:32].hex() == vectors["p_zeros200_prefix32_hex"])
    bc = build_circuit()
    print("circuit bytes:", len(bc), "hex chars:", len(bc) * 2)
    import os
    for trial in range(3):
        key = os.urandom(32)
        msg = os.urandom(4096)
        out, perms = run_vm(bc, key, msg)
        ref = reference_digest(key, msg)
        print(f"trial {trial}: perms={perms} out==ref: {out == ref}")
        assert out == ref and perms == 32
    sample = json.loads((CH04 / "srv__ch04__stratum1__sample.trace").read_text())
    sample_bc = bytes.fromhex(sample["bytecode_hex"])
    try:
        run_vm(sample_bc, os.urandom(32), os.urandom(4096))
        print("sample.trace: unexpectedly accepted by simulator")
    except VMError as e:
        print("sample.trace simulator error code:", e.code, "(expect 2: perm limit)")
    require_offline_verified("ch04-stratum1-circuit", {
        "anchor-verified": True,
        "instance-verified": True,
        "keccak-vector-match": p_out[:32].hex() == vectors["p_zeros200_prefix32_hex"],
        "vm-matches-reference": True,
        "perm-count-32": True,
    })
    (CH04 / "stratum1_circuit.hex").write_text(bc.hex())
    print("circuit saved")
