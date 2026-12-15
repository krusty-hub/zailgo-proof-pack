"""Witness act: map sockets to roots, bisect 16 queries, seal offline first."""
import asyncio, hashlib, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from ssh_client import connect, run_exec
from common import decode_point
from guardrails import assert_command_allowed, save_receipt

ALPHA_ROOT = "bfb2f12c6ab09d21c59dcde0fe772dc4f18d28b253ba8a3ffdd84ccc6b888464"
BETA_ROOT = "7e280efb1d00040cd38df7e1ca750c639fe5f6f9e86ad7bfa90f6012ea64571b"
LOG = pathlib.Path(__file__).resolve().parent.parent / "ch01" / "witness_log.txt"

class Witness:
    def __init__(self, conn):
        self.conn = conn
        self.spent = 0
        self.cache = {}
        self.log = []
    async def q(self, side, payload):
        key = (side, payload)
        if key in self.cache:
            return self.cache[key]
        code, out, err = await run_exec(self.conn, f'nc -U /run/edward/witness-{side}.sock "{payload}"')
        text = (out + err).strip()
        self.log.append(f"{side} {payload} -> {text}")
        if text.startswith("ERR") or "ALARM" in text:
            raise RuntimeError(f"witness query failed: {side} {payload} -> {text}")
        self.spent += 1
        if self.spent > 20:
            raise RuntimeError("witness budget exceeded")
        self.cache[key] = text
        return text
    async def subtree(self, side, level, idx):
        text = await self.q(side, f"SUBTREE {level} {idx}")
        m = re.search(r"[0-9a-f]{64}", text)
        if not m: raise RuntimeError(f"no hash in SUBTREE reply: {text}")
        return m.group(0)
    async def leaf(self, side, idx):
        text = await self.q(side, f"LEAF {idx}")
        m = re.search(r"[0-9a-f]{64}", text)
        if not m: raise RuntimeError(f"no leaf hex in LEAF reply: {text}")
        return bytes.fromhex(m.group(0)), text

async def main():
    conn, fp = await connect("root")
    print("HOST KEY OK", fp)
    w = Witness(conn)
    try:
        # Map sockets to roots via level-7 (root) subtree, 2 queries.
        root_a = await w.subtree("a", 7, 0)
        root_b = await w.subtree("b", 7, 0)
        names = {}
        for side, root in (("a", root_a), ("b", root_b)):
            names[side] = "witness-alpha" if root == ALPHA_ROOT else "witness-beta" if root == BETA_ROOT else None
        print("socket roots:", {"a": root_a, "b": root_b}, "names:", names)
        if None in names.values() or names["a"] == names["b"]:
            raise RuntimeError("socket-to-root mapping ambiguous; stop")
        roots = {"a": root_a, "b": root_b}
        idx = 0
        for level in range(6, -1, -1):
            left = 2 * idx
            ha = await w.subtree("a", level, left)
            hb = await w.subtree("b", level, left)
            idx = left if ha != hb else left + 1
            print(f"level {level} left {left} differ={ha != hb} -> idx {idx}")
        leaf_a, raw_a = await w.leaf("a", idx)
        leaf_b, raw_b = await w.leaf("b", idx)
        print("queries spent:", w.spent)
        print("leaf a:", leaf_a.hex(), raw_a[:120])
        print("leaf b:", leaf_b.hex(), raw_b[:120])
        valid_a = decode_point(leaf_a) is not None
        valid_b = decode_point(leaf_b) is not None
        print("valid point a/b:", valid_a, valid_b)
        if valid_a == valid_b:
            raise RuntimeError("both leaves decompress the same way; stop, do not seal")
        honest_side = "a" if valid_a else "b"
        liar_side = "b" if valid_a else "a"
        liar = names[liar_side]
        honest_root, forged_root = roots[honest_side], roots[liar_side]
        seal = hashlib.sha256(f"endgame/v2/p05/{liar}:{idx}:{honest_root}:{forged_root}".encode()).hexdigest()
        cmd = f"SEAL {seal}"
        assert_command_allowed(cmd)
        print("liar:", liar, "leaf:", idx, "seal:", seal)
        print(save_receipt("ch01-witness-prepared", {"liar": liar, "leaf_idx": idx, "honest_root": honest_root, "forged_root": forged_root, "seal": seal, "queries_spent": w.spent, "checks": ["socket-root mapping via SUBTREE 7 0", "exactly one leaf decompresses as valid point", "budget within 20"]}))
        LOG.write_text("\n".join(w.log) + "\n")
        pathlib.Path("../ch01/witness_cmd.txt").write_text(cmd)
        # Send SEAL to the honest witness socket? Man: SEAL on witness socket.
        # Primer: send SEAL (either socket answers protocol). Use socket a first;
        # if it errors free, try b. A wrong seal may be costly, so only send once
        # after full offline verification above.
        code, out, err = await run_exec(conn, f'nc -U /run/edward/witness-a.sock "{cmd}"')
        print("SEAL via a ->", (out + err).strip())
        LOG.write_text("\n".join(w.log) + f"\nSEAL via a -> {(out+err).strip()}\n")
    finally:
        conn.close()

asyncio.run(main())
