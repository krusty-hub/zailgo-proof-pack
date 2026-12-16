"""Phase A QUOTA before/after proof: BBS reads are free.
QUOTA, then BOARDS/LIST/READ/RAW/MOTD/HELP, then QUOTA again.
Same guard as explore (no billable verbs)."""
import asyncio
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ch05_modem_explore import Modem  # noqa: E402
from ssh_client import connect  # noqa: E402

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "ch05"


async def main():
    conn, fp = await connect("rivest")
    print("HOST KEY OK", fp)
    proc = await conn.create_process(term_type="xterm-256color", term_size=(80, 24), encoding=None)
    m = Modem(proc)
    try:
        await m.read_quiet(2.0, 10.0)
        await m.send("modem", quiet=1.5)
        await m.send("ATDT 202-555-0195", quiet=1.5, max_wait=20.0)
        q1 = await m.send("QUOTA")
        await m.send("BOARDS")
        await m.send("2")
        await m.send("LIST")
        await m.send("READ 6")
        await m.send("RAW 6")
        await m.send("MOTD")
        await m.send("HELP")
        q2 = await m.send("QUOTA")
        await m.send("GOODBYE")
        await m.send("QUIT")
        (OUT / "quota_before.txt").write_bytes(q1)
        (OUT / "quota_after.txt").write_bytes(q2)
        print("QUOTA identical before/after:", q1 == q2)
    finally:
        raw = b"".join(c for _, c in m.chunks)
        (OUT / "modem_quota_transcript.txt").write_bytes(raw)
        try:
            proc.stdin.write(b"exit\n")
            await asyncio.wait_for(proc.wait_closed(), timeout=5)
        except Exception:
            pass
        conn.close()


if __name__ == "__main__":
    asyncio.run(main())
