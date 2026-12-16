"""Phase A modem exploration round 2: switchboard 0195 reads and
board thread reads. Non-billable only, same guard as round 1."""
import asyncio
import json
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
        await m.send("AT")
        # Switchboard
        await m.send("ATDT 202-555-0195", quiet=1.5, max_wait=20.0)
        await m.send("BOARDS")
        await m.send("MOTD")
        await m.send("HELP")
        await m.send("QUOTA")
        await m.send("2")
        await m.send("LIST")
        await m.send("READ 6")
        await m.send("RAW 6")
        await m.send("READ 4")
        await m.send("READ 3")
        await m.send("GOODBYE")
        # Board 01 threads
        await m.send("ATDT 202-555-0101", quiet=1.5, max_wait=20.0)
        await m.send("READ 1")
        await m.send("READ 5")
        await m.send("READ 7")
        await m.send("GOODBYE")
        # Board 03 thread
        await m.send("ATDT 202-555-0103", quiet=1.5, max_wait=20.0)
        await m.send("READ 2")
        await m.send("GOODBYE")
        await m.send("QUIT")
    finally:
        raw = b"".join(c for _, c in m.chunks)
        (OUT / "modem_transcript2_raw.bin").write_bytes(raw)
        (OUT / "modem_transcript2.txt").write_bytes(raw)
        print(f"transcript2 saved: {len(raw)} bytes")
        try:
            proc.stdin.write(b"exit\n")
            await asyncio.wait_for(proc.wait_closed(), timeout=5)
        except Exception:
            pass
        conn.close()


if __name__ == "__main__":
    asyncio.run(main())
