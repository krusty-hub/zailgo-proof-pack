"""Phase A modem exploration for ZAILGO Chapter 05. Non-billable only.

Whitelist discipline: every line sent is checked against FORBIDDEN
substrings before it reaches the PTY. Scope capture keeps raw bytes
with monotonic timestamps for offline drift decoding.
"""
import asyncio
import base64
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ssh_client import connect  # noqa: E402

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "ch05"

FORBIDDEN = ("0199", "0144", "OPEN", "STEP", "FRAME", "CLEAR", "HALL",
             "POST", "REPLY", "PACK", "ATZ", "AT&F", "ATS0=", "ATS2=",
             "ATS7=", "ATS12=")


def guard(line: str) -> str:
    up = line.upper()
    for tok in FORBIDDEN:
        if tok in up:
            raise ValueError(f"Phase A forbids sending: {line!r} (token {tok})")
    return line


class Modem:
    def __init__(self, proc):
        self.proc = proc
        self.t0 = time.monotonic()
        self.chunks = []  # (t_offset_s, bytes)

    async def _pump(self, duration: float):
        end = time.monotonic() + duration
        while time.monotonic() < end:
            try:
                data = await asyncio.wait_for(self.proc.stdout.read(65536), timeout=0.25)
                if data:
                    self.chunks.append((time.monotonic() - self.t0, data))
            except asyncio.TimeoutError:
                pass

    async def read_quiet(self, quiet=1.0, max_wait=20.0):
        start_len = sum(len(c) for _, c in self.chunks)
        waited = 0.0
        last_len = start_len
        idle = 0.0
        while waited < max_wait:
            await self._pump(0.25)
            waited += 0.25
            cur = sum(len(c) for _, c in self.chunks)
            if cur == last_len:
                idle += 0.25
                if idle >= quiet and cur > start_len:
                    break
            else:
                idle = 0.0
                last_len = cur
        return b"".join(c for _, c in self.chunks)[start_len:]

    async def send(self, line: str, quiet=1.2, max_wait=20.0):
        guard(line)
        print(f">>> {line}")
        self.proc.stdin.write((line + "\r\n").encode())
        out = await self.read_quiet(quiet, max_wait)
        print(out.decode("latin1", "replace")[:2000])
        return out

    async def capture_scope(self, seconds=15.0):
        print(f">>> scope capture {seconds}s")
        mark = len(self.chunks)
        await self._pump(seconds)
        return self.chunks[mark:]


async def main():
    OUT.mkdir(parents=True, exist_ok=True)
    conn, fp = await connect("rivest")
    print("HOST KEY OK", fp)
    proc = await conn.create_process(term_type="xterm-256color", term_size=(80, 24), encoding=None)
    m = Modem(proc)
    try:
        await m.read_quiet(2.0, 10.0)
        await m.send("modem", quiet=1.5)
        await m.send("AT")
        await m.send("ATI")
        await m.send("ATI3")
        await m.send("ATI4")
        for reg in (0, 2, 7, 12):
            await m.send(f"ATS{reg}?")
        # Scope on 0197
        await m.send("ATDT 202-555-0197", quiet=1.5, max_wait=15.0)
        scope_chunks = await m.capture_scope(15.0)
        (OUT / "scope_chunks.json").write_text(json.dumps(
            [{"t": t, "b64": base64.b64encode(c).decode()} for t, c in scope_chunks]))
        print(f"scope chunks: {len(scope_chunks)}, bytes: {sum(len(c) for _, c in scope_chunks)}")
        m.proc.stdin.write(b"q")
        await m.read_quiet(1.5, 10.0)
        # BBS switchboard reads
        await m.send("ATDT 202-555-0195", quiet=1.5, max_wait=15.0)
        await m.send("BOARDS")
        await m.send("MOTD")
        await m.send("HELP")
        await m.send("QUOTA")
        await m.send("1")
        await m.send("LIST")
        await m.send("READ 1")
        await m.send("GOODBYE")
        # Board 02 direct: modem and line quality
        await m.send("ATDT 202-555-0102", quiet=1.5, max_wait=15.0)
        await m.send("LIST")
        await m.send("READ 1")
        await m.send("RAW 1")
        await m.send("GOODBYE")
        # Boards 01 and 03: list only
        for num in ("202-555-0101", "202-555-0103"):
            await m.send(f"ATDT {num}", quiet=1.5, max_wait=15.0)
            await m.send("LIST")
            await m.send("GOODBYE")
        await m.send("QUIT")
    finally:
        raw = b"".join(c for _, c in m.chunks)
        (OUT / "modem_transcript_raw.bin").write_bytes(raw)
        (OUT / "modem_chunks.json").write_text(json.dumps(
            [{"t": t, "b64": base64.b64encode(c).decode()} for t, c in m.chunks]))
        print(f"transcript saved: {len(raw)} bytes, {len(m.chunks)} chunks")
        try:
            proc.stdin.write(b"exit\n")
            await asyncio.wait_for(proc.wait_closed(), timeout=5)
        except Exception:
            pass
        conn.close()


if __name__ == "__main__":
    asyncio.run(main())
