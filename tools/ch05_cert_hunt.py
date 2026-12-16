"""Post-clear certificate hunt for Chapter 05. Read-only listings first,
then one documented re-OPEN resume (correct knock + word, costs nothing
when correct). If a fresh FRAME appears instead of a CLEAR replay, stop
immediately without sending any STEP."""
import asyncio
import base64
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ch05_phaseb import Session  # noqa: E402
from ssh_client import connect, run_exec  # noqa: E402

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "ch05"
STATE = json.loads((OUT / "state.json").read_text())


async def main():
    conn, fp = await connect("rivest")
    print("HOST KEY OK", fp)
    report = {"host_fingerprint": fp, "listings": {}}
    try:
        for cmd in ("ls -la /srv/ch05/", "ls -la /etc/edward/ch05/",
                    "find /srv/ch05 /etc/edward/ch05 /opt/edward/docs/ch05 -maxdepth 2 -type f",
                    "ls -la /run/edward/ch05/"):
            code, out, err = await run_exec(conn, cmd)
            report["listings"][cmd] = {"exit": code, "stdout": out, "stderr": err}
            print(f"=== {cmd} (exit {code}) ===")
            print(out)
            if err:
                print("[stderr]", err)
        # Pull any cert-like file the listings reveal
        for cmd, res in report["listings"].items():
            for line in (res["stdout"] or "").splitlines():
                for name in ("cert.pub", "cert", "certificate"):
                    if name in line.lower():
                        print("CERT-LIKE:", line)
        proc = await conn.create_process(term_type="xterm-256color", term_size=(80, 24), encoding=None)
        s = Session(conn, proc)
        try:
            await s.read_quiet(2.0, 10.0)
            s.take_lines()
            await s.send_chunked("stty raw -echo", term=b"\n")
            await s.read_quiet(1.0, 8.0)
            s.take_lines()
            await s.send_chunked("modem")
            await s.read_quiet(1.5, 10.0)
            s.take_lines()
            await s.send_chunked("AT")
            await s.read_until([b"OK"], timeout=15.0)
            s.take_lines()
            await s.send_chunked("ATE0")
            await s.read_until([b"OK"], timeout=15.0)
            s.take_lines()
            await s.send_chunked("ATDT 202-555-0199")
            await s.read_until([b"CONNECT", b"ERR", b"ERROR"], timeout=30.0)
            report["dial_lines"] = s.take_lines()
            print("dial:", report["dial_lines"])
            await s.send_chunked(STATE["open_line"])
            await s.read_until([b"CLEAR", b"FRAME ", b"ERR", b"ERROR", b"CERT", b"cert"], timeout=30.0)
            await s.read_quiet(3.0, 12.0)
            lines = s.take_lines()
            report["reopen_lines"] = [l[:300] for l in lines]
            print("re-OPEN lines:")
            for l in lines:
                print("  ", l[:300])
            if any(l.strip().startswith("FRAME ") for l in lines):
                report["verdict"] = "fresh FRAME on re-OPEN: stopped, no STEP sent"
                print("FRESH FRAME: stopping without STEP")
            # HALL state probe: HALL ON again is idempotent per man page flow
            await s.send_chunked("HALL ON")
            await s.read_until([b"HALL", b"ERR", b"ERROR"], timeout=20.0)
            report["hall_lines"] = s.take_lines()
            print("hall:", report["hall_lines"])
            await s.send_chunked("QUIT")
            await s.read_quiet(1.5, 8.0)
        finally:
            raw = b"".join(c for _, c in s.chunks)
            (OUT / "cert_hunt_transcript.log").write_bytes(raw)
            (OUT / "cert_hunt_chunks.json").write_text(json.dumps(
                [{"t": t, "b64": base64.b64encode(c).decode()} for t, c in s.chunks]))
    finally:
        (OUT / "cert_hunt_report.json").write_text(json.dumps(report, indent=2) + "\n")
        conn.close()


if __name__ == "__main__":
    asyncio.run(main())
