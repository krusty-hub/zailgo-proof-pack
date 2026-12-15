"""Run edwardd terminal commands (view calibration, optics-deck) in a PTY."""
import asyncio, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from ssh_client import connect

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r")

async def run_pty(conn, command, cols=200, rows=40):
    async with conn.create_process(command, term_type="xterm-256color",
                                   term_size=(cols, rows)) as proc:
        out = await asyncio.wait_for(proc.stdout.read(), timeout=20)
        return out

async def main():
    conn, fp = await connect("root")
    print("HOST KEY OK", fp)
    try:
        for cmd in sys.argv[1:]:
            print(f"=== PTY CMD: {cmd} ===")
            try:
                out = await run_pty(conn, cmd)
                print(ANSI.sub("", out))
            except Exception as e:
                print("PTY ERROR:", e)
    finally:
        conn.close()

asyncio.run(main())
