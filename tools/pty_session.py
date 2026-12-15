"""Interactive PTY session driver for edwardd chapters 02+ (shamir/alice/bob).

One live terminal per chapter user. Commands are sent line by line; output
is collected until the shell goes quiet. Socket talks go through
nc -U ... inside the same PTY, as the primer requires a live terminal.
"""
import asyncio, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from ssh_client import connect

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r")

def clean(text):
    return ANSI.sub("", text)

class PtySession:
    def __init__(self, conn, proc):
        self.conn = conn
        self.proc = proc
        self.transcript = []

    @classmethod
    async def open(cls, username):
        conn, fp = await connect(username)
        proc = await conn.create_process(term_type="xterm-256color", term_size=(200, 50))
        sess = cls(conn, proc)
        banner = await sess._read_quiet(3.0)
        sess.transcript.append(("banner", banner))
        return sess, fp

    async def _read_quiet(self, quiet=1.2, max_wait=25.0):
        chunks = []
        waited = 0.0
        while waited < max_wait:
            try:
                data = await asyncio.wait_for(self.proc.stdout.read(65536), timeout=quiet)
                if not data:
                    break
                chunks.append(data)
                waited = 0.0
            except asyncio.TimeoutError:
                break
        return clean("".join(chunks))

    async def cmd(self, command, quiet=1.2):
        self.proc.stdin.write(command + "\n")
        out = await self._read_quiet(quiet)
        self.transcript.append((command, out))
        return out

    async def close(self):
        try:
            self.proc.stdin.write("exit\n")
            await asyncio.wait_for(self.proc.wait_closed(), timeout=5)
        except Exception:
            pass
        self.conn.close()

async def main():
    username = sys.argv[1] if len(sys.argv) > 1 else "shamir"
    commands = sys.argv[2:]
    sess, fp = await PtySession.open(username)
    print("HOST KEY OK", fp)
    print("=== BANNER ===")
    print(sess.transcript[0][1])
    try:
        for c in commands:
            out = await sess.cmd(c)
            print(f"=== CMD: {c} ===")
            print(out)
    finally:
        await sess.close()

if __name__ == "__main__":
    asyncio.run(main())
