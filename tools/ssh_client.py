"""AsyncSSH client for edwardd (server offers only mlkem768x25519-sha256 kex,
which OpenSSH 9.6 cannot negotiate; asyncssh 2.24+ can).

Host pin rule: capture the presented host key, verify its SHA256
fingerprint equals the published fingerprint, abort before any command
if it does not. The published ssh-ed25519 blob is the seal key, not the
host key, so the fingerprint is the pin.
"""
import asyncio, base64, hashlib, pathlib, sys
import asyncssh

BASE = pathlib.Path(__file__).resolve().parent.parent
KEY = BASE / "id_ed25519_zailgo"
PUBLISHED_FP = "SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"
HOST = "25519.ai"

def fingerprint_of(host_key) -> str:
    wire = host_key.export_public_key("openssh").split()[1]
    digest = hashlib.sha256(base64.b64decode(wire)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

async def connect(username="root"):
    conn = await asyncssh.connect(
        HOST, port=22, username=username,
        client_keys=[str(KEY)], known_hosts=None,
        kex_algs=["mlkem768x25519-sha256"],
    )
    hk = conn.get_server_host_key()
    fp = fingerprint_of(hk)
    if fp != PUBLISHED_FP:
        conn.close()
        raise RuntimeError(f"HOST KEY MISMATCH: presented {fp} != published {PUBLISHED_FP}; aborted, no command sent")
    return conn, fp

async def run_exec(conn, command):
    result = await conn.run(command, check=False)
    return result.exit_status, result.stdout, result.stderr

async def main():
    username = sys.argv[1] if len(sys.argv) > 1 else "root"
    commands = sys.argv[2:] or ['nc -U /run/edward/intake.sock "STATUS"']
    conn, fp = await connect(username)
    print(f"HOST KEY OK {fp}")
    try:
        for cmd in commands:
            code, out, err = await run_exec(conn, cmd)
            print(f"=== CMD: {cmd} (exit {code}) ===")
            if out: print(out, end="" if out.endswith("\n") else "\n")
            if err: print(f"[stderr] {err}", end="" if err.endswith("\n") else "\n")
    finally:
        conn.close()

if __name__ == "__main__":
    asyncio.run(main())
