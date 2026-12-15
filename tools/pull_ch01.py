"""Pull Chapter 01 read-only files to ch01/ for offline solving."""
import asyncio, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from ssh_client import connect, run_exec

OUT = pathlib.Path(__file__).resolve().parent.parent / "ch01"
OUT.mkdir(exist_ok=True)

FILES = [
    "/opt/edward/docs/attest.1", "/opt/edward/docs/calibration.txt",
    "/opt/edward/docs/edwardd.1", "/opt/edward/docs/finale.1",
    "/opt/edward/docs/vault.1", "/opt/edward/docs/verify.1",
    "/opt/edward/docs/witness.1",
    "/etc/edward/archive.pub", "/etc/edward/anchor",
    "/etc/edward/edwardd.conf", "/etc/edward/custody.service",
    "/var/spool/edward/dispatch.log", "/var/spool/edward/replay.log",
    "/var/spool/optics/README", "/var/spool/optics/plate-a.pbm",
    "/var/spool/optics/plate-b.pbm",
    "/opt/edward/gates.txt", "/var/log/custody/README.gates",
]
LISTINGS = [
    "ls -la /opt/edward", "ls -la /var/log", "ls -la /var/log/custody",
    "ls -la /srv/custody", "ls -la /srv/unkn", "ls -la /var/spool/edward/.quarantine",
    "ls -la /tmp", "ls -la /dev",
]

async def main():
    conn, fp = await connect("root")
    print("HOST KEY OK", fp)
    try:
        for path in FILES:
            code, out, err = await run_exec(conn, f"cat {path}")
            name = path.strip("/").replace("/", "__")
            (OUT / name).write_text(out)
            print(f"{path} exit={code} bytes={len(out)} err={err.strip()[:80]}")
        for cmd in LISTINGS:
            code, out, err = await run_exec(conn, cmd)
            name = "ls__" + cmd.split()[-1].strip("/").replace("/", "__")
            (OUT / name).write_text(out + err)
            print(f"{cmd} exit={code}")
        for label in ("status_a", "status_b"):
            code, out, err = await run_exec(conn, 'nc -U /run/edward/intake.sock "STATUS"')
            (OUT / f"{label}.txt").write_text(out)
            print(label, out.strip().replace("\n", " | "))
    finally:
        conn.close()

asyncio.run(main())
