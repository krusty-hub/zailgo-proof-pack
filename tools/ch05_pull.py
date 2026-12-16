"""Phase A file pull for ZAILGO Chapter 05 (rivest). Binary-safe pulls
via conn.run cat encoding=None. Saves under ch05/ with sha256 manifest.
No socket commands, no modem interaction."""
import asyncio
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ssh_client import connect  # noqa: E402

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "ch05"

INVENTORY = [
    "ls -la /srv/ch05/",
    "ls -la /etc/edward/ch05/",
    "ls -la /run/edward/ch05/",
    "ls -la /etc/edward/",
    "ls -la /opt/edward/docs/ch05/",
    "ls -la /srv/",
]

PULLS = [
    "/srv/ch05/tec-fmodem.rv64",
    "/srv/ch05/sb12-cal.trace",
    "/srv/ch05/sb12-cal.trace.sig",
    "/srv/ch05/http-418.trace",
    "/srv/ch05/http-418.trace.sig",
    "/srv/ch05/phonebook.txt",
    "/etc/edward/ch05/root.pub",
    "/etc/edward/ch05/anchor.sig",
    "/etc/edward/ch05/bbs-board00.json",
    "/etc/edward/ch05/bbs-board00.sig",
    "/etc/edward/anchor",
]


async def main():
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {"inventory": [], "files": []}
    conn, fp = await connect("rivest")
    manifest["host_fingerprint"] = fp
    print("HOST KEY OK", fp)
    try:
        inv_text = []
        for cmd in INVENTORY:
            r = await conn.run(cmd, check=False)
            inv_text.append(f"=== {cmd} (exit {r.exit_status}) ===\n{r.stdout or ''}{r.stderr or ''}")
            manifest["inventory"].append({"command": cmd, "exit": r.exit_status})
        (OUT / "inventory.txt").write_text("\n".join(inv_text))
        print("\n".join(inv_text))
        for remote in PULLS:
            r = await conn.run(f"cat {remote}", encoding=None, check=False)
            data = r.stdout or b""
            local = OUT / pathlib.Path(remote).name
            local.write_bytes(data)
            entry = {
                "remote": remote,
                "local": local.name,
                "exit": r.exit_status,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            manifest["files"].append(entry)
            print(entry)
    finally:
        conn.close()
    (OUT / "pull_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("pull done")


if __name__ == "__main__":
    asyncio.run(main())
