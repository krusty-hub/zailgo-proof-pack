"""Read-only Chapter 05 recon for ZAILGO. Prepared 2026-12-15 while
Chapter 05 is still sealed; hardened the same day into a push-button
phase 1. Emmanuel pre-authorized this recon on 2026-12-15 11:58 WAT:
run it the moment the seal breaks and the door is published, before
any Chapter 5 run authorization. A run (any submission or billable
verb) still needs his fresh go-ahead.

What it does, and nothing else:
- Connects with the dedicated game key through ssh_client.connect,
  which aborts before any command if the host fingerprint does not
  match the published pin.
- Runs only allowlisted read-only shell commands: directory listings,
  bounded file inventories, man-page and root.pub reads.
- Pulls the chapter material byte for byte (man pages, public keys,
  stage artifacts) under per-file and total size caps, so solvers are
  built from the live server files, not from primer memory.
- Writes the manifest after every step, so a dropped connection still
  leaves a complete record of what was captured.
- Finishes by generating the recon brief (tools/ch05_brief.py):
  stages, sockets, verbs, budgets, TTLs, decoy warnings, arena
  state, and a per-socket verdict on whether a free STATUS probe is
  allowed under the pre-authorization.

What it never does:
- No socket commands, no STEP lines, no OPEN, no submissions of any
  kind, no writes on the server. The allowlist check below runs
  before every command and refuses anything outside it. STATUS probes
  are phase 2 and stay with the agent, gated by the brief verdicts,
  because some sockets require OPEN first and OPEN is forbidden
  under the pre-authorization.

Chapter 01-04 lessons baked in:
- ls -la everywhere; find / omits hidden files on this server.
- Trust only material verified under /etc/edward/ch05/root.pub;
  decoy signers were planted in every chapter from Ch02 on.
- Man pages in /opt/edward/docs/ch05/ outrank the primer.
- Hex text vs raw bytes is bug number one; keep file pulls
  binary-safe (conn.run with encoding=None), never through a text
  round-trip.
- edwardd drops idle connections; the manifest is saved after every
  step so a drop loses nothing already captured.
"""
import asyncio
import datetime
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ssh_client import connect  # noqa: E402

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "ch05" / "recon"

# Read-only commands only. Anything not starting with one of these
# prefixes is refused before it can reach the server.
ALLOWED_PREFIXES = ("ls ", "ls\t", "cat ", "head ", "find ", "pwd", "id", "uname ")

# Final or billable socket verbs must never appear in a recon command.
FORBIDDEN_TOKENS = (
    "SUBMIT", "COMMIT", "SEAL", "SETTLE", "CIRCUIT", "JUMP", "HOP",
    "UNLOCK", "VDF", "STEP", "OPEN", "nc -U", "socat",
)

# Static inventory run before the home directory is known. Dynamic
# commands (home inventory) are built from the pwd output and pass
# through the same check_command gate.
RECON_COMMANDS = [
    "pwd",
    "id",
    "ls -la",
    "ls -la /opt/edward/docs/ch05/",
    "ls -la /etc/edward/ch05/",
    "cat /etc/edward/ch05/root.pub",
    "find /opt/edward/docs/ch05 -maxdepth 2 -type f",
    "find /etc/edward/ch05 -maxdepth 2 -type f",
    "ls -la /run/edward/",
    "ls -la /run/edward/ch05/",
    "ls -la /srv/ch05/",
    "find /srv/ch05 -maxdepth 4 -type f",
]

MAX_FILE_BYTES = 5_000_000
MAX_TOTAL_BYTES = 25_000_000
# Extensions pulled even when the size probe cannot parse ls output.
# Past chapters kept these small; binaries need a parsed size first.
SMALL_TEXT_SUFFIXES = (".pub", ".txt", ".md", ".json", ".notice", ".meta", ".1")


def check_command(command):
    """Refuse anything outside the read-only allowlist."""
    stripped = command.strip()
    if not any(stripped.startswith(p) for p in ALLOWED_PREFIXES):
        raise ValueError(f"recon refuses non-allowlisted command: {command!r}")
    upper = stripped.upper()
    for token in FORBIDDEN_TOKENS:
        if token in upper:
            raise ValueError(f"recon refuses forbidden token {token} in: {command!r}")
    if any(ch in stripped for ch in (";", "&", "|", ">", "<", "`", "$(")):
        raise ValueError(f"recon refuses shell metacharacters in: {command!r}")
    return stripped


def local_name(remote_path):
    """Collision-safe local name: /srv/ch05/a/b.bin -> srv__ch05__a__b.bin."""
    return remote_path.strip().lstrip("/").replace("/", "__")


def parse_ls_sizes(ls_output):
    """Map basename -> size from ls -la output, defensively.

    Standard ls -la puts the size in field 5. The server ls is
    custom, so take the first all-digit field at position 4 or later
    on the line that ends with the entry name. Entries whose size
    cannot be parsed are simply absent from the map.
    """
    sizes = {}
    for line in ls_output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        name = fields[-1]
        for field in fields[4:]:
            if field.isdigit():
                sizes[name] = int(field)
                break
    return sizes


def save_manifest(out_dir, manifest):
    tmp = out_dir / "manifest.json.tmp"
    tmp.write_text(json.dumps(manifest, indent=2) + "\n")
    tmp.replace(out_dir / "manifest.json")


async def run_command(conn, out_dir, manifest, command, tag):
    command = check_command(command)
    result = await conn.run(command, check=False)
    body = (result.stdout or "") + (result.stderr or "")
    name = f"{tag}_{command.split()[0]}.txt"
    (out_dir / name).write_text(body)
    manifest["commands"].append(
        {"command": command, "exit": result.exit_status, "saved_as": name}
    )
    save_manifest(out_dir, manifest)
    return result.exit_status, body


async def pull_file(conn, remote_path):
    """Binary-safe file pull; the server has no base64 command."""
    result = await conn.run(f"cat {remote_path}", encoding=None, check=False)
    return result.exit_status, result.stdout or b"", result.stderr or b""


async def run_recon(conn, username, out_dir, host_fingerprint=""):
    """Phase 1 recon over an open connection. Returns the manifest.

    Split from main() so offline tests can drive it with a fake
    connection. Never sends a socket command; every shell command
    passes check_command first.
    """
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "username": username,
        "host_fingerprint": host_fingerprint,
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "commands": [],
        "files": [],
        "skipped": [],
        "errors": [],
    }
    save_manifest(out_dir, manifest)

    outputs = {}
    for i, command in enumerate(RECON_COMMANDS):
        try:
            _code, body = await run_command(conn, out_dir, manifest, command, f"{i:02d}")
            outputs[command] = body
        except Exception as exc:  # keep going; record and move on
            manifest["errors"].append({"command": command, "error": str(exc)})
            save_manifest(out_dir, manifest)

    # Home inventory, bounded. find omits hidden files on this
    # server, so the ls -la above stays the hidden-file record.
    home = (outputs.get("pwd") or "").strip().splitlines()
    home = home[0].strip() if home else ""
    inventories = {}
    if home.startswith("/") and " " not in home:
        cmd = f"find {home} -maxdepth 3 -type f"
        try:
            _code, body = await run_command(conn, out_dir, manifest, cmd, "12")
            inventories["home"] = body
        except Exception as exc:
            manifest["errors"].append({"command": cmd, "error": str(exc)})
            save_manifest(out_dir, manifest)
    inventories["docs"] = outputs.get("find /opt/edward/docs/ch05 -maxdepth 2 -type f", "")
    inventories["etc"] = outputs.get("find /etc/edward/ch05 -maxdepth 2 -type f", "")
    inventories["srv"] = outputs.get("find /srv/ch05 -maxdepth 4 -type f", "")

    # Size map from the directory listings already captured.
    sizes = {}
    for body in outputs.values():
        sizes.update(parse_ls_sizes(body))

    pull_candidates = []
    for source, listing in inventories.items():
        for line in listing.splitlines():
            remote = line.strip()
            if not remote.startswith("/"):
                continue
            if source == "etc" and not remote.endswith(".pub"):
                continue
            pull_candidates.append(remote)

    total = 0
    seen = set()
    for remote in pull_candidates:
        if remote in seen:
            continue
        seen.add(remote)
        size = sizes.get(pathlib.PurePosixPath(remote).name)
        if size is not None and size > MAX_FILE_BYTES:
            manifest["skipped"].append({"remote": remote, "reason": f"size {size} over cap"})
            save_manifest(out_dir, manifest)
            continue
        if size is None and not remote.endswith(SMALL_TEXT_SUFFIXES):
            manifest["skipped"].append({"remote": remote, "reason": "size unknown, binary held for run"})
            save_manifest(out_dir, manifest)
            continue
        if total + (size or 0) > MAX_TOTAL_BYTES:
            manifest["skipped"].append({"remote": remote, "reason": "total pull cap reached"})
            save_manifest(out_dir, manifest)
            continue
        try:
            check_command(f"cat {remote}")
            code, data, _err = await pull_file(conn, remote)
        except Exception as exc:
            manifest["errors"].append({"remote": remote, "error": str(exc)})
            save_manifest(out_dir, manifest)
            continue
        local = out_dir / local_name(remote)
        local.write_bytes(data)
        total += len(data)
        manifest["files"].append(
            {
                "remote": remote,
                "saved_as": local.name,
                "exit": code,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
        save_manifest(out_dir, manifest)

    manifest["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    manifest["total_pulled_bytes"] = total
    save_manifest(out_dir, manifest)
    return manifest


async def main(username):
    conn, fp = await connect(username)
    try:
        manifest = await run_recon(conn, username, OUT, fp)
    finally:
        conn.close()
    # Brief generation is pure local parsing; a failure here must
    # not hide a successful recon.
    try:
        from ch05_brief import build_brief

        brief = build_brief(OUT)
        print(f"brief saved: {brief['brief_path']}")
    except Exception as exc:
        print(f"brief generation failed, recon data intact: {exc}")
    print(f"recon saved to {OUT} ({len(manifest['files'])} files, "
          f"{len(manifest['skipped'])} skipped, {len(manifest['errors'])} errors)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: ch05_recon.py <published-ch05-ssh-username>")
    asyncio.run(main(sys.argv[1]))
