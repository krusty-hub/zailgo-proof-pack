"""Chapter 01 live-run driver (plan printer by default, executes nothing).

The live run is interactive by design: pull files, read the server man
pages, feed real data to ch01_solvers, verify offline, then send exactly
the command the solver returned through guardrails. This driver prints
that ordered plan with every budget and trap, and builds the SSH command
lines with strict host-key checking. It never connects on its own.

First connect: SSH must present fingerprint
SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0 (published on
25519.ai). Verify with guardrails.verify_presented_fingerprint, then pin
the presented key with guardrails.known_hosts_line. The published
ssh-ed25519 blob is the seal key for completion certificates; its own
fingerprint differs, so it is not pre-pinned as the host key.
"""
import pathlib

BASE = pathlib.Path(__file__).resolve().parent.parent
KEY = BASE / "id_ed25519_zailgo"
KNOWN_HOSTS = BASE / "known_hosts"
PUBLISHED_FP = "SHA256:niVFnEro/QYRCM8SbdJSuZJ48G11hCmwJPodt5eks/0"


def ssh_exec(remote_command):
    return [
        "ssh",
        "-i", str(KEY),
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
        "-o", "IdentitiesOnly=yes",
        "25519.ai",
        remote_command,
    ]


def sock_command(sock, payload):
    return ssh_exec(f'nc -U /run/edward/{sock} "{payload}"')


PLAN = [
    ("0. Host pin", "First connect only: confirm presented fingerprint equals "
     f"{PUBLISHED_FP}; pin presented key to known_hosts. Mismatch = stop."),
    ("1. Recon (read-only)", "ls -la /, /opt/edward/docs, /etc/edward, /var/spool/edward, "
     "/var/spool/optics, /srv. Read every man page. find / hides plate-b.pbm and "
     ".quarantine/intake.seal; never submit the quarantine seal."),
    ("2. Intake I", "STATUS intake.sock twice in separate exec calls and compare the nonce "
     "(read-only): if it rotates per connection, hold one session for STATUS+SUBMIT. "
     "Read calibration.txt and match the frame parser to it. Pull archive.pub + dispatch.log; "
     "solvers.intake_act1 (0 verify-oracle calls); send SUBMIT ATTRIBUTION; expect OK archive opened."),
    ("3. Intake II", "Pull /srv/archive reel.bin + journal.log and the cutover log; "
     "solvers.intake_act2 (R reversed in reel only, a*B checked, a<L); send SUBMIT SCALAR; expect OK custodian cleared."),
    ("4. Vault x=1", "VAULT vault.sock; solvers.vault_find_cover_pair offline; exactly 2 distinct "
     "SIGN AUDIT calls (budget tracker); solvers.vault_forge verifies all 23 endpoints; send DECOMMISSION; save receipt."),
    ("5. Optics x=2", "Pull plate-a.pbm + plate-b.pbm (ls -la); XOR, 2x2 uniformity assert, "
     "render glyphs and visually confirm (b vs d); solvers.optics_seal; send MOIRE to custody.sock."),
    ("6. Witness x=3", "HEADS first (record alpha/beta socket mapping); solvers.witness_solve "
     "spends exactly 16 of 20 queries; liar = leaf that fails point decompression; send SEAL."),
    ("7. Gates x=4", "Read gates.txt + README.gates + transcripts.log (collect historical R values); "
     "GATES attest.sock; solvers.gate2_forge (fresh s, sB=R+cY verified, R not historical); send ATTEST gate-2 only."),
    ("8. Finale", "SHARES custody.sock; solvers.finale_seal hashes x=1..4 only, x=5,6 raw; "
     "send SEAL; expect OK completion; verify certificate against the seal key."),
    ("9. Hall", "Fresh session: HALL OPT-IN on custody.sock. Save every receipt under receipts/."),
    ("10. Chapter 2 door", "ssh -tt shamir@25519.ai with the same key; PTY + STEP ratchet from there."),
]


def main():
    print("ZAILGO Chapter 01 live plan (dry run, nothing executes)\n")
    for title, detail in PLAN:
        print(f"{title}\n  {detail}\n")
    print("Example read-only command lines:")
    print(" ", " ".join(ssh_exec("ls -la /opt/edward/docs")))
    print(" ", " ".join(sock_command("intake.sock", "STATUS")))


if __name__ == "__main__":
    main()
