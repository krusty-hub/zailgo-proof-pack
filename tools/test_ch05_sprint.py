"""Offline sprint tests for the hardened Chapter 05 recon + brief.

Drives run_recon with a fake connection (no network, no server
contact), proves the manifest survives a mid-run connection drop,
proves no socket command can reach the wire, and runs the brief
generator against the real Chapter 04 man pages as a fixture.
"""
import asyncio
import json
import pathlib
import shutil
import sys
import tempfile

sys.path.insert(0, ".")
from ch05_recon import check_command, run_recon
from ch05_brief import build_brief, parse_man_page

TOOLS = pathlib.Path(__file__).resolve().parent
CH04 = TOOLS.parent / "ch04"

ROOT_PUB = "ab" * 32
MAN_PAGE = (
    "STAGEONE(1)\n"
    "Verify signed artifacts against /etc/edward/ch05/root.pub.\n"
    "Socket /run/edward/ch05/stageone.sock accepts STEP SUBMIT <hex>.\n"
    "STEP verbs: SUBMIT <answer_hex>, then VDF <y> <pi>.\n"
    "Budget: 6 billable units. Wrong actions cost 1 unit.\n"
    "A balance of 0/6 permits free actions and cached replies.\n"
    "Session TTL: 600s sliding / 3600s absolute cap.\n"
    "Session commands: HELP, STATUS, OPEN, STEP <payload> <mac>, CLOSE.\n"
    "STATUS replays receipt and reports budget.\n"
    "Hard-lock triggers: budget exhaustion.\n"
)


class FakeResult:
    def __init__(self, stdout="", stderr="", exit_status=0):
        self.stdout = stdout
        self.stderr = stderr
        self.exit_status = exit_status


class FakeConn:
    """Records every command; drops the connection when told to."""

    def __init__(self, drop_on_pull=None):
        self.commands = []
        self.drop_on_pull = drop_on_pull
        self.pulls = 0

    async def run(self, command, encoding="utf-8", check=False):
        self.commands.append(command)
        if encoding is None:  # binary pull
            self.pulls += 1
            if self.drop_on_pull and self.pulls >= self.drop_on_pull:
                raise ConnectionError("simulated edwardd drop")
            if command.endswith("stageone.1"):
                return FakeResult(stdout=MAN_PAGE.encode())
            if command.endswith("root.pub"):
                return FakeResult(stdout=(ROOT_PUB + "\n").encode())
            if command.endswith("instance.bin"):
                return FakeResult(stdout=b"\x00\x01\x02binary")
            return FakeResult(stdout=b"")
        table = {
            "pwd": "/home/stagefive\n",
            "id": "uid=1005(stagefive)\n",
            "ls -la": "-rw-r--r-- 1 stagefive stagefive 12 note.txt\n",
            "ls -la /opt/edward/docs/ch05/": "-rw-r--r-- 1 root root 400 stageone.1\n",
            "ls -la /etc/edward/ch05/": "-rw-r--r-- 1 root root 65 root.pub\n",
            f"cat /etc/edward/ch05/root.pub": ROOT_PUB + "\n",
            "find /opt/edward/docs/ch05 -maxdepth 2 -type f": "/opt/edward/docs/ch05/stageone.1\n",
            "find /etc/edward/ch05 -maxdepth 2 -type f": "/etc/edward/ch05/root.pub\n/etc/edward/ch05/secret.key\n",
            "ls -la /run/edward/": "drwxr-xr-x 2 root root 60 ch05\n",
            "ls -la /run/edward/ch05/": "srwxrwxrwx 1 root root 0 stageone.sock\n",
            "ls -la /srv/ch05/": "-rw-r--r-- 1 root root 9000 instance.bin\n",
            "find /srv/ch05 -maxdepth 4 -type f": "/srv/ch05/instance.bin\n",
            "find /home/stagefive -maxdepth 3 -type f": "/home/stagefive/note.txt\n",
        }
        return FakeResult(stdout=table.get(command, ""))


def test_recon_fake_run():
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "recon"
        conn = FakeConn()
        manifest = asyncio.run(run_recon(conn, "stagefive", out, "SHA256:test"))
        # Every command that reached the wire passes the allowlist.
        for command in conn.commands:
            check_command(command)
            assert "nc -U" not in command and "STEP" not in command
        # secret.key under /etc is never pulled (only .pub leaves /etc).
        pulled = [f["remote"] for f in manifest["files"]]
        assert "/etc/edward/ch05/secret.key" not in pulled, pulled
        assert "/opt/edward/docs/ch05/stageone.1" in pulled
        assert "/srv/ch05/instance.bin" in pulled
        # Manifest on disk matches the returned manifest.
        on_disk = json.loads((out / "manifest.json").read_text())
        assert on_disk["username"] == "stagefive"
        assert on_disk["total_pulled_bytes"] > 0
        # Brief builds from the fake recon and clears STATUS as free.
        brief = build_brief(out)
        assert brief["root_pub"] == ROOT_PUB
        assert len(brief["stages"]) == 1
        assert brief["stages"][0]["status_verdict"] == "FREE-CONFIRMED", brief["stages"][0]
        assert (out / "BRIEF.md").is_file()
        assert (out / "ALERT.txt").is_file()
        prompt = (out / "CHATGPT_REFUTE_PROMPT.txt").read_text()
        assert ROOT_PUB not in prompt, "sanitized prompt must not carry root.pub value"
        print("PASS fake recon run: allowlist held, brief built, prompt sanitized")


def test_recon_survives_drop():
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "recon"
        conn = FakeConn(drop_on_pull=2)
        manifest = asyncio.run(run_recon(conn, "stagefive", out, "SHA256:test"))
        on_disk = json.loads((out / "manifest.json").read_text())
        assert on_disk["errors"], "drop must be recorded, not fatal"
        assert len(manifest["commands"]) >= 12, "inventory must complete before pulls"
        print("PASS recon survives a mid-pull drop with manifest intact")


def test_brief_on_ch04_fixture():
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "recon"
        out.mkdir()
        for page in sorted(CH04.glob("opt__edward__docs__ch04__*.1")):
            shutil.copy(page, out / page.name)
        shutil.copy(CH04 / "etc__edward__ch04__root.pub", out / "etc__edward__ch04__root.pub")
        (out / "manifest.json").write_text(json.dumps({"username": "bob", "files": [], "skipped": [], "errors": []}))
        brief = build_brief(out)
        by_stage = {s["stage"]: s for s in brief["stages"]}
        assert len(by_stage) == 6, by_stage.keys()
        # Penrose requires OPEN knock clearance: STATUS must defer.
        assert by_stage["Penrose"]["status_verdict"] == "DEFERRED-OPEN", by_stage["Penrose"]
        # Arena page states no-budget handling: STATUS clears as free.
        assert by_stage["Arena"]["status_verdict"] == "FREE-CONFIRMED", by_stage["Arena"]
        # Every stage captured its socket and verbs.
        for stage, info in by_stage.items():
            assert info["socket"].startswith("/run/edward/ch04/"), (stage, info["socket"])
        assert "CIRCUIT" in by_stage["Penrose"]["step_verbs"]
        assert brief["root_pub"] == "459053f6c59151b2df512b55161a0d167e08468ca8d158798bd4e46c2d4221b8"
        brief_text = (out / "BRIEF.md").read_text()
        assert "48 hours" in brief_text
        print("PASS brief on Chapter 04 fixture: 6 stages, verdicts correct")


def test_verdict_unknown_without_status():
    page = "QUIET(1)\nSocket /run/edward/ch05/quiet.sock accepts STEP SUBMIT <hex>.\nSession commands: HELP, OPEN, STEP <payload> <mac>, CLOSE.\n"
    info = parse_man_page(page, "quiet.1")
    assert info["status_verdict"] == "UNKNOWN", info
    print("PASS no STATUS defined means no probe")


if __name__ == "__main__":
    test_recon_fake_run()
    test_recon_survives_drop()
    test_brief_on_ch04_fixture()
    test_verdict_unknown_without_status()
    print("ALL CH05 SPRINT TESTS PASS")
