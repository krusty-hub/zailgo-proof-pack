"""Chapter 05 Phase B live run. Authorized by Emmanuel 2026-12-16 09:31 WAT.

Sequence per ch05/PREOPEN_PACK.md: raw PTY, AT, ATE0, ATDT 202-555-0199,
single OPEN with dual-verified knock + almond, three FRAME/STEP rounds
with offline-verified solver output, CLEAR, HALL ON. Any ERR stops the
run with the transcript preserved. No blind resends. Budget: 6 credits,
expected spend 0.
"""
import asyncio
import base64
import hashlib
import json
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ch05_wpm import solve_frame  # noqa: E402
from ssh_client import connect  # noqa: E402

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "ch05"
STATE = json.loads((OUT / "state.json").read_text())
OPEN_LINE = STATE["open_line"]
assert OPEN_LINE == "OPEN 047127703205986e317cd308f194888b0da0010184be4a419f381d430bba2048 almond"
assert "0144" not in OPEN_LINE

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")


class Stop(Exception):
    def __init__(self, stage, detail):
        super().__init__(f"STOP at {stage}: {detail}")
        self.stage = stage
        self.detail = detail


class Session:
    def __init__(self, conn, proc):
        self.conn = conn
        self.proc = proc
        self.t0 = time.monotonic()
        self.chunks = []
        self.sent = []
        self.buf = b""

    def save(self):
        raw = b"".join(c for _, c in self.chunks)
        (OUT / "phaseb_transcript.log").write_bytes(raw)
        (OUT / "phaseb_chunks.json").write_text(json.dumps(
            [{"t": t, "b64": base64.b64encode(c).decode()} for t, c in self.chunks]))

    async def _pump(self, duration=0.25):
        try:
            data = await asyncio.wait_for(self.proc.stdout.read(65536), timeout=duration)
            if data:
                self.chunks.append((time.monotonic() - self.t0, data))
                self.buf += data
                self.save()
                return True
        except asyncio.TimeoutError:
            pass
        return False

    async def read_until(self, needles, timeout=30.0, quiet_after=1.2):
        """Pump until any needle appears in buf (bytes), then read to quiet."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            text = self.buf
            if any(n in text for n in needles):
                # settle: read until quiet_after seconds with no new data
                idle = 0.0
                while idle < quiet_after:
                    got = await self._pump(0.25)
                    idle = 0.0 if got else idle + 0.25
                return True
            await self._pump(0.25)
        return any(n in self.buf for n in needles)

    async def read_quiet(self, quiet=1.5, max_wait=20.0):
        idle = 0.0
        waited = 0.0
        while waited < max_wait:
            got = await self._pump(0.25)
            waited += 0.25
            idle = 0.0 if got else idle + 0.25
            if idle >= quiet and waited > quiet:
                break

    def take_lines(self):
        """Extract complete lines from buf, keep remainder."""
        text = self.buf.decode("latin1")
        parts = re.split(r"\r\n|\r|\n", text)
        self.buf = parts[-1].encode("latin1")
        return [p for p in parts[:-1]]

    async def send_chunked(self, line: str, term=b"\r"):
        data = line.encode() + term
        self.sent.append({"t": time.monotonic() - self.t0, "line_sha256": hashlib.sha256(data).hexdigest(),
                          "line_len": len(data), "preview": line[:80]})
        print(f">>> [{len(data)}B] {line[:100]}{'...' if len(line) > 100 else ''}")
        for i in range(0, len(data), 128):
            self.proc.stdin.write(data[i:i + 128])
            await asyncio.sleep(0.005)
        self.save()


async def keepalive(conn):
    while True:
        await asyncio.sleep(20)
        try:
            conn.send_keepalive()
        except Exception:
            pass


def parse_frame(lines):
    for ln in lines:
        ln = ln.strip()
        if ln.startswith("FRAME "):
            f = ln.split(" ")
            if len(f) != 6:
                raise Stop("frame-parse", f"FRAME field count {len(f)} != 6: {ln[:120]}")
            _, rnd, token, slots, grid_b64, rx_b64 = f
            if not HEX64.match(token):
                raise Stop("frame-parse", f"bad token {token[:32]}")
            if sorted(slots) != ["0", "1", "2", "3"]:
                raise Stop("frame-parse", f"bad slots {slots!r}")
            try:
                grid = base64.b64decode(grid_b64, validate=True)
                rx = base64.b64decode(rx_b64, validate=True)
            except Exception as e:
                raise Stop("frame-parse", f"base64 decode failed: {e}")
            if len(grid) != 512:
                raise Stop("frame-parse", f"grid {len(grid)} bytes != 512")
            if len(rx) != 16384:
                raise Stop("frame-parse", f"rx {len(rx)} bytes != 16384")
            return {"round": rnd, "token": token, "slots": slots,
                    "grid": grid, "rx": rx, "raw_line": ln}
    return None


def check_err(lines, stage):
    for ln in lines:
        s = ln.strip()
        if s.startswith("ERR") or " ERR " in s or s == "ERROR":
            raise Stop(stage, f"server error line: {s[:200]}")


async def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"started_wat": "2026-12-16", "rounds": [], "status": "running"}
    conn, fp = await connect("rivest")
    print("HOST KEY OK", fp)
    result["host_fingerprint"] = fp
    proc = await conn.create_process(term_type="xterm-256color", term_size=(80, 24), encoding=None)
    s = Session(conn, proc)
    ka = asyncio.create_task(keepalive(conn))
    try:
        await s.read_quiet(2.0, 10.0)
        s.take_lines()
        # Raw PTY mode, then modem
        await s.send_chunked("stty raw -echo", term=b"\n")
        await s.read_quiet(1.0, 8.0)
        s.take_lines()
        await s.send_chunked("modem")
        await s.read_quiet(1.5, 10.0)
        lines = s.take_lines()
        print("modem start lines:", lines[-4:])
        # AT readiness
        await s.send_chunked("AT")
        ok = await s.read_until([b"OK", b"ERR", b"ERROR"], timeout=15.0)
        lines = s.take_lines()
        check_err(lines, "at")
        if not ok or not any(l.strip() == "OK" for l in lines):
            raise Stop("at", f"no OK to AT; lines={lines[-6:]}")
        print("AT OK")
        await s.send_chunked("ATE0")
        ok = await s.read_until([b"OK", b"ERR", b"ERROR"], timeout=15.0)
        lines = s.take_lines()
        check_err(lines, "ate0")
        if not ok or not any(l.strip() == "OK" for l in lines):
            raise Stop("ate0", f"no OK to ATE0; lines={lines[-6:]}")
        print("ATE0 OK")
        # Dial line card (never 0144)
        await s.send_chunked("ATDT 202-555-0199")
        ok = await s.read_until([b"CONNECT", b"ERR", b"ERROR", b"NO CARRIER", b"BUSY"], timeout=30.0)
        lines = s.take_lines()
        check_err(lines, "dial")
        if not ok or not any("CONNECT" in l for l in lines):
            raise Stop("dial", f"no CONNECT; lines={lines[-8:]}")
        print("CONNECT:", [l for l in lines if "CONNECT" in l])
        result["dial_lines"] = lines
        # Single OPEN
        await s.send_chunked(OPEN_LINE)
        ok = await s.read_until([b"FRAME ", b"ERR", b"ERROR"], timeout=30.0)
        lines = s.take_lines()
        check_err(lines, "open")
        frame = parse_frame(lines)
        if frame is None:
            raise Stop("open", f"no FRAME after OPEN; lines={lines[-8:]}")
        print(f"OPEN accepted, FRAME round={frame['round']} slots={frame['slots']}")
        result["open_response_lines"] = lines

        for rnd_idx in (1, 2, 3):
            (OUT / f"frame_round{rnd_idx}.txt").write_text(frame["raw_line"] + "\n")
            try:
                nonce_hex, mask_hex, tx_b64, report = solve_frame(frame["slots"], frame["grid"], frame["rx"])
            except AssertionError as e:
                raise Stop(f"solve-round{rnd_idx}", f"solver assert failed: {e}")
            print(f"round {rnd_idx} solver clean: {report}")
            emu = None
            if rnd_idx == 1:
                from rv64emu import run_binary
                code, out, _vm = await asyncio.to_thread(
                    run_binary, str(OUT / "tec-fmodem.rv64"), frame["rx"])
                emu = {"exit": code, "stdout_hex": out.hex()}
                print(f"emulator cross-check: exit={code} stdout={out.hex()}")
                if code != 0 or out.hex() != nonce_hex:
                    raise Stop("emulator-round1",
                               f"emulator nonce {out.hex()} != solver nonce {nonce_hex} (exit {code})")
            step_line = f"STEP {frame['token']} {nonce_hex} {mask_hex} {tx_b64}"
            f = step_line.split(" ")
            assert len(f) == 5 and f[1] == frame["token"] and HEX32.match(f[2]) and HEX16.match(f[3])
            assert int(mask_hex, 16) >> 63 == 0, "mask bit 63 set"
            assert len(tx_b64) == 2732, f"tx_b64 len {len(tx_b64)}"
            (OUT / f"step_round{rnd_idx}.txt").write_text(step_line + "\n")
            await s.send_chunked(step_line)
            if rnd_idx < 3:
                ok = await s.read_until([b"FRAME ", b"ERR", b"ERROR"], timeout=30.0)
                lines = s.take_lines()
                check_err(lines, f"step-round{rnd_idx}")
                nxt = parse_frame(lines)
                if nxt is None:
                    raise Stop(f"step-round{rnd_idx}", f"no next FRAME; lines={lines[-8:]}")
                result["rounds"].append({
                    "round_index": rnd_idx, "frame_round_field": frame["round"],
                    "frame_token": frame["token"], "slots": frame["slots"],
                    "solver_report": report, "emulator": emu,
                    "step_line_sha256": hashlib.sha256(step_line.encode()).hexdigest(),
                    "response_lines": lines})
                frame = nxt
                print(f"round {rnd_idx} accepted; next FRAME round={frame['round']} slots={frame['slots']}")
            else:
                ok = await s.read_until([b"CLEAR", b"ERR", b"ERROR"], timeout=30.0)
                await s.read_quiet(3.0, 12.0)
                lines = s.take_lines()
                check_err(lines, "step-round3")
                clear_lines = [l.strip() for l in lines if l.strip().startswith("CLEAR")]
                if not clear_lines:
                    raise Stop("step-round3", f"no CLEAR; lines={lines[-10:]}")
                result["rounds"].append({
                    "round_index": rnd_idx, "frame_round_field": frame["round"],
                    "frame_token": frame["token"], "slots": frame["slots"],
                    "solver_report": report, "emulator": emu,
                    "step_line_sha256": hashlib.sha256(step_line.encode()).hexdigest(),
                    "response_lines": lines})
                result["clear_lines"] = clear_lines
                result["post_clear_lines"] = lines
                print("CLEAR:", clear_lines)
                print("post-CLEAR lines:", lines)
        # HALL ON
        await s.send_chunked("HALL ON")
        ok = await s.read_until([b"HALL", b"ERR", b"ERROR"], timeout=20.0)
        lines = s.take_lines()
        check_err(lines, "hall")
        result["hall_lines"] = lines
        print("HALL lines:", lines)
        if not any("OK HALL ON" in l for l in lines):
            raise Stop("hall", f"no OK HALL ON; lines={lines[-8:]}")
        result["status"] = "cleared"
        # Clean detach (free)
        try:
            await s.send_chunked("QUIT")
            await s.read_quiet(1.5, 8.0)
            result["quit_lines"] = s.take_lines()
        except Exception:
            pass
    except Stop as e:
        result["status"] = "stopped"
        result["stop_stage"] = e.stage
        result["stop_detail"] = e.detail
        print(f"STOPPED: {e}")
    except Exception as e:
        result["status"] = "error"
        result["error"] = repr(e)
        print(f"ERROR: {e!r}")
    finally:
        ka.cancel()
        s.save()
        result["sent_log"] = s.sent
        (OUT / "phaseb_result.json").write_text(json.dumps(result, indent=2) + "\n")
        print("RESULT STATUS:", result["status"])
        try:
            proc.stdin.write(b"exit\r")
            await asyncio.wait_for(proc.wait_closed(), timeout=5)
        except Exception:
            pass
        conn.close()


if __name__ == "__main__":
    asyncio.run(main())
