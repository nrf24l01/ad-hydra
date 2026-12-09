#!/usr/bin/env python3
"""Fix-round 3 regression suite — written FIRST against the post-run-2 tree.

The defect: `snapshot_collector_stats` did `rm -f "$out"` before signalling, but
the fixture writes every snapshot through a descriptor it opened once at startup
(after the privilege drop it cannot reopen the path). Unlinking the path orphans
that inode, so the write never reappears and the case dies at the first snapshot.

These tests use a **real held-descriptor writer child** (no socket, no fixture
traffic, no privilege drop, no OS signal): the shell helper under test is the
shipped `snapshot_collector_stats`, and the only substitute is
`signal_pid_checked`, which the test redirects to a command file the child polls.

Covered: old unlink repro (must now succeed), stale non-empty content (must not
be accepted), delayed write (must not return early), same-length/coarse-mtime
(generation decides), torn JSON (never accepted), swapped inode, uid mismatch,
stale generation timeout, missing path timeout, the real fixture flush sequence,
and the single-helper rule for the peercred attempt.

Pure: no VM, network, socket, UDS, listener, BPF, capture, netns, mount, build or
Git write. The writer child holds an ordinary temp file descriptor.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DRIVER_DIR = Path(os.environ.get("COLLECTOR_DRIVER_DIR", str(HERE)))
sys.path.insert(0, str(HERE))

FIXTURE_SCHEMA = "guard-mirror-collector-fixture-v2"

WRITER_SOURCE = r'''
import json, os, sys, time

path, cmd_path, start_generation, delay_ms = sys.argv[1:5]
start_generation = int(start_generation)
delay_ms = int(delay_ms)

fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
generation = [start_generation]


def emit():
    generation[0] += 1
    payload = {
        "schema": "guard-mirror-collector-fixture-v2",
        "stats_snapshot_generation": generation[0],
        "stats_observed_ns": time.time_ns(),
        "process_uid": os.getuid(),
        "connections": 0,
        "artificial": True,
    }
    data = (json.dumps(payload, sort_keys=True) + "\n").encode()
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, data)
    os.fsync(fd)


# Pre-existing content, written through the held descriptor (as the fixture does
# for its startup state). Non-empty from the first moment.
emit()

seen = ""
while True:
    try:
        with open(cmd_path, encoding="utf-8") as handle:
            now = handle.read().strip()
    except OSError:
        now = ""
    if now and now != seen:
        seen = now
        if now == "stop":
            break
        if delay_ms:
            time.sleep(delay_ms / 1000.0)
        emit()
    time.sleep(0.005)
os.close(fd)
'''


class Harness:
    """A held-descriptor stats writer plus the cmd file the stub signaller uses."""

    def __init__(self, tmp: Path, *, start_generation: int = 0, delay_ms: int = 0):
        self.path = tmp / "collector-stats.json"
        self.cmd = tmp / "signal-cmd"
        self.cmd.write_text("", encoding="utf-8")
        self.script = tmp / "held_fd_writer.py"
        self.script.write_text(WRITER_SOURCE, encoding="utf-8")
        self.proc = subprocess.Popen(
            [sys.executable, str(self.script), str(self.path), str(self.cmd),
             str(start_generation), str(delay_ms)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._wait_initial()

    def _wait_initial(self) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                payload = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                time.sleep(0.02)
                continue
            if payload.get("stats_snapshot_generation") == 1:
                return
            time.sleep(0.02)
        raise RuntimeError("held-fd writer did not publish its initial snapshot")

    def read(self) -> dict | None:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def stop(self) -> None:
        try:
            self.cmd.write_text("stop", encoding="utf-8")
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def run_snapshot(harness: Harness, *, timeout: float = 5.0) -> tuple[int, str]:
    """Source the driver and call the shipped `snapshot_collector_stats`.

    Only `signal_pid_checked` is substituted: it writes "bump" to the command
    file the held-fd writer polls, so the fixture stand-in performs a real write
    through its open descriptor.
    """
    script = f"""
set -u
source "{DRIVER_DIR / 'driver.sh'}"
SCRIPT_DIR="{DRIVER_DIR}"
COLLECTOR_PID=999999
signal_pid_checked() {{
  # A unique token per request: the writer treats any change as a bump.
  printf 'bump-%s' "$(date +%s%N)-$$" > "{harness.cmd}"
  return 0
}}
COLLECTOR_STATS_TIMEOUT_SECONDS="{timeout}"
snapshot_collector_stats "{harness.path}"
echo "SNAPSHOT_OK"
"""
    result = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=60
    )
    return result.returncode, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# The defect: the helper must not unlink the writer's inode.
# ---------------------------------------------------------------------------

def test_snapshot_succeeds_without_unlinking(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    try:
        rc, output = run_snapshot(harness)
        assert rc == 0, f"snapshot helper failed (rc={rc}): {output}"
        assert "SNAPSHOT_OK" in output, output
        payload = harness.read()
        assert payload is not None, "stats path does not hold JSON after the snapshot"
        assert payload["stats_snapshot_generation"] >= 2, payload
    finally:
        harness.stop()


def test_second_snapshot_is_not_satisfied_by_the_first(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    try:
        rc, output = run_snapshot(harness)
        assert rc == 0, output
        first = harness.read()
        rc, output = run_snapshot(harness)
        assert rc == 0, output
        second = harness.read()
        assert second["stats_snapshot_generation"] > first["stats_snapshot_generation"], (
            first,
            second,
        )
    finally:
        harness.stop()


def test_stale_nonempty_content_is_not_accepted(tmp_path: Path) -> None:
    # The writer holds a valid, non-empty snapshot and never advances it: a
    # "path exists and is non-empty" check would return the stale content.
    harness = Harness(tmp_path)
    try:
        script = f"""
set -u
source "{DRIVER_DIR / 'driver.sh'}"
SCRIPT_DIR="{DRIVER_DIR}"
COLLECTOR_PID=999999
signal_pid_checked() {{ return 0; }}
COLLECTOR_STATS_TIMEOUT_SECONDS="1"
snapshot_collector_stats "{harness.path}"
echo "SNAPSHOT_OK"
"""
        result = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=60
        )
        assert result.returncode != 0, (
            "a stale non-empty snapshot was accepted: "
            + result.stdout + result.stderr
        )
        assert "SNAPSHOT_OK" not in result.stdout, result.stdout
    finally:
        harness.stop()


def test_delayed_write_is_waited_for(tmp_path: Path) -> None:
    harness = Harness(tmp_path, delay_ms=800)
    try:
        rc, output = run_snapshot(harness, timeout=8.0)
        assert rc == 0, output
        assert harness.read()["stats_snapshot_generation"] >= 2
    finally:
        harness.stop()


def test_delayed_write_past_timeout_fails_nonzero(tmp_path: Path) -> None:
    harness = Harness(tmp_path, delay_ms=2500)
    try:
        rc, output = run_snapshot(harness, timeout=1.0)
        assert rc != 0, f"a not-yet-written snapshot was accepted: {output}"
    finally:
        harness.stop()


# ---------------------------------------------------------------------------
# The helper's decision model (injected stat/read/clock; no real files).
# ---------------------------------------------------------------------------

def _stats_module():
    import collector_stats  # imported lazily so a missing module is per-test

    return collector_stats


def _before(**overrides) -> dict:
    base = {
        "schema": "guard-mirror-collector-stats-before-v1",
        "path": "/tmp/x",
        "exists": True,
        "inode": 11,
        "device": 22,
        "size": 100,
        "mtime_ns": 1000,
        "generation": 4,
        "request_ns": 5_000,
    }
    base.update(overrides)
    return base


def _info(**overrides) -> dict:
    base = {"inode": 11, "device": 22, "size": 100, "mtime_ns": 1000}
    base.update(overrides)
    return base


def _payload(**overrides) -> str:
    base = {
        "schema": FIXTURE_SCHEMA,
        "stats_snapshot_generation": 5,
        "stats_observed_ns": 6_000,
        "process_uid": 0,
    }
    base.update(overrides)
    return json.dumps(base)


def test_same_length_and_coarse_mtime_accepted() -> None:
    stats = _stats_module()
    # Identical size and mtime_ns: only the generation and the observed clock
    # distinguish the new snapshot from the old one.
    ok, reason, payload = stats.check_fresh(
        _before(),
        text=_payload(),
        info=_info(size=100, mtime_ns=1000),
    )
    assert ok, reason
    assert payload["stats_snapshot_generation"] == 5


def test_torn_json_is_not_accepted() -> None:
    stats = _stats_module()
    torn = _payload()[:40]
    ok, reason, _ = stats.check_fresh(_before(), text=torn, info=_info())
    assert not ok, "a torn JSON prefix was accepted"
    assert reason == "incomplete_json"


def test_swapped_inode_is_rejected() -> None:
    stats = _stats_module()
    ok, reason, _ = stats.check_fresh(
        _before(), text=_payload(), info=_info(inode=99)
    )
    assert not ok
    assert reason == "inode_changed"


def test_process_uid_mismatch_is_rejected() -> None:
    stats = _stats_module()
    ok, reason, _ = stats.check_fresh(
        _before(), text=_payload(process_uid=60981), info=_info(),
        expect_process_uid=0,
    )
    assert not ok
    assert reason == "process_uid_mismatch"


def test_missing_generation_is_rejected() -> None:
    stats = _stats_module()
    text = json.dumps({"schema": FIXTURE_SCHEMA, "stats_observed_ns": 6_000})
    ok, reason, _ = stats.check_fresh(_before(), text=text, info=_info())
    assert not ok
    assert reason == "generation_missing"


def test_observed_before_request_is_rejected() -> None:
    stats = _stats_module()
    ok, reason, _ = stats.check_fresh(
        _before(request_ns=9_000), text=_payload(stats_observed_ns=8_000),
        info=_info(),
    )
    assert not ok
    assert reason == "observed_before_request"


def test_wait_fresh_times_out_on_stale_generation() -> None:
    stats = _stats_module()
    clock = [0.0]
    ok, reason, payload = stats.wait_fresh(
        "/tmp/x",
        _before(generation=9),
        timeout=1.0,
        interval=0.25,
        stat=lambda path: _info(),
        read=lambda path: _payload(stats_snapshot_generation=9,
                                  stats_observed_ns=9_500),
        clock=lambda: clock[0],
        sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
    )
    assert not ok
    assert reason.startswith("timeout:")
    assert payload is None


def test_wait_fresh_accepts_only_the_complete_payload_after_a_torn_read() -> None:
    stats = _stats_module()
    clock = [0.0]
    reads = [_payload()[:30], _payload()]

    def read(path):
        return reads.pop(0) if len(reads) > 1 else reads[0]

    ok, reason, payload = stats.wait_fresh(
        "/tmp/x",
        _before(),
        timeout=2.0,
        interval=0.1,
        stat=lambda path: _info(),
        read=read,
        clock=lambda: clock[0],
        sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
    )
    assert ok, reason
    assert payload["stats_snapshot_generation"] == 5


def test_wait_fresh_missing_path_times_out() -> None:
    stats = _stats_module()
    clock = [0.0]
    ok, reason, payload = stats.wait_fresh(
        "/tmp/x",
        _before(),
        timeout=0.5,
        interval=0.2,
        stat=lambda path: None,
        read=lambda path: None,
        clock=lambda: clock[0],
        sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
    )
    assert not ok
    assert reason.startswith("timeout:")
    assert payload is None


# ---------------------------------------------------------------------------
# Producer shape: the fixture increments the generation on every flush.
# ---------------------------------------------------------------------------

class _IdleListener:
    """A listener that never accepts; it only lets the loop observe stop()."""

    def accept(self):
        raise BlockingIOError("no connection")

    def settimeout(self, seconds):
        pass

    def close(self):
        pass


def test_fixture_flush_sequence_increments_generation() -> None:
    import collector_fixture

    written: list[dict] = []
    wall = [1_000_000]

    def wall_clock():
        wall[0] += 1_000
        return wall[0]

    config = collector_fixture.FixtureConfig(
        socket_path="/tmp/opencode/no-socket.sock",
        expected_peer_uid=0,
        stats_sink=lambda payload: written.append(payload),
    )
    fixture = collector_fixture.Fixture(
        config,
        listener=_IdleListener(),
        clock=lambda: 0.0,
        wall_clock=wall_clock,
    )
    fixture.request_stats()
    fixture.request_stats()
    fixture.stop()
    fixture.run()
    generations = [payload["stats_snapshot_generation"] for payload in written]
    assert generations == sorted(generations), generations
    assert len(set(generations)) == len(generations), generations
    assert generations[0] == 1, generations
    for payload in written:
        assert payload["schema"] == FIXTURE_SCHEMA, payload["schema"]
        assert isinstance(payload["stats_observed_ns"], int)


def test_fixture_never_reopens_the_stats_path() -> None:
    import collector_fixture

    opens: list[str] = []
    written: list[dict] = []

    class CountingOps(collector_fixture._RealOps):
        def open_fd(self, path, flags, mode):
            opens.append(path)
            return super().open_fd(path, flags, mode)

        def socket(self):
            return object()

        def bind(self, listener, path):
            pass

        def chmod(self, path, mode):
            pass

        def listen(self, listener, backlog):
            pass

    written_sink = lambda payload: written.append(payload)  # noqa: E731
    config = collector_fixture.FixtureConfig(
        socket_path="/tmp/opencode/no-socket.sock",
        expected_peer_uid=0,
        stats_path="/tmp/opencode/stats-no-reopen.json",
        stats_sink=written_sink,
    )
    # `start_listener` opens the stats file exactly once; the flush path must not
    # open it again (it writes through the inherited descriptor).
    collector_fixture.start_listener(config, ops=CountingOps())
    stats_opens = [path for path in opens if path.endswith("stats-no-reopen.json")]
    assert len(stats_opens) == 1, stats_opens


# ---------------------------------------------------------------------------
# One helper: the peercred attempt must not keep its own stale-read logic.
# ---------------------------------------------------------------------------

def test_peercred_attempt_uses_the_shared_freshness_helper() -> None:
    source = (DRIVER_DIR / "driver.sh").read_text(encoding="utf-8")
    start = source.index("collector_peercred_attempt() {")
    end = source.index("\n}\n", start)
    body = source[start:end]
    assert "collector_request_fresh_stats" in body, (
        "the peercred attempt still has its own stats-read logic:\n" + body
    )
    assert "[ -s" not in body, (
        "the peercred attempt still uses a bare non-empty check:\n" + body
    )
    # The snapshot wrapper also goes through the one helper, and never removes
    # the path the fixture still holds.
    snap_start = source.index("snapshot_collector_stats() {")
    snap_end = source.index("\n}\n", snap_start)
    snapshot_body = source[snap_start:snap_end]
    assert "collector_request_fresh_stats" in snapshot_body, snapshot_body
    assert "rm -f" not in snapshot_body, snapshot_body
    assert "[ -s" not in snapshot_body, snapshot_body


def main() -> int:
    import inspect

    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        kwargs = {}
        if "tmp_path" in inspect.signature(fn).parameters:
            kwargs["tmp_path"] = Path(tempfile.mkdtemp(dir="/tmp/opencode"))
        try:
            fn(**kwargs)
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())