#!/usr/bin/env python3
"""Fix-round 2 regression suite — written FIRST against the post-round-1 tree.

Each test reproduces one scoped re-review finding against the **current** code so
the RED is behavioural, not a missing-module artefact:

  C5  the driver verifies `$LAB_ROOT` while every artifact lives in
      `$EVIDENCE_ROOT` → every case reads as NOT RUN
  C6  the collector fixture `listen()`s before the privilege drop, so Guard's
      post-connect `SO_PEERCRED` latches root, not the transient uid; there is no
      `start_listener` seam to prove the order
  C7  the off-case live-ref check is lab-wide, so Core/fixture argv (which
      contains `$LAB_ROOT/`) is misread as a collector
  I5  `collector_transient_uid_available` treats *any* non-zero `getent`/`pgrep`
      exit as "free"; an NSS error must be `unknown` and refused
  I8b the Guard-uid check uses `id -u "$PID"` (a user name), which fails and
      falls back to 0

Pure only: no OS socket, listener, Guard, Core, netns, BPF, capture or VM. The
C5 and C7 tests spawn bounded `python3 -c` children and inspect `/proc`; the C6
test injects a fake listener/ops object.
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
REPO = HERE.parent.parent.parent
sys.path.insert(0, str(HERE))

import collector_fixture  # noqa: E402
import test_verify_collector as tv  # noqa: E402

LAB = "/root/hydra-mirror-collector-20261205T000000Z-abcd1234"


def _run(bash: str, *argv: str, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-c", bash, "_", *argv],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )


# ---------------------------------------------------------------------------
# C5 — verification must read the evidence root, not the lab root.
# ---------------------------------------------------------------------------

def test_c5_driver_verification_reads_evidence_root(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    lab = tmp_path / "lab"
    lab.mkdir()
    tv.build_off(evidence)  # real producer-shaped artifacts under evidence/
    driver = HERE / "driver.sh"
    script = f"""
set -u
source {driver}
SCRIPT_DIR="{HERE}"
CURRENT_CASE=collector-off
LAB_ROOT="$1"
EVIDENCE_ROOT="$2"
ARTIFACTS_DIR="$EVIDENCE_ROOT/artifacts"
USER_NAME=labuser
collector_run_verification
"""
    result = _run(script, str(lab), str(evidence))
    gates_path = evidence / "artifacts" / "gates.json"
    assert gates_path.is_file(), result.stderr
    gates = json.loads(gates_path.read_text(encoding="utf-8"))
    not_run = [
        name for name, row in gates["gates"].items() if row["result"] == "NOT RUN"
    ]
    assert not not_run, (
        "C5: verification read the wrong root; NOT RUN gates: "
        + ", ".join(sorted(not_run)[:5])
        + f" (rc={result.returncode})"
    )
    assert gates["counts"]["PASS"] >= 1


def test_c5_all_five_cases_via_driver_invocation(tmp_path: Path) -> None:
    """Every case's producer-shaped evidence must verify from its evidence root.

    Builds the real `artifacts/` + `fixture/` layout under a distinct evidence
    root while `$LAB_ROOT` is a separate (empty) directory, then runs the
    driver's exact `collector_run_verification` and the five-report acceptance.
    """
    import collector_acceptance
    import test_verify_collector as builders

    driver = HERE / "driver.sh"
    statuses = []
    for case, builder in builders.BUILDERS.items():
        evidence = tmp_path / case / "evidence"
        lab = tmp_path / case / "lab"
        lab.mkdir(parents=True)
        builder(evidence)
        script = f"""
set -u
source {driver}
CURRENT_CASE={case}
LAB_ROOT="$1"
EVIDENCE_ROOT="$2"
ARTIFACTS_DIR="$EVIDENCE_ROOT/artifacts"
USER_NAME=labuser
collector_run_verification
"""
        result = _run(script, str(lab), str(evidence))
        gates_path = evidence / "artifacts" / "gates.json"
        assert gates_path.is_file(), (case, result.stderr)
        gates = json.loads(gates_path.read_text(encoding="utf-8"))
        not_run = [
            name for name, row in gates["gates"].items() if row["result"] != "PASS"
        ]
        assert not not_run, f"{case}: non-PASS gates {sorted(not_run)[:5]}"
        statuses.append(str(evidence / "status.tsv"))
    acceptance_gates, detail = collector_acceptance.acceptance(statuses)
    assert all(acceptance_gates.values()), (acceptance_gates, detail)
    assert collector_acceptance.exit_code(
        acceptance_gates, verdict=detail.get("verdict")
    ) == 0


# ---------------------------------------------------------------------------
# C6 — `listen()` must happen after the privilege drop; record `listen_uid`.
# ---------------------------------------------------------------------------

class FakeOps:
    def __init__(self, *, uid_after_drop: int = 60981):
        self.events: list[str] = []
        self.uid = 0
        self.uid_after_drop = uid_after_drop
        self.ready_payload = b""

    def socket(self):
        self.events.append("socket")
        return object()

    def bind(self, listener, path):
        self.events.append("bind")

    def chmod(self, path, mode):
        self.events.append("chmod")

    def chown(self, path, uid, gid):
        self.events.append("chown")

    def open_fd(self, path, flags, mode):
        self.events.append("open")
        return len(self.events)

    def close_fd(self, fd):
        self.events.append("close")

    def setgroups(self, groups):
        self.events.append("setgroups")

    def setgid(self, gid):
        self.events.append("setgid")

    def setuid(self, uid):
        self.events.append("setuid")
        self.uid = self.uid_after_drop

    def listen(self, listener, backlog):
        self.events.append("listen")

    def listen_uid(self):
        # The credential the kernel actually latches: whatever uid is in effect
        # at the listen() call.
        return self.uid

    def process_uid(self):
        return self.uid

    def write_all(self, fd, data):
        self.events.append("write_ready")
        self.ready_payload = data


def test_c6_listen_after_setuid_and_listen_uid(monkeypatch=None) -> None:
    config = collector_fixture.FixtureConfig(
        socket_path=f"{LAB}/collector.sock",
        expected_peer_uid=0,
        socket_owner_uid=0,
        parent_owner_uid=0,
        drop_to_uid=60981,
        drop_to_gid=60981,
        ready_path=f"{LAB}/collector.ready",
        stats_path=f"{LAB}/collector-stats.json",
    )
    assert hasattr(collector_fixture, "start_listener"), (
        "C6: no start_listener seam; the bind/drop/listen order cannot be proven"
    )
    ops = FakeOps()
    result = collector_fixture.start_listener(config, ops=ops)
    order = ops.events
    assert "setuid" in order and "listen" in order, order
    assert order.index("listen") > order.index("setuid"), (
        "C6: listen() happens before the privilege drop: " + ",".join(order)
    )
    assert "bind" in order and order.index("bind") < order.index("setuid"), order
    assert "setgroups" in order and order.index("setgroups") < order.index("setuid"), order
    assert result["listen_uid"] == 60981, result
    assert result["process_uid"] == 60981, result
    ready = json.loads(ops.ready_payload.decode())
    assert ready["listen_uid"] == 60981, ready
    assert ready["process_uid"] == 60981, ready


# ---------------------------------------------------------------------------
# C7 — the off-case live-ref check must be collector-specific.
# ---------------------------------------------------------------------------

def _spawn(argv: list[str]) -> subprocess.Popen:
    return subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_c7_collector_specific_live_refs(tmp_path: Path) -> None:
    assert hasattr(collector_fixture, "scan_live_refs"), (
        "C7: no collector-specific live-ref scanner"
    )
    lab = tmp_path / "lab"
    lab.mkdir()
    socket = str(lab / "collector.sock")
    # A Core-shaped child: argv contains the lab path but never the collector
    # fixture name/socket.
    core = _spawn([
        sys.executable, "-c", "import time; time.sleep(30)",
        "hydra-core", "--socket", str(lab / "run" / "proxy.sock"),
        "--database", str(lab / "core" / "core.sqlite3"),
    ])
    # A collector-shaped child: argv contains collector_fixture.py + the socket.
    collector = _spawn([
        sys.executable, "-c", "import time; time.sleep(30)",
        "collector_fixture.py", "--socket", socket,
    ])
    try:
        time.sleep(0.4)
        # The pre-fix lab-wide helper counts the Core child as a lab ref.
        old = _run(
            f'source "{HERE}/collector_lab.sh"; LAB_ROOT="$1"; collector_lab_has_live_refs',
            str(lab),
        )
        assert old.stdout.strip() == "1", (
            f"C7: expected the lab-wide helper to misclassify Core as 1, got {old.stdout!r}"
        )
        result = collector_fixture.scan_live_refs(socket)
        assert result["error"] is None, result
        assert result["count"] == 1, result
        assert collector.pid in result["pids"], (collector.pid, result)
        assert core.pid not in result["pids"], (core.pid, result)
        # Only-Core/fixture (no collector) must report zero.
        collector.terminate()
        collector.wait(timeout=10)
        time.sleep(0.3)
        result = collector_fixture.scan_live_refs(socket)
        assert result["count"] == 0, result
    finally:
        for proc in (core, collector):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()


def test_c7_gate_rejects_lab_wide_literal(tmp_path: Path) -> None:
    # The real pre-fix helper counts Core/fixture argv as a lab ref. Show that a
    # lab-wide value must never satisfy the collector gate.
    root = tmp_path / "off"
    tv.build_off(root)
    observation = root / "artifacts" / "collector-socket-observe.json"
    data = json.loads(observation.read_text(encoding="utf-8"))
    data["collector_live_refs"] = 0
    data["lab_live_refs"] = 1  # the real lab-wide helper's value (Core/fixture alive)
    data["lab_process_count"] = 3  # Core + fixture + guard, diagnostics only
    observation.write_text(json.dumps(data), encoding="utf-8")
    view = __import__("verify_collector").Lab(str(root), "collector-off", "labuser")
    result, reason = __import__("verify_collector").gate_no_socket_connection(view)
    assert result == "PASS", reason


# ---------------------------------------------------------------------------
# I5 — getent/pgrep error semantics must be fail-closed.
# ---------------------------------------------------------------------------

def test_i5_getent_error_is_unknown(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "getent").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (bin_dir / "getent").chmod(0o755)
    (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (bin_dir / "pgrep").chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
    result = _run(
        f'source "{HERE}/collector_lab.sh"; collector_transient_uid_available 61000 61000',
        env=env,
    )
    verdict = result.stdout.strip()
    assert verdict == "unknown", f"I5: getent rc=1 must be unknown, got {verdict!r}"


def test_i5_getent_notfound_and_exists(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (bin_dir / "pgrep").chmod(0o755)
    notfound = bin_dir / "getent"
    notfound.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
    notfound.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
    out = _run(
        f'source "{HERE}/collector_lab.sh"; collector_transient_uid_available 61000 61000',
        env=env,
    ).stdout.strip()
    assert out == "ok", out
    notfound.write_text(
        "#!/bin/sh\nif [ \"$1\" = passwd ]; then printf 'x:x:61000:61000::/:/bin/false\\n'; exit 0; fi\nexit 2\n",
        encoding="utf-8",
    )
    out = _run(
        f'source "{HERE}/collector_lab.sh"; collector_transient_uid_available 61000 61000',
        env=env,
    ).stdout.strip()
    assert out == "uid_exists", out


def test_i5_pgrep_error_is_unknown(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "getent").write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
    (bin_dir / "getent").chmod(0o755)
    (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    (bin_dir / "pgrep").chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
    result = _run(
        f'source "{HERE}/collector_lab.sh"; collector_transient_uid_available 61000 61000',
        env=env,
    )
    assert result.stdout.strip() == "unknown", result.stdout


# ---------------------------------------------------------------------------
# I8b — Guard uid must be read from /proc, not `id -u "<pid>"`.
# ---------------------------------------------------------------------------

def test_i8b_proc_uid_helper(tmp_path: Path) -> None:
    child = _spawn([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.3)
        result = _run(
            f'source "{HERE}/collector_lab.sh"; collector_proc_uid "$1"', str(child.pid)
        )
        assert result.stdout.strip() == str(os.getuid()), (
            f"I8b: collector_proc_uid returned {result.stdout!r} for pid {child.pid}"
        )
        # The pre-fix expression `id -u <pid>` treats the pid as a user name.
        old = subprocess.run(
            ["id", "-u", str(child.pid)], capture_output=True, text=True
        )
        assert old.returncode != 0 or not old.stdout.strip(), (
            "the old id -u <pid> expression unexpectedly resolved"
        )
        missing = _run(
            f'source "{HERE}/collector_lab.sh"; collector_proc_uid 999999', ""
        )
        assert missing.returncode != 0, "a missing pid must fail, not fall back to 0"
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        directory = Path(tempfile.mkdtemp(dir="/tmp/opencode"))
        try:
            fn(directory)
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())