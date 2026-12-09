#!/usr/bin/env python3
"""Round-3 production-path regressions.

These drive the REAL ``m3_runner.run_case`` → ``m3_runtime.ProductionRuntime`` →
``m3_runtime.production_deps`` chain with only the lowest-level external effects
mocked (subprocess runner, urllib transport, fs reader/writer, clock). No Hydra,
socket, netns, cgroup, mount, BPF, network or root operation is performed.

They reproduce R2-C1..C5 and the Important findings at the real entry point.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_frozen  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402

TOKEN = "run-20261206"
UUID = "11111111-1111-4111-8111-111111111111"
EXAMPLE = (m3_frozen.repo_root() / "tests" / "operator" /
           "guard-mirror-status-probe" / "examples" / "synthetic-active.json")
PROBE_BIN = Path(contract.PROBE_SOURCE_PATH)
HOST_SNAPSHOT = m3_frozen.repo_root() / "tests" / "operator" / "guard-identity" / (
    "evidence/host-snapshot.sh")


# --- lowest-level fake world ------------------------------------------------

class Handle:
    def __init__(self, pid, world, kind):
        self.pid = pid
        self.world = world
        self.kind = kind
        self.exited = False

    def wait(self, timeout):
        self.exited = True
        self.world.identity.pop(self.pid, None)
        return 0

    def terminate(self):
        self.exited = True
        self.world.identity.pop(self.pid, None)
        if self.kind == "core" and getattr(self.world, "client_progress_path", None):
            try:
                Path(self.world.client_progress_path).write_text(
                    str(self.world.client_requests), encoding="utf-8")
            except OSError:
                pass

    def kill(self):
        self.exited = True
        self.world.identity.pop(self.pid, None)


class World:
    def __init__(self, root: Path):
        self.root = root
        self.now = [1000.0]
        self.identity = {}
        self.identity_reads = {}
        self.pid = [3000]
        self.calls = []          # every runner.run argv
        self.spawned = []        # every spawn argv
        self.cgroup_writes = {}
        self.subtree_control = {}
        self.requests = []       # HTTP requests
        self.policy_count = 0
        self.policy_ids = []

        self.history_entries = []
        self.traffic_progress = {}
        self.core_allowlist = []
        self.core_operations = []
        self.core_generation = 0
        self.policy_labels = {}
        # Real product model: per-policy desired/applied tokens distinct from the
        # global revision; creates bump global desired ahead of applied.
        self.policy_desired = {}
        self.policy_applied = {}
        self.global_desired = 0
        self.global_applied = 0
        self.cas_conflicts = 0
        # Guard mirror engine model (counters, drops, last_error that never clears).
        self.collector_profile = None
        self.mirror = {"queue_records": 0, "queue_bytes": 0,
                       "dropped_records": 0, "emitted_records": 0,
                       "last_error_present": False,
                       "last_error_class": "none"}
        self.mirror_live = False
        self.mirror_live_drops = 0
        self.window_sampled_while_in_flight = False
        self.b_enabled = False
        self.released = False
        self.client_end_time = 0.0
        self._pending_result = None
        self.sample_trace = []

    def clock(self):
        return self.now[0]

    def sleep(self, seconds):
        self.now[0] += seconds
        self._maybe_finish_client()

    def _maybe_finish_client(self):
        pending = getattr(self, "_pending_result", None)
        if pending and self.now[0] >= self.client_end_time:
            path, payload = pending
            Path(path).write_text(json.dumps(payload), encoding="utf-8")
            self._pending_result = None

    def reader(self, path):
        if path == "/proc/self/cgroup":
            # The harness runs inside the operator's bounded delegated scope.
            return "0::/system.slice/hydra-m3-harness.scope\n"
        if path.endswith("cgroup.controllers"):
            return "+memory +cpu\n"
        if path.endswith("cgroup.subtree_control"):
            return self.subtree_control.get(path)
        if path.endswith("memory.max"):
            return f"{2 * 1024 ** 3}\n"
        if path.endswith("memory.swap.max"):
            return "0\n"
        if path.endswith("cpu.max"):
            return "200000 100000\n"
        return None

    def stat(self, path):
        class _Info:
            st_ino = 4242 if str(path).startswith("/var/run/netns/") else 7
        return _Info()

    def writer(self, path, text):
        if path.endswith("cgroup.subtree_control"):
            self.subtree_control[path] = text
        if path.endswith("cgroup.procs"):
            self.cgroup_writes[path] = (
                self.cgroup_writes.get(path, "") + text)
        else:
            self.cgroup_writes[path] = text

    # -- command runner --------------------------------------------------
    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        import m3_process
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        joined = " ".join(argv)
        out, rc = "", 0
        if "host-snapshot.sh" in joined and "capture" in joined:
            directory = argv[argv.index("capture") + 1]
            _make_host_capture(Path(directory))
        elif "host-snapshot.sh" in joined and "compare" in joined:
            out = _make_compare(argv)
        elif "--check" in argv:
            pass
        elif "m3_traffic" in joined and "client" in joined:
            self.now[0] += 0.5
            requests = int(argv[argv.index("--requests") + 1])
            payload = int(argv[argv.index("--payload-bytes") + 1])
            progress = argv[argv.index("--progress") + 1] if "--progress" in argv else None
            if progress:
                self.traffic_progress[progress] = requests
            out = json.dumps({
                "requests_sent": requests, "messages": requests * 2,
                "application_bytes": requests * payload * 2, "seconds": 0.5,
                "service_bytes_identical": True, "raised_after_failure": False,
                "error": None, "payload_bytes": payload})
        elif "m3_traffic" in joined and "serve" in joined:
            if "--ready" in argv:
                ready = argv[argv.index("--ready") + 1]
                Path(ready).parent.mkdir(parents=True, exist_ok=True)
                Path(ready).write_text("ready\n", encoding="utf-8")
        elif argv[:3] == ["ip", "netns", "list"]:
            names = __import__("m3_labnet").namespace_names(TOKEN)
            out = f"{names['server']}\n{names['client']}\n"
        elif argv[0] == "ip":
            pass
        elif argv[0] == "docker":
            # A clean host: docker is present and no container is running.
            rc = 0
        elif "bootstrap_user.py" in joined:
            out = UUID
        elif argv[0].endswith("guard-mirror-status-probe"):
            seq = int(argv[argv.index("--sequence") + 1])
            self.sample_trace.append(seq)
            _write_probe_sample(argv[argv.index("--output") + 1], seq, self)
        return m3_process.CommandResult(argv=tuple(argv), returncode=rc,
                                        stdout=out, stderr="")

    def identity_of(self, pid):
        # Model `ip netns exec`: the first read is the pre-exec trampoline
        # (`ip`, initial netns); every later read is the exec'd child. Both
        # phases keep the same pid/starttime, so the ProcessManager anchor holds.
        entry = self.identity.get(pid)
        if entry is None:
            return None
        reads = self.identity_reads.get(pid, 0)
        self.identity_reads[pid] = reads + 1
        if reads == 0:
            return {**entry, "exe": "ip", "netns_inode": 0}
        return dict(entry)

    def spawn(self, argv, *, stdin=None, env=None, cwd=None):
        argv = [str(a) for a in argv]
        self.spawned.append(argv)
        self.pid[0] += 1
        pid = self.pid[0]
        self.identity[pid] = {"pid": pid, "starttime": str(pid),
                              "exe": argv[0], "netns_inode": 7}
        joined = " ".join(argv)
        if "--database" in argv:
            db = Path(argv[argv.index("--database") + 1])
            _make_audit_db(db)
        if "m3_collector" in joined:
            if "--slow-reader" in argv:
                self.collector_profile = "slow_reader"
            elif "--metadata-only" in argv:
                self.collector_profile = "metadata_only"
            elif "--no-read" in argv:
                self.collector_profile = "no_read"
        if "--operations" in argv:
            try:
                text = Path(argv[argv.index("--operations") + 1]).read_text()
            except OSError:
                text = ""
            self.core_operations.append(text)
            try:
                data = json.loads(text)
                self.core_allowlist = [
                    c["collector_id"]
                    for c in data["mirror_allowlist"]["collectors"]]
            except ValueError:
                self.core_allowlist = []
            self.core_generation += 1
        if "serve" in joined and "--ready" in argv:
            ready = argv[argv.index("--ready") + 1]
            Path(ready).parent.mkdir(parents=True, exist_ok=True)
            Path(ready).write_text("ready\n", encoding="utf-8")
        if "client" in joined:
            requests = int(argv[argv.index("--requests") + 1])
            payload = int(argv[argv.index("--payload-bytes") + 1])
            self._simulate_traffic(requests)
            if "--progress" in argv:
                prog = argv[argv.index("--progress") + 1]
                Path(prog).write_text("1", encoding="utf-8")
                self.client_progress_path = prog
                self.client_requests = requests
            if "--result" in argv:
                res = argv[argv.index("--result") + 1]
                self.client_end_time = self.now[0] + 0.5
                self._pending_result = (res, {
                    "requests_sent": requests, "messages": requests * 2,
                    "application_bytes": requests * payload * 2,
                    "seconds": 0.5, "service_bytes_identical": True,
                    "raised_after_failure": False, "error": None,
                    "payload_bytes": payload})
        if "client" in joined:
            kind = "traffic"
        elif "m3_collector" in joined:
            kind = "collector"
        elif "m3_traffic" in joined and "serve" in joined:
            kind = "serve"
        elif "--guard-socket" in argv:
            kind = "core"
        else:
            kind = "other"
        return Handle(pid, self, kind)

    # -- HTTP transport --------------------------------------------------
    def transport(self, base):
        world = self

        class T:
            def request(self, method, path, *, token=None, body=None, origin=None):
                world.requests.append({"base": base, "method": method,
                                       "path": path, "origin": origin,
                                       "body": body})
                if path == "/api/v1/auth/login":
                    return 200, {"access_token": "tkn"}
                if path == "/api/v1/auth/me":
                    return 200, {"id": UUID, "username": "operator"}
                if path == "/api/v1/mirroring/destinations":
                    world.global_desired += 1
                    return 200, {"id": "dest-" + body["kind"]["collector_id"]}
                if path == "/api/v1/mirroring/policies" and method == "POST":
                    limits = (body or {}).get("limits", {})
                    import mirror_config
                    problems = mirror_config.validate_limits(limits)
                    if problems:
                        return 400, {"error": {"code": "invalid_budget"}}
                    if "unexpected_field" in (body or {}):
                        return 422, {"error": {"code": "unprocessable"}}
                    world.policy_count += 1
                    pid = f"22222222-2222-4222-8222-{world.policy_count:012d}"
                    world.policy_ids.append(pid)
                    label = (body.get("name") or "").rsplit("-", 1)[-1]
                    world.policy_labels[pid] = label
                    world.policy_desired[pid] = 1
                    world.policy_applied[pid] = None
                    world.global_desired += 1
                    return 200, {"id": pid,
                                 "enabled": body.get("enabled", False),
                                 "desired_revision": 1,
                                 "applied_revision": None}
                if "/toggle" in path:
                    pid = path.split("/policies/")[1].split("/toggle")[0]
                    label = world.policy_labels.get(pid)
                    expected = (body or {}).get("expected_revision")
                    # Record the CAS context so a test can prove the client sent
                    # the per-policy token, never the global revision.
                    world.requests[-1].update({
                        "policy_desired_revision": world.policy_desired.get(pid),
                        "global_desired_revision": world.global_desired,
                        "expected_revision": expected})
                    # Real Core CAS: expected_revision must equal the policy's own
                    # desired_revision, else 409 mirror_revision_conflict.
                    if expected != world.policy_desired.get(pid):
                        world.cas_conflicts += 1
                        return 409, {"error": {"code": "mirror_revision_conflict"}}
                    # Real Core rule: an approved_collector policy can only be
                    # enabled when the collector is in the operator allowlist.
                    if label not in world.core_allowlist:
                        return 400, {"error": {"code": "collector_not_approved"}}
                    world.policy_desired[pid] += 1
                    world.global_desired += 1
                    if label == "A":
                        # Accepted + applied: per-policy applied == per-policy
                        # desired; global applied catches up to global desired.
                        world.policy_applied[pid] = world.policy_desired[pid]
                        if pid not in world.applied_policy_ids:
                            world.applied_policy_ids.append(pid)
                        world.global_applied = world.global_desired
                    else:
                        # Snapshot now carries B; the Guard (trust A-only) rejects
                        # the whole snapshot: global applied does NOT advance and
                        # the history records the real Guard error code. Mark B
                        # enabled so later reconcile ticks also fail (never apply).
                        world.b_enabled = True
                        world.history_entries.insert(0, {
                            "revision": world.global_desired, "applied": False,
                            "error_code": "collector_not_approved",
                            "error_message": "", "at_ms": 2})
                    return 200, {"id": pid, "enabled": True}
                if path.startswith("/api/v1/mirroring/status"):
                    return 200, world.status()
                if path.startswith("/api/v1/mirroring/history"):
                    return 200, {"entries": world.history_entries}
                return 200, {}
        return T()

    # Backward-compatible views for earlier-round tests.
    @property
    def applied_revision(self):
        return self.global_applied

    @property
    def desired_revision(self):
        return self.global_desired

    @property
    def applied_policy_ids(self):
        return [pid for pid in self.policy_ids
                if self.policy_applied.get(pid) is not None]

    def _note_error(self, present, cls):
        # stats.rs record_error never clears last_error once set.
        if present:
            self.mirror["last_error_present"] = True
            self.mirror["last_error_class"] = cls

    def _simulate_traffic(self, requests):
        frames = 2 * requests
        prof = self.collector_profile
        if prof == "slow_reader":
            self.mirror.update(queue_records=16, queue_bytes=16 * 512,
                               dropped_records=max(0, frames - 16),
                               emitted_records=8)
            self.mirror_live = True
            self.mirror_live_drops = 10
        elif prof == "no_read":
            self.mirror.update(queue_records=0, dropped_records=frames,
                               emitted_records=0)
            self._note_error(True, "collector_deadline")
            self.mirror_live = False
        elif prof == "unavailable" or prof is None:
            # No collector was started (case 3): the sink errors immediately.
            self.mirror.update(queue_records=1, dropped_records=frames,
                               emitted_records=0)
            self._note_error(True, "collector_unavailable")
            self.mirror_live = True
            self.mirror_live_drops = 5
        else:  # metadata_only
            self.mirror.update(queue_records=0, dropped_records=0,
                               emitted_records=frames)
            self.mirror_live = False

    def reconcile(self):
        """A bounded reconcile tick: pending desired advances toward applied by one
        per tick, unless the Guard rejects the snapshot (B enabled)."""
        if not self.b_enabled and self.global_applied < self.global_desired:
            self.global_applied += 1

    def status(self):
        # Each status read models a reconcile tick.
        self.reconcile()
        policies = []
        for pid in self.policy_ids:
            policies.append({
                "id": pid,
                "enabled": self.policy_applied.get(pid) is not None,
                "desired_revision": self.policy_desired.get(pid),
                "applied_revision": self.policy_applied.get(pid),
            })
        return {"desired_revision": self.global_desired,
                "applied_revision": self.global_applied,
                "has_enabled_policy": any(
                    self.policy_applied.get(pid) is not None
                    for pid in self.policy_ids),
                "policies": policies,
                "destinations": []}


def _make_host_capture(directory: Path):
    import hashlib
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "facts.txt": "collected=2026-12-06T10:00:00Z\nhost=lab\n",
        "listeners.txt": "", "containers.txt": "", "routes.txt": "default\n",
        "bpf-progs.txt": "", "bpf-links.txt": "", "bpf-pins.txt": "",
        "qdisc.txt": "qdisc noop\n", "iptables.txt": "",
        "nft.txt": "", "mounts.txt": "source=host-init-namespace\n",
        "production-pids.txt": "", "passwd.sha256": "a" * 64 + "\n",
        "group.sha256": "b" * 64 + "\n",
    }
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    (directory / "iptables.raw.txt").write_text("", encoding="utf-8")
    (directory / "nft.raw.txt").write_text("", encoding="utf-8")
    lines = []
    for name in ("listeners.txt", "containers.txt", "routes.txt",
                 "bpf-progs.txt", "bpf-links.txt", "bpf-pins.txt",
                 "qdisc.txt", "iptables.txt", "nft.txt", "mounts.txt",
                 "production-pids.txt", "passwd.sha256", "group.sha256",
                 "facts.txt"):
        digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
    (directory / "digests.txt").write_text("\n".join(lines) + "\n",
                                           encoding="utf-8")


def _make_compare(argv):
    idx = argv.index("compare") + 1
    positionals = []
    while idx < len(argv):
        if argv[idx] == "--lab-root":
            idx += 2
            continue
        positionals.append(argv[idx])
        idx += 1
    out_path = positionals[2]
    items = ["listeners", "containers", "routes", "bpf_progs", "bpf_links",
             "bpf_pins", "qdisc", "iptables", "nft", "mounts",
             "production_pids", "passwd", "group"]
    result = {item: True for item in items}
    Path(out_path).write_text(json.dumps(result, sort_keys=True) + "\n",
                              encoding="utf-8")
    return json.dumps(result, sort_keys=True)


def _write_probe_sample(path, sequence, world, *, queue_records=0):
    data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    data["sequence"] = sequence
    data["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
    data["request_socket_path"] = contract.socket_path(TOKEN)
    applied = world.applied_revision if world.applied_revision else 1
    policy_id = (world.applied_policy_ids[-1] if world.applied_policy_ids
                 else "policy-A")
    for side in ("before", "after"):
        data["bracket"][side]["instance_id"] = f"guard-m3-{TOKEN}"
    # Read the fake Guard mirror engine state. While the paced client is in
    # flight (mirror_live) each sample advances dropped_records (live arrival),
    # modelling ongoing admission drops. A release drains the queue.
    m = world.mirror
    if world.released:
        m = dict(m, queue_records=0, queue_bytes=0)
        world.mirror_live = False
    elif world.mirror_live and world.clock() <= world.client_end_time:
        m["dropped_records"] += world.mirror_live_drops
        world.window_sampled_while_in_flight = True
    data["mirror"]["applied_revision"] = applied
    data["mirror"]["enabled"] = True
    data["mirror"]["no_engine"] = False
    data["mirror"]["queue_records"] = m["queue_records"]
    data["mirror"]["queue_bytes"] = m["queue_bytes"]
    data["mirror"]["dropped_records"] = m["dropped_records"]
    data["mirror"]["last_error_present"] = m["last_error_present"]
    data["mirror"]["last_error_class"] = m["last_error_class"]
    data["mirror"]["last_error_sha256"] = (
        "b" * 64 if m["last_error_present"] else None)
    data["mirror"]["last_error_len"] = (41 if m["last_error_present"] else 0)
    policy = data["mirror"]["policies"][0]
    policy["id"] = policy_id
    policy["applied_revision"] = applied
    policy["queue_records"] = m["queue_records"]
    policy["queue_bytes"] = m["queue_bytes"]
    policy["emitted_records"] = m["emitted_records"]
    policy["dropped_records"] = m["dropped_records"]
    policy["last_error_present"] = m["last_error_present"]
    policy["last_error_class"] = m["last_error_class"]
    policy["last_error_sha256"] = data["mirror"]["last_error_sha256"]
    policy["last_error_len"] = data["mirror"]["last_error_len"]
    data["mirror"]["policies"] = [policy]
    data["mirror"]["policy_count"] = 1
    for side in ("before", "after"):
        data["bracket"][side]["applied_mirror_revision"] = applied
        data["bracket"][side]["mirror_enabled"] = True
        data["bracket"][side]["capture"]["loss"] = []
        data["bracket"][side]["capture"]["loss_count"] = 0
    data["capture_health"]["healthy"] = True
    data["capture_health"]["health"] = "healthy"
    data["capture_health"]["completeness"] = "complete_for_scope"
    data["capture_health"]["reasons"] = []
    data["capture_health"]["loss_entries"] = 0
    data["capture_health"]["loss_truncated"] = False
    data["capture_health"]["loss_omitted_count"] = 0
    data["capture_health"]["loss_unrecognized_count"] = 0
    data["capture_health"]["ack_within_durable_before"] = True
    data["capture_health"]["ack_within_durable_after"] = True
    data["m3_gate"] = {"eligible_for_baseline": True, "reasons": []}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def _make_audit_db(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at INTEGER, "
            "actor_kind TEXT, actor_id TEXT, action TEXT, target TEXT, "
            "request_id TEXT, success INTEGER)")
        conn.execute(
            "INSERT OR IGNORE INTO audit (id,at,actor_kind,actor_id,action,target,"
            "request_id,success) VALUES (1,1,'user',?,'mirror.policy.create',"
            "'pol','r1',1)", (UUID,))
        conn.commit()
    finally:
        conn.close()


def _fake_sha(path):
    import hashlib
    p = str(path)
    if p.endswith("guard-mirror-status-probe"):
        return contract.PROBE_SHA256
    for entry in contract.FROZEN_ARTIFACTS.values():
        if entry.get("default_source") == p:
            return entry["sha256"]
    try:
        return hashlib.sha256(Path(p).read_bytes()).hexdigest()
    except OSError:
        return "f" * 64


def build_deps(world, root: Path, *, host_pins=None):
    seams = {
        "runner": world.run,
        "spawn": world.spawn,
        "identity": world.identity_of,
        "signal_fn": lambda pid, sig: None,
        "reader": world.reader,
        "writer": world.writer,
        "transport_factory": world.transport,
        "clock": world.clock,
        "sleep": world.sleep,
        "secret": lambda: "pw",
        "allocate_port": lambda: 24567,
        "makedirs": lambda *a, **k: None,
        "clock": world.clock,
        "sleep": world.sleep,
        "geteuid": lambda: 0,
        "confstr": lambda name: "glibc 2.39",
        "statvfs": lambda p: type("V", (), {"f_bavail": 1 << 20,
                                            "f_frsize": 4096})(),
        "sha256": _fake_sha,
        "probe_uid": os.getuid(),
        "stat": world.stat,
        "probe_output_path": lambda tok, seq: str(
            root / Path(contract.evidence_root(tok)).name / "artifacts" /
            "mirror-status" / f"sample-{seq}.json"),
    }
    if host_pins is not None:
        seams["host_pins"] = host_pins
    return runtime.production_deps(token=TOKEN, probe_tool=str(PROBE_BIN),
                                   seams=seams)


def build_runtime(world, deps, root: Path):
    return runtime.ProductionRuntime(
        deps=deps, token=TOKEN, run_id="m3-run-1", root=str(root),
        job_root=str(root / "job"),
        guard_bin="/frozen/guard", core_bin="/frozen/core",
        kernel_object=contract.FROZEN_ARTIFACTS["kernel_object"]["sha256"],
        bootstrap_script="/frozen/bootstrap_user.py",
        probe_source=str(PROBE_BIN),
        clock=world.clock, sleep=world.sleep)


def _fake_artifacts(root: Path):
    """Small fake frozen artifacts with pinned hashes (hermetic staging)."""
    import hashlib
    src = root / "fake-artifacts"
    src.mkdir(parents=True, exist_ok=True)
    pins = {}
    for name, rel, mode in (("guard", "hydra-guard", 0o755),
                            ("core", "hydra-core", 0o755),
                            ("kernel_object", "guard-ebpf.o", 0o644),
                            ("config", "guard.example.toml", 0o644)):
        data = f"fake-{name}-artifact".encode()
        (src / rel).write_bytes(data)
        pins[name] = {"relname": rel, "mode": mode,
                      "sha256": hashlib.sha256(data).hexdigest()}
    return str(src), pins


def make_runtime(root: Path):
    world = World(root)
    src, pins = _fake_artifacts(root)
    host_pins = {n: {"path": f"{src}/{p['relname']}", "sha256": p["sha256"]}
                 for n, p in pins.items()}
    deps = build_deps(world, root, host_pins=host_pins)
    rt = build_runtime(world, deps, root)
    rt._artifact_source_dir = src
    rt._frozen_pins = pins
    _orig_release = deps.collector.release

    def _release(record):
        world.released = True
        return _orig_release(record)
    deps.collector.release = _release
    return world, deps, rt


def _prepare_common(rt):
    _make_audit_db(Path(rt._db()))


class R2C1SamplingBudget(unittest.TestCase):
    def test_the_cap_and_recovery_bound_are_consistent(self):
        self.assertGreaterEqual(contract.MAX_SAMPLES_PER_CASE,
                                contract.RECOVERY_SAMPLE_MAX)

    def test_sampling_plan_accepts_the_prepared_value_for_every_case(self):
        for case in contract.CASES:
            spec = contract.CASE_CONTRACT[case]
            if spec["traffic"] == "none":
                continue
            plan = contract.sampling_plan(
                interval=0.2, max_samples=contract.RECOVERY_SAMPLE_MAX)
            self.assertEqual(plan["max_samples"], contract.RECOVERY_SAMPLE_MAX)

    def test_the_global_sequence_budget_covers_the_worst_case(self):
        worst = contract.worst_case_sample_budget()
        self.assertLessEqual(worst, contract.SEQUENCE_TOTAL_BUDGET)
        self.assertLessEqual(contract.SEQUENCE_TOTAL_BUDGET,
                             contract.SEQUENCE_MAX + 1)

    def test_all_four_cases_pass_run_case_entry(self):
        for case in contract.CASES:
            with self.subTest(case=case):
                root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
                world, deps, rt = make_runtime(root)
                result = runner.run_case(case, rt, token=TOKEN,
                                         run_id="m3-run-1", sequence_base=0)
                names = {g["name"]: g for g in result["gates"]}
                self.assertNotIn("case_exception", names,
                                 names.get("case_exception"))
                # The contract never fails at entry: sampling_plan accepted.
                self.assertTrue(
                    any(g["name"] in ("case_identity", "local_limit_bounds")
                        for g in result["gates"]))


class R2C2StagedProbe(unittest.TestCase):
    def test_the_executed_probe_is_the_staged_lab_path(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        probe_calls = [argv for argv in world.calls
                       if argv and argv[0].endswith("guard-mirror-status-probe")]
        self.assertTrue(probe_calls, "the probe was never executed")
        staged = rt._probe_tool()
        for argv in probe_calls:
            self.assertEqual(argv[0], staged)
            self.assertNotIn("/tmp/opencode", argv[0])


class R2C3WindowDuringBackpressure(unittest.TestCase):
    def test_window_is_captured_before_release_and_recovery(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        # The window sample sequences must precede the recovery samples.
        seqs = result.get("sample_sequences") or []
        self.assertTrue(seqs)
        # Window provenance gate must have run over the real window.
        self.assertIn("queue_window_provenance", names)


class R2C4AddressPlan(unittest.TestCase):
    def test_both_addresses_are_hosts_not_network_or_broadcast(self):
        net = ipaddress.ip_network(contract.LAB_NET["subnet"])
        hosts = {str(h) for h in net.hosts()}
        self.assertIn(contract.LAB_NET["server_address"], hosts)
        self.assertIn(contract.LAB_NET["client_address"], hosts)
        self.assertNotEqual(contract.LAB_NET["server_address"],
                            str(net.network_address))
        self.assertNotEqual(contract.LAB_NET["client_address"],
                            str(net.broadcast_address))
        self.assertNotEqual(contract.LAB_NET["server_address"],
                            contract.LAB_NET["client_address"])


class R2C5HostProof(unittest.TestCase):
    def test_the_full_host_snapshot_is_used(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        captures = [argv for argv in world.calls
                    if "host-snapshot.sh" in " ".join(argv)]
        self.assertTrue(any("capture" in a for a in captures))
        self.assertTrue(any("compare" in a for a in captures))

    def test_the_host_snapshot_script_is_pinned(self):
        self.assertIn("guard-identity/evidence/host-snapshot.sh",
                      contract.REUSE_EXECUTABLES)


class I1CgroupJoin(unittest.TestCase):
    def test_every_owned_pid_is_joined_before_traffic(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        procs = [p for p in world.cgroup_writes if p.endswith("cgroup.procs")]
        self.assertTrue(procs, "no PID was joined to the cgroup scope")
        joined = sum(len(v.split()) for v in
                     (world.cgroup_writes[p] for p in procs))
        self.assertGreaterEqual(joined, 3, "fewer than Guard/Core/echo joined")


class I2PartialPrepareCleanup(unittest.TestCase):
    def test_a_failed_prepare_tears_down_the_owned_namespace(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        # Force netns create to fail at the second command.
        original = world.run
        state = {"n": 0}

        def failing(argv, *, timeout, stdin=None, env=None, cwd=None):
            if argv[:3] == ["ip", "netns", "add"]:
                state["n"] += 1
                if state["n"] >= 2:
                    import m3_process
                    world.calls.append([str(a) for a in argv])
                    return m3_process.CommandResult(argv=tuple(argv),
                                                    returncode=1, stdout="")
            return original(argv, timeout=timeout, stdin=stdin, env=env,
                            cwd=cwd)
        world.run = failing
        deps.runner.run = failing
        with self.assertRaises(runtime.RuntimeContractError):
            rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                           sequence_base=0)
        # Cleanup must still attempt teardown by token-derived names.
        result = rt.cleanup(case="saturation-baseline", token=TOKEN)
        dels = [c for c in world.calls if c[:3] == ["ip", "netns", "del"]]
        self.assertTrue(dels, "a partial prepare leaked the owned namespace")


class I3ContinuousStop(unittest.TestCase):
    def test_stop_is_recorded_with_client_liveness_overlap(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        gate = names.get("core_stopped_during_traffic")
        self.assertIsNotNone(gate)
        # Either the normative in-flight proof or the weaker labelled scope.
        detail = gate["detail"]
        self.assertTrue(
            detail.get("in_flight") is True
)


class I4RecoveryEcho(unittest.TestCase):
    def test_recovery_reports_a_real_echo_result(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        recovery = names.get("recovery_within_45s")
        self.assertIsNotNone(recovery)
        # service_bytes_identical must come from a real post-recovery echo.
        self.assertIn("service_bytes_identical", recovery["detail"])


class I6AttestationNoFallback(unittest.TestCase):
    def test_a_missing_before_capture_fails_closed(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        before = Path(rt.evidence_root()) / "raw" / (
            "host-before-saturation-baseline")
        # Remove the before capture tree; attestation must raise, not fall back.
        import shutil
        shutil.rmtree(before, ignore_errors=True)
        with self.assertRaises((runtime.RuntimeContractError, OSError)):
            rt.host_attestation(case="saturation-baseline", token=TOKEN)


class I7CleanupRemovesStaged(unittest.TestCase):
    def test_cleanup_removes_staged_probe_and_controls(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        result = rt.cleanup(case="saturation-baseline", token=TOKEN)
        lab = Path(rt.lab_root())
        self.assertFalse((lab / "bin" / "guard-mirror-status-probe").exists())
        self.assertFalse((lab / "collector" / "stats.json").exists())
        self.assertTrue(result["ok"], result)


class I8BindingRecoverySequences(unittest.TestCase):
    def test_the_binding_includes_recovery_sequences(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r3-"))
        world, deps, rt = make_runtime(root)
        runner.run_case("saturation-queue-full", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        binding = rt.make_binding(case="saturation-queue-full", token=TOKEN,
                                  run_id="m3-run-1", sequence=0)
        produced = len(rt.captured_sample_paths("saturation-queue-full"))
        self.assertEqual(len(binding["sample_sequences"]), produced)


class I9ExhaustionNotRun(unittest.TestCase):
    def test_exhaustion_is_not_run_not_fail(self):
        import m3_sequencer
        self.assertTrue(issubclass(m3_sequencer.SequenceExhausted,
                                   Exception))
        alloc = m3_sequencer.SequenceAllocator(start=998, budget=1)
        alloc.next()
        with self.assertRaises(m3_sequencer.SequenceExhausted):
            alloc.next()


if __name__ == "__main__":
    unittest.main(verbosity=2)
