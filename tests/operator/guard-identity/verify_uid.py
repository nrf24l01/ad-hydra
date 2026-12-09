#!/usr/bin/env python3
"""Gate evaluator and acceptance contract for the distinct-UID Guard stage.

The evaluator is pure over a finished evidence directory.  It never starts a
process, opens a socket or reads a live service.  Every required gate is emitted
exactly once; missing evidence is ``NOT RUN`` and never ``PASS``.  The only
accepted success is every required gate ``PASS`` for the requested transport,
with a bindings file that re-hashes the exact status file, the reviewed pins,
the artifact bytes and the host before/after digests.

Usage:
  verify_uid.py gates --lab <evidence> --transport tcp
  verify_uid.py acceptance --transport tcp --require-bindings \
      --bindings <evidence>/artifacts/run-bindings.json <evidence>/status.tsv
  verify_uid.py acceptance --require-both --require-bindings \
      --bindings <tcp>/artifacts/run-bindings.json \
      --bindings <udp>/artifacts/run-bindings.json \
      <tcp>/status.tsv <udp>/status.tsv
"""

from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import uid_config  # noqa: E402
import uid_probe  # noqa: E402

# Reviewed TEST pins from the approved full manifest.  A run may not re-bind to
# another binary by argument.
REVIEWED_PINS: dict[str, str] = {
    "guard": "6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd",
    "core": "89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd",
    "object": "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410",
    "config": "705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33",
    "probe": "6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2",
}

# The only accepted executed paths for the reviewed Guard/Core copies.  `exe`
# is captured from /proc/<pid>/exe, so a binary run from /run, /root, a temp
# directory or any other non-canonical location fails even when its bytes happen
# to match the pin.
EXEC_MAIN_RE = re.compile(
    r"^/opt/hydra-guard-uid-bin-[a-z0-9]{8,32}/(hydra-guard|hydra-core)$"
)
EXEC_CLIENT_RE = re.compile(
    r"^/opt/hydra-guard-uid-client-61003-[a-z0-9]{8,32}/hydra-core$"
)

# Independent approved identity-pair manifest (guard-upgrade-compatibility
# review).  It is an optional cross-check, never a substitute for the reviewed
# constants plus the actual bytes hashed on the VM.
IDENTITY_PAIR_MANIFEST_SHA = (
    "3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f"
)

# The explicit file set whose bytes the source gate binds.  HEAD is not part of
# this claim: all harness files are untracked and the workspace is dirty, so a
# git commit cannot prove these bytes.  Content hashes can.
EXPECTED_SOURCE_FILES: tuple[str, ...] = (
    "tests/operator/guard-identity/README.md",
    "tests/operator/guard-identity/driver.sh",
    "tests/operator/guard-identity/uid_lib.sh",
    "tests/operator/guard-identity/uid_config.py",
    "tests/operator/guard-identity/uid_probe.py",
    "tests/operator/guard-identity/uid_connect.py",
    "tests/operator/guard-identity/uid_exec.py",
    "tests/operator/guard-identity/uid_api.py",
    "tests/operator/guard-identity/verify_uid.py",
    "tests/operator/guard-identity/evidence/host-snapshot.sh",
    "tests/operator/guard-identity/test_uid.py",
    "tests/operator/guard-identity/test_shell.sh",
    "apps/hydra-guard/src/security/mod.rs",
    "apps/hydra-guard/src/config/mod.rs",
    "crates/hydra-capture/src/spool/segments.rs",
    "apps/hydra-core/src/infrastructure/db/mod.rs",
    "apps/hydra-core/src/infrastructure/crypto/mod.rs",
    "apps/hydra-core/src/infrastructure/guard_client/reconcile.rs",
    "apps/hydra-core/src/modules/traffic/repository.rs",
    "apps/hydra-core/src/modules/users/mod.rs",
    "apps/hydra-core/src/modules/auth/http.rs",
    "migrations/0028_capture_spool_state.sql",
    "migrations/0031_capture_source.sql",
    "contracts/hydra/guard/v1/guard.proto",
    "deploy/systemd/hydra-guard.service",
    "config/guard.example.toml",
)

HOST_ITEMS = (
    "listeners",
    "containers",
    "routes",
    "bpf_progs",
    "bpf_links",
    "bpf_pins",
    "qdisc",
    "iptables",
    "nft",
    "mounts",
    "production_pids",
    "passwd",
    "group",
)

# The ordered contract.  A tuple with two names is one mutually exclusive
# transport branch: exactly one must be present and it must match the report.
REQUIRED_GATES: dict[str, tuple[tuple[str, ...], ...]] = {
    "distinct-uid": (
        ("uid_case_transport_tcp", "uid_case_transport_udp"),
        ("uid_lab_ids_available",),
        ("uid_lab_root_traversable",),
        ("uid_run_dir_0750",),
        ("uid_socket_mode_0660",),
        ("uid_socket_owner_group",),
        ("uid_config_allowed_core",),
        ("uid_guard_process",),
        ("uid_guard_identity",),
        ("uid_guard_caps_least",),
        ("uid_guard_caps_exact",),
        ("uid_core_process",),
        ("uid_core_identity",),
        ("uid_core_no_kernel_caps",),
        ("uid_core_caps_exact_zero",),
        ("uid_core_group_traversal",),
        ("uid_core_connect_allowed",),
        ("uid_capture_works",),
        ("uid_capture_source_identity",),
        ("uid_traffic_rows_scoped",),
        ("uid_actor_from_jwt",),
        ("uid_api_requires_jwt",),
        ("uid_core_key_0600",),
        ("uid_core_db_0600",),
        ("uid_guard_state_0700",),
        ("uid_guard_spool_0700",),
        ("uid_guard_cannot_read_core_secrets",),
        ("uid_core_cannot_read_guard_state",),
        ("uid_child_cannot_read_core_db",),
        ("uid_child_cannot_read_guard_state",),
        ("uid_child_no_bpf_caps",),
        ("uid_no_bpf_pins",),
        ("uid_wrong_uid_refused",),
        ("uid_wrong_group_uid_refused",),
        ("uid_root_not_authorized",),
        ("uid_negative_no_telemetry",),
        ("uid_negative_no_ack",),
        ("uid_negative_no_effect",),
        ("uid_positive_continues_after_negative",),
        ("uid_no_world_access",),
        ("uid_password_not_in_argv_env_logs",),
        ("uid_jwt_not_in_logs",),
        ("uid_no_db_copy_world_readable",),
        ("uid_startup_attestation",),
        ("uid_source_manifest",),
        ("uid_artifact_pins",),
    ),
    "postflight": (
        ("uid_lab_removed",),
        ("uid_netns_released",),
        ("uid_no_stale_lab_mount",),
        ("uid_global_accounts_unchanged",),
        ("uid_production_unchanged",),
        ("uid_host_unchanged",),
        ("uid_cleanup",),
    ),
}

DIAGNOSTIC_GATES = {
    "uid_worker_isolation": (
        "NOT RUN",
        "this stage has no checker/collector worker; worker capability isolation is not claimed",
    ),
    "uid_collector_isolation": (
        "NOT RUN",
        "mirroring is disabled and no collector is configured in this stage",
    ),
    "uid_systemd_unit_behavior": (
        "NOT RUN",
        "the harness emulates the unit's ambient-capability launch; it does not prove systemd itself",
    ),
    "uid_kernel_capability_probe": (
        "NOT RUN",
        "the kernel attach capability is observed only through the Guard's own TCX probe on the VM",
    ),
    "uid_tls": ("NOT RUN", "Core listens on plain loopback HTTP; TLS is out of scope"),
    "uid_production_account_provisioning": (
        "NOT RUN",
        "numeric lab uids are used; production account provisioning is not exercised",
    ),
    "uid_git_provenance": (
        "NOT RUN",
        "git HEAD is context only: the harness and several product files are untracked, "
        "so a commit cannot prove these bytes; the source gate binds content hashes instead",
    ),
    "uid_db_wal_shm_mode": (
        "NOT RUN",
        "WAL/SHM files are not separately gated; the product's protect_storage rejects "
        "non-private WAL/SHM and the lab core/ parent is 0700 core:core",
    ),
    "uid_journald_secret_scan": (
        "NOT RUN",
        "the password/JWT scan covers the evidence tree and process argv/environ, "
        "not journald or kernel logs (that belongs to the NOT RUN systemd unit)",
    ),
}

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_GIT_RE = re.compile(r"^[0-9a-f]{40}$")
LAB_ROOT_PREFIX = "/run/hydra-guard-uid-"
EVIDENCE_ROOT_PREFIX = "/root/hydra-guard-uid-evidence-"


class Evidence:
    def __init__(self, root: str):
        self.root = Path(root)

    def path(self, relative: str) -> Path:
        return self.root / relative

    def exists(self, relative: str) -> bool:
        return self.path(relative).is_file()

    def text(self, relative: str) -> str | None:
        try:
            return self.path(relative).read_text(encoding="utf-8")
        except OSError:
            return None

    def json(self, relative: str):
        text = self.text(relative)
        if text is None:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return None

    def proc(self, name: str):
        text = self.text(f"artifacts/proc/{name}-status.txt")
        if text is None:
            return None
        return uid_probe.parse_proc_status(text)

    def stat(self, name: str):
        return self.json(f"artifacts/stat/{name}.json")

    def db(self, name: str):
        return self.json(f"artifacts/db/{name}.json")

    def api(self, name: str):
        return self.json(f"artifacts/api/{name}.json")

    def access(self, name: str):
        return self.json(f"artifacts/access/{name}.json")

    def guard_toml(self):
        text = self.text("guard/guard.toml")
        if text is None:
            return None
        try:
            import tomllib

            return tomllib.loads(text)
        except Exception:  # noqa: BLE001
            return None

    def core_snapshot(self):
        return self.json("core/snapshot.json")


def _gate(result: str, reason: str) -> tuple[str, str]:
    return result, reason


def _pass(reason: str) -> tuple[str, str]:
    return "PASS", reason


def _fail(reason: str) -> tuple[str, str]:
    return "FAIL", reason


def _not_run(reason: str) -> tuple[str, str]:
    return "NOT RUN", reason


def _stat_problem(stat: dict | None, *, uid: int | None = None, gid: int | None = None,
                  mode: int | None = None, kind: str | None = None,
                  no_group_world: bool = False) -> str | None:
    if stat is None:
        return "stat evidence missing"
    if not stat.get("exists"):
        return f"path missing: {stat.get('path')}"
    if stat.get("symlink"):
        return f"path is a symlink: {stat.get('path')}"
    if uid is not None and stat.get("uid") != uid:
        return f"uid {stat.get('uid')} != {uid}"
    if gid is not None and stat.get("gid") != gid:
        return f"gid {stat.get('gid')} != {gid}"
    if mode is not None and stat.get("mode") != mode:
        return f"mode {stat.get('mode_octal')} != {oct(mode)}"
    if kind is not None and stat.get("type") != kind:
        return f"type {stat.get('type')} != {kind}"
    if no_group_world and (stat.get("mode", 0) & 0o077) != 0:
        return f"mode {stat.get('mode_octal')} has group/world bits"
    return None


def _proc_problem(status: dict | None, *, uid: int, gid: int,
                  groups_include: int | None = None) -> str | None:
    if status is None:
        return "proc status evidence missing"
    uids = status.get("uid") or []
    gids = status.get("gid") or []
    if not uids or any(value != uid for value in uids):
        return f"Uid {uids} != {uid}"
    if not gids or any(value != gid for value in gids):
        return f"Gid {gids} != {gid}"
    if groups_include is not None and groups_include not in (status.get("groups") or []):
        return f"Groups {status.get('groups')} does not include {groups_include}"
    return None


def _guard_status(lab: Evidence, name: str):
    api = lab.api(name)
    if not isinstance(api, dict):
        return None
    guard = api.get("guard")
    return guard if isinstance(guard, dict) else None


def _capture_equal(before: dict | None, after: dict | None, keys: tuple[str, ...]) -> str | None:
    if not isinstance(before, dict) or not isinstance(after, dict):
        return "guard status evidence missing"
    for key in keys:
        if before.get(key) != after.get(key):
            return f"{key} changed: {before.get(key)!r} -> {after.get(key)!r}"
    return None


def _db_guard_source(lab: Evidence, name: str) -> tuple[dict | None, str | None]:
    db = lab.db(name)
    if not isinstance(db, dict) or not db.get("ok"):
        return None, "database evidence missing or unreadable"
    rows = [row for row in db.get("capture_source") or [] if row.get("backend_kind") == "guard"]
    if len(rows) != 1:
        return None, f"expected exactly one guard capture_source row, got {len(rows)}"
    return rows[0], None


def _expected_peer(name: str):
    if name == "negative-61003":
        return uid_config.WRONG_UID, uid_config.WRONG_GID, ()
    if name == "negative-61004":
        return uid_config.WRONG_GROUP_UID, uid_config.WRONG_GROUP_GID, (uid_config.SHARED_GID,)
    if name == "negative-0":
        return 0, 0, (uid_config.SHARED_GID,)
    return None


def _connect_evidence(lab: Evidence, tag: str):
    return lab.json(f"artifacts/connect/{tag}.json")


def _negative_refusal(lab: Evidence, name: str, expect: str) -> tuple[str, str]:
    """Judge one negative peer from BOTH the OS connect and the Core producer row.

    ``expect`` is ``"fs_denied"`` (the uid must be stopped by the filesystem) or
    ``"guard_drop"`` (the uid must open the socket and be dropped by Guard).  A
    Core message alone is never enough for ``guard_drop``.
    """
    connect = _connect_evidence(lab, name)
    db = lab.db(name)
    if not isinstance(db, dict) or not db.get("ok"):
        return _not_run(f"{name}: database evidence missing")
    backend = db.get("backend_guard")
    if not isinstance(backend, dict):
        return _not_run(f"{name}: no guard backend row")
    decision = uid_probe.classify_probe(backend)
    # An authorized peer or a written Guard source row is a FAIL regardless of
    # any connect evidence: those are the security properties under test.
    if decision == "authorized":
        return _fail(f"{name}: wrong peer was authorized")
    if db.get("guard_source_rows", 0) != 0:
        return _fail(f"{name}: a guard capture_source row was written")
    # A projected traffic row for a negative peer is telemetry that should not
    # exist, whichever Core error shape was persisted.
    if db.get("traffic_rows", 0) != 0:
        return _fail(
            f"{name}: a traffic row was projected for this peer "
            f"(traffic_rows={db.get('traffic_rows')!r})"
        )

    if not isinstance(connect, dict):
        return _not_run(f"{name}: no OS connect evidence (INCONCLUSIVE)")
    category = connect.get("category")
    if category not in ("eacces", "connected_open", "connected_then_eof",
                        "refused", "timeout", "unavailable", "invalid"):
        return _not_run(f"{name}: OS connect category {category!r} is not recognized")
    if connect.get("bytes_sent") not in (0, None):
        return _fail(f"{name}: connect probe sent application bytes")
    identity = connect.get("identity")
    if not isinstance(identity, dict):
        return _not_run(f"{name}: connect probe did not record the dropped uid/gid")
    expected = _expected_peer(name)
    if expected is None:
        return _not_run(f"{name}: no expected identity for this peer")
    want_uid, want_gid, want_groups = expected
    if identity.get("uid") != want_uid or identity.get("gid") != want_gid:
        return _fail(
            f"{name}: connect probe ran as {identity.get('uid')}:{identity.get('gid')}, "
            f"expected {want_uid}:{want_gid}"
        )
    groups = identity.get("groups") or []
    if want_groups and not all(group in groups for group in want_groups):
        return _fail(f"{name}: connect probe lacks supplementary group {want_groups}")
    if not want_groups and groups:
        return _fail(f"{name}: connect probe unexpectedly has groups {groups}")

    if expect == "fs_denied":
        if category in ("connected_open", "connected_then_eof"):
            return _fail(f"{name}: OS connect succeeded for a uid that must be denied")
        if category != "eacces":
            return _not_run(f"{name}: connect category {category!r} does not prove EACCES")
        if decision not in ("refused_connect_eacces", "refused_connect"):
            return _fail(f"{name}: Core did not report a connect failure ({decision})")
        return _pass(f"{name}: OS eacces + Core {decision}")

    # expect == "guard_drop": the OS must have allowed the connect.
    if category == "eacces":
        return _not_run(f"{name}: filesystem denied the connect; uid-ACL drop not proven")
    if category in ("refused", "unavailable"):
        # The socket never accepted this peer, so "Guard accepted and then
        # dropped it" is contradicted: the uid-ACL path was not exercised.
        return _fail(
            f"{name}: OS connect did not succeed ({category}); the "
            "accept-then-drop path was not exercised"
        )
    if category not in ("connected_open", "connected_then_eof"):
        return _not_run(f"{name}: connect did not succeed ({category})")

    if decision == "refused_status":
        return _pass(f"{name}: OS connect succeeded + Guard status failure (drop)")

    if decision in ("refused_connect", "refused_connect_eacces"):
        # Round 15: the product persists the BARE
        # "guard backend is not connected" when connect() fails and
        # "guard status failed: <error>" when the post-connect status() fails.
        # For a peer the Guard accepts and then drops, which one lands in the row
        # is a race (reconcile.rs:252-292), so the bare shape cannot be read as
        # "the Guard never saw a peer" -- the OS probe already proved it did.
        #
        # The bare shape is accepted as accept-then-drop ONLY on the measured
        # evidence that nothing was authorized, and only for the detail-free
        # string; a connect failure carrying detail stays NOT RUN.
        if decision == "refused_connect" and uid_probe.bare_connect_failure(backend):
            if connect.get("bytes_sent") != 0:
                return _fail(
                    f"{name}: connect probe sent application bytes "
                    f"({connect.get('bytes_sent')!r})"
                )
            if db.get("traffic_rows", 0) != 0:
                return _fail(
                    f"{name}: a traffic row was projected for this peer "
                    f"(traffic_rows={db.get('traffic_rows')!r})"
                )
            # guard_source_rows != 0 and bytes_sent > 0 already FAILED above, so
            # at this point all four conditions hold:
            #   OS connect opened the socket, nothing was sent, no Guard source
            #   row and no projected traffic row.
            return _pass(
                f"{name}: OS connect succeeded ({category}, bytes_sent=0) + "
                f"persisted {uid_probe.BARE_CONNECT_FAILURE!r} with no Guard "
                "source row and no projected traffic row (accept-then-drop)"
            )
        return _not_run(f"{name}: Core reports a connect failure, not an accepted-then-dropped peer")
    if decision == "no_attempt":
        return _not_run(f"{name}: Core did not attempt a Guard connection")
    return _not_run(f"{name}: producer refusal {decision} is inconclusive")


def gate_lab_ids_available(lab: Evidence):
    collision = lab.json("artifacts/identity/collision.json")
    if not isinstance(collision, dict):
        return _not_run("lab uid/gid collision evidence missing")
    if collision.get("source") != "getent+passwd+group+proc":
        return _not_run(f"collision evidence source {collision.get('source')!r} is not the real probes")
    expected_uids = list(range(uid_config.GUARD_UID, uid_config.FIXTURE_UID + 1))
    expected_gids = list(range(uid_config.SHARED_GID, uid_config.FIXTURE_GID + 1))
    if collision.get("uids_checked") != expected_uids:
        return _fail("collision evidence did not check the exact lab uid range")
    if collision.get("gids_checked") != expected_gids:
        return _fail("collision evidence did not check the exact lab gid range")
    if collision.get("ok") is not True:
        detail = {
            "uids": collision.get("colliding_uids"),
            "gids": collision.get("colliding_gids"),
            "process_uids": collision.get("process_uids"),
            "process_gids": collision.get("process_gids"),
        }
        return _fail(f"candidate lab ids are already owned: {detail}")
    return _pass("61001..61006 / 61000..61006 are unowned by accounts, groups and live processes")


def gate_git_provenance(lab: Evidence):
    """Annotation only: never a PASS and never part of acceptance."""
    manifest = lab.json("artifacts/source-manifest.json")
    git = manifest.get("git") if isinstance(manifest, dict) else None
    if not isinstance(git, dict):
        return _not_run("no git provenance annotation recorded (git is context only)")
    total = len(manifest.get("files") or {})
    tracked = git.get("tracked")
    untracked = git.get("untracked")
    head = git.get("head") or "absent"
    return _not_run(
        f"git {head} is context only; tracked={tracked} untracked={untracked} "
        f"of {total} bound files; content hashes are the provenance"
    )


def gate_case_transport(lab: Evidence, transport: str):
    case = lab.json("artifacts/case.json")
    if not isinstance(case, dict):
        return _not_run("case identity missing")
    if case.get("transport") != transport:
        return _fail(f"case transport {case.get('transport')!r} != {transport!r}")
    expected = uid_config.SERVICE_IDS[transport]
    if case.get("service_id") != expected:
        return _fail(f"case service {case.get('service_id')!r} != {expected!r}")
    return _pass(f"transport={transport} service={expected}")


def gate_lab_root(lab: Evidence):
    stat = lab.stat("lab-root")
    problem = _stat_problem(stat, uid=0, gid=uid_config.SHARED_GID, mode=0o750, kind="dir")
    if problem:
        return _fail(f"lab root: {problem}")
    path = str(stat.get("path", ""))
    if not path.startswith("/run/hydra-guard-uid-"):
        return _fail(f"lab root is not under /run: {path}")
    return _pass(f"{path} root:{uid_config.SHARED_GID} 0750")


def gate_run_dir(lab: Evidence):
    problem = _stat_problem(
        lab.stat("run"), uid=uid_config.GUARD_UID, gid=uid_config.SHARED_GID,
        mode=0o750, kind="dir",
    )
    return _fail(f"run dir: {problem}") if problem else _pass("run guard:shared 0750")


def gate_socket_mode(lab: Evidence):
    problem = _stat_problem(lab.stat("socket"), mode=0o660, kind="socket")
    return _fail(f"socket: {problem}") if problem else _pass("socket mode 0660")


def gate_socket_owner(lab: Evidence):
    problem = _stat_problem(
        lab.stat("socket"), uid=uid_config.GUARD_UID, gid=uid_config.SHARED_GID,
        kind="socket",
    )
    return _fail(f"socket: {problem}") if problem else _pass("socket guard:shared")


def gate_config(lab: Evidence, transport: str):
    text = lab.text("guard/guard.toml")
    if text is None:
        return _not_run("guard config missing")
    problems = uid_config.validate_guard_text(text, expect_transport=transport)
    if problems:
        return _fail("; ".join(problems))
    return _pass("0660 + allowed_core_uid 61002 + one observe service")


def gate_guard_process(lab: Evidence):
    status = lab.proc("guard")
    if status is None:
        return _not_run("Guard proc status missing")
    problem = _proc_problem(status, uid=uid_config.GUARD_UID,
                            gid=uid_config.GUARD_GID)
    return _fail(f"Guard: {problem}") if problem else _pass("Uid/Gid 61001/61000")


def _identity(lab: Evidence, name: str):
    return lab.json(f"artifacts/proc/{name}-identity.json")


def _identity_problem(identity, *, exe_suffix: str) -> str | None:
    if not isinstance(identity, dict):
        return "identity evidence missing"
    if identity.get("alive") is not True:
        return "process is not alive"
    if not str(identity.get("start") or "").strip():
        return "start time missing"
    if not str(identity.get("exe") or "").endswith(exe_suffix):
        return f"executable {identity.get('exe')!r} is not {exe_suffix}"
    if not identity.get("netns"):
        return "network namespace missing"
    return None

def _executed_bytes_problem(identity, *, pin: str, uid: int, gid: int,
                            exe_re, mode: str = "750") -> str | None:
    """The executed file is the reviewed artifact, with the reviewed mode.

    `exe` is read from /proc/<pid>/exe by the producer, so this binds the bytes
    the kernel actually executed, not the path the harness intended to run.
    """
    if not isinstance(identity, dict):
        return "identity evidence missing"
    if not isinstance(identity.get("exe"), str) or not exe_re.match(identity["exe"]):
        return f"executed path {identity.get('exe')!r} is outside the reviewed exec stage"
    if identity.get("exe_sha256") != pin:
        return f"executed sha256 {identity.get('exe_sha256')!r} != reviewed {pin}"
    if identity.get("exe_uid") != uid:
        return f"executed file owner {identity.get('exe_uid')!r} != {uid}"
    if identity.get("exe_gid") != gid:
        return f"executed file group {identity.get('exe_gid')!r} != {gid}"
    if identity.get("exe_mode") != mode:
        return f"executed file mode {identity.get('exe_mode')!r} != {mode}"
    return None

def _fixture_exec_problem(identity, *, lab_root: str) -> str | None:
    """The fixture role must not execute a harness-staged ELF.

    Its only exec target is the host interpreter reading `fixture.py`.  The
    binary under the lab or the /opt exec stages is a reviewed product artifact
    and is never executed by the fixture, so an `exe` pointing there means the
    wrong thing ran.
    """
    if not isinstance(identity, dict):
        return "identity evidence missing"
    exe = identity.get("exe")
    if not isinstance(exe, str) or not exe.startswith("/"):
        return f"fixture executable {exe!r} is not an absolute path"
    if lab_root and (exe == lab_root or exe.startswith(lab_root + "/")):
        return f"fixture executed a lab-staged file: {exe}"
    if exe.startswith("/opt/hydra-guard-uid-bin-") or \
            exe.startswith("/opt/hydra-guard-uid-client-61003-"):
        return f"fixture executed a reviewed product artifact: {exe}"
    if not posixpath.basename(exe).startswith("python3"):
        return f"fixture executable {exe!r} is not the host interpreter"
    return None

def gate_guard_identity(lab: Evidence):
    guard = _identity(lab, "guard")
    fixture = _identity(lab, "fixture")
    core = _identity(lab, "core")
    problem = _identity_problem(guard, exe_suffix="/hydra-guard")
    if problem:
        return _not_run(f"Guard identity: {problem}")
    problem = _executed_bytes_problem(
        guard, pin=REVIEWED_PINS["guard"], uid=0, gid=uid_config.SHARED_GID,
        exe_re=EXEC_MAIN_RE,
    )
    if problem:
        return _fail(f"Guard executed bytes: {problem}")
    if not isinstance(fixture, dict) or not fixture.get("netns"):
        return _not_run("fixture identity/netns missing")
    case = lab.json("artifacts/case.json") or {}
    lab_root = case.get("lab_root") if isinstance(case, dict) else None
    problem = _fixture_exec_problem(fixture, lab_root=str(lab_root or ""))
    if problem:
        return _fail(f"fixture executed bytes: {problem}")
    if guard.get("netns") != fixture.get("netns"):
        return _fail("Guard is not in the fixture's owned netns")
    if isinstance(core, dict) and core.get("netns") == guard.get("netns"):
        return _fail("Guard and Core share one netns; the lab is not isolated")
    return _pass(
        f"exe={guard['exe']} sha256={guard['exe_sha256']} netns={guard['netns']} "
        f"start={guard['start']}"
    )


def gate_core_identity(lab: Evidence):
    core = _identity(lab, "core")
    guard = _identity(lab, "guard")
    problem = _identity_problem(core, exe_suffix="/hydra-core")
    if problem:
        return _not_run(f"Core identity: {problem}")
    problem = _executed_bytes_problem(
        core, pin=REVIEWED_PINS["core"], uid=0, gid=uid_config.SHARED_GID,
        exe_re=EXEC_MAIN_RE,
    )
    if problem:
        return _fail(f"Core executed bytes: {problem}")
    if not isinstance(guard, dict) or not guard.get("netns"):
        return _not_run("Guard identity/netns missing")
    if core.get("netns") == guard.get("netns"):
        return _fail("Core is in the Guard netns; Core must stay on the host path")
    return _pass(
        f"exe={core['exe']} sha256={core['exe_sha256']} netns={core['netns']} "
        f"start={core['start']}"
    )


def gate_guard_caps_least(lab: Evidence):
    status = lab.proc("guard")
    if status is None:
        return _not_run("Guard proc status missing")
    caps = status.get("caps_int") or {}
    eff = caps.get("CapEff", 0)
    # DECISIONS047: the attachment contract is CAP_BPF + CAP_NET_ADMIN +
    # CAP_PERFMON.  All three must be effective; nothing else may be present.
    missing = [name for index, name in (
        (uid_config.CAP_NET_ADMIN, "CAP_NET_ADMIN"),
        (uid_config.CAP_BPF, "CAP_BPF"),
        (uid_config.CAP_PERFMON, "CAP_PERFMON"),
    ) if not eff & (1 << index)]
    if missing:
        return _fail(f"CapEff missing {missing}")
    forbidden = uid_probe.forbidden_caps_present(status, uid_probe.GUARD_CAP_MASK)
    if forbidden:
        return _fail(f"forbidden capabilities present: {forbidden}")
    return _pass(
        "CapEff includes CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON; "
        "no CAP_SYS_ADMIN/PTRACE/DAC_READ_SEARCH"
    )


def gate_guard_caps_exact(lab: Evidence):
    status = lab.proc("guard")
    if status is None:
        return _not_run("Guard proc status missing")
    problems = uid_probe.cap_problems(status, uid_probe.GUARD_CAP_MASK)
    if problems:
        return _fail("; ".join(problems))
    return _pass(
        "Inh/Prm/Eff/Amb/Bnd exactly CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON"
    )


def gate_core_process(lab: Evidence):
    status = lab.proc("core")
    if status is None:
        return _not_run("Core proc status missing")
    problem = _proc_problem(status, uid=uid_config.CORE_UID,
                            gid=uid_config.CORE_GID,
                            groups_include=uid_config.SHARED_GID)
    return _fail(f"Core: {problem}") if problem else _pass("Uid/Gid 61002/61002, Groups includes 61000")


def gate_core_no_kernel_caps(lab: Evidence):
    status = lab.proc("core")
    if status is None:
        return _not_run("Core proc status missing")
    caps = status.get("caps_int") or {}
    for key in ("CapEff", "CapPrm", "CapAmb", "CapInh"):
        if caps.get(key, 0) & uid_probe.GUARD_CAP_MASK:
            return _fail(
                f"{key} leaks CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON"
            )
    forbidden = uid_probe.forbidden_caps_present(status, 0)
    if forbidden:
        return _fail(f"forbidden capabilities present: {forbidden}")
    return _pass("no kernel capabilities in any Core set")


def gate_core_caps_exact(lab: Evidence):
    status = lab.proc("core")
    if status is None:
        return _not_run("Core proc status missing")
    problems = uid_probe.cap_problems(status, uid_probe.CORE_CAP_MASK)
    if problems:
        return _fail("; ".join(problems))
    return _pass("Core Inh/Prm/Eff/Amb/Bnd all zero")


def gate_core_traversal(lab: Evidence):
    access = lab.access("core-traverse")
    if not isinstance(access, dict):
        return _not_run("Core traversal evidence missing")
    if access.get("lab_root") is not True or access.get("run") is not True:
        return _fail(f"Core cannot traverse the lab root/run: {access}")
    return _pass("Core uid can traverse lab root and run/")


def gate_core_connect(lab: Evidence):
    guard = _guard_status(lab, "positive-after")
    if guard is None:
        return _not_run("positive Guard status missing")
    if guard.get("connected") is not True or guard.get("installed") is not True:
        return _fail(f"Core reports Guard connected={guard.get('connected')} installed={guard.get('installed')}")
    if not guard.get("instance_id"):
        return _fail("Guard status has no instance_id")
    if not isinstance(guard.get("applied_revision"), int) or guard["applied_revision"] < 1:
        return _fail(f"applied_revision={guard.get('applied_revision')!r}")
    return _pass("Core connected=true; Guard instance/revision observed")


# Bounded confirmation window for `uid_capture_works`.
#
# Team2 run 10 measured ONE Guard `/status` read that reported
# `durable=false / durable_sequence=0 / acked_floor=0 / spool_bytes=0` for an
# instance/epoch that 2 s later reported `durable=true / seq=20`, while the Core
# DB already held flows=5/messages=10/ack=20.  `apps/hydra-guard/src/grpc/
# control.rs:57-70` computes `durable` as `spool.status().durable_seq > 0`, so a
# freshly created epoch is legitimately non-durable until its first records
# drain.  Sampling one arbitrary instant therefore measures the wrong claim.
#
# The gate now reads the driver's bounded confirmation series: several Guard
# status samples taken under backoff, all required to share one pinned
# instance/epoch/spool identity, at least one of which must show durable capture.
# The bound is capped here so a series cannot claim an arbitrarily long window.
CAPTURE_DURABLE_BOUND_MS = 15000

# The identity fields that must not change while the confirmation runs.  A
# cutover that re-creates the spool is exactly what must not be silently accepted
# as "the same capture became durable".
CAPTURE_IDENTITY_KEYS = ("instance_id", "epoch_id", "spool_path_hash")


def _capture_identity(guard: dict) -> dict:
    capture = guard.get("capture") or {}
    return {
        "instance_id": guard.get("instance_id"),
        "epoch_id": guard.get("epoch_id") or capture.get("spool_epoch_id"),
        "spool_path_hash": capture.get("spool_path_hash"),
    }


def _durable_problem(guard: dict) -> str | None:
    """None when this sample proves durable capture, else the shortfall.

    Durability is `durable` + a positive durable sequence + a positive ACK floor,
    which is exactly what `control.rs:57-70` derives from the spool
    (`durable` is `durable_seq > 0`, `acked_floor` is the acknowledged floor).

    `spool_bytes` is deliberately **recorded, not judged**.  It is
    `spool.status().bytes`, i.e. the *pending* spool occupancy, and every one of
    the eight Guard status snapshots Team2 run 10 recorded reports
    `spool_bytes: 0` — including the durable ones with `durable_sequence=20`,
    `acked_floor=20` and Core rows projected.  A fully drained spool legitimately
    reports zero bytes, so requiring non-zero would deterministically fail every
    healthy run.
    """
    capture = guard.get("capture")
    if not isinstance(capture, dict):
        return "Guard capture status missing"
    if capture.get("durable") is not True:
        return "capture.durable is not true"
    sequence = capture.get("durable_sequence")
    if not isinstance(sequence, int) or sequence <= 0:
        return f"durable_sequence={sequence!r}"
    acked = capture.get("acked_floor")
    if not isinstance(acked, int) or acked <= 0:
        return f"acked_floor={acked!r}"
    return None


def _series_samples(series) -> list[dict] | None:
    """The `{guard: ...}` samples of a confirmation series, or None."""
    if not isinstance(series, dict):
        return None
    rows = series.get("samples")
    if not isinstance(rows, list):
        return None
    samples = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        guard = row.get("guard")
        if not isinstance(guard, dict):
            continue
        samples.append({"elapsed_ms": row.get("elapsed_ms"), "guard": guard})
    return samples


def _confirmed_capture(lab: Evidence):
    """Find the confirmed durable capture, or explain why there is none.

    Returns ``(guard, problem, transient)``.  ``guard`` is the **first** durable
    sample (it fixes the bound check and the transient record);
    ``problem`` is a failure reason (None on success); ``transient`` describes an
    observed non-durable -> durable transition *and* any later advance of
    ``durable_sequence``, so the evidence shows what happened instead of
    smoothing it away.

    The whole series is walked: identity is checked on **every** sample, not just
    until the first durable one, because a cutover after capture became durable
    must still fail.  The returned guard also carries
    ``capture["durable_sequence_max"]`` -- the maximum durable sequence observed
    across the series -- because capture legitimately keeps advancing while the
    fixture sends and the Core agreement must be made against the latest value,
    not the first one (Team2 run 11: first durable 14, later 16, Core ACK 16).
    """
    series = lab.json("artifacts/api/positive-durable-series.json")
    samples = _series_samples(series)
    if samples is None:
        # Backwards-compatible, and deliberately no more permissive: a run with
        # no confirmation series is judged on its single pinned snapshot, so a
        # transient still fails exactly as it did in run 10.
        single = _guard_status(lab, "positive-after")
        if single is None:
            return None, "positive Guard status missing", None
        problem = _durable_problem(single)
        if problem:
            return None, f"Guard capture is not durable: {problem}", None
        capture = single.setdefault("capture", {})
        capture["durable_sequence_max"] = capture.get("durable_sequence")
        return single, None, None
    if not samples:
        return None, "the durability confirmation series is empty", None

    bound_ms = series.get("bound_ms")
    if not isinstance(bound_ms, int) or bound_ms <= 0:
        return None, "the durability confirmation series has no bound", None
    if bound_ms > CAPTURE_DURABLE_BOUND_MS:
        return None, (
            f"the durability confirmation bound {bound_ms} ms exceeds the "
            f"reviewed {CAPTURE_DURABLE_BOUND_MS} ms"
        ), None

    pinned = _capture_identity(samples[0]["guard"])
    for key in CAPTURE_IDENTITY_KEYS:
        if not pinned.get(key):
            return None, f"the first sample has no {key}", None

    first_problem = _durable_problem(samples[0]["guard"])
    confirmed = None            # first durable sample
    confirmed_index = 0
    confirmed_elapsed = None
    max_sequence = None
    max_elapsed = None
    # Walk the ENTIRE series: identity must hold on every sample, and the
    # maximum durable sequence is taken over all of them.
    for index, sample in enumerate(samples):
        identity = _capture_identity(sample["guard"])
        for key in CAPTURE_IDENTITY_KEYS:
            if identity.get(key) != pinned.get(key):
                return None, (
                    f"{key} changed during the confirmation wait: "
                    f"{pinned.get(key)!r} -> {identity.get(key)!r} "
                    f"(sample {index})"
                ), None
        if _durable_problem(sample["guard"]) is not None:
            continue
        elapsed = sample.get("elapsed_ms")
        capture = sample["guard"].get("capture") or {}
        sequence = capture.get("durable_sequence")
        if isinstance(sequence, int):
            if max_sequence is None or sequence > max_sequence:
                max_sequence = sequence
                max_elapsed = elapsed
        if confirmed is None:
            confirmed = sample["guard"]
            confirmed_index = index
            confirmed_elapsed = elapsed

    if confirmed is None:
        last = samples[-1]["guard"]
        return None, (
            "capture never became durable inside the "
            f"{bound_ms} ms bound ({len(samples)} samples, last: "
            f"{_durable_problem(last)})"
        ), None

    # The bound applies to the FIRST durable sample: that is when capture first
    # became durable, which is the claim.  Later advance is expected, not a
    # reason to extend the window.
    if isinstance(confirmed_elapsed, int) and confirmed_elapsed > bound_ms:
        return None, (
            f"durable capture was only observed after {confirmed_elapsed} ms, "
            f"beyond the {bound_ms} ms bound"
        ), None

    # Expose the latest durable sequence for the Core agreement.  It is carried
    # on a copy so the sample evidence stays exactly as recorded.
    confirmed_capture = dict(confirmed.get("capture") or {})
    confirmed_capture["durable_sequence_max"] = max_sequence
    result_guard = dict(confirmed)
    result_guard["capture"] = confirmed_capture

    transient = None
    first_capture = samples[0]["guard"].get("capture") or {}
    confirmed_sequence = (confirmed.get("capture") or {}).get("durable_sequence")
    advanced = (isinstance(max_sequence, int)
                and isinstance(confirmed_sequence, int)
                and max_sequence > confirmed_sequence)
    if first_problem is not None or advanced:
        transient = {
            "observed": True,
            "first_durable": first_capture.get("durable"),
            "first_durable_sequence": first_capture.get("durable_sequence"),
            "first_acked_floor": first_capture.get("acked_floor"),
            "first_spool_bytes": first_capture.get("spool_bytes"),
            "confirmed_durable_sequence": confirmed_sequence,
            "confirmed_after_ms": confirmed_elapsed,
            "samples": confirmed_index + 1,
            "max_durable_sequence": max_sequence,
            "max_observed_after_ms": max_elapsed,
            "advanced": advanced,
        }
    return result_guard, None, transient


def gate_capture_works(lab: Evidence):
    """Capture becomes durable and Core projects the in-scope rows.

    Bounded confirmation, not a single arbitrary instant: see
    ``_confirmed_capture``.  Every sample must share the pinned
    instance/epoch/spool identity, and an observed non-durable -> durable
    transition (or a later advance of the durable sequence) is recorded in the
    reason so the reader sees it.

    The Core agreement is made against the **maximum** durable sequence observed
    in the series, not the first durable sample: capture keeps advancing while
    the fixture sends, so the first durable sample can legitimately lag Core's
    ACK (Team2 run 11: first durable 14, later 16, Core ACK 16).
    """
    guard, problem, transient = _confirmed_capture(lab)
    if problem is not None:
        if guard is None and "status missing" in problem:
            return _not_run(problem)
        if "series is empty" in problem or "no bound" in problem:
            return _not_run(problem)
        return _fail(problem)
    capture = guard.get("capture") or {}
    sequence = capture.get("durable_sequence_max")
    if not isinstance(sequence, int) or sequence <= 0:
        sequence = capture.get("durable_sequence")

    db = lab.db("positive")
    if not isinstance(db, dict) or not db.get("ok"):
        return _not_run("positive database evidence missing")
    counts = db.get("traffic_counts") or {}
    if not counts.get("flows") or not counts.get("messages"):
        return _fail(f"Core traffic rows are empty: {counts}")
    ack = db.get("capture_ack") or []
    sequences = [
        row.get("last_committed_sequence")
        for row in ack
        if isinstance(row.get("last_committed_sequence"), int)
    ]
    if not sequences or max(sequences) <= 0:
        return _fail("no committed capture ACK (last_committed_sequence)")
    if max(sequences) > sequence:
        return _fail(
            f"ACK {max(sequences)} is beyond the durable sequence {sequence}"
        )

    # The Guard's epoch must be the epoch Core recorded for this capture source.
    sources = [row for row in db.get("capture_source") or []
               if isinstance(row, dict) and row.get("backend_kind") == "guard"]
    if not sources:
        return _fail("no guard capture_source row")
    identity = _capture_identity(guard)
    if len(sources) != 1:
        return _fail(f"expected exactly one guard capture_source row, got {len(sources)}")
    source = sources[0]
    if source.get("epoch") != identity.get("epoch_id"):
        return _fail(
            f"Guard epoch {identity.get('epoch_id')!r} != Core capture_source "
            f"epoch {source.get('epoch')!r}"
        )
    if source.get("instance_id") != identity.get("instance_id"):
        return _fail(
            f"Guard instance {identity.get('instance_id')!r} != Core "
            f"capture_source instance {source.get('instance_id')!r}"
        )

    detail = (
        f"durable_sequence={sequence} ack={max(sequences)} rows={counts} "
        f"spool_bytes={capture.get('spool_bytes')} "
        f"instance={identity.get('instance_id')} epoch={identity.get('epoch_id')}"
    )
    if transient:
        if transient.get("advanced"):
            return _pass(
                f"{detail}; transient recorded: capture was not durable at the "
                f"first sample (durable={transient['first_durable']!r}, "
                f"durable_sequence={transient['first_durable_sequence']!r}, "
                f"acked_floor={transient['first_acked_floor']!r}, "
                f"spool_bytes={transient['first_spool_bytes']!r}) and became "
                f"durable (durable_sequence={transient['confirmed_durable_sequence']!r}) "
                f"after {transient['confirmed_after_ms']} ms under the same "
                f"instance/epoch/spool; capture then advanced to "
                f"durable_sequence={transient['max_durable_sequence']!r} at "
                f"{transient['max_observed_after_ms']} ms (ACK compared against "
                f"the latest value)"
            )
        return _pass(
            f"{detail}; transient recorded: capture was not durable at the first "
            f"sample (durable={transient['first_durable']!r}, "
            f"durable_sequence={transient['first_durable_sequence']!r}, "
            f"acked_floor={transient['first_acked_floor']!r}, "
            f"spool_bytes={transient['first_spool_bytes']!r}) and became durable "
            f"(durable_sequence={transient['confirmed_durable_sequence']!r}) after "
            f"{transient['confirmed_after_ms']} ms under the same instance/epoch/spool"
        )
    return _pass(f"{detail} (durable at the first sample; no transient)")


def gate_source_identity(lab: Evidence):
    guard = _guard_status(lab, "positive-after")
    if guard is None:
        return _not_run("positive Guard status missing")
    capture = guard.get("capture") or {}
    instance = guard.get("instance_id")
    epoch = capture.get("spool_epoch_id")
    if not instance or not epoch:
        return _fail("Guard instance_id/spool_epoch_id missing")
    db = lab.db("positive")
    if not isinstance(db, dict) or not db.get("ok"):
        return _not_run("positive database evidence missing")
    rows = [row for row in db.get("capture_source") or []
            if row.get("backend_kind") == "guard"]
    if len(rows) != 1:
        return _fail(f"expected exactly one guard capture_source row, got {len(rows)}")
    row = rows[0]
    if row.get("instance_id") != instance:
        return _fail(f"capture_source instance {row.get('instance_id')!r} != Guard {instance!r}")
    if row.get("epoch") != epoch:
        return _fail(f"capture_source epoch {row.get('epoch')!r} != spool {epoch!r}")
    first = row.get("first_seen_ms")
    last = row.get("last_seen_ms")
    if not isinstance(first, int) or not isinstance(last, int) or last < first:
        return _fail(f"capture_source time range invalid: {first!r}..{last!r}")
    # The durable cursor must come from this epoch's ACK row, never from a
    # cached status value or a previous generation.
    acks = [item for item in db.get("capture_ack") or []
            if item.get("spool_epoch_id") == epoch]
    if len(acks) != 1:
        return _fail(f"expected exactly one ACK row for epoch {epoch!r}, got {len(acks)}")
    ack = acks[0]
    if not isinstance(ack.get("last_committed_sequence"), int):
        return _fail("ACK row has no last_committed_sequence")
    if not isinstance(ack.get("updated_ms"), int) or ack["updated_ms"] < first:
        return _fail("ACK updated_ms predates the source generation")
    return _pass(
        f"instance={instance} epoch={epoch} ack={ack['last_committed_sequence']}"
    )


def gate_traffic_scoped(lab: Evidence, transport: str):
    db = lab.db("positive")
    if not isinstance(db, dict) or not db.get("ok"):
        return _not_run("positive database evidence missing")
    services = db.get("traffic_services") or []
    expected = [uid_config.SERVICE_IDS[transport]]
    if services != expected:
        return _fail(f"traffic service ids {services} != {expected}")
    return _pass(f"only {expected[0]} rows")


def gate_actor(lab: Evidence):
    api = lab.api("positive-after")
    db = lab.db("positive")
    if not isinstance(api, dict) or not isinstance(db, dict) or not db.get("ok"):
        return _not_run("API/database evidence missing")
    actor = api.get("actor") or {}
    audit = db.get("audit_users_list")
    if not isinstance(audit, dict):
        return _fail("no users.list audit row")
    if audit.get("actor_kind") != "user":
        return _fail(f"audit actor_kind={audit.get('actor_kind')!r}")
    if not actor.get("id") or audit.get("actor_id") != actor.get("id"):
        return _fail(f"audit actor {audit.get('actor_id')!r} != JWT actor {actor.get('id')!r}")
    if audit.get("success") is not True:
        return _fail("users.list audit row is not successful")
    return _pass(f"actor={actor.get('id')} from JWT, not a body field")


def gate_api_requires_jwt(lab: Evidence):
    api = lab.api("positive-after")
    if not isinstance(api, dict):
        return _not_run("positive API evidence missing")
    status = api.get("unauth_status")
    if status != 401:
        return _fail(f"unauthenticated /users returned {status!r}, expected 401")
    return _pass("unauthenticated /api/v1/users -> 401")


def gate_core_key(lab: Evidence):
    problem = _stat_problem(lab.stat("core-key"), uid=uid_config.CORE_UID,
                            gid=uid_config.CORE_GID, kind="file",
                            no_group_world=True)
    return _fail(f"Core key: {problem}") if problem else _pass("core-owned, no group/world bits")


def gate_core_db(lab: Evidence):
    problem = _stat_problem(lab.stat("core-db"), uid=uid_config.CORE_UID,
                            gid=uid_config.CORE_GID, kind="file",
                            no_group_world=True)
    return _fail(f"Core DB: {problem}") if problem else _pass("core-owned, no group/world bits")


def gate_guard_state(lab: Evidence):
    problem = _stat_problem(lab.stat("guard-dir"), uid=uid_config.GUARD_UID,
                            gid=uid_config.GUARD_GID, mode=0o700, kind="dir")
    return _fail(f"Guard state dir: {problem}") if problem else _pass("guard-owned 0700")


def gate_guard_spool(lab: Evidence):
    problem = _stat_problem(lab.stat("guard-spool"), uid=uid_config.GUARD_UID,
                            gid=uid_config.GUARD_GID, mode=0o700, kind="dir")
    return _fail(f"Guard spool: {problem}") if problem else _pass("guard-owned 0700")


def _access_denied(lab: Evidence, name: str, keys: tuple[str, ...], label: str,
                   required: tuple[str, ...] = ()):
    for stat_name in required:
        stat = lab.stat(stat_name)
        problem = _stat_problem(stat)
        if problem:
            return _not_run(f"{stat_name}: {problem}")
    access = lab.access(name)
    if not isinstance(access, dict):
        return _not_run(f"{name} access evidence missing")
    for key in keys:
        value = access.get(key)
        if value is True:
            return _fail(f"{label} can access {key}")
        if value is None:
            return _not_run(f"{name}.{key} access was not measured")
    return _pass(f"{label} cannot access {', '.join(keys)}")


def gate_guard_cannot_read_core(lab: Evidence):
    return _access_denied(lab, "guard-core", ("database", "key"), "Guard",
                          required=("core-db", "core-key"))


def gate_core_cannot_read_guard(lab: Evidence):
    return _access_denied(lab, "core-guard", ("state", "spool"), "Core",
                          required=("guard-state-file", "guard-spool"))


def gate_child_cannot_read_core(lab: Evidence):
    return _access_denied(lab, "untrusted", ("core_database",), "untrusted child",
                          required=("core-db",))


def gate_child_cannot_read_guard(lab: Evidence):
    return _access_denied(lab, "untrusted", ("guard_state", "guard_spool"),
                          "untrusted child",
                          required=("guard-state-file", "guard-spool"))


def gate_child_caps(lab: Evidence):
    status = lab.proc("untrusted")
    if status is None:
        return _not_run("untrusted child proc status missing")
    problems = uid_probe.cap_problems(status, 0)
    if problems:
        return _fail("; ".join(problems))
    return _pass("untrusted child has no capabilities")


def gate_no_bpf_pins(lab: Evidence):
    compare = lab.json("artifacts/host/compare.json")
    if not isinstance(compare, dict):
        return _not_run("host comparison missing")
    value = compare.get("bpf_pins")
    if value is True:
        return _pass("/sys/fs/bpf unchanged")
    if value is False:
        return _fail("/sys/fs/bpf changed")
    return _not_run("/sys/fs/bpf unavailable")


def gate_wrong_uid(lab: Evidence):
    return _negative_refusal(lab, "negative-61003", "fs_denied")


def gate_wrong_group(lab: Evidence):
    return _negative_refusal(lab, "negative-61004", "guard_drop")


def gate_root(lab: Evidence):
    return _negative_refusal(lab, "negative-0", "guard_drop")


def _probe_pair(lab: Evidence, tag: str):
    return _guard_status(lab, f"{tag}-before"), _guard_status(lab, f"{tag}-guard")


# Guard-side counters that are attributable to the peer under test: Guard rejects
# the peer's flow or drops its telemetry events.  These must never *increase*
# during the window.
NEGATIVE_TELEMETRY_COUNTERS = ("rejected_flows", "dropped_telemetry_events")


def _counter_increase(before: dict, after: dict, key: str) -> str | None:
    """Report a Guard-side counter that *grew*; a shrink is a reset.

    `rejected_flows` and `dropped_telemetry_events` are per-instance Guard
    counters.  They must not grow during a negative-probe window (that would mean
    the peer produced a rejected flow or a dropped event).  A shrink is a reset
    when the instance is re-created; `gate_negative_no_effect` independently
    requires the instance identity to be stable, so a reset is not evidence about
    the peer either way.
    """
    left = before.get(key)
    right = after.get(key)
    if left is None or right is None:
        return None
    if not isinstance(left, int) or not isinstance(right, int):
        return f"{key} is not numeric ({left!r} -> {right!r})"
    if right > left:
        return f"{key} increased: {left} -> {right}"
    return None


def _loss_counts(capture: dict | None) -> dict[str, int]:
    """`capture.loss` as {reason: count}.

    The producer emits a list of `{"reason": ..., "count": ...}` objects (run 9
    evidence); tolerate a plain mapping as well so the parser cannot silently
    drop the counters.
    """
    loss = (capture or {}).get("loss")
    counts: dict[str, int] = {}
    if isinstance(loss, dict):
        for reason, count in loss.items():
            if isinstance(count, int):
                counts[str(reason)] = count
        return counts
    if isinstance(loss, list):
        for entry in loss:
            if not isinstance(entry, dict):
                continue
            reason = entry.get("reason")
            count = entry.get("count")
            if isinstance(reason, str) and isinstance(count, int):
                counts[reason] = count
    return counts


def _loss_movement(before: dict | None, after: dict | None) -> list[str]:
    """Describe how the kernel-side loss counters moved, for the record only.

    These are **global** kernel counters: they count unsupported shapes, scope
    misses and preview truncations across the whole attachment, for any packet,
    not just the peer under test.  Team2 run 9 measured
    `kernel_unsupported_shape` going 20 -> 18 -> 18 -> 19 across four snapshots
    (it resets when the TCX attachment is re-created) and 18 -> 19 across the
    61004 window itself.  Movement is therefore not attributable to the peer in
    either direction, so it is **recorded and never judged**; the gate's
    pass/fail evidence is the projected-row check below plus the attributable
    Guard-side counters.
    """
    left = _loss_counts(before)
    right = _loss_counts(after)
    movement: list[str] = []
    for reason in sorted(set(left) | set(right)):
        was = left.get(reason, 0)
        now = right.get(reason, 0)
        if was != now:
            movement.append(f"{reason} {was}->{now}")
    return movement


def gate_negative_no_telemetry(lab: Evidence):
    """A negative/unauthorized peer must produce no in-scope telemetry.

    The claim is about *telemetry produced by the peer*, not about a global
    kernel counter never moving.  Three checks, strongest first:

    1. **Projected rows (primary, strict).**  The peer's own Core database must
       contain no projected traffic row at all.  The negative peer's Core never
       reaches Guard, so any row there is telemetry that should not exist.  A
       real row from the negative peer FAILS.
    2. **Attributable Guard counters.**  `rejected_flows` and
       `dropped_telemetry_events` must not increase: those count this peer's
       rejected flow / dropped events.
    3. **Capture cursor.**  `durable_sequence` must not advance (also enforced by
       `gate_negative_no_ack`).

    Kernel-side `capture.loss` counters are global and non-monotonic (run 9:
    20 -> 18 -> 18 -> 19, and 18 -> 19 inside the 61004 window), so they are
    recorded in the reason for auditability and never used to fail the gate.
    """
    loss_movement: list[str] = []
    for tag in ("negative-61003", "negative-61004", "negative-0"):
        # 1. Scoped evidence: no projected traffic row from this peer.
        db = lab.db(tag)
        if not isinstance(db, dict) or not db.get("ok"):
            return _not_run(f"{tag}: database evidence missing")
        rows = db.get("traffic_rows")
        counts = db.get("traffic_counts") or {}
        services = db.get("traffic_services") or []
        if not isinstance(rows, int):
            return _not_run(f"{tag}: traffic_rows was not measured")
        if rows != 0 or counts.get("flows") or counts.get("messages") or services:
            return _fail(
                f"{tag}: negative peer produced traffic evidence "
                f"(rows={rows} counts={counts} services={services})"
            )

        # 2/3. Attributable counters and the capture cursor.
        before, after = _probe_pair(lab, tag)
        if before is None or after is None:
            return _not_run(f"{tag}: Guard status before/after missing")
        for key in NEGATIVE_TELEMETRY_COUNTERS:
            problem = _counter_increase(before, after, key)
            if problem:
                return _fail(f"{tag}: {problem}")
        capture_before = before.get("capture") or {}
        capture_after = after.get("capture") or {}
        if capture_before.get("durable_sequence") != capture_after.get("durable_sequence"):
            return _fail(
                f"{tag}: durable_sequence changed "
                f"{capture_before.get('durable_sequence')!r} -> "
                f"{capture_after.get('durable_sequence')!r}"
            )
        for movement in _loss_movement(capture_before, capture_after):
            loss_movement.append(f"{tag}:{movement}")
    if loss_movement:
        return _pass(
            "no projected traffic row, no rejected/dropped counter increase and no "
            "ACK advance during the negative probes; kernel-side loss counters moved "
            f"(recorded, not attributable): {'; '.join(loss_movement)}"
        )
    return _pass(
        "no projected traffic row, no rejected/dropped counter increase and no ACK "
        "advance during the negative probes"
    )


def gate_negative_no_ack(lab: Evidence):
    for tag in ("negative-61003", "negative-61004", "negative-0"):
        before, after = _probe_pair(lab, tag)
        if before is None or after is None:
            return _not_run(f"{tag}: Guard status before/after missing")
        before_capture = before.get("capture") or {}
        after_capture = after.get("capture") or {}
        if before_capture.get("acked_floor") != after_capture.get("acked_floor"):
            return _fail(f"{tag}: acked_floor changed")
        if before_capture.get("durable_sequence") != after_capture.get("durable_sequence"):
            return _fail(f"{tag}: durable_sequence changed")
        db = lab.db(tag)
        if isinstance(db, dict) and db.get("guard_source_rows", 0) != 0:
            return _fail(f"{tag}: guard capture_source row written")
    return _pass("no ACK or guard source row changed")


def gate_negative_no_effect(lab: Evidence):
    keys = ("applied_revision", "instance_id", "epoch_id")
    for tag in ("negative-61003", "negative-61004", "negative-0"):
        before, after = _probe_pair(lab, tag)
        if before is None or after is None:
            return _not_run(f"{tag}: Guard status before/after missing")
        problem = _capture_equal(before, after, keys)
        if problem:
            return _fail(f"{tag}: {problem}")
    return _pass("Guard applied revision/identity/flow state unchanged")


def gate_positive_continues(lab: Evidence):
    guard = _guard_status(lab, "positive-continues")
    if guard is None:
        return _not_run("post-negative Guard status missing")
    if guard.get("connected") is not True:
        return _fail("Core is no longer connected to Guard after the negative probes")
    capture = guard.get("capture") or {}
    if not isinstance(capture.get("durable_sequence"), int) or capture["durable_sequence"] <= 0:
        return _fail("Guard durable sequence is not positive after the negative probes")
    db = lab.db("positive-continues")
    if not isinstance(db, dict) or not db.get("ok"):
        return _not_run("post-negative database evidence missing")
    counts = db.get("traffic_counts") or {}
    if not counts.get("flows") or not counts.get("messages"):
        return _fail(f"post-negative traffic rows are empty: {counts}")
    return _pass("positive Core still connected and capturing after the refusals")


def gate_no_world_access(lab: Evidence):
    world = lab.text("artifacts/stat/world-access.txt")
    rc = lab.text("artifacts/stat/world-access.rc")
    if world is None or rc is None:
        return _not_run("world-access find output/status missing")
    try:
        if int(rc.strip()) != 0:
            return _not_run(f"world-access find failed (rc={rc.strip()})")
    except ValueError:
        return _not_run(f"world-access find status unreadable: {rc.strip()!r}")
    if world.strip():
        return _fail(f"world-accessible paths: {world.strip().splitlines()[:5]}")
    stats = [
        lab.stat(name)
        for name in ("lab-root", "run", "socket", "guard-dir", "guard-spool",
                     "core-dir", "logs-dir", "fixture-dir", "probe-61003-root",
                     "exec-stage", "exec-client")
    ]
    for stat in stats:
        if not isinstance(stat, dict):
            return _not_run("stat evidence missing")
        if stat.get("exists") and (stat.get("mode", 0) & 0o007) != 0:
            return _fail(f"{stat.get('path')} has world bits {stat.get('mode_octal')}")
    return _pass("no world-accessible path in the lab")


def gate_password_scan(lab: Evidence):
    scan = lab.json("artifacts/secrets/scan.json")
    if not isinstance(scan, dict):
        return _not_run("secret scan missing")
    if scan.get("found") is True or scan.get("file_hits"):
        return _fail(f"password canary found: {scan.get('file_hits')}")
    if any(item.get("argv") or item.get("env") for item in scan.get("proc") or []):
        return _fail("password canary found in a process argv/environ")
    if not scan.get("canary_sha256"):
        return _not_run("password canary was not measured")
    return _pass("canary absent from files, argv and environ")


def gate_jwt_scan(lab: Evidence):
    for name in ("positive-after", "positive-continues"):
        api = lab.api(name)
        if not isinstance(api, dict):
            return _not_run(f"{name} API evidence missing")
        scan = api.get("token_scan")
        if not isinstance(scan, dict):
            return _not_run(f"{name} JWT scan missing")
        if scan.get("found") is True or scan.get("file_hits"):
            return _fail(f"{name}: JWT found in {scan.get('file_hits')}")
        if scan.get("proc_argv") or scan.get("proc_env"):
            return _fail(f"{name}: JWT found in process argv/environ")
    return _pass("access token absent from logs, status, artifacts, argv and environ")


def gate_no_db_copy(lab: Evidence):
    hits = lab.json("artifacts/secrets/db-copies.json")
    if not isinstance(hits, dict):
        return _not_run("DB copy scan missing")
    if hits.get("world_readable"):
        return _fail(f"world-readable DB/key copy: {hits['world_readable']}")
    return _pass("no world-readable Core DB or JWT key copy")


def gate_startup_attestation(lab: Evidence):
    data = lab.json("artifacts/startup-attestation.json")
    if not isinstance(data, dict):
        return _not_run("startup attestation missing")
    if data.get("phase") != "startup":
        return _fail("startup attestation phase is not startup")
    # git HEAD is optional context.  When present it must be a real commit; it
    # is never the provenance of the bound bytes.
    git_head = data.get("git_head")
    if git_head not in (None, "") and not _GIT_RE.match(str(git_head)):
        return _fail("startup attestation git_head is present but invalid")
    if data.get("pins") != REVIEWED_PINS:
        return _fail("startup attestation pins differ from the reviewed pins")
    if data.get("build_performed") is not False:
        return _fail("startup attestation does not state build_performed=false")
    if not _is_digest(data.get("host_before_digests_sha256")):
        return _fail("startup attestation host digest is missing")
    if not str(data.get("at") or "").strip():
        return _fail("startup attestation timestamp is missing")
    return _pass("startup attestation recorded before lab creation; pins and host digest bound")


def gate_source_manifest(lab: Evidence):
    manifest = lab.json("artifacts/source-manifest.json")
    if not isinstance(manifest, dict):
        return _not_run("source manifest missing")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        return _fail("source manifest has no file hashes")
    expected = set(EXPECTED_SOURCE_FILES)
    present = set(files)
    missing = sorted(expected - present)
    if missing:
        return _fail(f"source manifest is missing {len(missing)} expected file(s): {missing[:4]}")
    unexpected = sorted(present - expected)
    if unexpected:
        return _fail(f"source manifest has unexpected file(s): {unexpected[:4]}")
    for relative, digest in files.items():
        if not _SHA_RE.match(str(digest)):
            return _fail(f"source manifest hash for {relative} is not SHA-256")

    # The reviewed scripts the non-root roles actually read are staged under
    # /run.  Bind each staged copy to its source bytes and to the exact
    # owner/group/mode, so "source manifest passed" cannot coexist with a
    # differently-sourced helper on the lab path.
    bindings = lab.json("artifacts/runtime-bindings.json")
    if not isinstance(bindings, dict):
        return _not_run("runtime script binding evidence missing")
    if bindings.get("ok") is not True or bindings.get("problems"):
        return _fail(f"runtime script binding problem: {bindings.get('problems')}")
    expected_layout = {
        "bootstrap_user.py": (0, uid_config.SHARED_GID, "640"),
        "uid_probe.py": (0, uid_config.SHARED_GID, "640"),
        "uid_connect.py": (0, uid_config.SHARED_GID, "640"),
        "uid_exec.py": (0, uid_config.SHARED_GID, "640"),
        "fixture.py": (uid_config.FIXTURE_UID, uid_config.FIXTURE_GID, "700"),
    }
    entries = bindings.get("entries")
    if not isinstance(entries, list):
        return _fail("runtime script binding entries are missing")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return _fail("a runtime script binding entry is not an object")
        label = entry.get("label")
        if label not in expected_layout:
            return _fail(f"unexpected runtime script binding {label!r}")
        if label in seen:
            return _fail(f"duplicate runtime script binding {label!r}")
        seen.add(label)
        want_uid, want_gid, want_mode = expected_layout[label]
        if entry.get("source_sha256") != entry.get("staged_sha256"):
            return _fail(f"{label} staged bytes differ from the reviewed source")
        if not _SHA_RE.match(str(entry.get("staged_sha256") or "")):
            return _fail(f"{label} staged SHA-256 is malformed")
        if (entry.get("staged_uid"), entry.get("staged_gid"),
                entry.get("staged_mode")) != (want_uid, want_gid, want_mode):
            return _fail(
                f"{label} staged metadata "
                f"{entry.get('staged_uid')}:{entry.get('staged_gid')}:{entry.get('staged_mode')} "
                f"!= {want_uid}:{want_gid}:{want_mode}"
            )
        if entry.get("symlink") is not False:
            return _fail(f"{label} staged path is a symlink")
        relative = entry.get("source_rel")
        if relative:
            if files.get(relative) != entry.get("source_sha256"):
                return _fail(f"{label} source bytes differ from the source manifest")
    missing = sorted(set(expected_layout) - seen)
    if missing:
        return _fail(f"runtime script binding is missing {missing}")
    return _pass(
        f"source bytes recorded for {len(files)} explicit files; "
        f"{len(seen)} staged runtime scripts match source and staged metadata "
        f"(git commit is context only, not provenance)"
    )


def gate_artifact_pins(lab: Evidence):
    manifest = lab.json("artifacts/artifact-manifest.json")
    if not isinstance(manifest, dict):
        return _not_run("artifact manifest missing")
    if manifest.get("build_performed") is not False:
        return _fail("artifact manifest does not state build_performed=false")
    if manifest.get("overrides"):
        return _fail("artifact manifest carries self-passed overrides; refused")
    if manifest.get("pins") != REVIEWED_PINS:
        return _fail("artifact manifest pins differ from the reviewed constants")
    actual = manifest.get("actual") or {}
    for name in ("guard", "core", "object", "config", "probe"):
        entry = actual.get(name)
        if not isinstance(entry, dict):
            return _fail(f"artifact manifest actual.{name} is missing")
        if entry.get("sha256") != REVIEWED_PINS[name]:
            return _fail(
                f"{name} actual {entry.get('sha256')!r} != reviewed pin"
            )
        if not isinstance(entry.get("bytes"), int) or entry["bytes"] <= 0:
            return _fail(f"{name} actual size is missing")
    approval = manifest.get("approval") or {}
    pair = approval.get("identity_pair_manifest")
    if pair is not None:
        if not isinstance(pair, dict):
            return _fail("identity-pair manifest annotation is malformed")
        if pair.get("sha256") != IDENTITY_PAIR_MANIFEST_SHA:
            return _fail("identity-pair manifest hash differs from the approved identity")
        if pair.get("values") != REVIEWED_PINS:
            return _fail("identity-pair manifest values differ from the reviewed pins")
        if pair.get("verified") is not True:
            return _fail("identity-pair manifest is present but not verified")

    # Every other reviewed ELF the case actually executed is audited too: the
    # three negative peers run a Core copy (61003 from the client stage, 61004
    # and root from the main stage).  Their /proc/<pid>/exe bytes, owner, group
    # and mode must match the same reviewed pin and stage table.
    for name, gid, exe_re in (
        ("probe-negative-61003", uid_config.WRONG_GID, EXEC_CLIENT_RE),
        ("probe-negative-61004", uid_config.SHARED_GID, EXEC_MAIN_RE),
        ("probe-negative-0", uid_config.SHARED_GID, EXEC_MAIN_RE),
    ):
        identity = lab.json(f"artifacts/proc/{name}-identity.json")
        if not isinstance(identity, dict):
            return _not_run(f"{name} executed-file identity evidence missing")
        if identity.get("alive") is not True:
            return _fail(
                f"{name} was not alive when its executed file was measured; "
                "the executed bytes are unproven"
            )
        problem = _executed_bytes_problem(
            identity, pin=REVIEWED_PINS["core"], uid=0, gid=gid,
            exe_re=exe_re,
        )
        if problem:
            return _fail(f"{name} executed bytes: {problem}")
    return _pass(
        "guard/core/object/config/probe match the reviewed TEST pins; Guard, "
        "Core and the three negative-peer Core copies all executed the pinned "
        "bytes from the reviewed /opt stage with the reviewed owner/group/mode; "
        "identity-pair manifest "
        + ("verified" if pair else "not supplied (annotation only)")
    )


def gate_lab_removed(lab: Evidence):
    state = lab.json("artifacts/lab-state.json")
    if not isinstance(state, dict):
        return _not_run("lab state missing")
    if state.get("removed") is not True:
        return _fail(f"lab not removed: {state}")
    if state.get("marker_removed") is not True:
        return _fail("lab marker was not removed")
    return _pass("owned lab root removed after evidence capture")


def gate_netns_released(lab: Evidence):
    state = lab.json("artifacts/lab-state.json")
    if not isinstance(state, dict):
        return _not_run("lab state missing")
    if state.get("netns_removed") is not True:
        return _fail(f"netns not released: {state}")
    return _pass("owned netns/veth released")


def gate_no_stale_mount(lab: Evidence):
    """Private-namespace mount evidence, recorded before the namespace exits."""
    compare = lab.json("artifacts/mounts/lab-compare.json")
    if not isinstance(compare, dict):
        return _not_run("private-namespace mount comparison missing")
    if compare.get("source") != "private-mount-namespace":
        return _not_run(
            f"mount comparison source {compare.get('source')!r} is not the driver's private namespace"
        )
    if compare.get("clean") is not True:
        return _fail("private-namespace mount comparison is not clean")
    if compare.get("lab_entries_before"):
        return _fail("lab path was already mounted before the case")
    if compare.get("lab_entries_after"):
        return _fail(f"stale lab mount entries: {compare['lab_entries_after'][:3]}")
    if compare.get("netns_entries_after"):
        return _fail(f"stale owned netns mounts: {compare['netns_entries_after'][:3]}")
    return _pass("no lab/netns mount remains in the driver's private namespace")


def gate_global_accounts(lab: Evidence):
    compare = lab.json("artifacts/host/compare.json")
    if not isinstance(compare, dict):
        return _not_run("host comparison missing")
    for item in ("passwd", "group"):
        value = compare.get(item)
        if value is True:
            continue
        if value is False:
            return _fail(f"/etc/{item} changed")
        return _not_run(f"/etc/{item} unavailable")
    return _pass("/etc/passwd and /etc/group unchanged")


def gate_production(lab: Evidence):
    compare = lab.json("artifacts/host/compare.json")
    if not isinstance(compare, dict):
        return _not_run("host comparison missing")
    for item in HOST_ITEMS:
        value = compare.get(item)
        if value is True:
            continue
        if value is False:
            return _fail(f"production {item} changed")
        return _not_run(f"production {item} unavailable")
    return _pass("production listeners/containers/routes/BPF/qdisc/mounts unchanged")


def gate_host_unchanged(lab: Evidence):
    """Two-phase external-host attestation, not a single self-comparison.

    The startup attestation binds the host-before digests *before* the lab
    exists; the post-cleanup attestation binds the same before digests and the
    after digests *after* teardown.  Both must exist, both hashes must match the
    real files, and the post-cleanup timestamp must not precede startup.
    """
    startup = lab.json("artifacts/startup-attestation.json")
    post = lab.json("artifacts/host/attestation.json")
    if not isinstance(startup, dict) or not isinstance(post, dict):
        return _not_run("startup or post-cleanup host attestation missing")
    before_path = lab.path("artifacts/host/before/digests.txt")
    after_path = lab.path("artifacts/host/after/digests.txt")
    before_hash = _sha256(before_path)
    after_hash = _sha256(after_path)
    if not before_hash or not after_hash:
        return _not_run("host before/after digest manifest missing")
    for side in ("before", "after"):
        try:
            if not lab.path(f"artifacts/host/{side}/facts.txt").stat().st_size:
                return _not_run(f"host {side} capture has an empty facts.txt")
        except OSError:
            return _not_run(f"host {side} capture is missing facts.txt")
    if startup.get("phase") != "startup":
        return _fail("startup attestation phase is not startup")
    if post.get("phase") != "post-cleanup":
        return _fail("host attestation phase is not post-cleanup")
    # Semantic completeness, not "every file non-empty": the capture verifier
    # proves all 14 files exist with verified digests, including the ones a
    # clean host legitimately records as zero bytes.
    if startup.get("host_before_capture_complete") is not True:
        return _fail("startup attestation has no verified host-before capture")
    if not _is_digest(startup.get("host_before_capture_sha256")):
        return _fail("startup attestation does not bind the capture verification")
    if startup.get("host_before_manifest_entries") != 14:
        return _fail("startup capture does not cover the 14 host observations")
    if post.get("before_capture_complete") is not True:
        return _fail("post-cleanup attestation has no verified before capture")
    if post.get("after_capture_complete") is not True:
        return _fail("post-cleanup attestation has no verified after capture")
    if not _is_digest(post.get("before_capture_sha256")) or not _is_digest(
        post.get("after_capture_sha256")
    ):
        return _fail("post-cleanup attestation does not bind both capture verifications")
    if post.get("before_manifest_entries") != 14 or post.get("after_manifest_entries") != 14:
        return _fail("post-cleanup captures do not cover the 14 host observations")
    if not _is_digest(post.get("host_snapshot_script_sha256")):
        return _fail("post-cleanup attestation does not bind the host snapshot script")
    if post.get("measurement_namespace") != "host-init-namespace":
        return _not_run("host measurements are not from the host init namespace")
    if post.get("mounts_from_host_namespace") is not True:
        return _not_run("host mount table was not read from the host namespace")
    if startup.get("host_before_digests_sha256") != before_hash:
        return _fail("startup attestation does not bind the host-before digests")
    if post.get("before_digests_sha256") != before_hash:
        return _fail("post-cleanup attestation before hash does not match the real file")
    if post.get("after_digests_sha256") != after_hash:
        return _fail("post-cleanup attestation after hash does not match the real file")
    startup_at = str(startup.get("at") or "")
    post_at = str(post.get("at") or "")
    if not startup_at or not post_at:
        return _fail("attestation timestamps are missing")
    if post_at < startup_at:
        return _fail("post-cleanup attestation predates startup")
    before_collected = str(post.get("before_collected") or "")
    after_collected = str(post.get("after_collected") or "")
    if before_collected and after_collected and after_collected < before_collected:
        return _fail("the after capture predates the before capture")
    state = lab.json("artifacts/lab-state.json")
    if not isinstance(state, dict) or state.get("host_after_after_teardown") is not True:
        return _fail("host-after capture is not recorded after teardown")
    return _pass(
        f"startup {startup_at} -> post-cleanup {post_at}; before/after digests and "
        f"facts bound"
    )


def gate_cleanup(lab: Evidence):
    state = lab.json("artifacts/lab-state.json")
    if not isinstance(state, dict):
        return _not_run("lab state missing")
    if state.get("live_refs") not in (0, "0"):
        return _fail(f"live references remain: {state.get('live_refs')}")
    if state.get("removed") is not True:
        return _fail("lab root remains")
    if state.get("netns_removed") is not True:
        return _fail("netns remains")
    if state.get("probe_61003_removed") is not True:
        return _fail("the 61003 probe root remains")
    if state.get("exec_stage_removed") is not True:
        return _fail("the owned /opt exec stage remains")
    if state.get("exec_client_removed") is not True:
        return _fail("the owned /opt 61003 client exec root remains")
    residue = lab.json("artifacts/exec/opt-residue.json")
    if not isinstance(residue, dict):
        return _not_run("the /opt residue evidence is missing")
    if residue.get("clean") is not True:
        return _fail(f"owned /opt exec roots remain: {residue.get('entries')!r}")
    return _pass(
        "owned processes/dirs/netns/probe roots and /opt exec stages released; "
        "no BPF pins"
    )


def gate_evidence_bindings(lab: Evidence):
    bindings = lab.json("artifacts/run-bindings.json")
    if not isinstance(bindings, dict):
        return _not_run("run-bindings.json missing")
    status_path = lab.path("status.tsv")
    if not status_path.is_file():
        return _not_run("status.tsv missing")
    if bindings.get("status_sha256") != _sha256(status_path):
        return _fail("bindings do not hash this status.tsv")
    if bindings.get("build_performed") is not False:
        return _fail("build_performed must be false")
    if bindings.get("pins") != REVIEWED_PINS:
        return _fail("bindings pins differ from the reviewed pins")
    return _pass("bindings re-hash status.tsv and carry the reviewed pins")


def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _evaluate(lab: Evidence, transport: str) -> dict[str, tuple[str, str]]:
    gates: dict[str, tuple[str, str]] = {}
    gates["uid_case_transport_tcp" if transport == "tcp" else "uid_case_transport_udp"] = (
        gate_case_transport(lab, transport)
    )
    gates["uid_lab_root_traversable"] = gate_lab_root(lab)
    gates["uid_lab_ids_available"] = gate_lab_ids_available(lab)
    gates["uid_run_dir_0750"] = gate_run_dir(lab)
    gates["uid_socket_mode_0660"] = gate_socket_mode(lab)
    gates["uid_socket_owner_group"] = gate_socket_owner(lab)
    gates["uid_config_allowed_core"] = gate_config(lab, transport)
    gates["uid_guard_process"] = gate_guard_process(lab)
    gates["uid_guard_identity"] = gate_guard_identity(lab)
    gates["uid_guard_caps_least"] = gate_guard_caps_least(lab)
    gates["uid_guard_caps_exact"] = gate_guard_caps_exact(lab)
    gates["uid_core_process"] = gate_core_process(lab)
    gates["uid_core_identity"] = gate_core_identity(lab)
    gates["uid_core_no_kernel_caps"] = gate_core_no_kernel_caps(lab)
    gates["uid_core_caps_exact_zero"] = gate_core_caps_exact(lab)
    gates["uid_core_group_traversal"] = gate_core_traversal(lab)
    gates["uid_core_connect_allowed"] = gate_core_connect(lab)
    gates["uid_capture_works"] = gate_capture_works(lab)
    gates["uid_capture_source_identity"] = gate_source_identity(lab)
    gates["uid_traffic_rows_scoped"] = gate_traffic_scoped(lab, transport)
    gates["uid_actor_from_jwt"] = gate_actor(lab)
    gates["uid_api_requires_jwt"] = gate_api_requires_jwt(lab)
    gates["uid_core_key_0600"] = gate_core_key(lab)
    gates["uid_core_db_0600"] = gate_core_db(lab)
    gates["uid_guard_state_0700"] = gate_guard_state(lab)
    gates["uid_guard_spool_0700"] = gate_guard_spool(lab)
    gates["uid_guard_cannot_read_core_secrets"] = gate_guard_cannot_read_core(lab)
    gates["uid_core_cannot_read_guard_state"] = gate_core_cannot_read_guard(lab)
    gates["uid_child_cannot_read_core_db"] = gate_child_cannot_read_core(lab)
    gates["uid_child_cannot_read_guard_state"] = gate_child_cannot_read_guard(lab)
    gates["uid_child_no_bpf_caps"] = gate_child_caps(lab)
    gates["uid_no_bpf_pins"] = gate_no_bpf_pins(lab)
    gates["uid_wrong_uid_refused"] = gate_wrong_uid(lab)
    gates["uid_wrong_group_uid_refused"] = gate_wrong_group(lab)
    gates["uid_root_not_authorized"] = gate_root(lab)
    gates["uid_negative_no_telemetry"] = gate_negative_no_telemetry(lab)
    gates["uid_negative_no_ack"] = gate_negative_no_ack(lab)
    gates["uid_negative_no_effect"] = gate_negative_no_effect(lab)
    gates["uid_positive_continues_after_negative"] = gate_positive_continues(lab)
    gates["uid_no_world_access"] = gate_no_world_access(lab)
    gates["uid_password_not_in_argv_env_logs"] = gate_password_scan(lab)
    gates["uid_jwt_not_in_logs"] = gate_jwt_scan(lab)
    gates["uid_no_db_copy_world_readable"] = gate_no_db_copy(lab)
    gates["uid_startup_attestation"] = gate_startup_attestation(lab)
    gates["uid_source_manifest"] = gate_source_manifest(lab)
    gates["uid_artifact_pins"] = gate_artifact_pins(lab)

    gates["uid_lab_removed"] = gate_lab_removed(lab)
    gates["uid_netns_released"] = gate_netns_released(lab)
    gates["uid_no_stale_lab_mount"] = gate_no_stale_mount(lab)
    gates["uid_global_accounts_unchanged"] = gate_global_accounts(lab)
    gates["uid_production_unchanged"] = gate_production(lab)
    gates["uid_host_unchanged"] = gate_host_unchanged(lab)
    gates["uid_cleanup"] = gate_cleanup(lab)
    # Diagnostic annotation, never a required gate.
    gates["uid_git_provenance"] = gate_git_provenance(lab)
    return gates


def _is_diagnostic(name: str) -> bool:
    return name in DIAGNOSTIC_GATES or name == "uid_git_provenance"


def _write_status(path: Path, gates: dict[str, tuple[str, str]]) -> None:
    case_names = {
        "uid_case_transport_tcp", "uid_case_transport_udp",
        "uid_lab_ids_available",
        "uid_lab_root_traversable", "uid_run_dir_0750", "uid_socket_mode_0660",
        "uid_socket_owner_group", "uid_config_allowed_core", "uid_guard_process",
        "uid_guard_identity", "uid_guard_caps_least", "uid_guard_caps_exact",
        "uid_core_process", "uid_core_identity", "uid_core_no_kernel_caps", "uid_core_caps_exact_zero",
        "uid_core_group_traversal", "uid_core_connect_allowed", "uid_capture_works",
        "uid_capture_source_identity", "uid_traffic_rows_scoped", "uid_actor_from_jwt",
        "uid_api_requires_jwt", "uid_core_key_0600", "uid_core_db_0600",
        "uid_guard_state_0700", "uid_guard_spool_0700",
        "uid_guard_cannot_read_core_secrets", "uid_core_cannot_read_guard_state",
        "uid_child_cannot_read_core_db", "uid_child_cannot_read_guard_state",
        "uid_child_no_bpf_caps", "uid_no_bpf_pins", "uid_wrong_uid_refused",
        "uid_wrong_group_uid_refused", "uid_root_not_authorized",
        "uid_negative_no_telemetry", "uid_negative_no_ack", "uid_negative_no_effect",
        "uid_positive_continues_after_negative", "uid_no_world_access",
        "uid_password_not_in_argv_env_logs", "uid_jwt_not_in_logs",
        "uid_no_db_copy_world_readable", "uid_startup_attestation",
        "uid_source_manifest", "uid_artifact_pins",
    }
    with path.open("w", encoding="utf-8") as handle:
        handle.write("phase\tgate\tresult\treason\n")
        for gate, (result, reason) in gates.items():
            if _is_diagnostic(gate):
                continue
            phase = "distinct-uid" if gate in case_names else "postflight"
            handle.write(f"{phase}\t{gate}\t{result}\t{reason}\n")


def _write_gates(path: Path, gates: dict[str, tuple[str, str]]) -> None:
    data = {
        "gates": {
            gate: {"result": result, "reason": reason}
            for gate, (result, reason) in gates.items()
            if not _is_diagnostic(gate)
        },
        "diagnostics": {
            gate: {"result": result, "reason": reason}
            for gate, (result, reason) in DIAGNOSTIC_GATES.items()
        },
    }
    if "uid_git_provenance" in gates:
        result, reason = gates["uid_git_provenance"]
        data["diagnostics"]["uid_git_provenance"] = {
            "result": result, "reason": reason,
        }
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _exit_code(gates: dict[str, tuple[str, str]]) -> int:
    required = [
        (result, reason)
        for gate, (result, reason) in gates.items()
        if not _is_diagnostic(gate)
    ]
    if any(result == "FAIL" for result, _ in required):
        return 1
    if any(result == "NOT RUN" for result, _ in required):
        return 3
    return 0


def read_status(path: Path) -> tuple[list[dict], bool]:
    rows: list[dict] = []
    readable = True
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return [], False
    for line in text.splitlines():
        if not line.strip() or line.startswith("phase\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            readable = False
            continue
        rows.append({
            "phase": parts[0],
            "gate": parts[1],
            "result": parts[2],
            "reason": parts[3] if len(parts) > 3 else "",
        })
    return rows, readable


def evaluate_status(rows: list[dict], transport: str) -> tuple[dict[str, tuple[str, str]], int]:
    expected: list[tuple[str, tuple[str, ...]]] = []
    for phase in ("distinct-uid", "postflight"):
        for alternatives in REQUIRED_GATES[phase]:
            expected.append((phase, alternatives))
    by_key: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        by_key.setdefault((row["phase"], row["gate"]), []).append(row)

    gates: dict[str, tuple[str, str]] = {}
    exit_code = 0
    expected_keys: set[tuple[str, str]] = set()
    for phase, alternatives in expected:
        present = [
            (name, by_key[(phase, name)])
            for name in alternatives
            if (phase, name) in by_key
        ]
        if not present:
            gates[alternatives[0]] = ("NOT RUN", "required gate missing")
            exit_code = max(exit_code, 3)
            continue
        if len(present) > 1:
            gates[alternatives[0]] = ("FAIL", "duplicate mutually exclusive transport rows")
            exit_code = 1
            continue
        name, matches = present[0]
        expected_keys.add((phase, name))
        if len(matches) > 1:
            gates[name] = ("FAIL", "duplicate gate row")
            exit_code = 1
            continue
        row = matches[0]
        if len(alternatives) == 2:
            wanted = f"uid_case_transport_{transport}"
            if name != wanted:
                gates[name] = ("FAIL", f"transport gate {name} does not match {transport}")
                exit_code = 1
                continue
        gates[name] = (row["result"], row["reason"])
        if row["result"] == "FAIL":
            exit_code = max(exit_code, 1)
        elif row["result"] in ("NOT RUN", "SKIP"):
            exit_code = max(exit_code, 3)
        elif row["result"] != "PASS":
            gates[name] = ("FAIL", f"unknown result {row['result']!r}")
            exit_code = 1

    for (phase, gate), matches in by_key.items():
        if (phase, gate) not in expected_keys:
            gates[f"stray:{phase}:{gate}"] = ("FAIL", "stray or duplicate gate row")
            exit_code = 1
    return gates, exit_code


def _is_digest(value) -> bool:
    return isinstance(value, str) and bool(_SHA_RE.match(value))


def _validate_bindings(paths: list[str], status_paths: list[str]) -> tuple[bool, bool, list[str]]:
    problems: list[str] = []
    if not paths:
        return False, False, problems
    status_hashes = {str(Path(status)): _sha256(Path(status)) for status in status_paths}
    transport_by_hash: dict[str, str] = {}
    for status in status_paths:
        rows, _readable = read_status(Path(status))
        transport = None
        for row in rows:
            if row["gate"] == "uid_case_transport_tcp":
                transport = "tcp"
            elif row["gate"] == "uid_case_transport_udp":
                transport = "udp"
        if transport:
            transport_by_hash[_sha256(Path(status))] = transport
    seen_transports: set[str] = set()
    matched = True
    for raw in paths:
        path = Path(raw)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            problems.append(f"unreadable bindings: {raw}")
            matched = False
            continue
        if not isinstance(data, dict):
            problems.append(f"bindings not an object: {raw}")
            matched = False
            continue
        transport = data.get("transport")
        if transport not in ("tcp", "udp"):
            problems.append(f"bindings transport invalid: {raw}")
            matched = False
            continue
        if transport in seen_transports:
            problems.append(f"duplicate bindings transport: {transport}")
            matched = False
        seen_transports.add(transport)
        if data.get("case") != "distinct-uid":
            problems.append(f"bindings case invalid: {raw}")
            matched = False
        if data.get("pins") != REVIEWED_PINS:
            problems.append(f"bindings pins differ from reviewed pins: {raw}")
            matched = False
        actual = data.get("actual") or {}
        for name in ("guard", "core"):
            if actual.get(name) != REVIEWED_PINS[name]:
                problems.append(f"bindings actual {name} differs: {raw}")
                matched = False
        if data.get("build_performed") is not False:
            problems.append(f"bindings build_performed is not false: {raw}")
            matched = False
        # git HEAD is optional context.  If present it must be a real commit,
        # but it is never the provenance of the bound bytes.
        git_head = data.get("git_head")
        if git_head not in (None, "") and not _GIT_RE.match(str(git_head)):
            problems.append(f"bindings git_head is present but invalid: {raw}")
            matched = False
        lab_root = str(data.get("lab_root", ""))
        if not lab_root.startswith(LAB_ROOT_PREFIX):
            problems.append(f"bindings lab_root is not the /run lab: {raw}")
            matched = False
        evidence_root = str(data.get("evidence_root", ""))
        if not evidence_root.startswith(EVIDENCE_ROOT_PREFIX):
            problems.append(f"bindings evidence_root is not the private evidence root: {raw}")
            matched = False
        for key in ("source_manifest_sha256", "artifact_manifest_sha256",
                    "host_before_sha256", "host_after_sha256"):
            if not _is_digest(data.get(key)):
                problems.append(f"bindings {key} invalid: {raw}")
                matched = False
        artifacts = data.get("artifacts")
        if not isinstance(artifacts, dict) or not artifacts:
            problems.append(f"bindings carry no artifact hashes: {raw}")
            matched = False
            artifacts = {}
        status_sha = data.get("status_sha256")
        if status_sha not in status_hashes.values():
            problems.append(f"bindings status hash does not match any status.tsv: {raw}")
            matched = False
        elif transport_by_hash.get(status_sha) != transport:
            problems.append(
                f"bindings transport {transport!r} does not match the status transport "
                f"{transport_by_hash.get(status_sha)!r}: {raw}"
            )
            matched = False
        for name, digest in (data.get("artifacts") or {}).items():
            artifact = Path(evidence_root) / "artifacts" / name
            if not _is_digest(digest) or _sha256(artifact) != digest:
                problems.append(f"bindings artifact hash mismatch: {name}")
                matched = False
    return True, matched and not problems, problems


def _bindings_for_status(paths: list[str], status: str) -> str | None:
    target = _sha256(Path(status))
    for raw in paths:
        try:
            data = json.loads(Path(raw).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("status_sha256") == target:
            return str(data.get("transport"))
    return None


def write_bindings(lab: Evidence, transport: str, status_path: Path, out: Path,
                   *, git_head: str | None, actual: dict[str, str]) -> None:
    artifacts: dict[str, str] = {}
    artifacts_dir = lab.path("artifacts")
    if artifacts_dir.is_dir():
        for child in sorted(artifacts_dir.rglob("*")):
            if child.is_file() and child.name != "run-bindings.json":
                artifacts[str(child.relative_to(artifacts_dir))] = _sha256(child)
    case = lab.json("artifacts/case.json")
    lab_root = case.get("lab_root") if isinstance(case, dict) else ""
    data = {
        "case": "distinct-uid",
        "transport": transport,
        "pins": REVIEWED_PINS,
        "actual": {"guard": actual.get("guard"), "core": actual.get("core")},
        "build_performed": False,
        # Context only; the bound bytes are the artifact and source hashes.
        "git_head": git_head or None,
        "lab_root": lab_root or "",
        "evidence_root": str(lab.root),
        "status_sha256": _sha256(status_path),
        "source_manifest_sha256": _sha256(lab.path("artifacts/source-manifest.json")),
        "artifact_manifest_sha256": _sha256(lab.path("artifacts/artifact-manifest.json")),
        "host_before_sha256": _sha256(lab.path("artifacts/host/before/digests.txt")),
        "host_after_sha256": _sha256(lab.path("artifacts/host/after/digests.txt")),
        "artifacts": artifacts,
    }
    out.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    gates = sub.add_parser("gates")
    gates.add_argument("--lab", required=True)
    gates.add_argument("--transport", choices=uid_config.TRANSPORTS, required=True)
    gates.add_argument("--status", default="")
    gates.add_argument("--gates-json", default="")

    bindings = sub.add_parser("bindings")
    bindings.add_argument("--lab", required=True)
    bindings.add_argument("--transport", choices=uid_config.TRANSPORTS, required=True)
    bindings.add_argument("--status", required=True)
    bindings.add_argument("--out", required=True)
    bindings.add_argument("--git-head", default="")
    bindings.add_argument("--guard-sha", required=True)
    bindings.add_argument("--core-sha", required=True)

    acceptance = sub.add_parser("acceptance")
    acceptance.add_argument("--transport", choices=uid_config.TRANSPORTS, default="")
    acceptance.add_argument("--require-both", action="store_true")
    acceptance.add_argument("--require-bindings", action="store_true")
    acceptance.add_argument("--bindings", action="append", default=[])
    acceptance.add_argument("status", nargs="+")

    args = parser.parse_args(argv)
    if args.command == "gates":
        lab = Evidence(args.lab)
        results = _evaluate(lab, args.transport)
        status_path = Path(args.status) if args.status else lab.path("status.tsv")
        gates_path = Path(args.gates_json) if args.gates_json else lab.path("artifacts/gates.json")
        _write_status(status_path, results)
        _write_gates(gates_path, results)
        code = _exit_code(results)
        for gate, (result, reason) in results.items():
            print(f"{result:<8} {gate} ({reason})")
        return code

    if args.command == "bindings":
        lab = Evidence(args.lab)
        write_bindings(
            lab, args.transport, Path(args.status), Path(args.out),
            git_head=args.git_head,
            actual={"guard": args.guard_sha, "core": args.core_sha},
        )
        return 0

    if args.command == "acceptance":
        if not args.status:
            return 3
        status_paths = [str(Path(item)) for item in args.status]
        results: dict[str, tuple[dict[str, tuple[str, str]], int]] = {}
        for status in status_paths:
            rows, readable = read_status(Path(status))
            if not readable:
                print(f"NOT RUN unreadable status: {status}")
                return 3
            transport = None
            for row in rows:
                if row["gate"] == "uid_case_transport_tcp":
                    transport = "tcp"
                elif row["gate"] == "uid_case_transport_udp":
                    transport = "udp"
            if transport is None:
                print(f"NOT RUN no transport gate: {status}")
                return 3
            if args.transport and transport != args.transport:
                print(f"FAIL transport {transport} != requested {args.transport}")
                return 1
            gates, code = evaluate_status(rows, transport)
            results[transport] = (gates, code)
            if code == 1:
                print(f"FAIL {status}")
                return 1
            if code == 3:
                print(f"NOT RUN {status}")
                return 3
        if args.require_both and set(results) != {"tcp", "udp"}:
            print(f"NOT RUN both transports required, got {sorted(results)}")
            return 3
        if args.require_bindings:
            present, matched, problems = _validate_bindings(args.bindings, status_paths)
            if not present:
                print("NOT RUN bindings required")
                return 3
            if not matched:
                for problem in problems:
                    print(f"FAIL {problem}")
                return 1
            if len(args.bindings) != len(status_paths):
                print("NOT RUN one bindings file per status.tsv is required")
                return 3
        print("PASS distinct-uid acceptance")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
