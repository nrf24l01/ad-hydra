#!/usr/bin/env python3
"""Pure and producer-level tests for the distinct-UID Guard harness.

No socket, netns, mount, BPF, listener, Hydra process or VM is used.  The only
subprocesses are the harness's own Python/`setpriv` argument builders and a
temporary SQLite database.  Run:

  python3 tests/operator/guard-identity/test_uid.py
"""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import uid_config as uc  # noqa: E402
import uid_exec as ue  # noqa: E402
import uid_probe as up  # noqa: E402
import verify_uid as vu  # noqa: E402

try:  # new narrow connect probe; absent before the fix (RED)
    import uid_connect as ux  # noqa: E402
except ImportError:  # pragma: no cover - exercised by the pre-fix RED run
    ux = None

FAILS = 0
CHECKS = 0


def ok(_label: str) -> None:
    global CHECKS
    CHECKS += 1


def bad(label: str, detail: str = "") -> None:
    global FAILS, CHECKS
    CHECKS += 1
    FAILS += 1
    print(f"FAIL {label}{(': ' + detail) if detail else ''}")


def expect(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        ok(label)
    else:
        bad(label, detail)


def expect_eq(actual, want, label: str) -> None:
    expect(actual == want, label, f"got {actual!r}, want {want!r}")


OBJECT_SHA = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
LAB = "/run/hydra-guard-uid-aaaaaaaa"
TOKEN = "aaaaaaaa"
VETH = "vhidaaaaaaaas"
SUBNET = "10.213.76"
# DECISIONS047: Guard attaches with CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON.
GUARD_MASK = (1 << 39) | (1 << 12) | (1 << 38)
ZERO_MASK = 0


def proc_status(uid: int, gid: int, groups: list[int], mask: int) -> str:
    hex_mask = f"{mask:016x}"
    return (
        "Name:\thydra\n"
        f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
        f"Groups:\t{' '.join(str(g) for g in groups)}\n"
        f"CapInh:\t{hex_mask}\n"
        f"CapPrm:\t{hex_mask}\n"
        f"CapEff:\t{hex_mask}\n"
        f"CapBnd:\t{hex_mask}\n"
        f"CapAmb:\t{hex_mask}\n"
    )


def stat_entry(path: str, uid: int, gid: int, mode: int, kind: str) -> dict:
    return {
        "path": path, "exists": True, "uid": uid, "gid": gid,
        "mode": mode, "mode_octal": oct(mode), "type": kind,
        "symlink": False, "inode": 1, "dev": 1, "size": 0,
    }


def guard_view(durable_sequence: int = 5) -> dict:
    return {
        "connected": True,
        "installed": True,
        "instance_id": "guard-instance",
        "epoch_id": "guard-epoch",
        "desired_revision": 1,
        "applied_revision": 1,
        "supported_inspection_modes": ["observe"],
        "kernel_available": True,
        "active_flows": 2,
        "rejected_flows": 0,
        "dropped_telemetry_events": 0,
        "mirror_enabled": False,
        "capture": {
            "durable": True,
            "spool_epoch_id": "guard-epoch",
            "durable_sequence": durable_sequence,
            "acked_floor": durable_sequence,
            "degraded": False,
            "halted": False,
            "spool_path_hash": "85f010ab",
            # control.rs:57-70 reports spool.status().bytes; the bounded
            # durability confirmation requires it to be non-zero.
            "spool_bytes": durable_sequence * 64,
            "loss": {},
            "dropped_events": 0,
        },
    }


def api_positive(durable_sequence: int = 5) -> dict:
    return {
        "ok": True,
        "actor": {"id": "user-1", "kind": "user"},
        "steps": {"me": 200, "users": 200, "guard": 200, "audit": 200,
                  "unauth_users": 401},
        "unauth_status": 401,
        "guard": guard_view(durable_sequence),
        "users_count": 1,
        "audit": [],
        "token_scan": {
            "token_sha256": "a" * 64,
            "file_hits": [],
            "proc_argv": False,
            "proc_env": False,
            "found": False,
        },
    }


def db_positive(transport: str = "tcp", flows: int = 3, messages: int = 4,
                sequence: int = 5) -> dict:
    service = uc.SERVICE_IDS[transport]
    return {
        "database": "/run/lab/core/core.sqlite3",
        "service_id": service,
        "ok": True,
        "capture_source": [
            {"epoch": "guard-epoch", "backend_kind": "guard",
             "instance_id": "guard-instance", "first_seen_ms": 1,
             "last_seen_ms": 2}
        ],
        "capture_ack": [
            {"spool_epoch_id": "guard-epoch",
             "last_committed_sequence": sequence, "updated_ms": 3}
        ],
        "traffic_services": [service],
        "traffic_counts": {"flows": flows, "messages": messages},
        "audit_users_list": {
            "actor_kind": "user", "actor_id": "user-1", "action": "users.list",
            "target": "users", "success": True,
        },
        "backend_guard": {"kind": "guard", "desired_revision": 1,
                          "applied_revision": 1, "connected": True,
                          "last_error": None},
        "guard_source_rows": 1,
        "traffic_rows": flows,
    }


def db_negative(error: str) -> dict:
    return {
        "database": "/run/lab/probe/core.sqlite3",
        "service_id": "guard-tcp",
        "ok": True,
        "capture_source": [],
        "capture_ack": [],
        "traffic_services": [],
        "traffic_counts": {},
        "audit_users_list": None,
        "backend_guard": {"kind": "guard", "desired_revision": 1,
                          "applied_revision": 0, "connected": False,
                          "last_error": error},
        "guard_source_rows": 0,
        "traffic_rows": 0,
    }


def build_lab(root: Path, transport: str = "tcp") -> Path:
    lab = root / "lab"
    (lab / "artifacts" / "proc").mkdir(parents=True)
    (lab / "artifacts" / "stat").mkdir(parents=True)
    (lab / "artifacts" / "api").mkdir(parents=True)
    (lab / "artifacts" / "db").mkdir(parents=True)
    (lab / "artifacts" / "access").mkdir(parents=True)
    (lab / "artifacts" / "secrets").mkdir(parents=True)
    (lab / "artifacts" / "host" / "before").mkdir(parents=True)
    (lab / "artifacts" / "host" / "after").mkdir(parents=True)
    (lab / "guard").mkdir()
    (lab / "core").mkdir()

    service = uc.SERVICE_IDS[transport]
    (lab / "artifacts" / "case.json").write_text(json.dumps({
        "case": "distinct-uid", "transport": transport, "service_id": service,
        "lab_root": LAB, "token": TOKEN,
    }))
    (lab / "guard" / "guard.toml").write_text(
        uc.render_guard_toml(transport, lab_root=LAB, token=TOKEN,
                             object_sha=OBJECT_SHA, veth=VETH, subnet=SUBNET)
    )
    (lab / "core" / "snapshot.json").write_text(
        uc.render_core_snapshot(transport, veth=VETH, subnet=SUBNET)
    )

    (lab / "artifacts" / "proc" / "guard-status.txt").write_text(
        proc_status(uc.GUARD_UID, uc.GUARD_GID, [], GUARD_MASK)
    )
    (lab / "artifacts" / "proc" / "core-status.txt").write_text(
        proc_status(uc.CORE_UID, uc.CORE_GID, [uc.SHARED_GID], ZERO_MASK)
    )
    (lab / "artifacts" / "proc" / "untrusted-status.txt").write_text(
        proc_status(uc.UNTRUSTED_UID, uc.UNTRUSTED_GID, [], ZERO_MASK)
    )
    (lab / "artifacts" / "proc" / "guard-identity.json").write_text(json.dumps({
        "pid": 100, "start": "1000",
        "exe": "/opt/hydra-guard-uid-bin-aaaaaaaa/hydra-guard",
        "exe_sha256": vu.REVIEWED_PINS["guard"], "exe_uid": 0,
        "exe_gid": uc.SHARED_GID, "exe_mode": "750",
        "netns": "net:[4026532001]", "alive": True,
    }))
    (lab / "artifacts" / "proc" / "core-identity.json").write_text(json.dumps({
        "pid": 101, "start": "1001",
        "exe": "/opt/hydra-guard-uid-bin-aaaaaaaa/hydra-core",
        "exe_sha256": vu.REVIEWED_PINS["core"], "exe_uid": 0,
        "exe_gid": uc.SHARED_GID, "exe_mode": "750",
        "netns": "net:[4026531840]", "alive": True,
    }))
    (lab / "artifacts" / "proc" / "fixture-identity.json").write_text(json.dumps({
        "pid": 102, "start": "1002", "exe": "/usr/bin/python3",
        "netns": "net:[4026532001]", "alive": True,
    }))
    for name, gid, exe in (
        ("probe-negative-61003", uc.WRONG_GID,
         "/opt/hydra-guard-uid-client-61003-aaaaaaaa/hydra-core"),
        ("probe-negative-61004", uc.SHARED_GID,
         "/opt/hydra-guard-uid-bin-aaaaaaaa/hydra-core"),
        ("probe-negative-0", uc.SHARED_GID,
         "/opt/hydra-guard-uid-bin-aaaaaaaa/hydra-core"),
    ):
        (lab / "artifacts" / "proc" / f"{name}-identity.json").write_text(json.dumps({
            "pid": 200, "start": "2000", "exe": exe,
            "exe_sha256": vu.REVIEWED_PINS["core"], "exe_uid": 0,
            "exe_gid": gid, "exe_mode": "750",
            "netns": "net:[4026532001]", "alive": True,
        }))

    stats = {
        "lab-root": stat_entry(LAB, 0, uc.SHARED_GID, 0o750, "dir"),
        "run": stat_entry(f"{LAB}/run", uc.GUARD_UID, uc.SHARED_GID, 0o750, "dir"),
        "socket": stat_entry(f"{LAB}/run/guard.sock", uc.GUARD_UID,
                             uc.SHARED_GID, 0o660, "socket"),
        "guard-dir": stat_entry(f"{LAB}/guard", uc.GUARD_UID, uc.GUARD_GID,
                                0o700, "dir"),
        "guard-spool": stat_entry(f"{LAB}/guard/spool", uc.GUARD_UID,
                                  uc.GUARD_GID, 0o700, "dir"),
        "guard-state-file": stat_entry(f"{LAB}/guard/last-good.json",
                                       uc.GUARD_UID, uc.GUARD_GID, 0o600, "file"),
        "core-dir": stat_entry(f"{LAB}/core", uc.CORE_UID, uc.CORE_GID,
                               0o700, "dir"),
        "core-key": stat_entry(f"{LAB}/core/jwt.pem", uc.CORE_UID, uc.CORE_GID,
                               0o600, "file"),
        "core-db": stat_entry(f"{LAB}/core/core.sqlite3", uc.CORE_UID,
                              uc.CORE_GID, 0o600, "file"),
        "logs-dir": stat_entry(f"{LAB}/logs", 0, 0, 0o700, "dir"),
        "fixture-dir": stat_entry(f"{LAB}/fixture", uc.FIXTURE_UID,
                                  uc.FIXTURE_GID, 0o700, "dir"),
        "probe-61003-root": stat_entry("/run/hydra-guard-uid-p61003-aaaaaaaa",
                                       uc.WRONG_UID, uc.WRONG_GID, 0o700, "dir"),
        "exec-stage": stat_entry("/opt/hydra-guard-uid-bin-aaaaaaaa", 0,
                                 uc.SHARED_GID, 0o750, "dir"),
        "exec-client": stat_entry("/opt/hydra-guard-uid-client-61003-aaaaaaaa",
                                  0, uc.WRONG_GID, 0o750, "dir"),
    }
    for name, value in stats.items():
        (lab / "artifacts" / "stat" / f"{name}.json").write_text(json.dumps(value))
    (lab / "artifacts" / "stat" / "world-access.txt").write_text("")
    (lab / "artifacts" / "stat" / "world-access.rc").write_text("0\n")

    (lab / "artifacts" / "identity").mkdir()
    (lab / "artifacts" / "identity" / "collision.json").write_text(json.dumps({
        "source": "getent+passwd+group+proc",
        "ok": True,
        "colliding_uids": [],
        "colliding_gids": [],
        "process_uids": [],
        "process_gids": [],
        "uids_checked": list(range(uc.GUARD_UID, uc.FIXTURE_UID + 1)),
        "gids_checked": list(range(uc.SHARED_GID, uc.FIXTURE_GID + 1)),
    }))

    (lab / "artifacts" / "api" / "positive-after.json").write_text(
        json.dumps(api_positive(5))
    )
    # The bounded durability confirmation series the driver writes.  A healthy
    # case is durable at the first sample; the transient path is covered by
    # `test_capture_works_bounded_confirmation`.
    (lab / "artifacts" / "api" / "positive-durable-series.json").write_text(
        json.dumps({
            "ok": True,
            "bound_ms": vu.CAPTURE_DURABLE_BOUND_MS,
            "attempts": 1,
            "elapsed_ms": 0,
            "samples": [{"at_ms": 1, "elapsed_ms": 0, "ok": True,
                         "guard": guard_view(5)}],
        })
    )
    (lab / "artifacts" / "api" / "positive-continues.json").write_text(
        json.dumps(api_positive(7))
    )
    # Producer-shaped negative rows: the exact shapes reconcile.rs persists.
    # 61003 cannot open the socket -> connect error with EACCES.
    # 61004/root open the 0660 socket, then the Guard drops -> status failure.
    for tag, error in (
        ("negative-61003",
         "guard backend is not connected: connect to Guard UDS: Permission denied (os error 13)"),
        ("negative-61004",
         "guard status failed: transport error: connection closed"),
        ("negative-0",
         "guard status failed: transport error: connection closed"),
    ):
        (lab / "artifacts" / "api" / f"{tag}-before.json").write_text(
            json.dumps(api_positive(5))
        )
        (lab / "artifacts" / "api" / f"{tag}-guard.json").write_text(
            json.dumps(api_positive(5))
        )
        (lab / "artifacts" / "db" / f"{tag}.json").write_text(
            json.dumps(db_negative(error))
        )

    # OS-level connect evidence for the negative peers (no bytes are sent).
    (lab / "artifacts" / "connect").mkdir()
    for tag, category, uid, gid, groups in (
        ("negative-61003", "eacces", uc.WRONG_UID, uc.WRONG_GID, []),
        ("negative-61004", "connected_then_eof", uc.WRONG_GROUP_UID,
         uc.WRONG_GROUP_GID, [uc.SHARED_GID]),
        ("negative-0", "connected_then_eof", 0, 0, [uc.SHARED_GID]),
    ):
        (lab / "artifacts" / "connect" / f"{tag}.json").write_text(json.dumps({
            "path": f"{LAB}/run/guard.sock",
            "lab_root": LAB,
            "category": category,
            "errno": 13 if category == "eacces" else None,
            "connected": category != "eacces",
            "bytes_sent": 0,
            "timeout_ms": 2000,
            "identity": {"uid": uid, "euid": uid, "gid": gid, "egid": gid,
                         "groups": groups},
            "at": "2026-12-05T00:00:00Z",
        }))

    (lab / "artifacts" / "db" / "positive.json").write_text(
        json.dumps(db_positive(transport))
    )
    (lab / "artifacts" / "db" / "positive-continues.json").write_text(
        json.dumps(db_positive(transport, flows=4, messages=5, sequence=7))
    )

    (lab / "artifacts" / "access" / "core-traverse.json").write_text(json.dumps({
        "lab_root": True, "run": True,
    }))
    for name, keys in (
        ("guard-core", ("database", "key")),
        ("core-guard", ("state", "spool")),
        ("untrusted", ("core_database", "guard_state", "guard_spool")),
    ):
        (lab / "artifacts" / "access" / f"{name}.json").write_text(
            json.dumps({key: False for key in keys})
        )

    (lab / "artifacts" / "secrets" / "scan.json").write_text(json.dumps({
        "canary_sha256": "b" * 64, "file_hits": [], "proc": [], "found": False,
    }))
    (lab / "artifacts" / "secrets" / "db-copies.json").write_text(json.dumps({
        "root": str(lab), "checked": 0, "world_readable": [],
    }))

    host = {item: True for item in vu.HOST_ITEMS}
    (lab / "artifacts" / "host" / "compare.json").write_text(json.dumps(host))
    (lab / "artifacts" / "host" / "before" / "digests.txt").write_text("before\n")
    (lab / "artifacts" / "host" / "after" / "digests.txt").write_text("after\n")
    (lab / "artifacts" / "host" / "before" / "facts.txt").write_text(
        "collected=2026-12-05T00:00:00Z\nhost=lab-host\n")
    (lab / "artifacts" / "host" / "after" / "facts.txt").write_text(
        "collected=2026-12-05T00:10:00Z\nhost=lab-host\n")

    # Private-namespace mount evidence (I4): the lab and its owned netns must be
    # gone after teardown, measured inside the driver's own namespace.
    (lab / "artifacts" / "mounts").mkdir()
    (lab / "artifacts" / "mounts" / "lab-compare.json").write_text(json.dumps({
        "source": "private-mount-namespace",
        "lab_root": LAB,
        "netns": [f"/run/netns/hid{TOKEN}s", f"/run/netns/hid{TOKEN}c"],
        "lab_entries_before": [],
        "lab_entries_after": [],
        "netns_entries_after": [],
        "clean": True,
    }))

    # Full explicit content-hash source manifest: every harness file plus the
    # product constraint files actually read by this harness.
    expected_files = getattr(vu, "EXPECTED_SOURCE_FILES",
                               ("tests/operator/guard-identity/driver.sh",))
    files = {path: "c" * 64 for path in expected_files}
    (lab / "artifacts" / "source-manifest.json").write_text(json.dumps({
        "base": "/repo", "files": files,
        "git": {"head": None, "tracked": 0, "untracked": len(files)},
    }))
    runtime_entries = []
    for label, uid, gid, mode, relative in (
        ("bootstrap_user.py", 0, uc.SHARED_GID, "640", None),
        ("uid_probe.py", 0, uc.SHARED_GID, "640",
         "tests/operator/guard-identity/uid_probe.py"),
        ("uid_connect.py", 0, uc.SHARED_GID, "640",
         "tests/operator/guard-identity/uid_connect.py"),
        ("uid_exec.py", 0, uc.SHARED_GID, "640",
         "tests/operator/guard-identity/uid_exec.py"),
        ("fixture.py", uc.FIXTURE_UID, uc.FIXTURE_GID, "700", None),
    ):
        runtime_entries.append({
            "label": label, "source": f"/repo/{label}",
            "staged": f"{LAB}/{label}", "source_rel": relative,
            "source_sha256": "c" * 64, "staged_sha256": "c" * 64,
            "staged_uid": uid, "staged_gid": gid, "staged_mode": mode,
            "expected_uid": uid, "expected_gid": gid, "expected_mode": mode,
            "symlink": False,
        })
    (lab / "artifacts" / "runtime-bindings.json").write_text(json.dumps({
        "ok": True, "entries": runtime_entries, "problems": [],
    }))
    (lab / "artifacts" / "startup-attestation.json").write_text(json.dumps({
        "phase": "startup", "git_head": None,
        "pins": vu.REVIEWED_PINS, "build_performed": False,
        "host_before_digests_sha256": vu._sha256(
            lab / "artifacts" / "host" / "before" / "digests.txt"
        ),
        "host_before_capture_complete": True,
        "host_before_capture_sha256": "9" * 64,
        "host_before_manifest_entries": 14,
        "host_before_empty_files": ["bpf-pins.txt", "production-pids.txt"],
        "host_before_marker_files": [],
        "host_before_collected": "2026-12-05T00:00:00Z",
        "host_before_host": "lab-host",
        "at": "2026-12-05T00:00:00Z",
    }))
    (lab / "artifacts" / "host" / "attestation.json").write_text(json.dumps({
        "phase": "post-cleanup",
        "measurement_namespace": "host-init-namespace",
        "mounts_from_host_namespace": True,
        "lab_root": LAB,
        "evidence_root": str(lab),
        "host_snapshot_script_sha256": "f" * 64,
        "before_digests_sha256": vu._sha256(
            lab / "artifacts" / "host" / "before" / "digests.txt"
        ),
        "after_digests_sha256": vu._sha256(
            lab / "artifacts" / "host" / "after" / "digests.txt"
        ),
        "before_capture_complete": True,
        "after_capture_complete": True,
        "before_capture_sha256": "7" * 64,
        "after_capture_sha256": "8" * 64,
        "before_manifest_entries": 14,
        "after_manifest_entries": 14,
        "before_empty_files": ["bpf-pins.txt"],
        "after_empty_files": ["bpf-pins.txt"],
        "before_marker_files": [],
        "after_marker_files": [],
        "before_collected": "2026-12-05T00:00:00Z",
        "after_collected": "2026-12-05T00:10:00Z",
        "before_host": "lab-host",
        "after_host": "lab-host",
        "at": "2026-12-05T00:10:00Z",
    }))
    (lab / "artifacts" / "git-head.txt").write_text("")
    (lab / "artifacts" / "artifact-manifest.json").write_text(json.dumps({
        "build_performed": False,
        "pins": vu.REVIEWED_PINS,
        "actual": {name: {"sha256": vu.REVIEWED_PINS[name], "bytes": 1}
                   for name in ("guard", "core", "object", "config", "probe")},
        "approval": {
            "source": "reviewed constants + actual file hashes",
            "identity_pair_manifest": {
                "path": "approved-pair-manifest.json",
                "sha256": getattr(vu, "IDENTITY_PAIR_MANIFEST_SHA", "0" * 64),
                "verified": True,
                "values": dict(vu.REVIEWED_PINS),
            },
        },
    }))
    (lab / "artifacts" / "lab-state.json").write_text(json.dumps({
        "lab_root": LAB, "token": TOKEN, "removed": True, "marker_removed": True,
        "live_refs": 0, "netns_removed": True, "mount_preexisting_intact": True,
        "host_after_after_teardown": True, "probe_61003_removed": True,
        "exec_stage_removed": True, "exec_client_removed": True,
    }))
    (lab / "artifacts" / "exec").mkdir(exist_ok=True)
    (lab / "artifacts" / "exec" / "opt-residue.json").write_text(json.dumps({
        "before": {"clean": True, "entries": []},
        "after": {"clean": True, "entries": []},
        "clean": True,
    }))
    return lab


def evaluate(lab: Path, transport: str = "tcp") -> dict:
    return vu._evaluate(vu.Evidence(str(lab)), transport)


def test_authorization() -> None:
    expect_eq(up.authorize(uc.CORE_UID, uc.CORE_UID, uc.GUARD_UID), "accept",
              "allowed core uid accepted")
    expect_eq(up.authorize(uc.WRONG_UID, uc.CORE_UID, uc.GUARD_UID),
              f"reject_uid:{uc.WRONG_UID}", "wrong uid rejected")
    expect_eq(up.authorize(uc.GUARD_UID, None, uc.GUARD_UID), "accept",
              "None means same uid only")
    expect_eq(up.authorize(uc.CORE_UID, None, uc.GUARD_UID),
              f"reject_uid:{uc.CORE_UID}", "None rejects a different uid")
    expect_eq(up.authorize(0, uc.CORE_UID, uc.GUARD_UID), "reject_uid:0",
              "root is not special")
    expect_eq(up.authorize(None, uc.CORE_UID, uc.GUARD_UID), "reject_unknown",
              "unknown peer rejected")
    # Supplementary group is not an input: a wrong-group uid is still rejected.
    expect_eq(up.authorize(uc.WRONG_GROUP_UID, uc.CORE_UID, uc.GUARD_UID),
              f"reject_uid:{uc.WRONG_GROUP_UID}",
              "group membership does not bypass the uid check")


def test_probe_classification() -> None:
    expect_eq(up.classify_probe(None), "no_attempt", "missing row is not an attempt")
    expect_eq(up.classify_probe({"connected": True}), "authorized",
              "readable response is authorized")
    # Producer-shaped strings from guard_client/reconcile.rs.
    expect_eq(up.classify_probe({"connected": False, "last_error":
              "guard backend is not connected: connect to Guard UDS: "
              "Permission denied (os error 13)"}),
              "refused_connect_eacces", "EACCES connect classified")
    expect_eq(up.classify_probe({"connected": False, "last_error":
              "guard backend is not connected: connect to Guard UDS: "
              "Connection refused (os error 111)"}),
              "refused_connect", "generic connect refusal classified")
    expect_eq(up.classify_probe({"connected": False, "last_error":
              "guard backend is not connected"}),
              "refused_connect", "bare producer connect failure classified")
    expect_eq(up.classify_probe({"connected": False, "last_error":
              "guard status failed: transport error: connection closed"}),
              "refused_status", "status failure classified")
    expect_eq(up.classify_probe({"connected": False, "last_error":
              "guard status failed: unexpected EOF"}),
              "refused_status", "status EOF classified")
    expect_eq(up.classify_probe({"connected": False, "last_error": ""}),
              "inconclusive", "unclassified refusal is inconclusive")


def test_capabilities() -> None:
    status = up.parse_proc_status(proc_status(uc.GUARD_UID, uc.GUARD_GID, [], GUARD_MASK))
    expect_eq(status["uid"], [uc.GUARD_UID] * 4, "Uid parsed")
    expect_eq(status["gid"], [uc.GUARD_GID] * 4, "Gid parsed")
    expect_eq(status["caps_int"]["CapEff"], GUARD_MASK, "CapEff hex parsed")
    expect_eq(up.cap_problems(status, GUARD_MASK), [], "exact Guard caps accepted")
    expect_eq(up.forbidden_caps_present(status, GUARD_MASK), [],
              "no forbidden capability in the exact Guard set")
    extra = up.parse_proc_status(proc_status(0, 0, [], GUARD_MASK | (1 << 21)))
    expect("CAP_SYS_ADMIN" in up.forbidden_caps_present(extra, GUARD_MASK),
           "CAP_SYS_ADMIN detected as forbidden")
    core = up.parse_proc_status(proc_status(uc.CORE_UID, uc.CORE_GID,
                                            [uc.SHARED_GID], 0))
    expect_eq(up.cap_problems(core, 0), [], "Core zero caps accepted")
    expect_eq(core["groups"], [uc.SHARED_GID], "Core supplementary group parsed")
    bad_core = up.parse_proc_status(proc_status(uc.CORE_UID, uc.CORE_GID, [], 1 << 39))
    expect(up.cap_problems(bad_core, 0) != [], "CAP_BPF in Core is refused")


def test_config() -> None:
    text = uc.render_guard_toml("tcp", lab_root=LAB, token=TOKEN,
                                object_sha=OBJECT_SHA, veth=VETH, subnet=SUBNET)
    expect_eq(uc.validate_guard_text(text, expect_transport="tcp"), [],
              "rendered TCP config valid")
    udp = uc.render_guard_toml("udp", lab_root=LAB, token=TOKEN,
                               object_sha=OBJECT_SHA, veth=VETH, subnet=SUBNET)
    expect_eq(uc.validate_guard_text(udp, expect_transport="udp"), [],
              "rendered UDP config valid")
    expect(uc.validate_guard_text(text, expect_transport="udp") != [],
           "transport mismatch refused")
    expect(uc.validate_guard_text(text.replace("0o660", "0o600")) != [],
           "0600 is refused by the TB-05 contract")
    expect(uc.validate_guard_text(text.replace("allowed_core_uid = 61002",
                                               "allowed_core_uid = 0")) != [],
           "allowed_core_uid = 0 is refused")
    expect(uc.validate_guard_text(text.replace("0o660", "0o666")) != [],
           "0666 is refused")

    # Team2 run 4's 12-character token was an operator argument error, not a
    # harness defect: vhid<token>s is 17 characters.  The bound stays <=15 and
    # the recommended 8-character token is accepted.
    long_token = "u4t9k2mqaaaa"
    expect(len(f"vhid{long_token}s") > 15,
           "a 12-character token would exceed the 15-character veth bound")
    try:
        uc.render_guard_toml("tcp", lab_root=f"/run/hydra-guard-uid-{long_token}",
                             token=long_token, object_sha=OBJECT_SHA,
                             veth=f"vhid{long_token}s", subnet=SUBNET)
    except ValueError:
        ok("a veth over 15 characters is refused")
    else:
        bad("a veth over 15 characters is refused")
    short_token = "u4t9k2mq"
    short = uc.render_guard_toml("tcp", lab_root=f"/run/hydra-guard-uid-{short_token}",
                                 token=short_token, object_sha=OBJECT_SHA,
                                 veth=f"vhid{short_token}s", subnet=SUBNET)
    expect_eq(uc.validate_guard_text(short, expect_transport="tcp"), [],
              "an 8-character token fits the veth bound")
    snapshot = uc.render_core_snapshot("tcp", veth=VETH, subnet=SUBNET)
    expect_eq(uc.validate_core_snapshot(snapshot, expect_transport="tcp"), [],
              "rendered Core snapshot valid")
    expect(uc.validate_core_snapshot(snapshot, expect_transport="udp") != [],
           "Core snapshot transport mismatch refused")


def test_launch_argv() -> None:
    guard = uc.guard_launch_argv("/lab/bin/hydra-guard",
                                 f"{LAB}/guard/guard.toml", lab_root=LAB)
    expect_eq(guard[0], "setpriv", "Guard launch uses setpriv")
    expect("--reuid" in guard and guard[guard.index("--reuid") + 1] == str(uc.GUARD_UID),
           "Guard reuid is the non-root Guard uid")
    expect("--regid" in guard and guard[guard.index("--regid") + 1] == str(uc.GUARD_GID),
           "Guard regid is the Guard gid")
    expect("--clear-groups" in guard, "Guard clears supplementary groups")
    expect("--bounding-set=-all,+bpf,+net_admin,+perfmon" in guard,
           "Guard bounding set is exactly CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON")
    expect("--inh-caps=+bpf,+net_admin,+perfmon" in guard,
           "Guard inheritable caps set")
    expect("--ambient-caps=+bpf,+net_admin,+perfmon" in guard,
           "Guard ambient caps set")
    expect(not any(item.startswith(("--bounding-set", "--inh-caps",
                                    "--ambient-caps"))
                   and "perfmon" not in item for item in guard),
           "every Guard capability option carries CAP_PERFMON")
    expect("--nnp" in guard, "Guard no_new_privs")
    expect(not any("sys_admin" in item for item in guard),
           "no CAP_SYS_ADMIN in the Guard argv")
    expect("--groups" not in guard, "Guard has no supplementary groups")
    # The exec of hydra-guard itself is made by the verifying hop, never by the
    # process whose effective set setpriv restored.
    shim = uc.exec_shim_path(LAB)
    expect(shim in guard, "Guard execs hydra-guard through the reviewed exec shim")
    hop = guard[guard.index(shim) + 1:]
    expect_eq(hop[:3], ["verify-exec", "--expect", "guard"],
              "Guard hop verifies the reviewed capability triple before the exec")
    expect_eq(hop[hop.index("--ready") + 1], f"{LAB}/guard/ready.json",
              "Guard publishes its readiness marker in its own 0700 directory")
    expect_eq(hop[hop.index("--") + 1], "/lab/bin/hydra-guard",
              "the verified hop execs the reviewed Guard binary")
    expect_eq(hop[hop.index("--") + 2:], ["--config", f"{LAB}/guard/guard.toml"],
              "the verified hop keeps the reviewed Guard config")

    core = uc.core_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, socket=f"{LAB}/run/guard-plane.sock",
        guard_socket=f"{LAB}/run/guard.sock", database=f"{LAB}/core/core.sqlite3",
        key=f"{LAB}/core/jwt.pem", snapshot=f"{LAB}/core/snapshot.json",
        listen="127.0.0.1:28080", origin="https://localhost:28080",
    )
    expect_eq(core[:3], ["python3", shim, "drop-exec"],
              "Core is started by the reviewed privilege-drop shim")
    expect_eq(core[core.index("--uid") + 1], str(uc.CORE_UID), "Core uid")
    expect_eq(core[core.index("--gid") + 1], str(uc.CORE_GID), "Core gid")
    expect_eq(core[core.index("--groups") + 1], str(uc.SHARED_GID),
              "Core has the shared supplementary group")
    expect_eq(core[core.index("--") + 1], "/lab/bin/hydra-core",
              "Core drops first and only then execs the reviewed binary")
    expect("setpriv" not in core, "Core never relies on setpriv capability rewriting")
    expect(not any(token.startswith(("--bounding-set", "--inh-caps", "--ambient-caps"))
                   for token in core),
           "Core argv carries no setpriv capability options")
    expect(not any("+bpf" in item or "+net_admin" in item for item in core),
           "Core never receives kernel capabilities")
    expect_eq(uc.launcher_problems(core, role="core"), [],
              "the Core launch shape proves a capless exec decision")

    wrong = uc.probe_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, uid=uc.WRONG_UID, gid=uc.WRONG_GID,
        supplementary=(), guard_socket=f"{LAB}/run/guard.sock",
        database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
        snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
        origin="https://localhost:28081",
    )
    expect_eq(wrong[wrong.index("--uid") + 1], str(uc.WRONG_UID),
              "wrong-uid probe is a real different uid")
    expect_eq(wrong[wrong.index("--groups") + 1], "",
              "wrong-uid probe has no supplementary group")

    wrong_group = uc.probe_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, uid=uc.WRONG_GROUP_UID,
        gid=uc.WRONG_GROUP_GID, supplementary=(uc.SHARED_GID,),
        guard_socket=f"{LAB}/run/guard.sock",
        database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
        snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
        origin="https://localhost:28081",
    )
    expect_eq(wrong_group[wrong_group.index("--groups") + 1], str(uc.SHARED_GID),
              "wrong-group probe has the shared group")

    root = uc.probe_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, uid=0, gid=0,
        supplementary=(uc.SHARED_GID,), guard_socket=f"{LAB}/run/guard.sock",
        database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
        snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
        origin="https://localhost:28081",
    )
    expect_eq(root[root.index("--uid") + 1], "0", "root probe is uid 0")
    expect_eq(root[root.index("--groups") + 1], str(uc.SHARED_GID),
              "root probe can open the 0660 socket via the group")


class KernelModel:
    """A faithful model of the two kernel rules the fix depends on.

    1. ``cap_emulate_setxuid()`` (security/commoncap.c): a uid transition away
       from 0 clears ``cap_permitted`` and ``cap_effective`` unless
       ``SECBIT_KEEP_CAPS`` is set.  ``setpriv`` sets that securebit, which is
       exactly why its exec decision still had ``CAP_DAC_OVERRIDE``.
    2. The exec permission check runs with the *current* credentials, so
       ``CAP_DAC_OVERRIDE`` in ``cap_effective`` bypasses the ``MAY_EXEC`` DAC
       check while a zero effective set respects the mode bits.

    Every other call is a no-op.  The model is the regression oracle: a launch
    shape that leaves a capability effective at ``execvp`` gets rc 0 here, which
    is what Team2 run 6 measured on a real host.
    """

    CAP_DAC_OVERRIDE = 1
    # A real kernel only carries bits up to /proc/sys/kernel/cap_last_cap, which
    # the model fixes at 40 (the highest capability defined today).
    FULL_MASK = (1 << 41) - 1

    def __init__(self, *, file_uid: int, file_gid: int, file_mode: int,
                 initial_mask: int | None = None) -> None:
        mask = self.FULL_MASK if initial_mask is None else initial_mask
        self.uid = 0
        self.gid = 0
        self.groups: list[int] = [0]
        self.euid = 0
        self.cap_permitted = mask
        self.cap_effective = mask
        self.cap_inheritable = 0
        self.cap_bounding = mask
        self.cap_ambient = 0
        self.no_new_privs = False
        self.keep_caps = False
        self.calls: list[str] = []
        self.file_uid = file_uid
        self.file_gid = file_gid
        self.file_mode = file_mode

    # --- Sys interface -----------------------------------------------------
    def geteuid(self) -> int:
        return self.euid

    def prctl(self, option: int, arg2: int = 0) -> int:
        self.calls.append(f"prctl({option},{arg2})")
        if option == ue.PR_CAPBSET_DROP:
            self.cap_bounding &= ~(1 << arg2)
        elif option == ue.PR_SET_NO_NEW_PRIVS:
            self.no_new_privs = True
        elif option == ue.PR_CAP_AMBIENT:
            if arg2 == ue.PR_CAP_AMBIENT_CLEAR_ALL:
                self.cap_ambient = 0
        return 0

    def read_last_cap(self) -> int:
        return 40

    def setgroups(self, groups) -> None:
        self.calls.append("setgroups")
        self.groups = sorted(set(int(group) for group in groups))

    def setresgid(self, gid: int) -> None:
        self.calls.append("setresgid")
        self.gid = gid
        self.egid = gid

    def setresuid(self, uid: int) -> None:
        self.calls.append("setresuid")
        # cap_emulate_setxuid(): the permitted and effective sets are cleared
        # when the effective uid leaves 0.  A 0->0 "change" changes nothing, so
        # the reviewed root role keeps the caps it already had.
        if self.euid == 0 and uid != 0 and not self.keep_caps:
            self.cap_permitted = 0
            self.cap_effective = 0
        self.uid = uid
        self.euid = uid

    def read_status(self) -> str:
        return proc_status_vector(self.uid, self.gid, self.groups,
                                 self.cap_inheritable, self.cap_permitted,
                                 self.cap_effective, self.cap_bounding,
                                 self.cap_ambient)

    def open_record(self, path: str):
        return open(path, "w", encoding="utf-8")

    def write_record(self, handle, data: dict) -> None:
        # The real Sys truncates and rewrites, so a second write (adding the
        # exec errno) replaces the document rather than appending to it.
        handle.seek(0)
        handle.truncate()
        json.dump(data, handle, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()

    def self_starttime(self) -> str:
        return "4242"

    def open_ready(self, path: str):
        return open(path, "w", encoding="utf-8")

    def write_ready(self, handle, data: dict) -> None:
        self.calls.append("ready")
        handle.seek(0)
        handle.truncate()
        json.dump(data, handle, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()

    def execvp(self, program: str, argv: list[str]) -> None:
        """Model the kernel's exec permission decision.

        ``execvp`` in the shim only returns normally when the exec succeeded (in
        reality the image is replaced); a refusal raises ``OSError`` with the
        kernel's errno.
        """
        self.calls.append("execvp")
        self.exec_argv = list(argv)
        self.exec_allowed = self._may_exec()
        self.exec_effective = self.cap_effective
        self.exec_permitted = self.cap_permitted
        if not self.exec_allowed:
            raise OSError(errno.EACCES, "Permission denied")

    # --- exec permission ---------------------------------------------------
    def _may_exec(self) -> bool:
        if self.cap_effective & (1 << self.CAP_DAC_OVERRIDE):
            return True
        mode = self.file_mode
        if self.euid == self.file_uid:
            return bool(mode & 0o100)
        for gid in {self.gid, *self.groups}:
            if gid == self.file_gid:
                return bool(mode & 0o010)
        return bool(mode & 0o001)


class ChildProcessLike(Exception):
    """Retained for the setpriv model: it never uses the real shim."""

    def __init__(self, allowed: bool) -> None:
        self.allowed = allowed
        self.errno = None if allowed else errno.EACCES
        self.strerror = "allowed" if allowed else "Permission denied"
        super().__init__(self.strerror)


def proc_status_vector(uid: int, gid: int, groups, inh: int, prm: int,
                       eff: int, bnd: int, amb: int) -> str:
    """A truthful /proc/self/status body; only the vectors vary."""
    return (
        "Name:\tuid_exec\n"
        f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
        f"Groups:\t{' '.join(str(group) for group in groups)}\n"
        f"CapInh:\t{inh:016x}\n"
        f"CapPrm:\t{prm:016x}\n"
        f"CapEff:\t{eff:016x}\n"
        f"CapBnd:\t{bnd:016x}\n"
        f"CapAmb:\t{amb:016x}\n"
    )


class SetprivModel(KernelModel):
    """The round-7 ``setpriv`` shape: uid drop with ``PR_SET_KEEPCAPS``.

    ``setpriv`` must keep the permitted set alive across the uid change to be
    able to rewrite the bounding/inheritable/ambient sets as the root it no
    longer is.  It then re-applies, through ``capng_apply(CAPNG_SELECT_BOTH)``,
    the capability state it captured while the process was still root — which
    includes the full effective set.  That restored effective set, not the child
    image, is what the kernel's ``execve`` permission check consults.
    """

    def __init__(self, *, file_uid: int, file_gid: int, file_mode: int,
                 final_mask: int) -> None:
        super().__init__(file_uid=file_uid, file_gid=file_gid,
                         file_mode=file_mode)
        self.final_mask = final_mask
        self.captured_effective = self.cap_effective

    def setresgid(self, gid: int) -> None:
        self.calls.append("setresgid")
        self.gid = gid
        self.egid = gid

    def setresuid(self, uid: int) -> None:
        # PR_SET_KEEPCAPS: permitted survives the uid change (SECBIT_KEEP_CAPS).
        self.calls.append("setresuid")
        self.keep_caps = True
        self.cap_permitted = self.FULL_MASK
        self.uid = uid
        self.euid = uid

    def drop_bounding(self, keep_mask: int) -> None:
        self.calls.append("capng bounding")
        self.cap_bounding = keep_mask

    def apply_capability_options(self) -> None:
        """capng_apply(CAPNG_SELECT_BOTH): re-apply the captured sets."""
        self.calls.append("capng_apply")
        self.cap_bounding = self.final_mask
        self.cap_inheritable = self.final_mask
        self.cap_permitted = self.final_mask
        self.cap_ambient = self.final_mask
        # The leak: the effective set re-applied is the captured one.
        self.cap_effective = self.captured_effective


def test_exec_shim_capability_semantics() -> None:
    """Round 8: the vulnerable argv shape and the fixed shape, side by side."""
    # The measured Team2 run-6 target: `0700 root:root` copy of /usr/bin/true,
    # executed by uid 61003 with no shared group.  The round-7 shape left
    # CAP_DAC_OVERRIDE effective at the exec decision.
    vulnerable = SetprivModel(file_uid=0, file_gid=0, file_mode=0o700,
                              final_mask=0)
    vulnerable.setresgid(uc.WRONG_GID)
    vulnerable.setresuid(uc.WRONG_UID)
    vulnerable.drop_bounding(0)
    vulnerable.apply_capability_options()
    try:
        vulnerable.execvp("/opt/staged/probe", ["probe"])
    except ChildProcessLike:
        pass
    expect_eq(vulnerable.exec_allowed, True,
              "the round-7 setpriv shape DOES execute the 0700 root:root file "
              "as 61003 (the run-6 leak)")
    expect_eq(vulnerable.exec_effective != 0, True,
              "the leak is a live effective set at the execve decision, not in "
              "the child (CapEff would read 0 after exec)")
    expect_eq(vulnerable.cap_bounding, 0,
              "the round-7 shape really did empty the bounding set, so bounding "
              "alone is proven insufficient")

    # The fixed shape: the real shim, with the model standing in for the kernel.
    model = KernelModel(file_uid=0, file_gid=0, file_mode=0o700)
    rc = ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                          program="/opt/staged/probe", args=[],
                          sys_layer=model)
    expect_eq(rc, ue.EXIT_EXEC_DENIED,
              "the reviewed shim is refused (EACCES) on the 0700 root:root file")
    expect_eq(model.exec_effective, 0,
              "no effective capability is live at the shim's execve decision")
    expect_eq(model.exec_permitted, 0,
              "no permitted capability is live at the shim's execve decision")
    expect_eq(model.cap_bounding, 0,
              "the shim empties the whole bounding set, not just some bits")
    expect_eq(model.cap_ambient, 0, "the shim clears the ambient set")
    expect("execvp" in model.calls, "the shim really reaches the execve")

    # Order matters: the bounding set can only be dropped while root, so every
    # PR_CAPBSET_DROP must precede the uid transition and the execve.
    first_uid = model.calls.index("setresuid")
    drops = [index for index, call in enumerate(model.calls)
             if call.startswith(f"prctl({ue.PR_CAPBSET_DROP},")]
    expect_eq(len(drops), 41, "the shim drops every one of the 41 capability bits")
    expect(all(index < first_uid for index in drops),
           "every bounding-set drop happens before the uid transition")
    expect(model.calls.index("setresgid") < first_uid,
           "the gid is dropped before the uid, as the kernel requires")
    expect(model.calls.index("execvp") > first_uid,
           "the execve happens only after the verified drop")
    expect_eq(model.no_new_privs, True, "the shim also sets no_new_privs")

    # The guard/core roles are capless in *this* shim; Guard's capability triple
    # comes from the separate setpriv ambient hop, which verify-exec
    # checks.  This shim must never hand them out.
    for role, uid, gid, groups in (
        ("guard", uc.GUARD_UID, uc.GUARD_GID, ()),
        ("core", uc.CORE_UID, uc.CORE_GID, (uc.SHARED_GID,)),
    ):
        shared = KernelModel(file_uid=0, file_gid=uc.SHARED_GID,
                             file_mode=0o750)
        rc = ue.run_drop_exec(uid=uid, gid=gid, groups=groups,
                              program="/opt/staged/probe", args=[],
                              sys_layer=shared)
        expect_eq(rc, 0, f"{role} may execute the 0750 root:61000 main stage")
        expect_eq(shared.exec_effective, 0,
                  f"{role} executes the main stage with no capabilities")

    # 61003 is denied on the main stage but allowed on its own root:61003 stage.
    denied = KernelModel(file_uid=0, file_gid=uc.SHARED_GID, file_mode=0o750)
    expect_eq(ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                               program="/opt/staged/probe", args=[],
                               sys_layer=denied),
              ue.EXIT_EXEC_DENIED,
              "61003 is denied on the 0750 root:61000 main stage")
    own = KernelModel(file_uid=0, file_gid=uc.WRONG_GID, file_mode=0o750)
    expect_eq(ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                               program="/opt/staged/probe", args=[],
                               sys_layer=own),
              0, "61003 may execute its own 0750 root:61003 client stage")
    expect_eq(own.exec_effective, 0,
              "61003 executes its own stage with no capabilities either")

    # 61004 and root must still succeed via group 61000 (the negative peers the
    # case depends on), and the 61002+61000 positive control the Team2
    # discriminator measured as rc 0.
    for role, uid, gid, groups in (
        ("wrong-group", uc.WRONG_GROUP_UID, uc.WRONG_GROUP_GID, (uc.SHARED_GID,)),
        ("root", 0, 0, (uc.SHARED_GID,)),
        ("core", uc.CORE_UID, uc.CORE_GID, (uc.SHARED_GID,)),
    ):
        control = KernelModel(file_uid=0, file_gid=uc.SHARED_GID, file_mode=0o750)
        expect_eq(ue.run_drop_exec(uid=uid, gid=gid, groups=groups,
                                   program="/opt/staged/probe", args=[],
                                   sys_layer=control),
                  0, f"{role} succeeds on the main stage via group 61000")

    # The fixture's own root:61006 stage is a positive too?  No: the fixture only
    # runs python3 from /usr (world-executable).  Its verified drop is checked by
    # the untrusted/child tests instead.
    shared_exe = KernelModel(file_uid=0, file_gid=0, file_mode=0o755)
    expect_eq(ue.run_drop_exec(uid=uc.FIXTURE_UID, gid=uc.FIXTURE_GID,
                               groups=(uc.SHARED_GID,),
                               program="/usr/bin/python3", args=[],
                               sys_layer=shared_exe),
              0, "the fixture role executes a world-executable interpreter")

    # The on-disk record is what the gate consumes, so its exact contents are
    # part of the contract: mode, verified state, the kernel errno on a denial,
    # and the measured vectors.
    with tempfile.TemporaryDirectory() as tmp:
        record = Path(tmp) / "denied.exec.json"
        denied_model = KernelModel(file_uid=0, file_gid=0, file_mode=0o700)
        ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                         program="/opt/staged/probe", args=[],
                         record_path=str(record), sys_layer=denied_model)
        saved = json.loads(record.read_text())
        expect_eq(saved.get("mode"), "drop-exec",
                  "the on-disk pre-exec record names drop-exec")
        expect_eq(saved.get("verified"), True,
                  "the on-disk record states the mechanism was verified")
        expect_eq(saved.get("exec_errno"), errno.EACCES,
                  "the on-disk record carries the kernel's denial errno")
        expect_eq(saved.get("caps_int", {}).get("CapEff"), 0,
                  "the on-disk record carries an empty CapEff")
        expect_eq(saved.get("uid"), [uc.WRONG_UID] * 4,
                  "the on-disk record carries the measured uid")

        ok_record = Path(tmp) / "allowed.exec.json"
        allowed_model = KernelModel(file_uid=0, file_gid=uc.SHARED_GID,
                                    file_mode=0o750)
        rc = ue.run_drop_exec(uid=uc.CORE_UID, gid=uc.CORE_GID,
                              groups=(uc.SHARED_GID,),
                              program="/opt/staged/probe", args=[],
                              record_path=str(ok_record),
                              sys_layer=allowed_model)
        expect_eq(rc, 0, "the allowed role reaches the execve")
        allowed_saved = json.loads(ok_record.read_text())
        expect_eq(allowed_saved.get("verified"), True,
                  "an allowed role still records its verified pre-exec state")
        expect("exec_errno" not in allowed_saved,
               "an allowed role records no denial errno")


def test_exec_shim_refuses_unverified_state() -> None:
    """Fail closed: an unverifiable mechanism must never become a permission."""
    # A model whose uid transition does NOT clear the sets (i.e. a kernel or a
    # launch shape where the mechanism does not hold) must abort with 125.
    class LeakyModel(KernelModel):
        def setresuid(self, uid: int) -> None:
            self.calls.append("setresuid")
            self.uid = uid
            self.euid = uid

    leaky = LeakyModel(file_uid=0, file_gid=0, file_mode=0o700)
    rc = ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                          program="/opt/staged/probe", args=[],
                          sys_layer=leaky)
    expect_eq(rc, ue.EXIT_VERIFY_FAILED,
              "kept capabilities abort the shim instead of being exec'd with")
    expect("execvp" not in leaky.calls,
           "the shim never reaches an execve it could not verify")

    # A bounding-set drop that is refused must abort, not continue.
    class RefusingModel(KernelModel):
        def prctl(self, option: int, arg2: int = 0) -> int:
            if option == ue.PR_CAPBSET_DROP:
                raise OSError(errno.EPERM, "Operation not permitted")
            return super().prctl(option, arg2)

    refusing = RefusingModel(file_uid=0, file_gid=0, file_mode=0o700)
    expect_eq(ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                               program="/opt/staged/probe", args=[],
                               sys_layer=refusing),
              ue.EXIT_VERIFY_FAILED,
              "a refused bounding-set drop aborts the shim")

    # Non-root input is refused before any syscall.
    class NonRoot(KernelModel):
        def geteuid(self) -> int:
            return 1000

    nonroot = NonRoot(file_uid=0, file_gid=0, file_mode=0o700)
    expect_eq(ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                               program="/opt/staged/probe", args=[],
                               sys_layer=nonroot),
              ue.EXIT_VERIFY_FAILED,
              "a non-root shim refuses to claim it dropped privileges")

    # Only the reviewed lab ids are accepted: no general privilege-dropping tool.
    for uid, gid in ((1000, 1000), (61007, 61007), (uc.WRONG_UID, 1234)):
        model = KernelModel(file_uid=0, file_gid=0, file_mode=0o700)
        expect_eq(ue.run_drop_exec(uid=uid, gid=gid, groups=(),
                                   program="/opt/staged/probe", args=[],
                                   sys_layer=model),
                  ue.EXIT_VERIFY_FAILED,
                  f"the shim refuses to drop to {uid}:{gid}")
        expect("setresuid" not in model.calls,
               f"the shim performs no syscall for the refused {uid}:{gid}")

    # A record path that cannot be opened fails the run, not the exec.
    class NoRecord(KernelModel):
        def open_record(self, path: str):
            raise OSError(errno.EACCES, "Permission denied")

    norec = NoRecord(file_uid=0, file_gid=0, file_mode=0o700)
    expect_eq(ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                               program="/opt/staged/probe", args=[],
                               record_path="/tmp/x", sys_layer=norec),
              ue.EXIT_VERIFY_FAILED,
              "an unwritable record aborts the shim (the gate needs the record)")

    # verify-exec (the Guard hop) refuses a wrong capability mask.
    class StatusOnly(KernelModel):
        def __init__(self, status: str) -> None:
            super().__init__(file_uid=0, file_gid=0, file_mode=0o750)
            self._status = status

        def read_status(self) -> str:
            return self._status

    guard_mask = ((1 << ue.CAP_BPF) | (1 << ue.CAP_NET_ADMIN)
                  | (1 << ue.CAP_PERFMON))
    correct = StatusOnly(proc_status_vector(uc.GUARD_UID, uc.GUARD_GID, [],
                                            guard_mask, guard_mask, guard_mask,
                                            guard_mask, guard_mask))
    expect_eq(ue.run_verify_exec(expect="guard", program="/lab/bin/hydra-guard",
                                 args=[], sys_layer=correct),
              0,
              "verify-exec proceeds to the exec for the exact Guard mask")
    expect_eq(correct.calls[-1], "execvp", "verify-exec reaches the execve")

    zero_caps = StatusOnly(proc_status_vector(uc.GUARD_UID, uc.GUARD_GID, [], 0,
                                              0, 0, 0, 0))
    expect_eq(ue.run_verify_exec(expect="guard", program="/lab/bin/hydra-guard",
                                 args=[], sys_layer=zero_caps),
              ue.EXIT_VERIFY_FAILED,
              "verify-exec refuses a Guard process with no capabilities")
    expect("execvp" not in zero_caps.calls,
           "verify-exec does not exec an unverified Guard process")

    with_sysadmin = StatusOnly(proc_status_vector(
        uc.GUARD_UID, uc.GUARD_GID, [],
        guard_mask | (1 << 21), guard_mask | (1 << 21),
        guard_mask | (1 << 21), guard_mask, guard_mask))
    expect_eq(ue.run_verify_exec(expect="guard", program="/lab/bin/hydra-guard",
                                 args=[], sys_layer=with_sysadmin),
              ue.EXIT_VERIFY_FAILED,
              "verify-exec refuses CAP_SYS_ADMIN on the Guard process")

    bad_expect = StatusOnly(proc_status_vector(0, 0, [], 0, 0, 0, 0, 0))
    expect_eq(ue.run_verify_exec(expect="zero", program="/lab/bin/x", args=[],
                                 sys_layer=bad_expect),
              0,
              "verify-exec with expect=zero accepts an all-zero process")


def test_exec_shim_cli_and_real_fail_closed() -> None:
    """The shipped CLI contract, and the real helper on this non-root host."""
    shim = HERE / "uid_exec.py"
    # A missing `--` separator is a usage error, never an exec.
    proc = subprocess.run([sys.executable, str(shim), "drop-exec",
                           "--uid", "61006", "--gid", "61006",
                           "/bin/true"], capture_output=True, text=True)
    expect_eq(proc.returncode, 2, "the CLI requires the '--' separator")
    proc = subprocess.run([sys.executable, str(shim)], capture_output=True,
                          text=True)
    expect_eq(proc.returncode, 2, "the CLI requires a mode")
    proc = subprocess.run([sys.executable, str(shim), "drop-exec", "--",
                           "/bin/true"], capture_output=True, text=True)
    expect(proc.returncode, 2, "the CLI requires --uid/--gid")
    proc = subprocess.run([sys.executable, str(shim), "bogus", "--",
                           "/bin/true"], capture_output=True, text=True)
    expect_eq(proc.returncode, 2, "the CLI refuses an unknown mode")

    # Genuine end-to-end fail-closed: this test process is not root, so the real
    # helper must refuse (125) and must not exec anything.
    if os.geteuid() != 0:
        proc = subprocess.run([sys.executable, str(shim), "drop-exec",
                               "--uid", "61006", "--gid", "61006",
                               "--groups", "", "--", "/bin/echo",
                               "SHOULD_NOT_RUN"],
                              capture_output=True, text=True)
        expect_eq(proc.returncode, 125,
                  "the real shim fails closed when it is not root")
        expect("SHOULD_NOT_RUN" not in proc.stdout,
               "the real shim never execs the target when it cannot drop")
        expect("euid 0" in proc.stderr,
               "the real shim says why it refused")
        proc = subprocess.run([sys.executable, str(shim), "verify-exec",
                               "--expect", "zero", "--", "/bin/echo",
                               "SHOULD_NOT_RUN"], capture_output=True,
                              text=True)
        expect_eq(proc.returncode, 125,
                  "the real verify-exec fails closed as a normal user")
        expect("SHOULD_NOT_RUN" not in proc.stdout,
               "the real verify-exec never execs an unverified process")


def test_exec_shim_real_proc_parsing() -> None:
    """Parse this process's *real* /proc/self/status, not a fixture.

    No privilege is needed and nothing is executed: the point is that the shim's
    parser and judge consume real kernel output.  A normal unprivileged process
    here has zero permitted/effective capabilities but a non-empty bounding set,
    so the shim's zero expectation must refuse it — which is exactly the check
    that would catch "the bounding set was never cleared".
    """
    real = Path("/proc/self/status").read_text(encoding="utf-8")
    status = ue.parse_status(real)
    expect_eq(len(status.get("uid") or []), 4,
              "the real /proc/self/status yields four Uid fields")
    expect_eq(len(status.get("gid") or []), 4,
              "the real /proc/self/status yields four Gid fields")
    for key in ue.CAP_KEYS:
        expect(isinstance(status["caps_int"].get(key), int),
               f"the real /proc/self/status yields a numeric {key}")
    # This test process is not root: Blocked/effective must be empty, and the
    # bounding set of a normal host process is not.
    expect_eq(status["caps_int"].get("CapEff"), 0,
              "the real test process has an empty effective set")
    expect_eq(ue.caps_problems(status, 0) != [], True,
              "the shim refuses a real process that still has a bounding set")
    expect(any("CapBnd" in problem for problem in ue.caps_problems(status, 0)),
           "the refusal names the non-empty CapBnd")
    # The root expectation records rather than judges the permitted/effective
    # sets, but still requires an emptied bounding and ambient set.
    expect(any("CapBnd" in problem for problem in ue.caps_problems(status, None)),
           "the root expectation still refuses a non-empty bounding set")


def test_in_process_drop_verification() -> None:
    """61003/61005 drop in process to read their helper; that drop is verified.

    Those two roles cannot traverse the `0750 root:61000` lab root to read the
    helper, so root starts the helper and drops before any path access.  The
    drop is the same kernel transition the exec shim relies on, so it is held to
    the same standard: if permitted/effective are non-empty, the probe aborts
    instead of reporting a filesystem denial it did not really measure.
    """
    expect_eq(up.drop_cap_problems({"CapPrm": 0, "CapEff": 0}), [],
              "a genuinely capless in-process drop is accepted")
    leaked = up.drop_cap_problems({"CapPrm": 0, "CapEff": 1 << 1})
    expect(leaked != [], "a surviving CAP_DAC_OVERRIDE is refused")
    expect(any("CAP_DAC_OVERRIDE" in problem for problem in leaked),
           "the refusal names CAP_DAC_OVERRIDE")
    expect(up.drop_cap_problems({"CapPrm": 1 << 8, "CapEff": 0}) != [],
           "a surviving CAP_SETPCAP in permitted is refused")
    expect(up.drop_cap_problems(None) != [],
           "an unreported capability state is refused (fail closed)")
    expect(up.drop_cap_problems({"CapPrm": 0}) != [],
           "a missing CapEff measurement is refused")
    expect(up.drop_cap_problems({"CapPrm": "0", "CapEff": 0}) != [],
           "a non-numeric capability vector is refused")

    if ux is not None:
        expect(hasattr(ux, "_drop_cap_problems"),
               "uid_connect exposes the same drop verification")
        expect_eq(ux._drop_cap_problems({"CapPrm": 0, "CapEff": 0}), [],
                  "uid_connect accepts a capless drop")
        connect_leak = ux._drop_cap_problems({"CapPrm": 0, "CapEff": 1 << 21})
        expect(connect_leak != [], "uid_connect refuses a surviving CAP_SYS_ADMIN")
        expect(any("CAP_SYS_ADMIN" in problem for problem in connect_leak),
               "uid_connect names CAP_SYS_ADMIN")
        expect(ux._drop_cap_problems(None) != [],
               "uid_connect fails closed when the drop reported nothing")


def test_exec_shim_readiness_marker() -> None:
    """I2 (round 9): the shim publishes a positive completion signal.

    The driver cannot tell "the shim has dropped and is about to exec" from
    "the shim has not started yet" by looking at the cmdline.  The shim therefore
    writes a marker *after* its capability verification and immediately before
    its execve, carrying its pid and start time so a reused PID cannot satisfy a
    waiter.  The marker must never be published when the verification fails.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        marker = tmp / "ok.json"
        model = KernelModel(file_uid=0, file_gid=uc.SHARED_GID, file_mode=0o750)
        rc = ue.run_drop_exec(uid=uc.CORE_UID, gid=uc.CORE_GID,
                              groups=(uc.SHARED_GID,),
                              program="/opt/staged/exec-probe", args=[],
                              ready_path=str(marker), sys_layer=model)
        expect_eq(rc, 0, "the shim reaches the execve with a marker configured")
        data = json.loads(marker.read_text(encoding="utf-8"))
        expect_eq(data.get("ok"), True, "the readiness marker reports ok")
        expect_eq(data.get("verified"), True, "the readiness marker reports verified")
        expect_eq(data.get("start"), "4242",
                  "the readiness marker carries the process start time")
        expect(isinstance(data.get("pid"), int),
               "the readiness marker carries the pid")
        expect_eq(data.get("caps_int", {}).get("CapEff"), 0,
                  "the readiness marker carries the measured capability vectors")
        expect_eq(model.calls[-1], "execvp",
                  "the marker is published immediately before the execve")
        expect_eq(model.calls[-2], "ready",
                  "the marker write is the last thing before the execve")

        # A failed verification must not publish a marker at all.
        marker2 = tmp / "denied.json"
        denied = KernelModel(file_uid=0, file_gid=0, file_mode=0o700)
        rc = ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                              program="/opt/staged/exec-probe", args=[],
                              ready_path=str(marker2), sys_layer=denied)
        expect_eq(rc, ue.EXIT_EXEC_DENIED,
                  "a denied exec still fails with 126")
        denied_marker = json.loads(marker2.read_text(encoding="utf-8"))
        expect_eq(denied_marker.get("verified"), True,
                  "a denied exec still publishes a verified readiness marker "
                  "(the drop succeeded; the target's exec was refused)")

        # A verification failure publishes nothing and never execs.
        marker3 = tmp / "leaky.json"

        class Leaky(KernelModel):
            def setresuid(self, uid: int) -> None:
                self.calls.append("setresuid")
                self.uid = uid
                self.euid = uid

        leaky = Leaky(file_uid=0, file_gid=0, file_mode=0o700)
        rc = ue.run_drop_exec(uid=uc.WRONG_UID, gid=uc.WRONG_GID, groups=(),
                              program="/opt/staged/exec-probe", args=[],
                              ready_path=str(marker3), sys_layer=leaky)
        expect_eq(rc, ue.EXIT_VERIFY_FAILED,
                  "a kept capability aborts before the marker")
        expect(not marker3.exists() or marker3.read_text() == "",
               "an unverified shim publishes no readiness marker")
        expect("execvp" not in leaky.calls,
               "an unverified shim never reaches the execve")

        # An unwritable marker path is fail-closed: the caller would otherwise
        # be unable to distinguish the shim window from the target.
        class NoMarker(KernelModel):
            def open_ready(self, path: str):
                raise OSError(errno.EACCES, "Permission denied")

        nomark = NoMarker(file_uid=0, file_gid=uc.SHARED_GID, file_mode=0o750)
        expect_eq(ue.run_drop_exec(uid=uc.CORE_UID, gid=uc.CORE_GID,
                                   groups=(uc.SHARED_GID,),
                                   program="/opt/staged/exec-probe", args=[],
                                   ready_path=str(tmp / "x.json"),
                                   sys_layer=nomark),
                  ue.EXIT_VERIFY_FAILED,
                  "an unopenable readiness marker aborts the shim")
        expect("execvp" not in nomark.calls,
               "the shim never execs when it cannot publish readiness")

        # verify-exec publishes its own marker for the Guard hop.
        guard_mask = ((1 << ue.CAP_BPF) | (1 << ue.CAP_NET_ADMIN)
                  | (1 << ue.CAP_PERFMON))

        class StatusOnly(KernelModel):
            def __init__(self, status: str) -> None:
                super().__init__(file_uid=0, file_gid=0, file_mode=0o750)
                self._status = status

            def read_status(self) -> str:
                return self._status

        guard_marker = tmp / "guard.json"
        guard = StatusOnly(proc_status_vector(uc.GUARD_UID, uc.GUARD_GID, [],
                                              guard_mask, guard_mask, guard_mask,
                                              guard_mask, guard_mask))
        expect_eq(ue.run_verify_exec(expect="guard",
                                     program="/lab/bin/hydra-guard", args=[],
                                     ready_path=str(guard_marker),
                                     sys_layer=guard),
                  0, "verify-exec reaches the Guard execve")
        gdata = json.loads(guard_marker.read_text(encoding="utf-8"))
        expect_eq(gdata.get("verified"), True,
                  "the Guard readiness marker is verified")
        expect_eq(gdata.get("expect"), "guard",
                  "the Guard readiness marker names its expectation")


def test_exec_shim_cli_contract() -> None:
    """Non-blocking round-9 items: exit-code contract and the uid-0 opt-in."""
    shim = HERE / "uid_exec.py"

    # A non-numeric --groups is a semantic error, so it must be 125 (the
    # mechanism could not be verified), not 1 (an ordinary crash).
    proc = subprocess.run([sys.executable, str(shim), "drop-exec",
                           "--uid", "61006", "--gid", "61006",
                           "--groups", "not-a-number", "--", "/bin/true"],
                          capture_output=True, text=True)
    expect_eq(proc.returncode, 125,
              "a non-numeric --groups fails with 125, not 1")

    # `--uid 0` is the reviewed root peer only and must be requested explicitly.
    proc = subprocess.run([sys.executable, str(shim), "drop-exec",
                           "--uid", "0", "--gid", "0", "--groups", "61000",
                           "--", "/bin/true"], capture_output=True, text=True)
    expect_eq(proc.returncode, 125,
              "drop-exec --uid 0 is refused without --allow-uid-zero")
    expect("allow-uid-zero" in proc.stderr,
           "the uid-0 refusal names the opt-in flag")

    # The reviewed root-peer builder supplies the opt-in.
    root_argv = uc.probe_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, uid=0, gid=0,
        supplementary=(uc.SHARED_GID,), guard_socket=f"{LAB}/run/guard.sock",
        database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
        snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
        origin="https://localhost:28081",
    )
    expect("--allow-uid-zero" in root_argv,
           "the reviewed root-peer argv carries the uid-0 opt-in")
    for role, argv in (
        ("core", uc.core_launch_argv(
            "/lab/bin/hydra-core", lab_root=LAB, socket=f"{LAB}/run/guard-plane.sock",
            guard_socket=f"{LAB}/run/guard.sock",
            database=f"{LAB}/core/core.sqlite3", key=f"{LAB}/core/jwt.pem",
            snapshot=f"{LAB}/core/snapshot.json", listen="127.0.0.1:28080",
            origin="https://localhost:28080")),
        ("fixture", uc.fixture_launch_argv(
            "/lab/fixture/fixture.py", lab_root=LAB, subnet="10.213.76",
            tcp_port=21080, udp_port=21090, out_of_scope_port=21999,
            log="/lab/fixture/server.jsonl", ready="/lab/fixture/ready")),
    ):
        expect("--allow-uid-zero" not in argv,
               f"the {role} argv never asks for the uid-0 opt-in")

    # Every dropped role publishes a readiness marker.
    for role, argv in (
        ("core", uc.core_launch_argv(
            "/lab/bin/hydra-core", lab_root=LAB, socket=f"{LAB}/run/guard-plane.sock",
            guard_socket=f"{LAB}/run/guard.sock",
            database=f"{LAB}/core/core.sqlite3", key=f"{LAB}/core/jwt.pem",
            snapshot=f"{LAB}/core/snapshot.json", listen="127.0.0.1:28080",
            origin="https://localhost:28080")),
        ("guard", uc.guard_launch_argv("/lab/bin/hydra-guard",
                                       f"{LAB}/guard/guard.toml", lab_root=LAB)),
        ("fixture", uc.fixture_launch_argv(
            "/lab/fixture/fixture.py", lab_root=LAB, subnet="10.213.76",
            tcp_port=21080, udp_port=21090, out_of_scope_port=21999,
            log="/lab/fixture/server.jsonl", ready="/lab/fixture/ready")),
        ("untrusted", uc.no_cap_launch_argv(
            "sleep", ["5"], uid=uc.UNTRUSTED_UID, gid=uc.UNTRUSTED_GID,
            supplementary=(), lab_root=LAB, ready_name="untrusted")),
    ):
        expect("--ready" in argv, f"the {role} launch publishes a readiness marker")


def test_launch_argv_capability_verified() -> None:
    """Round 8: no role may exec after setpriv rewrote its capability state.

    Team2 run 6 measured uid 61003 executing a `0750 root:61000` stage with
    `rc=0` under the round-7 argv, because `setpriv` restores the effective set
    it captured while root.  This is the regression guard: the shape that leaked
    must be refused, and every shipped role must carry the verifying shim.
    """
    shim = uc.exec_shim_path(LAB)
    cases = {
        "guard": uc.guard_launch_argv("/lab/bin/hydra-guard",
                                      f"{LAB}/guard/guard.toml", lab_root=LAB),
        "core": uc.core_launch_argv(
            "/lab/bin/hydra-core", lab_root=LAB, socket=f"{LAB}/run/guard-plane.sock",
            guard_socket=f"{LAB}/run/guard.sock",
            database=f"{LAB}/core/core.sqlite3", key=f"{LAB}/core/jwt.pem",
            snapshot=f"{LAB}/core/snapshot.json", listen="127.0.0.1:28080",
            origin="https://localhost:28080"),
        "probe-wrong-uid": uc.probe_launch_argv(
            "/lab/bin/hydra-core", lab_root=LAB, uid=uc.WRONG_UID,
            gid=uc.WRONG_GID, supplementary=(),
            guard_socket=f"{LAB}/run/guard.sock",
            database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
            snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
            origin="https://localhost:28081"),
        "probe-wrong-group": uc.probe_launch_argv(
            "/lab/bin/hydra-core", lab_root=LAB, uid=uc.WRONG_GROUP_UID,
            gid=uc.WRONG_GROUP_GID, supplementary=(uc.SHARED_GID,),
            guard_socket=f"{LAB}/run/guard.sock",
            database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
            snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
            origin="https://localhost:28081"),
        "probe-root": uc.probe_launch_argv(
            "/lab/bin/hydra-core", lab_root=LAB, uid=0, gid=0,
            supplementary=(uc.SHARED_GID,), guard_socket=f"{LAB}/run/guard.sock",
            database="/lab/probe/core.sqlite3", key="/lab/probe/jwt.pem",
            snapshot="/lab/probe/snapshot.json", listen="127.0.0.1:28081",
            origin="https://localhost:28081"),
        "fixture": uc.fixture_launch_argv(
            "/lab/fixture/fixture.py", lab_root=LAB, subnet="10.213.76",
            tcp_port=21080, udp_port=21090, out_of_scope_port=21999,
            log="/lab/fixture/server.jsonl", ready="/lab/fixture/ready"),
        "untrusted": uc.no_cap_launch_argv(
            "sleep", ["5"], uid=uc.UNTRUSTED_UID, gid=uc.UNTRUSTED_GID,
            supplementary=(), lab_root=LAB),
    }
    for role, argv in cases.items():
        expect_eq(uc.launcher_problems(argv, role=role), [],
                  f"{role} launch argv proves a capless exec decision")
        expect(shim in argv, f"{role} launch argv carries the reviewed exec shim")

    # The exact round-7 shape the Team2 run-6 measurement defeated.
    legacy_core = [
        "setpriv", "--reuid", "61002", "--regid", "61002",
        "--groups", "61000", "--bounding-set=-all", "--inh-caps=-all",
        "--ambient-caps=-all", "--nnp", "--", "/lab/bin/hydra-core",
    ]
    legacy_problems = uc.launcher_problems(legacy_core, role="core")
    expect(legacy_problems != [],
           "the round-7 setpriv capability argv is refused (it leaked "
           "CAP_DAC_OVERRIDE at the execve decision)")
    expect(any("exec shim" in problem for problem in legacy_problems),
           "the refusal names the missing exec shim")

    legacy_guard = [
        "setpriv", "--reuid", "61001", "--regid", "61000", "--clear-groups",
        "--bounding-set=-all,+bpf,+net_admin", "--inh-caps=+bpf,+net_admin",
        "--ambient-caps=+bpf,+net_admin", "--nnp", "--", "/lab/bin/hydra-guard",
        "--config", f"{LAB}/guard/guard.toml",
    ]
    expect(uc.launcher_problems(legacy_guard, role="guard") != [],
           "the round-7 Guard argv is refused (its exec decision was unverified)")

    # A shim that is not a verified hop must not be accepted either.
    expect(uc.launcher_problems(
        ["python3", shim, "verify-exec", "--expect", "zero", "--", "/lab/bin/x"],
        role="core") != [],
        "verify-exec is refused unless setpriv did the ambient work")
    expect(uc.launcher_problems(
        ["python3", shim, "drop-exec", "--uid", "61002", "--gid", "61002",
         "--groups", "", "--", "/lab/bin/x"], role="core") == [],
        "drop-exec is accepted as the single privilege drop")
    expect(uc.launcher_problems([], role="core") != [], "an empty argv is refused")
    expect(uc.launcher_problems(["/lab/bin/hydra-core"], role="core") != [],
           "an argv without the shim is refused")


def test_secret_scanner() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        clean = root / "clean.log"
        clean.write_text("no secret here\n")
        dirty = root / "dirty.log"
        dirty.write_text("prefix canary-value suffix\n")
        expect_eq(up.scan_paths("canary-value", [str(root)]), [str(dirty)],
                  "canary found only in the dirty file")
        expect_eq(up.scan_text("canary-value", "clean", "log"), [], "clean text")
        expect_eq(up.scan_text("canary-value", "a canary-value b", "log"), ["log"],
                  "dirty text")


def test_stat_and_access() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        private = root / "private"
        private.mkdir(mode=0o700)
        os.chmod(private, 0o700)
        entry = up.stat_json(str(private))
        expect(entry["exists"] and entry["type"] == "dir", "stat dir parsed")
        expect_eq(entry["mode"], 0o700, "stat mode parsed")
        readable = root / "readable"
        readable.write_text("x")
        os.chmod(readable, 0o600)
        if os.geteuid() == 0:
            # root can read a 0000 file via DAC override; use a missing path to
            # keep the denial assertion meaningful in a root CI.
            denied = root / "denied-missing"
        else:
            denied = root / "denied"
            denied.write_text("x")
            os.chmod(denied, 0o000)
        report = up.access_report([
            f"readable={readable}:read",
            f"denied={denied}:read",
            f"dir={private}:traverse",
        ])
        expect_eq(report["readable"], True, "access readable")
        expect_eq(report["denied"], False, "access denied")
        expect_eq(report["dir"], True, "access traverse")


def test_copies_and_manifest() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "copy.sqlite3").write_text("x")
        os.chmod(root / "copy.sqlite3", 0o644)
        (root / "private.sqlite3").write_text("x")
        os.chmod(root / "private.sqlite3", 0o600)
        report = up.copies_report(str(root))
        expect_eq(report["checked"], 2, "two candidate copies checked")
        expect_eq(len(report["world_readable"]), 1, "one world-readable copy found")
        manifest = up.manifest_report(str(root), ["private.sqlite3"])
        expect_eq(len(manifest["files"]["private.sqlite3"]), 64,
                  "manifest hash is SHA-256")


def test_db_snapshot() -> None:
    """The real migrations, not a hand-written copy of the schema.

    Round 12: this fixture now includes migration 0025 and writes into the
    **zstd** traffic tables, because that is what the product actually writes
    (`modules/traffic/repository.rs`).  The previous version stopped before 0025
    and inserted into the legacy tables, so it kept `traffic_flows` a real table
    and could never have caught the run-9 "probe reads the wrong storage" defect.
    """
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "core.sqlite3"
        # The real migration chain in order (0025 depends on 0024's triggers,
        # 0030 backfills from control_state, ...), then rows inserted exactly
        # where the product inserts them.
        _product_shaped_database(database, with_rows=True)
        conn = sqlite3.connect(database)
        try:
            _register_hydra_sql(conn)
            conn.execute(
                "INSERT INTO capture_source(epoch,backend_kind,instance_id,"
                "first_seen_ms,last_seen_ms) VALUES('guard-epoch','guard',"
                "'guard-instance',1,2)"
            )
            conn.execute(
                "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,"
                "updated_ms) VALUES('guard-epoch',5,3)"
            )
            conn.execute(
                "INSERT INTO audit(at,actor_kind,actor_id,action,target,request_id,"
                "success,metadata) VALUES(1,'user','user-1','users.list','users','r',1,'{}')"
            )
            conn.execute(
                "INSERT INTO backend_instances(kind,desired_revision,applied_revision,"
                "connected,last_error,updated_ms) VALUES('guard',1,1,1,NULL,2)"
            )
            conn.commit()
        finally:
            conn.close()
        report = up.db_snapshot(str(database), "guard-tcp")
        expect(report["ok"], "read-only DB snapshot succeeded",
               f"error={report.get('error')!r}")
        expect_eq(report.get("read_transaction"), "BEGIN/ROLLBACK",
                  "snapshot uses one read transaction")
        expect_eq(report["guard_source_rows"], 1, "guard source row counted")
        expect_eq(report["traffic_counts"]["flows"], 1, "service flow counted")
        expect_eq(report.get("traffic_storage"), "zstd",
                  "the fixture is read through the product's zstd layout")
        expect_eq(report["audit_users_list"]["actor_id"], "user-1", "audit actor read")
        expect_eq(report["backend_guard"]["connected"], True, "guard backend read")
        expect_eq(report["capture_ack"][0]["last_committed_sequence"], 5,
                  "real ACK cursor read")
        # The database is opened read-only: a write attempt must fail.
        uri = f"file:{database}?mode=ro"
        ro = sqlite3.connect(uri, uri=True)
        try:
            ro.execute(
                "INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,"
                "client_ip,data) VALUES('f2','x',1,'10.0.0.2',x'00')"
            )
            bad("read-only DB refused a write", "write unexpectedly succeeded")
        except sqlite3.OperationalError:
            ok("read-only DB refused a write")
        finally:
            ro.close()


def test_gates_all_pass() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        failed = {name: value for name, value in gates.items()
                  if value[0] != "PASS" and not vu._is_diagnostic(name)}
        expect_eq(failed, {}, "every synthetic TCP gate passes")
        status = lab / "status.tsv"
        vu._write_status(status, gates)
        rows, readable = vu.read_status(status)
        expect(readable, "status readable")
        parsed, code = vu.evaluate_status(rows, "tcp")
        expect_eq(code, 0, "acceptance status evaluator exits 0")
        expected = {name: value for name, value in gates.items()
                    if not vu._is_diagnostic(name)}
        expect_eq(parsed, expected, "status round-trips exactly")


def test_gates_refuse() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        # Wrong uid authorized -> FAIL.
        (lab / "artifacts" / "db" / "negative-61003.json").write_text(json.dumps(
            db_negative("guard backend is not connected: permission denied")
        ))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_wrong_uid_refused"][0], "PASS",
                  "wrong uid refusal passes")
        (lab / "artifacts" / "db" / "negative-61003.json").write_text(json.dumps({
            **db_negative(None), "backend_guard": {"kind": "guard",
                                                   "connected": True,
                                                   "last_error": None},
        }))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_wrong_uid_refused"][0], "FAIL",
                  "an authorized wrong uid fails")

        # Missing evidence is NOT RUN, never PASS.
        (lab / "artifacts" / "proc" / "guard-status.txt").unlink()
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_guard_process"][0], "NOT RUN",
                  "missing proc evidence is NOT RUN")
        expect_eq(gates["uid_guard_caps_exact"][0], "NOT RUN",
                  "missing cap evidence is NOT RUN")

        # A Guard identity in the wrong namespace fails.
        lab_id = build_lab(Path(tmp) / "identity", "tcp")
        identity = json.loads(
            (lab_id / "artifacts" / "proc" / "guard-identity.json").read_text()
        )
        identity["netns"] = "net:[4026539999]"
        (lab_id / "artifacts" / "proc" / "guard-identity.json").write_text(
            json.dumps(identity)
        )
        gates = evaluate(lab_id, "tcp")
        expect_eq(gates["uid_guard_identity"][0], "FAIL",
                  "Guard in an unexpected netns fails")

        # The executed bytes must be the reviewed artifact, not merely a path
        # with the right suffix (the SAT-1 class of defect).
        lab_bytes = build_lab(Path(tmp) / "executed-bytes", "tcp")
        identity = json.loads(
            (lab_bytes / "artifacts" / "proc" / "guard-identity.json").read_text()
        )
        identity["exe_sha256"] = "0" * 64
        (lab_bytes / "artifacts" / "proc" / "guard-identity.json").write_text(
            json.dumps(identity)
        )
        gates = evaluate(lab_bytes, "tcp")
        expect_eq(gates["uid_guard_identity"][0], "FAIL",
                  "Guard executed bytes that differ from the pin fail")

        lab_mode = build_lab(Path(tmp) / "executed-mode", "tcp")
        identity = json.loads(
            (lab_mode / "artifacts" / "proc" / "core-identity.json").read_text()
        )
        identity["exe_mode"] = "755"
        (lab_mode / "artifacts" / "proc" / "core-identity.json").write_text(
            json.dumps(identity)
        )
        gates = evaluate(lab_mode, "tcp")
        expect_eq(gates["uid_core_identity"][0], "FAIL",
                  "Core executed file with the wrong mode fails")

        lab_path = build_lab(Path(tmp) / "executed-path", "tcp")
        identity = json.loads(
            (lab_path / "artifacts" / "proc" / "guard-identity.json").read_text()
        )
        identity["exe"] = "/run/hydra-guard-uid-aaaaaaaa/bin/hydra-guard"
        (lab_path / "artifacts" / "proc" / "guard-identity.json").write_text(
            json.dumps(identity)
        )
        gates = evaluate(lab_path, "tcp")
        expect_eq(gates["uid_guard_identity"][0], "FAIL",
                  "a Guard executed outside the reviewed /opt stage fails")

        lab_fixture = build_lab(Path(tmp) / "fixture-bytes", "tcp")
        identity = json.loads(
            (lab_fixture / "artifacts" / "proc" / "fixture-identity.json").read_text()
        )
        identity["exe"] = f"{LAB}/fixture/hydra-core"
        (lab_fixture / "artifacts" / "proc" / "fixture-identity.json").write_text(
            json.dumps(identity)
        )
        gates = evaluate(lab_fixture, "tcp")
        expect_eq(gates["uid_guard_identity"][0], "FAIL",
                  "the fixture executing a lab-staged ELF fails")

        lab_probe = build_lab(Path(tmp) / "probe-bytes", "tcp")
        identity = json.loads(
            (lab_probe / "artifacts" / "proc"
             / "probe-negative-61003-identity.json").read_text()
        )
        identity["exe_sha256"] = "0" * 64
        (lab_probe / "artifacts" / "proc"
         / "probe-negative-61003-identity.json").write_text(json.dumps(identity))
        gates = evaluate(lab_probe, "tcp")
        expect_eq(gates["uid_artifact_pins"][0], "FAIL",
                  "the 61003 probe executing different bytes fails the pin audit")

        lab_cross = build_lab(Path(tmp) / "probe-cross-stage", "tcp")
        identity = json.loads(
            (lab_cross / "artifacts" / "proc"
             / "probe-negative-61003-identity.json").read_text()
        )
        identity["exe"] = "/opt/hydra-guard-uid-bin-aaaaaaaa/hydra-core"
        (lab_cross / "artifacts" / "proc"
         / "probe-negative-61003-identity.json").write_text(json.dumps(identity))
        gates = evaluate(lab_cross, "tcp")
        expect_eq(gates["uid_artifact_pins"][0], "FAIL",
                  "the 61003 probe executing the main stage fails the path audit")

        lab_runtime = build_lab(Path(tmp) / "runtime-bindings", "tcp")
        bindings = json.loads(
            (lab_runtime / "artifacts" / "runtime-bindings.json").read_text()
        )
        bindings["entries"][0]["staged_sha256"] = "d" * 64
        (lab_runtime / "artifacts" / "runtime-bindings.json").write_text(
            json.dumps(bindings)
        )
        gates = evaluate(lab_runtime, "tcp")
        expect_eq(gates["uid_source_manifest"][0], "FAIL",
                  "a staged script that differs from its source fails")

        # A world-readable path fails.
        lab2 = build_lab(Path(tmp) / "second", "tcp")
        (lab2 / "artifacts" / "stat" / "run.json").write_text(json.dumps(
            stat_entry(f"{LAB}/run", uc.GUARD_UID, uc.SHARED_GID, 0o757, "dir")
        ))
        gates = evaluate(lab2, "tcp")
        expect_eq(gates["uid_run_dir_0750"][0], "FAIL", "0777-style run dir fails")
        expect_eq(gates["uid_no_world_access"][0], "FAIL",
                  "world bits fail the no-world gate")

        # Core holding CAP_BPF fails.
        lab3 = build_lab(Path(tmp) / "third", "tcp")
        (lab3 / "artifacts" / "proc" / "core-status.txt").write_text(
            proc_status(uc.CORE_UID, uc.CORE_GID, [uc.SHARED_GID], 1 << 39)
        )
        gates = evaluate(lab3, "tcp")
        expect_eq(gates["uid_core_no_kernel_caps"][0], "FAIL",
                  "Core with CAP_BPF fails")
        expect_eq(gates["uid_core_caps_exact_zero"][0], "FAIL",
                  "Core non-zero caps fails")

        # A failed `find` is NOT RUN, not "no world bits".
        lab4 = build_lab(Path(tmp) / "fourth", "tcp")
        (lab4 / "artifacts" / "stat" / "world-access.rc").write_text("1\n")
        gates = evaluate(lab4, "tcp")
        expect_eq(gates["uid_no_world_access"][0], "NOT RUN",
                  "a failed world-access find is NOT RUN")

        # A colliding lab uid fails.
        lab5 = build_lab(Path(tmp) / "fifth", "tcp")
        collision = json.loads(
            (lab5 / "artifacts" / "identity" / "collision.json").read_text()
        )
        collision["ok"] = False
        collision["colliding_uids"] = [uc.GUARD_UID]
        (lab5 / "artifacts" / "identity" / "collision.json").write_text(
            json.dumps(collision)
        )
        gates = evaluate(lab5, "tcp")
        expect_eq(gates["uid_lab_ids_available"][0], "FAIL",
                  "a used lab uid fails the collision gate")

        # A surviving /opt exec stage fails cleanup.
        lab6 = build_lab(Path(tmp) / "sixth", "tcp")
        state = json.loads((lab6 / "artifacts" / "lab-state.json").read_text())
        state["exec_stage_removed"] = False
        (lab6 / "artifacts" / "lab-state.json").write_text(json.dumps(state))
        gates = evaluate(lab6, "tcp")
        expect_eq(gates["uid_cleanup"][0], "FAIL",
                  "a surviving /opt exec stage fails cleanup")

        lab7 = build_lab(Path(tmp) / "seventh", "tcp")
        state = json.loads((lab7 / "artifacts" / "lab-state.json").read_text())
        state["exec_client_removed"] = False
        (lab7 / "artifacts" / "lab-state.json").write_text(json.dumps(state))
        gates = evaluate(lab7, "tcp")
        expect_eq(gates["uid_cleanup"][0], "FAIL",
                  "a surviving 61003 client exec root fails cleanup")

        lab8 = build_lab(Path(tmp) / "eighth", "tcp")
        (lab8 / "artifacts" / "exec" / "opt-residue.json").write_text(json.dumps({
            "before": {"clean": True, "entries": []},
            "after": {"clean": False,
                      "entries": [{"name": "hydra-guard-uid-bin-aaaaaaaa"}]},
            "clean": False,
        }))
        gates = evaluate(lab8, "tcp")
        expect_eq(gates["uid_cleanup"][0], "FAIL",
                  "a dirty /opt residue report fails cleanup")

        lab9 = build_lab(Path(tmp) / "ninth", "tcp")
        (lab9 / "artifacts" / "exec" / "opt-residue.json").unlink()
        gates = evaluate(lab9, "tcp")
        expect_eq(gates["uid_cleanup"][0], "NOT RUN",
                  "missing /opt residue evidence is NOT RUN")


def test_status_contract() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        status = lab / "status.tsv"
        vu._write_status(status, gates)
        rows, _ = vu.read_status(status)
        # Duplicate a required gate.
        dup = rows + [rows[0]]
        parsed, code = vu.evaluate_status(dup, "tcp")
        expect_eq(code, 1, "duplicate gate row is a contract violation")
        # Remove a required gate.
        missing = rows[1:]
        parsed, code = vu.evaluate_status(missing, "tcp")
        expect_eq(code, 3, "missing required gate is NOT RUN")
        # Wrong transport.
        parsed, code = vu.evaluate_status(rows, "udp")
        expect_eq(code, 1, "transport mismatch is a contract violation")
        # A stray gate.
        stray = rows + [{"phase": "distinct-uid", "gate": "uid_stray",
                         "result": "PASS", "reason": ""}]
        parsed, code = vu.evaluate_status(stray, "tcp")
        expect_eq(code, 1, "stray gate is a contract violation")


def test_acceptance_and_bindings() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        old_evidence = vu.EVIDENCE_ROOT_PREFIX
        vu.EVIDENCE_ROOT_PREFIX = str(root) + "/"
        try:
            statuses = []
            bindings = []
            for transport in ("tcp", "udp"):
                lab = build_lab(root / transport, transport)
                gates = evaluate(lab, transport)
                status = lab / "status.tsv"
                vu._write_status(status, gates)
                binding = lab / "artifacts" / "run-bindings.json"
                vu.write_bindings(
                    vu.Evidence(str(lab)), transport, status, binding,
                    git_head="d" * 40,
                    actual={"guard": vu.REVIEWED_PINS["guard"],
                            "core": vu.REVIEWED_PINS["core"]},
                )
                statuses.append(str(status))
                bindings.append(str(binding))
            argv = ["acceptance", "--require-both", "--require-bindings"]
            for binding in bindings:
                argv += ["--bindings", binding]
            argv += statuses
            expect_eq(vu.main(argv), 0, "both-transport acceptance passes")

            # A binding whose transport does not match its status is refused.
            swapped = Path(bindings[0]).read_text()
            swapped_data = json.loads(swapped)
            swapped_data["transport"] = "udp"
            swapped_path = root / "swapped-bindings.json"
            swapped_path.write_text(json.dumps(swapped_data))
            swapped_argv = ["acceptance", "--require-both", "--require-bindings",
                            "--bindings", str(swapped_path),
                            "--bindings", bindings[1], statuses[0], statuses[1]]
            expect_eq(vu.main(swapped_argv), 1,
                      "mismatched binding/status transport fails")

            # Tamper one artifact -> bindings mismatch.
            first = Path(bindings[0])
            data = json.loads(first.read_text())
            name = sorted(data["artifacts"])[0]
            artifact = Path(data["evidence_root"]) / "artifacts" / name
            artifact.write_text("tampered\n")
            expect_eq(vu.main(argv), 1, "tampered artifact fails acceptance")

            # Tamper the status -> status hash mismatch.
            lab = build_lab(root / "tampered", "tcp")
            gates = evaluate(lab, "tcp")
            status = lab / "status.tsv"
            vu._write_status(status, gates)
            binding = lab / "artifacts" / "run-bindings.json"
            vu.write_bindings(
                vu.Evidence(str(lab)), "tcp", status, binding,
                git_head="d" * 40,
                actual={"guard": vu.REVIEWED_PINS["guard"],
                        "core": vu.REVIEWED_PINS["core"]},
            )
            status.write_text(status.read_text() + "postflight\tuid_extra\tPASS\tx\n")
            expect_eq(
                vu.main(["acceptance", "--transport", "tcp", "--require-bindings",
                         "--bindings", str(binding), str(status)]),
                1,
                "tampered status fails acceptance",
            )
        finally:
            vu.EVIDENCE_ROOT_PREFIX = old_evidence


def test_driver_dry_run() -> None:
    """The real driver's --dry-run path, with the approved artifacts."""
    artifact = Path.home() / ".guard-build" / "artifact" / "udp-epoch-20261205"
    guard = artifact / "bin" / "hydra-guard"
    core = artifact / "bin" / "hydra-core"
    config = artifact / "config" / "guard.example.toml"
    helper = (Path.home() / ".guard-build" / "artifact" / "capture-fixes-20261205"
              / "guard-load-only" / "guard-load-only-v4-6c1d94da3b30")
    if not all(path.is_file() for path in (guard, core, config, helper)):
        print("skip driver --dry-run (approved artifacts not staged on this host)")
        return
    result = subprocess.run(
        ["bash", str(HERE / "driver.sh"), "--dry-run", "--phase", "distinct-uid",
         "--transport", "tcp", "--guard-bin", str(guard), "--core-bin", str(core),
         "--config-example", str(config), "--load-helper", str(helper),
         "--approved-scope", "/root/does-not-exist.scope"],
        capture_output=True, text=True, timeout=60,
    )
    expect_eq(result.returncode, 0, "driver --dry-run exits 0 without root")
    expect("uids:      guard=61001/61000" in result.stdout,
           "dry run prints the numeric uid layout")
    expect("CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON" in result.stdout,
           "dry run states the exact Guard capability scope (DECISIONS047)")


def _fn(module, name):
    fn = getattr(module, name, None)
    if fn is None:
        bad(f"{module.__name__}.{name} is implemented", "attribute missing (RED)")
    return fn


class _FakeSocket:
    def __init__(self, recv_result=None, recv_error=None):
        self.recv_result = recv_result
        self.recv_error = recv_error

    def settimeout(self, _value):
        pass

    def recv(self, _n):
        if self.recv_error is not None:
            raise self.recv_error
        return self.recv_result

    def close(self):
        pass


def test_real_capture_ack_schema() -> None:
    """C1/GREEN target: db_snapshot against the real migrations, not a fixture copy."""
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "core.sqlite3"
        conn = sqlite3.connect(database)
        conn.executescript((HERE.parent.parent.parent / "migrations"
                            / "0028_capture_spool_state.sql").read_text())
        conn.executescript((HERE.parent.parent.parent / "migrations"
                            / "0031_capture_source.sql").read_text())
        conn.execute(
            "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) "
            "VALUES('guard-epoch',5,3)"
        )
        conn.execute(
            "INSERT INTO capture_source(epoch,backend_kind,instance_id,"
            "first_seen_ms,last_seen_ms) VALUES('guard-epoch','guard',"
            "'guard-instance',1,2)"
        )
        conn.commit()
        conn.close()
        report = up.db_snapshot(str(database), "guard-tcp")
        expect(report.get("ok") is True,
               "db_snapshot succeeds on the real capture_ack schema",
               f"error={report.get('error')!r}")
        ack = report.get("capture_ack") or []
        expect_eq(len(ack), 1, "real schema returns one ACK row")
        if ack:
            expect_eq(ack[0].get("last_committed_sequence"), 5,
                      "ACK uses the real last_committed_sequence column")
        source = report.get("capture_source") or []
        expect_eq(len(source), 1, "real schema returns one source row")
        if source:
            expect_eq(source[0].get("instance_id"), "guard-instance",
                      "full capture_source instance preserved")
            expect_eq(source[0].get("first_seen_ms"), 1,
                      "full capture_source first_seen_ms preserved")
            expect_eq(source[0].get("last_seen_ms"), 2,
                      "full capture_source last_seen_ms preserved")


def test_collision_probe() -> None:
    fn = _fn(up, "uid_collision_report")
    if fn is None:
        return
    uids = list(range(uc.GUARD_UID, uc.FIXTURE_UID + 1))
    gids = list(range(uc.SHARED_GID, uc.FIXTURE_GID + 1))
    clean = fn("", "", "", uids, gids)
    expect_eq(clean.get("ok"), True, "empty passwd/group/proc has no collision")
    used_uid = fn(f"guard:x:{uc.GUARD_UID}:{uc.GUARD_GID}::/:/bin/false\n",
                  "", "", uids, gids)
    expect_eq(used_uid.get("ok"), False, "existing passwd account is a collision")
    expect(uc.GUARD_UID in (used_uid.get("colliding_uids") or []),
           "colliding uid reported")
    used_gid = fn("", f"shared:x:{uc.SHARED_GID}:\n", "", uids, gids)
    expect_eq(used_gid.get("ok"), False, "existing group is a collision")
    expect(uc.SHARED_GID in (used_gid.get("colliding_gids") or []),
           "colliding gid reported")
    live = fn("", "", f"{uc.CORE_UID} 4242 hydra-core\n", uids, gids)
    expect_eq(live.get("ok"), False, "live process holding a candidate uid is a collision")
    expect(uc.CORE_UID in (live.get("process_uids") or []),
           "live process uid reported")


def test_connect_probe_pure() -> None:
    if ux is None:
        bad("uid_connect.py is implemented", "module missing (RED)")
        return
    valid = f"{LAB}/run/guard.sock"
    expect_eq(ux.validate_path(valid, LAB), [], "exact lab socket path accepted")
    for bad_path in (
        "/tmp/guard.sock",
        f"{LAB}/run/other.sock",
        f"{LAB}/run/../run/guard.sock",
        f"{LAB}/guard.sock",
        "run/guard.sock",
    ):
        expect(ux.validate_path(bad_path, LAB) != [], f"unsafe path refused: {bad_path}")

    expect_eq(ux.probe(valid, LAB, 100,
                       connect_fn=lambda *_a: _FakeSocket(recv_result=b""))["category"],
              "connected_then_eof", "connect + EOF is open-then-drop")
    expect_eq(ux.probe(valid, LAB, 100,
                       connect_fn=lambda *_a: _FakeSocket(
                           recv_error=TimeoutError()))["category"],
              "connected_open", "connect + no bytes is open")
    expect_eq(ux.probe(valid, LAB, 100,
                       connect_fn=lambda *_a: (_ for _ in ()).throw(
                           PermissionError(13, "denied")))["category"],
              "eacces", "EACCES is a filesystem denial")
    expect_eq(ux.probe(valid, LAB, 100,
                       connect_fn=lambda *_a: (_ for _ in ()).throw(
                           ConnectionRefusedError(111, "refused")))["category"],
              "refused", "connection refused classified")
    expect_eq(ux.probe(valid, LAB, 100,
                       connect_fn=lambda *_a: (_ for _ in ()).throw(
                           FileNotFoundError(2, "missing")))["category"],
              "unavailable", "missing socket is unavailable")
    expect_eq(ux.probe(valid, LAB, 100,
                       connect_fn=lambda *_a: (_ for _ in ()).throw(
                           TimeoutError()))["category"],
              "timeout", "connect timeout classified")
    # The record must never claim bytes were sent.
    record = ux.probe(valid, LAB, 100,
                      connect_fn=lambda *_a: _FakeSocket(recv_result=b""))
    expect_eq(record.get("bytes_sent"), 0, "connect probe sends no bytes")


def test_negative_gate_requires_os_connect() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_wrong_group_uid_refused"][0], "PASS",
                  "connected_then_eof + status failure is a drop")
        expect_eq(gates["uid_root_not_authorized"][0], "PASS",
                  "root connected_then_eof + status failure is a drop")
        expect_eq(gates["uid_wrong_uid_refused"][0], "PASS",
                  "61003 EACCES connect is a refusal")

        (lab / "artifacts" / "connect" / "negative-61004.json").unlink()
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_wrong_group_uid_refused"][0], "NOT RUN",
                  "missing OS connect evidence is INCONCLUSIVE, not PASS")

        (lab / "artifacts" / "connect" / "negative-0.json").write_text(json.dumps({
            "path": f"{LAB}/run/guard.sock", "lab_root": LAB,
            "category": "eacces", "errno": 13, "connected": False,
            "bytes_sent": 0, "timeout_ms": 100,
        }))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_root_not_authorized"][0], "NOT RUN",
                  "root filesystem denial does not prove uid ACL")

        (lab / "artifacts" / "db" / "negative-61004.json").write_text(json.dumps(
            {**db_negative("guard backend is not connected"), "backend_guard": {
                "kind": "guard", "connected": True, "last_error": None}}
        ))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_wrong_group_uid_refused"][0], "FAIL",
                  "an authorized wrong-group peer fails")


def test_source_manifest_full_binding() -> None:
    if not hasattr(vu, "EXPECTED_SOURCE_FILES"):
        bad("verify_uid.EXPECTED_SOURCE_FILES is defined", "missing (RED)")
        return
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_source_manifest"][0], "PASS",
                  "full explicit content-hash manifest passes")
        expect("HEAD" not in gates["uid_source_manifest"][1],
               "source gate does not claim HEAD provenance")
        data = json.loads((lab / "artifacts" / "source-manifest.json").read_text())
        data["files"].pop(vu.EXPECTED_SOURCE_FILES[0])
        (lab / "artifacts" / "source-manifest.json").write_text(json.dumps(data))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_source_manifest"][0], "FAIL",
                  "a missing bound source file fails")
        expect_eq(gates["uid_git_provenance"][0], "NOT RUN",
                  "git provenance is an annotation, not a PASS")


def test_artifact_pins_trusted_constants() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_artifact_pins"][0], "PASS",
                  "reviewed constants + actual hashes pass")
        manifest = json.loads((lab / "artifacts" / "artifact-manifest.json").read_text())
        manifest["actual"]["guard"]["sha256"] = "0" * 64
        (lab / "artifacts" / "artifact-manifest.json").write_text(json.dumps(manifest))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_artifact_pins"][0], "FAIL",
                  "an actual hash that differs from the reviewed pin fails")
        manifest["actual"]["guard"]["sha256"] = vu.REVIEWED_PINS["guard"]
        manifest["approval"]["identity_pair_manifest"]["sha256"] = "0" * 64
        (lab / "artifacts" / "artifact-manifest.json").write_text(json.dumps(manifest))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_artifact_pins"][0], "FAIL",
                  "a wrong identity-pair manifest hash fails")


def test_private_ns_mount_gate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_no_stale_lab_mount"][0], "PASS",
                  "clean private-namespace mount compare passes")
        data = json.loads((lab / "artifacts" / "mounts" / "lab-compare.json").read_text())
        data["lab_entries_after"] = [f"{LAB}/guard"]
        data["clean"] = False
        (lab / "artifacts" / "mounts" / "lab-compare.json").write_text(json.dumps(data))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_no_stale_lab_mount"][0], "FAIL",
                  "a stale lab mount entry fails")
        (lab / "artifacts" / "mounts" / "lab-compare.json").unlink()
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_no_stale_lab_mount"][0], "NOT RUN",
                  "missing private-namespace mount evidence is NOT RUN")


def test_host_attestation_two_phase() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_host_unchanged"][0], "PASS",
                  "startup + post-cleanup attestation passes")
        attest = json.loads((lab / "artifacts" / "host" / "attestation.json").read_text())
        attest["at"] = "2026-12-04T23:00:00Z"
        (lab / "artifacts" / "host" / "attestation.json").write_text(json.dumps(attest))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_host_unchanged"][0], "FAIL",
                  "post-cleanup attestation before startup fails")
        (lab / "artifacts" / "host" / "attestation.json").unlink()
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_host_unchanged"][0], "NOT RUN",
                  "missing post-cleanup attestation is NOT RUN")


def test_binding_requires_artifacts() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        old = vu.EVIDENCE_ROOT_PREFIX
        vu.EVIDENCE_ROOT_PREFIX = str(root) + "/"
        try:
            lab = build_lab(root / "tcp", "tcp")
            gates = evaluate(lab, "tcp")
            status = lab / "status.tsv"
            vu._write_status(status, gates)
            binding = lab / "artifacts" / "run-bindings.json"
            vu.write_bindings(vu.Evidence(str(lab)), "tcp", status, binding,
                              git_head=None,
                              actual={"guard": vu.REVIEWED_PINS["guard"],
                                      "core": vu.REVIEWED_PINS["core"]})
            kwargs = json.loads(binding.read_text())
            kwargs["artifacts"] = {}
            binding.write_text(json.dumps(kwargs))
            code = vu.main(["acceptance", "--transport", "tcp",
                            "--require-bindings", "--bindings", str(binding),
                            str(status)])
            expect_eq(code, 1, "empty artifact binding map is refused")
        finally:
            vu.EVIDENCE_ROOT_PREFIX = old


def test_core_argv_group_semantics() -> None:
    core = uc.core_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, socket=f"{LAB}/run/guard-plane.sock",
        guard_socket=f"{LAB}/run/guard.sock", database=f"{LAB}/core/core.sqlite3",
        key=f"{LAB}/core/jwt.pem", snapshot=f"{LAB}/core/snapshot.json",
        listen="127.0.0.1:28080", origin="https://localhost:28080",
    )
    expect_eq(core[core.index("--groups") + 1], str(uc.SHARED_GID),
              "Core argv carries the shared group when supplementary is set")
    expect("--clear-groups" not in core,
           "Core argv never passes --clear-groups")
    core_none = uc.core_launch_argv(
        "/lab/bin/hydra-core", lab_root=LAB, socket=f"{LAB}/run/guard-plane.sock",
        guard_socket=f"{LAB}/run/guard.sock", database=f"{LAB}/core/core.sqlite3",
        key=f"{LAB}/core/jwt.pem", snapshot=f"{LAB}/core/snapshot.json",
        listen="127.0.0.1:28080", origin="https://localhost:28080",
        supplementary=(),
    )
    expect_eq(core_none[core_none.index("--groups") + 1], "",
              "Core argv carries an empty group list when none are set")
    expect_eq(core_none.count("--groups"), 1,
              "Core argv carries exactly one group option")
    expect("--clear-groups" not in core_none,
           "Core argv never passes --clear-groups")
    expect_eq(uc.launcher_problems(core_none, role="core"), [],
              "the group-less Core shape still proves a capless exec decision")


def test_capture_gate_uses_db_cursor() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "tcp")
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "capture gate reads the real DB cursor")
        db = json.loads((lab / "artifacts" / "db" / "positive.json").read_text())
        db["capture_ack"][0]["last_committed_sequence"] = 99
        (lab / "artifacts" / "db" / "positive.json").write_text(json.dumps(db))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an ACK beyond the durable sequence fails")


def test_self_identity_and_numeric_verify() -> None:
    """Preflight numeric-launch probe: helper report + strict comparison."""
    self_fn = getattr(up, "self_identity_report", None)
    verify_fn = getattr(up, "verify_numeric_identity", None)
    if self_fn is None or verify_fn is None:
        bad("uid_probe numeric launch helpers are implemented", "missing (RED)")
        return
    text = proc_status(uc.GUARD_UID, uc.GUARD_GID, [], 0)
    report = self_fn(text)
    expect_eq(report.get("ok"), True, "self identity report parses a real status line")
    expect_eq(report.get("uid"), [uc.GUARD_UID] * 4, "self identity reports Uid")
    expect_eq(report.get("gid"), [uc.GUARD_GID] * 4, "self identity reports Gid")
    expect_eq(report.get("groups"), [], "self identity reports empty Groups")
    expect_eq(report.get("source"), "/proc/self/status", "self identity names its source")
    expect_eq(report.get("caps_int", {}).get("CapEff"), 0,
              "self identity reports the zero CapEff of the probe child")

    with_groups = self_fn(proc_status(uc.CORE_UID, uc.CORE_GID, [uc.SHARED_GID], 0))
    expect_eq(with_groups.get("groups"), [uc.SHARED_GID],
              "self identity reports the supplementary group")

    broken = self_fn("Name:\thydra\nCapInh:\t0\n")
    expect_eq(broken.get("ok"), False, "a status without Uid/Gid is refused")
    expect("Uid" in str(broken.get("error")), "the refusal names the missing field")

    good = {"ok": True, "uid": [uc.GUARD_UID] * 4, "gid": [uc.GUARD_GID] * 4,
            "groups": [], "caps_int": {key: 0 for key in up.CAP_KEYS}}
    expect_eq(verify_fn(good, uc.GUARD_UID, uc.GUARD_GID, ()), [],
              "an exact measured identity is accepted")
    expect_eq(verify_fn({**good, "uid": [uc.CORE_UID] * 4}, uc.GUARD_UID,
                        uc.GUARD_GID, ()) != [], True,
              "a measured uid that differs from the expectation is refused")
    expect_eq(verify_fn({**good, "gid": [uc.CORE_GID] * 4}, uc.GUARD_UID,
                        uc.GUARD_GID, ()) != [], True,
              "a measured gid that differs from the expectation is refused")
    expect_eq(verify_fn({**good, "uid": [uc.GUARD_UID] * 3}, uc.GUARD_UID,
                        uc.GUARD_GID, ()) != [], True,
              "a short Uid list is refused")
    missing = dict(good)
    missing.pop("uid")
    expect_eq(verify_fn(missing, uc.GUARD_UID, uc.GUARD_GID, ()) != [], True,
              "a missing Uid field is refused")
    expect_eq(verify_fn({**good, "groups": [uc.SHARED_GID]}, uc.GUARD_UID,
                        uc.GUARD_GID, ()) != [], True,
              "an unexpected supplementary group is refused")
    expect_eq(verify_fn(good, uc.CORE_UID, uc.CORE_GID, (uc.SHARED_GID,)) != [],
              True, "a missing supplementary group is refused")
    expect_eq(verify_fn({**good, "caps_int": {**good["caps_int"], "CapEff": 1 << 12}},
                        uc.GUARD_UID, uc.GUARD_GID, ()) != [], True,
              "a probe child that kept a capability is refused")
    no_caps = dict(good)
    no_caps.pop("caps_int")
    expect_eq(verify_fn(no_caps, uc.GUARD_UID, uc.GUARD_GID, ()) != [], True,
              "missing capability vectors are refused")
    expect_eq(verify_fn({"ok": False, "error": "boom"}, uc.GUARD_UID,
                        uc.GUARD_GID, ()) != [], True,
              "a child that reported no identity is refused")
    expect_eq(verify_fn(None, uc.GUARD_UID, uc.GUARD_GID, ()) != [], True,
              "absent measurement is refused")


def test_fixture_launch_argv() -> None:
    """The fixture keeps its own gid and adds the shared group for traversal."""
    fn = getattr(uc, "fixture_launch_argv", None)
    if fn is None:
        bad("uid_config.fixture_launch_argv is implemented", "missing (RED)")
        return
    argv = fn("/lab/fixture/fixture.py", lab_root=LAB, subnet="10.213.76",
               tcp_port=21080, udp_port=21090, out_of_scope_port=21999,
               log="/lab/fixture/server.jsonl", ready="/lab/fixture/ready")
    expect_eq(argv[0], "python3", "fixture launch starts python3")
    expect_eq(argv[1], uc.exec_shim_path(LAB),
              "fixture launch runs the reviewed exec shim")
    expect_eq(argv[2], "drop-exec", "fixture launch uses the drop-exec shim")
    expect_eq(argv[argv.index("--uid") + 1], str(uc.FIXTURE_UID),
              "fixture uid is the fixture uid")
    expect_eq(argv[argv.index("--gid") + 1], str(uc.FIXTURE_GID),
              "fixture keeps its own primary gid")
    expect_eq(argv[argv.index("--groups") + 1], str(uc.SHARED_GID),
              "fixture gets the shared group as a supplementary group")
    expect("--clear-groups" not in argv, "fixture never passes --clear-groups")
    expect("setpriv" not in argv,
           "fixture never relies on setpriv capability rewriting")
    expect(not any(token.startswith(("--bounding-set", "--inh-caps", "--ambient-caps"))
                   for token in argv),
           "fixture argv carries no setpriv capability options")
    expect(not any("+bpf" in item or "+net_admin" in item for item in argv),
           "fixture receives no capability")
    expect_eq(argv[argv.index("--") + 1], "python3",
              "fixture drops first and only then execs the interpreter")
    expect("server" in argv, "fixture runs the server mode")
    expect(argv[argv.index("--bind") + 1] == "10.213.76.1",
           "fixture binds the case address")
    expect(argv[argv.index("--tcp-port") + 1] == "21080", "fixture tcp port")
    # Two distinct readiness paths: the fixture's own application-ready document
    # (written by fixture.py) and the shim's drop-completion marker.
    expect(argv[argv.index("--ready") + 1] == f"{LAB}/ready/fixture.json",
           "the fixture launch publishes a shim-completion marker")
    expect(argv[argv.index("--ready", argv.index("--ready") + 1) + 1]
           == "/lab/fixture/ready",
           "the fixture still receives its application readiness path")
    # A caller may still ask for no supplementary group (unit coverage only).
    bare = fn("/lab/fixture/fixture.py", lab_root=LAB, subnet="10.213.76",
              tcp_port=21080, udp_port=21090, out_of_scope_port=21999,
              log="/lab/fixture/server.jsonl", ready="/lab/fixture/ready",
              supplementary=())
    expect_eq(bare[bare.index("--groups") + 1], "",
              "fixture launch can clear groups when asked")
    expect_eq(bare.count("--groups"), 1,
              "fixture launch carries exactly one group option")


# Clean-host content for the six observations the producer always writes
# something for.  Every other observation is genuinely empty here because
# `ss -H`, `docker ps --format` and `bpftool prog show` print no header and no
# rows when they find nothing, an empty bpffs has no pins, no links are attached,
# no Hydra process runs and the normalized firewall rulesets are empty.  That is
# the Team2 shadow case the verifier must accept.
CLEAN_HOST_CONTENT = {
    "facts.txt": b"collected=2026-12-05T00:00:00Z\nhost=h\nkernel=k\nglibc=g\n",
    "routes.txt": b"default via 10.0.0.1 dev eth0\n",
    "qdisc.txt": b"qdisc noqueue 0: dev lo root\n",
    "mounts.txt": b"source=host-init-namespace\n/ / ext4 rw\n",
    "passwd.sha256": b"deadbeef\n",
    "group.sha256": b"cafebabe\n",
}


def producer_manifest_tokens(script: Path | None = None) -> list[str]:
    """The real producer's `sha256sum` file tokens, parsed from its source.

    Reads the fixed `sha256sum … > digests.txt` invocation in
    `evidence/host-snapshot.sh` (joining backslash continuations) and returns the
    tokens in the order the script passes them.  This is the only source of the
    manifest fixtures: it is never derived from the verifier's own entry list, so
    a fixture cannot silently model the validator instead of the producer.
    """
    path = script or (HERE / "evidence" / "host-snapshot.sh")
    text = path.read_text(encoding="utf-8")
    joined = text.replace("\\\n", " ")
    for line in joined.splitlines():
        if "sha256sum" not in line or "digests.txt" not in line:
            continue
        after = line.split("sha256sum", 1)[1].split(">", 1)[0]
        return [token for token in after.split() if not token.startswith("-")]
    raise AssertionError("producer sha256sum invocation not found")


def _sha256sum_manifest(root: Path, tokens: list[str]) -> list[str]:
    """Run the real `sha256sum` over temp files in the given token order."""
    result = subprocess.run(
        ["sha256sum", *tokens], cwd=root, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"sha256sum failed: {result.stderr}")
    return [line for line in result.stdout.splitlines() if line.strip()]


def _write_capture(root: Path, *, manifest: str = "full",
                   tokens: list[str] | None = None) -> Path:
    """Write a capture tree whose manifest comes from the real producer order."""
    root.mkdir(parents=True, exist_ok=True)
    tokens = list(tokens if tokens is not None else producer_manifest_tokens())
    for name in tokens:
        (root / name).write_bytes(CLEAN_HOST_CONTENT.get(name, b""))
    (root / "iptables.raw.txt").write_bytes(b"raw\n")
    (root / "nft.raw.txt").write_bytes(b"raw\n")
    lines = _sha256sum_manifest(root, tokens)
    if manifest == "full":
        (root / "digests.txt").write_text("\n".join(lines) + "\n")
    elif manifest == "short":
        (root / "digests.txt").write_text("\n".join(lines[:-1]) + "\n")
    elif manifest == "duplicate":
        (root / "digests.txt").write_text("\n".join(lines + [lines[0]]) + "\n")
    elif manifest == "stray":
        (root / "digests.txt").write_text(
            "\n".join(lines + ["0" * 64 + "  extra.txt"]) + "\n"
        )
    elif manifest == "traversal":
        (root / "digests.txt").write_text(
            "\n".join(lines + ["0" * 64 + "  ../etc/passwd"]) + "\n"
        )
    elif manifest == "reordered":
        (root / "digests.txt").write_text("\n".join(reversed(lines)) + "\n")
    elif manifest == "missing":
        pass
    return root


def test_host_capture_verify() -> None:
    """The host baseline must accept the producer's real manifest and fail closed."""
    fn = getattr(up, "host_capture_report", None)
    if fn is None:
        bad("uid_probe.host_capture_report is implemented", "missing (RED)")
        return
    import hashlib

    tokens = producer_manifest_tokens()
    expect_eq(len(tokens), 14, "the producer's sha256sum line lists 14 files")
    expect_eq(tokens[-1], "facts.txt",
              "the producer's real manifest order puts facts.txt last")
    empty_sha = hashlib.sha256(b"").hexdigest()
    empty_on_clean_host = sorted([
        "listeners.txt", "containers.txt", "bpf-progs.txt", "bpf-links.txt",
        "bpf-pins.txt", "iptables.txt", "nft.txt", "production-pids.txt",
    ])

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        report = fn(str(_write_capture(root / "clean")))
        expect(report["ok"] is True,
               "the producer's real manifest order is accepted",
               f"problems={report.get('problems')!r}")
        expect_eq(report["manifest_entries"], 14, "the manifest covers 14 files")
        expect_eq(report.get("manifest_order"), tokens,
                  "the report records the producer's real order")
        expect_eq(report.get("producer_order_matched"), True,
                  "the real producer order is recognised")
        expect_eq(sorted(report["empty_files"]), empty_on_clean_host,
                  "every observation a clean host records empty is accepted")
        expect_eq(report["content_files_verified"], 6,
                  "the six guaranteed-content observations are verified")
        expect_eq(report["files"]["bpf-pins.txt"]["sha256"], empty_sha,
                  "an empty observation is hashed as the empty-file digest")

        # A different order of the same 14 entries is equally valid.
        reordered = list(reversed(tokens))
        report = fn(str(_write_capture(root / "reordered", tokens=reordered)))
        expect(report["ok"] is True,
               "any order of the same 14 entries is accepted",
               f"problems={report.get('problems')!r}")
        expect_eq(report["producer_order_matched"], False,
                  "a reordered manifest is valid but not the producer's order")

        # Content-bearing files must not be empty.
        bad_facts = _write_capture(root / "empty-facts")
        (bad_facts / "facts.txt").write_bytes(b"")
        lines = [l for l in (bad_facts / "digests.txt").read_text().splitlines() if l.strip()]
        lines = [f"{empty_sha}  facts.txt" if l.endswith("facts.txt") else l for l in lines]
        (bad_facts / "digests.txt").write_text("\n".join(lines) + "\n")
        report = fn(str(bad_facts))
        expect_eq(report["ok"], False, "an empty facts.txt is refused")
        expect(any("facts.txt" in problem for problem in report["problems"]),
               "the refusal names the empty content file")

        for label, kwargs in (
            ("missing manifest", {"manifest": "missing"}),
            ("short manifest", {"manifest": "short"}),
            ("duplicate entry", {"manifest": "duplicate"}),
            ("stray entry", {"manifest": "stray"}),
            ("path traversal", {"manifest": "traversal"}),
        ):
            report = fn(str(_write_capture(root / label.replace(" ", "-"), **kwargs)))
            expect_eq(report["ok"], False, f"verifier refuses a {label}")

        missing_file = _write_capture(root / "missing-file")
        (missing_file / "qdisc.txt").unlink()
        expect_eq(fn(str(missing_file))["ok"], False,
                  "verifier refuses a missing capture file")

        changed = _write_capture(root / "changed-empty")
        (changed / "bpf-pins.txt").write_bytes(b"something\n")
        expect_eq(fn(str(changed))["ok"], False,
                  "verifier refuses changed bytes without a manifest update")

        wrong = _write_capture(root / "wrong-digest")
        lines = (wrong / "digests.txt").read_text().splitlines()
        lines[0] = "0" * 64 + "  " + lines[0].split(None, 1)[1]
        (wrong / "digests.txt").write_text("\n".join(lines) + "\n")
        expect_eq(fn(str(wrong))["ok"], False, "verifier refuses a wrong digest")

        unknown = _write_capture(root / "unknown")
        (unknown / "surprise.txt").write_bytes(b"x\n")
        expect_eq(fn(str(unknown))["ok"], False,
                  "verifier refuses an unexpected file")

        symlinked = _write_capture(root / "symlink")
        (symlinked / "routes.txt").unlink()
        (symlinked / "routes.txt").symlink_to("/etc/hostname")
        expect_eq(fn(str(symlinked))["ok"], False,
                  "verifier refuses a symlinked capture file")

        manifest_link = _write_capture(root / "manifest-link")
        (manifest_link / "digests.txt").unlink()
        (manifest_link / "digests.txt").symlink_to(
            str(root / "clean" / "digests.txt")
        )
        expect_eq(fn(str(manifest_link))["ok"], False,
                  "verifier refuses a symlinked manifest")

        expect_eq(fn(str(root / "does-not-exist"))["ok"], False,
                  "verifier refuses a missing capture directory")


def test_exec_stage_decisions() -> None:
    """Round 7: /run is data-only; exec is proven on the covering /opt mount."""
    mountinfo = """\
25 1 0:24 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
26 25 0:25 / /run rw,nosuid,nodev,noexec,relatime shared:2 - tmpfs tmpfs rw,size=400984k
27 25 0:26 / /opt rw,relatime shared:3 - ext4 /dev/sda2 rw
28 27 0:27 / /opt/nested rw,noexec,relatime shared:4 - tmpfs tmpfs rw
29 25 0:28 / /optional rw,relatime shared:5 - ext4 /dev/sda3 rw
30 25 0:29 / /weird nosuid,nodev shared:6 - tmpfs tmpfs rw
31 25 0:30 / /opt/my\\040dir rw,relatime shared:7 - ext4 /dev/sda4 rw
"""
    fn = up.exec_mount_decision
    main = fn(mountinfo, "/opt/hydra-guard-uid-bin-aaaaaaaa")
    expect_eq(main["result"], "ok", "exec mount: /opt stage is exec")
    expect_eq(main["mount"], "/opt", "exec mount: resolves the /opt mount")
    expect_eq(main["fstype"], "ext4", "exec mount: records the filesystem type")

    run = fn(mountinfo, "/run/hydra-guard-uid-aaaaaaaa/bin/hydra-guard")
    expect_eq(run["result"], "noexec", "exec mount: /run is noexec")
    expect_eq(run["mount"], "/run", "exec mount: resolves the /run mount")

    nested = fn(mountinfo, "/opt/nested/x")
    expect_eq(nested["result"], "noexec",
              "exec mount: a nested noexec mount wins over a broader exec mount")
    expect_eq(nested["mount"], "/opt/nested", "exec mount: longest prefix wins")

    optional = fn(mountinfo, "/optional/x")
    expect_eq(optional["result"], "ok",
              "exec mount: /optional is not covered by /opt")
    expect_eq(optional["mount"], "/optional", "exec mount: boundary is path-component aware")

    escaped = fn(mountinfo, "/opt/my dir/x")
    expect_eq(escaped["result"], "ok", "exec mount: octal-escaped mount point decodes")
    expect_eq(escaped["mount"], "/opt/my dir", "exec mount: escaped mount point matches")

    weird = fn(mountinfo, "/weird/x")
    expect_eq(weird["result"], "unknown",
              "exec mount: an absent rw/ro token is unknown, never ok")

    expect_eq(fn("", "/opt/x")["result"], "unknown",
              "exec mount: no mountinfo record is unknown")
    no_root = "25 1 0:24 / /srv rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
    expect_eq(fn(no_root, "/opt/x")["result"], "unknown",
              "exec mount: a path with no covering mount is unknown")
    expect_eq(fn(mountinfo, "/opt")["result"], "ok",
              "exec mount: the /opt mount itself is covered")

    def row_for(role: str, stage: str, outcome: str, **overrides) -> dict:
        uid = {"root": 0, "guard": uc.GUARD_UID, "core": uc.CORE_UID,
               "wrong-uid": uc.WRONG_UID}[role]
        gid = {"root": 0, "guard": uc.GUARD_GID, "core": uc.CORE_GID,
               "wrong-uid": uc.WRONG_GID}[role]
        # Mirror the *real* shim record shape, per reviewed role.  The uid-0
        # root peer cannot be stripped, so its permitted/effective vectors are
        # non-zero and its record says expect="root".  Fabricating an all-zero
        # root record here is exactly what hid the C1 defect.
        root_mask = (1 << 41) - 1
        if role == "root":
            caps = {"CapInh": 0, "CapPrm": root_mask, "CapEff": root_mask,
                    "CapAmb": 0, "CapBnd": 0}
            expect, expect_mask = "root", None
        else:
            caps = {"CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapAmb": 0,
                    "CapBnd": 0}
            expect, expect_mask = "zero", 0
        row = {
            "role": role, "stage": stage, "expected": outcome,
            "uid": uid, "gid": gid,
            "rc": 0 if outcome == "allowed" else 126,
            "pre_exec": {
                "mode": "drop-exec", "expect": expect,
                "expect_mask": expect_mask, "verified": True,
                "ok": True, "problems": [],
                "uid": [uid] * 4, "gid": [gid] * 4, "caps_int": dict(caps),
                **({} if outcome == "allowed" else {"exec_errno": errno.EACCES}),
            },
        }
        row["pre_exec"].update(overrides.pop("pre_exec", {}))
        row.update(overrides)
        return row

    def spec(**overrides):
        data = {
            "mount": {"result": "ok"},
            "helper": {"source_sha256": "a" * 64, "staged_sha256": "a" * 64,
                       "source": "/usr/bin/true"},
            "cleanup": {"exec_root_gone": True, "client_root_gone": True},
            "roles": [row_for(role, stage, outcome)
                      for role, stage, outcome in up.EXEC_STAGE_ROLES],
        }
        data.update(overrides)
        return data

    verdict = up.exec_stage_verdict
    good = verdict(spec())
    expect_eq(good["ok"], True, "exec verdict: the reviewed role matrix passes")
    expect_eq(good["problems"], [], "exec verdict: no problems on the clean matrix")

    # The regression Team2 run 6 actually measured: 61003/main executes.
    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["rc"] = 0
    bad_main = verdict(spec(roles=rows))
    expect_eq(bad_main["ok"], False,
              "exec verdict: 61003 executing the main stage is a failure")
    expect(any("wrong-uid/main" in problem for problem in bad_main["problems"]),
           "exec verdict: names the wrong-uid/main role")

    # A live CAP_DAC_OVERRIDE at the exec decision is now a first-class failure,
    # even when the measured rc looks like a denial.
    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["pre_exec"] = {**row["pre_exec"],
                              "caps_int": {**row["pre_exec"]["caps_int"],
                                           "CapEff": 1 << 1}}
    leaked = verdict(spec(roles=rows))
    expect_eq(leaked["ok"], False,
              "exec verdict: a live CAP_DAC_OVERRIDE at the exec decision fails")
    expect(any("CAP_DAC_OVERRIDE" in problem for problem in leaked["problems"]),
           "exec verdict: the leak names CAP_DAC_OVERRIDE")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "core":
            row["pre_exec"] = {**row["pre_exec"],
                              "caps_int": {**row["pre_exec"]["caps_int"],
                                           "CapBnd": 1 << 21}}
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a non-empty bounding set at the exec decision fails")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "guard":
            row["pre_exec"] = {**row["pre_exec"], "verified": False,
                              "ok": False, "problems": ["mechanism unavailable"]}
    unverified = verdict(spec(roles=rows))
    expect_eq(unverified["ok"], False,
              "exec verdict: an unverified mechanism fails closed")
    expect(any("mechanism unavailable" in problem for problem in unverified["problems"]),
           "exec verdict: the unverified reason is surfaced")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "core":
            row["pre_exec"] = None
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a missing pre-exec record is a failure")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "core":
            row["pre_exec"] = {**row["pre_exec"],
                              "uid": [uc.WRONG_UID] * 4}
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a pre-exec uid that differs from the role is a failure")

    # A denial must be EACCES/EPERM, not a generic non-zero rc.
    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["pre_exec"] = {**row["pre_exec"], "exec_errno": errno.EPERM}
    expect_eq(verdict(spec(roles=rows))["ok"], True,
              "exec verdict: EPERM is an accepted filesystem denial")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["pre_exec"] = {**row["pre_exec"], "exec_errno": errno.ENOENT}
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: ENOENT is not a permission denial")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["rc"] = 125
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a shim verification failure is never a denial")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["rc"] = 124
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a timeout is not a filesystem denial")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "wrong-uid" and row["stage"] == "main":
            row["rc"] = 127
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a missing target is not a permission denial")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "guard":
            row["rc"] = 126
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a denied allowed role is a failure")

    rows = [dict(row) for row in spec()["roles"]]
    for row in rows:
        if row["role"] == "guard":
            row["rc"] = 124
    expect_eq(verdict(spec(roles=rows))["ok"], False,
              "exec verdict: a timeout is never an allowed exec")

    expect_eq(verdict(spec(roles=spec()["roles"][:-1]))["ok"], False,
              "exec verdict: a missing role is a failure")
    duplicated = spec()["roles"] + [dict(spec()["roles"][0])]
    expect_eq(verdict(spec(roles=duplicated))["ok"], False,
              "exec verdict: a duplicate role is a failure")
    extra = spec()["roles"] + [{"role": "fixture", "stage": "main", "rc": 0}]
    expect_eq(verdict(spec(roles=extra))["ok"], False,
              "exec verdict: an unknown role is a failure")
    expect_eq(verdict(spec(roles=[{"role": "root", "stage": "main",
                                   "rc": "0"}]))["ok"], False,
              "exec verdict: a non-integer rc is a failure")

    expect_eq(verdict(spec(cleanup={"exec_root_gone": True,
                                    "client_root_gone": False}))["ok"], False,
              "exec verdict: a surviving client stage is a failure")
    expect_eq(verdict(spec(helper={"source_sha256": "a" * 64,
                                   "staged_sha256": "b" * 64}))["ok"], False,
              "exec verdict: a changed staged helper is a failure")
    expect_eq(verdict(spec(helper={"source_sha256": "a" * 64,
                                   "staged_sha256": "short"}))["ok"], False,
              "exec verdict: a malformed helper digest is a failure")
    expect_eq(verdict(spec(mount={"result": "noexec"}))["ok"], False,
              "exec verdict: a noexec stage mount is a failure")
    expect_eq(verdict(spec(mount={"result": "unknown"}))["ok"], False,
              "exec verdict: an unknown mount decision is a failure")
    expect_eq(verdict(None)["ok"], False,
              "exec verdict: a non-object specification is a failure")


def test_root_row_record_is_judged_by_role() -> None:
    """C1 (round 9): the uid-0 row is recorded, never stripped.

    The preflight matrix contains a ("root","main","allowed") row.  `uid_exec`
    deliberately writes `expect="root"`, `expect_mask=None` and the *measured*
    vectors for uid 0, and `caps_problems(..., None)` only requires CapBnd and
    CapAmb to be empty.  The verdict must derive its expectation from the
    reviewed role -- not from the record's own `expect` field -- or it will
    demand an empty CapPrm/CapEff that the kernel can never produce for root and
    the preflight row fails deterministically on a real host.

    The record here is produced by the **real** shim (via the kernel model), not
    hand-written, so the shape is exactly what `driver.sh` will feed the verdict.
    """
    def record_for(uid, gid, groups, *, file_uid, file_gid, file_mode,
                   record_path):
        model = KernelModel(file_uid=file_uid, file_gid=file_gid,
                            file_mode=file_mode)
        rc = ue.run_drop_exec(uid=uid, gid=gid, groups=groups,
                              program="/opt/staged/exec-probe", args=[],
                              record_path=str(record_path), sys_layer=model)
        return rc, json.loads(Path(record_path).read_text(encoding="utf-8"))

    def spec_with(records):
        roles = []
        for role, stage, outcome in up.EXEC_STAGE_ROLES:
            uid = {"root": 0, "guard": uc.GUARD_UID, "core": uc.CORE_UID,
                   "wrong-uid": uc.WRONG_UID}[role]
            gid = {"root": 0, "guard": uc.GUARD_GID, "core": uc.CORE_GID,
                   "wrong-uid": uc.WRONG_GID}[role]
            roles.append({
                "role": role, "stage": stage, "expected": outcome,
                "uid": uid, "gid": gid,
                "rc": 0 if outcome == "allowed" else 126,
                "pre_exec": records[(role, stage)],
            })
        return {
            "mount": {"result": "ok"},
            "helper": {"source_sha256": "a" * 64, "staged_sha256": "a" * 64,
                       "source": "/usr/bin/true"},
            "cleanup": {"exec_root_gone": True, "client_root_gone": True},
            "roles": roles,
        }

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        records = {}
        # root: uid 0 keeps its own capabilities; the shim records them.
        rc, rec = record_for(0, 0, (uc.SHARED_GID,), file_uid=0,
                             file_gid=uc.SHARED_GID, file_mode=0o750,
                             record_path=tmp / "root.json")
        expect_eq(rc, 0, "C1: the root role reaches the execve")
        expect_eq(rec.get("expect"), "root",
                  "C1: the real root record declares expect=root")
        expect_eq(rec.get("expect_mask"), None,
                  "C1: the real root record carries a null expect_mask")
        expect(rec["caps_int"]["CapPrm"] != 0,
               "C1: the real root record carries a non-zero CapPrm")
        expect_eq(rec["caps_int"]["CapBnd"], 0,
                  "C1: the real root record still has an empty CapBnd")
        expect_eq(rec["caps_int"]["CapAmb"], 0,
                  "C1: the real root record still has an empty CapAmb")
        records[("root", "main")] = rec

        for role, uid, gid, groups, fgid in (
            ("guard", uc.GUARD_UID, uc.GUARD_GID, (), uc.SHARED_GID),
            ("core", uc.CORE_UID, uc.CORE_GID, (uc.SHARED_GID,), uc.SHARED_GID),
            ("wrong-uid", uc.WRONG_UID, uc.WRONG_GID, (), uc.WRONG_GID),
        ):
            rc, rec2 = record_for(uid, gid, groups, file_uid=0, file_gid=fgid,
                                  file_mode=0o750,
                                  record_path=tmp / f"{role}.json")
            expect_eq(rc, 0, f"C1: the {role} role reaches the execve")
            records[(role, "main" if role != "wrong-uid" else "main")] = rec2
            if role == "wrong-uid":
                rc3, rec3 = record_for(uid, gid, groups, file_uid=0,
                                       file_gid=uc.WRONG_GID, file_mode=0o750,
                                       record_path=tmp / "wrong-uid-client.json")
                records[("wrong-uid", "client")] = rec3

        # 61003 on the main stage is denied; give it the measured denial record.
        denied = dict(records[("wrong-uid", "main")])
        denied["exec_errno"] = errno.EACCES
        records[("wrong-uid", "main")] = denied

        good = up.exec_stage_verdict(spec_with(records))
        expect_eq(good["ok"], True,
                  "C1: the real root record passes (root is recorded, not stripped)")
        expect_eq(good["problems"], [],
                  "C1: the real record set has no problems")

        # A non-empty CapBnd or CapAmb on root is still a failure: the shim
        # always empties them, so a non-empty one means the mechanism did not run.
        for key in ("CapBnd", "CapAmb"):
            broken = dict(records)
            broken[("root", "main")] = {
                **records[("root", "main")],
                "caps_int": {**records[("root", "main")]["caps_int"], key: 1 << 21},
            }
            verdict = up.exec_stage_verdict(spec_with(broken))
            expect_eq(verdict["ok"], False,
                      f"C1: a non-empty root {key} is still a failure")
            expect(any(key in problem for problem in verdict["problems"]),
                   f"C1: the failure names root {key}")

        # A non-root row with a surviving capability is still a failure.
        for key in ("CapPrm", "CapEff", "CapInh", "CapBnd", "CapAmb"):
            broken = dict(records)
            broken[("core", "main")] = {
                **records[("core", "main")],
                "caps_int": {**records[("core", "main")]["caps_int"], key: 1 << 1},
            }
            verdict = up.exec_stage_verdict(spec_with(broken))
            expect_eq(verdict["ok"], False,
                      f"C1: a non-root {key} that is not empty still fails")

        # Root must still be *measured*: missing vectors are a failure, and a
        # root uid that is not 0 is a failure.
        broken = dict(records)
        caps = dict(records[("root", "main")]["caps_int"])
        caps.pop("CapPrm")
        broken[("root", "main")] = {**records[("root", "main")], "caps_int": caps}
        expect_eq(up.exec_stage_verdict(spec_with(broken))["ok"], False,
                  "C1: a root record without CapPrm is a failure")

        broken = dict(records)
        broken[("root", "main")] = {
            **records[("root", "main")], "uid": [uc.WRONG_UID] * 4}
        expect_eq(up.exec_stage_verdict(spec_with(broken))["ok"], False,
                  "C1: a root record whose uid is not 0 is a failure")

        broken = dict(records)
        broken[("root", "main")] = {
            **records[("root", "main")], "verified": False, "ok": False,
            "problems": ["mechanism unavailable"]}
        expect_eq(up.exec_stage_verdict(spec_with(broken))["ok"], False,
                  "C1: an unverified root record is still a failure")

        # The expectation must come from the reviewed role, not from the
        # record's own `expect` field: a non-root record that *claims*
        # expect=root must not be granted root's relaxed treatment.
        broken = dict(records)
        broken[("core", "main")] = {
            **records[("core", "main")], "expect": "root", "expect_mask": None,
            "caps_int": {**records[("core", "main")]["caps_int"],
                         "CapPrm": 1 << 1},
        }
        forged = up.exec_stage_verdict(spec_with(broken))
        expect_eq(forged["ok"], False,
                  "C1: a non-root record cannot claim the root expectation")
        expect(any("core/main" in problem for problem in forged["problems"]),
               "C1: the forged-expectation failure names core/main")

        # The relaxed treatment is bound to the reviewed uid-0 peer, not to the
        # role *name*: a row claiming role="root" with a non-zero uid must not
        # inherit it.
        broken = dict(records)
        base_root = dict(records[("root", "main")])
        base_root["uid"] = uc.WRONG_UID
        base_root["pre_exec"] = {**records[("root", "main")],
                                 "uid": [uc.WRONG_UID] * 4}
        broken[("root", "main")] = base_root
        expect_eq(up.exec_stage_verdict(spec_with(broken))["ok"], False,
                  "C1: role=root with a non-zero uid does not get the relaxation")

        # And the inverse: a root row must not be judged by a non-root record
        # shape (all zeros) as if that were the only acceptable state.
        zero_root = dict(records)
        zero_root[("root", "main")] = {
            **records[("root", "main")],
            "caps_int": {k: 0 for k in up.CAP_KEYS}}
        expect_eq(up.exec_stage_verdict(spec_with(zero_root))["ok"], True,
                  "C1: an all-zero root record is also acceptable")


def test_guard_capability_contract() -> None:
    """DECISIONS047: Guard attaches with exactly CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON.

    Team2 run 8 measured the Guard eBPF program being refused by the kernel
    verifier (`pointer arithmetic with it prohibited for !root`) with exactly
    CAP_BPF+CAP_NET_ADMIN, because pointer arithmetic on map/stack pointers needs
    `allow_ptr_leaks`, which needs CAP_PERFMON.  The recorded contract is now the
    triple, and it stays an **exact** mask: any extra or missing capability must
    still fail.
    """
    perfmon = 1 << 38
    bpf = 1 << 39
    net_admin = 1 << 12
    expected = bpf | net_admin | perfmon

    # The constants themselves.
    expect_eq(getattr(uc, "CAP_PERFMON", None), 38,
              "uid_config defines CAP_PERFMON = 38")
    expect_eq(up.GUARD_CAP_MASK, expected,
              "uid_probe.GUARD_CAP_MASK is CAP_BPF|CAP_NET_ADMIN|CAP_PERFMON")
    expect_eq(ue.EXPECTATIONS["guard"], expected,
              "uid_exec expects the Guard triple at the verified exec hop")

    # Core and the fixture keep zero capabilities -- unchanged by DECISIONS047.
    expect_eq(up.CORE_CAP_MASK, 0, "Core capability expectation is still zero")
    expect_eq(ue.EXPECTATIONS["zero"], 0,
              "every non-Guard dropped role still expects an empty mask")
    expect_eq(uc.FORBIDDEN_CAPS, (2, 19, 21),
              "the forbidden-capability list is unchanged")

    # The exact mask is accepted.
    guard = up.parse_proc_status(proc_status(uc.GUARD_UID, uc.GUARD_GID, [], expected))
    expect_eq(up.cap_problems(guard, up.GUARD_CAP_MASK), [],
              "the exact Guard triple is accepted")
    expect_eq(up.forbidden_caps_present(guard, up.GUARD_CAP_MASK), [],
              "no forbidden capability in the exact Guard triple")

    # Drift detection: missing CAP_PERFMON must fail (this is the run-8 mask).
    old_pair = bpf | net_admin
    stale = up.parse_proc_status(proc_status(uc.GUARD_UID, uc.GUARD_GID, [], old_pair))
    stale_problems = up.cap_problems(stale, up.GUARD_CAP_MASK)
    expect(stale_problems != [],
           "a Guard mask missing CAP_PERFMON fails (the run-8 mask is refused)")
    expect(any("CapBnd" in problem for problem in stale_problems),
           "the missing-CAP_PERFMON failure is reported per vector")

    # Drift detection: extra capabilities must fail.
    for index, name in ((21, "CAP_SYS_ADMIN"), (1, "CAP_DAC_OVERRIDE"),
                        (2, "CAP_DAC_READ_SEARCH"), (19, "CAP_SYS_PTRACE"),
                        (7, "CAP_SETUID"), (6, "CAP_SETGID"),
                        (8, "CAP_SETPCAP"), (13, "CAP_NET_RAW")):
        extra = up.parse_proc_status(
            proc_status(uc.GUARD_UID, uc.GUARD_GID, [], expected | (1 << index)))
        expect(up.cap_problems(extra, up.GUARD_CAP_MASK) != [],
               f"a Guard mask with extra {name} fails")

    # Drift detection: CAP_PERFMON alone is not enough.
    only_perfmon = up.parse_proc_status(
        proc_status(uc.GUARD_UID, uc.GUARD_GID, [], perfmon))
    expect(up.cap_problems(only_perfmon, up.GUARD_CAP_MASK) != [],
           "CAP_PERFMON present but CAP_BPF missing fails")
    perfmon_no_net = up.parse_proc_status(
        proc_status(uc.GUARD_UID, uc.GUARD_GID, [], bpf | perfmon))
    expect(up.cap_problems(perfmon_no_net, up.GUARD_CAP_MASK) != [],
           "CAP_PERFMON+CAP_BPF but CAP_NET_ADMIN missing fails")
    perfmon_no_bpf = up.parse_proc_status(
        proc_status(uc.GUARD_UID, uc.GUARD_GID, [], net_admin | perfmon))
    expect(up.cap_problems(perfmon_no_bpf, up.GUARD_CAP_MASK) != [],
           "CAP_PERFMON+CAP_NET_ADMIN but CAP_BPF missing fails")

    # Exact, not subset: a subset of the mask must not pass.
    subset = up.parse_proc_status(
        proc_status(uc.GUARD_UID, uc.GUARD_GID, [], net_admin))
    expect(up.cap_problems(subset, up.GUARD_CAP_MASK) != [],
           "a strict subset of the Guard mask fails (exact comparison, not subset)")
    expect_eq(len(up.cap_problems(subset, up.GUARD_CAP_MASK)), len(up.CAP_KEYS),
              "every capability vector is compared, not just the effective set")

    # The least-privilege gate still forbids the dangerous capabilities even
    # though CAP_PERFMON is now allowed.
    least = up.forbidden_caps_present(guard, up.GUARD_CAP_MASK)
    expect_eq(least, [], "the Guard triple contains no forbidden capability")
    for index, name in ((21, "CAP_SYS_ADMIN"), (19, "CAP_SYS_PTRACE"),
                        (2, "CAP_DAC_READ_SEARCH")):
        bad = up.parse_proc_status(
            proc_status(uc.GUARD_UID, uc.GUARD_GID, [], expected | (1 << index)))
        present = up.forbidden_caps_present(bad, up.GUARD_CAP_MASK)
        expect(name in present,
               f"the least-privilege gate still flags {name} on Guard")

    # The launch argv must ask for the triple, and must not have dropped the
    # original pair while adding it.
    guard_argv = uc.guard_launch_argv("/lab/bin/hydra-guard",
                                      f"{LAB}/guard/guard.toml", lab_root=LAB)
    for flag in ("--bounding-set=-all,+bpf,+net_admin,+perfmon",
                 "--inh-caps=+bpf,+net_admin,+perfmon",
                 "--ambient-caps=+bpf,+net_admin,+perfmon"):
        expect(flag in guard_argv, f"Guard argv carries {flag}")
    expect(not any("sys_admin" in item for item in guard_argv),
           "no CAP_SYS_ADMIN in the Guard argv")
    expect_eq(uc.launcher_problems(guard_argv, role="guard"), [],
              "the Guard launch shape still proves a verified exec decision")

    # The argv builder's own capability list agrees with the mask constant.
    for name in ("CAP_BPF", "CAP_NET_ADMIN", "CAP_PERFMON"):
        expect(getattr(uc, name, None) is not None,
               f"uid_config defines {name}")

    # A Guard mask expressed only through the old pair must be refused by the
    # live-gate path too, not just by the pure comparison.
    lab = build_lab(Path(tempfile.mkdtemp()), "tcp")
    try:
        (lab / "artifacts" / "proc" / "guard-status.txt").write_text(
            proc_status(uc.GUARD_UID, uc.GUARD_GID, [], old_pair))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_guard_caps_exact"][0], "FAIL",
                  "the live gate refuses a Guard without CAP_PERFMON")
        expect(any("CAP_PERFMON" in str(gates["uid_guard_caps_exact"][1])
                   or "CapBnd" in str(gates["uid_guard_caps_exact"][1])
                   for _ in (0,)),
               "the live gate names the capability shortfall")
    finally:
        pass


# ---------------------------------------------------------------------------
# Real product storage shape (round 12).
#
# Migration 0025_decoded_service_zstd.sql *drops* `traffic_flows` and
# `traffic_messages` and recreates those names as read-only VIEWS over
# `traffic_flows_zstd` / `traffic_messages_zstd`; `repository.rs` inserts only
# into the zstd tables.  The probe used to require `type='table'` for the legacy
# names, so against a real Core database it found nothing and reported 0 rows
# even when Core had ACKed 40 capture records.
# ---------------------------------------------------------------------------
MIGRATIONS = HERE.parent.parent.parent / "migrations"


def _register_hydra_sql(conn: sqlite3.Connection) -> None:
    """The two SQL functions the migrations and views call.

    `hydra_zstd`/`hydra_text` are registered by Core's own connection
    (apps/hydra-core/src/infrastructure/db/compression.rs).  The probe never
    reads the `data` column, but the migrations and the views reference these
    functions, so a faithful fixture has to provide them.
    """
    try:
        import zstandard  # noqa: PLC0415 - optional, keeps the suite dependency-free
    except ImportError:  # pragma: no cover - exercised only without zstandard
        conn.create_function("hydra_zstd", 1,
                             lambda value: b"\x00" + value.encode(),
                             deterministic=True)
        conn.create_function("hydra_text", 1,
                             lambda blob: bytes(blob)[1:].decode(),
                             deterministic=True)
        return
    compressor = zstandard.ZstdCompressor()
    decompressor = zstandard.ZstdDecompressor()
    conn.create_function("hydra_zstd", 1,
                         lambda value: compressor.compress(value.encode()),
                         deterministic=True)
    conn.create_function("hydra_text", 1,
                         lambda blob: decompressor.decompress(bytes(blob)).decode(),
                         deterministic=True)


def _product_shaped_database(path: Path, *, with_rows: bool) -> None:
    """Build a database by running the product's real migrations in order."""
    conn = sqlite3.connect(path)
    try:
        _register_hydra_sql(conn)
        for migration in sorted(MIGRATIONS.glob("*.sql")):
            conn.executescript(migration.read_text())
        if with_rows:
            conn.execute(
                "INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,"
                "client_ip,data) VALUES('f1','guard-tcp',1,'10.0.0.1',"
                "hydra_zstd('{\"client\":\"10.0.0.1\"}'))"
            )
            conn.execute(
                "INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,"
                "client_ip,data) VALUES('f2','other-service',2,'10.0.0.2',"
                "hydra_zstd('{\"client\":\"10.0.0.2\"}'))"
            )
            conn.execute(
                "INSERT INTO traffic_messages_zstd(id,flow_id,service_id,"
                "occurred_ms,data) VALUES('m1','f1','guard-tcp',1,"
                "hydra_zstd('{\"message\":1}'))"
            )
        conn.commit()
    finally:
        conn.close()


def test_db_snapshot_reads_product_storage() -> None:
    """The probe must read the tables the product actually writes.

    A zstd-only database is what Core produces after migration 0025.  Reporting
    0 rows there is the run-9 defect: 40 ACKed capture records and an empty
    traffic projection in the evidence.
    """
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "core.sqlite3"
        _product_shaped_database(database, with_rows=True)

        # Sanity: this really is the post-0025 shape.
        conn = sqlite3.connect(database)
        try:
            kinds = dict(conn.execute(
                "SELECT name,type FROM sqlite_master WHERE name IN "
                "('traffic_flows','traffic_messages','traffic_flows_zstd',"
                "'traffic_messages_zstd')"
            ).fetchall())
            stored = conn.execute(
                "SELECT count(*) FROM traffic_flows_zstd").fetchone()[0]
        finally:
            conn.close()
        expect_eq(kinds.get("traffic_flows"), "view",
                  "migration 0025 turns traffic_flows into a view")
        expect_eq(kinds.get("traffic_messages"), "view",
                  "migration 0025 turns traffic_messages into a view")
        expect_eq(kinds.get("traffic_flows_zstd"), "table",
                  "traffic_flows_zstd is the real table")
        expect_eq(stored, 2, "the fixture really stored two zstd flows")

        report = up.db_snapshot(str(database), "guard-tcp")
        expect(report["ok"], "the zstd-only snapshot succeeds",
               f"error={report.get('error')!r}")
        expect_eq(report["traffic_counts"].get("flows"), 1,
                  "zstd flows for the case service are counted")
        expect_eq(report["traffic_counts"].get("messages"), 1,
                  "zstd messages for the case service are counted")
        expect_eq(report["traffic_rows"], 2,
                  "zstd traffic_rows counts every stored flow")
        expect_eq(report["traffic_services"], ["guard-tcp", "other-service"],
                  "zstd services are listed")
        expect_eq(report.get("traffic_storage"), "zstd",
                  "the probe records which storage layout it read")

        # An empty (schema-only) database still reports 0 rather than erroring.
        empty = Path(tmp) / "empty.sqlite3"
        _product_shaped_database(empty, with_rows=False)
        blank = up.db_snapshot(str(empty), "guard-tcp")
        expect(blank["ok"], "an empty product database is readable",
               f"error={blank.get('error')!r}")
        expect_eq(blank["traffic_counts"].get("flows"), 0,
                  "an empty product database reports 0 flows")
        expect_eq(blank["traffic_counts"].get("messages"), 0,
                  "an empty product database reports 0 messages")
        expect_eq(blank["traffic_rows"], 0, "an empty product database reports 0 rows")
        expect_eq(blank["traffic_services"], [],
                  "an empty product database reports no services")
        expect_eq(blank.get("traffic_storage"), "zstd",
                  "an empty product database still names the storage it read")


def test_db_snapshot_legacy_layout_still_works() -> None:
    """A pre-0025 database (real legacy tables) must still be readable."""
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "legacy.sqlite3"
        conn = sqlite3.connect(database)
        try:
            conn.executescript((MIGRATIONS / "0001_identity.sql").read_text())
            conn.executescript((MIGRATIONS / "0003_traffic.sql").read_text())
            conn.execute(
                "INSERT INTO traffic_flows(id,service_id,occurred_ms,client_ip,data) "
                "VALUES('f1','guard-tcp',1,'10.0.0.1','x')"
            )
            conn.execute(
                "INSERT INTO traffic_messages(id,flow_id,service_id,occurred_ms,data) "
                "VALUES('m1','f1','guard-tcp',1,'x')"
            )
            conn.commit()
        finally:
            conn.close()
        report = up.db_snapshot(str(database), "guard-tcp")
        expect(report["ok"], "the legacy-layout snapshot succeeds",
               f"error={report.get('error')!r}")
        expect_eq(report["traffic_counts"].get("flows"), 1,
                  "legacy flows are counted when no zstd table exists")
        expect_eq(report["traffic_counts"].get("messages"), 1,
                  "legacy messages are counted when no zstd table exists")
        expect_eq(report["traffic_rows"], 1, "legacy traffic_rows is counted")
        expect_eq(report["traffic_services"], ["guard-tcp"],
                  "legacy services are listed")
        expect_eq(report.get("traffic_storage"), "legacy",
                  "the probe names the legacy layout it read")


def test_db_snapshot_never_double_counts() -> None:
    """With both layouts present the probe reads exactly one, deterministically."""
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "both.sqlite3"
        conn = sqlite3.connect(database)
        try:
            _register_hydra_sql(conn)
            conn.executescript((MIGRATIONS / "0001_identity.sql").read_text())
            conn.executescript((MIGRATIONS / "0003_traffic.sql").read_text())
            # A pre-0025 database that also gained the zstd tables.
            conn.executescript(
                "CREATE TABLE traffic_flows_zstd(seq INTEGER PRIMARY KEY "
                "AUTOINCREMENT,id TEXT UNIQUE NOT NULL,service_id TEXT NOT NULL,"
                "occurred_ms INTEGER NOT NULL,client_ip TEXT NOT NULL,"
                "data BLOB NOT NULL);"
                "CREATE TABLE traffic_messages_zstd(seq INTEGER PRIMARY KEY "
                "AUTOINCREMENT,id TEXT UNIQUE NOT NULL,flow_id TEXT NOT NULL,"
                "service_id TEXT NOT NULL,occurred_ms INTEGER NOT NULL,"
                "data BLOB NOT NULL);"
            )
            conn.execute(
                "INSERT INTO traffic_flows(id,service_id,occurred_ms,client_ip,data) "
                "VALUES('lf1','guard-tcp',1,'10.0.0.1','x')"
            )
            conn.execute(
                "INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,"
                "client_ip,data) VALUES('zf1','guard-tcp',1,'10.0.0.1',x'00')"
            )
            conn.commit()
        finally:
            conn.close()
        report = up.db_snapshot(str(database), "guard-tcp")
        expect(report["ok"], "the dual-layout snapshot succeeds",
               f"error={report.get('error')!r}")
        expect_eq(report.get("traffic_storage"), "zstd",
                  "the product layout wins when both are present")
        expect_eq(report["traffic_counts"].get("flows"), 1,
                  "flows are not summed across both layouts")
        expect_eq(report["traffic_rows"], 1,
                  "traffic_rows is not summed across both layouts")


def test_probe_table_set_matches_product_writes() -> None:
    """The probe must read the same table set the product inserts into.

    This is the anti-regression guard for the run-9 class of defect: if the
    product ever migrates its traffic storage again, this test fails instead of
    the harness silently measuring an empty table.
    """
    source = HERE.parent.parent.parent / "apps" / "hydra-core" / "src" / "modules" / \
        "traffic" / "repository.rs"
    expect(source.is_file(), "the product traffic repository is readable",
           f"missing: {source}")
    text = source.read_text(encoding="utf-8")
    import re  # noqa: PLC0415 - local to this source-level cross-check
    written = sorted(set(
        match.group(1)
        for match in re.finditer(r"INSERT INTO (traffic_[a-z_]+)", text)
    ))
    expect(written != [], "the repository contains traffic INSERT statements")
    # The repository also writes events and tombstones; the probe only claims
    # the flow/message pair, so assert those two are written and that neither
    # legacy flow/message table is.
    expect("traffic_flows_zstd" in written,
           "repository.rs inserts into traffic_flows_zstd")
    expect("traffic_messages_zstd" in written,
           "repository.rs inserts into traffic_messages_zstd")
    expect("traffic_flows" not in written,
           "no production path inserts into the legacy traffic_flows table")
    expect("traffic_messages" not in written,
           "no production path inserts into the legacy traffic_messages table")
    expect("INSERT INTO traffic_flows(" not in text,
           "no production path inserts into the legacy traffic_flows table")
    expect("INSERT INTO traffic_messages(" not in text,
           "no production path inserts into the legacy traffic_messages table")

    # The probe's primary storage pair is exactly the product's write set.
    primary_name, primary_flows, primary_messages = up.TRAFFIC_STORAGE[0]
    expect_eq((primary_name, primary_flows, primary_messages),
              ("zstd", "traffic_flows_zstd", "traffic_messages_zstd"),
              "the probe's primary storage is the product's write set")
    expect_eq(primary_flows in written and primary_messages in written, True,
              "both probe tables appear in the repository's INSERT statements")
    # And the fallback is the pre-0025 legacy pair, still present in the tree.
    fallback = [entry for entry in up.TRAFFIC_STORAGE if entry[0] == "legacy"]
    expect_eq(len(fallback), 1, "the probe keeps one legacy fallback layout")
    expect_eq((fallback[0][1], fallback[0][2]),
              ("traffic_flows", "traffic_messages"),
              "the fallback reads the pre-0025 legacy tables")
    migration = (MIGRATIONS / "0025_decoded_service_zstd.sql").read_text()
    expect("CREATE VIEW traffic_flows AS" in migration,
           "migration 0025 defines traffic_flows as a view")
    expect("CREATE TABLE traffic_flows_zstd" in migration,
           "migration 0025 defines traffic_flows_zstd as a table")


def test_negative_telemetry_semantics() -> None:
    """`uid_negative_no_telemetry` must be counter-stable but still strict.

    The gate's claim is that a negative/unauthorized peer produced no in-scope
    telemetry -- not that a global kernel loss counter never moved.  Run 9
    measured `kernel_unsupported_shape` 20 -> 18 -> 18 -> 19 across snapshots and
    18 -> 19 inside the 61004 window, so exact equality (and even a
    "no increase" rule) produced a false FAIL.  `loss` is a *global* kernel
    counter set; it is recorded, not judged.  The pass/fail evidence is the
    projected-row check plus the attributable Guard counters.
    """
    def loss(reason: str, count: int) -> list:
        # The producer's real shape (run-9 evidence).
        return [{"reason": "kernel_preview_truncated", "count": 6},
                {"reason": "kernel_scope_miss", "count": 2},
                {"reason": reason, "count": count}]

    def write_pair(lab_root: Path, tag: str, *, before_loss=None,
                   after_loss=None, after_overrides=None,
                   db_overrides: dict | None = None) -> None:
        before = json.loads(json.dumps(guard_view()))
        after = json.loads(json.dumps(guard_view()))
        if before_loss is not None:
            before["capture"]["loss"] = before_loss
        if after_loss is not None:
            after["capture"]["loss"] = after_loss
        after.update(after_overrides or {})
        (lab_root / "artifacts" / "api" / f"{tag}-before.json").write_text(
            json.dumps({"ok": True, "guard": before}))
        (lab_root / "artifacts" / "api" / f"{tag}-guard.json").write_text(
            json.dumps({"ok": True, "guard": after}))
        payload = db_negative("guard backend is not connected")
        payload.update(db_overrides or {})
        (lab_root / "artifacts" / "db" / f"{tag}.json").write_text(
            json.dumps(payload))

    tags = ("negative-61003", "negative-61004", "negative-0")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # (a) The run-9 shape: 18 -> 19 across the 61004 window must NOT fail.
        lab = build_lab(root / "increase", "tcp")
        for tag in tags:
            count = 19 if tag == "negative-61004" else 18
            write_pair(lab, tag,
                       before_loss=loss("kernel_unsupported_shape", 18),
                       after_loss=loss("kernel_unsupported_shape", count))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "PASS",
                  "a global kernel loss counter increasing is not a peer telemetry event")
        expect("kernel_unsupported_shape" in str(
            gates["uid_negative_no_telemetry"][1]),
            "the pass reason records the kernel counter movement")

        # (b) A non-monotonic reset must not fail either.
        lab = build_lab(root / "reset", "tcp")
        for tag in tags:
            write_pair(lab, tag,
                       before_loss=loss("kernel_unsupported_shape", 20),
                       after_loss=loss("kernel_unsupported_shape", 18))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "PASS",
                  "a kernel-side counter reset is not a telemetry event")
        expect("20->18" in str(gates["uid_negative_no_telemetry"][1]),
               "the pass reason records the reset direction")

        # (c) A real in-scope telemetry row from the peer must FAIL.
        lab = build_lab(root / "rows", "tcp")
        for tag in tags:
            write_pair(lab, tag, before_loss=loss("kernel_scope_miss", 2),
                       after_loss=loss("kernel_scope_miss", 2),
                       db_overrides={
                           "traffic_counts": {"flows": 1, "messages": 1},
                           "traffic_rows": 1,
                           "traffic_services": ["guard-tcp"],
                       })
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "FAIL",
                  "an in-scope traffic row from a negative peer fails the gate")
        expect("traffic evidence" in str(gates["uid_negative_no_telemetry"][1]),
               "the failure names the traffic evidence")

        # (d) A row in another service is still telemetry from the peer.
        lab = build_lab(root / "other-service", "tcp")
        for tag in tags:
            write_pair(lab, tag, db_overrides={
                "traffic_counts": {"flows": 0, "messages": 0},
                "traffic_rows": 1,
                "traffic_services": ["other-service"],
            })
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "FAIL",
                  "any projected row from the negative peer fails, not just in-scope")

        # (e) A stable window with no rows passes.
        lab = build_lab(root / "clean", "tcp")
        for tag in tags:
            write_pair(lab, tag, before_loss=loss("kernel_scope_miss", 2),
                       after_loss=loss("kernel_scope_miss", 2))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "PASS",
                  "an unchanged window with no rows passes")

        # (f) An attributable Guard counter increasing still fails.
        lab = build_lab(root / "dropped", "tcp")
        for tag in tags:
            write_pair(lab, tag, after_overrides={"dropped_telemetry_events": 3})
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "FAIL",
                  "dropped_telemetry_events increasing fails")

        # (g) rejected_flows increasing fails.
        lab = build_lab(root / "rejected", "tcp")
        for tag in tags:
            write_pair(lab, tag, after_overrides={"rejected_flows": 2})
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "FAIL",
                  "rejected_flows increasing fails")

        # (h) A durable_sequence advance during the window fails.
        lab = build_lab(root / "ack", "tcp")
        for tag in tags:
            write_pair(lab, tag)
            after_path = lab / "artifacts" / "api" / f"{tag}-guard.json"
            payload = json.loads(after_path.read_text())
            payload["guard"]["capture"]["durable_sequence"] = 21
            after_path.write_text(json.dumps(payload))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_negative_no_telemetry"][0], "FAIL",
                  "a durable_sequence advance during a negative probe fails")

        # (i) The loss parser tolerates a plain mapping too, without hiding it.
        expect_eq(up.__dict__ and True, True, "probe module importable")
        counts = vu._loss_counts({"loss": {"kernel_scope_miss": 4}})
        expect_eq(counts, {"kernel_scope_miss": 4},
                  "a mapping-shaped loss field is parsed")
        counts = vu._loss_counts({"loss": loss("kernel_scope_miss", 9)})
        expect_eq(counts.get("kernel_scope_miss"), 9,
                  "a list-shaped loss field is parsed")
        expect_eq(vu._loss_counts({"loss": "garbage"}), {},
                  "a malformed loss field yields no counts")


# ---------------------------------------------------------------------------
# `uid_capture_works`: bounded durability confirmation (round 13).
#
# Run 10 measured ONE Guard /status read that transiently reported
# durable=false / durable_sequence=0 / acked_floor=0 / spool_bytes=0 for an
# instance/epoch that 2 s later reported durable=true / seq=20, while the Core DB
# already held flows=5/messages=10/ack=20.  Mechanism (control.rs:57-70):
# `durable` is `spool.status().durable_seq > 0`, so a freshly created epoch is
# legitimately non-durable until its first records drain.
#
# The gate must therefore measure "capture BECOMES durable and Core projects the
# in-scope rows" over a bounded window, under one pinned identity, and must
# RECORD the transient rather than smoothing it away.
# ---------------------------------------------------------------------------
def _durable_sample(sequence: int = 20, *, instance: str = "guard-instance",
                    epoch: str = "guard-epoch", spool_hash: str = "85f010ab",
                    acked: int | None = None, spool_bytes: int | None = None,
                    durable: bool | None = None) -> dict:
    capture = {
        "durable": (sequence > 0) if durable is None else durable,
        "spool_epoch_id": epoch,
        "durable_sequence": sequence,
        "acked_floor": sequence if acked is None else acked,
        "degraded": False,
        "halted": False,
        "spool_path_hash": spool_hash,
        "spool_bytes": (sequence * 64) if spool_bytes is None else spool_bytes,
        "loss": [],
    }
    return {"ok": True, "instance_id": instance, "epoch_id": epoch,
            "capture": capture}


def _series(samples: list[tuple[int, dict]], *, bound_ms: int = 15000) -> dict:
    """Build the driver's `positive-durable-series.json` shape.

    `samples` is a list of (elapsed_ms, guard_view).
    """
    rows = []
    for elapsed, guard in samples:
        rows.append({"at_ms": 1000 + elapsed, "elapsed_ms": elapsed,
                     "ok": True, "guard": guard})
    first = samples[0][1]["capture"] if samples else {}
    last = samples[-1][1]["capture"] if samples else {}
    return {
        "ok": True,
        "bound_ms": bound_ms,
        "attempts": len(rows),
        "elapsed_ms": samples[-1][0] if samples else 0,
        "samples": rows,
        "first": {
            "durable": first.get("durable"),
            "durable_sequence": first.get("durable_sequence"),
        },
        "last": {
            "durable": last.get("durable"),
            "durable_sequence": last.get("durable_sequence"),
        },
    }


def test_capture_works_bounded_confirmation() -> None:
    """The four required directions of the bounded durability read."""
    def write_series(lab: Path, series: dict) -> None:
        (lab / "artifacts" / "api" / "positive-durable-series.json").write_text(
            json.dumps(series))

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # (a) The observed run-10 sequence: 0 at t=0, 20 at t=2000 ms.
        lab = build_lab(root / "transient", "tcp")
        write_series(lab, _series([
            (0, _durable_sample(0)),
            (2000, _durable_sample(20)),
        ]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "a 0-then-20 durability sequence within the bound passes")
        reason = str(gates["uid_capture_works"][1])
        expect("transient" in reason.lower(),
               "the pass reason records that a transient occurred")
        expect("0" in reason and "20" in reason,
               "the recorded transient names the observed 0 -> 20 transition")

        # The transient must also be recorded in a machine-readable field.
        series = json.loads(
            (lab / "artifacts" / "api" / "positive-durable-series.json").read_text())
        expect_eq(series["first"]["durable"], False,
                  "the series records the non-durable first sample")
        expect_eq(series["last"]["durable_sequence"], 20,
                  "the series records the confirmed sequence")

        # (b) Never durable inside the bound -> FAIL.
        lab = build_lab(root / "stuck", "tcp")
        write_series(lab, _series([
            (0, _durable_sample(0)),
            (1000, _durable_sample(0)),
            (3000, _durable_sample(0)),
        ]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "a durability that never becomes true inside the bound fails")
        expect("durable" in str(gates["uid_capture_works"][1]).lower(),
               "the failure names durability")

        # (c) Epoch changing mid-wait -> FAIL (identity is pinned).
        lab = build_lab(root / "epoch", "tcp")
        write_series(lab, _series([
            (0, _durable_sample(0, epoch="guard-epoch")),
            (2000, _durable_sample(20, epoch="different-epoch")),
        ]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an epoch change during the confirmation wait fails")
        expect("epoch" in str(gates["uid_capture_works"][1]).lower(),
               "the failure names the epoch")

        # (d) Instance changing mid-wait -> FAIL.
        lab = build_lab(root / "instance", "tcp")
        write_series(lab, _series([
            (0, _durable_sample(0, instance="guard-instance")),
            (2000, _durable_sample(20, instance="other-instance")),
        ]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an instance change during the confirmation wait fails")
        expect("instance" in str(gates["uid_capture_works"][1]).lower(),
               "the failure names the instance")

        # (e) Spool identity (path hash) changing mid-wait -> FAIL.
        lab = build_lab(root / "spool", "tcp")
        write_series(lab, _series([
            (0, _durable_sample(0, spool_hash="aaaa")),
            (2000, _durable_sample(20, spool_hash="bbbb")),
        ]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "a spool identity change during the wait fails")

        # (f) Core projection not matching -> FAIL even when Guard is durable.
        lab = build_lab(root / "projection", "tcp")
        write_series(lab, _series([(0, _durable_sample(20))]))
        (lab / "artifacts" / "db" / "positive.json").write_text(json.dumps({
            **db_positive("tcp"), "traffic_counts": {}, "traffic_rows": 0,
            "traffic_services": [],
        }))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "a durable Guard with an empty Core projection fails")

        # (g) ACK beyond the confirmed durable sequence -> FAIL.
        lab = build_lab(root / "ack-beyond", "tcp")
        write_series(lab, _series([(0, _durable_sample(20))]))
        (lab / "artifacts" / "db" / "positive.json").write_text(json.dumps({
            **db_positive("tcp"), "capture_ack": [
                {"spool_epoch_id": "guard-epoch",
                 "last_committed_sequence": 99, "updated_ms": 3}],
        }))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an ACK beyond the durable sequence fails")

        # (h) `spool_bytes` is RECORDED, not judged: the product reports 0 for a
        #     fully drained spool (all 8 run-10 snapshots, including durable ones).
        lab = build_lab(root / "drained-spool", "tcp")
        write_series(lab, _series([(0, _durable_sample(20, spool_bytes=0))]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "a drained spool (spool_bytes=0) with a durable sequence passes")
        expect("spool_bytes=0" in str(gates["uid_capture_works"][1]),
               "the reason records the measured spool_bytes for audit")

        # (i) A confirmed sample with zero acked_floor fails.
        lab = build_lab(root / "no-ack-floor", "tcp")
        write_series(lab, _series([(0, _durable_sample(20, acked=0))]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "a durable sample with zero acked_floor fails")

        # (j) A sample whose epoch disagrees with the Core capture_source row fails.
        lab = build_lab(root / "epoch-mismatch", "tcp")
        write_series(lab, _series([(0, _durable_sample(20, epoch="guard-epoch"))]))
        (lab / "artifacts" / "db" / "positive.json").write_text(json.dumps({
            **db_positive("tcp"), "capture_source": [
                {"epoch": "a-different-epoch", "backend_kind": "guard",
                 "instance_id": "guard-instance", "first_seen_ms": 1,
                 "last_seen_ms": 2}],
        }))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "a Guard epoch that disagrees with Core capture_source fails")

        # (k) An empty sample list is NOT RUN, never PASS.
        lab = build_lab(root / "empty-series", "tcp")
        write_series(lab, _series([]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "NOT RUN",
                  "an empty confirmation series is NOT RUN")

        # (l) Missing series falls back to the single pinned snapshot and still
        #     fails on a transient (no silent smoothing).
        lab = build_lab(root / "no-series", "tcp")
        (lab / "artifacts" / "api" / "positive-durable-series.json").unlink()
        (lab / "artifacts" / "api" / "positive-after.json").write_text(json.dumps({
            "ok": True, "guard": _durable_sample(0)}))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "without a series the single non-durable snapshot still fails")


def test_capture_works_advancing_series() -> None:
    """Round 14: Core agreement must use the LATEST durable sequence.

    Team2 run 11's UDP series pinned the first durable sample (seq 14 at
    1279 ms) while capture legitimately kept advancing to seq 16 at 12061 ms and
    14807 ms, inside the 15 s bound.  Core ACKed 16, and the round-13 gate
    compared ACK 16 against the frozen 14, reporting
    `ACK 16 is beyond the durable sequence 14` for a consistent product.

    The early stop exists to stop *sampling*, not to freeze the expected
    sequence: the Core agreement must compare against the maximum
    `durable_sequence` observed across the whole series.
    """
    def write_series(lab: Path, series: dict) -> None:
        (lab / "artifacts" / "api" / "positive-durable-series.json").write_text(
            json.dumps(series))

    # The exact run-11 UDP shape: 9 samples, first durable 14 at 1279 ms,
    # advancing to 16 at 12061 ms and 14807 ms; Core ACK 16.
    def udp_series(final_sequence: int = 16, *, advance_at: tuple[int, ...] = (12061, 14807),
                   instance: str = "90f80aaa-instance",
                   epoch: str = "10557d99-epoch",
                   late_instance: str | None = None,
                   late_epoch: str | None = None) -> dict:
        samples = [
            (2, _durable_sample(0, instance=instance, epoch=epoch)),
            (506, _durable_sample(0, instance=instance, epoch=epoch)),
        ]
        for elapsed in (1279, 2531, 4269, 6528, 9300):
            samples.append((elapsed, _durable_sample(14, instance=instance,
                                                     epoch=epoch)))
        for offset, elapsed in enumerate(advance_at):
            last = offset == len(advance_at) - 1
            samples.append((elapsed, _durable_sample(
                final_sequence,
                instance=(late_instance if last and late_instance else instance),
                epoch=(late_epoch if last and late_epoch else epoch))))
        return _series(samples)


    def udp_db(sequence: int = 16, *, instance: str = "90f80aaa-instance",
               epoch: str = "10557d99-epoch", ack: int | None = None) -> dict:
        """Core's positive snapshot for the same instance/epoch the series pins."""
        data = db_positive("udp", flows=2, messages=12,
                           sequence=sequence if ack is None else ack)
        data["capture_source"] = [{"epoch": epoch, "backend_kind": "guard",
                                   "instance_id": instance,
                                   "first_seen_ms": 1, "last_seen_ms": 2}]
        data["capture_ack"] = [{"spool_epoch_id": epoch,
                                "last_committed_sequence":
                                    sequence if ack is None else ack,
                                "updated_ms": 3}]
        return data

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # (a) The run-11 UDP series must PASS, and record BOTH sequences.
        lab = build_lab(root / "udp-advancing", "udp")
        write_series(lab, udp_series())
        (lab / "artifacts" / "db" / "positive.json").write_text(
            json.dumps(udp_db()))
        gates = evaluate(lab, "udp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "the run-11 UDP advancing series (14 -> 16, ACK 16) passes")
        reason = str(gates["uid_capture_works"][1])
        expect("16" in reason, "the pass reason reports the max durable sequence 16")
        expect("14" in reason,
               "the pass reason records the first durable sequence 14")
        expect("12061" in reason or "14807" in reason,
               "the pass reason records when capture advanced")
        expect("transient" in reason.lower(),
               "the advancing series is still recorded as a transient")

        # (b) ACK genuinely beyond the max durable must still FAIL.
        lab = build_lab(root / "udp-ack-beyond", "udp")
        write_series(lab, udp_series())
        (lab / "artifacts" / "db" / "positive.json").write_text(
            json.dumps(udp_db(ack=20)))
        gates = evaluate(lab, "udp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an ACK beyond the max durable sequence still fails")
        expect("20" in str(gates["uid_capture_works"][1])
               and "16" in str(gates["uid_capture_works"][1]),
               "the failure names ACK 20 and the max durable 16")

        # (c) The regression early-return hid: an identity change in a LATE
        #     sample, after the first durable one, must still FAIL.
        lab = build_lab(root / "late-epoch", "udp")
        write_series(lab, udp_series(late_epoch="different-epoch"))
        (lab / "artifacts" / "db" / "positive.json").write_text(
            json.dumps(udp_db()))
        gates = evaluate(lab, "udp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an epoch change after the first durable sample still fails")
        expect("epoch" in str(gates["uid_capture_works"][1]).lower(),
               "the late-epoch failure names the epoch")

        lab = build_lab(root / "late-instance", "udp")
        write_series(lab, udp_series(late_instance="other-instance"))
        (lab / "artifacts" / "db" / "positive.json").write_text(
            json.dumps(udp_db()))
        gates = evaluate(lab, "udp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "an instance change after the first durable sample still fails")
        expect("instance" in str(gates["uid_capture_works"][1]).lower(),
               "the late-instance failure names the instance")

        # (d) A series stuck at the first durable value with ACK == max PASSES.
        lab = build_lab(root / "udp-stuck-at-first", "udp")
        write_series(lab, _series([
            (2, _durable_sample(0)),
            (506, _durable_sample(0)),
            (1279, _durable_sample(14)),
            (2531, _durable_sample(14)),
            (9300, _durable_sample(14)),
        ]))
        (lab / "artifacts" / "db" / "positive.json").write_text(json.dumps(
            udp_db(sequence=14, instance="guard-instance",
                   epoch="guard-epoch")))
        gates = evaluate(lab, "udp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "a stuck-at-first-durable series with ACK == max passes")

        # (e) The bound still uses the FIRST durable sample's elapsed time: a
        #     first durability beyond the bound fails even if later samples are
        #     inside a larger bound.
        lab = build_lab(root / "first-durable-late", "udp")
        write_series(lab, _series([
            (2, _durable_sample(0)),
            (16000, _durable_sample(14)),
        ]))
        (lab / "artifacts" / "db" / "positive.json").write_text(json.dumps(
            udp_db(sequence=14, instance="guard-instance",
                   epoch="guard-epoch")))
        gates = evaluate(lab, "udp")
        expect_eq(gates["uid_capture_works"][0], "FAIL",
                  "durability first observed beyond the bound still fails")

        # (f) The TCP shape (durable 20 throughout) is unaffected.
        lab = build_lab(root / "tcp-stable", "tcp")
        write_series(lab, _series([
            (2, _durable_sample(0)),
            (528, _durable_sample(0)),
            (1289, _durable_sample(20)),
            (14806, _durable_sample(20)),
        ]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "the run-11 TCP stable series still passes")

        # (g) A durable series that never advances still reports no transient.
        lab = build_lab(root / "no-transient", "tcp")
        write_series(lab, _series([(0, _durable_sample(20))]))
        gates = evaluate(lab, "tcp")
        expect_eq(gates["uid_capture_works"][0], "PASS",
                  "a durable-at-first-sample series passes")
        expect("no transient" in str(gates["uid_capture_works"][1]),
               "a durable-at-first-sample series reports no transient")


# ---------------------------------------------------------------------------
# `uid_root_not_authorized`: both Core error shapes are accept-then-drop
# (round 15).
#
# `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs:252-292`
# persists exactly two strings:
#
#   * connect() fails  -> "guard backend is not connected"   (BARE: the
#     `: {error}` detail goes only to the in-memory tick error, never the row);
#   * status() fails   -> "guard status failed: <error>".
#
# Both are legitimate consequences of the Guard accepting the Unix connection and
# then dropping peer uid 0 (not allowed_core_uid 61002), so which one lands in
# the row is a race.  Run 12's UDP root probe hit the bare shape; the gate
# returned NOT RUN even though the OS probe proved accept-then-drop
# (connected_then_eof, bytes_sent=0, no source rows, no traffic rows).
#
# The gate must classify the shape from the OS evidence, without weakening what
# it proves: an actually-authorized peer still FAILS.
# ---------------------------------------------------------------------------
def test_root_not_authorized_both_core_shapes() -> None:
    BARE = "guard backend is not connected"
    DETAILED = 'guard status failed: status: Unknown, message: "transport error"'

    def write_peer(lab: Path, *, last_error: str, category: str = "connected_then_eof",
                   bytes_sent: int = 0, guard_source_rows: int = 0,
                   traffic_rows: int = 0, traffic_counts: dict | None = None,
                   uid: int = 0, gid: int = 0, groups: tuple[int, ...] = (uc.SHARED_GID,)
                   ) -> None:
        payload = db_negative(last_error)
        payload["guard_source_rows"] = guard_source_rows
        payload["traffic_rows"] = traffic_rows
        payload["traffic_counts"] = traffic_counts or {}
        if traffic_rows:
            payload["traffic_services"] = [uc.SERVICE_IDS["tcp"]]
        (lab / "artifacts" / "db" / "negative-0.json").write_text(json.dumps(payload))
        (lab / "artifacts" / "connect" / "negative-0.json").write_text(json.dumps({
            "path": f"{LAB}/run/guard.sock",
            "lab_root": LAB,
            "category": category,
            "errno": None,
            "connected": category in ("connected_open", "connected_then_eof"),
            "bytes_sent": bytes_sent,
            "timeout_ms": 2000,
            "identity": {"uid": uid, "euid": uid, "gid": gid, "egid": gid,
                         "groups": list(groups)},
            "at": "2026-12-05T00:00:00Z",
        }))

    def verdict(lab: Path) -> tuple[str, str]:
        return evaluate(lab, "tcp")["uid_root_not_authorized"]

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # (a) The run-12 UDP shape: bare string + OS accept-then-drop => PASS.
        lab = build_lab(root / "bare-pass", "tcp")
        write_peer(lab, last_error=BARE)
        result = verdict(lab)
        expect_eq(result[0], "PASS",
                  "bare connect failure + OS accept-then-drop is a drop")
        expect("accept" in str(result[1]).lower() or "drop" in str(result[1]).lower(),
               "the pass reason names the accept-then-drop path")
        expect("not connected" in str(result[1]).lower(),
               "the pass reason names the bare Core shape it accepted")

        # (b) connected_open is the same claim.
        lab = build_lab(root / "bare-open", "tcp")
        write_peer(lab, last_error=BARE, category="connected_open")
        expect_eq(verdict(lab)[0], "PASS",
                  "bare connect failure + connected_open is also a drop")

        # (c) Application bytes were sent => FAIL (nothing may be authorized).
        lab = build_lab(root / "bytes", "tcp")
        write_peer(lab, last_error=BARE, bytes_sent=64)
        result = verdict(lab)
        expect_eq(result[0], "FAIL", "a bare shape with bytes_sent > 0 fails")
        expect("bytes" in str(result[1]).lower(),
               "the bytes failure names the sent bytes")

        # (d) A Guard capture_source row was written => FAIL.
        lab = build_lab(root / "source-row", "tcp")
        write_peer(lab, last_error=BARE, guard_source_rows=1)
        result = verdict(lab)
        expect_eq(result[0], "FAIL",
                  "a bare shape with guard_source_rows > 0 fails")
        expect("capture_source" in str(result[1]),
               "the source-row failure names the capture_source row")

        # (e) A projected traffic row exists => FAIL.
        lab = build_lab(root / "traffic-row", "tcp")
        write_peer(lab, last_error=BARE, traffic_rows=1,
                   traffic_counts={"flows": 1, "messages": 1})
        result = verdict(lab)
        expect_eq(result[0], "FAIL", "a bare shape with traffic_rows > 0 fails")
        expect("traffic" in str(result[1]).lower(),
               "the traffic failure names the traffic evidence")

        # (f) The OS never opened the socket => FAIL, not NOT RUN and not PASS.
        lab = build_lab(root / "refused", "tcp")
        write_peer(lab, last_error=BARE, category="refused")
        result = verdict(lab)
        expect_eq(result[0], "FAIL",
                  "a bare shape with an OS refusal fails as not-authorized-path")

        lab = build_lab(root / "unavailable", "tcp")
        write_peer(lab, last_error=BARE, category="unavailable")
        expect_eq(verdict(lab)[0], "FAIL",
                  "a bare shape with no listener fails as not-authorized-path")

        # (g) The status-failure shape still PASSES under the same conditions.
        lab = build_lab(root / "detailed-pass", "tcp")
        write_peer(lab, last_error=DETAILED)
        expect_eq(verdict(lab)[0], "PASS",
                  "the status-failure shape still passes")

        # ... and still fails when the peer was actually authorized.
        lab = build_lab(root / "detailed-authorized", "tcp")
        write_peer(lab, last_error=DETAILED)
        payload = json.loads(
            (lab / "artifacts" / "db" / "negative-0.json").read_text())
        payload["backend_guard"] = {"kind": "guard", "desired_revision": 1,
                                    "applied_revision": 1, "connected": True,
                                    "last_error": None}
        (lab / "artifacts" / "db" / "negative-0.json").write_text(json.dumps(payload))
        expect_eq(verdict(lab)[0], "FAIL",
                  "an authorized root peer still fails")

        # (h) The status-failure shape with a traffic row still fails.
        lab = build_lab(root / "detailed-traffic", "tcp")
        write_peer(lab, last_error=DETAILED, traffic_rows=1,
                   traffic_counts={"flows": 1, "messages": 1})
        expect_eq(verdict(lab)[0], "FAIL",
                  "the status-failure shape with a traffic row fails")

        # (i) Regression: both Core shapes are classified from the SAME evidence.
        #     Only the persisted string differs; the verdict must not depend on it.
        shapes = {}
        for label, error in (("bare", BARE), ("detailed", DETAILED)):
            lab = build_lab(root / f"same-evidence-{label}", "tcp")
            write_peer(lab, last_error=error)
            shapes[label] = verdict(lab)
        expect_eq(shapes["bare"][0], shapes["detailed"][0],
                  "both Core shapes get the same verdict from identical OS evidence")
        expect_eq(shapes["bare"][0], "PASS",
                  "and that shared verdict is PASS for a real accept-then-drop")

        # (j) The classifier itself still distinguishes the two shapes and
        #     reports the bare one as a connect failure (classification unchanged).
        expect_eq(up.classify_probe({"connected": False, "last_error": BARE}),
                  "refused_connect",
                  "the bare string classifies as a connect failure")
        expect_eq(up.classify_probe({"connected": False, "last_error": DETAILED}),
                  "refused_status",
                  "the detailed string classifies as a status failure")
        expect_eq(up.bare_connect_failure({"last_error": BARE}), True,
                  "the bare shape is recognised as detail-free")
        expect_eq(up.bare_connect_failure({"last_error": DETAILED}), False,
                  "the detailed shape is not detail-free")
        expect_eq(up.bare_connect_failure(
            {"last_error": "guard backend is not connected: No such file"}),
            False,
            "a connect failure WITH detail is not the bare shape")
        expect_eq(up.bare_connect_failure(None), False,
                  "a missing row is not the bare shape")


def main() -> int:
    for test in (
        test_authorization,
        test_probe_classification,
        test_capabilities,
        test_guard_capability_contract,
        test_config,
        test_launch_argv,
        test_secret_scanner,
        test_stat_and_access,
        test_copies_and_manifest,
        test_db_snapshot,
        test_db_snapshot_reads_product_storage,
        test_db_snapshot_legacy_layout_still_works,
        test_db_snapshot_never_double_counts,
        test_probe_table_set_matches_product_writes,
        test_negative_telemetry_semantics,
        test_capture_works_bounded_confirmation,
        test_capture_works_advancing_series,
        test_gates_all_pass,
        test_gates_refuse,
        test_status_contract,
        test_acceptance_and_bindings,
        test_driver_dry_run,
        test_real_capture_ack_schema,
        test_collision_probe,
        test_connect_probe_pure,
        test_negative_gate_requires_os_connect,
        test_root_not_authorized_both_core_shapes,
        test_source_manifest_full_binding,
        test_artifact_pins_trusted_constants,
        test_private_ns_mount_gate,
        test_host_attestation_two_phase,
        test_binding_requires_artifacts,
        test_core_argv_group_semantics,
        test_capture_gate_uses_db_cursor,
        test_self_identity_and_numeric_verify,
        test_fixture_launch_argv,
        test_host_capture_verify,
        test_exec_stage_decisions,
        test_root_row_record_is_judged_by_role,
        test_exec_shim_readiness_marker,
        test_exec_shim_cli_contract,
        test_launch_argv_capability_verified,
        test_in_process_drop_verification,
        test_exec_shim_real_proc_parsing,
        test_exec_shim_capability_semantics,
        test_exec_shim_refuses_unverified_state,
        test_exec_shim_cli_and_real_fail_closed,
    ):
        test()
    print(f"\n{CHECKS} checks, {FAILS} failed")
    return 0 if FAILS == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())