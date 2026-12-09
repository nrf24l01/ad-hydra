#!/usr/bin/env python3
"""Read-only Guard/Core restart-lifecycle evidence evaluator.

This module is the machine verifier for the isolated TB-02b lifecycle stage. It
never starts Hydra, never opens a listener, and never writes to the lab SQLite
database. It has three jobs:

* read the authenticated Core ``GET /api/v1/system/guard`` view;
* read the lab SQLite database with ``mode=ro`` (epoch-scoped capture metadata);
* evaluate the per-case gates and the phase-gate acceptance contract.

The runtime path is team1-only and is documented in ``README.md``. The pure
tests in ``test_lifecycle.py`` exercise the evaluator, SQL, gate contract and
refusal/planning logic without a network, a mount, a process or a real DB.

Standard library only. The only external program used at runtime is ``zstd``
(read-only diagnostics); the repository already documents that a plain SQLite
connection cannot call Core's Rust-registered ``hydra_text`` function and that a
read-only verifier must query the ``_zstd`` base table or shell out to
``zstd -d`` (``docs/multi-backend-gate3-diagnosis.md`` §5b). The UDF below is
that sanctioned read-only decoder. When ``zstd`` is absent, the preflight gate
``zstd_present`` is NOT RUN and the case cannot be accepted.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Approved artifact identity (bounded validation only; not a release approval).
# ---------------------------------------------------------------------------

CURRENT_GUARD_SHA = "6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
OLD_GUARD_SHA = "4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f"
APPROVED_CORE_SHA = "89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd"
APPROVED_OBJECT_SHA = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
APPROVED_CONFIG_SHA = "705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33"
APPROVED_PROBE_SHA = "6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2"
APPROVED_GUARD_SHAS = {CURRENT_GUARD_SHA, OLD_GUARD_SHA}
TRANSPORT = "tcp"

CASES = (
    "guard_restart_same_epoch",
    "guard_restart_new_epoch",
    "guard_restart_new_epoch_empty_spool",
    "core_restart",
    "upgrade_in_place",
)
EPOCH_RESET_CASES = {
    "guard_restart_new_epoch",
    "guard_restart_new_epoch_empty_spool",
    "upgrade_in_place",
}
ALLOWED_PHASES = ("preflight", "lifecycle", "postflight")
ALLOWED_RESULTS = ("PASS", "FAIL", "NOT RUN", "SKIP")
MAX_SAMPLES = 200
MAX_DB_ROWS = 20_000
MAX_SEQ_BUCKETS = 4_096

# ---------------------------------------------------------------------------
# Gate contract.
#
# The shell records every gate exactly once. The Python evaluator records the
# Python-owned gates through `gates`; `cases.sh` appends those rows with
# `record lifecycle <gate> <result> <reason>`. The constants below are mirrored
# literally in test_lifecycle.py (a drift test), and `test_shell.sh` checks that
# every shell-owned name is emitted by the shell source.
# ---------------------------------------------------------------------------

PREFLIGHT_GATES = (
    "glibc_2_39_or_newer",
    "kernel_6_6_or_newer",
    "bpftool_present",
    "unshare_present",
    "zstd_present",
    "core_binary",
    "guard_binary",
    "guard_example_config",
    "load_helper_present",
    "load_helper_binary",
    "load_helper_arch",
    "load_helper_glibc",
    "lab_subnet_free",
    "preflight_gate",
)

COMMON_SHELL_CONTRACT = (
    ("case_selected",),
    ("staged_identity_before",),
    ("staged_identity_after",),
    ("staged_identity_unchanged",),
    ("mount_namespace_private",),
    ("netns_mount_owned", "netns_mount_preexisting"),
    ("isolated_netns",),
    ("case_config_render",),
    ("guard_config_single_service",),
    ("guard_config_check",),
    ("fixture_server_ready",),
    ("guard_connected_ready",),
    ("lab_user_bootstrapped",),
    ("core_uid_matches_allowed",),
    ("core_api_ready",),
    ("setup_capture_rows",),
    ("setup_ack_advanced",),
    ("epoch_before_recorded",),
    ("host_hygiene_operator",),
)

CASE_SHELL_CONTRACT = {
    "guard_restart_same_epoch": (
        ("guard_stopped_clean",),
        ("guard_restarted",),
        ("new_guard_pid_owned",),
        ("core_survives_guard_restart",),
        ("fixture_round_trip_after_restart",),
    ),
    "guard_restart_new_epoch": (
        ("guard_build_supports_new_epoch",),
        ("guard_stopped_clean",),
        ("guard_restarted",),
        ("new_guard_pid_owned",),
        ("spool_reset_lab_owned",),
        ("core_survives_guard_restart",),
        ("fixture_round_trip_new_epoch",),
    ),
    "guard_restart_new_epoch_empty_spool": (
        ("guard_build_supports_new_epoch",),
        ("guard_stopped_clean",),
        ("guard_restarted",),
        ("new_guard_pid_owned",),
        ("spool_reset_lab_owned",),
        ("core_survives_guard_restart",),
        ("fixture_round_trip_empty_spool",),
    ),
    "core_restart": (
        ("core_stopped_clean",),
        ("core_restarted",),
        ("core_pid_replaced_owned",),
        ("guard_survives_core_restart",),
        ("fixture_round_trip_after_core_restart",),
    ),
    "upgrade_in_place": (
        ("guard_build_supports_new_epoch",),
        ("guard_new_binary_verified",),
        ("guard_stopped_clean",),
        ("guard_restarted",),
        ("new_guard_pid_owned",),
        ("core_survives_guard_restart",),
        ("fixture_round_trip_upgrade",),
    ),
}

COMMON_PY_GATES = (
    "guard_object_sha_matches",
    "guard_inspection_modes_observe_only",
    "guard_epoch_matches_spool_epoch_file",
    "guard_instance_matches_capture_source",
)

CASE_PY_GATES = {
    "guard_restart_same_epoch": (
        "same_epoch_preserved",
        "instance_id_preserved",
        "durable_sequence_preserved",
        "ack_floor_preserved",
        "applied_revision_preserved",
        "resume_from_committed_cursor",
        "no_duplicate_rows",
        "no_epoch_change_loss",
        "capture_source_single_row",
        "identity_matches_after_restart",
    ),
    "guard_restart_new_epoch": (
        "new_epoch_observed",
        "new_epoch_rows_present",
        "first_new_epoch_sequence_is_one",
        "epoch_change_loss_present_exactly_once",
        "epoch_change_loss_is_marker_not_count",
        "old_epoch_not_acked",
        "capture_source_one_row_per_epoch",
        "no_silent_merge",
        "stream_not_refused",
        "new_epoch_identity_matches",
    ),
    "guard_restart_new_epoch_empty_spool": (
        "empty_spool_epoch_observed",
        "empty_spool_idle_no_error",
        "empty_spool_no_premature_ack",
        "empty_spool_no_reset_before_event",
        "first_batch_after_reset_seq_one",
        "reset_row_present_with_first_batch",
        "old_epoch_not_acked",
        "no_duplicate_rows",
        "new_epoch_identity_matches",
    ),
    "core_restart": (
        "core_restart_persisted_epoch",
        "core_restart_resume_from_committed_cursor",
        "core_restart_no_duplicate_rows",
        "core_restart_ack_advances",
        "core_restart_no_epoch_change",
        "capture_continued_while_core_down",
        "core_restart_no_loss",
        "core_restart_identity_matches",
    ),
    "upgrade_in_place": (
        "upgrade_binary_hash_changed",
        "upgrade_staged_artifact_untouched",
        "upgrade_state_preserved",
        "upgrade_applied_revision_truthful",
        "upgrade_capture_works",
        "upgrade_epoch_contract_explicit",
        # Focused upgrade evidence: the upgrade must preserve the committed
        # state without duplicates, loss or an ACK above the durable watermark.
        "upgrade_no_duplicate_rows",
        "upgrade_no_extra_loss",
        "upgrade_ack_advances_within_durable",
        "bad_config_refused",
        "bad_config_rollback_state_preserved",
    ),
}

POSTFLIGHT_GATES = (
    "owned_resources_released",
    "no_unowned_lab_process",
    "netns_dir_cleanup",
    "production_pids_unchanged",
    "production_listeners_unchanged",
    "production_iptables_unchanged",
    "production_nft_unchanged",
    "production_bpf-progs_unchanged",
    "production_bpf-links_unchanged",
    "production_bpf-net_unchanged",
    "production_qdisc_unchanged",
    "production_mounts_unchanged",
    "no_stale_lab_mount",
)


def required_contract(case: str) -> list[tuple[str, tuple[str, ...]]]:
    """Ordered phase/gate contract for one case. Alternatives are one branch."""
    if case not in CASES:
        raise ValueError(f"unknown case: {case!r}")
    rows: list[tuple[str, tuple[str, ...]]] = [
        ("preflight", (gate,)) for gate in PREFLIGHT_GATES
    ]
    for alternatives in COMMON_SHELL_CONTRACT:
        rows.append(("lifecycle", alternatives))
    for alternatives in CASE_SHELL_CONTRACT[case]:
        rows.append(("lifecycle", alternatives))
    for gate in COMMON_PY_GATES:
        rows.append(("lifecycle", (gate,)))
    for gate in CASE_PY_GATES[case]:
        rows.append(("lifecycle", (gate,)))
    for gate in POSTFLIGHT_GATES:
        rows.append(("postflight", (gate,)))
    return rows


def gate_specs(case: str, phase: str) -> list[str]:
    """Print-friendly gate specs for one phase (alternatives joined by ``|``)."""
    if phase not in ALLOWED_PHASES:
        raise ValueError(f"unknown phase: {phase!r}")
    return [
        "|".join(alternatives)
        for expected_phase, alternatives in required_contract(case)
        if expected_phase == phase
    ]


def all_gate_specs(case: str) -> list[str]:
    return ["|".join(alternatives) for _phase, alternatives in required_contract(case)]


SHELL_GATE_NAMES = tuple(
    name
    for alternatives in (
        *COMMON_SHELL_CONTRACT,
        *[item for case in CASES for item in CASE_SHELL_CONTRACT[case]],
    )
    for name in alternatives
)

# ---------------------------------------------------------------------------
# Case planning / refusal (pure; no process, network or filesystem mutation).
# ---------------------------------------------------------------------------

CASE_STEPS = {
    "guard_restart_same_epoch": (
        "preflight",
        "staged_identity_before",
        "private_mount_namespace",
        "create_netns",
        "render_config",
        "check_config",
        "start_fixture",
        "start_guard",
        "start_core",
        "bootstrap_user",
        "wait_guard_connected",
        "run_client_before",
        "wait_rows_before",
        "wait_ack_before",
        "snapshot_before",
        "stop_guard",
        "start_guard_same_artifact",
        "wait_guard_same_epoch",
        "idle_window_same_epoch",
        "run_client_after",
        "wait_rows_after",
        "snapshot_after",
        "evaluate_gates",
        "staged_identity_after",
        "host_hygiene",
        "cleanup",
    ),
    "guard_restart_new_epoch": (
        "preflight",
        "staged_identity_before",
        "private_mount_namespace",
        "create_netns",
        "render_config",
        "check_config",
        "start_fixture",
        "start_guard",
        "start_core",
        "bootstrap_user",
        "wait_guard_connected",
        "run_client_before",
        "wait_rows_before",
        "wait_ack_before",
        "snapshot_before",
        "stop_guard",
        "reset_spool",
        "start_guard_new_epoch",
        "wait_guard_new_epoch",
        "run_client_new_epoch",
        "wait_rows_new_epoch",
        "snapshot_after",
        "evaluate_gates",
        "staged_identity_after",
        "host_hygiene",
        "cleanup",
    ),
    "guard_restart_new_epoch_empty_spool": (
        "preflight",
        "staged_identity_before",
        "private_mount_namespace",
        "create_netns",
        "render_config",
        "check_config",
        "start_fixture",
        "start_guard",
        "start_core",
        "bootstrap_user",
        "wait_guard_connected",
        "run_client_before",
        "wait_rows_before",
        "wait_ack_before",
        "snapshot_before",
        "stop_guard",
        "reset_spool",
        "start_guard_new_epoch",
        "wait_guard_empty_spool",
        "idle_window_empty_spool",
        "run_client_empty_spool",
        "wait_rows_new_epoch",
        "snapshot_after",
        "evaluate_gates",
        "staged_identity_after",
        "host_hygiene",
        "cleanup",
    ),
    "core_restart": (
        "preflight",
        "staged_identity_before",
        "private_mount_namespace",
        "create_netns",
        "render_config",
        "check_config",
        "start_fixture",
        "start_guard",
        "start_core",
        "bootstrap_user",
        "wait_guard_connected",
        "run_client_before",
        "wait_rows_before",
        "wait_ack_before",
        "snapshot_before",
        "stop_core",
        "wait_core_exit",
        "run_client_during_core_down",
        "wait_spool_durable",
        "start_core_same_db",
        "wait_core_api",
        "wait_guard_after_core",
        "run_client_after",
        "wait_rows_after",
        "snapshot_after",
        "evaluate_gates",
        "staged_identity_after",
        "host_hygiene",
        "cleanup",
    ),
    "upgrade_in_place": (
        "preflight",
        "staged_identity_before",
        "private_mount_namespace",
        "create_netns",
        "render_config",
        "check_config",
        "start_fixture",
        "start_guard",
        "start_core",
        "bootstrap_user",
        "wait_guard_connected",
        "run_client_before",
        "wait_rows_before",
        "wait_ack_before",
        "snapshot_before",
        "verify_new_guard",
        "stop_guard",
        "start_new_guard",
        "wait_guard_upgrade",
        "run_client_after",
        "wait_rows_after",
        "bad_config_check",
        "snapshot_after",
        "evaluate_gates",
        "staged_identity_after",
        "host_hygiene",
        "cleanup",
    ),
}


def load_guard_manifest(path: str | None) -> dict | None:
    """Read the operator-supplied approved artifact manifest, read-only."""
    if not path:
        return None
    try:
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return {"error": f"approved manifest unreadable: {error}", "path": path}
    artifacts = data.get("artifacts") or {}
    guard_new = (artifacts.get("guard_new") or {}).get("sha256")
    old_guard = (artifacts.get("old_guard_historical") or {}).get("sha256")
    reviewed = data.get("reviewed_sources") or {}
    epoch_supported = bool(data.get("guard_epoch_reset_supported")) or (
        "apps/hydra-guard/src/grpc/telemetry.rs" in reviewed
    )
    return {
        "path": path,
        "sha256": hashlib_sha256(raw),
        "guard_new_sha256": guard_new,
        "old_guard_sha256": old_guard,
        "epoch_reset_supported": epoch_supported,
        "guard_new_bytes": (artifacts.get("guard_new") or {}).get("bytes"),
        "embedded_object_sha256": (artifacts.get("guard_new") or {}).get(
            "embedded_object_sha256"
        ),
    }


def case_support(
    case: str,
    guard_sha: str | None,
    guard_new_sha: str | None = None,
    manifest: dict | None = None,
) -> dict:
    """Decide whether the selected case may run on the supplied artifacts.

    This is the harness precondition, not a product verdict. An old pre-fix
    Guard is refused for the epoch-reset cases; an upgrade without a distinct
    approved old/new pair is explicitly NOT RUN, never a same-artifact swap.
    """
    if case not in CASES:
        return {
            "supported": False,
            "reason": f"unknown case: {case}",
            "epoch_reset_required": False,
            "transport": TRANSPORT,
        }
    if not guard_sha:
        return {
            "supported": False,
            "reason": "no Guard SHA-256 supplied",
            "epoch_reset_required": case in EPOCH_RESET_CASES,
            "transport": TRANSPORT,
        }
    if manifest and manifest.get("error"):
        return {
            "supported": False,
            "reason": manifest["error"],
            "epoch_reset_required": case in EPOCH_RESET_CASES,
            "transport": TRANSPORT,
        }

    manifest_guard = (manifest or {}).get("guard_new_sha256")
    approved_guard = guard_sha in APPROVED_GUARD_SHAS or (
        bool(manifest_guard) and guard_sha == manifest_guard
    )
    if not approved_guard:
        return {
            "supported": False,
            "reason": f"Guard SHA-256 {guard_sha} is not an approved artifact",
            "epoch_reset_required": case in EPOCH_RESET_CASES,
            "transport": TRANSPORT,
        }

    if case not in EPOCH_RESET_CASES:
        return {
            "supported": True,
            "reason": "build-independent same-epoch/Core-restart case",
            "epoch_reset_required": False,
            "transport": TRANSPORT,
        }

    if case == "upgrade_in_place":
        if not guard_new_sha:
            return {
                "supported": False,
                "reason": (
                    "no distinct approved old/new Guard pair supplied; "
                    "upgrade_in_place is NOT RUN (a same-artifact restart is not an upgrade)"
                ),
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        if guard_new_sha == guard_sha:
            return {
                "supported": False,
                "reason": (
                    "old and new Guard hashes are identical; "
                    "a same-artifact restart is not an upgrade"
                ),
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        if guard_new_sha == OLD_GUARD_SHA:
            # The known pre-fix build is never the post-upgrade serving build:
            # that would be a downgrade to the stale-epoch defect.
            return {
                "supported": False,
                "reason": (
                    "the new Guard is the known pre-fix 4438e6f0 build; an upgrade "
                    "must install the reviewed post-fix build"
                ),
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        if manifest is None:
            return {
                "supported": False,
                "reason": (
                    "no approved Guard manifest supplied; cannot prove the new Guard "
                    "is a reviewed build"
                ),
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        if not manifest_guard or manifest_guard != guard_new_sha:
            return {
                "supported": False,
                "reason": (
                    "new Guard SHA-256 does not match the approved manifest "
                    f"({guard_new_sha} != {manifest_guard})"
                ),
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        approved_old = {CURRENT_GUARD_SHA, OLD_GUARD_SHA}
        if manifest.get("old_guard_sha256"):
            approved_old.add(manifest["old_guard_sha256"])
        if guard_sha not in approved_old:
            return {
                "supported": False,
                "reason": f"old Guard SHA-256 {guard_sha} is not approved",
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        if not manifest.get("epoch_reset_supported"):
            return {
                "supported": False,
                "reason": "approved manifest does not evidence the stale-epoch fix",
                "epoch_reset_required": True,
                "transport": TRANSPORT,
            }
        return {
            "supported": True,
            "reason": "distinct approved old/new Guard pair with epoch-reset evidence",
            "epoch_reset_required": True,
            "transport": TRANSPORT,
        }

    # Cases 2 and 3: the epoch-reset behavior must be evidenced by the build.
    if guard_sha == OLD_GUARD_SHA:
        return {
            "supported": False,
            "reason": (
                "Guard 4438e6f0 predates the reviewed stale-epoch fix; "
                "supply the reviewed post-fix build (cases 2/3 are refused, not run)"
            ),
            "epoch_reset_required": True,
            "transport": TRANSPORT,
        }
    if guard_sha == CURRENT_GUARD_SHA:
        return {
            "supported": True,
            "reason": "Guard 6f835ffa is the reviewed post-fix build",
            "epoch_reset_required": True,
            "transport": TRANSPORT,
        }
    if manifest and guard_sha == manifest_guard and manifest.get("epoch_reset_supported"):
        return {
            "supported": True,
            "reason": "approved manifest evidences the reviewed stale-epoch fix",
            "epoch_reset_required": True,
            "transport": TRANSPORT,
        }
    return {
        "supported": False,
        "reason": (
            "no approved epoch-reset capability evidence for Guard "
            f"{guard_sha}; cases 2/3 are refused"
        ),
        "epoch_reset_required": True,
        "transport": TRANSPORT,
    }


def host_hygiene_plan(before: str | None, after: str | None) -> dict:
    """Pure host-digest decision used by `finalize` (never PASS by default)."""
    if not before or not after:
        return {
            "result": "NOT RUN",
            "reason": (
                "operator host-side digests not supplied; the in-namespace baseline "
                "is not a host digest"
            ),
        }
    if before == after:
        return {"result": "PASS", "reason": "operator host-side digests are equal"}
    return {"result": "FAIL", "reason": "operator host-side digests differ"}


# ---------------------------------------------------------------------------
# F2: external post-run host attestation (two-phase).
#
# The driver records `host_hygiene_operator` exactly once as a NOT RUN "pending"
# row. A truthful after-measurement cannot exist at driver-argv time, so the
# driver must never compare two argv digests. Instead, a separate `finalize`
# step runs *after* owned cleanup and an independent host measurement, and binds
#   - the case id,
#   - the raw status file's sha256 (the raw status is never rewritten),
#   - the before/after host evidence files' sha256 and mtimes,
#   - a finalized_at timestamp and source identity,
# into an attestation JSON. `acceptance`/`matrix` consume that attestation and
# reject a raw status that self-claims the gate, a stale/foreign attestation, a
# hash mismatch, or an after-measurement that predates the raw status.
# ---------------------------------------------------------------------------

HOST_GATE = "host_hygiene_operator"
HOST_PENDING_MARKER = "pending external operator attestation"
EXTERNAL_GATES = (HOST_GATE,)
ATTESTATION_SCHEMA = 1


def _evidence_entry(path: str | None, label: str) -> tuple[dict | None, list[str]]:
    problems: list[str] = []
    if not path:
        return None, [f"no {label} evidence supplied"]
    target = Path(path)
    try:
        blob = target.read_bytes()
        stat = target.stat()
    except OSError as error:
        return None, [f"{label} evidence unreadable: {error}"]
    if not blob:
        return None, [f"{label} evidence is empty"]
    return (
        {
            "path": str(target.resolve()),
            "sha256": hashlib_sha256(blob),
            "mtime": int(stat.st_mtime),
            "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime)),
            "bytes": len(blob),
        },
        problems,
    )


def build_attestation(
    case: str,
    status_path: str,
    before_path: str | None,
    after_path: str | None,
    *,
    source_files: tuple[str, ...] = (),
    raw_command: str = "",
) -> tuple[dict | None, int, list[str]]:
    """Build the post-run attestation. Returns `(attestation, exit_code, problems)`.

    Exit codes: 0 PASS, 1 FAIL, 2 refused (status not in the pending state or
    unreadable), 3 NOT RUN (a measurement/evidence is missing).
    """
    if case not in CASES:
        return None, 2, [f"unknown case {case!r}"]
    status_p = Path(status_path)
    try:
        status_bytes = status_p.read_bytes()
        status_stat = status_p.stat()
    except OSError as error:
        return None, 2, [f"raw status unreadable: {error}"]
    rows, read_problems = read_status(status_path)
    case_id, case_problems = _case_id_from_rows(rows)
    problems = list(read_problems) + list(case_problems)
    if case_id and case_id != case:
        problems.append(f"raw status case {case_id!r} != --case {case!r}")
    pending = [row for row in rows if row["gate"] == HOST_GATE]
    if len(pending) != 1:
        problems.append(f"expected exactly one {HOST_GATE} row, found {len(pending)}")
    else:
        row = pending[0]
        if (
            row["phase"] != "lifecycle"
            or row["result"] != "NOT RUN"
            or HOST_PENDING_MARKER not in (row.get("reason") or "")
        ):
            problems.append(
                f"{HOST_GATE} is not in the pending external state "
                f"({row['phase']} {row['result']}); refusing to attest"
            )
    if problems:
        return None, 2, problems

    before_entry, before_problems = _evidence_entry(before_path, "host_before")
    after_entry, after_problems = _evidence_entry(after_path, "host_after")
    problems = before_problems + after_problems

    result = "NOT RUN"
    reason = "a host measurement or evidence file is missing"
    if before_entry and after_entry:
        decision = host_hygiene_plan(before_entry["sha256"], after_entry["sha256"])
        result, reason = decision["result"], decision["reason"]
        if after_entry["mtime"] < int(status_stat.st_mtime):
            result = "FAIL"
            reason = (
                "post-run host evidence mtime "
                f"{after_entry['mtime_utc']} precedes the raw status mtime "
                f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(status_stat.st_mtime))}; "
                "the after measurement must be taken after the run"
            )

    sources = []
    for path in source_files:
        entry, source_problems = _evidence_entry(path, "source")
        if entry:
            sources.append({"path": entry["path"], "sha256": entry["sha256"]})
        else:
            problems.extend(source_problems)

    attestation = {
        "schema": ATTESTATION_SCHEMA,
        "case": case,
        "status": {
            "path": str(status_p.resolve()),
            "sha256": hashlib_sha256(status_bytes),
            "mtime": int(status_stat.st_mtime),
            "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(status_stat.st_mtime)),
            "rows": len(rows),
        },
        "host_before": before_entry,
        "host_after": after_entry,
        "result": result,
        "reason": reason,
        "problems": problems,
        "finalized_at": utc_now(),
        "source_identity": {
            "tool": "lifecycle.py",
            "files": sources,
        },
        "raw_command": raw_command,
    }
    exit_code = {"PASS": 0, "FAIL": 1}.get(result, 3)
    return attestation, exit_code, problems


def _validate_attestation(case: str, status_path: str, attestation_path: str) -> list[str]:
    problems: list[str] = []
    try:
        data = json.loads(Path(attestation_path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [f"attestation unreadable: {error}"]
    if not isinstance(data, dict):
        return ["attestation is not a JSON object"]
    if data.get("schema") != ATTESTATION_SCHEMA:
        problems.append(
            f"attestation schema {data.get('schema')!r} != {ATTESTATION_SCHEMA}"
        )
    if data.get("case") != case:
        problems.append(f"attestation case {data.get('case')!r} != requested {case!r}")
    try:
        status_bytes = Path(status_path).read_bytes()
        status_mtime = Path(status_path).stat().st_mtime
    except OSError as error:
        return problems + [f"raw status unreadable: {error}"]
    expected_sha = hashlib_sha256(status_bytes)
    recorded_sha = (data.get("status") or {}).get("sha256")
    if recorded_sha != expected_sha:
        problems.append(
            f"attestation status sha256 {recorded_sha} != raw status sha256 {expected_sha} "
            "(stale or foreign attestation)"
        )
    if data.get("result") != "PASS":
        problems.append(f"attestation result is {data.get('result')!r}, expected PASS")
    before = data.get("host_before") or {}
    after = data.get("host_after") or {}
    if not after:
        problems.append("attestation has no post-run host measurement (host_after)")
    for label, entry in (("host_before", before), ("host_after", after)):
        if not entry:
            continue
        path = entry.get("path")
        if not path:
            problems.append(f"{label} evidence path is missing")
            continue
        try:
            blob = Path(path).read_bytes()
        except OSError as error:
            problems.append(f"{label} evidence unreadable: {error}")
            continue
        if hashlib_sha256(blob) != entry.get("sha256"):
            problems.append(f"{label} evidence sha256 does not match the attestation")
    if before.get("sha256") and after.get("sha256") and before.get("sha256") != after.get("sha256"):
        problems.append("host before/after digests differ")
    after_mtime: float | None = None
    if after.get("path"):
        try:
            after_mtime = Path(after["path"]).stat().st_mtime
        except OSError:
            after_mtime = None
    if after_mtime is None:
        problems.append("cannot stat the post-run host evidence for the post-dating check")
    elif after_mtime < status_mtime:
        problems.append(
            "post-run host evidence predates the raw status; the after measurement "
            "must be taken after the run"
        )
    if not data.get("finalized_at"):
        problems.append("attestation has no finalized_at timestamp")
    return problems


def _check_attestations(
    case: str, status_paths: list[str], attestation_paths: list[str]
) -> list[str]:
    if not attestation_paths:
        return [
            "external host attestation missing: run `lifecycle.py finalize` after "
            "owned cleanup and an independent post-run host measurement"
        ]
    problems: list[str] = []
    if len(attestation_paths) > 1:
        problems.append(
            f"{len(attestation_paths)} attestations supplied for one case (expected one)"
        )
    if len(status_paths) != 1:
        return problems
    problems.extend(_validate_attestation(case, status_paths[0], attestation_paths[0]))
    return problems



def plan_case(
    case: str,
    guard_sha: str,
    guard_new_sha: str | None = None,
    manifest: dict | None = None,
) -> dict:
    support = case_support(case, guard_sha, guard_new_sha, manifest)
    return {
        "case": case,
        "transport": TRANSPORT,
        "supported": support["supported"],
        "reason": support["reason"],
        "epoch_reset_required": support["epoch_reset_required"],
        "steps": list(CASE_STEPS[case]),
        "required_gates": all_gate_specs(case),
        "host_hygiene": {
            "result": "NOT RUN",
            "reason": (
                "external post-run attestation required: the driver records the gate "
                "pending and `lifecycle.py finalize` supplies it after owned cleanup"
            ),
        },
        "manifest": {
            "path": (manifest or {}).get("path"),
            "sha256": (manifest or {}).get("sha256"),
            "epoch_reset_supported": (manifest or {}).get("epoch_reset_supported"),
        },
    }


# ---------------------------------------------------------------------------
# Small utilities.
# ---------------------------------------------------------------------------


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def hashlib_sha256(blob: bytes) -> str:
    import hashlib

    return hashlib.sha256(blob).hexdigest()


def read_json(path: str | None) -> dict:
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_json(path: str, data: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _bounded(value: object, limit: int = 200) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


# ---------------------------------------------------------------------------
# Read-only zstd decoder (sanctioned diagnostic path).
# ---------------------------------------------------------------------------


def _run_zstd(blob: bytes) -> str:
    if not shutil.which("zstd"):
        raise sqlite3.OperationalError("zstd CLI unavailable; cannot decode _zstd tables")
    try:
        completed = subprocess.run(
            ["zstd", "-d", "-c", "-q"],
            input=blob,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise sqlite3.OperationalError(f"zstd decode failed: {error}") from error
    if completed.returncode != 0:
        raise sqlite3.OperationalError("zstd decode failed")
    try:
        return completed.stdout.decode("utf-8")
    except UnicodeDecodeError as error:
        raise sqlite3.OperationalError("zstd output is not utf-8") from error


def install_hydra_text(connection: sqlite3.Connection, runner=None) -> None:
    """Register a read-only ``hydra_text`` equivalent for the ``_zstd`` tables.

    ``runner`` is injectable for pure tests: a test DB can store plain JSON in
    the BLOB column and pass ``lambda blob: bytes(blob).decode('utf-8')``.
    """
    decode = runner or _run_zstd

    def hydra_text(value):
        if value is None:
            return None
        if isinstance(value, str):
            return value
        return decode(bytes(value))

    connection.create_function("hydra_text", 1, hydra_text, deterministic=True)


# ---------------------------------------------------------------------------
# SQL (epoch-scoped; the service-scoped loss query is wrong).
# ---------------------------------------------------------------------------


def open_ro(path: str) -> sqlite3.Connection:
    # `isolation_level=None` makes transactions explicit, so `read_transaction`
    # can open exactly one read snapshot and roll it back deterministically.
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, isolation_level=None)
    connection.row_factory = sqlite3.Row
    return connection


@contextlib.contextmanager
def read_transaction(connection: sqlite3.Connection):
    """One consistent read transaction over a `mode=ro` connection.

    In WAL mode each statement would otherwise see the latest committed state
    at statement start, so a multi-statement snapshot could mix states. `BEGIN`
    pins one snapshot for every query until `rollback` (a no-op for a read).
    """
    started = False
    if not connection.in_transaction:
        connection.execute("BEGIN")
        started = True
    try:
        yield connection
    finally:
        if started:
            connection.rollback()


def loss_rows(connection: sqlite3.Connection, epoch: str) -> list[dict]:
    """Every loss row for one epoch. `service_id` is deliberately NOT filtered:
    the `spool_epoch_change` marker is written with `service_id='unknown'`."""
    return [
        dict(row)
        for row in connection.execute(
            "SELECT service_id,epoch,reason,first_seq,last_seq,count,bytes_rejected,updated_ms "
            "FROM capture_loss WHERE epoch=?1 ORDER BY id",
            (epoch,),
        )
    ]


def reset_rows(connection: sqlite3.Connection, epoch: str) -> list[dict]:
    return [
        row
        for row in loss_rows(connection, epoch)
        if row.get("reason") == "spool_epoch_change"
    ]


def source_rows(connection: sqlite3.Connection, epoch: str) -> list[dict]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms "
            "FROM capture_source WHERE epoch=?1",
            (epoch,),
        )
    ]


def ack_value(connection: sqlite3.Connection, epoch: str) -> int | None:
    row = connection.execute(
        "SELECT last_committed_sequence FROM capture_ack WHERE spool_epoch_id=?1",
        (epoch,),
    ).fetchone()
    return int(row[0]) if row is not None else None


def latest_source(connection: sqlite3.Connection) -> dict | None:
    row = connection.execute(
        "SELECT epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms "
        "FROM capture_source ORDER BY last_seen_ms DESC, epoch DESC LIMIT 1"
    ).fetchone()
    return dict(row) if row is not None else None


def table_total(connection: sqlite3.Connection, table: str) -> int:
    if table not in {"traffic_flows_zstd", "traffic_messages_zstd", "traffic_events_zstd"}:
        raise ValueError(f"unexpected table: {table}")
    return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def epoch_sequence_summary(connection: sqlite3.Connection, table: str, epoch: str) -> dict:
    """Bounded per-epoch sequence coverage from the immutable event log.

    Rows carry `capture_sequence` and `spool_epoch_id` inside the compressed
    JSON. The query is bounded to ``MAX_DB_ROWS`` scanned rows and
    ``MAX_SEQ_BUCKETS`` distinct sequences; a truncated result is reported as
    such and never used to claim exactness.
    """
    total = table_total(connection, table)
    rows = list(
        connection.execute(
            f"""
            SELECT seq, COUNT(*) AS n FROM (
              SELECT json_extract(hydra_text(data),'$.capture_sequence') AS seq,
                     json_extract(hydra_text(data),'$.spool_epoch_id') AS ep
              FROM {table}
              LIMIT {MAX_DB_ROWS + 1}
            )
            WHERE ep=?1 AND typeof(seq)='integer' AND seq>=1
            GROUP BY seq ORDER BY seq
            """,
            (epoch,),
        )
    )
    counts = {int(row["seq"]): int(row["n"]) for row in rows}
    truncated = total > MAX_DB_ROWS or len(counts) > MAX_SEQ_BUCKETS
    if len(counts) > MAX_SEQ_BUCKETS:
        counts = dict(list(counts.items())[:MAX_SEQ_BUCKETS])
    duplicate_seqs = sorted(seq for seq, count in counts.items() if count > 1)
    return {
        "table": table,
        "epoch": epoch,
        "count": sum(counts.values()),
        "distinct_seq": len(counts),
        "min_seq": min(counts) if counts else None,
        "max_seq": max(counts) if counts else None,
        "duplicate_rows": sum(count - 1 for count in counts.values()),
        "duplicate_seqs": duplicate_seqs[:20],
        "seq_counts": {str(seq): count for seq, count in sorted(counts.items())},
        "truncated": truncated,
    }


def count_at_or_below(summary: dict, threshold: int | None) -> int | None:
    if threshold is None:
        return None
    counts = summary.get("seq_counts") or {}
    return sum(int(count) for seq, count in counts.items() if int(seq) <= threshold)


SPOOL_STATE_MAX = 16 * 1024
SPOOL_STATE_VERSION = 2
U64_MAX = (1 << 64) - 1
SPOOL_STATE_FIELDS = (
    "version",
    "epoch",
    "durable_seq",
    "resolved_through",
    "next_seq",
    "acked_floor",
    "segment_index",
    "holes_complete",
    "updated_ms",
)
# `durable_seq` is the field this reader exists for; the others are validated
# when present (the product defaults `resolved_through`/`next_seq` to 0 and
# `holes_complete` to true, so their absence is legal).
SPOOL_U64_FIELDS = (
    "durable_seq",
    "resolved_through",
    "next_seq",
    "acked_floor",
    "segment_index",
)


def _spool_u64(state: dict, key: str) -> int:
    value = state.get(key)
    # `bool` is an `int` subclass, so reject it explicitly before the range test.
    if type(value) is not int:
        raise ValueError(f"{key} is not an integer: {value!r}")
    if value < 0 or value > U64_MAX:
        raise ValueError(f"{key} out of u64 range: {value}")
    return value


def read_spool_state(spool_dir: str | None) -> dict:
    """Read the real hydra-capture `state.json` (a checksummed v2 envelope).

    The product nests the counters under `state`
    (`crates/hydra-capture/src/spool/format.rs`, `STATE_VERSION = 2`,
    `STATE_MAX = 16 KiB`). Reading the top level silently returned `None` for
    every field, which made `capture_continued_while_core_down` unprovable.
    Malformed, missing, unsupported-version, non-object and non-u64 values fail
    closed with `state_error`; they are never reported as 0.
    """
    if not spool_dir:
        return {"error": "no spool directory supplied"}
    directory = Path(spool_dir)
    epoch_path = directory / "epoch"
    state_path = directory / "state.json"
    result: dict = {"dir": spool_dir}
    try:
        result["epoch"] = epoch_path.read_text(encoding="utf-8").strip()[:128]
    except OSError as error:
        result["epoch"] = None
        result["epoch_error"] = str(error)
    try:
        with state_path.open("rb") as handle:
            raw = handle.read(SPOOL_STATE_MAX + 1)
        if len(raw) > SPOOL_STATE_MAX:
            raise ValueError("state.json exceeds the 16 KiB bound")
        envelope = json.loads(raw.decode("utf-8"))
        if not isinstance(envelope, dict):
            raise ValueError("state.json is not a JSON object")
        if envelope.get("version") != SPOOL_STATE_VERSION or type(
            envelope.get("version")
        ) is not int:
            raise ValueError(
                f"unsupported envelope version {envelope.get('version')!r}"
            )
        if type(envelope.get("checksum")) is not int:
            raise ValueError("missing integer checksum")
        inner = envelope.get("state")
        if not isinstance(inner, dict):
            raise ValueError("missing state object")
        if type(inner.get("version")) is not int or inner.get(
            "version"
        ) != SPOOL_STATE_VERSION:
            raise ValueError(f"unsupported state version {inner.get('version')!r}")
        _spool_u64(inner, "durable_seq")
        for key in SPOOL_U64_FIELDS:
            if key != "durable_seq" and inner.get(key) is not None:
                _spool_u64(inner, key)
        result["state"] = {key: inner.get(key) for key in SPOOL_STATE_FIELDS}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        result["state"] = None
        result["state_error"] = str(error)
    return result


def snapshot_db(connection: sqlite3.Connection, requested_epoch: str, spool_dir: str | None) -> dict:
    # One read transaction covers every query, so the returned evidence is a
    # single point-in-time view even while Core is committing.
    with read_transaction(connection):
        return _snapshot_db(connection, requested_epoch, spool_dir)


def _snapshot_db(connection: sqlite3.Connection, requested_epoch: str, spool_dir: str | None) -> dict:
    epochs: list[str] = []
    for query in (
        "SELECT epoch FROM capture_source",
        "SELECT spool_epoch_id AS epoch FROM capture_ack",
        "SELECT epoch FROM capture_loss",
    ):
        for row in connection.execute(query):
            value = row[0]
            if value and value not in epochs:
                epochs.append(value)
    if requested_epoch and requested_epoch not in epochs:
        epochs.append(requested_epoch)
    epochs.sort()

    detail: dict[str, dict] = {}
    for epoch in epochs:
        detail[epoch] = {
            "source": source_rows(connection, epoch),
            "ack": ack_value(connection, epoch),
            "loss": loss_rows(connection, epoch),
            "events": epoch_sequence_summary(connection, "traffic_events_zstd", epoch),
            "messages": epoch_sequence_summary(connection, "traffic_messages_zstd", epoch),
            "flows": epoch_sequence_summary(connection, "traffic_flows_zstd", epoch),
        }
    return {
        "generated_at": utc_now(),
        "requested_epoch": requested_epoch,
        "epochs": detail,
        "capture_source": [
            dict(row)
            for row in connection.execute(
                "SELECT epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms "
                "FROM capture_source ORDER BY last_seen_ms DESC, epoch DESC"
            )
        ],
        "capture_ack": [
            dict(row)
            for row in connection.execute(
                "SELECT spool_epoch_id,last_committed_sequence,updated_ms "
                "FROM capture_ack ORDER BY spool_epoch_id"
            )
        ],
        "capture_loss": [
            dict(row)
            for row in connection.execute(
                "SELECT service_id,epoch,reason,first_seq,last_seq,count,"
                "bytes_rejected,updated_ms FROM capture_loss ORDER BY id"
            )
        ],
        "latest_source": latest_source(connection),
        "table_totals": {
            "flows": table_total(connection, "traffic_flows_zstd"),
            "messages": table_total(connection, "traffic_messages_zstd"),
            "events": table_total(connection, "traffic_events_zstd"),
        },
        "spool": read_spool_state(spool_dir),
        "decoder": "zstd-cli" if shutil.which("zstd") else "unavailable",
    }


# ---------------------------------------------------------------------------
# Authenticated Core API (loopback only; token stays in memory).
# ---------------------------------------------------------------------------


class ApiError(RuntimeError):
    pass


class ApiClient:
    def __init__(self, base: str, origin: str, user: str):
        self.base = base.rstrip("/")
        self.origin = origin
        self.user = user
        self._token: str | None = None

    def __repr__(self) -> str:  # never include the token
        return f"ApiClient(base={self.base!r}, user={self.user!r})"

    def login(self, password: str) -> None:
        body = json.dumps({"username": self.user, "password": password}).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base}/api/v1/auth/login",
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Origin": self.origin,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise ApiError(f"login -> HTTP {error.code}") from error
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise ApiError(f"login -> {error}") from error
        token = payload.get("access_token")
        if not token:
            raise ApiError("login returned no access_token")
        self._token = token

    def guard_status(self) -> dict:
        if not self._token:
            raise ApiError("not logged in")
        request = urllib.request.Request(
            f"{self.base}/api/v1/system/guard",
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._token}",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise ApiError(f"guard status -> HTTP {error.code}") from error
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise ApiError(f"guard status -> {error}") from error


def read_password_stdin() -> str:
    password = sys.stdin.readline().rstrip("\n")
    if not password:
        raise SystemExit("password must be supplied on stdin")
    return password


def summarize_status(status: dict) -> dict:
    capture = status.get("capture") or {}
    return {
        "at": utc_now(),
        "connected": bool(status.get("connected")),
        "installed": bool(status.get("installed")),
        "instance_id": status.get("instance_id"),
        "epoch_id": status.get("epoch_id"),
        "desired_revision": status.get("desired_revision"),
        "applied_revision": status.get("applied_revision"),
        "capture_present": bool(status.get("capture")),
        "durable_sequence": capture.get("durable_sequence"),
        "acked_floor": capture.get("acked_floor"),
        "last_error": _bounded(status.get("last_error") or ""),
    }


def guard_predicate(
    *,
    expect_epoch: str | None = None,
    expect_epoch_changed_from: str | None = None,
    expect_durable: int | None = None,
    expect_acked: int | None = None,
    require_snapshot_ready: bool = False,
):
    def predicate(status: dict) -> bool:
        if not status.get("connected"):
            return False
        capture = status.get("capture")
        if require_snapshot_ready:
            if int(status.get("applied_revision") or 0) < 1:
                return False
            if capture is None:
                return False
        if expect_epoch is not None and status.get("epoch_id") != expect_epoch:
            return False
        if expect_epoch_changed_from is not None:
            epoch = status.get("epoch_id")
            if not epoch or epoch == expect_epoch_changed_from:
                return False
        if expect_durable is not None:
            if (capture or {}).get("durable_sequence") != expect_durable:
                return False
        if expect_acked is not None:
            if (capture or {}).get("acked_floor") != expect_acked:
                return False
        return True

    return predicate


def wait_for_guard(
    fetch,
    predicate,
    deadline_s: float,
    *,
    step_s: float = 0.25,
    now=time.monotonic,
    sleep=time.sleep,
    max_samples: int = MAX_SAMPLES,
) -> tuple[bool, list[dict], str]:
    """Bounded deterministic poll. A deadline miss is a failure, never a pass."""
    if deadline_s < 0:
        raise ValueError("deadline must be non-negative")
    start = now()
    samples: list[dict] = []
    last: dict = {}
    while True:
        try:
            status = fetch()
        except ApiError as error:
            status = {"connected": False, "last_error": str(error)}
        sample = summarize_status(status if isinstance(status, dict) else {})
        samples.append(sample)
        if len(samples) > max_samples:
            samples = samples[-max_samples:]
        last = sample
        if predicate(status if isinstance(status, dict) else {}):
            return True, samples, "predicate satisfied"
        elapsed = now() - start
        if elapsed >= deadline_s:
            return (
                False,
                samples,
                f"deadline {deadline_s:g}s exceeded; last connected={last['connected']} "
                f"epoch={last['epoch_id']} durable={last['durable_sequence']} "
                f"acked={last['acked_floor']}",
            )
        sleep(step_s)


def idle_sample_ok(sample: dict, expectations: dict) -> tuple[bool, str]:
    if sample.get("db_error"):
        return False, f"database probe failed: {sample['db_error']}"
    if expectations.get("require_connected", True) and not sample.get("connected"):
        return False, "Guard is not connected"
    if expectations.get("expect_epoch") is not None:
        if sample.get("epoch_id") != expectations["expect_epoch"]:
            return False, f"epoch {sample.get('epoch_id')} != {expectations['expect_epoch']}"
    if expectations.get("expect_epoch_changed_from") is not None:
        epoch = sample.get("epoch_id")
        if not epoch or epoch == expectations["expect_epoch_changed_from"]:
            return False, f"epoch did not change from {expectations['expect_epoch_changed_from']}"
    if expectations.get("expect_durable") is not None:
        if sample.get("durable_sequence") != expectations["expect_durable"]:
            return False, (
                f"durable_sequence {sample.get('durable_sequence')} != "
                f"{expectations['expect_durable']}"
            )
    if expectations.get("expect_acked") is not None:
        if sample.get("acked_floor") != expectations["expect_acked"]:
            return False, (
                f"acked_floor {sample.get('acked_floor')} != {expectations['expect_acked']}"
            )
    if expectations.get("expect_no_source"):
        if int(sample.get("db_source_count") or 0) != 0:
            return False, "a capture_source row exists before the first event"
    if expectations.get("expect_no_reset"):
        if int(sample.get("db_reset_rows") or 0) != 0:
            return False, "a spool_epoch_change row exists before the first event"
    if expectations.get("expect_no_premature_ack"):
        if sample.get("db_ack") not in (None, 0):
            return False, f"capture_ack advanced prematurely to {sample.get('db_ack')}"
    if expectations.get("expect_stable_messages") is not None:
        if sample.get("db_message_count") != expectations["expect_stable_messages"]:
            return False, (
                f"message count {sample.get('db_message_count')} != "
                f"{expectations['expect_stable_messages']}"
            )
    error = str(sample.get("last_error") or "")
    if "precondition" in error.lower():
        return False, f"Core/Guard reported a precondition error: {_bounded(error)}"
    return True, "sample satisfies the idle predicate"


def probe_idle_db(connection: sqlite3.Connection, epoch: str) -> dict:
    try:
        with read_transaction(connection):
            source_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM capture_source WHERE epoch=?1", (epoch,)
                ).fetchone()[0]
            )
            ack = ack_value(connection, epoch)
            reset_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM capture_loss WHERE epoch=?1 AND reason='spool_epoch_change'",
                    (epoch,),
                ).fetchone()[0]
            )
            messages = table_total(connection, "traffic_messages_zstd")
            return {
                "db_source_count": source_count,
                "db_ack": ack,
                "db_reset_rows": reset_count,
                "db_message_count": messages,
            }
    except sqlite3.Error as error:
        return {"db_error": str(error)}


# ---------------------------------------------------------------------------
# Gate evaluation.
# ---------------------------------------------------------------------------


def _gate(name: str, ok: bool, reason: str, *, not_run: bool = False) -> tuple[str, str, str]:
    if not_run:
        return (name, "NOT RUN", reason)
    return (name, "PASS" if ok else "FAIL", reason)


# Identity fields that must not change across a staged in-place upgrade. The
# audit timestamp (`generated_at`) and other ephemeral data are deliberately
# excluded; every artifact digest, the approved old/new manifest hashes, the
# new artifact size and the recorded paths/source hashes are compared.
STAGED_IDENTITY_REQUIRED = ("core", "guard", "object", "config", "helper")
STAGED_IDENTITY_OPTIONAL_HEX = (
    "guard_new",
    "manifest_sha256",
    "manifest_guard_new_sha256",
    "manifest_old_guard_sha256",
    "manifest_embedded_object_sha256",
)
STAGED_IDENTITY_TEXT = (
    "manifest_guard_new_bytes",
    "manifest_new_guard_path",
    "manifest_old_guard_path",
    "manifest_source_hashes",
)
STAGED_IDENTITY_KEYS = (
    STAGED_IDENTITY_REQUIRED + STAGED_IDENTITY_OPTIONAL_HEX + STAGED_IDENTITY_TEXT
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def staged_identity_unchanged(
    before: dict | None, after: dict | None
) -> tuple[bool, str, bool]:
    """Return `(ok, reason, not_run)` for the staged-identity comparison."""
    if not before or not after:
        return False, "staged identity evidence unavailable", True
    for label, document in (("before", before), ("after", after)):
        for key in STAGED_IDENTITY_REQUIRED:
            value = document.get(key)
            if not isinstance(value, str) or not _HEX64.match(value):
                return False, f"staged identity unproven ({label}.{key}={value!r})", True
        for key in STAGED_IDENTITY_OPTIONAL_HEX:
            value = document.get(key)
            if value in (None, ""):
                continue
            if not isinstance(value, str) or not _HEX64.match(value):
                return False, f"staged identity unproven ({label}.{key}={value!r})", True
    changed = [key for key in STAGED_IDENTITY_KEYS if before.get(key) != after.get(key)]
    if changed:
        return False, "staged identity field(s) changed: " + ", ".join(changed), False
    return True, "artifact identity fields match; generated_at excluded", False


def _epoch(db: dict, epoch: str | None) -> dict:
    if not epoch:
        return {}
    return (db.get("epochs") or {}).get(epoch) or {}


def _events(db: dict, epoch: str | None) -> dict:
    return _epoch(db, epoch).get("events") or {}


def _messages(db: dict, epoch: str | None) -> dict:
    return _epoch(db, epoch).get("messages") or {}


def _sources(db: dict, epoch: str | None) -> list[dict]:
    return _epoch(db, epoch).get("source") or []


def _ack(db: dict, epoch: str | None) -> int | None:
    value = _epoch(db, epoch).get("ack")
    return int(value) if value is not None else None


def _loss(db: dict, epoch: str | None) -> list[dict]:
    return _epoch(db, epoch).get("loss") or []


def _resets(db: dict, epoch: str | None) -> list[dict]:
    return [row for row in _loss(db, epoch) if row.get("reason") == "spool_epoch_change"]


def _latest_epoch(db: dict) -> str | None:
    latest = db.get("latest_source") or {}
    return latest.get("epoch")


def _capture(api: dict) -> dict:
    return api.get("capture") or {}


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _epoch_file(ev: dict) -> str | None:
    return ev.get("spool_epoch") or None


def _common_gates(ev: dict) -> list[tuple[str, str, str]]:
    after = ev["after_api"]
    capture = _capture(after)
    object_sha = ev.get("object_sha")
    out: list[tuple[str, str, str]] = []

    actual_object = capture.get("kernel_object_sha256")
    out.append(
        _gate(
            "guard_object_sha_matches",
            bool(object_sha) and actual_object == object_sha,
            f"api={actual_object} expected={object_sha}",
        )
    )

    modes = after.get("supported_inspection_modes") or []
    observe_only = bool(modes) and all(mode == "observe" for mode in modes)
    out.append(
        _gate(
            "guard_inspection_modes_observe_only",
            observe_only,
            f"supported_inspection_modes={modes}; strict_response is never enabled",
        )
    )

    spool_epoch = _epoch_file(ev)
    if not spool_epoch:
        out.append(
            _gate(
                "guard_epoch_matches_spool_epoch_file",
                False,
                "spool epoch file unavailable",
                not_run=True,
            )
        )
    else:
        out.append(
            _gate(
                "guard_epoch_matches_spool_epoch_file",
                after.get("epoch_id") == spool_epoch,
                f"api={after.get('epoch_id')} spool={spool_epoch}",
            )
        )

    epoch = after.get("epoch_id")
    sources = _sources(ev["after_db"], epoch)
    instance = after.get("instance_id")
    instance_ok = bool(instance) and len(sources) == 1 and sources[0].get("instance_id") == instance
    out.append(
        _gate(
            "guard_instance_matches_capture_source",
            instance_ok,
            f"api={instance} source={sources[0].get('instance_id') if sources else None} "
            f"rows={len(sources)}",
        )
    )
    return out


def _idle_ok(ev: dict) -> tuple[bool, str]:
    idle = ev.get("idle")
    if not idle:
        return False, "no bounded idle-window evidence"
    if not idle.get("ok"):
        return False, _bounded(idle.get("reason") or "idle window failed")
    return True, "bounded idle observation window satisfied every sample"


def _case_same_epoch(ev: dict) -> list[tuple[str, str, str]]:
    before_api = ev["before_api"]
    after_api = ev["after_api"]
    before_db = ev["before_db"]
    after_db = ev["after_db"]
    e1 = before_api.get("epoch_id")
    b_ev = _events(before_db, e1)
    a_ev = _events(after_db, e1)
    a_msg = _messages(after_db, e1)
    ack_before = _ack(before_db, e1) or 0
    ack_after = _ack(after_db, e1)
    d_before = _int(_capture(before_api).get("durable_sequence"))
    d_after = _int(_capture(after_api).get("durable_sequence"))
    idle_ok, idle_reason = _idle_ok(ev)
    out: list[tuple[str, str, str]] = []

    out.append(
        _gate(
            "same_epoch_preserved",
            bool(e1) and after_api.get("epoch_id") == e1 and _latest_epoch(after_db) == e1,
            f"E1={e1} api={after_api.get('epoch_id')} latest_source={_latest_epoch(after_db)}",
        )
    )
    out.append(
        _gate(
            "instance_id_preserved",
            bool(before_api.get("instance_id"))
            and after_api.get("instance_id") == before_api.get("instance_id"),
            f"before={before_api.get('instance_id')} after={after_api.get('instance_id')}",
        )
    )
    out.append(
        _gate(
            "durable_sequence_preserved",
            d_before is not None and d_after is not None and d_after >= d_before,
            f"before={d_before} after={d_after}",
        )
    )
    out.append(
        _gate(
            "ack_floor_preserved",
            ack_after is not None
            and ack_after >= ack_before
            and (d_after is None or ack_after <= d_after),
            f"before={ack_before} after={ack_after} durable_after={d_after}",
        )
    )
    out.append(
        _gate(
            "applied_revision_preserved",
            after_api.get("applied_revision") == before_api.get("applied_revision")
            and after_api.get("desired_revision") == before_api.get("desired_revision"),
            f"before applied={before_api.get('applied_revision')} "
            f"desired={before_api.get('desired_revision')}; after applied="
            f"{after_api.get('applied_revision')} desired={after_api.get('desired_revision')}",
        )
    )

    if b_ev.get("truncated") or a_ev.get("truncated"):
        out.append(
            _gate(
                "resume_from_committed_cursor",
                False,
                "sequence evidence truncated by the bounded scan",
                not_run=True,
            )
        )
    else:
        le_before = count_at_or_below(b_ev, ack_before)
        le_after = count_at_or_below(a_ev, ack_before)
        ok = (
            _int(a_ev.get("max_seq")) is not None
            and _int(b_ev.get("max_seq")) is not None
            and a_ev["max_seq"] > b_ev["max_seq"]
            and le_before == le_after
            and not a_ev.get("duplicate_rows")
        )
        out.append(
            _gate(
                "resume_from_committed_cursor",
                ok,
                f"ack_floor={ack_before} max {b_ev.get('max_seq')}->{a_ev.get('max_seq')} "
                f"rows<=ack {le_before}->{le_after} duplicate_rows={a_ev.get('duplicate_rows')}",
            )
        )

    out.append(
        _gate(
            "no_duplicate_rows",
            bool(a_ev)
            and not a_ev.get("truncated")
            and not a_msg.get("truncated")
            and int(a_ev.get("duplicate_rows") or 0) == 0
            and int(a_msg.get("duplicate_rows") or 0) == 0
            and idle_ok,
            f"event_dups={a_ev.get('duplicate_rows')} message_dups={a_msg.get('duplicate_rows')}; "
            f"{idle_reason}",
        )
    )
    out.append(
        _gate(
            "no_epoch_change_loss",
            not _resets(after_db, e1),
            f"spool_epoch_change rows for E1={len(_resets(after_db, e1))}",
        )
    )
    sources = _sources(after_db, e1)
    out.append(
        _gate(
            "capture_source_single_row",
            len(sources) == 1,
            f"capture_source rows for E1={len(sources)}",
        )
    )
    out.append(
        _gate(
            "identity_matches_after_restart",
            len(sources) == 1 and sources[0].get("instance_id") == after_api.get("instance_id"),
            f"api={after_api.get('instance_id')} source="
            f"{sources[0].get('instance_id') if sources else None}",
        )
    )
    return out


def _case_new_epoch(ev: dict) -> list[tuple[str, str, str]]:
    before_api = ev["before_api"]
    after_api = ev["after_api"]
    before_db = ev["before_db"]
    after_db = ev["after_db"]
    e1 = before_api.get("epoch_id")
    e2 = after_api.get("epoch_id")
    spool_epoch = _epoch_file(ev)
    e2_events = _events(after_db, e2)
    e2_messages = _messages(after_db, e2)
    resets = _resets(after_db, e2)
    out: list[tuple[str, str, str]] = []

    out.append(
        _gate(
            "new_epoch_observed",
            bool(e2) and e2 != e1 and spool_epoch == e2,
            f"E1={e1} E2={e2} spool={spool_epoch}",
        )
    )
    out.append(
        _gate(
            "new_epoch_rows_present",
            int(e2_events.get("count") or 0) > 0 and int(e2_messages.get("count") or 0) > 0,
            f"events={e2_events.get('count')} messages={e2_messages.get('count')}",
        )
    )
    if e2_events.get("truncated"):
        out.append(
            _gate(
                "first_new_epoch_sequence_is_one",
                False,
                "sequence evidence truncated by the bounded scan",
                not_run=True,
            )
        )
    else:
        out.append(
            _gate(
                "first_new_epoch_sequence_is_one",
                e2_events.get("min_seq") == 1,
                f"min_seq={e2_events.get('min_seq')} (immutable event log)",
            )
        )
    out.append(
        _gate(
            "epoch_change_loss_present_exactly_once",
            len(resets) == 1,
            f"spool_epoch_change rows for E2={len(resets)}",
        )
    )
    if len(resets) == 1:
        row = resets[0]
        marker_ok = row.get("first_seq") == 1 and row.get("last_seq") == 1
        out.append(
            _gate(
                "epoch_change_loss_is_marker_not_count",
                marker_ok,
                "marker range 1..1; count is the reorder-window drop count, "
                "not a lost-packet count (presence/range asserted only)",
            )
        )
    else:
        out.append(
            _gate(
                "epoch_change_loss_is_marker_not_count",
                False,
                "no single reset marker row to evaluate",
            )
        )
    ack_before = _ack(before_db, e1)
    ack_after = _ack(after_db, e1)
    out.append(
        _gate(
            "old_epoch_not_acked",
            ack_after == ack_before,
            f"E1 ack before={ack_before} after={ack_after}",
        )
    )
    e1_sources = _sources(after_db, e1)
    e2_sources = _sources(after_db, e2)
    out.append(
        _gate(
            "capture_source_one_row_per_epoch",
            len(e1_sources) == 1
            and len(e2_sources) == 1
            and e2_sources[0].get("instance_id") == after_api.get("instance_id"),
            f"E1 rows={len(e1_sources)} E2 rows={len(e2_sources)} "
            f"E2 instance={e2_sources[0].get('instance_id') if e2_sources else None}",
        )
    )
    e1_before = _events(before_db, e1)
    e1_after = _events(after_db, e1)
    out.append(
        _gate(
            "no_silent_merge",
            e1_after.get("max_seq") == e1_before.get("max_seq")
            and int(e1_after.get("duplicate_rows") or 0) == 0
            and int(e2_events.get("duplicate_rows") or 0) == 0,
            f"E1 max {e1_before.get('max_seq')}->{e1_after.get('max_seq')} "
            f"E1 dups={e1_after.get('duplicate_rows')} E2 dups={e2_events.get('duplicate_rows')}",
        )
    )
    error = str(after_api.get("last_error") or "")
    out.append(
        _gate(
            "stream_not_refused",
            bool(after_api.get("connected"))
            and after_api.get("capture") is not None
            and "precondition" not in error.lower(),
            f"connected={after_api.get('connected')} capture_present="
            f"{after_api.get('capture') is not None} last_error={_bounded(error)}",
        )
    )
    object_sha = ev.get("object_sha")
    identity_ok = (
        bool(e2)
        and after_api.get("epoch_id") == e2
        and spool_epoch == e2
        and _latest_epoch(after_db) == e2
        and _capture(after_api).get("kernel_object_sha256") == object_sha
    )
    out.append(
        _gate(
            "new_epoch_identity_matches",
            identity_ok,
            f"api={after_api.get('epoch_id')} spool={spool_epoch} "
            f"latest_source={_latest_epoch(after_db)} object={object_sha}",
        )
    )
    return out


def _case_empty_spool(ev: dict) -> list[tuple[str, str, str]]:
    before_api = ev["before_api"]
    after_api = ev["after_api"]
    before_db = ev["before_db"]
    after_db = ev["after_db"]
    e1 = before_api.get("epoch_id")
    e2 = after_api.get("epoch_id")
    spool_epoch = _epoch_file(ev)
    e2_events = _events(after_db, e2)
    e2_messages = _messages(after_db, e2)
    resets = _resets(after_db, e2)
    idle = ev.get("idle") or {}
    samples = idle.get("samples") or []
    out: list[tuple[str, str, str]] = []

    out.append(
        _gate(
            "empty_spool_epoch_observed",
            bool(e2) and e2 != e1 and spool_epoch == e2,
            f"E1={e1} E2={e2} spool={spool_epoch}",
        )
    )
    idle_expectations = {
        "expect_epoch": e2,
        "expect_durable": 0,
        "expect_acked": 0,
        "expect_no_source": True,
        "expect_no_reset": True,
        "expect_no_premature_ack": True,
    }
    sample_problems: list[str] = []
    for sample in samples:
        ok_sample, reason_sample = idle_sample_ok(sample, idle_expectations)
        if not ok_sample:
            sample_problems.append(reason_sample)
    out.append(
        _gate(
            "empty_spool_idle_no_error",
            bool(idle.get("ok")) and bool(samples) and not sample_problems,
            _bounded(
                sample_problems[0]
                if sample_problems
                else (idle.get("reason") or "no bounded idle-window evidence")
            ),
        )
    )
    premature = [
        sample
        for sample in samples
        if sample.get("db_ack") not in (None, 0) or sample.get("acked_floor") not in (None, 0)
    ]
    out.append(
        _gate(
            "empty_spool_no_premature_ack",
            bool(samples) and not premature,
            f"samples={len(samples)} premature_ack_samples={len(premature)}",
        )
    )
    reset_samples = [sample for sample in samples if int(sample.get("db_reset_rows") or 0) != 0]
    out.append(
        _gate(
            "empty_spool_no_reset_before_event",
            bool(samples) and not reset_samples,
            f"samples={len(samples)} samples_with_reset_row={len(reset_samples)}",
        )
    )
    if e2_events.get("truncated"):
        out.append(
            _gate(
                "first_batch_after_reset_seq_one",
                False,
                "sequence evidence truncated by the bounded scan",
                not_run=True,
            )
        )
    else:
        out.append(
            _gate(
                "first_batch_after_reset_seq_one",
                e2_events.get("min_seq") == 1,
                f"min_seq={e2_events.get('min_seq')} events={e2_events.get('count')} "
                f"messages={e2_messages.get('count')}",
            )
        )
    out.append(
        _gate(
            "reset_row_present_with_first_batch",
            int(e2_events.get("count") or 0) > 0 and len(resets) == 1,
            f"E2 events={e2_events.get('count')} reset_rows={len(resets)}",
        )
    )
    ack_before = _ack(before_db, e1)
    ack_after = _ack(after_db, e1)
    out.append(
        _gate(
            "old_epoch_not_acked",
            ack_after == ack_before,
            f"E1 ack before={ack_before} after={ack_after}",
        )
    )
    out.append(
        _gate(
            "no_duplicate_rows",
            not e2_events.get("truncated")
            and not e2_messages.get("truncated")
            and int(e2_events.get("duplicate_rows") or 0) == 0
            and int(e2_messages.get("duplicate_rows") or 0) == 0
            and bool(idle.get("ok")),
            f"event_dups={e2_events.get('duplicate_rows')} "
            f"message_dups={e2_messages.get('duplicate_rows')} idle_ok={idle.get('ok')}",
        )
    )
    object_sha = ev.get("object_sha")
    out.append(
        _gate(
            "new_epoch_identity_matches",
            bool(e2)
            and after_api.get("epoch_id") == e2
            and spool_epoch == e2
            and _latest_epoch(after_db) == e2
            and _capture(after_api).get("kernel_object_sha256") == object_sha,
            f"api={after_api.get('epoch_id')} spool={spool_epoch} "
            f"latest_source={_latest_epoch(after_db)} object={object_sha}",
        )
    )
    return out


def _case_core_restart(ev: dict) -> list[tuple[str, str, str]]:
    before_api = ev["before_api"]
    after_api = ev["after_api"]
    before_db = ev["before_db"]
    after_db = ev["after_db"]
    e1 = before_api.get("epoch_id")
    b_ev = _events(before_db, e1)
    a_ev = _events(after_db, e1)
    a_msg = _messages(after_db, e1)
    ack_before = _ack(before_db, e1) or 0
    ack_after = _ack(after_db, e1)
    out: list[tuple[str, str, str]] = []

    out.append(
        _gate(
            "core_restart_persisted_epoch",
            bool(e1) and after_api.get("epoch_id") == e1 and _latest_epoch(after_db) == e1,
            f"E1={e1} api={after_api.get('epoch_id')} latest_source={_latest_epoch(after_db)}",
        )
    )
    if b_ev.get("truncated") or a_ev.get("truncated"):
        out.append(
            _gate(
                "core_restart_resume_from_committed_cursor",
                False,
                "sequence evidence truncated by the bounded scan",
                not_run=True,
            )
        )
    else:
        le_before = count_at_or_below(b_ev, ack_before)
        le_after = count_at_or_below(a_ev, ack_before)
        out.append(
            _gate(
                "core_restart_resume_from_committed_cursor",
                _int(a_ev.get("max_seq")) is not None
                and _int(b_ev.get("max_seq")) is not None
                and a_ev["max_seq"] > b_ev["max_seq"]
                and le_before == le_after
                and not a_ev.get("duplicate_rows"),
                f"ack_floor={ack_before} max {b_ev.get('max_seq')}->{a_ev.get('max_seq')} "
                f"rows<=ack {le_before}->{le_after}",
            )
        )
    out.append(
        _gate(
            "core_restart_no_duplicate_rows",
            not a_ev.get("truncated")
            and not a_msg.get("truncated")
            and int(a_ev.get("duplicate_rows") or 0) == 0
            and int(a_msg.get("duplicate_rows") or 0) == 0,
            f"event_dups={a_ev.get('duplicate_rows')} "
            f"message_dups={a_msg.get('duplicate_rows')}",
        )
    )
    out.append(
        _gate(
            "core_restart_ack_advances",
            ack_after is not None and ack_after > ack_before,
            f"ack before={ack_before} after={ack_after}",
        )
    )
    out.append(
        _gate(
            "core_restart_no_epoch_change",
            after_api.get("epoch_id") == e1 and not _resets(after_db, e1),
            f"api={after_api.get('epoch_id')} reset_rows={len(_resets(after_db, e1))}",
        )
    )
    during = ev.get("during_db") or {}
    during_spool = during.get("spool") or {}
    before_spool = before_db.get("spool") or {}
    d_before = _int((before_spool.get("state") or {}).get("durable_seq"))
    d_during = _int((during_spool.get("state") or {}).get("durable_seq"))
    if not during:
        out.append(
            _gate(
                "capture_continued_while_core_down",
                False,
                "no spool snapshot while Core was down",
                not_run=True,
            )
        )
    else:
        out.append(
            _gate(
                "capture_continued_while_core_down",
                d_before is not None
                and d_during is not None
                and d_during > d_before
                and during_spool.get("epoch") == e1,
                f"spool durable {d_before}->{d_during} epoch={during_spool.get('epoch')}",
            )
        )
    out.append(
        _gate(
            "core_restart_no_loss",
            not _loss(after_db, e1),
            f"capture_loss rows for E1={len(_loss(after_db, e1))}",
        )
    )
    sources = _sources(after_db, e1)
    out.append(
        _gate(
            "core_restart_identity_matches",
            len(sources) == 1 and sources[0].get("instance_id") == after_api.get("instance_id"),
            f"api={after_api.get('instance_id')} source="
            f"{sources[0].get('instance_id') if sources else None}",
        )
    )
    return out


def _case_upgrade(ev: dict) -> list[tuple[str, str, str]]:
    before_api = ev["before_api"]
    after_api = ev["after_api"]
    before_db = ev["before_db"]
    after_db = ev["after_db"]
    e1 = before_api.get("epoch_id")
    e2 = after_api.get("epoch_id")
    b_ev = _events(before_db, e1)
    a_ev = _events(after_db, e2)
    ack_before = _ack(before_db, e1) or 0
    ack_after = _ack(after_db, e2)
    d_before = _int(_capture(before_api).get("durable_sequence"))
    d_after = _int(_capture(after_api).get("durable_sequence"))
    out: list[tuple[str, str, str]] = []

    old_sha = ev.get("guard_sha")
    new_sha = ev.get("guard_new_sha")
    if not old_sha or not new_sha:
        out.append(
            _gate(
                "upgrade_binary_hash_changed",
                False,
                "no distinct approved old/new Guard pair; upgrade_in_place is NOT RUN",
                not_run=True,
            )
        )
    elif old_sha == new_sha:
        out.append(
            _gate(
                "upgrade_binary_hash_changed",
                False,
                "old and new Guard hashes are identical; a same-artifact restart is not an upgrade",
            )
        )
    else:
        out.append(
            _gate(
                "upgrade_binary_hash_changed",
                True,
                f"old={old_sha} new={new_sha}",
            )
        )

    staged_before = ev.get("staged_before")
    staged_after = ev.get("staged_after")
    staged_ok, staged_reason, staged_not_run = staged_identity_unchanged(
        staged_before, staged_after
    )
    if staged_ok and staged_before:
        manifest_new = staged_before.get("manifest_guard_new_sha256") or ""
        manifest_old = staged_before.get("manifest_old_guard_sha256") or ""
        if manifest_new and new_sha and manifest_new != new_sha:
            staged_ok = False
            staged_reason = (
                f"staged manifest new Guard {manifest_new} != approved {new_sha}"
            )
        elif manifest_old and old_sha and manifest_old != old_sha:
            staged_ok = False
            staged_reason = (
                f"staged manifest old Guard {manifest_old} != approved {old_sha}"
            )
    out.append(
        _gate(
            "upgrade_staged_artifact_untouched",
            staged_ok,
            staged_reason,
            not_run=staged_not_run,
        )
    )

    state_preserved = (
        after_api.get("instance_id") == before_api.get("instance_id")
        and after_api.get("epoch_id") == before_api.get("epoch_id")
        and after_api.get("applied_revision") == before_api.get("applied_revision")
        and ack_after is not None
        and ack_after >= ack_before
        and d_before is not None
        and d_after is not None
        and d_after >= d_before
    )
    out.append(
        _gate(
            "upgrade_state_preserved",
            state_preserved,
            f"instance {before_api.get('instance_id')}->{after_api.get('instance_id')} "
            f"epoch {e1}->{e2} applied {before_api.get('applied_revision')}->"
            f"{after_api.get('applied_revision')} ack {ack_before}->{ack_after} "
            f"durable {d_before}->{d_after}",
        )
    )
    out.append(
        _gate(
            "upgrade_applied_revision_truthful",
            after_api.get("applied_revision") == after_api.get("desired_revision")
            and _int(after_api.get("applied_revision")) is not None
            and _int(after_api.get("desired_revision")) is not None
            and int(after_api.get("applied_revision")) <= int(after_api.get("desired_revision")),
            f"applied={after_api.get('applied_revision')} "
            f"desired={after_api.get('desired_revision')}",
        )
    )
    out.append(
        _gate(
            "upgrade_capture_works",
            bool(after_api.get("connected"))
            and int(a_ev.get("count") or 0) > int(b_ev.get("count") or 0),
            f"events {b_ev.get('count')}->{a_ev.get('count')}",
        )
    )
    if e2 == e1:
        out.append(
            _gate(
                "upgrade_epoch_contract_explicit",
                not _resets(after_db, e2),
                "same spool => same epoch; no spool_epoch_change row",
            )
        )
    else:
        resets = _resets(after_db, e2)
        out.append(
            _gate(
                "upgrade_epoch_contract_explicit",
                len(resets) == 1 and _ack(after_db, e1) == _ack(before_db, e1),
                f"epoch changed {e1}->{e2}; reset_rows={len(resets)}; "
                f"E1 ack {_ack(before_db, e1)}->{_ack(after_db, e1)}",
            )
        )

    # --- Focused upgrade evidence -------------------------------------------
    # These three gates prove the upgrade preserved the committed capture state.
    # They do not claim anything about UDP or the stale-epoch mismatch, which
    # cases 2/3 exercise separately.

    a_msg = _messages(after_db, e2)
    ev_count = int(a_ev.get("count") or 0)
    msg_count = int(a_msg.get("count") or 0)
    # Durable capture sequences start at 1; a summary with no real sequence
    # range (or a 0 sequence) is missing evidence, not a clean result.
    ev_range = _int(a_ev.get("min_seq")) is not None and _int(a_ev.get("min_seq")) >= 1
    msg_range = _int(a_msg.get("min_seq")) is not None and _int(a_msg.get("min_seq")) >= 1
    dup_ok = (
        ev_count > 0
        and msg_count > 0
        and ev_range
        and msg_range
        and not a_ev.get("truncated")
        and not a_msg.get("truncated")
        and int(a_ev.get("duplicate_rows") or 0) == 0
        and int(a_msg.get("duplicate_rows") or 0) == 0
        and int(a_ev.get("count") or 0) == int(a_ev.get("distinct_seq") or 0)
        and int(a_msg.get("count") or 0) == int(a_msg.get("distinct_seq") or 0)
    )
    if ev_count <= 0 or msg_count <= 0 or not ev_range or not msg_range:
        out.append(
            _gate(
                "upgrade_no_duplicate_rows",
                False,
                f"no usable post-upgrade capture sequence evidence for the "
                f"preserved epoch (events={ev_count} min={a_ev.get('min_seq')}; "
                f"messages={msg_count} min={a_msg.get('min_seq')})",
            )
        )
    elif a_ev.get("truncated") or a_msg.get("truncated"):
        out.append(
            _gate(
                "upgrade_no_duplicate_rows",
                False,
                "sequence evidence truncated by the bounded scan",
                not_run=True,
            )
        )
    else:
        out.append(
            _gate(
                "upgrade_no_duplicate_rows",
                dup_ok,
                f"events count={a_ev.get('count')} distinct_seq="
                f"{a_ev.get('distinct_seq')} duplicate_rows={a_ev.get('duplicate_rows')} "
                f"seq_span={a_ev.get('min_seq')}..{a_ev.get('max_seq')}; "
                f"messages count={a_msg.get('count')} distinct_seq="
                f"{a_msg.get('distinct_seq')} duplicate_rows="
                f"{a_msg.get('duplicate_rows')} "
                f"seq_span={a_msg.get('min_seq')}..{a_msg.get('max_seq')} "
                "(capture-sequence coverage, not a primary-key claim)",
            )
        )

    loss_rows = _loss(after_db, e2)
    non_marker = [row for row in loss_rows if row.get("reason") != "spool_epoch_change"]
    markers = _resets(after_db, e2)
    if e2 == e1:
        # A same-spool upgrade must not record a reset or any loss at all.
        loss_ok = not loss_rows
        reasons = sorted({str(row.get("reason")) for row in loss_rows})
        loss_reason = (
            f"same epoch {e2}: loss_rows={len(loss_rows)} "
            f"(spool_epoch_change={len(markers)}, other={len(non_marker)}) "
            f"reasons={reasons}"
        )
    else:
        # An epoch change is only acceptable as the single explicit marker.
        loss_ok = not non_marker and len(markers) == 1
        reasons = sorted({str(row.get("reason")) for row in non_marker})
        loss_reason = (
            f"epoch {e1}->{e2}: non_marker_loss_rows={len(non_marker)} "
            f"spool_epoch_change={len(markers)} reasons={reasons}"
        )
    out.append(_gate("upgrade_no_extra_loss", loss_ok, loss_reason))

    # --- ACK/durable invariant: canonical same-source comparison --------------
    # Compare two readings of the *same* producer generation: Core's committed
    # `capture_ack` (SQLite) against the spool's durable watermark captured in
    # the same `after_db` snapshot. The Guard REST view
    # (`after_api.capture.durable_sequence`) is a cached reconcile projection
    # that legitimately lags a tick, so mixing it with the DB ACK produced a
    # false FAIL in run 4 (DB ack 40 vs cached API durable 20 while the spool
    # durable was 40). The API pair is still reported, as a diagnostic only.
    spool = after_db.get("spool") if isinstance(after_db, dict) else None
    spool_state = spool.get("state") if isinstance(spool, dict) else None
    spool_epoch = spool.get("epoch") if isinstance(spool, dict) else None
    spool_durable: int | None = None
    durable_problem = ""
    if not isinstance(spool_state, dict):
        durable_problem = "spool state evidence is missing or not an object"
    else:
        raw_durable = spool_state.get("durable_seq")
        if type(raw_durable) is not int:
            durable_problem = f"spool durable_seq is not an integer: {raw_durable!r}"
        elif raw_durable < 0:
            durable_problem = f"spool durable_seq is negative: {raw_durable}"
        elif spool_epoch != e2 or spool_state.get("epoch") != e2:
            durable_problem = (
                "spool epoch binding does not match the current Guard epoch "
                f"{e2} (spool.epoch={spool_epoch!r} "
                f"state.epoch={spool_state.get('epoch')!r})"
            )
        else:
            spool_durable = raw_durable

    db_ack_after = _ack(after_db, e2)
    api_ack = _int(_capture(after_api).get("acked_floor"))
    api_durable = d_after  # cached reconcile view; diagnostic only
    ack_ok = (
        not durable_problem
        and spool_durable is not None
        and db_ack_after is not None
        and db_ack_after > ack_before
        and db_ack_after <= spool_durable
    )
    if durable_problem:
        ack_reason = durable_problem
    elif db_ack_after is None:
        ack_reason = f"missing DB capture_ack for epoch {e2}"
    elif db_ack_after <= ack_before:
        ack_reason = (
            f"DB ack {db_ack_after} did not advance past the pre-upgrade floor "
            f"{ack_before}"
        )
    elif db_ack_after > spool_durable:
        ack_reason = (
            f"DB ack {db_ack_after} exceeds the spool durable watermark "
            f"{spool_durable}"
        )
    else:
        ack_reason = "DB ack advanced and stays within the spool durable watermark"
    out.append(
        _gate(
            "upgrade_ack_advances_within_durable",
            ack_ok,
            f"{ack_reason} "
            f"(db_ack_before={ack_before} db_ack_after={db_ack_after} "
            f"spool_durable={spool_durable} epoch={e2}; "
            f"diagnostic api_ack={api_ack} api_durable={api_durable} "
            "is a cached reconcile view and is not the invariant source)",
        )
    )

    bad = ev.get("bad_config") or {}
    if not bad:
        out.append(
            _gate(
                "bad_config_refused",
                False,
                "no bad-config evidence",
                not_run=True,
            )
        )
        out.append(
            _gate(
                "bad_config_rollback_state_preserved",
                False,
                "no bad-config evidence",
                not_run=True,
            )
        )
    else:
        out.append(
            _gate(
                "bad_config_refused",
                int(bad.get("check_rc") or 0) != 0
                and int(bad.get("run_rc") or 0) != 0
                and bool(bad.get("socket_preserved"))
                and bool(bad.get("live_guard_alive")),
                f"check_rc={bad.get('check_rc')} run_rc={bad.get('run_rc')} "
                f"socket_preserved={bad.get('socket_preserved')} "
                f"live_guard_alive={bad.get('live_guard_alive')}",
            )
        )
        out.append(
            _gate(
                "bad_config_rollback_state_preserved",
                bool(bad.get("state_preserved")) and state_preserved,
                f"state_preserved={bad.get('state_preserved')} "
                f"instance/epoch/applied/ack/durable preserved={state_preserved}",
            )
        )
    return out


def evaluate_case_gates(case: str, evidence: dict) -> list[tuple[str, str, str]]:
    if case not in CASES:
        raise ValueError(f"unknown case: {case!r}")
    out = _common_gates(evidence)
    if case == "guard_restart_same_epoch":
        out.extend(_case_same_epoch(evidence))
    elif case == "guard_restart_new_epoch":
        out.extend(_case_new_epoch(evidence))
    elif case == "guard_restart_new_epoch_empty_spool":
        out.extend(_case_empty_spool(evidence))
    elif case == "core_restart":
        out.extend(_case_core_restart(evidence))
    elif case == "upgrade_in_place":
        out.extend(_case_upgrade(evidence))
    return out


# ---------------------------------------------------------------------------
# Status-file acceptance and matrix.
# ---------------------------------------------------------------------------


def read_status(path: str) -> tuple[list[dict], list[str]]:
    problems: list[str] = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as error:
        return [], [f"status file unreadable: {error}"]
    rows: list[dict] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if line.startswith("phase\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            problems.append(f"line {line_number}: truncated row")
            continue
        phase, gate, result = parts[0], parts[1], parts[2]
        reason = parts[3] if len(parts) > 3 else ""
        if not phase or not gate:
            problems.append(f"line {line_number}: empty phase/gate")
            continue
        if result not in ALLOWED_RESULTS:
            problems.append(f"line {line_number}: invalid result {result!r}")
            continue
        rows.append({"phase": phase, "gate": gate, "result": result, "reason": reason})
    if not rows:
        problems.append("status file has no gate rows (empty or truncated)")
    return rows, problems


def _case_id_from_rows(rows: list[dict]) -> tuple[str | None, list[str]]:
    problems: list[str] = []
    selected = [row for row in rows if row["gate"] == "case_selected"]
    if len(selected) != 1:
        problems.append(f"expected exactly one case_selected row, found {len(selected)}")
        return None, problems
    reason = selected[0].get("reason") or ""
    case_id = None
    for token in reason.split():
        if token.startswith("case="):
            case_id = token[len("case=") :]
            break
    if not case_id:
        problems.append("case_selected reason has no case=<id>")
        return None, problems
    if case_id not in CASES:
        problems.append(f"unknown case id {case_id!r}")
    return case_id, problems


def acceptance(
    case: str,
    status_paths: list[str],
    attestation_paths: list[str] | None = None,
) -> dict:
    """Require every case gate exactly once, in phase, with PASS.

    The external `host_hygiene_operator` gate is the one exception: the raw status
    must carry it exactly once as a NOT RUN "pending" row, and the supplied
    post-run attestation must satisfy it. A raw PASS is rejected as a self-claim.
    """
    problems: list[str] = []
    if case not in CASES:
        return {"ok": False, "case": case, "problems": [f"unknown case {case!r}"]}
    contract = required_contract(case)
    allowed_phases = set(ALLOWED_PHASES)
    seen_cases: dict[str, str] = {}
    reports: list[dict] = []
    external_pending: list[str] = []
    for path in status_paths:
        rows, read_problems = read_status(path)
        path_problems = list(read_problems)
        case_id, case_problems = _case_id_from_rows(rows)
        path_problems.extend(case_problems)
        if case_id:
            if case_id in seen_cases:
                path_problems.append(
                    f"duplicate case id {case_id!r} (also in {seen_cases[case_id]})"
                )
            else:
                seen_cases[case_id] = path
            if case_id != case:
                path_problems.append(
                    f"status case id {case_id!r} does not match requested {case!r}"
                )
        by_gate: dict[str, list[dict]] = {}
        for row in rows:
            by_gate.setdefault(row["gate"], []).append(row)
        for expected_phase, alternatives in contract:
            present = [name for name in alternatives if name in by_gate]
            if not present:
                path_problems.append("missing required gate " + "|".join(alternatives))
                continue
            if len(present) > 1:
                path_problems.append(
                    "conflicting ownership branches present: " + ", ".join(present)
                )
                continue
            gate_rows = by_gate[present[0]]
            if len(gate_rows) != 1:
                path_problems.append(
                    f"gate {present[0]} recorded {len(gate_rows)} times (expected exactly once)"
                )
                continue
            row = gate_rows[0]
            if row["phase"] != expected_phase:
                path_problems.append(
                    f"gate {present[0]} recorded under phase {row['phase']!r}, "
                    f"expected {expected_phase!r}"
                )
                continue
            if present[0] in EXTERNAL_GATES:
                if row["result"] == "PASS":
                    path_problems.append(
                        f"gate {present[0]} must not be self-claimed in the raw status; "
                        "it is satisfied only by an external attestation"
                    )
                elif (
                    row["result"] == "NOT RUN"
                    and HOST_PENDING_MARKER in (row.get("reason") or "")
                ):
                    external_pending.append(present[0])
                else:
                    path_problems.append(
                        f"gate {present[0]} is {row['result']} and not in the "
                        "pending external state"
                    )
                continue
            if row["result"] != "PASS":
                path_problems.append(f"gate {present[0]} is {row['result']}")
        required_gates = {
            gate for _phase, alternatives in contract for gate in alternatives
        }
        # Any gate outside the contract is stray, whatever its result. This
        # rejects an unexpected PASS too, so a stray row can never ride along and
        # a "missing required gate" cannot be masked by an extra green line.
        stray_gates = sorted({row["gate"] for row in rows} - required_gates)
        if stray_gates:
            path_problems.append(
                "stray gate(s) outside the contract: " + ", ".join(stray_gates)
            )
        stray_phases = sorted({row["phase"] for row in rows} - allowed_phases)
        if stray_phases:
            path_problems.append(
                "rows for phases outside the contract: " + ", ".join(stray_phases)
            )
        reports.append({"path": path, "case": case_id, "rows": len(rows), "problems": path_problems})
        problems.extend(path_problems)
    if not status_paths:
        problems.append("no status file supplied")
    if len(status_paths) > 1:
        problems.append(f"{len(status_paths)} status files supplied for one case")
    problems.extend(_check_attestations(case, status_paths, attestation_paths or []))
    ok = not problems and len(seen_cases) == 1 and case in seen_cases
    return {
        "ok": ok,
        "case": case,
        "problems": problems[:50],
        "reports": reports,
    }


def matrix(
    status_paths: list[str], attestation_paths: list[str] | None = None
) -> dict:
    by_case: dict[str, list[str]] = {}
    for path in status_paths:
        rows, _problems = read_status(path)
        case_id, _case_problems = _case_id_from_rows(rows)
        if case_id:
            by_case.setdefault(case_id, []).append(path)
    by_case_attestations: dict[str, list[str]] = {}
    for path in attestation_paths or []:
        try:
            data = json.loads(Path(path).read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        case_id = data.get("case") if isinstance(data, dict) else None
        if isinstance(case_id, str):
            by_case_attestations.setdefault(case_id, []).append(path)
    result: dict[str, dict] = {}
    for case in CASES:
        paths = by_case.get(case, [])
        if not paths:
            result[case] = {
                "covered": False,
                "green": False,
                "not_run": True,
                "problems": ["no status file supplied"],
            }
            continue
        verdict = acceptance(case, paths, by_case_attestations.get(case, []))
        result[case] = {
            "covered": True,
            "green": bool(verdict["ok"]),
            "not_run": not verdict["ok"],
            "problems": verdict["problems"],
            "status_files": paths,
        }
    green = all(entry["green"] for entry in result.values())
    return {"ok": green, "cases": result}


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------


def _add_api_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--base", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        required=True,
        help="read the lab password from stdin (never argv)",
    )


def _api_from_args(args: argparse.Namespace) -> ApiClient:
    return ApiClient(args.base, args.origin, args.user)


def _login_from_args(args: argparse.Namespace) -> ApiClient:
    password = read_password_stdin()
    client = _api_from_args(args)
    try:
        client.login(password)
    finally:
        del password
    return client


def cmd_status(args: argparse.Namespace) -> int:
    try:
        client = _login_from_args(args)
        status = client.guard_status()
    except ApiError as error:
        print(str(error), file=sys.stderr)
        return 1
    write_json(args.out, status)
    return 0


def cmd_wait_guard(args: argparse.Namespace) -> int:
    try:
        client = _login_from_args(args)
    except ApiError as error:
        print(str(error), file=sys.stderr)
        return 1
    predicate = guard_predicate(
        expect_epoch=args.expect_epoch,
        expect_epoch_changed_from=args.expect_epoch_changed_from,
        expect_durable=args.expect_durable,
        expect_acked=args.expect_acked,
        require_snapshot_ready=args.require_snapshot_ready,
    )
    ok, samples, reason = wait_for_guard(
        client.guard_status,
        predicate,
        float(args.deadline),
        step_s=0.25,
    )
    write_json(args.samples, {"ok": ok, "reason": reason, "samples": samples})
    print(reason)
    return 0 if ok else 1


def cmd_snapshot(args: argparse.Namespace) -> int:
    path = Path(args.db)
    if not path.is_file():
        print(f"database not found: {path}", file=sys.stderr)
        return 1
    connection = open_ro(str(path))
    try:
        install_hydra_text(connection)
        data = snapshot_db(connection, args.epoch, args.spool_dir)
    except sqlite3.Error as error:
        print(f"snapshot failed: {error}", file=sys.stderr)
        return 1
    finally:
        connection.close()
    write_json(args.out, data)
    return 0


def cmd_spool_state(args: argparse.Namespace) -> int:
    data = read_spool_state(args.dir)
    write_json(args.out, data)
    return 0 if data.get("epoch") and data.get("state") else 1


def cmd_idle_window(args: argparse.Namespace) -> int:
    if not (1 <= args.seconds <= 60):
        print("--seconds must be 1..60", file=sys.stderr)
        return 2
    if not (0.1 <= args.step <= 5):
        print("--step must be 0.1..5", file=sys.stderr)
        return 2
    try:
        client = _login_from_args(args)
    except ApiError as error:
        print(str(error), file=sys.stderr)
        return 1
    connection = open_ro(args.db)
    expectations = {
        "expect_epoch": args.expect_epoch,
        "expect_epoch_changed_from": args.expect_epoch_changed_from,
        "expect_durable": args.expect_durable,
        "expect_acked": args.expect_acked,
        "expect_no_source": args.expect_no_source,
        "expect_no_reset": args.expect_no_reset,
        "expect_no_premature_ack": args.expect_no_premature_ack,
        "expect_stable_messages": args.expect_stable_messages,
    }
    samples: list[dict] = []
    problems: list[str] = []
    try:
        start = time.monotonic()
        while True:
            status = client.guard_status()
            sample = summarize_status(status)
            sample.update(probe_idle_db(connection, args.epoch))
            samples.append(sample)
            if len(samples) > MAX_SAMPLES:
                samples = samples[-MAX_SAMPLES:]
            ok, reason = idle_sample_ok(sample, expectations)
            if not ok:
                problems.append(reason)
                break
            if time.monotonic() - start >= args.seconds:
                break
            time.sleep(args.step)
    except (ApiError, sqlite3.Error) as error:
        problems.append(str(error))
    finally:
        connection.close()
    ok = not problems and bool(samples)
    reason = (
        "bounded observation window satisfied every sample"
        if ok
        else (problems[0] if problems else "no samples collected")
    )
    write_json(
        args.out,
        {
            "ok": ok,
            "reason": reason,
            "epoch": args.epoch,
            "seconds": args.seconds,
            "step": args.step,
            "samples": samples,
            "note": "bounded observation window, not a proof of never",
        },
    )
    print(reason)
    return 0 if ok else 1


def cmd_gates(args: argparse.Namespace) -> int:
    evidence = {
        "before_api": read_json(args.before_api),
        "after_api": read_json(args.after_api),
        "before_db": read_json(args.before_db),
        "after_db": read_json(args.after_db),
        "during_db": read_json(args.during_db) if args.during_db else None,
        "idle": read_json(args.idle) if args.idle else None,
        "staged_before": read_json(args.staged_before) if args.staged_before else None,
        "staged_after": read_json(args.staged_after) if args.staged_after else None,
        "bad_config": read_json(args.bad_config) if args.bad_config else None,
        "guard_sha": args.guard_sha,
        "guard_new_sha": args.guard_new_sha,
        "object_sha": args.object_sha,
        "spool_epoch": None,
    }
    if args.spool_dir:
        spool = read_spool_state(args.spool_dir)
        evidence["spool_epoch"] = spool.get("epoch")
    gates = evaluate_case_gates(args.case, evidence)
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for gate, result, reason in gates:
            safe = str(reason).replace("\t", " ").replace("\n", " ").replace("\r", " ")
            handle.write(f"{gate}\t{result}\t{safe}\n")
    return 0


def cmd_acceptance(args: argparse.Namespace) -> int:
    result = acceptance(args.case, args.status, args.attestation or [])
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


def cmd_matrix(args: argparse.Namespace) -> int:
    result = matrix(args.status, args.attestation or [])
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


def cmd_finalize(args: argparse.Namespace) -> int:
    """Post-run finalizer: bind the raw status + host evidence into an attestation.

    The raw status file is read and hashed, never rewritten.
    """
    attestation, exit_code, problems = build_attestation(
        args.case,
        args.status,
        args.host_before,
        args.host_after,
        source_files=tuple(args.source_identity or ()),
        raw_command=" ".join(sys.argv),
    )
    if attestation is None:
        for problem in problems:
            print(problem, file=sys.stderr)
        print(json.dumps({"ok": False, "case": args.case, "problems": problems},
                         indent=2, sort_keys=True))
        return exit_code
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(attestation, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps({
        "ok": attestation["result"] == "PASS",
        "case": args.case,
        "result": attestation["result"],
        "reason": attestation["reason"],
        "attestation": str(target),
        "raw_status_sha256": attestation["status"]["sha256"],
    }, indent=2, sort_keys=True))
    return exit_code


def cmd_plan(args: argparse.Namespace) -> int:
    manifest = load_guard_manifest(args.guard_manifest)
    result = plan_case(
        args.case,
        args.guard_sha,
        args.guard_new_sha,
        manifest,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_gate_names(args: argparse.Namespace) -> int:
    for spec in gate_specs(args.case, args.phase):
        print(spec)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan", help="pure case plan and refusal")
    plan.add_argument("--case", required=True, choices=CASES)
    plan.add_argument("--guard-sha", required=True)
    plan.add_argument("--guard-new-sha", default=None)
    plan.add_argument("--guard-manifest", default=None)
    plan.set_defaults(func=cmd_plan)

    status = sub.add_parser("status", help="write the authenticated Guard status view")
    _add_api_args(status)
    status.add_argument("--out", required=True)
    status.set_defaults(func=cmd_status)

    wait = sub.add_parser("wait-guard", help="bounded Guard readiness/epoch poll")
    _add_api_args(wait)
    wait.add_argument("--deadline", type=float, default=60)
    wait.add_argument("--samples", required=True)
    wait.add_argument("--expect-epoch", default=None)
    wait.add_argument("--expect-epoch-changed-from", default=None)
    wait.add_argument("--expect-durable", type=int, default=None)
    wait.add_argument("--expect-acked", type=int, default=None)
    wait.add_argument("--require-snapshot-ready", action="store_true")
    wait.set_defaults(func=cmd_wait_guard)

    snapshot = sub.add_parser("snapshot", help="read-only epoch-scoped DB snapshot")
    snapshot.add_argument("--db", required=True)
    snapshot.add_argument("--epoch", required=True)
    snapshot.add_argument("--out", required=True)
    snapshot.add_argument("--spool-dir", default=None)
    snapshot.set_defaults(func=cmd_snapshot)

    spool = sub.add_parser("spool-state", help="read-only spool epoch/state.json")
    spool.add_argument("--dir", required=True)
    spool.add_argument("--out", required=True)
    spool.set_defaults(func=cmd_spool_state)

    idle = sub.add_parser("idle-window", help="bounded idle observation window")
    _add_api_args(idle)
    idle.add_argument("--db", required=True)
    idle.add_argument("--epoch", required=True)
    idle.add_argument("--seconds", type=float, default=10)
    idle.add_argument("--step", type=float, default=0.5)
    idle.add_argument("--out", required=True)
    idle.add_argument("--expect-epoch", default=None)
    idle.add_argument("--expect-epoch-changed-from", default=None)
    idle.add_argument("--expect-durable", type=int, default=None)
    idle.add_argument("--expect-acked", type=int, default=None)
    idle.add_argument("--expect-no-source", action="store_true")
    idle.add_argument("--expect-no-reset", action="store_true")
    idle.add_argument("--expect-no-premature-ack", action="store_true")
    idle.add_argument("--expect-stable-messages", type=int, default=None)
    idle.set_defaults(func=cmd_idle_window)

    gates = sub.add_parser("gates", help="evaluate one case's Python gates")
    gates.add_argument("--case", required=True, choices=CASES)
    gates.add_argument("--before-api", required=True)
    gates.add_argument("--after-api", required=True)
    gates.add_argument("--before-db", required=True)
    gates.add_argument("--after-db", required=True)
    gates.add_argument("--spool-dir", required=True)
    gates.add_argument("--object-sha", required=True)
    gates.add_argument("--out", required=True)
    gates.add_argument("--during-db", default=None)
    gates.add_argument("--idle", default=None)
    gates.add_argument("--staged-before", default=None)
    gates.add_argument("--staged-after", default=None)
    gates.add_argument("--bad-config", default=None)
    gates.add_argument("--guard-sha", default=None)
    gates.add_argument("--guard-new-sha", default=None)
    gates.set_defaults(func=cmd_gates)

    accept = sub.add_parser("acceptance", help="machine phase-gate acceptance")
    accept.add_argument("--case", required=True, choices=CASES)
    accept.add_argument("--status", action="append", required=True)
    accept.add_argument("--attestation", action="append", default=None,
                        help="post-run host attestation from `finalize` (required)")
    accept.set_defaults(func=cmd_acceptance)

    matrix_parser = sub.add_parser("matrix", help="aggregate case status files")
    matrix_parser.add_argument("--status", action="append", required=True)
    matrix_parser.add_argument("--attestation", action="append", default=None)
    matrix_parser.set_defaults(func=cmd_matrix)

    finalize = sub.add_parser(
        "finalize", help="post-run host attestation binding the raw status + evidence"
    )
    finalize.add_argument("--case", required=True, choices=CASES)
    finalize.add_argument("--status", required=True)
    finalize.add_argument("--host-before", required=True)
    finalize.add_argument("--host-after", default=None)
    finalize.add_argument("--out", required=True)
    finalize.add_argument("--source-identity", action="append", default=None)
    finalize.set_defaults(func=cmd_finalize)

    names = sub.add_parser("gate-names", help="print gate specs for a phase")
    names.add_argument("--case", required=True, choices=CASES)
    names.add_argument("--phase", required=True, choices=ALLOWED_PHASES)
    names.set_defaults(func=cmd_gate_names)

    return parser


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
