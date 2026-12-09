#!/usr/bin/env python3
"""Pure, network-free RED/GREEN tests for the guard-lifecycle harness.

No Hydra process, socket, listener, mount, BPF program, SQLite database under a
lab, or real network call is used. The SQL tests build a temporary database from
the real migration DDL; the gate tests use synthetic API/DB snapshots that have
the same shape the runtime verifier writes.

Run: python3 tests/operator/guard-lifecycle/test_lifecycle.py
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))

import lifecycle  # noqa: E402

OBJECT = lifecycle.APPROVED_OBJECT_SHA
CURRENT = lifecycle.CURRENT_GUARD_SHA
OLD = lifecycle.OLD_GUARD_SHA
NEW = "b" * 64


# ---------------------------------------------------------------------------
# Synthetic evidence builders (same shape as lifecycle.py writes).
# ---------------------------------------------------------------------------


def seq_summary(count: int, min_seq: int, max_seq: int, *, duplicate_rows: int = 0,
                duplicate_seqs=None) -> dict:
    seqs = list(range(min_seq, max_seq + 1))
    counts = {seq: 1 for seq in seqs}
    if duplicate_rows and seqs:
        counts[seqs[0]] = 1 + duplicate_rows
    return {
        "count": sum(counts.values()),
        "distinct_seq": len(counts),
        "min_seq": min(counts) if counts else None,
        "max_seq": max(counts) if counts else None,
        "duplicate_rows": duplicate_rows,
        "duplicate_seqs": duplicate_seqs or ([seqs[0]] if duplicate_rows and seqs else []),
        "seq_counts": {str(seq): value for seq, value in counts.items()},
        "truncated": False,
        "table": "synthetic",
        "epoch": "E",
    }


def empty_summary() -> dict:
    return seq_summary(0, 0, 0) | {"min_seq": None, "max_seq": None, "seq_counts": {}}


def epoch_entry(*, instance: str | None, ack: int | None, loss=None, events=None,
                messages=None, flows=None) -> dict:
    return {
        "source": (
            [{"epoch": "E", "backend_kind": "guard", "instance_id": instance,
              "first_seen_ms": 1, "last_seen_ms": 2}]
            if instance
            else []
        ),
        "ack": ack,
        "loss": loss or [],
        "events": events or empty_summary(),
        "messages": messages or empty_summary(),
        "flows": flows or empty_summary(),
    }


def api(epoch: str, instance: str, durable: int, acked: int, *, applied=1,
        desired=1, connected=True, last_error=None, modes=None) -> dict:
    return {
        "connected": connected,
        "installed": True,
        "instance_id": instance,
        "epoch_id": epoch,
        "desired_revision": desired,
        "applied_revision": applied,
        "supported_inspection_modes": modes if modes is not None else ["observe"],
        "capture": {
            "durable": True,
            "spool_epoch_id": epoch,
            "durable_sequence": durable,
            "acked_floor": acked,
            "kernel_object_sha256": OBJECT,
        },
        "last_error": last_error,
    }


def db(epochs: dict[str, dict], latest_epoch: str, *, spool_durable: int = 0) -> dict:
    return {
        "epochs": epochs,
        "latest_source": {"epoch": latest_epoch, "backend_kind": "guard"},
        "spool": {
            "epoch": latest_epoch,
            # Faithful to `read_spool_state`: the nested state carries its own
            # version and epoch, which the canonical upgrade ACK gate binds to.
            "state": {
                "version": 2,
                "epoch": latest_epoch,
                "durable_seq": spool_durable,
                "acked_floor": 0,
            },
        },
    }


def evidence_same_epoch() -> dict:
    return {
        "before_api": api("E1", "inst-1", 5, 3),
        "after_api": api("E1", "inst-1", 8, 6),
        "before_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=3,
                               events=seq_summary(5, 1, 5),
                               messages=seq_summary(3, 1, 3))},
            "E1",
            spool_durable=5,
        ),
        "after_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=6,
                               events=seq_summary(8, 1, 8),
                               messages=seq_summary(6, 1, 6))},
            "E1",
            spool_durable=8,
        ),
        "during_db": None,
        "idle": {"ok": True, "reason": "bounded observation window satisfied"},
        "spool_epoch": "E1",
        "object_sha": OBJECT,
    }


def reset_row(epoch: str) -> dict:
    return {
        "service_id": "unknown",
        "epoch": epoch,
        "reason": "spool_epoch_change",
        "first_seq": 1,
        "last_seq": 1,
        "count": 0,
        "bytes_rejected": 0,
        "updated_ms": 10,
    }


def evidence_new_epoch() -> dict:
    return {
        "before_api": api("E1", "inst-1", 5, 3),
        "after_api": api("E2", "inst-2", 5, 5),
        "before_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=3,
                               events=seq_summary(5, 1, 5),
                               messages=seq_summary(3, 1, 3))},
            "E1",
            spool_durable=5,
        ),
        "after_db": db(
            {
                "E1": epoch_entry(instance="inst-1", ack=3,
                                  events=seq_summary(5, 1, 5),
                                  messages=seq_summary(3, 1, 3)),
                "E2": epoch_entry(instance="inst-2", ack=5, loss=[reset_row("E2")],
                                  events=seq_summary(5, 1, 5),
                                  messages=seq_summary(3, 1, 3)),
            },
            "E2",
            spool_durable=5,
        ),
        "during_db": None,
        "idle": None,
        "spool_epoch": "E2",
        "object_sha": OBJECT,
    }


def idle_samples(epoch: str, *, durable=0, acked=0, source=0, reset=0,
                 db_ack=None, messages=3) -> dict:
    sample = {
        "connected": True,
        "epoch_id": epoch,
        "durable_sequence": durable,
        "acked_floor": acked,
        "db_source_count": source,
        "db_ack": db_ack,
        "db_reset_rows": reset,
        "db_message_count": messages,
        "last_error": "",
    }
    return {"ok": True, "reason": "ok", "samples": [sample, dict(sample)]}


def evidence_empty_spool() -> dict:
    return {
        "before_api": api("E1", "inst-1", 5, 3),
        "after_api": api("E2", "inst-2", 1, 1),
        "before_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=3,
                               events=seq_summary(5, 1, 5),
                               messages=seq_summary(3, 1, 3))},
            "E1",
            spool_durable=5,
        ),
        "after_db": db(
            {
                "E1": epoch_entry(instance="inst-1", ack=3,
                                  events=seq_summary(5, 1, 5),
                                  messages=seq_summary(3, 1, 3)),
                "E2": epoch_entry(instance="inst-2", ack=1, loss=[reset_row("E2")],
                                  events=seq_summary(1, 1, 1),
                                  messages=seq_summary(1, 1, 1)),
            },
            "E2",
            spool_durable=1,
        ),
        "during_db": None,
        "idle": idle_samples("E2"),
        "spool_epoch": "E2",
        "object_sha": OBJECT,
    }


def evidence_core_restart() -> dict:
    return {
        "before_api": api("E1", "inst-1", 5, 3),
        "after_api": api("E1", "inst-1", 8, 6),
        "before_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=3,
                               events=seq_summary(5, 1, 5),
                               messages=seq_summary(3, 1, 3))},
            "E1",
            spool_durable=5,
        ),
        "after_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=6,
                               events=seq_summary(8, 1, 8),
                               messages=seq_summary(6, 1, 6))},
            "E1",
            spool_durable=8,
        ),
        "during_db": {
            "spool": {"epoch": "E1", "state": {"durable_seq": 8, "acked_floor": 0}}
        },
        "idle": None,
        "spool_epoch": "E1",
        "object_sha": OBJECT,
    }


def staged_identity(generated_at: str, *, guard_new: str | None = NEW) -> dict:
    """Real-shaped staged identity, as `lifecycle_staged_identity` writes it."""
    return {
        "generated_at": generated_at,
        "core": "a" * 64,
        "guard": CURRENT,
        "guard_new": guard_new or "",
        "object": OBJECT,
        "config": "b" * 64,
        "helper": "c" * 64,
        "manifest_sha256": "d" * 64,
        "manifest_guard_new_sha256": guard_new or "",
        "manifest_guard_new_bytes": "6075760",
        "manifest_old_guard_sha256": CURRENT,
        "manifest_embedded_object_sha256": OBJECT,
        "manifest_new_guard_path": "/root/lifecycle-artifact/bin/hydra-guard",
        "manifest_old_guard_path": "historical/guard-4438e6f0/hydra-guard",
        "manifest_source_hashes": "apps/hydra-guard/src/grpc/telemetry.rs=" + "e" * 64,
    }


def evidence_upgrade() -> dict:
    return {
        "before_api": api("E1", "inst-1", 5, 3),
        "after_api": api("E1", "inst-1", 8, 6),
        "before_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=3,
                               events=seq_summary(5, 1, 5),
                               messages=seq_summary(3, 1, 3))},
            "E1",
            spool_durable=5,
        ),
        "after_db": db(
            {"E1": epoch_entry(instance="inst-1", ack=6,
                               events=seq_summary(8, 1, 8),
                               messages=seq_summary(6, 1, 6))},
            "E1",
            spool_durable=8,
        ),
        "during_db": None,
        "idle": None,
        "spool_epoch": "E1",
        "object_sha": OBJECT,
        "guard_sha": CURRENT,
        "guard_new_sha": NEW,
        # Different audit timestamps, identical artifact identity: the gate must
        # pass. This is the real producer shape (I1 regression guard).
        "staged_before": staged_identity("2026-12-05T10:00:00Z"),
        "staged_after": staged_identity("2026-12-05T10:00:05Z"),
        "bad_config": {
            "check_rc": 1,
            "run_rc": 1,
            "socket_preserved": True,
            "live_guard_alive": True,
            "state_preserved": True,
        },
    }


EVIDENCE = {
    "guard_restart_same_epoch": evidence_same_epoch,
    "guard_restart_new_epoch": evidence_new_epoch,
    "guard_restart_new_epoch_empty_spool": evidence_empty_spool,
    "core_restart": evidence_core_restart,
    "upgrade_in_place": evidence_upgrade,
}


def results(case: str, ev: dict) -> dict[str, tuple[str, str]]:
    return {gate: (result, reason) for gate, result, reason in
            lifecycle.evaluate_case_gates(case, ev)}


def assert_all_pass(testcase: unittest.TestCase, case: str, ev: dict) -> None:
    mapped = results(case, ev)
    failed = {name: value for name, value in mapped.items() if value[0] != "PASS"}
    testcase.assertEqual(failed, {}, f"unexpected non-PASS gates for {case}: {failed}")


# ---------------------------------------------------------------------------
# Status-file builders.
# ---------------------------------------------------------------------------


def green_rows(case: str, *, host_pending: bool = True) -> list[dict]:
    rows = []
    for phase, alternatives in lifecycle.required_contract(case):
        gate = alternatives[0]
        if gate == "host_hygiene_operator":
            if host_pending:
                rows.append({
                    "phase": phase,
                    "gate": gate,
                    "result": "NOT RUN",
                    "reason": "pending external operator attestation; run lifecycle.py finalize",
                })
            else:
                rows.append({
                    "phase": phase,
                    "gate": gate,
                    "result": "PASS",
                    "reason": "self-claimed by the raw status (must be rejected)",
                })
            continue
        rows.append({
            "phase": phase,
            "gate": gate,
            "result": "PASS",
            "reason": f"case={case}" if gate == "case_selected" else "synthetic green gate",
        })
    return rows


def write_status(path: Path, rows: list[dict]) -> None:
    lines = ["phase\tgate\tresult\treason"]
    for row in rows:
        lines.append(f"{row['phase']}\t{row['gate']}\t{row['result']}\t{row['reason']}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class StatusFiles:
    def __init__(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp.name)

    def make(self, name: str, rows: list[dict]) -> str:
        path = self.dir / name
        write_status(path, rows)
        return str(path)

    def close(self) -> None:
        self.temp.cleanup()


# ---------------------------------------------------------------------------
# Tests: case planning, refusal and dry-run purity.
# ---------------------------------------------------------------------------


class PlanAndRefusalTests(unittest.TestCase):
    def test_same_epoch_and_core_restart_are_build_independent(self) -> None:
        for case in ("guard_restart_same_epoch", "core_restart"):
            for sha in (CURRENT, OLD):
                plan = lifecycle.plan_case(case, sha)
                self.assertTrue(plan["supported"], (case, sha, plan))
                self.assertFalse(plan["epoch_reset_required"])

    def test_old_guard_is_refused_for_epoch_reset_cases(self) -> None:
        for case in ("guard_restart_new_epoch",
                     "guard_restart_new_epoch_empty_spool"):
            plan = lifecycle.plan_case(case, OLD)
            self.assertFalse(plan["supported"])
            self.assertIn("predates", plan["reason"])

    def test_current_guard_supports_epoch_reset_cases(self) -> None:
        for case in ("guard_restart_new_epoch",
                     "guard_restart_new_epoch_empty_spool"):
            plan = lifecycle.plan_case(case, CURRENT)
            self.assertTrue(plan["supported"], plan)

    def test_unknown_guard_is_refused(self) -> None:
        plan = lifecycle.plan_case("guard_restart_same_epoch", "f" * 64)
        self.assertFalse(plan["supported"])
        self.assertIn("not an approved artifact", plan["reason"])

    def test_upgrade_without_a_pair_is_not_run(self) -> None:
        plan = lifecycle.plan_case("upgrade_in_place", CURRENT)
        self.assertFalse(plan["supported"])
        self.assertIn("NOT RUN", plan["reason"])
        self.assertIn("same-artifact", plan["reason"])

    def test_upgrade_same_artifact_is_not_an_upgrade(self) -> None:
        plan = lifecycle.plan_case("upgrade_in_place", CURRENT, CURRENT)
        self.assertFalse(plan["supported"])
        self.assertIn("identical", plan["reason"])

    def test_upgrade_needs_an_approved_manifest(self) -> None:
        plan = lifecycle.plan_case("upgrade_in_place", CURRENT, NEW)
        self.assertFalse(plan["supported"])
        self.assertIn("manifest", plan["reason"])

    def test_upgrade_with_distinct_approved_pair_is_supported(self) -> None:
        manifest = {
            "path": "manifest.json",
            "sha256": "c" * 64,
            "guard_new_sha256": NEW,
            "old_guard_sha256": CURRENT,
            "epoch_reset_supported": True,
        }
        plan = lifecycle.plan_case("upgrade_in_place", CURRENT, NEW, manifest)
        self.assertTrue(plan["supported"], plan)

    def test_host_hygiene_is_never_pass_by_default(self) -> None:
        self.assertEqual(lifecycle.host_hygiene_plan(None, None)["result"], "NOT RUN")
        self.assertEqual(lifecycle.host_hygiene_plan("a", "a")["result"], "PASS")
        self.assertEqual(lifecycle.host_hygiene_plan("a", "b")["result"], "FAIL")

    def test_plan_order_proves_state_dependencies(self) -> None:
        same = lifecycle.plan_case("guard_restart_same_epoch", CURRENT)["steps"]
        self.assertLess(same.index("stop_guard"), same.index("start_guard_same_artifact"))
        self.assertLess(same.index("start_guard_same_artifact"),
                        same.index("wait_guard_same_epoch"))
        self.assertLess(same.index("wait_guard_same_epoch"), same.index("idle_window_same_epoch"))
        self.assertLess(same.index("idle_window_same_epoch"), same.index("run_client_after"))
        self.assertLess(same.index("run_client_after"), same.index("snapshot_after"))
        self.assertLess(same.index("snapshot_after"), same.index("evaluate_gates"))

        core = lifecycle.plan_case("core_restart", CURRENT)["steps"]
        self.assertLess(core.index("stop_core"), core.index("wait_core_exit"))
        self.assertLess(core.index("wait_core_exit"), core.index("run_client_during_core_down"))
        self.assertLess(core.index("run_client_during_core_down"),
                        core.index("wait_spool_durable"))
        self.assertLess(core.index("wait_spool_durable"), core.index("start_core_same_db"))
        self.assertLess(core.index("start_core_same_db"), core.index("wait_core_api"))
        self.assertLess(core.index("wait_core_api"), core.index("run_client_after"))

        empty = lifecycle.plan_case("guard_restart_new_epoch_empty_spool", CURRENT)["steps"]
        self.assertLess(empty.index("reset_spool"), empty.index("start_guard_new_epoch"))
        self.assertLess(empty.index("start_guard_new_epoch"),
                        empty.index("wait_guard_empty_spool"))
        self.assertLess(empty.index("wait_guard_empty_spool"),
                        empty.index("idle_window_empty_spool"))
        self.assertLess(empty.index("idle_window_empty_spool"),
                        empty.index("run_client_empty_spool"))

    def test_dry_run_plan_is_pure(self) -> None:
        original = lifecycle.subprocess.run
        lifecycle.subprocess.run = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("plan must not spawn a process")
        )
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = lifecycle.main([
                    "plan", "--case", "core_restart", "--guard-sha", CURRENT,
                ])
        finally:
            lifecycle.subprocess.run = original
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["case"], "core_restart")
        self.assertTrue(payload["supported"])


# ---------------------------------------------------------------------------
# Tests: acceptance / matrix.
# ---------------------------------------------------------------------------


class AcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = StatusFiles()
        self.addCleanup(self.files.close)

    def test_green_report_with_attestation_is_accepted(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("green.tsv", green_rows(case))
        attestation = make_attestation(self.files.dir, case, path)
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertTrue(verdict["ok"], verdict)
        self.assertEqual(verdict["problems"], [])

    def test_missing_gate_is_rejected(self) -> None:
        case = "core_restart"
        rows = green_rows(case)
        rows = [row for row in rows if row["gate"] != "core_restart_ack_advances"]
        path = self.files.make("missing.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("missing required gate" in p for p in verdict["problems"]))

    def test_duplicate_gate_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        rows = green_rows(case)
        rows.append(dict(rows[0]))
        path = self.files.make("duplicate.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("recorded 2 times" in p for p in verdict["problems"]))

    def test_wrong_phase_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        rows = green_rows(case)
        for row in rows:
            if row["gate"] == "guard_stopped_clean":
                row["phase"] = "postflight"
        path = self.files.make("wrong-phase.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("recorded under phase" in p for p in verdict["problems"]))

    def test_fail_and_not_run_are_rejected(self) -> None:
        for result in ("FAIL", "NOT RUN", "SKIP"):
            case = "guard_restart_same_epoch"
            rows = green_rows(case)
            for row in rows:
                if row["gate"] == "no_duplicate_rows":
                    row["result"] = result
            path = self.files.make(f"{result}.tsv", rows)
            verdict = lifecycle.acceptance(case, [path])
            self.assertFalse(verdict["ok"], result)
            self.assertTrue(any(f"is {result}" in p for p in verdict["problems"]), verdict)

    def test_stray_phase_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        rows = green_rows(case)
        rows.append({"phase": "capture-chain", "gate": "stray", "result": "PASS", "reason": ""})
        path = self.files.make("stray.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("phases outside" in p for p in verdict["problems"]))

    def test_unexpected_non_pass_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        rows = green_rows(case)
        rows.append({"phase": "lifecycle", "gate": "extra_gate", "result": "NOT RUN",
                     "reason": ""})
        path = self.files.make("extra.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("stray gate" in p for p in verdict["problems"]))

    def test_stray_pass_gate_is_rejected(self) -> None:
        # A stray PASS must not be able to ride along beside a complete contract.
        case = "guard_restart_same_epoch"
        rows = green_rows(case)
        rows.append({"phase": "lifecycle", "gate": "invented_green", "result": "PASS",
                     "reason": ""})
        path = self.files.make("stray-pass.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("stray gate" in p for p in verdict["problems"]))

    def test_conflicting_alternatives_are_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        rows = green_rows(case)
        rows.append({"phase": "lifecycle", "gate": "netns_mount_preexisting",
                     "result": "PASS", "reason": ""})
        path = self.files.make("conflict.tsv", rows)
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("conflicting ownership" in p for p in verdict["problems"]))

    def test_duplicate_case_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        one = self.files.make("one.tsv", green_rows(case))
        two = self.files.make("two.tsv", green_rows(case))
        verdict = lifecycle.acceptance(case, [one, two])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("duplicate case" in p for p in verdict["problems"]), verdict)

    def test_empty_and_truncated_files_are_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        empty = self.files.dir / "empty.tsv"
        empty.write_text("", encoding="utf-8")
        verdict = lifecycle.acceptance(case, [str(empty)])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("no gate rows" in p for p in verdict["problems"]), verdict)

        truncated = self.files.dir / "truncated.tsv"
        truncated.write_text("phase\tgate\tresult\treason\nlifecycle\tcase_selected\n",
                             encoding="utf-8")
        verdict = lifecycle.acceptance(case, [str(truncated)])
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("truncated row" in p for p in verdict["problems"]), verdict)

    def test_matrix_never_assumes_a_missing_case(self) -> None:
        paths = [
            self.files.make(f"{case}.tsv", green_rows(case))
            for case in lifecycle.CASES[:2]
        ]
        attestations = [
            str(make_attestation(self.files.dir, case, path))
            for case, path in zip(lifecycle.CASES[:2], paths)
        ]
        result = lifecycle.matrix(paths, attestation_paths=attestations)
        self.assertFalse(result["ok"])
        self.assertTrue(result["cases"][lifecycle.CASES[0]]["green"])
        self.assertFalse(result["cases"][lifecycle.CASES[-1]]["covered"])
        self.assertTrue(result["cases"][lifecycle.CASES[-1]]["not_run"])

    def test_matrix_is_green_only_when_all_five_cases_are_green(self) -> None:
        paths = [
            self.files.make(f"all-{case}.tsv", green_rows(case))
            for case in lifecycle.CASES
        ]
        attestations = [
            str(make_attestation(self.files.dir, case, path))
            for case, path in zip(lifecycle.CASES, paths)
        ]
        result = lifecycle.matrix(paths, attestation_paths=attestations)
        self.assertTrue(result["ok"], result)


# ---------------------------------------------------------------------------
# Tests: gate contract mirror (hard-coded expected names).
# ---------------------------------------------------------------------------


class GateContractTests(unittest.TestCase):
    def assert_phase(self, case: str, phase: str, expected: list[str]) -> None:
        self.assertEqual(lifecycle.gate_specs(case, phase), expected, case)

    def test_same_epoch_contract(self) -> None:
        case = "guard_restart_same_epoch"
        self.assert_phase(case, "lifecycle", [
            "case_selected", "staged_identity_before", "staged_identity_after",
            "staged_identity_unchanged", "mount_namespace_private",
            "netns_mount_owned|netns_mount_preexisting", "isolated_netns",
            "case_config_render", "guard_config_single_service", "guard_config_check",
            "fixture_server_ready", "guard_connected_ready", "lab_user_bootstrapped",
            "core_uid_matches_allowed", "core_api_ready", "setup_capture_rows",
            "setup_ack_advanced", "epoch_before_recorded",
            "host_hygiene_operator", "guard_stopped_clean", "guard_restarted",
            "new_guard_pid_owned", "core_survives_guard_restart",
            "fixture_round_trip_after_restart", "guard_object_sha_matches",
            "guard_inspection_modes_observe_only",
            "guard_epoch_matches_spool_epoch_file",
            "guard_instance_matches_capture_source", "same_epoch_preserved",
            "instance_id_preserved", "durable_sequence_preserved", "ack_floor_preserved",
            "applied_revision_preserved", "resume_from_committed_cursor",
            "no_duplicate_rows", "no_epoch_change_loss", "capture_source_single_row",
            "identity_matches_after_restart",
        ])

    def test_new_epoch_contract(self) -> None:
        case = "guard_restart_new_epoch"
        self.assert_phase(case, "lifecycle", [
            "case_selected", "staged_identity_before", "staged_identity_after",
            "staged_identity_unchanged", "mount_namespace_private",
            "netns_mount_owned|netns_mount_preexisting", "isolated_netns",
            "case_config_render", "guard_config_single_service", "guard_config_check",
            "fixture_server_ready", "guard_connected_ready", "lab_user_bootstrapped",
            "core_uid_matches_allowed", "core_api_ready", "setup_capture_rows",
            "setup_ack_advanced", "epoch_before_recorded",
            "host_hygiene_operator", "guard_build_supports_new_epoch",
            "guard_stopped_clean", "guard_restarted", "new_guard_pid_owned",
            "spool_reset_lab_owned", "core_survives_guard_restart",
            "fixture_round_trip_new_epoch", "guard_object_sha_matches",
            "guard_inspection_modes_observe_only",
            "guard_epoch_matches_spool_epoch_file",
            "guard_instance_matches_capture_source", "new_epoch_observed",
            "new_epoch_rows_present", "first_new_epoch_sequence_is_one",
            "epoch_change_loss_present_exactly_once",
            "epoch_change_loss_is_marker_not_count", "old_epoch_not_acked",
            "capture_source_one_row_per_epoch", "no_silent_merge", "stream_not_refused",
            "new_epoch_identity_matches",
        ])

    def test_empty_spool_contract(self) -> None:
        case = "guard_restart_new_epoch_empty_spool"
        lifecycle_gates = lifecycle.gate_specs(case, "lifecycle")
        self.assertIn("empty_spool_epoch_observed", lifecycle_gates)
        self.assertIn("empty_spool_idle_no_error", lifecycle_gates)
        self.assertIn("empty_spool_no_premature_ack", lifecycle_gates)
        self.assertIn("empty_spool_no_reset_before_event", lifecycle_gates)
        self.assertIn("first_batch_after_reset_seq_one", lifecycle_gates)
        self.assertIn("reset_row_present_with_first_batch", lifecycle_gates)
        self.assertIn("fixture_round_trip_empty_spool", lifecycle_gates)
        self.assertIn("guard_build_supports_new_epoch", lifecycle_gates)

    def test_core_restart_contract(self) -> None:
        case = "core_restart"
        lifecycle_gates = lifecycle.gate_specs(case, "lifecycle")
        for gate in (
            "core_stopped_clean", "core_restarted", "core_pid_replaced_owned",
            "guard_survives_core_restart", "fixture_round_trip_after_core_restart",
            "core_restart_persisted_epoch",
            "core_restart_resume_from_committed_cursor",
            "core_restart_no_duplicate_rows", "core_restart_ack_advances",
            "core_restart_no_epoch_change", "capture_continued_while_core_down",
            "core_restart_no_loss", "core_restart_identity_matches",
        ):
            self.assertIn(gate, lifecycle_gates)
        self.assertNotIn("guard_build_supports_new_epoch", lifecycle_gates)

    def test_upgrade_contract(self) -> None:
        case = "upgrade_in_place"
        lifecycle_gates = lifecycle.gate_specs(case, "lifecycle")
        for gate in (
            "guard_build_supports_new_epoch", "guard_new_binary_verified",
            "guard_stopped_clean", "guard_restarted", "new_guard_pid_owned",
            "core_survives_guard_restart", "fixture_round_trip_upgrade",
            "upgrade_binary_hash_changed", "upgrade_staged_artifact_untouched",
            "upgrade_state_preserved", "upgrade_applied_revision_truthful",
            "upgrade_capture_works", "upgrade_epoch_contract_explicit",
            "bad_config_refused", "bad_config_rollback_state_preserved",
        ):
            self.assertIn(gate, lifecycle_gates)
        self.assertNotIn("binary_swap_same_artifact", lifecycle_gates)

    def test_preflight_and_postflight_contract(self) -> None:
        case = "guard_restart_same_epoch"
        preflight = lifecycle.gate_specs(case, "preflight")
        for gate in (
            "glibc_2_39_or_newer", "kernel_6_6_or_newer", "bpftool_present",
            "unshare_present", "zstd_present", "core_binary", "guard_binary",
            "guard_example_config", "load_helper_present", "load_helper_binary",
            "load_helper_arch", "load_helper_glibc", "lab_subnet_free",
            "preflight_gate",
        ):
            self.assertIn(gate, preflight)
        postflight = lifecycle.gate_specs(case, "postflight")
        for gate in (
            "owned_resources_released", "no_unowned_lab_process", "netns_dir_cleanup",
            "production_pids_unchanged", "production_listeners_unchanged",
            "production_iptables_unchanged", "production_nft_unchanged",
            "production_bpf-progs_unchanged", "production_bpf-links_unchanged",
            "production_bpf-net_unchanged", "production_qdisc_unchanged",
            "production_mounts_unchanged", "no_stale_lab_mount",
        ):
            self.assertIn(gate, postflight)

    def test_every_required_gate_is_unique_per_case(self) -> None:
        for case in lifecycle.CASES:
            specs = lifecycle.all_gate_specs(case)
            names = [name for spec in specs for name in spec.split("|")]
            self.assertEqual(len(names), len(set(names)), f"duplicate gate in {case}")


# ---------------------------------------------------------------------------
# Tests: SQL (epoch-scoped loss is non-vacuous).
# ---------------------------------------------------------------------------


MIGRATION_0028 = REPO / "migrations/0028_capture_spool_state.sql"
MIGRATION_0031 = REPO / "migrations/0031_capture_source.sql"

TRAFFIC_DDL = """
CREATE TABLE traffic_flows_zstd(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
  service_id TEXT NOT NULL, occurred_ms INTEGER NOT NULL,
  client_ip TEXT NOT NULL, data BLOB NOT NULL CHECK(length(data)<=65792));
CREATE TABLE traffic_messages_zstd(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
  flow_id TEXT NOT NULL, service_id TEXT NOT NULL,
  occurred_ms INTEGER NOT NULL, data BLOB NOT NULL CHECK(length(data)<=65792));
CREATE TABLE traffic_events_zstd(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
  flow_id TEXT NOT NULL, kind TEXT NOT NULL, service_id TEXT NOT NULL,
  data BLOB NOT NULL CHECK(length(data)<=65792));
"""


def make_db() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(MIGRATION_0028.read_text(encoding="utf-8"))
    connection.executescript(MIGRATION_0031.read_text(encoding="utf-8"))
    connection.executescript(TRAFFIC_DDL)
    lifecycle.install_hydra_text(
        connection, runner=lambda blob: bytes(blob).decode("utf-8")
    )
    return connection


def insert_event(connection, event_id: str, seq: int, epoch: str, service="guard-tcp"):
    payload = json.dumps({
        "event_id": event_id,
        "flow_id": "flow-1",
        "kind": "message",
        "service_id": service,
        "capture_sequence": seq,
        "spool_epoch_id": epoch,
    })
    connection.execute(
        "INSERT INTO traffic_events_zstd(event_id,flow_id,kind,service_id,data) "
        "VALUES(?,?,?,?,?)",
        (event_id, "flow-1", "message", service, payload.encode("utf-8")),
    )


class SqlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = make_db()
        self.addCleanup(self.connection.close)

    def test_epoch_scoped_loss_finds_unknown_service_marker(self) -> None:
        self.connection.execute(
            "INSERT INTO capture_loss(service_id,epoch,reason,first_seq,last_seq,count,"
            "bytes_rejected,updated_ms) VALUES('unknown','E2','spool_epoch_change',1,1,0,0,10)"
        )
        self.connection.commit()
        rows = lifecycle.loss_rows(self.connection, "E2")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["service_id"], "unknown")
        self.assertEqual(lifecycle.reset_rows(self.connection, "E2"), rows)

        # Non-vacuity: the old service-scoped query cannot see the marker.
        service_scoped = self.connection.execute(
            "SELECT COUNT(*) FROM capture_loss WHERE service_id=? AND epoch=?",
            ("guard-tcp", "E2"),
        ).fetchone()[0]
        self.assertEqual(service_scoped, 0)
        self.assertEqual(lifecycle.loss_rows(self.connection, "E1"), [])

    def test_ack_and_source_are_epoch_scoped(self) -> None:
        self.connection.execute(
            "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) "
            "VALUES('E2',7,10)"
        )
        self.connection.execute(
            "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,"
            "last_seen_ms) VALUES('E2','guard','inst-2',1,10)"
        )
        self.connection.commit()
        self.assertEqual(lifecycle.ack_value(self.connection, "E2"), 7)
        self.assertIsNone(lifecycle.ack_value(self.connection, "E1"))
        sources = lifecycle.source_rows(self.connection, "E2")
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0]["instance_id"], "inst-2")
        self.assertEqual(lifecycle.latest_source(self.connection)["epoch"], "E2")

    def test_sequence_coverage_and_duplicates(self) -> None:
        for seq in (1, 2, 3):
            insert_event(self.connection, f"e{seq}", seq, "E2")
        self.connection.commit()
        summary = lifecycle.epoch_sequence_summary(
            self.connection, "traffic_events_zstd", "E2"
        )
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["distinct_seq"], 3)
        self.assertEqual(summary["min_seq"], 1)
        self.assertEqual(summary["max_seq"], 3)
        self.assertEqual(summary["duplicate_rows"], 0)
        self.assertEqual(lifecycle.count_at_or_below(summary, 2), 2)
        self.assertFalse(summary["truncated"])

        insert_event(self.connection, "e2b", 2, "E2")
        self.connection.commit()
        summary = lifecycle.epoch_sequence_summary(
            self.connection, "traffic_events_zstd", "E2"
        )
        self.assertEqual(summary["duplicate_rows"], 1)
        self.assertEqual(summary["duplicate_seqs"], [2])

    def test_other_epoch_rows_do_not_leak(self) -> None:
        insert_event(self.connection, "e1", 1, "E1")
        insert_event(self.connection, "e2", 1, "E2")
        self.connection.commit()
        self.assertEqual(
            lifecycle.epoch_sequence_summary(
                self.connection, "traffic_events_zstd", "E2"
            )["count"],
            1,
        )


# ---------------------------------------------------------------------------
# Tests: gate logic (pass and failure variants).
# ---------------------------------------------------------------------------


class GateLogicTests(unittest.TestCase):
    def test_all_cases_pass_on_green_evidence(self) -> None:
        for case, builder in EVIDENCE.items():
            with self.subTest(case=case):
                assert_all_pass(self, case, builder())

    def test_same_epoch_fails_when_reset_row_appears(self) -> None:
        ev = evidence_same_epoch()
        ev["after_db"]["epochs"]["E1"]["loss"] = [reset_row("E1")]
        mapped = results("guard_restart_same_epoch", ev)
        self.assertEqual(mapped["no_epoch_change_loss"][0], "FAIL")

    def test_same_epoch_fails_when_old_rows_are_recommitted(self) -> None:
        ev = evidence_same_epoch()
        # The after snapshot re-inserted a row at or below the committed cursor.
        ev["after_db"]["epochs"]["E1"]["events"] = seq_summary(
            8, 1, 8, duplicate_rows=1
        )
        mapped = results("guard_restart_same_epoch", ev)
        self.assertEqual(mapped["resume_from_committed_cursor"][0], "FAIL")

    def test_new_epoch_fails_without_reset_row(self) -> None:
        ev = evidence_new_epoch()
        ev["after_db"]["epochs"]["E2"]["loss"] = []
        mapped = results("guard_restart_new_epoch", ev)
        self.assertEqual(mapped["epoch_change_loss_present_exactly_once"][0], "FAIL")
        self.assertEqual(mapped["epoch_change_loss_is_marker_not_count"][0], "FAIL")

    def test_new_epoch_fails_when_old_epoch_ack_advances(self) -> None:
        ev = evidence_new_epoch()
        ev["after_db"]["epochs"]["E1"]["ack"] = 4
        mapped = results("guard_restart_new_epoch", ev)
        self.assertEqual(mapped["old_epoch_not_acked"][0], "FAIL")

    def test_new_epoch_fails_on_duplicate_sequence(self) -> None:
        ev = evidence_new_epoch()
        ev["after_db"]["epochs"]["E2"]["events"] = seq_summary(
            5, 1, 5, duplicate_rows=1
        )
        mapped = results("guard_restart_new_epoch", ev)
        self.assertEqual(mapped["no_silent_merge"][0], "FAIL")

    def test_new_epoch_fails_when_first_sequence_is_not_one(self) -> None:
        ev = evidence_new_epoch()
        ev["after_db"]["epochs"]["E2"]["events"] = seq_summary(4, 2, 5)
        mapped = results("guard_restart_new_epoch", ev)
        self.assertEqual(mapped["first_new_epoch_sequence_is_one"][0], "FAIL")

    def test_empty_spool_idle_violation_fails(self) -> None:
        ev = evidence_empty_spool()
        ev["idle"] = idle_samples("E2", durable=1)
        mapped = results("guard_restart_new_epoch_empty_spool", ev)
        self.assertEqual(mapped["empty_spool_idle_no_error"][0], "FAIL")

    def test_empty_spool_premature_ack_fails(self) -> None:
        ev = evidence_empty_spool()
        ev["idle"] = idle_samples("E2", db_ack=1)
        mapped = results("guard_restart_new_epoch_empty_spool", ev)
        self.assertEqual(mapped["empty_spool_no_premature_ack"][0], "FAIL")

    def test_empty_spool_reset_before_event_fails(self) -> None:
        ev = evidence_empty_spool()
        ev["idle"] = idle_samples("E2", reset=1)
        mapped = results("guard_restart_new_epoch_empty_spool", ev)
        self.assertEqual(mapped["empty_spool_no_reset_before_event"][0], "FAIL")

    def test_empty_spool_missing_first_batch_reset_fails(self) -> None:
        ev = evidence_empty_spool()
        ev["after_db"]["epochs"]["E2"]["loss"] = []
        mapped = results("guard_restart_new_epoch_empty_spool", ev)
        self.assertEqual(mapped["reset_row_present_with_first_batch"][0], "FAIL")

    def test_core_restart_fails_when_ack_does_not_advance(self) -> None:
        ev = evidence_core_restart()
        ev["after_db"]["epochs"]["E1"]["ack"] = 3
        mapped = results("core_restart", ev)
        self.assertEqual(mapped["core_restart_ack_advances"][0], "FAIL")

    def test_core_restart_fails_when_capture_stopped_while_core_down(self) -> None:
        ev = evidence_core_restart()
        ev["during_db"]["spool"]["state"]["durable_seq"] = 5
        mapped = results("core_restart", ev)
        self.assertEqual(mapped["capture_continued_while_core_down"][0], "FAIL")

    def test_core_restart_fails_on_epoch_change(self) -> None:
        ev = evidence_core_restart()
        ev["after_db"]["epochs"]["E1"]["loss"] = [reset_row("E1")]
        mapped = results("core_restart", ev)
        self.assertEqual(mapped["core_restart_no_epoch_change"][0], "FAIL")
        self.assertEqual(mapped["core_restart_no_loss"][0], "FAIL")

    def test_upgrade_without_pair_is_not_run(self) -> None:
        ev = evidence_upgrade()
        ev["guard_new_sha"] = None
        mapped = results("upgrade_in_place", ev)
        self.assertEqual(mapped["upgrade_binary_hash_changed"][0], "NOT RUN")

    def test_upgrade_same_artifact_fails(self) -> None:
        ev = evidence_upgrade()
        ev["guard_new_sha"] = CURRENT
        mapped = results("upgrade_in_place", ev)
        self.assertEqual(mapped["upgrade_binary_hash_changed"][0], "FAIL")

    def test_upgrade_bad_config_not_refused_fails(self) -> None:
        ev = evidence_upgrade()
        ev["bad_config"]["check_rc"] = 0
        mapped = results("upgrade_in_place", ev)
        self.assertEqual(mapped["bad_config_refused"][0], "FAIL")

    def test_upgrade_state_not_preserved_fails(self) -> None:
        ev = evidence_upgrade()
        ev["after_api"]["instance_id"] = "different"
        mapped = results("upgrade_in_place", ev)
        self.assertEqual(mapped["upgrade_state_preserved"][0], "FAIL")

    def test_object_and_mode_mismatch_fail(self) -> None:
        ev = evidence_same_epoch()
        ev["after_api"]["capture"]["kernel_object_sha256"] = "f" * 64
        ev["after_api"]["supported_inspection_modes"] = ["observe", "strict_response"]
        mapped = results("guard_restart_same_epoch", ev)
        self.assertEqual(mapped["guard_object_sha_matches"][0], "FAIL")
        self.assertEqual(mapped["guard_inspection_modes_observe_only"][0], "FAIL")


# ---------------------------------------------------------------------------
# Tests: bounded waits (fake clock, no sleeps).
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def now(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


class WaitTests(unittest.TestCase):
    def test_timeout_is_bounded_and_reported(self) -> None:
        clock = FakeClock()
        ok, samples, reason = lifecycle.wait_for_guard(
            lambda: {"connected": False, "last_error": "down"},
            lifecycle.guard_predicate(),
            1.0,
            step_s=0.25,
            now=clock.now,
            sleep=clock.sleep,
        )
        self.assertFalse(ok)
        self.assertIn("deadline", reason)
        self.assertLessEqual(len(samples), 6)
        self.assertAlmostEqual(clock.value, 1.0)

    def test_predicate_succeeds_after_two_polls(self) -> None:
        clock = FakeClock()
        calls = {"n": 0}

        def fetch():
            calls["n"] += 1
            if calls["n"] < 3:
                return {"connected": True, "epoch_id": "E1", "capture": {}}
            return {"connected": True, "epoch_id": "E2", "capture": {"durable_sequence": 0}}

        ok, samples, reason = lifecycle.wait_for_guard(
            fetch,
            lifecycle.guard_predicate(expect_epoch="E2", expect_durable=0),
            5.0,
            step_s=0.25,
            now=clock.now,
            sleep=clock.sleep,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(len(samples), 3)

    def test_idle_predicate_rejects_nonzero_durable(self) -> None:
        sample = {
            "connected": True,
            "epoch_id": "E2",
            "durable_sequence": 1,
            "acked_floor": 0,
            "db_source_count": 0,
            "db_ack": None,
            "db_reset_rows": 0,
            "db_message_count": 3,
        }
        ok, reason = lifecycle.idle_sample_ok(
            sample, {"expect_epoch": "E2", "expect_durable": 0}
        )
        self.assertFalse(ok)
        self.assertIn("durable_sequence", reason)


# ---------------------------------------------------------------------------
# Tests: secret handling.
# ---------------------------------------------------------------------------


class SecretTests(unittest.TestCase):
    def test_parser_has_no_password_argument(self) -> None:
        source = (HERE / "lifecycle.py").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"--password(?!-stdin)", source))
        self.assertIn("--password-stdin", source)

    def test_no_secret_is_printed_or_recorded(self) -> None:
        for name in ("lifecycle.py", "driver.sh", "lifecycle_lib.sh", "cases.sh"):
            path = HERE / name
            if not path.exists():
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                lowered = line.lower()
                if any(marker in lowered for marker in ("print(", "write(", "say ", "record ",
                                                        "log")):
                    self.assertNotIn("authorization", lowered, (name, line))
                    self.assertNotIn("lab_password", lowered, (name, line))
                    self.assertNotIn("echo $password", lowered, (name, line))

    def test_password_is_read_from_stdin(self) -> None:
        source = (HERE / "lifecycle.py").read_text(encoding="utf-8")
        self.assertIn("def read_password_stdin", source)
        self.assertIn("sys.stdin.readline", source)


# ---------------------------------------------------------------------------
# Tests: staged identity (I1) — artifact fields only, manifest identity kept.
# ---------------------------------------------------------------------------


class StagedIdentityTests(unittest.TestCase):
    def _gate(self, ev: dict) -> tuple[str, str]:
        mapped = results("upgrade_in_place", ev)
        return mapped["upgrade_staged_artifact_untouched"]

    def test_generated_at_difference_does_not_fail_the_gate(self) -> None:
        ev = evidence_upgrade()
        self.assertNotEqual(
            ev["staged_before"]["generated_at"], ev["staged_after"]["generated_at"]
        )
        result, reason = self._gate(ev)
        self.assertEqual(result, "PASS", reason)

    def test_changed_artifact_digest_fails(self) -> None:
        ev = evidence_upgrade()
        ev["staged_after"]["guard"] = "f" * 64
        result, reason = self._gate(ev)
        self.assertEqual(result, "FAIL", reason)
        self.assertIn("guard", reason)

    def test_changed_manifest_new_hash_fails(self) -> None:
        ev = evidence_upgrade()
        ev["staged_after"]["manifest_guard_new_sha256"] = "f" * 64
        result, reason = self._gate(ev)
        self.assertEqual(result, "FAIL", reason)

    def test_changed_manifest_size_or_path_fails(self) -> None:
        for key, value in (
            ("manifest_guard_new_bytes", "1"),
            ("manifest_new_guard_path", "/elsewhere/hydra-guard"),
            ("manifest_source_hashes", "apps/hydra-guard/src/grpc/telemetry.rs=" + "f" * 64),
        ):
            with self.subTest(key=key):
                ev = evidence_upgrade()
                ev["staged_after"][key] = value
                result, reason = self._gate(ev)
                self.assertEqual(result, "FAIL", reason)

    def test_unreadable_digest_is_not_run_not_fail(self) -> None:
        ev = evidence_upgrade()
        ev["staged_after"]["config"] = "unavailable"
        result, reason = self._gate(ev)
        self.assertEqual(result, "NOT RUN", reason)

    def test_missing_staged_evidence_is_not_run(self) -> None:
        ev = evidence_upgrade()
        ev["staged_after"] = None
        result, reason = self._gate(ev)
        self.assertEqual(result, "NOT RUN", reason)

    def test_manifest_hash_must_match_the_supplied_pair(self) -> None:
        ev = evidence_upgrade()
        ev["staged_before"]["manifest_guard_new_sha256"] = "f" * 64
        ev["staged_after"]["manifest_guard_new_sha256"] = "f" * 64
        result, reason = self._gate(ev)
        self.assertEqual(result, "FAIL", reason)
        self.assertIn("manifest new Guard", reason)


# ---------------------------------------------------------------------------
# Tests: read-only SQLite snapshot atomicity (I2).
# ---------------------------------------------------------------------------


class ReadTransactionTests(unittest.TestCase):
    def _writer_db(self, path: Path) -> sqlite3.Connection:
        writer = sqlite3.connect(path)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.executescript(MIGRATION_0028.read_text(encoding="utf-8"))
        writer.executescript(MIGRATION_0031.read_text(encoding="utf-8"))
        writer.executescript(TRAFFIC_DDL)
        writer.execute(
            "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,"
            "last_seen_ms) VALUES('E1','guard','inst-1',1,1)"
        )
        writer.execute(
            "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) "
            "VALUES('E1',5,1)"
        )
        writer.commit()
        return writer

    def test_read_transaction_pins_one_snapshot_across_a_commit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wal.sqlite3"
            writer = self._writer_db(path)
            reader = lifecycle.open_ro(str(path))
            lifecycle.install_hydra_text(
                reader, runner=lambda blob: bytes(blob).decode("utf-8")
            )
            try:
                with lifecycle.read_transaction(reader):
                    ack_first = lifecycle.ack_value(reader, "E1")
                    source_first = lifecycle.source_rows(reader, "E1")
                    snapshot = lifecycle.snapshot_db(reader, "E1", None)
                    # A concurrent writer commits between the reader's queries.
                    writer.execute(
                        "UPDATE capture_ack SET last_committed_sequence=6 "
                        "WHERE spool_epoch_id='E1'"
                    )
                    writer.commit()
                    ack_second = lifecycle.ack_value(reader, "E1")
                    source_second = lifecycle.source_rows(reader, "E1")
                self.assertEqual(ack_first, 5)
                self.assertEqual(ack_second, 5, "the read snapshot must stay pinned")
                self.assertEqual(len(source_first), 1)
                self.assertEqual(len(source_second), 1)
                self.assertEqual(snapshot["epochs"]["E1"]["ack"], 5)
                self.assertEqual(snapshot["capture_ack"][0]["last_committed_sequence"], 5)
                # After the transaction ends the reader sees the new commit.
                self.assertEqual(lifecycle.ack_value(reader, "E1"), 6)
            finally:
                reader.close()
                writer.close()

    def test_probe_idle_db_is_consistent_with_its_own_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wal.sqlite3"
            writer = self._writer_db(path)
            reader = lifecycle.open_ro(str(path))
            try:
                probe = lifecycle.probe_idle_db(reader, "E1")
                self.assertEqual(probe["db_ack"], 5)
                self.assertEqual(probe["db_source_count"], 1)
                self.assertNotIn("db_error", probe)
            finally:
                reader.close()
                writer.close()


class BoundedDecodeTests(unittest.TestCase):
    def test_sequence_summary_reports_truncation_at_the_bound(self) -> None:
        connection = make_db()
        self.addCleanup(connection.close)
        for seq in (1, 2, 3):
            insert_event(connection, f"b{seq}", seq, "E9")
        connection.commit()
        original = lifecycle.MAX_DB_ROWS
        lifecycle.MAX_DB_ROWS = 2
        try:
            summary = lifecycle.epoch_sequence_summary(
                connection, "traffic_events_zstd", "E9"
            )
        finally:
            lifecycle.MAX_DB_ROWS = original
        self.assertTrue(summary["truncated"])


# ---------------------------------------------------------------------------
# Tests: real CLI wiring (I3) — subprocess for gates/snapshot/gate-names/
# acceptance; in-process fake client for the HTTP-backed wait-guard/status.
# No listener, socket, Hydra process or network call is made.
# ---------------------------------------------------------------------------

CLI = HERE / "lifecycle.py"


def _zstd_compress(blob: bytes) -> bytes:
    completed = subprocess.run(
        ["zstd", "-q", "-c"], input=blob, capture_output=True, check=True
    )
    return completed.stdout


def _write_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


class CliSubprocessTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_gate_names_matches_the_python_contract(self) -> None:
        for case in lifecycle.CASES:
            for phase in lifecycle.ALLOWED_PHASES:
                with self.subTest(case=case, phase=phase):
                    completed = self._run("gate-names", "--case", case, "--phase", phase)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    emitted = completed.stdout.split()
                    self.assertEqual(emitted, lifecycle.gate_specs(case, phase))

    def test_gates_cli_produces_expected_tsv(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ev = evidence_same_epoch()
            before_api = _write_json(root / "before-api.json", ev["before_api"])
            after_api = _write_json(root / "after-api.json", ev["after_api"])
            before_db = _write_json(root / "before-db.json", ev["before_db"])
            after_db = _write_json(root / "after-db.json", ev["after_db"])
            idle = _write_json(root / "idle.json", ev["idle"])
            spool = root / "spool"
            spool.mkdir()
            (spool / "epoch").write_text("E1\n", encoding="utf-8")
            out = root / "gates.tsv"
            completed = self._run(
                "gates", "--case", "guard_restart_same_epoch",
                "--before-api", str(before_api), "--after-api", str(after_api),
                "--before-db", str(before_db), "--after-db", str(after_db),
                "--spool-dir", str(spool), "--object-sha", OBJECT,
                "--out", str(out), "--idle", str(idle),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            rows = [line.split("\t") for line in out.read_text().splitlines() if line]
            names = {row[0] for row in rows}
            expected = set(lifecycle.COMMON_PY_GATES) | set(
                lifecycle.CASE_PY_GATES["guard_restart_same_epoch"]
            )
            self.assertEqual(names, expected)
            self.assertTrue(all(row[1] == "PASS" for row in rows), rows)

    def test_gates_cli_marks_old_epoch_ack_advance_fail(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ev = evidence_new_epoch()
            ev["after_db"]["epochs"]["E1"]["ack"] = 4
            before_api = _write_json(root / "b-api.json", ev["before_api"])
            after_api = _write_json(root / "a-api.json", ev["after_api"])
            before_db = _write_json(root / "b-db.json", ev["before_db"])
            after_db = _write_json(root / "a-db.json", ev["after_db"])
            spool = root / "spool"
            spool.mkdir()
            (spool / "epoch").write_text("E2\n", encoding="utf-8")
            out = root / "gates.tsv"
            completed = self._run(
                "gates", "--case", "guard_restart_new_epoch",
                "--before-api", str(before_api), "--after-api", str(after_api),
                "--before-db", str(before_db), "--after-db", str(after_db),
                "--spool-dir", str(spool), "--object-sha", OBJECT,
                "--out", str(out),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            mapped = {}
            for line in out.read_text().splitlines():
                if line:
                    gate, result, _reason = line.split("\t", 2)
                    mapped[gate] = result
            self.assertEqual(mapped["old_epoch_not_acked"], "FAIL")

    def test_snapshot_cli_is_read_only_and_decodes_zstd(self) -> None:
        if not shutil.which("zstd"):
            self.skipTest("zstd CLI unavailable; the read-only decoder cannot run")
        import hashlib

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "lab.sqlite3"
            connection = sqlite3.connect(db)
            connection.executescript(MIGRATION_0028.read_text(encoding="utf-8"))
            connection.executescript(MIGRATION_0031.read_text(encoding="utf-8"))
            connection.executescript(TRAFFIC_DDL)
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                "INSERT INTO capture_source(epoch,backend_kind,instance_id,"
                "first_seen_ms,last_seen_ms) VALUES('E1','guard','inst-1',1,2)"
            )
            connection.execute(
                "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) "
                "VALUES('E1',3,2)"
            )
            for seq in (1, 2, 3):
                payload = json.dumps({
                    "event_id": f"e{seq}", "flow_id": "f1", "kind": "message",
                    "service_id": "guard-tcp", "capture_sequence": seq,
                    "spool_epoch_id": "E1",
                }).encode("utf-8")
                connection.execute(
                    "INSERT INTO traffic_events_zstd(event_id,flow_id,kind,service_id,data) "
                    "VALUES(?,?,?,?,?)",
                    (f"e{seq}", "f1", "message", "guard-tcp", _zstd_compress(payload)),
                )
            connection.commit()
            connection.close()
            digest_before = hashlib.sha256(db.read_bytes()).hexdigest()
            spool = root / "spool"
            spool.mkdir()
            (spool / "epoch").write_text("E1\n", encoding="utf-8")
            out = root / "snapshot.json"
            completed = self._run(
                "snapshot", "--db", str(db), "--epoch", "E1",
                "--spool-dir", str(spool), "--out", str(out),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["decoder"], "zstd-cli")
            self.assertEqual(data["epochs"]["E1"]["ack"], 3)
            self.assertEqual(data["epochs"]["E1"]["events"]["min_seq"], 1)
            self.assertEqual(data["epochs"]["E1"]["events"]["max_seq"], 3)
            self.assertEqual(data["epochs"]["E1"]["events"]["count"], 3)
            self.assertEqual(data["spool"]["epoch"], "E1")
            digest_after = hashlib.sha256(db.read_bytes()).hexdigest()
            self.assertEqual(digest_before, digest_after, "the snapshot must not write")

    def test_acceptance_cli_rejects_a_stray_pass(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = "core_restart"
            rows = green_rows(case)
            rows.append({"phase": "lifecycle", "gate": "invented_green",
                         "result": "PASS", "reason": ""})
            path = root / "status.tsv"
            write_status(path, rows)
            completed = self._run("acceptance", "--case", case, "--status", str(path))
            self.assertEqual(completed.returncode, 1, completed.stdout)
            self.assertIn("stray gate", completed.stdout)

    def test_acceptance_cli_accepts_a_complete_green_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = "guard_restart_new_epoch_empty_spool"
            path = root / "status.tsv"
            write_status(path, green_rows(case))
            attestation = make_attestation(root, case, str(path))
            completed = self._run(
                "acceptance", "--case", case, "--status", str(path),
                "--attestation", str(attestation),
            )
            self.assertEqual(completed.returncode, 0, completed.stdout)

    def test_acceptance_cli_without_attestation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = "core_restart"
            path = root / "status.tsv"
            write_status(path, green_rows(case))
            completed = self._run("acceptance", "--case", case, "--status", str(path))
            self.assertEqual(completed.returncode, 1, completed.stdout)
            self.assertIn("attestation", completed.stdout.lower())

    def test_plan_cli_is_pure_and_reports_support(self) -> None:
        completed = self._run("plan", "--case", "core_restart", "--guard-sha", OLD)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["supported"])


class FakeApiCliTests(unittest.TestCase):
    """Exercise the production command flow with an in-process fake client."""

    class FakeClient:
        status: dict = {}

        def __init__(self, base: str, origin: str, user: str) -> None:
            self.base = base
            self.origin = origin
            self.user = user

        def login(self, password: str) -> None:
            self.password = password

        def guard_status(self) -> dict:
            return dict(self.status)

    def _run(self, argv: list[str]) -> tuple[int, str]:
        original_client = lifecycle.ApiClient
        original_stdin = sys.stdin
        lifecycle.ApiClient = self.FakeClient
        sys.stdin = io.StringIO("lab-password\n")
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = lifecycle.main(argv)
            return code, out.getvalue()
        finally:
            lifecycle.ApiClient = original_client
            sys.stdin = original_stdin

    def test_wait_guard_succeeds_on_the_first_satisfying_status(self) -> None:
        self.FakeClient.status = {
            "connected": True,
            "installed": True,
            "instance_id": "inst-1",
            "epoch_id": "E1",
            "desired_revision": 1,
            "applied_revision": 1,
            "supported_inspection_modes": ["observe"],
            "capture": {"durable_sequence": 3, "acked_floor": 1},
            "last_error": None,
        }
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.json"
            code, output = self._run([
                "wait-guard", "--base", "http://127.0.0.1:1",
                "--origin", "https://localhost:1", "--user", "lab",
                "--password-stdin", "--deadline", "1",
                "--samples", str(samples), "--expect-epoch", "E1",
            ])
            self.assertEqual(code, 0, output)
            data = json.loads(samples.read_text(encoding="utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["samples"][0]["epoch_id"], "E1")

    def test_wait_guard_reports_a_timeout_without_a_listening_socket(self) -> None:
        self.FakeClient.status = {
            "connected": False,
            "installed": False,
            "capture": None,
            "last_error": "not connected",
        }
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.json"
            code, output = self._run([
                "wait-guard", "--base", "http://127.0.0.1:1",
                "--origin", "https://localhost:1", "--user", "lab",
                "--password-stdin", "--deadline", "0.3",
                "--samples", str(samples), "--expect-epoch", "E1",
            ])
            self.assertEqual(code, 1, output)
            data = json.loads(samples.read_text(encoding="utf-8"))
            self.assertFalse(data["ok"])
            self.assertIn("deadline", data["reason"])

    def test_status_cli_writes_the_status_shape(self) -> None:
        self.FakeClient.status = {
            "connected": True,
            "installed": True,
            "instance_id": "inst-1",
            "epoch_id": "E1",
            "applied_revision": 1,
            "supported_inspection_modes": ["observe"],
            "capture": {"durable_sequence": 3, "acked_floor": 1},
        }
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "status.json"
            code, output = self._run([
                "status", "--base", "http://127.0.0.1:1",
                "--origin", "https://localhost:1", "--user", "lab",
                "--password-stdin", "--out", str(out),
            ])
            self.assertEqual(code, 0, output)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["epoch_id"], "E1")
            self.assertEqual(data["instance_id"], "inst-1")


class ProhibitedRuntimeTests(unittest.TestCase):
    def test_no_test_creates_a_listener_or_socket(self) -> None:
        # The pure suite must never open a listener/socket; the HTTP-backed
        # commands are exercised with an in-process fake client instead.
        tokens = ("socket" + ".socket", "socket" + ".listen",
                  "AF_" + "INET", "bind" + "((", "listen" + "((")
        for name in ("lifecycle.py", "driver.sh", "lifecycle_lib.sh", "cases.sh",
                     "test_lifecycle.py", "test_shell.sh"):
            text = (HERE / name).read_text(encoding="utf-8")
            for token in tokens:
                self.assertNotIn(token, text, f"{name} contains {token}")


# ---------------------------------------------------------------------------
# F2: external post-run host attestation (two-phase).
#
# The driver records `host_hygiene_operator` as a single NOT RUN "pending"
# row. A separate `finalize` step, run after owned cleanup and an independent
# host measurement, binds the raw status hash + before/after evidence files +
# timestamps into an attestation. Acceptance consumes that attestation; the raw
# status is never rewritten and a self-claimed PASS is rejected.
# ---------------------------------------------------------------------------

PENDING_HOST_REASON = "pending external operator attestation"


def green_rows(case: str, *, host_pending: bool = True) -> list[dict]:
    rows = []
    for phase, alternatives in lifecycle.required_contract(case):
        gate = alternatives[0]
        if gate == "host_hygiene_operator":
            if host_pending:
                rows.append({
                    "phase": phase,
                    "gate": gate,
                    "result": "NOT RUN",
                    "reason": PENDING_HOST_REASON + "; run lifecycle.py finalize",
                })
            else:
                rows.append({
                    "phase": phase,
                    "gate": gate,
                    "result": "PASS",
                    "reason": "self-claimed by the raw status (must be rejected)",
                })
            continue
        rows.append({
            "phase": phase,
            "gate": gate,
            "result": "PASS",
            "reason": f"case={case}" if gate == "case_selected" else "synthetic green gate",
        })
    return rows


def write_evidence(path: Path, payload: bytes, mtime: int | None = None) -> Path:
    path.write_bytes(payload)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def make_attestation(
    directory: Path,
    case: str,
    status_path: str,
    *,
    before: bytes = b"host-before\n",
    after: bytes | None = b"host-before\n",
    status_mtime: int = 1_700_000_000,
    after_mtime: int = 1_700_000_100,
    result: str | None = None,
    status_sha: str | None = None,
    att_case: str | None = None,
    omit_after: bool = False,
) -> Path:
    os.utime(status_path, (status_mtime, status_mtime))
    before_path = write_evidence(directory / f"{case}-before.txt", before, status_mtime - 50)
    attestation = {
        "schema": 1,
        "case": att_case or case,
        "status": {
            "path": status_path,
            "sha256": status_sha or hashlib.sha256(Path(status_path).read_bytes()).hexdigest(),
            "mtime": status_mtime,
        },
        "host_before": {
            "path": str(before_path),
            "sha256": hashlib.sha256(before).hexdigest(),
            "mtime": status_mtime - 50,
            "bytes": len(before),
        },
        "result": result or "PASS",
        "reason": "synthetic attestation",
        "finalized_at": "2026-12-05T15:00:00Z",
        "source_identity": {"tool": "lifecycle.py"},
    }
    if not omit_after:
        after_bytes = after if after is not None else b""
        after_path = write_evidence(directory / f"{case}-after.txt", after_bytes, after_mtime)
        attestation["host_after"] = {
            "path": str(after_path),
            "sha256": hashlib.sha256(after_bytes).hexdigest(),
            "mtime": after_mtime,
            "bytes": len(after_bytes),
        }
    out = directory / f"{case}-attestation.json"
    out.write_text(json.dumps(attestation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out


class HostAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = StatusFiles()
        self.addCleanup(self.files.close)

    def test_raw_status_self_claim_is_rejected(self) -> None:
        # Behavioural RED for the pre-fix evaluator: a raw PASS for the host gate
        # is exactly the run-1 "copy before as before-and-after" shape.
        case = "guard_restart_same_epoch"
        path = self.files.make("selfclaim.tsv", green_rows(case, host_pending=False))
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"], verdict)
        self.assertTrue(
            any("host_hygiene_operator" in p for p in verdict["problems"]), verdict
        )

    def test_acceptance_requires_an_attestation(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("pending.tsv", green_rows(case))
        verdict = lifecycle.acceptance(case, [path])
        self.assertFalse(verdict["ok"], verdict)
        self.assertTrue(any("attestation" in p.lower() for p in verdict["problems"]), verdict)

    def test_equal_post_dated_attestation_is_accepted(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("green-pending.tsv", green_rows(case))
        attestation = make_attestation(self.files.dir, case, path)
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertTrue(verdict["ok"], verdict)

    def test_mismatched_evidence_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("mismatch.tsv", green_rows(case))
        attestation = make_attestation(
            self.files.dir, case, path, before=b"before\n", after=b"after\n",
            result="FAIL",
        )
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertFalse(verdict["ok"], verdict)

    def test_stale_status_hash_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("stale.tsv", green_rows(case))
        attestation = make_attestation(
            self.files.dir, case, path, status_sha="f" * 64
        )
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertFalse(verdict["ok"], verdict)
        self.assertTrue(any("sha256" in p for p in verdict["problems"]), verdict)

    def test_foreign_case_attestation_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("foreign.tsv", green_rows(case))
        attestation = make_attestation(
            self.files.dir, case, path, att_case="core_restart"
        )
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertFalse(verdict["ok"], verdict)
        self.assertTrue(any("case" in p for p in verdict["problems"]), verdict)

    def test_not_post_dated_attestation_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("backdated.tsv", green_rows(case))
        attestation = make_attestation(
            self.files.dir, case, path, status_mtime=1_700_000_100,
            after_mtime=1_700_000_000,
        )
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertFalse(verdict["ok"], verdict)
        self.assertTrue(any("post" in p.lower() or "mtime" in p.lower()
                            for p in verdict["problems"]), verdict)

    def test_missing_after_evidence_file_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("no-after.tsv", green_rows(case))
        attestation = make_attestation(self.files.dir, case, path)
        data = json.loads(attestation.read_text(encoding="utf-8"))
        Path(data["host_after"]["path"]).unlink()
        verdict = lifecycle.acceptance(case, [path], attestation_paths=[str(attestation)])
        self.assertFalse(verdict["ok"], verdict)

    def test_extra_attestation_for_the_same_case_is_rejected(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("dup-attest.tsv", green_rows(case))
        first = make_attestation(self.files.dir, case, path)
        second = self.files.dir / "second.json"
        second.write_text(first.read_text(encoding="utf-8"), encoding="utf-8")
        verdict = lifecycle.acceptance(
            case, [path], attestation_paths=[str(first), str(second)]
        )
        self.assertFalse(verdict["ok"], verdict)


class FinalizeCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = StatusFiles()
        self.addCleanup(self.files.close)

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_finalize_absent_after_is_not_run(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("f-absent.tsv", green_rows(case))
        before = write_evidence(self.files.dir / "b.txt", b"before\n")
        out = self.files.dir / "attest-absent.json"
        completed = self._run(
            "finalize", "--case", case, "--status", path,
            "--host-before", str(before), "--out", str(out),
        )
        self.assertEqual(completed.returncode, 3, completed.stdout + completed.stderr)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["result"], "NOT RUN")

    def test_finalize_mismatch_is_fail(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("f-mismatch.tsv", green_rows(case))
        before = write_evidence(self.files.dir / "b2.txt", b"before\n", 1_700_000_000)
        after = write_evidence(self.files.dir / "a2.txt", b"after\n", 1_700_000_100)
        os.utime(path, (1_699_999_900, 1_699_999_900))
        out = self.files.dir / "attest-mismatch.json"
        completed = self._run(
            "finalize", "--case", case, "--status", path,
            "--host-before", str(before), "--host-after", str(after), "--out", str(out),
        )
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["result"], "FAIL")

    def test_finalize_equal_post_dated_is_pass(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("f-equal.tsv", green_rows(case))
        os.utime(path, (1_700_000_000, 1_700_000_000))
        before = write_evidence(self.files.dir / "b3.txt", b"host\n", 1_699_999_900)
        after = write_evidence(self.files.dir / "a3.txt", b"host\n", 1_700_000_100)
        out = self.files.dir / "attest-equal.json"
        completed = self._run(
            "finalize", "--case", case, "--status", path,
            "--host-before", str(before), "--host-after", str(after), "--out", str(out),
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["result"], "PASS")
        self.assertEqual(data["status"]["sha256"],
                         hashlib.sha256(Path(path).read_bytes()).hexdigest())
        # The raw status must be untouched by finalize.
        self.assertTrue(Path(path).read_text(encoding="utf-8").startswith("phase\tgate"))

    def test_finalize_refuses_a_status_that_is_not_pending(self) -> None:
        case = "guard_restart_same_epoch"
        path = self.files.make("f-selfclaim.tsv", green_rows(case, host_pending=False))
        before = write_evidence(self.files.dir / "b4.txt", b"host\n")
        after = write_evidence(self.files.dir / "a4.txt", b"host\n")
        out = self.files.dir / "attest-refused.json"
        completed = self._run(
            "finalize", "--case", case, "--status", path,
            "--host-before", str(before), "--host-after", str(after), "--out", str(out),
        )
        self.assertEqual(completed.returncode, 2, completed.stdout + completed.stderr)
        self.assertFalse(out.exists(), "a refused finalize must not write an attestation")


RUN1_STATUS = Path("/tmp/opencode/guard-lifecycle-harness-20261205/fix-round3/pre/run1-case1-status.tsv")


@unittest.skipUnless(RUN1_STATUS.is_file(), "run-1 status artifact not present")
class Run1ArtifactTests(unittest.TestCase):
    """The real run-1 status must stay rejected, never reinterpreted as a pass."""

    def test_run1_status_is_still_rejected_for_the_historical_duplicate(self) -> None:
        verdict = lifecycle.acceptance("guard_restart_same_epoch", [str(RUN1_STATUS)])
        self.assertFalse(verdict["ok"], verdict)
        problems = "\n".join(verdict["problems"])
        self.assertIn("no_unowned_lab_process recorded 2 times", problems)
        self.assertIn("host_hygiene_operator must not be self-claimed", problems)
        self.assertIn("attestation missing", problems)



# ---------------------------------------------------------------------------
# F4: the Python spool-state reader must read the real checksummed envelope.
#
# The real `guard/spool/state.json` is
#   {"version":2,"checksum":N,"state":{"version":2,...,"durable_seq":40,...}}
# The pre-fix `read_spool_state` read `durable_seq` at the top level, so every
# nested field came back `None`; `capture_continued_while_core_down` could then
# never pass even after the shell helper was fixed.
# ---------------------------------------------------------------------------

REAL_SPOOL_STATE = Path(
    "/tmp/opencode/guard-lifecycle-harness-20261205/fix-round4/pre/run2-case4-spool-state.json"
)

INNER_STATE = (
    '{"version":2,"epoch":"e03d427d-1609-46ca-9f23-cd6905b01cb6",'
    '"spool_path":"/root/lab/guard/spool","durable_seq":40,"resolved_through":40,'
    '"next_seq":41,"acked_floor":20,"segment_index":1,"holes":[],'
    '"holes_complete":true,"updated_ms":1796483267141}'
)


def spool_dir(directory: Path, state_text: str | None, *, epoch: str | None = "E") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if epoch is not None:
        (directory / "epoch").write_text(epoch + "\n", encoding="utf-8")
    if state_text is not None:
        (directory / "state.json").write_text(state_text, encoding="utf-8")
    return directory


def envelope(inner: str, version: int = 2) -> str:
    return f'{{"version":{version},"checksum":2528535258,"state":{inner}}}'


class SpoolStateReaderTests(unittest.TestCase):
    def test_real_captured_envelope_reads_nested_values(self) -> None:
        if not REAL_SPOOL_STATE.is_file():
            self.skipTest("captured run-2 spool state fixture not present")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "spool"
            root.mkdir()
            (root / "epoch").write_text(
                json.loads(REAL_SPOOL_STATE.read_text())["state"]["epoch"] + "\n",
                encoding="utf-8",
            )
            (root / "state.json").write_bytes(REAL_SPOOL_STATE.read_bytes())
            data = lifecycle.read_spool_state(str(root))
            self.assertNotIn("state_error", data, data)
            state = data["state"]
            self.assertEqual(state["durable_seq"], 40)
            self.assertEqual(state["acked_floor"], 20)
            self.assertEqual(state["resolved_through"], 40)
            self.assertEqual(state["next_seq"], 41)
            self.assertIs(state["holes_complete"], True)

    def test_real_shaped_envelope_reads_nested_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = spool_dir(Path(directory) / "spool", envelope(INNER_STATE))
            data = lifecycle.read_spool_state(str(root))
            self.assertNotIn("state_error", data, data)
            self.assertEqual(data["state"]["durable_seq"], 40)
            self.assertEqual(data["state"]["acked_floor"], 20)

    def test_envelope_version_is_required(self) -> None:
        for version in (1, 3):
            with self.subTest(version=version):
                with tempfile.TemporaryDirectory() as directory:
                    root = spool_dir(
                        Path(directory) / "spool", envelope(INNER_STATE, version)
                    )
                    data = lifecycle.read_spool_state(str(root))
                    self.assertIsNone(data["state"])
                    self.assertIn("state_error", data)

    def test_legacy_top_level_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = spool_dir(Path(directory) / "spool", '{"durable_seq":40}')
            data = lifecycle.read_spool_state(str(root))
            self.assertIsNone(data["state"])
            self.assertIn("state_error", data)

    def test_malformed_and_missing_fail_closed(self) -> None:
        cases = {
            "malformed": '{"version":2,"state":',
            "non_object_state": '{"version":2,"checksum":1,"state":40}',
            "no_state_key": '{"version":2,"checksum":1}',
            "missing": None,
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as directory:
                    root = spool_dir(Path(directory) / "spool", text)
                    data = lifecycle.read_spool_state(str(root))
                    self.assertIsNone(data["state"], label)
                    self.assertIn("state_error", data, label)

    def test_bad_durable_sequence_types_and_ranges_fail_closed(self) -> None:
        bad_values = ("true", '"40"', "40.0", "-1", "18446744073709551616", "null")
        for value in bad_values:
            with self.subTest(value=value):
                inner = (
                    '{"version":2,"epoch":"e","spool_path":"/p","durable_seq":'
                    f'{value},"acked_floor":0,"updated_ms":1}}'
                )
                with tempfile.TemporaryDirectory() as directory:
                    root = spool_dir(Path(directory) / "spool", envelope(inner))
                    data = lifecycle.read_spool_state(str(root))
                    self.assertIsNone(data["state"], value)
                    self.assertIn("state_error", data, value)

    def test_max_u64_is_accepted(self) -> None:
        inner = (
            '{"version":2,"epoch":"e","spool_path":"/p","durable_seq":'
            '18446744073709551615,"acked_floor":0,"updated_ms":1}'
        )
        with tempfile.TemporaryDirectory() as directory:
            root = spool_dir(Path(directory) / "spool", envelope(inner))
            data = lifecycle.read_spool_state(str(root))
            self.assertNotIn("state_error", data, data)
            self.assertEqual(data["state"]["durable_seq"], 2**64 - 1)

    def test_zero_durable_sequence_is_valid(self) -> None:
        inner = (
            '{"version":2,"epoch":"e","spool_path":"/p","durable_seq":0,'
            '"acked_floor":0,"updated_ms":1}'
        )
        with tempfile.TemporaryDirectory() as directory:
            root = spool_dir(Path(directory) / "spool", envelope(inner))
            data = lifecycle.read_spool_state(str(root))
            self.assertNotIn("state_error", data, data)
            self.assertEqual(data["state"]["durable_seq"], 0)

    def test_oversize_state_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = spool_dir(Path(directory) / "spool", None)
            (root / "state.json").write_text(
                "{" + " " * (17 * 1024) + "}", encoding="utf-8"
            )
            data = lifecycle.read_spool_state(str(root))
            self.assertIsNone(data["state"])
            self.assertIn("state_error", data)

    def test_capture_continued_gate_uses_the_nested_reader(self) -> None:
        # The gate must see the real nested shape end to end (before 40 -> during
        # 45), not a flat fixture that hid the reader defect.
        with tempfile.TemporaryDirectory() as directory:
            # The spool epoch file must name the API epoch the gate compares to.
            root = spool_dir(Path(directory) / "spool", envelope(INNER_STATE), epoch="E1")
            before = lifecycle.read_spool_state(str(root))
            during_inner = INNER_STATE.replace('"durable_seq":40', '"durable_seq":45')
            (root / "state.json").write_text(envelope(during_inner), encoding="utf-8")
            during = lifecycle.read_spool_state(str(root))
            ev = evidence_core_restart()
            ev["before_db"]["spool"] = before
            ev["during_db"] = {"spool": during}
            mapped = results("core_restart", ev)
            self.assertEqual(mapped["capture_continued_while_core_down"][0], "PASS",
                             mapped["capture_continued_while_core_down"])
            self.assertIn("40->45", mapped["capture_continued_while_core_down"][1])

    def test_capture_continued_gate_fails_when_the_reader_has_no_value(self) -> None:
        ev = evidence_core_restart()
        ev["before_db"]["spool"] = {"epoch": "E1", "state": None}
        ev["during_db"] = {"spool": {"epoch": "E1", "state": None}}
        mapped = results("core_restart", ev)
        # A present-but-unreadable snapshot is a real FAIL, never a pass.
        self.assertEqual(mapped["capture_continued_while_core_down"][0], "FAIL")



# ---------------------------------------------------------------------------
# F5: the exact approved old→new pair for `upgrade_in_place`.
#
# The independent compatibility review approved old `4438e6f0…` → new
# `6f835ffa…` for the bounded TCP same-epoch upgrade. The old build may be the
# *starting* binary of an approved upgrade, while remaining refused as the
# *serving* build for the epoch-reset cases (2/3) and as the *new* side of an
# upgrade.
# ---------------------------------------------------------------------------

APPROVED_PAIR_MANIFEST = Path(
    "/tmp/opencode/guard-lifecycle-harness-20261205/fix-round5/pre/approved-pair-manifest.json"
)
APPROVED_PAIR_MANIFEST_SHA = (
    "3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f"
)

FROZEN_CASE14_GATES = {
    "guard_restart_same_epoch": (
        "case_selected", "staged_identity_before", "staged_identity_after",
        "staged_identity_unchanged", "mount_namespace_private",
        "netns_mount_owned|netns_mount_preexisting", "isolated_netns",
        "case_config_render", "guard_config_single_service", "guard_config_check",
        "fixture_server_ready", "guard_connected_ready", "lab_user_bootstrapped",
        "core_uid_matches_allowed", "core_api_ready", "setup_capture_rows",
        "setup_ack_advanced", "epoch_before_recorded", "host_hygiene_operator",
        "guard_stopped_clean", "guard_restarted", "new_guard_pid_owned",
        "core_survives_guard_restart", "fixture_round_trip_after_restart",
        "guard_object_sha_matches", "guard_inspection_modes_observe_only",
        "guard_epoch_matches_spool_epoch_file",
        "guard_instance_matches_capture_source", "same_epoch_preserved",
        "instance_id_preserved", "durable_sequence_preserved", "ack_floor_preserved",
        "applied_revision_preserved", "resume_from_committed_cursor",
        "no_duplicate_rows", "no_epoch_change_loss", "capture_source_single_row",
        "identity_matches_after_restart",
        "owned_resources_released", "no_unowned_lab_process", "netns_dir_cleanup",
        "production_pids_unchanged", "production_listeners_unchanged",
        "production_iptables_unchanged", "production_nft_unchanged",
        "production_bpf-progs_unchanged", "production_bpf-links_unchanged",
        "production_bpf-net_unchanged", "production_qdisc_unchanged",
        "production_mounts_unchanged", "no_stale_lab_mount",
        "glibc_2_39_or_newer", "kernel_6_6_or_newer", "bpftool_present",
        "unshare_present", "zstd_present", "core_binary", "guard_binary",
        "guard_example_config", "load_helper_present", "load_helper_binary",
        "load_helper_arch", "load_helper_glibc", "lab_subnet_free",
        "preflight_gate",
    ),
}

UPGRADE_NEW_GATES = (
    "upgrade_no_duplicate_rows",
    "upgrade_no_extra_loss",
    "upgrade_ack_advances_within_durable",
)


def approved_manifest_dict() -> dict:
    """Load the independently approved pair manifest read-only (not rewritten)."""
    data = json.loads(APPROVED_PAIR_MANIFEST.read_bytes().decode("utf-8"))
    artifacts = data.get("artifacts") or {}
    return {
        "path": str(APPROVED_PAIR_MANIFEST),
        "sha256": hashlib.sha256(APPROVED_PAIR_MANIFEST.read_bytes()).hexdigest(),
        "guard_new_sha256": (artifacts.get("guard_new") or {}).get("sha256"),
        "old_guard_sha256": (artifacts.get("old_guard_historical") or {}).get("sha256"),
        "epoch_reset_supported": bool(data.get("guard_epoch_reset_supported")),
        "guard_new_bytes": (artifacts.get("guard_new") or {}).get("bytes"),
        "embedded_object_sha256": (artifacts.get("guard_new") or {}).get(
            "embedded_object_sha256"
        ),
    }


class ApprovedPairTests(unittest.TestCase):
    def setUp(self) -> None:
        if not APPROVED_PAIR_MANIFEST.is_file():
            self.skipTest("approved pair manifest not present")
        self.manifest = approved_manifest_dict()

    def test_manifest_identity_is_the_approved_bytes(self) -> None:
        self.assertEqual(self.manifest["sha256"], APPROVED_PAIR_MANIFEST_SHA)
        self.assertEqual(self.manifest["guard_new_sha256"], CURRENT)
        self.assertEqual(self.manifest["old_guard_sha256"], OLD)
        self.assertIs(self.manifest["epoch_reset_supported"], True)

    def test_exact_old_to_current_pair_is_supported(self) -> None:
        plan = lifecycle.plan_case("upgrade_in_place", OLD, CURRENT, self.manifest)
        self.assertTrue(plan["supported"], plan)
        self.assertTrue(plan["epoch_reset_required"])

    def test_loader_reads_the_real_manifest_read_only(self) -> None:
        before = APPROVED_PAIR_MANIFEST.read_bytes()
        loaded = lifecycle.load_guard_manifest(str(APPROVED_PAIR_MANIFEST))
        self.assertEqual(loaded["guard_new_sha256"], CURRENT)
        self.assertEqual(loaded["old_guard_sha256"], OLD)
        self.assertIs(loaded["epoch_reset_supported"], True)
        self.assertEqual(APPROVED_PAIR_MANIFEST.read_bytes(), before,
                         "loading the manifest must not rewrite it")

    def test_old_is_still_refused_as_the_serving_build_for_cases_2_and_3(self) -> None:
        for case in ("guard_restart_new_epoch",
                     "guard_restart_new_epoch_empty_spool"):
            plan = lifecycle.plan_case(case, OLD)
            self.assertFalse(plan["supported"], plan)
            self.assertIn("predates", plan["reason"])

    def test_old_as_the_new_side_of_an_upgrade_is_refused(self) -> None:
        # A "downgrade" to the known pre-fix build must never be an upgrade.
        plan = lifecycle.plan_case("upgrade_in_place", CURRENT, OLD, self.manifest)
        self.assertFalse(plan["supported"], plan)

    def test_unknown_old_or_new_side_is_refused(self) -> None:
        unknown = "f" * 64
        self.assertFalse(
            lifecycle.plan_case("upgrade_in_place", unknown, CURRENT, self.manifest)[
                "supported"
            ]
        )
        self.assertFalse(
            lifecycle.plan_case("upgrade_in_place", OLD, unknown, self.manifest)[
                "supported"
            ]
        )
        # A manifest whose guard_new is not the supplied new hash is refused.
        mismatched = dict(self.manifest, guard_new_sha256=unknown)
        self.assertFalse(
            lifecycle.plan_case("upgrade_in_place", OLD, CURRENT, mismatched)["supported"]
        )

    def test_same_artifact_is_still_not_an_upgrade(self) -> None:
        plan = lifecycle.plan_case("upgrade_in_place", CURRENT, CURRENT, self.manifest)
        self.assertFalse(plan["supported"], plan)
        self.assertIn("identical", plan["reason"])

    def test_cases_1_to_4_gate_contracts_are_unchanged(self) -> None:
        same_epoch = lifecycle.all_gate_specs("guard_restart_same_epoch")
        self.assertEqual(set(same_epoch), set(FROZEN_CASE14_GATES["guard_restart_same_epoch"]))
        self.assertEqual(len(same_epoch), 65)
        for case in ("guard_restart_same_epoch", "guard_restart_new_epoch",
                     "guard_restart_new_epoch_empty_spool", "core_restart"):
            specs = lifecycle.all_gate_specs(case)
            for gate in UPGRADE_NEW_GATES:
                self.assertNotIn(gate, specs, f"{gate} leaked into {case}")
            self.assertIn("no_unowned_lab_process", specs)

    def test_case_5_requires_the_three_upgrade_evidence_gates(self) -> None:
        specs = lifecycle.all_gate_specs("upgrade_in_place")
        for gate in UPGRADE_NEW_GATES:
            self.assertIn(gate, specs)
        # The upgrade contract is unchanged apart from the three additions.
        self.assertEqual(len(specs), 65 + len(UPGRADE_NEW_GATES))



# ---------------------------------------------------------------------------
# F5: case-5 upgrade evidence gates (duplicates, loss, ACK/durable).
#
# The reviewer flagged that `upgrade_capture_works` only requires the event count
# to increase, so duplicate-inflated rows or loss could pass. These gates assert
# the upgrade preserved state without overclaiming: no duplicate capture
# sequences, no extra loss (and none of the `spool_epoch_change` marker for a
# same-epoch upgrade), and ACK advancing but never above the durable watermark.
# ---------------------------------------------------------------------------


def upgrade_evidence() -> dict:
    """Case-5 evidence shaped exactly as the shell producer writes it."""
    ev = evidence_upgrade()
    # The post-upgrade snapshot already carries 8 events / 6 messages for E1 with
    # zero duplicates and no loss rows, and ack 3 -> 6 with durable 8.
    return ev


class UpgradeEvidenceGateTests(unittest.TestCase):
    def _gates(self, ev: dict) -> dict[str, tuple[str, str]]:
        return results("upgrade_in_place", ev)

    def test_positive_evidence_passes_all_three_gates(self) -> None:
        mapped = self._gates(upgrade_evidence())
        for gate in UPGRADE_NEW_GATES:
            self.assertEqual(mapped[gate][0], "PASS", (gate, mapped[gate]))

    def test_duplicate_capture_sequence_fails(self) -> None:
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["events"] = seq_summary(
            8, 1, 8, duplicate_rows=1
        )
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_no_duplicate_rows"][0], "FAIL")
        self.assertIn("duplicate", mapped["upgrade_no_duplicate_rows"][1])

    def test_duplicate_message_row_fails(self) -> None:
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["messages"] = seq_summary(
            6, 1, 6, duplicate_rows=2
        )
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_no_duplicate_rows"][0], "FAIL")

    def test_truncated_sequence_evidence_is_not_run(self) -> None:
        ev = upgrade_evidence()
        summary = seq_summary(8, 1, 8)
        summary["truncated"] = True
        ev["after_db"]["epochs"]["E1"]["events"] = summary
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_no_duplicate_rows"][0], "NOT RUN")

    def test_missing_sequence_evidence_fails_closed(self) -> None:
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["events"] = empty_summary()
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_no_duplicate_rows"][0], "FAIL")

    def test_extra_loss_row_fails(self) -> None:
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["loss"] = [{
            "service_id": "guard-tcp", "epoch": "E1", "reason": "admission",
            "first_seq": 1, "last_seq": 1, "count": 3,
            "bytes_rejected": 0, "updated_ms": 10,
        }]
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_no_extra_loss"][0], "FAIL")
        self.assertIn("admission", mapped["upgrade_no_extra_loss"][1])

    def test_spool_epoch_change_on_a_same_epoch_upgrade_fails(self) -> None:
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["loss"] = [reset_row("E1")]
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_no_extra_loss"][0], "FAIL")
        self.assertEqual(mapped["upgrade_epoch_contract_explicit"][0], "FAIL")

    def test_ack_above_durable_fails(self) -> None:
        ev = upgrade_evidence()
        ev["after_api"]["capture"]["acked_floor"] = 9  # durable is 8
        ev["after_db"]["epochs"]["E1"]["ack"] = 9
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_ack_advances_within_durable"][0], "FAIL")
        self.assertIn("durable", mapped["upgrade_ack_advances_within_durable"][1])

    def test_ack_not_advancing_fails(self) -> None:
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["ack"] = 3  # unchanged from before
        mapped = self._gates(ev)
        self.assertEqual(mapped["upgrade_ack_advances_within_durable"][0], "FAIL")
        self.assertIn("did not advance", mapped["upgrade_ack_advances_within_durable"][1])

    def test_missing_ack_or_durable_fails_closed(self) -> None:
        for mutate in (
            lambda ev: ev["after_db"]["epochs"]["E1"].update({"ack": None}),
            lambda ev: ev["after_db"]["spool"].update({"state": None}),
        ):
            with self.subTest(mutate=mutate):
                ev = upgrade_evidence()
                mutate(ev)
                mapped = self._gates(ev)
                self.assertEqual(
                    mapped["upgrade_ack_advances_within_durable"][0], "FAIL"
                )

    def test_gates_are_epoch_scoped_not_service_scoped(self) -> None:
        # The `spool_epoch_change` marker is written with service_id='unknown';
        # the loss gate must see an epoch-scoped row with that service id.
        ev = upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["loss"] = [reset_row("E1")]
        mapped = self._gates(ev)
        self.assertIn("spool_epoch_change", mapped["upgrade_no_extra_loss"][1])



# ---------------------------------------------------------------------------
# F6: the upgrade ACK/durable gate must be same-source.
#
# Team1 run 4 (case 5) failed with `ack_after=40 > durable_after=20` because the
# gate compared Core's committed `capture_ack` (SQLite, 40) against the Guard
# REST view's cached `durable_sequence` (20, one reconcile tick behind) instead of
# the spool's durable watermark (40) captured in the same `after_db` snapshot.
# The invariant is only meaningful within one producer generation: DB ACK vs
# same-epoch spool durable. The API pair is a diagnostic, never the comparator.
# ---------------------------------------------------------------------------

RUN4_CASE5 = Path(
    "/tmp/opencode/guard-lifecycle-harness-20261205/fix-round6/pre/run4-case5"
)


def run4_upgrade_evidence() -> dict:
    """Producer-shaped replica of the real run-4 case-5 snapshot.

    Real values: before DB ack 20 / spool durable 20; after DB ack 40 / spool
    durable 40; Guard REST cached `durable_sequence` 20 in the same snapshot.
    """
    ev = evidence_upgrade()
    ev["before_api"] = api("E1", "inst-1", 0, 0)
    ev["after_api"] = api("E1", "inst-1", 20, 20)
    ev["before_db"] = db(
        {"E1": epoch_entry(instance="inst-1", ack=20,
                           events=seq_summary(10, 1, 20),
                           messages=seq_summary(10, 1, 10))},
        "E1",
        spool_durable=20,
    )
    ev["after_db"] = db(
        {"E1": epoch_entry(instance="inst-1", ack=40,
                           events=seq_summary(20, 1, 40),
                           messages=seq_summary(20, 1, 20))},
        "E1",
        spool_durable=40,
    )
    ev["during_db"] = None
    ev["idle"] = None
    ev["spool_epoch"] = "E1"
    ev["guard_sha"] = OLD
    ev["guard_new_sha"] = CURRENT
    return ev


class UpgradeAckCanonicalTests(unittest.TestCase):
    GATE = "upgrade_ack_advances_within_durable"

    def _gate(self, ev: dict) -> tuple[str, str]:
        return results("upgrade_in_place", ev)[self.GATE]

    def test_run4_producer_shape_passes(self) -> None:
        # The exact run-4 shape must PASS once compared same-source.
        result, reason = self._gate(run4_upgrade_evidence())
        self.assertEqual(result, "PASS", reason)
        self.assertIn("40", reason)

    def test_api_lag_never_drives_the_verdict(self) -> None:
        # The cached Guard REST durable is a diagnostic; any lag (0, 20, 1000)
        # must not change a same-source verdict.
        for api_durable in (0, 5, 20, 1000):
            with self.subTest(api_durable=api_durable):
                ev = run4_upgrade_evidence()
                ev["after_api"] = api("E1", "inst-1", api_durable, api_durable)
                result, reason = self._gate(ev)
                self.assertEqual(result, "PASS", reason)

    def test_true_ack_above_spool_durable_fails_even_if_api_is_larger(self) -> None:
        # A genuine violation (DB ack 41 > spool durable 40) must FAIL, and a
        # large cached API durable (100) must not rescue it.
        ev = run4_upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["ack"] = 41
        ev["after_api"] = api("E1", "inst-1", 100, 100)
        result, reason = self._gate(ev)
        self.assertEqual(result, "FAIL", reason)
        self.assertIn("spool durable", reason.lower())

    def test_ack_not_advanced_fails(self) -> None:
        ev = run4_upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["ack"] = 20  # == ack_before
        result, reason = self._gate(ev)
        self.assertEqual(result, "FAIL", reason)
        self.assertIn("did not advance", reason.lower())

    def test_missing_spool_durable_fails_closed(self) -> None:
        for mutate in (
            lambda ev: ev["after_db"]["spool"].update({"state": None}),
            lambda ev: ev["after_db"]["spool"].pop("state", None),
            lambda ev: ev["after_db"].pop("spool", None),
        ):
            with self.subTest(mutate=mutate):
                ev = run4_upgrade_evidence()
                mutate(ev)
                result, reason = self._gate(ev)
                self.assertEqual(result, "FAIL", reason)

    def test_malformed_or_invalid_spool_durable_fails_closed(self) -> None:
        for bad in (True, "40", 40.0, -1, None):
            with self.subTest(bad=bad):
                ev = run4_upgrade_evidence()
                ev["after_db"]["spool"]["state"]["durable_seq"] = bad
                result, reason = self._gate(ev)
                self.assertEqual(result, "FAIL", reason)

    def test_missing_db_ack_fails_closed(self) -> None:
        ev = run4_upgrade_evidence()
        ev["after_db"]["epochs"]["E1"]["ack"] = None
        result, reason = self._gate(ev)
        self.assertEqual(result, "FAIL", reason)

    def test_spool_epoch_must_bind_to_the_current_epoch(self) -> None:
        for mutate in (
            lambda ev: ev["after_db"]["spool"].update({"epoch": "E9"}),
            lambda ev: ev["after_db"]["spool"]["state"].update({"epoch": "E9"}),
        ):
            with self.subTest(mutate=mutate):
                ev = run4_upgrade_evidence()
                mutate(ev)
                result, reason = self._gate(ev)
                self.assertEqual(result, "FAIL", reason)
                self.assertIn("epoch", reason.lower())


class UpgradeAckCanonicalCliTests(unittest.TestCase):
    """Run the real `lifecycle.py gates` CLI over the copied run-4 evidence."""

    def setUp(self) -> None:
        if not (RUN4_CASE5 / "after-db.json").is_file():
            self.skipTest("run-4 case-5 evidence fixture not present")

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            capture_output=True, text=True, check=False,
        )

    def test_cli_gate_passes_on_the_real_run4_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spool = root / "spool"
            spool.mkdir()
            (spool / "epoch").write_text(
                (RUN4_CASE5 / "spool-epoch.txt").read_text(encoding="utf-8").strip() + "\n",
                encoding="utf-8",
            )
            out = root / "gates.tsv"
            completed = self._run(
                "gates", "--case", "upgrade_in_place",
                "--before-api", str(RUN4_CASE5 / "before-api.json"),
                "--after-api", str(RUN4_CASE5 / "after-api.json"),
                "--before-db", str(RUN4_CASE5 / "before-db.json"),
                "--after-db", str(RUN4_CASE5 / "after-db.json"),
                "--spool-dir", str(spool),
                "--object-sha", OBJECT,
                "--guard-sha", OLD,
                "--guard-new-sha", CURRENT,
                "--staged-before", str(RUN4_CASE5 / "staged-before.json"),
                "--staged-after", str(RUN4_CASE5 / "staged-after.json"),
                "--bad-config", str(RUN4_CASE5 / "bad-config.json"),
                "--out", str(out),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            rows = {}
            for line in out.read_text(encoding="utf-8").splitlines():
                if line:
                    gate, result, reason = line.split("\t", 2)
                    rows[gate] = (result, reason)
            self.assertEqual(
                rows["upgrade_ack_advances_within_durable"][0], "PASS",
                rows["upgrade_ack_advances_within_durable"],
            )
            # Only the pending host gate is outside the Python evaluator; every
            # Python gate on the real evidence must now pass.
            non_pass = {g: v for g, v in rows.items() if v[0] != "PASS"}
            self.assertEqual(non_pass, {}, non_pass)


if __name__ == "__main__":
    unittest.main(verbosity=2)
