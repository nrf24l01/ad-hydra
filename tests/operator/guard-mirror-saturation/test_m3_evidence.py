#!/usr/bin/env python3
"""Pure evidence/export/host-status/cleanup tests. Temp files only."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_evidence as evidence  # noqa: E402


def make_db(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE audit (id INTEGER PRIMARY KEY, action TEXT, "
            "actor_kind TEXT, actor_id TEXT, success INTEGER, created_at TEXT, "
            "password TEXT)"
        )
        connection.execute(
            "INSERT INTO audit (action, actor_kind, actor_id, success, "
            "created_at, password) VALUES "
            "('mirror.policy.create','user','actor-1',1,'2026-12-06','hunter2')"
        )
        connection.execute(
            "INSERT INTO audit (action, actor_kind, actor_id, success, "
            "created_at, password) VALUES "
            "('mirror.policy.create','user','other',1,'2026-12-06','hunter2')"
        )
        connection.commit()
    finally:
        connection.close()


class AuditActor(unittest.TestCase):
    def test_the_actor_is_the_jwt_uuid_not_the_username(self):
        actor = "11111111-1111-4111-8111-111111111111"
        self.assertEqual(evidence.actor_id_from_me(
            {"id": actor, "username": "operator"}), actor)
        with self.assertRaises(evidence.EvidenceError):
            evidence.actor_id_from_me({"id": "operator", "username": "operator"})
        with self.assertRaises(evidence.EvidenceError):
            evidence.actor_id_from_me({"id": actor, "username": actor})


class SanitizeFirst(unittest.TestCase):
    def test_a_token_file_is_removed_and_a_log_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logs").mkdir()
            (root / "token.json").write_text('{"access_token":"abc"}')
            (root / "logs" / "run.log").write_text(
                "Authorization: Bearer supersecret\n"
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature\n"
            )
            result = evidence.sanitize_before_export(root)
            self.assertTrue(result["ok"], result)
            self.assertIn("token.json", result["removed"])
            text = (root / "logs" / "run.log").read_text()
            self.assertNotIn("supersecret", text)
            self.assertNotIn("eyJhbGci", text)
            self.assertTrue(result["fail_closed"])

    def test_a_non_directory_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing"
            result = evidence.sanitize_before_export(missing)
            self.assertFalse(result["ok"])
            with self.assertRaises(evidence.EvidenceError):
                evidence.require_sanitized(result)


class BoundedExport(unittest.TestCase):
    def test_only_allowlisted_columns_are_exported_for_one_actor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.db"
            make_db(path)
            result = evidence.export_readonly_rows(
                path, actor_id="actor-1",
                selectors=[{"table": "audit",
                            "columns": ["id", "action", "actor_id", "success"],
                            "where_actor": True}],
            )
            self.assertTrue(result["ok"])
            self.assertFalse(result["whole_db_copied"])
            self.assertFalse(result["private_auth_fields_included"])
            rows = result["tables"]["audit"]["rows"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["actor_id"], "actor-1")
            self.assertNotIn("password", rows[0])

    def test_a_private_column_or_unknown_table_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.db"
            make_db(path)
            with self.assertRaises(evidence.EvidenceError):
                evidence.export_readonly_rows(
                    path, actor_id="actor-1",
                    selectors=[{"table": "audit",
                                "columns": ["id", "password"]}],
                )
            with self.assertRaises(evidence.EvidenceError):
                evidence.export_readonly_rows(
                    path, actor_id="actor-1",
                    selectors=[{"table": "users", "columns": ["id"]}],
                )

    def test_the_row_limit_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.db"
            make_db(path)
            with self.assertRaises(evidence.EvidenceError):
                evidence.export_readonly_rows(
                    path, actor_id="actor-1", limit=201,
                    selectors=[{"table": "audit", "columns": ["id"]}],
                )

    def test_a_query_or_fragment_in_the_database_path_is_refused(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.export_readonly_rows(
                "/tmp/x.db?mode=rw", actor_id="actor-1",
                selectors=[{"table": "audit", "columns": ["id"]}])

    def test_secret_named_files_are_detected_before_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "id_rsa").write_text("PRIVATE")
            self.assertEqual(evidence.secret_paths(root), ["id_rsa"])
            with self.assertRaises(evidence.EvidenceError):
                evidence.require_no_secret_paths(root)


class HostStatus(unittest.TestCase):
    def test_an_empty_rc_zero_set_is_valid_not_unavailable(self):
        item = evidence.normalize_host_status(
            {"tool": "bpf_maps", "rc": 0, "stdout": []}
        )
        self.assertTrue(item["available"])
        self.assertEqual(item["normalized"], [])

    def test_a_nonzero_rc_is_typed_unavailable(self):
        item = evidence.normalize_host_status(
            {"tool": "bpftool", "rc": 127, "stdout": []}
        )
        self.assertFalse(item["available"])
        gate = evidence.host_status_gate([item], [item],
                                         required_tools=["bpftool"])
        self.assertFalse(gate["ok"])
        self.assertTrue(gate["not_run"])
        self.assertIn("bpftool: unavailable (typed rc)", gate["problems"])

    def test_comment_timestamps_and_counters_are_normalized(self):
        before = evidence.normalize_host_status({
            "tool": "iptables", "rc": 0,
            "stdout": ["# 2026-12-06T10:00:00Z", "pkts 12 bytes 900 ACCEPT"],
        })
        after = evidence.normalize_host_status({
            "tool": "iptables", "rc": 0,
            "stdout": ["# 2026-12-06T10:10:00Z", "pkts 99 bytes 9999 ACCEPT"],
        })
        self.assertEqual(before["normalized"], after["normalized"])
        gate = evidence.host_status_gate([before], [after],
                                         required_tools=["iptables"])
        self.assertTrue(gate["ok"])

    def test_a_changed_normalized_set_is_not_run(self):
        before = evidence.normalize_host_status(
            {"tool": "routes", "rc": 0, "stdout": ["10.0.0.0/8 dev lab0"]}
        )
        after = evidence.normalize_host_status(
            {"tool": "routes", "rc": 0, "stdout": ["10.0.0.0/8 dev lab1"]}
        )
        gate = evidence.host_status_gate([before], [after],
                                         required_tools=["routes"])
        self.assertFalse(gate["ok"])
        self.assertIn("routes: normalized set changed", gate["problems"])


class CleanupVerification(unittest.TestCase):
    def test_a_live_owned_child_and_marker_are_not_a_clean_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp) / "lab"
            evidence_root = Path(tmp) / "evidence"
            lab.mkdir()
            evidence_root.mkdir()
            marker = lab / "marker"
            marker.write_text("owned")
            record = evidence.pid_identity(os.getpid())
            result = evidence.verify_cleanup(
                lab_root=str(lab), marker=str(marker),
                owned_pids_before=[record], rm_result={"ok": True},
                evidence_root=str(evidence_root),
            )
            self.assertFalse(result["ok"])
            self.assertTrue(any("still alive" in item for item in result["problems"]))
            self.assertTrue(any("marker still present" in item
                                for item in result["problems"]))
            self.assertFalse(result["sigkill_crash_cleanup_guarantee"])

    def test_a_removed_marker_and_dead_child_are_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp) / "lab"
            evidence_root = Path(tmp) / "evidence"
            lab.mkdir()
            evidence_root.mkdir()
            marker = lab / "marker"
            result = evidence.verify_cleanup(
                lab_root=str(lab), marker=str(marker),
                owned_pids_before=[{"pid": 999999, "starttime": "1",
                                    "exe": "/nonexistent",
                                    "netns_inode": 1}],
                rm_result={"ok": True}, evidence_root=str(evidence_root),
            )
            self.assertTrue(result["ok"], result)

    def test_a_failed_rm_preserves_private_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp) / "lab"
            evidence_root = Path(tmp) / "evidence"
            lab.mkdir()
            evidence_root.mkdir()
            result = evidence.verify_cleanup(
                lab_root=str(lab), marker=str(lab / "marker"),
                owned_pids_before=[], rm_result={"ok": False},
                evidence_root=str(evidence_root),
            )
            self.assertFalse(result["ok"])
            self.assertTrue(result["rm_failure_preserves_private_evidence"])

    def test_a_symlink_or_traversal_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp) / "lab"
            lab.mkdir()
            target = Path(tmp) / "outside"
            target.write_text("x")
            link = lab / "link"
            link.symlink_to(target)
            with self.assertRaises(evidence.EvidenceError):
                evidence.safe_owned_path(str(link), lab_root=str(lab))
            with self.assertRaises(evidence.EvidenceError):
                evidence.safe_owned_path(f"{lab}/../outside", lab_root=str(lab))

    def test_a_raw_status_file_cannot_be_rewritten(self):
        good = evidence.immutable_raw_status(
            before={"status": "a" * 64}, after={"status": "a" * 64}
        )
        self.assertTrue(good["ok"])
        bad = evidence.immutable_raw_status(
            before={"status": "a" * 64}, after={"status": "b" * 64}
        )
        self.assertFalse(bad["ok"])
        self.assertFalse(bad["before_file_used_as_after"])
        self.assertFalse(bad["raw_self_pass"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
