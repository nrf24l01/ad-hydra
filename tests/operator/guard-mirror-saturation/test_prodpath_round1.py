#!/usr/bin/env python3
"""Fix-round-1 behaviour tests: C2/C5/C6 and I4/I5/I6/I9.

Written BEFORE the corresponding production changes. Every fixture is a
production-shaped object built from the approved probe's actual examples; no
socket, process, network or root operation is used.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_bindings as bindings  # noqa: E402
import m3_contract as contract  # noqa: E402
import m3_frozen  # noqa: E402
import m3_runner as runner  # noqa: E402

DIGEST = "a" * 64
TOKEN = "run-20261206"
EXAMPLE = (m3_frozen.repo_root() / "tests" / "operator" /
           "guard-mirror-status-probe" / "examples" / "synthetic-active.json")


def measured(*, sequence: int, applied_revision: int = 9,
             queue_records: int = 0, queue_bytes: int = 0, dropped: int = 0,
             emitted: int = 0, last_error: bool = False) -> dict:
    data = copy.deepcopy(json.loads(EXAMPLE.read_text(encoding="utf-8")))
    data["sequence"] = sequence
    data["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
    data["mirror"]["applied_revision"] = applied_revision
    data["mirror"]["queue_records"] = queue_records
    data["mirror"]["queue_bytes"] = queue_bytes
    data["mirror"]["dropped_records"] = dropped
    data["mirror"]["last_error_present"] = last_error
    data["mirror"]["last_error_class"] = (
        "collector_unavailable" if last_error else "none")
    data["mirror"]["last_error_sha256"] = "b" * 64 if last_error else None
    data["mirror"]["last_error_len"] = 41 if last_error else 0
    for policy in data["mirror"]["policies"]:
        policy["applied_revision"] = applied_revision
        policy["queue_records"] = queue_records
        policy["queue_bytes"] = queue_bytes
        policy["emitted_records"] = emitted
        policy["dropped_records"] = dropped
        policy["last_error_present"] = False
        policy["last_error_class"] = "none"
        policy["last_error_sha256"] = None
        policy["last_error_len"] = 0
    return data


def host_ok() -> dict:
    return {
        "uid": 0, "glibc": (2, 39), "cgroup_v2": True,
        "cgroup_dir": "/sys/fs/cgroup/system.slice/hydra-m3-harness.scope",
        "cgroup_dir_source": "own_cgroup",
        "cgroup_controllers": "+memory +cpu\n",
        "cgroup_delegated": True, "cgroup_delegation_reason": "ok",
        "cgroup_required_launch_command": contract.launch_command(TOKEN),
        "netns_inode_readable": True,
        "memory_max_bytes": 2 * 1024 ** 3, "swap_max_bytes": 0,
        "cpu_max_quota_micros": 200_000, "free_bytes": 2 * 1024 ** 3,
        "docker_conflict": False,
        "docker_observation": {"present": True, "status": "observed",
                               "returncode": 0, "containers": [],
                               "hydra_containers": []},
        "docker_opt_in": False,
        "route_table_unchanged": True,
        "netns_inode_fresh": True, "probe_sha256": contract.PROBE_SHA256,
        "frozen_pins_ok": True,
    }


def prepared(case: str, *, sequence_base: int) -> dict:
    return {
        "case": case,
        "token": TOKEN,
        "sequence_base": sequence_base,
        "queue": (dict(contract.TINY_QUEUE)
                  if case == "saturation-queue-full"
                  else {"queue_bytes": 65536, "queue_records": 64}),
        "workers": 1,
        "trust_workers": 1,
        "spool_quota_bytes": 64 * 1024 ** 2,
        "policy_id": "pol-a",
        "expect_instance": "guard-mirror-example",
        "expect_applied_revision": 9,
        "expect_policy_ids": ("pol-a", "pol-b"),
        "burst": {"payload_bytes": 200, "requests": 100},
        "sampling": {"interval_seconds": 0.2, "max_samples": 10},
        "service": {"interface": "lab0", "address": "192.0.2.10",
                    "transport": "udp", "port": 21090,
                    "service_id": "guard-udp"},
    }



def _attestation(case, token, digest):
    """A production-shaped attestation with real raw files and host status."""
    import tempfile
    import m3_evidence as evidence
    root = tempfile.mkdtemp(prefix="m3-attest-")
    sample_path = os.path.join(root, "sample.json")
    with open(sample_path, "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    sample_digest = evidence.m3_frozen.sha256_file(sample_path)
    return bindings.make_host_attestation(
        case=case, token=token, observed_at="2026-12-06T10:10:00.000Z",
        status_files={"before": digest}, artifact_files={"sample": sample_digest},
        case_file_sha256=digest, time_file_sha256=digest, cleaned=True,
        raw_files={"sample": sample_path},
        host_status=_full_host_status(),
    )


_HOST_ITEMS = ["listeners.txt", "containers.txt", "routes.txt", "bpf-progs.txt",
               "bpf-links.txt", "bpf-pins.txt", "qdisc.txt", "iptables.txt",
               "nft.txt", "mounts.txt", "production-pids.txt", "passwd.sha256",
               "group.sha256", "facts.txt"]


def _full_host_status():
    report = {"ok": True, "manifest_entries": 14,
              "files": {name: {"bytes": 1} for name in _HOST_ITEMS}}
    compare = {item: True for item in
               ["listeners", "containers", "routes", "bpf_progs", "bpf_links",
                "bpf_pins", "qdisc", "iptables", "nft", "mounts",
                "production_pids", "passwd", "group"]}
    return {"before": [report], "after": [dict(report)],
            "compare": compare, "required_tools": _HOST_ITEMS,
            "aux": {}, "script_sha256": "a" * 64,
            "before_manifest_entries": 14, "after_manifest_entries": 14}


class BaseRuntime:
    """A production-shaped fake; it is test-only and never executed for real."""

    production = False

    def __init__(self, *, sequence_base_of=lambda case: contract.CASES.index(case) * 10):
        self.calls = []
        self.host = host_ok()
        self.cleanup_ok = True
        self._base_of = sequence_base_of
        self.force_sequence_base = None
        self.raise_in = {}

    def host_preflight(self):
        self.calls.append("host_preflight")
        return dict(self.host)

    def active_pins(self):
        return {"instance": "guard-mirror-example",
                "applied_revision": 9, "policy_ids": ("pol-a", "pol-b")}

    def prepare_lab(self, *, case, token, sequence_base):
        self.calls.append(f"prepare_lab:{case}")
        if self.raise_in.get("prepare_lab"):
            raise self.raise_in["prepare_lab"]
        base = (sequence_base if self.force_sequence_base is None
                else self.force_sequence_base)
        return prepared(case, sequence_base=base)

    def _maybe(self, name):
        if self.raise_in.get(name):
            raise self.raise_in[name]

    def run_baseline(self, *, token, prepared, plan, sampling, pins):
        self.calls.append("run_baseline")
        self._maybe("run_baseline")
        base = prepared["sequence_base"]
        return {
            "case": "saturation-baseline",
            "before": [measured(sequence=base), measured(sequence=base + 1)],
            "after": [measured(sequence=base + 2, queue_records=1,
                             queue_bytes=1024, emitted=10),
                      measured(sequence=base + 3, queue_records=1,
                               queue_bytes=1024, emitted=12)],
            "collector": {"handshake": {"collector_id": "lab"},
                          "records_seen": 4, "sent_bytes": 0,
                          "payload_exported": False,
                          "no_product_response": True},
            "burst": {"messages": 200, "application_bytes": 40000,
                      "seconds": 5.0, "service_bytes_identical": True,
                      "raised_after_failure": False},
            "measurement": {"rss_bytes": 50 * 1024 ** 2, "latency_ms": 3.0},
        }

    def run_queue_full(self, *, token, prepared, plan, sampling, pins):
        self.calls.append("run_queue_full")
        self._maybe("run_queue_full")
        base = prepared["sequence_base"]
        return {
            "case": "saturation-queue-full",
            "collector": {"no_read": False, "bounded_profile": True,
                          "profile": "slow_reader",
                          "handshake": {"collector_id": "lab"},
                          "sent_bytes": 0, "product_responses_sent": False},
            "burst": {"messages": 200, "application_bytes": 40000,
                      "seconds": 10.0, "post_stop_seconds": 3.0,
                      "raised_after_failure": False},
            "window": [measured(sequence=base + 4, queue_records=16, dropped=1,
                                emitted=100),
                       measured(sequence=base + 5, queue_records=16, dropped=2,
                                emitted=100),
                       measured(sequence=base + 6, queue_records=16, dropped=3,
                                emitted=100)],
            "recovery": {"seconds": 10.0, "final_queue_records": 0,
                         "service_bytes_identical": True, "latency_ms": 5.0,
                         "fixture_timeout_ms": 1000},
            "core": {"stopped_during_traffic": True,
                     "stopped_after_policy_ack": True, "stop_owned_pid": True,
                     "probe_direct_while_down": True,
                     "timeline": {"in_flight": True,
                                  "progress_after_stop": True,
                                  "scope": "in_flight"},
                     "restart": {"acked": True, "applied_revision": 10,
                                 "desired_revision": 10,
                                 "source": "mirror_status_authoritative",
                                 "audit_row_present": True}},
            "core_down_samples": [measured(sequence=base + 7, queue_records=16,
                                           dropped=3, emitted=100)],
        }

    def run_collector_unavailable(self, *, token, prepared, plan, sampling, pins):
        self.calls.append("run_collector_unavailable")
        self._maybe("run_collector_unavailable")
        base = prepared["sequence_base"]
        return {
            "case": "saturation-collector-unavailable",
            "collector_observation": {"listener_present": False,
                                      "readonly_observation": True,
                                      "unowned_host_target": False,
                                      "root_parent_checked": True,
                                      "sink_error_observed": True},
            "policy_ack": {"applied_revision": 9, "desired_revision": 9},
            "samples": [measured(sequence=base + 8, queue_records=1, dropped=0,
                                 last_error=True),
                        measured(sequence=base + 9, queue_records=1, dropped=1,
                                 last_error=True),
                        measured(sequence=base + 10, queue_records=1, dropped=2,
                                 last_error=True)],
            "poll": {"bounded_poll": True, "fixed_sleep_seconds": 0,
                     "interval_seconds": 0.2},
        }

    def run_limits(self, *, token, prepared):
        self.calls.append("run_limits")
        self._maybe("run_limits")
        return {
            "case": "saturation-limits-and-rejection",
            "core": {"queue_records_15": {"status": 400,
                                          "error_code": "invalid_budget"},
                     "unknown_field": {"status": 422}},
            "status_before": {"desired_revision": 9, "applied_revision": 9},
            "status_after_rejects": {"desired_revision": 9,
                                     "applied_revision": 9},
            "phase1": {"applied_revision": 9, "desired_revision": 9,
                       "before_toggle_desired": 9, "before_toggle_applied": 9,
                       "baseline_applied_revision": 9,
                       "toggle_status": 400,
                       "toggle_error_code": "collector_not_approved",
                       "core_rejected": True,
                       "desired_unchanged_by_toggle": True,
                       "applied_unchanged_by_toggle": True,
                       "counter_comparison": {"before": {}}},
            "phase2": {"baseline_applied_revision": 9,
                       "desired_revision": 10, "applied_revision": 9,
                       "core_accepted": True, "toggle_status": 200,
                       "guard_error_code": "collector_not_approved",
                       "guard_observable": True,
                       "snapshot_wide_rejection_observed": True,
                       "a_applied_after_rejection": False},
            "fixtures": {"core_paths": ["A", "B"],
                         "guard_trust_paths": ["A"],
                         "root_owned_0700": True,
                         "arbitrary_or_opposing_host": False,
                         "self_reported": True},
            "guard_connections_to_b": None,
            "guard_result": {"applied": False,
                             "error_code": "collector_not_approved",
                             "observable": True,
                             "applied_revision": 9,
                             "silent_downgrade": False},
            "baseline_applied_revision": 9,
            "applied_revision_after_b": 9,
            "runtime_counters_unchanged": True,
            "counter_comparison": {"queue_records": [0, 0],
                                   "dropped_records": [0, 0]},
            "desired_after_b": 10,
            "desired_not_applied_recorded": True,
            "audit_actor_id": "11111111-1111-4111-8111-111111111111",
        }

    def cleanup(self, *, case, token):
        self.calls.append(f"cleanup:{case}")
        self._maybe("cleanup")
        if self.cleanup_ok:
            return {"ok": True, "children_stopped": True, "markers_removed": True,
                    "pids_checked": True, "evidence_preserved": True,
                    "cleanup_attempted": True}
        return {"ok": False, "reason": "rm_failed_private_evidence_preserved",
                "cleanup_attempted": True}

    def sanitize_evidence(self, *, case, token):
        self.calls.append(f"sanitize:{case}")
        self._maybe("sanitize")
        return {"ok": True, "removed": [], "redacted": [], "fail_closed": True}

    def host_attestation(self, *, case, token):
        self.calls.append(f"attest:{case}")
        self._maybe("attest")
        return _attestation(case, token, DIGEST)

    def export_evidence(self, *, case, token):
        self.calls.append(f"export:{case}")
        self._maybe("export")
        return {"ok": True, "rows": 1, "whole_db_copied": False,
                "private_auth_fields_included": False}

    def make_binding(self, *, case, token, run_id, sequence,
                     sample_sequences=None):
        self.calls.append(f"binding:{case}:{sequence}")
        return bindings.make_binding(
            run_id=run_id, case=case, token=token, sequence=sequence,
            sample_sequences=sample_sequences,
            observed_at="2026-12-06T10:10:00.000Z",
            source_manifest_sha256=DIGEST,
            artifacts={role: DIGEST for role in bindings.REQUIRED_ARTIFACTS},
            case_uid=0, root_group=0,
        )


def freeze() -> dict:
    return bindings.make_freeze(
        run_id="m3-run-1", schema=bindings.BINDING_SCHEMA,
        job_root="/tmp/opencode/m3-job-1", case_count=4,
        opened_at="2026-12-06T10:00:00.000Z", source_manifest_sha256=DIGEST,
    )


class C2Finalization(unittest.TestCase):
    def test_an_ordinary_exception_still_finalizes_and_is_not_pass(self):
        runtime = BaseRuntime()
        runtime.raise_in["run_baseline"] = ValueError("malformed producer")
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        names = [item["name"] for item in result["gates"]]
        self.assertIn("cleanup_verified", names)
        self.assertIn("evidence_sanitized_before_export", names)
        self.assertIn("host_attested_after_cleanup", names)
        self.assertNotEqual(result["verdict"], runner.PASS)
        self.assertTrue(any(call.startswith("cleanup:")
                            for call in runtime.calls))
        self.assertTrue(any(item["name"] == "case_exception"
                            for item in result["gates"]))

    def test_an_exception_before_a_lab_exists_is_not_run_not_a_fake_cleanup(self):
        runtime = BaseRuntime()
        runtime.raise_in["prepare_lab"] = KeyError("burst")
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        self.assertEqual(result["verdict"], runner.NOT_RUN)
        self.assertEqual(result["exit_code"], 3)
        self.assertTrue(any(call.startswith("cleanup:")
                            for call in runtime.calls))

    def test_cleanup_is_attempted_after_a_finalize_sanitize_exception(self):
        runtime = BaseRuntime()
        runtime.raise_in["sanitize"] = RuntimeError("sanitize blew up")
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        self.assertNotEqual(result["verdict"], runner.PASS)
        self.assertTrue(any(call.startswith("cleanup:")
                            for call in runtime.calls))
        exported = next((item for item in result["gates"]
                         if item["name"] == "evidence_export_private_metadata_only"),
                        None)
        self.assertIsNotNone(exported)
        self.assertEqual(exported["status"], runner.FAIL)

    def test_run_all_finalizes_every_case_even_when_one_raises(self):
        runtime = BaseRuntime()
        runtime.raise_in["run_baseline"] = ValueError("boom")
        result = runner.run_all(runtime, token=TOKEN, run_id="m3-run-1",
                                freeze=freeze())
        self.assertNotEqual(result["verdict"], runner.PASS)
        self.assertEqual(len(result["results"]), 1)
        self.assertNotIn("run_queue_full", runtime.calls)


class C5WindowProvenance(unittest.TestCase):
    def _window(self, base=10):
        return [measured(sequence=base + index, queue_records=16,
                         dropped=index + 1, emitted=100) for index in range(3)]

    def test_a_synthetic_window_sample_is_refused(self):
        runtime = BaseRuntime()
        original = runtime.run_queue_full

        def tampered(*, token, prepared, plan, sampling, pins):
            data = original(token=token, prepared=prepared, plan=plan,
                            sampling=sampling, pins=pins)
            data["window"][1]["provenance"]["probe_binary_sha256"] = "0" * 64
            return data

        runtime.run_queue_full = tampered
        result = runner.run_case("saturation-queue-full", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        gate = next(item for item in result["gates"]
                    if item["name"] == "queue_window_provenance")
        self.assertEqual(gate["status"], runner.NOT_RUN)
        self.assertIn("probe_binary_not_the_approved_hash",
                      gate["detail"]["problems"])

    def test_a_window_sample_with_an_invented_key_is_refused(self):
        runtime = BaseRuntime()
        original = runtime.run_queue_full

        def tampered(*, token, prepared, plan, sampling, pins):
            data = original(token=token, prepared=prepared, plan=plan,
                            sampling=sampling, pins=pins)
            data["window"][0]["reason_counts"] = {"queue_full": 3}
            return data

        runtime.run_queue_full = tampered
        result = runner.run_case("saturation-queue-full", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        gate = next(item for item in result["gates"]
                    if item["name"] == "queue_window_provenance")
        self.assertEqual(gate["status"], runner.NOT_RUN)

    def test_a_healthy_approved_window_passes_provenance(self):
        runtime = BaseRuntime()
        result = runner.run_case("saturation-queue-full", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        gate = next(item for item in result["gates"]
                    if item["name"] == "queue_window_provenance")
        self.assertEqual(gate["status"], runner.PASS, gate)


class C6Sequence(unittest.TestCase):
    def test_sequence_base_is_consumed_and_passed_to_the_binding(self):
        runtime = BaseRuntime()
        runner.run_case("saturation-baseline", runtime, token=TOKEN,
                        run_id="m3-run-1", sequence_base=40)
        binding_calls = [call for call in runtime.calls
                         if call.startswith("binding:")]
        self.assertEqual(binding_calls, ["binding:saturation-baseline:40"])

    def test_the_four_cases_have_globally_unique_sequences(self):
        runtime = BaseRuntime()
        result = runner.run_all(runtime, token=TOKEN, run_id="m3-run-1",
                                freeze=freeze())
        gate = next(item for item in result["gates"]
                    if item["name"] == "four_case_common_freeze")
        self.assertEqual(gate["status"], runner.PASS, gate["detail"])

    def test_a_case_that_reuses_another_cases_sequence_is_refused(self):
        runtime = BaseRuntime()
        runtime.force_sequence_base = 0
        result = runner.run_all(runtime, token=TOKEN, run_id="m3-run-1",
                                freeze=freeze())
        self.assertNotEqual(result["verdict"], runner.PASS)
        gate = next(item for item in result["gates"]
                    if item["name"] == "four_case_common_freeze")
        self.assertEqual(gate["status"], runner.FAIL)
        self.assertTrue(any("sequence" in problem.lower()
                            for problem in gate["detail"]["problems"]))


class I5PreflightNotRun(unittest.TestCase):
    def test_a_missing_host_capability_is_not_run_and_cleanup_is_idempotent(self):
        runtime = BaseRuntime()
        runtime.host["glibc"] = (2, 34)
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        self.assertEqual(result["verdict"], runner.NOT_RUN)
        self.assertEqual(result["exit_code"], 3)
        cleanup = next(item for item in result["gates"]
                       if item["name"] == "cleanup_verified")
        self.assertNotEqual(cleanup["status"], runner.FAIL)


class I6HardStopOnNotRun(unittest.TestCase):
    def test_an_inconclusive_baseline_stops_before_queue_full_traffic(self):
        runtime = BaseRuntime()
        runtime.host["probe_sha256"] = "0" * 64
        result = runner.run_all(runtime, token=TOKEN, run_id="m3-run-1",
                                freeze=freeze())
        self.assertNotEqual(result["verdict"], runner.PASS)
        self.assertNotIn("run_queue_full", runtime.calls)
        self.assertEqual(len(result["results"]), 1)


class I9BoundaryShape(unittest.TestCase):
    def test_the_runner_refuses_an_unshaped_sample_at_the_boundary(self):
        runtime = BaseRuntime()
        original = runtime.run_baseline

        def tampered(*, token, prepared, plan, sampling, pins):
            data = original(token=token, prepared=prepared, plan=plan,
                            sampling=sampling, pins=pins)
            data["before"][0]["units"] = {"timing": "seconds"}
            return data

        runtime.run_baseline = tampered
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        gate = next(item for item in result["gates"]
                    if item["name"] == "sample_schema")
        self.assertEqual(gate["status"], runner.NOT_RUN)


class I4ServiceAllowlist(unittest.TestCase):
    def test_a_prepared_service_outside_the_allowlist_is_refused(self):
        runtime = BaseRuntime()
        original = runtime.prepare_lab

        def tampered(*, case, token, sequence_base):
            data = original(case=case, token=token,
                            sequence_base=sequence_base)
            data["service"]["port"] = 2222
            return data

        runtime.prepare_lab = tampered
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        gate = next(item for item in result["gates"]
                    if item["name"] == "service_allowlist")
        self.assertEqual(gate["status"], runner.FAIL)

    def test_the_allowlisted_service_passes(self):
        runtime = BaseRuntime()
        result = runner.run_case("saturation-baseline", runtime, token=TOKEN,
                                 run_id="m3-run-1")
        gate = next(item for item in result["gates"]
                    if item["name"] == "service_allowlist")
        self.assertEqual(gate["status"], runner.PASS, gate)


if __name__ == "__main__":
    unittest.main(verbosity=2)
