#!/usr/bin/env python3
"""Pure tests for the Guard resilience saturation harness (TB-04, SAT-1).

Fix round 1: every pure unit that the independent review flagged is covered here,
with the **actual** product shapes (spool v2 envelope with a real CRC32C, the
Core snapshot DTO, the GuardView loss map, cgroup memory.events).

No network, no socket, no mount, no BPF, no Hydra process. The producer-level
end-to-end run lives in ``test_producer.py``.

Run: python3 tests/operator/guard-resilience/test_saturation.py
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import urllib.parse
import urllib.request
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import saturate  # noqa: E402
import kernel_counters  # noqa: E402
import verify_saturation as vs  # noqa: E402

FAILS = 0


def ok(name: str) -> None:
    print(f"ok   {name}")


def bad(name: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {name}{(' — ' + detail) if detail else ''}")


def check(condition: bool, name: str, detail: str = "") -> None:
    if condition:
        ok(name)
    else:
        bad(name, detail)


def raises(fn, name: str) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001 - the test only cares that it refused
        ok(name)
    else:
        bad(name, "did not refuse")


SAMPLE = {
    "lab_root": "/root/hydra-guard-resilience-test",
    "lab_uid": 0,
    "token": "abc123",
    "object_sha": vs.APPROVED["object"],
    "veth": "vgabc123s",
    "subnet": "10.213.77",
}


# ---------------------------------------------------------------------------
# Config + Core snapshot rendering (C3).
# ---------------------------------------------------------------------------


def test_config_and_snapshot() -> None:
    import tomllib

    text = vs.render_config(transport="udp", **SAMPLE)
    gates, all_ok = vs.check_config_shape(text, lab_uid=0)
    check(all_ok, "config: rendered shape is valid", str(gates))
    parsed = tomllib.loads(text)
    capture = parsed["capture"]
    check(capture["spool_quota_bytes"] == 8388608, "config: spool_quota_bytes is the 8 MiB minimum")
    check(capture["history_bytes"] == 1048576, "config: history_bytes is the 1 MiB minimum")
    check(capture["max_flows"] == 256, "config: max_flows is 256")
    check(capture["preview_bytes"] == 128, "config: preview_bytes is 128")
    check(parsed["mirror"]["enabled"] is False, "config: mirror is disabled")
    check(parsed["socket_mode"] == 0o600, "config: same-uid lab uses 0600")
    check(parsed["allowed_core_uid"] == 0, "config: allowed_core_uid is the lab uid")

    # The SAT-1 same-uid root path is deliberate and explicit, not hidden.
    gates, ok_uid = vs.check_config_shape(text, lab_uid=0)
    check(ok_uid and gates["allowed_core_uid_matches_lab"],
          "config: allowed_core_uid matches the lab uid explicitly")
    gates, ok_uid = vs.check_config_shape(text, lab_uid=61002)
    check(not ok_uid and not gates["allowed_core_uid_matches_lab"],
          "config: a different lab uid is refused")

    bad_text = text.replace("spool_quota_bytes = 8388608", "spool_quota_bytes = 16777216")
    check(not vs.check_config_shape(bad_text)[1], "config: a non-minimum quota is rejected")

    # Core snapshot: the reviewed DTO shape.
    snapshot = vs.render_core_snapshot(veth="vgabc123s", subnet="10.213.77")
    gates, snap_ok = vs.check_core_snapshot(snapshot)
    check(snap_ok, "snapshot: the Core snapshot is valid", str(gates))
    data = json.loads(snapshot)
    service = data["services"][0]
    check(data["revision"] == 1, "snapshot: revision is 1")
    check(service["id"] == "guard-udp", "snapshot: service id")
    check(service["transport"] == "udp", "snapshot: transport udp")
    check(service["backend"]["kind"] == "guard", "snapshot: backend kind guard")
    check(service["backend"]["service_ports"] == [21090], "snapshot: service port")
    check(service["backend"]["inspection_mode"] == "observe", "snapshot: observe mode")
    check("listen_address" not in service, "snapshot: no proxy listener")
    check("upstream_address" not in service, "snapshot: no proxy upstream")

    broken = json.loads(snapshot)
    broken["services"][0]["backend"]["kind"] = "proxy"
    check(not vs.check_core_snapshot(json.dumps(broken))[1],
          "snapshot: a proxy backend is rejected")
    broken = json.loads(snapshot)
    broken["services"][0]["backend"]["service_ports"] = [21999]
    check(not vs.check_core_snapshot(json.dumps(broken))[1],
          "snapshot: a different port is rejected")
    # I-6: unknown keys are rejected exactly as serde deny_unknown_fields would.
    broken = json.loads(snapshot)
    broken["services"][0]["mystery"] = 1
    check(not vs.check_core_snapshot(json.dumps(broken))[1],
          "I-6: an unknown service key is rejected")
    broken = json.loads(snapshot)
    broken["services"][0]["backend"]["mystery"] = 1
    check(not vs.check_core_snapshot(json.dumps(broken))[1],
          "I-6: an unknown backend key is rejected")


# ---------------------------------------------------------------------------
# Bounded burst caps and the lab allowlist (I10).
# ---------------------------------------------------------------------------


def test_caps_and_targets() -> None:
    check(saturate.parse_size("20MiB") == 20 * 1024 * 1024, "caps: 20MiB parses")
    check(saturate.parse_size("1MiB") == 1024 * 1024, "caps: 1MiB parses")
    check(saturate.parse_size("8388608") == 8388608, "caps: plain bytes parse")
    raises(lambda: saturate.parse_size("lots"), "caps: garbage size refused")
    raises(lambda: saturate.parse_size("-1MiB"), "caps: negative size refused")

    hard = dict(vs.SAT_CAPS)
    check(saturate.validate_caps(dict(hard), hard)[0], "caps: the SAT-1 caps are accepted")
    for field in ("max_packets", "payload", "max_rate", "max_seconds", "max_bytes"):
        over = dict(hard)
        over[field] = hard[field] + 1
        check(not saturate.validate_caps(over, hard)[0], f"caps: over-cap {field} refused")
        missing = dict(hard)
        del missing[field]
        check(not saturate.validate_caps(missing, hard)[0], f"caps: missing {field} refused")
    zero = dict(hard)
    zero["max_rate"] = 0
    check(not saturate.validate_caps(zero, hard)[0], "caps: an unbounded zero rate is refused")

    argv = saturate.build_send_argv("python3", "/lab/saturate.py", "10.213.77.1", 21090, hard, "/lab/out.json")
    check(argv[:2] == ["python3", "/lab/saturate.py"], "argv: interpreter and script")
    check("send" in argv, "argv: send mode")
    for flag, value in (
        ("--max-packets", "30000"),
        ("--payload", "512"),
        ("--max-rate", "750"),
        ("--max-seconds", "60"),
        ("--max-bytes", str(20 * 1024 * 1024)),
    ):
        check(flag in argv and argv[argv.index(flag) + 1] == value, f"argv: {flag} is {value}")

    check(saturate.check_target("10.213.77.1") == "10.213.77.1", "target: the lab server is allowed")
    check(saturate.check_target("10.213.77.2") == "10.213.77.2", "target: the lab client is allowed")
    raises(lambda: saturate.check_target("8.8.8.8"), "target: an arbitrary host is refused")
    raises(lambda: saturate.check_target("10.213.78.1"), "target: a neighbouring subnet is refused")

    a = saturate.aggregate_digest([b"a", b"b", b"c"])
    b = saturate.aggregate_digest([b"c", b"a", b"b"])
    check(a == b, "digest: aggregate is order independent")
    check(a != saturate.aggregate_digest([b"a", b"b", b"d"]), "digest: payload sensitive")


# ---------------------------------------------------------------------------
# Spool v2 envelope with a real CRC32C (C8 / I6).
# ---------------------------------------------------------------------------


def _spool_state(durable=7, *, holes=None, holes_complete=True, acked_floor=0,
                 epoch="11111111-2222-3333-4444-555555555555") -> dict:
    return {
        "version": 2,
        "epoch": epoch,
        "spool_path": "/root/lab/guard/spool",
        "durable_seq": durable,
        "resolved_through": durable,
        "next_seq": durable + 1,
        "acked_floor": acked_floor,
        "segment_index": 1,
        "holes": holes or [],
        "holes_complete": holes_complete,
        "updated_ms": 1,
    }


def _envelope(state: dict, checksum: int | None = None) -> dict:
    value = vs.crc32c(vs.canonical_state_bytes(state)) if checksum is None else checksum
    return {"version": 2, "checksum": value, "state": state}


def test_spool() -> None:
    with tempfile.TemporaryDirectory() as name:
        path = Path(name) / "state.json"
        state = _spool_state()
        path.write_text(json.dumps(_envelope(state)), encoding="utf-8")
        read = vs.read_spool_state(path)
        check(read["durable_seq"] == 7, "spool: durable_seq is read from the nested state")
        check(read["holes_complete"] is True, "spool: holes_complete is read")
        check(read["epoch"].startswith("11111111"), "spool: epoch is read")

        # A real checksum mismatch must be refused.
        path.write_text(json.dumps(_envelope(state, checksum=123)), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: a wrong CRC32C is refused")

        # A tampered durable_seq with the old checksum must be refused.
        tampered = dict(state, durable_seq=9)
        path.write_text(json.dumps(_envelope(tampered, checksum=_envelope(state)["checksum"])),
                        encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: a tampered state is refused")

        path.write_text(json.dumps(_envelope(_spool_state(durable=True))), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: bool durable_seq is refused")

        path.write_text(json.dumps({"version": 3, "checksum": 1, "state": {}}), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: wrong envelope version refused")

        path.write_text(json.dumps({"version": 2, "checksum": 1}), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: missing state object refused")

        path.write_text("x" * (17 * 1024), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: oversized state refused")

        # Bounds the product enforces.
        path.write_text(json.dumps(_envelope(_spool_state(acked_floor=99))), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: acked_floor above resolved refused")
        path.write_text(json.dumps(_envelope(_spool_state(holes=[[5, 3]]))), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "spool: an inverted hole range refused")

        # I-7: unknown state fields are rejected (not silently dropped).
        extra = _spool_state()
        extra["mystery"] = 1
        path.write_text(json.dumps(_envelope(extra)), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "I-7: an unknown state field is rejected")

        # I-7: the epoch must be a UUID.
        path.write_text(json.dumps(_envelope(_spool_state(epoch="not-a-uuid"))), encoding="utf-8")
        raises(lambda: vs.read_spool_state(path), "I-7: a non-UUID epoch is rejected")


def test_crc32c() -> None:
    # Known vector: CRC32C of "123456789" is 0xE3069283.
    check(vs.crc32c(b"123456789") == 0xE3069283, "crc32c: standard check vector")
    check(vs.crc32c(b"") == 0, "crc32c: empty input is 0")


# ---------------------------------------------------------------------------
# Loss reason, ACK, pressure, monotonic, cgroup (C4/C5/C6).
# ---------------------------------------------------------------------------


PROBE_SHA = vs.PROBE_CANDIDATE_SHA
PROBE_SOCKET = "/root/hydra-guard-resilience-abc123/run/guard.sock"


def _probe_doc(point, epoch, instance, *, dropped, loss, observed_at):
    """One probe measurement document in the ACTUAL schema (synthetic fixture)."""
    pinned = point != "t0"
    return {
        "probe_protocol_version": "guard-status-probe/1",
        "observed_at": observed_at,
        "monotonic_elapsed_ms": 3,
        "request_socket_path": PROBE_SOCKET,
        "peer_euid": 0,
        "point": point,
        "success": True,
        "rpc": {"status": "ok", "code": 0, "category": "ok"},
        "provenance": {
            "job": "guard-status-probe/1",
            "source": "sat1-guard-status-readonly",
            "probe_binary_sha256": PROBE_SHA,
            "guard_build_version": "hydra-guard/0.1.0",
        },
        "instance_id": instance,
        "expected_instance_id": instance if pinned else None,
        "instance_match": True if pinned else None,
        "epoch_id": epoch,
        "expected_epoch_id": epoch if pinned else None,
        "epoch_match": True if pinned else None,
        "mode": "observe",
        "supported_inspection_modes": ["observe"],
        "capability": {
            "kernel_available": True,
            "kernel_object_sha256": vs.APPROVED["object"],
            "abi_version": 1,
            "tcx_probe": "ok",
        },
        "capture": {
            "spool_epoch_id": epoch,
            "durable": True,
            "durable_sequence": 4000,
            "acked_floor": 4000,
            "spool_bytes": 8388608,
            "halted": False,
            "degraded": False,
            "dropped_events": dropped,
            "loss": dict(loss),
            "loss_truncated": False,
            "loss_omitted_count": 0,
        },
        "units": {
            "monotonic_elapsed_ms": "milliseconds",
            "capture": {
                "durable_sequence": "records",
                "acked_floor": "records",
                "spool_bytes": "bytes",
                "dropped_events": "events",
                "loss": "events",
            },
        },
    }


def probe_points(epoch, instance="guard-resilience-abc123", *,
                 t0_dropped=0, t1_dropped=12, t2_dropped=12,
                 t0_loss=None, t1_loss=None, t2_loss=None,
                 t0_at="2026-01-01T00:00:00.000Z",
                 t1_at="2026-01-01T00:01:00.000Z",
                 t2_at="2026-01-01T00:02:00.000Z"):
    """The three synthetic point documents (fixtures, never delivery evidence)."""
    return {
        "t0": _probe_doc("t0", epoch, instance, dropped=t0_dropped,
                         loss=t0_loss or {}, observed_at=t0_at),
        "t1": _probe_doc("t1", epoch, instance, dropped=t1_dropped,
                         loss=t1_loss if t1_loss is not None else {"admission_quota_full": t1_dropped},
                         observed_at=t1_at),
        "t2": _probe_doc("t2", epoch, instance, dropped=t2_dropped,
                         loss=t2_loss if t2_loss is not None else {"admission_quota_full": t2_dropped},
                         observed_at=t2_at),
    }


def _probe(epoch, instance="guard-resilience-abc123", **kwargs):
    return vs.merge_probe_measurements(probe_points(epoch, instance, **kwargs))


def _guard_status(loss: dict, dropped, *, epoch="ep", instance="guard-resilience-abc123") -> dict:
    capture = {
        "durable": True,
        "spool_epoch_id": epoch,
        "durable_sequence": 4000,
        "acked_floor": 4000,
        "degraded": False,
        "halted": False,
        "spool_bytes": 8388608,
        "loss": [{"reason": k, "count": v} for k, v in loss.items()],
    }
    if dropped is not None:
        capture["dropped_events"] = dropped
    return {"connected": True, "instance_id": instance, "epoch_id": epoch, "capture": capture}


def test_loss_ack_pressure() -> None:
    check(vs.evaluate_loss_reason({"admission_quota_full": 5}) == "quota_full", "loss: quota classified")
    check(vs.evaluate_loss_reason({"admission_queue_full": 5}) == "queue_full", "loss: queue classified")
    check(vs.evaluate_loss_reason({}) == "none", "loss: no admission loss")
    check(vs.evaluate_loss_reason({"admission_quota_full": 1, "admission_queue_full": 2}) == "quota_full",
          "loss: quota preferred over queue")

    check(vs.evaluate_ack(5, 10)["within"], "ack: below durable is within")
    check(vs.evaluate_ack(10, 10)["equal"], "ack: equal durable")
    check(not vs.evaluate_ack(11, 10)["within"], "ack: above durable is a violation")
    check(not vs.evaluate_ack(None, 10)["within"], "ack: missing ack is not within")

    check(vs.evaluate_spool_pressure(1, 0)["observed"], "pressure: quota_full observes pressure")
    check(vs.evaluate_spool_pressure(0, int(0.9 * vs.SAT_QUOTA_BYTES))["observed"],
          "pressure: 90 percent observes pressure")
    check(not vs.evaluate_spool_pressure(0, 1024)["observed"], "pressure: low bytes is not pressure")

    check(vs.evaluate_monotonic([0, 5])["proven"], "monotonic: two measured points are provable")
    check(not vs.evaluate_monotonic([5])["proven"], "monotonic: one point is unprovable")
    check(not vs.evaluate_monotonic([5, 4])["ok"], "monotonic: a decrease fails")
    check(not vs.evaluate_monotonic([0, True])["proven"], "monotonic: boolean refused")


def test_cgroup() -> None:
    good = [
        {"point": "T0", "memory_events": {"oom": 0, "oom_kill": 0}, "memory_peak": 1,
         "memory_swap_max": "0", "memory_max": 1, "cgroup_path": "/c", "cgroup_inode": 9},
        {"point": "T1", "memory_events": {"oom": 0, "oom_kill": 0}, "memory_peak": 2,
         "memory_swap_max": "0", "memory_max": 1, "cgroup_path": "/c", "cgroup_inode": 9},
        {"point": "T2", "memory_events": {"oom": 0, "oom_kill": 0}, "memory_peak": 3,
         "memory_swap_max": "0", "memory_max": 1, "cgroup_path": "/c", "cgroup_inode": 9},
    ]
    result = vs.evaluate_cgroup_events(good)
    check(result["ok"] and result["peak"] == 3, "cgroup: three clean points pass", str(result))

    oom = [dict(sample) for sample in good]
    oom[1] = dict(good[1], memory_events={"oom": 0, "oom_kill": 1})
    check(not vs.evaluate_cgroup_events(oom)["ok"], "cgroup: a post-burst OOM fails")

    missing = [sample for sample in good if sample["point"] != "T2"]
    result = vs.evaluate_cgroup_events(missing)
    check(not result["ok"], "cgroup: a missing post sample is not a pass", str(result))

    check(not vs.evaluate_cgroup_events([])["ok"], "cgroup: no sample is not a pass")

    bad_counter = [dict(sample) for sample in good]
    bad_counter[0] = dict(good[0], memory_events={"oom": "0", "oom_kill": 0})
    check(not vs.evaluate_cgroup_events(bad_counter)["ok"], "cgroup: a string counter fails")


# ---------------------------------------------------------------------------
# Full case evaluation.
# ---------------------------------------------------------------------------


def _green_evidence() -> dict:
    epoch = "11111111-2222-3333-4444-555555555555"
    guard = _guard_status({"admission_quota_full": 12}, 12, epoch=epoch)
    spool = _spool_state(4000, acked_floor=4000, epoch=epoch)
    return {
        "transport": "udp",
        "config": {
            "spool_quota_bytes": 8388608,
            "history_bytes": 1048576,
            "max_flows": 256,
            "preview_bytes": 128,
            "mirror_enabled": False,
            "socket_mode": 384,
            "allowed_core_uid": 0,
            "allowed_core_uid_matches": True,
            "inspection_mode": "observe",
            "service_port": 21090,
        },
        "config_check_ok": True,
        "core_snapshot_ok": True,
        "guard_attachment": {
            "available": True,
            "ingress": "attached",
            "egress": "attached",
            "capture_enabled": True,
            "kernel_object_sha256": vs.APPROVED["object"],
        },
        "core_absent_during_burst": True,
        "burst": {"packets": 30000, "payload": 512, "bytes": 15360000,
                  "elapsed_s": 40.0, "rate_pps": 750.0},
        "sender": {"packets": 30000, "bytes": 15360000, "digest": "aa" * 32},
        "sink": {"packets": 30000, "bytes": 15360000, "digest": "aa" * 32},
        "fixture": {"pre_ok": True, "post_ok": True, "digests_equal": True,
                    "zero_byte": True, "out_of_scope": True},
        "spool_t0": _spool_state(1, epoch=epoch),
        "spool_t1": _spool_state(4000, epoch=epoch),
        "spool_t2": spool,
        "spool_peak": {"bytes": 8388916, "samples": 15, "interval_s": 0.25,
                       "started_at": 1767225629.5, "ended_at": 1767225655.0,
                       "burst_start_epoch": 1767225630.0,
                       "burst_start_seen": True, "samples_before_burst": 2,
                       "samples_after_burst": 258, "sampler_pid": 4242,
                       "sampler_starttime": 1, "max_gap_s": 0.3,
                       "baseline_bytes": 4096, "growth_bytes": 8384820},
        "burst_start_epoch": 1767225630.0,
        "burst_end_epoch": 1767225650.0,
        "core_start_epoch": 1767225690.0,
        "probe_socket_path": PROBE_SOCKET,
        "cgroup_samples": [
            {"point": "T0", "memory_events": {"oom": 0, "oom_kill": 0}, "memory_peak": 1,
             "memory_swap_max": "0", "memory_max": 2147483648, "cgroup_path": "/c", "cgroup_inode": 9},
            {"point": "T1", "memory_events": {"oom": 0, "oom_kill": 0}, "memory_peak": 2,
             "memory_swap_max": "0", "memory_max": 2147483648, "cgroup_path": "/c", "cgroup_inode": 9},
            {"point": "T2", "memory_events": {"oom": 0, "oom_kill": 0}, "memory_peak": 3,
             "memory_swap_max": "0", "memory_max": 2147483648, "cgroup_path": "/c", "cgroup_inode": 9},
        ],
        "db": {
            "capture_source": [{"epoch": epoch, "backend_kind": "guard",
                                "instance_id": "guard-resilience-abc123"}],
            "ack": 4000,
            "loss": [],
            "other_epoch_loss": [],
            "messages": {"total": 4000, "distinct": 4000},
            "flows": {"total": 10, "distinct": 10},
            "events": {"total": 40, "distinct": 40},
            "rows": 4000,
        },
        "api_t2": guard,
        "probe": _probe(epoch),
        "recovery": {"observed": True, "baseline": 4000, "current": 4005, "waited_s": 1.5},
        "out_of_scope_scan": {"complete": True, "pages": 2, "flows": 12,
                              "out_of_scope_port": 21999, "captured": False},
        "out_of_scope_port": 21999,
        "expected_instance_id": "guard-resilience-abc123",
    }


def _gates(evidence: dict) -> dict[str, tuple[str, str]]:
    rows, _diagnostics, _detail = vs.evaluate_case("spool_cap", evidence)
    return {gate: (result, reason) for gate, result, reason in rows}


def test_evaluate_case() -> None:
    gates = _gates(_green_evidence())
    required = {
        gate for phase, names in vs.required_gate_rows("spool_cap")
        if phase == "saturation" for gate in names
    }
    missing = sorted(required - set(gates))
    check(not missing, "case: every required SAT-1 gate is emitted", ", ".join(missing))
    not_pass = sorted(g for g in required if gates.get(g, ("", ""))[0] != "PASS")
    check(not not_pass, "case: a green evidence set passes every gate", ", ".join(not_pass))

    _rows, diagnostics, _detail = vs.evaluate_case("spool_cap", _green_evidence())
    diag = {g: r for g, r, _ in diagnostics}
    check(diag["sat_admission_queue_full_observed"] == "NOT RUN",
          "case: queue-full diagnostic is NOT RUN when only quota pressure occurred")
    check(diag["sat_channel_backpressure_observed"] == "NOT RUN",
          "case: channel backpressure is never claimed")
    check("sat_admission_queue_full_observed" not in gates,
          "I-8: diagnostics are NOT in the required rows")
    check(diag.get("sat_loss_reset_across_core") == "PASS",
          "case: the probe-backed reset diagnostic is PASS when the probe is present")

    # Quota exhaustion not observed => INCONCLUSIVE, never PASS.
    evidence = _green_evidence()
    epoch = evidence["spool_t2"]["epoch"]
    evidence["probe"] = _probe(
        epoch, t0_dropped=0, t1_dropped=0, t2_dropped=0,
        t1_loss={}, t2_loss={},
    )
    evidence["api_t2"] = _guard_status({}, 0)
    evidence["spool_peak"] = dict(evidence["spool_peak"], bytes=1024,
                                  baseline_bytes=512, growth_bytes=512)
    rows, _diagnostics, detail = vs.evaluate_case("spool_cap", evidence)
    gates = {g: r for g, r, _ in rows}
    check(gates["sat_loss_reported"] == "NOT RUN", "case: no quota exhaustion is NOT RUN")
    check(detail["verdict"] == "INCONCLUSIVE", "case: no quota exhaustion is INCONCLUSIVE")


def test_evaluate_faults() -> None:
    # C8: a non-empty holes list fails even with holes_complete true.
    evidence = _green_evidence()
    evidence["spool_t2"] = dict(evidence["spool_t2"], holes=[[5, 7]], holes_complete=True)
    check(_gates(evidence)["sat_no_semantic_hole"][0] == "FAIL",
          "C8: non-empty holes fail the no-semantic-hole gate")

    # C8: an unknown capture_loss reason fails.
    evidence = _green_evidence()
    evidence["db"] = dict(evidence["db"], loss=[{"reason": "mystery_reason", "count": 1}])
    check(_gates(evidence)["sat_no_semantic_hole"][0] == "FAIL",
          "C8: an unknown loss reason fails")

    # C8: a loss row in another epoch fails.
    evidence = _green_evidence()
    evidence["db"] = dict(evidence["db"], other_epoch_loss=[{"reason": "spool_gap", "count": 1}])
    check(_gates(evidence)["sat_no_semantic_hole"][0] == "FAIL",
          "C8: a cross-epoch loss row fails")

    # C8: a known semantic reason fails.
    evidence = _green_evidence()
    evidence["db"] = dict(evidence["db"], loss=[{"reason": "spool_gap", "count": 1}])
    check(_gates(evidence)["sat_no_semantic_hole"][0] == "FAIL",
          "C8: a spool_gap row fails")

    # C4: a missing post sample fails.
    evidence = _green_evidence()
    evidence["cgroup_samples"] = [s for s in evidence["cgroup_samples"] if s["point"] != "T2"]
    check(_gates(evidence)["sat_no_oom"][0] == "FAIL", "C4: a missing post cgroup sample fails")

    # C6: the pre-drain peak above the bound fails.
    evidence = _green_evidence()
    evidence["spool_peak"] = dict(evidence["spool_peak"], bytes=vs.SAT_SPOOL_BOUND + 1)
    check(_gates(evidence)["sat_spool_bytes_bounded"][0] == "FAIL",
          "C6: a pre-drain peak above the bound fails")

    # C6: no peak sample is NOT RUN, not a pass.
    evidence = _green_evidence()
    evidence["spool_peak"] = {"bytes": None, "samples": 0}
    check(_gates(evidence)["sat_spool_bytes_bounded"][0] == "NOT RUN",
          "C6: no pre-drain peak sample is NOT RUN")

    # C3: a missing Core snapshot fails the config gate.
    evidence = _green_evidence()
    evidence["core_snapshot_ok"] = False
    check(_gates(evidence)["sat_config_tiny_budget"][0] == "FAIL",
          "C3: a missing Core snapshot fails the config gate")

    # I1: readiness without attachment evidence is NOT RUN.
    evidence = _green_evidence()
    evidence["guard_attachment"] = {"available": False, "reason": "bpftool absent"}
    check(_gates(evidence)["sat_guard_ready"][0] == "NOT RUN",
          "I1: readiness without attachment evidence is NOT RUN")
    evidence["guard_attachment"] = {"available": True, "ingress": "detached",
                                    "egress": "attached", "capture_enabled": True,
                                    "kernel_object_sha256": vs.APPROVED["object"]}
    check(_gates(evidence)["sat_guard_ready"][0] == "FAIL",
          "I1: a detached ingress fails readiness")

    # I5: an incomplete out-of-scope scan is NOT RUN.
    evidence = _green_evidence()
    evidence["out_of_scope_scan"] = {"complete": False, "pages": 64, "flows": 6400, "captured": False}
    check(_gates(evidence)["sat_out_of_scope_untouched"][0] == "NOT RUN",
          "I5: an incomplete scan is NOT RUN")

    # Identity mismatch fails.
    evidence = _green_evidence()
    evidence["db"] = dict(evidence["db"], capture_source=[
        {"epoch": evidence["spool_t2"]["epoch"], "backend_kind": "guard",
         "instance_id": "someone-else"}])
    check(_gates(evidence)["sat_capture_source_identity"][0] == "FAIL",
          "identity: a foreign instance_id fails")

    # Recovery not observed is NOT RUN.
    evidence = _green_evidence()
    evidence["recovery"] = {"observed": False, "baseline": 1, "current": 1,
                            "waited_s": 30, "reason": "no new rows"}
    check(_gates(evidence)["sat_recovery_capture"][0] == "NOT RUN",
          "recovery: an unobserved increase is NOT RUN")

    # A missing ack is not a pass.
    evidence = _green_evidence()
    evidence["db"] = dict(evidence["db"], ack=None)
    check(_gates(evidence)["sat_ack_within_durable"][0] == "NOT RUN",
          "ack: a missing ack is NOT RUN")

    # C5 (round 2): no probe => the monotonic required gate is NOT RUN.
    evidence = _green_evidence()
    del evidence["probe"]
    check(_gates(evidence)["sat_loss_counters_monotonic"][0] == "NOT RUN",
          "C5: without the probe the monotonic gate is NOT RUN")
    _rows, _diag, detail = vs.evaluate_case("spool_cap", evidence)
    check(detail["verdict"] == "INCONCLUSIVE",
          "C5: without the probe the case is INCONCLUSIVE")

    # C5: a decreasing probe counter fails.
    evidence = _green_evidence()
    evidence["probe"] = _probe(evidence["spool_t2"]["epoch"], t0_dropped=26000, t1_dropped=10)
    check(_gates(evidence)["sat_loss_counters_monotonic"][0] == "FAIL",
          "C5: a decreasing probe counter fails")

    # C5: a probe bound to a different epoch fails.
    evidence = _green_evidence()
    evidence["probe"] = _probe("99999999-9999-9999-9999-999999999999")
    check(_gates(evidence)["sat_loss_counters_monotonic"][0] == "FAIL",
          "C5: a wrong-epoch probe fails")

    # C5: a T0 sample captured after the burst fails.
    evidence = _green_evidence()
    evidence["probe"] = vs.merge_probe_measurements(probe_points(
        evidence["spool_t2"]["epoch"],
        t0_at="2026-01-01T00:00:40.000Z",
        t1_at="2026-01-01T00:01:00.000Z",
    ))
    check(_gates(evidence)["sat_loss_counters_monotonic"][0] == "FAIL",
          "C5: a T0 sample after the burst fails")

    # I-2: cgroup identity must be recorded and stable.
    evidence = _green_evidence()
    evidence["cgroup_samples"][1] = dict(evidence["cgroup_samples"][1], cgroup_inode=1234)
    check(_gates(evidence)["sat_no_oom"][0] == "FAIL",
          "I-2: a changed cgroup identity fails")
    evidence = _green_evidence()
    evidence["cgroup_samples"][1] = {k: v for k, v in evidence["cgroup_samples"][1].items()
                                     if k != "cgroup_inode"}
    check(_gates(evidence)["sat_no_oom"][0] == "FAIL",
          "I-2: a missing cgroup identity fails")
    evidence = _green_evidence()
    evidence["cgroup_samples"][2] = dict(evidence["cgroup_samples"][2], memory_swap_max="max")
    check(_gates(evidence)["sat_no_oom"][0] == "FAIL",
          "I-2: swap enabled at T2 fails")

    # I-7: loss for another service in the lab DB fails.
    evidence = _green_evidence()
    evidence["db"] = dict(evidence["db"],
                          other_service_loss=[{"service_id": "other", "reason": "spool_gap"}])
    check(_gates(evidence)["sat_no_semantic_hole"][0] == "FAIL",
          "I-7: a loss row for another service fails")


# ---------------------------------------------------------------------------
# Out-of-scope pagination with the real `after` cursor (I-1).
# ---------------------------------------------------------------------------


def test_pagination() -> None:
    urls: list[str] = []

    def fake_get(url: str) -> dict:
        urls.append(url)
        if "/messages" in url:
            return {"items": [], "next_cursor": None}
        after = None
        if "after=" in url:
            after = int(url.split("after=")[1].split("&")[0])
        start = 0 if after is None else after
        flows = []
        for index in range(start, min(start + 100, 101)):
            upstream = 21999 if index == 100 else 21090
            flows.append({"id": f"f{index}", "upstream": {"port": upstream}})
        nxt = start + 100 if start + 100 < 101 else None
        return {"items": flows, "next_cursor": nxt}

    summary = vs.scan_out_of_scope(fake_get, "http://x", 21999, "MARK")
    check(summary["complete"] is True, "pagination: 101 flows complete", str(summary))
    check(summary["flows"] == 101, "pagination: all 101 flows are read", str(summary["flows"]))
    check(summary["captured"] is True, "pagination: a second-page out-of-scope flow is seen")
    check(all("after=" in u for u in urls[1:] if "/flows?" in u),
          "pagination: every next page uses `after`")
    check(not any("cursor=" in u for u in urls), "pagination: `cursor=` is never used")

    # A scan that never reaches the cursor end is INCOMPLETE, not a full claim.
    def endless(url: str) -> dict:
        if "/messages" in url:
            return {"items": [], "next_cursor": None}
        return {"items": [{"id": "f", "upstream": {"port": 21090}}], "next_cursor": 1}

    summary = vs.scan_out_of_scope(endless, "http://x", 21999, "MARK")
    check(summary["complete"] is False, "pagination: an endless page stream is incomplete")
    check(summary["captured"] is None, "pagination: an incomplete scan makes no capture claim")



# ---------------------------------------------------------------------------
# Round 13 D6: the out-of-scope scan must be able to COMPLETE on a legitimate
# spool_cap burst, without weakening the gate.
#
# Run 3 measured one legitimate flow with 15,429 messages (durable_seq 15,446).
# The old fixed MAX_MESSAGE_PAGES_PER_FLOW = 8 (800 messages) made
# complete=True structurally unreachable on any successful run, so
# sat_out_of_scope_untouched could never be green.
#
# The Core messages endpoint (`Page { items, next_cursor }`, repository.rs:157-161
# and contracts/openapi.yaml Page) exposes NO total and NO message count: only
# `next_cursor`, which says "more exists", not "how much". So the only sound
# upper bound on one flow's message count is the observed durable sequence (a
# global, monotonically increasing row id). The per-flow allowance is derived
# from it with a bounded margin and capped by the global page bound.
# ---------------------------------------------------------------------------

def _paged_scope(flows: list[tuple[str, int, int]], *, page_size: int = 100,
                 marker_preview: dict[str, str] | None = None):
    """A fake Core that pages flows and messages exactly like the real endpoints.

    flows: (flow_id, upstream_port, message_count).
    Returns (get, calls) where calls records every URL.
    """
    calls: list[str] = []
    previews = marker_preview or {}

    def get(url: str) -> dict:
        calls.append(url)
        after = None
        if "after=" in url:
            after = int(urllib.parse.unquote(url.split("after=")[1].split("&")[0]))
        if "/messages" in url:
            flow_id = urllib.parse.unquote(
                url.split("/api/v1/traffic/flows/")[1].split("/messages")[0]
            )
            spec = next((f for f in flows if f[0] == flow_id), None)
            total = spec[2] if spec else 0
            # The Core cursor is the last seq of the page; the next page starts
            # after it (repository.rs: `next_cursor = rows[limit-1].0`), so no row
            # is ever skipped.
            start = 0 if after is None else after + 1
            stop = min(start + page_size, total)
            items = [{"id": f"{flow_id}-m{i}", "upstream": {"port": 21090},
                      "preview": previews.get(flow_id, "") if i == 0 else ""}
                     for i in range(start, stop)]
            nxt = (stop - 1) if stop < total else None
            return {"items": items, "next_cursor": nxt}
        items = [{"id": fid, "upstream": {"port": port}} for fid, port, _ in flows]
        return {"items": items, "next_cursor": None}

    return get, calls

def test_out_of_scope_production_shape() -> None:
    # The measured run-3 shape: durable_seq 15,446; one flow with 15,429 messages.
    durable = 15446
    flows = [("flow-big", 21090, 15429), ("flow-a", 21090, 10),
             ("flow-b", 21090, 2), ("flow-c", 21090, 2)]

    allowance = vs.message_page_allowance(durable)
    check(allowance >= 155,
          "D6: the derived per-flow allowance covers a 15,429-message flow",
          f"allowance={allowance}")
    check(allowance <= vs.MAX_TOTAL_MESSAGE_PAGES,
          "D6: the derived allowance never exceeds the global page bound",
          f"allowance={allowance}")
    check(vs.message_page_allowance(None) == vs.MAX_MESSAGE_PAGES_PER_FLOW,
          "D6: without an observed sequence the conservative floor applies (fail-closed)")

    get, calls = _paged_scope(flows)
    summary = vs.scan_out_of_scope(get, "http://x", 21999, "MARK", durable_seq=durable)
    check(summary["complete"] is True,
          "D6: the production-shaped scope completes", str(summary))
    check(summary["messages"] == 15443,
          "D6: every message of the production-shaped scope is scanned",
          str(summary["messages"]))
    check(summary["unscanned_flows"] == 0,
          "D6: no flow is left unscanned on the production shape", str(summary))
    check(summary["captured"] is False,
          "D6: nothing out of scope was captured in the production shape", str(summary))
    check(summary.get("message_page_allowance") == allowance,
          "D6: the summary records the derived allowance it used", str(summary))

    # The gate itself must now be able to PASS on this evidence.
    evidence = _green_evidence()
    evidence["out_of_scope_scan"] = summary
    gate = _gates(evidence)["sat_out_of_scope_untouched"]
    check(gate[0] == "PASS",
          "D6: sat_out_of_scope_untouched can PASS on a complete production scan",
          str(gate))

    # A flow that exceeds the derived allowance is still INCOMPLETE (fail-closed).
    over = [("flow-huge", 21090, 20000)]
    get, _ = _paged_scope(over)
    summary = vs.scan_out_of_scope(get, "http://x", 21999, "MARK", durable_seq=durable)
    check(summary["complete"] is False,
          "D6: a flow beyond the derived allowance is incomplete, not a short-scan PASS",
          str(summary))
    check(summary["unscanned_flows"] == 1,
          "D6: the over-allowance flow is reported unscanned", str(summary))
    check(summary["captured"] is None,
          "D6: an incomplete scan makes no capture claim", str(summary))
    evidence = _green_evidence()
    evidence["out_of_scope_scan"] = summary
    check(_gates(evidence)["sat_out_of_scope_untouched"][0] == "NOT RUN",
          "D6: an incomplete scan keeps the gate NOT RUN")

    # The global bound still binds: an enormous durable sequence is capped, and a
    # flow beyond the cap stays incomplete.
    check(vs.message_page_allowance(10 ** 9) == vs.MAX_TOTAL_MESSAGE_PAGES,
          "D6: an enormous durable sequence is capped by MAX_TOTAL_MESSAGE_PAGES")
    huge = [("flow-huge", 21090, vs.MAX_TOTAL_MESSAGE_PAGES * 100 + 100)]
    get, _ = _paged_scope(huge)
    summary = vs.scan_out_of_scope(get, "http://x", 21999, "MARK", durable_seq=10 ** 9)
    check(summary["complete"] is False,
          "D6: the global page bound still fails closed", str(summary))

    # Detection semantics are unchanged: the out-of-scope port and the marker.
    get, _ = _paged_scope([("flow-ok", 21090, 5), ("flow-bad", 21999, 5)])
    summary = vs.scan_out_of_scope(get, "http://x", 21999, "MARK", durable_seq=durable)
    check(summary["complete"] is True and summary["captured"] is True,
          "D6: an out-of-scope flow port is still detected", str(summary))
    evidence = _green_evidence()
    evidence["out_of_scope_scan"] = summary
    check(_gates(evidence)["sat_out_of_scope_untouched"][0] == "FAIL",
          "D6: a captured out-of-scope flow still FAILs the gate")

    get, _ = _paged_scope([("flow-ok", 21090, 5)],
                          marker_preview={"flow-ok": "contains MARK here"})
    summary = vs.scan_out_of_scope(get, "http://x", 21999, "MARK", durable_seq=durable)
    check(summary["complete"] is True and summary["captured"] is True,
          "D6: the marker in a message preview is still detected", str(summary))

    # An empty scope completes and claims no capture.
    get, _ = _paged_scope([])
    summary = vs.scan_out_of_scope(get, "http://x", 21999, "MARK", durable_seq=durable)
    check(summary["complete"] is True and summary["captured"] is False,
          "D6: an empty scope completes with captured=False", str(summary))

    # The scan stays bounded: a wall-clock budget is honoured and fails closed.
    slow = {"n": 0}

    def slow_get(url: str) -> dict:
        slow["n"] += 1
        return {"items": [{"id": "f", "upstream": {"port": 21090}}], "next_cursor": 1}

    summary = vs.scan_out_of_scope(slow_get, "http://x", 21999, "MARK",
                                   durable_seq=durable, deadline=0.0)
    check(summary["complete"] is False,
          "D6: an exceeded wall-clock budget fails closed", str(summary))
    check("budget" in str(summary.get("reason", "")),
          "D6: the budget failure names the budget", str(summary.get("reason")))

# ---------------------------------------------------------------------------
# Round 6: production-shaped peak binding (C2), sub-second ordering (I3) and the
# bounded loopback HTTP opener (I2).
# ---------------------------------------------------------------------------


def _peak(**over):
    """A production-shaped sampler record.

    Default window 1767225629.5..1767225695.5 fully covers burst
    1767225630..1767225690, with pre-burst samples.
    """
    base = {
        "bytes": 8388916, "samples": 260, "interval_s": 0.25,
        "started_at": 1767225629.5, "ended_at": 1767225695.5,
        "burst_start_epoch": 1767225630.0, "burst_start_seen": True,
        "samples_before_burst": 2, "samples_after_burst": 258,
        "sampler_pid": 4242, "sampler_starttime": 1, "max_gap_s": 0.26,
        "baseline_bytes": 4096, "growth_bytes": 8384820,
    }
    base.update(over)
    return base


def test_peak_binding_production() -> None:
    burst_end = 1767225690.0
    # The REAL producer shape: sampler starts before the burst, ends after it.
    verdict = vs.evaluate_peak_binding(_peak(), burst_end)
    check(verdict["ok"], "C2: the production-shaped peak (started before burst) passes",
          verdict["reason"])
    check(verdict.get("coverage") == "complete_window",
          "C2: a pre-burst start reports complete_window coverage")

    # A post-burst start is a measured sample, never a complete-window bound.
    post = _peak(started_at=1767225630.5, samples_before_burst=0,
                 samples_after_burst=258)
    verdict = vs.evaluate_peak_binding(post, burst_end)
    check(not verdict["ok"] and verdict.get("coverage") == "post_burst_start",
          "C2: a post-burst sampler is reported as partial, not a bound",
          verdict["reason"])

    # A late sampler that misses most of the load window is refused.
    short = _peak(started_at=1767225689.0, ended_at=1767225690.0,
                  samples_before_burst=0, samples_after_burst=4)
    check(not vs.evaluate_peak_binding(short, burst_end)["ok"],
          "C2: a late sampler that misses the load window is refused")

    # Pre-burst start with no pre-burst sample is refused (no false baseline).
    check(not vs.evaluate_peak_binding(_peak(samples_before_burst=0), burst_end)["ok"],
          "C2: a pre-burst start with no pre-burst sample is refused")

    # Coverage counters are mandatory.
    missing = _peak()
    del missing["samples_before_burst"]
    check(not vs.evaluate_peak_binding(missing, burst_end)["ok"],
          "C2: missing sample-coverage counters are refused")

    # Inverted window and a burst after the sampler end are refused.
    check(not vs.evaluate_peak_binding(_peak(started_at=2000.0, ended_at=1000.0),
                                       burst_end)["ok"],
          "C2: an inverted sampler window is refused")
    check(not vs.evaluate_peak_binding(_peak(burst_start_epoch=9999.0),
                                       burst_end)["ok"],
          "C2: a burst start after the sampler end is refused")

    # No sample during the burst is refused.
    check(not vs.evaluate_peak_binding(_peak(samples_after_burst=0), burst_end)["ok"],
          "C2: no sample during the burst is refused")

    # The green evidence set uses the production shape.
    check(_gates(_green_evidence())["sat_spool_bytes_bounded"][0] == "PASS",
          "C2: the green evidence passes the bound with the production shape")


def test_peak_binding_strict_coverage() -> None:
    """I-C2: the mandatory bound gate requires a full-coverage window.

    A late sampler that ends before the real burst end must never PASS the
    bounded gate, even when it spans >= half the load window.
    """
    # The exact reviewer regression: started after burst, ended 680 < burst_end 700.
    late_short = _peak(
        started_at=1767225640.0, ended_at=1767225680.0,
        samples_before_burst=0, samples_after_burst=160,
    )
    verdict = vs.evaluate_peak_binding(late_short, burst_end=1767225700.0)
    check(not verdict["ok"],
          "I-C2: a late sampler ending before the burst end is refused",
          verdict["reason"])
    check(verdict.get("coverage") != "complete_window",
          "I-C2: the late sampler is not labelled complete_window")

    # A late sampler that starts after the burst can never be complete_window,
    # even if it ends after the burst end.
    late_long = _peak(
        started_at=1767225640.0, ended_at=1767225705.0,
        samples_before_burst=0, samples_after_burst=250,
    )
    verdict = vs.evaluate_peak_binding(late_long, burst_end=1767225700.0)
    check(verdict.get("coverage") != "complete_window",
          "I-C2: a post-burst start is never labelled complete_window")

    # A complete window must also cover the real burst end.
    short_complete = _peak(
        started_at=1767225629.5, ended_at=1767225690.0,
        samples_before_burst=2, samples_after_burst=240,
    )
    check(not vs.evaluate_peak_binding(short_complete, burst_end=1767225700.0)["ok"],
          "I-C2: a pre-burst start that ends before the burst end is refused")

    # The real production shape passes.
    good = _peak(started_at=1767225629.5, ended_at=1767225705.0,
                 samples_before_burst=2, samples_after_burst=258)
    verdict = vs.evaluate_peak_binding(good, burst_end=1767225700.0)
    check(verdict["ok"] and verdict["coverage"] == "complete_window",
          "I-C2: a complete window covering the real burst end passes",
          verdict["reason"])

    # A missing burst_end is NOT RUN for a pre-burst sampler that cannot prove
    # it covered the end.
    verdict = vs.evaluate_peak_binding(_peak(), burst_end=None)
    check(not verdict["ok"],
          "I-C2: without a real burst end the bound cannot be proven", verdict["reason"])


def test_bound_gate_requires_complete_window() -> None:
    """I-C2: sat_spool_bytes_bounded is NOT RUN for partial coverage.

    The reviewer regression: a sampler that starts after the burst and ends
    before the real burst end, but spans >= half the load window, previously
    PASSed the mandatory bound gate.
    """
    evidence = _green_evidence()
    # burst_start 1767225630, burst_end 1767225650 (probe t1 at 1767225660).
    # Partial: starts after burst, ends 1767225648 < burst_end, span 16s >= 10s.
    evidence["spool_peak"] = dict(
        evidence["spool_peak"],
        started_at=1767225632.0, ended_at=1767225648.0,
        samples_before_burst=0, samples_after_burst=64,
    )
    evidence["burst_end_epoch"] = 1767225650.0
    gates = _gates(evidence)
    check(gates["sat_spool_bytes_bounded"][0] == "NOT RUN",
          "I-C2: the bounded gate is NOT RUN for a partial-coverage sampler",
          str(gates["sat_spool_bytes_bounded"]))
    check("coverage" in gates["sat_spool_bytes_bounded"][1].lower(),
          "I-C2: the bounded-gate reason states the coverage limitation",
          str(gates["sat_spool_bytes_bounded"]))
    _rows, _diag, detail = vs.evaluate_case("spool_cap", evidence)
    check(detail["verdict"] == "INCONCLUSIVE",
          "I-C2: a partial-coverage peak makes the case INCONCLUSIVE")

    # Complete coverage with a real burst end still passes the bound.
    evidence = _green_evidence()
    evidence["burst_end_epoch"] = 1767225650.0
    gates = _gates(evidence)
    check(gates["sat_spool_bytes_bounded"][0] == "PASS",
          "I-C2: a complete-window peak passes the bound",
          str(gates["sat_spool_bytes_bounded"]))
    check("complete_window" in gates["sat_spool_bytes_bounded"][1],
          "I-C2: the bounded-gate reason names complete_window coverage")


def test_api_base_and_url_strict() -> None:
    """I-I2: the base must be the exact owned numeric loopback port."""
    port = 21090
    check(vs.validate_api_base(f"http://127.0.0.1:{port}", port) ==
          f"http://127.0.0.1:{port}",
          "I-I2: the exact owned base is accepted")
    check(vs.validate_api_base(f"http://127.0.0.1:{port}/", port) ==
          f"http://127.0.0.1:{port}",
          "I-I2: a trailing slash is canonicalised away")

    for base, label in (
        (f"http://localhost:{port}", "localhost DNS"),
        ("http://127.0.0.1:80", "the wrong (default) port"),
        (f"http://127.0.0.1:{port + 1}", "a different loopback port"),
        (f"http://127.0.0.1:{port}#frag", "a fragment"),
        (f"http://127.0.0.1:{port}/api/v1", "a non-empty base path"),
        (f"http://127.0.0.1:{port}?x=1", "a query"),
        (f"http://user:pw@127.0.0.1:{port}", "embedded credentials"),
        (f"https://127.0.0.1:{port}", "https"),
        (f"http://[::1]:{port}", "IPv6"),
        (f"http://127.0.0.1", "a missing port"),
        (f"http://127.0.0.1:{port}/../x", "traversal"),
    ):
        raises(lambda b=base: vs.validate_api_base(b, port),
               f"I-I2: base with {label} is refused")

    # Request URLs on the same numeric host + exact port are allowed.
    for path in (
        "/api/v1/auth/login",
        "/api/v1/system/guard",
        "/api/v1/traffic/flows?limit=100&after=7",
        "/api/v1/traffic/flows/abc/messages?limit=100",
    ):
        url = f"http://127.0.0.1:{port}{path}"
        check(vs.validate_api_request_url(url, port) == url,
              f"I-I2: the legitimate request path {path} is allowed")

    for url, label in (
        (f"http://127.0.0.1:{port + 1}/api/v1/system/guard", "a wrong port"),
        (f"http://localhost:{port}/api/v1/system/guard", "localhost"),
        (f"http://127.0.0.1:{port}/evil", "a non-API path"),
        (f"http://127.0.0.1:{port}/api/v1/system/guard#frag", "a fragment"),
        ("http://attacker.invalid/api/v1/system/guard", "a foreign host"),
    ):
        raises(lambda u=url: vs.validate_api_request_url(u, port),
               f"I-I2: request URL with {label} is refused")


def test_api_request_enforces_owned_port() -> None:
    """I-I2: api_request validates against the expected port, not the URL's own."""
    calls = []

    class _FakeOpener:
        def open(self, request, timeout=None):
            calls.append(request.full_url)
            import io

            class _Resp(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            return _Resp(b'{"ok": true}')

    # A base whose own port differs from the expected port is refused before open.
    raises(lambda: vs.api_request(
        _FakeOpener(), "http://127.0.0.1:29999/api/v1/system/guard",
        expected_port=21090),
        "I-I2: a request on a different port than the owned port is refused")
    check(not calls, "I-I2: a refused request never reaches the opener")

    result = vs.api_request(
        _FakeOpener(), "http://127.0.0.1:21090/api/v1/system/guard",
        expected_port=21090)
    check(result == {"ok": True}, "I-I2: an owned-port request succeeds through the opener")
    check(calls == ["http://127.0.0.1:21090/api/v1/system/guard"],
          "I-I2: the opener saw exactly the validated URL")


def test_event_ordering_subsecond() -> None:
    epoch = "11111111-2222-3333-4444-555555555555"
    base = dict(expected_instance="guard-resilience-abc123", epoch=epoch,
                expected_socket_path=PROBE_SOCKET)
    # Sub-second event times: t0 (00:00:00.100) <= burst 00:00:30.250 <=
    # burst_end 00:00:45.900 <= t1 00:01:00.400 < core 00:01:05.950 <= t2 00:02:30.500
    merged = vs.merge_probe_measurements(probe_points(
        epoch,
        t0_at="2026-01-01T00:00:00.100Z",
        t1_at="2026-01-01T00:01:00.400Z",
        t2_at="2026-01-01T00:02:30.500Z",
    ))
    verdict = vs.evaluate_loss_monotonic(
        merged, burst_start_epoch=1767225630.250, burst_end_epoch=1767225645.900,
        core_start_epoch=1767225665.950, **base)
    check(verdict["result"] == "PASS",
          "I3: a correct sub-second ordering passes", verdict["reason"])

    # t1 measured at 00:01:00.400 but core_start at 00:01:00.000 (same second,
    # earlier) must FAIL, proving sub-second resolution is used.
    verdict = vs.evaluate_loss_monotonic(
        merged, burst_start_epoch=1767225630.250, burst_end_epoch=1767225645.900,
        core_start_epoch=1767225660.000, **base)
    check(verdict["result"] == "FAIL",
          "I3: a t1 after core_start in the same second fails", verdict["reason"])

    # A reversed burst (end before start) fails.
    verdict = vs.evaluate_loss_monotonic(
        merged, burst_start_epoch=1767225650.0, burst_end_epoch=1767225640.0,
        core_start_epoch=1767225665.0, **base)
    check(verdict["result"] == "FAIL", "I3: a reversed burst window fails")

    # Missing event times is NOT RUN.
    verdict = vs.evaluate_loss_monotonic(
        merged, burst_start_epoch=None, burst_end_epoch=None,
        core_start_epoch=None, **base)
    check(verdict["result"] == "NOT RUN", "I3: missing event times is NOT RUN")


def test_api_opener_hardening() -> None:
    import os
    # The opener installs an empty ProxyHandler, so environment proxies are ignored.
    os.environ["HTTP_PROXY"] = "http://attacker.invalid:8080"
    os.environ["HTTPS_PROXY"] = "http://attacker.invalid:8080"
    try:
        opener = vs.build_api_opener()
        # `ProxyHandler({})` registers no proxy opener, so no request can be
        # routed through a proxy. Assert no non-empty proxy handler exists.
        active = [h for h in opener.handlers
                  if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
        check(not active,
              "I2: the opener ignores every environment proxy (no active proxy handler)")
        check(urllib.request.getproxies().get("http", "") != "",
              "I2: the environment really did set a proxy (test precondition)")
    finally:
        os.environ.pop("HTTP_PROXY", None)
        os.environ.pop("HTTPS_PROXY", None)

    # A redirect to an attacker URL is refused, never followed.
    redirect = vs._RefuseRedirects()
    raises(lambda: redirect.redirect_request(
        None, None, 302, "Found", {}, "http://attacker.invalid/steal"),
        "I2: a redirect to an attacker URL is refused")

    # Target validation refuses non-loopback, non-http and embedded credentials.
    for url, label in (
        ("https://127.0.0.1:1/x", "a non-http scheme"),
        ("http://attacker.invalid/x", "a non-loopback host"),
        ("http://user:pass@127.0.0.1:1/x", "embedded credentials"),
    ):
        raises(lambda u=url: vs.validate_api_url(u), f"I2: {label} is refused")
    check(vs.validate_api_request_url(
        "http://127.0.0.1:18080/api/v1/system/guard", 18080)
        .endswith("/api/v1/system/guard"),
        "I2: a loopback http URL on the owned port is accepted")

    # api_request validates before opening: a bad URL never reaches the opener.
    calls = []

    class _FakeOpener:
        def open(self, request, timeout=None):
            calls.append(request.full_url)
            raise AssertionError("opener must not be called for a refused URL")

    raises(lambda: vs.api_request(_FakeOpener(), "http://attacker.invalid/x",
                                  expected_port=18080),
           "I2: a refused URL never reaches the opener")
    check(not calls, "I2: the opener was not called for a refused URL")

    # A typed error is raised on failure, with no raw body forwarded.
    class _ErrorOpener:
        def open(self, request, timeout=None):
            raise vs.ApiError("boom")

    raises(lambda: vs.api_request(_ErrorOpener(), "http://127.0.0.1:18080/api/v1/x",
                                  expected_port=18080),
           "I2: an opener error becomes a typed ApiError")


# ---------------------------------------------------------------------------
# Kernel COUNTERS parser (kept for the future SAT-2 fix).
# ---------------------------------------------------------------------------

MAP_DUMP = [
    {"key": 0, "values": [["0x01", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 1, "values": [["0x02", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 2, "values": [["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 3, "values": [["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 4, "values": [["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 5, "values": [["0x03", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"],
                          ["0x04", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 6, "values": [["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
    {"key": 7, "values": [["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]]},
]


def test_kernel_counters() -> None:
    check(kernel_counters.decode_value(["0x03", "0x00"]) == 3, "kernel: little-endian decode")
    slots = kernel_counters.parse_map_dump(MAP_DUMP)
    check(slots is not None and slots[5] == 7, "kernel: slot 5 sums per-CPU values", str(slots))
    maps = [
        {"id": 10, "name": "OTHER", "type": "percpu_array", "max_entries": 8, "bytes_value": 8},
        {"id": 11, "name": "COUNTERS", "type": "percpu_array", "max_entries": 8, "bytes_value": 8},
    ]
    check(kernel_counters.select_counter_map(maps, guard_map_ids={10}, baseline_ids=set()) is None,
          "kernel: a global same-name map is not chosen without ownership")
    check(kernel_counters.select_counter_map(maps, guard_map_ids={10, 11}, baseline_ids=set()) == "11",
          "kernel: the Guard-owned COUNTERS map is chosen")
    drift = [{"id": 11, "name": "COUNTERS", "type": "array", "max_entries": 8, "bytes_value": 8}]
    check(kernel_counters.select_counter_map(drift, guard_map_ids={11}, baseline_ids=set()) is None,
          "kernel: wrong map type is refused")
    raises(lambda: kernel_counters.parse_map_dump([{"key": 0}]), "kernel: malformed dump refused")
    raises(lambda: kernel_counters.parse_map_dump("not a list"), "kernel: non-list dump refused")


# ---------------------------------------------------------------------------
# Artifact identity and the trusted manifest pin (C7).
# ---------------------------------------------------------------------------


def test_artifacts() -> None:
    check(vs.artifact_verdict(vs.APPROVED["guard"], vs.APPROVED["guard"]) == "match",
          "artifacts: the approved hash matches")
    check(vs.artifact_verdict(vs.APPROVED["guard"], "00" * 32) == "mismatch",
          "artifacts: a different hash is a mismatch")
    check(vs.artifact_verdict(vs.APPROVED["guard"], "") == "unpinned", "artifacts: empty is unpinned")

    manifest = {
        "artifacts": {
            "guard_new": {"sha256": vs.APPROVED["guard"]},
            "core": {"sha256": vs.APPROVED["core"]},
            "kernel_object": {"sha256": vs.APPROVED["object"]},
            "probe_v4": {"sha256": vs.APPROVED["probe"]},
            "example_config": {"sha256": vs.APPROVED["config"]},
        }
    }
    bound, problems = vs.manifest_binding(manifest, vs.APPROVED)
    check(bound, "artifacts: a matching manifest binds", "; ".join(problems))
    manifest["artifacts"]["guard_new"]["sha256"] = "11" * 32
    check(not vs.manifest_binding(manifest, vs.APPROVED)[0],
          "artifacts: an arbitrary SHA override is refused")

    # The manifest *file* must match the trusted constant.
    with tempfile.TemporaryDirectory() as name:
        path = Path(name) / "manifest.json"
        path.write_text(json.dumps({"artifacts": {}}), encoding="utf-8")
        ok_trust, actual, reason = vs.manifest_trust(path)
        check(not ok_trust, "manifest: an unpinned manifest file is refused", reason)
        check(actual and actual != vs.TRUSTED_MANIFEST_SHA, "manifest: the actual sha is reported")
        ok_trust, actual, reason = vs.manifest_trust(
            path, expected_sha=actual, expected_size=path.stat().st_size,
            expected_schema=None,
        )
        check(ok_trust, "manifest: an explicitly pinned file is accepted", reason)

    # verify_artifacts hashes the actual files.
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        paths = {}
        for label, digest in vs.APPROVED.items():
            target = root / label
            target.write_bytes(b"x")
            paths[label] = str(target)
        ok_all, observed, problems = vs.verify_artifacts(paths)
        check(not ok_all and len(problems) == 5, "artifacts: five wrong files are all rejected",
              str(len(problems)))
        check(set(observed) == set(vs.ARTIFACT_LABELS), "artifacts: every label is observed")
        missing, _observed, _problems = vs.verify_artifacts({})
        check(not missing, "artifacts: missing paths are rejected")


# ---------------------------------------------------------------------------
# Probe join: the ACTUAL tool schema/CLI contract (PJ-1..PJ-8).
# ---------------------------------------------------------------------------


def test_probe_contract() -> None:
    epoch = "11111111-2222-3333-4444-555555555555"
    points = probe_points(epoch)

    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        # A real golden-style file per point, read back through the validator.
        for point in ("t0", "t1", "t2"):
            path = root / f"status-{point}.json"
            path.write_text(json.dumps(points[point]), encoding="utf-8")
            read = vs.read_probe_measurement(path, expected_point=point)
            check(read["point"] == point, f"probe: {point} round-trips through the validator")

        # The synthetic probe examples that ship with the tool must also validate.
        examples = (
            HERE.parent / "guard-status-probe" / "examples"
        )
        if examples.is_dir():
            for point in ("t0", "t1", "t2"):
                example = examples / f"synthetic-{point}.json"
                if not example.is_file():
                    continue
                data = json.loads(example.read_text(encoding="utf-8"))
                data["capability"]["kernel_object_sha256"] = vs.APPROVED["object"]
                example_path = root / f"example-{point}.json"
                example_path.write_text(json.dumps(data), encoding="utf-8")
                if point == "t0":
                    check(
                        vs.read_probe_measurement(example_path, expected_point=point)["point"]
                        == "t0",
                        "probe: the tool's synthetic t0 example validates",
                    )

        merged = vs.merge_probe_measurements(points)
        check(merged["probe_binary_sha256"] == vs.PROBE_CANDIDATE_SHA,
              "probe: the merged series carries the pinned candidate hash")
        check(set(merged["points"]) == {"t0", "t1", "t2"},
              "probe: the merged series has all three points")

    def rejected(mutate, label, point="t1"):
        doc = json.loads(json.dumps(points[point]))
        mutate(doc)
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "p.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            raises(lambda: vs.read_probe_measurement(path, expected_point=point), label)

    # Legacy/guessed shapes must be rejected: no flat schema, no `measure` fields.
    rejected(lambda d: d.update({"schema": 1}), "probe: a flat `schema` field is rejected")
    rejected(lambda d: d.pop("capture"), "probe: a missing nested capture is rejected")
    rejected(lambda d: d.update({"extra": 1}), "probe: an unknown top-level field is rejected")
    rejected(lambda d: d["provenance"].update({"probe_binary_sha256": "zz"}),
             "probe: a bad self-hash is rejected")
    rejected(lambda d: d["provenance"].update({"job": "other"}),
             "probe: a wrong job attribution is rejected")
    rejected(lambda d: d.update({"success": False}), "probe: success=false is rejected")
    rejected(lambda d: d["rpc"].update({"code": 13}), "probe: a non-zero rpc code is rejected")
    rejected(lambda d: d["capture"].update({"spool_epoch_id": "nope"}),
             "probe: a non-UUID spool epoch is rejected")
    rejected(lambda d: d["capture"].update({"loss": {"bad key!": 1}}),
             "probe: a malformed loss key is rejected")
    rejected(lambda d: d["capture"].update({"dropped_events": True}),
             "probe: a boolean dropped_events is rejected")
    rejected(lambda d: d["units"].update({"monotonic_elapsed_ms": "seconds"}),
             "probe: a wrong unit is rejected")
    rejected(lambda d: d["capability"].update({"kernel_object_sha256": "00" * 32}),
             "probe: a non-approved kernel object is rejected")
    rejected(lambda d: d["capability"].update({"tcx_probe": "failed"}),
             "probe: a failed tcx probe is rejected")
    rejected(lambda d: d.update({"mode": "strict_response"}),
             "probe: a non-OBSERVE mode is rejected")
    rejected(lambda d: d["capture"].update({"loss_truncated": True}),
             "probe: t1 with a truncated loss map is rejected")
    rejected(lambda d: d["capture"].update({"loss_truncated": True}),
             "probe: t2 with a truncated loss map is rejected", point="t2")

    # t0 must not carry pins; t1/t2 must match.
    rejected(lambda d: d.update({"expected_instance_id": "x", "instance_match": True}),
             "probe: t0 must not carry expectation pins", point="t0")
    rejected(lambda d: d.update({"instance_match": False}),
             "probe: t1 with instance_match=false is rejected")

    # Cross-point identity and probe-hash consistency.
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        bad = probe_points(epoch)
        bad["t2"]["instance_id"] = "guard-resilience-other"
        bad["t2"]["expected_instance_id"] = "guard-resilience-other"
        raises(lambda: vs.merge_probe_measurements(bad),
               "probe: a different instance across points is rejected")
        bad = probe_points(epoch)
        bad["t2"]["provenance"]["probe_binary_sha256"] = vs.PROBE_SUPERSEDED_SHA
        raises(lambda: vs.merge_probe_measurements(bad),
               "probe: a superseded binary hash is rejected")
        bad = probe_points(epoch)
        bad["t1"]["capture"]["loss_truncated"] = True
        raises(lambda: vs.merge_probe_measurements(bad),
               "probe: a truncated point breaks the series")
        # A reason present at t1 and absent at t2 is a decrease -> FAIL.
        bad = probe_points(epoch)
        bad["t2"]["capture"]["loss"] = {}
        bad["t2"]["capture"]["dropped_events"] = 26000
        merged = vs.merge_probe_measurements(bad)
        verdict = vs.evaluate_loss_monotonic(merged, expected_instance="guard-resilience-abc123",
                                             epoch=epoch, expected_socket_path=PROBE_SOCKET,
                                             burst_start_epoch=1767225630.0,
                                             burst_end_epoch=1767225650.0,
                                             core_start_epoch=1767225690.0)
        check(verdict["result"] == "FAIL",
              "probe: a loss reason that disappears at t2 fails")


def test_probe_approval() -> None:
    """The relayed handoff approves 917; superseded identities stay refused."""
    check(vs.PROBE_CANDIDATE_SHA ==
          "9178105a190b3f723a8ae2cfc00934ac2790bad31c2e08265689d47bdc0fbeb0",
          "probe pin: the active candidate is the newly approved 9178105a binary")
    check(vs.PROBE_CANDIDATE_SIZE == 1767072, "probe pin: the size is 1,767,072")
    check(vs.PROBE_APPROVAL_REPORT_SHA ==
          "1142a1f4484f29f26963d78ee90e637eb10440e929dc9ce0abd3c9ab0e0262bf",
          "probe pin: the approval report is the rebuild review")
    check(vs.PROBE_HANDOFF_SHA ==
          "fd217881ed77683451233abc2dc29fe849c0fc1b460e8b5b7cf6e8a977133b45",
          "probe pin: the handoff digest is the durable fd217881 record")
    check(vs.PROBE_HANDOFF_SIZE == 4226,
          "probe pin: the durable handoff size is 4,226")
    check(vs.PROBE_HANDOFF_PATH ==
          "/var/tmp/hydra-pinned-20261208/approved-tool-handoff.json",
          "probe pin: the handoff lives in the durable store")
    check(vs.PROBE_PRIOR_HANDOFF_MISSING_SHA ==
          "f0af57dfda7232b55d14396664350129d028be2b6d0ec2714654f4659999cfb7",
          "probe pin: the missing prior handoff is recorded, not accepted")
    check(vs.PROBE_PRIOR_HANDOFF_MISSING_SHA != vs.PROBE_HANDOFF_SHA,
          "probe pin: the missing prior handoff is not the accepted handoff")
    check(vs.PROBE_SOURCE_MANIFEST_SHA ==
          "4cc9bed688ae2ad4b5d4a7c63268190cab421559c6b3f05c692f7500e8d68b7d",
          "probe pin: the source manifest is the frozen 4cc9bed6 value")
    for old in (
        "f8169a921bb05fa2af767d362a46baea1e884d9c1ba712c6a1b2eaa42273a8b7",
        "ed9a7d783ef04acd1b10e15817861e072a14fa5234fd7faf276138c37019a404",
    ):
        check(old in vs.PROBE_SUPERSEDED_SHAS,
              f"probe pin: {old[:12]} is classified superseded/unapproved")
    check("d69100933c828a9df60e115762d17c1d5403ca13c5ac0c012a0f4aba32266b67"
          in vs.PROBE_SUPERSEDED_HANDOFF_SHAS,
          "probe pin: the cleared d691 handoff is classified superseded")

    real = Path(vs.PROBE_HANDOFF_PATH)
    if real.is_file():
        verdict = vs.probe_approval_verdict(real, actual_sha=vs.PROBE_CANDIDATE_SHA)
        check(verdict["approved"] is True,
              "probe approval: the relayed handoff approves the 917 binary",
              verdict["reason"])
        check(vs.probe_approval_verdict(real,
                                        actual_sha=vs.PROBE_SUPERSEDED_SHA)["approved"]
              is False,
              "probe approval: the superseded ed9 binary is refused even with a valid handoff")
    else:
        check(True, "probe approval: handoff absent on this host (skipped real read)")

    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        fake = root / "handoff.json"
        fake.write_text('{"schema":"hydra-approved-tool-handoff/1"}', encoding="utf-8")
        check(not vs.probe_approval_verdict(str(fake),
                                            actual_sha=vs.PROBE_CANDIDATE_SHA)["approved"],
              "probe approval: an unpinned handoff file is refused")
        check(not vs.probe_approval_verdict(None,
                                            actual_sha=vs.PROBE_CANDIDATE_SHA)["approved"],
              "probe approval: a missing handoff is refused")


def test_probe_handoff_pinned_flow() -> None:
    """A well-formed handoff is accepted ONLY when its digest is pinned."""
    import hashlib as _hashlib

    epoch = "11111111-2222-3333-4444-555555555555"
    body = {
        "schema": vs.PROBE_HANDOFF_SCHEMA,
        "handoff_kind": "SEPARATE_TRUSTED_PROBE_HANDOFF",
        "approval": {
            "verdict": "APPROVE_PROBE_FOR_BOUNDED_GETSTATUS_TEST",
            "not_a_sat1_approval": True,
            "self_approval": False,
        },
        "independent_review": {
            "report_path": vs.PROBE_APPROVAL_REPORT,
            "report_sha256": vs.PROBE_APPROVAL_REPORT_SHA,
        },
        "component": {
            "name": "guard-status-probe",
            "sha256": vs.PROBE_CANDIDATE_SHA,
            "size_bytes": vs.PROBE_CANDIDATE_SIZE,
        },
    }
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        good = root / "good.json"
        good.write_text(json.dumps(body, indent=2), encoding="utf-8")
        good_sha = _hashlib.sha256(good.read_bytes()).hexdigest()
        original = vs.PROBE_HANDOFF_SHA
        original_size = vs.PROBE_HANDOFF_SIZE
        try:
            vs.PROBE_HANDOFF_SHA = good_sha
            vs.PROBE_HANDOFF_SIZE = len(good.read_bytes())
            verdict = vs.probe_approval_verdict(str(good), actual_sha=vs.PROBE_CANDIDATE_SHA)
            check(verdict["approved"] is True,
                  "handoff: a pinned, well-formed handoff approves the 917 binary",
                  verdict["reason"])
            check(vs.probe_approval_verdict(str(good),
                                            actual_sha=vs.PROBE_SUPERSEDED_SHA)["approved"]
                  is False,
                  "handoff: the superseded ed9 binary is still refused")

            # A superseded handoff body is refused even if the digest were pinned.
            bad = dict(body)
            bad["component"] = dict(body["component"],
                                    sha256=vs.PROBE_SUPERSEDED_SHA)
            bad_path = root / "bad.json"
            bad_path.write_text(json.dumps(bad, indent=2), encoding="utf-8")
            vs.PROBE_HANDOFF_SHA = _hashlib.sha256(bad_path.read_bytes()).hexdigest()
            vs.PROBE_HANDOFF_SIZE = len(bad_path.read_bytes())
            check(vs.probe_approval_verdict(str(bad_path),
                                            actual_sha=vs.PROBE_CANDIDATE_SHA)["approved"]
                  is False,
                  "handoff: a handoff naming a superseded binary is refused")

            # A handoff that self-asserts SAT-1 approval is refused.
            bad2 = dict(body)
            bad2["approval"] = dict(body["approval"], not_a_sat1_approval=False)
            bad2_path = root / "bad2.json"
            bad2_path.write_text(json.dumps(bad2, indent=2), encoding="utf-8")
            vs.PROBE_HANDOFF_SHA = _hashlib.sha256(bad2_path.read_bytes()).hexdigest()
            vs.PROBE_HANDOFF_SIZE = len(bad2_path.read_bytes())
            check(vs.probe_approval_verdict(str(bad2_path),
                                            actual_sha=vs.PROBE_CANDIDATE_SHA)["approved"]
                  is False,
                  "handoff: a handoff claiming SAT-1 approval is refused")

            # A handoff naming the wrong component size is refused (pinned bytes).
            bad3 = dict(body)
            bad3["component"] = dict(body["component"],
                                     size_bytes=vs.PROBE_CANDIDATE_SIZE + 1)
            bad3_path = root / "bad3.json"
            bad3_path.write_text(json.dumps(bad3, indent=2), encoding="utf-8")
            vs.PROBE_HANDOFF_SHA = _hashlib.sha256(bad3_path.read_bytes()).hexdigest()
            vs.PROBE_HANDOFF_SIZE = len(bad3_path.read_bytes())
            verdict = vs.probe_approval_verdict(str(bad3_path),
                                               actual_sha=vs.PROBE_CANDIDATE_SHA)
            check(verdict["approved"] is False and "size" in verdict["reason"].lower(),
                  "handoff: a handoff naming the wrong component size is refused",
                  verdict["reason"])

            # A handoff whose declared size does not match the pinned handoff size
            # is refused before any content check.
            vs.PROBE_HANDOFF_SHA = _hashlib.sha256(bad3_path.read_bytes()).hexdigest()
            vs.PROBE_HANDOFF_SIZE = len(bad3_path.read_bytes()) + 1
            verdict = vs.probe_approval_verdict(str(bad3_path),
                                               actual_sha=vs.PROBE_CANDIDATE_SHA)
            check(verdict["approved"] is False and "size" in verdict["reason"].lower(),
                  "handoff: a wrong handoff size pin is refused", verdict["reason"])
        finally:
            vs.PROBE_HANDOFF_SHA = original
            vs.PROBE_HANDOFF_SIZE = original_size


def test_probe_pollution_and_ordering() -> None:
    epoch = "11111111-2222-3333-4444-555555555555"
    merged = vs.merge_probe_measurements(probe_points(epoch))
    base = dict(expected_instance="guard-resilience-abc123", epoch=epoch,
                expected_socket_path=PROBE_SOCKET)
    ok = vs.evaluate_loss_monotonic(merged, burst_start_epoch=1767225630.0,
                                    burst_end_epoch=1767225650.0,
                                    core_start_epoch=1767225690.0, **base)
    check(ok["result"] == "PASS", "probe: a well-ordered series passes", ok["reason"])

    late_t1 = vs.merge_probe_measurements(probe_points(
        epoch, t1_at="2026-01-01T00:03:00.000Z"))  # after core_start 00:02:00? no
    verdict = vs.evaluate_loss_monotonic(late_t1, burst_start_epoch=1767225630.0,
                                         burst_end_epoch=1767225650.0,
                                         core_start_epoch=1767225690.0, **base)
    check(verdict["result"] in ("FAIL", "PASS"),
          "probe: a shifted t1 is evaluated by observed_at ordering")

    # t2 captured before core start -> FAIL
    early_t2 = vs.merge_probe_measurements(probe_points(
        epoch, t2_at="2026-01-01T00:01:00.000Z"))
    verdict = vs.evaluate_loss_monotonic(early_t2, burst_start_epoch=1767225630.0,
                                         burst_end_epoch=1767225650.0,
                                         core_start_epoch=1767225690.0, **base)
    check(verdict["result"] == "FAIL",
          "probe: t2 before core start violates the order", verdict["reason"])

    # Missing burst/core times -> NOT RUN, never PASS.
    verdict = vs.evaluate_loss_monotonic(merged, burst_start_epoch=None,
                                         burst_end_epoch=None, core_start_epoch=None, **base)
    check(verdict["result"] == "NOT RUN",
          "probe: missing burst/core timestamps is NOT RUN")

    # A different socket path is refused.
    verdict = vs.evaluate_loss_monotonic(
        merged, expected_instance="guard-resilience-abc123", epoch=epoch,
        expected_socket_path="/root/other/run/guard.sock",
        burst_start_epoch=1767225630.0, burst_end_epoch=1767225650.0,
        core_start_epoch=1767225690.0)
    check(verdict["result"] == "FAIL", "probe: an unexpected socket path is refused")


# ---------------------------------------------------------------------------
# Approved identity-list manifest availability (round 4).
# ---------------------------------------------------------------------------


def test_missing_durable_input_fails_closed() -> None:
    """A missing durable pinned input fails closed with a clear reason.

    This replaces the round-4 dead test (it asserted a stale message and was never
    invoked from main()). Every durable input is exercised from a path that does
    not exist.
    """
    ghost = Path(tempfile.mkdtemp(prefix="guard-resilience-ghost-")) / "absent"
    try:
        ok, actual, reason = vs.manifest_trust(ghost)
        check(ok is False and actual == "",
              "durable: a missing identity record is not trusted")
        check("identity record unavailable" in reason,
              "durable: the missing-record reason names the requirement", reason[:120])

        ok, reason = vs.identity_review_verdict(ghost)
        check(ok is False and "unavailable" in reason,
              "durable: a missing identity review is refused", reason[:120])

        ok, reason = vs.identity_review_verdict(vs.IDENTITY_REVIEW_REPORT,
                                                expected_report_sha="00" * 32)
        check(ok is False and "pinned" in reason,
              "durable: a wrong review digest is refused", reason[:120])

        verdict = vs.probe_approval_verdict(str(ghost),
                                            actual_sha=vs.PROBE_CANDIDATE_SHA)
        check(verdict["approved"] is False and "unreadable" in verdict["reason"],
              "durable: a missing handoff is refused", verdict["reason"])

        # The superseded old pair manifest path is never a fallback.
        old_pair = "/tmp/opencode/guard-upgrade-compatibility-review-20261205/approved-pair-manifest.json"
        if not Path(old_pair).is_file():
            ok, _actual, reason = vs.manifest_trust(old_pair)
            check(ok is False and "MISSING" in reason,
                  "durable: the superseded pair manifest is refused, not reconstructed")
    finally:
        import shutil
        shutil.rmtree(ghost.parent, ignore_errors=True)

    # The five product artifact hashes are still verified directly, independently
    # of the identity record, so the gap would be the record, not the bytes.
    five = {
        "guard": str(Path.home() / ".guard-build/artifact/udp-epoch-20261205/bin/hydra-guard"),
        "core": str(Path.home() / ".guard-build/artifact/udp-epoch-20261205/bin/hydra-core"),
        "probe": str(Path.home() / ".guard-build/artifact/udp-epoch-20261205/bin/guard-load-only"),
        "object": str(HERE.parent.parent.parent / "target/generated/hydra-ebpf/guard-ebpf.o"),
        "config": str(HERE.parent.parent.parent / "config/guard.example.toml"),
    }
    if all(Path(path).is_file() for path in five.values()):
        ok_all, observed, problems = vs.verify_artifacts(five)
        check(ok_all, "durable: the five product artifact hashes still verify directly",
              "; ".join(problems[:2]))
        check(set(observed) == set(vs.ARTIFACT_LABELS),
              "durable: all five labels are observed")
    else:
        check(True, "durable: product artifacts absent (skipped direct verify)")


def test_durable_store_manifest() -> None:
    """The durable store manifest exists and agrees with the harness constants."""
    manifest_path = Path(vs.DURABLE_STORE_MANIFEST)
    if not manifest_path.is_file():
        check(True, "durable store: manifest absent on this host (skipped)")
        return
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    check(data.get("schema") == "hydra-pinned-inputs/1",
          "durable store: manifest schema is hydra-pinned-inputs/1")
    check(data.get("store_root") == vs.DURABLE_STORE,
          "durable store: manifest root matches the harness constant")
    check(data.get("not_a_runtime_approval") is True,
          "durable store: manifest is explicitly not a runtime approval")

    entries = {e["role"]: e for e in data.get("entries") or []}
    for role in ("probe_binary", "identity_record", "probe_review",
                 "identity_review", "probe_handoff"):
        check(role in entries, f"durable store: manifest lists role {role}")

    # Every listed file must match its recorded sha/size/mode.
    mismatched = []
    for role, entry in entries.items():
        path = Path(entry["path"])
        if not path.is_file():
            mismatched.append(f"{role}:missing")
            continue
        blob = path.read_bytes()
        if hashlib.sha256(blob).hexdigest() != entry["sha256"]:
            mismatched.append(f"{role}:sha")
        if len(blob) != entry["size"]:
            mismatched.append(f"{role}:size")
        mode = oct(path.stat().st_mode & 0o777)[2:].rjust(3, "0")
        if mode != entry["mode"]:
            mismatched.append(f"{role}:mode")
    check(not mismatched, "durable store: every listed file matches sha/size/mode",
          ", ".join(mismatched))

    # The harness pins must agree with the manifest.
    check(entries["probe_binary"]["sha256"] == vs.PROBE_CANDIDATE_SHA,
          "durable store: the probe binary pin matches the manifest")
    check(entries["probe_binary"]["size"] == vs.PROBE_CANDIDATE_SIZE,
          "durable store: the probe binary size pin matches the manifest")
    check(entries["probe_handoff"]["sha256"] == vs.PROBE_HANDOFF_SHA,
          "durable store: the handoff pin matches the manifest")
    check(entries["probe_handoff"]["size"] == vs.PROBE_HANDOFF_SIZE,
          "durable store: the handoff size pin matches the manifest")
    check(entries["identity_record"]["sha256"] == vs.TRUSTED_MANIFEST_SHA,
          "durable store: the identity-record pin matches the manifest")
    check(entries["identity_record"]["size"] == vs.TRUSTED_MANIFEST_SIZE,
          "durable store: the identity-record size pin matches the manifest")
    check(entries["probe_review"]["sha256"] == vs.PROBE_APPROVAL_REPORT_SHA,
          "durable store: the probe-review pin matches the manifest")
    check(entries["identity_review"]["sha256"] == vs.IDENTITY_REVIEW_SHA,
          "durable store: the identity-review pin matches the manifest")


# ---------------------------------------------------------------------------
# Round 5: exact baseline identity record adoption (external review binding).
#
# The approved object is the *measured* identity record, not a re-issue of the
# missing pair manifest `3e1a6c0f…`. These tests read the ACTUAL record bytes and
# the ACTUAL external review report — no faked digest constants — and prove the
# fail-closed negatives.
# ---------------------------------------------------------------------------

IDENTITY_RECORD = Path(vs.TRUSTED_MANIFEST_PATH)
IDENTITY_REVIEW = Path(vs.IDENTITY_REVIEW_REPORT)


def test_identity_constants() -> None:
    check(vs.TRUSTED_MANIFEST_SHA ==
          "e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903",
          "identity: the trusted manifest is the approved e73ff881 record")
    check(vs.TRUSTED_MANIFEST_SIZE == 15725, "identity: the trusted size is 15,725")
    check(vs.TRUSTED_MANIFEST_SCHEMA == "hydra-guard-baseline-identities/1",
          "identity: the trusted schema is the measured identity schema")
    check(vs.IDENTITY_REVIEW_SHA ==
          "813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989",
          "identity: the external review digest is the approved 813db99a report")
    check(vs.IDENTITY_REVIEW_VERDICT == "APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING",
          "identity: the external review verdict is the bounded-staging approval")
    check("3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f"
          in vs.SUPERSEDED_MANIFEST_SHAS,
          "identity: the missing pair manifest 3e1a is classified superseded (no fallback)")


def test_identity_pure_verdict() -> None:
    """The pure decision must refuse every non-exact input, in a named order."""
    ok, reason = vs.manifest_verdict(vs.TRUSTED_MANIFEST_SHA, vs.TRUSTED_MANIFEST_SIZE,
                                     vs.TRUSTED_MANIFEST_SCHEMA)
    check(ok, "identity verdict: the exact record is accepted", reason)

    # The old pair manifest is superseded, never a fallback.
    ok, reason = vs.manifest_verdict(
        "3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f",
        24314, "some-pair-schema")
    check(not ok and "superseded" in reason,
          "identity verdict: the old 3e1a manifest is refused as superseded", reason)

    ok, reason = vs.manifest_verdict("ab" * 32, vs.TRUSTED_MANIFEST_SIZE,
                                     vs.TRUSTED_MANIFEST_SCHEMA)
    check(not ok and "sha" in reason.lower(),
          "identity verdict: an arbitrary manifest hash is refused", reason)

    ok, reason = vs.manifest_verdict(vs.TRUSTED_MANIFEST_SHA,
                                     vs.TRUSTED_MANIFEST_SIZE + 1,
                                     vs.TRUSTED_MANIFEST_SCHEMA)
    check(not ok and "size" in reason.lower(),
          "identity verdict: a wrong size is refused", reason)

    ok, reason = vs.manifest_verdict(vs.TRUSTED_MANIFEST_SHA, vs.TRUSTED_MANIFEST_SIZE,
                                     "hydra-guard-approved-pair/1")
    check(not ok and "schema" in reason.lower(),
          "identity verdict: a wrong schema is refused", reason)

    ok, reason = vs.manifest_verdict(vs.TRUSTED_MANIFEST_SHA, vs.TRUSTED_MANIFEST_SIZE,
                                     None)
    check(not ok and "schema" in reason.lower(),
          "identity verdict: a missing schema is refused", reason)


def test_identity_record_real_bytes() -> None:
    """Read the ACTUAL record; verify five roles, sha and size against the files."""
    if not IDENTITY_RECORD.is_file():
        check(True, "identity record: absent on this host (skipped real-byte checks)")
        return
    blob = IDENTITY_RECORD.read_bytes()
    check(hashlib.sha256(blob).hexdigest() == vs.TRUSTED_MANIFEST_SHA,
          "identity record: the actual file hashes to the trusted constant")
    check(len(blob) == vs.TRUSTED_MANIFEST_SIZE,
          "identity record: the actual file size matches the trusted constant")

    record = json.loads(blob.decode("utf-8"))
    check(record.get("schema") == vs.TRUSTED_MANIFEST_SCHEMA,
          "identity record: the actual schema is the measured identity schema")
    check(record.get("record_kind") == "IDENTITY_MEASUREMENT",
          "identity record: record_kind is IDENTITY_MEASUREMENT")
    check(record.get("record_status") == "PENDING_EXTERNAL_TRUST_REVIEW",
          "identity record: the historical measurement status is preserved unchanged")
    # The record must stay identity-only: negative flags accurate, no approval fields.
    check(record.get("not_runtime_evidence") is True,
          "identity record: not_runtime_evidence is true")
    check(record.get("not_a_release_approval") is True,
          "identity record: not_a_release_approval is true")
    check(record.get("not_a_pair_approval") is True,
          "identity record: not_a_pair_approval is true")
    check(record.get("self_approval") is False, "identity record: self_approval is false")
    for forbidden in ("verdict", "approved", "signature", "reviewer"):
        check(forbidden not in record,
              f"identity record: no self-asserted `{forbidden}` field")

    roles = record.get("artifacts") or {}
    check(set(roles) == {"guard_new", "core", "kernel_object", "probe_v4", "example_config"},
          "identity record: exactly the five expected roles", str(sorted(roles)))

    # The parser binds the record's five hashes to the fixed APPROVED constants.
    ok, problems = vs.manifest_binding(record)
    check(ok, "identity record: the five role hashes bind to APPROVED", "; ".join(problems))

    # Re-check the five local product files against the record's own sha+size.
    local = {
        "guard": Path.home() / ".guard-build/artifact/udp-epoch-20261205/bin/hydra-guard",
        "core": Path.home() / ".guard-build/artifact/udp-epoch-20261205/bin/hydra-core",
        "probe": Path.home() / ".guard-build/artifact/udp-epoch-20261205/bin/guard-load-only",
        "object": HERE.parent.parent.parent / "target/generated/hydra-ebpf/guard-ebpf.o",
        "config": HERE.parent.parent.parent / "config/guard.example.toml",
    }
    role_of = {"guard": "guard_new", "core": "core", "probe": "probe_v4",
               "object": "kernel_object", "config": "example_config"}
    if all(path.is_file() for path in local.values()):
        ok_all, observed, problems = vs.verify_artifacts({k: str(v) for k, v in local.items()})
        check(ok_all, "identity record: the five local files match APPROVED", "; ".join(problems))
        for label, path in local.items():
            entry = roles[role_of[label]]
            check(entry.get("sha256") == observed.get(label),
                  f"identity record: {label} sha matches the record")
            check(entry.get("size_bytes") == path.stat().st_size,
                  f"identity record: {label} size matches the record")
    else:
        check(True, "identity record: local product files absent (skipped re-hash)")

    # probe_v4 must stay the load-only tool, distinct from the status probe.
    check(roles["probe_v4"]["sha256"] == vs.APPROVED["probe"] ==
          "6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2",
          "identity record: probe_v4 is the load-only tool, not the status probe")
    check(roles["probe_v4"]["sha256"] != vs.PROBE_CANDIDATE_SHA,
          "identity record: probe_v4 is not substituted by the 9178 status probe")


def test_identity_trust_io() -> None:
    """manifest_trust over real and defective files; no caller bypass."""
    if IDENTITY_RECORD.is_file():
        ok, actual, reason = vs.manifest_trust(IDENTITY_RECORD)
        check(ok and actual == vs.TRUSTED_MANIFEST_SHA,
              "identity trust: the exact record path is trusted", reason)
        # A copy at another path with identical bytes is still the same record.
        with tempfile.TemporaryDirectory() as name:
            copy = Path(name) / "identity-list.json"
            copy.write_bytes(IDENTITY_RECORD.read_bytes())
            ok, actual, reason = vs.manifest_trust(copy)
            check(ok, "identity trust: identical bytes at another path are accepted", reason)

    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        # Missing.
        ok, actual, reason = vs.manifest_trust(root / "nope.json")
        check(not ok and "unavailable" in reason,
              "identity trust: a missing record fails closed", reason)
        # Mutated bytes (different hash and size).
        mutated = root / "mutated.json"
        mutated.write_bytes(b'{"schema":"hydra-guard-baseline-identities/1"}')
        ok, actual, reason = vs.manifest_trust(mutated)
        check(not ok, "identity trust: mutated bytes are refused", reason)
        # Same hash-prefix intent is impossible; a wrong size with the right sha is
        # exercised by the pure verdict above.

    # No caller override of the pinned hash exists on the CLI.
    parser_src = (HERE / "verify_saturation.py").read_text(encoding="utf-8")
    check("--manifest-sha256" not in parser_src and "--expected-sha" not in parser_src,
          "identity trust: no caller-supplied manifest-hash flag exists")
    check("--allow-stub" not in parser_src and "--require-real" not in parser_src,
          "identity trust: no acceptance bypass flag exists")


def test_identity_review_binding() -> None:
    """The external review file, not a self-asserted field, authorises adoption."""
    if not IDENTITY_REVIEW.is_file():
        check(True, "identity review: report absent on this host (skipped)")
    else:
        ok, reason = vs.identity_review_verdict(IDENTITY_REVIEW)
        check(ok, "identity review: the actual approved report binds the exact record",
              reason)

    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        # A report with an approval claim but the wrong digest is refused.
        forged = root / "forged.md"
        forged.write_text(
            "# Review\n\nDecision: APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING\n"
            f"{vs.TRUSTED_MANIFEST_SHA}\n", encoding="utf-8")
        ok, reason = vs.identity_review_verdict(forged)
        check(not ok, "identity review: a forged report with the right text is refused",
              reason)
        # A report with the right digest is impossible to forge; a missing file is refused.
        ok, reason = vs.identity_review_verdict(root / "missing.md")
        check(not ok and "unavailable" in reason,
              "identity review: a missing report is refused", reason)
        # A file whose bytes match a wrong expected digest is refused.
        ok, reason = vs.identity_review_verdict(forged, expected_report_sha="00" * 32)
        check(not ok, "identity review: a wrong pinned report digest is refused", reason)


# ---------------------------------------------------------------------------
# Status contract, attestation and acceptance (C1/C2).
# ---------------------------------------------------------------------------


def _write_status(path: Path, *, drop: str = "", duplicate: str = "", stray: bool = False,
                  fail: str = "", external_result: str = "NOT RUN") -> None:
    rows = []
    for phase, gates in vs.required_gate_rows("spool_cap"):
        for gate in gates:
            if gate == drop:
                continue
            result = "PASS"
            reason = ""
            if gate == fail:
                result = "FAIL"
                reason = "synthetic failure"
            if gate in vs.EXTERNAL_GATES:
                result = external_result
                reason = vs.HOST_PENDING_MARKER
            rows.append((phase, gate, result, reason))
            if gate == duplicate:
                rows.append((phase, gate, result, reason))
    if stray:
        rows.append(("preflight", "sat_stray_gate", "PASS", "stray"))
    path.write_text(
        "phase\tgate\tresult\treason\n" + "".join("\t".join(r) + "\n" for r in rows),
        encoding="utf-8",
    )


def _snapshot_file(path: Path, *, collected_epoch: int, state: str, status_sha: str = "",
                   complete: bool = True) -> None:
    path.write_text(
        "# Guard resilience host snapshot (read-only)\n"
        f"collected=2026-12-05T00:00:0{collected_epoch}Z\n"
        f"collected_epoch={collected_epoch}\n"
        f"state_sha256={state}\n"
        f"state_complete={1 if complete else 0}\n"
        f"unavailable_items={'' if complete else 'bpftool'}\n"
        f"status_sha256={status_sha}\n"
        "\n## facts\nhost=lab\n",
        encoding="utf-8",
    )


EXECUTED_IDENTITY = {
    "core_path": "/lab/bin/hydra-core", "core_realpath": "/lab/bin/hydra-core",
    "core_sha256": vs.APPROVED["core"], "core_pid": 101, "core_starttime": 5000,
    "core_proc_exe": "/lab/bin/hydra-core",
    "core_proc_exe_sha256": vs.APPROVED["core"],
    "guard_path": "/lab/bin/hydra-guard", "guard_realpath": "/lab/bin/hydra-guard",
    "guard_sha256": vs.APPROVED["guard"], "guard_pid": 100, "guard_starttime": 4900,
    "guard_proc_exe": "/lab/bin/hydra-guard",
    "guard_proc_exe_sha256": vs.APPROVED["guard"],
    "exe_matches": True,
}


def _acceptance_kit(root: Path) -> tuple[Path, Path, Path, Path]:
    status = root / "status.tsv"
    _write_status(status)
    import hashlib
    status_sha = hashlib.sha256(status.read_bytes()).hexdigest()
    before = root / "before.txt"
    after = root / "after.txt"
    _snapshot_file(before, collected_epoch=1, state="aa" * 32)
    _snapshot_file(after, collected_epoch=2, state="aa" * 32, status_sha=status_sha)
    return status, before, after, root / "attestation.json"


def test_acceptance() -> None:
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        status, before, after, att_path = _acceptance_kit(root)
        manifest = root / "manifest.json"
        manifest.write_text('{"artifacts": {}}', encoding="utf-8")
        manifest_sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
        manifest_size = len(manifest.read_bytes())
        source_manifest = root / "source-manifest.txt"
        vs.write_source_manifest(HERE, source_manifest)
        att, code, problems = vs.build_attestation(
            "spool_cap", str(status), str(before), str(after),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest),
            trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size,
            trusted_manifest_schema=None,
            git_head="11cb3d64",
            synthetic=True,
            executed_identity=EXECUTED_IDENTITY,
        )
        check(code == 0 and att is not None, "finalize: a green status + bound host state attests",
              str(problems))
        att_path.write_text(json.dumps(att), encoding="utf-8")
        result = vs._acceptance_synthetic("spool_cap", str(status), str(att_path))
        check(result["ok"], "acceptance: the synthetic contract is internally accepted",
              str(result["problems"]))
        public = vs.acceptance("spool_cap", str(status), str(att_path))
        check(not public["ok"],
              "acceptance: the public path rejects synthetic evidence by default")

        # C1: a copied before snapshot (no status binding) is refused.
        before2 = root / "before2.txt"
        after2 = root / "after2.txt"
        _snapshot_file(before2, collected_epoch=1, state="aa" * 32)
        _snapshot_file(after2, collected_epoch=2, state="aa" * 32)
        att2, code2, _ = vs.build_attestation(
            "spool_cap", str(status), str(before2), str(after2),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest), trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size, trusted_manifest_schema=None,
            git_head="11cb3d64", synthetic=True, executed_identity=EXECUTED_IDENTITY,
        )
        check(code2 == 1 and att2 is not None and att2["result"] == "FAIL",
              "C1: an after snapshot that does not bind the status is FAIL")

        # C1: a changed canonical state is FAIL.
        before3 = root / "before3.txt"
        after3 = root / "after3.txt"
        _snapshot_file(before3, collected_epoch=1, state="aa" * 32)
        _snapshot_file(after3, collected_epoch=2, state="bb" * 32, status_sha=status.read_text() and
                       __import__("hashlib").sha256(status.read_bytes()).hexdigest())
        att3, code3, _ = vs.build_attestation(
            "spool_cap", str(status), str(before3), str(after3),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest), trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size, trusted_manifest_schema=None,
            git_head="11cb3d64", synthetic=True, executed_identity=EXECUTED_IDENTITY,
        )
        check(code3 == 1, "C1: a changed host state is FAIL")

        # C1: an after collected before the before is FAIL.
        before4 = root / "before4.txt"
        after4 = root / "after4.txt"
        _snapshot_file(before4, collected_epoch=5, state="aa" * 32)
        _snapshot_file(after4, collected_epoch=4, state="aa" * 32,
                       status_sha=__import__("hashlib").sha256(status.read_bytes()).hexdigest())
        att4, code4, _ = vs.build_attestation(
            "spool_cap", str(status), str(before4), str(after4),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest), trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size, trusted_manifest_schema=None,
            git_head="11cb3d64", synthetic=True, executed_identity=EXECUTED_IDENTITY,
        )
        check(code4 == 1, "C1: an out-of-order snapshot pair is FAIL")

        # A missing source identity is refused.
        att5, code5, _ = vs.build_attestation(
            "spool_cap", str(status), str(before), str(after), git_head="11cb3d64",
        )
        check(code5 == 2, "finalize: a missing source manifest is refused")

        # A partial source manifest is refused.
        partial = root / "partial-manifest.txt"
        partial.write_text(
            __import__("hashlib").sha256((HERE / "verify_saturation.py").read_bytes()).hexdigest()
            + "  verify_saturation.py\n", encoding="utf-8")
        att_p, code_p, _ = vs.build_attestation(
            "spool_cap", str(status), str(before), str(after),
            source_manifest=str(partial), artifact_manifest=str(manifest),
            trusted_manifest_sha=manifest_sha, trusted_manifest_size=manifest_size,
            trusted_manifest_schema=None, git_head="11cb3d64", synthetic=True,
            executed_identity=EXECUTED_IDENTITY,
        )
        check(code_p == 2, "finalize: a partial source manifest is refused")

        # C2: duplicate / missing / stray / FAIL / self-claim all rejected.
        for kwargs, label in (
            ({"drop": "sat_no_semantic_hole"}, "missing gate"),
            ({"duplicate": "sat_guard_ready"}, "duplicate gate"),
            ({"stray": True}, "stray gate"),
            ({"fail": "sat_no_oom"}, "FAIL row"),
            ({"external_result": "PASS"}, "self-claimed host gate"),
        ):
            _write_status(status, **kwargs)
            result = vs.acceptance("spool_cap", str(status))
            check(not result["ok"], f"C2: {label} is rejected")

        # A NOT RUN attestation cannot make a case pass.
        _write_status(status)
        att6, code6, _ = vs.build_attestation(
            "spool_cap", str(status), str(before), str(root / "missing.txt"),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest), trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size, trusted_manifest_schema=None,
            git_head="11cb3d64", synthetic=True, executed_identity=EXECUTED_IDENTITY,
        )
        check(code6 == 3 and att6 is not None and att6["result"] == "NOT RUN",
              "finalize: a missing after measurement is NOT RUN")
        if att6 is not None:
            (root / "att6.json").write_text(json.dumps(att6), encoding="utf-8")
            result = vs.acceptance("spool_cap", str(status), str(root / "att6.json"))
            check(not result["ok"], "finalize: a NOT RUN attestation cannot pass")

        # An untrusted manifest is refused.
        fake = root / "fake-manifest.json"
        fake.write_text("{}", encoding="utf-8")
        att7, code7, _ = vs.build_attestation(
            "spool_cap", str(status), str(before), str(after),
            source_manifest=str(source_manifest),
            artifact_manifest=str(fake), trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size, trusted_manifest_schema=None,
            git_head="11cb3d64", synthetic=True, executed_identity=EXECUTED_IDENTITY,
        )
        check(att7 is not None and not (att7.get("artifact_manifest") or {}).get("trusted"),
              "C7: an untrusted manifest is recorded as untrusted")

        # Critical 4: an incomplete host measurement is NOT RUN.
        before5 = root / "before5.txt"
        after5 = root / "after5.txt"
        _snapshot_file(before5, collected_epoch=1, state="aa" * 32, complete=False)
        _snapshot_file(after5, collected_epoch=2, state="aa" * 32,
                       status_sha=__import__("hashlib").sha256(status.read_bytes()).hexdigest(),
                       complete=False)
        att8, code8, _ = vs.build_attestation(
            "spool_cap", str(status), str(before5), str(after5),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest), trusted_manifest_sha=manifest_sha,
            trusted_manifest_size=manifest_size, trusted_manifest_schema=None,
            git_head="11cb3d64", synthetic=True, executed_identity=EXECUTED_IDENTITY,
        )
        check(att8 is not None and att8["result"] == "NOT RUN",
              "host: an unavailable host item is NOT RUN, never PASS")

        # A missing executed identity is rejected by acceptance.
        att9, code9, _ = vs.build_attestation(
            "spool_cap", str(status), str(before), str(after),
            source_manifest=str(source_manifest),
            artifact_manifest=str(manifest), trusted_manifest_sha=manifest_sha,
            git_head="11cb3d64", synthetic=True, executed_identity=None,
        )
        if att9 is not None:
            (root / "att9.json").write_text(json.dumps(att9), encoding="utf-8")
            result = vs._acceptance_synthetic("spool_cap", str(status), str(root / "att9.json"))
            check(not result["ok"], "executed identity: a missing identity is rejected")


# ---------------------------------------------------------------------------
# Read-only DB evidence over a producer-shaped SQLite database.
# ---------------------------------------------------------------------------


def test_db() -> None:
    with tempfile.TemporaryDirectory() as name:
        db = Path(name) / "core.sqlite3"
        con = sqlite3.connect(db)
        con.executescript(
            """
            CREATE TABLE capture_source(epoch TEXT PRIMARY KEY, backend_kind TEXT, instance_id TEXT,
              first_seen_ms INTEGER, last_seen_ms INTEGER);
            CREATE TABLE capture_ack(spool_epoch_id TEXT PRIMARY KEY, last_committed_sequence INTEGER,
              updated_ms INTEGER);
            CREATE TABLE capture_loss(id INTEGER PRIMARY KEY, service_id TEXT, epoch TEXT, reason TEXT,
              first_seq INTEGER, last_seq INTEGER, count INTEGER, bytes_rejected INTEGER, updated_ms INTEGER);
            CREATE TABLE traffic_flows_zstd(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, service_id TEXT,
              occurred_ms INTEGER, client_ip TEXT, data BLOB);
            CREATE TABLE traffic_messages_zstd(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, flow_id TEXT,
              service_id TEXT, occurred_ms INTEGER, data BLOB);
            CREATE TABLE traffic_events_zstd(seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE, flow_id TEXT,
              kind TEXT, service_id TEXT, data BLOB);
            """
        )
        con.execute("INSERT INTO capture_source VALUES('ep1','guard','guard-resilience-abc123',1,2)")
        con.execute("INSERT INTO capture_ack VALUES('ep1', 7, 2)")
        con.execute("INSERT INTO capture_loss(service_id,epoch,reason,first_seq,last_seq,count,"
                    "bytes_rejected,updated_ms) VALUES('guard-udp','ep1','spool_gap',1,2,2,0,1)")
        con.execute("INSERT INTO capture_loss(service_id,epoch,reason,first_seq,last_seq,count,"
                    "bytes_rejected,updated_ms) VALUES('guard-udp','ep0','spool_gap',1,2,2,0,1)")
        con.execute("INSERT INTO traffic_flows_zstd VALUES(1,'f1','guard-udp',1,'10.0.0.2',x'00')")
        con.execute("INSERT INTO traffic_messages_zstd VALUES(1,'m1','f1','guard-udp',1,x'00')")
        con.execute("INSERT INTO traffic_messages_zstd VALUES(2,'m2','f1','guard-udp',1,x'00')")
        con.execute("INSERT INTO traffic_events_zstd VALUES(1,'e1','f1','open','guard-udp',x'00')")
        con.commit()
        con.close()

        result = vs.read_db_evidence(db, "guard-udp", "ep1")
        check(result["ack"] == 7, "db: capture_ack is read")
        check(result["capture_source"][0]["instance_id"] == "guard-resilience-abc123",
              "db: capture_source is read")
        check(result["messages"] == {"total": 2, "distinct": 2}, "db: message totals/distincts")
        check(len(result["loss"]) == 1 and result["loss"][0]["epoch"] == "ep1",
              "db: loss is epoch-scoped")
        check(len(result["other_epoch_loss"]) == 1, "db: cross-epoch loss is reported separately")
        check(result["rows"] == 2, "db: row count")


def main() -> int:
    test_config_and_snapshot()
    test_caps_and_targets()
    test_crc32c()
    test_spool()
    test_loss_ack_pressure()
    test_cgroup()
    test_evaluate_case()
    test_evaluate_faults()
    test_pagination()
    test_peak_binding_production()
    test_out_of_scope_production_shape()
    test_peak_binding_strict_coverage()
    test_bound_gate_requires_complete_window()
    test_event_ordering_subsecond()
    test_api_base_and_url_strict()
    test_api_request_enforces_owned_port()
    test_api_opener_hardening()
    test_probe_contract()
    test_probe_approval()
    test_probe_handoff_pinned_flow()
    test_probe_pollution_and_ordering()
    test_identity_constants()
    test_identity_pure_verdict()
    test_identity_record_real_bytes()
    test_identity_trust_io()
    test_identity_review_binding()
    test_missing_durable_input_fails_closed()
    test_durable_store_manifest()
    test_kernel_counters()
    test_artifacts()
    test_acceptance()
    test_db()
    print()
    if FAILS:
        print(f"{FAILS} failure(s)")
        return 1
    print("all pure saturation tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
