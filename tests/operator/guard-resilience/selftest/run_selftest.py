#!/usr/bin/env python3
"""SIMULATED self-test entry point for the Guard resilience harness.

**This is NOT delivery evidence and NOT a runtime.** It builds producer-shaped
artifacts with the real validators (renderer, spool reader, evaluator, acceptance
contract) and fixed synthetic probe/host/executed-identity records, so the
contract logic can be exercised without a VM, root, a socket, a netns or BPF.

It deliberately does **not** run the production driver and does not execute any
Guard/Core binary. It never claims "real": every artifact it writes is labeled
`synthetic`.

What it proves:
* the real evaluator emits exactly the required gate contract for a fully-shaped
  SAT-1 evidence set;
* the public `acceptance` CLI path rejects the synthetic attestation
  unconditionally (there is no bypass flag);
* the internal `_acceptance_synthetic` validator accepts the same contract when
  called directly by a test;
* without a pre-Consumer probe measurement, `sat_loss_counters_monotonic` is
  NOT RUN and the case is INCONCLUSIVE;
* an incomplete host measurement is NOT RUN, never PASS.

Run directly: python3 tests/operator/guard-resilience/selftest/run_selftest.py
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent
sys.path.insert(0, str(HARNESS))

import verify_saturation as vs  # noqa: E402

BANNER = "SIMULATED SELF-TEST — NOT DELIVERY EVIDENCE — NO RUNTIME"


def _spool_state(durable: int, *, epoch: str, acked_floor: int = 0, holes=None) -> dict:
    state = {
        "version": 2,
        "epoch": epoch,
        "spool_path": "/lab/guard/spool",
        "durable_seq": durable,
        "resolved_through": durable,
        "next_seq": durable + 1,
        "acked_floor": acked_floor,
        "segment_index": 1,
        "holes": holes or [],
        "holes_complete": True,
        "updated_ms": 1,
    }
    body = vs.canonical_state_bytes(state)
    return {"state": state, "checksum": vs.crc32c(body)}


def _guard_status(loss: dict, dropped: int, *, epoch: str, instance: str) -> dict:
    return {
        "connected": True,
        "instance_id": instance,
        "epoch_id": epoch,
        "capture": {
            "durable": True,
            "spool_epoch_id": epoch,
            "durable_sequence": 4000,
            "acked_floor": 4000,
            "loss": [{"reason": k, "count": v} for k, v in loss.items()],
            "dropped_events": dropped,
        },
    }


PROBE_SOCKET = "/root/hydra-guard-resilience-selftest/run/guard.sock"


def _probe_doc(point, epoch, instance, *, dropped, loss, observed_at):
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
            "probe_binary_sha256": vs.PROBE_CANDIDATE_SHA,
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


def synthetic_probe(instance, epoch, *, t1_loss=None):
    """A SYNTHETIC three-point series. Never delivery evidence."""
    points = {
        "t0": _probe_doc("t0", epoch, instance, dropped=0, loss={},
                         observed_at="2026-01-01T00:00:00.000Z"),
        "t1": _probe_doc("t1", epoch, instance, dropped=26000,
                         loss=t1_loss if t1_loss is not None
                         else {"admission_quota_full": 26000},
                         observed_at="2026-01-01T00:01:00.000Z"),
        "t2": _probe_doc("t2", epoch, instance, dropped=26000,
                         loss={"admission_quota_full": 26000},
                         observed_at="2026-01-01T00:02:30.000Z"),
    }
    return vs.merge_probe_measurements(points)


def evidence(*, with_probe: bool = True, holes=None, loss=None, oom_kill=0,
             drop_peak: bool = False) -> dict:
    epoch = "11111111-2222-3333-4444-555555555555"
    instance = "guard-resilience-selftest"
    t0 = _spool_state(1, epoch=epoch)
    t1 = _spool_state(4000, epoch=epoch)
    t2 = _spool_state(4000, epoch=epoch, acked_floor=4000, holes=holes)
    probe = synthetic_probe(instance, epoch) if with_probe else None
    # Sampler window 1767225620..1767225700 contains the burst start 1767225630.
    peak = {"bytes": 8388916, "samples": 15, "interval_s": 0.25,
            "started_at": 1767225620.0, "ended_at": 1767225700.0,
            "burst_start_epoch": 1767225630, "burst_start_seen": True,
            "samples_before_burst": 40, "samples_after_burst": 200,
            "sampler_pid": 4242, "sampler_starttime": 1, "max_gap_s": 0.3,
            "baseline_bytes": 4096, "growth_bytes": 8384820}
    if drop_peak:
        peak = {"bytes": None, "samples": 0}
    cgroup = []
    for point in ("T0", "T1", "T2"):
        cgroup.append({
            "point": point,
            "memory_events": {"oom": 0, "oom_kill": oom_kill if point == "T1" else 0},
            "memory_peak": 100 * 1024 * 1024,
            "memory_swap_max": "0",
            "memory_max": 2 * 1024 * 1024 * 1024,
            "cpu_max": "200000 100000",
            "pids_max": "64",
            "cgroup_path": "/sys/fs/cgroup/lab",
            "cgroup_inode": 99,
        })
    return {
        "transport": "udp",
        "config": {
            "spool_quota_bytes": 8388608, "history_bytes": 1048576, "max_flows": 256,
            "preview_bytes": 128, "mirror_enabled": False, "socket_mode": 384,
            "allowed_core_uid": 0, "allowed_core_uid_matches": True,
            "inspection_mode": "observe", "service_port": 21090,
        },
        "config_check_ok": True,
        "core_snapshot_ok": True,
        "guard_attachment": {
            "available": True, "ingress": "attached", "egress": "attached",
            "capture_enabled": True, "kernel_object_sha256": vs.APPROVED["object"],
        },
        "core_absent_during_burst": True,
        "burst_start_epoch": 1767225630.0,
        "burst_end_epoch": 1767225650.0,
        "core_start_epoch": 1767225690.0,
        "probe_socket_path": PROBE_SOCKET,
        "burst": {"packets": 30000, "payload": 512, "bytes": 15360000,
                  "elapsed_s": 40.0, "rate_pps": 750.0},
        "sender": {"packets": 30000, "bytes": 15360000, "digest": "aa" * 32},
        "sink": {"packets": 30000, "bytes": 15360000, "digest": "aa" * 32},
        "fixture": {"pre_ok": True, "post_ok": True, "digests_equal": True,
                    "zero_byte": True, "out_of_scope": True},
        "spool_t0": t0["state"],
        "spool_t1": t1["state"],
        "spool_t2": t2["state"],
        "spool_peak": peak,
        "cgroup_samples": cgroup,
        "db": {
            "capture_source": [{"epoch": epoch, "backend_kind": "guard",
                                "instance_id": instance}],
            "ack": 4000,
            "loss": loss or [],
            "other_epoch_loss": [],
            "other_service_loss": [],
            "messages": {"total": 4000, "distinct": 4000},
            "flows": {"total": 10, "distinct": 10},
            "events": {"total": 40, "distinct": 40},
            "rows": 4000,
        },
        "api_t2": _guard_status({"admission_quota_full": 26000}, 26000,
                                epoch=epoch, instance=instance),
        "probe": probe,
        "recovery": {"observed": True, "baseline": 4000, "current": 4005, "waited_s": 1.5},
        "out_of_scope_scan": {"complete": True, "pages": 2, "flows": 12,
                              "out_of_scope_port": 21999, "captured": False},
        "out_of_scope_port": 21999,
        "expected_instance_id": instance,
        "executed_identity": {
            "core_path": "/lab/bin/hydra-core", "core_realpath": "/lab/bin/hydra-core",
            "core_sha256": vs.APPROVED["core"],
            "guard_path": "/lab/bin/hydra-guard", "guard_realpath": "/lab/bin/hydra-guard",
            "guard_sha256": vs.APPROVED["guard"],
        },
    }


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


PREFLIGHT_GATES = (
    "sat_case_id",
    "sat_artifacts_unchanged",
    "sat_scope_attestation",
    "sat_bounds_scope",
    "sat_network_isolated",
)
POSTFLIGHT_GATES = (
    "owned_resources_released",
    "netns_dir_cleanup",
    "artifacts_unchanged_after",
    "no_bpf_pin_created",
    "no_stale_lab_mount",
)


def write_status(root: Path, ev: dict) -> tuple[Path, Path]:
    """Write status.tsv (required only) and diagnostics.tsv from the real evaluator."""
    rows, diagnostics, detail = vs.evaluate_case("spool_cap", ev)
    lines = ["phase\tgate\tresult\treason"]
    for gate in PREFLIGHT_GATES:
        reason = f"case={detail['case']}" if gate.endswith("_case_id") else "synthetic"
        lines.append(f"preflight\t{gate}\tPASS\t{reason}")
    for gate, result, reason in rows:
        lines.append(f"saturation\t{gate}\t{result}\t{str(reason).replace(chr(9), ' ')}")
    for gate in POSTFLIGHT_GATES:
        lines.append(f"postflight\t{gate}\tPASS\tsynthetic")
    lines.append(
        f"postflight\t{vs.HOST_GATE}\tNOT RUN\t{vs.HOST_PENDING_MARKER}"
    )
    status = root / "status.tsv"
    status.write_text("\n".join(lines) + "\n", encoding="utf-8")
    diag = root / "diagnostics.tsv"
    diag.write_text(
        "gate\tresult\treason\n"
        + "".join(f"{g}\t{r}\t{s}\n" for g, r, s in diagnostics),
        encoding="utf-8",
    )
    return status, diag


def synthetic_snapshot(path: Path, *, epoch: int, state: str, status_sha: str = "",
                       complete: bool = True) -> None:
    unavailable = "" if complete else "bpftool,nft"
    path.write_text(
        "# Guard resilience host snapshot (read-only)\n"
        f"collected=2026-01-01T00:00:0{epoch}Z\n"
        f"collected_epoch={epoch}\n"
        "uptime_s=1\n"
        f"state_sha256={state}\n"
        f"state_complete={1 if complete else 0}\n"
        f"unavailable_items={unavailable}\n"
        f"status_sha256={status_sha}\n"
        "\n## facts\nhostname=simulated\n",
        encoding="utf-8",
    )


def build_attestation(root: Path, status: Path, *, complete: bool = True,
                      state: str = "aa" * 32):
    status_sha = hashlib.sha256(status.read_bytes()).hexdigest()
    before = root / "before.txt"
    after = root / "after.txt"
    synthetic_snapshot(before, epoch=100, state=state, complete=complete)
    synthetic_snapshot(after, epoch=200, state=state, status_sha=status_sha, complete=complete)
    manifest = root / "manifest.json"
    manifest.write_text('{"artifacts": {}}', encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
    manifest_size = len(manifest.read_bytes())
    source_manifest = root / "source-manifest.txt"
    vs.write_source_manifest(HARNESS, source_manifest)
    evidence_file = root / "executed.json"
    evidence_file.write_text(json.dumps(EXECUTED_IDENTITY), encoding="utf-8")
    att, code, problems = vs.build_attestation(
        "spool_cap", str(status), str(before), str(after),
        source_manifest=str(source_manifest),
        artifact_manifest=str(manifest),
        trusted_manifest_sha=manifest_sha,
        trusted_manifest_size=manifest_size,
        trusted_manifest_schema=None,
        git_head="11cb3d64",
        synthetic=True,
        executed_identity=json.loads(evidence_file.read_text()),
    )
    return att, code, problems


def main() -> int:
    print(BANNER)
    failures = 0

    def check(condition: bool, name: str) -> None:
        nonlocal failures
        if condition:
            print(f"ok   {name}")
        else:
            failures += 1
            print(f"FAIL {name}")

    with tempfile.TemporaryDirectory(prefix="guard-resilience-selftest-") as name:
        root = Path(name)
        ev = evidence(with_probe=True)
        status, diag = write_status(root, ev)
        rows = vs.read_status(status)
        required = {gate for phase, names in vs.required_gate_rows("spool_cap")
                    for gate in names}
        non_pass = [r for r in rows if r["gate"] in required and r["gate"] != vs.HOST_GATE
                    and r["result"] != "PASS"]
        check(not non_pass, "a fully-shaped synthetic evidence set passes every required gate")
        check(diag.is_file() and diag.read_text().strip(), "diagnostics are written to a separate file")

        att, code, problems = build_attestation(root, status)
        check(code == 0 and att is not None and att["result"] == "PASS",
              "internal finalize accepts the synthetic contract")
        att_path = root / "attestation.json"
        att_path.write_text(json.dumps(att), encoding="utf-8")
        public = vs.acceptance("spool_cap", str(status), str(att_path))
        check(not public["ok"], "public acceptance rejects the synthetic attestation by default")
        internal = vs._acceptance_synthetic("spool_cap", str(status), str(att_path))
        check(internal["ok"], "internal synthetic acceptance accepts the same contract")

        # Without the pre-Consumer probe the monotonic gate is NOT RUN.
        ev2 = evidence(with_probe=False)
        status2, _ = write_status(root, ev2)
        rows2 = vs.read_status(status2)
        mono = [r for r in rows2 if r["gate"] == "sat_loss_counters_monotonic"]
        check(bool(mono) and mono[0]["result"] == "NOT RUN",
              "without the probe, sat_loss_counters_monotonic is NOT RUN")
        att2, code2, _ = build_attestation(root, status2)
        if att2 is not None:
            (root / "att2.json").write_text(json.dumps(att2), encoding="utf-8")
            check(not vs._acceptance_synthetic("spool_cap", str(status2), str(root / "att2.json"))["ok"],
                  "without the probe the case is not accepted")

        # An incomplete host measurement is NOT RUN.
        status3, _ = write_status(root, evidence(with_probe=True))
        att3, code3, problems3 = build_attestation(root, status3, complete=False)
        check(att3 is not None and att3["result"] == "NOT RUN",
              "an incomplete host measurement is NOT RUN, never PASS")

    print()
    if failures:
        print(f"{failures} failure(s)")
        return 1
    print("selftest passed (SIMULATED, not delivery evidence)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())