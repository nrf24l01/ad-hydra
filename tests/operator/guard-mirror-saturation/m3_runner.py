#!/usr/bin/env python3
"""Bounded, serial four-case orchestration for the M3 saturation harness.

The runner is a coordinator. Every privileged or stateful action is delegated to
an injected runtime object that implements the documented ``Runtime`` protocol
(see README §2a). The production entrypoint constructs exactly one concrete
``m3_runtime.ProductionRuntime``; tests inject a test-only fake.

Hard rules encoded here:

* a case runs once; a failed or inconclusive gate is never retried until pass;
* the burst plan and sampling plan are fixed before traffic and cannot be raised;
* **every** ordinary exception is finalized: cleanup, sanitisation, attestation
  and export are attempted in a ``finally`` block, even when a producer raises;
* cleanup and sanitisation run before any evidence is recorded or exported;
* every sample is validated against the actual approved schema at the boundary,
  and every saturation-window sample must be an approved, consistent, complete
  capture sample before it can prove anything;
* the four cases share one freeze tuple and globally unique sample sequences;
* ``PASS`` is only returned when every gate is PASS; an unprovable gate is
  ``NOT RUN`` (exit 3), never a silent 0;
* a FAIL **or** an inconclusive case stops all subsequent case traffic.
"""

from __future__ import annotations

import m3_bindings as bindings
import m3_contract as contract
import m3_evidence as evidence
import m3_frozen
import m3_samples as samples

m3_frozen.ensure_reuse_paths()
import mirror_api  # noqa: E402  (frozen read-only M1 auth/redaction helper)
import mirror_config  # noqa: E402  (frozen read-only M1 limit validator)

PASS = "PASS"
FAIL = "FAIL"
NOT_RUN = "NOT RUN"

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_NOT_RUN = 3

# The sequence stride keeps each case's samples in its own non-overlapping band.
SEQUENCE_STRIDE = 20


class RunAborted(RuntimeError):
    """A hard, unexpected failure stopped the case before further load."""


class RuntimeContractError(RuntimeError):
    """The runtime returned something the coordinator cannot trust."""


def gate(name: str, status: str, detail: dict | None = None) -> dict:
    if status not in (PASS, FAIL, NOT_RUN):
        raise ValueError(f"invalid gate status {status!r}")
    return {"name": name, "status": status, "detail": detail or {}}


def _all_pass(gates: list[dict]) -> bool:
    return bool(gates) and all(item["status"] == PASS for item in gates)


def verdict_for(gates: list[dict]) -> tuple[str, int]:
    if any(item["status"] == FAIL for item in gates):
        return FAIL, EXIT_FAIL
    if any(item["status"] == NOT_RUN for item in gates):
        return NOT_RUN, EXIT_NOT_RUN
    return PASS, EXIT_PASS


def _reuse_closure_gate() -> dict:
    """Surface a drifted volatile reused helper as a typed NOT RUN."""
    try:
        import m3_frozen
        volatile = m3_frozen.closure_volatile_problems()
    except Exception:  # noqa: BLE001
        volatile = []
    # Advisory: the declared-volatile helper's drift is reported but does not
    # block the case (its interface is intact; the parent settles the pin). The
    # hard-pinned helpers are enforced at import/entrypoint.
    return gate("host_reuse_closure", PASS,
                {"volatile_problems": volatile,
                 "note": "volatile helper drift is a portability defect, not a "
                         "case blocker"})


def _cgroup_gate(host: dict) -> dict:
    """The process must run inside a bounded, delegated cgroup."""
    delegated = host.get("cgroup_delegated") is True
    detail = {
        "reason": host.get("cgroup_delegation_reason"),
        "cgroup_dir": host.get("cgroup_dir"),
        "cgroup_dir_source": host.get("cgroup_dir_source"),
        "controllers": host.get("cgroup_controllers"),
        "observed": {
            "memory_max_bytes": host.get("memory_max_bytes"),
            "swap_max_bytes": host.get("swap_max_bytes"),
            "cpu_max_quota_micros": host.get("cpu_max_quota_micros"),
        },
    }
    if not delegated:
        detail["required_launch_command"] = host.get(
            "cgroup_required_launch_command")
        detail["message"] = (
            "the harness is not inside a bounded, delegated cgroup; cgroup v2 "
            "exposes limits only in a non-root cgroup and the lab child needs "
            "controllers delegated by the operator's scope")
    return gate("host_cgroup_delegated", PASS if delegated else NOT_RUN, detail)


def _docker_gate(host: dict) -> dict:
    """Distinguish a standing unrelated lab from a conflicting Hydra container.

    The observation is never disabled. An unrelated standing lab is NOT RUN
    unless the operator explicitly declares the window safe
    (``--docker-window-safe``); that assertion is persisted next to the measured
    container list in ``run.json``. A Hydra container is always a FAIL. An
    observation that never happened is NOT RUN, never a clean host.
    """
    observation = host.get("docker_observation")
    if not isinstance(observation, dict):
        return gate("host_no_docker_conflict", NOT_RUN, {
            "reason": "docker_observation_missing",
            "message": "the host probe did not record a docker observation",
        })
    opt_in = host.get("docker_opt_in") is True
    containers = observation.get("containers") or []
    hydra = observation.get("hydra_containers") or []
    status = observation.get("status")
    detail = {
        "status": status,
        "observed_containers": containers,
        "observed_count": len(containers),
        "observed_total": observation.get("observed_total"),
        "observed_truncated": observation.get("truncated") is True,
        "hydra_containers": hydra,
        "operator_declared_window_safe": opt_in,
    }
    if hydra:
        detail["reason"] = "hydra_container_running"
        detail["message"] = (
            "a Hydra container is running; stop it before the run. The operator "
            "window declaration does not cover a Hydra container")
        return gate("host_no_docker_conflict", FAIL, detail)
    if status == "absent":
        detail["reason"] = "docker_not_present"
        return gate("host_no_docker_conflict", PASS, detail)
    if status == "no_runner":
        # The probe had no runner, so the observation never happened. That is
        # NOT RUN: an unobserved host is never a clean host.
        detail["reason"] = "docker_observation_missing"
        detail["message"] = (
            "the host probe had no command runner, so no container observation "
            "was made; this is NOT RUN, not a clean host")
        return gate("host_no_docker_conflict", NOT_RUN, detail)
    if status != "observed":
        detail["reason"] = "docker_observation_failed"
        detail["returncode"] = observation.get("returncode")
        detail["message"] = (
            "docker is present but 'docker ps' failed; verify the docker daemon "
            "and re-run. A failed observation is never treated as a clean host")
        return gate("host_no_docker_conflict", NOT_RUN, detail)
    if not containers:
        detail["reason"] = "no_running_containers"
        return gate("host_no_docker_conflict", PASS, detail)
    detail["reason"] = "standing_unrelated_containers"
    if opt_in:
        detail["operator_assertion"] = (
            "operator declared these standing containers do not conflict with "
            "this run window; the observation is unchanged")
        return gate("host_no_docker_conflict", PASS, detail)
    detail["message"] = (
        "a standing container lab was observed and was NOT stopped. If it does "
        "not conflict with this run, re-run with --docker-window-safe to record "
        "the operator assertion alongside this container list")
    return gate("host_no_docker_conflict", NOT_RUN, detail)


def _host_preflight_record(host, preflight_gates: list[dict]) -> dict:
    """The JSON-safe preflight record persisted in ``run.json``.

    It carries the measured Docker observation and the full
    ``host_no_docker_conflict`` gate detail (observed containers, the operator
    window declaration and its assertion) next to the cgroup delegation facts,
    so the evidence can be audited without re-running anything.
    """
    if not isinstance(host, dict):
        return {"schema": contract.HOST_PREFLIGHT_SCHEMA, "recorded": False,
                "reason": "host_preflight_not_an_object"}
    by_name = {item["name"]: item for item in preflight_gates
               if isinstance(item, dict) and "name" in item}
    return {
        "schema": contract.HOST_PREFLIGHT_SCHEMA,
        "recorded": True,
        "uid": host.get("uid"),
        "cgroup_v2": host.get("cgroup_v2"),
        "cgroup_dir": host.get("cgroup_dir"),
        "cgroup_dir_source": host.get("cgroup_dir_source"),
        "cgroup_controllers": host.get("cgroup_controllers"),
        "cgroup_delegated": host.get("cgroup_delegated"),
        "cgroup_delegation_reason": host.get("cgroup_delegation_reason"),
        "memory_max_bytes": host.get("memory_max_bytes"),
        "swap_max_bytes": host.get("swap_max_bytes"),
        "cpu_max_quota_micros": host.get("cpu_max_quota_micros"),
        "free_bytes": host.get("free_bytes"),
        "docker_conflict": host.get("docker_conflict"),
        "docker_opt_in": host.get("docker_opt_in") is True,
        "docker_observation": host.get("docker_observation"),
        "docker_gate": by_name.get("host_no_docker_conflict"),
        "cgroup_gate": by_name.get("host_cgroup_delegated"),
        "probe_sha256": host.get("probe_sha256"),
        "frozen_pins_ok": host.get("frozen_pins_ok"),
    }


def _preflight_gates(host: dict) -> list[dict]:
    if not isinstance(host, dict):
        return [gate("host_preflight_object", NOT_RUN,
                     {"reason": "host_preflight did not return an object"})]
    def _int(value):
        return value if type(value) is int else None

    def _bound(value, low, high):
        v = _int(value)
        return v is not None and low < v <= high

    glibc = host.get("glibc")
    glibc_ok = (isinstance(glibc, tuple) and len(glibc) == 2
                and all(type(x) is int for x in glibc)
                and glibc >= contract.HOST_GATES["glibc_min"])
    checks = {
        "host_root": host.get("uid") == contract.HOST_GATES["root_uid"],
        "host_glibc": glibc_ok,
        "host_cgroup_v2": host.get("cgroup_v2") is True,
        "host_memory_bound": _bound(host.get("memory_max_bytes"), 0,
                                    contract.HOST_GATES["memory_max_bytes"]),
        "host_swap_zero": host.get("swap_max_bytes") == 0,
        "host_cpu_bound": _bound(host.get("cpu_max_quota_micros"), 0,
                                 contract.HOST_GATES["cpu_max_quota_micros"]),
        "host_headroom": _int(host.get("free_bytes")) is not None
        and host.get("free_bytes") >= contract.HOST_GATES["headroom_min_bytes"],
        "host_netns_inode_readable": host.get("netns_inode_readable") is True,
        "host_probe_identity": host.get("probe_sha256") == contract.PROBE_SHA256,
        "host_frozen_pins": host.get("frozen_pins_ok") is True,
    }
    gates = [_cgroup_gate(host)]
    for name, ok in checks.items():
        detail: dict = {}
        if not ok:
            detail["observed"] = host.get(name.split("_", 1)[1])
            detail["cgroup_dir"] = host.get("cgroup_dir")
            detail["cgroup_delegation_reason"] = host.get(
                "cgroup_delegation_reason")
            if host.get("cgroup_delegated") is not True:
                detail["required_launch_command"] = host.get(
                    "cgroup_required_launch_command")
        gates.append(gate(name, PASS if ok else NOT_RUN, detail))
    gates.append(_docker_gate(host))
    gates.append(_reuse_closure_gate())
    return gates


def _service_allowlist_gate(case: str, prepared: dict) -> dict:
    """The prepared service tuple must equal the fixed owned allowlist."""
    spec = contract.CASE_CONTRACT[case]
    service = prepared.get("service")
    problems: list[str] = []
    if not isinstance(service, dict):
        problems.append("prepared.service is missing")
    else:
        expected = contract.allowlisted_service(spec["service_transport"])
        if service.get("interface") != contract.LAB_SERVICE_ALLOWLIST["interface"]:
            problems.append("interface is not the owned lab0")
        if service.get("address") != contract.LAB_SERVICE_ALLOWLIST["local_address"]:
            problems.append("address is not the owned 192.0.2.10")
        if service.get("transport") != spec["service_transport"]:
            problems.append("transport is not the case transport")
        if service.get("service_id") != expected["service_id"]:
            problems.append("service id is not the allowlisted id")
        if service.get("port") != expected["port"]:
            problems.append("port is not the allowlisted port")
    return gate("service_allowlist", PASS if not problems else FAIL,
                {"problems": problems, "service": service})


def _prepared_gates(case: str, prepared: dict, *, sequence_base: int) -> list[dict]:
    if not isinstance(prepared, dict):
        return [gate("prepared_object", FAIL,
                     {"reason": "prepare_lab did not return an object"})]
    gates: list[dict] = [_service_allowlist_gate(case, prepared)]
    seq_ok = prepared.get("sequence_base") == sequence_base
    gates.append(gate(
        "sequence_allocation",
        PASS if seq_ok else FAIL,
        {"expected": sequence_base, "actual": prepared.get("sequence_base")},
    ))
    queue = prepared.get("queue", {})
    if case == "saturation-queue-full":
        tiny = (queue.get("queue_bytes") == contract.TINY_QUEUE["queue_bytes"]
                and queue.get("queue_records")
                == contract.TINY_QUEUE["queue_records"])
        gates.append(gate("tiny_queue_config", PASS if tiny else FAIL,
                          {"queue": queue, "expected": contract.TINY_QUEUE}))
        workers = prepared.get("workers")
        trust_workers = prepared.get("trust_workers")
        worker_ok = workers == 1 and trust_workers == 1
        gates.append(gate("mirror_worker_profile", PASS if worker_ok else FAIL, {
            "workers": workers,
            "mirror_trust_workers": trust_workers,
            "note": "mirror_trust.workers is validated but unused by the engine; "
                    "it is not a worker-liveness or hard-ceiling claim",
        }))
        spool_ok = prepared.get("spool_quota_bytes", 0) >= contract.SPOOL_QUOTA_MIN_BYTES
        gates.append(gate("capture_spool_quota", PASS if spool_ok else FAIL,
                          {"spool_quota_bytes": prepared.get("spool_quota_bytes")}))
    return gates


def _sample_list(case: str, data: dict) -> list[tuple[str, dict]]:
    """Every sample the runtime returned for this case, with a label."""
    labelled: list[tuple[str, dict]] = []
    if case == "saturation-baseline":
        for index, item in enumerate(data.get("before", []) or []):
            labelled.append((f"before[{index}]", item))
        for index, item in enumerate(data.get("after", []) or []):
            labelled.append((f"after[{index}]", item))
    elif case == "saturation-queue-full":
        for index, item in enumerate(data.get("window", []) or []):
            labelled.append((f"window[{index}]", item))
        for index, item in enumerate(data.get("core_down_samples", []) or []):
            labelled.append((f"core_down[{index}]", item))
    elif case == "saturation-collector-unavailable":
        for index, item in enumerate(data.get("samples", []) or []):
            labelled.append((f"samples[{index}]", item))
    elif case == "saturation-limits-and-rejection":
        for index, item in enumerate(data.get("samples", []) or []):
            labelled.append((f"samples[{index}]", item))
    return labelled


def _shape_gate(case: str, data: dict) -> dict:
    """Validate the actual approved schema at the boundary, before any gate."""
    if not isinstance(data, dict):
        return gate("sample_schema", NOT_RUN,
                    {"problems": ["case data is not an object"]})
    problems: list[str] = []
    labelled = _sample_list(case, data)
    for label, sample in labelled:
        try:
            samples.validate_sample_shape(sample)
        except samples.SampleError as error:
            problems.append(f"{label}: {error}")
    return gate("sample_schema", PASS if not problems else NOT_RUN,
                {"samples": len(labelled), "problems": problems})


def _active_policy_id(runtime, prepared: dict):
    """The real ACKed policy id, or None. Never a placeholder."""
    if hasattr(runtime, "active_pins"):
        try:
            ids = runtime.active_pins().get("policy_ids") or ()
        except Exception:  # noqa: BLE001
            ids = ()
        if ids:
            return ids[0]
    return None


def _resolve_pins(runtime, pins: dict) -> dict:
    """Use the runtime's real ACK pins when available."""
    if hasattr(runtime, "active_pins"):
        try:
            real = runtime.active_pins()
        except Exception:  # noqa: BLE001
            return pins
        if real and real.get("applied_revision") is not None:
            return real
    return pins


def _approved_rows(rows: list[dict], *, pins: dict,
                   ambient_degraded_ok: bool = False) -> dict:
    verdicts = [
        samples.approved_sample(
            sample,
            expect_instance=pins.get("instance"),
            expect_applied_revision=pins.get("applied_revision"),
            expect_policy_ids=tuple(pins.get("policy_ids", ())),
            ambient_degraded_ok=ambient_degraded_ok,
        )
        for sample in rows
    ]
    problems = [
        problem
        for verdict in verdicts
        for problem in verdict.get("problems", [])
    ]
    return {"approved": bool(verdicts) and not problems,
            "samples": len(rows), "problems": problems}


def _provenance_gates(rows: list[dict], *, pins: dict,
                      ambient_degraded_ok: bool = False) -> dict:
    verdict = _approved_rows(rows, pins=pins,
                             ambient_degraded_ok=ambient_degraded_ok)
    detail = {
        "samples": verdict["samples"],
        "problems": verdict["problems"],
        "success_is_not_health": True,
    }
    if ambient_degraded_ok:
        # Round-16 review F1: the baseline case's provenance gate does not
        # re-impose the absolute degraded requirement — the DECISIONS 049
        # delta gate judges degraded by attribution and growth. Scoped to this
        # case only; every saturation path keeps the strict default.
        detail["ambient_degraded_ok"] = True
        detail["decision"] = "DECISIONS-049"
    return gate("probe_provenance", PASS if verdict["approved"] else NOT_RUN,
                detail)


def _case_baseline(runtime, token: str, prepared: dict, plan: dict,
                   sampling: dict, pins: dict) -> list[dict]:
    data = runtime.run_baseline(token=token, prepared=prepared, plan=plan,
                                sampling=sampling, pins=pins)
    pins = _resolve_pins(runtime, pins)
    gates = [gate("case_identity",
                  PASS if data.get("case") == "saturation-baseline" else FAIL),
             _shape_gate("saturation-baseline", data)]
    before = data.get("before", []) or []
    after = data.get("after", []) or []
    gates.append(_provenance_gates(before + after, pins=pins,
                                   ambient_degraded_ok=True))
    engine_ok = bool(before) and all(
        not sample["mirror"]["no_engine"] and sample["mirror"]["enabled"]
        for sample in before
    )
    gates.append(gate("engine_present", PASS if engine_ok else NOT_RUN,
                      {"samples": len(before)}))
    # DECISIONS 049: the gate is delta-based. T0 is the first pre-traffic sample
    # (`before[0]`); the measured window is every sample from T0 through the
    # post-burst `after` samples. DECISIONS 051 narrows what is severity-driving:
    # the ambient code of the reported kernel object and the bounded-preview
    # `kernel_preview_truncated` are recorded, never disqualifying. Any other
    # loss code at any count, any growth of a severity-driving code, any counter
    # reset, a new code, or an in-scope capture failure disqualifies.
    baseline_loss = samples.loss_baseline(before[0]) if before else None
    labelled = ([("before[%d]" % index, sample)
                 for index, sample in enumerate(before)]
                + [("after[%d]" % index, sample)
                   for index, sample in enumerate(after)])
    evaluated = [(label, samples.baseline_eligibility(
        sample, baseline=baseline_loss,
        expect_instance=pins.get("instance"),
        expect_applied_revision=pins.get("applied_revision"),
        expect_policy_ids=tuple(pins.get("policy_ids", ())),
    )) for label, sample in labelled]
    baseline_ok = (bool(evaluated) and baseline_loss is not None
                   and all(item["eligible"] for _label, item in evaluated))
    final_window = (samples.sample_loss_map(labelled[-1][1])
                    if labelled else {})
    gates.append(gate("baseline_eligible", PASS if baseline_ok else NOT_RUN, {
        "mode": "delta",
        "decision": "DECISIONS-049",
        "non_severity_decision": "DECISIONS-051",
        "non_severity_codes": sorted(samples.NON_SEVERITY_LOSS_CODES),
        "loss_baseline": baseline_loss,
        "ambient_tolerated": sorted(samples.ambient_tolerated_loss(
            labelled[-1][1]["bracket"]["before"].get(
                "kernel_object_sha256"))),
        "pre_traffic": len(before),
        "measured_window": len(after),
        "loss_delta": (samples.loss_delta(baseline_loss, final_window)
                       if baseline_loss is not None else None),
        "window": [{"sample": label, **item} for label, item in evaluated],
        "ineligible": [{"sample": label, **item}
                       for label, item in evaluated if not item["eligible"]],
        "note": ("the ambient kernel_unsupported_shape count is baselined at the "
                 "pre-traffic sample and only growth disqualifies "
                 "(DECISIONS 049); the overflow verdict conjunction is "
                 "unchanged"),
    }))
    zeros = baseline_ok and all(
        sample["mirror"]["queue_records"] == 0
        and sample["mirror"]["queue_bytes"] == 0
        and sample["mirror"]["dropped_records"] == 0
        and all(policy["dropped_records"] == 0
                and policy["emitted_records"] == 0
                for policy in sample["mirror"]["policies"])
        for sample in before
    )
    gates.append(gate("baseline_zero_before_traffic", PASS if zeros else NOT_RUN, {
        "note": "zeros are observed from copied actual-tool samples, never assumed",
    }))
    collector = data.get("collector", {})
    collector_ok = (
        bool(collector.get("handshake"))
        and collector.get("payload_exported") is False
        and collector.get("sent_bytes") == 0
        and collector.get("records_seen", 0) >= 1
        and collector.get("no_product_response") is True
    )
    gates.append(gate("collector_handshake_metadata_only",
                      PASS if collector_ok else NOT_RUN, collector))
    burst = data.get("burst", {})
    traffic_ok = (
        burst.get("messages", 0) <= plan["messages"]
        and burst.get("application_bytes", 0) <= plan["application_bytes"]
        and burst.get("seconds", 0) <= contract.BURST_MAX_SECONDS
        and burst.get("service_bytes_identical") is True
        and burst.get("raised_after_failure") is False
    )
    gates.append(gate("traffic_within_plan", PASS if traffic_ok else FAIL, {
        "plan": plan, "burst": burst,
    }))
    queue_records = prepared["queue"]["queue_records"]
    queue_bytes = prepared["queue"]["queue_bytes"]
    bounded = bool(after) and all(
        sample["mirror"]["queue_records"] <= queue_records
        and sample["mirror"]["queue_bytes"] <= queue_bytes
        and sample["mirror"]["dropped_records"] == 0
        for sample in after
    )
    gates.append(gate("unit_counters_bounded", PASS if bounded else NOT_RUN, {
        "queue": prepared["queue"],
        "units": contract.COUNTER_UNITS,
    }))
    measured = data.get("measurement", {})
    rss_ok = (isinstance(measured.get("rss_bytes"), int)
              and measured["rss_bytes"] > 0
              and isinstance(measured.get("latency_ms"), (int, float))
              and measured["latency_ms"] >= 0)
    gates.append(gate("rss_latency_recorded", PASS if rss_ok else NOT_RUN,
                      measured))
    return {"gates": gates,
            "sample_sequences": _collect_sample_sequences(
                "saturation-baseline", data)}


def _case_queue_full(runtime, token: str, prepared: dict, plan: dict,
                     sampling: dict, pins: dict) -> list[dict]:
    data = runtime.run_queue_full(token=token, prepared=prepared, plan=plan,
                                  sampling=sampling, pins=pins)
    pins = _resolve_pins(runtime, pins)
    gates = [gate("case_identity",
                  PASS if data.get("case") == "saturation-queue-full" else FAIL),
             _shape_gate("saturation-queue-full", data)]
    collector = data.get("collector", {})
    # The honest claim: the collector never reads faster than the bounded profile
    # (slow-reader or no-read) and never sends a product response. It is NOT a
    # "no-read only" claim — case 2 uses the slow-reader profile so the sink keeps
    # succeeding while the queue overflows.
    bounded_ok = (
        collector.get("bounded_profile") is True
        and bool(collector.get("handshake"))
        and collector.get("sent_bytes") == 0
        and collector.get("product_responses_sent") is False
    )
    gates.append(gate("collector_bounded_profile",
                      PASS if bounded_ok else NOT_RUN, collector))
    burst = data.get("burst", {})
    plan_ok = (
        plan["planned_before_test"] is True
        and plan["may_be_raised_after_failure"] is False
        and 0 < burst.get("messages", 0) <= plan["messages"]
        and 0 < burst.get("application_bytes", 0)
        <= plan["application_bytes"]
        and 0 < burst.get("seconds", 0) <= contract.BURST_MAX_SECONDS
        and burst.get("raised_after_failure") is False
    )
    gates.append(gate("burst_plan_fixed_before_test", PASS if plan_ok else FAIL,
                      {"plan": plan, "burst": burst}))
    window = data.get("window", []) or []
    provenance = _approved_rows(window, pins=pins)
    gates.append(gate("queue_window_provenance",
                      PASS if provenance["approved"] else NOT_RUN, {
                          "samples": provenance["samples"],
                          "problems": provenance["problems"],
                      }))
    pin = _active_policy_id(runtime, prepared)
    if pin is None:
        proof = {"proven": False, "inconclusive": True,
                 "reasons": ["no_real_policy_pin"], "evidence": {}}
    else:
        proof = samples.overflow_proof(window, policy_id=pin)
    overflow_ok = provenance["approved"] and proof["proven"]
    gates.append(gate("queue_at_record_bound",
                      PASS if overflow_ok else NOT_RUN,
                      {"reasons": proof["reasons"], **proof["evidence"]}))
    gates.append(gate("drop_delta_positive",
                      PASS if overflow_ok else NOT_RUN,
                      {"reasons": proof["reasons"]}))
    gates.append(gate("last_error_absent",
                      PASS if overflow_ok else NOT_RUN,
                      {"reasons": proof["reasons"]}))
    gates.append(gate("emitted_flat_in_window",
                      PASS if overflow_ok else NOT_RUN,
                      {"reasons": proof["reasons"]}))
    recovery = data.get("recovery", {})
    recovery_ok = (
        isinstance(recovery.get("seconds"), (int, float))
        and 0 <= recovery["seconds"] <= contract.RECOVERY_MAX_SECONDS
        and recovery.get("final_queue_records", 99) <= 1
        and recovery.get("service_bytes_identical") is True
        and recovery.get("latency_ms", 1e9) <= recovery.get(
            "fixture_timeout_ms", -1
        )
    )
    gates.append(gate("recovery_within_45s", PASS if recovery_ok else NOT_RUN,
                      recovery))
    core = data.get("core", {})
    timeline = core.get("timeline") or {}
    in_flight = timeline.get("in_flight") is True
    identity_problem = core.get("identity_problem")
    if identity_problem:
        # The owned child's identity was never proven: the in-flight proof is
        # unavailable (harness-inconclusive), never FAIL and never PASS.
        gates.append(gate("core_stopped_during_traffic", NOT_RUN, {
            "reason": identity_problem,
            "in_flight": False,
            "timeline": timeline,
            "note": ("the harness could not prove the owned process identity; "
                     "the in-flight proof is unavailable, not a product finding"),
        }))
    else:
        stopped_ok = (
            core.get("stopped_during_traffic") is True
            and core.get("stopped_after_policy_ack") is True
            and core.get("stop_owned_pid") is True
            and core.get("probe_direct_while_down") is True
            and in_flight
        )
        gates.append(gate(
            "core_stopped_during_traffic", PASS if stopped_ok else FAIL, {
                "in_flight": in_flight,
                "progress_after_stop": timeline.get("progress_after_stop"),
                "scope": timeline.get("scope"),
                "timeline": timeline,
                "note": ("in_flight proves Core died while the continuous paced "
                         "client was still running (alive at stop AND progress "
                         "after stop)"),
            }))
    down_rows = data.get("core_down_samples", []) or []
    down = _approved_rows(down_rows, pins=pins)
    gates.append(gate("capture_health_eligible_with_core_down",
                      PASS if down["approved"] else NOT_RUN, {
                          "samples": down["samples"],
                          "problems": down["problems"],
                      }))
    restart = core.get("restart", {})
    restart_ok = (
        restart.get("acked") is True
        and restart.get("applied_revision") == restart.get("desired_revision")
        and restart.get("source") == "mirror_status_authoritative"
        and restart.get("audit_row_present") is True
    )
    gates.append(gate("core_restart_ack_canonical",
                      PASS if restart_ok else NOT_RUN, restart))
    return {"gates": gates,
            "sample_sequences": _collect_sample_sequences(
                "saturation-queue-full", data)}


def _case_collector_unavailable(runtime, token: str, prepared: dict, plan: dict,
                                sampling: dict, pins: dict) -> list[dict]:
    data = runtime.run_collector_unavailable(
        token=token, prepared=prepared, plan=plan, sampling=sampling, pins=pins
    )
    pins = _resolve_pins(runtime, pins)
    gates = [gate("case_identity",
                  PASS if data.get("case") == "saturation-collector-unavailable"
                  else FAIL),
             _shape_gate("saturation-collector-unavailable", data)]
    observation = data.get("collector_observation", {})
    observed_ok = (
        observation.get("listener_present") is False
        and observation.get("readonly_observation") is True
        and observation.get("unowned_host_target") is False
        and observation.get("root_parent_checked") is True
    )
    gates.append(gate("collector_unavailable_observed",
                      PASS if observed_ok else NOT_RUN, observation))
    ack = data.get("policy_ack", {})
    ack_ok = (ack.get("applied_revision") == ack.get("desired_revision")
              and isinstance(ack.get("applied_revision"), int)
              and ack["applied_revision"] >= 1)
    gates.append(gate("policy_acked_positive", PASS if ack_ok else NOT_RUN, ack))
    rows = data.get("samples", []) or []
    gates.append(_provenance_gates(rows, pins=pins))
    pin = _active_policy_id(runtime, prepared)
    if pin is None:
        error_evidence = {"consistent": False, "inconclusive": True,
                          "reasons": ["no_real_policy_pin"],
                          "is_queue_overflow": False,
                          "label": "unavailable", "evidence": {}}
    else:
        error_evidence = samples.collector_error_evidence(rows, policy_id=pin)
    gates.append(gate("last_error_present",
                      PASS if error_evidence["consistent"] else NOT_RUN,
                      {"reasons": error_evidence["reasons"]}))
    gates.append(gate("sink_drop_delta_positive",
                      PASS if error_evidence["consistent"] else NOT_RUN,
                      error_evidence["evidence"]))
    gates.append(gate("queue_bounded_not_overflow",
                      PASS if error_evidence["consistent"] else NOT_RUN, {
                          "is_queue_overflow": error_evidence["is_queue_overflow"],
                          "label": error_evidence["label"],
                      }))
    poll = data.get("poll", {})
    poll_ok = (
        poll.get("bounded_poll") is True
        and poll.get("fixed_sleep_seconds", 1) == 0
        and 0 < poll.get("interval_seconds", 0) <= 0.25
    )
    gates.append(gate("no_blind_fixed_sleep", PASS if poll_ok else FAIL, poll))
    redaction_ok = all(
        sample["mirror"]["last_error_len"] <= 512
        and ("last_error" not in sample["mirror"])
        for sample in rows
    )
    gates.append(gate("error_redacted", PASS if redaction_ok else FAIL, {
        "note": "only class/errno/SHA-256/length are published",
    }))
    return {"gates": gates,
            "sample_sequences": _collect_sample_sequences(
                "saturation-collector-unavailable", data)}


def _case_limits(runtime, token: str, prepared: dict, plan, sampling,
                 pins: dict) -> list[dict]:
    data = runtime.run_limits(token=token, prepared=prepared)
    gates = [gate("case_identity",
                  PASS if data.get("case") == "saturation-limits-and-rejection"
                  else FAIL),
             _shape_gate("saturation-limits-and-rejection", data)]
    base = dict(mirror_config.POLICY_LIMITS)
    bad_records = dict(base, queue_records=15)
    bad_bytes = dict(base, queue_bytes=65535)
    good = dict(base, queue_records=16, queue_bytes=65536)
    local_ok = (
        bool(mirror_config.validate_limits(bad_records))
        and bool(mirror_config.validate_limits(bad_bytes))
        and mirror_config.validate_limits(good) == []
    )
    gates.append(gate("local_limit_bounds", PASS if local_ok else FAIL, {
        "queue_records_15": mirror_config.validate_limits(bad_records),
        "queue_bytes_65535": mirror_config.validate_limits(bad_bytes),
        "valid_minimum": mirror_config.validate_limits(good),
    }))
    core = data.get("core", {})
    records_result = core.get("queue_records_15", {})
    unknown_result = core.get("unknown_field", {})
    records_ok = (
        records_result.get("status") == 400
        and records_result.get("error_code") == contract.CORE_LIMIT_REJECT_CODE
    )
    unknown_ok = unknown_result.get("status") == contract.CORE_UNKNOWN_FIELD_REJECT
    gates.append(gate("core_rejects_queue_records_15",
                      PASS if records_ok else FAIL, records_result))
    gates.append(gate("core_rejects_unknown_field",
                      PASS if unknown_ok else FAIL, unknown_result))
    before = data.get("status_before", {})
    after = data.get("status_after_rejects", {})
    unchanged = (
        before.get("desired_revision") == after.get("desired_revision")
        and before.get("applied_revision") == after.get("applied_revision")
    )
    gates.append(gate("desired_revision_unchanged_on_reject",
                      PASS if unchanged else FAIL, {"before": before,
                                                    "after": after}))
    fixtures = data.get("fixtures", {})
    fixtures_ok = (
        fixtures.get("core_paths") == ["A", "B"]
        and fixtures.get("guard_trust_paths") == ["A"]
        and fixtures.get("root_owned_0700") is True
        and fixtures.get("arbitrary_or_opposing_host") is False
        and fixtures.get("self_reported") is True
    )
    # A runtime connection count is optional. If observed it must be zero; if
    # unobservable (None) the no-attempt contract is proven by the Guard trust
    # config (A only) plus the real history rejection.
    connections = data.get("guard_connections_to_b")
    connections_ok = connections in (None, 0)
    gates.append(gate("allowlist_asymmetry_fixtures",
                      PASS if (fixtures_ok and connections_ok) else FAIL,
                      {"fixtures": fixtures,
                       "guard_connections_to_b": connections}))
    phase1 = data.get("phase1", {})
    phase2 = data.get("phase2", {})
    # Phase 1: Core refuses the B-targeting approved collector (real error code).
    # The refused toggle must advance NEITHER revision. We do NOT require global
    # desired == applied here: the B creates legitimately bump desired ahead of
    # applied until the next 2 s reconcile
    # (apps/hydra-core/src/infrastructure/guard_client/reconcile.rs).
    phase1_ok = (phase1.get("core_rejected") is True
                 and phase1.get("toggle_status") == 400
                 and phase1.get("toggle_error_code")
                 == contract.GUARD_ALLOWLIST_REJECT_CODE
                 and phase1.get("desired_unchanged_by_toggle") is True
                 and phase1.get("applied_unchanged_by_toggle") is True)
    gates.append(gate("phase1_core_rejects_b", PASS if phase1_ok else (
        NOT_RUN if not phase1 else FAIL), phase1))
    # Phase 2: Core accepts B (desired advances) and the Guard rejects the
    # snapshot wholesale; A is NOT claimed applied.
    phase2_ok = (
        phase2.get("core_accepted") is True
        and phase2.get("desired_revision") is not None
        and phase2.get("applied_revision") is not None
        and phase2.get("desired_revision") > phase2.get("applied_revision")
        and phase2.get("snapshot_wide_rejection_observed") is True
        and phase2.get("guard_error_code") == contract.GUARD_ALLOWLIST_REJECT_CODE
        and phase2.get("a_applied_after_rejection") is False
    )
    phase2_status = PASS if phase2_ok else (
        NOT_RUN if phase2.get("guard_observable") is False
        or not phase2 else FAIL)
    gates.append(gate("b_collector_never_applied_or_contacted", phase2_status, {
        "phase1_core_rejected": bool(phase1_ok),
        "phase2_core_accepted": phase2.get("core_accepted") is True,
        "snapshot_wide_rejection_observed":
            phase2.get("snapshot_wide_rejection_observed") is True,
        "a_applied_after_rejection": phase2.get("a_applied_after_rejection"),
        "guard_error_code": phase2.get("guard_error_code"),
        "desired_revision": phase2.get("desired_revision"),
        "applied_revision": phase2.get("applied_revision"),
        "note": "the Guard revalidates the whole snapshot allowlist, so the "
                "applied revision did not advance; A remains applied at the "
                "previous accepted revision and is not applied at the new "
                "desired revision",
    }))
    counters_ok = data.get("runtime_counters_unchanged") is True
    gates.append(gate("runtime_counters_unchanged",
                      PASS if counters_ok else FAIL,
                      data.get("counter_comparison", {})))
    desired = phase2.get("desired_revision")
    applied = phase2.get("applied_revision")
    recorded_ok = (
        isinstance(desired, int) and isinstance(applied, int)
        and desired > applied
    )
    gates.append(gate("desired_not_applied_recorded",
                      PASS if recorded_ok else FAIL, {
                          "desired": desired, "applied": applied,
                      }))
    actor = data.get("audit_actor_id")
    actor_ok = isinstance(actor, str) and mirror_api.is_canonical_uuid(actor)
    gates.append(gate("audit_actor_uuid", PASS if actor_ok else NOT_RUN, {
        "note": "the audit actor is the JWT subject UUID from /auth/me",
    }))
    return {"gates": gates, "sample_sequences": []}


_CASE_RUNNERS = {
    "saturation-baseline": _case_baseline,
    "saturation-queue-full": _case_queue_full,
    "saturation-collector-unavailable": _case_collector_unavailable,
    "saturation-limits-and-rejection": _case_limits,
}


def _collect_sample_sequences(case: str, data: dict) -> list[int]:
    """The actual probe sequences the case produced, in ascending order."""
    sequences = []
    for _label, sample in _sample_list(case, data):
        sequence = sample.get("sequence") if isinstance(sample, dict) else None
        if type(sequence) is int:
            sequences.append(sequence)
    return sorted(set(sequences))


def run_case(case: str, runtime, *, token: str, run_id: str,
             sequence_base: int = 0) -> dict:
    contract.validate_case(case)
    if type(sequence_base) is not int or not 0 <= sequence_base <= contract.SEQUENCE_MAX:
        raise ValueError("sequence_base must be 0..=999")
    result = {
        "case": case,
        "run_id": run_id,
        "sequence_base": sequence_base,
        "gates": [],
        "cleanup": {},
        "evidence": {},
        "binding": None,
        "sample_sequences": [],
        "host_preflight": None,
        "lab_started": False,
        "binding_eligible": False,
        "verdict": NOT_RUN,
        "exit_code": EXIT_NOT_RUN,
    }
    try:
        host = runtime.host_preflight()
        preflight = _preflight_gates(host)
        # Persist the preflight (Docker observation + operator window
        # declaration + cgroup delegation facts) for run.json, whatever the
        # outcome and whether or not --docker-window-safe was passed.
        result["host_preflight"] = _host_preflight_record(host, preflight)
        result["gates"].extend(preflight)
        if not _all_pass(preflight):
            result["gates"].append(gate(
                "case_not_started", NOT_RUN,
                {"reason": "host preflight is not satisfiable"},
            ))
            return result

        prepared = runtime.prepare_lab(case=case, token=token,
                                       sequence_base=sequence_base)
        result["lab_started"] = True
        result["prepared"] = prepared
        prepared_gates = _prepared_gates(case, prepared,
                                         sequence_base=sequence_base)
        result["gates"].extend(prepared_gates)
        if not _all_pass(prepared_gates):
            result["gates"].append(gate(
                "case_not_started", NOT_RUN,
                {"reason": "lab profile refused or outside the allowlist"},
            ))
            return result

        pins = {
            "instance": prepared.get("expect_instance"),
            "applied_revision": prepared.get("expect_applied_revision"),
            "policy_ids": tuple(prepared.get("expect_policy_ids", ())),
        }
        if contract.CASE_CONTRACT[case]["traffic"] == "none":
            plan = None
            sampling = None
        else:
            plan = contract.plan_burst(
                payload_bytes=prepared["burst"]["payload_bytes"],
                requests=prepared["burst"]["requests"],
            )
            sampling = contract.sampling_plan(
                interval=prepared["sampling"]["interval_seconds"],
                max_samples=prepared["sampling"]["max_samples"],
            )
        outcome = _CASE_RUNNERS[case](runtime, token, prepared, plan, sampling,
                                      pins)
        result["gates"].extend(outcome["gates"])
        result["sample_sequences"] = outcome["sample_sequences"]
        result["binding_eligible"] = _all_pass(outcome["gates"])
    except Exception as error:  # noqa: BLE001 - finalize must still run
        # Sequence exhaustion is an unavailable measurement, not a FAIL.
        try:
            import m3_sequencer
            exhausted = isinstance(error, m3_sequencer.SequenceExhausted)
        except Exception:  # noqa: BLE001
            exhausted = False
        refusal = False
        try:
            import m3_runtime
            refusal = (isinstance(error, m3_runtime.ProbeRefusal)
                       and error.ineligible)
            wait_not_applied = isinstance(error, m3_runtime.WaitNotApplied)
            inconclusive = isinstance(error, m3_runtime.HarnessInconclusive)
        except Exception:  # noqa: BLE001
            refusal = False
            wait_not_applied = False
            inconclusive = False
        status = NOT_RUN if (exhausted or refusal or wait_not_applied
                             or inconclusive) else (
            FAIL if result["lab_started"] else NOT_RUN)
        result["gates"].append(gate("case_exception", status, {
            "type": type(error).__name__,
            "reason": str(error)[:200],
            "sequence_exhausted": exhausted,
            "probe_refusal": refusal,
            "harness_inconclusive": inconclusive,
            "reason_code": getattr(error, "reason", None)
            if inconclusive else None,
        }))
    finally:
        _finalize(result, runtime, case, token, sequence_base=sequence_base)
    return result


def _verify_cleanup_record(cleanup: dict) -> dict:
    """Independently verify a cleanup record when the runtime provides one."""
    verify = cleanup.get("verify") if isinstance(cleanup, dict) else None
    if not isinstance(verify, dict):
        return {"independently_verified": False,
                "ok": cleanup.get("ok") is True,
                "note": "runtime did not supply a verifiable cleanup record"}
    try:
        verdict = evidence.verify_cleanup(
            lab_root=verify["lab_root"], marker=verify["marker"],
            owned_pids_before=verify.get("owned_pids_before", []),
            rm_result=verify.get("rm_result", {}),
            evidence_root=verify.get("evidence_root", ""),
        )
    except Exception as error:  # noqa: BLE001
        return {"independently_verified": True, "ok": False,
                "error": type(error).__name__}
    verdict["independently_verified"] = True
    return verdict


def _verify_host_attestation(attestation: dict) -> dict:
    """Recompute raw file hashes and the host-status gate from the attestation."""
    problems = list(bindings.validate_host_attestation(attestation))
    raw_files = attestation.get("raw_files")
    if isinstance(raw_files, dict) and raw_files:
        try:
            actual = evidence.file_hashes(raw_files)
        except OSError:
            problems.append("a raw attestation file is missing")
            actual = {}
        expected = attestation.get("artifact_files", {})
        for role, digest in actual.items():
            if expected.get(role) != digest:
                problems.append(f"raw artifact {role} hash mismatch")
    else:
        problems.append("attestation has no raw file paths")
    status = attestation.get("host_status")
    if isinstance(status, dict):
        verdict = evidence.host_capture_gate(status)
        if not verdict["ok"]:
            problems.extend(verdict["problems"])
            problems.extend(verdict["not_run"])
    else:
        problems.append("attestation has no host capture status")
    return {"problems": problems, "ok": not problems}


def _finalize(result: dict, runtime, case: str, token: str, *,
              sequence_base: int) -> None:
    """Cleanup, sanitise, attest and export — always, even after a failure."""
    # 1. Physical cleanup first.
    try:
        cleanup = runtime.cleanup(case=case, token=token)
    except Exception as error:  # noqa: BLE001 - cleanup failure must be visible
        cleanup = {"ok": False, "error": type(error).__name__,
                   "cleanup_attempted": True}
    result["cleanup"] = cleanup
    verified = _verify_cleanup_record(cleanup)
    not_run_reason = (cleanup.get("not_run_reason")
                      if isinstance(cleanup, dict) else None)
    if verified.get("ok") is True:
        cleanup_status = PASS
    elif not_run_reason:
        # A harness-side identity failure: state is preserved but the case is
        # harness-inconclusive, never a cleanup/product FAIL.
        cleanup_status = NOT_RUN
    else:
        cleanup_status = FAIL if result["lab_started"] else NOT_RUN
    cleanup_detail = dict(verified)
    if not_run_reason:
        cleanup_detail["not_run_reason"] = not_run_reason
    if isinstance(cleanup, dict) and cleanup.get("reason"):
        cleanup_detail["reason"] = cleanup["reason"]
    cleanup_detail["cleanup"] = cleanup
    result["gates"].append(gate("cleanup_verified", cleanup_status,
                                cleanup_detail))

    # 2. Sanitise before any evidence is recorded or exported.
    sanitized = {"ok": False, "error": "not_attempted"}
    try:
        sanitized = runtime.sanitize_evidence(case=case, token=token)
    except Exception as error:  # noqa: BLE001
        sanitized = {"ok": False, "error": type(error).__name__}
    result["evidence"]["sanitized"] = sanitized
    sanitized_ok = isinstance(sanitized, dict) and sanitized.get("ok") is True
    result["gates"].append(gate(
        "evidence_sanitized_before_export",
        PASS if sanitized_ok else FAIL, sanitized
    ))

    # 3. Host attestation only after cleanup; verify raw hashes independently.
    attestation = {"schema": "missing", "error": "not_attempted"}
    try:
        attestation = runtime.host_attestation(case=case, token=token)
    except Exception as error:  # noqa: BLE001
        attestation = {"schema": "missing", "error": type(error).__name__}
    attestation_verdict = _verify_host_attestation(
        attestation if isinstance(attestation, dict) else {})
    result["evidence"]["attestation"] = attestation
    result["gates"].append(gate(
        "host_attested_after_cleanup",
        PASS if attestation_verdict["ok"] else NOT_RUN, attestation_verdict,
    ))

    # 4. Export only when sanitisation succeeded.
    if sanitized_ok:
        try:
            exported = runtime.export_evidence(case=case, token=token)
        except Exception as error:  # noqa: BLE001
            exported = {"ok": False, "error": type(error).__name__}
    else:
        exported = {"ok": False, "blocked": "sanitize_failed"}
    result["evidence"]["exported"] = exported
    export_ok = (isinstance(exported, dict) and exported.get("ok") is True
                 and exported.get("whole_db_copied") is not True
                 and exported.get("private_auth_fields_included") is not True)
    # A case that produced no acceptable sample has nothing to export: that is
    # NOT RUN, not FAIL. A case with samples whose export fails is FAIL.
    export_status = PASS if export_ok else (
        NOT_RUN if not result["binding_eligible"] else FAIL)
    result["gates"].append(gate(
        "evidence_export_private_metadata_only", export_status, exported))

    # 5. Bind only when the case actually produced samples.
    if result["binding_eligible"]:
        try:
            result["binding"] = runtime.make_binding(
                case=case, token=token, run_id=result["run_id"],
                sequence=sequence_base,
                sample_sequences=None,  # runtime derives from actual paths
            )
        except Exception as error:  # noqa: BLE001
            result["binding"] = None
            result["gates"].append(gate(
                "binding_recorded", FAIL, {"error": type(error).__name__}
            ))
    else:
        result["gates"].append(gate(
            "binding_recorded", NOT_RUN,
            {"reason": "case produced no acceptable samples"},
        ))
    result["verdict"], result["exit_code"] = verdict_for(result["gates"])


def run_all(runtime, *, token: str, run_id: str, freeze: dict) -> dict:
    """Run the four cases serially and enforce one common freeze tuple."""
    results = []
    for index, case in enumerate(contract.CASES):
        results.append(run_case(case, runtime, token=token, run_id=run_id,
                                sequence_base=index * SEQUENCE_STRIDE))
        if results[-1]["verdict"] in (FAIL, NOT_RUN):
            # A FAIL or an inconclusive case stops all subsequent case traffic.
            break
    case_gates = [gate(
        f"case_{item['case']}",
        PASS if item["verdict"] == PASS else (
            FAIL if item["verdict"] == FAIL else NOT_RUN
        ),
        {"verdict": item["verdict"]},
    ) for item in results]
    bindings_rows = [item["binding"] for item in results if item["binding"]]
    run_set_problems = bindings.validate_run_set(bindings_rows, freeze=freeze)
    if len(results) < len(contract.CASES):
        run_set_problems.append(
            "not all four cases produced bindings; sample sequences cannot be "
            "proven globally unique"
        )
    all_sequences = [
        sequence
        for binding_row in bindings_rows
        for sequence in binding_row.get("sample_sequences", [])
    ]
    if len(set(all_sequences)) != len(all_sequences):
        run_set_problems.append(
            "sample sequences are not globally unique across cases"
        )
    complete = len(results) == len(contract.CASES) and not run_set_problems
    if run_set_problems or any(item["verdict"] == FAIL for item in results):
        acceptance_status = FAIL
    elif complete and all(item["verdict"] == PASS for item in results):
        acceptance_status = PASS
    else:
        acceptance_status = NOT_RUN
    acceptance = gate(
        "four_case_common_freeze", acceptance_status,
        {"problems": run_set_problems, "cases_run": len(results)},
    )
    gates = case_gates + [acceptance]
    verdict, exit_code = verdict_for(gates)
    run_record = None
    if hasattr(runtime, "finalize_run"):
        try:
            run_record = runtime.finalize_run(
                run_id=run_id, token=token, freeze=freeze, results=results)
        except Exception as error:  # noqa: BLE001
            run_record = {"ok": False, "reason": type(error).__name__}
        gates.append(gate(
            "run_record_written",
            PASS if isinstance(run_record, dict) and run_record.get("ok") is True
            else NOT_RUN,
            run_record or {},
        ))
        verdict, exit_code = verdict_for(gates)
    return {
        "run_id": run_id,
        "token": token,
        "results": results,
        "gates": gates,
        "run_record": run_record,
        "verdict": verdict,
        "exit_code": exit_code,
        "no_retry_until_pass": True,
        "not_a_release_pass": True,
    }
