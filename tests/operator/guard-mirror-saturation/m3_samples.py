#!/usr/bin/env python3
"""Strict ingestion and gate evaluation for actual approved-probe samples.

The key sets below are transcribed from the approved probe's authoritative
``schema/measurement.schema.json`` and ``schema/error.schema.json``. They are not
invented: an extra key is refused exactly as the schema's
``additionalProperties: false`` would refuse it, and a missing key is refused.

No sample is generated here. Tests load the probe's own synthetic examples or a
hand-built production-shaped object and must name it ``synthetic``.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

import m3_contract as contract

TOP_KEYS = {
    "probe_protocol_version", "schema", "success", "status", "sequence",
    "observed_at", "caller_euid", "peer_euid", "peer_euid_source",
    "allowed_core_uid", "least_privilege_claim", "request_socket_path", "rpc",
    "timing", "provenance", "expect", "bracket", "capture_health", "m3_gate",
    "mirror", "interpretation", "units",
}
RPC_KEYS = {"calls", "status", "code", "category"}
TIMING_KEYS = {"status_before_ms", "mirror_status_ms", "status_after_ms",
               "total_ms"}
PROVENANCE_KEYS = {"job", "source", "probe_binary_sha256", "guard_build_version"}
EXPECT_KEYS = {"instance", "instance_match", "applied_revision",
               "applied_revision_match", "policy_ids", "policy_ids_match"}
BRACKET_KEYS = {"consistent", "before", "after", "capture_advanced"}
IDENTITY_KEYS = {
    "instance_id", "epoch_id", "epoch_present", "spool_epoch_id",
    "kernel_object_sha256", "kernel_available", "mode",
    "supported_inspection_modes", "applied_services_revision",
    "applied_mirror_revision", "mirror_enabled", "capture_durable",
    "build_version", "spool_bytes", "dropped_events", "durable_sequence",
    "capture",
}
CAPTURE_KEYS = {
    "halted", "degraded", "acked_floor", "ack_within_durable", "abi_version",
    "tcx_probe", "cleanup_verified", "spool_path_hash_present",
    "attachment_count", "loss", "loss_count", "loss_truncated",
    "loss_omitted_count", "loss_recognized_count", "loss_unrecognized_count",
    "completeness",
}
LOSS_ENTRY_KEYS = {"code", "code_sha256", "count", "recognized"}
CAPTURE_ADVANCED_KEYS = {
    "spool_bytes_before", "spool_bytes_after", "spool_bytes_increased",
    "dropped_events_before", "dropped_events_after", "dropped_events_increased",
    "durable_sequence_before", "durable_sequence_after",
    "durable_sequence_increased", "loss_entries_before", "loss_entries_after",
    "loss_entries_increased",
}
CAPTURE_HEALTH_KEYS = {
    "healthy", "health", "completeness", "reasons", "halted", "degraded",
    "loss_entries", "loss_truncated", "loss_omitted_count",
    "loss_unrecognized_count", "ack_within_durable_before",
    "ack_within_durable_after",
}
M3_GATE_KEYS = {"eligible_for_baseline", "reasons"}
MIRROR_KEYS = {
    "applied_revision", "enabled", "no_engine", "queue_bytes", "queue_records",
    "dropped_records", "policy_count", "policies", "destinations",
    "destinations_note", "reason_counts_unavailable", "consistency",
    "last_error_present", "last_error_class", "last_error_os_error",
    "last_error_sha256", "last_error_len",
}
POLICY_KEYS = {
    "id", "enabled", "applied_revision", "state", "queue_bytes",
    "queue_records", "emitted_records", "emitted_bytes", "dropped_records",
    "filtered_records", "last_error_present", "last_error_class",
    "last_error_os_error", "last_error_sha256", "last_error_len",
}
CONSISTENCY_KEYS = {
    "mirror_revision_matches_status_before",
    "mirror_revision_matches_status_after", "mirror_enabled_matches_status",
    "atomic_snapshot",
}
INTERPRETATION_KEYS = {
    "snapshot", "policy_counters", "global_dropped_records", "destinations",
    "reason_counts", "capture_loss_aggregation", "success_semantics",
}
UNITS_KEYS = {"timing", "mirror", "capture"}
UNITS_MIRROR_KEYS = {
    "applied_revision", "queue_bytes", "queue_records", "emitted_records",
    "emitted_bytes", "dropped_records", "filtered_records",
}
UNITS_CAPTURE_KEYS = {"spool_bytes", "dropped_events", "durable_sequence",
                      "acked_floor", "loss"}
ERROR_KEYS = {"success", "error"}
ERROR_BODY_KEYS = {"category", "code"}

LOSS_REASONS = {
    "admission_oversize", "admission_queue_full", "admission_busy",
    "admission_quota_full",
    "history_rejected", "mirror_dropped", "dropped_flow_events",
    "userspace_stale_scope", "userspace_decode_rejected",
    "userspace_unsupported_shape", "kernel_scope_miss",
    "kernel_unsupported_shape", "kernel_config_invalid",
    "kernel_reserve_failed", "kernel_preview_truncated",
    "kernel_payload_read_failed", "kernel_ambient_non_ip",
}
ERROR_CATEGORIES = {
    "usage", "socket_path", "output_path", "socket_filesystem", "connect",
    "rpc", "status", "expectation", "bracket", "capture", "output", "internal",
}
LAST_ERROR_CLASSES = {
    "none", "collector_deadline", "collector_io_os_error", "collector_other",
    "collector_unavailable", "engine_other", "unrecognized",
}
POLICY_STATES = {"applied", "pending", "error", "disabled"}
TCX_PROBES = {"unspecified", "unsupported", "failed", "ok", "unknown"}
HEALTH_VALUES = {"healthy", "degraded", "incomplete", "halted"}
COMPLETENESS = {"complete_for_scope", "partial"}
CAPTURE_REASONS = {
    "capture_degraded", "capture_loss_recorded", "loss_map_truncated",
    "loss_reason_unrecognized", "ack_ahead_of_durable_observed",
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_OBSERVED = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"\.[0-9]{3}Z$"
)
_UUID = re.compile(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})?$"
)
_SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_BUILD = re.compile(r"^[A-Za-z0-9._/+:-]{0,64}$")


class SampleError(ValueError):
    """A sample that is not the actual approved shape (never a gate verdict)."""


def _fail(where: str, message: str) -> None:
    raise SampleError(f"{where}: {message}")


def _exact_keys(value, expected: set[str], where: str) -> None:
    if not isinstance(value, dict):
        _fail(where, "must be a JSON object")
    actual = set(value)
    missing = expected - actual
    extra = actual - expected
    if missing:
        _fail(where, f"missing keys {sorted(missing)}")
    if extra:
        _fail(where, f"invented keys {sorted(extra)}")


def _int(value, where: str, *, minimum: int = 0, maximum: int | None = None) -> None:
    if type(value) is not int or value < minimum:
        _fail(where, f"must be an integer >= {minimum}")
    if maximum is not None and value > maximum:
        _fail(where, f"must be <= {maximum}")


def _bool(value, where: str) -> None:
    if type(value) is not bool:
        _fail(where, "must be a JSON boolean")


def _const(value, expected, where: str) -> None:
    if value != expected:
        _fail(where, f"must equal {expected!r}")


def _enum(value, allowed: set, where: str) -> None:
    if value not in allowed:
        _fail(where, f"must be one of {sorted(allowed)}")


def _string(value, where: str, *, pattern=None, max_length: int | None = None) -> None:
    if not isinstance(value, str):
        _fail(where, "must be a string")
    if max_length is not None and len(value) > max_length:
        _fail(where, f"must be <= {max_length} characters")
    if pattern is not None and not pattern.match(value):
        _fail(where, "does not match the approved pattern")


def validate_sample_shape(sample: dict) -> None:
    """Refuse anything the approved schema would refuse. Raises SampleError."""
    _exact_keys(sample, TOP_KEYS, "sample")
    _const(sample["probe_protocol_version"],
           "guard-mirror-status-probe/1", "probe_protocol_version")
    _const(sample["schema"], "guard-mirror-status-probe/1/measurement", "schema")
    _const(sample["success"], True, "success")
    _enum(sample["status"], {"healthy", "unhealthy"}, "status")
    _int(sample["sequence"], "sequence", maximum=contract.SEQUENCE_MAX)
    _string(sample["observed_at"], "observed_at", pattern=_OBSERVED)
    _int(sample["caller_euid"], "caller_euid", maximum=2**32 - 1)
    _int(sample["peer_euid"], "peer_euid", maximum=2**32 - 1)
    _const(sample["peer_euid_source"], "caller_euid_not_so_peercred",
           "peer_euid_source")
    _const(sample["allowed_core_uid"], 0, "allowed_core_uid")
    _const(sample["least_privilege_claim"], False, "least_privilege_claim")
    _string(sample["request_socket_path"], "request_socket_path",
            pattern=re.compile(
                r"^/root/hydra-mirror-saturation-[A-Za-z0-9._-]{1,64}/"
                r"run/guard\.sock$"
            ))

    _exact_keys(sample["rpc"], RPC_KEYS, "rpc")
    _const(sample["rpc"]["calls"], [
        "GuardControl/GetStatus", "GuardControl/GetMirrorStatus",
        "GuardControl/GetStatus",
    ], "rpc.calls")
    _const(sample["rpc"]["status"], "ok", "rpc.status")
    _const(sample["rpc"]["code"], 0, "rpc.code")
    _const(sample["rpc"]["category"], "ok", "rpc.category")

    _exact_keys(sample["timing"], TIMING_KEYS, "timing")
    for key in TIMING_KEYS:
        _int(sample["timing"][key], f"timing.{key}",
             maximum=5000 if key == "total_ms" else None)

    _exact_keys(sample["provenance"], PROVENANCE_KEYS, "provenance")
    _const(sample["provenance"]["job"], "guard-mirror-status-probe/1",
           "provenance.job")
    _const(sample["provenance"]["source"], "guard-mirror-status-readonly",
           "provenance.source")
    binary = sample["provenance"]["probe_binary_sha256"]
    if binary is not None and not (isinstance(binary, str) and _HEX64.match(binary)):
        _fail("provenance.probe_binary_sha256", "must be 64 lowercase hex or null")
    _string(sample["provenance"]["guard_build_version"],
            "provenance.guard_build_version", pattern=_BUILD, max_length=64)

    _exact_keys(sample["expect"], EXPECT_KEYS, "expect")
    if sample["expect"]["instance"] is not None:
        _string(sample["expect"]["instance"], "expect.instance",
                pattern=_SAFE_ID)
    for key in ("instance_match", "applied_revision_match", "policy_ids_match"):
        value = sample["expect"][key]
        if value is not None:
            _bool(value, f"expect.{key}")
    if sample["expect"]["applied_revision"] is not None:
        _int(sample["expect"]["applied_revision"],
             "expect.applied_revision", minimum=1)
    if not isinstance(sample["expect"]["policy_ids"], list):
        _fail("expect.policy_ids", "must be a list")
    if len(sample["expect"]["policy_ids"]) > 4:
        _fail("expect.policy_ids", "at most 4 entries")

    _exact_keys(sample["bracket"], BRACKET_KEYS, "bracket")
    _const(sample["bracket"]["consistent"], True, "bracket.consistent")
    for side in ("before", "after"):
        identity = sample["bracket"][side]
        _exact_keys(identity, IDENTITY_KEYS, f"bracket.{side}")
        _string(identity["instance_id"], f"bracket.{side}.instance_id",
                pattern=re.compile(r"^[A-Za-z0-9._-]{1,128}$"))
        _string(identity["epoch_id"], f"bracket.{side}.epoch_id", pattern=_UUID)
        _string(identity["spool_epoch_id"], f"bracket.{side}.spool_epoch_id",
                pattern=_UUID)
        _string(identity["kernel_object_sha256"],
                f"bracket.{side}.kernel_object_sha256",
                pattern=re.compile(r"^([0-9a-fA-F]{64})?$"))
        _const(identity["mode"], "observe", f"bracket.{side}.mode")
        _const(identity["supported_inspection_modes"], ["observe"],
               f"bracket.{side}.supported_inspection_modes")
        _string(identity["build_version"], f"bracket.{side}.build_version",
                pattern=_BUILD, max_length=64)
        for key in ("epoch_present", "kernel_available", "mirror_enabled",
                    "capture_durable"):
            _bool(identity[key], f"bracket.{side}.{key}")
        for key in ("applied_services_revision", "applied_mirror_revision",
                    "spool_bytes", "dropped_events", "durable_sequence"):
            _int(identity[key], f"bracket.{side}.{key}")
        _validate_capture(identity["capture"], f"bracket.{side}.capture")

    _exact_keys(sample["bracket"]["capture_advanced"], CAPTURE_ADVANCED_KEYS,
                "bracket.capture_advanced")
    for key in CAPTURE_ADVANCED_KEYS:
        value = sample["bracket"]["capture_advanced"][key]
        if key.endswith("_increased"):
            _bool(value, f"bracket.capture_advanced.{key}")
        else:
            _int(value, f"bracket.capture_advanced.{key}",
                 maximum=64 if key.startswith("loss_entries") else None)

    _validate_capture_health(sample["capture_health"])
    _exact_keys(sample["m3_gate"], M3_GATE_KEYS, "m3_gate")
    _bool(sample["m3_gate"]["eligible_for_baseline"],
          "m3_gate.eligible_for_baseline")
    if not isinstance(sample["m3_gate"]["reasons"], list) or any(
        not isinstance(item, str) for item in sample["m3_gate"]["reasons"]
    ):
        _fail("m3_gate.reasons", "must be a list of strings")

    _validate_mirror(sample["mirror"])

    _exact_keys(sample["interpretation"], INTERPRETATION_KEYS, "interpretation")
    _const(sample["interpretation"]["snapshot"],
           "not_atomic_three_separate_rpcs", "interpretation.snapshot")
    _const(sample["interpretation"]["policy_counters"],
           "reset_on_each_accepted_apply_revision",
           "interpretation.policy_counters")
    _const(sample["interpretation"]["global_dropped_records"],
           "per_guard_process_not_monotonic_across_restart",
           "interpretation.global_dropped_records")
    _const(sample["interpretation"]["destinations"], "not_exposed_by_guard",
           "interpretation.destinations")
    _const(sample["interpretation"]["reason_counts"],
           "not_exposed_by_mirror_status", "interpretation.reason_counts")
    _const(sample["interpretation"]["capture_loss_aggregation"],
           "dropped_events_is_not_sum_of_loss_map",
           "interpretation.capture_loss_aggregation")
    _const(sample["interpretation"]["success_semantics"],
           "valid_readonly_sample_not_a_healthy_verdict",
           "interpretation.success_semantics")

    _exact_keys(sample["units"], UNITS_KEYS, "units")
    _const(sample["units"]["timing"], "milliseconds", "units.timing")
    _exact_keys(sample["units"]["mirror"], UNITS_MIRROR_KEYS, "units.mirror")
    _exact_keys(sample["units"]["capture"], UNITS_CAPTURE_KEYS, "units.capture")
    for key, expected in {
        "applied_revision": "guard_applied_mirror_revision",
        "queue_bytes": "retained_queue_bytes_encoded_wire_plus_512_per_record",
        "queue_records": "records",
        "emitted_records": "records",
        "emitted_bytes": "wire_bytes",
        "dropped_records": "records",
        "filtered_records": "records",
    }.items():
        _const(sample["units"]["mirror"][key], expected,
               f"units.mirror.{key}")
    for key, expected in {
        "spool_bytes": "bytes",
        "dropped_events": "events",
        "durable_sequence": "records",
        "acked_floor": "records",
        "loss": "events",
    }.items():
        _const(sample["units"]["capture"][key], expected,
               f"units.capture.{key}")


def _validate_capture(capture: dict, where: str) -> None:
    _exact_keys(capture, CAPTURE_KEYS, where)
    for key in ("halted", "degraded", "ack_within_durable",
                "cleanup_verified", "spool_path_hash_present", "loss_truncated"):
        _bool(capture[key], f"{where}.{key}")
    _int(capture["acked_floor"], f"{where}.acked_floor")
    _int(capture["abi_version"], f"{where}.abi_version", maximum=2**32 - 1)
    _enum(capture["tcx_probe"], TCX_PROBES, f"{where}.tcx_probe")
    _int(capture["attachment_count"], f"{where}.attachment_count", maximum=64)
    _int(capture["loss_count"], f"{where}.loss_count", maximum=64)
    _int(capture["loss_omitted_count"], f"{where}.loss_omitted_count")
    _int(capture["loss_recognized_count"], f"{where}.loss_recognized_count",
         maximum=64)
    _int(capture["loss_unrecognized_count"],
         f"{where}.loss_unrecognized_count", maximum=64)
    _enum(capture["completeness"], COMPLETENESS, f"{where}.completeness")
    if not isinstance(capture["loss"], list) or len(capture["loss"]) > 64:
        _fail(f"{where}.loss", "must be a list of at most 64 entries")
    for index, entry in enumerate(capture["loss"]):
        _exact_keys(entry, LOSS_ENTRY_KEYS, f"{where}.loss[{index}]")
        _int(entry["count"], f"{where}.loss[{index}].count")
        _bool(entry["recognized"], f"{where}.loss[{index}].recognized")
        if entry["recognized"]:
            _enum(entry["code"], LOSS_REASONS, f"{where}.loss[{index}].code")
            _const(entry["code_sha256"], None, f"{where}.loss[{index}].code_sha256")
        else:
            _const(entry["code"], None, f"{where}.loss[{index}].code")
            if not isinstance(entry["code_sha256"], str) or not _HEX64.match(
                entry["code_sha256"]
            ):
                _fail(f"{where}.loss[{index}].code_sha256",
                      "unrecognised reason must publish only a 64-hex digest")


def _validate_capture_health(health: dict) -> None:
    _exact_keys(health, CAPTURE_HEALTH_KEYS, "capture_health")
    for key in ("healthy", "halted", "degraded", "loss_truncated",
                "ack_within_durable_before", "ack_within_durable_after"):
        _bool(health[key], f"capture_health.{key}")
    _enum(health["health"], HEALTH_VALUES, "capture_health.health")
    _enum(health["completeness"], COMPLETENESS, "capture_health.completeness")
    if not isinstance(health["reasons"], list):
        _fail("capture_health.reasons", "must be a list")
    for reason in health["reasons"]:
        _enum(reason, CAPTURE_REASONS, "capture_health.reasons[]")
    _int(health["loss_entries"], "capture_health.loss_entries", maximum=64)
    _int(health["loss_unrecognized_count"],
         "capture_health.loss_unrecognized_count", maximum=64)
    _int(health["loss_omitted_count"], "capture_health.loss_omitted_count")


def _validate_mirror(mirror: dict) -> None:
    _exact_keys(mirror, MIRROR_KEYS, "mirror")
    _int(mirror["applied_revision"], "mirror.applied_revision")
    for key in ("enabled", "no_engine", "last_error_present"):
        _bool(mirror[key], f"mirror.{key}")
    for key in ("queue_bytes", "queue_records", "dropped_records"):
        _int(mirror[key], f"mirror.{key}")
    _int(mirror["policy_count"], "mirror.policy_count",
         maximum=contract.MAX_POLICIES)
    _const(mirror["destinations"], [], "mirror.destinations")
    _const(mirror["destinations_note"],
           "guard_exposes_no_per_destination_status",
           "mirror.destinations_note")
    _const(mirror["reason_counts_unavailable"], True,
           "mirror.reason_counts_unavailable")
    _exact_keys(mirror["consistency"], CONSISTENCY_KEYS, "mirror.consistency")
    for key in CONSISTENCY_KEYS - {"atomic_snapshot"}:
        _bool(mirror["consistency"][key], f"mirror.consistency.{key}")
    _const(mirror["consistency"]["atomic_snapshot"], False,
           "mirror.consistency.atomic_snapshot")
    _validate_last_error(mirror, "mirror")
    if not isinstance(mirror["policies"], list):
        _fail("mirror.policies", "must be a list")
    if len(mirror["policies"]) > contract.MAX_POLICIES:
        _fail("mirror.policies", "more than the product maximum of 32")
    if len(mirror["policies"]) != mirror["policy_count"]:
        _fail("mirror.policy_count", "must equal the number of policies")
    seen = set()
    for index, policy in enumerate(mirror["policies"]):
        where = f"mirror.policies[{index}]"
        _exact_keys(policy, POLICY_KEYS, where)
        _string(policy["id"], f"{where}.id", pattern=_SAFE_ID)
        if policy["id"] in seen:
            _fail(f"{where}.id", "duplicate policy id")
        seen.add(policy["id"])
        _bool(policy["enabled"], f"{where}.enabled")
        _enum(policy["state"], POLICY_STATES, f"{where}.state")
        for key in ("applied_revision", "queue_bytes", "queue_records",
                    "emitted_records", "emitted_bytes", "dropped_records",
                    "filtered_records"):
            _int(policy[key], f"{where}.{key}")
        _validate_last_error(policy, where)


def _validate_last_error(value: dict, where: str) -> None:
    _enum(value["last_error_class"], LAST_ERROR_CLASSES,
          f"{where}.last_error_class")
    _int(value["last_error_len"], f"{where}.last_error_len", maximum=512)
    os_error = value["last_error_os_error"]
    if os_error is not None:
        _int(os_error, f"{where}.last_error_os_error", maximum=2**32 - 1)
    digest = value["last_error_sha256"]
    if digest is not None and not (isinstance(digest, str) and _HEX64.match(digest)):
        _fail(f"{where}.last_error_sha256", "must be 64 lowercase hex or null")
    if value["last_error_present"] is False:
        if value["last_error_class"] != "none" or digest is not None:
            _fail(where, "an absent error must have class none and no digest")


def validate_error_shape(payload: dict) -> None:
    _exact_keys(payload, ERROR_KEYS, "error object")
    _const(payload["success"], False, "error.success")
    _exact_keys(payload["error"], ERROR_BODY_KEYS, "error.body")
    _enum(payload["error"]["category"], ERROR_CATEGORIES, "error.category")
    _string(payload["error"]["code"], "error.code",
            pattern=re.compile(r"^[a-z0-9_]{1,64}$"))


def parse_sample(raw: bytes, *, expected_token: str,
                 expected_sequence: int) -> tuple[dict, str]:
    """Parse raw bytes and bind them to the token/sequence in their path.

    Returns ``(sample, sha256_of_exact_bytes)``. Raises SampleError for a
    non-UTF-8, non-JSON, wrong-shape or wrong-path sample. The SHA-256 is over
    the exact delivered bytes, so a later re-serialisation cannot masquerade as
    the raw artifact.
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise SampleError("sample: empty or non-bytes artifact")
    try:
        sample = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise SampleError(f"sample: not UTF-8 JSON ({type(error).__name__})") from None
    validate_sample_shape(sample)
    if sample["sequence"] != expected_sequence:
        raise SampleError(
            f"sample.sequence {sample['sequence']} != filename {expected_sequence}"
        )
    expected_socket = contract.socket_path(expected_token)
    if sample["request_socket_path"] != expected_socket:
        raise SampleError("request_socket_path is not the same-token lab socket")
    return sample, hashlib.sha256(bytes(raw)).hexdigest()


def observed_at_epoch(sample: dict) -> float:
    text = sample["observed_at"]
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
        tzinfo=timezone.utc
    ).timestamp()


def identity_pin_problems(sample: dict, *, expect_instance: str | None = None,
                          expect_applied_revision: int | None = None,
                          expect_policy_ids: tuple[str, ...] = (),
                          ambient_degraded_ok: bool = False) -> list[str]:
    """Re-verify the identity bracket and the caller-supplied pins.

    ``ambient_degraded_ok`` is used only by the DECISIONS 049 delta baseline
    gate: a capture that is `degraded` solely because of non-growing ambient
    loss is tolerated there (the loss map is judged by delta). Every other
    caller — including the saturation-sample gate — keeps the strict default.
    """
    problems: list[str] = []
    before = sample["bracket"]["before"]
    after = sample["bracket"]["after"]
    stable = (
        "instance_id", "epoch_id", "epoch_present", "spool_epoch_id",
        "kernel_object_sha256", "kernel_available", "mode",
        "supported_inspection_modes", "applied_services_revision",
        "applied_mirror_revision", "mirror_enabled", "capture_durable",
        "build_version",
    )
    for key in stable:
        if before[key] != after[key]:
            problems.append(f"bracket identity drift in {key}")
    for side in ("before", "after"):
        capture = sample["bracket"][side]["capture"]
        if capture["halted"]:
            problems.append(f"bracket.{side}.capture.halted is true")
        if capture["degraded"] and not ambient_degraded_ok:
            problems.append(f"bracket.{side}.capture.degraded is true")
        if not capture["ack_within_durable"]:
            problems.append(f"bracket.{side}.capture.ack_ahead_of_durable")
    if expect_instance is not None and before["instance_id"] != expect_instance:
        problems.append("instance pin mismatch")
    if (expect_applied_revision is not None
            and sample["mirror"]["applied_revision"] != expect_applied_revision):
        problems.append("applied revision pin mismatch")
    if expect_policy_ids:
        actual = {policy["id"] for policy in sample["mirror"]["policies"]}
        if actual != set(expect_policy_ids):
            problems.append("policy id pin mismatch")
    for key in ("mirror_revision_matches_status_before",
                "mirror_revision_matches_status_after",
                "mirror_enabled_matches_status"):
        if not sample["mirror"]["consistency"][key]:
            problems.append(f"mirror consistency false: {key}")
    if sample["mirror"]["consistency"]["atomic_snapshot"] is not False:
        problems.append("atomic_snapshot must be false")
    return problems


def _kernel_epoch_problems(sample: dict) -> list[str]:
    """Every sample must carry the pinned kernel object and a present epoch."""
    problems: list[str] = []
    expected = contract.FROZEN_ARTIFACTS["kernel_object"]["sha256"]
    for side in ("before", "after"):
        identity = sample["bracket"][side]
        object_sha = identity.get("kernel_object_sha256")
        if object_sha != expected:
            problems.append(
                "kernel_object_missing" if not object_sha
                else "kernel_object_mismatch")
        if identity.get("epoch_present") is not True:
            problems.append("epoch_missing")
        if not identity.get("epoch_id"):
            problems.append("epoch_id_empty")
    return problems


def approved_sample(sample: dict, *, expect_instance: str | None = None,
                    expect_applied_revision: int | None = None,
                    expect_policy_ids: tuple[str, ...] = (),
                    ambient_degraded_ok: bool = False,
                    ) -> dict:
    """Approved and consistent, but NOT necessarily loss-free.

    This is the gate for every saturation-window / collector-error sample. A
    queue-full run legitimately records `mirror_dropped` loss, so requiring
    `capture_health.healthy` here would reject the very evidence the case exists
    to collect. It still refuses a synthetic/unapproved sample, an absent engine,
    an incomplete capture (truncated/unknown/omitted), a halted/degraded capture,
    an ack-ahead read, an identity-bracket drift or a revision/policy mismatch.

    ``ambient_degraded_ok`` (round-16 review F1, saturation-baseline provenance
    only) suppresses exactly one problem — the capture-`degraded` flag —
    because the DECISIONS 049 delta gate judges degraded by attribution and
    growth in ``baseline_eligibility``; a baseline sample may therefore be
    degraded by a stable ambient count while its provenance stays approved.
    Every other problem (success, tool hash, uid, RPC set, completeness,
    truncated/omitted/unrecognized, halted, ack, engine, identity, pins) is
    still enforced. Defaults to False: every saturation path stays strict.

    The approved tool hash is a module constant, not a caller parameter: a caller
    cannot relax the provenance gate.
    """
    problems: list[str] = []
    try:
        validate_sample_shape(sample)
    except SampleError as error:
        return {"approved": False, "problems": [f"shape: {error}"],
                "shape_ok": False}
    if sample["success"] is not True:
        problems.append("probe_success_false")
    if sample["provenance"]["probe_binary_sha256"] != contract.PROBE_SHA256:
        problems.append("probe_binary_not_the_approved_hash")
    if sample["caller_euid"] != 0 or sample["peer_euid"] != 0:
        problems.append("not_root_uid")
    if sample["rpc"]["calls"] != [
        "GuardControl/GetStatus", "GuardControl/GetMirrorStatus",
        "GuardControl/GetStatus",
    ]:
        problems.append("rpc_call_set_not_the_approved_three")
    health = sample["capture_health"]
    if health["completeness"] != "complete_for_scope":
        problems.append("capture_incomplete")
    if health["loss_truncated"]:
        problems.append("capture_loss_truncated")
    if health["loss_omitted_count"] != 0:
        problems.append("capture_loss_omitted")
    if health["loss_unrecognized_count"] != 0:
        problems.append("capture_loss_unrecognized")
    if health["halted"] or sample["bracket"]["before"]["capture"]["halted"] or (
        sample["bracket"]["after"]["capture"]["halted"]
    ):
        problems.append("capture_halted")
    if health["degraded"] or sample["bracket"]["before"]["capture"]["degraded"] or (
        sample["bracket"]["after"]["capture"]["degraded"]
    ):
        if not ambient_degraded_ok:
            problems.append("capture_degraded")
    if not health["ack_within_durable_before"] or not health[
        "ack_within_durable_after"
    ]:
        problems.append("acked_floor_ahead_of_durable")
    if sample["mirror"]["no_engine"]:
        problems.append("mirror_engine_absent")
    if not sample["mirror"]["enabled"]:
        problems.append("mirror_not_enabled")
    problems.extend(_kernel_epoch_problems(sample))
    problems.extend(identity_pin_problems(
        sample, expect_instance=expect_instance,
        expect_applied_revision=expect_applied_revision,
        expect_policy_ids=expect_policy_ids,
        ambient_degraded_ok=ambient_degraded_ok,
    ))
    return {
        "approved": not problems,
        "problems": problems,
        "shape_ok": True,
        "health_independent": True,
        "note": (
            "an approved saturation sample may record expected mirror_dropped "
            "loss; capture completeness is still required"
        ),
    }


# --- DECISIONS 049: the baseline eligibility gate is delta-based ------------
# Ambient non-IP frames (ARP / IPv6 ND) on any live veth bump the product's
# `kernel_unsupported_shape` counter, which makes capture `degraded` and the
# probe's per-sample `eligible_for_baseline` false. A zero-loss gate is therefore
# unsatisfiable (run 5). The operator authorised a delta gate: baseline the
# ambient loss at the pre-traffic sample T0 and disqualify only when loss GROWS
# during the measured window. Team1's lifecycle precedent: small
# `kernel_unsupported_shape` counts are expected non-IP frames.
#
# Tolerance is strict "no growth" (`window <= baseline`) with no slack: any
# growth disqualifies. Which code carries ambient traffic is a property of the
# **pinned kernel object** (round-16 review F1): the run-5 object
# (`013e95e4…`) counts ambient non-IP frames as `kernel_unsupported_shape`;
# the DECISIONS 049 item 2 object (`e0e1ccc3…`) counts them as
# `kernel_ambient_non_ip` and treats `kernel_unsupported_shape` as in-scope
# loss. The tolerated set is therefore keyed by the kernel object the sample
# itself reports (already pinned-checked); an unrecognized object tolerates
# nothing — fail closed.
AMBIENT_LOSS_BY_KERNEL_OBJECT = {
    "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410":
        frozenset({"kernel_unsupported_shape"}),
    "e0e1ccc390de58a8b8afa05aea804c07daa6bf14945e6a22d30b4434320f7e62":
        frozenset({"kernel_ambient_non_ip"}),
}

def ambient_tolerated_loss(kernel_object_sha256: str | None) -> frozenset:
    """The ambient-tolerated loss codes for the sample's pinned kernel object.

    An object outside the map tolerates nothing: strict, fail closed.
    """
    return AMBIENT_LOSS_BY_KERNEL_OBJECT.get(kernel_object_sha256 or "",
                                             frozenset())

# The two capture-health reasons that are consequences of ambient loss. They are
# recorded but do not disqualify by themselves; every other health reason does.
AMBIENT_TOLERATED_HEALTH_REASONS = frozenset(
    {"capture_degraded", "capture_loss_recorded"})

# DECISIONS 051 (operator, 2026-12-09): loss codes that are measured and
# recorded but never severity-driving in the delta gate. The kernel counts
# `kernel_preview_truncated` for records that *reached* the ring with a bounded
# preview shorter than the packet — designed bounded-capture behaviour, not
# capture loss (a record dropped by a failed reserve appears in
# `reserve_failed`, not here). Record loss (e.g. `mirror_dropped`) is NOT in
# this set and still disqualifies on any growth.
NON_SEVERITY_LOSS_CODES = frozenset({"kernel_preview_truncated"})


def sample_loss_map(sample: dict) -> dict:
    """The per-code recognized loss counts of this sample's own bracket.

    The conservative reading of the two snapshots: the higher count per code.
    """
    counts: dict = {}
    for side in ("before", "after"):
        for entry in sample["bracket"][side]["capture"]["loss"]:
            if entry["recognized"] is not True:
                continue
            code = entry["code"]
            counts[code] = max(counts.get(code, 0), entry["count"])
    return counts


def loss_baseline(sample: dict) -> dict:
    """The pre-traffic (T0) loss baseline: per-code counts at that sample."""
    return sample_loss_map(sample)


def loss_delta(baseline: dict, window: dict) -> dict:
    """Per-code ``{baseline, window, delta}`` over the union of both maps."""
    rows = {}
    for code in sorted(set(baseline or {}) | set(window or {})):
        before = (baseline or {}).get(code, 0)
        after = (window or {}).get(code, 0)
        rows[code] = {"baseline": before, "window": after,
                      "delta": after - before}
    return rows


def _delta_eligibility_reasons(sample: dict, baseline: dict) -> tuple[list, dict, dict]:
    """The DECISIONS 049 delta reasons, plus the recorded maps.

    The ambient-tolerated set is chosen by the kernel object the sample
    reports (round-16 review F1): ambient traffic is `kernel_unsupported_shape`
    under the run-5 object and `kernel_ambient_non_ip` under the DECISIONS 049
    item 2 object; under any other object nothing is tolerated. A counter that
    *decreases* means the series changed (epoch/re-attach), not that nothing
    was lost, so a negative delta disqualifies too.

    DECISIONS 051 adds one more non-severity class: a code in
    ``NON_SEVERITY_LOSS_CODES`` is recorded in the delta map but never
    disqualifies — its records demonstrably reached the ring.
    """
    health = sample["capture_health"]
    window = sample_loss_map(sample)
    delta = loss_delta(baseline, window)
    tolerated = ambient_tolerated_loss(
        sample["bracket"]["before"].get("kernel_object_sha256"))
    reasons: list = []
    for code, row in delta.items():
        # A decreasing counter is an integrity signal for every code, whatever
        # its severity class: the series changed (epoch change / re-attach).
        if row["delta"] < 0:
            reasons.append(
                f"loss_counter_reset:{code}:{row['baseline']}->{row['window']}")
        if code in tolerated or code in NON_SEVERITY_LOSS_CODES:
            # Ambient and bounded-preview codes are recorded, never
            # severity-driving (DECISIONS 051): growth of these codes is a
            # measurement note, not capture loss.
            continue
        if row["delta"] > 0:
            reasons.append(
                f"loss_grew:{code}:{row['baseline']}->{row['window']}")
        if code not in tolerated and row["window"] > 0:
            reasons.append(f"loss_code_not_tolerated:{code}")
    degraded = (health["degraded"]
                or sample["bracket"]["before"]["capture"]["degraded"]
                or sample["bracket"]["after"]["capture"]["degraded"])
    if degraded and not window:
        # Degraded with nothing to attribute it to: fail closed rather than
        # assume the cause is ambient.
        reasons.append("capture_degraded_unattributed")
    for reason in health["reasons"]:
        if reason not in AMBIENT_TOLERATED_HEALTH_REASONS:
            reasons.append(f"capture_health_reason:{reason}")
    for reason in sample["m3_gate"]["reasons"]:
        if reason not in AMBIENT_TOLERATED_HEALTH_REASONS:
            reasons.append(f"m3_gate_reason:{reason}")
    return reasons, delta, window


def baseline_eligibility(sample: dict, *, baseline: dict | None = None,
                         expect_instance: str | None = None,
                         expect_applied_revision: int | None = None,
                         expect_policy_ids: tuple[str, ...] = (),
                         ) -> dict:
    """The harness gate: probe `success` is NOT health.

    Two modes:

    * **delta mode** (``baseline`` given — the pre-traffic T0 loss map): the
      DECISIONS 049 gate, amended by DECISIONS 051. The ambient code of the
      reported kernel object and the bounded-preview code
      ``kernel_preview_truncated`` are recorded, never severity-driving; any
      other code at any count, any growth of a severity-driving code, any
      counter decrease, a new code, a halted/partial/unattributable capture, an
      unrecognized or truncated loss map, or a pin mismatch disqualifies.
    * **absolute mode** (no ``baseline``): the pre-049 strict gate, kept as the
      fail-closed default so a sample evaluated without a T0 is never relaxed.

    A false result is INCONCLUSIVE / NOT RUN, never PASS and never a probe
    failure. ``m3_gate.eligible_for_baseline`` is only the probe's absolute
    capture-health signal: in delta mode it is recorded, not gated, because the
    ambient loss it rejects is exactly what the delta baseline absorbs.
    """
    reasons: list[str] = []
    health = sample["capture_health"]
    if sample["success"] is not True:
        reasons.append("probe_success_false")
    if sample["provenance"]["probe_binary_sha256"] != contract.PROBE_SHA256:
        reasons.append("probe_binary_not_the_approved_hash")
    if sample["caller_euid"] != 0 or sample["peer_euid"] != 0:
        reasons.append("not_root_uid")
    if sample["rpc"]["calls"] != [
        "GuardControl/GetStatus", "GuardControl/GetMirrorStatus",
        "GuardControl/GetStatus",
    ]:
        reasons.append("rpc_call_set_not_the_approved_three")
    if health["completeness"] != "complete_for_scope":
        reasons.append("capture_incomplete")
    if health["loss_truncated"]:
        reasons.append("capture_loss_truncated")
    if health["loss_omitted_count"] != 0:
        reasons.append("capture_loss_omitted")
    if health["loss_unrecognized_count"] != 0:
        reasons.append("capture_loss_unrecognized")
    if not health["ack_within_durable_before"] or not health[
        "ack_within_durable_after"
    ]:
        reasons.append("acked_floor_ahead_of_durable")
    if sample["mirror"]["no_engine"]:
        reasons.append("mirror_engine_absent")
    if not sample["mirror"]["enabled"]:
        reasons.append("mirror_not_enabled")
    if sample["bracket"]["before"]["capture"]["halted"] or sample["bracket"][
        "after"
    ]["capture"]["halted"]:
        reasons.append("capture_halted")
    delta = None
    window = None
    if baseline is None:
        # Absolute (pre-049) mode: unchanged, fail-closed.
        if health["healthy"] is not True:
            reasons.append("capture_not_healthy")
        if health["health"] != "healthy":
            reasons.append(f"capture_health={health['health']}")
        if health["reasons"]:
            reasons.append("capture_health_reasons_present")
        if health["loss_entries"] != 0:
            reasons.append("capture_loss_entries_present")
        if sample["m3_gate"]["eligible_for_baseline"] is not True:
            reasons.append("m3_gate_not_eligible")
        if sample["m3_gate"]["reasons"]:
            reasons.append("m3_gate_reasons_present")
        if sample["bracket"]["before"]["capture"]["degraded"] or sample[
            "bracket"
        ]["after"]["capture"]["degraded"]:
            reasons.append("capture_degraded")
    else:
        extra, delta, window = _delta_eligibility_reasons(sample, baseline)
        reasons.extend(extra)
    reasons.extend(_kernel_epoch_problems(sample))
    reasons.extend(identity_pin_problems(
        sample, expect_instance=expect_instance,
        expect_applied_revision=expect_applied_revision,
        expect_policy_ids=expect_policy_ids,
        # Delta mode judges `degraded` through the loss map (delta + attribution);
        # absolute mode keeps the strict check.
        ambient_degraded_ok=baseline is not None,
    ))
    return {
        "eligible": not reasons,
        "inconclusive": bool(reasons),
        "not_run": bool(reasons),
        "reasons": reasons,
        "mode": "delta" if baseline is not None else "absolute",
        "loss_baseline": dict(baseline) if baseline is not None else None,
        "loss_window": window,
        "loss_delta": delta,
        "ambient_tolerated": sorted(ambient_tolerated_loss(
            sample["bracket"]["before"].get("kernel_object_sha256"))),
        "non_severity_codes": sorted(NON_SEVERITY_LOSS_CODES),
        "m3_gate": dict(sample["m3_gate"]),
        "note": (
            "probe success is a valid read-only sample, not a health verdict; "
            "an ineligible sample is NOT RUN, never 0. In delta mode the "
            "ambient code of the reported kernel object and the bounded-preview "
            "code are recorded but never severity-driving (DECISIONS 049/051); "
            "every other loss code, any growth of a severity-driving code, any "
            "counter reset, and any in-scope capture failure still disqualify."
        ),
    }

def mirror_counters(sample: dict) -> dict:
    mirror = sample["mirror"]
    return {
        "applied_revision": mirror["applied_revision"],
        "queue_bytes": mirror["queue_bytes"],
        "queue_records": mirror["queue_records"],
        "dropped_records": mirror["dropped_records"],
        "last_error_present": mirror["last_error_present"],
        "last_error_class": mirror["last_error_class"],
        "policies": {
            policy["id"]: {
                "applied_revision": policy["applied_revision"],
                "queue_bytes": policy["queue_bytes"],
                "queue_records": policy["queue_records"],
                "emitted_records": policy["emitted_records"],
                "emitted_bytes": policy["emitted_bytes"],
                "dropped_records": policy["dropped_records"],
                "filtered_records": policy["filtered_records"],
                "last_error_present": policy["last_error_present"],
                "last_error_class": policy["last_error_class"],
            }
            for policy in mirror["policies"]
        },
    }


def delta(before: dict, after: dict, field: str) -> int:
    return after[field] - before[field]


def policy_by_id(sample: dict, policy_id: str | None) -> dict:
    if not isinstance(policy_id, str) or not policy_id:
        raise SampleError("no real policy pin is available")
    for policy in sample["mirror"]["policies"]:
        if policy["id"] == policy_id:
            return policy
    raise SampleError(f"policy {policy_id!r} is not in the sample")


def overflow_proof(samples: list[dict], *, policy_id: str) -> dict:
    """The only accepted queue-overflow proof: a four-part conjunction.

    It requires, inside one bounded stable window and one active revision:

    1. the measured queue is AT the record bound (16), not merely non-zero;
    2. the global dropped-record counter increased;
    3. ``last_error_present`` is false (so the drop is not a sink error); and
    4. emitted records are flat (no forwarding progress that would explain it).

    The wire has no per-reason drop count. No ``QueueFull`` count is invented.
    An unmet part is INCONCLUSIVE, never PASS and never a retrospective retry.
    """
    problems: list[str] = []
    if not isinstance(policy_id, str) or not policy_id:
        return {"proven": False, "inconclusive": True,
                "reasons": ["no_real_policy_pin"], "evidence": {}}
    if len(samples) < contract.OVERFLOW_WINDOW_SAMPLES:
        return {
            "proven": False,
            "inconclusive": True,
            "reasons": [f"window_has_{len(samples)}_samples_below_{contract.OVERFLOW_WINDOW_SAMPLES}"],
            "evidence": {},
        }
    revisions = {sample["mirror"]["applied_revision"] for sample in samples}
    if len(revisions) != 1:
        problems.append("window_spans_multiple_applied_revisions")
    at_bound = all(
        sample["mirror"]["queue_records"] == contract.OVERFLOW_QUEUE_RECORD_BOUND for sample in samples
    )
    if not at_bound:
        problems.append("queue_records_never_at_the_record_bound")
    first, last = samples[0], samples[-1]
    if last["mirror"]["dropped_records"] <= first["mirror"]["dropped_records"]:
        problems.append("global_dropped_records_did_not_increase")
    if any(sample["mirror"]["last_error_present"] for sample in samples):
        problems.append("last_error_present_so_not_admission_pressure")
    emitted = [
        policy_by_id(sample, policy_id)["emitted_records"]
        for sample in samples
    ]
    if any(later != earlier for earlier, later in zip(emitted, emitted[1:])):
        problems.append("emitted_records_not_flat_in_the_window")
    return {
        "proven": not problems,
        "inconclusive": bool(problems),
        "reasons": problems,
        "evidence": {
            "window_samples": len(samples),
            "record_bound": contract.OVERFLOW_QUEUE_RECORD_BOUND,
            "queue_records": [sample["mirror"]["queue_records"]
                              for sample in samples],
            "queue_bytes": [sample["mirror"]["queue_bytes"]
                            for sample in samples],
            "dropped_records": [sample["mirror"]["dropped_records"]
                                for sample in samples],
            "emitted_records": emitted,
            "applied_revisions": sorted(revisions),
            "reason_counts": "not_exposed_by_mirror_status",
        },
    }


def collector_error_evidence(samples: list[dict],
                            *, policy_id: str | None) -> dict:
    """Collector-error case: sink error + drop, NOT a queue-overflow claim.

    Expected: queue is bounded near zero, ``last_error_present`` is true and the
    drop counter advanced. The wire exposes no reason count, so the verdict is
    labelled "bounded admission pressure consistent with a collector error" and
    the gate never claims the reason level.
    """
    problems: list[str] = []
    if not isinstance(policy_id, str) or not policy_id:
        return {"consistent": False, "inconclusive": True,
                "reasons": ["no_real_policy_pin"], "evidence": {},
                "is_queue_overflow": False,
                "label": "unavailable", "claims_reason_level": False}
    if not samples:
        return {"consistent": False, "inconclusive": True,
                "reasons": ["no_samples"], "evidence": {}}
    if not all(sample["mirror"]["last_error_present"] for sample in samples):
        problems.append("last_error_present_false")
    classes = {sample["mirror"]["last_error_class"] for sample in samples}
    if not any(item.startswith("collector_") for item in classes):
        problems.append("last_error_class_is_not_collector_*")
    first, last = samples[0], samples[-1]
    if last["mirror"]["dropped_records"] <= first["mirror"]["dropped_records"]:
        problems.append("dropped_records_did_not_increase")
    bound = contract.OVERFLOW_QUEUE_RECORD_BOUND
    if any(sample["mirror"]["queue_records"] >= bound for sample in samples):
        problems.append("queue_reached_the_record_bound_so_overflow_is_ambiguous")
    if not any(sample["mirror"]["queue_records"] <= 2 for sample in samples):
        problems.append("queue_never_near_zero")
    return {
        "consistent": not problems,
        "inconclusive": bool(problems),
        "reasons": problems,
        "label": "bounded admission pressure consistent with a collector error",
        "claims_reason_level": False,
        "is_queue_overflow": False,
        "evidence": {
            "last_error_classes": sorted(classes),
            "queue_records": [sample["mirror"]["queue_records"]
                              for sample in samples],
            "dropped_records": [sample["mirror"]["dropped_records"]
                                for sample in samples],
        },
    }


def same_active_revision(samples: list[dict]) -> bool:
    return len({sample["mirror"]["applied_revision"] for sample in samples}) == 1


def policy_counters_are_reset_not_loss(before: dict, after: dict) -> dict:
    """A per-policy counter reset is expected on an accepted apply revision.

    Compare per-policy counters only when the active revision is unchanged. A
    revision change is recorded as a reset, never as a loss or a monotonicity
    failure.
    """
    if before["mirror"]["applied_revision"] == after["mirror"]["applied_revision"]:
        return {"reset": False, "comparable": True,
                "reason": "same_active_revision"}
    return {
        "reset": True,
        "comparable": False,
        "reason": "accepted_apply_revision_resets_per_policy_counters",
        "revision_before": before["mirror"]["applied_revision"],
        "revision_after": after["mirror"]["applied_revision"],
    }


def dropped_events_is_not_loss_sum(sample: dict) -> dict:
    """Record both raw values and refuse any derived sum.

    The product's ``dropped_events`` is ``dropped_admission + mirror_dropped +
    drain_loss_total``, not the sum of the loss map. This helper deliberately
    returns no total.
    """
    capture = sample["bracket"]["before"]["capture"]
    return {
        "dropped_events": sample["bracket"]["before"]["dropped_events"],
        "loss_entries": [dict(entry) for entry in capture["loss"]],
        "derived_total": None,
        "aggregation": "dropped_events_is_not_sum_of_loss_map",
    }
