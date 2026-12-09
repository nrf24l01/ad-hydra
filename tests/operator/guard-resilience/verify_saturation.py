#!/usr/bin/env python3
"""Read-only evaluator for the Guard resilience harness (TB-04).

Fix round 1 (independent review C1-C8): the evaluator is the **single
authoritative producer** of every case-phase gate. The driver records only
preflight and postflight/provenance gates. This module never starts Hydra, never
opens a listener and never writes to the lab SQLite database.

It has these jobs:

* render and validate the per-case Guard TOML (the two exact minima) and the
  matching Core snapshot (the reviewed Core DTO);
* read the durable spool ``state.json`` v2 envelope with a real CRC32C check;
* classify admission loss vs semantic loss and evaluate ACK/hole/pressure;
* evaluate the per-case gate contract from already-collected evidence;
* build/validate the post-run attestation and the acceptance result.

Admission loss is **not** semantic record loss. A rejected admission consumes no
spool sequence (``crates/hydra-capture/src/spool/admission.rs:21-22``), so it
must not be asserted as a ``capture_loss`` row or a sequence hole. The observable
for admission loss is the Guard ``capture.loss`` map and ``dropped_events``
(``apps/hydra-guard/src/grpc/control.rs:336-374``), not Core's ``capture_loss``
table, which is written only from spool ``EventLoss`` ranges and the epoch-change
reset.

SAT-2 ``kernel_ring`` and TB-RES ``resource`` are **required future work** and
are explicitly UNAVAILABLE/NOT RUN (nonzero) until their own separately reviewed
fix. Their gate contracts remain in this module so a future round cannot silently
weaken them.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Product constants (source-grounded; never a harness knob).
# ---------------------------------------------------------------------------

SAT_QUOTA_BYTES = 8388608          # apps/hydra-guard/src/config/mod.rs:84-85
SAT_HISTORY_BYTES = 1048576        # apps/hydra-guard/src/config/mod.rs:88
SEGMENT_MAX = 8388608              # crates/hydra-capture/src/spool/format.rs:50
SAT_SPOOL_OVERHEAD = SEGMENT_MAX + 1024 * 1024
SAT_SPOOL_BOUND = SAT_QUOTA_BYTES + SAT_SPOOL_OVERHEAD   # 17 MiB
SAT_MAX_FLOWS = 256                # apps/hydra-guard/src/flows/table.rs:23,53
SAT_SOCKET_MODE = 0o600
SAT_SERVICE_PORT = 21090
SAT_SERVICE_ID = "guard-udp"
SAT_TRANSPORT = "udp"
SAT_PREVIEW_BYTES = 128

# The bounded burst caps from the plan; the generator's hard caps are the same.
SAT_CAPS = {
    "max_packets": 30000,
    "payload": 512,
    "max_rate": 750,
    "max_seconds": 60,
    "max_bytes": 20 * 1024 * 1024,
}
KR_CAPS = {
    "max_packets": 8000,
    "payload": 64,
    "max_rate": 5000,
    "max_seconds": 3,
    "max_bytes": 1 * 1024 * 1024,
}

# Exact approved artifacts. A runtime task never rebuilds or repins them, and a
# CLI may not override these with an arbitrary SHA.
APPROVED = {
    "guard": "6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd",
    "core": "89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd",
    "object": "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410",
    "probe": "6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2",
    "config": "705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33",
}

# Baseline identity record for SAT-1 (round 5 adoption).
#
# DURABLE PINNED STORE (round 8). /tmp was cleared twice, so every pinned input
# now lives in a durable store and the harness points there. /tmp copies are
# disposable. The store is current-user owned (uid 1000, mode 0700) because this
# host has no root privilege; the future VM staging gate must still verify the
# actual staged bytes/owner/modes on the host.
DURABLE_STORE = "/var/tmp/hydra-pinned-20261208"
DURABLE_STORE_MANIFEST = f"{DURABLE_STORE}/pinned-inputs.json"

# The original pair manifest `3e1a6c0f…` is MISSING from this host and is NOT
# restored or re-issued. The replacement trust input is the independently measured
# identity record, approved by a fresh external review:
#
#   record   /var/tmp/hydra-pinned-20261208/artifacts/identity-list.json
#            sha256 e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903
#            size 15,725 B, schema hydra-guard-baseline-identities/1
#   review   /var/tmp/hydra-pinned-20261208/reviews/guard-baseline-identity-review.md
#            sha256 813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989
#            verdict APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING
#
# The record is identity metadata only: it is NOT runtime, saturation, pair,
# release or product approval, and it does not itself grant authority. The record
# file is immutable; its own `record_status: PENDING_EXTERNAL_TRUST_REVIEW` stays
# historical and is never rewritten (rewriting would invalidate the approved SHA).
TRUSTED_MANIFEST_SHA = (
    "e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903"
)
TRUSTED_MANIFEST_SIZE = 15725
TRUSTED_MANIFEST_SCHEMA = "hydra-guard-baseline-identities/1"
TRUSTED_MANIFEST_PATH = f"{DURABLE_STORE}/artifacts/identity-list.json"
IDENTITY_REVIEW_REPORT = f"{DURABLE_STORE}/reviews/guard-baseline-identity-review.md"
IDENTITY_REVIEW_SHA = (
    "813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989"
)
IDENTITY_REVIEW_VERDICT = "APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING"
# Superseded trust inputs. The old pair manifest is MISSING and must never be
# accepted as a fallback, and no recovered/forged body may be substituted for it.
SUPERSEDED_MANIFEST_SHAS = frozenset({
    "3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f",
})

MANIFEST_KEYS = {
    "guard": ("artifacts", "guard_new", "sha256"),
    "core": ("artifacts", "core", "sha256"),
    "object": ("artifacts", "kernel_object", "sha256"),
    "probe": ("artifacts", "probe_v4", "sha256"),
    "config": ("artifacts", "example_config", "sha256"),
}

# The five artifacts that must be hashed as *actual files* (C7).
ARTIFACT_LABELS = ("guard", "core", "object", "probe", "config")

# Sizes of the same five artifacts, as measured in the approved identity record.
# Used as defense-in-depth when a record declares `size_bytes`.
APPROVED_SIZES = {
    "guard": 6075760,
    "core": 23741976,
    "object": 182368,
    "probe": 967560,
    "config": 4498,
}

# The exact role keys the identity record may declare.
IDENTITY_ROLES = frozenset(
    ("guard_new", "core", "kernel_object", "probe_v4", "example_config")
)

# Loss reasons Core writes from spool ranges / epoch changes. An admission drop
# must never appear here. Any *other* reason is unknown and is a hard failure,
# not something the harness may ignore (C8).
SEMANTIC_LOSS_REASONS = {"spool_gap", "spool_epoch_change"}
KNOWN_LOSS_REASONS = SEMANTIC_LOSS_REASONS

# External, operator-produced gate. The raw status carries it as a NOT RUN
# "pending" row; only the post-run attestation can satisfy it. A raw PASS is a
# self-claim and is rejected.
HOST_GATE = "host_attestation_operator"
HOST_PENDING_MARKER = "pending external operator attestation"
EXTERNAL_GATES = {HOST_GATE}

ATTESTATION_SCHEMA = 2
SPOOL_STATE_MAX = 16 * 1024
SPOOL_STATE_VERSION = 2
# `State` field order in crates/hydra-capture/src/spool/format.rs:296-326. The
# product's CRC32C is computed over serde_json's compact serialization of this
# struct, in this order, ignoring unknown fields.
SPOOL_STATE_FIELDS = (
    "version",
    "epoch",
    "spool_path",
    "durable_seq",
    "resolved_through",
    "next_seq",
    "acked_floor",
    "segment_index",
    "holes",
    "holes_complete",
    "updated_ms",
)

# ---------------------------------------------------------------------------
# Per-case gate contract.
# ---------------------------------------------------------------------------

CASE_PHASES: dict[str, tuple[str, ...]] = {
    "spool_cap": ("preflight", "saturation", "postflight"),
    "kernel_ring": ("preflight", "kernel-ring", "postflight"),
    "resource": ("preflight", "idle", "load", "soak", "postflight"),
}

REQUIRED_GATES_BY_PHASE: dict[str, dict[str, tuple[str, ...]]] = {
    "spool_cap": {
        "preflight": (
            "sat_case_id",
            "sat_artifacts_unchanged",
            "sat_scope_attestation",
            "sat_bounds_scope",
            "sat_network_isolated",
        ),
        "saturation": (
            "sat_case_transport_udp",
            "sat_config_tiny_budget",
            "sat_config_check_ok",
            "sat_guard_ready",
            "sat_core_not_consuming_during_burst",
            "sat_fixture_bounded",
            "sat_service_bytes_unchanged",
            "sat_guard_capturing_without_core",
            "sat_spool_pressure_observed",
            "sat_loss_reported",
            "sat_spool_bytes_bounded",
            "sat_no_oom",
            "sat_core_drains_after_burst",
            "sat_ack_within_durable",
            "sat_no_semantic_hole",
            "sat_no_duplicate_rows",
            "sat_capture_source_identity",
            "sat_loss_counters_monotonic",
            "sat_recovery_capture",
            "sat_out_of_scope_untouched",
            "sat_no_forward_loss_in_observe",
        ),
        "postflight": (
            "owned_resources_released",
            "netns_dir_cleanup",
            "artifacts_unchanged_after",
            "no_bpf_pin_created",
            "no_stale_lab_mount",
            HOST_GATE,
        ),
    },
    # SAT-2 and TB-RES contracts are preserved for the future separately reviewed
    # fix. The driver returns UNAVAILABLE/NOT RUN (exit 3) for both today.
    "kernel_ring": {
        "preflight": (
            "kr_case_id",
            "kr_artifacts_unchanged",
            "kr_scope_attestation",
            "kr_bounds_scope",
            "kr_network_isolated",
        ),
        "kernel-ring": (
            "kr_case_transport_udp",
            "kr_config_check_ok",
            "kr_guard_ready",
            "kr_fixture_bounded",
            "kr_kernel_counters_available",
            "kr_reserve_failed_observed",
            "kr_counter_monotonic",
            "kr_no_semantic_hole",
            "kr_service_bytes_unchanged",
            "kr_recovery_capture",
            "kr_ack_within_durable",
            "kr_no_duplicate_rows",
            "kr_no_oom",
        ),
        "postflight": (
            "owned_resources_released",
            "netns_dir_cleanup",
            "artifacts_unchanged_after",
            "no_bpf_pin_created",
            "no_stale_lab_mount",
            HOST_GATE,
        ),
    },
    "resource": {
        "preflight": (
            "res_case_id",
            "res_artifact_identity",
            "res_cgroup_bounds",
            "res_host_identity",
            "res_build_profile",
            "res_process_identity",
            "res_network_isolated",
        ),
        "idle": ("res_idle_samples", "res_metrics_present"),
        "load": ("res_load_samples",),
        "soak": ("res_soak_samples",),
        "postflight": (
            "res_no_oom",
            "res_peak_within_cgroup",
            "res_spec_targets_reported",
            "res_cleanup",
            "res_host_unchanged",
            "netns_dir_cleanup",
            "artifacts_unchanged_after",
            HOST_GATE,
        ),
    },
}

# Diagnostics are allowed but never required, and never make a case pass.
DIAGNOSTIC_GATES: dict[str, tuple[str, ...]] = {
    "spool_cap": (
        "sat_admission_queue_full_observed",
        "sat_channel_backpressure_observed",
        "sat_kernel_ring_counter_crosscheck",
        "sat_loss_reset_across_core",
    ),
    "kernel_ring": ("kr_counter_sources_agree",),
    "resource": (),
}

# Cases the driver must refuse today. Required future work, not a waiver.
UNAVAILABLE_CASES = {
    "kernel_ring": "UNAVAILABLE: SAT-2 kernel_ring awaits its own separately reviewed fix",
    "resource": "UNAVAILABLE: TB-RES resource measurement awaits its own separately reviewed fix",
}


def case_phases(case: str) -> tuple[str, ...]:
    try:
        return CASE_PHASES[case]
    except KeyError:
        raise ValueError(f"unknown case: {case!r}")


def required_gate_rows(case: str) -> list[tuple[str, tuple[str, ...]]]:
    if case not in REQUIRED_GATES_BY_PHASE:
        raise ValueError(f"unknown case: {case!r}")
    rows: list[tuple[str, tuple[str, ...]]] = []
    for phase in CASE_PHASES[case]:
        for gate in REQUIRED_GATES_BY_PHASE[case][phase]:
            rows.append((phase, (gate,)))
    return rows


def required_gate_names(case: str) -> set[str]:
    return {gate for _phase, gates in required_gate_rows(case) for gate in gates}


# ---------------------------------------------------------------------------
# Config rendering / validation.
# ---------------------------------------------------------------------------


def render_config(
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
    transport: str = "udp",
) -> str:
    """Render the smallest-valid-budget Guard TOML for the saturation case.

    Both budgets are the exact product minima, so a bounded burst reaches
    saturation with no test-only hook. ``socket_mode`` is 0600 because the SAT-1
    lab runs Guard and Core as the same uid; the distinct-uid 0660 path is a
    separate task (TB-05) and is not claimed here.
    """
    if transport != SAT_TRANSPORT:
        raise ValueError(f"saturation transport must be {SAT_TRANSPORT}")
    return f"""# Generated by the guard-resilience driver. Lab-only; no secrets.
socket = "{lab_root}/run/guard.sock"
socket_mode = 0o600
state_file = "{lab_root}/guard/last-good.json"
allowed_core_uid = {int(lab_uid)}
instance_id = "guard-resilience-{token}"

[capture]
enabled = true
spool_path = "{lab_root}/guard/spool"
spool_quota_bytes = 8388608
history_bytes = 1048576
history_ttl_ms = 600000
preview_bytes = 128
max_flows = 256
tcp_idle_ms = 60000
udp_idle_ms = 10000
out_of_order_segments = 32
reassembly_window_bytes = 65536
global_pending_bytes = 4194304
sample_max_bytes = 4096

[kernel]
expected_object_sha256 = "{object_sha}"

[mirror]
enabled = false
archive_root = "{lab_root}/guard/mirror"
workers = 2

[snapshot]
revision = 1

[[snapshot.services]]
id = "{SAT_SERVICE_ID}"
transport = "udp"
protocol_id = "raw"
enabled = true
retain_history = true

[snapshot.services.backend]
kind = "guard"
interfaces = ["{veth}"]
local_addresses = ["{subnet}.1"]
service_ports = [{SAT_SERVICE_PORT}]
inspection_mode = "observe"
on_unavailable = "allow"
"""


def render_core_snapshot(*, veth: str, subnet: str) -> str:
    """Render the matching Core startup snapshot (the reviewed Core DTO).

    Shape verified against ``crates/hydra-domain/src/lib.rs:126-146`` and
    ``crates/hydra-domain/src/backend.rs:255-262`` (internally tagged by
    ``kind``), and against ``tests/operator/guard-team1/case_config.py:242-274``.
    Core loads ``--snapshot`` unconditionally, so a missing file stops the drain.
    """
    snapshot = {
        "revision": 1,
        "services": [
            {
                "id": SAT_SERVICE_ID,
                "transport": SAT_TRANSPORT,
                "protocol_id": "raw",
                "enabled": True,
                "retain_history": True,
                "backend": {
                    "kind": "guard",
                    "interfaces": [veth],
                    "local_addresses": [f"{subnet}.1"],
                    "service_ports": [SAT_SERVICE_PORT],
                    "inspection_mode": "observe",
                    "on_unavailable": "allow",
                },
            }
        ],
    }
    return json.dumps(snapshot, indent=2) + "\n"


# Exact reviewed key sets. The real DTOs are `#[serde(deny_unknown_fields)]`
# (crates/hydra-domain/src/lib.rs:125-130, :17-40), so an extra key would make
# Core refuse the snapshot at startup. The harness must reject it here instead.
SNAPSHOT_KEYS = frozenset({"revision", "services"})
SERVICE_KEYS = frozenset(
    {"backend", "forwarding", "tls", "id", "transport", "listen_address",
     "upstream_address", "protocol_id", "enabled", "retain_history", "protection"}
)
GUARD_BACKEND_KEYS = frozenset(
    {"kind", "interfaces", "local_addresses", "service_ports", "inspection_mode",
     "on_unavailable"}
)


def _unknown_keys(node: dict, allowed: frozenset[str]) -> list[str]:
    if not isinstance(node, dict):
        return []
    return sorted(set(node) - allowed)


def check_core_snapshot(text: str) -> tuple[dict[str, bool], bool]:
    """Validate the rendered Core snapshot against the reviewed DTO contract."""
    gates: dict[str, bool] = {}
    try:
        snapshot = json.loads(text)
        gates["json_parse"] = True
    except json.JSONDecodeError:
        return {"json_parse": False}, False
    if not isinstance(snapshot, dict):
        return {"json_parse": False}, False
    gates["no_unknown_snapshot_keys"] = not _unknown_keys(snapshot, SNAPSHOT_KEYS)
    gates["revision_is_one"] = snapshot.get("revision") == 1
    services = snapshot.get("services") or []
    gates["one_service"] = isinstance(services, list) and len(services) == 1
    if gates["one_service"]:
        service = services[0]
        backend = service.get("backend") or {}
        gates["no_unknown_service_keys"] = not _unknown_keys(service, SERVICE_KEYS)
        gates["no_unknown_backend_keys"] = not _unknown_keys(backend, GUARD_BACKEND_KEYS)
        gates["service_id"] = service.get("id") == SAT_SERVICE_ID
        gates["transport_udp"] = service.get("transport") == SAT_TRANSPORT
        gates["protocol_raw"] = service.get("protocol_id") == "raw"
        gates["enabled"] = service.get("enabled") is True
        gates["backend_guard"] = backend.get("kind") == "guard"
        gates["service_ports"] = backend.get("service_ports") == [SAT_SERVICE_PORT]
        gates["observe_mode"] = backend.get("inspection_mode") == "observe"
        gates["on_unavailable_allow"] = backend.get("on_unavailable") == "allow"
        gates["single_interface"] = isinstance(backend.get("interfaces"), list) and len(
            backend["interfaces"]
        ) == 1
        gates["single_local_address"] = isinstance(
            backend.get("local_addresses"), list
        ) and len(backend["local_addresses"]) == 1
        gates["no_proxy_listener"] = "listen_address" not in service
        gates["no_proxy_upstream"] = "upstream_address" not in service
    else:
        for key in (
            "no_unknown_service_keys",
            "no_unknown_backend_keys",
            "service_id",
            "transport_udp",
            "protocol_raw",
            "enabled",
            "backend_guard",
            "service_ports",
            "observe_mode",
            "on_unavailable_allow",
            "single_interface",
            "single_local_address",
            "no_proxy_listener",
            "no_proxy_upstream",
        ):
            gates[key] = False
    return gates, all(gates.values())


def check_config_shape(text: str, *, lab_uid: int | None = None) -> tuple[dict[str, bool], bool]:
    """Validate the rendered TOML against the saturation case contract."""
    import tomllib

    gates: dict[str, bool] = {}
    try:
        config = tomllib.loads(text)
        gates["toml_parse"] = True
    except (tomllib.TOMLDecodeError, ValueError):
        return {"toml_parse": False}, False

    capture = config.get("capture") or {}
    mirror = config.get("mirror") or {}
    gates["quota_is_minimum"] = capture.get("spool_quota_bytes") == SAT_QUOTA_BYTES
    gates["history_is_minimum"] = capture.get("history_bytes") == SAT_HISTORY_BYTES
    gates["max_flows"] = capture.get("max_flows") == SAT_MAX_FLOWS
    gates["preview_bytes"] = capture.get("preview_bytes") == SAT_PREVIEW_BYTES
    gates["capture_enabled"] = capture.get("enabled") is True
    gates["mirror_disabled"] = mirror.get("enabled") is False
    gates["socket_mode_0600"] = config.get("socket_mode") == SAT_SOCKET_MODE
    allowed = config.get("allowed_core_uid")
    gates["allowed_core_uid_present"] = isinstance(allowed, int) and not isinstance(allowed, bool)
    # The SAT-1 lab deliberately runs Guard and Core as the same uid. On the
    # Team1 root path that uid is 0; this is the existing same-uid 0600 lab, not
    # a least-privilege claim. The distinct-uid 0660 path is TB-05.
    gates["allowed_core_uid_matches_lab"] = (
        lab_uid is None
        or (gates["allowed_core_uid_present"] and allowed == lab_uid)
    )

    services = (config.get("snapshot") or {}).get("services") or []
    gates["one_service"] = len(services) == 1
    if len(services) == 1:
        service = services[0]
        backend = service.get("backend") or {}
        gates["service_transport_udp"] = service.get("transport") == "udp"
        gates["service_id"] = service.get("id") == SAT_SERVICE_ID
        gates["service_port"] = backend.get("service_ports") == [SAT_SERVICE_PORT]
        gates["observe_mode"] = backend.get("inspection_mode") == "observe"
        gates["on_unavailable_allow"] = backend.get("on_unavailable") == "allow"
        gates["backend_guard"] = backend.get("kind") == "guard"
        gates["single_interface"] = isinstance(backend.get("interfaces"), list) and len(
            backend["interfaces"]
        ) == 1
    else:
        for key in (
            "service_transport_udp",
            "service_id",
            "service_port",
            "observe_mode",
            "on_unavailable_allow",
            "backend_guard",
            "single_interface",
        ):
            gates[key] = False
    return gates, all(gates.values())


# ---------------------------------------------------------------------------
# CRC32C and the spool v2 envelope (C8 / I6).
# ---------------------------------------------------------------------------

_CRC32C_POLY = 0x82F63B78
_CRC32C_TABLE: list[int] = []


def _crc32c_table() -> list[int]:
    if not _CRC32C_TABLE:
        for index in range(256):
            crc = index
            for _ in range(8):
                crc = (crc >> 1) ^ _CRC32C_POLY if crc & 1 else crc >> 1
            _CRC32C_TABLE.append(crc)
    return _CRC32C_TABLE


def crc32c(data: bytes) -> int:
    """Castagnoli CRC32C, the same algorithm the product uses."""
    table = _crc32c_table()
    crc = 0xFFFFFFFF
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def is_uuid(value) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.fullmatch(value))


def canonical_state_bytes(state: dict) -> bytes:
    """serde_json's compact serialization of the `State` struct.

    Field order is the Rust declaration order; unknown fields are dropped exactly
    as serde does when it re-serializes the struct. `read_spool_state` separately
    *rejects* unknown fields, so a state with extras never reaches the checksum
    comparison as a trusted value.
    """
    ordered = {}
    for field in SPOOL_STATE_FIELDS:
        if field in state:
            value = state[field]
            if field == "holes":
                value = [[int(first), int(last)] for first, last in value]
            ordered[field] = value
    return json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _require_int(value, name: str, *, minimum: int = 0, maximum: int | None = None) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} is not an integer: {value!r}")
    if value < minimum:
        raise ValueError(f"{name} is below {minimum}: {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} exceeds {maximum}: {value}")
    return value


def read_spool_state(path: str | Path, *, verify_checksum: bool = True) -> dict:
    """Read the checksummed v2 envelope and return the nested ``state`` object.

    A malformed, missing, oversized, wrong-version, checksum-mismatched or
    out-of-range value is a hard error, never a quiet zero: a quiet zero could
    mask a false "no capture".
    """
    target = Path(path)
    try:
        raw = target.read_bytes()[: SPOOL_STATE_MAX + 1]
    except OSError as error:
        raise ValueError(f"spool state unreadable: {error}") from error
    if len(raw) > SPOOL_STATE_MAX:
        raise ValueError("spool state exceeds the 16 KiB bound")
    try:
        envelope = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"spool state is not JSON: {error}") from error
    if not isinstance(envelope, dict):
        raise ValueError("spool state is not a JSON object")
    if type(envelope.get("version")) is not int or envelope["version"] != SPOOL_STATE_VERSION:
        raise ValueError(f"unsupported envelope version {envelope.get('version')!r}")
    checksum = envelope.get("checksum")
    if type(checksum) is not int:
        raise ValueError("missing integer checksum")
    state = envelope.get("state")
    if not isinstance(state, dict):
        raise ValueError("missing state object")
    # I-7: reject unknown state fields instead of silently dropping them.
    unknown = sorted(set(state) - set(SPOOL_STATE_FIELDS))
    if unknown:
        raise ValueError(f"unknown spool state field(s): {unknown}")
    if verify_checksum:
        actual = crc32c(canonical_state_bytes(state))
        if actual != checksum:
            raise ValueError(
                f"spool state checksum mismatch: envelope={checksum} computed={actual}"
            )
    if type(state.get("version")) is not int or state["version"] != SPOOL_STATE_VERSION:
        raise ValueError(f"unsupported state version {state.get('version')!r}")
    _require_int(state.get("durable_seq"), "durable_seq")
    resolved = _require_int(state.get("resolved_through", 0), "resolved_through")
    next_seq = _require_int(state.get("next_seq", 0), "next_seq")
    acked = _require_int(state.get("acked_floor", 0), "acked_floor")
    _require_int(state.get("segment_index", 1), "segment_index", minimum=1)
    _require_int(state.get("updated_ms", 0), "updated_ms")
    if resolved < state["durable_seq"]:
        raise ValueError("resolved_through is below durable_seq")
    if acked > resolved:
        raise ValueError("acked_floor exceeds resolved_through")
    if next_seq != 0 and next_seq <= state["durable_seq"]:
        raise ValueError("next_seq is not after durable_seq")
    holes = state.get("holes", [])
    if not isinstance(holes, list):
        raise ValueError("holes is not a list")
    for entry in holes:
        if (
            not isinstance(entry, (list, tuple))
            or len(entry) != 2
            or type(entry[0]) is not int
            or type(entry[1]) is not int
            or entry[0] < 0
            or entry[1] < entry[0]
        ):
            raise ValueError(f"holes entry is not a bounded [first,last] pair: {entry!r}")
    if "holes_complete" in state and not isinstance(state["holes_complete"], bool):
        raise ValueError("holes_complete is not a boolean")
    epoch = state.get("epoch")
    if not is_uuid(epoch):
        raise ValueError(f"epoch is not a UUID: {epoch!r}")
    spool_path = state.get("spool_path")
    if not isinstance(spool_path, str) or not spool_path or len(spool_path) > 4096:
        raise ValueError("spool_path is empty or unbounded")
    return state


# ---------------------------------------------------------------------------
# Loss, ACK, pressure, monotonicity.
# ---------------------------------------------------------------------------


def _loss_map(status: dict | None) -> dict[str, int]:
    capture = (status or {}).get("capture") or {}
    entries = capture.get("loss") or []
    if isinstance(entries, dict):
        return {str(k): int(v) for k, v in entries.items()}
    result: dict[str, int] = {}
    for entry in entries:
        if isinstance(entry, dict) and "reason" in entry:
            result[str(entry["reason"])] = int(entry.get("count") or 0)
    return result


def evaluate_loss_reason(loss: dict[str, int]) -> str:
    """Classify admission loss: ``quota_full`` > ``queue_full`` > ``none``."""
    if int(loss.get("admission_quota_full") or 0) > 0:
        return "quota_full"
    if int(loss.get("admission_queue_full") or 0) > 0:
        return "queue_full"
    return "none"


def evaluate_ack(ack, durable) -> dict:
    """ACK must never pass the durable watermark."""
    if not isinstance(ack, int) or isinstance(ack, bool):
        return {"within": False, "equal": False, "reason": "ack missing"}
    if not isinstance(durable, int) or isinstance(durable, bool):
        return {"within": False, "equal": False, "reason": "durable missing"}
    return {
        "within": ack <= durable,
        "equal": ack == durable,
        "reason": f"ack={ack} durable={durable}",
    }


def evaluate_spool_pressure(quota_full: int, spool_bytes: int) -> dict:
    """Pressure is quota exhaustion or at least 90 % of the configured quota."""
    threshold = int(0.9 * SAT_QUOTA_BYTES)
    observed = int(quota_full or 0) > 0 or int(spool_bytes or 0) >= threshold
    return {
        "observed": observed,
        "quota_full": int(quota_full or 0),
        "spool_bytes": int(spool_bytes or 0),
        "threshold": threshold,
    }


def _dropped(status: dict | None) -> int | None:
    capture = (status or {}).get("capture")
    if not isinstance(capture, dict):
        return None
    value = capture.get("dropped_events")
    if type(value) is not int:
        return None
    return value


def evaluate_monotonic(series: list) -> dict:
    """Non-decreasing check over *measured* integer samples only.

    A missing/non-integer sample is not silently dropped: the caller must pass
    only samples it actually measured, and a list shorter than two is
    unprovable.
    """
    if len(series) < 2:
        return {"ok": False, "proven": False, "reason": "fewer than two measured samples"}
    clean = []
    for value in series:
        if isinstance(value, bool) or not isinstance(value, int):
            return {"ok": False, "proven": False, "reason": f"non-integer sample {value!r}"}
        clean.append(value)
    decreasing = [i for i in range(1, len(clean)) if clean[i] < clean[i - 1]]
    return {
        "ok": not decreasing,
        "proven": True,
        "series": clean,
        "reason": "monotonic" if not decreasing else f"decrease at index {decreasing[0]}",
    }


# ---------------------------------------------------------------------------
# Pre-Consumer GuardStatus probe input contract (C5, joined to the actual tool).
#
# The probe lives in tests/operator/guard-status-probe and is being reviewed
# separately. This harness consumes its **documented** schema
# (schema/measurement.schema.json, probe_protocol_version `guard-status-probe/1`)
# and its **documented** CLI. It never fabricates a counter sample.
#
# Runtime activation is gated on a separate parent approval handoff: the candidate
# binary SHA below is pinned, but ``PROBE_APPROVAL_STATE`` is PENDING. A real run
# must find a root-owned approval file that names the same SHA.
# ---------------------------------------------------------------------------

PROBE_PROTOCOL_VERSION = "guard-status-probe/1"
PROBE_JOB = "guard-status-probe/1"
PROBE_SOURCE = "sat1-guard-status-readonly"
PROBE_POINTS = ("t0", "t1", "t2")
PROBE_UNITS_CAPTURE = {
    "durable_sequence": "records",
    "acked_floor": "records",
    "spool_bytes": "bytes",
    "dropped_events": "events",
    "loss": "events",
}
# Probe COMPONENT approval (tool-level only) — ROUND 4 RE-PIN.
#
# The previously approved bytes `ed9a7d78…` and their handoff `d6910093…` were
# CLEARED from this host (both the binary and the handoff file are absent). A
# byte-identical restore was attempted and failed (rustc 1.100.0 unavailable), so
# the replacement binary is DIFFERENT BYTES and was reviewed fresh:
#
#   review      /var/tmp/hydra-pinned-20261208/reviews/guard-status-probe-rebuild-review.md
#               sha256 1142a1f4484f29f26963d78ee90e637eb10440e929dc9ce0abd3c9ab0e0262bf
#               verdict APPROVE_PROBE_FOR_BOUNDED_GETSTATUS_TEST (component only)
#   binary      /var/tmp/hydra-pinned-20261208/bin/guard-status-probe
#               sha256 9178105a190b3f723a8ae2cfc00934ac2790bad31c2e08265689d47bdc0fbeb0
#               size 1,767,072 (built with rustc 1.100.1; GLIBC <= 2.34)
#   source      18 files, manifest sha256 4cc9bed688ae2ad4b5d4a7c63268190cab421559c6b3f05c692f7500e8d68b7d
#
# This is a FRESH APPROVAL OF NEW BYTES, not a restoration or identity waiver of
# `ed9a7d78…`, and NOT SAT-1 runtime approval. The original `ed9a` metadata is
# MISSING (external cleanup); it cannot be re-verified from disk.
PROBE_CANDIDATE_SHA = "9178105a190b3f723a8ae2cfc00934ac2790bad31c2e08265689d47bdc0fbeb0"
PROBE_CANDIDATE_SIZE = 1767072
PROBE_CANDIDATE_ROUND = "guard-status-probe/rebuild-20261206"
PROBE_SOURCE_MANIFEST_SHA = (
    "4cc9bed688ae2ad4b5d4a7c63268190cab421559c6b3f05c692f7500e8d68b7d"
)
# Every earlier candidate is UNAPPROVED HISTORICAL and must never be a fallback.
PROBE_SUPERSEDED_SHAS = frozenset({
    "f8169a921bb05fa2af767d362a46baea1e884d9c1ba712c6a1b2eaa42273a8b7",
    "ed9a7d783ef04acd1b10e15817861e072a14fa5234fd7faf276138c37019a404",
})
# Backwards-compatible single alias (round-3 name) for the newest superseded hash.
PROBE_SUPERSEDED_SHA = "ed9a7d783ef04acd1b10e15817861e072a14fa5234fd7faf276138c37019a404"
# Tool: component approved. SAT-1 join: pending its own review.
PROBE_TOOL_APPROVAL_STATE = "APPROVED_TOOL_FOR_BOUNDED_GETSTATUS_TEST"
PROBE_APPROVAL_STATE = "PENDING_PARENT_HANDOFF"
PROBE_APPROVAL_REPORT = f"{DURABLE_STORE}/reviews/guard-status-probe-rebuild-review.md"
PROBE_APPROVAL_REPORT_SHA = (
    "1142a1f4484f29f26963d78ee90e637eb10440e929dc9ce0abd3c9ab0e0262bf"
)
# Durable tool handoff (round 8). The prior handoff record `f0af57df…` is MISSING
# and cannot be reproduced byte-exactly (it embeds its own creation UTC). The
# durable record below is a NEW handoff for the SAME already-approved binary
# bytes: it references review 1142a1f4…, is not a restoration of `f0af57df…`, is
# not SAT-1/runtime approval, and records self_approval=false /
# not_a_sat1_approval=true. It lives in the durable store, not /tmp.
PROBE_HANDOFF_PATH = f"{DURABLE_STORE}/approved-tool-handoff.json"
PROBE_HANDOFF_SHA = "fd217881ed77683451233abc2dc29fe849c0fc1b460e8b5b7cf6e8a977133b45"
PROBE_HANDOFF_SIZE = 4226
PROBE_HANDOFF_SCHEMA = "hydra-approved-tool-handoff/1"
# The prior (missing) handoff for the same approved bytes. It is never accepted:
# its bytes are absent, and the exact-bytes pin below is the durable record.
PROBE_PRIOR_HANDOFF_MISSING_SHA = (
    "f0af57dfda7232b55d14396664350129d028be2b6d0ec2714654f4659999cfb7"
)
# Handoffs from the cleared prior package are historical and never accepted.
PROBE_SUPERSEDED_HANDOFF_SHAS = frozenset({
    "d69100933c828a9df60e115762d17c1d5403ca13c5ac0c012a0f4aba32266b67",
})
MAX_PROBE_LOSS_ENTRIES = 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_MS_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"
)
_PROBE_REQUIRED = frozenset({
    "probe_protocol_version", "observed_at", "monotonic_elapsed_ms",
    "request_socket_path", "peer_euid", "point", "success", "rpc", "provenance",
    "instance_id", "expected_instance_id", "instance_match", "epoch_id",
    "expected_epoch_id", "epoch_match", "mode", "supported_inspection_modes",
    "capability", "capture", "units",
})
_PROBE_INSTANCE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PROBE_LOSS_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_PROBE_MODES = frozenset({
    "observe", "shadow", "fast", "strict_response", "unspecified", "none", "multiple",
})
_U64_MAX = (1 << 64) - 1


class ProbeError(ValueError):
    """A probe measurement file is missing, malformed or mis-scoped."""


def _probe_u64(value, name: str) -> int:
    if type(value) is not int:
        raise ProbeError(f"{name} is not an integer: {value!r}")
    if value < 0 or value > _U64_MAX:
        raise ProbeError(f"{name} is out of u64 range: {value}")
    return value


def _probe_subobject(data: dict, name: str, required: frozenset[str]) -> dict:
    node = data.get(name)
    if not isinstance(node, dict):
        raise ProbeError(f"{name} is not a JSON object")
    missing = sorted(required - set(node))
    if missing:
        raise ProbeError(f"{name} is missing {missing}")
    extra = sorted(set(node) - required)
    if extra:
        raise ProbeError(f"{name} has unknown field(s) {extra}")
    return node


def read_probe_measurement(path: str | Path, *, expected_point: str) -> dict:
    """Read and validate one probe measurement against the *actual* schema.

    No value is invented. A missing file, a wrong protocol version, a wrong point,
    an unknown/absent field, a non-integer counter or a wrong unit is a hard
    ``ProbeError``.
    """
    if expected_point not in PROBE_POINTS:
        raise ProbeError(f"unknown probe point {expected_point!r}")
    target = Path(path)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProbeError(f"probe {expected_point} unreadable: {error}") from error
    if not isinstance(data, dict):
        raise ProbeError(f"probe {expected_point} is not a JSON object")
    missing = sorted(_PROBE_REQUIRED - set(data))
    if missing:
        raise ProbeError(f"probe {expected_point} is missing {missing}")
    extra = sorted(set(data) - _PROBE_REQUIRED)
    if extra:
        raise ProbeError(f"probe {expected_point} has unknown field(s) {extra}")
    if data["probe_protocol_version"] != PROBE_PROTOCOL_VERSION:
        raise ProbeError(
            f"probe protocol {data['probe_protocol_version']!r} != {PROBE_PROTOCOL_VERSION}"
        )
    if data["point"] != expected_point:
        raise ProbeError(f"probe point {data['point']!r} != {expected_point}")
    if data["success"] is not True:
        raise ProbeError(f"probe {expected_point} did not report success")
    if not isinstance(data["observed_at"], str) or not _RFC3339_MS_RE.fullmatch(data["observed_at"]):
        raise ProbeError(f"probe {expected_point} observed_at is not RFC3339 with milliseconds")
    _probe_u64(data["monotonic_elapsed_ms"], "monotonic_elapsed_ms")
    if not isinstance(data["request_socket_path"], str) or not data["request_socket_path"]:
        raise ProbeError(f"probe {expected_point} request_socket_path is missing")
    _probe_u64(data["peer_euid"], "peer_euid")
    rpc = _probe_subobject(data, "rpc", frozenset({"status", "code", "category"}))
    if rpc != {"status": "ok", "code": 0, "category": "ok"}:
        raise ProbeError(f"probe {expected_point} rpc is not ok: {rpc!r}")
    provenance = _probe_subobject(
        data, "provenance",
        frozenset({"job", "source", "probe_binary_sha256", "guard_build_version"}),
    )
    if provenance["job"] != PROBE_JOB or provenance["source"] != PROBE_SOURCE:
        raise ProbeError(f"probe {expected_point} provenance job/source is not fixed")
    probe_sha = provenance["probe_binary_sha256"]
    if probe_sha is not None and (
        not isinstance(probe_sha, str) or not _HEX64_RE.fullmatch(probe_sha)
    ):
        raise ProbeError(f"probe {expected_point} probe_binary_sha256 is not 64 hex or null")
    if not isinstance(provenance["guard_build_version"], str):
        raise ProbeError(f"probe {expected_point} guard_build_version is missing")
    if not isinstance(data["instance_id"], str) or not _PROBE_INSTANCE_RE.fullmatch(data["instance_id"]):
        raise ProbeError(f"probe {expected_point} instance_id is invalid")
    if not is_uuid(data["epoch_id"]):
        raise ProbeError(f"probe {expected_point} epoch_id is not a UUID")
    if data["mode"] not in _PROBE_MODES:
        raise ProbeError(f"probe {expected_point} mode {data['mode']!r} is unknown")
    modes = data["supported_inspection_modes"]
    if not isinstance(modes, list) or len(modes) > 16 or any(
        not isinstance(mode, str) or mode not in _PROBE_MODES - {"none", "multiple"}
        for mode in modes
    ):
        raise ProbeError(f"probe {expected_point} supported_inspection_modes is invalid")

    expected_instance = data["expected_instance_id"]
    instance_match = data["instance_match"]
    expected_epoch = data["expected_epoch_id"]
    epoch_match = data["epoch_match"]
    if expected_instance is not None and not isinstance(expected_instance, str):
        raise ProbeError(f"probe {expected_point} expected_instance_id is invalid")
    if expected_epoch is not None and not is_uuid(expected_epoch):
        raise ProbeError(f"probe {expected_point} expected_epoch_id is not a UUID")
    if instance_match not in (True, False, None) or isinstance(instance_match, str):
        raise ProbeError(f"probe {expected_point} instance_match is invalid")
    if epoch_match not in (True, False, None) or isinstance(epoch_match, str):
        raise ProbeError(f"probe {expected_point} epoch_match is invalid")
    # The point decides whether pins are required.
    if expected_point == "t0":
        if expected_instance is not None or expected_epoch is not None \
                or instance_match is not None or epoch_match is not None:
            raise ProbeError("probe t0 must not carry expectation pins")
    else:
        if instance_match is not True or epoch_match is not True:
            raise ProbeError(f"probe {expected_point} expectations did not match")
        if expected_instance != data["instance_id"] or expected_epoch != data["epoch_id"]:
            raise ProbeError(f"probe {expected_point} expected values disagree with the status")

    capability = _probe_subobject(
        data, "capability",
        frozenset({"kernel_available", "kernel_object_sha256", "abi_version", "tcx_probe"}),
    )
    if capability["kernel_available"] is not True:
        raise ProbeError(f"probe {expected_point} reports kernel_available=false")
    digest = capability["kernel_object_sha256"]
    if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
        raise ProbeError(f"probe {expected_point} kernel_object_sha256 is not 64 hex")
    _probe_u64(capability["abi_version"], "abi_version")
    if capability["tcx_probe"] not in ("unspecified", "unsupported", "failed", "ok"):
        raise ProbeError(f"probe {expected_point} tcx_probe is unknown")

    capture = _probe_subobject(
        data, "capture",
        frozenset({
            "spool_epoch_id", "durable", "durable_sequence", "acked_floor",
            "spool_bytes", "halted", "degraded", "dropped_events", "loss",
            "loss_truncated", "loss_omitted_count",
        }),
    )
    if not is_uuid(capture["spool_epoch_id"]):
        raise ProbeError(f"probe {expected_point} capture.spool_epoch_id is not a UUID")
    if capture["spool_epoch_id"] != data["epoch_id"]:
        raise ProbeError(f"probe {expected_point} capture epoch disagrees with status epoch")
    for flag in ("durable", "halted", "degraded"):
        if not isinstance(capture[flag], bool):
            raise ProbeError(f"probe {expected_point} capture.{flag} is not a boolean")
    for key in ("durable_sequence", "acked_floor", "spool_bytes", "dropped_events"):
        _probe_u64(capture[key], f"capture.{key}")
    if not isinstance(capture["loss_truncated"], bool):
        raise ProbeError(f"probe {expected_point} capture.loss_truncated is not a boolean")
    if expected_point != "t0" and capture["loss_truncated"] is True:
        # An incomplete loss map is not a measurement (reviewer I2 / PJ-5).
        raise ProbeError(
            f"probe {expected_point} reports loss_truncated=true (incomplete loss map)"
        )
    _probe_u64(capture["loss_omitted_count"], "capture.loss_omitted_count")
    loss = capture["loss"]
    if not isinstance(loss, dict):
        raise ProbeError(f"probe {expected_point} capture.loss is not an object")
    if len(loss) > MAX_PROBE_LOSS_ENTRIES:
        raise ProbeError(f"probe {expected_point} capture.loss exceeds the bounded map")
    for reason, count in loss.items():
        if not isinstance(reason, str) or not _PROBE_LOSS_KEY_RE.fullmatch(reason):
            raise ProbeError(f"probe {expected_point} loss key {reason!r} is invalid")
        _probe_u64(count, f"capture.loss[{reason!r}]")

    units = _probe_subobject(data, "units", frozenset({"monotonic_elapsed_ms", "capture"}))
    if units["monotonic_elapsed_ms"] != "milliseconds":
        raise ProbeError(f"probe {expected_point} units.monotonic_elapsed_ms is wrong")
    capture_units = _probe_subobject(units, "capture", frozenset(PROBE_UNITS_CAPTURE))
    if capture_units != PROBE_UNITS_CAPTURE:
        raise ProbeError(f"probe {expected_point} units.capture is wrong")

    # The capability is part of the SAT-1 contract, not just provenance.
    if digest != APPROVED["object"]:
        raise ProbeError(
            f"probe {expected_point} kernel object {digest} != approved {APPROVED['object']}"
        )
    _probe_u64(capability["abi_version"], "abi_version")
    if capability["abi_version"] != 1:
        raise ProbeError(f"probe {expected_point} abi_version {capability['abi_version']} != 1")
    if capability["tcx_probe"] != "ok":
        raise ProbeError(f"probe {expected_point} tcx_probe is {capability['tcx_probe']!r}, not ok")
    if data["mode"] != "observe":
        raise ProbeError(f"probe {expected_point} mode is {data['mode']!r}, not observe")
    return data


def merge_probe_measurements(points: dict[str, dict]) -> dict:
    """Combine t0/t1/t2 into one record; all three must describe one run."""
    if set(points) != set(PROBE_POINTS):
        raise ProbeError(f"probe must provide exactly {list(PROBE_POINTS)}")
    t0 = points["t0"]
    shas = {
        point["provenance"]["probe_binary_sha256"] for point in points.values()
    }
    if len(shas) != 1:
        raise ProbeError("the three probe points report different probe_binary_sha256 values")
    probe_sha = shas.pop()
    if probe_sha is None:
        raise ProbeError("the probe reported a null probe_binary_sha256; identity is unproven")
    if probe_sha in PROBE_SUPERSEDED_SHAS:
        raise ProbeError(
            f"probe binary sha256 {probe_sha} is a superseded/unapproved historical binary"
        )
    if probe_sha != PROBE_CANDIDATE_SHA:
        raise ProbeError(f"probe binary sha256 {probe_sha} != pinned candidate {PROBE_CANDIDATE_SHA}")
    instances = {point["instance_id"] for point in points.values()}
    epochs = {point["epoch_id"] for point in points.values()}
    if len(instances) != 1:
        raise ProbeError("the three probe points report different instance_id values")
    if len(epochs) != 1:
        raise ProbeError("the three probe points report different epoch_id values")
    sockets = {point["request_socket_path"] for point in points.values()}
    if len(sockets) != 1:
        raise ProbeError("the three probe points contacted different socket paths")
    for point in points.values():
        if point["capture"]["loss_truncated"] is True:
            raise ProbeError("a probe point reports loss_truncated=true (incomplete loss map)")
        if point["capture"]["loss_omitted_count"] != 0:
            raise ProbeError("a probe point reports omitted loss entries")
    return {
        "probe_protocol_version": PROBE_PROTOCOL_VERSION,
        "probe_binary_sha256": probe_sha,
        "instance_id": instances.pop(),
        "epoch_id": epochs.pop(),
        "request_socket_path": sockets.pop(),
        "points": {name: points[name] for name in PROBE_POINTS},
        "t0_observed_at": t0["observed_at"],
    }


def _parse_observed_at(value: str) -> int:
    """RFC3339 UTC milliseconds -> integer epoch milliseconds (no local clock)."""
    import datetime

    parsed = datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return int(parsed.timestamp() * 1000)


def evaluate_loss_monotonic(
    probe: dict | None,
    *,
    expected_instance: str | None,
    epoch: str | None,
    expected_socket_path: str | None,
    burst_start_epoch: float | None,
    burst_end_epoch: float | None,
    core_start_epoch: float | None,
) -> dict:
    """Three measured GuardStatus points (t0/t1/t2) in a proven order.

    Ordering is taken from each measurement's ``observed_at`` wall clock, never
    from ``monotonic_elapsed_ms`` across calls. Required order:
    ``t0 <= burst_start <= burst_end <= t1 < core_start <= t2``.
    """
    if not isinstance(probe, dict):
        return {
            "result": "NOT RUN",
            "reason": "no pre-Consumer GuardStatus probe measurement was supplied; "
                      "monotonicity is unproven (see the probe measurement contract)",
        }
    points = probe.get("points") or {}
    if set(points) != set(PROBE_POINTS):
        return {"result": "NOT RUN", "reason": "probe must provide exactly t0, t1 and t2"}
    if not expected_instance or probe.get("instance_id") != expected_instance:
        return {"result": "FAIL", "reason": "probe instance_id does not match the Guard instance"}
    if not epoch or probe.get("epoch_id") != epoch:
        return {"result": "FAIL", "reason": "probe epoch_id does not match the case epoch"}
    if not expected_socket_path or probe.get("request_socket_path") != expected_socket_path:
        return {"result": "FAIL", "reason": "probe contacted an unexpected socket path"}
    if burst_start_epoch is None or burst_end_epoch is None or core_start_epoch is None:
        return {
            "result": "NOT RUN",
            "reason": "burst_start/burst_end/core_start timestamps were not all recorded",
        }
    t0 = _parse_observed_at(points["t0"]["observed_at"])
    t1 = _parse_observed_at(points["t1"]["observed_at"])
    t2 = _parse_observed_at(points["t2"]["observed_at"])
    start = int(float(burst_start_epoch) * 1000)
    end = int(float(burst_end_epoch) * 1000)
    core = int(float(core_start_epoch) * 1000)
    if not (t0 <= start <= end <= t1 < core <= t2):
        return {
            "result": "FAIL",
            "reason": f"point ordering violated: t0={t0} start={start} end={end} "
                      f"t1={t1} core={core} t2={t2}",
        }
    loss_series: dict[str, list[int]] = {}
    reasons = set()
    for point in points.values():
        reasons |= set(point["capture"]["loss"])
    for reason in sorted(reasons):
        # An absent reason is absent, not a synthesized zero. A reason present at
        # one point and absent at a later point is a decrease.
        values = []
        for name in PROBE_POINTS:
            loss = points[name]["capture"]["loss"]
            if reason in loss:
                values.append(loss[reason])
            else:
                values.append(None)
        present = [value for value in values if value is not None]
        if len(present) != len(values):
            # absent then present is 0 -> N; present then absent is a decrease.
            if values[-1] is None:
                return {
                    "result": "FAIL",
                    "reason": f"loss reason {reason!r} disappeared at t2",
                }
            values = [0 if value is None else value for value in values]
        loss_series[reason] = values
    dropped = [points[name]["capture"]["dropped_events"] for name in PROBE_POINTS]
    monotonic = evaluate_monotonic(dropped)
    decreasing = [
        reason for reason, values in loss_series.items()
        if not evaluate_monotonic(values)["ok"]
    ]
    if not monotonic["ok"] or decreasing:
        return {
            "result": "FAIL",
            "reason": f"counter decrease: reasons={decreasing} dropped={dropped}",
        }
    return {
        "result": "PASS",
        "reason": f"probe {probe['probe_binary_sha256'][:12]} measured t0/t1/t2; "
                  f"dropped={dropped}; reasons={len(loss_series)}; "
                  f"t0<=burst<=t1<core<=t2",
    }


def load_probe_points(paths: dict[str, str]) -> dict[str, dict]:
    """Read and validate the three point files, then merge them."""
    points = {
        point: read_probe_measurement(paths[point], expected_point=point)
        for point in PROBE_POINTS
        if point in paths and paths[point]
    }
    return merge_probe_measurements(points)


def probe_approval_verdict(handoff: str | Path | None, *, actual_sha: str | None) -> dict:
    """Validate the tool owner's artifact-only approval handoff.

    The handoff is the SEPARATE trusted tool handoff (schema
    ``hydra-approved-tool-handoff/1``). Its own bytes are pinned, its component
    block must name the pinned binary hash/size, and its approval block must be a
    tool-level approval bound to the independent review report hash.

    It is not a user authorisation and never a SAT-1 runtime approval.
    """
    if PROBE_HANDOFF_SHA is None:
        return {
            "approved": False,
            "state": PROBE_APPROVAL_STATE,
            "reason": (
                "the new approved-tool handoff digest has not been relayed yet "
                f"(expected at {PROBE_HANDOFF_PATH}); the probe will not be executed"
            ),
        }
    if not handoff:
        return {
            "approved": False,
            "state": PROBE_APPROVAL_STATE,
            "reason": "no probe approval handoff supplied; the probe will not be executed",
        }
    target = Path(handoff)
    try:
        blob = target.read_bytes()
    except OSError as error:
        return {"approved": False, "state": PROBE_APPROVAL_STATE,
                "reason": f"probe approval handoff unreadable: {error}"}
    actual_handoff_sha = hashlib.sha256(blob).hexdigest()
    if PROBE_HANDOFF_SIZE is not None and len(blob) != PROBE_HANDOFF_SIZE:
        return {
            "approved": False,
            "state": PROBE_APPROVAL_STATE,
            "reason": f"handoff size {len(blob)} != pinned {PROBE_HANDOFF_SIZE}",
        }
    if actual_handoff_sha in PROBE_SUPERSEDED_HANDOFF_SHAS:
        return {
            "approved": False,
            "state": PROBE_APPROVAL_STATE,
            "reason": "handoff belongs to the cleared prior package (superseded, unapproved)",
        }
    if actual_handoff_sha != PROBE_HANDOFF_SHA:
        return {
            "approved": False,
            "state": PROBE_APPROVAL_STATE,
            "reason": "probe approval handoff bytes do not match the pinned handoff digest",
        }
    try:
        data = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return {"approved": False, "state": PROBE_APPROVAL_STATE,
                "reason": f"probe approval handoff is not JSON: {error}"}
    if not isinstance(data, dict):
        return {"approved": False, "state": PROBE_APPROVAL_STATE,
                "reason": "probe approval handoff is not a JSON object"}
    problems: list[str] = []
    if data.get("schema") != PROBE_HANDOFF_SCHEMA:
        problems.append(f"handoff schema {data.get('schema')!r} is not {PROBE_HANDOFF_SCHEMA}")
    approval = data.get("approval") if isinstance(data.get("approval"), dict) else {}
    if "APPROVE" not in str(approval.get("verdict", "")).upper():
        problems.append("handoff approval verdict is not an approval")
    if approval.get("not_a_sat1_approval") is not True:
        problems.append("handoff does not record not_a_sat1_approval=true")
    if approval.get("self_approval") is not False:
        problems.append("handoff does not record self_approval=false")
    review = data.get("independent_review") if isinstance(
        data.get("independent_review"), dict) else {}
    if review.get("report_sha256") != PROBE_APPROVAL_REPORT_SHA:
        problems.append("handoff independent_review.report_sha256 does not match the review")
    component = data.get("component") if isinstance(data.get("component"), dict) else {}
    sha = component.get("sha256")
    if sha in PROBE_SUPERSEDED_SHAS:
        problems.append("handoff names a superseded/unapproved historical binary")
    elif sha != PROBE_CANDIDATE_SHA:
        problems.append(f"handoff sha {sha!r} != pinned binary {PROBE_CANDIDATE_SHA}")
    if component.get("size_bytes") != PROBE_CANDIDATE_SIZE:
        problems.append(
            f"handoff size {component.get('size_bytes')!r} != pinned {PROBE_CANDIDATE_SIZE}"
        )
    if actual_sha != PROBE_CANDIDATE_SHA:
        problems.append(f"executed probe sha {actual_sha} != pinned binary {PROBE_CANDIDATE_SHA}")
    if problems:
        return {"approved": False, "state": PROBE_APPROVAL_STATE,
                "reason": "; ".join(problems)}
    return {
        "approved": True,
        "state": "APPROVED",
        "reason": (
            f"handoff {PROBE_HANDOFF_SHA[:12]} approves probe {PROBE_CANDIDATE_SHA[:12]} "
            "for a bounded read-only GetStatus test (tool approval only; "
            "SAT-1 runtime is still blocked)"
        ),
    }


def evaluate_cgroup_events(
    samples: list[dict], required_points: tuple[str, ...] = ("T0", "T1", "T2")
) -> dict:
    """Aggregate cgroup memory.events across every measured time point (C4).

    Every required point must be present. A missing point, a missing counter or
    any non-zero ``oom``/``oom_kill`` is a failure. Never a pass on absence.
    """
    if not samples:
        return {"ok": False, "reason": "no cgroup sample was measured", "measured": 0}
    present = {str((sample or {}).get("point")) for sample in samples}
    missing = [point for point in required_points if point not in present]
    if missing:
        return {
            "ok": False,
            "reason": f"missing cgroup sample point(s): {', '.join(missing)}",
            "measured": len(samples),
            "missing": missing,
        }
    oom = 0
    oom_kill = 0
    peaks = []
    identities = set()
    for index, sample in enumerate(samples):
        sample = sample or {}
        events = sample.get("memory_events")
        if not isinstance(events, dict):
            return {"ok": False, "reason": f"sample {index} has no memory.events", "measured": len(samples)}
        for name in ("oom", "oom_kill"):
            value = events.get(name)
            if type(value) is not int:
                return {
                    "ok": False,
                    "reason": f"sample {index} memory.events.{name} is not an integer",
                    "measured": len(samples),
                }
        # I-2: every point must be the same cgroup, with swap disabled.
        identity = (
            sample.get("cgroup_path"),
            sample.get("cgroup_inode"),
            sample.get("memory_max"),
            sample.get("cpu_max"),
            sample.get("pids_max"),
        )
        if not identity[0] or type(identity[1]) is not int or identity[2] in (None, "max"):
            return {
                "ok": False,
                "reason": f"sample {index} does not record cgroup path/inode/max/cpu/pids",
                "measured": len(samples),
            }
        identities.add(identity)
        if str(sample.get("memory_swap_max")) != "0":
            return {
                "ok": False,
                "reason": f"sample {index} memory.swap.max is {sample.get('memory_swap_max')!r}, not 0",
                "measured": len(samples),
            }
        oom = max(oom, int(events["oom"]))
        oom_kill = max(oom_kill, int(events["oom_kill"]))
        peak = sample.get("memory_peak")
        if type(peak) is int:
            peaks.append(peak)
    if len(identities) != 1:
        return {
            "ok": False,
            "reason": f"the cgroup identity changed across points: {sorted(identities)}",
            "measured": len(samples),
        }
    return {
        "ok": oom == 0 and oom_kill == 0,
        "oom": oom,
        "oom_kill": oom_kill,
        "peak": max(peaks) if peaks else None,
        "measured": len(samples),
        "cgroup": list(identities)[0],
        "reason": f"oom={oom} oom_kill={oom_kill} swap=0 across {len(samples)} sample(s) "
                  f"in one cgroup",
    }


# ---------------------------------------------------------------------------
# DB evidence (read-only).
# ---------------------------------------------------------------------------

# The unique-key column differs per table: `traffic_events_zstd` keys on
# `event_id`, the flow/message tables on `id` (migrations/0025_decoded_service_zstd.sql).
TABLE_KEY_COLUMN = {
    "traffic_flows_zstd": "id",
    "traffic_messages_zstd": "id",
    "traffic_events_zstd": "event_id",
}


def _counts(connection: sqlite3.Connection, table: str, service: str) -> dict:
    key = TABLE_KEY_COLUMN[table]
    total = connection.execute(
        f"SELECT COUNT(*) FROM {table} WHERE service_id=?", (service,)
    ).fetchone()[0]
    distinct = connection.execute(
        f"SELECT COUNT(DISTINCT {key}) FROM {table} WHERE service_id=?", (service,)
    ).fetchone()[0]
    return {"total": int(total), "distinct": int(distinct)}


def read_db_evidence(db: str | Path, service: str, epoch: str) -> dict:
    """Read capture_source / capture_ack / capture_loss and row counts read-only.

    ``capture_loss`` is queried for the case service **and** the case epoch, so a
    loss row from another epoch cannot be attributed to this run.
    """
    path = Path(db)
    if not path.is_file():
        raise ValueError(f"database not found: {path}")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        sources = [
            dict(row)
            for row in connection.execute(
                "SELECT epoch, backend_kind, instance_id, first_seen_ms, last_seen_ms "
                "FROM capture_source WHERE backend_kind='guard' ORDER BY last_seen_ms DESC"
            )
        ]
        row = connection.execute(
            "SELECT last_committed_sequence FROM capture_ack WHERE spool_epoch_id=?",
            (epoch,),
        ).fetchone()
        ack = int(row[0]) if row else None
        loss = [
            dict(row)
            for row in connection.execute(
                "SELECT service_id, epoch, reason, first_seq, last_seq, count, bytes_rejected "
                "FROM capture_loss WHERE service_id=? AND epoch=?",
                (service, epoch),
            )
        ]
        # Any loss row for the service in *any* epoch is reported separately so an
        # unexpected cross-epoch row is visible rather than silently ignored.
        other_epoch_loss = [
            dict(row)
            for row in connection.execute(
                "SELECT service_id, epoch, reason, first_seq, last_seq, count, bytes_rejected "
                "FROM capture_loss WHERE service_id=? AND epoch<>?",
                (service, epoch),
            )
        ]
        # A fresh lab DB should contain no loss row for any other service. An
        # unexpected record is a real signal, not something to ignore.
        other_service_loss = [
            dict(row)
            for row in connection.execute(
                "SELECT service_id, epoch, reason, first_seq, last_seq, count, bytes_rejected "
                "FROM capture_loss WHERE service_id<>?",
                (service,),
            )
        ]
        messages = _counts(connection, "traffic_messages_zstd", service)
        flows = _counts(connection, "traffic_flows_zstd", service)
        events = _counts(connection, "traffic_events_zstd", service)
        return {
            "capture_source": sources,
            "ack": ack,
            "loss": loss,
            "other_epoch_loss": other_epoch_loss,
            "other_service_loss": other_service_loss,
            "messages": messages,
            "flows": flows,
            "events": events,
            "rows": messages["total"],
        }
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Artifact identity / manifest binding (C7).
# ---------------------------------------------------------------------------


def artifact_verdict(expected: str, actual: str) -> str:
    if not actual:
        return "unpinned"
    return "match" if actual == expected else "mismatch"


def _dig(manifest: dict, path: tuple[str, ...]):
    node = manifest
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def manifest_binding(
    manifest: dict, approved: dict[str, str] | None = None
) -> tuple[bool, list[str]]:
    """Bind the manifest's five hashes to the fixed approved constants."""
    approved = approved or APPROVED
    problems: list[str] = []
    if not isinstance(manifest, dict):
        return False, ["manifest is not a JSON object"]
    artifacts = manifest.get("artifacts")
    if isinstance(artifacts, dict):
        unknown = sorted(set(artifacts) - IDENTITY_ROLES)
        if unknown:
            # A sixth/unknown role is refused: the record is exactly five roles.
            problems.append(f"identity record has unknown role(s): {unknown}")
    for label, path in MANIFEST_KEYS.items():
        value = _dig(manifest, path)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            problems.append(f"manifest {label} hash is missing or not 64-hex")
            continue
        if value != approved[label]:
            problems.append(f"manifest {label} {value} != approved {approved[label]}")
        declared_size = _dig(manifest, (path[0], path[1], "size_bytes"))
        if declared_size is not None:
            if type(declared_size) is not int:
                problems.append(f"manifest {label} size_bytes is not an integer")
            elif declared_size != APPROVED_SIZES[label]:
                problems.append(
                    f"manifest {label} size {declared_size} != approved "
                    f"{APPROVED_SIZES[label]}"
                )
    return (not problems, problems)


def manifest_verdict(
    actual_sha: str | None,
    size: int | None,
    schema: str | None,
    *,
    expected_sha: str = TRUSTED_MANIFEST_SHA,
    expected_size: int = TRUSTED_MANIFEST_SIZE,
    expected_schema: str = TRUSTED_MANIFEST_SCHEMA,
) -> tuple[bool, str]:
    """Pure decision for an identity record.

    Order matters so the reason is honest: a superseded trust input is named as
    such before the generic mismatch, and the old pair manifest can never be a
    fallback.
    """
    if actual_sha in SUPERSEDED_MANIFEST_SHAS:
        return False, (
            f"identity record sha256 {actual_sha} is the superseded pair manifest; "
            "it is MISSING and is not a fallback"
        )
    if not actual_sha or actual_sha != expected_sha:
        return False, f"identity record sha256 {actual_sha!r} != trusted {expected_sha}"
    if size != expected_size:
        return False, f"identity record size {size!r} != trusted {expected_size}"
    if schema != expected_schema:
        return False, f"identity record schema {schema!r} != trusted {expected_schema}"
    return True, f"identity record sha256={actual_sha} size={size} schema={schema}"


def manifest_trust(
    manifest_path: str | Path,
    expected_sha: str = TRUSTED_MANIFEST_SHA,
    expected_size: int = TRUSTED_MANIFEST_SIZE,
    expected_schema: str = TRUSTED_MANIFEST_SCHEMA,
) -> tuple[bool, str, str]:
    """Bind the identity-record file bytes to the pinned constants.

    Returns ``(ok, actual_sha, reason)``. A caller selects only the *path*; the
    bytes must equal the reviewed record. There is no override of the pinned hash,
    no "accept any" mode and no fallback to the superseded pair manifest.
    """
    path = Path(manifest_path)
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        return False, "", (
            "identity record unavailable at "
            f"{manifest_path}; the approved baseline identity record is required "
            "(the original pair manifest is MISSING and is not reconstructed)"
        )
    except OSError as error:
        return False, "", f"identity record unreadable: {error}"
    actual = hashlib.sha256(blob).hexdigest()
    schema = None
    try:
        parsed = json.loads(blob.decode("utf-8"))
        if isinstance(parsed, dict):
            schema = parsed.get("schema")
    except (UnicodeDecodeError, json.JSONDecodeError):
        schema = None
    ok, reason = manifest_verdict(
        actual, len(blob), schema,
        expected_sha=expected_sha, expected_size=expected_size,
        expected_schema=expected_schema,
    )
    return ok, actual, reason


def identity_review_verdict(
    report_path: str | Path,
    *,
    expected_report_sha: str = IDENTITY_REVIEW_SHA,
    record_sha: str = TRUSTED_MANIFEST_SHA,
) -> tuple[bool, str]:
    """Bind the *external review report* that authorises the adoption.

    The authority is the reviewed report bytes, not any field inside the record:
    the report must hash to the pinned digest, carry the bounded-staging verdict,
    and name the exact record SHA. A self-asserted approval field can never pass.
    """
    path = Path(report_path)
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        return False, (
            f"external identity review unavailable at {report_path}; adoption cannot "
            "be verified (a self-asserted approval field is not evidence)"
        )
    except OSError as error:
        return False, f"external identity review unreadable: {error}"
    actual = hashlib.sha256(blob).hexdigest()
    if actual != expected_report_sha:
        return False, f"external identity review sha256 {actual} != pinned {expected_report_sha}"
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError as error:
        return False, f"external identity review is not UTF-8: {error}"
    if IDENTITY_REVIEW_VERDICT not in text:
        return False, (
            f"external identity review does not carry the verdict "
            f"{IDENTITY_REVIEW_VERDICT}"
        )
    if record_sha not in text:
        return False, "external identity review does not bind the exact record sha256"
    return True, (
        f"external review {actual[:12]} approves identity record {record_sha[:12]} "
        "for bounded SAT-1 staging (identity-only; not runtime/pair/release approval)"
    )


def verify_artifacts(paths: dict[str, str]) -> tuple[bool, dict, list[str]]:
    """Hash every one of the five *actual* artifact files (C7).

    A missing path, a symlink or a hash mismatch is a failure. Returns
    ``(ok, observed, problems)``.
    """
    observed: dict[str, str] = {}
    problems: list[str] = []
    for label in ARTIFACT_LABELS:
        path = paths.get(label)
        if not path:
            problems.append(f"{label}: no path supplied")
            continue
        target = Path(path)
        if target.is_symlink():
            problems.append(f"{label}: symlinked artifact refused ({path})")
            continue
        if not target.is_file():
            problems.append(f"{label}: not a regular file ({path})")
            continue
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        observed[label] = digest
        if digest != APPROVED[label]:
            problems.append(f"{label}: sha256 {digest} != approved {APPROVED[label]}")
    return (not problems, observed, problems)


def embedded_object_digest(guard_binary: str | Path) -> str | None:
    """Best-effort read-only extraction of the embedded eBPF object from Guard.

    Uses the reviewed ``tests/operator/guard-team1/embed_object.py list`` helper
    when present. Returns ``None`` when the helper is unavailable; the caller then
    relies on the object file hash and must not claim an embedded comparison.
    """
    import subprocess

    helper = Path(__file__).resolve().parent.parent / "guard-team1" / "embed_object.py"
    if not helper.is_file():
        return None
    try:
        completed = subprocess.run(
            [sys.executable, str(helper), "list", str(guard_binary)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    for line in completed.stdout.splitlines():
        if "sha256=" in line:
            return line.split("sha256=", 1)[1].split()[0]
    return None


# ---------------------------------------------------------------------------
# Case evaluation.
# ---------------------------------------------------------------------------


def _gate(gates: dict[str, tuple[str, str]], name: str, result: bool, reason: str = "",
          notrun: str = "") -> None:
    if result:
        gates[name] = ("PASS", reason)
    elif notrun:
        gates[name] = ("NOT RUN", notrun)
    else:
        gates[name] = ("FAIL", reason)


def _config_gate(evidence: dict) -> tuple[bool, str]:
    config = evidence.get("config") or {}
    checks = {
        "quota": config.get("spool_quota_bytes") == SAT_QUOTA_BYTES,
        "history": config.get("history_bytes") == SAT_HISTORY_BYTES,
        "max_flows": config.get("max_flows") == SAT_MAX_FLOWS,
        "preview": config.get("preview_bytes") == SAT_PREVIEW_BYTES,
        "mirror": config.get("mirror_enabled") is False,
        "socket_mode": config.get("socket_mode") == SAT_SOCKET_MODE,
        "allowed_core_uid": isinstance(config.get("allowed_core_uid"), int)
        and not isinstance(config.get("allowed_core_uid"), bool),
        "allowed_core_uid_matches": config.get("allowed_core_uid_matches") is True,
        "observe": config.get("inspection_mode") == "observe",
        "port": config.get("service_port") == SAT_SERVICE_PORT,
        "check": evidence.get("config_check_ok") is True,
        "core_snapshot": evidence.get("core_snapshot_ok") is True,
    }
    failed = sorted(key for key, value in checks.items() if not value)
    return (not failed, "quota=8388608 history=1048576" if not failed
            else "failed: " + ", ".join(failed))


PEAK_MAX_GAP_S = 2.0


def evaluate_peak_binding(peak: dict, burst_end: float | None = None) -> dict:
    """The spool peak must be a *complete-window* sample of this burst.

    The producer starts the sampler before the burst, publishes readiness after
    the first sample, and stops it after the traffic ends. A bounded-gate PASS
    therefore requires ``started_at <= burst_start``, a real pre-burst sample,
    and ``ended_at >= burst_end`` (the sampler must observe the whole load). Any
    partial window is reported with an explicit ``coverage`` label and is never a
    bound claim — the caller turns that into NOT RUN, never PASS.
    """
    if not isinstance(peak, dict) or type(peak.get("bytes")) is not int:
        return {"ok": False, "coverage": "none",
                "reason": "no pre-drain spool peak was measured"}
    if peak.get("samples", 0) <= 0:
        return {"ok": False, "coverage": "none",
                "reason": "the spool peak sampler collected no sample"}
    if peak.get("burst_start_seen") is not True:
        return {"ok": False, "coverage": "none",
                "reason": "the spool sampler did not observe the burst start"}
    if type(peak.get("sampler_pid")) is not int or type(peak.get("sampler_starttime")) is not int:
        return {"ok": False, "coverage": "none",
                "reason": "the spool sampler did not record its own identity"}
    started = peak.get("started_at")
    ended = peak.get("ended_at")
    burst = peak.get("burst_start_epoch")
    if not all(isinstance(v, (int, float)) for v in (started, ended, burst)):
        return {"ok": False, "coverage": "none",
                "reason": "the spool sampler did not record its window"}
    before = peak.get("samples_before_burst")
    after = peak.get("samples_after_burst")
    if type(before) is not int or type(after) is not int:
        return {"ok": False, "coverage": "none",
                "reason": "the spool sampler did not record sample coverage"}
    if started > ended:
        return {"ok": False, "coverage": "none", "reason": "the sampler window is inverted"}
    if burst > ended:
        return {"ok": False, "coverage": "none",
                "reason": "the burst start is after the sampler ended"}
    if after <= 0:
        return {"ok": False, "coverage": "none",
                "reason": "no sampler sample fell inside the burst window"}

    # Coverage classification, stated explicitly so an incomplete window can
    # never be mistaken for a full-burst maximum.
    if started > burst:
        coverage = "post_burst_start"
    elif before <= 0:
        coverage = "no_preburst_sample"
    elif burst_end is None:
        coverage = "unbounded_end"
    elif float(ended) < float(burst_end):
        coverage = "partial_end"
    else:
        coverage = "complete_window"

    if float(peak.get("max_gap_s") or 0) > PEAK_MAX_GAP_S:
        return {"ok": False, "coverage": coverage,
                "reason": f"the spool sampler gap exceeds {PEAK_MAX_GAP_S}s"}

    result = {
        "bytes": peak["bytes"],
        "coverage": coverage,
        "samples_before_burst": before,
        "samples_after_burst": after,
    }
    if coverage == "complete_window":
        result["ok"] = True
        result["reason"] = (
            "peak bound to the full burst window (coverage=complete_window)"
        )
        return result

    # Any partial window is a measured sample, not a bound claim.
    result["ok"] = False
    result["reason"] = (
        f"the spool peak covers only part of the burst (coverage={coverage}); "
        "this is a sampled peak, not a bounded whole-burst maximum"
    )
    return result


def _fixture_bounded(evidence: dict) -> tuple[bool, str]:
    burst = evidence.get("burst") or {}
    caps = SAT_CAPS
    try:
        packets = int(burst["packets"])
        payload = int(burst["payload"])
        rate = float(burst["rate_pps"])
        seconds = float(burst["elapsed_s"])
        total = int(burst["bytes"])
    except (KeyError, TypeError, ValueError):
        return False, "burst summary is incomplete"
    ok = (
        0 < packets <= caps["max_packets"]
        and 0 < payload <= caps["payload"]
        and 0 < rate <= caps["max_rate"] + 0.5
        and 0 < seconds <= caps["max_seconds"] + 1.0
        and 0 < total <= caps["max_bytes"]
    )
    return ok, (
        f"packets={packets} payload={payload} rate={rate:.1f} "
        f"seconds={seconds:.1f} bytes={total}"
    )


def _bytes_unchanged(evidence: dict) -> tuple[bool, str]:
    """Sender/sink aggregate equality **and** a real pre/post fixture matrix."""
    sender = evidence.get("sender") or {}
    sink = evidence.get("sink") or {}
    fixture = evidence.get("fixture") or {}
    same = (
        isinstance(sender.get("packets"), int)
        and sender.get("packets") > 0
        and sender.get("packets") == sink.get("packets")
        and sender.get("bytes") == sink.get("bytes")
        and bool(sender.get("digest"))
        and sender.get("digest") == sink.get("digest")
    )
    fixture_ok = all(
        fixture.get(key) is True
        for key in ("pre_ok", "post_ok", "digests_equal", "zero_byte", "out_of_scope")
    )
    ok = same and fixture_ok
    return ok, (
        f"sender={sender.get('packets')}pkt/{sender.get('bytes')}B sink="
        f"{sink.get('packets')}pkt/{sink.get('bytes')}B digest_match={same} fixture={fixture_ok}"
    )


def _guard_ready(evidence: dict) -> tuple[bool, str, bool]:
    """Guard readiness from real attachment evidence, not socket presence (I1).

    Returns ``(ok, reason, unavailable)``. ``unavailable`` means the attachment
    measurement could not be taken (for example ``bpftool`` absent), which is
    NOT RUN, never PASS.
    """
    attachment = evidence.get("guard_attachment") or {}
    if attachment.get("available") is not True:
        return False, str(attachment.get("reason") or "no attachment evidence"), True
    ingress = attachment.get("ingress")
    egress = attachment.get("egress")
    capture_enabled = attachment.get("capture_enabled")
    # Object identity is proven by `sat_artifacts_unchanged` (the actual object
    # file). If the attachment evidence also names the object, it must match.
    object_hash = attachment.get("kernel_object_sha256")
    object_ok = object_hash is None or object_hash == APPROVED["object"]
    ok = (
        ingress == "attached"
        and egress == "attached"
        and capture_enabled is True
        and object_ok
    )
    return ok, (
        f"ingress={ingress} egress={egress} capture_enabled={capture_enabled} "
        f"object={object_hash} (object identity is proven by sat_artifacts_unchanged)"
    ), False


def evaluate_case(
    case: str, evidence: dict
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]], dict]:
    """Evaluate one case's gates from already-collected evidence.

    Returns ``(required_rows, diagnostic_rows, detail)``. Required rows belong in
    ``status.tsv``; diagnostic rows belong in a separate diagnostics file and can
    never make a case pass (I-8).
    """
    if case not in CASE_PHASES:
        raise ValueError(f"unknown case: {case!r}")
    if case in UNAVAILABLE_CASES:
        raise ValueError(UNAVAILABLE_CASES[case])
    gates: dict[str, tuple[str, str]] = {}
    diagnostics: dict[str, tuple[str, str]] = {}
    detail: dict = {"case": case}

    _evaluate_spool_cap(evidence, gates, diagnostics, detail)

    required = required_gate_names(case)
    verdict = "PASS"
    if any(gates.get(name, ("", ""))[0] == "FAIL" for name in required):
        verdict = "FAIL"
    elif any(gates.get(name, ("NOT RUN", ""))[0] == "NOT RUN" for name in required):
        verdict = "INCONCLUSIVE"
    detail["verdict"] = verdict
    rows = [(name, result, reason) for name, (result, reason) in gates.items()]
    diag_rows = [(name, result, reason) for name, (result, reason) in diagnostics.items()]
    return rows, diag_rows, detail


def _evaluate_spool_cap(evidence: dict, gates: dict, diagnostics: dict, detail: dict) -> None:
    transport = evidence.get("transport")
    _gate(gates, "sat_case_transport_udp", transport == SAT_TRANSPORT, f"transport={transport}")

    ok, reason = _config_gate(evidence)
    _gate(gates, "sat_config_tiny_budget", ok, reason)
    _gate(gates, "sat_config_check_ok", evidence.get("config_check_ok") is True,
          "hydra-guard --check accepted the rendered config")

    ready, ready_reason, ready_unavailable = _guard_ready(evidence)
    _gate(gates, "sat_guard_ready", ready, ready_reason,
          notrun=ready_reason if ready_unavailable else "")

    _gate(gates, "sat_core_not_consuming_during_burst",
          evidence.get("core_absent_during_burst") is True,
          "no Core PID / telemetry consumer during the burst")

    ok, reason = _fixture_bounded(evidence)
    _gate(gates, "sat_fixture_bounded", ok, reason)

    ok, reason = _bytes_unchanged(evidence)
    _gate(gates, "sat_service_bytes_unchanged", ok, reason)

    t0 = evidence.get("spool_t0") or {}
    t1 = evidence.get("spool_t1") or {}
    t2 = evidence.get("spool_t2") or {}
    durable0 = t0.get("durable_seq")
    durable1 = t1.get("durable_seq")
    durable2 = t2.get("durable_seq")
    _gate(
        gates,
        "sat_guard_capturing_without_core",
        isinstance(durable1, int) and isinstance(durable0, int) and durable1 > durable0,
        f"durable {durable0} -> {durable1}",
    )

    # T2 is the probe's own post-drain GuardStatus, not Core's cached projection.
    probe = evidence.get("probe")
    probe_points = (probe or {}).get("points") if isinstance(probe, dict) else None
    t2_capture = ((probe_points or {}).get("t2") or {}).get("capture") if probe_points else None
    loss_t2 = dict(t2_capture.get("loss") or {}) if isinstance(t2_capture, dict) else {}
    quota_full = int(loss_t2.get("admission_quota_full") or 0)
    queue_full = int(loss_t2.get("admission_queue_full") or 0)

    # C6: the spool bound and pressure use the *pre-drain* peak, measured during
    # the burst and at T1, not the post-drain directory size.
    peak = evidence.get("spool_peak") or {}
    binding = evaluate_peak_binding(
        peak, evidence.get("burst_end_epoch")
    )
    peak_bytes = peak.get("bytes")
    peak_measured = binding["ok"]
    baseline_bytes = peak.get("baseline_bytes")
    growth_bytes = peak.get("growth_bytes")
    # Pressure is judged on the burst's *growth*; the absolute bound is a
    # physical allocation limit and is not offset by the baseline.
    pressure = evaluate_spool_pressure(
        quota_full, growth_bytes if type(growth_bytes) is int else 0
    )
    _gate(
        gates,
        "sat_spool_pressure_observed",
        pressure["observed"],
        f"burst growth_bytes={growth_bytes} (peak {peak_bytes} - baseline "
        f"{baseline_bytes}) samples={peak.get('samples')} quota_full={quota_full} "
        f"threshold={pressure['threshold']} binding={binding['reason']}",
        notrun=("spool pressure was not observed or the peak is not bound to the burst; "
                "quota exhaustion is INCONCLUSIVE"),
    )

    reason_kind = evaluate_loss_reason(loss_t2)
    dropped = t2_capture.get("dropped_events") if isinstance(t2_capture, dict) else None
    if type(dropped) is not int:
        dropped = None
    if reason_kind == "none" or dropped is None or dropped <= 0:
        gates["sat_loss_reported"] = (
            "NOT RUN",
            f"admission_quota_full={quota_full} admission_queue_full={queue_full} "
            f"dropped_events={dropped}; no admission loss observed",
        )
    else:
        gates["sat_loss_reported"] = (
            "PASS",
            f"reason={reason_kind} admission_quota_full={quota_full} "
            f"admission_queue_full={queue_full} dropped_events={dropped}",
        )

    # I-C2: the mandatory bound gate requires a *complete-window* peak. A partial
    # window is a measured sampled peak, reported as NOT RUN — never a PASS.
    coverage = binding.get("coverage", "none")
    if coverage != "complete_window" or not peak_measured:
        gates["sat_spool_bytes_bounded"] = (
            "NOT RUN",
            f"the pre-drain peak is not bound to the whole burst "
            f"(coverage={coverage}); sampled peak_bytes={peak_bytes} "
            f"is not a bounded whole-burst maximum",
        )
    else:
        gates["sat_spool_bytes_bounded"] = (
            "PASS" if 0 < peak_bytes <= SAT_SPOOL_BOUND else "FAIL",
            f"pre-drain peak_bytes={peak_bytes} bound={SAT_SPOOL_BOUND} "
            f"(quota {SAT_QUOTA_BYTES} + SEGMENT_MAX {SEGMENT_MAX} + 1 MiB) "
            f"coverage={coverage}",
        )

    # C4: OOM is evaluated over every measured cgroup sample (T0/T1/T2).
    cgroup = evaluate_cgroup_events(evidence.get("cgroup_samples") or [])
    _gate(gates, "sat_no_oom", cgroup["ok"], cgroup["reason"],
          notrun=cgroup["reason"] if cgroup.get("measured") == 0 else "")

    db = evidence.get("db") or {}
    _gate(
        gates,
        "sat_core_drains_after_burst",
        isinstance(db.get("rows"), int) and db.get("rows", 0) > 0 and db.get("ack") is not None,
        f"rows={db.get('rows')} ack={db.get('ack')}",
    )

    ack_eval = evaluate_ack(db.get("ack"), durable2)
    _gate(
        gates,
        "sat_ack_within_durable",
        ack_eval["within"] and ack_eval["equal"],
        ack_eval["reason"] + " (must be equal after the drain)",
        notrun="the drain did not complete; ACK equality is unproven",
    )

    # C8: empty holes for the case epoch, holes_complete true, and *any*
    # capture_loss row for the epoch fails unless it is a known semantic reason.
    holes = t2.get("holes")
    holes_ok = isinstance(holes, list) and len(holes) == 0
    holes_complete = t2.get("holes_complete") is True
    loss_rows = db.get("loss") or []
    unknown_reasons = sorted(
        {str(row.get("reason")) for row in loss_rows if row.get("reason") not in KNOWN_LOSS_REASONS}
    )
    semantic_rows = [row for row in loss_rows if row.get("reason") in SEMANTIC_LOSS_REASONS]
    other_epoch = db.get("other_epoch_loss") or []
    other_service = db.get("other_service_loss") or []
    hole_ok = (
        holes_ok and holes_complete and not semantic_rows and not unknown_reasons
        and not other_epoch and not other_service
    )
    _gate(
        gates,
        "sat_no_semantic_hole",
        hole_ok,
        f"holes={holes} holes_complete={holes_complete} "
        f"semantic_loss_rows={len(semantic_rows)} unknown_reasons={unknown_reasons} "
        f"other_epoch_rows={len(other_epoch)} other_service_rows={len(other_service)}",
    )

    duplicates = {table: (db.get(table) or {}) for table in ("messages", "flows", "events")}
    no_dupes = all(
        isinstance(value.get("total"), int)
        and isinstance(value.get("distinct"), int)
        and value.get("total") == value.get("distinct")
        for value in duplicates.values()
    )
    _gate(
        gates,
        "sat_no_duplicate_rows",
        no_dupes,
        "; ".join(f"{table}={value.get('total')}/{value.get('distinct')}"
                  for table, value in duplicates.items()),
    )

    sources = db.get("capture_source") or []
    expected_instance = evidence.get("expected_instance_id")
    epoch = t2.get("epoch")
    identity_ok = (
        len(sources) == 1
        and sources[0].get("backend_kind") == "guard"
        and sources[0].get("epoch") == epoch
        and bool(expected_instance)
        and sources[0].get("instance_id") == expected_instance
    )
    _gate(
        gates,
        "sat_capture_source_identity",
        identity_ok,
        f"epoch={epoch} instance={expected_instance} rows={len(sources)}",
    )

    # C5: `sat_loss_counters_monotonic` is a REAL three-point (t0/t1/t2) proof
    # from the pre-Consumer GuardStatus probe and is NOT RUN without it. There is
    # no synthesized zero and no narrowed claim; without a probe the case is
    # INCONCLUSIVE.
    epoch_continuous = bool(epoch) and t2.get("epoch") == t1.get("epoch") == t0.get("epoch")
    monotonic = evaluate_loss_monotonic(
        probe,
        expected_instance=expected_instance,
        epoch=epoch,
        expected_socket_path=evidence.get("probe_socket_path"),
        burst_start_epoch=evidence.get("burst_start_epoch"),
        burst_end_epoch=evidence.get("burst_end_epoch"),
        core_start_epoch=evidence.get("core_start_epoch"),
    )
    if monotonic["result"] == "PASS" and not epoch_continuous:
        monotonic = {"result": "FAIL", "reason": "the spool epoch changed across the run"}
    gates["sat_loss_counters_monotonic"] = (monotonic["result"], monotonic["reason"])

    recovery = evidence.get("recovery") or {}
    _gate(
        gates,
        "sat_recovery_capture",
        recovery.get("observed") is True,
        f"baseline={recovery.get('baseline')} current={recovery.get('current')} "
        f"waited_s={recovery.get('waited_s')}",
        notrun=str(recovery.get("reason") or "recovery capture was not observed"),
    )

    # C8/I5: the out-of-scope scan must be complete, not a truncated first page.
    scan = evidence.get("out_of_scope_scan") or {}
    if scan.get("complete") is not True:
        gates["sat_out_of_scope_untouched"] = (
            "NOT RUN",
            f"the out-of-scope scan was incomplete (pages={scan.get('pages')} "
            f"flows={scan.get('flows')}); 'never captured' is unproven",
        )
    else:
        echoed = (evidence.get("fixture") or {}).get("out_of_scope") is True
        captured = scan.get("captured")
        gates["sat_out_of_scope_untouched"] = (
            "PASS" if (echoed and captured is False) else "FAIL",
            f"out_of_scope_port={evidence.get('out_of_scope_port')} echoed={echoed} "
            f"captured={captured} scanned_flows={scan.get('flows')} pages={scan.get('pages')}",
        )

    config = evidence.get("config") or {}
    _gate(
        gates,
        "sat_no_forward_loss_in_observe",
        config.get("inspection_mode") == "observe" and _bytes_unchanged(evidence)[0],
        "OBSERVE mode; service bytes unchanged; no enforcement",
    )

    # Diagnostics: written to a separate file, never required, never make a case
    # pass (I-8).
    if queue_full > 0:
        diagnostics["sat_admission_queue_full_observed"] = (
            "PASS", f"admission_queue_full={queue_full}")
    else:
        diagnostics["sat_admission_queue_full_observed"] = (
            "NOT RUN", "only quota pressure was reached; the queue-full proxy is not claimed")
    diagnostics["sat_channel_backpressure_observed"] = (
        "NOT RUN",
        "try_send failure is internal; admission_queue_full is the only observable proxy",
    )
    diagnostics["sat_kernel_ring_counter_crosscheck"] = (
        "NOT RUN", "kernel COUNTERS cross-check belongs to the unavailable kernel_ring case")
    probe_present = isinstance(evidence.get("probe"), dict)
    diagnostics["sat_loss_reset_across_core"] = (
        "PASS" if probe_present and monotonic["result"] == "PASS" else "NOT RUN",
        "pre-Consumer T0/T1 probe present and monotonic across the Core attach"
        if probe_present and monotonic["result"] == "PASS"
        else "BLOCKED: no pre-Consumer GuardStatus probe measurement; "
             "the monotonic required gate is NOT RUN and no reset claim is made",
    )

    detail["loss_reason"] = reason_kind
    detail["dropped_events"] = dropped
    detail["spool_peak_bytes"] = peak_bytes


# ---------------------------------------------------------------------------
# Status file, attestation and acceptance.
# ---------------------------------------------------------------------------


def read_status(path: str | Path) -> list[dict]:
    rows: list[dict] = []
    text = Path(path).read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line.strip() or line.startswith("phase\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        rows.append(
            {
                "phase": parts[0],
                "gate": parts[1],
                "result": parts[2],
                "reason": parts[3] if len(parts) > 3 else "",
            }
        )
    return rows


# The reused helper trees the driver sources or executes (I-4/§4.4). Each entry is
# (manifest prefix, path relative to the harness directory).
SOURCE_TREES: tuple[tuple[str, str], ...] = (
    ("", "."),
    ("guard-team1", "../guard-team1"),
    ("guard-lifecycle", "../guard-lifecycle"),
)


def _source_files(harness_dir: str | Path) -> list[tuple[str, Path]]:
    """Every harness file plus every reused helper, as (manifest name, path)."""
    root = Path(harness_dir).resolve()
    entries: list[tuple[str, Path]] = []
    for prefix, relative in SOURCE_TREES:
        base = (root / relative).resolve()
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts:
                continue
            name = path.relative_to(base).as_posix()
            entries.append((f"{prefix}/{name}" if prefix else name, path))
    return entries


def write_source_manifest(harness_dir: str | Path, out: str | Path) -> list[dict]:
    """Write ``<sha256>  <relative-path>`` for every harness and helper file."""
    entries = []
    lines = []
    for name, path in _source_files(harness_dir):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
        entries.append({"path": name, "sha256": digest})
    Path(out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return entries


def verify_source_manifest(
    manifest_path: str, harness_dir: str | Path
) -> tuple[bool, list[str], list[dict]]:
    """The manifest must cover every harness file *and* every reused helper."""
    path = Path(manifest_path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        return False, [f"source manifest unreadable: {error}"], []
    listed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            return False, [f"malformed source manifest line: {line[:60]!r}"], []
        listed[parts[1]] = parts[0]
    problems: list[str] = []
    entries: list[dict] = []
    actual = _source_files(harness_dir)
    actual_names = {name for name, _path in actual}
    for name, file_path in actual:
        if name not in listed:
            problems.append(f"source manifest does not list {name}")
            continue
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if digest != listed[name]:
            problems.append(f"source manifest hash mismatch for {name}")
        entries.append({"path": name, "sha256": digest})
    for name in listed:
        if name not in actual_names:
            problems.append(f"source manifest lists a missing file: {name}")
    return (not problems, problems, entries)


def _evidence_entry(path: str | Path | None, label: str) -> tuple[dict | None, list[str]]:
    if not path:
        return None, [f"{label} path is missing"]
    target = Path(path)
    try:
        stat = target.stat()
        blob = target.read_bytes()
    except OSError as error:
        return None, [f"{label} evidence unreadable: {error}"]
    if not blob:
        return None, [f"{label} evidence is empty"]
    return (
        {
            "path": str(target.resolve()),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "mtime": int(stat.st_mtime),
            "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime)),
            "bytes": len(blob),
        },
        [],
    )


def parse_snapshot_metadata(path: str | Path) -> dict:
    """Parse the ``key=value`` metadata header of a host snapshot.

    The snapshot keeps raw facts for a reviewer and a canonical ``state_sha256``
    that excludes every volatile field (C1). Only the canonical state digest is
    compared; ``collected`` is ordering metadata.
    """
    target = Path(path)
    text = target.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("## "):
            break
        if line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key:
            meta[key] = value.strip()
    return meta


def build_attestation(
    case: str,
    status_path: str,
    before_path: str | None,
    after_path: str | None,
    *,
    source_files: tuple[str, ...] = (),
    source_manifest: str | None = None,
    artifact_manifest: str | None = None,
    git_head: str | None = None,
    raw_command: str = "",
    synthetic: bool = False,
    trusted_manifest_sha: str = TRUSTED_MANIFEST_SHA,
    trusted_manifest_size: int = TRUSTED_MANIFEST_SIZE,
    trusted_manifest_schema: str = TRUSTED_MANIFEST_SCHEMA,
    executed_identity: dict | None = None,
) -> tuple[dict | None, int, list[str]]:
    """Bind the raw status + canonical host state into an attestation.

    Exit codes: 0 PASS, 1 FAIL, 2 refused (status not in the pending state or
    unreadable), 3 NOT RUN (a measurement or evidence file is missing).

    C1: the before/after comparison uses the canonical ``state_sha256`` only, not
    a whole-file digest that contains the collection timestamp. The after
    snapshot must also bind the raw status SHA-256, so a copied before file can
    never satisfy it.
    """
    if case not in CASE_PHASES:
        return None, 2, [f"unknown case {case!r}"]
    status_p = Path(status_path)
    try:
        status_bytes = status_p.read_bytes()
        status_stat = status_p.stat()
    except OSError as error:
        return None, 2, [f"raw status unreadable: {error}"]
    rows = read_status(status_path)
    pending = [row for row in rows if row["gate"] == HOST_GATE]
    problems: list[str] = []
    if len(pending) != 1:
        problems.append(f"expected exactly one {HOST_GATE} row, found {len(pending)}")
    else:
        row = pending[0]
        if row["result"] != "NOT RUN" or HOST_PENDING_MARKER not in (row.get("reason") or ""):
            problems.append(
                f"{HOST_GATE} is not in the pending external state "
                f"({row['phase']} {row['result']}); refusing to attest"
            )
    if problems:
        return None, 2, problems

    if not source_manifest:
        return None, 2, ["no --source-manifest supplied; the harness source is unbound"]
    source_ok, source_problems, source_entries = verify_source_manifest(
        source_manifest, Path(__file__).resolve().parent
    )
    if not source_ok:
        return None, 2, ["harness source manifest is incomplete: " + "; ".join(source_problems[:5])]
    if not artifact_manifest:
        return None, 2, ["no --artifact-manifest supplied; the artifact identity is unbound"]
    if executed_identity is None:
        return None, 2, ["no --executed-identity supplied; the executed binary is unbound"]
    identity_problems = validate_executed_identity(executed_identity)
    if identity_problems:
        return None, 2, ["executed identity is not a proof: " + "; ".join(identity_problems[:5])]

    before_entry, before_problems = _evidence_entry(before_path, "host_before")
    after_entry, after_problems = _evidence_entry(after_path, "host_after")
    problems.extend(before_problems + after_problems)

    status_sha = hashlib.sha256(status_bytes).hexdigest()
    before_meta: dict = {}
    after_meta: dict = {}
    if before_entry:
        try:
            before_meta = parse_snapshot_metadata(before_path)
        except OSError as error:
            problems.append(f"host_before metadata unreadable: {error}")
    if after_entry:
        try:
            after_meta = parse_snapshot_metadata(after_path)
        except OSError as error:
            problems.append(f"host_after metadata unreadable: {error}")

    result = "NOT RUN"
    reason = "a host measurement or evidence file is missing"
    if before_entry and after_entry:
        before_state = before_meta.get("state_sha256")
        after_state = after_meta.get("state_sha256")
        # Critical 4: a required host item that was unavailable on either side is
        # a missing measurement, never "unchanged". Both-sides-unavailable is not
        # a pass.
        incomplete = []
        for label, meta in (("before", before_meta), ("after", after_meta)):
            if str(meta.get("state_complete", "0")) != "1":
                items = meta.get("unavailable_items") or "unspecified"
                incomplete.append(f"{label}: {items}")
        if incomplete:
            result = "NOT RUN"
            reason = "host measurement incomplete (NOT RUN): " + "; ".join(incomplete)
        elif not before_state or not after_state:
            result = "NOT RUN"
            reason = "a snapshot has no canonical state_sha256"
        elif before_state != after_state:
            result = "FAIL"
            reason = f"host state changed {before_state} -> {after_state}"
        elif after_meta.get("status_sha256") != status_sha:
            result = "FAIL"
            reason = (
                "the after snapshot does not bind the raw status sha256 "
                f"({after_meta.get('status_sha256')} != {status_sha}); a copied before "
                "file cannot attest the run"
            )
        elif int(after_meta.get("collected_epoch", "0")) <= int(
            before_meta.get("collected_epoch", "0")
        ):
            result = "FAIL"
            reason = "the after snapshot was not collected after the before snapshot"
        elif after_entry["mtime"] < int(status_stat.st_mtime):
            result = "FAIL"
            reason = (
                "post-run host evidence mtime precedes the raw status mtime; the "
                "after measurement must be taken after the run"
            )
        else:
            result = "PASS"
            reason = f"host state unchanged ({before_state}); after binds status {status_sha}"

    sources = list(source_entries)

    manifest_entry = None
    if artifact_manifest:
        manifest_entry, manifest_problems = _evidence_entry(artifact_manifest, "artifact_manifest")
        problems.extend(manifest_problems)
        if manifest_entry:
            trusted, actual, trust_reason = manifest_trust(
                artifact_manifest,
                expected_sha=trusted_manifest_sha,
                expected_size=trusted_manifest_size,
                expected_schema=trusted_manifest_schema,
            )
            manifest_entry["trusted"] = trusted
            manifest_entry["reason"] = trust_reason
            if not trusted:
                problems.append(trust_reason)

    attestation = {
        "schema": ATTESTATION_SCHEMA,
        "case": case,
        "synthetic": bool(synthetic),
        "executed_identity": executed_identity,
        "status": {
            "path": str(status_p.resolve()),
            "sha256": status_sha,
            "mtime": int(status_stat.st_mtime),
            "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(status_stat.st_mtime)),
            "rows": len(rows),
        },
        "host_before": before_entry,
        "host_after": after_entry,
        "host_state_sha256": {
            "before": before_meta.get("state_sha256"),
            "after": after_meta.get("state_sha256"),
        },
        "host_state_complete": {
            "before": str(before_meta.get("state_complete", "0")) == "1",
            "after": str(after_meta.get("state_complete", "0")) == "1",
        },
        "result": result,
        "reason": reason,
        "problems": problems,
        "finalized_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_identity": {
            "tool": "verify_saturation.py",
            "manifest": str(Path(source_manifest).resolve()),
            "manifest_sha256": _sha256_file(source_manifest),
            "files": sources,
        },
        "artifact_manifest": manifest_entry,
        "git_head": git_head,
        "git_head_actual": _git_head(),
        "head_is_context": True,
        "build_performed": False,
        "raw_command": raw_command,
    }
    # Fail closed (§6.4): a residual problem can never leave the attestation PASS.
    if problems and result == "PASS":
        result = "FAIL"
        reason = "finalize refused a PASS with unresolved problems: " + "; ".join(problems[:3])
        attestation["result"] = result
        attestation["reason"] = reason
    exit_code = {"PASS": 0, "FAIL": 1}.get(result, 3)
    return attestation, exit_code, problems


def validate_executed_identity(executed) -> list[str]:
    """Strict executed-binary identity checks (§4.2).

    The path must be canonical (path == realpath), the file hash must be the
    approved artifact, and the *running* executable must have matched that file
    at measurement time (`exe_matches` plus the `/proc/<pid>/exe` hash).
    """
    if not isinstance(executed, dict):
        return ["attestation binds no executed-binary identity"]
    problems: list[str] = []
    for role, approved in (("core", APPROVED["core"]), ("guard", APPROVED["guard"])):
        path = executed.get(f"{role}_path")
        real = executed.get(f"{role}_realpath")
        digest = executed.get(f"{role}_sha256")
        proc_exe = executed.get(f"{role}_proc_exe")
        proc_digest = executed.get(f"{role}_proc_exe_sha256")
        if not path or not real or path != real:
            problems.append(f"{role} executed path is not canonical")
        if digest != approved:
            problems.append(f"{role} executed hash is not the approved artifact")
        if not isinstance(proc_exe, str) or not proc_exe:
            problems.append(f"{role} running /proc exe was not recorded")
        elif proc_exe != real:
            problems.append(f"{role} running /proc exe does not match the executed path")
        if proc_digest != approved:
            problems.append(f"{role} running /proc exe hash is not the approved artifact")
        if type(executed.get(f"{role}_pid")) is not int:
            problems.append(f"{role} pid was not recorded")
        if type(executed.get(f"{role}_starttime")) is not int:
            problems.append(f"{role} starttime was not recorded")
    if executed.get("exe_matches") is not True:
        problems.append("executed-binary identity did not prove /proc exe == identity file")
    return problems


def _validate_attestation(
    case: str, status_path: str, attestation_path: str, *, require_real: bool = True
) -> list[str]:
    problems: list[str] = []
    try:
        data = json.loads(Path(attestation_path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [f"attestation unreadable: {error}"]
    if not isinstance(data, dict):
        return ["attestation is not a JSON object"]
    if data.get("schema") != ATTESTATION_SCHEMA:
        problems.append(f"attestation schema {data.get('schema')!r} != {ATTESTATION_SCHEMA}")
    if data.get("case") != case:
        problems.append(f"attestation case {data.get('case')!r} != requested {case!r}")
    if data.get("build_performed") is not False:
        problems.append("attestation does not record build_performed=false")
    if require_real and data.get("synthetic") is not False:
        problems.append(
            "the attestation is synthetic (self-test) and is never valid delivery evidence"
        )
    problems.extend(validate_executed_identity(data.get("executed_identity")))
    if not data.get("host_state_complete", {}).get("before") or \
            not data.get("host_state_complete", {}).get("after"):
        problems.append("host measurement is incomplete (NOT RUN)")
    identity = data.get("source_identity") or {}
    if not identity.get("files"):
        problems.append("attestation binds no harness source identity")
    if not identity.get("manifest_sha256"):
        problems.append("attestation binds no harness source manifest")
    if not data.get("git_head"):
        problems.append("attestation binds no git HEAD")
    if not (data.get("artifact_manifest") or {}).get("trusted"):
        problems.append("attestation does not bind a trusted artifact manifest")
    try:
        status_bytes = Path(status_path).read_bytes()
        status_mtime = Path(status_path).stat().st_mtime
    except OSError as error:
        return problems + [f"raw status unreadable: {error}"]
    expected_sha = hashlib.sha256(status_bytes).hexdigest()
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
        if hashlib.sha256(blob).hexdigest() != entry.get("sha256"):
            problems.append(f"{label} evidence sha256 does not match the attestation")
    state = data.get("host_state_sha256") or {}
    if not state.get("before") or not state.get("after"):
        problems.append("attestation has no canonical host state digest pair")
    elif state["before"] != state["after"]:
        problems.append("host canonical state digests differ")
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
            "post-run host evidence predates the raw status; the after measurement must be "
            "taken after the run"
        )
    if not data.get("finalized_at"):
        problems.append("attestation has no finalized_at timestamp")
    return problems


def acceptance(
    case: str,
    status_path: str,
    attestation_path: str | None = None,
) -> dict:
    """Require every case gate exactly once, in phase, with PASS.

    This is the public acceptance path and it is **always real**: a synthetic
    self-test attestation is rejected unconditionally and there is no flag that
    can bypass it. Unit tests call ``_acceptance_synthetic`` directly with an
    attestation they built with ``synthetic=True``.

    The external host gate is the one exception: the raw status must carry it as
    a NOT RUN "pending" row and the supplied attestation must satisfy it. A raw
    PASS is rejected as a self-claim.
    """
    return _acceptance_impl(case, status_path, attestation_path, require_real=True)


def _acceptance_synthetic(
    case: str, status_path: str, attestation_path: str | None = None
) -> dict:
    """Test-only entry point. Never call this from the CLI."""
    return _acceptance_impl(case, status_path, attestation_path, require_real=False)


def _acceptance_impl(
    case: str, status_path: str, attestation_path: str | None, *, require_real: bool
) -> dict:
    problems: list[str] = []
    if case not in CASE_PHASES:
        return {"ok": False, "case": case, "problems": [f"unknown case {case!r}"]}
    if case in UNAVAILABLE_CASES:
        return {
            "ok": False,
            "case": case,
            "unavailable": True,
            "problems": [UNAVAILABLE_CASES[case]],
        }
    contract = required_gate_rows(case)
    allowed = required_gate_names(case) | set(DIAGNOSTIC_GATES.get(case, ()))
    allowed_phases = set(CASE_PHASES[case])
    notrun = False
    try:
        rows = read_status(status_path)
    except OSError as error:
        return {"ok": False, "case": case, "problems": [f"raw status unreadable: {error}"]}
    by_gate: dict[str, list[dict]] = {}
    for row in rows:
        by_gate.setdefault(row["gate"], []).append(row)

    pending_external: list[str] = []
    for expected_phase, names in contract:
        for name in names:
            present = by_gate.get(name, [])
            if not present:
                problems.append(f"missing required gate {name}")
                continue
            if len(present) > 1:
                problems.append(f"gate {name} recorded {len(present)} times (expected exactly once)")
                continue
            row = present[0]
            if row["phase"] != expected_phase:
                problems.append(
                    f"gate {name} recorded under phase {row['phase']!r}, expected "
                    f"{expected_phase!r}"
                )
                continue
            if name in EXTERNAL_GATES:
                if row["result"] == "PASS":
                    problems.append(
                        f"gate {name} must not be self-claimed in the raw status; it is "
                        "satisfied only by an external attestation"
                    )
                elif row["result"] == "NOT RUN" and HOST_PENDING_MARKER in (row.get("reason") or ""):
                    pending_external.append(name)
                else:
                    problems.append(
                        f"gate {name} is {row['result']} and not in the pending external state"
                    )
                continue
            if name.endswith("_case_id") and row.get("reason"):
                if row["reason"].strip() != f"case={case}":
                    problems.append(
                        f"gate {name} reason {row['reason']!r} does not identify case {case!r}"
                    )
            if row["result"] != "PASS":
                if row["result"] in {"NOT RUN", "SKIP"}:
                    notrun = True
                problems.append(f"gate {name} is {row['result']}")

    stray = sorted({row["gate"] for row in rows} - allowed)
    if stray:
        problems.append("stray gate(s) outside the contract: " + ", ".join(stray))
    stray_phases = sorted({row["phase"] for row in rows} - allowed_phases)
    if stray_phases:
        problems.append("rows for phases outside the contract: " + ", ".join(stray_phases))

    if pending_external:
        if not attestation_path:
            problems.append(
                "the external host gate is pending and no attestation was supplied "
                "(run finalize after owned cleanup and an independent host measurement)"
            )
        else:
            problems.extend(
                _validate_attestation(
                    case, status_path, attestation_path, require_real=require_real
                )
            )

    return {
        "ok": not problems,
        "case": case,
        "problems": problems[:50],
        "inconclusive": notrun,
    }


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------


def _emit(rows: list[tuple[str, str, str]]) -> None:
    for gate, result, reason in rows:
        safe = str(reason).replace("\t", " ").replace("\n", " ").replace("\r", " ")
        print(f"{gate}\t{result}\t{safe}")


def cmd_check_config(args: argparse.Namespace) -> int:
    try:
        text = Path(args.config).read_text(encoding="utf-8")
    except OSError as error:
        print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
        return 1
    gates, ok = check_config_shape(text, lab_uid=args.lab_uid)
    print(json.dumps({"ok": ok, "gates": gates}, sort_keys=True))
    return 0 if ok else 1


def cmd_check_snapshot(args: argparse.Namespace) -> int:
    try:
        text = Path(args.snapshot).read_text(encoding="utf-8")
    except OSError as error:
        print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
        return 1
    gates, ok = check_core_snapshot(text)
    print(json.dumps({"ok": ok, "gates": gates}, sort_keys=True))
    return 0 if ok else 1


def cmd_gate_names(args: argparse.Namespace) -> int:
    for phase, names in required_gate_rows(args.case):
        for name in names:
            print(f"{phase}|{name}")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    try:
        evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"verify_saturation: {error}", file=sys.stderr)
        return 2
    try:
        rows, diagnostics, detail = evaluate_case(args.case, evidence)
    except ValueError as error:
        print(f"verify_saturation: {error}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(
            "gate\tresult\treason\n"
            + "".join(f"{g}\t{r}\t{str(x).replace(chr(9), ' ')}\n" for g, r, x in rows),
            encoding="utf-8",
        )
    if args.diagnostics:
        Path(args.diagnostics).write_text(
            "gate\tresult\treason\n"
            + "".join(f"{g}\t{r}\t{str(x).replace(chr(9), ' ')}\n" for g, r, x in diagnostics),
            encoding="utf-8",
        )
    _emit(rows)
    if args.diagnostics:
        for gate, result, reason in diagnostics:
            safe = str(reason).replace("\t", " ")
            print(f"{gate}\t{result}\t{safe}", file=sys.stderr)
    print(json.dumps(detail, sort_keys=True), file=sys.stderr)
    return 0 if detail["verdict"] == "PASS" else 1


def _git_head() -> str | None:
    import subprocess
    try:
        completed = subprocess.run(
            ["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.strip() or None


def _sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _read_json(path: str | None):
    if not path:
        return None
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def cmd_acceptance(args: argparse.Namespace) -> int:
    # Always real. There is no flag that can accept a synthetic attestation.
    result = acceptance(args.case, args.status, args.attestation)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


def cmd_finalize(args: argparse.Namespace) -> int:
    attestation, exit_code, problems = build_attestation(
        args.case,
        args.status,
        args.host_before,
        args.host_after,
        source_manifest=args.source_manifest,
        artifact_manifest=args.artifact_manifest,
        git_head=args.git_head,
        raw_command=" ".join(sys.argv),
        executed_identity=_read_json(args.executed_identity),
    )
    if attestation is None:
        for problem in problems:
            print(problem, file=sys.stderr)
        print(json.dumps({"ok": False, "case": args.case, "problems": problems},
                         indent=2, sort_keys=True))
        return exit_code
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(attestation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": attestation["result"] == "PASS",
        "case": args.case,
        "result": attestation["result"],
        "reason": attestation["reason"],
        "attestation": str(target),
        "raw_status_sha256": attestation["status"]["sha256"],
    }, indent=2, sort_keys=True))
    return exit_code


def cmd_db(args: argparse.Namespace) -> int:
    try:
        result = read_db_evidence(args.db, args.service, args.epoch)
    except (ValueError, sqlite3.Error) as error:
        print(f"verify_saturation: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_manifest(args: argparse.Namespace) -> int:
    try:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
        return 1
    trusted, actual, trust_reason = manifest_trust(args.manifest)
    bound, problems = manifest_binding(manifest)
    ok = trusted and bound
    if not trusted:
        problems.append(trust_reason)
    print(json.dumps(
        {"ok": ok, "manifest_sha256": actual, "trusted": trusted,
         "schema": manifest.get("schema") if isinstance(manifest, dict) else None,
         "problems": problems},
        sort_keys=True,
    ))
    return 0 if ok else 1


def cmd_identity(args: argparse.Namespace) -> int:
    """Validate the identity record bytes, the five roles, and the external review."""
    record_path = args.record
    # Resolve trust first so a missing/unreadable durable record reports the
    # named requirement rather than a raw OSError (fail-closed, rc 1).
    trusted, actual, trust_reason = manifest_trust(record_path)
    try:
        blob = Path(record_path).read_bytes()
        record = json.loads(blob.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        if not trusted:
            print(json.dumps(
                {"ok": False, "record_sha256": actual, "record_trusted": False,
                 "review_ok": False, "problems": [trust_reason]},
                sort_keys=True,
            ))
            return 1
        print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
        return 1
    bound, problems = manifest_binding(record)
    review_ok, review_reason = identity_review_verdict(args.review)
    ok = trusted and bound and review_ok
    if not trusted:
        problems.append(trust_reason)
    if not review_ok:
        problems.append(review_reason)
    print(json.dumps(
        {"ok": ok, "record_sha256": actual, "record_trusted": trusted,
         "review_ok": review_ok, "review_sha256": IDENTITY_REVIEW_SHA,
         "review_verdict": IDENTITY_REVIEW_VERDICT,
         "record_status": record.get("record_status") if isinstance(record, dict) else None,
         "problems": problems},
        sort_keys=True,
    ))
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# Bounded loopback HTTP (I2).
#
# All Core API traffic goes through one opener that:
#   * ignores every proxy environment variable (ProxyHandler({}));
#   * refuses any redirect (a 30x is an error, never followed);
#   * refuses a target that is not the exact loopback origin the harness owns;
#   * keeps short timeouts and bounded body reads;
#   * never forwards the Authorization header to a different origin.
# The Core base is always http://127.0.0.1:<port>; there is no arbitrary URL.
# ---------------------------------------------------------------------------

ALLOWED_LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
MAX_API_BODY_BYTES = 8 * 1024 * 1024


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Turn every redirect into an error instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError(f"redirect refused (HTTP {code})")

    def http_error_301(self, req, fp, code, msg, headers):
        raise ApiError("redirect refused (HTTP 301)")

    def http_error_302(self, req, fp, code, msg, headers):
        raise ApiError("redirect refused (HTTP 302)")

    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def build_api_opener() -> urllib.request.OpenerDirector:
    """An opener with no proxy and no redirect following."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _RefuseRedirects(),
    )


# The only host literal the harness ever contacts. `localhost` is refused: it is
# a DNS dependency an /etc/hosts change could redirect.
API_HOST = "127.0.0.1"
# Every request path must be one of the harness's own API paths.
API_PATH_PREFIX = "/api/v1/"


def _api_port(value, expected_port: int) -> int:
    if type(value) is not int or value != expected_port:
        raise ApiError(f"refused API port {value!r} != owned {expected_port}")
    if not (1 <= value <= 65535):
        raise ApiError(f"refused out-of-range API port {value}")
    return value


def validate_api_base(base: str, expected_port: int) -> str:
    """Validate the Core base against the exact owned numeric loopback port.

    Accepts only ``http://127.0.0.1:<expected_port>`` with an optional empty or
    ``/`` path and no query, fragment or credentials. Returns the canonical base.
    """
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != "http":
        raise ApiError(f"refused non-http API base scheme: {parsed.scheme!r}")
    if parsed.hostname != API_HOST:
        raise ApiError(f"refused non-owned API host: {parsed.hostname!r}")
    if parsed.username or parsed.password:
        raise ApiError("refused credentials embedded in the API base")
    port = _api_port(parsed.port, expected_port)
    if parsed.query:
        raise ApiError("refused a query on the API base")
    if parsed.fragment:
        raise ApiError("refused a fragment on the API base")
    path = parsed.path
    if path not in ("", "/"):
        raise ApiError(f"refused a non-empty API base path: {path!r}")
    return f"http://{API_HOST}:{port}"


def validate_api_request_url(url: str, expected_port: int) -> str:
    """Validate one generated request URL on the owned host + exact port.

    The path must be an actual harness API path; a query is allowed (pagination).
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http":
        raise ApiError(f"refused non-http request scheme: {parsed.scheme!r}")
    if parsed.hostname != API_HOST:
        raise ApiError(f"refused non-owned request host: {parsed.hostname!r}")
    if parsed.username or parsed.password:
        raise ApiError("refused credentials embedded in the request URL")
    _api_port(parsed.port, expected_port)
    if parsed.fragment:
        raise ApiError("refused a fragment on the request URL")
    if not parsed.path.startswith(API_PATH_PREFIX):
        raise ApiError(f"refused a non-API request path: {parsed.path!r}")
    return url


def api_request(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    expected_port: int,
    method: str = "GET",
    headers: dict | None = None,
    data: bytes | None = None,
    timeout: int = 10,
) -> dict:
    """Perform one bounded, validated request and decode a JSON object.

    The URL is validated against the *owned* port, not against the port the URL
    itself carries, so a caller cannot redirect the request to another port.
    """
    validate_api_request_url(url, expected_port)
    request = urllib.request.Request(
        url, data=data, headers=headers or {}, method=method
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_API_BODY_BYTES + 1)
    except ApiError:
        raise
    except urllib.error.HTTPError as error:
        raise ApiError(f"{method} {url} -> HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ApiError(f"{method} {url} -> {error}") from error
    if len(body) > MAX_API_BODY_BYTES:
        raise ApiError(f"{method} {url} -> response exceeds the body bound")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ApiError(f"{method} {url} -> invalid JSON") from error


class ApiError(RuntimeError):
    pass


def _login(base: str, origin: str, user: str, password: str,
           *, expected_port: int,
           opener: urllib.request.OpenerDirector | None = None) -> str:
    base = validate_api_base(base, expected_port)
    body = json.dumps({"username": user, "password": password}).encode("utf-8")
    payload = api_request(
        opener or build_api_opener(),
        f"{base}/api/v1/auth/login",
        expected_port=expected_port,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json",
                 "Origin": origin},
        data=body,
        timeout=10,
    )
    token = payload.get("access_token")
    if not token:
        raise ApiError("login returned no access_token")
    return token


def fetch_guard_status(base: str, origin: str, user: str, password: str,
                       *, expected_port: int,
                       opener: urllib.request.OpenerDirector | None = None) -> dict:
    """Read the authenticated cached Guard view (owned loopback only)."""
    base = validate_api_base(base, expected_port)
    opener = opener or build_api_opener()
    token = _login(base, origin, user, password, expected_port=expected_port, opener=opener)
    return api_request(
        opener,
        f"{base}/api/v1/system/guard",
        expected_port=expected_port,
        headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
        timeout=10,
    )


def cmd_status(args: argparse.Namespace) -> int:
    password = sys.stdin.readline().rstrip("\n")
    if not password:
        print("verify_saturation: password must be supplied on stdin", file=sys.stderr)
        return 2
    try:
        status = fetch_guard_status(
            args.base, args.origin, args.user, password, expected_port=args.api_port
        )
    except ApiError as error:
        print(f"verify_saturation: {error}", file=sys.stderr)
        return 1
    finally:
        password = ""
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "connected": status.get("connected"),
        "epoch_id": status.get("epoch_id"),
        "instance_id": status.get("instance_id"),
    }, sort_keys=True))
    return 0


MAX_SCAN_PAGES = 64            # flow pages (256 flows at 100/page = 3)
MAX_MESSAGE_PAGES_PER_FLOW = 8  # conservative per-flow floor when no sequence is known
MAX_TOTAL_MESSAGE_PAGES = 2048  # global bound across the bounded scope
# Bounded margin above ceil(durable_seq / page_size): covers a cursor off-by-one
# and any row committed between the durable-sequence measurement and the scan.
MESSAGE_PAGE_MARGIN = 2
# Wall-clock budget for the whole scan. Exceeding it is an incomplete scan
# (fail-closed), never a short-scan completeness claim.
MAX_SCAN_SECONDS = 600

def message_page_allowance(durable_seq, page_size: int = 100) -> int:
    """Per-flow message page allowance derived from the observed durable sequence.

    The Core messages endpoint returns ``Page { items, next_cursor }``
    (repository.rs:157-161, contracts/openapi.yaml ``Page``): there is **no**
    total and **no** per-flow message count. ``next_cursor`` only says "more
    exists", never "how much", so the API cannot be asked for the size.

    The sound upper bound on one flow's message count is the observed durable
    sequence: it is a global, monotonically increasing row id, so no single flow
    can hold more messages than the whole database. Allow
    ``ceil(durable_seq / page_size)`` pages plus a bounded margin, never above the
    global page bound. Without an observed sequence the conservative fixed floor
    applies, which keeps the scan fail-closed for any caller that does not supply
    one (D6).
    """
    if not isinstance(durable_seq, int) or isinstance(durable_seq, bool) \
            or durable_seq <= 0:
        return MAX_MESSAGE_PAGES_PER_FLOW
    pages = -(-durable_seq // page_size) + MESSAGE_PAGE_MARGIN
    return min(pages, MAX_TOTAL_MESSAGE_PAGES)


def _page_url(base: str, path: str, *, limit: int, after) -> str:
    url = f"{base}{path}?limit={limit}"
    if after is not None:
        # The Core `Query` uses `after: Option<i64>` with
        # `#[serde(deny_unknown_fields)]` (repository.rs:124-145); `cursor` would
        # be rejected with HTTP 400.
        url += f"&after={urllib.parse.quote(str(after))}"
    return url


def scan_out_of_scope(
    get, base: str, out_of_scope_port: int, marker: str, *, page_size: int = 100,
    durable_seq=None, deadline=None,
) -> dict:
    """Paginate the whole bounded scope; never claim completeness on a short scan.

    Flows and messages paginate with the real Core `after` cursor. The per-flow
    message allowance is derived from the observed durable sequence
    (``message_page_allowance``), so a legitimate burst flow can be exhausted
    while the scan stays bounded. If any cap — the derived per-flow allowance, the
    global page bound, the flow-page bound or the wall-clock budget — is hit, the
    scan is ``complete=False`` and the caller must report NOT RUN (I-1 / §6.1).
    """
    base = base.rstrip("/")
    allowance = message_page_allowance(durable_seq, page_size)
    flows: list[dict] = []
    pages = 0
    after = None
    complete = False
    while pages < MAX_SCAN_PAGES:
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "complete": False, "pages": pages, "flows": len(flows), "messages": 0,
                "out_of_scope_port": out_of_scope_port, "captured": None,
                "message_page_allowance": allowance,
                "reason": f"scan exceeded its wall-clock budget of {MAX_SCAN_SECONDS}s",
            }
        page = get(_page_url(base, "/api/v1/traffic/flows", limit=page_size, after=after))
        flows.extend(page.get("items") or [])
        pages += 1
        after = page.get("next_cursor")
        if after is None:
            complete = True
            break
    if not complete:
        return {
            "complete": False, "pages": pages, "flows": len(flows), "messages": 0,
            "out_of_scope_port": out_of_scope_port, "captured": None,
            "message_page_allowance": allowance,
            "reason": f"flow pagination exceeded {MAX_SCAN_PAGES} pages",
        }

    captured = False
    messages = 0
    message_pages = 0
    total_message_pages = 0
    unscanned: list[str] = []
    for flow in flows:
        if (flow.get("upstream") or {}).get("port") == out_of_scope_port:
            captured = True
        flow_id = flow.get("flow_id") or flow.get("id")
        if not flow_id:
            continue
        msg_after = None
        flow_complete = False
        flow_pages = 0
        while flow_pages < allowance \
                and total_message_pages < MAX_TOTAL_MESSAGE_PAGES:
            if deadline is not None and time.monotonic() >= deadline:
                return {
                    "complete": False,
                    "pages": pages + message_pages,
                    "flows": len(flows),
                    "messages": messages,
                    "out_of_scope_port": out_of_scope_port,
                    "captured": None,
                    "unscanned_flows": len(unscanned) + 1,
                    "message_page_allowance": allowance,
                    "reason": f"scan exceeded its wall-clock budget of {MAX_SCAN_SECONDS}s",
                }
            listing = get(
                _page_url(
                    base,
                    f"/api/v1/traffic/flows/{urllib.parse.quote(str(flow_id))}/messages",
                    limit=page_size,
                    after=msg_after,
                )
            )
            for message in listing.get("items") or []:
                messages += 1
                if (message.get("upstream") or {}).get("port") == out_of_scope_port:
                    captured = True
                if marker and marker in str(message.get("preview", "")):
                    captured = True
            message_pages += 1
            flow_pages += 1
            total_message_pages += 1
            msg_after = listing.get("next_cursor")
            if msg_after is None:
                flow_complete = True
                break
        if not flow_complete:
            # A message cap was hit: this flow was not fully scanned.
            unscanned.append(str(flow_id))
            if total_message_pages >= MAX_TOTAL_MESSAGE_PAGES:
                break

    if unscanned:
        return {
            "complete": False,
            "pages": pages + message_pages,
            "flows": len(flows),
            "messages": messages,
            "out_of_scope_port": out_of_scope_port,
            "captured": None,
            "unscanned_flows": len(unscanned),
            "message_page_allowance": allowance,
            "reason": (
                f"message pagination cap reached (allowance {allowance} pages/flow, "
                f"global {MAX_TOTAL_MESSAGE_PAGES}); {len(unscanned)} flow(s) not fully scanned"
            ),
        }
    return {
        "complete": True,
        "pages": pages + message_pages,
        "flows": len(flows),
        "messages": messages,
        "out_of_scope_port": out_of_scope_port,
        "captured": captured,
        "unscanned_flows": 0,
        "message_page_allowance": allowance,
        "reason": "",
    }


def cmd_flows(args: argparse.Namespace) -> int:
    """Read-only out-of-scope scan. Writes a completeness-labelled summary."""
    password = sys.stdin.readline().rstrip("\n")
    if not password:
        print("verify_saturation: password must be supplied on stdin", file=sys.stderr)
        return 2
    opener = build_api_opener()
    try:
        base = validate_api_base(args.base, args.api_port)
        token = _login(base, args.origin, args.user, password,
                       expected_port=args.api_port, opener=opener)
    finally:
        password = ""
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}

    def get(url: str) -> dict:
        return api_request(opener, url, expected_port=args.api_port,
                           headers=headers, timeout=15)

    try:
        summary = scan_out_of_scope(
            get, base, args.out_of_scope_port, args.marker,
            durable_seq=args.durable_seq,
            deadline=time.monotonic() + MAX_SCAN_SECONDS,
        )
    except ApiError as error:
        print(f"verify_saturation: {error}", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check-config")
    check.add_argument("--config", required=True)
    check.add_argument("--lab-uid", type=int)
    check.set_defaults(func=cmd_check_config)

    snapshot = sub.add_parser("check-snapshot")
    snapshot.add_argument("--snapshot", required=True)
    snapshot.set_defaults(func=cmd_check_snapshot)

    names = sub.add_parser("gate-names")
    names.add_argument("--case", required=True, choices=tuple(CASE_PHASES))
    names.set_defaults(func=cmd_gate_names)

    evaluate = sub.add_parser("evaluate")
    evaluate.add_argument("--case", required=True, choices=("spool_cap",))
    evaluate.add_argument("--evidence", required=True)
    evaluate.add_argument("--out")
    evaluate.add_argument("--diagnostics")
    evaluate.set_defaults(func=cmd_evaluate)

    accept = sub.add_parser("acceptance")
    accept.add_argument("--case", required=True, choices=tuple(CASE_PHASES))
    accept.add_argument("--status", required=True)
    accept.add_argument("--attestation")
    accept.set_defaults(func=cmd_acceptance)

    finalize = sub.add_parser("finalize")
    finalize.add_argument("--case", required=True, choices=tuple(CASE_PHASES))
    finalize.add_argument("--status", required=True)
    finalize.add_argument("--host-before")
    finalize.add_argument("--host-after")
    finalize.add_argument("--source-manifest", required=True)
    finalize.add_argument("--artifact-manifest")
    finalize.add_argument("--git-head")
    finalize.add_argument("--executed-identity")
    finalize.add_argument("--out", required=True)
    finalize.set_defaults(func=cmd_finalize)

    db = sub.add_parser("db")
    db.add_argument("--db", required=True)
    db.add_argument("--service", required=True)
    db.add_argument("--epoch", required=True)
    db.set_defaults(func=cmd_db)

    manifest = sub.add_parser("manifest")
    manifest.add_argument("--manifest", required=True)
    manifest.set_defaults(func=cmd_manifest)

    identity = sub.add_parser("identity")
    identity.add_argument("--record", default=TRUSTED_MANIFEST_PATH)
    identity.add_argument("--review", default=IDENTITY_REVIEW_REPORT)
    identity.set_defaults(func=cmd_identity)

    status = sub.add_parser("status")
    status.add_argument("--base", required=True)
    status.add_argument("--origin", required=True)
    status.add_argument("--user", required=True)
    status.add_argument("--api-port", type=int, required=True)
    status.add_argument("--out", required=True)
    status.set_defaults(func=cmd_status)

    flows = sub.add_parser("flows")
    flows.add_argument("--base", required=True)
    flows.add_argument("--origin", required=True)
    flows.add_argument("--user", required=True)
    flows.add_argument("--api-port", type=int, required=True)
    flows.add_argument("--out-of-scope-port", type=int, default=21999)
    flows.add_argument("--marker", default="OUT-OF-SCOPE!!!")
    # The observed durable sequence bounds one flow's message count; without it
    # the scan keeps the conservative fixed floor (fail-closed, D6).
    flows.add_argument("--durable-seq", type=int, default=None)
    flows.add_argument("--out", required=True)
    flows.set_defaults(func=cmd_flows)
    return parser


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
