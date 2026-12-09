#!/usr/bin/env python3
"""Gate evaluator for the M2 approved Unix collector slice.

Reads one finished lab's evidence, evaluates every contract gate exactly once
under its own phase, writes ``artifacts/gates.json`` and appends the rows to
``status.tsv``. A gate whose evidence is absent is ``NOT RUN`` (exit 3); a
malformed collector stream is ``FAIL``. Nothing is ever silently omitted and
nothing is marked PASS without reading the artifact.

**M3 counters are deliberately absent.** Core HTTP exposes no
``emitted/dropped/queue/filtered`` counters; those exist only on Guard
``GetMirrorStatus``. They are documented as M3 NOT RUN in the README and are
never faked from SQL or an ACK.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_M1_DIR = HERE.parent / "guard-mirror"
for path in (HERE, _M1_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import collector_config  # noqa: E402
import collector_fixture  # noqa: E402
import collector_frames  # noqa: E402
import mirror_api  # noqa: E402
import verify_mirror  # noqa: E402  (read-only M1 constants/helpers)

OUT_OF_SCOPE_PORT = verify_mirror.OUT_OF_SCOPE_PORT
PREVIEW_BOUND = verify_mirror.PREVIEW_BOUND
HOST_ITEMS = verify_mirror.HOST_ITEMS
AUDIT_ACTIONS = verify_mirror.AUDIT_ACTIONS
# `REVIEWED_PINS` lives in `collector_config` (5 entries). Do not alias the M1
# 3-entry constant here: acceptance uses the 5-entry one and a stale alias would
# drift.

TCP_LENGTHS = (127, 128, 129, 200)
UDP_LENGTHS = (0, 4, 127, 128, 129, 200)
LENGTHS = {"tcp": TCP_LENGTHS, "udp": UDP_LENGTHS}
COMPLETENESS = ("complete", "partial", "gap", "opaque", "unknown")

CASES = (
    "collector-off",
    "collector-on-tcp",
    "collector-on-udp",
    "collector-peer-uid-mismatch",
    "collector-negatives",
)
ACCEPTANCE_PHASES = ("collector",)
SERVICE = {
    "collector-off": ("guard-tcp", 21080, "tcp"),
    "collector-on-tcp": ("guard-tcp", 21080, "tcp"),
    "collector-on-udp": ("guard-udp", 21090, "udp"),
    "collector-peer-uid-mismatch": ("guard-tcp", 21080, "tcp"),
    "collector-negatives": ("guard-tcp", 21080, "tcp"),
}

ON_COMMON = (
    ("collector_case",),
    ("collector_config_enabled",),
    ("collector_allowlist_approved",),
    ("collector_destination_created",),
    ("collector_policy_created_disabled",),
    ("collector_off_bytes_identical",),
    ("collector_policy_enabled",),
    ("collector_apply_acked",),
    ("collector_on_bytes_identical",),
    ("collector_handshake",),
    ("collector_records_parse",),
    ("collector_metadata_only_no_payload",),
    ("collector_completeness_truthful",),
    ("collector_never_responds",),
    ("collector_peer_uid_positive",),
    ("collector_unavailable_service_ok",),
    ("collector_slow_service_ok",),
    ("collector_response_sentinel_service_ok",),
    ("collector_disable_stops_writes",),
    ("collector_actor_audited",),
    ("collector_no_out_of_scope_records",),
)

GATES_BY_PHASE: dict[str, tuple[tuple[str, ...], ...]] = {
    "collector-off": (
        ("collector_case",),
        ("collector_config_default_off",),
        ("collector_allowlist_absent",),
        ("collector_no_engine",),
        ("collector_status_not_applied",),
        ("collector_service_bytes_identical",),
        ("collector_no_socket_connection",),
        ("collector_host_unchanged",),
    ),
    "collector-on-tcp": ON_COMMON
    + (
        ("collector_binary_tcp_record",),
        ("collector_tcp_length_matrix",),
        ("collector_host_unchanged",),
    ),
    "collector-on-udp": ON_COMMON
    + (
        ("collector_zero_length_udp_record",),
        ("collector_udp_length_matrix",),
        ("collector_host_unchanged",),
    ),
    "collector-peer-uid-mismatch": (
        ("collector_case",),
        ("collector_config_enabled",),
        ("collector_allowlist_approved",),
        ("collector_destination_created",),
        ("collector_policy_created_disabled",),
        ("collector_policy_enabled",),
        ("collector_apply_acked",),
        ("collector_peer_uid_owner_mismatch_refused",),
        ("collector_peer_uid_peercred_mismatch_refused",),
        ("collector_peer_uid_mismatch_service_ok",),
        ("collector_peer_uid_mismatch_peercred_service_ok",),
        ("collector_peer_uid_mismatch_no_frames",),
        ("collector_actor_audited",),
        ("collector_host_unchanged",),
    ),
    "collector-negatives": (
        ("collector_case",),
        ("collector_config_enabled",),
        ("collector_allowlist_approved",),
        ("collector_unauthenticated_rejected",),
        ("collector_approved_destination_created",),
        ("collector_approved_policy_created",),
        ("collector_unapproved_policy_rejected",),
        ("collector_unapproved_destination_unreferenced",),
        ("collector_actor_audited_negative",),
        ("collector_host_unchanged",),
    ),
    "postflight": (
        ("collector_lab_removed",),
        ("collector_no_stale_lab_mount",),
        *((f"host_{item}_unchanged",) for item in HOST_ITEMS),
    ),
}


class Missing(Exception):
    """Required evidence is absent; the gate becomes NOT RUN."""


class Malformed(Exception):
    """Evidence exists but is structurally invalid; the gate is FAIL."""


def expected_gates(case: str) -> list[str]:
    if case not in CASES:
        raise ValueError(f"unsupported case: {case!r}")
    names: list[str] = []
    for phase in (case, "postflight"):
        for alternatives in GATES_BY_PHASE[phase]:
            names.extend(alternatives)
    return names


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise Missing(f"missing {path.name}") from error
    except (OSError, json.JSONDecodeError) as error:
        raise Missing(f"unreadable {path.name}: {type(error).__name__}") from error


def _read_jsonl(path: Path):
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise Missing(f"missing {path.name}") from error
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise Missing(f"bad line in {path.name}") from error
    return rows


class Lab:
    def __init__(self, root: str, case: str, user: str):
        self.root = Path(root)
        self.case = case
        self.user = user
        self.service, self.port, self.transport = SERVICE[case]

    def artifact(self, name: str):
        return _read_json(self.root / "artifacts" / name)

    def text(self, relative: str) -> str:
        try:
            return (self.root / relative).read_text(encoding="utf-8")
        except FileNotFoundError as error:
            raise Missing(f"missing {relative}") from error

    def jsonl(self, relative: str):
        return _read_jsonl(self.root / relative)

    def client(self, name: str):
        return self.jsonl(f"fixture/client-{name}.jsonl")

    def server(self, name: str):
        primary = self.root / "fixture" / "server.jsonl"
        if primary.is_file():
            return _read_jsonl(primary)
        return self.jsonl(f"fixture/server-{name}.jsonl")

    def collector(self) -> dict:
        return self.artifact("collector.json")

    def stats(self, name: str) -> dict:
        """A fixture stats snapshot, with producer provenance enforced.

        Every stats artifact comes from a fixture flush. A gate must never accept
        an older format or a file with no monotonic generation, so the schema and
        the generation field are validated here rather than in each gate.
        """
        payload = self.artifact(name)
        schema = payload.get("schema")
        if schema != collector_fixture.SCHEMA:
            raise Malformed(
                f"{name} has unexpected stats schema {schema!r} "
                f"(expected {collector_fixture.SCHEMA!r})"
            )
        generation = payload.get(collector_fixture.GENERATION_FIELD)
        if type(generation) is not int or generation < 1:
            raise Malformed(f"{name} has no monotonic stats generation")
        return payload


def _gate(result: str, reason: str) -> tuple[str, str]:
    return result, reason


def _byte_exact(client_rows: list[dict], server_rows: list[dict], transport: str,
                lengths: tuple[int, ...] | None = None) -> tuple[bool, str]:
    in_scope = [row for row in client_rows if row.get("scope") == "in_scope"]
    sent = [row for row in in_scope if row.get("event") == "exchange"]
    seen = {
        (row.get("len"), row.get("sha256"), row.get("transport"))
        for row in server_rows
        if row.get("scope") == "in_scope" and row.get("event") == "recv"
    }
    if not sent:
        return False, "no in-scope exchange was recorded"
    not_ok = [row for row in sent if row.get("ok") is not True]
    if not_ok:
        return False, f"{len(not_ok)} exchange(s) did not echo the original bytes"
    missing = [
        row for row in sent
        if (row.get("len"), row.get("sha256"), row.get("transport")) not in seen
    ]
    if missing:
        return False, f"{len(missing)} payload(s) were not received unchanged by the service"
    if transport == "udp":
        if not any(row.get("len") == 0 and row.get("transport") == "udp" for row in sent):
            return False, "the zero-byte UDP datagram was not exercised"
        if not any(
            row.get("len") == 0 and row.get("transport") == "udp"
            for row in server_rows
            if row.get("scope") == "in_scope"
        ):
            return False, "the zero-byte UDP datagram did not reach the service"
    if lengths is not None:
        for length in lengths:
            if not any(row.get("len") == length for row in sent):
                return False, f"missing {transport} exchange at length {length}"
    return True, f"{len(sent)} exchange(s) byte-exact; original bytes unchanged"


def _host_unchanged(lab: Lab) -> tuple[str, str]:
    compare = lab.artifact("host-compare.json")
    missing = [item for item in HOST_ITEMS if item not in compare]
    if missing:
        return _gate("NOT RUN", "host digest item(s) missing: " + ", ".join(missing))
    unavailable = [item for item in HOST_ITEMS if compare[item] is None]
    if unavailable:
        return _gate("NOT RUN", "host tool(s) unavailable: " + ", ".join(unavailable))
    changed = [item for item in HOST_ITEMS if compare[item] is not True]
    if changed:
        return _gate("FAIL", "host state changed: " + ", ".join(changed))
    return _gate("PASS", "all host digests unchanged: " + ", ".join(HOST_ITEMS))


def _stream(lab: Lab):
    path = lab.root / "artifacts" / "collector-stream.bin"
    try:
        data = path.read_bytes()
    except FileNotFoundError as error:
        raise Missing("missing collector-stream.bin") from error
    try:
        handshake, records = collector_frames.parse_stream(data)
    except collector_frames.CollectorError as error:
        raise Malformed(f"collector stream rejected: {error.code}") from error
    return handshake, records, collector_frames.stream_summary(handshake, records)


def _directions_for(records: list[dict], length: int) -> set[str]:
    return {
        record.get("direction")
        for record in records
        if record.get("original_len") == length
    }


def _expected_binary_sha() -> str:
    import hashlib

    blob = bytes((index * 31 + 7) % 256 for index in range(200))
    return hashlib.sha256(blob).hexdigest()


def _observed_instance_id(lab: Lab) -> str:
    """The Guard instance id from the typed `/system/guard` view, cross-checked
    against the expected TOML pin.

    `guard-identity.json` is the real M1 **process** identity and carries no
    instance id; this reads the separate approved capture identity metadata that
    the driver derives from the typed API response. A missing artifact, an empty
    value, or a mismatch between observed and expected is NOT RUN/FAIL, never a
    synthetic PASS.
    """
    observed = lab.artifact("guard-observed-identity.json")
    value = observed.get("observed_instance_id")
    expected = observed.get("expected_instance_id")
    if not isinstance(value, str) or not value:
        raise Malformed("observed_instance_id is missing or not a string")
    if not isinstance(expected, str) or not expected:
        raise Malformed("expected_instance_id is missing or not a string")
    if value != expected:
        raise Malformed(
            f"observed instance_id {value!r} != expected TOML pin {expected!r}"
        )
    return value


def gate_case(lab: Lab) -> tuple[str, str]:
    return _gate("PASS", f"case={lab.case} user={lab.user}")


def gate_config_default_off(lab: Lab) -> tuple[str, str]:
    check = lab.artifact("guard-config-check.json")
    rc = lab.text("artifacts/guard-check.rc").strip()
    if not check.get("ok"):
        return _gate("FAIL", "guard config check did not pass")
    gates = check.get("gates") or {}
    required = (
        "guard_mirror_enabled_matches",
        "guard_no_trust",
        "guard_single_service",
        "guard_socket_mode",
        "guard_capture_enabled",
    )
    missing = [name for name in required if gates.get(name) is not True]
    if missing:
        return _gate("FAIL", "off config gate(s) failed: " + ", ".join(missing))
    if rc != "0":
        return _gate("FAIL", f"hydra-guard --check exit was {rc!r}, not 0")
    return _gate("PASS", "mirror disabled, no trust block, one service, --check exit 0")


def gate_allowlist_absent(lab: Lab) -> tuple[str, str]:
    check = lab.artifact("operations-check.json")
    if check.get("present") is not False:
        return _gate("FAIL", "the off case carries an operations allowlist")
    return _gate("PASS", "no --operations allowlist in the shipped off case")


def gate_no_engine(lab: Lab) -> tuple[str, str]:
    guard = lab.artifact("guard-status-off.json")
    if guard.get("connected") is not True:
        return _gate("FAIL", "Core is not connected to Guard")
    if guard.get("mirror_enabled") is not False:
        return _gate("FAIL", "Guard reports mirror_enabled is not the strict boolean false")
    return _gate("PASS", "Guard connected; mirror_enabled=false")


def gate_status_not_applied(lab: Lab) -> tuple[str, str]:
    status = lab.artifact("status-baseline.json")
    if status.get("has_enabled_policy") is not False:
        return _gate("FAIL", "has_enabled_policy is not false")
    if status.get("applied_revision") != 0:
        return _gate("FAIL", "applied_revision is not 0")
    if status.get("policies") or status.get("destinations"):
        return _gate("FAIL", "the off case has mirror resources")
    return _gate("PASS", "no mirror policy/destination; applied_revision=0")


def gate_service_bytes_identical(lab: Lab) -> tuple[str, str]:
    server = lab.server("off")
    for transport in ("tcp", "udp"):
        client = lab.client(f"off-{transport}")
        ok, reason = _byte_exact(client, server, transport, LENGTHS[transport])
        if not ok:
            return _gate("FAIL", f"{transport}: {reason}")
    return _gate("PASS", "TCP and UDP round-trips byte-exact with mirror off")


def _socket_observation(lab: Lab, name: str) -> dict:
    """A real lstat/pgrep observation, not a driver-authored literal."""
    observed = lab.artifact(name)
    if observed.get("source") not in ("lstat+pgrep", "lstat+pgrep+fixture-stats"):
        raise Malformed(f"{name} has no observation provenance")
    return observed


def gate_no_socket_connection(lab: Lab) -> tuple[str, str]:
    observed = _socket_observation(lab, "collector-socket-observe.json")
    if observed.get("socket_exists") is not False:
        return _gate("FAIL", "a collector socket exists in the off case")
    if observed.get("socket_is_symlink") is not False:
        return _gate("FAIL", "the collector socket path is a symlink")
    if observed.get("collector_pid_alive") is not False:
        return _gate("FAIL", "a collector process is alive in the off case")
    # Collector-specific: Core/Guard/fixture argv names the lab path but never
    # `collector_fixture.py`, so a lab-wide count would false-positive here.
    if observed.get("collector_live_refs_error") is not None:
        return _gate(
            "NOT RUN",
            "collector live-ref scan unavailable: "
            f"{observed.get('collector_live_refs_error')}",
        )
    refs = observed.get("collector_live_refs")
    if refs is None:
        return _gate("NOT RUN", "observation has no collector live-ref count")
    if refs != 0:
        return _gate(
            "FAIL",
            f"{refs} collector fixture process(es) alive in the off case: "
            f"{observed.get('collector_live_refs_pids')}",
        )
    return _gate(
        "PASS",
        "lstat+proc observation: no collector socket, no collector process, "
        "0 collector-specific live refs (Core/fixture diagnostics excluded)",
    )


def gate_config_enabled(lab: Lab) -> tuple[str, str]:
    check = lab.artifact("guard-config-check.json")
    rc = lab.text("artifacts/guard-check.rc").strip()
    if not check.get("ok"):
        return _gate("FAIL", "guard config check did not pass")
    gates = check.get("gates") or {}
    required = (
        "guard_mirror_enabled_matches",
        "guard_trust_present",
        "guard_trust_root_matches",
        "guard_lab_mode_false",
        "guard_collector_unix",
        "guard_collector_expected_uid",
        "guard_no_hmac",
        "guard_no_tcp",
        "guard_single_service",
    )
    missing = [name for name in required if gates.get(name) is not True]
    if missing:
        return _gate("FAIL", "enabled config gate(s) failed: " + ", ".join(missing))
    if rc != "0":
        return _gate("FAIL", f"hydra-guard --check exit was {rc!r}, not 0")
    return _gate("PASS", "mirror enabled; one private Unix collector; trust root matches; --check 0")


def gate_allowlist_approved(lab: Lab) -> tuple[str, str]:
    check = lab.artifact("operations-check.json")
    if check.get("present") is not True:
        return _gate("FAIL", "the collector case has no operations allowlist")
    if not check.get("ok"):
        return _gate("FAIL", "the operations allowlist did not validate")
    gates = check.get("gates") or {}
    required = (
        "operations_parse",
        "operations_no_unknown_fields",
        "operations_collector_unix",
        "operations_collector_expected_uid",
        "operations_no_hmac",
        "operations_no_tcp",
        "operations_collector_path",
        "operations_lab_mode_false",
    )
    missing = [name for name in required if gates.get(name) is not True]
    if missing:
        return _gate("FAIL", "operations gate(s) failed: " + ", ".join(missing))
    return _gate("PASS", "operator operations file approves exactly one private Unix collector")


def gate_destination_created(lab: Lab) -> tuple[str, str]:
    destination = lab.artifact("destination.json")
    collector = lab.collector()
    if not destination.get("id"):
        return _gate("FAIL", "destination create returned no server id")
    if destination.get("kind") != "approved_collector":
        return _gate("FAIL", "destination kind is not approved_collector")
    if destination.get("target_id") != collector.get("collector_id"):
        return _gate("FAIL", "destination collector id does not match the approved id")
    if destination.get("enabled") is not True:
        return _gate("FAIL", "destination is not enabled")
    return _gate("PASS", f"approved_collector destination {destination['id']} created")


def gate_policy_created_disabled(lab: Lab) -> tuple[str, str]:
    created = lab.artifact("policy-create.json")
    status = lab.artifact("status-disabled.json")
    collector = lab.stats("collector-before-enable.json")
    if created.get("enabled") is not False:
        return _gate("FAIL", "the created policy is not disabled")
    if created.get("applied_revision") is not None:
        return _gate("FAIL", "the create response did not start applied_revision=null")
    policy = mirror_api.policy_in_status(status, created.get("id"))
    if policy is None:
        return _gate("FAIL", "post-ACK status does not carry the policy")
    if policy.get("applied_revision") != policy.get("desired_revision"):
        return _gate("FAIL", "post-ACK per-policy applied_revision != desired_revision")
    if policy.get("desired_revision", 0) < 1:
        return _gate("FAIL", "post-ACK per-policy desired_revision is not positive")
    if status.get("applied_revision") != status.get("desired_revision"):
        return _gate("FAIL", "global applied_revision != desired_revision")
    if status.get("has_enabled_policy") is not False:
        return _gate("FAIL", "has_enabled_policy is not false for the disabled policy")
    if collector.get("handshakes") != 0 or collector.get("frames") != 0:
        return _gate("FAIL", "the disabled policy connected to the collector")
    return _gate("PASS",
                 "disabled policy sent/ACKed (per-policy applied==desired); no collector connection")


def gate_off_bytes_identical(lab: Lab) -> tuple[str, str]:
    client = lab.client("off-policy")
    server = lab.server("off-policy")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    collector = lab.stats("collector-before-enable.json")
    if collector.get("frames") != 0:
        return _gate("FAIL", "the disabled policy produced collector frames")
    return _gate("PASS", f"{lab.transport} bytes exact with the policy disabled; no frames")


def gate_policy_enabled(lab: Lab) -> tuple[str, str]:
    toggle = lab.artifact("toggle-on.json")
    if toggle.get("enabled") is not True:
        return _gate("FAIL", "toggle-on response is not enabled=true")
    return _gate("PASS", "policy enabled")


def gate_apply_acked(lab: Lab) -> tuple[str, str]:
    ready = lab.artifact("status-enabled.json")
    observed_instance = _observed_instance_id(lab)
    if ready.get("ready") is not True:
        return _gate("NOT RUN", f"bounded readiness poll did not become ready: {ready.get('reason')}")
    if ready.get("desired_revision") != ready.get("applied_revision"):
        return _gate("FAIL", "applied_revision != desired_revision")
    if ready.get("has_enabled_policy") is not True:
        return _gate("FAIL", "has_enabled_policy is not true")
    guard = ready.get("guard") or {}
    if guard.get("connected") is not True:
        return _gate("FAIL", "guard.connected is not true")
    if guard.get("mirror_enabled") is not True:
        return _gate("FAIL", "guard.mirror_enabled is not the strict boolean true")
    if guard.get("instance_id") != observed_instance:
        return _gate("FAIL", "guard.instance_id does not match the observed Guard instance")
    return _gate("PASS", "authoritative ACK plus backend readiness at the observed instance")


def gate_on_bytes_identical(lab: Lab) -> tuple[str, str]:
    client = lab.client("on")
    server = lab.server("on")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    return _gate("PASS", f"{lab.transport} bytes exact while mirroring is on")


def gate_handshake(lab: Lab) -> tuple[str, str]:
    handshake, records, summary = _stream(lab)
    stats = lab.stats("collector-stats.json")
    collector = lab.collector()
    if handshake.collector_id != collector.get("collector_id"):
        return _gate("FAIL", "handshake collector id does not match the approved id")
    if handshake.version != 1 or handshake.reserved != 0:
        return _gate("FAIL", "handshake version/reserved is not v1/0")
    if stats.get("handshakes", 0) < 1:
        return _gate(
            "FAIL",
            f"the normal fixture observed {stats.get('handshakes')!r} handshake(s), expected >= 1",
        )
    if stats.get("connections", 0) < 1 or stats.get("accepted", 0) < 1:
        return _gate("FAIL", "fixture accepted no Guard connection")
    if stats.get("peer_uid_rejections") != 0:
        return _gate("FAIL", "fixture rejected the Guard peer uid")
    if summary.get("record_count") != len(records):
        return _gate("FAIL", "stream summary record count disagrees with the parser")
    return _gate("PASS", f"HYMCOL1 v1 handshake for {handshake.collector_id!r} accepted once")


def gate_records_parse(lab: Lab) -> tuple[str, str]:
    handshake, records, summary = _stream(lab)
    del handshake
    if not records:
        return _gate("FAIL", "collector stream has no framed records")
    collector = lab.collector()
    created = lab.artifact("policy-create.json")
    observed_instance = _observed_instance_id(lab)
    problems: list[str] = []
    directions = set()
    observation_ids = set()
    for record in records:
        if record.instance_id != observed_instance:
            problems.append("instance_id")
            break
        if record.policy_id != created.get("id"):
            problems.append("policy_id")
            break
        if record.service_id != lab.service:
            problems.append("service_id")
            break
        if record.transport != lab.transport:
            problems.append("transport")
            break
        if lab.port not in (record.local_port, record.remote_port):
            problems.append("port")
            break
        directions.add(record.direction)
        observation_ids.add((record.source_epoch, record.observation_id, record.direction))
    if problems:
        return _gate("FAIL", "record scope mismatch: " + ", ".join(sorted(set(problems))))
    if directions != {"client_to_server", "server_to_client"}:
        return _gate("FAIL", f"records do not cover both directions: {sorted(directions)}")
    if len(observation_ids) != len(records):
        return _gate("FAIL", "duplicate observation ids in one flow")
    if summary.get("record_count", 0) > collector_config.POLICY_LIMITS["retention_records"]:
        return _gate("FAIL", "record count exceeds the policy's own retention budget")
    return _gate("PASS",
                 f"{len(records)} framed record(s) decode; instance/policy/service/transport/port "
                 "match; both directions; unique observation ids")


def gate_metadata_only_no_payload(lab: Lab) -> tuple[str, str]:
    _, records, _ = _stream(lab)
    if not records:
        return _gate("FAIL", "no records to inspect")
    expected = set(LENGTHS[lab.transport])
    for record in records:
        if record.payload_included is not False:
            return _gate("FAIL", "payload_included is not false")
        if record.captured_len != 0:
            return _gate("FAIL", "captured_len is not 0")
        if record.redaction != "metadata_only":
            return _gate("FAIL", f"redaction is {record.redaction!r}")
        if record.original_len not in expected:
            return _gate("FAIL", f"original_len {record.original_len} is outside the sent set")
        expected_truncated = record.original_len > PREVIEW_BOUND
        if record.truncated is not expected_truncated:
            return _gate(
                "FAIL",
                f"source truncation flag {record.truncated} is not {expected_truncated} "
                f"for original_len {record.original_len}",
            )
    return _gate("PASS",
                 "every record is metadata_only, captured_len=0, original_len truthful and "
                 "source-truncation truth preserved")


def gate_completeness_truthful(lab: Lab) -> tuple[str, str]:
    _, records, _ = _stream(lab)
    if not records:
        return _gate("FAIL", "no records to inspect")
    for record in records:
        if record.completeness not in COMPLETENESS:
            return _gate("FAIL", f"unknown completeness {record.completeness!r}")
        if record.truncated and record.completeness == "complete":
            return _gate("FAIL", "a truncated capture claims complete")
        if (
            record.payload_included
            and record.captured_len < record.original_len
            and record.completeness == "complete"
        ):
            return _gate("FAIL", "a record captured fewer bytes than observed but claims complete")
        if record.original_len <= PREVIEW_BOUND:
            # A clean single-segment observation that fits the preview is
            # complete-for-scope; coercing it to partial would be a false signal.
            if record.truncated or record.completeness != "complete":
                return _gate(
                    "FAIL",
                    f"original_len={record.original_len} fits the preview but is not "
                    "reported complete-for-scope",
                )
        else:
            # Bytes beyond the capture preview were not observed: the record is
            # partial and must say so.
            if record.completeness != "partial" or not record.truncated:
                return _gate(
                    "FAIL",
                    f"original_len={record.original_len} exceeds the preview but is not "
                    "reported partial with source truncation",
                )
    return _gate("PASS",
                 "completeness is capture-scope truth (<=128 complete, >128 partial); "
                 "no truncated capture claims complete")


def gate_never_responds(lab: Lab) -> tuple[str, str]:
    stats = lab.stats("collector-stats.json")
    if stats.get("bytes_to_peer") != 0:
        return _gate("FAIL", "the normal fixture wrote bytes to Guard")
    if stats.get("sentinel_written") is not False:
        return _gate("FAIL", "the normal fixture wrote a sentinel response")
    return _gate("PASS", "normal fixture wrote zero bytes to the Guard connection")


def gate_peer_uid_positive(lab: Lab) -> tuple[str, str]:
    stats = lab.stats("collector-stats.json")
    collector = lab.collector()
    if stats.get("socket_owner_uid") != collector.get("expected_uid"):
        return _gate("FAIL", "socket owner uid does not match the approved expected_uid")
    if stats.get("socket_mode") != 0o600:
        return _gate("FAIL", "collector socket mode is not 0600")
    if stats.get("parent_mode") != 0o700:
        return _gate("FAIL", "collector socket parent mode is not 0700")
    if stats.get("expected_peer_uid") != collector.get("lab_uid"):
        return _gate("FAIL", "fixture expected the wrong Guard peer uid")
    if stats.get("listen_uid") != collector.get("expected_uid"):
        return _gate(
            "FAIL",
            f"the positive fixture latched listen_uid={stats.get('listen_uid')!r}, "
            f"expected the approved uid {collector.get('expected_uid')!r}",
        )
    if stats.get("connections", 0) < 1 or stats.get("accepted", 0) < 1:
        return _gate("FAIL", "no accepted Guard connection")
    if stats.get("peer_uid_rejections") != 0:
        return _gate("FAIL", "a peer uid was rejected in the positive case")
    return _gate("PASS",
                 "same-uid positive: socket owner == expected_uid and the fixture accepted the "
                 "Guard peer uid (VM OS SO_PEERCRED observation, not a local claim)")


def gate_unavailable_service_ok(lab: Lab) -> tuple[str, str]:
    client = lab.client("unavailable")
    server = lab.server("unavailable")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    observed = _socket_observation(lab, "collector-unavailable.json")
    if observed.get("socket_exists") is not False:
        return _gate("FAIL", "the collector socket still exists during the unavailable step")
    if observed.get("collector_pid_alive") is not False:
        return _gate("FAIL", "the collector process is still alive during the unavailable step")
    if observed.get("collector_live_refs_error") is not None:
        return _gate(
            "NOT RUN",
            "collector live-ref scan unavailable during the unavailable step: "
            f"{observed.get('collector_live_refs_error')}",
        )
    if observed.get("collector_live_refs") != 0:
        return _gate(
            "FAIL",
            "a collector fixture process is alive (or the count is missing) during the "
            "unavailable step",
        )
    return _gate("PASS",
                 "lstat+proc observation: absent collector did not delay or alter the "
                 "service response")


def gate_slow_service_ok(lab: Lab) -> tuple[str, str]:
    client = lab.client("slow")
    server = lab.server("slow")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    stats = lab.stats("collector-slow-stats.json")
    if stats.get("accepted", 0) < 1:
        return _gate("FAIL", "the slow collector accepted no Guard connection")
    if stats.get("read_delay_ms", 0) <= 0:
        return _gate("FAIL", "the slow collector did not apply a read delay")
    if stats.get("bytes_to_peer") != 0:
        return _gate("FAIL", "the slow collector wrote to Guard")
    unexpected = [
        code for code in (stats.get("errors") or []) if code not in ("frame_truncated",)
    ]
    if unexpected:
        return _gate("FAIL", "the slow collector reported: " + ", ".join(unexpected))
    return _gate("PASS",
                 "slow collector accepted a connection and delayed reads; service bytes exact "
                 "(a truncated frame is the bounded write deadline, not a service delay)")


def gate_response_sentinel_service_ok(lab: Lab) -> tuple[str, str]:
    client = lab.client("sentinel")
    server = lab.server("sentinel")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    stats = lab.stats("collector-sentinel-stats.json")
    if stats.get("sentinel_written") is not True:
        return _gate("FAIL", "the sentinel fixture did not write its sentinel")
    if stats.get("bytes_to_peer", 0) <= 0:
        return _gate("FAIL", "the sentinel fixture reported no bytes to the peer")
    sentinel_sha = stats.get("sentinel_sha256")
    response_shas = {
        row.get("sha256") for row in client if row.get("event") == "exchange"
    }
    if sentinel_sha in response_shas:
        return _gate("FAIL", "the collector sentinel was used as the service response")
    return _gate("PASS",
                 "a collector sentinel was written and the service response remained byte-exact; "
                 "the sentinel is never a service answer")


def gate_disable_stops_writes(lab: Lab) -> tuple[str, str]:
    # The disable must be a real ACKed revision advance, not just a quiet sink.
    toggle_off = lab.artifact("toggle-off.json")
    if toggle_off.get("enabled") is not False:
        return _gate("FAIL", "toggle-off response is not enabled=false")
    status_on = lab.artifact("status-enabled.json")
    on_applied = status_on.get("applied_revision")
    final = lab.artifact("status-final.json")
    desired = final.get("desired_revision")
    applied = final.get("applied_revision")
    if not isinstance(desired, int) or not isinstance(applied, int):
        return _gate("NOT RUN", "post-disable status has no integer revision")
    if applied != desired:
        return _gate("FAIL", "post-disable applied_revision != desired_revision (not ACKed)")
    if final.get("has_enabled_policy") is not False:
        return _gate("FAIL", "post-disable has_enabled_policy is not false")
    if not isinstance(on_applied, int) or applied <= on_applied:
        return _gate(
            "FAIL",
            f"applied_revision did not strictly advance across disable "
            f"(on={on_applied!r}, final={applied!r})",
        )
    # Copies must stop after a bounded drain: the fixture counters are stable
    # over the quiet window and the Guard process identity is unchanged.
    before = lab.stats("collector-stats-before-disable.json")
    after = lab.stats("collector-stats-after-quiet.json")
    for key in ("frames", "records", "bytes_read"):
        if before.get(key) != after.get(key):
            return _gate("FAIL", f"{key} changed after the disable quiet window")
    before_identity = lab.artifact("guard-identity-before.json")
    after_identity = lab.artifact("guard-identity-after.json")
    if before_identity != after_identity:
        return _gate("FAIL", "the Guard identity changed across the disable quiet window")
    if before_identity.get("alive") is not True:
        return _gate("FAIL", "the Guard was not alive after the quiet window")
    client = lab.client("disabled")
    server = lab.server("disabled")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    return _gate("PASS",
                 f"disable ACKed at revision {applied} (> on {on_applied}); "
                 "frame/record/byte counters stable over the quiet window; "
                 "Guard identity unchanged; service bytes exact")


def _audit_rows(lab: Lab) -> tuple[dict, dict]:
    actor = lab.artifact("actor.json")
    audit = lab.artifact("audit.json")
    if actor.get("kind") != "user" or not actor.get("id"):
        raise Malformed("actor is not a user with an id")
    return actor, audit


def gate_actor_audited(lab: Lab) -> tuple[str, str]:
    actor, audit = _audit_rows(lab)
    rows = audit.get("rows") or []
    required = (
        "mirror.destination.create",
        "mirror.policy.create",
        "mirror.policy.enable",
        "mirror.policy.disable",
    )
    for action in required:
        matches = [
            row for row in rows
            if row.get("action") == action
            and row.get("actor_id") == actor.get("id")
            and row.get("actor_kind") == "user"
            and row.get("success") is True
            and row.get("success_raw") == 1
        ]
        if not matches:
            return _gate("FAIL", f"missing audited action {action} for the JWT subject")
    return _gate("PASS", "the four mirror actions are audited to the JWT subject (user)")


def gate_actor_audited_negative(lab: Lab) -> tuple[str, str]:
    actor, audit = _audit_rows(lab)
    rows = audit.get("rows") or []
    required = ("mirror.destination.create", "mirror.policy.create")
    for action in required:
        matches = [
            row for row in rows
            if row.get("action") == action
            and row.get("actor_id") == actor.get("id")
            and row.get("actor_kind") == "user"
            and row.get("success") is True
            and row.get("success_raw") == 1
        ]
        if not matches:
            return _gate("FAIL", f"missing audited action {action} for the JWT subject")
    return _gate("PASS", "approved destination/policy creates are audited to the JWT subject")


def gate_no_out_of_scope_records(lab: Lab) -> tuple[str, str]:
    _, records, _ = _stream(lab)
    client = lab.client("out")
    ran = [
        row
        for row in client
        if row.get("scope") == "out_of_scope" and row.get("event") == "exchange"
    ]
    if not ran or any(row.get("ok") is not True for row in ran):
        return _gate("NOT RUN", "the out-of-scope exchange was not exercised successfully")
    server = lab.server("on")
    if not any(
        row.get("scope") == "out_of_scope" and row.get("event") == "recv"
        for row in server
    ):
        return _gate("FAIL", "the service did not receive the out-of-scope datagram")
    for record in records:
        if OUT_OF_SCOPE_PORT in (record.local_port, record.remote_port):
            return _gate("FAIL", f"out-of-scope port {OUT_OF_SCOPE_PORT} was mirrored")
        if record.service_id != lab.service:
            return _gate("FAIL", "a foreign service id was mirrored")
        if record.transport != lab.transport:
            return _gate("FAIL", "a foreign transport was mirrored")
    return _gate("PASS", "out-of-scope exchange ran and no out-of-scope/foreign record exists")


def gate_binary_tcp_record(lab: Lab) -> tuple[str, str]:
    if lab.transport != "tcp":
        return _gate("NOT RUN", "not a TCP case")
    binary_sha = _expected_binary_sha()
    client = lab.client("on")
    proven = [
        row for row in client
        if row.get("binary") is True and row.get("len") == 200
        and row.get("transport") == "tcp" and row.get("ok") is True
        and row.get("sha256") == binary_sha
    ]
    if not proven:
        return _gate("FAIL", "the 200-byte binary exchange is not proven in the client log")
    server = lab.server("on")
    if not any(
        row.get("sha256") == binary_sha and row.get("transport") == "tcp"
        and row.get("event") == "recv"
        for row in server
    ):
        return _gate("FAIL", "the service did not receive the 200-byte binary payload")
    _, records, _ = _stream(lab)
    binary = [
        record for record in records
        if record.transport == "tcp" and record.original_len == 200
    ]
    if not binary:
        return _gate("FAIL", "no TCP collector record with original_len=200")
    if any(record.payload_included or record.captured_len for record in binary):
        return _gate("FAIL", "the binary record stored payload bytes")
    if _directions_for([r.__dict__ for r in records], 200) != {
        "client_to_server", "server_to_client"
    }:
        return _gate("FAIL", "the 200-byte TCP record does not cover both directions")
    return _gate("PASS", "binary 200-byte TCP payload round-tripped and metadata-only records exist")


def gate_tcp_length_matrix(lab: Lab) -> tuple[str, str]:
    _, records, _ = _stream(lab)
    rows = [record.__dict__ for record in records]
    missing = []
    for length in TCP_LENGTHS:
        directions = _directions_for(rows, length)
        if directions != {"client_to_server", "server_to_client"}:
            missing.append(f"{length}:{sorted(directions)}")
    if missing:
        return _gate("FAIL", "TCP collector matrix incomplete: " + ", ".join(missing))
    return _gate("PASS", "TCP collector records for 127/128/129/200 in both directions")


def gate_zero_length_udp_record(lab: Lab) -> tuple[str, str]:
    if lab.transport != "udp":
        return _gate("NOT RUN", "not a UDP case")
    _, records, _ = _stream(lab)
    zero = [
        record for record in records
        if record.transport == "udp" and record.original_len == 0
    ]
    if not zero:
        return _gate("FAIL", "no UDP collector record with original_len=0")
    return _gate("PASS", f"{len(zero)} empty UDP datagram record(s) present")


def gate_udp_length_matrix(lab: Lab) -> tuple[str, str]:
    _, records, _ = _stream(lab)
    rows = [record.__dict__ for record in records]
    missing = []
    for length in UDP_LENGTHS:
        directions = _directions_for(rows, length)
        if directions != {"client_to_server", "server_to_client"}:
            missing.append(f"{length}:{sorted(directions)}")
    if missing:
        return _gate("FAIL", "UDP collector matrix incomplete: " + ", ".join(missing))
    return _gate("PASS", "UDP collector records for 0/4/127/128/129/200 in both directions")


def gate_peer_uid_owner_mismatch(lab: Lab) -> tuple[str, str]:
    stats = lab.stats("collector-mismatch-owner-stats.json")
    collector = lab.collector()
    if stats.get("socket_owner_uid") == collector.get("expected_uid"):
        return _gate("FAIL", "the owner-mismatch fixture's socket owner equals expected_uid")
    if stats.get("connections") != 0:
        return _gate("FAIL", "Guard connected despite the socket owner mismatch")
    if stats.get("handshakes") != 0 or stats.get("frames") != 0:
        return _gate("FAIL", "the owner-mismatch fixture parsed a handshake/frame")
    if stats.get("bytes_to_peer") != 0:
        return _gate("FAIL", "the owner-mismatch fixture wrote to Guard")
    # Defence in depth, not the authoritative check: we can only prove that no
    # connection reached the wrong-owner socket (the pre-connect FS check), not
    # that Guard logged a refusal.
    return _gate("PASS",
                 "defence-in-depth: socket owner uid != expected_uid and no connection "
                 "reached the wrong-owner socket (authoritative proof is the peercred gate)")


def gate_peer_uid_peercred_mismatch(lab: Lab) -> tuple[str, str]:
    stats = lab.stats("collector-mismatch-peercred-stats.json")
    collector = lab.collector()
    expected = collector.get("expected_uid")
    # The authoritative post-connect check: the socket FS owner stays expected
    # (so Guard's pre-connect owner/mode check passes), but the credential the
    # kernel latched at `listen()` is the transient uid, so Guard's
    # SO_PEERCRED check must reject it.
    if stats.get("socket_owner_uid") != expected:
        return _gate("FAIL", "the peercred fixture's socket owner is not expected_uid")
    listen_uid = stats.get("listen_uid")
    process_uid = stats.get("process_uid")
    if not isinstance(listen_uid, int) or not isinstance(process_uid, int):
        return _gate(
            "NOT RUN",
            "the fixture did not report listen_uid/process_uid (ordering not proven)",
        )
    if listen_uid == expected:
        return _gate(
            "FAIL",
            f"listen_uid == expected_uid ({expected}); the kernel latched the approved uid, "
            "so the listen() did not happen after the privilege drop",
        )
    if listen_uid != process_uid:
        return _gate(
            "FAIL",
            f"listen_uid={listen_uid} != process_uid={process_uid}; the latched credential "
            "is not the transient uid",
        )
    if stats.get("connections", 0) < 1:
        return _gate("FAIL", "Guard did not reach the peercred fixture")
    if stats.get("handshakes") != 0 or stats.get("frames") != 0:
        return _gate(
            "FAIL",
            "the peercred mismatch fixture parsed a handshake/frame; Guard accepted the "
            "wrong peer uid",
        )
    if stats.get("peer_uid_rejections") != 0:
        return _gate("FAIL", "the fixture rejected Guard's own peer uid")
    return _gate(
        "PASS",
        f"authoritative post-connect SO_PEERCRED: socket owner=expected_uid, "
        f"listen_uid==process_uid={process_uid} != expected, connection made, "
        "no handshake/frame",
    )


def gate_peer_uid_mismatch_service_ok(lab: Lab) -> tuple[str, str]:
    client = lab.client("mismatch")
    server = lab.server("mismatch")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    return _gate("PASS", "service bytes exact during the peer-uid mismatch")


def gate_peer_uid_mismatch_peercred_service_ok(lab: Lab) -> tuple[str, str]:
    """The post-connect peercred phase must also leave the service response
    byte-exact: a negative collector outcome must not backpressure traffic."""
    client = lab.client("mismatch-peercred")
    server = lab.server("mismatch-peercred")
    ok, reason = _byte_exact(client, server, lab.transport, LENGTHS[lab.transport])
    if not ok:
        return _gate("FAIL", reason)
    return _gate("PASS", "service bytes exact during the post-connect peercred mismatch")


def gate_peer_uid_mismatch_no_frames(lab: Lab) -> tuple[str, str]:
    owner = lab.stats("collector-mismatch-owner-stats.json")
    peercred = lab.stats("collector-mismatch-peercred-stats.json")
    for name, stats in (("owner", owner), ("peercred", peercred)):
        if stats.get("frames") != 0 or stats.get("records") != 0:
            return _gate("FAIL", f"the {name} mismatch fixture parsed frames/records")
    return _gate("PASS", "neither mismatch fixture parsed a frame or record")


def gate_unauthenticated_rejected(lab: Lab) -> tuple[str, str]:
    result = lab.artifact("negative-unauthenticated.json")
    if result.get("status") != 401:
        return _gate("FAIL", f"unauthenticated status probe returned {result.get('status')}")
    if result.get("code") != "authentication_failed":
        return _gate("FAIL", "unauthenticated probe did not return authentication_failed")
    return _gate("PASS", "an unauthenticated mirror status read is rejected with 401")


def gate_approved_destination_created(lab: Lab) -> tuple[str, str]:
    result = lab.artifact("negative-approved.json")
    destination = result.get("destination") or {}
    collector = lab.collector()
    if destination.get("kind") != "approved_collector":
        return _gate("FAIL", "approved destination kind is not approved_collector")
    if destination.get("target_id") != collector.get("collector_id"):
        return _gate("FAIL", "approved destination collector id mismatch")
    if not destination.get("id"):
        return _gate("FAIL", "approved destination has no server id")
    return _gate("PASS", "approved collector destination created")


def gate_approved_policy_created(lab: Lab) -> tuple[str, str]:
    result = lab.artifact("negative-approved.json")
    policy = result.get("policy") or {}
    if policy.get("enabled") is not False:
        return _gate("FAIL", "the approved collector policy is not disabled")
    if not policy.get("id"):
        return _gate("FAIL", "the approved collector policy has no id")
    return _gate("PASS", "approved collector policy created disabled (no live collector needed)")


def gate_unapproved_policy_rejected(lab: Lab) -> tuple[str, str]:
    result = lab.artifact("negative-unapproved.json")
    if result.get("destination_status") != 200:
        return _gate("FAIL", "the unapproved destination create did not return 200")
    if result.get("policy_status") != 400:
        return _gate("FAIL", f"enabled unapproved policy returned {result.get('policy_status')}")
    if result.get("policy_code") != "collector_not_approved":
        return _gate("FAIL", "unapproved policy did not return collector_not_approved")
    return _gate("PASS",
                 "unapproved collector destination is stored, but an enabled policy is rejected "
                 "with collector_not_approved (the actual product validation point)")


def gate_unapproved_destination_unreferenced(lab: Lab) -> tuple[str, str]:
    result = lab.artifact("negative-unapproved.json")
    status = lab.artifact("negative-status.json")
    destination_id = result.get("destination_id")
    if not destination_id:
        return _gate("FAIL", "the unapproved destination has no id")
    for policy in status.get("policies") or []:
        if policy.get("destination_id") == destination_id:
            return _gate("FAIL", "a policy references the unapproved destination")
    return _gate("PASS", "the rejected policy left the unapproved destination unreferenced")


def gate_lab_removed(lab: Lab) -> tuple[str, str]:
    state = lab.artifact("lab.json")
    if state.get("removed") is not True:
        return _gate("FAIL", "the lab root was not removed")
    if state.get("marker_removed") is not True:
        return _gate("FAIL", "the lab marker was not removed")
    if state.get("pgrep_empty") is not True:
        return _gate("FAIL", "a lab process is still referenced")
    return _gate("PASS", "lab + marker removed; pgrep empty")


def gate_no_stale_lab_mount(lab: Lab) -> tuple[str, str]:
    state = lab.artifact("lab.json")
    if state.get("netns_matches_baseline") is not True:
        return _gate("FAIL", "/run/netns state does not match the baseline")
    return _gate("PASS", "/run/netns returned to baseline")


def _host_item_gate(item: str):
    def gate(lab: Lab) -> tuple[str, str]:
        compare = lab.artifact("host-compare.json")
        value = compare.get(item)
        if value is None:
            return _gate("NOT RUN", f"host item {item} is unavailable/unproven")
        if value is not True:
            return _gate("FAIL", f"host item {item} changed")
        return _gate("PASS", f"host item {item} unchanged")

    return gate


_GATE_FUNCTIONS = {
    "collector_case": gate_case,
    "collector_config_default_off": gate_config_default_off,
    "collector_allowlist_absent": gate_allowlist_absent,
    "collector_no_engine": gate_no_engine,
    "collector_status_not_applied": gate_status_not_applied,
    "collector_service_bytes_identical": gate_service_bytes_identical,
    "collector_no_socket_connection": gate_no_socket_connection,
    "collector_host_unchanged": _host_unchanged,
    "collector_config_enabled": gate_config_enabled,
    "collector_allowlist_approved": gate_allowlist_approved,
    "collector_destination_created": gate_destination_created,
    "collector_policy_created_disabled": gate_policy_created_disabled,
    "collector_off_bytes_identical": gate_off_bytes_identical,
    "collector_policy_enabled": gate_policy_enabled,
    "collector_apply_acked": gate_apply_acked,
    "collector_on_bytes_identical": gate_on_bytes_identical,
    "collector_handshake": gate_handshake,
    "collector_records_parse": gate_records_parse,
    "collector_metadata_only_no_payload": gate_metadata_only_no_payload,
    "collector_completeness_truthful": gate_completeness_truthful,
    "collector_never_responds": gate_never_responds,
    "collector_peer_uid_positive": gate_peer_uid_positive,
    "collector_unavailable_service_ok": gate_unavailable_service_ok,
    "collector_slow_service_ok": gate_slow_service_ok,
    "collector_response_sentinel_service_ok": gate_response_sentinel_service_ok,
    "collector_disable_stops_writes": gate_disable_stops_writes,
    "collector_actor_audited": gate_actor_audited,
    "collector_actor_audited_negative": gate_actor_audited_negative,
    "collector_no_out_of_scope_records": gate_no_out_of_scope_records,
    "collector_binary_tcp_record": gate_binary_tcp_record,
    "collector_tcp_length_matrix": gate_tcp_length_matrix,
    "collector_zero_length_udp_record": gate_zero_length_udp_record,
    "collector_udp_length_matrix": gate_udp_length_matrix,
    "collector_peer_uid_owner_mismatch_refused": gate_peer_uid_owner_mismatch,
    "collector_peer_uid_peercred_mismatch_refused": gate_peer_uid_peercred_mismatch,
    "collector_peer_uid_mismatch_service_ok": gate_peer_uid_mismatch_service_ok,
    "collector_peer_uid_mismatch_peercred_service_ok": (
        gate_peer_uid_mismatch_peercred_service_ok
    ),
    "collector_peer_uid_mismatch_no_frames": gate_peer_uid_mismatch_no_frames,
    "collector_unauthenticated_rejected": gate_unauthenticated_rejected,
    "collector_approved_destination_created": gate_approved_destination_created,
    "collector_approved_policy_created": gate_approved_policy_created,
    "collector_unapproved_policy_rejected": gate_unapproved_policy_rejected,
    "collector_unapproved_destination_unreferenced": gate_unapproved_destination_unreferenced,
    "collector_lab_removed": gate_lab_removed,
    "collector_no_stale_lab_mount": gate_no_stale_lab_mount,
}
for _item in HOST_ITEMS:
    _GATE_FUNCTIONS[f"host_{_item}_unchanged"] = _host_item_gate(_item)


def evaluate(*, case: str, lab: str, user: str) -> dict[str, tuple[str, str, str]]:
    if case not in CASES:
        raise ValueError(f"unsupported case: {case!r}")
    view = Lab(lab, case, user)
    gates: dict[str, tuple[str, str, str]] = {}
    for phase in (case, "postflight"):
        for alternatives in GATES_BY_PHASE[phase]:
            for name in alternatives:
                function = _GATE_FUNCTIONS.get(name)
                if function is None:
                    gates[name] = (phase, "NOT RUN", "no evaluator")
                    continue
                try:
                    result, reason = function(view)
                except Missing as error:
                    result, reason = "NOT RUN", str(error)
                except Malformed as error:
                    result, reason = "FAIL", str(error)
                except Exception as error:  # noqa: BLE001 - a gate must never crash
                    result, reason = "FAIL", f"evaluator error: {type(error).__name__}"
                gates[name] = (phase, result, reason)
    return gates


def _append_status(path: Path, gates: dict[str, tuple[str, str, str]]) -> None:
    existing: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("phase\t"):
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                existing.add(parts[1])
    lines = []
    for name, (phase, result, reason) in gates.items():
        if name in existing:
            raise ValueError(f"duplicate gate row: {name}")
        lines.append(f"{phase}\t{name}\t{result}\t{reason}")
    with path.open("a", encoding="utf-8") as handle:
        if not path.exists() or path.stat().st_size == 0:
            handle.write("phase\tgate\tresult\treason\n")
        for line in lines:
            handle.write(line + "\n")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, choices=CASES)
    parser.add_argument("--lab", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--status", required=True)
    args = parser.parse_args(argv)
    try:
        gates = evaluate(case=args.case, lab=args.lab, user=args.user)
    except ValueError as error:
        print(f"verify_collector: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - final fail-closed boundary
        print(f"verify_collector: error: {type(error).__name__} (details redacted)",
              file=sys.stderr)
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "ok": all(result == "PASS" for _, result, _ in gates.values()),
        "case": args.case,
        "gates": {
            name: {"phase": phase, "result": result, "reason": reason}
            for name, (phase, result, reason) in gates.items()
        },
        "counts": {
            "PASS": sum(1 for _, result, _ in gates.values() if result == "PASS"),
            "FAIL": sum(1 for _, result, _ in gates.values() if result == "FAIL"),
            "NOT RUN": sum(1 for _, result, _ in gates.values() if result == "NOT RUN"),
        },
    }
    out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _append_status(Path(args.status), gates)
    print(
        json.dumps(
            {"ok": payload["ok"], "case": args.case, "counts": payload["counts"]},
            sort_keys=True,
        )
    )
    if payload["counts"]["FAIL"]:
        return 1
    if payload["counts"]["NOT RUN"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))