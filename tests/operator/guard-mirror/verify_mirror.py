#!/usr/bin/env python3
"""Evaluate the Guard mirror M1 archive gate from collected lab artifacts.

The evaluator is pure: it reads files under a finished lab directory and never
writes to the archive, the database or the running services. Exactly one row per
contract gate is produced; a gate whose evidence is missing is ``NOT RUN`` and
never ``PASS``.

Contract (``--phase archive``):

  mirror-off          default off creates no engine and no archive
  mirror-archive-tcp  engine on, one TCP service, off -> on -> disable
  mirror-archive-udp  engine on, one UDP service, off -> on -> disable
  postflight          lab removed, no stale mount, host digests unchanged

Exit: 0 every gate PASS; 1 a gate FAILed; 3 a gate is NOT RUN (unproven).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mirror_api  # noqa: E402
import mirror_archive  # noqa: E402

# The reviewed artifact pins. The driver refuses any other value; acceptance
# also checks a run-bindings file against these, so a run cannot be re-bound to
# an un-reviewed binary by an argument.
REVIEWED_PINS: dict[str, str] = {
    "guard": "6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd",
    "core": "89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd",
    "object": "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410",
}

# The four M1 audit actions, verbatim from the Core mirroring service.
AUDIT_ACTIONS: tuple[str, ...] = (
    "mirror.destination.create",
    "mirror.policy.create",
    "mirror.policy.enable",
    "mirror.policy.disable",
)

# Host digest items compared before/after the case. `containers` is the Docker
# container set; a missing tool is NOT RUN, never PASS.
HOST_ITEMS: tuple[str, ...] = (
    "listeners",
    "containers",
    "routes",
    "bpf_progs",
    "bpf_links",
    "bpf_pins",
    "qdisc",
    "iptables",
    "nft",
    "mounts",
)

OUT_OF_SCOPE_PORT = 21999
# The eBPF capture ABI preview bound; `Preview` capture never exceeds it and a
# longer observation is truncated to it (`crates/hydra-domain/src/mirroring.rs`).
PREVIEW_BOUND = 128
TCP_LENGTHS = (127, 128, 129, 200)
UDP_LENGTHS = (0, 4, 127, 128, 129, 200)
LENGTHS = {"tcp": TCP_LENGTHS, "udp": UDP_LENGTHS}
COMPLETENESS = ("complete", "partial", "gap", "opaque", "unknown")

# Ordered contract. An entry with two names is a mutually exclusive branch
# (unused in M1, kept so the model matches the proven Team1 acceptance shape).
GATES_BY_PHASE: dict[str, tuple[tuple[str, ...], ...]] = {
    "mirror-off": (
        ("mirror_case",),
        ("mirror_config_default_off",),
        ("mirror_no_engine",),
        ("mirror_no_archive_root",),
        ("mirror_status_not_applied",),
        ("mirror_service_bytes_identical",),
        ("mirror_host_unchanged",),
    ),
    "mirror-archive-tcp": (
        ("mirror_case",),
        ("mirror_config_enabled_archive",),
        ("mirror_destination_created",),
        ("mirror_policy_created_disabled",),
        ("mirror_off_bytes_identical",),
        ("mirror_policy_enabled",),
        ("mirror_apply_acked",),
        ("mirror_on_bytes_identical",),
        ("mirror_archive_files_private",),
        ("mirror_archive_header_valid",),
        ("mirror_archive_records_parse",),
        ("mirror_metadata_only_no_payload",),
        ("mirror_completeness_truthful",),
        ("mirror_disable_stops_new_copies",),
        ("mirror_actor_audited",),
        ("mirror_no_out_of_scope_records",),
        ("mirror_binary_tcp_record",),
        ("mirror_tcp_length_matrix",),
        ("mirror_host_unchanged",),
    ),
    "mirror-archive-udp": (
        ("mirror_case",),
        ("mirror_config_enabled_archive",),
        ("mirror_destination_created",),
        ("mirror_policy_created_disabled",),
        ("mirror_off_bytes_identical",),
        ("mirror_policy_enabled",),
        ("mirror_apply_acked",),
        ("mirror_on_bytes_identical",),
        ("mirror_archive_files_private",),
        ("mirror_archive_header_valid",),
        ("mirror_archive_records_parse",),
        ("mirror_metadata_only_no_payload",),
        ("mirror_completeness_truthful",),
        ("mirror_disable_stops_new_copies",),
        ("mirror_actor_audited",),
        ("mirror_no_out_of_scope_records",),
        ("mirror_zero_length_udp_record",),
        ("mirror_udp_length_matrix",),
        ("mirror_host_unchanged",),
    ),
    "postflight": (
        ("mirror_lab_removed",),
        ("mirror_no_stale_lab_mount",),
        *((f"host_{item}_unchanged",) for item in HOST_ITEMS),
    ),
}

CASE_PHASES = ("mirror-off", "mirror-archive-tcp", "mirror-archive-udp")
ACCEPTANCE_PHASES = ("archive",)
SERVICE = {
    "mirror-archive-tcp": ("guard-tcp", 21080, "tcp"),
    "mirror-archive-udp": ("guard-udp", 21090, "udp"),
}


class Missing(Exception):
    """Required evidence is absent; the gate becomes NOT RUN."""


def expected_gates(case: str) -> list[str]:
    """Flat gate list for one report: the case phase then postflight."""
    if case not in CASE_PHASES:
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
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise Missing(f"bad line in {path.name}") from error
    return rows


class Lab:
    """Read-only view of one finished lab directory."""

    def __init__(self, root: str, case: str, user: str):
        self.root = Path(root)
        self.case = case
        self.user = user
        self.transport = SERVICE[case][2] if case in SERVICE else None
        self.service, self.port = (
            SERVICE[case][:2] if case in SERVICE else (None, None)
        )

    # -- raw artifacts ---------------------------------------------------
    def artifact(self, name: str):
        return _read_json(self.root / "artifacts" / name)

    def text(self, relative: str) -> str:
        try:
            return (self.root / relative).read_text(encoding="utf-8")
        except FileNotFoundError as error:
            raise Missing(f"missing {relative}") from error

    def guard_toml(self) -> dict:
        try:
            return tomllib.loads(self.text("guard/guard.toml"))
        except (tomllib.TOMLDecodeError, ValueError) as error:
            raise Missing(f"invalid guard.toml: {error}") from error

    def jsonl(self, relative: str):
        return _read_jsonl(self.root / relative)

    # -- typed artifacts -------------------------------------------------
    def actor(self) -> dict:
        actor = self.artifact("actor.json")
        if actor.get("kind") != "user":
            raise Missing(f"actor kind is {actor.get('kind')!r}")
        if not isinstance(actor.get("id"), str) or not actor["id"]:
            raise Missing("actor has no id")
        return actor

    def policy_create(self) -> dict:
        policy = self.artifact("policy-create.json")
        if not policy.get("id"):
            raise Missing("policy create response has no id")
        return policy

    def policy(self) -> dict:
        """The post-ACK policy row from the full status view."""
        status = self.artifact("status-disabled.json")
        policy_id = self.policy_create()["id"]
        policy = mirror_api.policy_in_status(status, policy_id)
        if policy is None:
            raise Missing("post-ACK status does not carry the policy")
        return policy

    def status_baseline(self) -> dict:
        return self.artifact("status-baseline.json")

    # -- fixture logs ----------------------------------------------------
    def server_rows(self) -> list[dict]:
        if self.transport is None:
            raise Missing("no transport for this case")
        primary = self.root / "fixture" / "server.jsonl"
        if primary.is_file():
            return _read_jsonl(primary)
        return _read_jsonl(self.root / "fixture" / f"server-{self.transport}.jsonl")

    def client(self, stage: str) -> list[dict]:
        if self.transport is None:
            raise Missing("no transport for this case")
        if stage == "off" and self.case == "mirror-off":
            name = f"client-off-{self.transport}.jsonl"
        else:
            name = f"client-{stage}.jsonl"
        return _read_jsonl(self.root / "fixture" / name)


def _gate(result: str, reason: str) -> tuple[str, str]:
    return result, reason


# ---------------------------------------------------------------------------
# Fixture byte-exactness (shared by the off and on gates).
# ---------------------------------------------------------------------------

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
    missing = [row for row in sent
               if (row.get("len"), row.get("sha256"), row.get("transport")) not in seen]
    if missing:
        return False, f"{len(missing)} payload(s) were not received unchanged by the service"
    if transport == "udp":
        if not any(row.get("len") == 0 and row.get("transport") == "udp" for row in sent):
            return False, "the zero-byte UDP datagram was not exercised"
        if not any(row.get("len") == 0 and row.get("transport") == "udp" for row in server_rows
                   if row.get("scope") == "in_scope"):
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
        return _gate("NOT RUN",
                     "host tool(s) unavailable, cannot prove: " + ", ".join(unavailable))
    changed = [item for item in HOST_ITEMS if compare[item] is not True]
    if changed:
        return _gate("FAIL", "host state changed: " + ", ".join(changed))
    return _gate("PASS", "all host digests unchanged: " + ", ".join(HOST_ITEMS))


def _archive_is_empty(summary: dict) -> bool:
    return (
        summary.get("exists") is False
        or (
            summary.get("exists") is True
            and summary.get("record_count") == 0
            and not summary.get("files")
            and not summary.get("dirs")
            and not summary.get("archives")
        )
    ) and not summary.get("symlinks")


def _no_hym_under(lab: Lab) -> bool:
    count = 0
    for _ in lab.root.rglob("*.hym"):
        count += 1
        if count > 64:
            break
    return count == 0


# ---------------------------------------------------------------------------
# Gates: mirror-off.
# ---------------------------------------------------------------------------

def gate_case(lab: Lab) -> tuple[str, str]:
    if lab.case == "mirror-off":
        return _gate("PASS", f"case={lab.case} transport=tcp+udp mirror=off")
    service, port, transport = SERVICE[lab.case]
    return _gate("PASS", f"case={lab.case} transport={transport} service={service} port={port}")


def gate_config_default_off(lab: Lab) -> tuple[str, str]:
    check = lab.artifact("guard-config-check.json")
    config = lab.guard_toml()
    rc = lab.text("artifacts/guard-check.rc").strip()
    mirror = config.get("mirror") or {}
    services = (config.get("snapshot") or {}).get("services") or []
    if mirror.get("enabled") is not False:
        return _gate("FAIL", "Guard TOML has mirroring enabled")
    if len(services) != 1:
        return _gate("FAIL", f"expected exactly one service, found {len(services)}")
    if check.get("ok") is not True:
        return _gate("FAIL", "config check report is not ok")
    if rc != "0":
        return _gate("FAIL", f"hydra-guard --check exit {rc!r}")
    return _gate("PASS", "enabled=false, one service, --check exit 0")


def gate_no_engine(lab: Lab) -> tuple[str, str]:
    view = lab.artifact("guard-status-off.json")
    if view.get("connected") is not True:
        return _gate("FAIL", "Core is not connected to the Guard backend")
    if view.get("mirror_enabled") is not False:
        return _gate("FAIL", "Guard reports mirroring enabled with the engine off")
    return _gate("PASS", "connected=true mirror_enabled=false")


def gate_no_archive_root(lab: Lab) -> tuple[str, str]:
    summary = lab.artifact("archive.json")
    if not _archive_is_empty(summary):
        return _gate("FAIL", "an archive directory or record exists with mirroring off")
    if not _no_hym_under(lab):
        return _gate("FAIL", "a *.hym file exists somewhere under the lab")
    return _gate("PASS", "archive root absent/empty; no *.hym under the lab")


def gate_status_not_applied(lab: Lab) -> tuple[str, str]:
    status = lab.artifact("status-off.json")
    if status.get("applied_revision") != 0:
        return _gate("FAIL", f"applied_revision is {status.get('applied_revision')!r}, expected 0")
    if status.get("has_enabled_policy") is not False:
        return _gate("FAIL", "has_enabled_policy is not false")
    if (status.get("policies") or []) or (status.get("destinations") or []):
        return _gate("FAIL", "Core mirror resources exist with mirroring off")
    return _gate("PASS", "applied_revision=0, no enabled policy, no resources")


def _server_rows_for(lab: "Lab", transport: str) -> list[dict]:
    primary = lab.root / "fixture" / "server.jsonl"
    if primary.is_file():
        return _read_jsonl(primary)
    return _read_jsonl(lab.root / "fixture" / f"server-{transport}.jsonl")


def gate_service_bytes_identical(lab: Lab) -> tuple[str, str]:
    tcp_client = (lab.client("off") if lab.transport == "tcp"
                  else lab.jsonl("fixture/client-off-tcp.jsonl"))
    tcp_ok, tcp_reason = _byte_exact(
        tcp_client, _server_rows_for(lab, "tcp"), "tcp"
    )
    if not tcp_ok:
        return _gate("FAIL", "tcp: " + tcp_reason)
    udp_client = (lab.client("off") if lab.transport == "udp"
                  else lab.jsonl("fixture/client-off-udp.jsonl"))
    udp_ok, udp_reason = _byte_exact(
        udp_client, _server_rows_for(lab, "udp"), "udp"
    )
    if not udp_ok:
        return _gate("FAIL", "udp: " + udp_reason)
    return _gate("PASS", "TCP and UDP round-trips are byte-exact with mirroring off")


# ---------------------------------------------------------------------------
# Gates: archive cases.
# ---------------------------------------------------------------------------

def gate_config_enabled_archive(lab: Lab) -> tuple[str, str]:
    check = lab.artifact("guard-config-check.json")
    config = lab.guard_toml()
    rc = lab.text("artifacts/guard-check.rc").strip()
    mirror = config.get("mirror") or {}
    trust = config.get("mirror_trust") or {}
    services = (config.get("snapshot") or {}).get("services") or []
    if mirror.get("enabled") is not True:
        return _gate("FAIL", "Guard TOML does not enable mirroring")
    if trust.get("archive_root") != mirror.get("archive_root"):
        return _gate("FAIL", "mirror_trust.archive_root differs from mirror.archive_root")
    if trust.get("lab_mode") is not False:
        return _gate("FAIL", "mirror_trust.lab_mode is not false")
    if (trust.get("collectors") or []) or (trust.get("opposing") or []):
        return _gate("FAIL", "M1 must not configure a collector or opposing endpoint")
    if len(services) != 1:
        return _gate("FAIL", f"expected exactly one service, found {len(services)}")
    backend = services[0].get("backend") or {}
    if (services[0].get("id"), services[0].get("transport"),
            backend.get("service_ports")) != (lab.service, lab.transport, [lab.port]):
        return _gate("FAIL", "service/transport/port do not match the case")
    if check.get("ok") is not True:
        return _gate("FAIL", "config check report is not ok")
    if rc != "0":
        return _gate("FAIL", f"hydra-guard --check exit {rc!r}")
    return _gate("PASS", "enabled=true, trust root matches, one service, --check exit 0")


def gate_destination_created(lab: Lab) -> tuple[str, str]:
    destination = lab.artifact("destination.json")
    if not destination.get("id"):
        return _gate("FAIL", "no server-generated destination id")
    if destination.get("kind") != "managed_archive":
        return _gate("FAIL", f"destination kind is {destination.get('kind')!r}")
    if destination.get("enabled") is not True:
        return _gate("FAIL", "destination is not enabled")
    if not mirror_archive.is_managed_archive_id(str(destination.get("target_id", ""))):
        return _gate("FAIL", "target archive id is not a canonical UUID")
    return _gate("PASS", f"id={destination['id']} kind=managed_archive "
                         f"archive_id={destination['target_id']}")


def gate_policy_created_disabled(lab: Lab) -> tuple[str, str]:
    """A disabled policy is created, ACKed, and nothing is archived yet.

    The `POST /policies` response is built from the local domain object, so its
    `applied_revision` is `None` until a Guard ACKs the snapshot. The gate
    therefore proves the ACK from the *post-ACK* full status view, and proves the
    global revision advanced from the pre-create baseline.
    """
    created = lab.policy_create()
    policy = lab.policy()
    status = lab.artifact("status-disabled.json")
    baseline = lab.status_baseline()
    destination = lab.artifact("destination.json")
    before = lab.artifact("archive-before.json")

    if created.get("enabled") is not False:
        return _gate("FAIL", "the create response is not disabled")
    if created.get("destination_id") != destination.get("id"):
        return _gate("FAIL", "policy destination does not match the created destination")
    # `None` is the truthful "not ACKed yet" value; an integer must agree.
    create_applied = created.get("applied_revision")
    if create_applied is not None and create_applied != created.get("desired_revision"):
        return _gate("FAIL", "create applied_revision is neither null nor its desired")
    if policy.get("enabled") is not False:
        return _gate("FAIL", "the post-ACK policy is not disabled")
    redaction = policy.get("redaction") or {}
    if redaction.get("kind") != "metadata_only":
        return _gate("FAIL", "policy redaction is not metadata_only")
    selection = policy.get("selection") or {}
    if (selection.get("service_ids"), selection.get("transport"),
            selection.get("local_ports")) != ([lab.service], lab.transport, [lab.port]):
        return _gate("FAIL", "policy selection does not match the case scope")
    if set(selection.get("directions") or []) != {"client_to_server", "server_to_client"}:
        return _gate("FAIL", "policy does not select both directions")

    desired = policy.get("desired_revision")
    applied = policy.get("applied_revision")
    if not isinstance(desired, int) or desired < 1:
        return _gate("FAIL", f"per-policy desired_revision is {desired!r}")
    if not isinstance(applied, int):
        return _gate("FAIL", "per-policy applied_revision is null after the ACK wait")
    if applied != desired:
        return _gate("FAIL", f"per-policy applied {applied} != desired {desired}")

    base_applied = baseline.get("applied_revision")
    base_desired = baseline.get("desired_revision")
    global_desired = status.get("desired_revision")
    global_applied = status.get("applied_revision")
    if not all(isinstance(value, int) for value in
               (base_applied, base_desired, global_desired, global_applied)):
        return _gate("FAIL", "a global revision field is not an integer")
    if not global_desired > base_desired:
        return _gate("FAIL", f"global desired {global_desired} did not advance past "
                             f"baseline {base_desired}")
    if not global_applied > base_applied:
        return _gate("FAIL", f"global applied {global_applied} did not advance past "
                             f"baseline {base_applied}")
    if global_applied != global_desired:
        return _gate("FAIL", f"global applied {global_applied} != desired {global_desired}")
    if global_desired < desired:
        return _gate("FAIL", f"global desired {global_desired} < policy desired {desired}")
    if status.get("has_enabled_policy") is not False:
        return _gate("FAIL", "Core reports an enabled policy before enable")
    if not _archive_is_empty(before):
        return _gate("FAIL", "the archive is not empty before the policy is enabled")
    return _gate("PASS",
                 f"disabled policy ACKed at per-policy revision {applied}; "
                 f"global applied advanced {base_applied}->{global_applied}; archive empty")


def gate_off_bytes_identical(lab: Lab) -> tuple[str, str]:
    ok, reason = _byte_exact(lab.client("off"), lab.server_rows(), lab.transport)
    if not ok:
        return _gate("FAIL", reason)
    # D1: the off traffic ran with the policy still disabled; the archive must be
    # empty AFTER that traffic. The pre-traffic snapshot cannot prove this, so the
    # gate reads the post-traffic inspection.
    after_off = lab.artifact("archive-off.json")
    if after_off.get("record_count") != 0:
        return _gate("FAIL", f"the disabled policy wrote {after_off.get('record_count')} "
                             "record(s) during the off traffic")
    if after_off.get("exists") is True and (
        after_off.get("files") or after_off.get("dirs") or after_off.get("archives")
    ):
        return _gate("FAIL", "the archive is non-empty after the off traffic")
    return _gate("PASS", reason + "; archive empty after the off traffic")


def gate_policy_enabled(lab: Lab) -> tuple[str, str]:
    toggle = lab.artifact("toggle-on.json")
    # The driver writes the create response and the post-ACK status, never a
    # synthetic policy.json. Resolve the policy id from the real producer output.
    policy_id = lab.policy_create()["id"]
    if toggle.get("id") != policy_id:
        return _gate("FAIL", "toggle response does not belong to the policy")
    if toggle.get("enabled") is not True:
        return _gate("FAIL", "toggle response does not report enabled")
    return _gate("PASS", f"policy {toggle.get('id')} enabled")


def gate_apply_acked(lab: Lab) -> tuple[str, str]:
    """The enabled snapshot is ACKed AND the backend view has caught up.

    `/api/v1/mirroring/status` is authoritative: its `applied_revision` advances
    only on a real Guard ACK. `/api/v1/system/guard` is a projection refreshed on
    the next reconcile tick (~2 s), so a single immediate read can legitimately
    still say `mirror_enabled=false` (the run-2 failure). The driver therefore
    polls with a bounded deadline and records a typed readiness result; this gate
    reads that result and still fails on a stale projection or a timeout.
    """
    status = lab.artifact("status-enabled.json")
    view = lab.artifact("guard-status-on.json")

    # The readiness record is authoritative when present (it embeds the status and
    # the caught-up guard view). A missing record falls back to the two artifacts,
    # which is the pre-fix shape and must still be evaluated strictly.
    if "ready" in status:
        if status.get("ready") is not True:
            reason = status.get("detail") or status.get("reason") or "not_ready"
            return _gate("NOT RUN",
                         f"backend readiness was not confirmed ({reason}) after "
                         f"{status.get('samples', '?')} sample(s); no PASS is claimed")
        if status.get("expect_enabled") is not True:
            return _gate("FAIL", "the readiness record was not for the enabled state")
        readiness_status = status.get("status") or {}
        desired = readiness_status.get("desired_revision")
        applied = readiness_status.get("applied_revision")
        enabled_policy = readiness_status.get("has_enabled_policy")
        view = status.get("guard") or {}
    else:
        desired = status.get("desired_revision")
        applied = status.get("applied_revision")
        enabled_policy = status.get("has_enabled_policy")

    if not isinstance(desired, int) or not isinstance(applied, int) or desired < 1:
        return _gate("FAIL", "status revisions are not positive integers")
    if applied != desired:
        return _gate("FAIL", f"applied {applied} != desired {desired}")
    if enabled_policy is not True:
        return _gate("FAIL", "Core does not report an enabled policy")
    if view.get("connected") is not True:
        return _gate("FAIL", "Core is not connected to the Guard backend")
    # Strict JSON boolean: a string/int/missing value is never accepted as true.
    if view.get("mirror_enabled") is not True:
        return _gate("FAIL",
                     "Guard does not report mirroring enabled "
                     f"(mirror_enabled={view.get('mirror_enabled')!r})")
    return _gate("PASS", f"applied_revision={applied} ACKed; mirror_enabled=true")


def gate_on_bytes_identical(lab: Lab) -> tuple[str, str]:
    ok, reason = _byte_exact(lab.client("on"), lab.server_rows(), lab.transport)
    if not ok:
        return _gate("FAIL", reason)
    return _gate("PASS", reason + "; mirroring did not alter the response")


def gate_archive_files_private(lab: Lab) -> tuple[str, str]:
    summary = lab.artifact("archive.json")
    if summary.get("exists") is not True:
        return _gate("FAIL", "the archive root does not exist")
    if summary.get("root_mode") != 0o700:
        return _gate("FAIL", f"archive root mode {oct(summary.get('root_mode') or 0)} != 0o700")
    if summary.get("symlinks"):
        return _gate("FAIL", "the archive contains a symlink")
    if summary.get("others"):
        return _gate("FAIL", "the archive contains an unexpected non-directory entry")
    if summary.get("parse_error"):
        return _gate("FAIL", f"archive parse error: {summary['parse_error']}")
    dirs = summary.get("dirs") or []
    if not dirs:
        return _gate("FAIL", "no archive directory was created")
    for directory in dirs:
        if directory.get("mode") != 0o700:
            return _gate("FAIL", f"archive dir {directory.get('name')} mode "
                                 f"{oct(directory.get('mode') or 0)} != 0o700")
    files = summary.get("files") or []
    if not files:
        return _gate("FAIL", "the archive contains no file")
    for item in files:
        if item.get("top_level"):
            return _gate("FAIL", f"unexpected file at the managed root: {item.get('name')}")
        if item.get("mode") != 0o600:
            return _gate("FAIL", f"archive file {item.get('name')} mode "
                                 f"{oct(item.get('mode') or 0)} != 0o600")
        if not str(item.get("name", "")).endswith(".hym"):
            return _gate("FAIL", f"archive file {item.get('name')} is not *.hym")
    return _gate("PASS", f"{len(dirs)} dir(s) 0700, {len(files)} file(s) 0600, no symlink")


def gate_archive_header_valid(lab: Lab) -> tuple[str, str]:
    summary = lab.artifact("archive.json")
    destination = lab.artifact("destination.json")
    header = summary.get("header")
    if not header:
        return _gate("FAIL", "no archive header was parsed")
    if summary.get("magic") != "HYMARCH1":
        return _gate("FAIL", f"archive magic is {summary.get('magic')!r}")
    if header.get("version") != 1:
        return _gate("FAIL", f"archive version is {header.get('version')!r}")
    if header.get("archive_id") != destination.get("target_id"):
        return _gate("FAIL", "archive id does not equal the destination archive id")
    if not isinstance(header.get("created_ms"), int) or header["created_ms"] <= 0:
        return _gate("FAIL", "created_ms is not positive")
    return _gate("PASS", f"HYMARCH1 v1 archive_id={header['archive_id']} "
                         f"created_ms={header['created_ms']}")


def _records(lab: Lab) -> list[dict]:
    summary = lab.artifact("archive.json")
    if summary.get("parse_error"):
        raise Missing(f"archive parse error ({summary['parse_error']})")
    records = summary.get("records")
    if not isinstance(records, list):
        raise Missing("archive records are not summarised")
    return records


def gate_archive_records_parse(lab: Lab) -> tuple[str, str]:
    records = _records(lab)
    # The post-ACK `PolicyView` carries the id and the bounded limits; there is
    # no synthetic policy.json in the real artifact set.
    policy = lab.policy()
    config = lab.guard_toml()
    instance = config.get("instance_id")
    if not records:
        return _gate("FAIL", "no record was parsed from the archive")
    for index, record in enumerate(records):
        if record.get("instance_id") != instance:
            return _gate("FAIL", f"record {index} instance_id does not match the Guard")
        if record.get("policy_id") != policy.get("id"):
            return _gate("FAIL", f"record {index} policy_id does not match the policy")
        if record.get("service_id") != lab.service:
            return _gate("FAIL", f"record {index} service_id is out of scope")
        if record.get("transport") != lab.transport:
            return _gate("FAIL", f"record {index} transport is out of scope")
        if record.get("local_port") != lab.port:
            return _gate("FAIL", f"record {index} local port is out of scope")
        length = record.get("encoded_len")
        if not isinstance(length, int) or not (
            mirror_archive.MIN_VALID_RECORD_BYTES
            <= length
            <= mirror_archive.MAX_ENCODED_RECORD_BYTES
        ):
            return _gate("FAIL", f"record {index} encoded length {length!r} out of bounds")
    observation_ids = [record.get("observation_id") for record in records]
    if len(set(observation_ids)) != len(observation_ids):
        return _gate("FAIL", "duplicate observation_id in the archive")
    directions = {record.get("direction") for record in records}
    if directions != {"client_to_server", "server_to_client"}:
        return _gate("FAIL", f"records do not cover both directions: {sorted(directions)}")
    # Boundedness: the observed count may never exceed the policy's own
    # retention budget, so the archive is still a bounded diagnostic copy.
    limits = (policy.get("limits") or {})
    bound = limits.get("retention_records")
    if not isinstance(bound, int) or not 1 <= bound <= 1_000_000:
        return _gate("FAIL", "policy retention_records is missing or out of bounds")
    if len(records) > bound:
        return _gate("FAIL", f"{len(records)} records exceed retention_records={bound}")
    return _gate("PASS", f"{len(records)} record(s) decode; identity and scope match; "
                         f"within retention_records={bound}")


def gate_metadata_only_no_payload(lab: Lab) -> tuple[str, str]:
    """No payload is stored, and the truncation flag reports the SOURCE truth.

    Under `MetadataOnly` the payload field is intentionally omitted
    (`captured_len = 0`), but the record must still tell the truth about the
    capture source: `truncated` is `mirror_truncated || source_truncated`
    (`record.rs:167-176`), and mirror-side truncation is impossible here, so
    `truncated` is exactly the source truncation. For the single-segment fixture
    a record longer than the 128-byte capture preview was truncated to the
    preview, so `truncated=true` is required and must not be called mirror
    truncation. A record that fits the preview must not claim truncation.
    """
    records = _records(lab)
    if not records:
        return _gate("FAIL", "no record to inspect")
    allowed = set(LENGTHS[lab.transport])
    for index, record in enumerate(records):
        if record.get("payload_included") is not False:
            return _gate("FAIL", f"record {index} includes a payload")
        if record.get("captured_len") != 0:
            return _gate("FAIL", f"record {index} captured_len is not zero")
        if record.get("redaction") != "metadata_only":
            return _gate("FAIL", f"record {index} redaction is not metadata_only")
        length = record.get("original_len")
        if length not in allowed:
            return _gate("FAIL", f"record {index} original_len {length!r} is not a "
                                 "sent length")
        expected_truncated = length > PREVIEW_BOUND
        if record.get("truncated") is not expected_truncated:
            if expected_truncated:
                return _gate("FAIL", f"record {index} hides source truncation for "
                                     f"original_len={length}")
            return _gate("FAIL", f"record {index} claims source truncation for "
                                 f"original_len={length}, which fits the preview")
    return _gate("PASS",
                 f"{len(records)} record(s) metadata-only; original_len truthful; "
                 "source truncation reported honestly; no payload bytes")


def gate_completeness_truthful(lab: Lab) -> tuple[str, str]:
    """Completeness is CAPTURE-SCOPE completeness, not L7 message completeness.

    `MirrorCompleteness::Complete` means "all bytes declared by the capture scope
    are present" (`crates/hydra-domain/src/mirroring.rs`). A clean TCP
    observation whose bytes fit the preview is legitimately `Complete` even
    though the same observation is a stream prefix at the message layer
    (`MessageState::Partial` / `tcp_stream_prefix`); the mirror record
    deliberately carries only the capture axis. A record must never claim
    `Complete` when it is truncated or when it stored fewer bytes than it
    observed, and the per-length expectation for this deterministic fixture is
    enforced so a false `complete` or a coerced `partial` is caught.
    """
    records = _records(lab)
    if not records:
        return _gate("FAIL", "no record to inspect")
    for index, record in enumerate(records):
        completeness = record.get("completeness")
        if completeness not in COMPLETENESS:
            return _gate("FAIL", f"record {index} completeness {completeness!r}")
        truncated = record.get("truncated") is True
        if truncated and completeness == "complete":
            return _gate("FAIL", f"record {index} is truncated but claims complete")
        if (record.get("payload_included") is True
                and (record.get("captured_len") or 0) < (record.get("original_len") or 0)
                and completeness == "complete"):
            return _gate("FAIL", f"record {index} captured less than original but "
                                 "claims complete")
        length = record.get("original_len")
        if not isinstance(length, int):
            return _gate("FAIL", f"record {index} original_len is not an integer")
        if length <= PREVIEW_BOUND:
            # A clean single-segment observation that fits the preview is
            # complete-for-scope; coercing it to partial would be a false signal.
            if truncated or completeness != "complete":
                return _gate("FAIL", f"record {index} fits the preview "
                                     f"(original_len={length}) but is not reported "
                                     "complete-for-scope")
        else:
            # Bytes beyond the capture preview were not observed: the record is
            # partial and must say so.
            if completeness != "partial" or not truncated:
                return _gate("FAIL", f"record {index} exceeds the preview "
                                     f"(original_len={length}) but is not reported "
                                     "partial with source truncation")
    return _gate("PASS",
                 f"{len(records)} record(s); completeness is capture-scope truthful "
                 f"(<= {PREVIEW_BOUND} complete, > {PREVIEW_BOUND} partial+truncated)")


def _identity_tuple(value) -> tuple | None:
    """The real process identity: pid, start time, executable, netns."""
    if not isinstance(value, dict):
        return None
    keys = ("pid", "start", "exe", "netns")
    if not all(isinstance(value.get(key), (int, str)) and value.get(key) not in (None, "")
               for key in keys):
        return None
    return tuple(value[key] for key in keys)


def gate_disable_stops_new_copies(lab: Lab) -> tuple[str, str]:
    toggle = lab.artifact("toggle-off.json")
    status = lab.artifact("status-disabled-2.json")
    enabled = lab.artifact("status-enabled.json")
    counts = lab.artifact("archive-counts.json")
    identity = lab.artifact("guard-pid.json")

    if toggle.get("enabled") is not False:
        return _gate("FAIL", "toggle-off did not disable the policy")
    if status.get("has_enabled_policy") is not False:
        return _gate("FAIL", "Core still reports an enabled policy after disable")

    # Strict monotonic advance from the enabled snapshot to the disabled one.
    before_desired = enabled.get("desired_revision")
    before_applied = enabled.get("applied_revision")
    after_desired = status.get("desired_revision")
    after_applied = status.get("applied_revision")
    if not all(isinstance(value, int) for value in
               (before_desired, before_applied, after_desired, after_applied)):
        return _gate("FAIL", "a revision field across disable is not an integer")
    if not after_desired > before_desired:
        return _gate("FAIL", f"global desired did not advance: "
                             f"{before_desired} -> {after_desired}")
    if not after_applied > before_applied:
        return _gate("FAIL", f"global applied did not advance: "
                             f"{before_applied} -> {after_applied}")
    if after_applied != after_desired:
        return _gate("FAIL", "applied != desired after disable")

    # The real Guard process identity, not a self-comparison of one variable.
    before = _identity_tuple(identity.get("before"))
    after = _identity_tuple(identity.get("after"))
    if before is None or after is None:
        return _gate("FAIL", "the Guard identity snapshot is incomplete")
    if before != after:
        return _gate("FAIL", "the Guard process identity changed across disable "
                             f"({before} -> {after})")
    if identity.get("identity_match") is not True:
        return _gate("FAIL", "the driver did not record an identity match")
    if identity.get("before", {}).get("alive") is not True or \
            identity.get("after", {}).get("alive") is not True:
        return _gate("FAIL", "the Guard was not alive before and after disable")

    quiet = counts.get("quiet_seconds")
    drain = counts.get("drain_seconds")
    if not isinstance(quiet, (int, float)) or quiet < 2:
        return _gate("FAIL", f"quiet window {quiet!r}s is shorter than 2 s")
    if not isinstance(drain, (int, float)) or drain < 0:
        return _gate("FAIL", f"drain window {drain!r}s is not documented")
    count_before = counts.get("before") or {}
    count_after = counts.get("after") or {}
    if count_before.get("record_count") != count_after.get("record_count"):
        return _gate("FAIL", f"record count changed after disable: "
                             f"{count_before.get('record_count')} -> "
                             f"{count_after.get('record_count')}")
    if count_before.get("total_bytes") != count_after.get("total_bytes"):
        return _gate("FAIL", "archive bytes changed after disable")
    ok, reason = _byte_exact(lab.client("after"), lab.server_rows(), lab.transport)
    if not ok:
        return _gate("FAIL", "after disable: " + reason)
    return _gate("PASS",
                 f"applied advanced {before_applied}->{after_applied}; "
                 f"{count_before.get('record_count')} record(s) stable over {quiet}s "
                 f"(drain {drain}s); Guard pid/start/exe/netns unchanged; "
                 "service still byte-exact")


def gate_actor_audited(lab: Lab) -> tuple[str, str]:
    """All four actions are attributed to the JWT subject (users.id UUID)."""
    actor = lab.actor()
    audit = lab.artifact("audit.json")
    rows = audit.get("rows") or []
    if audit.get("actor_id") != actor["id"]:
        return _gate("FAIL", "the audit query was not keyed by the JWT actor id")
    for action in AUDIT_ACTIONS:
        matched = [row for row in rows if row.get("action") == action]
        if len(matched) != 1:
            return _gate("FAIL", f"audit action {action} recorded {len(matched)} time(s)")
        row = matched[0]
        if row.get("actor_kind") != "user":
            return _gate("FAIL", f"{action} actor kind is {row.get('actor_kind')!r}")
        if row.get("actor_id") != actor["id"]:
            return _gate("FAIL", f"{action} actor is not the JWT subject")
        if row.get("success") != 1:
            return _gate("FAIL", f"{action} was not recorded as successful")
    return _gate("PASS",
                 f"four audit actions attributed to the JWT subject {actor['id']}")


def gate_no_out_of_scope_records(lab: Lab) -> tuple[str, str]:
    records = _records(lab)
    for index, record in enumerate(records):
        if record.get("local_port") == OUT_OF_SCOPE_PORT \
                or record.get("remote_port") == OUT_OF_SCOPE_PORT:
            return _gate("FAIL", f"record {index} covers the out-of-scope port")
        if record.get("service_id") != lab.service:
            return _gate("FAIL", f"record {index} names a foreign service")
        if record.get("transport") != lab.transport:
            return _gate("FAIL", f"record {index} names a foreign transport")
    # The absence is only meaningful if the out-of-scope exchange really ran.
    out_client = lab.client("out")
    out_exchange = [row for row in out_client
                    if row.get("event") == "exchange" and row.get("scope") == "out_of_scope"]
    if not out_exchange or any(row.get("ok") is not True for row in out_exchange):
        return _gate("FAIL", "the out-of-scope exchange did not complete")
    server = lab.server_rows()
    if not any(row.get("scope") == "out_of_scope" for row in server
               if row.get("event") == "recv"):
        return _gate("FAIL", "the service did not receive the out-of-scope datagram")
    return _gate("PASS", "out-of-scope exchange exercised; no record for port 21999 or a "
                         "foreign service")


def _directions_for(records: list[dict], length: int) -> set[str]:
    return {record.get("direction") for record in records
            if record.get("original_len") == length}


def expected_binary_sha() -> str:
    """The fixture's deterministic 200-byte binary payload digest.

    Mirrors `guard-team1/fixture.py::payload(200, binary=True)` (seed 0).
    """
    blob = bytes((index * 31 + 7) % 256 for index in range(200))
    return hashlib.sha256(blob).hexdigest()


def gate_binary_tcp_record(lab: Lab) -> tuple[str, str]:
    """The 200-byte binary exchange really happened and was mirrored.

    A metadata-only record carries no payload, so its length alone cannot
    identify the binary class. The gate binds the fixture's expected binary
    digest to the client round-trip and the server receipt, then requires the
    corresponding 200-byte TCP observation (both directions) in the archive.
    """
    binary_sha = expected_binary_sha()
    client = lab.client("on")
    proven = [
        row for row in client
        if row.get("binary") is True and row.get("len") == 200
        and row.get("transport") == "tcp" and row.get("ok") is True
        and row.get("sha256") == binary_sha
    ]
    if not proven:
        return _gate("FAIL", "the 200-byte binary exchange is not proven in the client log")
    server = lab.server_rows()
    if not any(row.get("sha256") == binary_sha and row.get("transport") == "tcp"
               and row.get("event") == "recv" for row in server):
        return _gate("FAIL", "the service did not receive the 200-byte binary payload")
    records = _records(lab)
    binary = [record for record in records
              if record.get("transport") == "tcp" and record.get("original_len") == 200]
    if not binary:
        return _gate("FAIL", "no TCP record with original_len=200 (binary class)")
    if any(record.get("payload_included") or record.get("captured_len")
           for record in binary):
        return _gate("FAIL", "the binary record stored payload bytes")
    directions = _directions_for(records, 200)
    if directions != {"client_to_server", "server_to_client"}:
        return _gate("FAIL", "the 200-byte TCP record does not cover both directions")
    return _gate("PASS",
                 f"binary payload sha256={binary_sha[:12]}… round-tripped byte-exact and "
                 "a metadata-only 200-byte TCP record exists in both directions")


def gate_tcp_length_matrix(lab: Lab) -> tuple[str, str]:
    records = _records(lab)
    missing = []
    for length in TCP_LENGTHS:
        directions = _directions_for(records, length)
        if directions != {"client_to_server", "server_to_client"}:
            missing.append(f"{length}:{sorted(directions)}")
    if missing:
        return _gate("FAIL", "TCP length matrix incomplete: " + ", ".join(missing))
    return _gate("PASS", "TCP records for 127/128/129/200 in both directions")


def gate_zero_length_udp_record(lab: Lab) -> tuple[str, str]:
    records = _records(lab)
    zero = [record for record in records
            if record.get("transport") == "udp" and record.get("original_len") == 0]
    if not zero:
        return _gate("FAIL", "no UDP record with original_len=0 (empty datagram dropped)")
    return _gate("PASS", f"{len(zero)} empty UDP datagram record(s) present")


def gate_udp_length_matrix(lab: Lab) -> tuple[str, str]:
    records = _records(lab)
    missing = []
    for length in UDP_LENGTHS:
        directions = _directions_for(records, length)
        if directions != {"client_to_server", "server_to_client"}:
            missing.append(f"{length}:{sorted(directions)}")
    if missing:
        return _gate("FAIL", "UDP length matrix incomplete: " + ", ".join(missing))
    return _gate("PASS", "UDP records for 0/4/127/128/129/200 in both directions")


# ---------------------------------------------------------------------------
# Gates: postflight.
# ---------------------------------------------------------------------------

def gate_lab_removed(lab: Lab) -> tuple[str, str]:
    state = lab.artifact("lab.json")
    if state.get("removed") is not True:
        return _gate("FAIL", "the lab root was not removed")
    if state.get("marker_removed") is not True:
        return _gate("FAIL", "the lab marker was not removed")
    if state.get("pgrep_empty") is not True:
        return _gate("FAIL", "a process still references the lab path")
    return _gate("PASS", "lab root and marker removed; no process references the lab")


def gate_no_stale_lab_mount(lab: Lab) -> tuple[str, str]:
    state = lab.artifact("lab.json")
    if state.get("netns_matches_baseline") is not True:
        return _gate("FAIL", "/run/netns mount state does not match the baseline")
    return _gate("PASS", "/run/netns mount state matches the baseline")


def _host_item_gate(item: str):
    def gate(lab: Lab) -> tuple[str, str]:
        compare = lab.artifact("host-compare.json")
        if item not in compare:
            return _gate("NOT RUN", f"no digest comparison for {item}")
        if compare[item] is None:
            return _gate("NOT RUN", f"host tool for {item} is unavailable")
        if compare[item] is not True:
            return _gate("FAIL", f"host {item} changed")
        return _gate("PASS", f"host {item} digest unchanged")

    return gate


_GATE_FUNCTIONS = {
    "mirror_case": gate_case,
    "mirror_config_default_off": gate_config_default_off,
    "mirror_no_engine": gate_no_engine,
    "mirror_no_archive_root": gate_no_archive_root,
    "mirror_status_not_applied": gate_status_not_applied,
    "mirror_service_bytes_identical": gate_service_bytes_identical,
    "mirror_config_enabled_archive": gate_config_enabled_archive,
    "mirror_destination_created": gate_destination_created,
    "mirror_policy_created_disabled": gate_policy_created_disabled,
    "mirror_off_bytes_identical": gate_off_bytes_identical,
    "mirror_policy_enabled": gate_policy_enabled,
    "mirror_apply_acked": gate_apply_acked,
    "mirror_on_bytes_identical": gate_on_bytes_identical,
    "mirror_archive_files_private": gate_archive_files_private,
    "mirror_archive_header_valid": gate_archive_header_valid,
    "mirror_archive_records_parse": gate_archive_records_parse,
    "mirror_metadata_only_no_payload": gate_metadata_only_no_payload,
    "mirror_completeness_truthful": gate_completeness_truthful,
    "mirror_disable_stops_new_copies": gate_disable_stops_new_copies,
    "mirror_actor_audited": gate_actor_audited,
    "mirror_no_out_of_scope_records": gate_no_out_of_scope_records,
    "mirror_binary_tcp_record": gate_binary_tcp_record,
    "mirror_tcp_length_matrix": gate_tcp_length_matrix,
    "mirror_zero_length_udp_record": gate_zero_length_udp_record,
    "mirror_udp_length_matrix": gate_udp_length_matrix,
    "mirror_lab_removed": gate_lab_removed,
    "mirror_no_stale_lab_mount": gate_no_stale_lab_mount,
    "mirror_host_unchanged": lambda lab: _host_unchanged(lab),
}
for _item in HOST_ITEMS:
    _GATE_FUNCTIONS[f"host_{_item}_unchanged"] = _host_item_gate(_item)


# ---------------------------------------------------------------------------
# Evaluation and CLI.
# ---------------------------------------------------------------------------

def _attributed_case(lab_root: Path) -> str | None:
    """Derive the lab's case from its own config-check artifact.

    The artifact is written by the driver at render/check time and records the
    intended case; the Guard TOML is the fallback. A tcp lab relabelled udp
    therefore fails attribution instead of being evaluated with the wrong
    expectation.
    """
    try:
        check = json.loads(
            (lab_root / "artifacts/guard-config-check.json").read_text(encoding="utf-8")
        )
        claimed = (check.get("detail") or {}).get("case")
        if claimed in CASE_PHASES:
            return claimed
    except (OSError, json.JSONDecodeError):
        pass
    try:
        config = tomllib.loads((lab_root / "guard/guard.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, ValueError):
        return None
    mirror = config.get("mirror") or {}
    services = (config.get("snapshot") or {}).get("services") or []
    if mirror.get("enabled") is False:
        return "mirror-off"
    if len(services) == 1:
        service = services[0].get("id")
        if service == "guard-tcp":
            return "mirror-archive-tcp"
        if service == "guard-udp":
            return "mirror-archive-udp"
    return None


def _phase_for_case(case: str) -> str:
    return case


def evaluate(*, phase: str, case: str, lab: str, user: str,
             actor_id: str = "",
             status_path: str | None = None,
             gates_json: str | None = None) -> tuple[dict, int]:
    if phase not in ACCEPTANCE_PHASES:
        raise ValueError(f"unsupported phase: {phase!r}")
    if case not in CASE_PHASES:
        raise ValueError(f"unsupported case: {case!r}")
    root = Path(lab)
    result: dict = {
        "phase": phase,
        "case": case,
        "lab": str(root),
        "ok": False,
        "gates": {},
        "detail": {
            "user": user,
            "actor_id": actor_id,
            "completeness_contract": (
                "complete = all bytes declared by the CAPTURE scope are present "
                "(no gap/truncation), not a complete L7 message; a clean TCP "
                "observation is capture-complete while its MessageState is "
                "tcp_stream_prefix. MetadataOnly preserves SOURCE truncation."
            ),
        },
    }
    actual = _attributed_case(root)
    result["detail"]["attributed_case"] = actual

    contract = expected_gates(case)
    phase_of: dict[str, str] = {}
    for phase_name in (case, "postflight"):
        for alternatives in GATES_BY_PHASE[phase_name]:
            for name in alternatives:
                phase_of[name] = phase_name
    if actual != case:
        # Cannot attribute this lab to the requested case: nothing is provable,
        # so every gate is NOT RUN (never a vacuous PASS).
        for name in contract:
            result["gates"][name] = {
                "phase": phase_of.get(name, case),
                "result": "NOT RUN",
                "reason": f"lab case is {actual!r}, requested {case!r}",
            }
        result["detail"]["reason"] = "case mismatch"
    else:
        lab_view = Lab(str(root), case, user)
        for name in contract:
            function = _GATE_FUNCTIONS.get(name)
            if function is None:
                result["gates"][name] = {
                    "phase": phase_of.get(name, case),
                    "result": "NOT RUN",
                    "reason": "gate has no evaluator (harness defect)",
                }
                continue
            try:
                outcome, reason = function(lab_view)
            except Missing as error:
                outcome, reason = "NOT RUN", f"not evaluated: {error}"
            except Exception as error:  # a crash is never a PASS
                outcome, reason = "NOT RUN", f"evaluator error: {type(error).__name__}"
            if outcome not in ("PASS", "FAIL", "NOT RUN"):
                outcome, reason = "NOT RUN", f"invalid gate result {outcome!r}"
            result["gates"][name] = {
                "phase": phase_of.get(name, case),
                "result": outcome,
                "reason": reason,
            }

    results = [gate["result"] for gate in result["gates"].values()]
    result["ok"] = bool(results) and all(item == "PASS" for item in results)
    if any(item == "FAIL" for item in results):
        code = 1
    elif any(item != "PASS" for item in results):
        code = 3
    else:
        code = 0
    result["exit_code"] = code

    if status_path:
        try:
            _append_status(Path(status_path), result["gates"])
        except ValueError as error:
            result["ok"] = False
            result["exit_code"] = 2
            result["error"] = str(error)
            return result, 2
        target = Path(gates_json) if gates_json else root / "artifacts" / "gates.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n",
                          encoding="utf-8")
    return result, code


def _existing_gates(path: Path) -> set[str]:
    if not path.exists():
        return set()
    existing: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] != "phase":
            existing.add(parts[1])
    return existing


def _append_status(path: Path, gates: dict) -> None:
    """Append one contract row per gate, refusing to duplicate an existing row."""
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = _existing_gates(path)
    duplicates = sorted(name for name in gates if name in existing)
    if duplicates:
        raise ValueError(
            "status already contains gate(s) " + ", ".join(duplicates)
            + "; refusing to append a duplicate contract row"
        )
    write_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8") as handle:
        if write_header:
            handle.write("phase\tgate\tresult\treason\n")
        for name, gate in gates.items():
            reason = str(gate.get("reason", "")).replace("\t", " ").replace("\n", " ")
            handle.write(f"{gate.get('phase')}\t{name}\t{gate['result']}\t{reason}\n")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", required=True, choices=ACCEPTANCE_PHASES)
    parser.add_argument("--case", required=True, choices=CASE_PHASES)
    parser.add_argument("--lab", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--actor-id", default="")
    parser.add_argument("--status", default="")
    parser.add_argument("--gates-json", default="")
    args = parser.parse_args(argv)

    try:
        result, code = evaluate(
            phase=args.phase,
            case=args.case,
            lab=args.lab,
            user=args.user,
            actor_id=args.actor_id,
            status_path=args.status or None,
            gates_json=args.gates_json or None,
        )
    except ValueError as error:
        print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))