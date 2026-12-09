#!/usr/bin/env python3
"""Exact, bounded contract for the M3 Guard mirror saturation harness.

This module is deliberately data-only: it holds the approved probe identity, the
frozen artifact pins, the four case definitions, the load/sampling bounds and the
only two path shapes the harness may ever use. It performs no I/O and starts no
process, socket, listener, namespace or Hydra binary.

Sources (actual, read from the repository, not reconstructed):
  * ``tests/operator/guard-mirror-status-probe/{README.md,schema,examples,src}``
    - the approved read-only probe contract, SHA-256
      ``b70905c33e672f63885b03d5c4bfaafbd5abefe8804d78549537be26b371ef51``.
  * ``apps/hydra-guard/src/capture/mirroring/{config,engine,record,stats}.rs``
    - queue weight, bounds and counter reset semantics.
  * ``contracts/hydra/guard/v1/guard.proto`` - the wire fields the probe reads.
  * ``crates/hydra-domain/src/mirroring.rs`` - policy limits and error codes.
  * ``apps/hydra-core/src/modules/mirroring/dto.rs`` - ``deny_unknown_fields``.
"""

from __future__ import annotations

import os
import re

# --- approved probe (component approval only; never a measurement claim) -----

PROBE_APPROVAL_SCHEMA = "guard-mirror-status-probe/1"
PROBE_SHA256 = "639a1c1c4b8c1bed34865d2a8dcc65f3d64f686e84f171ad328b609a24c5cdd5"
PROBE_SIZE_BYTES = 1_846_464
PROBE_MODE = 0o755
PROBE_GLIBC_MAX = "GLIBC_2.34"
PROBE_MAX_GLIBC_ALLOWED = (2, 34)
# Copy-only source of the approved candidate (the handoff location). The runtime
# NEVER launches from here: it stages a private copy at the lab-owned destination
# below and verifies the staged bytes. See README §9 step 8.
# Durable pinned store (parent migration 2026-12-08). The /tmp review copies
# keep disappearing between rounds; this is the sanctioned staging source.
PROBE_PINNED_STORE = "/var/tmp/hydra-pinned-20261209"
PROBE_SOURCE_PATH = f"{PROBE_PINNED_STORE}/bin/guard-mirror-status-probe"
# The only path the runtime executes. Relative to the lab root; staged 0755.
PROBE_STAGED_RELPATH = "bin/guard-mirror-status-probe"
PROBE_APPROVAL_REFERENCE = (
    "APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST "
    "(scoped re-review round 1, 2026-12-06); component approval only, "
    "NOT a counter, saturation or release PASS. Rebuilt 2026-12-09 for "
    "DECISIONS 049 item 2 loss-code recognition (admission_busy, "
    "kernel_ambient_non_ip); prior bytes b70905c3...ef51 superseded."
)

# Frozen product artifacts (copy-only; the harness never rebuilds or re-pins).
FROZEN_ARTIFACTS = {
    "guard": {
        "relname": "hydra-guard",
        "mode": 0o755,
        "default_source":
            "/home/Technik12345/.guard-build/artifact/ambient-counter-20261209/bin/hydra-guard",
        "sha256": "3302d311b7de4e9f165d031e5beb31cabe2a44f54ebbdf8e6b81d39bb2688ccf",
    },
    "core": {
        "relname": "hydra-core",
        "mode": 0o755,
        "default_source":
            "/home/Technik12345/.guard-build/artifact/capture-fixes-20261205/bin/hydra-core",
        "sha256": "89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd",
    },
    "kernel_object": {
        "relname": "guard-ebpf.o",
        "mode": 0o644,
        "default_source": "target/generated/hydra-ebpf/guard-ebpf.o",
        "sha256": "e0e1ccc390de58a8b8afa05aea804c07daa6bf14945e6a22d30b4434320f7e62",
    },
    "config": {
        "relname": "guard.example.toml",
        "mode": 0o644,
        "default_source":
            "/home/Technik12345/.guard-build/artifact/capture-fixes-20261205/config/guard.example.toml",
        "sha256": "705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33",
    },
}

# The operator supplies the pinned artifacts on the target host via this
# directory (each file named by ``relname``). When unset, the build-host
# ``default_source`` is used (local-only). Paths are never substituted.
ARTIFACT_SOURCE_ENV = "HYDRA_M3_ARTIFACT_SOURCE"


def artifact_source_dir() -> str | None:
    value = os.environ.get(ARTIFACT_SOURCE_ENV)
    return value or None


def resolve_artifact_source(name: str, *, source_dir: str | None = None) -> str:
    """Resolve one frozen artifact's local source path (no substitution)."""
    spec = FROZEN_ARTIFACTS[name]
    directory = source_dir if source_dir is not None else artifact_source_dir()
    if directory:
        return f"{directory.rstrip('/')}/{spec['relname']}"
    source = spec["default_source"]
    if not os.path.isabs(source):
        # A repo-relative default (the kernel object) anchors at the repo root.
        import m3_frozen
        source = str(m3_frozen.repo_root() / source)
    return source


def artifact_pins(*, source_dir: str | None = None) -> dict:
    """The per-artifact pin map for the host preflight (resolved source paths)."""
    return {
        name: {"path": resolve_artifact_source(name, source_dir=source_dir),
               "sha256": spec["sha256"],
               "size": None, "mode": spec["mode"]}
        for name, spec in FROZEN_ARTIFACTS.items()
    }


def sha256_hex(raw: bytes) -> str:
    import hashlib
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: str) -> str:
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()

# --- immutable reused helpers (transitive closure, frozen read-only) --------
# Only these five files are imported. They are never edited, copied into this
# directory, or re-exported. The closure is the actual import closure:
#   mirror_api -> mirror_config
#   collector_frames -> mirror_archive
#   collector_stats -> (stdlib only)
# The historical M2 "17-file" closure is not copied here; this is the exact
# minimal closure for the helpers actually imported (see README section 3).
REUSE_FILES = {
    "guard-mirror/mirror_config.py":
        "2f28b458af5367cc8b5f73002e8b8c6f640f98d63551101aacc0161cfded18f2",
    "guard-mirror/mirror_api.py":
        "70cb74a2ad2b5904ded64c8b3a31966ddc0e5634a22c2c3349a0dd3e522f72ce",
    "guard-mirror/mirror_archive.py":
        "bd8e4dc25615cf8b2bb0f559374159822e453a57d1e2c7d6fccc051fc525a564",
    "guard-mirror-collector/collector_frames.py":
        "4db230551e1ba86d205dc01647c982205f5ef9653f86ace41a2a2f03668608e3",
    "guard-mirror-collector/collector_stats.py":
        "c032446d629ca21763e1a7b1d164a9b055c611bdbfa46f0fb4c8c96abaffe491",
    # Pure host-capture verifier (stdlib only); imported, pinned before import.
    # Re-pin deltas (documented; the reused interface stayed intact each time):
    #   round 3->4: a51b7e3b -> 6206fe2d
    #   round 4->5: 6206fe2d -> ba649269 -> 4009d6ff -> 7ccae39b (concurrent
    #   edits by another agent during this round). Interface verified intact
    #   (host_capture_report present, 14 entries, digests.txt, 8 may-be-empty)
    #   before each pin; the file was stable for 30 s before the final pin:
    #   ``host_capture_report`` present, 14 ``HOST_CAPTURE_ENTRIES``,
    #   ``HOST_CAPTURE_MANIFEST == "digests.txt"``, 8 may-be-empty entries.
    "guard-identity/uid_probe.py":
        "7ccae39b8c2f8b9906870f775026c9780b6265003747aaebb7e2e611f67259c1",
}

# ``uid_probe.py`` is reused for host_capture_report, but another workstream
# (UID round 8) is actively editing it, so its pin is declared VOLATILE: drift is
# reported as a portability defect (a NOT RUN gate) rather than silently trusted
# or re-pinned every round. The other helpers stay hard-pinned.
VOLATILE_REUSE = {"guard-identity/uid_probe.py"}

# Executed (not imported) immutable helper. Pinned BEFORE the root exec and
# before any import; the bootstrap runs the Core CLI on a pty with the password
# on stdin. Only stdlib imports, so the closure is this single file.
REUSE_EXECUTABLES = {
    "guard-team1/bootstrap_user.py":
        "6c7ef600a0135aee00898e79e4de3c947c7d64e82f6eaa6d380467e54c3d3ff2",
    # Full host snapshot producer (read-only); reused for R2-C5.
    #
    # Re-pin 2026-12-09 (M3 fix-round8). Old: 36e77c43…a33e. New: a41300aa…7ea8
    # (12 018 B, 0644, mtime 2026-12-08 23:42:35 +0300). Why it changed: the
    # concurrent distinct-UID workstream added (a) nft ``packets N bytes N``
    # counter normalisation at capture time and again in ``compare``, and
    # (b) harness-self-PID filtering (``harness_self_pids`` /
    # ``filter_production_pids`` plus the ``--harness-pid``/``--harness-path``
    # options) so a busy host and the snapshot's own argv stop producing false
    # ``uid_production_unchanged`` FAILs (Team2 identity run 8). Approved in the
    # UID workstream: ``/tmp/opencode/guard-identity-harness-20261205/
    # fix-round11`` (fix-report §4, prepost.diff; pre = 36e77c43…, post =
    # a41300aa…) — the UID round-11 fix — and the on-disk UID tree carrying
    # these exact bytes was approved for bounded runs in
    # ``.review-20261208/uid-round13`` (APPROVE_FOR_BOUNDED_TEAM2_UID_RUN;
    # uid-round14/15 re-reviewed the same bytes) and exercised in Team2 identity
    # runs 9/10, whose attestations record this SHA. M3 did not edit the helper;
    # this harness only re-pins it. The M3-relevant interface was re-verified
    # against these bytes (capture/compare subcommands, 14 entries, digests.txt,
    # the 8 may-be-empty entries, the compare output keys, and M3's
    # ``--lab-root``-before-positionals argv), and the two added behaviours were
    # proven not to weaken M3's host-hygiene gate by
    # ``test_round8_reuse_pin.py`` (a real nft rule/policy/chain change and a
    # foreign or vanished production process are still detected).
    "guard-identity/evidence/host-snapshot.sh":
        "a41300aa746ec2035cd8a632e604e71d865026b5c4a57eef5d7f92b8af2f7ea8",
}

# --- owned lab network (created, not asserted) ------------------------------
# One owned namespace pair with a veth; the service address lives on `lab0`.
LAB_NET = {
    # 192.0.2.8/30 hosts are .9 and .10; .11 is the broadcast. Both endpoints
    # must be real hosts or the echo replies to a broadcast destination.
    "subnet": "192.0.2.8/30",
    "server_address": "192.0.2.10",
    "client_address": "192.0.2.9",
    "interface": "lab0",
    "client_interface": "lab1",
    "namespace_prefix": "hydra-m3-",
}
CGROUP_SCOPE_PREFIX = "hydra-m3-"
# The harness moves itself into this owned child of the operator's delegated
# scope before enabling controllers there (the kernel's no-internal-process rule
# forbids enabling a controller in a cgroup that holds processes). It contains
# only the harness process and is released when the operator's scope exits.
CGROUP_INIT_SUFFIX = "-init"

# --- exact path shapes (derived by the approved probe, never guessed) -------

TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SEQUENCE_MAX = 999
# A correct no-clobber poll at 0.1 s for 45 s needs 450 samples; four cases would
# exceed SEQUENCE_MAX. The allocator therefore hands out one global monotonic
# sequence per produced sample and STOPS when the total budget is exhausted
# (recording NOT RUN) rather than reusing a sequence.
SEQUENCE_TOTAL_BUDGET = 900
RECOVERY_SAMPLE_MAX = 90           # bounded explicit cap, never a loop-until-pass
RECOVERY_INTERVAL_SECONDS = 0.5    # documented; 90 * 0.5 s = 45 s ceiling
# Bounded pacing for the queue-full client so it is provably in flight when Core
# is stopped. 200 requests * 20 ms = ~4 s, well inside the 25 s burst budget.
QUEUE_FULL_CLIENT_INTERVAL_MS = 20
# Baseline client pacing (DECISIONS 052). The baseline case's contract is a
# "healthy zero-queue/zero-drop baseline", but the burst was unpaced while the
# baseline mirror policy queue is pinned to 64 records: run 6 measured
# mirror_dropped 0->35 (300 emitted, 64 queued, 35 dropped) purely from arrival
# rate, not from a product queue-capacity defect (product defaults are
# 8 MiB / 65 536 records). 10 ms pacing = 100 requests/s; 200 requests take ~2 s,
# well inside the 25 s budget, and the worker (measured >300 records/s) plus the
# continuously reading metadata-only collector keep the queue near zero.
BASELINE_CLIENT_INTERVAL_MS = 10
# Slow-reader collector cadence (ms between bounded read batches). Slower than the
# 20 ms arrival cadence so the 16-record queue fills and admission drops
# accumulate, while the reader keeps draining so the sink keeps succeeding
# (last_error stays absent).
SLOW_READER_DELAY_MS = 200
# Owned collector deadline (DECISIONS 053). The collector is normally released
# through its owned control file; `max_seconds` is only the bounded backstop.
# Its default (60 s) is shorter than the case budget (25 s burst + 45 s
# recovery + bootstrap), so under the paced baseline (DECISIONS 052) it
# self-exited before cleanup, left a zombie and made teardown fail closed
# (run 7). Pin the collector's own cap (120 s): still bounded, still validated
# by the collector (`1..=120`), and strictly above the case budget.
COLLECTOR_MAX_SECONDS = 120.0


def worst_case_sample_budget() -> int:
    """The documented worst-case number of probe samples across all four cases.

    baseline 4 + queue-full (window 3 + core-down 1 + recovery RECOVERY_SAMPLE_MAX)
    + collector-unavailable 3 + limits 2 (before/after counter samples). The global
    allocator budget must cover this and must fit the probe's 0..=SEQUENCE_MAX
    space; a finer recovery interval would exhaust that space and is refused at
    preflight rather than silently reusing a sequence.
    """
    return 4 + (OVERFLOW_WINDOW_SAMPLES + 1 + RECOVERY_SAMPLE_MAX) + 3 + 2


def validate_token(token: str) -> str:
    if not isinstance(token, str) or not TOKEN_RE.match(token):
        raise ValueError("token must match [A-Za-z0-9._-]{1,64}")
    if token in (".", ".."):
        raise ValueError("token must not be '.' or '..'")
    return token


MAX_COLLECTOR_PATH_BYTES = 100
MAX_SOCKET_PATH_BYTES = 108


def validate_derived_path_lengths(token: str) -> None:
    """Refuse early if the derived paths exceed the product limits.

    ``{lab_root}/collector/<label>.sock`` must be <= 100 bytes
    (``MAX_COLLECTOR_PATH_BYTES``); the guard socket ``{lab_root}/run/guard.sock``
    must fit the 108-byte ``sun_path``. No silent truncation.
    """
    root = lab_root(token)
    collector = f"{root}/collector/A.sock"
    guard = f"{root}/run/guard.sock"
    if len(collector.encode()) > MAX_COLLECTOR_PATH_BYTES:
        raise ValueError(
            f"token yields a {len(collector.encode())}-byte collector path, "
            f"above the {MAX_COLLECTOR_PATH_BYTES}-byte product limit")
    if len(guard.encode()) >= MAX_SOCKET_PATH_BYTES:
        raise ValueError(
            f"token yields a {len(guard.encode())}-byte guard socket path; "
            f"sun_path is {MAX_SOCKET_PATH_BYTES} bytes including NUL, so the "
            f"path must be <= {MAX_SOCKET_PATH_BYTES - 1} bytes")


def lab_root(token: str) -> str:
    return f"/root/hydra-mirror-saturation-{validate_token(token)}"


def evidence_root(token: str) -> str:
    return f"/root/hydra-mirror-saturation-evidence-{validate_token(token)}"


def socket_path(token: str) -> str:
    return f"{lab_root(token)}/run/guard.sock"


def output_path(token: str, sequence: int) -> str:
    if type(sequence) is not int or not 0 <= sequence <= SEQUENCE_MAX:
        raise ValueError(f"sequence must be 0..={SEQUENCE_MAX}")
    return (
        f"{evidence_root(token)}/artifacts/mirror-status/"
        f"sample-{sequence}.json"
    )


def probe_argv(token: str, sequence: int, *, timeout_ms: int = 1000,
               expect_instance: str | None = None,
               expect_applied_revision: int | None = None,
               expect_policy_ids: tuple[str, ...] = ()) -> list[str]:
    """The exact approved CLI. No extra flag, no stdout mode, no root override."""
    if type(timeout_ms) is not int or not 100 <= timeout_ms <= 2000:
        raise ValueError("timeout_ms must be 100..=2000")
    if len(expect_policy_ids) > 4:
        raise ValueError("at most 4 expected policy ids")
    argv = [
        "guard-mirror-status-probe",
        "--socket", socket_path(token),
        "--output", output_path(token, sequence),
        "--sequence", str(sequence),
        "--timeout-ms", str(timeout_ms),
    ]
    if expect_instance is not None:
        if not isinstance(expect_instance, str) or not expect_instance:
            raise ValueError("expect_instance must be a non-empty string")
        argv += ["--expect-instance", expect_instance]
    if expect_applied_revision is not None:
        if type(expect_applied_revision) is not int or expect_applied_revision < 1:
            raise ValueError("expect_applied_revision must be a positive integer")
        argv += ["--expect-applied-revision", str(expect_applied_revision)]
    for policy_id in expect_policy_ids:
        argv += ["--expect-policy-id", policy_id]
    return argv


# --- counter semantics (actual product source) ------------------------------

# Record retained weight: encoded_len + 512 (record.rs RECORD_RETAINED_OVERHEAD).
RECORD_RETAINED_OVERHEAD = 512
# Domain/config minimums (config.rs validate(): 64 KiB and 16 records).
MIN_QUEUE_BYTES = 64 * 1024
MIN_QUEUE_RECORDS = 16
# The record cap binds first at the minimum profile: 16 * (512 + payload) is far
# below 65536 for the small UDP echo observations used here.
TINY_QUEUE = {"queue_bytes": MIN_QUEUE_BYTES, "queue_records": MIN_QUEUE_RECORDS}
MAX_POLICIES = 32

# Queue bytes are a retained-heap gauge, never wire/dropped payload bytes.
COUNTER_UNITS = {
    "queue_bytes": "retained_queue_bytes_encoded_wire_plus_512_per_record",
    "queue_records": "records",
    "emitted_records": "records",
    "emitted_bytes": "wire_bytes",
    "dropped_records": "records",
    "filtered_records": "records",
    "spool_bytes": "bytes",
    "dropped_events": "events",
    "durable_sequence": "records",
    "acked_floor": "records",
    "loss": "events",
}

# --- fixed load/sampling bounds (chosen BEFORE any run, never raised) -------

BURST_MAX_BYTES = 12 * 1024 * 1024          # both directions, application traffic
BURST_MAX_MESSAGES = 9000                   # application messages observed
BURST_MAX_SECONDS = 25.0
RECOVERY_MAX_SECONDS = 45.0
SAMPLE_INTERVAL_MIN = 0.1
SAMPLE_INTERVAL_MAX = 0.25
MAX_SAMPLES_PER_CASE = 90  # == RECOVERY_SAMPLE_MAX; see worst_case_sample_budget()
SPOOL_QUOTA_MIN_BYTES = 64 * 1024 * 1024    # 64 MiB; expected traffic is <=12 MiB
UDP_ECHO_MESSAGES_PER_REQUEST = 2           # one request + one response, actual fixture

# Bounded stable sampling window used by the overflow conjunction. The window is
# a duration, never "sum the fields as if they were one instant".
OVERFLOW_WINDOW_SAMPLES = 3
OVERFLOW_EMITTED_FLAT_TOLERANCE = 0           # emitted must not advance
OVERFLOW_QUEUE_RECORD_BOUND = MIN_QUEUE_RECORDS

# --- host / environment gates for the future Team2 VM -----------------------

HOST_GATES = {
    "root_uid": 0,
    "glibc_min": (2, 39),
    "cgroup_v2": True,
    "memory_max_bytes": 2 * 1024 * 1024 * 1024,
    "swap_max_bytes": 0,
    "cpu_max_quota_micros": 200_000,   # 200% of one CPU
    "headroom_min_bytes": 1024 * 1024 * 1024,
    "docker_must_not_conflict": True,
    "route_table_must_be_unchanged": True,
    "netns_inode_must_be_fresh": True,
}

# --- the documented, required operator launch -------------------------------
# cgroup v2 exposes limits only in non-root cgroups, and the kernel forbids
# enabling a controller in a cgroup that holds processes. The harness therefore
# has to run inside a bounded, delegated systemd scope: it reads the real limits
# from its own cgroup and creates the lab child under it. This exact command is
# what the preflight names when the launch is wrong.
LAUNCH_COMMAND_TEMPLATE = (
    "systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% "
    "--property=Delegate=yes --unit=hydra-m3-{token} "
    "--setenv=HYDRA_M3_OPERATOR_TOKEN=<operator-token> -- "
    "python3 tests/operator/guard-mirror-saturation/m3_main.py "
    "--token {token} --run-id <run-id> --job-root <job-root> --all --execute"
)

def launch_command(token: str) -> str:
    """The one supported launch, with this run's token substituted."""
    return LAUNCH_COMMAND_TEMPLATE.format(token=validate_token(token))


# The host preflight record persisted in run.json for every --execute run. It
# carries the measured Docker observation and the operator window declaration
# next to the cgroup delegation facts, so --accept can audit them.
HOST_PREFLIGHT_SCHEMA = "guard-mirror-saturation-host-preflight-v1"

TEAM2_HOST = "10.58.57.3"
TEAM2_SCOPE_DIR = "guard-mirror-saturation"

# --- the four cases ---------------------------------------------------------

# The only service scope the harness may use. These values come from the frozen
# Guard example config's snapshot block (interface `lab0`, address
# `192.0.2.10`) and the M1 fixture ports. A future adapter must refuse any other
# interface/address/port instead of accepting an arbitrary --bind/--connect.
LAB_SERVICE_ALLOWLIST = {
    "interface": "lab0",
    "local_address": "192.0.2.10",
    "services": {
        "udp": {"service_id": "guard-udp", "port": 21090},
        "tcp": {"service_id": "guard-tcp", "port": 21080},
    },
    "collector": "unix_socket_under_owned_lab_root",
}

CASES = ("saturation-baseline", "saturation-queue-full",
         "saturation-collector-unavailable", "saturation-limits-and-rejection")

CASE_CONTRACT = {
    "saturation-baseline": {
        "index": 1,
        "service_transport": "udp",
        "service_port": 21090,
        "service_id": "guard-udp",
        "collector": "metadata_only_handshake",
        "mirror_enabled": True,
        "traffic": "controlled_small_selected_service_fixture",
        "requires_core_stop": False,
        "requires_allowlist_asymmetry": False,
        "purpose": "healthy zero-queue/zero-drop baseline before and after traffic",
    },
    "saturation-queue-full": {
        "index": 2,
        "service_transport": "udp",
        "service_port": 21090,
        "service_id": "guard-udp",
        "collector": "no_read",
        "mirror_enabled": True,
        "traffic": "fixed_burst",
        "requires_core_stop": True,
        "requires_allowlist_asymmetry": False,
        "purpose": "record-bound queue saturation proof with a no-read collector",
    },
    "saturation-collector-unavailable": {
        "index": 3,
        "service_transport": "udp",
        "service_port": 21090,
        "service_id": "guard-udp",
        "collector": "absent_or_controlled_close",
        "mirror_enabled": True,
        "traffic": "controlled_small_selected_service_fixture",
        "requires_core_stop": False,
        "requires_allowlist_asymmetry": False,
        "purpose": "collector-error sink drop, explicitly not a queue overflow",
    },
    "saturation-limits-and-rejection": {
        "index": 4,
        "service_transport": "udp",
        "service_port": 21090,
        "service_id": "guard-udp",
        "collector": "allowlist_asymmetry",
        "mirror_enabled": True,
        "traffic": "none",
        "requires_core_stop": False,
        "requires_allowlist_asymmetry": True,
        "purpose": "limit rejection and backend allowlist rejection without downgrade",
    },
}

# Actual backend error code for a policy that names a collector absent from the
# Guard's local trusted allowlist (hydra-domain MirrorErrorCode::CollectorNotApproved).
GUARD_ALLOWLIST_REJECT_CODE = "collector_not_approved"
CORE_LIMIT_REJECT_CODE = "invalid_budget"
CORE_UNKNOWN_FIELD_REJECT = 422  # axum/serde deny_unknown_fields -> 422 Unprocessable Entity

COMMON_GATES = (
    "host_root", "host_glibc", "host_cgroup_v2", "host_cgroup_delegated",
    "host_memory_bound", "host_swap_zero", "host_cpu_bound", "host_headroom",
    "host_no_docker_conflict", "host_netns_inode_readable",
    "host_probe_identity", "host_frozen_pins",
    "cleanup_verified", "evidence_sanitized_before_export",
    "host_attested_after_cleanup", "evidence_export_private_metadata_only",
)

CASE_GATE_NAMES = {
    "saturation-baseline": COMMON_GATES + (
        "case_identity", "probe_provenance", "engine_present",
        "baseline_zero_before_traffic", "collector_handshake_metadata_only",
        "traffic_within_plan", "unit_counters_bounded", "rss_latency_recorded",
    ),
    "saturation-queue-full": COMMON_GATES + (
        "case_identity", "tiny_queue_config", "mirror_worker_profile",
        "capture_spool_quota", "collector_bounded_profile",
        "burst_plan_fixed_before_test", "queue_at_record_bound",
        "drop_delta_positive", "last_error_absent", "emitted_flat_in_window",
        "recovery_within_45s", "core_stopped_during_traffic",
        "capture_health_eligible_with_core_down",
        "core_restart_ack_canonical",
    ),
    "saturation-collector-unavailable": COMMON_GATES + (
        "case_identity", "collector_unavailable_observed",
        "policy_acked_positive", "probe_provenance", "last_error_present",
        "sink_drop_delta_positive", "queue_bounded_not_overflow",
        "no_blind_fixed_sleep", "error_redacted",
    ),
    "saturation-limits-and-rejection": COMMON_GATES + (
        "case_identity", "local_limit_bounds", "core_rejects_queue_records_15",
        "core_rejects_unknown_field", "desired_revision_unchanged_on_reject",
        "allowlist_asymmetry_fixtures", "phase1_core_rejects_b",
        "b_collector_never_applied_or_contacted", "runtime_counters_unchanged",
        "desired_not_applied_recorded",
    ),
}


def allowlisted_service(transport: str) -> dict:
    try:
        return dict(LAB_SERVICE_ALLOWLIST["services"][transport])
    except KeyError:
        raise ValueError(
            f"transport {transport!r} is not in the owned service allowlist"
        ) from None


def validate_case(case: str) -> dict:
    try:
        spec = dict(CASE_CONTRACT[case])
    except KeyError:
        raise ValueError(
            f"unsupported case {case!r}; expected one of {list(CASES)}"
        ) from None
    service = allowlisted_service(spec["service_transport"])
    if (spec["service_id"] != service["service_id"]
            or spec["service_port"] != service["port"]):
        raise ValueError(f"case {case!r} is outside the owned service allowlist")
    return spec


def plan_burst(*, payload_bytes: int, requests: int) -> dict:
    """Fixed pre-test burst plan. Refuses, never clamps, above the hard caps.

    One UDP echo request produces one request message and one response message,
    so the application message count is ``requests * 2`` and the application
    byte count is ``requests * payload_bytes * 2`` (payload only; headers are
    not counted as application bytes). The plan is computed before traffic and
    is never increased after a failure.
    """
    if type(payload_bytes) is not int or not 0 <= payload_bytes <= 65507:
        raise ValueError("payload_bytes must be 0..=65507")
    if type(requests) is not int or requests < 1:
        raise ValueError("requests must be a positive integer")
    messages = requests * UDP_ECHO_MESSAGES_PER_REQUEST
    total_bytes = messages * payload_bytes
    if total_bytes > BURST_MAX_BYTES:
        raise ValueError(
            f"burst plan {total_bytes} bytes exceeds the fixed cap "
            f"{BURST_MAX_BYTES}"
        )
    if messages > BURST_MAX_MESSAGES:
        raise ValueError(
            f"burst plan {messages} messages exceeds the fixed cap "
            f"{BURST_MAX_MESSAGES}"
        )
    return {
        "payload_bytes": payload_bytes,
        "requests": requests,
        "messages": messages,
        "application_bytes": total_bytes,
        "max_bytes": BURST_MAX_BYTES,
        "max_messages": BURST_MAX_MESSAGES,
        "max_seconds": BURST_MAX_SECONDS,
        "recovery_max_seconds": RECOVERY_MAX_SECONDS,
        "planned_before_test": True,
        "may_be_raised_after_failure": False,
    }


def sampling_plan(*, interval: float, max_samples: int) -> dict:
    if not SAMPLE_INTERVAL_MIN <= interval <= SAMPLE_INTERVAL_MAX:
        raise ValueError(
            f"interval must be {SAMPLE_INTERVAL_MIN}..={SAMPLE_INTERVAL_MAX} s"
        )
    if type(max_samples) is not int or not 1 <= max_samples <= MAX_SAMPLES_PER_CASE:
        raise ValueError(f"max_samples must be 1..={MAX_SAMPLES_PER_CASE}")
    return {
        "interval_seconds": interval,
        "max_samples": max_samples,
        "bounded": True,
        "loop_until_pass": False,
    }
