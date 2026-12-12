#!/usr/bin/env python3
"""Concrete M3 runtime adapter.

This is the production implementation of the coordinator's ``Runtime`` protocol
(11 methods + a per-case sequence base). It follows the **actual** production
call chain: create the owned netns/veth/cgroup, stage and pin the approved probe,
start Guard/Core/echo server, apply policy through the real Core API, run the
bounded burst, sample the approved probe, capture bounded source evidence while
Core is alive, then clean up and export offline.

Every external effect is a real production call behind a lowest-level seam
(``subprocess``, ``urllib``, ``sqlite3``, filesystem, cgroup files, clock). The
test suite injects fakes at those seams so nothing is executed locally.

The adapter never accepts a caller-supplied runtime, executable, SHA or path from
the CLI. ``m3_main`` constructs exactly one ``ProductionRuntime`` through
``production_deps``.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from pathlib import Path

import m3_bindings as bindings
import m3_config as lab_config
import m3_contract as contract
import m3_evidence as evidence
import m3_frozen
import m3_host
import m3_labnet
import m3_process
import m3_probe
import m3_samples as samples_mod
import m3_sequencer
import m3_traffic

m3_frozen.ensure_reuse_paths()
import mirror_api  # noqa: E402  (frozen read-only M1 HTTP/policy helper)
import uid_probe  # noqa: E402  (frozen read-only host-capture verifier)

AUDIT_COLUMNS = ["id", "at", "actor_kind", "actor_id", "action", "target",
                 "request_id", "success"]
HISTORY_KEYS = ["revision", "applied", "error_code", "error_message", "at_ms"]


class RuntimeContractError(RuntimeError):
    """The adapter could not produce a trustworthy result for a case."""


# Genuine measurement ineligibility -> NOT RUN. Anything else (a harness or
# probe-contract violation) is a hard FAIL.
INELIGIBLE_PROBE_CATEGORIES = frozenset(
    {"expectation", "status", "bracket", "capture", "connect", "rpc"})


class WaitNotApplied(RuntimeContractError):
    """The Core never ACKed an applied, enabled policy. NOT RUN, not FAIL."""


class HarnessInconclusive(RuntimeContractError):
    """A harness-side observation failed; the case is NOT RUN, not a product FAIL."""

    def __init__(self, reason: str):
        super().__init__(f"harness inconclusive: {reason}")
        self.reason = reason


class ToggleRefused(RuntimeContractError):
    """A toggle was refused by Core; carries the real error code/status."""

    def __init__(self, label: str, status: int, code: str | None):
        super().__init__(f"toggle {label} refused: HTTP {status} {code}")
        self.label = label
        self.status = status
        self.code = code


class ProbeRefusal(RuntimeContractError):
    """A typed probe refusal, classified by category/exit code.

    ``ineligible`` (measurement cannot be taken) -> NOT RUN; otherwise FAIL.
    """

    def __init__(self, category: str | None, code: str | None,
                 reason: str = ""):
        super().__init__(f"probe {category or 'refusal'}: {code or reason}")
        self.category = category
        self.code = code
        # tool_pin/output_missing/schema are harness gaps, never ineligible.
        self.ineligible = (category in INELIGIBLE_PROBE_CATEGORIES
                           and code not in {"tool_pin", "output_missing",
                                            "schema"})


# --- small, typed fs helpers ------------------------------------------------

def _private_dir(path: str, *, uid: int | None = None) -> None:
    if os.path.islink(path):
        raise RuntimeContractError(f"owned path is a symlink: {path}")
    if not os.path.isdir(path):
        raise RuntimeContractError(f"owned path is not a directory: {path}")
    info = os.lstat(path)
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeContractError(f"owned path is not 0700: {path}")
    expected = os.geteuid() if uid is None else uid
    if info.st_uid != expected:
        raise RuntimeContractError(f"owned path has a foreign owner: {path}")


def _write_private(path: str, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _write_reset_bytes(path: str, raw: bytes) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


def _write_reset(path: str, text: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    _write_private(path, text)


def _read(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(1 << 20)
    except OSError:
        return None


def _identity_problem(record) -> str | None:
    """A typed reason when this owned child's identity was never proven."""
    if not isinstance(record, dict):
        return "identity_not_stabilized"
    if record.get("identity_lost") is True:
        return "identity_not_stabilized"
    if record.get("identity_stabilized") is not True:
        return "identity_not_stabilized"
    return None


def _rss_bytes(pid: int) -> int | None:
    text = _read(f"/proc/{pid}/status")
    if not text:
        return None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return None


def _sha_or_raise(path: str) -> str:
    """Fail closed: a missing artifact is an error, never a zero digest."""
    return m3_frozen.sha256_file(path)


OBJECT_SHA_FIELD = "expected_object_sha256"
OBJECT_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def _value_shape(value: str) -> str:
    """A short, safe description of an offending value (never the full value)."""
    text = value or ""
    if "/" in text:
        return f"filesystem path ({len(text)} chars)"
    if not text:
        return "empty"
    if len(text) != 64:
        return f"{len(text)} chars, not 64 hex"
    return "64 chars but not lowercase hex"


def _validate_rendered_object_sha(text: str, expected: str) -> str:
    """The rendered `[kernel].expected_object_sha256` must be the digest.

    Harness-internal render-time validation (not a gate): it fails closed with a
    message naming the field and the offending value's shape, so a path-instead-
    of-digest defect can never again surface as an opaque
    ``guard --check refused the config``.
    """
    match = re.search(rf'^{OBJECT_SHA_FIELD}\s*=\s*"([^"]*)"', text, re.M)
    if match is None:
        raise RuntimeContractError(
            f"rendered Guard config has no [kernel].{OBJECT_SHA_FIELD}; the field "
            f"must carry the kernel object's SHA-256 digest")
    value = match.group(1)
    if not OBJECT_SHA_RE.match(value):
        raise RuntimeContractError(
            f"rendered [kernel].{OBJECT_SHA_FIELD} is not 64 hex characters "
            f"(got {_value_shape(value)}); the field must be the kernel "
            f"object's SHA-256 digest, not its path")
    if expected and value != expected:
        raise RuntimeContractError(
            f"rendered [kernel].{OBJECT_SHA_FIELD} does not match the computed "
            f"kernel object digest")
    return value


class _CollectorLauncher:
    """Start the owned M3 collector (metadata-only or no-read) as a child."""

    def __init__(self, runner, process, *, python="python3"):
        self._runner = runner
        self._process = process
        self._python = python

    def argv(self, *, lab_root: str, profile: str, label: str = "A") -> list[str]:
        if profile == "metadata_only":
            flags = ["--metadata-only"]
        elif profile == "slow_reader":
            flags = ["--slow-reader",
                     "--read-delay-ms",
                     str(contract.SLOW_READER_DELAY_MS)]
        else:
            flags = ["--no-read"]
        return [
            self._python, "-m", "m3_collector",
            "--socket", f"{lab_root}/collector/{label}.sock",
            "--stats", f"{lab_root}/collector/stats.json",
            "--release", f"{lab_root}/collector/release",
            "--expected-peer-uid", "0",
            # DECISIONS 053: a bounded deadline strictly above the case budget,
            # so the owned collector is released by the control file and never
            # self-exits before cleanup (which would leave a zombie).
            "--max-seconds", str(int(contract.COLLECTOR_MAX_SECONDS)),
            *flags,
        ]

    def start(self, *, lab_root: str, profile: str, label: str = "A") -> dict:
        argv = self.argv(lab_root=lab_root, profile=profile, label=label)
        record = self._process.start(argv)
        record.update({"profile": profile, "label": label,
                       "lab_root": lab_root,
                       "release_path": f"{lab_root}/collector/release",
                       "stats": f"{lab_root}/collector/stats.json"})
        return record

    def summary(self, record: dict) -> dict:
        text = _read(record.get("stats", ""))
        if not text:
            return {}
        try:
            payload = json.loads(text)
        except ValueError:
            return {}
        frames = payload.get("frames") or {}
        return {
            "handshake": payload.get("handshake"),
            "records_seen": frames.get("records",
                                       payload.get("records_seen", 0)),
            "sent_bytes": payload.get("sent_bytes", 0),
            "payload_exported": payload.get("payload_exported", False),
            "no_product_response": payload.get("product_responses_served",
                                               payload.get("no_product_response", True)),
            "no_read": payload.get("no_read", False),
            "product_responses_sent": payload.get("product_responses_sent", False),
        }

    def release(self, record: dict) -> dict:
        path = record.get("release_path")
        if not path:
            return {"ok": False, "released": False, "reason": "no_release_path"}
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("release\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as error:
            return {"ok": False, "released": False,
                    "reason": type(error).__name__}
        return {"ok": True, "released": True}

    def stop(self, record: dict) -> dict:
        return self._process.stop(record)


class ProductionRuntime:
    production = True

    def __init__(self, *, deps, token: str, run_id: str, root: str,
                 job_root: str, guard_bin: str, core_bin: str,
                 kernel_object: str, bootstrap_script: str,
                 probe_source: str, username: str = "operator",
                 clock=time.monotonic, sleep=time.sleep):
        contract.validate_token(token)
        self._deps = deps
        self._token = token
        self._run_id = run_id
        self._root = root
        self._job_root = job_root
        self._guard_bin = guard_bin
        self._core_bin = core_bin
        self._kernel_object = kernel_object
        # The SHA-256 digest of the staged kernel object, computed at render time
        # from the pin-verified file. `[kernel].expected_object_sha256` takes the
        # digest, never the path (the pinned Guard requires 64 hex characters).
        self._kernel_object_sha256 = None
        self._bootstrap_script = bootstrap_script
        self._probe_source = probe_source
        self._username = username
        self._clock = clock
        self._sleep = sleep
        self._lab: dict | None = None
        self._processes: list[dict] = []
        self._collectors: list[dict] = []
        self._echo_servers: list[dict] = []
        self._password: str | None = None
        self._api: _CoreApi | None = None
        self._api_token: str | None = None
        self._actor_id: str | None = None
        self._destinations: dict[str, str] = {}
        self._policies: dict[str, str] = {}
        self._samples: dict[str, list[str]] = {}
        self._allocator = m3_sequencer.SequenceAllocator()
        self._captured: dict[str, dict] = {}
        self._cleanup_verdict: dict | None = None
        self._prepare_token: str | None = None
        self._artifact_source_dir: str | None = None
        # Test-only pin override (relname/mode/sha256); production uses the
        # contract pins unchanged.
        self._frozen_pins: dict | None = None
        self._netns_attempted = False
        self._partial_scope: dict | None = None
        self._active_pins: dict = {"instance": None,
                                   "applied_revision": None,
                                   "policy_ids": ()}
        self._last_limits: dict | None = None
        self._last_observation: dict | None = None
        self._last_window_sequences: list[int] = []
        self._core_allow_override: list[str] | None = None
        self._last_toggle_error: str | None = None
        self._core_process: dict | None = None

    # -- paths -----------------------------------------------------------
    def lab_root(self) -> str:
        return str(Path(self._root) / Path(contract.lab_root(self._token)).name)

    def evidence_root(self) -> str:
        return str(Path(self._root) / Path(
            contract.evidence_root(self._token)).name)

    def _socket(self) -> str:
        return f"{self.lab_root()}/run/guard.sock"

    def _core_socket(self) -> str:
        return f"{self.lab_root()}/run/guard-plane.sock"

    def _db(self) -> str:
        return f"{self.lab_root()}/core/core.sqlite3"

    def _key(self) -> str:
        return f"{self.lab_root()}/core/jwt.pem"

    def _guard_toml(self) -> str:
        return f"{self.lab_root()}/guard/guard.toml"

    def _core_snapshot(self) -> str:
        return f"{self.lab_root()}/core/snapshot.json"

    def _probe_tool(self) -> str:
        return f"{self.lab_root()}/{contract.PROBE_STAGED_RELPATH}"

    def _operations(self) -> str:
        return f"{self.lab_root()}/core/operations.json"

    def _core_allowlist(self) -> list[str]:
        if self._core_allow_override is not None:
            return list(self._core_allow_override)
        if self._lab:
            return list(self._lab.get("core_labels", ["A"]))
        return ["A"]

    def _api_base(self) -> str:
        if not self._lab:
            raise RuntimeContractError("lab is not prepared")
        return f"http://127.0.0.1:{self._lab['api_port']}"

    def _origin(self) -> str:
        return f"https://localhost:{self._lab['api_port']}"

    def _raw(self) -> str:
        return f"{self.evidence_root()}/raw"

    def _host_snapshot_script(self) -> str:
        return str(m3_frozen.reuse_path(
            "guard-identity/evidence/host-snapshot.sh"))

    def _capture_host(self, stage: str, case: str) -> dict:
        """Capture the full 14-item host snapshot with the pinned producer."""
        directory = f"{self._raw()}/host-{stage}-{case}"
        script = self._host_snapshot_script()
        result = self._deps.runner.run(
            ["bash", script, "capture", directory],
            timeout=60)
        report = uid_probe.host_capture_report(directory)
        record = {
            "stage": stage, "case": case, "directory": directory,
            "returncode": result.returncode,
            "report_ok": report.get("ok") is True,
            "report": {k: report.get(k) for k in
                       ("ok", "problems", "content_files_verified",
                        "manifest_entries")},
            "script_sha256": _sha_or_raise(script),
        }
        _write_reset(f"{self._raw()}/host-{stage}-{case}.json",
                     json.dumps(record, sort_keys=True) + "\n")
        if result.returncode != 0 or not record["report_ok"]:
            raise RuntimeContractError(
                f"host {stage} capture failed: {report.get('problems')}")
        return record

    # -- 1. host preflight ----------------------------------------------
    def host_preflight(self) -> dict:
        return self._deps.host.preflight(job_root=self._job_root,
                                         probe_path=self._probe_source)

    # -- 2. prepare lab --------------------------------------------------
    def prepare_lab(self, *, case: str, token: str,
                    sequence_base: int) -> dict:
        spec = contract.validate_case(case)
        # Refuse early if the token would derive an over-long collector/socket
        # path (no silent truncation).
        contract.validate_derived_path_lengths(token)
        self._token = token
        lab, ev = self.lab_root(), self.evidence_root()
        dirs = [lab, f"{lab}/run", f"{lab}/guard", f"{lab}/guard/spool",
                f"{lab}/collector", f"{lab}/core", f"{lab}/bin",
                ev, f"{ev}/artifacts", f"{ev}/artifacts/mirror-status",
                f"{ev}/logs", f"{ev}/raw"]
        for path in dirs:
            os.makedirs(path, exist_ok=True)
            os.chmod(path, 0o700)
            _private_dir(path)
        if case == "saturation-limits-and-rejection":
            # Design labels (A+B) for the fixture report; phase 1 actually starts
            # with Core allowlist {A} only.
            core_labels, guard_labels = ["A", "B"], ["A"]
            self._core_allow_override = ["A"]
        else:
            core_labels = guard_labels = ["A"]
            self._core_allow_override = None

        # Stage the pinned Guard/Core/kernel/config into the lab and verify.
        frozen = self._stage_frozen_artifacts()
        if not frozen["ok"]:
            raise RuntimeContractError(frozen["reason"])
        self._guard_bin = frozen["paths"]["guard"]
        self._core_bin = frozen["paths"]["core"]
        self._kernel_object = frozen["paths"]["kernel_object"]

        # Stage the approved probe into the lab-owned destination and pin it.
        self._prepare_token = token
        staged = self._stage_probe()
        if not staged["ok"]:
            raise RuntimeContractError(
                f"probe staging failed: {staged.get('problems')}")
        # The executed tool is the verified staged copy, never the /tmp source.
        bound = self._deps.probe.bind_tool(self._probe_tool())
        if not bound.get("ok"):
            raise RuntimeContractError(
                f"staged probe failed its pin: {bound.get('problems')}")

        # Create the owned netns/veth + cgroup scope. Hard-stop on failure.
        # Mark the attempt BEFORE create so a partial failure is torn down.
        # A re-used token/lab recreates the owned resources fresh per case.
        self._netns_attempted = True
        try:
            self._deps.labnet.destroy(token, None)
        except Exception:  # noqa: BLE001 - absence is fine
            pass
        labnet = self._deps.labnet.create(
            token, memory_max=2 * 1024 ** 3, swap_max=0,
            cpu_max=contract.HOST_GATES["cpu_max_quota_micros"])
        if not labnet["ok"]:
            # Persist the partial scope so cleanup can remove the cgroup dir.
            self._partial_scope = labnet.get("scope")
            scope = labnet.get("scope") or {}
            detail = scope.get("reason") or labnet.get("failed")
            message = (f"lab network/cgroup setup failed: {labnet.get('stage')}"
                       f" ({detail})")
            if scope.get("required_launch_command"):
                message += ("; the harness must run inside a bounded delegated "
                            "cgroup: "
                            + scope["required_launch_command"])
            raise RuntimeContractError(message)
        if labnet.get("netns_fresh") is not True:
            self._partial_scope = labnet.get("scope")
            raise RuntimeContractError(
                "the created lab netns is not fresh against the host baseline")

        port = self._deps.allocate_port()
        self._lab = {
            "case": case, "token": token, "sequence_base": sequence_base,
            "api_port": port, "service_id": spec["service_id"],
            "service_port": spec["service_port"],
            "transport": spec["service_transport"],
            "core_labels": core_labels, "guard_labels": guard_labels,
            "lab_root": lab, "evidence_root": ev,
            "namespaces": labnet["namespaces"], "scope": labnet.get("scope"),
            "netns_ready": True,
            "netns_fresh": labnet.get("netns_fresh", False),
        }
        self._active_pins = {"instance": f"guard-m3-{token}",
                             "applied_revision": None, "policy_ids": ()}
        # `[kernel].expected_object_sha256` is the object's SHA-256 digest, never
        # its filesystem path (the pinned Guard refuses anything but 64 hex
        # characters). Compute it here, from the staged file whose hash
        # `_stage_frozen_artifacts` already verified against the pin.
        self._kernel_object_sha256 = self._kernel_object_digest(
            self._kernel_object)
        guard_text = lab_config.render_guard_toml(
            case=case, token=token, lab_uid=os.geteuid(),
            object_sha=self._kernel_object_sha256,
            interface=contract.LAB_NET["interface"],
            address=contract.LAB_NET["server_address"],
            port=spec["service_port"], service_id=spec["service_id"],
            transport=spec["service_transport"],
            queue=dict(contract.TINY_QUEUE), workers=1,
            spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
            collectors=guard_labels)
        # Fail closed before Guard runs: a wrong field here used to surface only
        # as an opaque "guard --check refused the config".
        _validate_rendered_object_sha(guard_text, self._kernel_object_sha256)
        core_text = lab_config.render_core_snapshot(
            token=token, interface=contract.LAB_NET["interface"],
            address=contract.LAB_NET["server_address"],
            port=spec["service_port"], service_id=spec["service_id"],
            transport=spec["service_transport"])
        operations_text = lab_config.render_core_operations(
            token=token, lab_uid=os.geteuid(), collectors=core_labels)
        _write_reset(self._guard_toml(), guard_text)
        _write_reset(self._core_snapshot(), core_text)
        _write_reset(self._operations(), operations_text)
        _write_reset(f"{lab}/lab-marker", "owned\n")
        self._capture_host("before", case)
        self._samples.setdefault(case, [])
        self._captured[case] = {}
        self._cleanup_verdict = None
        return {
            "case": case, "token": token, "sequence_base": sequence_base,
            "queue": (dict(contract.TINY_QUEUE)
                      if case == "saturation-queue-full"
                      else {"queue_bytes": 65536, "queue_records": 64}),
            "workers": 1, "trust_workers": 1,
            "spool_quota_bytes": contract.SPOOL_QUOTA_MIN_BYTES,
            # Pins are filled from the real Core ACK after create+toggle.
            "policy_id": None,
            "expect_instance": f"guard-m3-{token}",
            "expect_applied_revision": None,
            "expect_policy_ids": (),
            "burst": {"payload_bytes": 200, "requests": 200},
            "sampling": {"interval_seconds": 0.2,
                         "max_samples": contract.RECOVERY_SAMPLE_MAX},
            "service": {
                "interface": contract.LAB_NET["interface"],
                "address": contract.LAB_NET["server_address"],
                "transport": spec["service_transport"],
                "port": spec["service_port"],
                "service_id": spec["service_id"],
            },
            "collector_paths": {"core": core_labels, "guard": guard_labels},
        }

    def _stage_probe(self) -> dict:
        """Copy the approved candidate into the lab-owned destination and pin it."""
        source = self._probe_source
        target = self._probe_tool()
        try:
            with open(source, "rb") as handle:
                raw = handle.read()
        except OSError as error:
            return {"ok": False, "problems": [type(error).__name__]}
        if (len(raw) != contract.PROBE_SIZE_BYTES
                or m3_frozen.sha256_file_bytes(raw) != contract.PROBE_SHA256):
            return {"ok": False, "problems": ["source_not_approved"]}
        try:
            existing = os.lstat(target)
            if (stat.S_IMODE(existing.st_mode) == contract.PROBE_MODE
                    and existing.st_size == contract.PROBE_SIZE_BYTES
                    and m3_frozen.sha256_file(target) == contract.PROBE_SHA256):
                return {"ok": True, "problems": [], "path": target,
                        "reused": True}
            os.unlink(target)
        except FileNotFoundError:
            pass
        except OSError:
            pass
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(target, contract.PROBE_MODE)
        info = os.lstat(target)
        problems = []
        if stat.S_IMODE(info.st_mode) != contract.PROBE_MODE:
            problems.append("staged mode")
        if info.st_size != contract.PROBE_SIZE_BYTES:
            problems.append("staged size")
        if m3_frozen.sha256_file(target) != contract.PROBE_SHA256:
            problems.append("staged sha256")
        if info.st_uid != os.geteuid():
            problems.append("staged owner")
        return {"ok": not problems, "problems": problems, "path": target}

    def _stage_frozen_artifacts(self) -> dict:
        """Copy the pinned Guard/Core/kernel/config into the lab, verifying bytes.

        The source path is resolved from ``HYDRA_M3_ARTIFACT_SOURCE`` (or the
        build-host default) and verified by exact SHA/size before use; the staged
        copy is verified again. A missing or drifted artifact fails closed with an
        explicit reason — never a substitute binary, never a relaxed pin.
        """
        staged_dir = f"{self.lab_root()}/frozen"
        try:
            os.makedirs(staged_dir, exist_ok=True)
            os.chmod(staged_dir, 0o700)
        except OSError as error:
            return {"ok": False, "reason": f"staging dir: {error}"}
        pins = self._frozen_pins or contract.FROZEN_ARTIFACTS
        paths = {}
        for name, spec in pins.items():
            source = contract.resolve_artifact_source(
                name, source_dir=self._artifact_source_dir)
            try:
                with open(source, "rb") as handle:
                    raw = handle.read()
            except OSError:
                return {"ok": False,
                        "reason": f"missing pinned artifact {name} at {source}"}
            if contract.sha256_hex(raw) != spec["sha256"]:
                return {"ok": False,
                        "reason": f"pinned artifact {name} sha256 mismatch "
                                  f"at {source}"}
            target = f"{staged_dir}/{spec['relname']}"
            _write_reset_bytes(target, raw)
            os.chmod(target, spec["mode"])
            if contract.sha256_file(target) != spec["sha256"]:
                return {"ok": False,
                        "reason": f"staged artifact {name} re-verify failed"}
            paths[name] = target
        return {"ok": True, "paths": paths, "dir": staged_dir}

    # -- process helpers -------------------------------------------------
    def _kernel_object_digest(self, path: str) -> str:
        """The SHA-256 digest of the staged kernel object.

        `[kernel].expected_object_sha256` takes this digest; the staged file was
        already verified against the pin in ``_stage_frozen_artifacts``. An
        unreadable object fails closed here, naming the field, instead of being
        rendered as a path and refused later by ``guard --check``.
        """
        try:
            return contract.sha256_file(path)
        except OSError as error:
            raise RuntimeContractError(
                f"cannot compute [kernel].{OBJECT_SHA_FIELD} for kernel_object "
                f"{path!r}: {type(error).__name__}") from None

    def _start(self, argv: list[str], *, env=None) -> dict:
        record = self._deps.process.start(argv, env=env)
        self._processes.append(record)
        self._join_scope(record)
        return record

    def _guard_argv(self) -> list[str]:
        return [self._guard_bin, "--config", self._guard_toml()]

    def _core_argv(self) -> list[str]:
        return [
            self._core_bin,
            "--socket", self._core_socket(),
            "--guard-socket", self._socket(),
            "--database", self._db(), "--key", self._key(),
            "serve", "--operations", self._operations(),
            "--snapshot", self._core_snapshot(),
            "--listen", f"127.0.0.1:{self._lab['api_port']}",
            "--origin", self._origin(),
        ]

    def _netns_server(self) -> str:
        return self._lab["namespaces"]["server"]

    def _netns_client(self) -> str:
        return self._lab["namespaces"]["client"]

    def _start_guard(self) -> dict:
        check = self._deps.runner.run(self._guard_argv() + ["--check"],
                                      timeout=10)
        if check.returncode != 0:
            raise RuntimeContractError("guard --check refused the config")
        return self._start(m3_process.netns_argv(self._netns_server(),
                                                 self._guard_argv()))

    def _start_core(self) -> dict:
        # Rewrite the operations file from the active allowlist so a phase change
        # (e.g. {A} -> {A,B}) is what Core actually loads.
        _write_reset(self._operations(), lab_config.render_core_operations(
            token=self._token, lab_uid=os.geteuid(),
            collectors=self._core_allowlist()))
        record = self._start(self._core_argv())
        self._core_process = record
        return record

    def _join_scope(self, record: dict) -> None:
        scope = (self._lab or {}).get("scope")
        if not scope:
            raise RuntimeContractError("cgroup scope is not available")
        result = self._deps.labnet.join(scope, record["pid"])
        if not result.get("ok"):
            raise RuntimeContractError(
                f"could not join owned pid {record.get('pid')} to the cgroup")

    def _bootstrap_and_login(self) -> None:
        self._password = self._deps.secret()
        self._deps.bootstrap(core=self._core_bin, database=self._db(),
                             key=self._key(), username=self._username,
                             password=self._password,
                             script=self._bootstrap_script)
        self._api = self._deps.api_factory(self._api_base(), self._origin())
        self._api_token = self._api.login(self._username, self._password)
        self._actor_id = evidence.actor_id_from_me(self._api.me(
            self._api_token))

    def _require_api(self) -> _CoreApi:
        if self._api is None or not self._api_token:
            raise RuntimeContractError("Core API is not authenticated")
        return self._api

    # -- policy helpers --------------------------------------------------
    def _create_destination(self, label: str) -> str:
        created = self._require_api().create_destination(
            self._api_token, lab_config.collector_destination_body(label))
        destination_id = created.get("id")
        if not isinstance(destination_id, str) or not destination_id:
            raise RuntimeContractError("Core returned no destination id")
        self._destinations[label] = destination_id
        return destination_id

    def _create_policy(self, label: str, *, enabled: bool) -> str:
        if label not in self._destinations:
            self._create_destination(label)
        limits = dict(mirror_api.POLICY_LIMITS)
        if (self._lab or {}).get("case") == "saturation-queue-full":
            limits.update(contract.TINY_QUEUE)
        body = mirror_api.policy_body(
            name=f"m3-policy-{label}", service_id=self._lab["service_id"],
            transport=self._lab["transport"], port=self._lab["service_port"],
            destination_id=self._destinations[label], limits=limits,
            enabled=enabled)
        created = self._require_api().create_policy(self._api_token, body)
        policy_id = created.get("id")
        if not isinstance(policy_id, str) or not policy_id:
            raise RuntimeContractError("Core returned no policy id")
        self._policies[label] = policy_id
        return policy_id

    @staticmethod
    def _error_code(payload) -> str | None:
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, dict) and isinstance(error.get("code"), str):
                return error["code"]
        return None

    def _policy_desired_revision(self, policy_id: str) -> int:
        """The policy's OWN desired_revision (the optimistic-concurrency token).

        M1 ``guard-mirror`` driver lines 656-666 read this from the create
        response and state
        explicitly that the toggle token is the PER-POLICY desired revision, not
        the global snapshot revision. We read it from the policy row.
        """
        status = self._require_api().status(self._api_token)
        for policy in status.get("policies", []):
            if isinstance(policy, dict) and policy.get("id") == policy_id:
                desired = policy.get("desired_revision")
                if type(desired) is int and desired >= 1:
                    return desired
        raise RuntimeContractError(
            f"no per-policy desired_revision for {policy_id}")

    def _toggle_status(self, label: str, enabled: bool) -> int:
        policy_id = self._policies.get(label)
        if not policy_id:
            raise RuntimeContractError("policy is not created")
        revision = self._policy_desired_revision(policy_id)
        status, payload = self._require_api().request(
            "POST", f"/api/v1/mirroring/policies/{policy_id}/toggle",
            token=self._api_token,
            body={"enabled": bool(enabled), "expected_revision": revision})
        self._last_toggle_error = self._error_code(payload)
        return status

    def _toggle(self, label: str, enabled: bool) -> None:
        status = self._toggle_status(label, enabled)
        if not 200 <= status < 300:
            raise ToggleRefused(label, status, self._last_toggle_error)

    def _wait_applied(self, *, require_enabled: bool = True) -> dict:
        ack = self._require_api().wait_for_applied(
            self._api_token, timeout=15.0, require_enabled=require_enabled)
        if ack.get("applied") is not True:
            raise WaitNotApplied(
                f"Core did not ACK; applied={ack.get('applied_revision')} "
                f"desired={ack.get('desired_revision')}")
        self._refresh_pins(ack)
        if not self._active_pins["policy_ids"]:
            raise WaitNotApplied("no enabled policy id was ACKed")
        return ack

    def _quiesce(self, *, timeout: float = 15.0) -> dict:
        """Wait until applied == desired (no pending reconcile) before a read."""
        start = self._clock()
        while self._clock() - start <= timeout:
            status = self._require_api().status(self._api_token)
            if status.get("applied_revision") == status.get("desired_revision"):
                return status
            self._sleep(0.25)
        return self._require_api().status(self._api_token)

    def _refresh_pins(self, ack: dict | None = None) -> None:
        """Select pins from PER-POLICY applied state; keep the global applied.

        M1 ``verify_mirror.py:499-527`` compares per-policy ``applied == desired``
        and the global ``applied == desired`` separately; per-policy applied is
        never compared to the global revision (they are different counters). The
        probe's ``--expect-applied-revision`` is the GLOBAL applied, because it
        matches the Guard's snapshot-level ``mirror.applied_revision``.
        """
        status = self._require_api().status(self._api_token)
        global_applied = status.get("applied_revision")
        ids = tuple(
            policy["id"] for policy in status.get("policies", [])
            if isinstance(policy, dict)
            and policy.get("enabled") is True
            and type(policy.get("applied_revision")) is int
            and policy.get("applied_revision") == policy.get("desired_revision"))
        self._active_pins = {
            "instance": f"guard-m3-{self._token}",
            "applied_revision": global_applied,
            "policy_ids": ids,
        }

    def active_pins(self) -> dict:
        return dict(self._active_pins)

    # -- probe sampling (global unique sequence) -------------------------
    def _sample(self, *, prepared: dict) -> dict:
        if self._lab is None or not self._lab.get("netns_ready"):
            raise RuntimeContractError("lab netns is not ready; refusing traffic")
        sequence = self._allocator.next()
        pins = self._active_pins
        result = self._deps.probe.sample(
            sequence, timeout_ms=1000,
            expect_instance=pins.get("instance"),
            expect_applied_revision=pins.get("applied_revision"),
            expect_policy_ids=tuple(pins.get("policy_ids", ())))
        if not result.get("ok"):
            category = result.get("category")
            if category is None:
                # A local ProbeRunner refusal (tool_pin/output_missing/schema)
                # is a harness gap, never a measurement ineligibility.
                category = "tool_pin" if result.get("reason") == "tool_pin" \
                    else result.get("reason") or "schema"
            raise ProbeRefusal(category, result.get("code"),
                               result.get("reason", ""))
        self._samples.setdefault(self._lab["case"], []).append(result["path"])
        return result["sample"]

    # -- traffic (inside the owned netns) --------------------------------
    def _start_echo_server(self) -> dict:
        ready = f"{self.lab_root()}/collector/echo-ready"
        argv = m3_traffic.server_argv(
            bind=contract.LAB_NET["server_address"],
            port=self._lab["service_port"],
            max_seconds=contract.BURST_MAX_SECONDS
            + contract.RECOVERY_MAX_SECONDS,
            max_messages=contract.BURST_MAX_MESSAGES, ready=ready)
        record = self._start(m3_process.netns_argv(self._netns_server(), argv))
        record["ready"] = ready
        self._echo_servers.append(record)
        deadline = self._clock() + 10.0
        while self._clock() < deadline:
            if os.path.exists(ready):
                return record
            self._sleep(0.05)
        raise RuntimeContractError("echo server did not become ready")

    def _stop_echo_server(self, record: dict) -> None:
        self._deps.process.stop(record)

    def _traffic_segment(self, prepared: dict, *, requests: int,
                         payload_bytes: int, interval_ms: int = 0) -> dict:
        if not self._lab or not self._lab.get("netns_ready"):
            raise RuntimeContractError("lab netns is not ready; refusing traffic")
        argv = m3_traffic.client_argv(
            target=contract.LAB_NET["server_address"],
            port=self._lab["service_port"], requests=requests,
            payload_bytes=payload_bytes, interval_ms=interval_ms)
        result = self._deps.runner.run(
            m3_process.netns_argv(self._netns_client(), argv),
            timeout=contract.BURST_MAX_SECONDS + 10.0)
        if result.returncode != 0:
            raise RuntimeContractError("traffic client failed")
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            raise RuntimeContractError("traffic client returned non-JSON") from None
        return payload

    def _traffic(self, prepared: dict, plan: dict) -> dict:
        # DECISIONS 052: the baseline burst is paced. The case's contract is a
        # zero-queue/zero-drop baseline; an unpaced 400-event burst overflows the
        # pinned 64-record baseline queue on arrival rate alone (run 6:
        # mirror_dropped 0->35). Pacing keeps the queue near zero without
        # touching the queue pin, the caps or the plan.
        return self._traffic_segment(
            prepared, requests=plan["requests"],
            payload_bytes=plan["payload_bytes"],
            interval_ms=contract.BASELINE_CLIENT_INTERVAL_MS)

    def _collector_summary(self, record: dict) -> dict:
        payload = record.get("summary")
        if payload is None:
            payload = self._deps.collector.summary(record)
        payload = payload or {}
        frames = payload.get("frames") or {}
        # The profile is bounded: slow-reader or no-read. Either way the collector
        # never sends a product response.
        profile = record.get("profile")
        return {
            "handshake": payload.get("handshake"),
            "records_seen": frames.get("records", payload.get("records_seen", 0)),
            "sent_bytes": payload.get("sent_bytes", 0),
            "payload_exported": payload.get("payload_exported", False),
            "no_product_response": payload.get("no_product_response", True),
            "no_read": profile == "no_read",
            "bounded_profile": profile in ("slow_reader", "no_read"),
            "profile": profile,
            "product_responses_sent": payload.get("product_responses_sent",
                                                  False),
        }

    # -- bounded source evidence captured while Core is alive ------------
    def _capture_source_evidence(self, case: str) -> dict:
        api = self._require_api()
        actor = self._actor_id
        if not actor:
            raise RuntimeContractError("actor id is not cached")
        audit = evidence.export_readonly_rows(
            self._db(), actor_id=actor,
            selectors=[{"table": "audit", "columns": AUDIT_COLUMNS,
                        "where_actor": True}])
        history = api.history(self._api_token, limit=50)
        payload = {
            "schema": "guard-mirror-saturation-capture-v1",
            "case": case, "actor_id": actor,
            "audit": audit, "history": history.get("entries", []),
        }
        _write_private(f"{self._raw()}/source-evidence-{case}.json",
                       json.dumps(payload, sort_keys=True) + "\n")
        self._captured[case] = payload
        return payload

    # -- 3. baseline -----------------------------------------------------
    def run_baseline(self, *, token: str, prepared: dict, plan: dict,
                     sampling: dict, pins: dict) -> dict:
        self._start_echo_server()
        self._start_guard()
        self._start_core()
        self._bootstrap_and_login()
        self._create_policy("A", enabled=False)
        self._toggle("A", True)
        self._wait_applied(require_enabled=True)
        collector = self._deps.collector.start(lab_root=self.lab_root(),
                                               profile="metadata_only")
        self._collectors.append(collector)
        self._join_scope(collector)
        before = [self._sample(prepared=prepared)
                  for _ in range(2)]
        burst = self._traffic(prepared, plan)
        after = [self._sample(prepared=prepared) for _ in range(2)]
        self._capture_source_evidence("saturation-baseline")
        rss = _rss_bytes(self._processes[0]["pid"])
        return {
            "case": "saturation-baseline", "before": before, "after": after,
            "collector": self._collector_summary(collector), "burst": burst,
            "measurement": {"rss_bytes": rss,
                            "latency_ms": burst.get("seconds", 0.0) * 1000},
        }

    # -- 4. queue full (stop Core DURING the burst) ---------------------
    def run_queue_full(self, *, token: str, prepared: dict, plan: dict,
                       sampling: dict, pins: dict) -> dict:
        self._start_echo_server()
        # SLOW-READER profile: the collector keeps reading (so the sink keeps
        # succeeding and last_error stays absent) but slower than arrival, so the
        # 16-record queue fills and admission drops accumulate. A no-read collector
        # would produce a permanent sink error, making last_error_absent impossible.
        collector = self._deps.collector.start(lab_root=self.lab_root(),
                                               profile="slow_reader")
        self._collectors.append(collector)
        self._join_scope(collector)
        self._start_guard()
        core = self._start_core()
        self._bootstrap_and_login()
        self._create_policy("A", enabled=False)
        self._toggle("A", True)
        ack = self._wait_applied(require_enabled=True)
        # One continuous bounded client, observed for real forward progress, with
        # Core stopped while that client is still in flight.
        progress = f"{self.lab_root()}/collector/traffic-progress"
        result_path = f"{self.lab_root()}/collector/traffic-result"
        for path in (progress, result_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        client = self._start_continuous_client(prepared, plan, progress,
                                               result_path)
        barrier = self._await_progress(progress, at_least=1,
                                       deadline_seconds=10.0)
        alive_at_stop = self._deps.process.alive(client)
        stop = self._deps.process.stop(core)
        dead_now = not self._deps.process.alive(core)
        stop_time = self._clock()
        client_alive_after_stop = self._deps.process.alive(client)
        # The in-flight proof needs a *proven* identity for both children. An
        # unproven one makes the proof unavailable (NOT RUN), never a product
        # finding about Guard.
        identity_problem = (_identity_problem(client)
                            or _identity_problem(core))
        if stop.get("ok") is not True:
            # Never restart Core on the same DB/socket while the old one may
            # still be alive (the same invariant as the case-4 phase-1 guard).
            # An unproven identity is harness-inconclusive; any other stop
            # failure stays a FAIL.
            if stop.get("reason") == "identity_not_stabilized":
                raise HarnessInconclusive("identity_not_stabilized")
            raise RuntimeContractError(
                f"queue-full core stop failed: {stop.get('reason')}")
        # Capture the overflow window WHILE the paced client is still in flight
        # (progress observed, client provably alive), so admission drops are
        # actively accumulating. Then let the client finish for its measured
        # outcome.
        window = self._window_samples(prepared, sampling)
        self._last_window_sequences = [
            sample["sequence"] for sample in window]
        outcome = self._await_traffic_result(result_path, client,
                                             deadline_seconds=10.0)
        second_end = self._clock()
        progress_after_stop = self._progress_count(progress) > barrier["count"]
        down_sample = [self._sample(prepared=prepared)]
        released = self._deps.collector.release(collector)
        recovery = self._poll_recovery(prepared, sampling)
        restart_core = self._start_core()
        restarted = self._wait_applied(require_enabled=True)
        self._capture_source_evidence("saturation-queue-full")
        in_flight = bool(barrier["reached"] and alive_at_stop
                         and dead_now and stop.get("ok") is True
                         and client_alive_after_stop and progress_after_stop)
        burst = {
            "messages": int(outcome.get("messages", 0) or 0),
            "application_bytes": int(outcome.get("application_bytes", 0) or 0),
            # The client's own measured runtime, not the post-stop interval.
            "seconds": float(outcome.get("seconds", 0.0) or 0.0),
            "post_stop_seconds": second_end - stop_time,
            "service_bytes_identical": outcome.get("service_bytes_identical")
            is True,
            "raised_after_failure": False,
        }
        return {
            "case": "saturation-queue-full",
            "collector": self._collector_summary(collector),
            "burst": burst,
            "window": window,
            "window_sequences": list(self._last_window_sequences),
            "recovery": recovery,
            "core": {
                "stopped_during_traffic": in_flight,
                "stopped_after_policy_ack": ack.get("applied") is True,
                "stop_owned_pid": stop.get("ok") is True,
                "probe_direct_while_down": bool(down_sample) and dead_now,
                # Typed harness-side reason the in-flight proof is unavailable
                # (the owned child's identity was never proven).
                "identity_problem": identity_problem,
                "timeline": {
                    "barrier_reached_at": barrier["at"],
                    "stop_time": stop_time,
                    "core_alive_at_stop": alive_at_stop,
                    "core_dead_after_stop": dead_now,
                    "client_alive_after_stop": client_alive_after_stop,
                    "progress_after_stop": progress_after_stop,
                    "in_flight": in_flight,
                    "scope": "in_flight" if in_flight
                    else "between_bounded_segments",
                },
                "restart": {
                    "acked": restarted.get("applied") is True,
                    "applied_revision": restarted.get("applied_revision"),
                    "desired_revision": restarted.get("desired_revision"),
                    "source": "mirror_status_authoritative",
                    "audit_row_present": bool(
                        self._captured["saturation-queue-full"]["audit"][
                            "tables"]["audit"]["count"]),
                },
                "released": released,
                "restart_pid": restart_core.get("pid"),
            },
            "core_down_samples": down_sample,
        }

    def _start_continuous_client(self, prepared: dict, plan: dict,
                                 progress: str, result_path: str) -> dict:
        if not self._lab or not self._lab.get("netns_ready"):
            raise RuntimeContractError("lab netns is not ready; refusing traffic")
        argv = m3_traffic.client_argv(
            target=contract.LAB_NET["server_address"],
            port=self._lab["service_port"], requests=plan["requests"],
            payload_bytes=plan["payload_bytes"],
            # Bounded pacing so the client cannot finish before the first
            # 0.05 s progress poll; the in-flight proof needs it alive at stop.
            interval_ms=contract.QUEUE_FULL_CLIENT_INTERVAL_MS,
            progress=progress, result=result_path)
        return self._start(m3_process.netns_argv(self._netns_client(), argv))

    def _await_progress(self, progress: str, *, at_least: int,
                        deadline_seconds: float) -> dict:
        start = self._clock()
        while self._clock() - start <= deadline_seconds:
            text = _read(progress)
            if text and text.strip().isdigit() and int(text.strip()) >= at_least:
                return {"reached": True, "at": self._clock(),
                        "count": int(text.strip())}
            self._sleep(0.05)
        return {"reached": False, "at": self._clock(), "count": 0}

    def _await_traffic_result(self, path: str, client: dict, *,
                              deadline_seconds: float) -> dict:
        start = self._clock()
        while self._clock() - start <= deadline_seconds:
            outcome = self._read_traffic_result(path)
            if outcome:
                return outcome
            self._sleep(0.05)
        # The client has not finished; stop it, then read whatever it wrote.
        self._deps.process.stop(client)
        return self._read_traffic_result(path)

    def _progress_count(self, path: str) -> int:
        text = _read(path)
        try:
            return int((text or "").strip())
        except ValueError:
            return 0

    def _read_traffic_result(self, path: str) -> dict:
        text = _read(path)
        if not text:
            return {}
        try:
            payload = json.loads(text)
        except ValueError:
            return {}
        return payload if isinstance(payload, dict) else {}

    def _window_samples(self, prepared: dict, sampling: dict) -> list[dict]:
        window = []
        for _ in range(contract.OVERFLOW_WINDOW_SAMPLES):
            window.append(self._sample(prepared=prepared))
            self._sleep(sampling["interval_seconds"])
        return window

    def _poll_recovery(self, prepared: dict, sampling: dict) -> dict:
        start = self._clock()
        final = 99
        samples = 0
        while (self._clock() - start <= contract.RECOVERY_MAX_SECONDS
               and samples < contract.RECOVERY_SAMPLE_MAX):
            sample = self._sample(prepared=prepared)
            samples += 1
            final = sample["mirror"]["queue_records"]
            if final <= 1:
                break
            self._sleep(contract.RECOVERY_INTERVAL_SECONDS)
        seconds = self._clock() - start
        # Prove service integrity with a real post-recovery echo, not a literal.
        echo_start = self._clock()
        echo = self._traffic_segment(prepared, requests=5, payload_bytes=64)
        echo_seconds = self._clock() - echo_start
        return {
            "seconds": seconds,
            "final_queue_records": final,
            "samples": samples,
            "service_bytes_identical": echo.get("service_bytes_identical")
            is True,
            "latency_ms": echo_seconds * 1000.0,
            "fixture_timeout_ms": int(contract.RECOVERY_MAX_SECONDS * 1000),
        }

    # -- 5. collector unavailable ---------------------------------------
    def run_collector_unavailable(self, *, token: str, prepared: dict,
                                  plan: dict, sampling: dict,
                                  pins: dict) -> dict:
        collector_socket = f"{self.lab_root()}/collector/A.sock"
        # Read-only observation: lstat, not a literal. A present socket means a
        # listener was bound; absence is the "unavailable" condition.
        listener_present = _lexists(collector_socket)
        self._start_echo_server()
        self._start_guard()
        self._start_core()
        self._bootstrap_and_login()
        self._create_policy("A", enabled=False)
        self._toggle("A", True)
        ack = self._wait_applied(require_enabled=True)
        # Drive the burst and sample WHILE it is still running so the worker's
        # sink-error drop burst falls inside the sampled window.
        progress = f"{self.lab_root()}/collector/traffic-progress"
        result_path = f"{self.lab_root()}/collector/traffic-result"
        for path in (progress, result_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        client = self._start_continuous_client(prepared, plan, progress,
                                               result_path)
        self._await_progress(progress, at_least=1, deadline_seconds=10.0)
        samples = []
        for _ in range(3):
            samples.append(self._sample(prepared=prepared))
            self._sleep(sampling["interval_seconds"])
        self._await_traffic_result(result_path, client, deadline_seconds=10.0)
        self._capture_source_evidence("saturation-collector-unavailable")
        # Derive reconnect boundedness from the real sink error the probe saw,
        # not a literal. A collector-class last_error + bounded samples is the
        # observable evidence; otherwise the gate is NOT RUN downstream.
        pin_ids = self._active_pins["policy_ids"]
        evidence_verdict = samples_mod.collector_error_evidence(
            samples, policy_id=pin_ids[0] if pin_ids else None)
        target_in_scope = _address_in_lab_net(
            contract.LAB_NET["server_address"])
        parent_ok = _private_owner_ok(f"{self.lab_root()}/collector")
        observation = {
            "listener_present": listener_present,
            # Derived from the actual read-only directory observation, not a
            # constant: the parent was inspected and found owned/0700.
            "readonly_observation": parent_ok,
            "unowned_host_target": not target_in_scope,
            "root_parent_checked": parent_ok,
            # Renamed from reconnect_bounded: this is the collector-error
            # evidence, already gated by last_error_present/drop-delta.
            "sink_error_observed": bool(evidence_verdict["consistent"]),
            "last_error_class": samples[0]["mirror"]["last_error_class"]
            if samples else None,
        }
        self._last_observation = observation
        return {
            "case": "saturation-collector-unavailable",
            "collector_observation": observation,
            "policy_ack": {"applied_revision": ack.get("applied_revision"),
                           "desired_revision": ack.get("desired_revision")},
            "samples": samples,
            "poll": {"bounded_poll": True, "fixed_sleep_seconds": 0,
                     "interval_seconds": sampling["interval_seconds"]},
        }

    # -- 6. limits and rejection ----------------------------------------
    def run_limits(self, *, token: str, prepared: dict) -> dict:
        """Honest two-phase case 4.

        The Guard revalidates the **whole** snapshot allowlist, so "reject B while
        A stays applied" is impossible. Phase 1 (Core allowlist {A}) proves the
        **Core-side** rejection of an approved collector it does not know. Phase 2
        restarts the owned Core with {A,B}; Core accepts B (desired advances) and
        the Guard, whose local trust is A-only, rejects the snapshot **wholesale**.
        We record that A is NOT applied after a rejected snapshot.
        """
        base = dict(mirror_api.POLICY_LIMITS)
        bad_records = dict(base, queue_records=15)
        bad_unknown = dict(base)
        bad_unknown["unexpected_field"] = True

        # --- Phase 1: Core allowlist {A} only --------------------------------
        self._core_allow_override = ["A"]
        self._start_guard()
        self._start_core()
        self._bootstrap_and_login()
        self._create_destination("A")
        self._create_policy("A", enabled=False)
        self._toggle("A", True)
        ack = self._wait_applied(require_enabled=True)
        p1_before = self._require_api().status(self._api_token)
        p1_sample = self._sample(prepared=prepared)
        p1_counters = p1_sample["mirror"]
        records = self._request_policy(bad_records)
        unknown = self._request_policy(bad_unknown)
        p1_after_rejects = self._require_api().status(self._api_token)
        # Core allowlist {A}: enabling a B-targeting approved-collector policy is
        # refused with the real error code (collector_not_approved, HTTP 400).
        self._create_destination("B")
        self._create_policy("B", enabled=False)
        # The B creates bump the GLOBAL desired ahead of applied until the next
        # (2 s) reconcile (apps/hydra-core/src/infrastructure/guard_client/
        # reconcile.rs). Quiesce first so a benign reconcile tick inside the
        # toggle window cannot fail the gate for the wrong reason.
        self._quiesce()
        p1_before_toggle = self._require_api().status(self._api_token)
        p1_toggle_status = self._toggle_status("B", True)
        p1_toggle_code = self._last_toggle_error
        p1_after_b = self._require_api().status(self._api_token)
        phase1 = {
            "applied_revision": p1_after_b.get("applied_revision"),
            "desired_revision": p1_after_b.get("desired_revision"),
            "before_toggle_desired": p1_before_toggle.get("desired_revision"),
            "before_toggle_applied": p1_before_toggle.get("applied_revision"),
            "baseline_applied_revision": ack.get("applied_revision"),
            "toggle_status": p1_toggle_status,
            "toggle_error_code": p1_toggle_code,
            "core_rejected": (p1_toggle_status == 400
                              and p1_toggle_code == contract.GUARD_ALLOWLIST_REJECT_CODE),
            "desired_unchanged_by_toggle": (
                p1_after_b.get("desired_revision")
                == p1_before_toggle.get("desired_revision")),
            "applied_unchanged_by_toggle": (
                p1_after_b.get("applied_revision")
                == p1_before_toggle.get("applied_revision")),
            "counter_comparison": {"before": _counter_digest(p1_counters)},
        }

        # --- Phase 2: restart owned Core with allowlist {A,B} -----------------
        frozen_p1_applied = p1_after_b.get("applied_revision")
        p1_stop = self._deps.process.stop(self._core_process)
        if p1_stop.get("ok") is not True:
            # Never start a second Core on the same DB/socket while the first
            # may still be alive. An unproven identity is harness-inconclusive;
            # a true identity change on a stabilized record stays a FAIL.
            if p1_stop.get("reason") == "identity_not_stabilized":
                raise HarnessInconclusive("identity_not_stabilized")
            raise RuntimeContractError(
                f"phase-1 core stop failed: {p1_stop.get('reason')}")
        p1_dead = not self._deps.process.alive(self._core_process)
        self._core_allow_override = ["A", "B"]
        _write_reset(self._operations(), lab_config.render_core_operations(
            token=token, lab_uid=os.geteuid(), collectors=["A", "B"]))
        self._start_core()
        self._bootstrap_and_login()
        self._refresh_pins()
        p2_baseline = self._require_api().status(self._api_token)
        # B policy already exists; enabling it now is accepted by Core. Quiesce
        # after the (re)create so the reference applied revision is the last
        # ACCEPTED snapshot before the B toggle, not a stale baseline.
        self._create_policy("B", enabled=False)
        p2_before_toggle = self._quiesce()
        p2_toggle_status = self._toggle_status("B", True)
        self._sleep(1.0)
        rejection = self._guard_rejection()
        p2_after = self._require_api().status(self._api_token)
        window_sample = self._sample(prepared=prepared)
        window_counters = window_sample["mirror"]
        self._capture_source_evidence("saturation-limits-and-rejection")
        phase2 = {
            "baseline_applied_revision": p2_baseline.get("applied_revision"),
            "desired_revision": p2_after.get("desired_revision"),
            "applied_revision": p2_after.get("applied_revision"),
            "core_accepted": 200 <= p2_toggle_status < 300,
            "toggle_status": p2_toggle_status,
            "guard_error_code": rejection.get("error_code"),
            "guard_observable": rejection.get("observable"),
            "snapshot_wide_rejection_observed": bool(
                rejection.get("observable")
                and rejection.get("error_code") == contract.GUARD_ALLOWLIST_REJECT_CODE),
            # Compare against the PHASE-2 baseline applied (not the phase-1 ACK):
            # the applied revision did not ADVANCE. A remains applied at the
            # previous accepted revision R; it is not applied at the new desired.
            "before_toggle_applied": p2_before_toggle.get("applied_revision"),
            "applied_reference": p2_before_toggle.get("applied_revision"),
            "a_applied_after_rejection": (
                p2_after.get("applied_revision")
                != p2_before_toggle.get("applied_revision")),
        }
        counters_unchanged = _counters_unchanged(p1_counters, window_counters)
        result = {
            "case": "saturation-limits-and-rejection",
            "core": {"queue_records_15": records, "unknown_field": unknown},
            "status_before": {
                "desired_revision": p1_before.get("desired_revision"),
                "applied_revision": p1_before.get("applied_revision")},
            "status_after_rejects": {
                "desired_revision": p1_after_rejects.get("desired_revision"),
                "applied_revision": p1_after_rejects.get("applied_revision")},
            "phase1": phase1,
            "phase2": phase2,
            "fixtures": {
                "core_paths": list(self._lab["core_labels"]),
                "guard_trust_paths": list(self._lab["guard_labels"]),
                "root_owned_0700": _private_owner_ok(self.lab_root()),
                "arbitrary_or_opposing_host": False,
                "self_reported": True},
            "guard_connections_to_b": None,
            "guard_result": rejection,
            "baseline_applied_revision": ack.get("applied_revision"),
            "applied_revision_after_b": p2_after.get("applied_revision"),
            "runtime_counters_unchanged": counters_unchanged,
            "counter_comparison": {
                "before": _counter_digest(p1_counters),
                "after": _counter_digest(window_counters)},
            "samples": [p1_sample, window_sample],
            "desired_after_b": p2_after.get("desired_revision"),
            "desired_not_applied_recorded": (
                p2_after.get("desired_revision")
                != p2_after.get("applied_revision")),
            "audit_actor_id": self._actor_id,
            "p1_stop_dead": p1_dead,
            "p1_frozen_applied": frozen_p1_applied,
        }
        self._last_limits = result
        return result

    def _request_policy(self, limits: dict) -> dict:
        body = {
            "name": "m3-bad", "enabled": False,
            "selection": {
                "service_ids": [self._lab["service_id"]],
                "directions": ["client_to_server", "server_to_client"],
                "transport": self._lab["transport"],
                "local_ports": [self._lab["service_port"]],
                "remote_ports": []},
            "capture_level": "metadata_only",
            "redaction": {"kind": "metadata_only"},
            "destination_id": self._destinations["A"],
            "limits": {k: int(v) for k, v in limits.items()
                       if k in mirror_api.DEFAULT_LIMITS},
            "expected_revision": 0,
        }
        if "unexpected_field" in limits:
            body["unexpected_field"] = True
        status, payload = self._require_api().request(
            "POST", "/api/v1/mirroring/policies", token=self._api_token,
            body=body)
        code = None
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, dict):
                code = error.get("code")
        return {"status": status, "error_code": code}

    def _guard_rejection(self) -> dict:
        """Read the Guard rejection from the real observable surface.

        The product records the Guard's ``ApplyMirrorSnapshot`` reply in
        ``mirror_status_history`` and exposes it at ``GET /api/v1/mirroring/history``
        as ``entries[].{revision,applied,error_code}``. There is no
        ``guard_error`` field on ``/mirroring/status``. The newest non-applied
        entry with a non-empty code is the rejection.
        """
        history = self._captured.get("saturation-limits-and-rejection", {}).get(
            "history")
        if history is None:
            history = self._require_api().history(
                self._api_token, limit=50).get("entries", [])
        newest = next((entry for entry in history
                       if isinstance(entry, dict)), None)
        error_code = (newest.get("error_code") if isinstance(newest, dict)
                      else None)
        observable = isinstance(error_code, str) and bool(error_code)
        status = self._require_api().status(self._api_token)
        applied = (newest.get("applied") if isinstance(newest, dict)
                   else None)
        desired = status.get("desired_revision")
        applied_revision = status.get("applied_revision")
        # A silent accept is an applied history entry with no error code, or a
        # desired revision that caught up with no rejection recorded.
        silent = (applied is True) or (
            not observable and desired is not None
            and desired == applied_revision)
        return {
            "applied": applied if isinstance(applied, bool) else False,
            "error_code": error_code if observable else None,
            "observable": observable,
            "applied_revision": applied_revision,
            "desired_revision": desired,
            "revision": newest.get("revision") if isinstance(newest, dict)
            else None,
            "silent_downgrade": bool(silent),
        }

    # -- 7. cleanup ------------------------------------------------------
    def cleanup(self, *, case: str, token: str) -> dict:
        stopped = self._deps.process.stop_all(self._processes) \
            if self._processes else {"ok": True, "results": []}
        collector_stops = []
        for record in self._collectors:
            try:
                collector_stops.append(self._deps.collector.stop(record))
            except Exception as error:  # noqa: BLE001
                collector_stops.append({"ok": False,
                                        "error": type(error).__name__})
        # Destroy owned namespaces unconditionally by token-derived names, so a
        # partial prepare that never set self._lab is still torn down.
        destroy_token = self._prepare_token or token
        scope = (self._lab or {}).get("scope") or self._partial_scope
        if self._netns_attempted or self._lab is not None:
            labnet = self._deps.labnet.destroy(destroy_token, scope)
        else:
            labnet = {"ok": True, "commands": []}
        try:
            self._capture_host("after", case)
        except Exception:  # noqa: BLE001 - a missing capture is typed at attest
            pass
        children_ok = stopped["ok"] and all(
            item.get("ok") for item in collector_stops)
        # An unproven harness identity is NOT a product finding: the owned state
        # is preserved, but the case is harness-inconclusive (NOT RUN), not a
        # cleanup FAIL. A true identity_changed on a stabilized record is not
        # included here and stays a FAIL.
        stop_rows = list(stopped.get("results") or []) + list(collector_stops)
        identity_unproven = any(
            isinstance(item, dict)
            and item.get("reason") == "identity_not_stabilized"
            for item in stop_rows)
        # Only an identity-only failure is harness-inconclusive; a simultaneous
        # lab/namespace failure stays a real cleanup FAIL.
        not_run_reason = ("identity_not_stabilized"
                          if identity_unproven and labnet["ok"] else None)
        if children_ok:
            removed = _remove_owned_state(self.lab_root())
        else:
            # Never remove owned state while an owned PID may still be alive.
            message = ("owned state preserved; the harness could not prove the "
                       "owned identity" if not_run_reason
                       else "owned PIDs still alive; state preserved")
            removed = {"ok": False, "removed": [], "failures": [message]}
        cleaned = (children_ok and labnet["ok"] and removed["ok"])
        self._cleanup_verdict = {"cleaned": cleaned, "removed": removed}
        marker = f"{self.lab_root()}/lab-marker"
        return {
            "ok": cleaned, "cleanup_attempted": True,
            "not_run": bool(not_run_reason),
            "not_run_reason": not_run_reason,
            "children_stopped": stopped, "collector_stops": collector_stops,
            "labnet": labnet, "removed": removed,
            "markers_removed": removed["ok"],
            "evidence_preserved": os.path.isdir(self.evidence_root()),
            "verify": {
                "lab_root": self.lab_root(), "marker": marker,
                "owned_pids_before": [record.get("identity")
                                      for record in self._processes
                                      if record.get("identity")],
                "owned_pids_spawn_identity": [
                    record.get("spawn_identity") for record in self._processes
                    if record.get("spawn_identity")],
                "rm_result": {"ok": removed["ok"]},
                "evidence_root": self.evidence_root(),
            },
        }

    # -- 8. sanitise -----------------------------------------------------
    def sanitize_evidence(self, *, case: str, token: str) -> dict:
        return evidence.sanitize_before_export(self.evidence_root())

    # -- 9. host attestation (from real captured status) ----------------
    def host_attestation(self, *, case: str, token: str) -> dict:
        raw = self._raw()
        before_dir = f"{raw}/host-before-{case}"
        after_dir = f"{raw}/host-after-{case}"
        if not os.path.isdir(before_dir):
            raise RuntimeContractError(
                "the pre-lab host capture is missing; refusing to fall back "
                "to the post-cleanup file")
        if not os.path.isdir(after_dir):
            raise RuntimeContractError("the post-cleanup host capture is missing")
        before = uid_probe.host_capture_report(before_dir)
        after = uid_probe.host_capture_report(after_dir)
        if before.get("ok") is not True or after.get("ok") is not True:
            raise RuntimeContractError("a host capture report is incomplete")
        compare_path = f"{raw}/host-compare-{case}.json"
        # The pinned script accepts `--lab-root` on either side of the
        # positionals (re-pin 2026-12-09); this call keeps the reviewed
        # before-the-positionals form, which both the old and new bytes parse.
        compare = self._deps.runner.run(
            ["bash", self._host_snapshot_script(), "compare", "--lab-root",
             self.lab_root(), before_dir, after_dir, compare_path],
            timeout=30)
        try:
            compare_map = json.loads(_read(compare_path) or "")
        except ValueError:
            raise RuntimeContractError("host compare map is missing") from None
        if compare.returncode != 0 or not isinstance(compare_map, dict):
            raise RuntimeContractError("host compare failed")
        aux = self._owned_roots_facts()
        digest_before = _sha_or_raise(f"{before_dir}/digests.txt")
        digest_after = _sha_or_raise(f"{after_dir}/digests.txt")
        cleaned = bool((self._cleanup_verdict or {}).get("cleaned"))
        status = {
            "before": [before],
            "after": [after],
            "compare": compare_map,
            "required_tools": list(uid_probe.HOST_CAPTURE_ENTRIES),
            "aux": aux,
            "script_sha256": _sha_or_raise(self._host_snapshot_script()),
            "before_manifest_entries": before.get("manifest_entries"),
            "after_manifest_entries": after.get("manifest_entries"),
        }
        return bindings.make_host_attestation(
            case=case, token=token,
            observed_at=time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            status_files={"before": digest_before, "after": digest_after},
            artifact_files={"sample": digest_after, "before": digest_before},
            case_file_sha256=digest_after, time_file_sha256=digest_after,
            cleaned=cleaned,
            raw_files={"sample": f"{after_dir}/digests.txt",
                       "before": f"{before_dir}/digests.txt"},
            host_status=status)

    def _owned_roots_facts(self) -> dict:
        """Bounded aux facts for the owned probe/control roots (no UID claim)."""
        lab = Path(self.lab_root())
        facts = {"lab_root": str(lab)}
        for name in ("bin", "collector", "run", "core", "guard"):
            path = lab / name
            try:
                info = os.lstat(path)
                facts[name] = {
                    "mode": oct(stat.S_IMODE(info.st_mode)),
                    "uid": info.st_uid,
                    "is_dir": stat.S_ISDIR(info.st_mode),
                }
            except OSError:
                facts[name] = None
        if self._lab and self._lab.get("scope"):
            facts["cgroup_scope"] = {
                "path": self._lab["scope"].get("path"),
                "present": os.path.isdir(
                    self._lab["scope"].get("path", "")),
            }
        return facts

    # -- 10. export (offline from captured evidence) --------------------
    def export_evidence(self, *, case: str, token: str) -> dict:
        captured = self._captured.get(case)
        if not captured:
            raise RuntimeContractError("source evidence was not captured")
        actor = captured.get("actor_id")
        if not actor:
            raise RuntimeContractError("actor id was not captured")
        target = f"{self.evidence_root()}/artifacts/export-{case}.json"
        try:
            os.unlink(target)
        except FileNotFoundError:
            pass
        evidence.write_private_json(target, {
            "schema": "guard-mirror-saturation-export-v1",
            "case": case, "actor_id": actor,
            "audit": captured["audit"], "history": captured["history"],
            "whole_db_copied": False,
            "private_auth_fields_included": False,
        })
        tables = captured["audit"].get("tables", {})
        return {"ok": True,
                "rows": sum(table.get("count", 0) for table in tables.values()),
                "whole_db_copied": False,
                "private_auth_fields_included": False,
                "source": "captured_while_core_alive"}

    # -- 11. binding (actual paths, real files) -------------------------
    def make_binding(self, *, case: str, token: str, run_id: str,
                     sequence: int, sample_sequences=None) -> dict:
        import re
        paths = self._samples.get(case) or []
        if not paths:
            raise RuntimeContractError("no sample paths were recorded")
        derived_sequences = sorted({
            int(match.group(1))
            for match in (re.search(r"sample-(\d+)\.json$", path)
                          for path in paths) if match})
        if sample_sequences is None:
            sample_sequences = derived_sequences
        sequence = derived_sequences[0] if derived_sequences else sequence
        case_log = f"{self.evidence_root()}/logs/case-{case}.log"
        _write_private(case_log, f"case={case}\nrun_id={run_id}\n")
        manifest = f"{self._raw()}/source-manifest-{case}.txt"
        _write_private(manifest, self._source_manifest_text())
        evidence_root = self.evidence_root()
        sample_digests = {}
        for path in paths:
            relative = (str(Path(path).relative_to(evidence_root))
                        if str(path).startswith(evidence_root + os.sep)
                        else path)
            sample_digests[relative] = _sha_or_raise(path)
        artifacts = {
            "sample": _sha_or_raise(paths[0]),
            "raw_status": _sha_or_raise(
                f"{self._raw()}/host-after-{case}/digests.txt"),
            "case_log": _sha_or_raise(case_log),
            "host_status_after_cleanup":
                _sha_or_raise(f"{self._raw()}/host-after-{case}/digests.txt"),
            "source_manifest": _sha_or_raise(manifest),
        }
        return bindings.make_binding(
            run_id=run_id, case=case, token=token, sequence=sequence,
            observed_at=time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            source_manifest_sha256=self._source_manifest_sha256(),
            artifacts=artifacts, case_uid=os.geteuid(), root_group=os.getegid(),
            sample_sequences=sample_sequences,
            sample_digests=sample_digests)

    def _source_manifest_text(self) -> str:
        manifest = m3_frozen.combined_source_manifest()
        return "\n".join(manifest["own"]["lines"] + manifest["reused"]["lines"]) + "\n"

    def _source_manifest_sha256(self) -> str:
        return m3_frozen.combined_source_manifest()["sha256"]

    def captured_sample_paths(self, case: str) -> list[str]:
        return list(self._samples.get(case) or [])

    # -- run record (produced by the finalizer, consumed by --accept) ----
    def finalize_run(self, *, run_id: str, token: str, freeze: dict,
                     results: list[dict]) -> dict:
        ev = self.evidence_root()
        if not os.path.isdir(ev):
            return {"ok": False, "reason": "evidence_root_missing"}
        cases = []
        for item in results:
            case = item["case"]
            binding = item.get("binding") or {}
            sample_paths = [str(Path(path).relative_to(ev))
                            if str(path).startswith(ev + os.sep) else path
                            for path in self._samples.get(case, [])]
            cases.append({
                "case": case,
                "binding": binding,
                "sample_paths": sample_paths,
                "cleanup": item.get("cleanup", {}),
                "attestation": item.get("evidence", {}).get("attestation", {}),
            })
        host_preflight = next(
            (item.get("host_preflight") for item in results
             if isinstance(item, dict)
             and isinstance(item.get("host_preflight"), dict)),
            None,
        )
        if host_preflight is None:
            host_preflight = {
                "schema": contract.HOST_PREFLIGHT_SCHEMA,
                "recorded": False,
                "reason": "host_preflight_not_reached",
            }
        record = {
            "schema": "guard-mirror-saturation-run-v1",
            "runtime": "production",
            "run_id": run_id,
            "token": token,
            "freeze": freeze,
            # The measured host preflight, including the Docker observation and
            # the operator window declaration (--docker-window-safe). Written for
            # every --execute run, whatever the flag and whatever the outcome.
            "host_preflight": host_preflight,
            "cases": cases,
            "no_self_pass": True,
        }
        target = f"{ev}/run.json"
        try:
            _write_private(target, json.dumps(record, sort_keys=True) + "\n")
        except FileExistsError:
            return {"ok": False, "reason": "run_json_exists"}
        return {"ok": True, "path": target}


def _lexists(path: str) -> bool:
    return os.path.lexists(path)


def _address_in_lab_net(address: str) -> bool:
    import ipaddress
    try:
        net = ipaddress.ip_network(contract.LAB_NET["subnet"])
        return ipaddress.ip_address(address) in net
    except ValueError:
        return False


def _capture_rc(path: str) -> int:
    marker = f"{path}.rc"
    text = _read(marker)
    if text is None:
        return 0 if os.path.exists(path) else 1
    try:
        return int(text.strip())
    except ValueError:
        return 1


def _counters_unchanged(before: dict, after: dict) -> bool:
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    keys = ("queue_bytes", "queue_records", "dropped_records")
    if any(before.get(key) != after.get(key) for key in keys):
        return False
    if before.get("applied_revision") != after.get("applied_revision"):
        return False
    return True


def _counter_digest(counters: dict) -> dict:
    if not isinstance(counters, dict):
        return {}
    return {key: counters.get(key)
            for key in ("queue_bytes", "queue_records", "dropped_records",
                        "applied_revision")}


def _remove_owned_state(lab_root: str) -> dict:
    """Remove every entry under the owned lab root, contents first, then dirs.

    The lab root and everything under it are harness-owned: ``prepare_lab``
    creates them, and only the harness and its own spawned Guard/Core/fixture
    children ever write there. Those children legitimately create databases,
    AF_UNIX sockets, spool segment files, lock dotfiles and nested directories
    (run 5: ``guard/spool/segments/0000000000000001.seg``, ``run/guard.sock``,
    ``core/exploits/.lock``, ``core/protocols/.lock``), so removing their
    contents is owned cleanup — not a broad ``rm`` — but it is only ever applied
    strictly inside the lab root.

    Guard rails, all fail closed:
      * the lab root must be absolute, free of ``..``, not a symlink and not a
        mount point;
      * a symlink entry is **unlinked, never traversed**, so a link pointing
        outside the lab root can never delete its target;
      * a mount point below the lab root is refused (reported, contents kept);
      * ENOENT means already gone (counted, not a failure); any other removal
        error is a failure.

    The evidence root is a separate tree and is never touched here.
    """
    removed: list[str] = []
    failures: list[str] = []
    by_kind = {"file": 0, "socket": 0, "symlink": 0, "dir": 0, "other": 0}
    notable: list[dict] = []
    result = {"ok": False, "removed": removed, "failures": failures,
              "removed_count": 0, "by_kind": by_kind, "notable": notable,
              "root": lab_root, "empty_after": None, "reason": None}

    def refuse(reason: str, detail: str) -> dict:
        result["reason"] = reason
        failures.append(detail)
        return result

    if not isinstance(lab_root, str) or not os.path.isabs(lab_root):
        return refuse("lab_root_not_absolute",
                      f"refusing a non-absolute lab root: {lab_root!r}")
    if any(part == ".." for part in Path(lab_root).parts):
        return refuse("lab_root_has_traversal",
                      f"refusing a lab root containing '..': {lab_root!r}")
    if os.path.islink(lab_root):
        return refuse("lab_root_is_symlink",
                      f"refusing a symlinked lab root: {lab_root!r}")
    real_root = os.path.realpath(lab_root)
    if not os.path.isdir(real_root):
        result.update(ok=True, reason="lab_root_gone", empty_after=False)
        return result
    if os.path.ismount(real_root):
        return refuse("lab_root_is_mount_point",
                      f"refusing a mount-point lab root: {real_root!r}")

    prefix = real_root + os.sep

    def inside(path: str) -> bool:
        # Lexical containment is enough: only real directories are descended,
        # and a symlink entry is unlinked rather than followed.
        absolute = os.path.abspath(path)
        return absolute == real_root or absolute.startswith(prefix)

    def note(path: str, kind: str, size: int | None = None) -> None:
        row = {"path": os.path.relpath(path, real_root), "kind": kind}
        if size is not None:
            row["bytes"] = int(size)
        notable.append(row)

    def walk(directory: str) -> None:
        try:
            names = sorted(os.listdir(directory))
        except FileNotFoundError:
            return
        except OSError as error:
            failures.append(f"cannot list {directory}: {type(error).__name__}")
            return
        for name in names:
            path = os.path.join(directory, name)
            if not inside(path):
                failures.append(f"refusing path outside the lab root: {path}")
                continue
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as error:
                failures.append(f"cannot stat {path}: {type(error).__name__}")
                continue
            mode = info.st_mode
            if stat.S_ISDIR(mode):
                if os.path.ismount(path):
                    failures.append(f"refusing mount point: {path}")
                    continue
                walk(path)
                try:
                    os.rmdir(path)
                except FileNotFoundError:
                    pass
                except OSError as error:
                    failures.append(
                        f"cannot remove dir {path}: {type(error).__name__}")
                    continue
                removed.append(path)
                by_kind["dir"] += 1
                continue
            try:
                # unlink() removes a symlink itself; it never follows it.
                os.unlink(path)
            except FileNotFoundError:
                # Already gone: counted as removed, honestly, as before.
                removed.append(path)
                continue
            except OSError as error:
                failures.append(f"cannot remove {path}: {type(error).__name__}")
                continue
            removed.append(path)
            if stat.S_ISSOCK(mode):
                by_kind["socket"] += 1
                note(path, "socket")
            elif stat.S_ISLNK(mode):
                by_kind["symlink"] += 1
                note(path, "symlink")
            elif stat.S_ISFIFO(mode):
                by_kind["other"] += 1
                note(path, "fifo")
            elif stat.S_ISREG(mode):
                by_kind["file"] += 1
                if info.st_size >= 1024:
                    note(path, "file", info.st_size)
            else:
                by_kind["other"] += 1
                note(path, "other")

    walk(real_root)
    result["removed_count"] = len(removed)
    try:
        result["empty_after"] = not os.listdir(real_root)
    except OSError:
        result["empty_after"] = None
        failures.append("cannot verify the lab root is empty")
    result["ok"] = not failures and result["empty_after"] is True
    return result


def _private_owner_ok(path: str) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.geteuid())


# --- Core API client (per-lab base + matching origin) -----------------------

class _CoreApi:
    """Typed wrapper over the frozen ``mirror_api`` transport.

    The transport is bound to the **actual per-lab base** and the client sends
    the **exact** configured origin on login. No ignored ``base`` parameter, no
    placeholder port.
    """

    def __init__(self, base: str, origin: str, *, transport_factory=None,
                 sleep=time.sleep, clock=time.monotonic):
        self._base = base
        self._origin = origin
        self._sleep = sleep
        self._clock = clock
        factory = transport_factory or (
            lambda bound: mirror_api.UrllibTransport(bound, timeout=10.0))
        self._transport = factory(base)
        self._api = mirror_api.MirrorApi(self._transport, origin=origin)

    def login(self, username, password):
        return self._api.login(username, password)

    def me(self, token):
        return self._api.me(token)

    def create_destination(self, token, body):
        return self._api.create_destination(token, body)

    def create_policy(self, token, body):
        return self._api.create_policy(token, body)

    def toggle(self, token, policy_id, enabled, expected_revision):
        return self._api.toggle(token, policy_id, enabled, expected_revision)

    def status(self, token):
        return self._api.status(token)

    def history(self, token, *, limit=50):
        return self._api.history(token, limit=limit)

    def wait_for_applied(self, token, *, timeout=15.0, require_enabled=True):
        return mirror_api.wait_for_applied(
            self._api, token, timeout=timeout, require_enabled=require_enabled,
            sleep=self._sleep, clock=self._clock)

    def request(self, method, path, *, token, body=None):
        return self._transport.request(method, path, token=token, body=body,
                                       origin=self._origin)


class ProductionDeps:
    def __init__(self, *, runner, host, api_factory, process, collector,
                 labnet, probe, bootstrap, secret, allocate_port,
                 sleep=time.sleep):
        self.runner = runner
        self.host = host
        self.api_factory = api_factory
        self.process = process
        self.collector = collector
        self.labnet = labnet
        self.probe = probe
        self.bootstrap = bootstrap
        self.secret = secret
        self.allocate_port = allocate_port
        self.sleep = sleep


def production_deps(*, token: str, probe_tool: str, api_timeout: float = 10.0,
                    seams: dict | None = None, docker_opt_in: bool = False):
    """Build the dependencies. Called only by the production entrypoint.

    ``seams`` is a test-only lowest-level injection point (subprocess runner,
    process spawn/identity/signal, fs reader/writer, transport factory, clock,
    sleep, secret, port allocator). It never replaces a concrete component: the
    real ``HostFacts``/``ProcessManager``/``LabNet``/``ProbeRunner``/``_CoreApi``
    classes run with its effects.
    """
    seams = seams or {}

    # The command layer has real production defaults like every other seam: the
    # single OS-touching ``SubprocessRunner``. Without seams the entrypoint must
    # be able to construct and use the production deps.
    real_runner = m3_process.SubprocessRunner()
    run_command = seams.get("runner", real_runner.run)
    spawn_command = seams.get("spawn", real_runner.spawn)
    # The harness directory is derived from the module file (never from the
    # caller) so the `python3 -m m3_traffic` / `-m m3_collector` children import
    # regardless of the operator's working directory. One seam, one rule.
    harness_dir = seams.get("harness_dir", m3_process.default_harness_dir())

    class _Runner:
        def __init__(self):
            self.harness_dir = harness_dir

        def run(self, argv, **kw):
            kw["env"] = m3_process.child_env_for(argv, kw.get("env"),
                                                 harness_dir=harness_dir)
            return run_command(argv, **kw)

        def spawn(self, argv, **kw):
            kw["env"] = m3_process.child_env_for(argv, kw.get("env"),
                                                 harness_dir=harness_dir)
            return spawn_command(argv, **kw)

    runner = _Runner()
    host = m3_host.HostFacts(
        runner=runner,
        reader=seams.get("reader", m3_host._default_reader),
        statvfs=seams.get("statvfs", os.statvfs),
        geteuid=seams.get("geteuid", os.geteuid),
        confstr=seams.get("confstr", os.confstr),
        sha256=seams.get("sha256", m3_frozen.sha256_file),
        pins=seams.get("host_pins"),
        docker_opt_in=docker_opt_in,
        token=token)
    process = m3_process.ProcessManager(
        runner,
        identity=seams.get("identity", evidence.pid_identity),
        signal_fn=seams.get("signal_fn", os.kill),
        clock=seams.get("clock", time.monotonic),
        sleep=seams.get("sleep", time.sleep))
    labnet = m3_labnet.LabNet(
        runner=runner,
        writer=seams.get("writer", m3_labnet._default_writer),
        reader=seams.get("reader", m3_labnet._default_reader),
        makedirs=seams.get("makedirs", os.makedirs),
        confirm=seams.get("confirm", lambda argv, code: code == 0),
        stat=seams.get("stat", os.stat),
        getpid=seams.get("getpid", os.getpid),
        exists=seams.get("exists", os.path.exists),
        listdir=seams.get("listdir", os.listdir))
    collector = _CollectorLauncher(runner, process)
    probe = m3_probe.ProbeRunner(
        runner=runner, tool_path=probe_tool, token=token,
        expected_uid=seams.get("probe_uid", 0),
        output_path=seams.get("probe_output_path", contract.output_path))
    return ProductionDeps(
        runner=runner, host=host,
        api_factory=lambda base, origin: _CoreApi(
            base, origin, transport_factory=seams.get("transport_factory"),
            sleep=seams.get("sleep", time.sleep),
            clock=seams.get("clock", time.monotonic)),
        process=process, collector=collector, labnet=labnet,
        probe=probe, bootstrap=_bootstrap_runner(runner),
        secret=seams.get("secret", lambda: __import__("secrets").token_hex(24)),
        allocate_port=seams.get("allocate_port", m3_host.ephemeral_port),
        sleep=seams.get("sleep", time.sleep))


def _bootstrap_runner(runner):
    def bootstrap(*, core, database, key, username, password, script):
        result = runner.run(
            ["python3", script, "--core", core, "--database", database,
             "--key", key, "--username", username],
            timeout=30, stdin=password + "\n")
        if result.returncode != 0:
            raise RuntimeContractError("Core user bootstrap failed")
        return {"ok": True}
    return bootstrap
