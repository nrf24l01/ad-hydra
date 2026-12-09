#!/usr/bin/env python3
"""Run bindings, freeze tuple and observation identity for the M3 harness.

A sample is only usable when it is bound to the *actual* run that produced it:
the same run id, the same schema, the same job root, the same token, the derived
lab/evidence roots, the exact source manifest and the exact raw artifact bytes.
The binding is a pure record builder/validator; it opens nothing.

This closes the earlier "old collector E1 common-run sidecar mixes reports"
failure: a report that carries a different run id, schema, job root or source
manifest is refused, and the four cases must share one freeze tuple.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import m3_contract as contract

RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
BINDING_SCHEMA = "guard-mirror-saturation-binding-v1"
FREEZE_SCHEMA = "guard-mirror-saturation-freeze-v1"
ATTESTATION_SCHEMA = "guard-mirror-saturation-host-attestation-v1"

REQUIRED_ARTIFACTS = (
    "sample",
    "raw_status",
    "case_log",
    "host_status_after_cleanup",
    "source_manifest",
)


class BindingError(ValueError):
    """A binding that cannot prove which run produced the sample."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BindingError(message)


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_freeze(*, run_id: str, schema: str, job_root: str,
                case_count: int = 4, opened_at: str,
                source_manifest_sha256: str) -> dict:
    _require(bool(RUN_ID_RE.match(run_id or "")), "invalid run_id")
    _require(schema == BINDING_SCHEMA, "invalid binding schema")
    _require(os.path.isabs(job_root), "job_root must be absolute")
    _require(case_count == len(contract.CASES), "freeze must cover four cases")
    _require(bool(re.match(r"^[0-9a-f]{64}$", source_manifest_sha256 or "")),
             "source manifest must be a 64-hex digest")
    return {
        "schema": FREEZE_SCHEMA,
        "run_id": run_id,
        "binding_schema": schema,
        "job_root": job_root,
        "case_count": case_count,
        "opened_at": opened_at,
        "source_manifest_sha256": source_manifest_sha256,
        "cases": list(contract.CASES),
    }


def make_binding(*, run_id: str, case: str, token: str, sequence: int,
                 observed_at: str, source_manifest_sha256: str,
                 artifacts: dict[str, str], case_uid: int,
                 root_group: int = 0,
                 sample_sequences: list[int] | None = None,
                 sample_digests: dict[str, str] | None = None) -> dict:
    """Build one sample binding from already-computed artifact digests.

    ``artifacts`` maps the required artifact role to the SHA-256 of the exact
    bytes that were produced. The caller must compute those digests from the
    real files; this function never invents a digest.
    """
    _require(case in contract.CASES, f"unknown case {case!r}")
    contract.validate_token(token)
    _require(bool(RUN_ID_RE.match(run_id or "")), "invalid run_id")
    _require(type(sequence) is int and 0 <= sequence <= contract.SEQUENCE_MAX,
             "invalid sequence")
    _require(type(case_uid) is int and case_uid >= 0, "invalid case uid")
    _require(type(root_group) is int and root_group >= 0, "invalid root group")
    _require(bool(re.match(r"^[0-9a-f]{64}$", source_manifest_sha256 or "")),
             "source manifest must be a 64-hex digest")
    missing = [role for role in REQUIRED_ARTIFACTS if role not in artifacts]
    _require(not missing, f"missing artifact roles {missing}")
    for role, digest in artifacts.items():
        _require(bool(re.match(r"^[0-9a-f]{64}$", digest or "")),
                 f"artifact {role} is not a 64-hex digest")
    if sample_sequences is None:
        sample_sequences = [sequence]
    _require(
        isinstance(sample_sequences, list) and sample_sequences
        and all(type(item) is int and 0 <= item <= contract.SEQUENCE_MAX
                for item in sample_sequences),
        "sample_sequences must be a non-empty list of 0..999 integers",
    )
    _require(
        sample_sequences == sorted(sample_sequences)
        and len(set(sample_sequences)) == len(sample_sequences),
        "sample_sequences must be unique and ascending",
    )
    _require(all(item >= sequence for item in sample_sequences),
             "every sample sequence must be at or above the case base")
    sample_digests = dict(sample_digests or {})
    for path, digest in sample_digests.items():
        _require(bool(re.match(r"^[0-9a-f]{64}$", digest or "")),
                 f"sample digest for {path} is not 64-hex")
    return {
        "schema": BINDING_SCHEMA,
        "run_id": run_id,
        "case": case,
        "token": token,
        "lab_root": contract.lab_root(token),
        "evidence_root": contract.evidence_root(token),
        "socket_path": contract.socket_path(token),
        "output_path": contract.output_path(token, sequence),
        "sequence": sequence,
        "sample_sequences": list(sample_sequences),
        "sample_digests": dict(sorted(sample_digests.items())),
        "observed_at": observed_at,
        "source_manifest_sha256": source_manifest_sha256,
        "artifacts": dict(sorted(artifacts.items())),
        "case_uid": case_uid,
        "root_group": root_group,
        "dedupe_key": None,  # filled by dedupe_observations from realpaths
    }


def validate_binding(binding: dict, *, freeze: dict,
                     expected_artifacts: dict[str, str] | None = None) -> list[str]:
    """Return every binding problem. Empty means the binding is usable."""
    problems: list[str] = []
    if not isinstance(binding, dict):
        return ["binding is not an object"]
    if binding.get("schema") != BINDING_SCHEMA:
        problems.append("binding schema mismatch")
    if binding.get("run_id") != freeze.get("run_id"):
        problems.append("run_id does not match the frozen run")
    if binding.get("case") not in freeze.get("cases", []):
        problems.append("case is not in the frozen case set")
    token = binding.get("token")
    try:
        contract.validate_token(token)
    except ValueError:
        problems.append("invalid token")
        return problems
    if binding.get("lab_root") != contract.lab_root(token):
        problems.append("lab_root is not derived from the token")
    if binding.get("evidence_root") != contract.evidence_root(token):
        problems.append("evidence_root is not derived from the token")
    if binding.get("socket_path") != contract.socket_path(token):
        problems.append("socket_path is not derived from the token")
    sequence = binding.get("sequence")
    try:
        expected_output = contract.output_path(token, sequence)
    except ValueError:
        problems.append("invalid sequence")
        expected_output = None
    if expected_output is not None and binding.get("output_path") != expected_output:
        problems.append("output_path is not the derived sample-<seq>.json")
    if binding.get("source_manifest_sha256") != freeze.get(
        "source_manifest_sha256"
    ):
        problems.append("source manifest does not match the frozen manifest")
    if not isinstance(binding.get("observed_at"), str) or not binding[
        "observed_at"
    ]:
        problems.append("observed_at is missing")
    artifacts = binding.get("artifacts")
    if not isinstance(artifacts, dict):
        problems.append("artifacts is not an object")
        return problems
    missing = [role for role in REQUIRED_ARTIFACTS if role not in artifacts]
    if missing:
        problems.append(f"missing required artifacts {missing}")
    for role, digest in artifacts.items():
        if not isinstance(digest, str) or not re.match(r"^[0-9a-f]{64}$", digest):
            problems.append(f"artifact {role} is not a 64-hex digest")
    if expected_artifacts is not None:
        for role, digest in expected_artifacts.items():
            if artifacts.get(role) != digest:
                problems.append(f"artifact {role} does not match the actual bytes")
    # A case may use a fresh UID/root group. The current Team2 lab is root/root,
    # but the acceptance must not forbid a per-case fresh identity.
    if type(binding.get("case_uid")) is not int or binding["case_uid"] < 0:
        problems.append("case_uid must be a non-negative integer")
    if type(binding.get("root_group")) is not int or binding["root_group"] < 0:
        problems.append("root_group must be a non-negative integer")
    sample_sequences = binding.get("sample_sequences")
    if not isinstance(sample_sequences, list) or not sample_sequences:
        problems.append("sample_sequences must be a non-empty list")
    else:
        if any(type(item) is not int for item in sample_sequences):
            problems.append("sample_sequences must be integers")
        elif sample_sequences != sorted(sample_sequences):
            problems.append("sample_sequences are not ascending")
        elif len(set(sample_sequences)) != len(sample_sequences):
            problems.append("sample_sequences are not unique within the case")
        elif type(sequence) is int and any(
            item < sequence for item in sample_sequences
        ):
            problems.append("a sample sequence is below the case base")
    return problems


def validate_run_set(bindings: list[dict], *, freeze: dict) -> list[str]:
    """All four cases, one freeze tuple, no historical or duplicate mix."""
    problems: list[str] = []
    if len(bindings) != len(contract.CASES):
        problems.append(
            f"expected {len(contract.CASES)} case bindings, got {len(bindings)}"
        )
    cases = [binding.get("case") for binding in bindings]
    if sorted(cases) != sorted(contract.CASES):
        problems.append("case set is not exactly the four required cases")
    if len(set(cases)) != len(cases):
        problems.append("duplicate case binding")
    run_ids = {binding.get("run_id") for binding in bindings}
    schemas = {binding.get("schema") for binding in bindings}
    manifests = {binding.get("source_manifest_sha256") for binding in bindings}
    if run_ids != {freeze.get("run_id")}:
        problems.append("case bindings do not share the frozen run id")
    if schemas != {BINDING_SCHEMA}:
        problems.append("case bindings do not share one binding schema")
    if manifests != {freeze.get("source_manifest_sha256")}:
        problems.append("case bindings do not share the frozen source manifest")
    for binding in bindings:
        problems.extend(
            f"{binding.get('case')}: {problem}"
            for problem in validate_binding(binding, freeze=freeze)
        )
    sequences = [binding.get("sequence") for binding in bindings]
    if any(type(value) is not int for value in sequences):
        problems.append("a case sequence is not an integer")
    elif len(set(sequences)) != len(sequences):
        problems.append("case sample sequences are not unique")
    elif sequences != sorted(sequences):
        problems.append("case sample sequences are not ascending")
    # Global uniqueness across every case: a case-local grouping must not hide a
    # reused sample sequence.
    all_sequences: list[int] = []
    for binding in bindings:
        items = binding.get("sample_sequences")
        if isinstance(items, list):
            all_sequences.extend(item for item in items if type(item) is int)
    if all_sequences and len(set(all_sequences)) != len(all_sequences):
        problems.append(
            "sample sequences are not globally unique across the four cases"
        )
    if bindings and len(all_sequences) < len(bindings):
        problems.append("a case has no recorded sample sequence")
    return problems


def dedupe_observations(items: list[dict], *, realpath=os.path.realpath) -> dict:
    """Deduplicate real observation identities, never a synthetic injector.

    ``items`` each carry ``path`` (artifact path) and ``sequence``. Two paths
    that resolve to the same realpath, or a reused sequence, are duplicates.
    This is a component-level proof of the dedupe rule; it is not an M3 pass.
    """
    seen_paths: dict[str, dict] = {}
    seen_sequences: dict[int, dict] = {}
    duplicates: list[dict] = []
    accepted: list[dict] = []
    for item in items:
        path = item.get("path")
        sequence = item.get("sequence")
        if not isinstance(path, str) or type(sequence) is not int:
            duplicates.append({"reason": "malformed_observation", "item": item})
            continue
        real = realpath(path)
        if real in seen_paths:
            duplicates.append({
                "reason": "duplicate_realpath",
                "path": path,
                "realpath": real,
                "first_sequence": seen_paths[real]["sequence"],
                "sequence": sequence,
            })
            continue
        if sequence in seen_sequences:
            duplicates.append({
                "reason": "reused_sequence",
                "path": path,
                "sequence": sequence,
            })
            continue
        record = dict(item)
        record["realpath"] = real
        record["dedupe_key"] = hashlib.sha256(
            f"{real}:{sequence}".encode("utf-8")
        ).hexdigest()
        seen_paths[real] = record
        seen_sequences[sequence] = record
        accepted.append(record)
    sequences = [record["sequence"] for record in accepted]
    ascending = sequences == sorted(sequences) and len(set(sequences)) == len(
        sequences
    )
    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "ascending": ascending,
        "unique": len(accepted) == len(items),
        "component_proof_only": True,
        "not_an_m3_pass": True,
    }


def make_host_attestation(*, case: str, token: str, observed_at: str,
                          status_files: dict[str, str],
                          artifact_files: dict[str, str],
                          case_file_sha256: str,
                          time_file_sha256: str,
                          cleaned: bool,
                          raw_files: dict[str, str] | None = None,
                          host_status: dict | None = None) -> dict:
    """Operator-side attestation built AFTER cleanup from immutable raw files.

    It records the raw status/source/artifact/case/time hashes. It is not a
    before/after sample, and a raw self-PASS is never accepted as attestation.
    """
    _require(case in contract.CASES, "unknown case")
    contract.validate_token(token)
    _require(cleaned is True, "attestation is only valid after cleanup")
    for name, digest in {**status_files, **artifact_files,
                         "case_file": case_file_sha256,
                         "time_file": time_file_sha256}.items():
        _require(bool(re.match(r"^[0-9a-f]{64}$", digest or "")),
                 f"{name} is not a 64-hex digest")
    return {
        "schema": ATTESTATION_SCHEMA,
        "case": case,
        "token": token,
        "observed_at": observed_at,
        "status_files": dict(sorted(status_files.items())),
        "artifact_files": dict(sorted(artifact_files.items())),
        "case_file_sha256": case_file_sha256,
        "time_file_sha256": time_file_sha256,
        "raw_files": dict(sorted((raw_files or {}).items())),
        "host_status": host_status or {},
        "raw_self_pass": False,
        "before_file_reused_as_after": False,
        "cleaned": True,
    }


def validate_host_attestation(attestation: dict) -> list[str]:
    problems: list[str] = []
    if attestation.get("schema") != ATTESTATION_SCHEMA:
        problems.append("attestation schema mismatch")
    if attestation.get("case") not in contract.CASES:
        problems.append("attestation case is unknown")
    if attestation.get("cleaned") is not True:
        problems.append("attestation is not post-cleanup")
    if attestation.get("raw_self_pass") is not False:
        problems.append("a raw self-PASS is not attestation")
    if attestation.get("before_file_reused_as_after") is not False:
        problems.append("a before file was reused as after")
    if not attestation.get("status_files") or not attestation.get(
        "artifact_files"
    ):
        problems.append("attestation has no raw status/artifact hashes")
    if attestation.get("require_production"):
        if not attestation.get("raw_files"):
            problems.append("attestation has no raw file paths")
        status = attestation.get("host_status")
        if not isinstance(status, dict) or not status.get("before") or not status.get("after"):
            problems.append("attestation has no normalized host status")
    return problems


def file_digests(paths: dict[str, str]) -> dict[str, str]:
    """Hash actual files. The caller decides which paths are authoritative."""
    return {role: sha256_file(path) for role, path in sorted(paths.items())}


def path_identity(path: str | os.PathLike[str]) -> dict:
    info = os.lstat(path)
    return {
        "path": str(path),
        "realpath": os.path.realpath(path),
        "inode": info.st_ino,
        "device": info.st_dev,
        "mode": info.st_mode,
        "size": info.st_size,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mtime_ns": info.st_mtime_ns,
    }


def artifact_map_from_paths(paths: dict[str, str]) -> dict[str, dict]:
    """Bind each role to its path identity and actual bytes digest."""
    return {
        role: {"identity": path_identity(path), "sha256": sha256_file(path)}
        for role, path in sorted(paths.items())
    }
