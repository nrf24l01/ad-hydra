#!/usr/bin/env python3
"""Independent acceptance evaluator.

It reads a finished evidence root and recomputes what it can: the exact SHA-256
of every sample file, the actual approved schema, the provenance/binding links,
the common freeze tuple and the attestation raw hashes. It refuses a synthetic
fixture, a tampered sample, a historical binding or a tree that is not under the
production root.

It cannot re-run the probe, so a PASS is bounded to "the recorded evidence is
internally consistent and production-shaped"; it is not a new measurement.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import m3_bindings as bindings
import m3_contract as contract
import m3_evidence as evidence
import m3_frozen
import m3_samples as samples

PASS = "PASS"
FAIL = "FAIL"
NOT_RUN = "NOT RUN"

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_NOT_RUN = 3


def gate(name: str, status: str, detail: dict | None = None) -> dict:
    return {"name": name, "status": status, "detail": detail or {}}


def _verdict(gates: list[dict]) -> tuple[str, int]:
    if any(item["status"] == FAIL for item in gates):
        return FAIL, EXIT_FAIL
    if any(item["status"] == NOT_RUN for item in gates):
        return NOT_RUN, EXIT_NOT_RUN
    return PASS, EXIT_PASS


def _inside_root(path: str, root: str) -> bool:
    """True only for a path strictly inside the production root."""
    root = str(root).rstrip(os.sep)
    resolved = str(Path(path).resolve())
    return resolved == root or resolved.startswith(root + os.sep)


def _load_run(ev: Path) -> dict | None:
    path = ev / "run.json"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def evaluate(root: str, *, production_root: str = "/root") -> dict:
    ev = Path(root).resolve()
    gates: list[dict] = []
    run = _load_run(ev)
    if run is None:
        gates.append(gate("run_record", NOT_RUN, {"reason": "run.json missing"}))
        verdict, code = _verdict(gates)
        return {"verdict": verdict, "exit_code": code, "gates": gates}

    marker_ok = run.get("runtime") == "production"
    gates.append(gate("production_marker", PASS if marker_ok else FAIL, {
        "runtime": run.get("runtime"),
        "note": "a synthetic fixture backend can never be a runtime PASS",
    }))
    root_ok = _inside_root(str(ev), str(Path(production_root).resolve()))
    gates.append(gate("production_root", PASS if root_ok else NOT_RUN, {
        "evidence_root": str(ev), "production_root": production_root,
    }))

    token = run.get("token")
    try:
        contract.validate_token(token)
        token_ok = True
    except ValueError:
        token_ok = False
    gates.append(gate("token", PASS if token_ok else FAIL, {}))

    cases = run.get("cases")
    if not isinstance(cases, list) or len(cases) != len(contract.CASES):
        gates.append(gate("case_count", FAIL,
                          {"cases": len(cases) if isinstance(cases, list) else None}))
        verdict, code = _verdict(gates)
        return {"verdict": verdict, "exit_code": code, "gates": gates}

    bindings_rows = []
    sample_problems: list[str] = []
    attestation_problems: list[str] = []
    cleanup_problems: list[str] = []
    seen_sequences: list[int] = []
    missing_bindings: list[str] = []
    for item in cases:
        case = item.get("case")
        binding = item.get("binding")
        if isinstance(binding, dict) and binding:
            bindings_rows.append(binding)
        else:
            # A case that produced no binding (NOT RUN) must not crash --accept.
            binding = None
            missing_bindings.append(str(case))
        for relative in item.get("sample_paths", []):
            path = (ev / relative).resolve()
            if not str(path).startswith(str(ev) + os.sep):
                sample_problems.append(
                    f"{case}: sample path escapes the evidence root: {relative}")
                continue
            try:
                raw = path.read_bytes()
            except OSError:
                sample_problems.append(f"{case}: sample missing {relative}")
                continue
            digest = m3_frozen.sha256_file_bytes(raw)
            per_path = (binding or {}).get("sample_digests") or {}
            expected = per_path.get(relative)
            if expected is None:
                # Fall back to the single sample digest only for the case's
                # first (binding-sequence) sample.
                if relative == (f"artifacts/mirror-status/"
                                f"sample-{(binding or {}).get('sequence')}.json"):
                    expected = (binding or {}).get("artifacts", {}).get("sample")
            if expected == "0" * 64 or not expected:
                sample_problems.append(f"{case}: zero/fabricated sample digest")
                continue
            if expected != digest:
                sample_problems.append(f"{case}: sample hash mismatch {relative}")
                continue
            # Per-path sequence from the filename; never the case's lowest
            # binding sequence for every sample.
            import re
            match = re.search(r"sample-(\d+)\.json$", relative)
            if not match:
                sample_problems.append(
                    f"{case}: sample filename has no sequence: {relative}")
                continue
            sequence = int(match.group(1))
            boundary = set((binding or {}).get("sample_sequences") or [])
            if boundary and sequence not in boundary:
                sample_problems.append(
                    f"{case}: sample sequence {sequence} is not bound")
                continue
            try:
                parsed, _ = samples.parse_sample(
                    raw, expected_token=token, expected_sequence=sequence)
            except samples.SampleError as error:
                sample_problems.append(f"{case}: {error}")
                continue
            if parsed["provenance"]["probe_binary_sha256"] != contract.PROBE_SHA256:
                sample_problems.append(f"{case}: probe is not the approved hash")
            if not parsed["request_socket_path"].startswith("/root/"):
                sample_problems.append(f"{case}: sample path is not /root")
            for role, value in ((binding or {}).get("artifacts") or {}).items():
                if value == "0" * 64:
                    sample_problems.append(
                        f"{case}: fabricated zero digest for {role}")
            seen_sequences.extend(
                sequence_value for sequence_value in
                (binding or {}).get("sample_sequences", []))
        cleanup = item.get("cleanup") or {}
        if cleanup.get("ok") is not True or not cleanup.get("verify"):
            cleanup_problems.append(f"{case}: cleanup is not verified")
        attestation = item.get("attestation") or {}
        problems = bindings.validate_host_attestation(attestation)
        raw_files = attestation.get("raw_files")
        if isinstance(raw_files, dict) and raw_files:
            escaped = [role for role, p in raw_files.items()
                       if not str(Path(p).resolve()).startswith(str(ev) + os.sep)]
            if escaped:
                problems.append(f"attestation raw files escape the root: {escaped}")
                raw_files = {}
        if isinstance(raw_files, dict) and raw_files:
            try:
                actual = evidence.file_hashes(raw_files)
            except OSError:
                actual = {}
                problems.append("a raw attestation file is missing")
            for role, digest in actual.items():
                if attestation.get("artifact_files", {}).get(role) != digest:
                    problems.append(f"raw artifact {role} hash mismatch")
        else:
            problems.append("attestation has no raw file paths")
        attestation_problems.extend(f"{case}: {problem}" for problem in problems)

    gates.append(gate("samples", PASS if not sample_problems else FAIL,
                      {"problems": sample_problems}))
    gates.append(gate("attestation",
                      PASS if not attestation_problems else FAIL,
                      {"problems": attestation_problems}))
    gates.append(gate("cleanup", PASS if not cleanup_problems else FAIL,
                      {"problems": cleanup_problems}))
    if len(set(seen_sequences)) != len(seen_sequences):
        gates.append(gate("global_sequences", FAIL,
                          {"reason": "sample sequences are not globally unique"}))
    else:
        gates.append(gate("global_sequences", PASS,
                          {"sequences": len(seen_sequences)}))

    freeze = run.get("freeze")
    if not isinstance(freeze, dict):
        manifest = m3_frozen.combined_source_manifest()
        freeze = bindings.make_freeze(
            run_id=run.get("run_id"), schema=bindings.BINDING_SCHEMA,
            job_root=str(ev.parent), case_count=len(contract.CASES),
            opened_at="1970-01-01T00:00:00.000Z",
            source_manifest_sha256=manifest["sha256"],
        )
    run_set_problems = bindings.validate_run_set(bindings_rows, freeze=freeze)
    gates.append(gate("run_set", PASS if not run_set_problems else FAIL,
                      {"problems": run_set_problems}))
    if missing_bindings:
        gates.append(gate("case_bindings", NOT_RUN,
                          {"cases_without_binding": missing_bindings}))
    gates.append(_host_preflight_gate(run))

    verdict, code = _verdict(gates)
    return {"verdict": verdict, "exit_code": code, "gates": gates}


def _host_preflight_gate(run: dict) -> dict:
    """Audit the persisted host preflight, including the Docker window.

    It never re-runs the observation: it checks that the recorded decision is
    internally consistent with the recorded container list, so a PASS over a
    standing unrelated lab without the operator declaration, or a PASS with a
    Hydra container, is refused.
    """
    record = run.get("host_preflight")
    if not isinstance(record, dict):
        return gate("host_preflight_recorded", NOT_RUN, {
            "reason": "host_preflight is missing from run.json",
            "note": "the Docker window decision cannot be audited",
        })
    if record.get("recorded") is False:
        return gate("host_preflight_recorded", NOT_RUN, {
            "reason": record.get("reason") or "host_preflight not recorded",
        })
    problems: list[str] = []
    if record.get("schema") != contract.HOST_PREFLIGHT_SCHEMA:
        problems.append("host_preflight schema is not the recorded schema")
    if "cgroup_dir" not in record:
        problems.append("host_preflight has no cgroup_dir")
    if type(record.get("cgroup_delegated")) is not bool:
        problems.append("host_preflight has no boolean cgroup_delegated")
    docker_gate = record.get("docker_gate")
    containers: list = []
    declared = None
    truncated = None
    status = None
    if not isinstance(docker_gate, dict):
        problems.append("host_preflight has no host_no_docker_conflict gate")
    else:
        status = docker_gate.get("status")
        detail = docker_gate.get("detail")
        if not isinstance(detail, dict):
            problems.append("the docker gate has no detail")
            detail = {}
        containers = detail.get("observed_containers")
        if not isinstance(containers, list):
            problems.append("the docker gate has no observed container list")
            containers = []
        declared = detail.get("operator_declared_window_safe")
        truncated = detail.get("observed_truncated")
        if type(declared) is not bool:
            problems.append("the docker gate has no boolean window declaration")
        hydra = detail.get("hydra_containers") or []
        if status not in (PASS, FAIL, NOT_RUN):
            problems.append("the docker gate status is not PASS/FAIL/NOT RUN")
        if hydra and status != FAIL:
            problems.append(
                "a Hydra container was observed but the gate is not FAIL")
        if status == PASS and containers and declared is not True:
            problems.append(
                "a standing container list passed without the operator "
                "window declaration")
        if declared is True and containers and not detail.get(
                "operator_assertion"):
            problems.append(
                "the operator declaration has no recorded assertion")
    return gate("host_preflight_recorded", FAIL if problems else PASS, {
        "problems": problems,
        "docker_gate_status": status,
        "observed_count": len(containers),
        "observed_truncated": truncated,
        "operator_declared_window_safe": declared,
        "cgroup_delegated": record.get("cgroup_delegated"),
        "cgroup_dir_source": record.get("cgroup_dir_source"),
    })


def summary(verdict: dict) -> str:
    lines = [f"acceptance: {verdict['verdict']} (exit {verdict['exit_code']})"]
    for item in verdict["gates"]:
        lines.append(f"  {item['name']}: {item['status']}")
        if item["name"] == "host_preflight_recorded":
            detail = item.get("detail") or {}
            lines.append(
                "    docker window: "
                f"{detail.get('docker_gate_status')} "
                f"observed={detail.get('observed_count')} "
                f"declared_safe={detail.get('operator_declared_window_safe')}")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root")
    parser.add_argument("--production-root", default="/root")
    args = parser.parse_args(argv)
    verdict = evaluate(args.root, production_root=args.production_root)
    print(summary(verdict))
    return verdict["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
