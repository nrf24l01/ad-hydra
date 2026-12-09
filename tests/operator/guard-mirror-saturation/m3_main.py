#!/usr/bin/env python3
"""Production entrypoint for the M3 Guard mirror saturation harness.

The only runtime it can construct is the concrete
``m3_runtime.ProductionRuntime`` built by ``m3_runtime.production_deps``. There
is no ``--runtime``, ``--stub``, ``--probe-path``, ``--sha``, ``--bind``,
``--connect``, ``--endpoint`` or ``--url`` flag, and no caller-supplied
executable.

Execution is gated: ``--dry-run`` only prints the plan; ``--execute`` requires
uid 0 and the operator token in ``HYDRA_M3_OPERATOR_TOKEN``. The route and the
Team2 host are restored by the operator, not by this tool; nothing here attempts
a connectivity check.

The four frozen artifacts (Guard, Core, kernel object, example config) are
staged from ``HYDRA_M3_ARTIFACT_SOURCE/<relname>`` when that directory is set,
otherwise from each pin's documented default source; every artifact is verified
by SHA-256 before and after staging and a drift/miss fails closed.

Exit codes: 0 PASS, 1 FAIL, 2 refusal/usage, 3 NOT RUN.
"""

from __future__ import annotations

import argparse
import sys
import time

import m3_bindings as bindings
import m3_contract as contract
import m3_frozen

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_REFUSED = 2
EXIT_NOT_RUN = 3

OPERATOR_TOKEN_ENV = "HYDRA_M3_OPERATOR_TOKEN"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="M3 Guard mirror saturation harness (production entrypoint).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--token", required=True,
        help="lab token [A-Za-z0-9._-]{1,53}; the <=53 bound keeps the derived "
             "collector socket path within the product's 100-byte limit")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--job-root", required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--case", choices=list(contract.CASES), default=None)
    group.add_argument("--all", action="store_true")
    parser.add_argument("--timeout", type=float, default=0.0)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument(
        "--docker-window-safe", action="store_true",
        help="operator assertion that the standing containers observed by "
             "'docker ps' do not conflict with this run window. It never stops a "
             "container and never disables the observation; a running Hydra "
             "container still fails the gate. The assertion and the measured "
             "container list are persisted in run.json (host_preflight) for "
             "every --execute run")
    parser.add_argument("--accept", default=None,
                        help="evaluate a finished evidence root instead of running")
    return parser


def verify_production_inputs(*, environ=None) -> None:
    """Verify every reused pin BEFORE any root exec/import. Raises RuntimeError."""
    environ = environ if environ is not None else __import__("os").environ
    if environ.get("HYDRA_REPO_ROOT"):
        raise RuntimeError(
            "HYDRA_REPO_ROOT is a test-only seam and is refused in production"
        )
    try:
        verdict = m3_frozen.verify_reuse_closure()
        executables = m3_frozen.verify_reuse_executables()
    except Exception as error:  # noqa: BLE001 - any pin failure is a refusal
        raise RuntimeError(f"pin verification failed: {type(error).__name__}")
    if not verdict["ok"]:
        raise RuntimeError("reused helper closure does not match its pins: "
                           + "; ".join(verdict["problems"]))
    # A declared-volatile helper (uid_probe.py) drifting is a portability defect
    # for the parent to settle, not a refusal: its interface is intact and the
    # host-capture verification still runs on the real captures.
    if not executables["ok"]:
        raise RuntimeError("reused executable does not match its pin: "
                           + "; ".join(executables["problems"]))


def build_freeze(*, run_id: str, job_root: str, opened_at: str) -> dict:
    manifest = m3_frozen.combined_source_manifest()
    return bindings.make_freeze(
        run_id=run_id, schema=bindings.BINDING_SCHEMA, job_root=job_root,
        case_count=len(contract.CASES), opened_at=opened_at,
        source_manifest_sha256=manifest["sha256"],
    )


def _plan_text(token: str, run_id: str, job_root: str,
               cases: tuple[str, ...], *, docker_window_safe: bool = False) -> str:
    lines = [
        "dry-run: no process, socket, network or root operation is performed",
        f"token: {token}",
        f"run_id: {run_id}",
        f"job_root: {job_root}",
        f"lab_root: {contract.lab_root(token)}",
        f"evidence_root: {contract.evidence_root(token)}",
        "cases:",
    ]
    for index, case in enumerate(cases):
        lines.append(f"  {index}: {case} (sequence base {index * 20})")
    lines.append("sample sequences: one global monotonic allocator (never reused)")
    lines.append("execute requires uid 0 and " + OPERATOR_TOKEN_ENV
                 + " (presence-only accidental-run guard, not authentication)")
    lines.append("execute requires a bounded delegated cgroup; launch with:")
    lines.append("  " + contract.launch_command(token))
    lines.append("docker window declaration: "
                 + ("requested; recorded in run.json (host_preflight) only "
                    "when --execute runs"
                    if docker_window_safe else "not declared"))
    return "\n".join(lines)


def main(argv: list[str], *, geteuid=None, environ=None,
         _deps_factory=None) -> tuple[int, str]:
    import os
    geteuid = geteuid if geteuid is not None else os.geteuid
    environ = environ if environ is not None else os.environ
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return EXIT_REFUSED, "refused: invalid arguments"

    if args.accept:
        import m3_acceptance
        verdict = m3_acceptance.evaluate(args.accept)
        return verdict["exit_code"], m3_acceptance.summary(verdict)

    cases = (args.case,) if args.case else contract.CASES
    if args.dry_run and not args.execute:
        return EXIT_PASS, _plan_text(args.token, args.run_id, args.job_root,
                                     cases,
                                     docker_window_safe=args.docker_window_safe)
    if not args.execute:
        return EXIT_REFUSED, (
            "refused: choose --dry-run or --execute; there is no implicit run"
        )
    if geteuid() != 0:
        return EXIT_REFUSED, "refused: --execute requires root"
    token = environ.get(OPERATOR_TOKEN_ENV)
    if not token:
        return EXIT_REFUSED, (
            "refused: --execute requires the operator token in "
            + OPERATOR_TOKEN_ENV
        )
    try:
        verify_production_inputs(environ=environ)
    except Exception as error:  # noqa: BLE001 - any pin failure is a refusal
        return EXIT_REFUSED, f"refused: {error}"

    if _deps_factory is not None and not __debug__:
        return EXIT_REFUSED, "refused: dependency injection requires debug builds"

    import m3_runtime
    import m3_runner
    factory = _deps_factory if _deps_factory is not None else (
        lambda **kwargs: m3_runtime.production_deps(**kwargs))
    deps = factory(token=args.token, probe_tool=contract.PROBE_SOURCE_PATH,
                   docker_opt_in=args.docker_window_safe)
    runtime = m3_runtime.ProductionRuntime(
        deps=deps, token=args.token, run_id=args.run_id, root="/root",
        job_root=args.job_root,
        guard_bin=contract.resolve_artifact_source("guard"),
        core_bin=contract.resolve_artifact_source("core"),
        kernel_object=contract.resolve_artifact_source("kernel_object"),
        bootstrap_script=_bootstrap_path(),
        probe_source=contract.PROBE_SOURCE_PATH,
    )
    opened = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    freeze = build_freeze(run_id=args.run_id, job_root=args.job_root,
                          opened_at=opened)
    result = m3_runner.run_all(runtime, token=args.token, run_id=args.run_id,
                               freeze=freeze)
    return result["exit_code"], _result_text(result)


def _result_text(result: dict) -> str:
    lines = [f"verdict: {result['verdict']}", f"exit: {result['exit_code']}"]
    for item in result["results"]:
        lines.append(f"  {item['case']}: {item['verdict']}")
    recorded = next(
        (item.get("host_preflight") for item in result["results"]
         if isinstance(item.get("host_preflight"), dict)), None)
    if recorded:
        docker_gate = recorded.get("docker_gate") or {}
        detail = docker_gate.get("detail") or {}
        lines.append(
            "docker window: "
            f"{docker_gate.get('status')} "
            f"observed={detail.get('observed_count')} "
            f"declared_safe={detail.get('operator_declared_window_safe')} "
            "(recorded in run.json host_preflight)")
    run_record = result.get("run_record") or {}
    if isinstance(run_record, dict) and run_record.get("path"):
        lines.append(f"run.json: {run_record['path']}")
    return "\n".join(lines)


def m3_contract_probe_tool() -> str:
    return contract.PROBE_SOURCE_PATH


def _bootstrap_path() -> str:
    return str(m3_frozen.reuse_path("guard-team1/bootstrap_user.py"))


if __name__ == "__main__":
    code, text = main(sys.argv[1:])
    print(text)
    raise SystemExit(code)
