#!/usr/bin/env python3
"""Frozen, read-only reuse closure for the M3 harness.

The harness imports exactly five immutable helper modules from the earlier M1/M2
deliveries. It never edits, copies or re-exports them, and it never imports the
M2 driver or executes a driver ``main``. Every import is pinned to the actual
file content SHA-256; a drift fails closed before a case can run.

This module is pure: hashing and ``sys.path`` setup only. It starts nothing.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import m3_contract as contract

_THIS_DIR = Path(__file__).resolve().parent


def repo_root() -> Path:
    """The repository root; ``HYDRA_REPO_ROOT`` is a test-only relocation seam."""
    override = os.environ.get("HYDRA_REPO_ROOT")
    if override:
        root = Path(override).resolve()
    else:
        root = _THIS_DIR.parents[2]
    if not (root / "tests" / "operator").is_dir():
        raise RuntimeError(f"repository root does not contain tests/operator: {root}")
    return root


def operator_dir() -> Path:
    return repo_root() / "tests" / "operator"


def reuse_path(relative: str) -> Path:
    return operator_dir() / relative


# Last closure verdict recorded by ``ensure_reuse_paths`` so a drift is a typed
# NOT RUN at preflight rather than an import-time crash. Production entrypoints
# still refuse on drift (``m3_main.verify_production_inputs``).
_LAST_CLOSURE: dict = {"ok": True, "problems": []}


def closure_problems() -> list[str]:
    return list(_LAST_CLOSURE.get("problems", []))


def closure_volatile_problems() -> list[str]:
    return list(_LAST_CLOSURE.get("volatile", []))


def ensure_reuse_paths(*, production: bool = False) -> None:
    """Verify the pinned closure, then add the helper dirs to ``sys.path``.

    A drift is recorded (not raised) so the harness stays importable and can
    report it as a typed NOT RUN; production refuses separately.
    """
    global _LAST_CLOSURE
    if production and os.environ.get("HYDRA_REPO_ROOT"):
        raise RuntimeError(
            "HYDRA_REPO_ROOT is a test-only seam and is refused in production")
    verdict = verify_reuse_closure()
    _LAST_CLOSURE = verdict
    if production and (not verdict["ok"] or verdict.get("volatile")):
        raise RuntimeError(
            "reused helper closure does not match its pins: "
            + "; ".join(verdict["problems"]))
    for relative in ("guard-mirror", "guard-mirror-collector", "guard-identity"):
        path = str(operator_dir() / relative)
        if path not in sys.path:
            sys.path.insert(0, path)


def sha256_file_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_reuse_closure() -> dict:
    """Verify reused helpers against their pins.

    The hard-pinned helpers fail closed. A helper declared in
    ``contract.VOLATILE_REUSE`` (currently only ``uid_probe.py``) has its drift
    reported separately in ``volatile`` so it can surface as a typed NOT RUN
    portability defect rather than crash or be silently trusted.
    """
    actual: dict[str, str] = {}
    problems: list[str] = []
    volatile: list[str] = []
    for relative, expected in sorted(contract.REUSE_FILES.items()):
        path = reuse_path(relative)
        if not path.is_file():
            (volatile if relative in contract.VOLATILE_REUSE
             else problems).append(f"missing: {relative}")
            continue
        digest = sha256_file(path)
        actual[relative] = digest
        if digest != expected:
            (volatile if relative in contract.VOLATILE_REUSE
             else problems).append(
                f"hash mismatch: {relative} expected {expected} got {digest}")
    return {
        "ok": not problems,
        "files": actual,
        "expected": dict(contract.REUSE_FILES),
        "problems": problems,
        "volatile": volatile,
        "count": len(actual),
    }


def verify_reuse_executables() -> dict:
    problems: list[str] = []
    actual: dict[str, str] = {}
    for relative, expected in sorted(contract.REUSE_EXECUTABLES.items()):
        path = reuse_path(relative)
        if not path.is_file():
            problems.append(f"missing: {relative}")
            continue
        digest = sha256_file(path)
        actual[relative] = digest
        if digest != expected:
            problems.append(f"hash mismatch: {relative}")
    return {"ok": not problems, "files": actual, "problems": problems}


def manifest_lines(paths: list[Path], *, base: Path) -> list[str]:
    lines = []
    for path in sorted(paths, key=lambda item: str(item)):
        relative = str(path.relative_to(base))
        lines.append(f"{sha256_file(path)}  {relative}")
    return lines


def source_manifest(paths: list[Path], *, base: Path) -> dict:
    lines = manifest_lines(paths, base=base)
    text = "\n".join(lines) + ("\n" if lines else "")
    return {
        "count": len(lines),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "lines": lines,
    }


def harness_files() -> list[Path]:
    """Every harness source file that participates in the delivered contract."""
    files = [
        path for path in _THIS_DIR.iterdir()
        if path.is_file() and (
            path.suffix == ".py" or path.name in {"README.md", "run_tests.sh"}
        )
    ]
    return sorted(files)


def harness_source_manifest() -> dict:
    return source_manifest(harness_files(), base=_THIS_DIR)


def reuse_source_manifest() -> dict:
    return source_manifest(
        [reuse_path(relative) for relative in contract.REUSE_FILES],
        base=operator_dir(),
    )


def combined_source_manifest() -> dict:
    """One run-level manifest over the harness plus the frozen reuse closure."""
    own = harness_source_manifest()
    reused = reuse_source_manifest()
    text = "\n".join(own["lines"] + reused["lines"]) + "\n"
    return {
        "count": own["count"] + reused["count"],
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "own": own,
        "reused": reused,
    }


def forbidden_imports(sources: dict[str, str]) -> list[str]:
    """Reject a driver import/exec or a Team1 constant import in the harness.

    ``sources`` maps a display name to file text. The check is textual and
    conservative: it is a static guard, not a sandbox.
    """
    problems = []
    forbidden_tokens = (
        "import driver",
        "from driver import",
        "guard-team1/lib.sh",
        "runpy.run_path",
        "subprocess.*driver",
    )
    for name, text in sources.items():
        if "def forbidden_imports" in text:
            # This checker necessarily contains the literal tokens it rejects.
            continue
        for token in forbidden_tokens:
            if token == "subprocess.*driver":
                if "subprocess" in text and "driver.sh" in text:
                    problems.append(f"{name}: executes the M2 driver")
                continue
            if token in text:
                problems.append(f"{name}: forbidden token {token!r}")
    return problems
