#!/usr/bin/env python3
"""Approved-probe subprocess runner.

The tool is the only read path and is pinned by SHA-256, size, mode and owner
**before** any launch. The output file is read as bytes and passed through
``m3_samples.parse_sample``; a non-zero exit is a typed probe error, never a
sample. Roots are checked (0700, owner, no symlink) before launch.

All OS interaction is injected (runner, reader, lstat/sha/size), so tests run
offline. No probe is executed by the test suite.
"""

from __future__ import annotations

import json
import os
import stat as stat_module
from pathlib import Path

import m3_bindings as bindings
import m3_contract as contract
import m3_frozen
import m3_samples as samples

ALLOWED_ERROR_CATEGORIES = {
    "usage", "socket_path", "output_path", "socket_filesystem", "connect",
    "rpc", "status", "expectation", "bracket", "capture", "output", "internal",
}


def _default_reader(path: str) -> str | None:
    try:
        with open(path, "rb") as handle:
            return handle.read(1 << 20).decode("utf-8")
    except OSError:
        return None


def _default_size(path: str) -> int | None:
    try:
        return os.lstat(path).st_size
    except OSError:
        return None


def _default_owner(path: str) -> int | None:
    try:
        return os.lstat(path).st_uid
    except OSError:
        return None


class ProbeRunner:
    def __init__(self, *, runner, tool_path: str, token: str,
                 expected_uid: int = 0, sha256=m3_frozen.sha256_file,
                 reader=_default_reader, size_of=_default_size,
                 owner_of=_default_owner, lstat=os.lstat,
                 output_path=contract.output_path,
                 dedupe=bindings.dedupe_observations):
        self._runner = runner
        self._tool_path = tool_path
        self._token = contract.validate_token(token)
        self._expected_uid = expected_uid
        self._sha256 = sha256
        self._reader = reader
        self._size_of = size_of
        self._owner_of = owner_of
        self._lstat = lstat
        self._output_path = output_path
        self._dedupe = dedupe
        self._observations: list[dict] = []

    # -- pre-launch verification ----------------------------------------
    def bind_tool(self, path: str) -> dict:
        """Bind the executed tool to a verified path (the staged lab copy).

        The source path is used **only** to copy bytes; this is the only method
        that changes what `sample()` executes, and it verifies the pinned
        bytes/mode/owner/size before returning.
        """
        self._tool_path = str(path)
        return self.verify_tool()

    def verify_tool(self) -> dict:
        problems: list[str] = []
        path = self._tool_path
        try:
            info = self._lstat(path)
        except OSError:
            return {"ok": False, "problems": ["tool missing"], "path": path}
        if stat_module.S_ISLNK(info.st_mode):
            problems.append("tool is a symlink")
        if not stat_module.S_ISREG(info.st_mode):
            problems.append("tool is not a regular file")
        if stat_module.S_IMODE(info.st_mode) != contract.PROBE_MODE:
            problems.append("mode is not 0755")
        if info.st_uid != self._expected_uid:
            problems.append("owner is not the expected uid")
        size = self._size_of(path)
        if size != contract.PROBE_SIZE_BYTES:
            problems.append("size is not the approved size")
        try:
            digest = self._sha256(path)
        except OSError:
            digest = None
        if digest != contract.PROBE_SHA256:
            problems.append("sha256 is not the approved hash")
        return {"ok": not problems, "problems": problems, "path": path,
                "sha256": digest, "size": size}

    def _root_problems(self, path: str) -> list[str]:
        problems: list[str] = []
        try:
            info = self._lstat(path)
        except OSError:
            return [f"missing: {path}"]
        if stat_module.S_ISLNK(info.st_mode):
            problems.append(f"symlink: {path}")
        if not stat_module.S_ISDIR(info.st_mode):
            problems.append(f"not a directory: {path}")
        if stat_module.S_IMODE(info.st_mode) != 0o700:
            problems.append(f"mode is not 0700: {path}")
        if info.st_uid != self._expected_uid:
            problems.append(f"owner is not the expected uid: {path}")
        return problems

    def verify_roots(self, *, root: str,
                     lab_root_override: str | None = None) -> dict:
        lab = lab_root_override or str(
            Path(root) / Path(contract.lab_root(self._token)).name)
        evidence = str(Path(root) / Path(contract.evidence_root(self._token)).name)
        paths = [
            lab, f"{lab}/run", evidence, f"{evidence}/artifacts",
            f"{evidence}/artifacts/mirror-status",
        ]
        problems = [problem for path in paths for problem in self._root_problems(path)]
        return {"ok": not problems, "problems": problems, "paths": paths}

    # -- one sample ------------------------------------------------------
    def _typed_error(self, result) -> dict:
        try:
            payload = json.loads(result.stdout or "")
        except ValueError:
            return {"ok": False, "category": "probe",
                    "code": f"exit_{result.returncode}",
                    "reason": "probe exit without a typed error object"}
        error = payload.get("error") if isinstance(payload, dict) else None
        if (payload.get("success") is not False or not isinstance(error, dict)
                or error.get("category") not in ALLOWED_ERROR_CATEGORIES):
            return {"ok": False, "category": "probe",
                    "code": f"exit_{result.returncode}",
                    "reason": "probe exit without a valid typed error object"}
        return {"ok": False, "category": error["category"],
                "code": str(error.get("code", ""))[:64]}

    def sample(self, sequence: int, *, timeout_ms: int = 1000,
               expect_instance: str | None = None,
               expect_applied_revision: int | None = None,
               expect_policy_ids: tuple[str, ...] = ()) -> dict:
        tool = self.verify_tool()
        if not tool["ok"]:
            return {"ok": False, "reason": "tool_pin", "problems": tool["problems"]}
        argv = [self._tool_path] + contract.probe_argv(
            self._token, sequence, timeout_ms=timeout_ms,
            expect_instance=expect_instance,
            expect_applied_revision=expect_applied_revision,
            expect_policy_ids=expect_policy_ids,
        )[1:]
        # Use the resolved output path (identical to contract.output_path in
        # production; a lab-root override only in the test seam).
        output_index = argv.index("--output") + 1
        argv[output_index] = self._output_path(self._token, sequence)
        timeout = (timeout_ms / 1000.0) + 2.0
        result = self._runner.run(argv, timeout=timeout)
        if result.returncode != 0:
            return self._typed_error(result)
        output = self._output_path(self._token, sequence)
        raw = self._reader(output)
        if raw is None:
            return {"ok": False, "reason": "output_missing",
                    "category": "output"}
        try:
            parsed, digest = samples.parse_sample(
                raw.encode("utf-8"), expected_token=self._token,
                expected_sequence=sequence,
            )
        except samples.SampleError as error:
            return {"ok": False, "reason": str(error), "category": "schema"}
        self._observations.append({"path": output, "sequence": sequence})
        return {"ok": True, "sample": parsed, "sha256": digest, "path": output}

    def dedupe(self) -> dict:
        return self._dedupe(self._observations)


def dedupe_samples(items: list[dict]) -> dict:
    return bindings.dedupe_observations(items)
