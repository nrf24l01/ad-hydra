#!/usr/bin/env python3
"""Mutation RED for the round-6 fixes (scratch copy only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path("/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/"
           "guard-mirror-saturation")
DST = Path("/tmp/opencode/guard-mirror-saturation-harness-20261206/"
           "fix-round6/r6-mutation-copy")

MUTATIONS = {
    "m3_runtime.py": [
        # C-A: send the global revision again.
        ('''        revision = self._policy_desired_revision(policy_id)''',
         '''        revision = self._require_api().status(
            self._api_token).get("desired_revision", 0)'''),
        # C-B: compare per-policy applied to the global again.
        ('''            and type(policy.get("applied_revision")) is int
            and policy.get("applied_revision") == policy.get("desired_revision"))''',
         '''            and policy.get("applied_revision") == global_applied)'''),
        # I-A: no pacing.
        ('''            interval_ms=contract.QUEUE_FULL_CLIENT_INTERVAL_MS,''',
         '''            interval_ms=0,'''),
    ],
    "m3_contract.py": [
        # I-F: stale gate names back.
        ('''    "host_no_docker_conflict", "host_netns_inode_readable",''',
         '''    "host_no_docker_conflict", "host_route_table_unchanged",
    "host_netns_fresh",'''),
    ],
}


def apply(root: Path) -> None:
    for name, edits in MUTATIONS.items():
        path = root / name
        text = path.read_text(encoding="utf-8")
        for old, new in edits:
            if text.count(old) != 1:
                raise SystemExit(f"mutation {name} matched {text.count(old)}")
            text = text.replace(old, new, 1)
        path.write_text(text, encoding="utf-8")


def main() -> int:
    if DST.exists():
        shutil.rmtree(DST)
    shutil.copytree(SRC, DST, ignore=shutil.ignore_patterns("__pycache__"))
    apply(DST)
    env = dict(os.environ)
    env["HYDRA_REPO_ROOT"] = str(SRC.parents[2])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [sys.executable, "-m", "unittest", "test_round6_production", "-v"],
        cwd=DST, env=env, text=True, capture_output=True)
    sys.stdout.write(completed.stdout)
    sys.stderr.write(completed.stderr)
    print(f"MUTATION_EXIT={completed.returncode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())