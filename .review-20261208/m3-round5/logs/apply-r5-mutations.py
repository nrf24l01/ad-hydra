#!/usr/bin/env python3
"""Mutation RED for the round-5 fixes (scratch copy only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path("/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/"
           "guard-mirror-saturation")
DST = Path("/tmp/opencode/guard-mirror-saturation-harness-20261206/"
           "fix-round5/r5-mutation-copy")

MUTATIONS = {
    "m3_runtime.py": [
        # C-1: drop --operations.
        ('''            "serve", "--operations", self._operations(),
            "--snapshot", self._core_snapshot(),''',
         '''            "serve", "--snapshot", self._core_snapshot(),'''),
        # I-9: post-stop interval again.
        ('''            "seconds": float(outcome.get("seconds", 0.0) or 0.0),
            "post_stop_seconds": second_end - stop_time,''',
         '''            "seconds": second_end - stop_time,'''),
        # I-5/I-6: re-add a literal
        ('''            "audit_actor_id": self._actor_id,
            "p1_stop_dead": p1_dead,''',
         '''            "audit_actor_id": self._actor_id,
            "readonly_observation": True,
            "p1_stop_dead": p1_dead,'''),
    ],
    "m3_runner.py": [
        # residual pin fallback.
        ('''    return None


def _resolve_pins''', '''    return prepared.get("policy_id") or "policy-A"


def _resolve_pins'''),
    ],
    "m3_acceptance.py": [
        # C-2 root prefix without separator
        ('    return resolved == root or resolved.startswith(root + os.sep)',
         '    return resolved.startswith(root)'),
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
        [sys.executable, "-m", "unittest", "test_round5_production", "-v"],
        cwd=DST, env=env, text=True, capture_output=True)
    sys.stdout.write(completed.stdout)
    sys.stderr.write(completed.stderr)
    print(f"MUTATION_EXIT={completed.returncode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())