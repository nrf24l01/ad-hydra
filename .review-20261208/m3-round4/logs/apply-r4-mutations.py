#!/usr/bin/env python3
"""Mutation RED for the round-4 fixes (scratch copy only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path("/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/"
           "guard-mirror-saturation")
DST = Path("/tmp/opencode/guard-mirror-saturation-harness-20261206/"
           "fix-round4/r4-mutation-copy")

MUTATIONS = {
    "m3_runtime.py": [
        # C1: fabricate pins again.
        ('''            "policy_id": None,
            "expect_instance": f"guard-m3-{token}",
            "expect_applied_revision": None,
            "expect_policy_ids": (),''',
         '''            "policy_id": "policy-A",
            "expect_instance": f"guard-m3-{token}",
            "expect_applied_revision": 1,
            "expect_policy_ids": ("policy-A",),'''),
        ('''        pins = self._active_pins
        result = self._deps.probe.sample(''',
         '''        pins = {"instance": prepared.get("expect_instance"),
                "applied_revision": 1, "policy_ids": ("policy-A",)}
        result = self._deps.probe.sample('''),
        # I-3: wrong argv order.
        ('''            ["bash", self._host_snapshot_script(), "compare", "--lab-root",
             self.lab_root(), before_dir, after_dir, compare_path],''',
         '''            ["bash", self._host_snapshot_script(), "compare", before_dir,
             after_dir, compare_path, "--lab-root", self.lab_root()],'''),
        # I-5: unconditional removal.
        ('''        if children_ok:
            removed = _remove_owned_state(self.lab_root())''',
         '''        if True:
            removed = _remove_owned_state(self.lab_root())'''),
        # I-7: duplicate gate back.
        ('''            "sink_error_observed": bool(evidence_verdict["consistent"]),''',
         '''            "sink_error_observed": bool(evidence_verdict["consistent"]),
            "reconnect_bounded": True,'''),
    ],
    "m3_samples.py": [
        # I-8: drop the kernel/epoch check.
        ('''    problems.extend(_kernel_epoch_problems(sample))
    problems.extend(identity_pin_problems(''',
         '''    problems.extend(identity_pin_problems('''),
    ],
    "m3_acceptance.py": [
        # C2: use the case base sequence for every path.
        ('            sequence = int(match.group(1))',
         '            sequence = (binding or {}).get("sequence")'),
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
        [sys.executable, "-m", "unittest", "test_round4_production", "-v"],
        cwd=DST, env=env, text=True, capture_output=True)
    sys.stdout.write(completed.stdout)
    sys.stderr.write(completed.stderr)
    print(f"MUTATION_EXIT={completed.returncode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())