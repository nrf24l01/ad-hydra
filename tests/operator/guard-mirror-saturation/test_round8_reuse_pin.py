#!/usr/bin/env python3
"""Round-8 reuse re-pin of ``guard-identity/evidence/host-snapshot.sh``.

The helper belongs to the distinct-UID workstream; the M3 harness only re-pins
it (``m3_contract.REUSE_EXECUTABLES``). These tests prove, against the re-pinned
bytes and without trusting the UID workstream's own suite:

* the pin is the reviewed content and a mutated pin is still refused;
* the M3-relevant producer contract is unchanged: the ``capture`` and
  ``compare`` subcommands, the 14 observations, ``digests.txt``, the 8
  may-be-empty entries, the compare output keys, and M3's exact argv
  (``compare --lab-root <lab> <before> <after> <out>``);
* the two behaviours the new bytes add do not weaken the host-hygiene gate:
  a real nft rule/policy/chain change is still a difference, a foreign or
  vanished production process is still a difference, and only the snapshot's
  own transient processes are filtered;
* ``m3_main.verify_production_inputs`` accepts this host.

Pure: the pinned script's ``compare`` only reads capture files and writes one
JSON file, ``filter_production_pids`` is driven as a sourced shell function with
synthetic stdin, and everything else is hashing. No Hydra process, socket,
namespace, mount, BPF, cgroup, SSH, VM or network action is performed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_frozen  # noqa: E402
import m3_main  # noqa: E402

RELPATH = "guard-identity/evidence/host-snapshot.sh"
# The reviewed bytes this round re-pins to (UID round 11 / fix-round11 post).
REVIEWED_SHA256 = "a41300aa746ec2035cd8a632e604e71d865026b5c4a57eef5d7f92b8af2f7ea8"
PREVIOUS_SHA256 = "36e77c43786c32d437d01f4c79b7154363ea759271c85fa3f3df320c21aca33e"
REVIEWED_SIZE = 12018

# The 13 keys the producer's ``compare`` writes; ``facts.txt`` is covered by the
# manifest but has no comparison dimension.
COMPARE_KEYS = {
    "listeners", "containers", "routes", "bpf_progs", "bpf_links", "bpf_pins",
    "qdisc", "iptables", "nft", "mounts", "production_pids", "passwd", "group",
}

NFT_COUNTERS_MOVED_BEFORE = """table ip filter {
\tchain FORWARD {
\t\ttype filter hook forward priority filter; policy accept;
\t\tcounter packets 1189293 bytes 484748923 jump DOCKER-USER
\t}
\tchain DOCKER-USER {
\t\tcounter packets 12 bytes 1440 return
\t}
}
"""

NFT_COUNTERS_MOVED_AFTER = """table ip filter {
\tchain FORWARD {
\t\ttype filter hook forward priority filter; policy accept;
\t\tcounter packets 1191044 bytes 485599011 jump DOCKER-USER
\t}
\tchain DOCKER-USER {
\t\tcounter packets 19 bytes 2280 return
\t}
}
"""

PIDS_BEFORE = """2339695 hydra-guard --config /etc/hydra/guard.toml
2339696 hydra-core serve
"""


def script_path() -> Path:
    return m3_frozen.reuse_path(RELPATH)


def run_compare(before: Path, after: Path, out: Path, *,
                lab_root: str = "") -> dict:
    """Run the pinned producer exactly as ``m3_runtime.host_attestation`` does."""
    argv = ["bash", str(script_path()), "compare"]
    if lab_root:
        argv += ["--lab-root", lab_root]
    argv += [str(before), str(after), str(out)]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(out.read_text(encoding="utf-8"))


def make_capture(directory: Path, *, nft: str = NFT_COUNTERS_MOVED_BEFORE,
                 pids: str = PIDS_BEFORE) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for name in ("listeners.txt", "containers.txt", "routes.txt",
                 "bpf-progs.txt", "bpf-links.txt", "bpf-pins.txt", "qdisc.txt",
                 "iptables.txt", "mounts.txt", "passwd.sha256", "group.sha256"):
        (directory / name).write_text("same\n", encoding="utf-8")
    (directory / "nft.txt").write_text(nft, encoding="utf-8")
    (directory / "production-pids.txt").write_text(pids, encoding="utf-8")
    return directory


class RePin(unittest.TestCase):
    def test_the_pin_is_the_reviewed_bytes(self):
        self.assertEqual(contract.REUSE_EXECUTABLES[RELPATH], REVIEWED_SHA256)
        path = script_path()
        self.assertTrue(path.is_file())
        self.assertFalse(path.is_symlink())
        self.assertEqual(m3_frozen.sha256_file(path), REVIEWED_SHA256)
        self.assertEqual(path.stat().st_size, REVIEWED_SIZE)

    def test_the_pin_moved_off_the_previous_reviewed_bytes(self):
        # The old pin is recorded in the contract note; it is not the file now.
        self.assertNotEqual(REVIEWED_SHA256, PREVIOUS_SHA256)
        self.assertEqual(m3_frozen.sha256_file(script_path()), REVIEWED_SHA256)

    def test_a_mutated_pin_is_refused_and_the_real_pin_passes(self):
        original = contract.REUSE_EXECUTABLES[RELPATH]
        try:
            contract.REUSE_EXECUTABLES[RELPATH] = "0" * 64
            verdict = m3_frozen.verify_reuse_executables()
            self.assertFalse(verdict["ok"])
            self.assertTrue(any("host-snapshot.sh" in problem
                                for problem in verdict["problems"]))
        finally:
            contract.REUSE_EXECUTABLES[RELPATH] = original
        self.assertTrue(m3_frozen.verify_reuse_executables()["ok"])

    def test_the_rest_of_the_reuse_closure_is_unchanged(self):
        executables = m3_frozen.verify_reuse_executables()
        self.assertTrue(executables["ok"], executables["problems"])
        self.assertEqual(set(executables["files"]),
                         {"guard-team1/bootstrap_user.py", RELPATH})
        self.assertEqual(
            executables["files"]["guard-team1/bootstrap_user.py"],
            "6c7ef600a0135aee00898e79e4de3c947c7d64e82f6eaa6d380467e54c3d3ff2")
        closure = m3_frozen.verify_reuse_closure()
        self.assertTrue(closure["ok"], closure["problems"])
        self.assertEqual(closure["count"], 6)
        # uid_probe.py is declared volatile; its drift is not a refusal.
        self.assertEqual(contract.VOLATILE_REUSE, {"guard-identity/uid_probe.py"})

    def test_verify_production_inputs_accepts_this_host(self):
        # The exact --execute gate; pure hashing, no root, no import of a helper
        # before its pin is verified.
        m3_main.verify_production_inputs(environ={})


class ProducerInterface(unittest.TestCase):
    def test_the_pinned_bytes_provide_the_capture_and_compare_subcommands(self):
        text = script_path().read_text(encoding="utf-8")
        self.assertIn("capture)", text)
        self.assertIn("compare)", text)
        result = subprocess.run(["bash", str(script_path())],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("capture|compare", result.stderr)

    def test_the_14_observations_and_the_manifest_name_are_unchanged(self):
        m3_frozen.ensure_reuse_paths()
        import uid_probe  # pinned before import by the closure check above
        self.assertTrue(callable(uid_probe.host_capture_report))
        self.assertEqual(len(uid_probe.HOST_CAPTURE_ENTRIES), 14)
        self.assertEqual(uid_probe.HOST_CAPTURE_MANIFEST, "digests.txt")
        may_be_empty = tuple(getattr(uid_probe, "HOST_CAPTURE_MAY_BE_EMPTY"))
        self.assertEqual(len(may_be_empty), 8)
        self.assertTrue(set(may_be_empty) <= set(uid_probe.HOST_CAPTURE_ENTRIES))

    def test_the_manifest_lists_exactly_the_14_observations(self):
        m3_frozen.ensure_reuse_paths()
        import uid_probe
        text = script_path().read_text(encoding="utf-8")
        match = re.search(r"sha256sum ([^>]*?)>\s*digests\.txt", text, re.S)
        self.assertIsNotNone(match, "the digests.txt manifest command is gone")
        listed = {token for token in match.group(1).replace("\\", " ").split()
                  if token}
        self.assertEqual(len(listed), 14)
        self.assertEqual(listed, set(uid_probe.HOST_CAPTURE_ENTRIES))

    def test_compare_emits_the_keys_m3_reads(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r8-keys-"))
        try:
            before = make_capture(root / "before")
            after = make_capture(root / "after")
            data = run_compare(before, after, root / "compare.json")
            self.assertEqual(set(data), COMPARE_KEYS)
            self.assertTrue(all(value is True for value in data.values()), data)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class CompareArgumentOrder(unittest.TestCase):
    def test_m3s_argv_order_lab_root_before_positionals_is_accepted(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r8-argv-"))
        try:
            before = make_capture(root / "before")
            after = make_capture(root / "after")
            out = root / "compare.json"
            data = run_compare(before, after, out, lab_root=str(root / "lab"))
            self.assertEqual(set(data), COMPARE_KEYS)
            self.assertTrue(out.is_file())
            # The same invocation form still detects a real change: the order
            # is accepted, not silently ignored.
            changed = make_capture(
                root / "changed",
                nft=NFT_COUNTERS_MOVED_BEFORE.replace(
                    "jump DOCKER-USER", "jump DOCKER-ISOLATION-STAGE-1"))
            data = run_compare(before, changed, root / "compare2.json",
                               lab_root=str(root / "lab"))
            self.assertIs(data["nft"], False)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class NftCounterNormalisation(unittest.TestCase):
    """A moved counter is noise; a changed rule is still a change."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="m3-r8-nft-"))
        self.before = make_capture(self.root / "before")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _compare(self, after_nft: str) -> dict:
        after = make_capture(self.root / "after", nft=after_nft)
        return run_compare(self.before, after, self.root / "compare.json",
                           lab_root=str(self.root / "lab"))

    def test_moved_counters_only_are_not_a_change(self):
        data = self._compare(NFT_COUNTERS_MOVED_AFTER)
        self.assertIs(data["nft"], True)

    def test_a_changed_jump_target_is_still_a_change(self):
        data = self._compare(NFT_COUNTERS_MOVED_AFTER.replace(
            "jump DOCKER-USER", "jump DOCKER-ISOLATION-STAGE-1"))
        self.assertIs(data["nft"], False)

    def test_a_changed_policy_is_still_a_change(self):
        data = self._compare(NFT_COUNTERS_MOVED_AFTER.replace(
            "policy accept", "policy drop"))
        self.assertIs(data["nft"], False)

    def test_an_added_chain_is_still_a_change(self):
        data = self._compare(NFT_COUNTERS_MOVED_AFTER.replace(
            "}\n", "}\n\tchain INPUT {\n\t\tpolicy accept;\n\t}\n", 1))
        self.assertIs(data["nft"], False)


class ProductionPidDetection(unittest.TestCase):
    """Only the snapshot's own transient pids are filtered."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="m3-r8-pids-"))
        self.before = make_capture(self.root / "before")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _compare(self, after_pids: str) -> dict:
        after = make_capture(self.root / "after", pids=after_pids)
        return run_compare(self.before, after, self.root / "compare.json",
                           lab_root=str(self.root / "lab"))

    def test_an_identical_production_set_is_not_a_change(self):
        self.assertIs(self._compare(PIDS_BEFORE)["production_pids"], True)

    def test_a_foreign_production_process_is_still_a_change(self):
        data = self._compare(PIDS_BEFORE + "2999999 hydra-guard --config /tmp/rogue.toml\n")
        self.assertIs(data["production_pids"], False)

    def test_a_vanished_production_process_is_still_a_change(self):
        data = self._compare("2339695 hydra-guard --config /etc/hydra/guard.toml\n")
        self.assertIs(data["production_pids"], False)

    def test_the_snapshots_own_pids_are_filtered_but_nothing_else_is(self):
        # Drive the producer's real filter as a sourced function: synthetic
        # stdin only, no process is inspected.
        driver = (
            'source "$1"; '
            'printf "%s\\n" "$$ bash $1 capture /root/ev/after" '
            '"424242 hydra-guard --config /etc/hydra/guard.toml" '
            '"515151 /bin/bash $1 capture /root/ev/after --lab-root /run/x" '
            '| filter_production_pids'
        )
        result = subprocess.run(
            ["bash", "-c", driver, "_", str(script_path())],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        kept = [line for line in result.stdout.splitlines() if line.strip()]
        # Our own pid line and any line naming the snapshot are dropped.
        self.assertEqual(kept,
                         ["424242 hydra-guard --config /etc/hydra/guard.toml"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
