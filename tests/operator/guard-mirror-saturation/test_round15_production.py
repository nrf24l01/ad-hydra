#!/usr/bin/env python3
"""Round-15 regressions for the run-5 defect P2: owned-state teardown could not
remove files that the harness's own Guard/Core children wrote inside the owned
lab directories.

Run 5 measured `cleanup.failures` of `owned dir not empty` for
`guard/spool`, `guard`, `core`, `run`, with a preserved
`guard/spool/segments/0000000000000001.seg` (248 218 B), a `run/guard.sock`
socket and `core/exploits/.lock` / `core/protocols/.lock`.

The whole lab root is harness-owned; its contents (files, AF_UNIX sockets,
FIFOs, symlinks, directory trees) are removable, while the teardown still fails
closed on a mount point, a traversal path, a symlinked lab root or an
unexplained removal error, and never follows a symlink outside the lab root.

Only mocked effects are used; no Guard/Core process, namespace, cgroup, mount,
container or network operation is performed.
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_runtime as runtime  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN


def _bound_unix_socket(path: Path) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(path))
    return sock


def build_run5_lab(root: Path) -> dict:
    """The four run-5 shapes plus a nested empty tree and an escaping symlink."""
    lab = root / "hydra-mirror-saturation-lab"
    for name in ("run", "guard", "guard/spool", "guard/spool/segments",
                 "guard/spool/segments/nested/deeper", "collector", "core",
                 "core/exploits", "core/protocols", "bin", "frozen"):
        (lab / name).mkdir(parents=True, exist_ok=True)
    segment = lab / "guard/spool/segments/0000000000000001.seg"
    segment.write_bytes(b"S" * 248218)
    sock = _bound_unix_socket(lab / "run/guard.sock")
    (lab / "core/exploits/.lock").write_text("", encoding="utf-8")
    (lab / "core/protocols/.lock").write_text("", encoding="utf-8")
    (lab / "guard/guard.toml").write_text("x = 1\n", encoding="utf-8")
    (lab / "lab-marker").write_text("owned\n", encoding="utf-8")
    outside = root / "outside.txt"
    outside.write_text("do not touch\n", encoding="utf-8")
    link = lab / "run/escape"
    link.symlink_to(outside)
    return {"lab": lab, "segment": segment, "sock": sock, "outside": outside,
            "link": link}


class Run5Shapes(unittest.TestCase):
    def test_the_run5_shapes_are_removed(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-a-"))
        tree = build_run5_lab(root)
        try:
            result = runtime._remove_owned_state(str(tree["lab"]))
        finally:
            tree["sock"].close()
        self.assertTrue(result["ok"], result["failures"])
        self.assertEqual(result["failures"], [])
        lab = str(tree["lab"])
        self.assertFalse(os.path.exists(f"{lab}/guard/spool/segments"))
        self.assertFalse(os.path.lexists(f"{lab}/run/guard.sock"))
        self.assertFalse(os.path.exists(f"{lab}/core/exploits/.lock"))
        self.assertFalse(os.path.exists(f"{lab}/core/protocols/.lock"))
        self.assertFalse(os.path.lexists(f"{lab}/run/escape"))
        self.assertFalse(os.path.exists(f"{lab}/guard/spool"))
        self.assertFalse(os.path.exists(f"{lab}/core"))
        self.assertFalse(os.path.exists(f"{lab}/guard"))
        self.assertFalse(os.path.exists(f"{lab}/run"))
        self.assertFalse(os.path.exists(f"{lab}/collector"))
        self.assertFalse(os.path.exists(f"{lab}/bin"))
        self.assertFalse(os.path.exists(f"{lab}/frozen"))
        self.assertFalse(os.path.exists(f"{lab}/lab-marker"))
        # The lab root itself is kept (pre-existing behaviour), now empty.
        self.assertTrue(os.path.isdir(lab))
        self.assertEqual(os.listdir(lab), [])
        self.assertIs(result["empty_after"], True)

    def test_a_symlink_inside_owned_state_is_unlinked_and_never_followed(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-b-"))
        tree = build_run5_lab(root)
        try:
            result = runtime._remove_owned_state(str(tree["lab"]))
        finally:
            tree["sock"].close()
        self.assertTrue(result["ok"], result["failures"])
        self.assertFalse(os.path.lexists(str(tree["link"])))
        self.assertTrue(tree["outside"].is_file())
        self.assertEqual(tree["outside"].read_text(encoding="utf-8"),
                         "do not touch\n")

    def test_the_report_counts_kinds_and_names_notable_entries(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-c-"))
        tree = build_run5_lab(root)
        try:
            result = runtime._remove_owned_state(str(tree["lab"]))
        finally:
            tree["sock"].close()
        self.assertTrue(result["ok"], result["failures"])
        self.assertGreater(result["removed_count"], 0)
        self.assertEqual(result["removed_count"], len(result["removed"]))
        self.assertGreaterEqual(result["by_kind"].get("socket", 0), 1)
        self.assertGreaterEqual(result["by_kind"].get("symlink", 0), 1)
        self.assertGreaterEqual(result["by_kind"].get("dir", 0), 5)
        notable = {(item["path"], item["kind"]): item
                   for item in result["notable"]}
        socket_rows = [item for item in result["notable"]
                       if item["kind"] == "socket"]
        self.assertEqual(len(socket_rows), 1)
        self.assertTrue(socket_rows[0]["path"].endswith("run/guard.sock"))
        segment_rows = [item for item in result["notable"]
                        if item["kind"] == "file"
                        and item["path"].endswith("0000000000000001.seg")]
        self.assertEqual(len(segment_rows), 1)
        self.assertEqual(segment_rows[0]["bytes"], 248218)


class GuardRails(unittest.TestCase):
    def test_an_absent_lab_root_is_gone_not_a_failure(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-d-"))
        result = runtime._remove_owned_state(str(root / "never-created"))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["reason"], "lab_root_gone")

    def test_a_mount_point_inside_owned_state_is_refused(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-e-"))
        tree = build_run5_lab(root)
        mount = str(tree["lab"] / "guard/spool/segments")
        real_ismount = os.path.ismount

        def ismount(path):
            return os.path.realpath(str(path)) == os.path.realpath(mount) \
                or real_ismount(path)

        try:
            with mock.patch.object(runtime.os.path, "ismount", ismount):
                result = runtime._remove_owned_state(str(tree["lab"]))
        finally:
            tree["sock"].close()
        self.assertFalse(result["ok"], result)
        self.assertTrue(any("mount point" in item
                            for item in result["failures"]),
                        result["failures"])
        # The refused tree is untouched; the rest is still removed.
        self.assertTrue(os.path.isdir(mount))
        self.assertTrue(tree["segment"].is_file())

    def test_a_traversal_lab_root_is_refused_without_deleting_outside(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-f-"))
        lab = root / "lab"
        lab.mkdir()
        outside = root / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep\n", encoding="utf-8")
        result = runtime._remove_owned_state(f"{lab}/../outside")
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["reason"], "lab_root_has_traversal", result)
        self.assertTrue(result["failures"])
        self.assertTrue((outside / "keep.txt").is_file())

    def test_a_symlinked_lab_root_is_refused(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-g-"))
        real = root / "real"
        real.mkdir()
        (real / "keep.txt").write_text("keep\n", encoding="utf-8")
        link = root / "link"
        link.symlink_to(real, target_is_directory=True)
        result = runtime._remove_owned_state(str(link))
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["reason"], "lab_root_is_symlink", result)
        self.assertTrue((real / "keep.txt").is_file())


class CleanupIntegration(unittest.TestCase):
    def test_cleanup_removes_guard_and_core_written_state(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r15-h-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        lab = Path(rt.lab_root())
        # What Guard/Core legitimately write during a case.
        (lab / "guard/spool/segments").mkdir(parents=True, exist_ok=True)
        (lab / "guard/spool/segments/0000000000000001.seg").write_bytes(
            b"S" * 4096)
        sock = _bound_unix_socket(lab / "run/guard.sock")
        (lab / "core/exploits").mkdir(parents=True, exist_ok=True)
        (lab / "core/protocols").mkdir(parents=True, exist_ok=True)
        (lab / "core/exploits/.lock").write_text("", encoding="utf-8")
        (lab / "core/protocols/.lock").write_text("", encoding="utf-8")
        try:
            cleanup = rt.cleanup(case="saturation-baseline", token=TOKEN)
        finally:
            sock.close()
        self.assertTrue(cleanup["ok"], cleanup["removed"])
        self.assertEqual(cleanup["removed"]["failures"], [])
        self.assertGreater(cleanup["removed"]["removed_count"], 0)
        self.assertFalse(os.path.exists(f"{lab}/guard/spool/segments"))
        self.assertFalse(os.path.lexists(f"{lab}/run/guard.sock"))
        self.assertTrue(os.path.isdir(rt.evidence_root()))


if __name__ == "__main__":
    unittest.main(verbosity=2)