#!/usr/bin/env python3
"""Capability-verified privilege-drop exec shim for the distinct-UID lab.

Why this exists (measured, not inferred)
----------------------------------------
``setpriv(1)`` drops uid/gid *and* rewrites the capability sets in one process.
To do that it must keep the permitted set alive across the uid change
(``PR_SET_KEEPCAPS``) and then re-apply the in-memory capability state
(``capng_apply(CAPNG_SELECT_BOTH)``); that re-apply restores the *effective*
set it captured while the process was still root.  The kernel's exec permission
check (``inode_permission`` -> ``MAY_EXEC`` -> ``capable(CAP_DAC_OVERRIDE)``)
therefore runs with a live ``CAP_DAC_OVERRIDE`` even though the new image starts
with ``CapEff=0``.  The leak is at the ``execve`` decision, not in the child.

Team2 run 6 measured exactly that: the reviewed
``--bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp`` argv executed a
``0700 root:root`` copy of ``/usr/bin/true`` as uid 61003 (``rc=0``) while the
child's own ``/proc/self/status`` showed ``CapEff=0``, and an in-process
``setgid``/``setuid``/``execv`` (the kernel clears permitted+effective on the
uid transition) was refused with ``EACCES``.  See
``/tmp/opencode/team2-identity-run6-20261208-w66ibh6u/logs/discriminator-setpriv-vs-setuid.log``.

Kernel semantics this shim relies on (stable, documented)
---------------------------------------------------------
* ``capabilities(7)``: ``P'(permitted) = (P(inheritable) & F(inheritable)) |
  (F(permitted) & cap_bset) | P'(ambient)`` and ``P'(effective) =
  F(effective) ? P'(permitted) : P'(ambient)``.  For a file with no file
  capabilities and no setuid/setgid bit, ``F(*)`` is empty, so an empty
  inheritable/ambient set yields an empty permitted/effective set in the new
  image.
* ``cap_emulate_setxuid()`` (``security/commoncap.c``): a transition away from
  uid 0 clears ``cap_permitted`` and ``cap_effective`` unless
  ``SECBIT_KEEP_CAPS`` is set.  ``setpriv`` needs that securebit; this shim
  does not, so the transition itself is what zeroes the two sets.
* **The bounding-set drop is load-bearing, not belt-and-braces.**  The
  permitted set is ``P(inheritable) & F(inheritable) | F(permitted) & cap_bset |
  P(ambient)``.  If a kernel (or a future maintainer) implemented the transition
  as ``cap_permitted &= cap_bset`` rather than a direct clear, an empty
  ``cap_bset`` is what makes the result zero.  The shim therefore empties the
  bounding set *first*, and it verifies ``CapBnd == 0`` in the record, so
  removing the drop cannot silently weaken the guarantee: it fails closed at
  125.  Do not "simplify" it away.
* ``prctl(PR_CAPBSET_DROP)`` needs ``CAP_SETPCAP`` *effective*, so the bounding
  set can only be emptied while the process is still root.  That is why the drop
  order is fixed: bounding/ambient first, id change last.
* The ambient set may only contain capabilities that are already in both the
  permitted and the inheritable set.  Guard therefore cannot get
  ``CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON`` from this shim (setting the inheritable
  set needs
  ``CAP_SETPCAP``); it keeps the reviewed ``setpriv`` ambient mechanism and this
  shim verifies the result.

Modes
-----
``drop-exec``   Starts as root.  Empties the bounding set, clears the ambient
                set, then drops supplementary groups, gid and uid.  The kernel
                clears permitted+effective on the uid transition, so the
                ``execve`` that follows is decided without any capability.  The
                shim re-reads its own ``/proc/self/status`` and refuses to exec
                unless every vector is exactly zero, and it writes that measured
                state as the pre-exec record the verdict consumes.
                ``--uid 0`` (the reviewed root peer, whose vectors the kernel
                cannot strip) is refused unless ``--allow-uid-zero`` is passed,
                so this helper is not a general "exec as root" primitive.
                ``--ready PATH`` publishes a pid+start-time completion marker
                after the verification and immediately before the ``execve``;
                the driver waits for that marker instead of guessing from
                ``/proc``.
``verify-exec`` Starts as the already-dropped uid (``setpriv`` did the ambient
                work).  Verifies the exact expectation (``zero`` or ``guard``)
                and refuses to exec otherwise.  Used for the Guard role, whose
                only allowed state is ``CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON`` in
                all five
                vectors.

Exit codes
----------
``125``  the mechanism could not be verified (never treated as a denial)
``126``  the target exec was refused (``EACCES``/``EPERM``/``ENOEXEC``/...)
``127``  the target path does not exist (``ENOENT``/``ENOTDIR``)

Nothing here widens a mode, mounts anything, creates an account, sets a file
capability or leaves global state behind.  The only write is the optional
record file, opened as root before the drop.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import sys
from pathlib import Path

# linux/capability.h indexes used by this lab.
CAP_NET_ADMIN = 12
CAP_BPF = 39
CAP_PERFMON = 38
CAP_KEYS = ("CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd")

CAP_NAMES = {
    0: "CAP_CHOWN", 1: "CAP_DAC_OVERRIDE", 2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER", 4: "CAP_FSETID", 5: "CAP_KILL", 6: "CAP_SETGID",
    7: "CAP_SETUID", 8: "CAP_SETPCAP", 9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE", 11: "CAP_NET_BROADCAST", 12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW", 14: "CAP_IPC_LOCK", 15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE", 17: "CAP_SYS_RAWIO", 18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE", 20: "CAP_SYS_PACCT", 21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT", 23: "CAP_SYS_NICE", 24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME", 26: "CAP_SYS_TTY_CONFIG", 27: "CAP_MKNOD",
    28: "CAP_LEASE", 29: "CAP_AUDIT_WRITE", 30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP", 32: "CAP_MAC_OVERRIDE", 33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG", 35: "CAP_WAKE_ALARM", 36: "CAP_BLOCK_SUSPEND",
    37: "CAP_AUDIT_READ", 38: "CAP_PERFMON", 39: "CAP_BPF",
    40: "CAP_CHECKPOINT_RESTORE",
}

# Capabilities that must never be effective at an exec decision in this lab.
# The zero expectation already forbids them; they are listed separately so a
# failure names the dangerous capability instead of "the mask differs".
FORBIDDEN_AT_EXEC = (1, 2, 6, 7, 8, 19, 21)

EXPECTATIONS = {
    # Every dropped-privilege role must reach its execve with all five vectors
    # empty.
    "zero": 0,
    # The Guard role keeps exactly the three reviewed kernel capabilities.
    # CAP_PERFMON is part of the recorded attachment contract (DECISIONS047).
    "guard": (1 << CAP_NET_ADMIN) | (1 << CAP_BPF) | (1 << CAP_PERFMON),
    # The `root` role is uid 0: it is the one identity the kernel cannot strip
    # to zero, and the gate's claim for it is only "root may execute the main
    # stage".  Its measured vectors are still recorded, never assumed, and no
    # role denies on the strength of them.
    "root": None,
}

# The lab only ever drops to these numeric ids.  Refusing anything else keeps
# the helper from being repurposed as a general privilege-dropping tool.
LAB_IDS = frozenset({0} | set(range(61000, 61007)))

# prctl(2) option numbers (stable kernel ABI).
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4

LAST_CAP_FALLBACK = 63

EXIT_VERIFY_FAILED = 125
EXIT_EXEC_DENIED = 126
EXIT_EXEC_MISSING = 127


def cap_names(value: int) -> list[str]:
    return [CAP_NAMES.get(index, f"CAP_{index}")
            for index in range(64) if value & (1 << index)]


def parse_status(text: str) -> dict:
    """Parse the identity/capability fields this lab measures."""
    data: dict = {"uid": [], "gid": [], "groups": [], "caps": {}, "caps_int": {}}
    for line in text.splitlines():
        key, sep, rest = line.partition(":")
        if not sep:
            continue
        value = rest.strip()
        if key in ("Uid", "Gid"):
            try:
                data[key.lower()] = [int(item) for item in value.split()]
            except ValueError:
                data[key.lower()] = []
        elif key == "Groups":
            try:
                data["groups"] = [int(item) for item in value.split()] if value else []
            except ValueError:
                data["groups"] = []
        elif key in CAP_KEYS:
            try:
                data["caps_int"][key] = int(value, 16)
            except ValueError:
                data["caps_int"][key] = -1
            data["caps"][key] = value
    return data


def caps_problems(status: dict, expect_mask: int | None) -> list[str]:
    """Check the capability state the exec decision will use.

    ``expect_mask`` is an exact mask, or ``None`` for the reviewed uid-0 role.
    Root cannot be stripped by the kernel, so its permitted/effective sets are
    *recorded* rather than judged -- but even root must have an empty bounding
    set and an empty ambient set here, because this shim always empties them and
    a non-empty one would mean the mechanism did not run.
    """
    problems: list[str] = []
    caps = status.get("caps_int") or {}
    for key in CAP_KEYS:
        if key not in caps:
            problems.append(f"{key} missing from /proc/self/status")
            continue
        if expect_mask is None:
            if key in ("CapBnd", "CapAmb") and caps[key] != 0:
                problems.append(
                    f"{key}={caps[key]:#x} "
                    f"({','.join(cap_names(caps[key])) or 'none'}) is not empty"
                )
            continue
        if caps[key] != expect_mask:
            problems.append(
                f"{key}={caps[key]:#x} ({','.join(cap_names(caps[key])) or 'none'}) "
                f"!= required {expect_mask:#x} "
                f"({','.join(cap_names(expect_mask)) or 'none'})"
            )
    if expect_mask is None:
        return problems
    for key in ("CapPrm", "CapEff"):
        value = caps.get(key)
        if not isinstance(value, int):
            continue
        for index in FORBIDDEN_AT_EXEC:
            if value & (1 << index):
                problems.append(f"{key} carries {CAP_NAMES[index]}")
    return problems


def identity_problems(status: dict, *, uid: int, gid: int,
                      groups: tuple[int, ...], expect_mask: int) -> list[str]:
    """The full drop-exec expectation: ids, groups and every capability."""
    problems: list[str] = []
    real_uid = status.get("uid") or []
    real_gid = status.get("gid") or []
    if len(real_uid) != 4 or any(value != uid for value in real_uid):
        problems.append(f"Uid {real_uid} != [{uid}, {uid}, {uid}, {uid}]")
    if len(real_gid) != 4 or any(value != gid for value in real_gid):
        problems.append(f"Gid {real_gid} != [{gid}, {gid}, {gid}, {gid}]")
    if sorted(status.get("groups") or []) != sorted(set(groups)):
        problems.append(f"Groups {status.get('groups')} != {sorted(set(groups))}")
    problems.extend(caps_problems(status, expect_mask))
    return problems


class Sys:
    """The real syscall layer.  Every call is injectable for the unit tests."""

    def __init__(self) -> None:
        self._libc = ctypes.CDLL(None, use_errno=True)

    def geteuid(self) -> int:
        return os.geteuid()

    def prctl(self, option: int, arg2: int = 0) -> int:
        ctypes.set_errno(0)
        result = self._libc.prctl(
            ctypes.c_int(option),
            ctypes.c_ulong(arg2),
            ctypes.c_ulong(0),
            ctypes.c_ulong(0),
            ctypes.c_ulong(0),
        )
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return result

    def read_last_cap(self) -> int:
        try:
            return int(Path("/proc/sys/kernel/cap_last_cap").read_text(
                encoding="utf-8").strip())
        except (OSError, ValueError):
            return LAST_CAP_FALLBACK

    def setgroups(self, groups) -> None:
        os.setgroups(sorted(set(int(group) for group in groups)))

    def setresgid(self, gid: int) -> None:
        os.setresgid(gid, gid, gid)

    def setresuid(self, uid: int) -> None:
        os.setresuid(uid, uid, uid)

    def read_status(self) -> str:
        return Path("/proc/self/status").read_text(encoding="utf-8")

    def self_starttime(self) -> str:
        """`/proc/self/stat` field 22 (starttime), as the shell helper reads it."""
        raw = Path("/proc/self/stat").read_text(encoding="utf-8")
        rest = raw.rsplit(")", 1)[1].split()
        return rest[19]

    def open_ready(self, path: str):
        """Open the readiness marker **before** the drop.

        Permissions are checked at open() time, so a root-opened descriptor stays
        writable after the uid change.  O_CLOEXEC keeps it out of the target's
        file-descriptor table.
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0)
        return os.fdopen(os.open(path, flags, 0o640), "w", encoding="utf-8")

    def write_ready(self, handle, data: dict) -> None:
        handle.seek(0)
        handle.truncate()
        json.dump(data, handle, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())

    def open_record(self, path: str):
        return open(path, "w", encoding="utf-8")

    def write_record(self, handle, data: dict) -> None:
        handle.seek(0)
        handle.truncate()
        json.dump(data, handle, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())

    def execvp(self, program: str, argv: list[str]) -> None:
        os.execvp(program, argv)


def _exec_exit_code(error: OSError) -> int:
    if error.errno in (getattr(os, "ENOENT", 2), getattr(os, "ENOTDIR", 20)):
        return EXIT_EXEC_MISSING
    return EXIT_EXEC_DENIED


def _record_base(mode: str, expect: str, target: str) -> dict:
    return {
        "mode": mode,
        "expect": expect,
        "expect_mask": EXPECTATIONS[expect],
        "target": target,
        "source": "/proc/self/status",
        "verified": False,
        "ok": False,
        "problems": [],
    }


def _fill_measured(record: dict, status: dict) -> None:
    record["uid"] = list(status.get("uid") or [])
    record["gid"] = list(status.get("gid") or [])
    record["groups"] = list(status.get("groups") or [])
    record["caps"] = dict(status.get("caps") or {})
    record["caps_int"] = dict(status.get("caps_int") or {})


def run_drop_exec(*, uid: int, gid: int, groups: tuple[int, ...],
                  program: str, args: list[str], record_path: str = "",
                  ready_path: str = "", sys_layer=None) -> int:
    """Drop every privilege, verify it, then exec ``program``.

    Returns only on failure; on success the process image is replaced.  The one
    exception is the reviewed ``root`` role (uid 0): it keeps its own capability
    sets because the kernel cannot strip uid 0, and the gate's only claim for it
    is "root may execute the main stage".  It still empties the bounding and
    ambient sets and still records the measured vectors, so nothing is assumed.
    """
    layer = sys_layer or Sys()
    expect = "zero" if uid != 0 else "root"
    record = _record_base("drop-exec", expect, program)
    record["requested_uid"] = uid
    record["requested_gid"] = gid
    record["requested_groups"] = sorted(set(groups))

    if layer.geteuid() != 0:
        record["problems"] = ["drop-exec requires euid 0"]
        print("uid_exec: drop-exec requires euid 0", file=sys.stderr)
        return EXIT_VERIFY_FAILED
    if uid not in LAB_IDS or gid not in LAB_IDS:
        record["problems"] = [
            f"refusing to drop to {uid}:{gid}; only the reviewed lab ids are allowed"
        ]
        for problem in record["problems"]:
            print(f"uid_exec: {problem}", file=sys.stderr)
        return EXIT_VERIFY_FAILED
    if any(group not in LAB_IDS for group in groups):
        record["problems"] = [
            f"refusing supplementary groups {sorted(groups)}; "
            "only the reviewed lab ids are allowed"
        ]
        for problem in record["problems"]:
            print(f"uid_exec: {problem}", file=sys.stderr)
        return EXIT_VERIFY_FAILED

    handle = None
    if record_path:
        try:
            handle = layer.open_record(record_path)
        except OSError as error:
            # Fail closed: a gate that cannot record its measurement must not
            # silently become a permission.
            print(f"uid_exec: cannot open the record {record_path}: {error}",
                  file=sys.stderr)
            return EXIT_VERIFY_FAILED
    # The readiness marker is opened while this process is still root, because
    # permissions are checked at open() time and the caller's wait must be able
    # to trust the write that happens after the drop.
    ready_handle = None
    if ready_path:
        try:
            ready_handle = layer.open_ready(ready_path)
        except OSError as error:
            print(f"uid_exec: cannot open the readiness marker {ready_path}: "
                  f"{error}", file=sys.stderr)
            _finish(handle, record, layer)
            _close(handle)
            return EXIT_VERIFY_FAILED

    try:
        layer.prctl(PR_SET_NO_NEW_PRIVS, 1)
    except OSError as error:
        record["problems"] = [f"PR_SET_NO_NEW_PRIVS failed: {error}"]
        _finish(handle, record, layer)
        _close(handle)
        return EXIT_VERIFY_FAILED

    # The bounding set can only be emptied while CAP_SETPCAP is still effective,
    # i.e. before the uid transition.  `cap_last_cap` bounds the real index space;
    # EINVAL only means the index is past it, so it is not an error.  Every real
    # index must be dropped, and the status verification below is the authority.
    drop_errors: list[str] = []
    for index in range(layer.read_last_cap() + 1):
        try:
            layer.prctl(PR_CAPBSET_DROP, index)
        except OSError as error:
            if error.errno != getattr(os, "EINVAL", 22):
                drop_errors.append(f"PR_CAPBSET_DROP({index}): {error}")
    if drop_errors:
        record["problems"] = drop_errors
        _finish(handle, record, layer)
        _close(handle)
        return EXIT_VERIFY_FAILED

    try:
        layer.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)
    except OSError as error:
        # Kernels without ambient support already have an empty ambient set;
        # the status verification below is the authority either way.
        if error.errno not in (getattr(os, "EINVAL", 22), getattr(os, "ENOSYS", 38)):
            record["problems"] = [f"clearing the ambient set failed: {error}"]
            _finish(handle, record, layer)
            _close(handle)
            return EXIT_VERIFY_FAILED

    # Group/gid first, uid last.  For a non-root target this is the transition
    # that makes the kernel clear cap_permitted and cap_effective
    # (capabilities(7), cap_emulate_setxuid()).  For the root role no id actually
    # changes, which is why its expectation is "record, do not judge".
    try:
        layer.setgroups(groups)
        layer.setresgid(gid)
        layer.setresuid(uid)
    except OSError as error:
        record["problems"] = [f"dropping groups/gid/uid failed: {error}"]
        _finish(handle, record, layer)
        _close(handle)
        return EXIT_VERIFY_FAILED

    try:
        status = parse_status(layer.read_status())
    except OSError as error:
        record["problems"] = [f"cannot read /proc/self/status: {error}"]
        _finish(handle, record, layer)
        _close(handle)
        return EXIT_VERIFY_FAILED

    _fill_measured(record, status)
    problems = identity_problems(status, uid=uid, gid=gid, groups=groups,
                                expect_mask=EXPECTATIONS[expect])
    record["problems"] = problems
    record["verified"] = not problems
    record["ok"] = not problems
    _finish(handle, record, layer)
    if problems:
        _close(handle)
        for problem in problems:
            print(f"uid_exec: {problem}", file=sys.stderr)
        return EXIT_VERIFY_FAILED

    return _exec(layer, record, handle, program, args,
                 ready_handle=ready_handle)


def run_verify_exec(*, expect: str, program: str, args: list[str],
                    ready_path: str = "", sys_layer=None) -> int:
    """Verify an already-dropped process, then exec ``program``."""
    layer = sys_layer or Sys()
    record = _record_base("verify-exec", expect, program)
    ready_handle = None
    if ready_path:
        # Guard is already dropped here, so the marker path must be writable by
        # the Guard uid; the driver creates it root-owned in the lab's `ready/`
        # directory with group 61000 and mode 0660.
        try:
            ready_handle = layer.open_ready(ready_path)
        except OSError as error:
            print(f"uid_exec: cannot open the readiness marker {ready_path}: "
                  f"{error}", file=sys.stderr)
            return EXIT_VERIFY_FAILED
    try:
        status = parse_status(layer.read_status())
    except OSError as error:
        record["problems"] = [f"cannot read /proc/self/status: {error}"]
        _close(ready_handle)
        return EXIT_VERIFY_FAILED

    _fill_measured(record, status)
    problems = caps_problems(status, EXPECTATIONS[expect])
    record["problems"] = problems
    record["verified"] = not problems
    record["ok"] = not problems
    if problems:
        _close(ready_handle)
        for problem in problems:
            print(f"uid_exec: {problem}", file=sys.stderr)
        return EXIT_VERIFY_FAILED

    try:
        layer.prctl(PR_SET_NO_NEW_PRIVS, 1)
    except OSError as error:
        _close(ready_handle)
        print(f"uid_exec: PR_SET_NO_NEW_PRIVS failed: {error}", file=sys.stderr)
        return EXIT_VERIFY_FAILED

    return _exec(layer, record, None, program, args,
                 ready_handle=ready_handle)


def _finish(handle, record: dict, layer) -> None:
    """Write the record.  The handle is kept open so a refused exec can add
    the kernel's errno to the same document."""
    if handle is None:
        return
    try:
        layer.write_record(handle, record)
    except OSError as error:  # pragma: no cover - defensive
        print(f"uid_exec: cannot write the record: {error}", file=sys.stderr)


def _close(handle) -> None:
    if handle is None:
        return
    try:
        handle.close()
    except OSError:  # pragma: no cover - defensive
        pass


def _exec(layer, record: dict, handle, program: str, args: list[str],
          *, ready_handle=None) -> int:
    """Publish the readiness marker, then execve.

    The marker is written *after* the capability verification and immediately
    before the ``execve``, so a caller that sees it knows the drop completed and
    the next thing that happens is the target's exec.  It carries this process's
    pid and start time so the waiter cannot be satisfied by a reused PID.
    """
    if ready_handle is not None:
        try:
            layer.write_ready(ready_handle, {
                "pid": os.getpid(),
                "start": layer.self_starttime(),
                "mode": record.get("mode"),
                "expect": record.get("expect"),
                "uid": record.get("uid"),
                "gid": record.get("gid"),
                "groups": record.get("groups"),
                "caps_int": record.get("caps_int"),
                "verified": True,
                "ok": True,
            })
        except (OSError, ValueError) as error:
            # Without the marker the caller cannot distinguish "dropped and about
            # to exec" from "still the root shim", so refusing is the only safe
            # answer.
            print(f"uid_exec: cannot publish the readiness marker: {error}",
                  file=sys.stderr)
            _close(ready_handle)
            return EXIT_VERIFY_FAILED
        _close(ready_handle)
    argv = [program, *args]
    try:
        layer.execvp(program, argv)
    except OSError as error:
        record["exec_errno"] = error.errno
        record["exec_error"] = error.strerror or str(error)
        _finish(handle, record, layer)
        _close(handle)
        print(f"uid_exec: exec {program} refused: {error}", file=sys.stderr)
        return _exec_exit_code(error)
    return 0  # pragma: no cover - execvp never returns on success


def main(argv: list[str]) -> int:
    if "--" not in argv:
        print("uid_exec: a literal '--' must separate the shim options from the "
              "program", file=sys.stderr)
        return 2
    split = argv.index("--")
    head, tail = argv[:split], argv[split + 1:]
    if not head:
        print("uid_exec: a mode is required", file=sys.stderr)
        return 2
    if not tail:
        print("uid_exec: a program is required after '--'", file=sys.stderr)
        return 2

    mode, options = head[0], head[1:]
    try:
        if mode == "drop-exec":
            parser = argparse.ArgumentParser(prog="uid_exec.py drop-exec")
            parser.add_argument("--uid", type=int, required=True)
            parser.add_argument("--gid", type=int, required=True)
            parser.add_argument("--groups", default="")
            parser.add_argument("--record", default="")
            parser.add_argument("--ready", default="")
            # `--uid 0` is the reviewed root peer only.  It is refused unless the
            # caller says so explicitly, so this helper cannot be used as a
            # general "exec as root with an empty bounding/ambient set" primitive.
            parser.add_argument("--allow-uid-zero", action="store_true")
            args = parser.parse_args(options)
            if args.uid == 0 and not args.allow_uid_zero:
                print("uid_exec: --uid 0 requires --allow-uid-zero (reviewed "
                      "root-peer call only)", file=sys.stderr)
                return EXIT_VERIFY_FAILED
            groups = tuple(int(item) for item in args.groups.split(",")
                           if item.strip())
            return run_drop_exec(uid=args.uid, gid=args.gid, groups=groups,
                                 program=tail[0], args=tail[1:],
                                 record_path=args.record,
                                 ready_path=args.ready)
        if mode == "verify-exec":
            parser = argparse.ArgumentParser(prog="uid_exec.py verify-exec")
            parser.add_argument("--expect", choices=sorted(EXPECTATIONS),
                                required=True)
            parser.add_argument("--ready", default="")
            args = parser.parse_args(options)
            return run_verify_exec(expect=args.expect, program=tail[0],
                                   args=tail[1:], ready_path=args.ready)
    except (ValueError, UnicodeDecodeError) as error:
        # Off-contract input must still fail closed: 125 means "the mechanism
        # could not be verified", and 1 would look like an ordinary harness bug.
        print(f"uid_exec: invalid input: {error}", file=sys.stderr)
        return EXIT_VERIFY_FAILED
    print(f"uid_exec: unknown mode {mode!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
