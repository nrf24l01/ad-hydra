#!/usr/bin/env python3
"""Typed command/process layer for the M3 runtime adapter.

Everything here is injected: the ``SubprocessRunner`` is the only implementation
that touches the OS, and the tests replace it. The process manager records the
real identity (pid + start time + executable + network-namespace inode) **after
the child's exec chain has settled** — ``ip netns exec`` setns+execvp's in the
spawned pid — and refuses to signal a pid whose identity changed afterwards.
That closes both the "signal a reused pid" class of defect and the run-3 "record
the ``ip`` trampoline instead of the lab process" defect.

The fixture children (``python3 -m m3_traffic`` / ``-m m3_collector``) get an
explicit ``PYTHONPATH`` pointing at this directory, derived from the module file,
so they import regardless of the operator's working directory.

No module here starts a process at import time.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass

import m3_evidence as evidence

NETNS_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")

# How long an owned child's identity is polled for stability after spawn, and
# how often. `ip netns exec` performs setns()+execvp() in the spawned pid, which
# changes both `exe` and `netns_inode`; the record must describe the process that
# will actually run, not the `ip` trampoline.
IDENTITY_STABILIZE_TIMEOUT = 2.0
IDENTITY_POLL_SECONDS = 0.05
# A minimum window before two identical reads are trusted. This is only a floor;
# the structural guarantee is the `(pid, starttime)` anchor plus, for an
# `ip netns exec` child, proof that `exe`/`netns_inode` changed (see
# `_stabilized_identity`), so a slow trampoline can never be accepted.
IDENTITY_MIN_SETTLE_SECONDS = 0.1

# The fixture children are `python3 -m m3_<module>`; they must be importable
# regardless of the operator's working directory.
FIXTURE_MODULES = ("m3_traffic", "m3_collector")


def default_harness_dir() -> str:
    """The harness directory, derived from this module's file. No override.

    The production launch runs a repo-root-relative entrypoint and names no
    working directory, so the fixture children cannot rely on the inherited CWD.
    """
    return os.path.dirname(os.path.abspath(__file__))


def is_fixture_module_argv(argv) -> bool:
    """True only for `python… -m m3_traffic|m3_collector` (also inside netns)."""
    items = [str(item) for item in (argv or [])]
    for index, item in enumerate(items[:-1]):
        if item == "-m" and items[index + 1] in FIXTURE_MODULES:
            return True
    return False


def child_env(env=None, *, harness_dir: str | None = None) -> dict:
    """The child environment for a fixture module: inherit + prepend PYTHONPATH.

    ``env`` semantics are preserved (a ``None`` base means "inherit the parent
    environment", exactly as before); only ``PYTHONPATH`` changes, and only for
    the `-m m3_*` children. The CWD is untouched.
    """
    base = dict(os.environ if env is None else env)
    directory = harness_dir or default_harness_dir()
    inherited = base.get("PYTHONPATH") or ""
    base["PYTHONPATH"] = (directory + os.pathsep + inherited if inherited
                          else directory)
    return base


def child_env_for(argv, env=None, *, harness_dir: str | None = None):
    """The env to pass for this argv: an injected one, or None to inherit."""
    if not is_fixture_module_argv(argv):
        return env
    return child_env(env, harness_dir=harness_dir)


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    # True only when the executable itself was missing (FileNotFoundError), so
    # an "absent tool" inference is never made from a bare exit code 127.
    executable_missing: bool = False

    def as_dict(self) -> dict:
        return {
            "argv": list(self.argv),
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "executable_missing": self.executable_missing,
        }


class ProcessHandle:
    """A started child. The production implementation wraps ``Popen``."""

    def __init__(self, pid: int):
        self.pid = pid

    def wait(self, timeout):  # pragma: no cover - overridden
        raise NotImplementedError

    def terminate(self):  # pragma: no cover - overridden
        raise NotImplementedError

    def kill(self):  # pragma: no cover - overridden
        raise NotImplementedError


class _PopenHandle(ProcessHandle):
    def __init__(self, popen):
        super().__init__(popen.pid)
        self._popen = popen

    def wait(self, timeout):
        return self._popen.wait(timeout=timeout)

    def terminate(self):
        self._popen.terminate()

    def kill(self):
        self._popen.kill()


class SubprocessRunner:
    """The only OS-touching runner. No shell, explicit timeout, no inherit-env."""

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        try:
            completed = subprocess.run(
                list(argv), input=stdin, capture_output=True, text=True,
                timeout=timeout, env=env, cwd=cwd, check=False,
            )
        except subprocess.TimeoutExpired as error:
            return CommandResult(
                argv=tuple(argv), returncode=124,
                stdout=(error.stdout or "") if isinstance(error.stdout, str) else "",
                stderr=(error.stderr or "") if isinstance(error.stderr, str) else "",
                timed_out=True,
            )
        except FileNotFoundError as error:
            # An absent executable is a typed 127 (shell convention) and is
            # marked, so a caller can distinguish "tool missing" from a tool
            # that exists and itself exits 127.
            return CommandResult(argv=tuple(argv), returncode=127,
                                 stderr=str(error), executable_missing=True)
        return CommandResult(
            argv=tuple(argv), returncode=completed.returncode,
            stdout=completed.stdout or "", stderr=completed.stderr or "",
        )

    def spawn(self, argv, *, stdin=None, env=None, cwd=None):
        popen = subprocess.Popen(
            list(argv), stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=env, cwd=cwd, start_new_session=True,
        )
        return _PopenHandle(popen)


def netns_argv(namespace: str, argv: list[str]) -> list[str]:
    """The exact ``ip netns exec`` argv. A namespace name is strictly bounded."""
    if not isinstance(namespace, str) or not NETNS_NAME_RE.match(namespace):
        raise ValueError("namespace must match [A-Za-z0-9_.-]{1,32}")
    if not argv or not all(isinstance(item, str) and item for item in argv):
        raise ValueError("argv must be a non-empty list of strings")
    return ["ip", "netns", "exec", namespace, *argv]


def is_netns_exec_argv(argv) -> bool:
    """True for the exact ``["ip", "netns", "exec", <ns>, …]`` shape.

    Fail closed: any argv whose program basenames to ``ip`` also returns True, so
    a future absolute-path (``/usr/sbin/ip``) or ``ip -n <ns> exec`` form can
    never silently drop the exec proof.
    """
    items = [str(item) for item in (argv or [])]
    if not items:
        return False
    if len(items) >= 4 and items[:3] == ["ip", "netns", "exec"]:
        return True
    return os.path.basename(items[0]) == "ip"


def check_owned_marker(path: str) -> bool:
    """An owned marker must be a regular, non-symlink file."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    import stat as stat_module
    return stat_module.S_ISREG(info.st_mode) and not os.path.islink(path)



def default_harness_netns_inode() -> int | None:
    """The harness's own network-namespace inode, read via the identity seam.

    Used as the *positive* baseline for the exec proof: an `ip netns exec` child
    must end up in a different netns than the harness. Returns ``None`` when it
    cannot be read, which fails the proof closed.
    """
    entry = evidence.pid_identity(os.getpid())
    if not isinstance(entry, dict):
        return None
    inode = entry.get("netns_inode")
    return inode if type(inode) is int else None


def _netns_entered(current, harness_netns_inode: int | None) -> bool:
    """Did an `ip netns exec` child positively enter a different netns?

    The proof is absolute (the child's netns differs from the harness's own), not
    relative to a sampled first read, so a parent descheduled past the exec can
    no longer make a healthy child unreachable.
    """
    if harness_netns_inode is None or not isinstance(current, dict):
        return False
    inode = current.get("netns_inode")
    return type(inode) is int and inode != harness_netns_inode


class ProcessManager:
    """Start/stop owned children with identity-before-signal semantics.

    The recorded identity is the one observed **after** the child's exec chain
    has settled (``ip netns exec`` setns+execvp's in the spawned pid), so
    ``alive``/``stop`` recognise the real process. A later genuine change is
    still detected: the comparison itself is unchanged.
    """

    def __init__(self, runner, *, identity=None, signal_fn=None, clock=None,
                 sleep=None, harness_netns_inode=None):
        self._runner = runner
        self._identity = identity if identity is not None else evidence.pid_identity
        self._signal = signal_fn if signal_fn is not None else os.kill
        self._clock = clock if clock is not None else time.monotonic
        self._sleep = sleep if sleep is not None else time.sleep
        # Read once per stabilization (N1): the positive baseline for the exec
        # proof is the harness's own netns, not a sampled child read.
        self._harness_netns_inode = (
            harness_netns_inode if harness_netns_inode is not None
            else default_harness_netns_inode)

    def _stabilized_identity(self, pid: int, *, require_exec: bool = False) -> dict:
        """Poll the identity of the *spawned* process until it settles.

        Acceptance requires all of:
          * two consecutive identical reads,
          * the identity still describes the spawned kernel process
            (same ``pid`` and ``starttime`` — ``exe``/``netns_inode`` may
            legitimately change on exec),
          * at least ``IDENTITY_MIN_SETTLE_SECONDS`` since spawn,
          * a readable ``exe`` (a zombie/dead child reads ``None`` and must not
            be accepted as a live one),
          * for an ``ip netns exec`` child, positive proof that the exec
            happened: the accepted ``netns_inode`` differs from the harness's
            own ``/proc/self/ns/net`` inode (read once, here).

        Bounded by the clock deadline and a hard read cap. Every non-accepting
        exit fails closed: ``identity=None`` with a typed reason.
        """
        start = self._clock()
        first = self._identity(pid)
        harness_netns = None
        if require_exec:
            harness_netns = self._harness_netns_inode()
            if harness_netns is None:
                # No positive baseline: fail closed immediately, same shape.
                return {"identity": None, "spawn_identity": first,
                        "stabilized": False,
                        "reason": "identity_settle_timeout",
                        "settle_seconds": 0.0}
        previous = first
        reads = 1
        max_reads = int(IDENTITY_STABILIZE_TIMEOUT / IDENTITY_POLL_SECONDS) + 2
        while True:
            elapsed = self._clock() - start
            remaining = IDENTITY_STABILIZE_TIMEOUT - elapsed
            if remaining <= 0 or reads >= max_reads:
                # Cap/timeout: report no identity, never a plausible last one.
                return {"identity": None, "spawn_identity": first,
                        "stabilized": False,
                        "reason": "identity_settle_timeout",
                        "settle_seconds": min(elapsed,
                                              IDENTITY_STABILIZE_TIMEOUT)}
            self._sleep(min(IDENTITY_POLL_SECONDS, remaining))
            current = self._identity(pid)
            reads += 1
            settle = self._clock() - start
            if current is None and previous is None:
                # Gone before it ever settled: record what was observed.
                return {"identity": None, "spawn_identity": first,
                        "stabilized": False, "reason": "identity_gone",
                        "settle_seconds": min(settle,
                                              IDENTITY_STABILIZE_TIMEOUT)}
            if (current == previous and current is not None
                    and self._same_kernel_process(first, current)
                    and current.get("exe") is not None
                    and settle >= IDENTITY_MIN_SETTLE_SECONDS
                    and (not require_exec
                         or _netns_entered(current, harness_netns))):
                return {"identity": current, "spawn_identity": first,
                        "stabilized": True, "reason": "ok",
                        "settle_seconds": min(settle,
                                              IDENTITY_STABILIZE_TIMEOUT)}
            previous = current

    @staticmethod
    def _same_kernel_process(first, current) -> bool:
        """The accepted identity must still be the process we spawned."""
        if not isinstance(first, dict) or not isinstance(current, dict):
            return False
        return (first.get("pid") is not None
                and current.get("pid") == first.get("pid")
                and current.get("starttime") is not None
                and current.get("starttime") == first.get("starttime"))

    def start(self, argv, *, stdin=None, env=None, cwd=None) -> dict:
        handle = self._runner.spawn(list(argv), stdin=stdin, env=env, cwd=cwd)
        observed = self._stabilized_identity(
            handle.pid, require_exec=is_netns_exec_argv(argv))
        return {
            "argv": list(argv),
            "handle": handle,
            "pid": handle.pid,
            # Provenance: the identity right after spawn (pre-exec for a
            # `ip netns exec` child) and the stable one used for every decision.
            "spawn_identity": observed["spawn_identity"],
            "identity": observed["identity"],
            "identity_stabilized": observed["stabilized"],
            # Why: ok | identity_settle_timeout | identity_gone
            "identity_reason": observed["reason"],
            "identity_settle_seconds": round(observed["settle_seconds"], 3),
            "identity_lost": observed["identity"] is None,
        }

    def alive(self, record: dict) -> bool:
        current = self._identity(record["pid"])
        return evidence.same_process(record.get("identity"), current)

    def stop(self, record: dict, *, timeout: float = 5.0) -> dict:
        if (record.get("identity_stabilized") is not True
                or record.get("identity_lost") is True
                or record.get("identity") is None):
            # The harness never proved which process this is: it is NOT a
            # change finding, and the pid must never be signalled.
            return {"ok": False, "reason": "identity_not_stabilized",
                    "pid": record.get("pid"),
                    "identity": record.get("identity"),
                    "spawn_identity": record.get("spawn_identity"),
                    "identity_stabilized": record.get("identity_stabilized"),
                    "identity_lost": record.get("identity_lost"),
                    "identity_reason": record.get("identity_reason")}
        current = self._identity(record["pid"])
        if current is None:
            return {"ok": True, "reason": "already_gone", "pid": record["pid"]}
        if not evidence.same_process(record.get("identity"), current):
            # Both identities, so a future mismatch is diagnosable.
            return {"ok": False, "reason": "identity_changed",
                    "pid": record["pid"],
                    "recorded_identity": record.get("identity"),
                    "observed_identity": current,
                    "spawn_identity": record.get("spawn_identity")}
        handle = record["handle"]
        try:
            handle.terminate()
            handle.wait(timeout=timeout)
            return {"ok": True, "reason": "terminated", "pid": record["pid"]}
        except Exception:  # noqa: BLE001 - fall through to a bounded kill
            try:
                handle.kill()
                handle.wait(timeout=timeout)
                return {"ok": True, "reason": "killed", "pid": record["pid"]}
            except Exception as error:  # noqa: BLE001
                return {"ok": False, "reason": type(error).__name__,
                        "pid": record["pid"]}

    def stop_all(self, records: list[dict], *, timeout: float = 5.0) -> dict:
        """Stop every owned child; a failure never skips the remaining ones."""
        results = []
        for record in records:
            try:
                results.append(self.stop(record, timeout=timeout))
            except Exception as error:  # noqa: BLE001
                results.append({"ok": False, "reason": type(error).__name__,
                                "pid": record.get("pid")})
        return {"ok": all(item["ok"] for item in results), "results": results}
