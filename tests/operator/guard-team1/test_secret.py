#!/usr/bin/env python3
"""Pure tests for secret handling in `bootstrap_user.py`.

Uses a local pty pair only: no network, no subprocess, no real credential. The
probe string is a dummy, never a real password.

Run: python3 tests/operator/guard-team1/test_secret.py
"""

from __future__ import annotations

import os
import pty
import select
import sys
import termios
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import bootstrap_user  # noqa: E402

FAILS = 0


def check(condition: bool, name: str, detail: str = "") -> None:
    global FAILS
    if condition:
        print(f"ok   {name}")
    else:
        FAILS += 1
        print(f"FAIL {name}{(' — ' + detail) if detail else ''}")


def test_disable_echo() -> None:
    master, slave = pty.openpty()
    try:
        bootstrap_user.disable_echo(master)
        attrs = termios.tcgetattr(master)
        check(not (attrs[3] & termios.ECHO), "secret: ECHO is cleared before writing")

        probe = b"echo-probe-not-a-secret\n"
        os.write(master, probe)
        ready, _, _ = select.select([master], [], [], 0.3)
        echoed = os.read(master, 4096) if ready else b""
        check(
            b"echo-probe-not-a-secret" not in echoed,
            "secret: the pty does not echo the written bytes",
            echoed.decode("utf-8", "replace"),
        )
    finally:
        os.close(master)
        os.close(slave)


def test_source_never_prints_password() -> None:
    import ast

    source = Path(bootstrap_user.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    printed = False
    written = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = getattr(func, "id", None)
        if name == "print":
            for arg in node.args:
                if isinstance(arg, ast.Name) and arg.id == "password":
                    printed = True
                if isinstance(arg, ast.JoinedStr) and any(
                    isinstance(value, ast.FormattedValue)
                    and isinstance(value.value, ast.Name)
                    and value.value.id == "password"
                    for value in arg.values
                ):
                    printed = True
        # A `.write(password)` on anything but the pty fd is a leak.
        if isinstance(func, ast.Attribute) and func.attr == "write":
            receiver = func.value
            is_os = isinstance(receiver, ast.Name) and receiver.id == "os"
            has_password = any(
                isinstance(arg, ast.Name) and arg.id == "password" for arg in node.args
            )
            if has_password and not is_os:
                written = True
    check(not printed, "secret: password is never printed")
    check(not written, "secret: password is never written to a file")
    check(
        source.count("os.write(fd, (password") == 1,
        "secret: the only password write is the pty",
    )
    check(
        "log_line" not in source or "password" not in source.split("log_line")[1],
        "secret: password is never logged",
    )


def main() -> int:
    test_disable_echo()
    test_source_never_prints_password()
    if FAILS:
        print(f"secret tests: {FAILS} failed")
        return 1
    print("secret tests: 2 passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
