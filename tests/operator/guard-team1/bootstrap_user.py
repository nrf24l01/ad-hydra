#!/usr/bin/env python3
"""Create a lab-only Core admin user without putting the password in argv.

`hydra-core create user` prompts on `/dev/tty` via `rpassword`. This helper
allocates a pty, disables terminal echo *before* writing anything, makes the pty
the child's controlling terminal, writes the password read from stdin, and
drains the child output. The password never appears in argv, the environment, a
log file, or an artifact.

Usage:
  printf '%s\\n' "$PASSWORD" | bootstrap_user.py \
    --core <hydra-core> --database <db> --key <key> --username <name>

Exit code is the child's exit code. Only the created user id (or a short error)
is printed.
"""

from __future__ import annotations

import argparse
import os
import pty
import select
import sys
import termios
import time


def disable_echo(fd: int) -> None:
    """Clear ECHO/ECHONL on a pty so written bytes are never echoed back."""
    attrs = termios.tcgetattr(fd)
    attrs[3] &= ~(termios.ECHO | termios.ECHONL)
    termios.tcsetattr(fd, termios.TCSANOW, attrs)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--username", required=True)
    args = parser.parse_args(argv)

    password = sys.stdin.readline().rstrip("\n")
    if not password:
        print("bootstrap_user: password must be supplied on stdin", file=sys.stderr)
        return 2

    pid, fd = pty.fork()
    if pid == 0:  # child
        try:
            # Belt and braces: disable echo on the controlling terminal before
            # exec, so even the prompt cannot echo typed bytes.
            disable_echo(0)
        except (OSError, termios.error):
            pass
        try:
            os.execv(
                args.core,
                [
                    args.core,
                    "--database",
                    args.database,
                    "--key",
                    args.key,
                    "create",
                    "user",
                    args.username,
                ],
            )
        except OSError as error:
            print(f"bootstrap_user: exec failed: {error}", file=sys.stderr)
            os._exit(127)

    # The parent must clear echo before writing: the child may not have run yet.
    try:
        disable_echo(fd)
    except (OSError, termios.error):
        print("bootstrap_user: cannot disable pty echo", file=sys.stderr)
        os.close(fd)
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        return 2

    os.write(fd, (password + "\n").encode("utf-8"))
    output = bytearray()
    try:
        while True:
            ready, _, _ = select.select([fd], [], [], 30)
            if not ready:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output.extend(chunk)
    finally:
        os.close(fd)

    # Bounded reap: a child that never exits must not hang the driver.
    deadline = time.monotonic() + 30
    status = None
    while time.monotonic() < deadline:
        reaped, status = os.waitpid(pid, os.WNOHANG)
        if reaped == pid:
            break
        time.sleep(0.1)
    else:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        print("bootstrap_user: create user timed out", file=sys.stderr)
        return 1
    code = os.waitstatus_to_exitcode(status)
    # Print only the last non-empty line (the user id on success). The prompt
    # and any echoed control characters are discarded.
    lines = [line.strip() for line in output.decode("utf-8", "replace").splitlines()]
    meaningful = [line for line in lines if line and line != "Password: "]
    if meaningful:
        print(meaningful[-1])
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
