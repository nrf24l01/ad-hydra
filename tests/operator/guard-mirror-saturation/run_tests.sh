#!/bin/sh
# Pure M3 harness tests. No network, socket, listener, Hydra binary, namespace,
# mount, BPF, container, SSH or VM command is used.
set -eu
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
exec python3 -m unittest discover -s . -p 'test_*.py' -v
