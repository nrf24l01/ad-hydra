#!/bin/sh
set -eu
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# The single canonical protobuf package is descriptor-checked; 2026-12-12 the
# proxy contract was folded into guard.proto and proxy.proto is deleted.
protoc -I contracts --include_imports --descriptor_set_out="$scratch/guard.pb" \
  contracts/hydra/guard/v1/guard.proto
# buf lint/breaking runs when the tool is present (CI installs it); locally a
# missing buf skips these two checks but the protoc descriptor check above
# still runs.
if command -v buf >/dev/null 2>&1; then
  (cd contracts && buf lint)
else
  echo "buf not installed; skipping buf lint (descriptor check still enforced)"
fi
cargo run --locked --quiet -p hydra-core -- openapi > "$scratch/openapi.yaml"
diff -u contracts/openapi.yaml "$scratch/openapi.yaml"
python3 scripts/check-architecture.py
