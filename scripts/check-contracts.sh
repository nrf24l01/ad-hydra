#!/bin/sh
set -eu
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# The single canonical protobuf package is descriptor-checked; 2026-12-12 the
# proxy contract was folded into guard.proto and proxy.proto is deleted.
protoc -I contracts --include_imports --descriptor_set_out="$scratch/guard.pb" \
  contracts/hydra/guard/v1/guard.proto
cargo run --locked --quiet -p hydra-core -- openapi > "$scratch/openapi.yaml"
diff -u contracts/openapi.yaml "$scratch/openapi.yaml"
python3 scripts/check-architecture.py
