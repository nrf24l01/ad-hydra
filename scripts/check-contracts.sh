#!/bin/sh
set -eu
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# Both canonical protobuf packages are descriptor-checked independently, and guard.proto must
# compile its import of the canonical proxy package (`--include_imports`).
protoc -I contracts --descriptor_set_out="$scratch/proxy.pb" contracts/hydra/proxy/v1/proxy.proto
protoc -I contracts --include_imports --descriptor_set_out="$scratch/guard.pb" \
  contracts/hydra/proxy/v1/proxy.proto contracts/hydra/guard/v1/guard.proto
cargo run --locked --quiet -p hydra-core -- openapi > "$scratch/openapi.yaml"
diff -u contracts/openapi.yaml "$scratch/openapi.yaml"
python3 scripts/check-architecture.py
