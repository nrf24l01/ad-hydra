#!/usr/bin/env python3
"""Canonical source manifest for a pre-build provenance claim.

The previous report cited a "combined" hash whose recipe could not be reproduced.
This script exists so the claim is verifiable: it prints a manifest and its
canonical-JSON hash, and the recipe is the file you are reading.

Scope is the set of *source inputs* that decide the binaries and the harness —
not the whole checkout. That deliberately excludes documentation, `scratch/`,
`.VSCodeCounter/`, `ad-test/`, plugin build output and any user file.

Usage:
    python3 scripts/source-manifest.py            # print manifest + hash
    python3 scripts/source-manifest.py --check H  # exit 0 if the hash matches H

Determinism:
  * paths are POSIX-relative to the repository root and sorted by byte order;
  * `sha256` is over the file's raw bytes, no normalisation;
  * `bytes` is the file size;
  * fflush output is `json.dumps(manifest, sort_keys=True, separators=(",", ":"))`
    encoded UTF-8, so the hash does not depend on indentation;
  * the hash covers `{"files": [...], "schema": 1}` only — no timestamps, no
    host paths, no environment.
"""

import argparse
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Directories whose contents are source inputs.
SOURCE_ROOTS = (
    "apps",
    "crates",
    "contracts",
    "migrations",
    "frontend/src",
    "tests",
    "scripts",
    "plugins/examples/length-prefixed/src",
    "plugins/examples/request-checker",
    "config",
    "deploy",
)

# Individual files that are source inputs.
SOURCE_FILES = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    "frontend/package.json",
    "frontend/bun.lock",
    "frontend/tsconfig.json",
    "frontend/vite.config.ts",
)

# Extensions that are build inputs within the roots above. Anything else (logs,
# screenshots, build output) is not a source input.
SUFFIXES = {
    ".rs", ".toml", ".lock", ".json", ".yaml", ".yml", ".proto", ".sql",
    ".ts", ".tsx", ".vue", ".css", ".html", ".sh", ".py", ".md", ".js", ".mjs",
}
# Documentation is not a build input.
EXCLUDE_SUFFIXES = {".md"}
EXCLUDE_DIRS = {"target", "node_modules", "dist", "__pycache__", ".git"}
# A frontend build output is generated, never an input.
EXCLUDE_PREFIXES = ("frontend/dist/", "plugins/examples/crypter-grpc/", "scratch/")


def is_excluded(relative: str) -> bool:
    if any(relative.startswith(prefix) for prefix in EXCLUDE_PREFIXES):
        return True
    parts = relative.split("/")
    return any(part in EXCLUDE_DIRS for part in parts[:-1])


def collect() -> list[dict]:
    paths: set[pathlib.Path] = set()
    for root in SOURCE_ROOTS:
        base = ROOT / root
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(ROOT).as_posix()
            if is_excluded(relative) or path.suffix not in SUFFIXES:
                continue
            if path.suffix in EXCLUDE_SUFFIXES:
                continue
            paths.add(path)
    for name in SOURCE_FILES:
        path = ROOT / name
        if path.is_file():
            paths.add(path)
    entries = []
    for path in sorted(paths, key=lambda p: p.relative_to(ROOT).as_posix().encode()):
        relative = path.relative_to(ROOT).as_posix()
        data = path.read_bytes()
        entries.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            }
        )
    return entries


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", metavar="HASH", help="exit non-zero unless this hash matches")
    args = parser.parse_args(argv)

    files = collect()
    manifest = {"schema": 1, "files": files}
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(canonical).hexdigest()

    if args.check:
        if digest == args.check:
            print(f"OK {digest}")
            return 0
        print(f"MISMATCH expected {args.check} actual {digest}", file=sys.stderr)
        return 1

    print(json.dumps({"canonical_json_sha256": digest, "file_count": len(files)}, indent=2))
    print(f"\n# {len(files)} source inputs; hash covers this manifest only:")
    print(json.dumps(manifest, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
