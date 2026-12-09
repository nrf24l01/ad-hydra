# Gate 3 source bundle — independent static audit

**Verdict: provenance accepted with caveats. No blockers.**

Read-only: `tar`/`sha256sum`/`find`/`stat` plus one import of `visible_traffic_harness.py` to call
`source_fingerprint()` (pure file IO + a `git` probe that fails harmlessly without `.git`). No Hydra,
Cargo, network or SSH execution.

## Verified

**Hashes match.** Archive `2a030865…` (4,597,760 B) and stamp `6bf5fabd…` both match the published
values. `target/release/.hydra-build-stamp.json` inside the archive is byte-identical to the standalone
stamp (same sha256).

**Archive is clean.** 357 entries = 279 regular files + 78 directories. **No** symlinks, hardlinks,
device nodes, absolute paths or `..` components. Top level is only `apps/ crates/ migrations/ contracts/
config/ target/ tests/ Cargo.toml Cargo.lock rust-toolchain.toml` — **no `.git`, no binaries, no
`docs/`, no unrelated user files**. The single `target/` entry is the stamp itself. No credentials,
tokens or private keys; the only PEM-shaped strings are `#[cfg(test)]` fixtures with literal `invalid` /
`secret` bodies (`http.rs:839,1113`).

**PAX nanoseconds really are load-bearing and preserved.** All 357 members carry pax headers and
fractional `mtime` (9 decimal places). Round-tripping through GNU `tar -xf` on this host reproduces the
fingerprint **exactly**: `files: 276`, `hash: 53983ad27756f2b34bbe13de296dae677061af950d2ccad4fb9ede0abfe02ac0`.

**Stamp hashes are the r3 binaries.** `1d87d339…` / `5d28f68e…` equal the shipped r3 artifacts.

**Build-mtime guard passed for the right reason.** Newest fingerprint input is
`services/tests.rs` at 14:50:42; the stamp records binary mtime 15:42:05, so
`write_build_stamp`'s "binary older than newest source" refusal did not fire. That conclusion is
independently corroborated: the r3 build ran after 14:50:42 (r3 `provenance.json` `generated_at`
12:19:15Z) and the source hash is unchanged since, so the binaries genuinely postdate the last edit.

**No `.git` ⇒ `dirty: 0` is "no metadata", not "clean".** Confirmed in source: `source_fingerprint()`
runs `git rev-parse`/`git status` with `check=False`, so without `.git` it returns `head: ""`,
`dirty: 0`. My recomputation reproduced exactly that. The authoritative dirty fact stays in the stamp
(`head ff6a2ae`, `dirty 79`) and `provenance.json`.

**`build_command` is the helper's template, not the real invocation.** Confirmed at
`visible_traffic_harness.py:433-436`: a hardcoded f-string `cargo build --locked --release -p hydra-core
-p hydra-proxy`, which omits `--target x86_64-unknown-linux-musl`. The real command lives in
`provenance.json.build.command`. The doc states this; it is accurate.

**`created_at` is stamp time, not build time.** Confirmed at `:429` — `time.strftime(...)` at write
time. Binary mtimes are the separate field. The doc says so.

## Caveats (none blocking)

1. **`release_evidence: true` must not be read as "release done".** `provenance_after()` sets
   `release_evidence = (not source_changed_mid_run) and not source_moved_since_build` (`:1949`), both
   hash-based. On a gitless staged tree both are trivially satisfied, so Gate 3 will report
   `release_evidence: true` while M2–M7 are unimplemented and the eight-milestone request is unfinished.
   It means "this run's inputs matched this stamp", nothing more. Cite it that way.
2. **Stamp `dirty: 79` is already stale** — the live tree reports 80. Harmless (the helper compares only
   `hash`), and it usefully demonstrates the field is informational.
3. **Stamp binary `mtime` (15:42:05) is not the shipped copy's mtime** (15:19:04, a `cp` timestamp). No
   code path compares it — `binaries_match_stamp` is sha256-only (`:1267-1281`) — but do not use it to
   date the build.
4. **Not rebuildable.** The archive is scoped to the 276 fingerprint inputs; there is no `frontend/`, so
   `rust-embed` would fail on a rebuild. Correct for its stated purpose ("exact inputs
   `visible_traffic_harness.py` needs"), wrong for "reproduce the binary from source".
5. **Gate 3 still NOT RUN.** This audit says the stamp is honest and the inputs match; it says nothing
   about 128-flow behaviour.
