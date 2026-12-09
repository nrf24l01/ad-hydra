# M1 artifacts r4 — independent final source/artifact review

**Verdict: r4 is a legitimate F2-only artifact. One claims-accuracy blocker remains — not a functionality
blocker.** F1 (group commit) is not in the tree and the doc claimed it was; F2 is implemented, correct and
well-tested; provenance, hashes and ELF are coherent. Nothing here is runtime proof.

**Scope of the blocker (manager decision, 2026-12-01).** The F1 finding blocks *approval of the written
claims*, not the artifact. r4's source and binary provenance are correct and F2 is independently safe, so
r4 stands as an F2-only candidate: no new binary is demanded merely to match a false doc, and no group
commit is to be added speculatively. F1/group commit is **deferred** unless the matched shape bench shows
fsync is actually limiting. Approval is released when the owner's corrected claims land (verified at that
time, not polled). The original false-claim finding is preserved below as audit.

Static only: `git diff`, `readelf`/`objdump`, `sha256sum`, vendored zstd sources. No Hydra, Cargo, build,
SSH, subagents or commits.

## BLOCKER (claims accuracy, preserved as audit) — F1 group commit does not exist in this tree

`PERFORMANCE-FIX.md` §4 states F1 is "already implemented, tested": *"The writer now drains what is
already admitted with a non-blocking `try_recv` … commits the group under one transaction, then sends one
ACK"*, with test `single_event_batches_are_committed_as_one_transaction` and a "production-loop test".

Source says otherwise:

| Check | Result |
|---|---|
| `git diff HEAD -- apps/hydra-core/src/infrastructure/proxy_client/capture.rs` | **empty — byte-identical to HEAD** |
| `grep -rn "try_recv" apps/hydra-core/src/infrastructure/` | only `critical.rs` and tests — never the capture writer |
| writer loop (`capture.rs:287-307`) | `while let Some(queued) = receiver.recv().await { … self.apply(queued.batch) }` — **one batch, one commit** |
| `commit_durable` signature (`repository.rs:1555`) | takes a single `DurableBatch`; no grouped variant |
| `commit_durable` call sites | `capture.rs:322` (epoch change) and `:452` (main) — both one batch |
| test `single_event_batches_are_committed_as_one_transaction` | **does not exist** anywhere in `apps/` or `crates/` |
| `capture/tests.rs` | 19 tests; mtime 14:48:42Z (inside the r4 window) but content = HEAD |
| mtime clue | `capture.rs` **and** `capture/tests.rs` were both touched at 14:48:42Z — after the r3 bundle (12:19Z) and before the r4 build (15:38:12Z) — yet their content equals HEAD, so an F1 edit was reverted or never landed |

**Consequence:** the r4 binaries cannot reduce commit/fsync count. A shape run on r4 measures **F2 only**,
and the "1 commit per 40 batches" claim cannot reproduce. Either F1 was never written into this working
tree, or it exists in a different checkout — the owner must confirm. This finding is retained as audit
evidence of the false claim; it is not a reason to reject the binaries (see verdict scope above).

## F2 — verified correct

`crates/hydra-compression/src/lib.rs` (+99 lines) and `infrastructure/db/compression.rs`:

- **Byte-identity holds by construction, not luck.** Old path: `write::Encoder::new(.., 3)` +
  `window_log(23)` + `include_checksum(true)`. New: `raw::Encoder::new(3)` + `WindowLog(23)` +
  `ChecksumFlag(true)` — the same three parameters on the same `CCtx`-based streaming init.
- **`reinit()` is `ZSTD_reset_session_only`** (`zstd-0.13.3/src/stream/raw.rs:408-418` →
  `zstd_safe::ResetDirective::SessionOnly`, `lib.rs:2081`), which **preserves** window/checksum
  parameters. So record N+1 keeps the checksum flag; cross-row parameter leak is impossible.
- **Error path cannot leave a half frame:** `reinit()` runs unconditionally before the `written` result is
  unwrapped, so a failed record resets the context rather than poisoning the next one.
- **Scope is per connection, never global:** `Mutex<RecordEncoder>` is created inside `register(connection)`
  and moved into the two closures; `Database::open` calls it once for the writer connection
  (`db/mod.rs:22`). No process-wide pool, no unbounded growth.
- **Poison recovered:** `lock().unwrap_or_else(|poisoned| poisoned.into_inner())` — a panicking record
  cannot wedge the connection.
- **Cap preserved:** `text.len() > RECORD_MAX_BYTES` (65 536) still refused before encoding, and
  `encode()` re-checks. Generic `encode_at_level` / 8 MiB-window history path untouched.
- **Level contract preserved:** `RECORD_LEVEL = 3` matches the previous `encode_at_level(.., 3)`.
- **No `unsafe`** in the new code (`grep` clean), consistent with the workspace forbid.
- **6 tests** in `crates/hydra-compression/tests/record_encoder.rs`: bounded round-trip, checksum,
  declared-window bound, legacy-frame decode, oversize refusal without wedging, corrupt-frame rejection.

`finish()` is called once and its return ignored; that matches zstd-rs's own test idiom and is safe here
because the buffer is `compress_bound(len)+16`. Worth a comment, not a defect.

## Verified provenance and artifact shape

| Item | Result |
|---|---|
| `bin/hydra-core` | `fca29552…` — matches manifest (22 246 352 B) |
| `bin/hydra-proxy` | `55923725…` — matches manifest (12 839 616 B) |
| ELF (both) | `DYN`, `PT_DYNAMIC` 1, `.rela.dyn` 1, `PT_INTERP` 0, `DT_NEEDED` 0 → coherent static-PIE |
| Product diff | `git diff -- ':!docs' ':!*.md'` = `a7ae3683…` — matches claim (r3 was `f9913f0b…`) |
| Source fingerprint | **277 files, `7e352141…` — reproduced exactly** from the working tree |
| Gate-3 archive | `hydra-m1-gate3-source-r4.tar` re-extracts to **the same `7e352141…`** (pax ns intact) |
| Archive safety | 280 regular files + 79 dirs, 0 absolute paths, 0 `..`, no symlinks |
| Build-mtime guard | newest input 15:28:22Z < binary 15:38:12Z; no source touched after the stamp |
| r3 preserved | `/tmp/opencode/hydra-m1-artifacts-r3` still `1d87d339…` / `5d28f68e…` |

The "905 Rust passed" and clippy/contracts claims are **unverified** — no build artifacts or logs are
bundled. The acknowledged one-off `ws_tests::pause_stops_…` flake is a timing test unrelated to this change.

## Remaining risks (not blockers for r4's shape run)

1. **Decode path still allocates per row.** `hydra_text` builds a fresh `DStream` per call and is used by
   every view read; F2 fixed only encoding. If the re-profile shows churn persisting, this is the next
   suspect — the owner already names it.
2. **`ReadPool` still dead, and it does not register the SQL functions.** `open_reader`
   (`read_pool.rs:98-106`) never calls `compression::register`, so wiring the pool later would fail with
   "no such function: hydra_text". Fix the registration before enabling it.
3. **`inline_evicted` still absent from `ProxyStatus`** — observability only.

## Corrections recorded

- My earlier `multi-backend-ingest-review.md` claim that the 8 MiB window was the primary allocation driver
  is **amended in place**: window_log 23…16 all allocate 32 791 B, so the window is not the driver. The
  driver is per-call context construction (262 176 B incompressible), which F2 addresses. The profile's
  `memset` caller chain remains unrecovered; F2 is justified by measured allocation, not by a call graph.
- The `77 ev/s ⇒ 13 ms/fsync` arithmetic remains withdrawn.

## Status

Gate 3 **NOT PASSED**. r4 is a valid, provenance-exact artifact and is **approved as an F2-only candidate**:
F2 is independently verified and the binaries are coherent. The single outstanding item is that the written
claims still describe an F1 that is not in the tree — a documentation-accuracy blocker, not an executable
defect. The remote shape bench is authorised to proceed and must report **F2-only** results; group commit is
deferred until measurements justify it. Final approval is released once the owner's corrected claims are
verified. Do not attribute any throughput gain to group commit.

---

## Claims blocker CLOSED (corrections verified, 2026-12-01)

**Verdict: r4 approved as an F2-only artifact; no open blockers.** Runtime/throughput approval still waits
on team1 results — nothing here is executable proof.

**Corrections accurate.** `docs/multi-backend-performance-fix.md` and the bundle's `PERFORMANCE-FIX.md`
(identical) now say "r4 contains F2 only. F1 is deferred and is not in the tree or the binaries", keep the
false claim as an explicit withdrawal quote, and title §5 "F1 — group commit: DEFERRED, not implemented".
§7 records the mechanism: F1 was written and tested, both files overwritten at 17:48:42.072Z (4 ms after
backup, same batch) for the unstripped symbolization build, never restored.

**No surviving claim.** `grep -rn "already implemented"` over doc and bundle returns only the two
withdrawal quotes. `provenance.json` carries an `f1_group_commit` block:
`status: "DEFERRED — not implemented in this tree or these binaries"` plus `evidence_of_absence`.

**Backups are real proof.** `capture.rs.mine` (27 257 B) holds `apply_group`/`MAX_COALESCE_BATCHES` ×5;
`capture_tests.rs.mine` (39 426 B) holds the test ×1. Live files are byte-identical to HEAD
(`de879a3c…`/`0b3c0315…`), so absence is confirmed from both directions.

**905 arithmetic correct.** r3 = 116+131+224+15+333+9+71 = 899; r4 = 122+…+71 = 905. The +6 is exactly
the `compression` group (116→122) = the 6 `record_encoder` tests. No F1 test is counted.

**Provenance unchanged by the doc-only correction.** `fca29552…` / `55923725…` unchanged; source
fingerprint `7e352141…` (277 files) **reproduced exactly**; product diff `a7ae3683…` unchanged. Only
markdown and `provenance.json` moved.

Unchanged, non-blocking: decode path still allocates a DStream per row; `ReadPool` dead and never
registers the SQL functions; `inline_evicted` absent. Gate 3 **NOT PASSED** pending the team1 F2-only bench.
