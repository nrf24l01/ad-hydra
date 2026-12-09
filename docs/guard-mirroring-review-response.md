# Guard mirroring — independent review response

Date: 2026-12-04. Response to [`docs/guard-mirroring-review.md`](guard-mirroring-review.md)
(COMPONENT NOT APPROVED, B1–B4 + I1–I3 + UTF-8).

Status: **all four blockers, all three follow-ups and the UTF-8 panic are repaired in source, with
focused regressions verified RED→GREEN in an isolated harness. Root-workspace build/lint/test,
Core/wire/API integration, and the team1 VM matrix remain NOT RUN.**

Scope: only `crates/hydra-domain/src/mirroring.rs`, `apps/hydra-guard/src/capture/mirroring/**`, and
this worker's docs. No root `Cargo.toml`/`Cargo.lock`, protobuf, Core, frontend, migration, harness
or peer file was edited. No commit was made.

The frozen source hashes in the review (`2cc842ca…`, `b528d4ee…`, …) were reproduced before any
edit, so the findings were verified against the exact reviewed bytes, not a later tree.

## 0. Verification method

Each finding was read in the actual source at the cited lines and reproduced with a throw-away
probe before changing anything:

| Finding | RED probe (frozen source) | Actual observed result |
|---|---|---|
| B1 | `FullFrame + CapturedPrefix{65536}`, `raw_content_approved=false` | `validate()` returned `Ok`, `emitted_payload_len` = 65536 |
| B2 | 64 KiB observation, `MetadataOnly` | `record.payload.len()` = 65536 |
| B2 | 64 KiB observation, `CapturedPrefix{16}` | `record.payload.len()` = 65536 |
| B3 | 5-byte observation, source `Complete`, `MetadataOnly` | `record.completeness` = `Partial` |
| B4 | two enabled policies, same archive UUID, distinct destination ids | `snapshot.validate()` returned `Ok` |
| I1 | `UnixLocalSocket { expected_uid: None }` | `allowlist.validate()` returned `Ok` |
| I3 | `engine.apply(revision 0)` | `Unchanged { revision: 0 }` |
| UTF-8 | `MirrorValidationError::new(InvalidName, "€".repeat(200))` | panicked at `String::truncate(512)` |

After the fix, the same probes assert the corrected behaviour and pass (GREEN). They live only in
the isolated harness (`tests/probes.rs`), not in the repository.

**Root integration cross-check.** The root owner reported one failing Guard test,
`capture::mirroring::engine::tests::global_queue_budget_is_checked_at_apply_time`. I read the actual
failure text in the isolated harness: it was `DuplicateScope`, **not** a UID validation error. The
test fixture used two `archive_destination(..)` helpers that both resolve to `TEST_ARCHIVE_ID`, so
the new B4 one-owner-per-archive rule rejected the snapshot before the budget assertion. Fix: the
second destination now uses a distinct UUID (`archive_destination_with`). Production validation was
not weakened. (A trusted-UID `None` fixture would indeed be rejected now, but no such fixture exists
in the reviewed guard tests; `config/mirror.rs` already uses `Some(995)` and already expects the
`None` rejection.)

## 1. B1 — audited raw gate no longer bypassable

**Fix** (`crates/hydra-domain/src/mirroring.rs`, `MirrorPolicySpec::validate_capture`): any
`CapturedPrefix { max_bytes }` with `max_bytes > PREVIEW_CAPTURE_BYTES` (128) now requires
`raw_content_approved`, returning the same stable `MirrorErrorCode::RawContentNotApproved` as
`RawCaptured`. `Preview + CapturedPrefix(<=128)` and `FullFrame + CapturedPrefix(<=128)` stay
approval-free. The capture-level bound check is unchanged, so `Preview` still rejects `>128` with
`InvalidRedaction`, and `emitted_payload_len` still returns at most the bytes actually captured (a
`FullFrame` policy over a 200-byte capture emits at most 200).

Additionally, `MirrorPolicy::revise` now clears `raw_content_approved` when redaction, capture
level or selection changes, so a widened exposure is re-audited by Core; a name-only edit keeps it.

**Tests** (domain): `b1_preview_prefix_up_to_the_preview_bound_is_approval_free`,
`b1_full_frame_prefix_above_the_preview_bound_requires_approval` (129/4096/65536),
`b1_full_frame_prefix_at_or_below_preview_is_approval_free`,
`b1_approved_full_frame_prefix_is_accepted_and_bounded`,
`b1_preview_prefix_above_the_capture_bound_is_still_invalid`,
`raw_approval_is_cleared_when_exposure_changes`. Engine: the unapproved snapshot is rejected with
`RawContentNotApproved` and `degraded` without changing the applied revision (existing
`rejected_snapshot_keeps_previous_applied_policy` plus B1 fixtures).

## 2. B2 — records retain only the emitted bytes

**Fix** (`apps/hydra-guard/src/capture/mirroring/record.rs`): `MirrorRecord::from_observation` now
builds `payload` from exactly `captured_len` bytes (`Arc::from(&observation.payload[..captured_len])`),
and `MetadataOnly` uses a shared empty `Arc<[u8]>` (no payload allocation, no reference to the
observation buffer). `record.payload.len() == captured_len` always. `retained_len()` =
`encoded_len() + RECORD_RETAINED_OVERHEAD` (512 B; `size_of::<MirrorRecord>()` is 208 B) is the
queue/budget weight. `Debug` is now hand-written and redacts the payload.

**Fix** (`queue.rs`, `engine.rs`): the per-policy queue and the global queue account
`retained_len()`, not `encoded_len()`. The engine also pre-checks an estimated retained weight
before copying the prefix, so a full global quota refuses without accumulating transient copies.
Each policy builds its own bounded prefix copy, so N policies cost N bounded prefixes, never N
references to one 64 KiB buffer.

**Tests**: `b2_metadata_only_retains_no_payload_bytes` (asserts `Arc::strong_count == 1` on the
observation buffer), `b2_prefix_retains_only_the_emitted_bytes` (asserts a fresh, non-`ptr_eq`
allocation), `b2_retained_len_covers_the_actual_allocations`, `b2_record_debug_does_not_print_payload`,
`queue_charges_retained_weight_not_encoded_length`, and the existing binary/zero-UDP tests.

## 3. B3 — MetadataOnly preserves source completeness

**Fix** (`record.rs`): mirror-side truncation is computed only when `payload_included` is true
(`mirror_truncated = payload_included && captured_len < payload.len()`). Source-side truncation
(`payload.len() < original_len`) is still reported. So a `MetadataOnly` record keeps
`observation.completeness` unchanged and sets `truncated = false` unless the source was already
truncated; a prefix/raw record that shortens the payload is `truncated = true` and downgrades
`complete`→`partial`. Omission is signalled by `payload_included = false`; no wire field was added.

**Tests**: `b3_metadata_only_keeps_source_completeness` (all five source states),
`b3_metadata_only_keeps_source_side_truncation`, `b3_prefix_truncation_is_partial_and_metadata_empty_is_complete`,
plus the existing zero-length UDP and binary tests.

## 4. B4 — one archive owner and non-destructive construction

**Fix (domain, `validate_against`)**: an enabled policy that targets a managed archive UUID already
owned by another enabled policy is rejected with `MirrorErrorCode::DuplicateScope`, regardless of
destination id or selection. Disabled policies and unused catalog entries may share the UUID.

**Fix (archive sink)**: `ArchiveSink::new` is now non-destructive — it scans and accounts existing
files but never rotates, truncates or deletes. Retention runs on the first worker `write` (after the
revision is accepted) and thereafter on the worker path only, for the policy that owns the
directory. A partial frame write is truncated back to the last good offset and not counted; a header
failure no longer leaves an empty file; a persistent retention/rotation failure poisons the sink so
it stops accepting records instead of growing unbounded. `file_count()` now includes the active file.

**Fix (retention recovery)**: a file whose name carries no record count (unclean kill) is counted by
a bounded frame scan (`MAX_SCAN_BYTES = 64 MiB`); when the budget is exhausted the remainder is
counted with the smallest-possible-frame upper bound (`bytes / 72`), which over-counts rather than
under-counts, so the promised record cap is never silently exceeded.

**Tests**: domain `b4_two_enabled_policies_cannot_share_one_archive_uuid`,
`b4_disabled_policies_and_unused_catalog_entries_may_share_the_uuid`,
`b4_same_destination_with_distinct_selections_is_still_one_archive_owner`; archive
`b4_construction_does_not_delete_existing_files`, `b4_retention_runs_on_the_first_write_not_construction`,
`b4_record_count_is_recovered_for_a_file_without_a_named_count`.

## 5. I1 — Unix collector peer authentication via SO_PEERCRED

**Fix**: new `sink/unix.rs` connects with a nonblocking socket and, after connect, reads
`nix::sys::socket::sockopt::PeerCredentials` (safe wrapper, no `unsafe`, no raw libc) and rejects a
uid that differs from `expected_uid`. `UnixLocalSocket { expected_uid: None }` is now rejected at
allowlist validation with `collector_auth_required` — never "trust any peer". The socket path/mode
check before connect remains as defence in depth. `LabNoAuth` stays the explicit unauthenticated
path (lab mode + loopback + metadata-only). The HMAC reference is no longer resolved during `apply`.

**Dependency request (peer-owned Cargo):** the Guard crate must enable `nix` features `socket` and
`poll` (the root workspace already pins `nix = "0.30"`; Guard already lists `nix` with `user`,
`time`). The root integration owner has reported adding them; I did not edit `Cargo.toml`.

**Tests** (`sink/unix.rs`): `missing_expected_uid_fails_closed`,
`a_missing_socket_path_fails_with_a_bounded_static_error`,
`peer_credentials_match_the_current_process_uid` and `a_wrong_expected_uid_is_rejected_by_comparison`
(real `getsockopt(PeerCredentials)` over a local, non-network `socketpair`). Plus
`unix_auth_without_uid_is_rejected_before_connect` in the collector tests.

## 6. I2 — absolute connect/write deadline, no connect threads

**Fix**: the Unix connect helper thread is gone. Connect is `SOCK_NONBLOCK` + `poll` against one
monotonic deadline (`sink/unix.rs`). Writes use `write_all_deadline` (`sink/collector.rs`): before
each partial write the remaining budget is installed as the socket send timeout, then the monotonic
clock is re-checked; expiry maps to a static `SinkErrorKind::Timeout` message that never echoes a
path or raw OS string. Backoff stays 1 s..30 s; no per-retry thread can accumulate. Shutdown joins
workers when the deadline is met and reports `timed_out` otherwise; an in-flight write is bounded by
the same deadline.

`MirrorClock` gained `monotonic_ms()` (default = `now_ms`; `SystemClock` overrides it with a
process-monotonic base). Tests inject `ManualClock`.

**Tests**: `write_all_deadline_returns_static_timeout_on_a_slow_reader` (fake writer, fake clock,
no sleep), `write_all_deadline_writes_the_whole_frame_when_fast`,
`slow_transport_timeout_drops_the_record_without_blocking`, plus the existing backoff tests. These
exercise the **actual** loop, not a standalone reimplementation.

## 7. I3 — apply(revision 0) rejected

**Fix** (`engine.rs`): `apply` rejects `revision == 0` with `ApplyOutcome::Rejected { error:
invalid_revision }` before the revision fast path, mutating no state. Equal non-zero revision is
still `Unchanged`; older is `Stale`.

**Tests**: `i3_apply_revision_zero_rejected` (harness probe) and the updated
`revision_conflict_stale_and_disable_are_explicit` (asserts `Rejected(invalid_revision)`,
`desired_revision`/`applied_revision` unchanged).

## 8. UTF-8 panic and minor findings

- `MirrorValidationError::new` now bounds at a char boundary (`bound_message`, `MAX_ERROR_MESSAGE_BYTES
  = 512`) instead of `String::truncate`. Test: `utf8_validation_error_bounds_at_a_char_boundary`
  (multi-byte, mixed ASCII+multi-byte at the boundary, control stripping).
- `sanitize_error` reserves the full character width so the 256-byte claim is a true byte bound.
- Disabled policies now increment their own `filtered_records` for `PolicyDisabled`.
- `MirrorRecord` no longer derives `Debug`; the payload is redacted.
- Archive: partial frame truncation, no empty file on header failure, `file_count()` includes the
  active file, persistent retention failure poisons the sink.
- `CollectorSink::new` no longer resolves an HMAC reference.
- `MirrorPolicy::validate` no-op raw-archive block removed.
- Record-format note qualified: zero-length payload is "present" only for a non-metadata redaction.
- `read_archive_file` remains a reader/test helper (documented; not on the write path).
- Archive root owner precondition remains documented (root-owned private managed root).

## 9. Retention limits (unchanged unless noted)

- Global queue: ≤8 MiB retained bytes and ≤65 536 records (now measured as retained weight, B2).
- Per-policy queue: 64 KiB..=8 MiB bytes, 16..=65 536 records.
- Retention: 1 MiB..=4 GiB bytes, 1..=1 000 000 records, 1 s..=7 days, per policy.
- Archive per-file: 1 MiB..=1 GiB; files 1..=64; `file_count()` includes the active file (B4).
- Record: ≤64 KiB payload; `RECORD_RETAINED_OVERHEAD = 512` B.
- Startup scan budget for unknown-count files: 64 MiB, then conservative over-count (B4).

## 10. Tests and evidence (isolated harness only)

Root workspace was **not** built (integration owner owns root Cargo/lock and wire codegen; peer files
are moving). Harness: `~/.guard-build/mirror/domain` (domain copy) and
`~/.guard-build/mirror/guard` (`capture/mirroring/**` + minimal `hydra-domain` path dep + `nix`
`socket`/`poll`).

```text
domain lib:   50 passed, 0 failed   (32 mirroring; was 36/20 baseline)
domain probes (GREEN): 4 passed
domain clippy --all-targets -D warnings: clean
domain rustfmt --check src/mirroring.rs: clean

guard lib:    73 passed, 0 failed   (was 54 baseline)
guard probes (GREEN): 4 passed
guard clippy --all-targets -D warnings: clean
guard fmt -- --check: clean
```

Baseline before the repair was 36 domain (20 mirroring) / 54 guard, reproduced. No test was removed
or weakened; the count increased by focused regressions for every finding. Each new probe failed
RED on the frozen source and passes GREEN after the fix.

## 11. Owned-file hashes after the repair

```
b354d1f86109d02ca5d08652d2cff288b148e49f453d31a547d293a22331d171  crates/hydra-domain/src/mirroring.rs
cd32116d2e0b6ec963663b4190c090257fe9f88ef91d8abd3d0bb6271516a80f  apps/hydra-guard/src/capture/mirroring/clock.rs
6c3320d662e671679b6dd4d5aa6455ab9ebf16c912fa945f1360c9153a9cafbc  apps/hydra-guard/src/capture/mirroring/config.rs
9890f417061bc9d6a04d991c90dedd29f1bc1338cb86c1390e0638872919442d  apps/hydra-guard/src/capture/mirroring/dedupe.rs
0783e34e13e2799c6ff017aa81cb1eb0bea6e6a2afa9b18be6229bd756d25f26  apps/hydra-guard/src/capture/mirroring/engine.rs
b074451dc02cdfc01fa7771d4b8a04c3b37f4c4b9b25d2d142cda907eb00461b  apps/hydra-guard/src/capture/mirroring/mod.rs
3cc48dcf05b4f3d0bec6d3a710f97385f5b2d8aace2843b6cb3da31f39e1075a  apps/hydra-guard/src/capture/mirroring/observation.rs
5e78a85f8558dc6250e2ddea0f79245ac525ccb7311350605ff0a1e0db934aa4  apps/hydra-guard/src/capture/mirroring/queue.rs
bc11fb0745c3b94049e6d649046a2a2d1a3e43eeb239a52d14a3b3145af615d8  apps/hydra-guard/src/capture/mirroring/record.rs
857182fc98d2f5b88d80b6f45fa495ee62862067bd2d85b7bf0da124d7b3d2f2  apps/hydra-guard/src/capture/mirroring/stats.rs
7b40a772a506d73cd8a80e0b01f9ead91a2ce26f41c87f47e9cb00951ed3b7b4  apps/hydra-guard/src/capture/mirroring/testing.rs
c52a530b673ccfa7759cabdb5f5028cc707d6131e43cb723850246eb8a79941b  apps/hydra-guard/src/capture/mirroring/sink/archive.rs
0fcf806729a3c61ceee3b245d2afd2e635884de16936d87f2a1c95c417d391e0  apps/hydra-guard/src/capture/mirroring/sink/collector.rs
ac965cf17b5a3120e82ebe6bdb5477e94186c1ca96a4c96776e8d6a02d1ddc19  apps/hydra-guard/src/capture/mirroring/sink/mod.rs
968a6ec70e78aa3611f96d8e25affc16aa0cf3fa6ec84b6a2dae314f47597e14  apps/hydra-guard/src/capture/mirroring/sink/secret.rs
7587ce9341d9aac5387e1e42ffa6a6f92d408ff103f5412b76ad66475fa025d5  apps/hydra-guard/src/capture/mirroring/sink/unix.rs
```

## 12. API changes visible to peers

- New stable error uses: `raw_content_not_approved` now also fires for `CapturedPrefix > 128`;
  `collector_auth_required` for a missing Unix `expected_uid`; `invalid_revision` for a zero
  snapshot revision; `duplicate_scope` for a second enabled policy on one archive UUID.
- `MirrorEngine::apply`, `try_enqueue`, `status`, `shutdown` signatures are unchanged.
- `MirrorEngineConfig` and `GuardSinkFactory::new` signatures are unchanged.
- `MirrorClock` gained a defaulted `monotonic_ms()` (no break for existing impls).
- `MirrorSink`/`CollectorTransport`/`CollectorConnection` are internal to the module; the only
  external consumer (`mirror_adapter.rs`, `app.rs`, `grpc/mirror`) uses `MirrorEngine`/
  `GuardSinkFactory`/`StdCollectorTransport`, all unchanged.

## 13. NOT RUN / outstanding

- **Root workspace build, fmt, clippy, tests: NOT RUN.** The root integration owner must rerun after
  this freeze; no claim of root-green is made here.
- **Live Guard/Core startup, eBPF attach, real TCP/UDP byte integrity: NOT RUN.**
- **Real collector socket, team1 mirror off/on/slow/full/disable, SIGKILL retention: NOT RUN.**
- **HMAC/TLS remote collector auth: not implemented** (rejected with a stable code).
- **PCAPng archive: not implemented** (documented length-framed format).
- **nix `socket`/`poll` features** are a peer-owned Cargo change; the module does not edit it.
- Archive root owner precondition is documented, not enforced beyond mode 0700.

Mirroring remains diagnostics-only, default-off, metadata-only by default, independently budgeted,
and unable to alter the original service response or the capture path's progress. No throughput,
latency, RAM, privileged-capture or team1 acceptance is claimed.

## 14. Delta repair — B4-R1 and safety fixes (2026-12-04)

Response to the focused delta review ([`docs/guard-mirroring-review.md`](guard-mirroring-review.md)
§8). B1, B2, B3, I1, I2, I3 and the UTF-8 panic are preserved unchanged. One remaining Important
blocker (B4-R1) and the actionable minors are repaired below. Root-workspace build/lint/test,
Core/wire/API, Guard app, frontend and every live/team1 gate remain **NOT RUN**.

### 14.1 B4-R1 — an unclean-kill tail no longer blocks archive restart

**Verified RED first.** Against the reviewed source, the reviewer's exact reproductions were
reproduced in an isolated harness: a partial frame, two trailing bytes and a 0-byte file each made
`ArchiveSink::new` return `InvalidRecord`, and an engine `apply` over that directory returned
`Rejected { SinkUnavailable }`.

**Fix** (`apps/hydra-guard/src/capture/mirroring/sink/archive.rs`). `count_unknown_records` no
longer fails for a Hydra-owned `mirror-*.hym` file:

- A bounded frame scan (`scan_complete_frames`) stops at the last **complete** frame and charges the
  remaining bytes conservatively. It returns `Err` only on a genuine I/O failure, and even then
  falls back to the size-based conservative count — so startup is never rejected.
- A complete frame must be within `[MIN_VALID_RECORD_BYTES, MAX_ENCODED_RECORD_BYTES]` and fully
  present. A zero, too-small, too-large or truncated length is a malformed/partial tail, not a
  complete record. No allocation or read is sized from an untrusted length (the scanner seeks).
- The conservative charge is `ceil(remaining / MIN_FRAME_BYTES)` with saturating arithmetic.
  `MIN_FRAME_BYTES = 4 + MIN_VALID_RECORD_BYTES`, where `MIN_VALID_RECORD_BYTES = 68 + 5*4 + 5 = 93`
  is the **real** wire minimum (header + five `u32` length fields + five 1-byte strings), not the
  old arbitrary `72`. Ceil rounds up, so it never under-counts the record cap.
- 0-byte file → 0 records (no data). Partial header / bad magic / bad version / unreadable region →
  conservative charge. A valid header with no frames → 0.
- Startup sums (`total_bytes`, `total_records`) are saturating folds, so a huge or many-file sum
  cannot overflow (debug panic) or wrap.
- Recovery is **budget accounting only**: it never replays or repairs records and never modifies the
  file. A recovered writer opens a fresh file, so it never appends behind a corrupt tail.
- Constructor remains non-destructive; retention still runs only on the accepted worker write path.

**Tests** (in-repo, `archive.rs` + `engine.rs`):
`b4r1_complete_file_is_counted_exactly`, `conservative_records_rounds_up_and_saturates`,
`b4r1_truncated_frame_tail_is_counted_conservatively` (valid prefix 3 + unknown ≥4),
`b4r1_two_trailing_bytes_are_counted_conservatively`,
`b4r1_zero_length_and_oversized_length_prefixes_are_unknown`,
`b4r1_empty_and_partial_header_files_do_not_block_restart`,
`b4r1_header_only_file_charges_zero_records`,
`b4r1_bad_magic_and_version_are_counted_conservatively`,
`b4r1_construction_does_not_mutate_a_corrupt_file`,
`b4r1_recovered_writer_creates_a_new_readable_file`,
`b4r1_engine_apply_succeeds_after_crash_tail` (real `ArchiveSink` artifact + real `engine.apply`).
The old `b4_record_count_is_recovered_for_a_file_without_a_named_count` (rename-only) is retained;
the new tests cover the truncated/empty tail it missed.

### 14.2 Minor findings

1. **Doc/code overhead** — `docs/guard-mirroring-implementation.md` now states 512 B, matching
   `RECORD_RETAINED_OVERHEAD`.
2. **Forwarded byte semantics** — `forwarded_bytes` and `dropped_bytes` are now **encoded wire
   bytes**; `retained_len()` is used only for the queue memory gauge (`queued_bytes`) and the
   admission pre-check. `close_and_clear` returns `(records, retained, wire)` so the gauge and the
   drop metric are separate. Regression: `forwarded_bytes_are_wire_bytes_not_retained_weight`.
3. **Revision-0 health** — a revision-0 apply now sets health `degraded` with a detail (applied and
   desired revisions unchanged), so `status()` cannot show `healthy` with a `last_error`.
   Regression: `revision_zero_marks_health_degraded`.
4. **Raw approval on destination change** — `MirrorPolicy::revise` now also clears
   `raw_content_approved` when `destination_id` changes (conservative: a recipient change may expand
   exposure). Name-only edits still preserve it. Regressions: `destination_change_clears_raw_approval`
   and the extended `raw_approval_is_cleared_when_exposure_changes`.
5. **`LabNoAuth` over Unix** — rejected at domain validation with
   `collector_auth_unsupported` and again in `CollectorSink::new` with `Unsupported`, instead of
   being accepted and failing at connect. `LabNoAuth` remains the explicit loopback TCP path.
   Regressions: `lab_no_auth_unix_collector_is_rejected` (domain) and
   `lab_no_auth_over_unix_is_rejected_before_connect` (sink).
6. **Startup scan cost** — documented as a bounded (64 MiB per sink, up to 2 GiB during `apply` with
   the 32-policy cap) control-plane scan that is **not constant-time**; it never runs on the capture
   path. The unused `_retention_records` parameter was removed from `scan_archive`.

### 14.3 Evidence (isolated harness; root NOT RUN)

Baseline before this delta: domain 50 (32 mirroring) / guard 73. After:

```text
domain lib:   52 passed (34 mirroring)          domain clippy -D warnings: clean
domain rustfmt --check src/mirroring.rs: clean
guard lib:    88 passed                          guard clippy --all-targets -D warnings: clean
guard fmt -- --check: clean (src)
delta RED→GREEN probes (6): partial frame, 2 trailing bytes, 0-byte file,
  engine apply after crash tail, LabNoAuth+Unix, destination-change approval
  — all failed on the reviewed source and pass now.
```

The 6 probes are harness-only (`tests/b4r1_probes.rs`); the equivalent cases are also in-repo.

### 14.4 Owned-file hashes after this delta

> Historical snapshot for the B4-R1 delta. `record.rs` and `archive.rs` changed again in §15 (B4-R2);
> §15.4 is the current authoritative set.

```text
2535dd3f7e1164b5d0209be14995dab223e0c5d9037b30a7935140e1fc2b4ecf  crates/hydra-domain/src/mirroring.rs
cd32116d2e0b6ec963663b4190c090257fe9f88ef91d8abd3d0bb6271516a80f  apps/hydra-guard/src/capture/mirroring/clock.rs
6c3320d662e671679b6dd4d5aa6455ab9ebf16c912fa945f1360c9153a9cafbc  apps/hydra-guard/src/capture/mirroring/config.rs
9890f417061bc9d6a04d991c90dedd29f1bc1338cb86c1390e0638872919442d  apps/hydra-guard/src/capture/mirroring/dedupe.rs
22a6a98460ce841f9d244ddd1881c219a0daeb32e643546a96bd630a7be8955a  apps/hydra-guard/src/capture/mirroring/engine.rs
b074451dc02cdfc01fa7771d4b8a04c3b37f4c4b9b25d2d142cda907eb00461b  apps/hydra-guard/src/capture/mirroring/mod.rs
3cc48dcf05b4f3d0bec6d3a710f97385f5b2d8aace2843b6cb3da31f39e1075a  apps/hydra-guard/src/capture/mirroring/observation.rs
13c41597be062481e88bd72afb7b453efc278ae2faaa66c56e1b1af78853199d  apps/hydra-guard/src/capture/mirroring/queue.rs
f6f802268678e6b53944c2a2a3cf561226ecf6c632afa9419ca3804dc194a68c  apps/hydra-guard/src/capture/mirroring/record.rs
857182fc98d2f5b88d80b6f45fa495ee62862067bd2d85b7bf0da124d7b3d2f2  apps/hydra-guard/src/capture/mirroring/stats.rs
7b40a772a506d73cd8a80e0b01f9ead91a2ce26f41c87f47e9cb00951ed3b7b4  apps/hydra-guard/src/capture/mirroring/testing.rs
227a0a843ff88c849c1c66287f5869a99554b4451ee32f050f537c0c71265c98  apps/hydra-guard/src/capture/mirroring/sink/archive.rs
d05b8c5cb10667a7efa2d8c77b29a746ed6020907ea83716fcc5c391fd390e9b  apps/hydra-guard/src/capture/mirroring/sink/collector.rs
ac965cf17b5a3120e82ebe6bdb5477e94186c1ca96a4c96776e8d6a02d1ddc19  apps/hydra-guard/src/capture/mirroring/sink/mod.rs
968a6ec70e78aa3611f96d8e25affc16aa0cf3fa6ec84b6a2dae314f47597e14  apps/hydra-guard/src/capture/mirroring/sink/secret.rs
7587ce9341d9aac5387e1e42ffa6a6f92d408ff103f5412b76ad66475fa025d5  apps/hydra-guard/src/capture/mirroring/sink/unix.rs
```

### 14.5 API/peer consequences

- New stable error uses: `collector_auth_unsupported` for `LabNoAuth` over Unix.
- `ArchiveSink` gained a read-only `accounted_records()` diagnostic (not part of `MirrorSink`).
- `MirrorEngine::apply` now marks health `degraded` on a revision-0 rejection (no revision change).
- `MirrorPolicy::revise` now clears `raw_content_approved` on a destination change (Core should
  re-audit; the UI/DTO field names are unchanged).
- `MirrorEngine`/`GuardSinkFactory`/`StdCollectorTransport` signatures are unchanged.

Component remains **NOT APPROVED** pending focused re-review. Live/team1 gates: **NOT RUN**.

## 15. Final bounded repair — B4-R2 (structural wire minimum)

Response to the final focused review ([`docs/guard-mirroring-review.md`](guard-mirroring-review.md)
§9). All prior fixes (B1–B4, B4-R1, I1–I3, UTF-8) are preserved. This change is limited to the
archive recovery bound and its tests/docs; no other component behaviour changed. Component remains
**NOT APPROVED** pending the reviewer's object-level encoder proof.

### 15.1 B4-R2 — the structural minimum double-counted the header length fields

**Verified RED first** against the reviewed source: `MIN_VALID_RECORD_BYTES` was
`68 + 5*4 + 5 = 93`, but the five `u32` length fields live at header offsets 48..68 and are already
inside `RECORD_HEADER_BYTES`. Consequences reproduced in an isolated harness:
- a real 200-record file of smallest valid records (83-byte records, 87-byte frames) was counted as
  **180**, not 200 (`ceil(200*87 / 97)`), and
- the scanner rejected valid 83..92-byte frames as malformed (`length < 93`).

**Fix** (`apps/hydra-guard/src/capture/mirroring/record.rs`): the structural lower bound is now
`RECORD_HEADER_BYTES + 5 = 73` (header + five 1-byte strings), because the length fields are already
in the header. This is a justified structural bound, not a hardcoded actual size. The actual smallest
valid record is larger (83 bytes with 1-byte ids and `[::]:0` endpoints); 73 is safely below it, so
valid 83..92-byte records are accepted and the tail charge `ceil(bytes / (4 + 73))` is conservative.
`MAX_ENCODED_RECORD_BYTES` is unchanged (its slack is safe); only its comment now states it includes
slack.

### 15.2 Tests

In-repo (`record.rs`, `archive.rs`):
- `structural_minimum_is_header_plus_five` — asserts the bound is `RECORD_HEADER_BYTES + 5 = 73`.
- `smallest_actual_record_is_83_bytes` — builds the real smallest record via
  `from_observation` + `encode` (1-byte ids, `[::]:0` endpoints) and asserts 83 bytes, within
  `[MIN_VALID_RECORD_BYTES, MAX_ENCODED_RECORD_BYTES]`.
- `b4r2_two_hundred_minimal_records_are_recovered_exactly` — writes 200 minimal records as a
  nameless-count archive file and asserts a real `ArchiveSink::new` reports exactly 200.
- `b4r2_conservative_tail_charge_never_undercounts` — property over `n ∈ {0,1,2,7,100,1000}` and
  frame sizes `{77,83,87,128,1024,65536}`: `conservative_records(n*frame) >= n`, no overflow on
  `u64::MAX`.
- `wire_bounds_cover_real_records` retained.
- All B4-R1 regressions retained: corrupt-tail conservative counts, no constructor mutation,
  fresh-writer-creates-readable-file, empty/partial/bad-header handling.

Harness-only RED→GREEN probes (`tests/b4r2_probes.rs`): structural bound 93→73 and 200-record
recovery 180→200 failed on the reviewed source and pass now.

### 15.3 Evidence (isolated harness; root NOT RUN)

```text
domain lib: 52 passed          domain clippy -D warnings: clean
guard lib:  92 passed          guard clippy --all-targets -D warnings: clean
rustfmt --check (all 15 repo sources): clean
```

Guard count rose 88 → 92 with the four new B4-R2 regressions; no test was removed or weakened.

### 15.4 Owned-file hashes after this delta

Only `record.rs` and `archive.rs` changed this round (domain and the other 14 files are identical to
§14.4). Full list:

```text
2535dd3f7e1164b5d0209be14995dab223e0c5d9037b30a7935140e1fc2b4ecf  crates/hydra-domain/src/mirroring.rs
cd32116d2e0b6ec963663b4190c090257fe9f88ef91d8abd3d0bb6271516a80f  apps/hydra-guard/src/capture/mirroring/clock.rs
6c3320d662e671679b6dd4d5aa6455ab9ebf16c912fa945f1360c9153a9cafbc  apps/hydra-guard/src/capture/mirroring/config.rs
9890f417061bc9d6a04d991c90dedd29f1bc1338cb86c1390e0638872919442d  apps/hydra-guard/src/capture/mirroring/dedupe.rs
22a6a98460ce841f9d244ddd1881c219a0daeb32e643546a96bd630a7be8955a  apps/hydra-guard/src/capture/mirroring/engine.rs
b074451dc02cdfc01fa7771d4b8a04c3b37f4c4b9b25d2d142cda907eb00461b  apps/hydra-guard/src/capture/mirroring/mod.rs
3cc48dcf05b4f3d0bec6d3a710f97385f5b2d8aace2843b6cb3da31f39e1075a  apps/hydra-guard/src/capture/mirroring/observation.rs
13c41597be062481e88bd72afb7b453efc278ae2faaa66c56e1b1af78853199d  apps/hydra-guard/src/capture/mirroring/queue.rs
ac17b4f7cf76890a87d36af380922361ad87c5939dff0836024b3943e080da21  apps/hydra-guard/src/capture/mirroring/record.rs
857182fc98d2f5b88d80b6f45fa495ee62862067bd2d85b7bf0da124d7b3d2f2  apps/hydra-guard/src/capture/mirroring/stats.rs
7b40a772a506d73cd8a80e0b01f9ead91a2ce26f41c87f47e9cb00951ed3b7b4  apps/hydra-guard/src/capture/mirroring/testing.rs
30c9986f2a802ec23a475f5f8631ee1e33d21227c4df76217760a37591cdbb1c  apps/hydra-guard/src/capture/mirroring/sink/archive.rs
d05b8c5cb10667a7efa2d8c77b29a746ed6020907ea83716fcc5c391fd390e9b  apps/hydra-guard/src/capture/mirroring/sink/collector.rs
ac965cf17b5a3120e82ebe6bdb5477e94186c1ca96a4c96776e8d6a02d1ddc19  apps/hydra-guard/src/capture/mirroring/sink/mod.rs
968a6ec70e78aa3611f96d8e25affc16aa0cf3fa6ec84b6a2dae314f47597e14  apps/hydra-guard/src/capture/mirroring/sink/secret.rs
7587ce9341d9aac5387e1e42ffa6a6f92d408ff103f5412b76ad66475fa025d5  apps/hydra-guard/src/capture/mirroring/sink/unix.rs
```

### 15.5 Scope and severity

- Changed: `record.rs` (one constant + two tests + comment), `archive.rs` (two tests + test imports),
  and the two docs. No production behaviour outside the recovery bound changed.
- No root/Guard Cargo, Core, UI, kernel, protobuf, migration or peer file edited. No commit.
- This is an accounting accuracy fix in the archive recovery path: no data loss and no service-path
  risk. It does not affect the live data path or any runtime guarantee.

Component remains **NOT APPROVED** pending focused re-review. Live/team1 gates: **NOT RUN**.

## 16. Post-approval test-only fix — `applies_and_forwards_binary_records` race

The final review approved the component (`docs/guard-mirroring-review.md` §10) on the frozen
production source. This change is **test-only**: production code is byte-identical to the approved
source. It fixes a pre-existing flaky test (reviewer baseline 2/40) where the test read
`forwarded_records` immediately after the fake sink stored the record but before the worker
incremented the counter.

### 16.1 Proof that production is unchanged

The only edited file is `apps/hydra-guard/src/capture/mirroring/engine.rs`, and the edit is inside
`#[cfg(test)] mod tests`. Splitting the file at `#[cfg(test)] mod tests {` gives identical
production bytes before and after:

```text
approved production prefix (before #[cfg(test)] mod tests): e0d3d90bdd13e2b1935729c0b056c72f3684ca0f4a42e3e3f32bac02293cb3a0  (35427 bytes)
current  production prefix (same split):                     e0d3d90bdd13e2b1935729c0b056c72f3684ca0f4a42e3e3f32bac02293cb3a0  (35427 bytes)
=> PRODUCTION BYTES IDENTICAL
```

Whole-file hash changes only because the test module changed:

```text
approved (frozen, review-approved) engine.rs: 22a6a98460ce841f9d244ddd1881c219a0daeb32e643546a96bd630a7be8955a
current  (test-only fix)           engine.rs: fea0dbb3f385f55f2ca3437bf6cf99a27eff347f06d2829def80518341943cf3
```

All other 15 owned files are unchanged from the approved set (see §15.4); the domain crate is
untouched (`crates/hydra-domain/src/mirroring.rs` still `2535dd3f…`).

### 16.2 Exact test-only diff

```diff
--- a/apps/hydra-guard/src/capture/mirroring/engine.rs
+++ b/apps/hydra-guard/src/capture/mirroring/engine.rs
@@ -1030,6 +1030,13 @@
         let decoded = sink.decoded();
         assert_eq!(decoded[0].payload.as_ref(), b"\0\xffbinary");
         assert_eq!(decoded[0].original_len, 8);
+        // The worker increments `forwarded_records` only after `sink.write` returns, so a status
+        // read right after the sink stores the record can still observe 0. Await the actual
+        // counter with the bounded helper instead of racing the worker.
+        assert!(
+            wait_for_status(&engine, |status| status.forwarded_records == 1),
+            "worker did not record the forwarded copy within the bounded timeout"
+        );
         let status = engine.status();
         assert_eq!(status.health, MirrorHealth::Healthy);
         assert_eq!(status.forwarded_records, 1);
```

No assertion was removed or weakened: the payload/`original_len` assertions are unchanged, and the
`forwarded_records == 1` assertion remains after the bounded await. The helper is the pre-existing
`wait_for_status` (2 s bounded deadline, no arbitrary sleep, no new dependency).

### 16.3 Why the race is real (by construction, not just empirical)

- `FakeSink::write` pushes the record and calls `mark_finished()` (which notifies `finished_cv`)
  **before** returning `Ok(())`.
- `wait_records` waits on `finished_cv`, so it can return while `write` is still returning.
- The worker calls `runtime/inner.counters.record_forwarded(...)` only **after** `sink.write(&record)`
  returns `Ok(())`.

So the old test could observe stored records with `forwarded_records` still 0.

Honest note: in this environment the unfixed test did **not** fail in 50 local iterations (the race
is scheduler-dependent; the reviewer observed 2/40). The fix removes the ordering assumption rather
than relying on timing.

### 16.4 Evidence (isolated harness; root NOT RUN)

```text
focused test, fixed version:   50/50 iterations passed (0 failures)
focused test, approved version: 50 iterations, 0 failures here (race not reproduced locally; reviewer 2/40)
guard lib suite (92):          92 passed, 0 failed
guard clippy --all-targets -D warnings: clean
guard fmt -- --check: clean
domain lib (52):               52 passed, 0 failed (unchanged)
```

### 16.5 Scope

- Changed: one test function in `engine.rs` (`#[cfg(test)]` only), plus this doc and the
  implementation doc's test-count block.
- Not changed: any production code, root/Guard Cargo, Core, UI, kernel, protobuf, migration, or
  peer-owned file. No commit. No runtime, network, socket or SSH action.
- This does not revoke the current production-source approval; the reviewer can confirm the narrow
  diff above without re-auditing production.

Component remains approved at the frozen production source. Live/team1 gates: **NOT RUN**.
