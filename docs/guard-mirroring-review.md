# Guard diagnostic mirroring — independent component review

Date: 2026-12-04. Read-only source review of the frozen mirror component before
Core/wire/API and Guard-loader integration and before any live test.

**Verdict: COMPONENT NOT APPROVED (source review).** The model and engine are a
real implementation, not a mock, and the isolated evidence below reproduces the
owner's 36/54 test claim. Four Important blockers (B1–B4) must be fixed and
re-verified; three Important follow-ups (I1–I3) should be fixed before team1.
None of this is a runtime or readiness claim: integration and the VM matrix are
**NOT RUN**.

```
B1 domain   raw-content approval is bypassable with FullFrame + CapturedPrefix
B2 record   queued records retain the whole observation payload (budget/secret)
B3 record   MetadataOnly relabels a complete observation as Partial
B4 domain+archive  two policies can share one archive dir; construction deletes data
I1 collector  Unix auth is path-stat only; SO_PEERCRED is available via nix
I2 collector  write timeout is per-syscall; Unix connect helper threads can leak
I3 engine     apply(revision 0) returns Unchanged (reported as applied by the RPC)
```

## 1. Frozen scope, method and evidence boundaries

Reviewed exactly (no other repository file was edited):

- `crates/hydra-domain/src/mirroring.rs`
- `apps/hydra-guard/src/capture/mirroring/**` (14 files)
- the owner's [implementation notes](guard-mirroring-implementation.md), and the
  governing text in `SPEC.md` §15, `docs/HYDRA_MULTI_BACKEND_SPEC.md` §7–§9 and
  `docs/guard-first-work-plan.md`.

The 15 reviewed files were hashed at review start and re-checked after the
review; the component did not change:

```
2cc842ca…  crates/hydra-domain/src/mirroring.rs
b528d4ee…  apps/hydra-guard/src/capture/mirroring/engine.rs
29548c75…  apps/hydra-guard/src/capture/mirroring/record.rs
78d6d210…  apps/hydra-guard/src/capture/mirroring/sink/archive.rs
819efae2…  apps/hydra-guard/src/capture/mirroring/sink/collector.rs
… (15 files; combined list 104aedf7c2fa044c751d730e3681de822b4f89e5948a7244f69e26230cc16ac2)
```

Method: static reading of every line, cross-checking the owner's claims against
the code and the spec, plus a small number of **pure, isolated** probes in
throw-away copies under `/tmp/opencode/mirror-review/`. No root-workspace Cargo
build, no `Cargo.lock`/codegen/contract edit, no local Hydra process, no socket,
listener, capture fixture, eBPF attachment, network or SSH action was performed.
The repository was not modified by this review; this file is the only write.

Isolated results (copies are byte-identical to the reviewed sources):

```text
hydra-domain copy:  cargo test --offline --lib           36 passed (20 mirroring)
                    cargo clippy --all-targets -D warnings  clean
                    rustfmt --check src/mirroring.rs      clean
hydra-guard copy:   cargo test --offline --lib           54 passed
                    cargo clippy --lib -D warnings        clean
```

`hydra-domain/src/lib.rs` (integration-owned) has a module-ordering `rustfmt`
diff in the copy; `mirroring.rs` itself is clean. That is not a component
finding and is left to the integration owner.

The owner's claim that "root workspace build/fmt/clippy/test is NOT RUN" is
accurate and remains so. These isolated results are **not** a workspace gate.

## 2. Blockers

### B1 — The audited raw-content gate is bypassable (security/audit)

**Source.** `mirroring.rs:462-469` (`MirrorCaptureLevel::max_payload_bytes`),
`mirroring.rs:596-645` (`MirrorPolicySpec::validate_capture`),
`mirroring.rs:49-51` (`MAX_MIRROR_RECORD_BYTES = 64 KiB`,
`PREVIEW_CAPTURE_BYTES = 128`). The only test of the prefix bound is
`mirroring.rs:1530-1541`, which uses `Preview`.

**What the code does.** `CapturedPrefix { max_bytes }` is accepted without
`raw_content_approved` whenever `max_bytes <= capture_level.max_payload_bytes()`.
With `capture_level = FullFrame` that bound is 64 KiB, i.e. exactly the same
payload volume as `RawCaptured`, and `emitted_payload_len` returns all of it.

**Probe (isolated domain copy, passes against current code):**

```text
full_frame_captured_prefix_is_effectively_raw_without_approval
  policy FullFrame + CapturedPrefix{MAX_MIRROR_RECORD_BYTES}, raw_content_approved=false
  spec.validate()                              -> Ok
  emitted_payload_len(64 KiB)                  -> 65536
```

**Impact.** `SPEC.md` §15 and the implementation notes say raw capture access is
audited (`raw_content_approved`). An operator (or a Core bug) can emit the whole
captured frame byte-for-byte under the `captured_prefix` label with no audited
approval. The gate is only a naming choice, not an enforcement boundary. The
record does label it `captured_prefix` (`record.rs` redaction code 2), so it is
not falsely presented as "redacted"; the problem is that the audited raw-content
tier can be reached without the audited flag. This does not expose data to an
unapproved collector by itself, but it defeats the audit distinction the product
promises.

**Minimum fix.** In `validate_capture`, require `raw_content_approved` when
`CapturedPrefix.max_bytes > PREVIEW_CAPTURE_BYTES` (or equivalently when a
`FullFrame` policy requests more than the preview bound). Keep
`Preview + CapturedPrefix(≤128)` approval-free; keep `RawCaptured` unchanged.
The same function is used by Core-side and Guard-side validation, so one fix
covers both.

**Target regression.** Unapproved `FullFrame + CapturedPrefix(65536)` →
`RawContentNotApproved`; unapproved `Preview + CapturedPrefix(128)` → Ok;
approved full-frame prefix → Ok; `engine.apply` rejects the unapproved snapshot
and reports `degraded` without changing the applied revision.

### B2 — Queued records retain the full observation payload (budget and secret retention)

**Source.** `record.rs:94-125`; specifically `record.rs:120`
(`payload: Arc::clone(&observation.payload)`), `record.rs:127-135`
(`encoded_len` counts only the header, ids, addresses and `captured_len`),
`queue.rs:48-63`, and the global accounting in `engine.rs:319-340`.

**What the code does.** The record always clones the observation's whole bounded
payload `Arc`, even when redaction emits zero bytes or a small prefix. Encoding
writes only `payload[..captured_len]`, but the queue retains the full allocation
while the record waits. `MirrorRedaction::MetadataOnly` is documented as "All
payload bytes are cleared" (`mirroring.rs:480-483`) and the module claims the
only always-safe mode; the bytes are not cleared in memory. `MirrorRecord` also
derives `Debug` (`record.rs:53`), so a future debug/tracing of a record would
print payload bytes.

**Probe (isolated guard copy):**

```text
metadata_only_record_does_not_retain_the_full_payload
  64 KiB observation, MetadataOnly, captured_len=0  -> record.payload.len()=65536
captured_prefix_record_retains_only_emitted_bytes
  64 KiB observation, CapturedPrefix{16}, captured=16 -> record.payload.len()=65536
```

**Impact.** The advertised in-memory budget is encoded bytes, not retained heap.
With the default limit (4096 records/policy, payload ≤64 KiB) one policy can
retain ~256 MiB against a claimed 1 MiB `queue_bytes` budget; with the global
65 536-record cap the component can retain ~4 GiB against the claimed 8 MiB
global budget. This violates "all core state bounded" and the stated metadata-only
guarantee. It is **not** an egress bug: `encode_into` only writes `captured_len`
bytes, so nothing extra reaches the archive or collector.

**Minimum fix.** In `from_observation`, build the record payload from exactly
the emitted bytes, e.g. `Arc::from(&observation.payload[..captured_len])`
(empty `Arc` for `MetadataOnly`), and keep `original_len` separately. Optionally
replace `Debug` with a redacted implementation.

**Target regression.** The two probes above; a queue-budget test with 64 KiB
observations asserting retained payload length equals `captured_len`; metadata-only
records contain no payload allocation.

### B3 — MetadataOnly reports a complete observation as Partial

**Source.** `record.rs:96-103`. `truncated` is computed as
`captured_len < observation.payload.len() || source_truncated`, and any
`Complete` observation is downgraded to `Partial` when `truncated` is true. That
correctly handles source-side prefixing and mirror-side prefix truncation, but
also fires for `MetadataOnly`, where the mirror deliberately emits no payload
while the source observed all of it.

**Probe (isolated guard copy):**

```text
metadata_only_keeps_source_completeness
  5-byte observation, source completeness=Complete, MetadataOnly
  -> record.completeness = Partial   (expected Complete)
```

**Impact.** Evidence semantics are inverted: a record says the capture was
partial when only the redaction policy omitted bytes. This contradicts the
record-format notes ("`original_len` and `completeness` are never inferred from
the stored prefix") and the requirement that partial capture is tracked
separately from verdicts. It is conservative (never claims complete when bytes
were dropped), but it is a false signal that operators and later partial-scope
logic will act on. The existing test `metadata_only_clears_payload_and_keeps_length`
does not assert completeness, so the gap is untested.

**Minimum fix.** Compute mirror-side truncation only when
`payload_included` is true; always keep source-side truncation. For
`MetadataOnly`, preserve `observation.completeness` and leave `truncated` false
(unless the source itself was already truncated). Keep the current downgrade for
`CapturedPrefix`/`RawCaptured` truncation.

**Target regression.** MetadataOnly + Complete → Complete and `!truncated`;
source `payload.len() < original_len` → Partial; prefix cap → Partial; empty UDP
+ Complete → Complete; existing binary/zero-length tests still pass.

### B4 — Two policies can share one archive directory, and sink construction is destructive

**Source.** `mirroring.rs:793-842` (destination validation; no uniqueness of
`archive_id` across destinations), `mirroring.rs:1306-1359` (`DuplicateScope`
key is `(selection, destination_id)`), `archive.rs:151-205` (constructor scans
and runs `cleanup`), `archive.rs:326-351` (cleanup deletes oldest files),
`archive.rs:274-324` (rotation), and `engine.rs:402-425`/`459-546`
(`prepare_snapshot` creates sinks before the state swap).

**What the code allows.** Two *different* destinations may carry the same
`archive_id`; and two enabled policies may use the same destination with
different selections (both probes pass in the isolated domain copy). Each
policy then gets its own `ArchiveSink` over the same directory, with independent
`next_seq`, `files`, `total_bytes` and `total_records`.

**Probe (isolated guard copy).** Sink A (retention_records = 1000) wrote four
rotated files. Creating sink B for the same archive UUID with
retention_records = 1 (both configurations pass domain validation) left only two
directory entries:

```text
a_second_sink_for_the_same_archive_id_must_not_delete_the_first_sinks_files
  before = 4, after = 2   "second sink deleted the first policy's files"
```

**Impact.**

1. Per-policy retention can delete another policy's archived records; each
   sink's counters still claim the records were forwarded.
2. The two sinks never see each other's later files, so directory growth and
   retention accounting diverge (bounded per active sink, but the "global"
   budget is no longer a single owner).
3. Archive files of a removed/disabled policy are never garbage-collected; they
   persist until the same archive UUID is used again.
4. `ArchiveSink::new` runs destructive retention during `prepare_snapshot`,
   *before* the revision swap. If a later sink in the same snapshot fails, or if
   a concurrent apply wins the revision race (the loser returns `Stale`), the
   earlier sink's cleanup has already deleted bytes, contradicting "retain the
   previous working state".

**Minimum fix (choose one owner).** Either:

- reject enabled policies that target the same archive destination id/archive
  UUID with `DuplicateScope` (simplest, explicit); or
- create exactly one shared archive sink per `archive_id` with one retention
  owner, and pass per-policy retention as a validated aggregate.

Also make sink construction non-destructive (defer `cleanup` until after the
revision swap, or run a dry-run validation pass first) so a rejected `apply`
cannot delete previous archive data.

**Target regression.** Domain: duplicate archive target is rejected (or the
shared-sink model passes a two-policy retention test that keeps both policies'
files). Engine: a rejected apply leaves the previous archive bytes and file list
intact; a second sink for the same archive cannot delete the first's files.

## 3. Important follow-ups (fix before team1/readiness)

### I1 — Unix collector authentication is a path race, not peer authentication

**Source.** `collector.rs:136-167` (`check_local_socket` stats the socket, owner
and mode), `collector.rs:79-91` (connect by path after the check),
`collector.rs:230-256` (auth validation), `mirroring.rs:938-941`
(`expected_uid: Option<u32>`), and `config/mirror.rs` (expected_uid optional).

`check_local_socket` uses `symlink_metadata` and rejects symlinks, group/world
bits and a mismatched owner. It then connects **by path**. An actor with write
access to the socket's parent directory can replace the socket between the
stat and the connect; the Guard then streams to a socket owned by that actor.
Parent directory ownership/mode is never validated (only the socket file), and
`expected_uid: None` skips the owner check entirely. The implementation notes
call this "authenticated by socket file owner and mode"; that is weaker than the
word `authenticated` implies, and it is the path that carries diagnostic payload
when a policy uses `CapturedPrefix` or `RawCaptured`.

The notes say the pinned stable toolchain does not expose `SO_PEERCRED`. That is
true for `std`, but **not for the workspace**: `nix 0.30.1` is already a Guard
dependency and exposes the safe wrapper

```rust
nix::sys::socket::getsockopt(&unix_stream, nix::sys::socket::sockopt::PeerCredentials)
    -> Result<UnixCredentials>   // .uid()
```

(`nix-0.30.1/src/sys/socket/sockopt.rs:677`, Linux/Android). I compiled a probe
in `/tmp/opencode/mirror-review/peercred` offline with
`nix = { version = "0.30", features = ["socket"] }`; it builds with no `unsafe`.
The fix is a feature addition in the Guard Cargo file (peer-owned) plus a check
after connect, not an unstable-API workaround.

**Minimum fix.** After connecting, read `PeerCredentials` and reject unless the
peer uid equals `expected_uid`; make `expected_uid` required for
`UnixLocalSocket` (or reject `None` at Guard config validation). Optionally
validate every parent directory is owned by root/expected uid and not
group/world writable as defence in depth. Document the residual same-uid case.

**Target regression.** A test fake whose reported peer uid differs is rejected;
the matching uid is accepted; `expected_uid: None` is rejected by config
validation (or clearly documented as unauthenticated). This needs a local Unix
socket test on the owner's side; I did not create sockets here.

### I2 — "Bounded write" is per-syscall, not an absolute deadline; Unix connect helpers can leak

**Source.** `collector.rs:71-76` and `:88-90`
(`set_write_timeout(Some(timeout))`), `collector.rs:109-117` (`write_all`),
`collector.rs:170-186` (`connect_unix_timeout` spawns a helper thread and waits
on `recv_timeout`), `collector.rs:307-315` (backoff). The claim being reviewed is
in the implementation notes §3.3/§6: "The write is bounded by the sink's
configured timeout" and "Connect/write are bounded by
`connect_timeout_ms`/`write_timeout_ms`".

`SO_SNDTIMEO` bounds each blocking `write` syscall, and `write_all` loops over
partial writes. A peer that reads slowly can therefore make one 64 KiB frame
consume many multiples of `write_timeout_ms` (in the limit, tens of thousands of
seconds), so disable/removal can leave an already-dequeued write running far
past the documented bound. The engine's `shutdown` is honest (`timed_out`), but
the "bounded write" and "disable completes within the timeout" claims are not.

Separately, `UnixStream::connect` has no timeout. When the listener's backlog is
full it can block indefinitely inside the detached helper thread; each later
retry (backoff is capped at 30 s) spawns another helper, so a stuck collector
can accumulate unbounded threads over days. The `recv_timeout` frees the worker,
not the helper.

**Minimum fix.** Implement an absolute deadline in the write path (chunked
writes that check `Instant::now()` against a deadline and map expiry to
`SinkErrorKind::Timeout`), or correct the documented guarantee to per-syscall
semantics. For Unix connect, permit at most one in-flight helper (reject new
attempts while one is pending) or switch to a nonblocking connect/poll using
the same `nix` socket feature.

**Target regression.** A fake transport that accepts writes slowly proves the
absolute deadline returns `Timeout` near the configured bound; a transport that
hangs connect proves a second attempt does not spawn a second helper. No real
sockets were used in this review.

### I3 — `apply(revision 0)` is accepted as `Unchanged`

**Source.** `engine.rs:392-401` runs `revision_outcome` before
`prepare_snapshot`; `engine.rs:693-704` returns `Unchanged` when
`revision == applied_revision` (both start at 0). `MirrorSnapshot::validate_against`
would reject revision 0 (`mirroring.rs:1249-1254`), but `apply` returns before
validation. The Guard RPC wrapper guards `request_revision == 0`
(`grpc/mirror.rs:67-77`, peer-owned), but the engine API is public and its
contract says "apply one validated snapshot".

**Impact.** A direct caller (or a future RPC that forgets the guard) gets
`Unchanged { revision: 0 }`, which the RPC layer treats as applied
(`MirrorApply::applied` includes `Unchanged`), so an invalid revision can be
reported as success. No policy is changed, so this is status honesty, not data
loss.

**Minimum fix.** Reject `revision == 0` (or run snapshot validation before the
revision fast path) and return `Rejected` with `invalid_revision`.

**Target regression.** `apply` with revision 0 → `Rejected(invalid_revision)`;
revision equal to the applied revision still `Unchanged`; stale revision still
`Stale`.

## 4. Minor findings (not blockers)

- `MirrorValidationError::new` truncates with `String::truncate(512)`
  (`mirroring.rs:163-171`), which panics if byte 512 is inside a multi-byte
  character. Probe: `MirrorValidationError::new(InvalidName, "€".repeat(200))`
  panics at `mirroring.rs:168`. Use `floor_char_boundary`/`chars().take(...)`.
  Current internal messages are short/ASCII, so this is a library robustness
  bug, not a live crash path.
- `sanitize_error` (`stats.rs:94-115`) checks `out.len() >= 256` before pushing
  a character, so a multi-byte character can push the result to ~259 bytes. The
  ASCII test passes; the "256 bytes" claim is exact only for ASCII.
- Disabled policies do not increment their own `filtered_records` for
  `PolicyDisabled` (`engine.rs:277-281`), although the global counter does and
  the status doc says the per-policy counter includes disabled-policy filters.
- `MirrorRecord` derives `Debug` including the payload `Arc<[u8]>`
  (`record.rs:53`). B2 removes the retained bytes; a redacted `Debug` is still
  advisable.
- Archive error path after a partial `write_all` leaves the partial frame in the
  file and does not add those bytes to `total_bytes` (`archive.rs:380-390`);
  `open_new` can leave an empty file if header construction fails
  (`archive.rs:237-272`). `file_count()` excludes the active file, so a
  directory can hold `max_files + 1` files. These are bounded and not security
  issues, but retention counters can be slightly optimistic after errors.
- If retention deletion keeps failing while file creation still succeeds (for
  example an immutable oldest file), each write opens and appends a new file,
  `cleanup` returns early, and `state.files` plus the directory grow until a
  restart hits the `scan_archive` 1024-entry cap. The sink health is `Failing`,
  but writes continue. A persistent `rotate` error should stop accepting new
  records (or cap the in-memory file list) rather than grow without bound.
- `CollectorSink::new` resolves an `HmacSharedSecret` reference and immediately
  drops it before rejecting the sink (`collector.rs:230-239`). It is fail-closed
  and does not leak, but it performs an unnecessary resolver side effect during
  `apply`; resolve only when the transport is implemented.
- `SecretBytes::Drop` uses `Vec::fill(0)` (`secret.rs:31-35`); a compiler may
  elide the write. No production secret is produced in this release
  (`UnavailableSecrets` only, HMAC rejected), so this is not a current issue;
  if HMAC lands, use a reviewed zeroization primitive. The note "never exposed
  via a public getter" is imprecise: `with_bytes` is a scoped public accessor.
- `read_archive_file` reads the whole file into memory (`archive.rs:513-562`);
  it is a reader/test helper and not used by the write path.
- `MirrorPolicy::validate` contains a no-op `if ... {}` block for raw archive
  destinations (`mirroring.rs:1212-1215`); harmless but misleading.
- The record-format note "a valid zero-length UDP datagram has
  `payload_included == true`" is true only when redaction is not `MetadataOnly`
  (the default). Qualify the note.
- `local_ports`/`remote_ports` are literal socket roles: a client→server policy
  for service port 8080 must select `remote_ports = [8080]`, not
  `local_ports`. This is correct but easy to misconfigure; the UI/API should
  present service-port semantics explicitly (integration gate).
- Archive root parents are not validated (only the final root component and the
  archive directory). With the stated precondition of a root-owned private
  managed root this is acceptable; an existing root is re-chmodded 0700 but its
  owner is not checked. Record the precondition in deployment docs.

## 5. What is verifiably correct (component proof)

These points were checked in source and, where cheap, in the isolated copies;
they are not runtime claims.

- **Defaults are safe.** `MirrorPolicySpec.enabled` defaults false,
  `capture_level`/`redaction` are `MetadataOnly`, and `MirrorPolicy::new`
  starts `raw_content_approved = false`, `applied_revision = None`. The Guard
  app constructs the engine only when `config.mirror.enabled` (peer-owned, at
  this snapshot).
- **Selection is literal and bounded.** No wildcard; `service_ids` 1..=64,
  directions 1..=2 distinct, ports ≤32 each, IDs ≤128 bytes, names ≤200,
  `deny_unknown_fields` on the spec/selection/destination/allowlist.
  Unknown predicate fields are rejected, not widened.
- **Budgets are global, not per-policy × count.** Enabled policies are summed
  with checked arithmetic: ≤8 MiB queue bytes, ≤65 536 queue records, ≤4 GiB
  retention bytes, ≤1 000 000 retention records, ≤32 policies/destinations.
  Overflow is `BudgetExceeded`. Per-policy queue caps are additionally enforced
  at push time (`queue.rs:48-63`) and by the global counters
  (`engine.rs:319-340`).
- **Allowlist cannot be widened by a snapshot.** `validate_against` re-checks
  every snapshot collector against the local binding by exact endpoint *and*
  auth (`mirroring.rs:1076-1093`, `1295-1304`), rejects a snapshot enabling lab
  mode the local config lacks, rejects HMAC as unsupported, rejects unspecified/
  multicast/broadcast/non-loopback lab endpoints and `..` paths, and rejects a
  collector equal to a configured opposing service endpoint.
- **Enqueue is nonblocking.** `try_enqueue` holds one short state mutex (plus
  per-policy dedupe/queue locks), performs no I/O/await, and never takes a
  worker lock. A slow sink can only fill the queue and produce
  `Dropped(QueueFull|ByteBudget)`; the capture caller returns. Lock order is
  consistently state → queue/dedupe; worker writes happen after the state lock
  is released.
- **Apply is revisioned and rechecked.** Validation and sink construction happen
  outside the state lock; the revision is rechecked before the swap; a rejected
  snapshot keeps the previous policies and applied revision and reports
  `degraded` with the typed error. Stale/equal revisions are `Stale`/`Unchanged`.
  (Exception: I3 revision 0.)
- **Disable/removal accounts for loss.** `close_and_clear` stops new records and
  returns exact dropped records/bytes; the engine counts them globally and per
  policy; an already-dequeued write may finish (documented, but see I2 for the
  actual bound).
- **Worker health is not faked.** A worker exit sets `Failing`
  (`engine.rs:744-785`, `804-814`); health is `Healthy` only when
  desired == applied, every enabled policy has a sink, all sinks are `Ready`,
  and no worker exited. A collector starts `Degraded` until its first successful
  write.
- **Dedupe is bounded and direction-aware.** Per-policy FIFO+TTL, capacity
  16..=65 536, key `(source_epoch, observation_id, direction)`; expiry is
  clock-driven and the cache cannot grow without bound. A key is inserted only
  after the queue accepts the record, so a dropped record is not remembered.
- **Recursion has two layers.** The engine drops `OriginMirrored` observations
  and exact TCP collector tuples (`engine.rs:254-267`, `723-735`); Guard
  additionally labels its own collector tuples `Mirrored` (peer adapter, moving).
- **Archive is real and private.** Canonical lowercase UUID directory under an
  absolute managed root; root/archive 0700 and files 0600; symlinked
  root/archive rejected and symlinks inside the directory cause refusal; new
  files use `create_new`; rotation by bytes/records/age; retention removes
  oldest files by bytes/records/file count/age; the unclean-kill active-file
  record undercount is documented. No SQLite, no Core stream.
- **Collector is one-way and typed.** `HYMCOL1` handshake then `u32`-length
  frames; the connection trait exposes writes only and the Guard never reads a
  response, so a collector cannot become the service answer. HMAC/TLS is
  modelled and rejected, never downgraded to plaintext. Lazy connect and bounded
  (per-syscall) timeouts; backoff 1 s..30 s; no subprocess, no BPF/Core-DB access.
- **Record format is stable and binary-safe.** `HYMR` v1, 68-byte header, BE
  integers, exact captured length, `original_len`, direction/transport/
  completeness/redaction codes, strict decode (magic, version, length,
  trailing bytes), zero-length payload preserved when payload is included.
- **Domain purity.** `mirroring.rs` depends only on serde/domain types; no
  Tokio, DB, filesystem, network or tonic; no `unsafe`. Guard mirroring uses
  `std` + domain only. Workspace `unsafe_code = "forbid"` is untouched.
- **Error surface is bounded.** `last_error` is control-stripped and bounded,
  counters are monotonic except queue gauges, and status never includes payload,
  credential refs, raw flags or paths in normal operation.

## 6. Integration gates (peer-owned and/or NOT RUN)

These are deliberately **not** component findings; the Core/Core-API, wire,
Guard loader and frontend are in progress and were not reviewed as frozen. Each
must be evidenced at freeze.

### 6.1 Core / privacy / actor gate

- Request DTOs must be `MirrorPolicySpec`-shaped plus `expected_revision`; Core
  must fill `id`, `created_by`/`updated_by` from the authenticated session,
  timestamps, and `raw_content_approved` only after an explicit audited action.
  `MirrorPolicy` itself derives `Deserialize` and includes the raw flag, so it
  must not be used as an HTTP body type (documented by the owner; verify).
- A destination request must not carry an endpoint, path, owner or credential
  bytes; only archive UUID or approved collector id. A user must not be able to
  promote an endpoint into the allowlist. Core should validate the complete
  snapshot (including the allowlist and budgets), not just one policy, because
  `MirrorPolicy::validate` alone cannot check the lab/metadata-only rule.
- Raw approval must be re-audited when a policy's scope/redaction changes;
  `MirrorPolicy::revise` currently preserves the flag.
- Desired/applied revisions must stay separate; error codes (`MirrorErrorCode`)
  and status counters must map to the API without inventing success.
- Default responses must not return credential refs, raw flags or host paths.
- Core remains the only SQLite owner and must not relay the packet-rate stream.

### 6.2 Guard origin / collector-config gate

- `MirrorEngine::apply` only from the control plane; `try_enqueue` only after
  the durable admission; `shutdown` on lifecycle stop; no `apply`/`shutdown` on
  the capture path.
- `source_epoch` must be the capture-source epoch. **At this snapshot** the
  Guard adapter assigns `observation_id` from a process-local `AtomicU64`
  incremented per enqueue (peer-owned file, moving). That makes a redelivered
  observation a new identity, so dedupe cannot suppress duplicate deliveries of
  the same capture. Derive the id from the capture record identity or record
  this as an accepted limitation. Also confirm `original_len` is the observed
  length and `payload` is the bounded capture prefix (the adapter uses
  `message.payload_len` and `observation.payload`).
- Recursion: `OriginMirrored` must be set for the Guard's own collector tuple
  (`with_collector_addresses` is wired in the current app snapshot); the engine
  covers exact TCP collector tuples. Confirm Unix-collector traffic cannot be
  captured on the attached interface, or label it.
- `opposing_addresses` must include every observed service endpoint, including
  Guard services. The current app snapshot adds `proxy_upstream()` plus the
  explicit trust list; a Guard service endpoint may not appear, and the domain
  only rejects an exact `SocketAddr` match.
- Local allowlist must be the operator/Guard copy, never a Core/HTTP value;
  `expected_uid` should be required and the socket parent private (I1). The
  `mirror_trust` config and the checked-in example are peer-owned and were
  changing during this review; re-verify at freeze that the example parses into
  the domain `ApprovedCollector`/`CollectorEndpoint`/`CollectorAuth` shape and
  that `expected_uid` is not omitted in the deployed file.
- Mirror-disabled configuration: define what Core sees (no engine, no apply,
  no fake `healthy`) and keep capture independent.
- Archive root must be the managed `/var/lib/hydra/guard/mirror` path, not a
  user path; worker/dedupe/archive limits from trusted config.

### 6.3 Wire / API / frontend gate

- The Guard/Core snapshot must carry the real domain fields (revision, spec,
  desired/applied, raw approval, actors, timestamps) without cloning protobuf
  layout into domain; `hydra_wire::mirror` conversions must be reviewed when
  frozen. Preserve proxy descriptors/field numbers; add Guard proto only for
  new operations. Generated code via the shared `hydra-wire` build only.
- OpenAPI generated from the real handlers; the frontend draft's
  `capture_level: metadata_only|redacted|raw` and
  `redaction: {mask_flags, mask_credentials}` do not map to the domain enums.
  Do not silently reinterpret `raw` without `raw_content_approved`; present
  `preview`/`captured_prefix` honestly as bounded exposure, not sanitisation.
- Status/counters, health reasons, ON/OFF, queue/forwarded/filtered/dropped/
  error fields and last-error display must match the engine's semantics.

### 6.4 VM / team1 runtime gate — **NOT RUN** (do not infer PASS)

After the blockers and integration are closed, run on the authorized team1 VM
only, in the isolated netns/veth topology, with synthetic fixtures:

- mirror OFF vs ON: local echo TCP and UDP client-visible bytes identical;
  original service never awaits the mirror.
- binary payloads and zero-length UDP datagrams survive byte-exact; preview/
  truncation and completeness are visible and honest.
- collector receives the expected diagnostic copy; collector unavailable,
  slow, full and permission-denied do not break the service and increment only
  mirror drops.
- disable while active stops new copies without restarting the data plane;
  one in-flight write finishes or is reported as lost; bounded archive
  retention holds across rotation/restart/SIGKILL.
- dedupe and recursion (including the Guard's own collector) behave as
  documented; no automatic replay or original-response substitution.
- archive files/dirs have the expected modes and the managed root is private;
  Guard privileges are the documented ones.
- two-process smoke for the supported default pair (Core+Guard) and the
  mixed-ownership case if three processes are run.

Also still **NOT RUN**: root workspace `fmt`/`clippy`/tests, OpenAPI/contract
checks, dependency-direction checks, and the privileged eBPF object build. This
review produced none of that evidence.

## 7. Bottom line

The frozen component is a genuine bounded engine with a defensible model:
default-off, metadata-only, literal selection, global budgets, local allowlist
revalidation, nonblocking enqueue, revisioned apply outside the hot lock, real
private archive retention, and a one-way local collector. The isolated 36/54
tests and clippy/format checks reproduce the owner's claim.

It is **not approved as-is**: B1 (audited raw gate bypass), B2 (payload
retention and budget mismatch), B3 (false partial completeness), and B4
(shared-archive deletion / destructive rejected apply) are concrete correctness
and security/budget defects in the frozen source, each with a small fix and a
regression target. I1–I3 should be closed before any claim of authenticated
collector transport, bounded write, or revision correctness.

Even after those fixes, mirroring is **not ready** and must not be advertised:
Core/wire/API, Guard loader, frontend and the VM matrix are integration/team1
evidence that does not exist yet. No throughput, latency, RAM, privileged
capture or team1 acceptance is claimed by this review.
---

## 8. Delta review of the repair bundle — 2026-12-04

Scope: this section re-reviews the frozen repair bundle reported in
[`docs/guard-mirroring-review-response.md`](guard-mirroring-review-response.md)
against the actual source, after the earlier review above. It does not rewrite
the earlier findings; it records what changed and what remains. No repository
source, Cargo, contract, Core, frontend or operator file was edited by this
review; this append is the only write.

**Verdict: COMPONENT NOT APPROVED — one remaining Important blocker (B4-R1).**
B1, B2, B3, I1, I2, I3 and the UTF-8 panic are verified repaired in the actual
source with independent probes. The B4 one-owner and non-destructive-construction
parts are verified, but the B4 retention-recovery part is **not** conservative
for a truncated/empty tail left by an unclean kill: it makes archive sink
construction fail, so `apply` is rejected with `sink_unavailable` and mirroring
cannot restart until the file is removed manually. This is a regression against
the frozen baseline, which tolerated such a file. Root-workspace build/lint/test,
Core/wire/API, Guard app, frontend and every live/team1 gate remain **NOT RUN**.

### 8.1 Owned-source hashes (actual, 2026-12-04)

The 16 owned files were hashed in the repository after the repair; every hash
matches response §11 exactly. Combined list digest:
`106e94e1b8d6e71e5cd0e193d65e12192e05b69f70e8b1bc5e78b60f589b5acd`.

```text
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

### 8.2 Verified repairs (actual source + independent probes)

| Finding | Actual source position | Independent result |
|---|---|---|
| B1 raw gate | `mirroring.rs:657` (`max_bytes > PREVIEW_CAPTURE_BYTES && !raw_approved`), `1218` (`revise` clears approval) | Preview 128 approval-free; FullFrame 129/4096/65536 unapproved → `RawContentNotApproved`; approved accepted; Preview 129 → `InvalidRedaction`; name-only revise keeps approval, redaction/capture/selection change clears it. All paths (spec, policy, snapshot) reject. |
| B2 retained payload | `record.rs:146-159` (fresh payload exactly `captured_len`, shared empty for metadata), `189-191` (`retained_len`), `queue.rs` push/pop use `retained_len` | Metadata-only record payload length 0 and observation `Arc` strong count 1; prefix record payload length 16 (fresh allocation, not `ptr_eq`); queue depth charges retained weight and `pop` releases it exactly. |
| B3 completeness | `record.rs:146-147` (`mirror_truncated = payload_included && …`) | Metadata-only preserves all five source completeness states and `truncated=false`; source-side truncation still reported; prefix truncation → `Partial`; empty UDP → `Complete`. |
| B4 one owner | `mirroring.rs:1368,1425` (`archive_owners`, `DuplicateScope`) | Two enabled policies on one archive UUID rejected across destination aliases and across distinct selections; disabled second owner and unused catalog entries allowed. |
| B4 non-destructive | `archive.rs:167-211` (constructor only scans; retention on first write), `326-352`, `write` `retention_pending` | A second sink with tiny retention deletes nothing at construction; first worker write applies retention; a rejected `apply` after a valid archive sink leaves existing files intact (engine probe). |
| I1 peer UID | `unix.rs` (`getsockopt(PeerCredentials)` after connect), `mirroring.rs:1070` (missing UID rejected), `collector.rs` sink check | Missing `expected_uid` rejected by allowlist validation and by sink/connect; real `getsockopt` over a local `socketpair` returns the current uid; wrong uid comparison rejected. |
| I2 deadlines | `collector.rs:78-120` (`write_all_deadline`), `unix.rs` (nonblocking connect + poll, no helper thread), `clock.rs` (`monotonic_ms`) | No connect helper thread; partial writes loop under one absolute monotonic deadline; `Interrupted` retried; `WouldBlock`/timeout → static `Timeout`; a 1-byte/10 ms writer stops near the 100 ms budget instead of writing 4 KiB. |
| I3 revision 0 | `engine.rs:417-427` | `apply(revision 0)` → `Rejected(invalid_revision)` with `desired_revision`/`applied_revision` unchanged; equal nonzero still `Unchanged`. |
| UTF-8 | `mirroring.rs:163-186` (`bound_message`), `stats.rs:94-115` | `"€"` ×400 and 511 ASCII + multibyte bound at a char boundary without panic; control characters stripped; sanitize is a true 256-byte bound. |

Test evidence in a throw-away isolated copy (byte-identical to the 16 hashes
above; `/tmp/opencode/mirror-review2`, not the repository):

```text
domain lib: 50 passed (32 mirroring)          domain probes: 6 passed
guard lib:  73 passed                          guard internal probes: 7 passed / 4 failed
guard public probes: 2 passed / 1 failed
domain clippy --all-targets -D warnings: clean (pristine copy)
guard  clippy --all-targets -D warnings: clean (pristine copy)
rustfmt --check on all 15 Rust sources: clean (mod.rs differs only by the
  review-only probe module appended in the isolated copy)
```

The isolated guard suite includes the owner's local `socketpair` test that
exercises `SO_PEERCRED`; no listener, network, Hydra runtime or capture fixture
was created. I did not add socket-based probes.

### 8.3 Remaining blocker B4-R1 — an unclean-kill tail blocks archive restart

**Source.** `apps/hydra-guard/src/capture/mirroring/sink/archive.rs:575-634`
(`count_unknown_records`), called from `scan_archive` (`:548-551`) during
`ArchiveSink::new` (`:167-211`). On any of these shapes it returns
`SinkErrorKind::InvalidRecord` instead of a conservative count:

- `:582-587` empty or partial header (a kill after `create_new` before/inside
  the header write);
- `:611-616` a trailing fragment shorter than a `u32` length;
- `:621-626` a length prefix whose payload is incomplete (a kill mid-frame);
- `:589-593` a bad version, `:597-602` a truncated header id.

`ArchiveSink::new` propagates the error, `GuardSinkFactory::create` propagates
it, and `MirrorEngine::prepare_snapshot` maps it to
`MirrorValidationError::new(MirrorErrorCode::SinkUnavailable, …)`
(`engine.rs:557`), so `apply` is `Rejected` and the previous applied revision
stays (or stays 0 on restart). Mirroring cannot restart until an operator
removes the file.

**Reproduction (isolated probes, actual source).** After writing valid records
and then appending either a partial frame or 2 trailing bytes, or leaving a
0-byte file, `ArchiveSink::new` returns:

```text
invalid_record: archive record is truncated
invalid_record: archive record length is truncated
invalid_record: archive file header is invalid
```

and an engine `apply` over that directory returns:

```text
sink_unavailable: invalid_record: archive record is truncated
health Degraded, applied_revision 0
```

The frozen baseline (`scan_archive` before this repair) did not read unknown
files and counted them as 0 records, so it started successfully. The response's
claim that a file without a named count is "counted by a bounded frame scan …
over-counts rather than under-counts" is therefore true only for a file whose
frames are all complete; the canonical unclean-kill artifacts fail closed
instead. The owner's `b4_record_count_is_recovered_for_a_file_without_a_named_count`
test renames a **complete** file and does not cover a truncated tail.

**Impact.** A SIGKILL/power loss during a mirror write (the exact scenario the
archive is meant to survive) permanently disables mirroring for that archive
policy after restart, with a `sink_unavailable` apply failure. It is not data
corruption or a secret leak, but it is an availability regression in the B4
repair and contradicts the stated recovery behavior.

**Minimum fix.** In `count_unknown_records`, never fail the sink for a
Hydra-owned `mirror-*.hym` file that cannot be parsed to the end: stop at the
last complete frame and return a conservative over-count for the remainder
(for example `count + (file_bytes - scanned) / MIN_FRAME_BYTES`, and
`file_bytes / MIN_FRAME_BYTES` for an empty/partial header). Keep the file
(non-destructive) and optionally record a bounded health detail. If a malformed
file must be rejected, quarantine it explicitly rather than failing every
future `apply`.

**Target regression.** Append a partial frame, append 2 trailing bytes, and
leave a 0-byte file in a managed archive directory; `ArchiveSink::new` succeeds,
`engine.apply` returns `Applied`, `file_count` includes the file, and the first
write runs retention without deleting at construction.

### 8.4 Repair-introduced / remaining minor findings

1. **Doc/code overhead mismatch.** `docs/guard-mirroring-implementation.md:527`
   says `RECORD_RETAINED_OVERHEAD` is 256 B; `record.rs:61` defines 512 B. The
   code is conservative; the doc is wrong.
2. **Forwarded/queued byte semantics changed silently.** `queued_bytes` is now
   retained weight (encoded + 512/record), which the response §9 states; but
   `forwarded_bytes` in `engine.rs` is also `retained_len()` (the worker passes
   the popped retained weight to `record_forwarded`), while the original
   contract (§3.4) and `SinkHealth.bytes` use encoded/frame bytes. The UI's
   "forwarded bytes" now overstates wire bytes by ~512 per record. Align the
   contract/metrics or split the counters.
3. **Revision-0 rejection does not mark health.** `engine.rs:417-427` records
   an error and returns `Rejected`, but leaves `health` and `desired_revision`
   unchanged; `status()` can show `Healthy` with `last_error=invalid_revision`.
   Set `Degraded` + detail (or document the exception) so status is honest.
4. **Raw approval survives a destination change.** `MirrorPolicy::revise`
   clears approval for redaction/capture-level/selection changes but not for
   `destination_id`; an approved raw policy can move from a private archive to
   an approved collector without re-audit. Core should re-audit destination
   changes for raw policies (integration gate).
5. **`LabNoAuth` + Unix endpoint is accepted then fails at connect.**
   `CollectorEndpoint::is_loopback()` returns true for Unix, so domain and
   `CollectorSink::new` accept `LabNoAuth` over Unix, but `connect_unix`
   requires `expected_uid` and returns `Permission`. Guard `config/mirror.rs`
   rejects Unix + `lab_no_auth`, so it is unreachable via the shipped config;
   reject it at domain validation or support it explicitly.
6. **Startup scan cost.** `scan_archive` can read up to 64 MiB per archive sink
   (up to 32 archive policies → up to 2 GiB) during `apply`. It is bounded and
   control-plane only, but should be measured/documented; the `_retention_records`
   parameter is unused.

### 8.5 Integration and runtime gates (unchanged, NOT RUN)

Root-workspace `fmt`/`clippy`/tests, OpenAPI/contract and dependency-direction
checks: **NOT RUN** (integration owner). Core/wire/API DTO separation and actor
provenance, Guard app wiring (`source_epoch`/`observation_id`, opposing
addresses, `expected_uid`, collector-address recursion), frontend mapping and
the team1 matrix (mirror off/on, TCP/UDP binary and empty datagrams, slow/full/
unavailable collector, disable-while-active, SIGKILL/restart retention, dedupe/
recursion, two-process smoke): **NOT RUN**. No claim of readiness is made.

### 8.6 Delta verdict

The repair is substantive and most of it is real: the audited raw gate now
covers every prefix above 128 bytes and is re-cleared on exposure changes;
metadata records retain no parent payload and queue accounting uses retained
weight; metadata completeness is preserved; one enabled archive owner is
enforced across aliases; construction is non-destructive; Unix collectors use
connected `SO_PEERCRED` with a required uid; connect/write use absolute
deadlines without helper threads; revision 0 is rejected; UTF-8 bounding is
safe. The isolated 50/73 test counts and clippy/format results reproduce the
response.

It is **not approved as-is** because of **B4-R1**: an unclean-kill truncated or
empty archive tail makes `ArchiveSink::new` fail, so `apply` reports
`sink_unavailable` and mirroring cannot restart. That is a concrete
availability regression in the B4 repair, with a small conservative-count fix
and a clear regression test. Fix B4-R1 (and ideally the minor metric/doc items),
then re-run the isolated component checks; integration and every live/team1 gate
remain separate and unrun.

---

## 9. Final focused delta review of the frozen repair bundle — 2026-12-04

Scope: response §14 (B4-R1 + minors) against the actual source, on top of the
§8 delta review. B1, B2, B3, I1, I2, I3 and the UTF-8 fix were already verified
in §8 and are unchanged in this bundle; this section re-checks only B4-R1, the
narrow minors, and the integration implications. No repository source, Cargo,
contract, Core, UI or operator file was edited; this append is the only write.

**Verdict: COMPONENT NOT APPROVED — one remaining bounded blocker (B4-R2).**
B4-R1 is genuinely fixed: every crash-tail shape now constructs and restarts,
and the earlier `sink_unavailable` failure is gone. The narrow minors are fixed
and verified. However, the new recovery accounting rests on
`MIN_VALID_RECORD_BYTES = 93`, which is **not** the minimum valid HYMR record
(the header already contains the five `u32` length fields), so a file of valid
minimal records is **undercounted** — the opposite of the stated "never
under-counts the record cap" guarantee. This is bounded (≈11.5% on records
shorter than 93 bytes) and has a one-constant fix, but it is a concrete defect
in the exact invariant under review. Root-workspace build/lint/test, Core/wire/
API, Guard app, frontend and every live/team1 gate remain **NOT RUN**.

### 9.1 Owned-source hashes (actual, matches response §14.4)

All 16 hashes match §14.4 exactly. Combined list digest:
`27422ea718ccf02d24c9be0bc65abc615fd295879e2a6d2ece249dab435879c6`.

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

### 9.2 B4-R1 verified fixed (actual source + independent probes)

`count_unknown_records`/`scan_complete_frames` (`archive.rs:598-671`) never
return an error for a Hydra-owned file; `count_unknown_records` returns `u64`
and falls back to `conservative_records(file_bytes)` on any I/O error. The
constructor (`:167-226`) only scans; retention still runs on the first accepted
worker write (`retention_pending`). I reproduced the six original RED shapes and
the engine path through the real `ArchiveSink` + `engine.apply`:

```text
partial frame tail            -> ArchiveSink::new Ok, accounted >= 4, apply Applied
two trailing bytes            -> Ok, accounted >= 3, apply Applied
0-byte file                   -> Ok, accounted 0, file_count 1
partial header (10 B)         -> Ok, accounted >= 1
bad magic (4096 B)            -> Ok, accounted >= 1
invalid length (0 / u32::MAX) -> conservative, no giant read, accounted correct
valid prefix (4 records)      -> accounted exactly 4
engine apply (3 crash tails)  -> Applied { revision: 1 } in every case
construction                  -> file bytes unchanged (no mutation)
recovered writer              -> opens a new readable file, never appends to the tail
subsequent write              -> retention still removes old files
header-only file              -> accounted 0, file_count 1 (bytes still in total_bytes)
```

Isolated suite (byte-identical copy at `/tmp/opencode/mirror-review3`):
domain **52 passed (34 mirroring)**, guard **88 passed**; clippy
`--all-targets -D warnings` clean and all 15 Rust sources rustfmt-clean. The
response's counts reproduce. `accounted_records()` is read-only and not part of
`MirrorSink`.

### 9.3 Remaining blocker B4-R2 — the "minimum frame" constant is too large, so recovery can undercount

**Source.** `record.rs:65`:
`MIN_VALID_RECORD_BYTES = RECORD_HEADER_BYTES + 5 * 4 + 5 = 68 + 20 + 5 = 93`.
`archive.rs:39` derives `MIN_FRAME_BYTES = 4 + 93 = 97`;
`conservative_records` (`:598-599`) is `ceil(bytes / 97)`; the scan's
`within_bounds` lower bound is `93` (`:658-660`).

**The arithmetic is wrong.** The 68-byte record header **already contains** the
five `u32` length fields at offsets 48..68 (see the documented layout at
`record.rs:8-32` and `encoded_len`, `:215-222`). The true structural minimum is
`68 + 5 * 1 = 73`; with the shortest real `SocketAddr` rendering (`"[::]:0"`,
6 bytes) and 1-byte ids, the smallest **valid** record is
`68 + 3 + 12 = 83` (frame 87). `93` double-counts the 20 header bytes.

**Reproduced with the real encoder and sink** (isolated probes):

```text
minimal encoded record = 83 bytes      (from_observation + encode + decode Ok)
minimal frame          = 87 bytes
200 minimal frames (17 400 B) -> accounted_records() = 180   (ceil(17400/97))
arithmetic: 10 frames (870 B) -> ceil(870/97) = 9 < 10
```

Two effects, both from the same constant:

1. The scanner treats every valid 83–92-byte frame as a malformed tail
   (`83 < 93`), stops at the first one, and charges the remainder with the
   divisor `97`, which is larger than the real 87-byte frame → undercount.
2. Any unknown region is charged `ceil(bytes/97)`, but it can hold up to
   `ceil(bytes/87)` minimal records, so the "never under-counts the record cap"
   guarantee is false by up to `97/87 ≈ 11.5%`.

The existing `wire_bounds_cover_real_records` test (`record.rs:875-900`) only
uses the long fixture ids/addresses (encoded ≥ 113), so it never exercises the
minimal shape and passes.

**Bound and impact.** Only records shorter than 93 bytes are affected, i.e. the
83–92-byte window; every record ≥93 bytes (including every real Guard record,
whose UUID ids and real addresses make it ≥ ~150 bytes) is counted exactly. The
shipped Guard writer therefore cannot hit this; it needs a file with 1-byte ids
and `"[::]:0"` addresses (a foreign/crafted file in the 0700 root, or a future
producer). Consequence is limited to the retention record cap being exceeded by
up to ~11.5% on such a file — no data loss, no security effect, no service-path
effect. It is still a concrete violation of the stated conservative-accounting
invariant and of the response's "93 is the real wire minimum" claim.

**Minimum fix.** Define the lower bound from the header alone, without the
length fields:
`MIN_VALID_RECORD_BYTES = RECORD_HEADER_BYTES + 5` (73), so
`MIN_FRAME_BYTES = 77 ≤ 87`. This makes the scanner count valid 83-byte frames
exactly and makes the conservative charge an over-count for any region. (Using
`68 + 3 + 2*6 = 83` would also work but hard-codes the shortest address form;
73 is the safe structural bound.) `MAX_ENCODED_RECORD_BYTES` also double-counts
the 20 bytes, but in the safe direction (it is 20 bytes larger than the true
maximum), so no change is required there; a comment correction is enough.

**Target regression.** Build a valid archive file from 200 records produced by
`MirrorRecord::from_observation` with 1-byte ids and `"[::]:0"` endpoints; assert
`ArchiveSink::new(..).accounted_records() >= 200`, and assert the arithmetic
`ceil(n * 87 / MIN_FRAME_BYTES) >= n` for `n` in `1..=200`. Keep the existing
truncated-tail/empty/bad-magic tests.

### 9.4 Narrow minors verified

| Minor | Actual source | Probe/result |
|---|---|---|
| Wire bytes restored, retained gauge separate | `engine.rs:341-343, 480-490, 677-687, 836, 874-892`; `queue.rs:84-95` (`close_and_clear` → `(records, retained, wire)`) | `forwarded_bytes` equals `encoded_len()` (68+ids+addresses), not +512; `queued_bytes` is retained weight; `close_and_clear` releases the gauge and reports wire loss separately. |
| Revision-0 health | `engine.rs:417-437` | `apply(0)` → `Rejected(invalid_revision)`, `health = degraded`, `applied_revision = 0`, `last_error` set. |
| Raw approval on destination change | `mirroring.rs:1224-1230` | Destination change clears `raw_content_approved`; name-only edit preserves it. |
| `LabNoAuth` over Unix | `mirroring.rs:1085-1092` (`CollectorAuthUnsupported`), `collector.rs:348-361` (`Unsupported`) | Rejected at domain validation and at sink construction, not at connect. |
| Doc overhead | `docs/guard-mirroring-implementation.md:527` | Now states 512 B, matching `record.rs:83`. |
| Startup scan cost | `archive.rs:41-44, 525-536` | Documented as bounded (64 MiB/sink, ≤2 GiB during apply) and control-plane only; `scan_archive` no longer takes `_retention_records`. |

Residual minors (not blockers):

- The admission pre-check drop reports `dropped_bytes = emitted` payload bytes
  (`engine.rs:319-322`), not encoded wire bytes like every other drop path. It
  is explicitly commented as "payload bytes we refused to duplicate", so it is
  documented, but it is not the wire-byte metric the response describes for
  `dropped_bytes`.
- `ArchiveSink::new` still reports `SinkHealth::ready()` before any write
  (`archive.rs:224`). A scan read error falls back to a size-based count and
  construction succeeds, so status can read `healthy` before the first archive
  write proves writability; the first write poisons on failure. This is the
  pre-existing archive-sink contract (unlike the collector, which starts
  `degraded`), not a new defect, but it is the one place where "ready" is
  configuration, not a proven write.

### 9.5 Integration implications of the domain changes (peer-owned)

- New stable error uses: `collector_auth_unsupported` for `LabNoAuth` over Unix;
  `invalid_revision` for a zero snapshot revision (now also sets health
  `degraded`); `duplicate_scope` for a second enabled policy on one archive
  UUID; `raw_content_not_approved` for any `CapturedPrefix > 128`.
- `MirrorPolicy::revise` now clears `raw_content_approved` on a destination
  change as well as redaction/capture/selection changes. Core must re-audit
  raw approval after any of those edits; a name-only edit preserves it. This is
  a behavior change Core/UI must not undo by copying the flag from the request.
- `MirrorEngine`/`GuardSinkFactory`/`StdCollectorTransport` signatures are
  unchanged; `MirrorClock::monotonic_ms` is defaulted. `ArchiveSink` gained a
  read-only `accounted_records()` diagnostic (not part of `MirrorSink`).
- Guard `config/mirror.rs` (peer-owned) already uses `expected_uid: Some(995)`
  and expects the `None` rejection; no shipped config relied on
  `LabNoAuth`+Unix.
- Root Cargo must enable `nix` `socket`/`poll` for Guard (already present in
  the working tree); the module does not edit Cargo.

### 9.6 Gates (unchanged, NOT RUN)

Root-workspace `fmt`/`clippy`/tests, OpenAPI/contract and dependency-direction
checks: **NOT RUN**. Core/wire/API DTO separation and actor provenance, Guard
app wiring (`source_epoch`/`observation_id`, opposing addresses, `expected_uid`,
collector-address recursion), frontend mapping, and the team1 matrix (mirror
off/on, TCP/UDP binary and empty datagrams, slow/full/unavailable collector,
disable-while-active, SIGKILL/restart retention, dedupe/recursion, two-process
smoke): **NOT RUN**. No runtime, network, socket, BPF, SSH, subagent, commit or
push action was taken. Component approval, when it comes, is **not** runtime or
system approval.

### 9.7 Final verdict

B4-R1 is fixed and verified; the six original crash-tail shapes and the engine
`apply` path now succeed, recovery never mutates the file, a fresh writer never
appends behind a corrupt tail, and subsequent writes still enforce retention.
All narrow minors are fixed and verified. The bundle is one constant away from
approval: **B4-R2** — `MIN_VALID_RECORD_BYTES` double-counts the 20 header
length bytes, so valid 83–92-byte records are misclassified and a file of
minimal records is undercounted (200 → 180). Fix the constant
(`RECORD_HEADER_BYTES + 5`) and add the minimal-record regression; then the
frozen component can be approved. Until then: **COMPONENT NOT APPROVED (one
bounded blocker)**.

---

## 10. Final B4-R2 verification of the frozen component — 2026-12-04

Scope: response §15 (B4-R2 structural wire minimum) against the actual source, on
top of §8 and §9. B1–B4, B4-R1, I1–I3 and UTF-8 were verified earlier and are
unchanged; this section re-checks only the B4-R2 delta and its object-level
encoder proof. No repository source, Cargo, contract, Core, UI or operator file
was edited; this append is the only write.

**Verdict: APPROVE_COMPONENT (frozen component source).** B4-R2 is correctly
fixed and verified at the object level: the 68-byte header already contains the
five `u32` length fields, the structural minimum is `68 + 5 = 73`, the real
smallest valid record is 83 bytes (frame 87), a 200-record minimal file now
recovers exactly 200 (RED was 180), valid 83–92-byte frames are accepted, and the
conservative charge never under-counts. One **Minor, pre-existing, test-only**
finding is recorded in §10.5 (a ~5–6% flake in one engine test); it is not a
product defect, predates this repair, and does not gate component approval.
Root-workspace build/lint/test, Core/wire/API, Guard app, frontend and every
live/team1 gate remain **NOT RUN**. This approval is component source only, not
runtime or system approval.

### 10.1 Owned-source hashes (actual, matches response §15.4)

All 16 hashes match §15.4. Only `record.rs` and `archive.rs` differ from §14.4;
the other 14 files are byte-identical to the §14.4 review. Combined list digest:
`7515fe4a5cf49260af3e24c192abfb92240eff993b1d7f122520a4d2f07e7f17`.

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

### 10.2 Exact delta (source diff, not summary)

`diff` of the §14.4 copy against the frozen tree shows exactly:

- `record.rs:67`: `MIN_VALID_RECORD_BYTES` changed
  `RECORD_HEADER_BYTES + 5 * 4 + 5` (93) → `RECORD_HEADER_BYTES + 5` (73),
  plus the doc comments on it and on `MAX_ENCODED_RECORD_BYTES` (which keeps its
  value and only gained a "deliberately includes slack" comment).
- `record.rs`: two new tests, `structural_minimum_is_header_plus_five` (`:903`)
  and `smallest_actual_record_is_83_bytes` (`:911`).
- `archive.rs`: the `MIN_FRAME_BYTES` doc comment; two new tests,
  `b4r2_two_hundred_minimal_records_are_recovered_exactly` (`:1100`) and
  `b4r2_conservative_tail_charge_never_undercounts` (`:1112`), plus test-only
  imports and the `minimal_policy`/`minimal_record`/`write_minimal_file` helpers.
- No production code outside the constant changed. `conservative_records`
  (`:600`), `count_unknown_records` (`:610`) and `scan_complete_frames` (`:626`)
  are byte-identical to §14.4 apart from the value of the constant they use.

### 10.3 Object-level encoder proof (the actual question)

The claim is that the five `u32` length fields live inside `RECORD_HEADER_BYTES`
and that 73 is a safe structural lower bound while 83 is the real minimum.

- **Header layout** (`record.rs:8-32`, `encode_into` `:243-270`): the 68-byte
  header holds magic/version/flags/reserved/timestamp/epoch/id/original_len/
  captured_len/direction/transport/completeness/redaction **and** the five `u32`
  length fields at offsets 48..68. `encoded_len` (`:215-222`) is
  `68 + policy_id + service_id + instance_id + local + remote + captured_len`,
  i.e. it adds the five *strings* and payload, not the length fields. So the
  length fields are counted once, inside 68.
- **Structural minimum**: 68 + five non-empty strings × 1 byte = **73**; a frame
  is 4 + 73 = **77**. Any record shorter than 73 is malformed.
- **Actual minimum**: 1-byte `policy_id`/`service_id`/`instance_id`, the shortest
  `SocketAddr` rendering `"[::]:0"` (6 bytes) for both endpoints, zero payload
  = 68 + 1 + 1 + 1 + 6 + 6 = **83** (frame **87**). The new
  `smallest_actual_record_is_83_bytes` builds this through
  `from_observation` + `encode` and asserts 83.
- **No undercount**: the conservative charge is `ceil(bytes / 77)`. Every real
  frame is ≥ 87 ≥ 77, so `ceil(n·frame / 77) ≥ n`; for an unknown region the
  real record count is at most `bytes / 87`, and `ceil(bytes/77) ≥ bytes/87`.
  `conservative_records` uses `u64::div_ceil`, which cannot overflow (`rhs > 1`
  never produces `u64::MAX + 1`; `rhs = 1` has no remainder). Verified for
  `u64::MAX` and `u64::MAX - 1`.
- **Parser bounds**: `within_bounds` now accepts `[73, MAX_ENCODED_RECORD_BYTES]`
  and requires `length ≤ payload_remaining`; the scanner seeks by `length`, never
  allocates or reads a buffer sized from it. `MAX_ENCODED_RECORD_BYTES` is 20
  bytes larger than the true maximum (same double-count, safe direction), so a
  valid maximal record is never misclassified as a tail.

### 10.4 Independent probes (isolated copy, byte-identical to §10.1)

`/tmp/opencode/mirror-review4`, not the repository; no sockets or network.

```text
structural_minimum_is_73_and_frame_is_77                 pass
actual_minimal_record_is_83_and_frame_87                 pass  (encode+decode Ok)
two_hundred_minimal_records_recover_exactly_200          pass  (exactly 200)
conservative_charge_never_undercounts_for_any_real_frame pass  (frames 77..65536, n≤1e6)
unknown_tail_charge_is_an_upper_bound_for_real_records   pass
valid_83_to_92_byte_records_are_accepted_by_the_scanner  pass  (10 shapes)
declared_frame_boundary_is_73_lower_and_rejects_72       pass
unreadable_file_falls_back_to_conservative_without_failing_construction  pass
prior_b4r1_crash_tails_still_restart                     pass  (partial/two/none)
engine_apply_after_minimal_record_file_succeeds          pass
```

RED→GREEN on the actual sources: the §14.4 copy (`MIN_VALID_RECORD_BYTES = 93`)
counts the same 200-record minimal file as **180** (`ceil(200·87/97)`), and the
frozen tree counts it as **200**; the §14.4 copy also rejects valid 83-byte
frames (`83 < 93`). Isolated suites: domain **52 passed**, guard **92 passed**,
clippy `--all-targets -D warnings` clean, all 15 Rust sources rustfmt-clean. The
in-repo `b4r2_*`, `structural_minimum_is_header_plus_five`,
`smallest_actual_record_is_83_bytes` and the retained
`wire_bounds_cover_real_records` all pass.

Prior B4-R1 behavior is preserved: crash tails still construct and restart, the
constructor does not mutate a corrupt file, a recovered writer opens a fresh
readable file and never appends behind the tail, and the first accepted write
still applies retention. Empty file → 0 records / 1 file; header-only file → 0
records / 1 file with its 58 bytes still counted in `total_bytes`; both are
appropriate (bytes and records are separate budgets).

### 10.5 Minor finding (pre-existing, test-only) — one engine test flakes

`capture::mirroring::engine::tests::applies_and_forwards_binary_records` fails
intermittently at `engine.rs:1035` (`assert_eq!(status.forwarded_records, 1)`,
observed `left: 0`). Cause: `sink.wait_records(1)` returns as soon as the fake
sink has stored the record, but the worker increments `forwarded_records` only
after `sink.write` returns, so `status()` can observe 0 in that window. This is a
test-synchronization race, not a product defect (the counter is correct a moment
later; the queue gauge assertions at `:1039-1040` are not affected because the
gauge is decremented on pop).

Measured frequency on a sequential full-suite loop: **2/30** runs in the §14.4
copy, **2/30** in the §15 copy, and **2/40** in the original frozen baseline — so
it predates every repair and is not introduced by B4-R2. The owner's "92 passed"
is a valid single run; the suite is ~5–6% flaky. Suggested one-line fix (not
required for component approval): replace the immediate
`assert_eq!(status.forwarded_records, 1)` with
`assert!(wait_for_status(&engine, |s| s.forwarded_records >= 1))` (the helper
already exists in the module), or poll with a short deadline. This should be
fixed before the suite is used as a CI gate.

Residual (carried from §9.4, unchanged and non-blocking): the admission
pre-check drop reports `dropped_bytes = emitted` payload bytes rather than wire
bytes; `ArchiveSink::new` reports `SinkHealth::ready()` before the first write,
so a scan read error falls back to a conservative count and status can read
`ready` before writability is proven (the first write poisons on failure, and
the scan error is accounting-only, not a writability signal).

### 10.6 Gates (unchanged, NOT RUN)

Root-workspace `fmt`/`clippy`/tests, OpenAPI/contract and dependency-direction
checks: **NOT RUN**. Core/wire/API DTO separation and actor provenance, Guard
app wiring (`source_epoch`/`observation_id`, opposing addresses, `expected_uid`,
collector-address recursion), frontend mapping, and the team1 matrix (mirror
off/on, TCP/UDP binary and empty datagrams, slow/full/unavailable collector,
disable-while-active, SIGKILL/restart retention, dedupe/recursion, two-process
smoke): **NOT RUN**. No root Cargo/codegen, runtime, socket, network, BPF, SSH,
subagent, commit or push action was taken.

### 10.7 Final verdict

**APPROVE_COMPONENT** for the frozen component source at the hashes in §10.1.
B4-R2 is fixed at the object level (73/77 structural, 83/87 actual, 200→200
recovery, conservative ceil with no undercount or overflow, valid 83–92-byte
frames accepted), prior B4-R1 recovery and all earlier fixes are preserved, and
the only remaining finding is a pre-existing ~5–6% test flake that does not
affect component behavior. This approval covers component source only; it is
**not** runtime, integration or system approval, and all live/team1 gates remain
**NOT RUN**.
