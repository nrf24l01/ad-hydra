# Guard mirroring — implementation notes and handoff

Status: **implemented in source, repaired after independent review (B1–B4, I1–I3, UTF-8),
pure tests green in an isolated harness; root-workspace build, workspace lint/format, live capture,
collectors and team1 network tests are NOT RUN.**

Owner: Mirror worker. Exclusive files:

- `crates/hydra-domain/src/mirroring.rs`
- `apps/hydra-guard/src/capture/mirroring/**`
- this document

No root `Cargo.toml`/`Cargo.lock`, protobuf, Core, frontend, migration, harness or legacy artifact
was edited. No commit was made. Peer-owned files (`hydra-domain/src/lib.rs`, Guard `Cargo.toml`,
`capture/mod.rs`, Core mirror API, frontend) are listed under [Integration checklist](#integration-checklist).

## 1. What is implemented

A real, bounded, pure-model + engine implementation of the diagnostic mirroring subsystem:

- Plain shared policy/destination model in `hydra-domain` (serde only, no Tokio/DB/network/tonic).
- Core-side validation with stable typed error codes, budget aggregation, allowlist and
  anti-recursion checks.
- Guard-side nonblocking `try_enqueue`, revisioned `apply`, bounded `status` and bounded `shutdown`.
- Independent queue/worker budgets; no backpressure into the capture caller; drops only mirror
  records and increments explicit counters.
- Per-policy duplicate suppression with TTL/FIFO bounds; different directions are distinct.
- Self-capture exclusion for TCP collector endpoints plus a mirrored-origin flag for the Guard
  peer's own collector traffic.
- A real managed archive sink: UUID-only path, private directories/files, no symlink follow,
  rotation and byte/record/file/age retention.
- A real approved collector sink: same-machine Unix socket ownership/mode authentication, and
  explicit lab-only loopback no-auth mode. One-way framed diagnostic stream; responses are never
  read.
- A stable versioned binary record format shared by archive and collector, binary-safe and
  zero-length-datagram-safe.
- Injected `SecretResolver` boundary; HMAC/remote authenticated transport is **modelled but
  rejected as unsupported** rather than invented or silently downgraded.

Mirroring remains diagnostics only. It is not forwarding, not flag substitution, not a response
selector and not a filtering mode. No service/filter state exists in this module, so enabling,
disabling or failing mirroring cannot mutate the original service path.

## 2. Domain API (Core + Guard shared)

Source: `crates/hydra-domain/src/mirroring.rs`. Exported by the integration owner as
`hydra_domain::mirroring` (already present in `hydra-domain/src/lib.rs` when this was written).

### 2.1 Policy resource

```rust
pub struct MirrorPolicy {
    pub id: String,
    pub spec: MirrorPolicySpec,
    pub desired_revision: u64,
    pub applied_revision: Option<u64>,
    pub raw_content_approved: bool, // Core-owned audited opt-in
    pub created_by: MirrorActor,
    pub updated_by: MirrorActor,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub struct MirrorPolicySpec {
    pub name: String,
    pub enabled: bool, // default false
    pub selection: MirrorSelection,
    pub capture_level: MirrorCaptureLevel,
    pub redaction: MirrorRedaction,
    pub destination_id: String,
    pub limits: MirrorPolicyLimits,
}
```

`MirrorPolicySpec` deliberately has **no** id, actor, revision or raw-approval field, so a
create/update DTO cannot smuggle one in. Core must build `MirrorPolicy` from a verified actor and
its own audit record. `MirrorPolicy` derives `Deserialize` for Core persistence; it must **not** be
used directly as an untrusted HTTP request body.

```rust
pub struct MirrorSelection {
    pub service_ids: Vec<String>,        // explicit, 1..=64, no wildcard
    pub directions: Vec<CaptureDirection>, // 1..=2, distinct
    pub transport: Option<Transport>,
    pub local_ports: Vec<u16>,           // literal predicates, 0..=32
    pub remote_ports: Vec<u16>,
}
```

Only literal predicates exist in this release. Unknown predicate fields are rejected by
`#[serde(deny_unknown_fields)]`; they are never widened to "match everything".

```rust
pub enum MirrorCaptureLevel { MetadataOnly, Preview, FullFrame }
pub enum MirrorRedaction {
    MetadataOnly,                          // default; clears all payload bytes
    CapturedPrefix { max_bytes: u32 },     // bounded exposure, not sanitisation
    RawCaptured,                           // requires raw_content_approved + FullFrame
}
```

`CaptureLevel` bounds: `MetadataOnly = 0`, `Preview = 128` (eBPF ABI preview),
`FullFrame = 64 KiB`. `MetadataOnly` capture cannot emit bytes.

**Audited raw-content gate (review B1).** Any redaction that emits **more than
`PREVIEW_CAPTURE_BYTES` (128)** requires the audited `raw_content_approved` flag — not only the
`RawCaptured` variant. `FullFrame + CapturedPrefix(65536)` is therefore rejected with
`raw_content_not_approved` unless Core recorded approval, exactly like `RawCaptured`. A
`Preview + CapturedPrefix(<=128)` remains approval-free, and a `FullFrame + CapturedPrefix(<=128)`
is also approval-free because it cannot emit beyond the preview bound. `emitted_payload_len`
still never claims more than the bytes actually captured (a `FullFrame` policy over a 200-byte
capture emits at most 200), so the client frame stays a bounded capture and never fabricates a
64 KiB frame.

`MirrorPolicy::revise` clears `raw_content_approved` when redaction, capture level, selection or
the destination changes, so a widened exposure or a changed recipient is re-audited; a name-only
edit keeps the approval. A destination change is cleared conservatively because it may move bytes
from a private archive to an approved collector.

```rust
pub struct MirrorPolicyLimits {
    pub queue_bytes: u64,       // 64 KiB..=8 MiB
    pub queue_records: u32,     // 16..=65536
    pub retention_bytes: u64,   // 1 MiB..=4 GiB
    pub retention_records: u32, // 1..=1_000_000
    pub retention_ms: u64,      // 1 s..=7 days
    pub connect_timeout_ms: u32, // 50..=60000
    pub write_timeout_ms: u32,
    pub drain_timeout_ms: u32,
}
```

### 2.2 Destinations and approved collectors

```rust
pub enum MirrorDestinationKind {
    ManagedArchive { archive_id: String },       // canonical lowercase UUID
    ApprovedCollector { collector_id: String },  // allowlist identity
}

pub struct MirrorDestination {
    pub id: String,
    pub name: String,
    pub kind: MirrorDestinationKind,
    pub enabled: bool,
    pub credential_ref: Option<MirrorCredentialRef>,
    pub owner: MirrorActor,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}
```

A destination never contains an endpoint, filesystem path, key or token. `archive_id` is validated
as a canonical UUID; `../../etc` and uppercase/non-UUID forms are rejected. A credential reference is
an opaque lookup key (for example `env:HYDRA_MIRROR_KEY`), serialized for Core storage but redacted
in `Debug`/`Display`, and rejected if it looks like key material (`PRIVATE`, `BEGIN`, `=`, spaces,
slashes).

**One active owner per managed archive UUID (review B4).** Two *enabled* policies may not target the
same managed archive `archive_id`, even through different destination ids or different selections:
`validate_against` rejects it with `duplicate_scope`. Disabled policies and unused destination
catalog entries may still share the UUID (they open no writer). To mirror several services into one
archive, put them in one policy's `service_ids` or use distinct archive UUIDs; the first release
makes the single-owner cap explicit rather than silently deleting another policy's records.

```rust
pub enum CollectorEndpoint {
    Unix { path: String },       // absolute, <=100 bytes, no '..'
    Tcp { address: SocketAddr }, // concrete unicast only
}

pub enum CollectorAuth {
    UnixLocalSocket { expected_uid: Option<u32> },
    HmacSharedSecret { credential_ref: MirrorCredentialRef }, // modelled, rejected
    LabNoAuth,                                                // explicit lab only
}

pub struct ApprovedCollector {
    pub collector_id: String,
    pub endpoint: CollectorEndpoint,
    pub auth: CollectorAuth,
    pub enabled: bool,
}

pub struct ApprovedCollectorAllowlist {
    pub lab_mode: bool,
    pub collectors: Vec<ApprovedCollector>,
}
```

The allowlist is operator/Core configuration, not policy input. Validation rejects unspecified,
multicast, broadcast and `..` endpoints; `LabNoAuth` requires `lab_mode` and a loopback/Unix
endpoint; `HmacSharedSecret` is rejected with `collector_auth_unsupported`; a collector endpoint
that is also a source service endpoint is rejected as `opposing_destination`.

**Unix collector peer authentication (review I1).** `UnixLocalSocket { expected_uid }` requires
`expected_uid = Some(uid)`; a `None` is rejected at allowlist validation with
`collector_auth_required` rather than silently trusting any peer. After connecting, the data plane
reads `SO_PEERCRED` (`nix::sys::socket::sockopt::PeerCredentials`, safe wrapper, no `unsafe`) and
rejects a different uid. The socket path/mode check before connect stays as defence in depth. The
explicit unauthenticated path remains `LabNoAuth` (lab mode + loopback + metadata-only).

`MirrorSnapshot`:

```rust
pub struct MirrorSnapshot {
    pub revision: u64,
    pub policies: Vec<MirrorPolicy>,
    pub destinations: Vec<MirrorDestination>,
    pub allowlist: ApprovedCollectorAllowlist,
}
```

Validation methods:

```rust
impl MirrorSnapshot {
    pub fn validate(&self) -> Result<(), MirrorValidationError>;
    pub fn validate_against(
        &self,
        local: &ApprovedCollectorAllowlist,
        opposing: &[SocketAddr],
    ) -> Result<(), MirrorValidationError>;
    pub fn enabled_policies(&self) -> impl Iterator<Item = &MirrorPolicy>;
}
```

Guard revalidates the snapshot against its **local** allowlist: every collector binding must match
the local id/endpoint/auth exactly. A snapshot can narrow but never widen approval, and cannot
turn on lab mode the local configuration does not allow.

Aggregate guards (at most 32 policies/destinations):

- enabled policy queue bytes <= 8 MiB (per Guard process),
- enabled policy queue records <= 65,536,
- enabled policy retention bytes <= 4 GiB,
- enabled policy retention records <= 1,000,000,
- no two enabled policies with identical selection + destination id,
- unauthenticated lab collector => metadata-only policy.

Error codes are stable strings (`MirrorErrorCode::as_str()`), including `invalid_id`,
`duplicate_id`, `invalid_revision`, `empty_selection`, `invalid_redaction`,
`raw_content_not_approved`, `budget_exceeded`, `unknown_destination`,
`invalid_archive_id`, `invalid_credential_reference`, `collector_not_approved`,
`collector_auth_required`, `collector_auth_unsupported`, `sink_unavailable`,
`lab_mode_required`, `opposing_destination`, `duplicate_scope`.

### 2.3 Actor and completeness

```rust
pub enum MirrorActorKind { User, LocalCli, System }
pub struct MirrorActor { pub kind: MirrorActorKind, pub id: String }

pub fn user(id) -> MirrorActor;
pub fn local_cli(id) -> MirrorActor;
pub fn system(id) -> MirrorActor;

pub enum MirrorCompleteness { Complete, Partial, Gap, Opaque, Unknown }
// as_str(), code() 1..=5, from_code()
```

Actors are attribution, not credentials. Core supplies them from the authenticated session; they
are never read from the request body.

## 3. Guard engine API

Source: `apps/hydra-guard/src/capture/mirroring/`.

```rust
pub struct MirrorEngineConfig {
    pub max_workers: usize,              // 1..=8, default 2
    pub max_policies: usize,             // 1..=32
    pub max_record_bytes: u32,           // 1..=64 KiB
    pub global_queue_bytes: u64,         // 64 KiB..=8 MiB
    pub global_queue_records: u32,       // 16..=65536
    pub archive_root: PathBuf,           // absolute managed root
    pub local_allowlist: ApprovedCollectorAllowlist,
    pub opposing_addresses: Vec<SocketAddr>,
    pub archive: ArchiveLimits,          // max_file_bytes 1 MiB..=1 GiB, max_files 1..=64
    pub dedupe_capacity: usize,          // 16..=65536
    pub dedupe_ttl_ms: u64,              // 1 s..=10 min
}

impl MirrorEngine {
    pub fn new(
        config: MirrorEngineConfig,
        factory: Arc<dyn MirrorSinkFactory>,
        clock: Arc<dyn MirrorClock>,
    ) -> Result<Self, MirrorEngineError>;

    pub fn try_enqueue(&self, observation: MirrorObservation) -> EnqueueOutcome;

    pub fn apply(&self, snapshot: Arc<MirrorSnapshot>) -> ApplyOutcome;

    pub fn status(&self) -> MirrorStatus;

    pub fn shutdown(&self, timeout: Duration) -> ShutdownReport;
}
```

`MirrorEngine::new` does **not** create the archive root and does not require archive writability
when mirroring is off. Archive validation/creation happens during `apply` for a policy that uses an
archive; failure rejects the snapshot with `sink_unavailable` and leaves the previous applied state
intact.

### 3.1 Observation input (Guard peer normalization contract)

```rust
pub struct MirrorObservation {
    pub service_id: String,
    pub instance_id: String,   // backend instance identity
    pub source_epoch: u64,
    pub observation_id: u64,   // unique within source epoch
    pub direction: CaptureDirection,
    pub transport: Transport,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub completeness: MirrorCompleteness,
    pub original_len: u64,     // observed bytes before mirror-side truncation
    pub payload: Arc<[u8]>,    // bounded captured bytes, not the original packet
    pub origin: MirrorOrigin,  // Captured | Mirrored
}
```

The Guard peer normalizes once after the kernel/userspace ABI decode. `payload` must be the bounded
capture prefix (the 128-byte ABI preview for larger frames), `original_len` the full observed
length, and `completeness` the capture coverage. The engine never parses application data and never
guesses missing bytes. If `payload.len() < original_len` while `completeness == Complete`, the
engine defensively downgrades the record to `Partial`.

**Recursion:** the Guard peer must set `origin: MirrorOrigin::Mirrored` for observations of its own
collector connection. The engine additionally drops observations whose local/remote address equals
a configured TCP collector endpoint. Unix collector self-capture relies on the `Mirrored` origin
flag because a Unix socket has no IP tuple.

`ObservationKey = (source_epoch, observation_id, direction)`. Direction is part of identity; the
two directions of a flow are not duplicates.

### 3.2 Enqueue outcome

```rust
pub enum EnqueueOutcome {
    Queued { policies: u32, record_bytes: u64 },
    Disabled,
    Filtered(FilterReason),
    Dropped(DropReason),
}

pub enum FilterReason {
    NotSelected,
    DuplicateObservation,
    SelfCapture,
    OriginMirrored,
    PolicyDisabled,
}

pub enum DropReason {
    QueueFull,
    ByteBudget,
    InvalidObservation,
    ShuttingDown,
}
```

`try_enqueue` holds short `std::sync::Mutex` critical sections and never awaits I/O, a worker or a
network/filesystem operation. A slow/full/unavailable sink can only fill the mirror queue and cause
`Dropped(QueueFull|ByteBudget)`; the caller returns immediately.

One observation may match several policies. The outcome is `Queued` if at least one policy queued a
copy; individual per-policy drops/filters are counted in status. If no policy is enabled, the
outcome is `Disabled`.

### 3.3 Apply outcome

```rust
pub enum ApplyOutcome {
    Applied { revision: u64, active_policies: usize, dropped_records: u64 },
    Unchanged { revision: u64 },
    Stale { revision: u64, applied_revision: u64 },
    Rejected { revision: u64, error: MirrorValidationError },
    ShuttingDown,
}
```

Semantics:

- `revision == 0`: `Rejected` with `invalid_revision`. The applied/desired revisions are not
  changed, but health is set to `degraded` with a detail so `status()` cannot report `healthy`
  alongside a `last_error`. A zero revision is never treated as `Unchanged` (which the RPC layer
  would report as applied).
- `revision <= applied_revision` (non-zero): `Unchanged` for equality, `Stale` for older; no state
  change.
- Validation failure: `Rejected`; previous applied policies remain active; `desired_revision` is
  updated to the rejected revision, `applied_revision` is unchanged, health is `degraded` and the
  typed error is reported.
- Sink creation failure: whole snapshot rejected; previous state retained.
- Success: all enabled policies get a queue and a sink; disabled policies are retained in status but
  never receive copies. Removed/disabled previous policies are stopped, their queue is cleared and
  the loss is counted as dropped records/bytes.
- Disabling takes effect without a Guard restart. A record already dequeued by a worker may finish
  its bounded write; queue clearing drops everything not yet dequeued. The write is bounded by the
  sink's configured timeout.

`apply` is a control-plane call; do not call it from the capture hot path. Validation and sink
construction happen **outside** the engine state lock, then the revision is rechecked before the
swap, so a concurrent `try_enqueue` never blocks on archive filesystem work.

### 3.4 Status

```rust
pub struct MirrorStatus {
    pub desired_revision: u64,
    pub applied_revision: u64,
    pub health: MirrorHealth, // disabled | healthy | degraded | failing | shut_down
    pub health_detail: Option<String>,
    pub queued_records: u64,
    pub queued_bytes: u64,
    pub forwarded_records: u64,
    pub forwarded_bytes: u64,
    pub filtered_records: u64,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
    pub errors: u64,
    pub last_error: Option<String>,
    pub workers_running: usize,
    pub workers_total: usize,
    pub policies: Vec<PolicyStatus>,
}

pub struct PolicyStatus {
    pub policy_id: String,
    pub enabled: bool,
    pub desired_revision: u64,
    pub applied_revision: Option<u64>,
    pub queued_records: u64,
    pub queued_bytes: u64,
    pub forwarded_records: u64,
    pub forwarded_bytes: u64,
    pub filtered_records: u64,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
    pub errors: u64,
    pub last_error: Option<String>,
    pub sink: SinkHealth,
}
```

Counter semantics:

- `queued_records/bytes`: current queue gauge, excludes records currently in a worker's write.
  Bytes are **retained** mirror-record bytes (encoded record plus a fixed 512-byte per-record
  overhead), i.e. the queue memory gauge. They are not wire bytes.
- `forwarded_records/bytes`: sink writes that returned `Ok`; bytes are **encoded record bytes**
  (actual serialized size), matching the record contract and `SinkHealth.bytes`. The retained
  overhead is never added here.
- `filtered_records`: observations not mirrored because of selection, duplicate suppression,
  self-capture, mirrored origin or a disabled policy. If an observation is queued to another policy
  but filtered for one, the global filtered count is not incremented (per-policy counters are).
- `dropped_records/bytes`: queue full, byte budget, invalid observation, shutdown/disable clear, or
  a sink write error. Bytes are encoded/wire bytes (the payload bytes for an admission drop where no
  record was serialized). This is mirror loss only.
- `errors`: validation failure, record build failure, sink creation/write failure. `last_error` is
  control-character-stripped and truncated to 256 bytes; sinks never put credentials in it.
- `desired_revision`/`applied_revision`: snapshot revisions. Per-policy `applied_revision` is set to
  the snapshot revision that activated it.
- `health` is `healthy` only when `desired_revision == applied_revision`, every enabled policy has a
  sink, all sinks are `ready`, and no worker has exited unexpectedly. A collector starts
  `degraded` until its first successful write; it is never reported healthy merely because the
  configuration validated. `degraded`/`failing`/`shut_down` are never collapsed to healthy.

### 3.5 Shutdown

```rust
pub struct ShutdownReport {
    pub already_shut_down: bool,
    pub forwarded_records: u64,
    pub dropped_records: u64,
    pub remaining_records: u64, // in-flight writes
    pub remaining_bytes: u64,
    pub drained: bool,
    pub timed_out: bool,
    pub workers_stopped: usize,
    pub workers_total: usize,
}
```

`shutdown` is idempotent, stops accepting immediately, clears all queues with explicit drop counts,
and waits up to `timeout` for workers. `drained == !timed_out`; if timed out, remaining in-flight
work is reported, not hidden. `Drop` calls `shutdown(200 ms)` as a safety net.

## 4. Mirror record format (stable)

Source: `record.rs`. Version `1`, magic `HYMR`, 68-byte header, all integers big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `HYMR` |
| 4 | 1 | format version `1` |
| 5 | 1 | flags: bit0 `payload_included`, bit1 `truncated_by_mirror` |
| 6 | 2 | reserved `0` |
| 8 | 8 | mirror timestamp (Unix ms) |
| 16 | 8 | source epoch |
| 24 | 8 | observation id |
| 32 | 8 | original observed length |
| 40 | 4 | captured payload length |
| 44 | 1 | direction (`1` c2s, `2` s2c) |
| 45 | 1 | transport (`1` tcp, `2` udp) |
| 46 | 1 | completeness (`1` complete, `2` partial, `3` gap, `4` opaque, `5` unknown) |
| 47 | 1 | redaction kind (`1` metadata_only, `2` captured_prefix, `3` raw_captured) |
| 48 | 4 | policy id length |
| 52 | 4 | service id length |
| 56 | 4 | instance id length |
| 60 | 4 | local address length |
| 64 | 4 | remote address length |
| 68 | ... | policy id, service id, instance id, local, remote, payload |

- Archive files and collector streams frame each record as `u32` length + record.
- `payload_included == false` means metadata-only and `captured_len == 0`. The payload field is
  **omitted**, not empty: this bit distinguishes an intentional omission from a captured gap.
- **MetadataOnly preserves the source completeness (review B3).** A `MetadataOnly` record keeps
  `observation.completeness` unchanged and sets `truncated = false` (unless the capture source
  itself was already truncated), so a complete 5-byte capture is not relabelled `partial`. A record
  that *includes* a payload shorter than the captured bytes (prefix cap or mirror-side truncation)
  is marked `truncated = true` and downgrades `complete` to `partial` — that is mirror-copy
  truncation, distinct from a source gap.
- A valid zero-length UDP datagram with `payload_included == true` (a non-metadata redaction) has
  `captured_len == 0`, `original_len == 0`, completeness `complete`. Under the default
  `MetadataOnly` the same datagram is `payload_included == false` with the source completeness
  preserved. It is not "unavailable".
- Binary payloads are byte-preserved; no UTF-8 conversion.
- `original_len` and completeness are never inferred from the stored prefix.
- **The record retains only the emitted bytes (review B2).** `record.payload.len() == captured_len`
  exactly; `MetadataOnly` holds a shared empty allocation (no payload bytes, no reference to the
  observation buffer). The record never holds a slice of the whole 64 KiB observation allocation.
  `retained_len()` = `encoded_len() + RECORD_RETAINED_OVERHEAD` (512 B) is the queue-budget weight,
  so a metadata-only record cannot understate its queue memory. `Debug` is redacted and never
  prints payload bytes.
- Decoder exists for tests/readers; the Guard write path never reads an archive back.

## 5. Archive sink

Source: `sink/archive.rs`. The deployed root constant is
`DEFAULT_ARCHIVE_ROOT = "/var/lib/hydra/guard/mirror"`; the Guard peer passes it to
`MirrorEngineConfig::new`.

- Root: `MirrorEngineConfig.archive_root` (for example `/var/lib/hydra/guard/mirror`).
- Archive directory: `<root>/<archive_id>` where `archive_id` is a canonical lowercase UUID. No
  user path or traversal is accepted. Root/archive dirs are `0700`; files are `0600`.
- A symlinked root or archive directory is rejected; a symlink anywhere in the archive directory
  causes the sink to refuse rather than follow it. New files use `create_new`, so a pre-created
  symlink cannot be followed.
- File header: magic `HYMARCH1`, version `1`, reserved, archive id, created ms. Then framed records.
- Rotation: per-file byte cap (`min(archive.max_file_bytes, policy.retention_bytes)`, at least 4
  KiB), per-file record cap (`min(retention_records, 65,536)`), and max age. Files are renamed on
  rotation to include their record count.
- Retention: oldest files are deleted until total bytes, total records, file count and age fit the
  policy. Deletion failure marks the sink degraded/failing and returns a bounded error; it never
  blocks the producer.
- Full/slow/permission errors are sink errors; the engine records them, drops only the mirror
  record and keeps the service path untouched.
- Record-count retention across a clean restart uses counts in file names. A file whose name has
  no count (an active file left by an unclean kill) is counted by a **bounded, non-failing frame
  scan** (review B4-R1): it stops at the last complete frame and charges the remaining bytes
  conservatively, so a truncated/empty tail cannot disable mirroring after restart.
  - The conservative charge is `ceil(remaining / MIN_FRAME_BYTES)` with saturating arithmetic, where
    `MIN_FRAME_BYTES = 4 + MIN_VALID_RECORD_BYTES` and `MIN_VALID_RECORD_BYTES` is the **structural**
    lower bound `RECORD_HEADER_BYTES + 5 = 73`: the 68-byte header already contains the five `u32`
    length fields (offsets 48..68), so only the five 1-byte strings are added. The actual smallest
    valid record is larger (83 bytes with 1-byte ids and `[::]:0` endpoints), so 73 is a safe lower
    bound, not a guess. It rounds up, so it never under-counts the record cap.
  - A complete frame must be within `[MIN_VALID_RECORD_BYTES, MAX_ENCODED_RECORD_BYTES]` and fully
    present; a zero, too-small, too-large or truncated length is a malformed/partial tail, not a
    complete record. Because the lower bound is the structural 73 (not the actual 83), a valid
    83..92-byte record is correctly accepted rather than rejected as malformed.
  - A 0-byte file charges 0 records (no data). A partial header, bad magic/version, header-only
    file or any unreadable region is charged conservatively (a valid header with no frames charges
    0). Recovery is **budget accounting only**: it never replays or repairs records, and it never
    modifies the file.
  - `MAX_SCAN_BYTES = 64 MiB` bounds the scan per archive sink. With the 32-policy cap this is
    bounded (up to 2 GiB of control-plane reads during `apply`) but **not constant-time**; it never
    runs on the capture path.
- **Construction is non-destructive (review B4).** The constructor scans and accounts existing
  files but never rotates, truncates or deletes. Retention runs only on the worker write path after
  the revision is accepted, and only for the policy that owns this archive directory, so a rejected
  or stale `apply` cannot delete previous archive data. A recovered writer always opens a fresh
  file, so it never appends behind a corrupt tail.
- A partial frame write is truncated back to the last good offset so the file stays a valid frame
  stream; discarded bytes are not counted. A header failure no longer leaves an empty file (the
  header is built before the file is created). A persistent retention/rotation failure **poisons**
  the sink: it stops accepting new records instead of growing the directory without bound.
- `file_count()` includes the active file, so the directory cannot exceed `max_files`.
- `accounted_records()` returns the retained-record accounting (exact for clean files,
  conservatively over-counted for unknown regions) for tests/status.
- `read_archive_file(path)` is provided for tests/readers; the write path never reads. The reader
  decodes strictly and does not repair a corrupt file.

## 6. Collector sink and protocol

Source: `sink/collector.rs`.

- Supported first-release transports:
  - same-machine **Unix socket** under an operator-approved path, authenticated by the **peer uid**
    (`SO_PEERCRED` via `nix::sys::socket::sockopt::PeerCredentials`, safe wrapper) after connect;
    the socket file must also be owned by `expected_uid` and not group/world accessible, checked
    before connect as defence in depth. `expected_uid` is required.
  - explicit **lab loopback TCP** with `lab_mode` and `LabNoAuth`, metadata-only policy only.
- Remote authenticated transport (`HmacSharedSecret`) is modelled but rejected as
  `collector_auth_unsupported` because no reviewed crypto dependency exists in the Guard crate. It
  is never downgraded to plaintext, and the credential reference is not resolved during `apply`.
- **Connect and write use absolute monotonic deadlines (review I2).** A Unix connect is nonblocking
  (`SOCK_NONBLOCK`) plus `poll` against one deadline — there are no helper threads, so a stuck
  connect cannot leak threads. A write installs the remaining budget as the socket send timeout
  before each partial write and re-checks the monotonic clock, so a slow reader cannot extend one
  frame beyond `write_timeout_ms`. Expiry maps to a static `Timeout` error that never echoes a path
  or raw OS string. Failed connects enter a bounded exponential backoff (1 s to 30 s) and never
  block the producer.
- Stream: handshake `HYMCOL1\0` + version `1` + reserved `0` + collector id length/id, then
  `u32`-length-framed mirror records. One-way: Guard never reads a collector response, so a
  collector can never become the original service answer.
- No subprocess/collector child is started. The sink runs in-process on Guard worker threads and
  has no BPF/auth/Core DB access.

## 7. Secrets

Source: `sink/secret.rs`.

```rust
pub trait SecretResolver: Send + Sync {
    fn resolve(&self, reference: &MirrorCredentialRef) -> Result<SecretBytes, SecretError>;
}

pub struct SecretBytes(/* private */);
impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R;
}
// Debug: SecretBytes(<redacted>); Drop zero-fills.
```

The production resolver is supplied by the Guard peer. `UnavailableSecrets` fails closed and is the
default when no backend is configured. Raw key bytes are never serialized, logged or exposed via a
public getter. The HMAC path resolves a reference and then rejects the sink as unsupported in this
release.

## 8. Tests executed

The root workspace was **not** built because the integration owner is changing `hydra-wire`,
root Cargo and generated contracts. An isolated harness was used instead:

- `~/.guard-build/mirror/domain` — copy of `crates/hydra-domain` with `pub mod mirroring;`
- `~/.guard-build/mirror/guard` — `capture/mirroring/**` with a minimal `hydra-domain` path dep

Commands and results (current; delta history in
[`guard-mirroring-review-response.md`](guard-mirroring-review-response.md) §14–§16):

```text
cd ~/.guard-build/mirror/domain && cargo test --offline --lib
  test result: ok. 52 passed; 0 failed   (34 are mirroring tests)
cd ~/.guard-build/mirror/domain && cargo clippy --offline --all-targets -- -D warnings
  Finished (no warnings)
cd ~/.guard-build/mirror/domain && rustfmt --check src/mirroring.rs
  clean
cd ~/.guard-build/mirror/guard && cargo test --offline --lib
  test result: ok. 92 passed; 0 failed
cd ~/.guard-build/mirror/guard && cargo clippy --offline --all-targets -- -D warnings
  Finished (no warnings)
cd ~/.guard-build/mirror/guard && cargo fmt -- --check
  clean
# GREEN regression probes (each failed RED on the frozen source):
cd ~/.guard-build/mirror/domain && cargo test --offline --test probes   -> 4 passed
cd ~/.guard-build/mirror/guard  && cargo test --offline --test probes   -> 4 passed
```

Baseline before the repair was 36 domain (20 mirroring) / 54 guard; the frozen review hashes were
reproduced. The repair adds focused regressions for every blocker (B1–B4), the follow-ups (I1–I3)
and the UTF-8 panic; no existing test was removed or weakened.

Pure unit coverage includes: disabled zero-enqueue; on/off/stale/zero revision; binary and
zero-length record serialization; metadata-only completeness preservation (all five source states);
retained-bytes and budget weight; queue record/byte limits; worker forwarding; archive retention,
rotation, non-destructive construction and unclean-kill count recovery; archive symlink/traversal/
non-directory rejection; private file/dir modes; approved identity/endpoint mismatch; required Unix
peer uid; credential reference redaction and key-shaped rejection; raw approval gating for
`CapturedPrefix` above 128; duplicate archive owner rejection; recursion/dedupe and direction
distinction; slow/full sink never blocking the producer; absolute write deadline with a deterministic
fake clock; disable-while-active queue loss; shutdown loss/idempotency; bounded sanitized
`last_error`; sink creation failure rejection; archive and collector wire round-trips through fake
in-memory transport; UTF-8 safe error truncation.

No sockets/listeners, live capture, Guard server, network collector or e2e fixture were created. The
only IPC in tests is a local `socketpair` (non-network) used to exercise the real `SO_PEERCRED`
lookup.

## 9. NOT RUN / limitations

- **Root workspace build, fmt, clippy, tests: NOT RUN.** Integration owner owns root Cargo/lock and
  wire codegen; peer files are changing concurrently.
- **Live Guard/Core startup, eBPF attachment, real TCP/UDP byte-integrity test: NOT RUN.**
- **Real collector on a socket, team1 mirror on/off test, slow/unavailable/full collector across a
  real network: NOT RUN.** Must be performed on team1 after review.
- **HMAC/TLS remote collector authentication: not implemented.** Modelled and rejected with a
  stable code. A reviewed crypto dependency and protocol must be added before advertising it.
- **Unix peer authentication** uses `SO_PEERCRED` via the safe `nix` wrapper and requires
  `expected_uid`; it needs the Guard crate to enable the `nix` `socket` and `poll` features (a
  peer-owned Cargo change). The socket path/mode check is defence in depth, not the authentication.
- **PCAPng archive: not implemented.** The documented length-framed `.hym` format is the archive
  format; SPEC permits either a PCAPng or a documented length-framed format.
- **Archive record-count retention across an unclean kill** uses a bounded, non-failing startup
  frame scan that charges unknown tails conservatively (ceil, saturating); the scan budget is
  64 MiB per sink and is bounded but not constant-time (control-plane only). See §5.
- **LabNoAuth over a Unix endpoint is rejected at validation** (`collector_auth_unsupported`); a
  Unix collector must use `UnixLocalSocket` with a required peer uid. `LabNoAuth` remains the
  explicit unauthenticated **loopback TCP** path.
- **One in-flight write per worker** may complete after a policy is disabled; it was already
  dequeued and is bounded by the absolute write deadline. New enqueues stop immediately.
- **Shared worker pool**: up to `max_workers` (default 2, max 8) threads scan up to 32 policy
  queues. This bounds threads; it is not a throughput claim.
- **No application protocol parsing** in the engine. Guard normalization must supply bounded bytes,
  completeness and origin.
- **Core HTTP/OpenAPI/UI, migrations, protobuf and Core audit are not in this change.** The
  integration/Core/Interface owners implement them against the model in §2 and the engine API in
  §3.
- **Frontend draft contract differs from this model** (see §11); Core/Interface must reconcile it
  when generating the real OpenAPI client. This worker did not edit the frontend.

## 10. Dependencies

- `hydra-domain`: `serde` only (`serde_json` dev-dependency already exists for tests).
- Guard mirroring module: `std` + `hydra-domain` + `nix` (safe `socket` and `poll` features only,
  for `SO_PEERCRED` and nonblocking connect). No Tokio, uuid, tracing, database or extra network
  crate.
- **Peer Cargo change required (integration owner):** add the `nix` features `socket` and `poll` to
  `apps/hydra-guard/Cargo.toml`. The root workspace already depends on `nix = "0.30"` and the Guard
  crate already lists `nix` with `user`/`time`; only the two features are missing. This module does
  not edit that peer-owned file. (The root integration owner has reported adding them.)
- Tests use `std::env::temp_dir` private directories, in-memory fakes and one local `socketpair`
  (non-network IPC) for the real peer-credential call; no `tempfile` crate is required.
- Guard peer must add `hydra-domain` to `apps/hydra-guard/Cargo.toml` and `pub mod mirroring;` to
  `apps/hydra-guard/src/capture/mod.rs`.
- The workspace `unsafe_code = "forbid"` is not weakened; this module contains no `unsafe`.

## 11. Integration checklist

### Integration owner (Domain/wire/Cargo/Core API)

- `hydra-domain/src/lib.rs` already exports `pub mod mirroring;`; keep it.
- Map the guard/proxy protobuf snapshot to `MirrorSnapshot`/`MirrorPolicy`/`MirrorDestination`
  using the real domain types; do not clone the protobuf layout into domain or vice versa. Suggested
  wire names follow the Rust field names in §2 (`revision`, `policies`, `destinations`, `allowlist`,
  `id`, `spec`, `desired_revision`, `applied_revision`, `raw_content_approved`, actor kind/id,
  timestamps).
- Core HTTP DTOs must be separate from `MirrorPolicy`: accept only `MirrorPolicySpec`-shaped input
  plus `expected_revision`; fill `id`, `created_by`, `updated_by`, timestamps and
  `raw_content_approved` server-side. Never accept actor/approval/revision from the body.
- A `UnixLocalSocket` collector's `expected_uid` is now **required**; the Core DTO must require it
  (no `null`/absent uid) and surface `collector_auth_required` when missing. This is a breaking
  tightening of the wire/DTO shape: the field stays `Option<u32>` for wire compatibility but
  `None` is rejected at validation.
- Raw approval above the 128-byte preview bound is a Core-owned input: the UI must collect an
  explicit acknowledgement before setting `raw_content_approved` for `FullFrame + CapturedPrefix`
  (>128) as well as `RawCaptured`. Field names are unchanged.
- Map `MirrorErrorCode::as_str()` to the existing API error model; `sink_unavailable` is the
  apply-time sink creation/validation failure code.
- Decide and record in `DECISIONS.md` (single writer) the policy snapshot/revision ownership and
  the error-code mapping. Candidate entries are in §12.
- Add the mirror control RPC/status fields to the real contract; do not stream packet-rate data
  through Core.

### Guard peer

- Add `pub mod mirroring;` under `src/capture/`.
- Construct `MirrorEngineConfig` from trusted Guard config:
  `archive_root` (default `/var/lib/hydra/guard/mirror`), local allowlist, source service
  endpoints as `opposing_addresses`, `ArchiveLimits`, worker/dedupe limits.
- Build `GuardSinkFactory::new(clock, StdCollectorTransport, secret_resolver)` and create the
  engine in `app.rs`/lifecycle; call `apply` from the control plane, `try_enqueue` from the
  normalized capture path, `status` for gRPC, `shutdown` on lifecycle stop.
- Set `MirrorOrigin::Mirrored` for observations of Guard's own collector connection. Provide a
  real `SecretResolver` only if/when HMAC auth is implemented; the default `UnavailableSecrets`
  fails closed.
- Do not call `apply` or `shutdown` from the capture hot path.

### Core mirror API / Interface

- Implement `MirrorPolicy`/`MirrorDestination` CRUD, ON/OFF, desired/applied revision, actor
  attribution and audit. Core owns durable policy state; Guard owns queues/archive bytes only.
- Expose status/counters from the data plane; never relay the mirror stream at packet rate.
- The frontend draft currently uses `capture_level: metadata_only|redacted|raw`, a
  `redaction: {mask_flags, mask_credentials}` object and `selection: {protocols, ports}`. The
  domain model uses literal selection (`service_ids`, `directions`, `transport`, `local_ports`,
  `remote_ports`) and capture/redaction enums. Reconcile the generated API with §2; do not
  silently reinterpret `raw` without the audited `raw_content_approved` flag.

## 12. Candidate DECISIONS.md entries (integration owner is the single writer)

1. **Mirror domain model and first-release capability subset.** `hydra-domain::mirroring` holds
   plain policy/destination/allowlist types and typed validation codes. First release supports a
   managed local archive and a same-machine Unix collector authenticated by `SO_PEERCRED` peer uid,
   plus an explicit lab loopback no-auth metadata-only collector. HMAC/TLS remote collector auth is
   modelled but rejected as unsupported until a reviewed crypto dependency/protocol exists. Raw
   payload (or a captured prefix above the 128-byte preview bound) requires an audited
   `raw_content_approved` policy; metadata-only is the default.
2. **Mirror engine ownership and record format.** The Guard capture subsystem owns the bounded
   queue, worker pool, archive and collector; Core owns policy/revision/actor/audit. Records use
   the versioned `HYMR` length-framed format and archive files use `HYMARCH1`; the archive is the
   documented length-framed alternative to PCAPng. No SQLite or packet-rate Core dependency.
3. **Unix collector authentication.** A Unix collector is authenticated by `SO_PEERCRED`
   (`nix` safe wrapper) after connect; `expected_uid` is required and a socket owner/mode check
   precedes connect as defence in depth. Remote authenticated transport is rejected rather than
   weakened.
4. **Mirror error/status surface.** `MirrorErrorCode` strings and `MirrorStatus` counters/health are
   the shared mapping for Core API and Guard gRPC status; `sink_unavailable` covers apply-time sink
   creation failure; `last_error` is sanitized and bounded to 256 bytes.
5. **Audited raw gate covers any >128-byte prefix.** `FullFrame + CapturedPrefix` above
   `PREVIEW_CAPTURE_BYTES` requires `raw_content_approved`, not only `RawCaptured`. `Preview`
   prefixes up to 128 bytes stay approval-free.
6. **One active archive owner.** At most one enabled policy may own a managed archive UUID; two are
   rejected with `duplicate_scope`. Disabled/catalog entries may share the UUID. Archive construction
   is non-destructive; retention runs on the worker write path only.

## 13. Deferred subset (explicit)

- HMAC/TLS remote collector authentication and key rotation.
- PCAPng archive output.
- Per-policy worker threads (shared bounded pool is implemented).
- Application-protocol-aware capture or replay (explicitly out of scope; mirror is diagnostics,
  not request replay).
- Core HTTP/OpenAPI/UI/migrations/audit (other owners).
- Privileged team1 network verification (must be run there later; **NOT RUN** here).

## 14. Honest delivery statement

The model, engine, queue, archive and local collector paths are real code with deterministic pure
tests. They are not a claim of runtime, throughput, latency, RAM, privileged capture or team1
acceptance. Mirroring remains off by default, diagnostics-only, independently budgeted, and unable
to alter the original service response or the capture path's progress.
