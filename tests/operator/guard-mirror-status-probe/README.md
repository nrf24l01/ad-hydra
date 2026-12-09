# `guard-mirror-status-probe` — transient READ-ONLY Guard mirror-status sample

**Status: BUILT + PURE-TESTED ONLY. NOT RUN.** No VM, UDS, network, BPF, Hydra
process, capture fixture, netns or mount was used. The binary was not executed
on the build host. No measurement, saturation result or release approval is
claimed.

**Fix round 1 (independent review, 2026-12-06).** Addresses the review's
C1 (capture health/loss omission), C2 (`STRICT_RESPONSE` acceptance), I1
(deviation/TOCTOU documentation), I2 (write-token independence), I3 (output
error category), I4 (policy cap) and I5–I7 (harness/test-count/build evidence).
The new binary is a **new unapproved candidate**; the previous `bc02ff8e…`
candidate is preserved unchanged as historical and is not approved either. See
`/tmp/opencode/guard-mirror-status-probe-20261205/fix-round1/`.

This is a standalone, test-only Rust crate (like `tests/operator/guard-load-only`
and `tests/operator/guard-status-probe`). It is **not** a member of the root
workspace, is not a product command, and is not built by
`cargo build --workspace`. It reuses the existing `hydra-wire` generated
contract; it adds no proto, changes no codegen and edits no root manifest.

## 1. What it is

A bounded, transient, read-only client for exactly three canonical calls, in
this fixed order, over one approved Unix socket:

```text
hydra.guard.v1.GuardControl/GetStatus
hydra.guard.v1.GuardControl/GetMirrorStatus   (empty MirrorStatusRequest)
hydra.guard.v1.GuardControl/GetStatus
```

The first `GetStatus` is validated **before** the mirror read: a Guard that
advertises an unauthorised inspection mode, omits its capture status or reports a
halted capture costs exactly one call. The fixed three-call order applies when
the first response is usable.

`success: true` means **"the read-only RPCs returned well-formed data and the
identity bracket was consistent"**. It is **not** a healthy verdict. Capture
health is reported separately (§5.4) and a halted capture is a non-zero exit.

## 2. What it is not

The probe never calls, and contains no client code for:

- `GuardTelemetry/StreamTelemetry`
- `GuardControl/AckCapture`
- `GuardControl/ApplyServiceSnapshot`
- `GuardControl/ApplyMirrorSnapshot`
- `GuardDiagnostics/GetFlowHistory`
- `GuardDiagnostics/GetCaptureBody`
- any Proxy RPC, filter RPC, enforcement RPC or control mutation

A unit test (`only_the_two_read_only_calls_exist_in_the_sources`) scans the
crate sources for those names and for the single real call site of each allowed
method. A string audit of the release binary finds only the two
`/hydra.guard.v1.GuardControl/…` method literals and none of the six forbidden
names. It does not mutate Guard/Core state, does not create or remove a lab,
does not bind a listener, does not attach BPF and does not read a packet.

The two extra `GetStatus` calls are the identity bracket and the capture-health
source. They do **not** add a second `GetMirrorStatus`, a new RPC, or any
mutator.

## 3. Safety boundary

- **Root only.** The probe refuses unless its effective uid is `0`. The
  documented lab is the same-uid root path (`allowed_core_uid = 0`, socket mode
  `0600`). The measurement records `allowed_core_uid: 0` and
  `least_privilege_claim: false`; this is **not** a least-privilege claim and
  not a distinct-UID (TB-05) result.
- **One socket layout, one token.**
  `--socket` must be exactly
  `/root/hydra-mirror-saturation-<token>/run/guard.sock`
  with `token = [A-Za-z0-9._-]{1,64}` (not `.`/`..`). No URL, no relative path,
  no `.`/`..`, no double slash, no control character, no other lab prefix
  (`hydra-mirror-`, `hydra-guard-`, …), no `guard/` or nested layout, no other
  filename.
- **Output bound to the same token.**
  `--output` must be exactly
  `/root/hydra-mirror-saturation-evidence-<same token>/artifacts/mirror-status/sample-<sequence>.json`.
  A different token, a `bin`/`config`/`spool`/`run` directory, extra nesting, a
  different filename or a filename for another `--sequence` is refused before
  any filesystem access.
- **Filesystem refusal.** Every ancestor is a real directory (no symlink); the
  root prefix is root-owned and not group/world writable; the lab root and the
  socket parent `run/` are root-owned with mode exactly `0700`; the socket is a
  socket (not a regular file, not a symlink), root-owned, mode `0600`/`0660`.
  The evidence root, `artifacts/` and `artifacts/mirror-status/` are root-owned
  `0700`, and the target must not exist in any form.
- **No-clobber publish.** The measurement is written to a `0600` `create_new`
  temp file in the same directory, `sync_all`ed (fsync — stronger than
  `fdatasync`, which the parent's wording mentioned), then published with
  `hard_link`, which fails with `EEXIST` rather than replacing. The temp file is
  always removed and the directory is `fsync`ed after a successful publish.
- **No secret in the evidence.** A Guard `last_error` is never emitted: only
  `last_error_present`, a fixed `last_error_class`, an optional OS errno, a
  SHA-256 and a byte length. An oversized value is refused
  (`status_last_error_oversized`), not truncated. A JWT-shaped leak fixture is
  asserted absent from the serialized output, for both the aggregate and the
  per-policy error.

### 3a. Bounded output deviation and residual race limit (parent ruling)

This is the explicit rationale the review asked for.

1. **The socket lab is read-only.** The measurement is **not** written into
   `/root/hydra-mirror-saturation-<token>/`; that lab must not be polluted by
   probe output while a saturation run is in progress.
2. **Raw measurements are retained** in the sibling evidence lab
   `/root/hydra-mirror-saturation-evidence-<token>/artifacts/mirror-status/`,
   which is derived strictly from the **same token**. This is a deliberate,
   bounded deviation from a same-lab `artifacts/` output, not a cross-lab write:
   the output token must equal the socket token or the sample is refused.
3. **The checks are point-in-time.** Every ownership/mode/type check is an
   `lstat` on a root-controlled `0700` path. They are **not** an adversarial
   race proof: a process that can already modify root-owned lab paths can race
   them. `create_new` + `hard_link` remove the overwrite window and make the
   publish atomic, but they do not eliminate TOCTOU. The mitigation is that the
   whole tree is root-owned and `0700`, and the operator controls it.
4. **No `SO_PEERCRED` read is performed** by the probe. `peer_euid` is the
   probe's own euid, labelled `caller_euid_not_so_peercred`.

### 3b. Independent output authority (review I2)

`Authority` and `ApprovedOutput` have **private fields** and no public
constructor that accepts a token:

- `Authority` is produced only by `authorize_socket` / `authorize_socket_under`
  from a validated socket **path**.
- `ApprovedOutput` is produced only by `validate_output` / `validate_output_under`,
  which take an `&Authority` and record the socket token it was derived from.
- The writer (`write_measurement`) re-authorizes the socket path, then requires
  `output.socket_token() == socket.token()`, then re-derives the whole output
  path with that token and requires the result to equal the value it was handed.

A forged output that is internally consistent for a **different** token is
therefore refused (`output_token_mismatch`) even when its own metadata agrees
with itself, and no file is created. Two unit tests cover the consistent and the
inconsistent forgery. There is no public test bypass and no CLI flag that
reaches the test helper.

## 4. Exact CLI

```text
guard-mirror-status-probe --socket <approved-uds> --output <approved-json> --sequence <N> [options]

  --socket PATH                  /root/hydra-mirror-saturation-<token>/run/guard.sock
  --output PATH                  /root/hydra-mirror-saturation-evidence-<token>/artifacts/mirror-status/sample-<seq>.json
  --sequence N                   sample sequence 0..=999; must match the output filename
  --timeout-ms N                 per-RPC deadline 100..=2000 (default 1000; out of range is refused)
  --expect-instance ID           optional: refuse if the Guard instance id differs
  --expect-applied-revision N    optional: refuse if the applied mirror revision differs
  --expect-policy-id ID          optional (max 4): refuse unless the policy id set matches
  -h, --help                     print this help
  --version                      print the probe protocol version
```

`--socket`, `--output` and `--sequence` are required. There is **no** stdout
sample mode, no endpoint/URL option, no root override, no `--allow-strict` /
`--allow-mode` relaxation, and no `--apply`, `--ack`, `--stream` or any other
mutating flag. `--timeout-ms` out of range is a `bad_timeout` refusal, never a
silent clamp.

A hard **5000 ms** overall sample deadline bounds all three calls; each call is
also bounded by `--timeout-ms` and by the remaining sample budget. The decoded
message bound is 256 KiB and the serialized measurement bound is 64 KiB.

Exit codes: `0` success, `2` usage or approved-path refusal (nothing was
contacted), `3` connect/RPC/status/expectation/bracket/**capture**/output
refusal.

## 5. JSON schema (single source of truth)

The schema files are the machine-readable source of truth and must be changed
together with `src/project.rs`:

- `schema/measurement.schema.json` — one successful sample
- `schema/error.schema.json` — the only failure object

Synthetic examples (not measurements): `examples/synthetic-active.json`
(healthy, active mirror), `examples/synthetic-empty.json` (no engine, healthy),
`examples/synthetic-degraded.json` (degraded + recorded loss, unhealthy). A unit
test compares their key sets with the real projection.

### 5.1 Success object

| Field | Meaning |
| --- | --- |
| `probe_protocol_version` | `guard-mirror-status-probe/1` |
| `schema` | `guard-mirror-status-probe/1/measurement` |
| `success` | always `true` — a valid sample, **not** a health verdict |
| `status` | `healthy` or `unhealthy` (explicit capture classification) |
| `sequence` | the `--sequence` value, 0..=999 |
| `observed_at` | UTC RFC 3339, millisecond precision |
| `caller_euid` | effective uid of the probe (must be 0) |
| `peer_euid` | equal to `caller_euid`; **not** a SO_PEERCRED measurement |
| `peer_euid_source` | `caller_euid_not_so_peercred` |
| `allowed_core_uid` | `0` (documented same-uid root lab) |
| `least_privilege_claim` | `false` |
| `request_socket_path` | the approved socket that was contacted |
| `rpc` | `calls` (the fixed three), `status: ok`, `code: 0`, `category: ok` |
| `timing` | per-call and total monotonic milliseconds |
| `provenance` | `job`, `source`, `probe_binary_sha256`, `guard_build_version` |
| `expect` | the optional pins and whether they matched (`null` = not pinned) |
| `bracket` | `before`/`after` identity (incl. full capture projection) and the counters that advanced |
| `capture_health` | the explicit derived health verdict (§5.4) |
| `m3_gate` | whether this sample may be used as M3 baseline data (§5.5) |
| `mirror` | the `MirrorStatus` projection (§5.2) |
| `interpretation` | fixed strings stating the non-atomic, reset and aggregation semantics |
| `units` | the exact unit of every counter (§5.3) |

### 5.2 `mirror`

| Field | Meaning |
| --- | --- |
| `applied_revision` | Guard's actually applied mirror revision (`0` = never applied) |
| `enabled` | `MirrorStatus.enabled` (`health != Disabled`) |
| `no_engine` | `applied_revision == 0 && !enabled && policies.is_empty()` |
| `queue_bytes` | global retained queue weight (see §5.3) |
| `queue_records` | global current queue depth |
| `dropped_records` | global cumulative dropped records (per Guard process) |
| `policy_count` | number of policies in the snapshot (max 32) |
| `policies[]` | per-policy `id`, `enabled`, `applied_revision`, `state`, counters and sanitized `last_error` metadata |
| `destinations` | always `[]`; Guard exposes no per-destination health |
| `destinations_note` | `guard_exposes_no_per_destination_status` |
| `reason_counts_unavailable` | always `true`; `MirrorStatus` has no per-reason drop counts |
| `consistency` | whether the mirror revision/enabled flag agreed with each bracket read; `atomic_snapshot: false` |
| `last_error_*` | sanitized aggregate error metadata |

A policy list larger than **32** is refused (`status_too_many_policies`). 32 is
the product maximum (`hydra_domain::mirroring::MAX_MIRROR_POLICIES`), pinned by a
test against that crate's constant so a drift on either side fails the suite.
Nothing is truncated.

### 5.3 Counter units (the product's own)

- `queue_bytes` (global and per policy) is the **retained queue weight**:
  encoded wire bytes plus 512 bytes of retained overhead per queued record
  (`MirrorRecord::retained_len = encoded_len + RECORD_RETAINED_OVERHEAD(512)`).
  It is a memory gauge, not payload bytes.
- `emitted_bytes` is **wire bytes** actually forwarded.
- `emitted_records`, `dropped_records`, `filtered_records`, `queue_records` are
  record counts.
- `filtered_records` is an **aggregate of every pre-enqueue filter** —
  origin-mirrored, self-capture, policy-disabled, not-selected and duplicate
  observation. The wire exposes only the total, so it must not be read as
  "duplicates only".
- `spool_bytes` is bytes, `dropped_events` is events, `durable_sequence` and
  `acked_floor` are records, `loss` counts are events.

### 5.4 Capture health and the bounded loss map (review C1)

`bracket.before` / `bracket.after` each carry a `capture` object projecting the
remaining `GuardCaptureStatus` fields. Together with the identity-level fields,
**every** proto field of the message is read:

| `GuardCaptureStatus` field | Projected as |
| --- | --- |
| 1 `durable` | `capture_durable` |
| 2 `spool_epoch_id` | `spool_epoch_id` |
| 3 `durable_sequence` | `durable_sequence` |
| 4 `acked_floor` | `capture.acked_floor` |
| 5 `degraded` | `capture.degraded` |
| 6 `halted` | `capture.halted` |
| 7 `spool_path_hash` | `capture.spool_path_hash_present` (value never published) |
| 8 `spool_bytes` | `spool_bytes` |
| 9 `abi_version` | `capture.abi_version` |
| 10 `kernel_object_sha256` | `kernel_object_sha256` |
| 11 `tcx_probe` | `capture.tcx_probe` |
| 12 `cleanup_verified` | `capture.cleanup_verified` |
| 13 `attachments` | `capture.attachment_count` (interface names never published) |
| 14 `loss` | `capture.loss[]` + `loss_count` / `loss_truncated` / `loss_omitted_count` / `loss_recognized_count` / `loss_unrecognized_count` |
| 15 `dropped_events` | `dropped_events` |

Health rules, in order:

1. **`halted` → non-zero exit.** Category `capture`, code `capture_halted`,
   detected on the first `GetStatus` before the mirror read. A halted capture is
   never reported as a measurement.
2. **`degraded` → valid measurement, explicitly unhealthy.** `success` stays
   `true`, `status` becomes `unhealthy`, `capture_health.healthy` is `false`,
   `capture_health.health` is `degraded`, and `m3_gate.eligible_for_baseline` is
   `false`. The mirror counters are still real values, not zeros, so an operator
   can measure an *expected* failure.
3. **Any recorded loss → unhealthy.** A non-empty loss map means capture was not
   complete for its scope; `capture_health.reasons` includes
   `capture_loss_recorded`.
4. **Truncated or unrecognised loss → incomplete.** `loss_truncated: true` and
   `loss_reason_unrecognized` make `completeness: partial`, `healthy: false` and
   `m3_gate.eligible_for_baseline: false`. The map is **never** truncated to
   zero and never silently filtered: retained entries keep their counts and
   `loss_omitted_count` states how many were dropped by the cap.
5. **`acked_floor > durable_sequence`** is recorded (`ack_within_durable: false`
   plus the `ack_ahead_of_durable_observed` reason) but the values are never
   "corrected". The Guard reads the two figures from separate `spool.status()`
   calls, so this is an observed non-atomic read. It does not by itself make the
   capture unhealthy, but it does make the sample ineligible as a clean baseline.

`dropped_events` is **not** the sum of the loss map: the product computes it from
`dropped_admission + mirror_dropped + drain_loss_total`, a different aggregate.
The probe publishes both raw values and states
`capture_loss_aggregation: "dropped_events_is_not_sum_of_loss_map"`. No derived
total is emitted anywhere.

**Loss reason handling.** The 15 fixed product reason codes
(`admission_oversize`, `admission_queue_full`, `admission_quota_full`,
`history_rejected`, `mirror_dropped`, `dropped_flow_events`,
`userspace_stale_scope`, `userspace_decode_rejected`,
`userspace_unsupported_shape`, `kernel_scope_miss`,
`kernel_unsupported_shape`, `kernel_config_invalid`, `kernel_reserve_failed`,
`kernel_preview_truncated`, `kernel_payload_read_failed`) are emitted verbatim
with `recognized: true`. A reason outside that set keeps its count but publishes
`code: null`, `code_sha256: <digest>`, `recognized: false`, so no server text (and
no potential secret) reaches the evidence, while the count is preserved.

Capture counters (`spool_bytes`, `dropped_events`, `durable_sequence`, loss
entry count) may legitimately advance between the two reads. That is recorded in
`bracket.capture_advanced` and is **not** identity drift. A change in `halted`
or `degraded` mid-sample *is* drift (`identity_capture_health_changed`).

### 5.5 `capture_health` and the future M3 gate contract

`capture_health` = `{healthy, health, completeness, reasons, halted, degraded,
loss_entries, loss_truncated, loss_omitted_count, loss_unrecognized_count,
ack_within_durable_before, ack_within_durable_after}`.

`m3_gate` = `{eligible_for_baseline, reasons}`. It is the join point the future
M3 harness must consume:

- `eligible_for_baseline: true` **iff** `capture_health.reasons` is empty.
- Any reason makes the sample ineligible as baseline data. The harness must
  treat such a sample as **inconclusive**, not as a pass and not as a failure of
  the probe.
- `m3_gate` is a **contract only**. This probe never decides a saturation
  verdict, never gates a release and never claims a mirror is loss-free.

A halted capture produces no `m3_gate` at all: it is a non-zero exit.

### 5.6 Failure object (exact, two keys)

```json
{"success":false,"error":{"category":"...","code":"..."}}
```

Categories: `usage`, `socket_path`, `output_path`, `socket_filesystem`,
`connect`, `rpc`, `status`, `expectation`, `bracket`, `capture`, `output`,
`internal`. No protocol version, server message, socket byte, peer credential or
path. `output` (not `socket_filesystem`) is used for every evidence-directory
refusal, so an operator looks at the right directory.

## 6. Capability advertisement (review C2)

The current product advertises exactly `[OBSERVE]`
(`apps/hydra-guard/src/grpc/control.rs`). This probe therefore accepts exactly
one value, `observe`, appearing exactly once:

| Advertised list | Result |
| --- | --- |
| `[OBSERVE]` | accepted, `mode: "observe"` |
| `[STRICT_RESPONSE]`, or OBSERVE + STRICT_RESPONSE | `status_unsupported_mode` |
| `[SHADOW]`, `[FAST]` | `status_unsupported_mode` |
| `[UNSPECIFIED]` (0) | `status_unsupported_mode` |
| integer outside the enum | `status_unknown_mode` |
| `[OBSERVE, OBSERVE]`, `[]`, > 16 entries | `status_capability_advertisement_invalid` |

`STRICT_RESPONSE` is **never** published as a supported mode, in any object, in
any code path. There is no `--allow-strict`, no `--allow-mode`, and no silent
filtering of a bad list down to `observe`. A future experimental mode is not
authorised for this delivery and needs a new product change, not a probe flag.

## 7. Identity bracket

Both `GetStatus` reads are projected to the same identity shape. A **change**
fails the sample (exit 3) for: instance id, epoch / spool epoch (both copies must
agree; an absent epoch is allowed), kernel object digest, kernel availability,
supported inspection modes (and the derived `mode`), applied services revision,
applied mirror revision, `mirror_enabled`, build version, capture durability and
capture health (`halted`/`degraded`).

Capture `spool_bytes`, `dropped_events`, `durable_sequence` and the loss entry
count legitimately advance during a live sample; they are recorded in
`bracket.capture_advanced` and are **not** treated as identity instability. That
is deliberate: failing on a live spool would make the probe unusable exactly when
mirror counters matter.

`capture_durable` is part of identity, so sampling a Guard before its first
durable record can fail `identity_capture_durability_changed`. Take the baseline
sample after the first durable record.

## 8. Build and test (offline, isolated fresh target)

```sh
cd tests/operator/guard-mirror-status-probe
TGT=/tmp/opencode/guard-mirror-status-probe-20261205/fix-round1/target-release
RUSTC_WRAPPER= CARGO_TARGET_DIR=$TGT cargo build --release --offline --locked \
  --message-format=json > build-release.json
RUSTC_WRAPPER= CARGO_TARGET_DIR=$TGT cargo test --offline --locked
RUSTC_WRAPPER= CARGO_TARGET_DIR=$TGT cargo clippy --offline --all-targets -- -D warnings
```

The fix-round build used a **brand-new, empty, owned** target directory; every
one of the 139 artifacts reports `fresh: false` (a genuine from-source compile)
and there are zero `compiler-message` warnings. No new dependency was
downloaded: the lockfile resolves from the existing local registry cache, and
`hydra-domain` is an existing workspace crate reached by path (test-only).

`hydra-wire`'s build writes the shared repository-relative
`target/generated/hydra-wire`. Do not build two different revisions of the
checkout concurrently (DECISIONS040 caveat). The fix-round build regenerated
those files to the same content
(`hydra.guard.v1.rs 197ccd8d…794e`, `hydra.proxy.v1.rs 89a5bce0…9784`).

The single `#[ignore]`d `uds_roundtrip_get_mirror_status_is_vm_only` test is
compiled and is never executed on the build host.

The release binary embeds the builder's absolute path to the generated
`hydra.guard.v1.rs` (a `prost` derive consequence, see `hydra-wire/build.rs`).
That is a reproducibility/privacy note, not a secret. A future build can pass
`--remap-path-prefix` if path privacy is required.

## 9. Remaining VM-only smoke prerequisites (copy-only handoff)

These are **NOT RUN**. They are the only remaining steps before this probe can
produce real evidence, and they require parent harness review first.

1. Copy `bin/guard-mirror-status-probe` (SHA-256 in the artifact manifest) and
   the crate directory to the Team1 VM. No toolchain is needed on the VM: the
   binary is the artifact, and `--help`/`--version` are the CLI proof there.
2. Pin the frozen artifacts by hash before starting anything: Guard
   `6f835ffa…a81203dd`, Core `89f41a8c…52ae6bd`, kernel object
   `013e95e4…36dab410`, config `705c8eda…47476e33`.
3. Create **each** directory explicitly and `chmod` it — do **not** rely on
   `mkdir -p` intermediate modes, which inherit the ambient umask and would fail
   `lab_root_not_0700`:
   - `/root/hydra-mirror-saturation-<token>` `0700` root
   - `/root/hydra-mirror-saturation-<token>/run` `0700` root
   - `/root/hydra-mirror-saturation-evidence-<token>` `0700` root
   - `/root/hydra-mirror-saturation-evidence-<token>/artifacts` `0700` root
   - `/root/hydra-mirror-saturation-evidence-<token>/artifacts/mirror-status` `0700` root
4. Start the pinned Guard so it binds `<lab>/run/guard.sock` with
   `socket_mode = 0o600` and `allowed_core_uid = 0`, exactly as the frozen
   config specifies.
5. Run `--help` and `--version` (expect exit 0), then a first sample with
   `--sequence 0`; confirm the file appears mode `0600`, validates against
   `schema/measurement.schema.json`, `rpc.calls` is the fixed three, and
   `capture_health` is reported.
6. Confirm the refusals on the VM: wrong token, wrong sequence filename, a
   pre-existing target, a non-`0700` directory (expect `output` category), a
   non-root euid, and a halted/degraded capture.
7. Only then run the saturation sequence. Any sample with `m3_gate.eligible_for_baseline:
   false`, a `bracket` exit code, or a policy set that does not match the pinned
   ids must be treated as **inconclusive**, not as data.

## 10. Non-claims

- No measurement was taken. No counter value in this repository is real.
- No mirror-saturation, drop-rate, throughput or release claim is made.
- The new binary hash is an **unapproved candidate** until independent re-review
  and a trusted handoff. This README does not approve it.
- The probe does not prove the absence of mirror drops or capture loss; it
  reports the counters and health flags the Guard already exposes, with their
  documented units, resets and incompleteness markers.
- The same-uid root lab is **not** least privilege, and no `SO_PEERCRED`
  measurement is claimed.
- The three RPCs are **not** an atomic snapshot.

## 11. Provenance note

The original task brief
(`/tmp/opencode/guard-mirror-counter-plan-20261205/task-briefs.md`) is **absent
from this host**. Scope was reconstructed from the parent instruction, `SPEC.md`
§15 and the actual wire contract plus Guard source. No requirement is claimed as
verified merely because a missing brief said so; each behaviour above is traced
to a concrete proto field or Guard source line.
