# `guard-status-probe` — transient READ-ONLY Guard `GetStatus`

**Status: BUILT + PURE-TESTED ONLY. NOT RUN.** No Team1/VM, UDS, network, BPF,
Hydra process, capture, netns or mount was used. No `GetStatus` was executed on
any host. No measurement PASS is claimed.

**Fix round 1 (independent review I1 + docs/machine-error precision).** The
`--output` path is now restricted to the *socket's own* lab
(`<lab>/artifacts/<name>.json`), no-clobber, and re-checked at write time. See
`/tmp/opencode/guard-status-probe-20261205/fix-round1/` for the pre/post
snapshots, the behavioral RED log, the strict-fix GREEN log and the new binary.
The previous candidate `f8169a92…` is preserved as an unapproved historical
build; this round produces a new hash.

This is a standalone, test-only Rust crate (like
`tests/operator/guard-load-only`). It is **not** a member of the root workspace,
is not a product command, and is not built by `cargo build --workspace`.

## 1. What it is

A bounded, transient, read-only client for exactly one RPC:

```text
hydra.guard.v1.GuardControl/GetStatus
```

It exists to give SAT-1 `spool_cap` a **physically measured** pre-Core loss
sample at T0 (before traffic), T1 (after pressure, before the Core telemetry
consumer) and T2 (after drain). The current SAT-1 harness can only read Guard
loss counters after Core starts; this probe removes that logical-zero
assumption without adding a product surface.

>T2 source note: the tool's own `t2` is a direct pre/post-Consumer read in the
>manual three-command procedure. The SAT-1 harness currently takes its T2 loss
>from the Core HTTP API (`api_t2`), not from this probe. Do not assume the probe
>T2 is already joined into the harness series; the join is the SAT-1 agent's
>deliverable.

## 2. What it is not

The probe never calls, and has no client code for:

- `GuardTelemetry/StreamTelemetry`
- `GuardControl/AckCapture`
- `GuardControl/ApplyServiceSnapshot`
- `GuardControl/ApplyMirrorSnapshot`
- `GuardControl/GetMirrorStatus`
- `GuardDiagnostics/GetFlowHistory`
- `GuardDiagnostics/GetCaptureBody`
- any Proxy RPC, filter RPC, enforcement RPC or control mutation

It does not mutate Guard/Core state, does not create or remove a lab, does not
bind a listener, does not attach BPF and does not read a packet. `GetStatus`
itself is a read-only handler in `apps/hydra-guard/src/grpc/control.rs`.

## 3. Safety boundary

- **Root only.** The probe refuses unless its effective uid is `0`. The SAT-1
  lab is the documented same-uid root path (`allowed_core_uid = 0`, socket mode
  `0600`). A distinct-UID path is TB-05 and is not claimed here.
- **One approved socket layout.** The only accepted root is `/root` and the only
  accepted lab directory is `hydra-guard-resilience-<boundedid>`. Two layouts
  are accepted:
  - `<lab>/run/guard.sock` — the **actual** SAT-1 driver layout
    (`render_config` binds `<lab_root>/run/guard.sock`);
  - `<lab>/guard/guard.sock` — the documented measurement template.
- **No URL, no arbitrary root, no arbitrary socket name.** A relative path, a
  `scheme://` URL, `.`/`..`, a double slash, a wrong root, a wrong lab directory
  or a filename other than `guard.sock` is refused before any filesystem access.
- **Filesystem refusal.** Every ancestor must be a real directory (no symlink),
  the immediate socket parent must be owned by the expected uid with mode
  `0700`, the lab root itself must be root-owned and not group/world writable,
  and the socket must be a socket (not a regular file, not a symlink) owned by
  the expected uid with mode `0600`/`0660`. The transport re-runs these checks
  on the actual path, so a library caller cannot bypass the CLI validation.
  (The `0700` socket parent is the driver's responsibility: the SAT-1 driver
  currently creates `<lab>/run` with the ambient umask, and the SAT-1 owner is
  fixing that. This probe does not relax the requirement.)
- **Output restricted to the socket's lab.** `--output` must be exactly
  `<socket-lab>/artifacts/<bounded>.json`. A different lab, `bin`, `guard`, `run`,
  `config` or `spool` path is refused; the `artifacts` directory must be
  root-owned `0700` with no symlink ancestor; the target must not exist. See §8.
- **Bounded deadlines.** `--timeout-ms` is clamped to `100..=5000` and is used
  for connect, the tonic request and an outer `tokio::time::timeout`.
- **Bounded decode.** The client rejects a `GuardStatus` larger than 256 KiB.
- **Bounded output.** The loss map is capped at 64 entries with an explicit
  `loss_truncated`/`loss_omitted_count`; the serialized measurement is capped at
  64 KiB. There is no silent truncation and unknown reasons are retained by key.
- **Sanitized failure.** Every failure is exactly
  `{success:false, probe_protocol_version, error:{category, code}}`. No server
  message, socket byte, credential, source path or panic text is emitted.
- **No fallback zero.** A failed/absent RPC never produces a counter object with
  zeroes; it fails non-zero.
- **No user author.** `provenance.job` and `provenance.source` are fixed
  constants. There is no author/username parameter and no impersonation field.
- **Caller identity, not a peer measurement.** `peer_euid` is the probe
  process's effective uid — the identity the Guard's own SO_PEERCRED check
  compares against `allowed_core_uid`. It is **not** an independent SO_PEERCRED
  read by this probe and **not** a server-side peer value. In the same-uid root
  lab both are `0`, but only the caller value is recorded here.

## 4. Build (offline, isolated)

```bash
cd tests/operator/guard-status-probe
RUSTC_WRAPPER= CARGO_NET_OFFLINE=true \
  cargo build --release --locked --offline \
  --target-dir /tmp/opencode/guard-status-probe-20261205/fix-round1/target
```

- Reuses the existing `hydra-wire` generated `hydra.guard.v1` client. No proto
  was added or changed and no codegen was rewritten.
- The crate has its own `Cargo.lock` (seeded from the root workspace lock) and
  its own target directory. No root `Cargo.toml` membership was changed.
- `hydra-wire`'s build script writes the shared
  `<repository>/target/generated/hydra-wire` directory. Do not build a different
  revision of this checkout concurrently (DECISIONS040 caveat).

## 5. CLI

```text
Usage: guard-status-probe --point <t0|t1|t2> --socket <approved-uds> [options]

  --point t0|t1|t2        measurement point (t0 learns instance/epoch; t1/t2 require pins)
  --socket PATH           /root/hydra-guard-resilience-<id>/{run,guard}/guard.sock
  --expect-instance ID    required for t1/t2; optional for t0
  --expect-epoch UUID     required for t1/t2; optional for t0
  --timeout-ms N          connect/RPC deadline, clamped 100..5000 (default 2000)
  --output PATH           <socket-lab>/artifacts/<bounded>.json only (0600, no-clobber)
  -h, --help              print this help
  --version               print the probe protocol version
```

Exit codes: `0` success; `2` usage/approved-path refusal; `3` connect/RPC/
status/expectation/output refusal. Every non-zero exit is a failure.

### Expected pins

- **T0** may omit `--expect-instance` and `--expect-epoch`: the Guard is a fresh
  process and the epoch is not known before the first read. T0 reports
  `expected_*: null` and `*_match: null`; this is explicit, not a source
  identity claim.
- **T1** and **T2** require **both** pins. The values are the `instance_id` and
  `epoch_id` learned from T0. A missing pin is a usage error; a mismatched pin is
  an `expectation` failure. This prevents a later sample from silently describing
  a different Guard or a different spool epoch.
- The top-level `epoch_id` and `capture.spool_epoch_id` must be the same UUID;
  a disagreement fails the measurement.

## 6. Exact success JSON schema

One object, no extra fields. See `schema/measurement.schema.json` for the
machine-readable JSON Schema. Synthetic examples are
`examples/synthetic-t0.json`, `examples/synthetic-t1.json`,
`examples/synthetic-t2.json`; they are **not** measurements.

| Field | Type | Meaning |
|---|---|---|
| `probe_protocol_version` | string const `guard-status-probe/1` | schema version |
| `observed_at` | string | UTC RFC 3339, milliseconds (`...Z`) |
| `monotonic_elapsed_ms` | integer ≥ 0 | monotonic elapsed of the GetStatus RPC |
| `request_socket_path` | string | the approved socket that was contacted |
| `peer_euid` | integer 0..2^32-1 | probe (caller) effective uid; the uid the Guard's SO_PEERCRED check compares — not an independent peer measurement |
| `point` | `t0`/`t1`/`t2` | measurement point |
| `success` | boolean const `true` | explicit success |
| `rpc.status` | string const `ok` | RPC result |
| `rpc.code` | integer const `0` | RPC code |
| `rpc.category` | string const `ok` | RPC category |
| `provenance.job` | string const `guard-status-probe/1` | job attribution |
| `provenance.source` | string const `sat1-guard-status-readonly` | source attribution |
| `provenance.probe_binary_sha256` | string 64 hex or null | self hash of `/proc/self/exe` |
| `provenance.guard_build_version` | string | Guard `build_version` (bounded, version alphabet) |
| `instance_id` | string 1..128 | Guard instance id |
| `expected_instance_id` | string/null | T1/T2 pin; null at T0 |
| `instance_match` | boolean/null | true or null (T0) |
| `epoch_id` | UUID string | Guard status epoch |
| `expected_epoch_id` | UUID string/null | T1/T2 pin; null at T0 |
| `epoch_match` | boolean/null | true or null (T0) |
| `mode` | enum | `observe`/`shadow`/`fast`/`strict_response`/`unspecified`/`none`/`multiple` |
| `supported_inspection_modes` | array of enum | advertised modes |
| `capability.kernel_available` | boolean | kernel available |
| `capability.kernel_object_sha256` | string | 64 hex, or empty only when unavailable; `rejected:`/`load_failed:` states fail with a stable code, never as a digest |
| `capability.abi_version` | integer 0..2^32-1 | kernel/userspace ABI |
| `capability.tcx_probe` | enum | `unspecified`/`unsupported`/`failed`/`ok` |
| `capture.spool_epoch_id` | UUID string | durable spool epoch |
| `capture.durable` | boolean | durable sequence > 0 |
| `capture.durable_sequence` | integer 0..2^64-1 | durable watermark |
| `capture.acked_floor` | integer 0..2^64-1 | acknowledged floor |
| `capture.spool_bytes` | integer 0..2^64-1 | current spool bytes |
| `capture.halted` | boolean | spool halted |
| `capture.degraded` | boolean | capture degraded |
| `capture.dropped_events` | integer 0..2^64-1 | admission + mirror + drain loss |
| `capture.loss` | object string→integer | per-reason counters (absent ≠ 0) |
| `capture.loss_truncated` | boolean | true only if >64 reasons |
| `capture.loss_omitted_count` | integer ≥ 0 | number omitted when truncated |
| `units.monotonic_elapsed_ms` | string const `milliseconds` | unit |
| `units.capture.durable_sequence` | string const `records` | unit |
| `units.capture.acked_floor` | string const `records` | unit |
| `units.capture.spool_bytes` | string const `bytes` | unit |
| `units.capture.dropped_events` | string const `events` | unit |
| `units.capture.loss` | string const `events` | unit |

Counters are preserved as JSON numbers (including `u64::MAX`). Python 3 reads
them exactly. No counter is silently narrowed or truncated.

### Loss semantics

`capture.loss` is the Guard's `map<string,uint64>` exactly as reported; an
absent reason is absent, never a synthesized zero. The Guard's actual
`loss_map` reasons are `admission_oversize`, `admission_queue_full`,
`admission_quota_full`, `history_rejected`, `mirror_dropped`,
`dropped_flow_events`, `userspace_stale_scope`, `userspace_decode_rejected`,
`userspace_unsupported_shape`, `kernel_scope_miss`,
`kernel_unsupported_shape`, `kernel_config_invalid`, `kernel_reserve_failed`,
`kernel_preview_truncated` and `kernel_payload_read_failed`; the probe invents
none of them. `loss_truncated: true` means the map exceeded the 64-entry cap and
`loss_omitted_count` counts the omitted reasons; the sample is **NOT RUN** as a
complete loss map and no omitted reason may be treated as zero. The SAT-1
harness must reject `loss_truncated: true` (an incomplete loss map is not a
measurement). `capture.dropped_events` is the Guard's own
`pipeline.dropped_admission + pipeline.mirror_dropped + live.drain_loss_total()`
sum, in events. **`dropped_events` is not `sum(loss)`**: it excludes
`history_rejected`, `dropped_flow_events` and the kernel reasons, so the two are
independent values, not an invariant.

## 7. Error JSON schema

One object, no extra fields. See `schema/error.schema.json`. Synthetic example:
`examples/synthetic-error.json`.

```json
{"success":false,"probe_protocol_version":"guard-status-probe/1","error":{"category":"socket_path","code":"wrong_root"}}
```

Categories: `usage`, `socket_path`, `output_path`, `socket_filesystem`,
`connect`, `rpc`, `status`, `expectation`, `output`, `internal`.

Codes include: `missing_point`, `unknown_point`, `missing_socket`,
`missing_value`, `unknown_arg`, `duplicate_flag`, `bad_timeout`,
`expected_instance_required`, `expected_epoch_required`, `bad_instance`,
`bad_epoch`, `empty`, `not_absolute`, `url_not_uds`, `traversal`,
`not_normalized`, `wrong_root`, `bad_lab_dir`, `bad_layout`, `wrong_lab`,
`bad_artifacts_layout`, `bad_output_name`, `not_found`, `not_directory`,
`symlink`, `wrong_owner`, `parent_mode_not_0700`, `artifacts_mode_not_0700`,
`output_exists`, `not_socket`, `socket_mode_unsafe`, `io_error`, `requires_root`,
`connect_failed`, `rpc_timeout`, `unavailable`, `deadline_exceeded`,
`permission_denied`, `unauthenticated`, `not_found`, `unimplemented`,
`resource_exhausted`, `invalid_argument`, `internal`, `rpc_error`,
`status_missing_capture`, `status_missing_instance`, `status_instance_oversized`,
`status_bad_instance`, `status_missing_epoch`, `status_epoch_not_uuid`,
`status_epoch_disagreement`, `status_unknown_mode`, `status_too_many_modes`,
`status_missing_kernel_digest`, `status_bad_kernel_digest`,
`status_kernel_rejected`, `status_kernel_load_failed`,
`status_unknown_tcx_probe`, `status_bad_loss_key`, `status_bad_build_version`,
`probe_digest_invalid`, `expected_instance_mismatch`, `expected_epoch_mismatch`,
`output_too_large`, `output_temp_failed`, `output_temp_attempts_exhausted`,
`output_write_failed`, `output_sync_failed`, `output_mode_failed`,
`output_publish_failed`, `output_revalidation_failed`, `runtime_init_failed`,
`stdout_write_failed`, `serialize_failed`.

No error includes a server message, a socket byte, a path, a digest value or a
panic trace. A Guard `kernel_object_sha256` of `rejected:<code>` fails as
`status_kernel_rejected`; `load_failed:<error>` fails as
`status_kernel_load_failed`; the raw suffix is never echoed.

## 8. Output file (I1 fix)

- Default: one JSON object on **stdout** (plus a trailing newline). Safe metadata
  only; no input is echoed. Stdout behaviour and the metadata fields are
  unchanged.
- `--output PATH` is accepted only as
  `<socket-lab>/artifacts/<bounded>.json`, i.e. the *same* lab as `--socket`:
  - a different `hydra-guard-resilience-<id>` lab → `wrong_lab`;
  - `bin`, `guard`, `run`, `config`, `spool` or a file directly at the lab root →
    `bad_artifacts_layout`;
  - a filename outside `[a-z0-9._-]`, not ending `.json`, longer than 64 bytes,
    with `..`, a leading dot, `/` or a control character → `bad_output_name`.
    `status-t0.json`, `status_t1.json`, `status-t2.json` are valid.
- Filesystem: no symlink ancestor; the `artifacts` directory must be a real
  directory owned by root with mode **exactly `0700`**; the target must not exist
  as a regular file, directory or symlink (`output_exists`).
- Publish is **no-clobber** and race-safe: a `0600` temp file is created with
  `create_new` in the same `artifacts` directory, written and `fsync`ed, then
  published with `hard_link` (which fails `EEXIST` rather than replacing), then
  the temp is removed and the directory is `fsync`ed. `rename` is not used to
  publish, so an existing measurement is never overwritten. Temp-name collisions
  are retried a bounded number of times.
- The write re-derives the approved output from its actual path and re-checks
  the lab root and `artifacts` directory with root authority, so a library
  caller cannot bypass the CLI validation. A failed write returns the `output`
  category (a `{success:false,...}` object), never a success object.
- The SAT-1 driver creates `<lab>/artifacts` with `mkdir -p`; the operator (or
  the SAT-1 owner's fix) must `chmod 0700 <lab>/artifacts` before using
  `--output`. This is the same lab-directory responsibility as the `0700`
  socket parent.

## 9. Team1 read-only measurement (3 commands)

**Do not run until the parent review and the Team1 authorization are complete.**
This section is a procedure, not evidence. No measurement has been taken.

### Preconditions (not measurements)

- Team1 `10.58.57.1`, root shell, the reviewed Guard running in OBSERVE with
  mirror off and **no Core telemetry consumer** connected.
- The lab is `/root/hydra-guard-resilience-<id>/` and the Guard socket is
  `<lab>/run/guard.sock` (or `<lab>/guard/guard.sock`).
- Stage the reviewed binary **copy-only** at `<lab>/bin/guard-status-probe`,
  root-owned `0700`, SHA-256 `ed9a7d783ef04acd1b10e15817861e072a14fa5234fd7faf276138c37019a404`, size `1,766,832` bytes
  (see `fix-round1/artifact-manifest.json`; the old `f8169a92…` candidate is
  historical and unapproved). The Team1 VM has **no Rust toolchain**; nothing is
  built or `cargo test`ed there.
- `chmod 0700 <lab>/run` (and `<lab>/guard` if used), and
  `chmod 0700 <lab>/artifacts`. The driver's `mkdir -p` uses the ambient umask;
  the `0700` socket parent and `artifacts` directory are the SAT-1 owner's
  documented responsibility and are being fixed there.
- The approved-pair manifest `3e1a6c0f…` does **not** contain this probe hash. Do
  not edit it. A future trusted handoff may record the reviewed probe hash
  separately; this document is not an approval.

### Output path allowlist

`--output` must be exactly `<lab>/artifacts/<bounded>.json`. The only accepted
form in this procedure is `status-t0.json`, `status-t1.json`, `status-t2.json`.
Any other lab, or `bin`/`guard`/`run`/`config`/`spool`, is refused before any
write. Files are created `0600` and never overwrite an existing file.

### The 3 measurement commands

`<id>` is the bounded lab id. `<instance>` and `<epoch>` are copied from the T0
JSON (`instance_id`, `epoch_id`).

```bash
# T0 — before traffic; learns instance/epoch (no pins).
/root/hydra-guard-resilience-<id>/bin/guard-status-probe \
  --point t0 \
  --socket /root/hydra-guard-resilience-<id>/run/guard.sock \
  --timeout-ms 2000 \
  --output /root/hydra-guard-resilience-<id>/artifacts/status-t0.json

# T1 — after pressure, before the Core telemetry consumer; pins from T0.
/root/hydra-guard-resilience-<id>/bin/guard-status-probe \
  --point t1 \
  --socket /root/hydra-guard-resilience-<id>/run/guard.sock \
  --expect-instance '<instance>' \
  --expect-epoch '<epoch>' \
  --timeout-ms 2000 \
  --output /root/hydra-guard-resilience-<id>/artifacts/status-t1.json

# T2 — after drain; same pins.
/root/hydra-guard-resilience-<id>/bin/guard-status-probe \
  --point t2 \
  --socket /root/hydra-guard-resilience-<id>/run/guard.sock \
  --expect-instance '<instance>' \
  --expect-epoch '<epoch>' \
  --timeout-ms 2000 \
  --output /root/hydra-guard-resilience-<id>/artifacts/status-t2.json
```

Each command prints nothing on success when `--output` is used; check the exit
code (`0`) and then verify the file mode (`0600`) and JSON (`jq .` or `python3
-m json.tool`). Omitting `--output` prints the same JSON to stdout (a copy-only
wire smoke); no listener, build or toolchain is needed. A non-zero exit prints
only the sanitized error object.

### Handoff (SAT-1 join is another agent's deliverable)

The SAT-1 harness consumes a probe sample through its own `read_probe_sample`
contract; this probe intentionally keeps its CLI and nested
`capture`/`provenance` JSON stable and does **not** add a `measure` alias or a
flat schema. The SAT-1 owner is joining the actual contract. When it does, it
must:

- require `success == true`, the same `instance_id`/`epoch_id` across its
  points, and `capture.spool_epoch_id == epoch_id`;
- use `capture.loss` and `capture.dropped_events` as the series values and
  treat an absent reason as `0` only for the monotonic comparison;
- reject `loss_truncated == true` as **NOT RUN**;
- take its T2 from the Core HTTP API as today, or apply the same
  identity/epoch/truncation checks to a probe T2 — do not claim it is joined
  until the harness does so;
- never treat these files as a runtime PASS by themselves.

## 10. Provenance and approval status

- The probe is **not** in the approved-pair identity manifest
  (`3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f`). That
  manifest is unchanged and must not be edited by this task.
- The old Guard/Core/kernel/probe-v4/config artifacts are unchanged:
  Guard `6f835ffa…`, Core `89f41a8c…`, kernel `013e95e4…`, probe v4
  `6c1d94da…`, config `705c8eda…`.
- **Current active candidate (this fix round):**
  `ed9a7d783ef04acd1b10e15817861e072a14fa5234fd7faf276138c37019a404`, size
  `1,766,832`, ELF x86-64 GLIBC ≤ 2.34. It is an **unapproved build candidate**
  until an independent re-review.
- The previous candidate `f8169a921bb05fa2af767d362a46baea1e884d9c1ba712c6a1b2eaa42273a8b7`
  is preserved as an unapproved historical build and was not overwritten.
- The new probe hash is distinct from the old load-only probe. Do not overwrite
  `guard-load-only`.
- The new probe hash is a build artifact for review; it is not an approval. The
  parent records it in a **separate** trusted handoff, not by editing the global
  approved-pair manifest.

## 11. Files

```text
Cargo.toml                     standalone workspace, offline deps
Cargo.lock                     probe lock (seeded from the root workspace lock)
src/lib.rs                     constants and module wiring
src/cli.rs                     strict CLI parsing
src/path.rs                    approved socket/output path + filesystem validation
src/project.rs                 status projection/sanitization
src/transport.rs               the only GetStatus UDS client
src/output.rs                  no-clobber atomic measurement publish
src/error.rs                   sanitized error output
src/main.rs                    CLI entry point
src/tests.rs                   pure tests + one ignored compile-only UDS test
schema/measurement.schema.json JSON Schema (success)
schema/error.schema.json       JSON Schema (failure)
examples/synthetic-*.json      synthetic examples (not measurements)
```

The ignored test `tests::uds_roundtrip_get_status_is_vm_only` is compiled but
never executed by this task or on the build host. It is not a behavioural proof.
If a wire test is ever wanted on Team1, it must be a **precompiled, prehashed**
test binary run copy-only — never a VM build.
