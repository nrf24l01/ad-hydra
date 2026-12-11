# Guard capture-only (M2) — implementing-ready design

**Status:** updated 2026-12-03, planning only. M1 Gate 3 is **NOT PASSED**: r10 FAILED the 15 s median capture-publish bound at **35.19 s**. r11 is
**measurement-only and now BUILT** (`hydra-core 15f3f77f…`, `hydra-proxy a42da889…`, archive `42497f66…`, canonical hash stable); its team1 timing run is
**underway / NOT RUN here**, so no throughput fix, SLO relaxation, latency root cause or whole-task completion is claimed. The 2 GiB cgroup ran on a ~4 GiB
host: **not** a whole-machine 2 GiB proof. This pass edits only this document — no code, build, test, SSH, subagent, commit or push — and it sits outside
the frozen 549-input source manifest, so it does not perturb the r11 build. **Inputs:** `SPEC.md` §15,
`AGENTS.md`, `REPOSITORY_STRUCTURE.md`, `DECISIONS.md` 040/041, ADR-041, `IMPLEMENTATION_PLAN.md` M2, `docs/multi-backend-progress.md`,
`docs/multi-backend-r11-instrumentation.md`, and the actual Proxy spool / Core consumer sources.

## 1. Scope and honest claims

M2 is **observation only**: Guard attaches one TC program to one configured interface, copies bounded payload bytes to userspace, normalizes them into the
*existing* `hydra.proxy.v1.Event` shapes, and hands them to Core with explicit source, coverage and loss. No verdicts, blocking, mirroring or strict semantics.
Supported topology is **one IPv4 unicast local service on one veth inside an isolated netns**, still listening on its **original TCP/UDP ports** (Guard adds no
listener). Docker/bridge/DNAT, loopback, IPv6, link-local, broadcast and multi-interface services are refused **in code** (§8); any `inspection_mode != observe`
is refused at apply time. M1 already **rejects** a rule whose `service_ids` span Proxy and Guard (`hydra-filter-engine` compile), so a mixed-scope rule never
sits pending — M2 keeps that.

## 2. Toolchain and artifact boundary (local builds authorized)

Local BPF building is a **dependency prerequisite**, not an off-host build host. Verified APIs (docs.rs, 2026-12-01): **aya 0.16.0** (`Ebpf::load`,
`SchedClassifier::{attach, query_tcx, take_link}`, `TcAttach::{Tcx, Netlink, Auto}`, `TcAttachType`, `maps::RingBuf`, kernel ≥ 5.8); **aya-ebpf 0.3.0**
(`TcContext::{data, data_end, len, load_bytes}`, `RingBuf::reserve`, `Array::get`); **aya-build 0.2.1** (`build_ebpf`). Aya uses a **stable userspace** crate
plus an **isolated pinned nightly** (`rust-src`) + `bpf-linker` (prebuilt musl tarball → `$HOME/.local/bin`). `ebpf/hydra-ebpf` is **standalone** (own
`[workspace]`, `no_std`, `no_main`, `bpfel-unknown-none`, own `rust-toolchain.toml`), **not** a workspace member: `cargo build/test/clippy --workspace` never
invokes nightly and needs no root or BPF toolchain. `scripts/build-ebpf.sh` resolves `bpf-linker` from `$HOME/.local/bin` (or `PATH`), builds into `target/ebpf`
(gitignored) and emits `target/generated/hydra-ebpf/guard-ebpf.o` + `.sha256`; workspace `rust-toolchain.toml`, `Cargo.lock` and `/usr` stay untouched. Guard
embeds the object only with `--features kernel`, else `KernelSource::Unavailable`; team1 has no Rust/clang, so it ships inside the binary and `sha256` + commit
+ pin is the artifact identity. **The build agent remains sole Cargo owner.**

## 3. ABI, coverage semantics (`crates/hydra-ebpf-common`) and kernel program

`no_std`, zero deps, `#![forbid(unsafe_code)]`, `#[repr(C)]`: `ABI_VERSION = 1`, `MAX_SCOPES = 32`, `SCOPE_WORDS = 4`, `MAX_CAPTURE_BYTES = 128`.
`CaptureHeader` (80 B, align 8): `abi_version u16`; `kind`, `transport`, `direction`, `family`, `tcp_flags`, `reserved` `u8`; `ifindex u32`; `src_port`,
`dst_port` `u16`; `src_addr`, `dst_addr [u8;16]`; `seq`, `ack u32`; `captured_len`, `original_len`, payload offsets, `payload_len` `u16`; `timestamp_ns u64`;
`cpu`, `reserved2 u32`. `CaptureEvent { header, bytes: [u8; 128] }` is the 208 B ring record. The crate exposes **primitive wire arrays** and a safe
`decode(&[u8])`, never `unsafe impl Pod` (Aya implements it for primitive arrays), so no unsafe is needed outside the kernel crate (§11). `decode` rejects wrong
length, `abi_version` mismatch, unknown `kind`/`transport` (6|17)/`direction` (1|2)/`family` (4|6), `ifindex == 0`, port `0`,
`captured_len > MAX_CAPTURE_BYTES`, `original_len < captured_len`, offsets outside `captured_len`, non-zero `reserved`, bad IPv4 `addr[4..]`;
`scope_words(..) -> [u64;4]` is the **single** encoder and matcher. **Coverage comes from lengths, never from "we captured something":** a record is `truncated`
iff `payload_offset + captured_len < original_len`, and a direction is `complete_for_scope` only when the flow start was observed, no gap exists, **and no
record there was truncated**. A 128 B preview of a larger packet or long TCP stream is `partial` with `truncated_bytes`, so completeness needs a payload that
fits the preview (§9 uses a 4-byte `PING`). A **zero-length UDP datagram** (`original_len == payload_offset`, `captured_len == 0`) is *complete*, not a gap;
zero captured bytes with a larger payload is truncation. Partial data never yields a definitive negative. Kernel side: two `SchedClassifier` programs
(`tcx/ingress`, `tcx/egress`): Ethernet (14 B) → optional VLAN tag → IPv4/IPv6 → IPv4 non-first fragment counted `unsupported_shape` and returned `TC_ACT_OK` →
TCP/UDP ports, looping over `SCOPES` up to `SCOPE_COUNT`. No regex, Python, WASM or protocol parser; no decisions; always `TC_ACT_OK` (M4 adds the decision
map). Maps (configured caps): `SCOPES: Array<u64,128>`, `SCOPE_COUNT: Array<u32,1>`, `EVENTS: RingBuf` 1 MiB, `COUNTERS: PerCpuArray<u64,8>` (packets, scope
hits, reserve failures, decode rejections, truncations). Capture: reserve one `CaptureEvent`, `load_bytes(payload_offset, ..)` for
`min(payload_len, MAX_CAPTURE_BYTES)`, set `captured_len`, `submit`; a failed reserve increments `reserve_failed` and drops only that record. The 208 B event +
80 B header must fit the 512 B BPF stack; fallback is a scratch `PerCpuArray`.

## 4. Attach: probed TCX, no pin, cleanup proven by test

M2 attaches with **TCX** (`TcAttach::Tcx { attach_type, order }`), not a classic clsact/netlink filter: TCX exists since **Linux 6.6**
(`BPF_TCX_INGRESS`/`BPF_TCX_EGRESS` bpf_link; `tcx_link_release` detaches on link release), needs **no qdisc** (Guard never calls `qdisc_add_clsact` on a real
interface) and is fd-owned. 6.6 is accepted as the minimum **only because it is probed**: Guard creates and immediately drops a TCX link on the target
interface, records `tcx_probe` in `GuardStatus`, and refuses older or unprobeable kernels with `unsupported_kernel` instead of installing a persistent netlink
filter. Guard **must not pin** the link (`take_link` + pin defeats fd lifetime). Lifecycle: probe → validate scope (§8) → attach ingress/egress → detach on
shutdown. `state/attachments.json` is **diagnostic only**, and **no boot-id "auto cleanup" is claimed**. "`SIGKILL` leaves no attachment" is an **acceptance
gate** (`bpftool net` before/after on team1, task D), reported `cleanup_verified = false` until measured; **NOT RUN** here.

## 5. Userspace capture: identity and reassembly

One Tokio task drains `RingBuf` via `AsyncFd` (no busy-spin), decodes with the ABI crate, feeds `capture/` → `flows/`. Flow key
`(ifindex, family, transport, local_addr, local_port, remote_addr, remote_port)`, local side = the configured service endpoint. `generation: u32` increments on
a new TCP SYN without ACK for a closed/expired tuple, on FIN/RST completion and on idle expiry (UDP: idle bucket), so tuple reuse yields a new flow.
`flow_id = UUIDv5(GUARD_FLOW_NS, instance_id ‖ epoch ‖ key ‖ generation)`, `event_id = UUIDv5(GUARD_EVENT_NS, epoch ‖ sequence)` keep replay idempotent. TCP
reassembly per `(flow, direction)` keeps `next_seq` plus a bounded out-of-order map (≤32 segments, ≤64 KiB per direction, ≤256 flows, global byte cap), trims
retransmitted/overlap, and on an unfillable gap emits `EventLoss{first,last}` and marks `gap`; UDP keeps datagram boundaries, zero-length included. Each
`CaptureMessage` carries `state = PARTIAL|INCOMPLETE|OPAQUE`, `entire_parse = false`, a bounded `reason`, and an additive
`optional CaptureCoverage coverage = 35` on `CaptureMessage` (fields end at 34; absent = unspecified, proxy bytes unchanged) carrying the five-state value,
`truncated_bytes` and `records_truncated`.

## 6. Durability: one shared spool, and M2 acceptance waits for it

`SPEC.md` §8/§9 require source-aware **durable** commit and reconnect with Core ACK only after the SQLite commit. **The spool extraction is approved as M2 work;
M2 acceptance waits for the durable shared path.** Proxy and Guard are the two concrete producers; **Core never spools** — only the durable consumer, and **only
Core owns SQLite**. Raw capture history stays on the producing data plane; Core indexes metadata with a stable `(backend, epoch, instance)` identity and
explicit bounds/loss. The epoch is the key; the stored instance column names the latest serving
instance for that epoch, not per-batch history (see DECISIONS044 review-round-2 addendum).

- **Actual r11 primitives.** `CaptureSpool` exposes `open`, `open_with_observer`, `try_admit`, `replay`, `tail`, `ack`, `status`, `epoch`, `loss`,
  `range_state`; the observer surface is `SpoolObserver { wants, observe }`, `SpoolStage { AdmitAttempt, Admitted, Dropped, Assigned, Durable }`,
  `SpoolObservation<'_>` and `SpoolTraceIdentity`, all full-width `u64` (`ordinal`, `generation`, `revision`, `sequence`, `state`). `wants(flow_id)` runs
  **before** any identity clone, so the default path (no observer) allocates nothing and stays inert.
- **Stage meaning and the race.** `AdmitAttempt` is emitted at `try_admit` entry after `wants`/identity extraction and **before** the
  size/poison/halt/quota/channel checks — an attempt, not a success. `Admitted` is emitted **only after** the channel `try_send` returns `Ok`, never for a
  refusal. `Assigned` carries the writer's real sequence; `Durable` only after segment `sync_data()` **and** `save_state()` succeed; a newer revision clears the
  previous timeline, a delayed older one is ignored. The writer can assign and even fsync before the post-send `Admitted` callback runs, so
  `AdmitAttempt..Admitted` is the **queue-admit range** only — never durable latency, never subtracted from `Assigned`; `Admitted` after `Assigned` is normal.
- **Observer stays pure; seam is mechanical.** The spool has no `inspection`/crate-root dependency; `apps/hydra-proxy/src/app.rs` holds the only
  `ProbeSpoolObserver` adapter. `hydra-capture` re-exports `SpoolObserver`, `SpoolObservation`, `SpoolStage`, `SpoolTraceIdentity` with `CaptureSpool`,
  `CaptureSpoolConfig`, `AdmissionOutcome`, `SpoolStatus`, `LossSnapshot`, `RangeState`, `Gate`. Move `mod.rs` (1 017), `admission.rs` (335), `format.rs` (618),
  `loss.rs` (171), `recovery.rs` (514), `segments.rs` (233), `state.rs` (758), `writer.rs` (1 167), `tests.rs` (2 463); deps stay `anyhow`, `hydra_wire`,
  `prost`, `serde`, `serde_json`, `sha2`, `std`, `tokio`; `pub(crate) mod tests` → `#[cfg(test)] mod tests`. Proxy repoints ~10 production call sites plus four
  test modules; **all 2 463 test lines move with import paths only**.
- **Invariants and honesty.** fsync-before-publish, single-writer sequences, epoch identity, definitive gap proof, ACK-after-commit floor, quarantine/recovery;
  Proxy's `capture_protocol_version`, path hash, `durable_seq`, `acked_floor`, `degraded`, `halted`, `resumes` keep names and values. Guard
  `capture_sequence = 0` may exist only internally for tests, never advertised as completed/`applied` nor accepted as M2 evidence. No silent loss policy: any
  deviation is recorded in `DECISIONS.md` first. `GuardStatus` keeps `applied_revision` separate from capture health (`durable`, counters, loss reasons).

## 7. Contracts and Core ingestion (reuse the real consumer, no fork)

`contracts/hydra/guard/v1/guard.proto` (package `hydra.guard.v1`) imports `hydra/proxy/v1/proxy.proto`; `GuardControl.GetStatus -> GuardStatus` is the only new
message. `ApplyServiceSnapshot(..) -> ApplyResult` reuses proxy `ServiceConfig.backend` field 11 (added by M1); `AckCapture(..) -> AckCaptureReply` reuses proxy
types with `proxy_epoch_id` documented as the **source** epoch (historical name, not renumbered); `GuardTelemetry.StreamTelemetry(..) -> stream EventBatch`
reuses proxy `Event`/`EventBatch`. No new event message, no renumbered copy, no empty `GuardDiagnostics`. `GuardStatus` adds instance id, epoch, `durable`,
`tcx_probe`, `cleanup_verified`, ABI version, object sha256, attachment state, applied revision, capture health, counters and loss reasons; `proxy.proto` field
numbers stay frozen apart from `CaptureMessage.coverage = 35`.

Core already has the consumer to reuse, not fork: `CaptureConsumer` + `Writer`, the `CaptureAck` trait, `drain_ready` coalescing at most **64 already-admitted
batches / 256 events** (also bounded by reorder-window capacity), and `commit_chunk`, which commits rows + loss aggregates + `capture_ack` in one transaction
and **only then** ACKs. Epoch change is an explicit `spool_epoch_change` loss; `capture_sequence = 0` is ingested for visibility but never advances the cursor;
a gap is committed only on definitive spool proof; overflow commits the contiguous prefix then requests an explicit resync. M2 adds a `CaptureSession` seam
(`readiness() -> CaptureReadiness` carrying the resolved `CaptureSource`, `open() -> Streaming<EventBatch>`) and a source-specific `CaptureAck` over `GuardControl.AckCapture`; the Proxy adapter keeps
today's behaviour and dedupe/reorder/gap-proof/commit-then-ACK/resync stay in the one consumer. Readiness and producer
identity are one observation: a ready Guard that advertises no `instance_id` is rejected fail-closed, the Guard's
advertised id is stamped onto its committed batches (bounded to 128 characters), and the Proxy source keeps its current
empty id. `capture_source` remains one row per epoch naming the latest non-empty serving instance, not per-batch history;
see the DECISIONS044 review-round-2 addendum. r11 timing metadata is **diagnosis only, no budget/worker/gate
change**: epoch-scoped constituent groups with interval-coverage proof, so a merged range is reported only when deliveries tile `first..last`, else the bound is
cleared rather than presented as a counterfeit partial range; M2 neither depends on it nor changes it. `RecordEncoder` stays per SQLite connection and reuses
the existing codec; Guard never depends on Core.

`migrations/` ends at `0030_backend_instances.sql`, so the next free number is **0031** (re-check for new user files first); `0031_capture_source.sql` adds
`capture_source(epoch PK, backend_kind, instance_id, first_seen_ms, last_seen_ms)` with existing epochs backfilled as `proxy` and `capture_ack` staying
epoch-keyed. `/system/backends` reports `backend_instances` plus a live Guard probe: Guard desired state stays **pending** until a real Guard applies, and an
absent Guard is "not installed", never a fabricated connected backend.

## 8. Topology refusals are code, not prose

The real path is `Backend::validate()` → `GuardBackend::validate()` in `crates/hydra-domain/src/backend.rs`, plus `ServiceSnapshot::validate()` →
`validate_guard_service()` in `crates/hydra-domain/src/lib.rs`; those already reject empty names, unspecified/multicast addresses, port `0`, missing/unavailable
modes and duplicate Guard scope. M2 **extends the same function** (no parallel validator) with typed codes: `is_loopback()` → `unsupported_topology_loopback`;
`is_link_local()`/`is_broadcast()` → `unsupported_address`; `interfaces.len() != 1` →
`unsupported_topology_interfaces` (`MAX_GUARD_INTERFACES = 8` stays the future bound); unknown `inspection_mode` → `unsupported_mode`. Guard re-runs it before
attach, returns `ApplyResult{applied:false, error_code}` and never widens scope. Tests: one per refusal plus the accepted single-veth IPv4 shape, through the
production function.

> **Superseded (2026-12-11, DECISIONS059):** the planned `IpAddr::V6` →
> `unsupported_address_family` refusal was implemented the other way — IPv6
> unicast endpoints are accepted for INLINE enforcement (the nft selectors and
> the kernel scope ABI are family-aware), while IPv6 OBSERVE is refused with
> `capture_unavailable_for_family` because the kernel capture classifier emits
> IPv4 frames only. The remaining codes are unchanged.

## 9. Smallest runnable slice, acceptance, and non-overlapping task split

Slice: netns `hydra-mb-lab`, veth `10.213.77.0/30`; the acceptance harness runs **two sequential single-service cases** (TCP then UDP), each with one Guard service
on one interface, `observe`: TCP `10.213.77.1:21080/tcp`, UDP `10.213.77.1:21090/udp`; each case's client sends a 4-byte `PING`. Acceptance: the client receives
**byte-identical** `PING` on the **original port** in each case; Core shows the case's `CaptureMessage` rows labelled `source=guard`
with `coverage=complete_for_scope` (only because the payload fits the preview); one zero-length UDP datagram is stored as complete, not a gap; a 2 KiB TCP
payload reports `partial` + `truncated_bytes` and no verdict; saturation raises loss counters while the service still answers; `kill -9` leaves `bpftool net`
empty and the service answering. **Privileged checks are NOT RUN until executed on team1.**

Four non-overlapping owners, each landing real code (no empty crates, no fake `applied`, no planning-only placeholder): **A — kernel ABI + object:**
`crates/hydra-ebpf-common`, `ebpf/hydra-ebpf`, `scripts/build-ebpf.sh`; accepts ABI/decode/coverage tests and an artifact `sha256` verified on an authorized
host. **B — Guard userspace:** `apps/hydra-guard` config/capture/flows/telemetry/grpc/state/security, `KernelSource::Unavailable` by default; accepts
normalize/reassembly/coverage/topology tests. **C — shared spool + Core wire:** `crates/hydra-capture`, `migrations/0031`, `proxy_client/capture.rs`,
`infrastructure/backends`, ingest/repository; accepts Proxy unchanged, source-aware commit-then-ACK and the moved spool tests. **D — remote isolated test:**
team1 netns, TCX probe, byte-identity, `SIGKILL` cleanup; accepts an evidence record, **NOT RUN** until executed. Order: A,B → C → D; A and D are privileged.
The 128-flow load gate and any throughput/latency/RSS figure remain **NOT RUN**.

## 10. Generated protobuf: Option A, already recorded

DECISIONS041 and ADR-041 §11 accept the repository-relative `<repository>/target/generated/hydra-wire`, exported through `cargo:rustc-env=OUT_DIR`
(DECISIONS040), as the implementation of the spec's `OUT_DIR` intent — a documented deviation, not an open conflict. Binding: `guard.proto` is compiled by the
**same** `hydra-wire` build into the **same** directory with the same staging-dir + atomic-rename publishing and exported `OUT_DIR`; `proxy.proto` keeps its
canonical path, package, field numbers and generated output; no codegen rewrite, no hand-edited generated code; never run two builds of **different revisions**
of one checkout concurrently there. `check-contracts.sh` compiles both protos with `--include_imports`; `check-architecture.py` asserts both canonical paths and
no app-local copy.

## 11. Crates, files, feature dependencies, and the unsafe audit

Members: `crates/hydra-ebpf-common`, `crates/hydra-capture` (§6), `apps/hydra-guard`; standalone (not a member): `ebpf/hydra-ebpf`. Files: root `Cargo.toml`
(members + `exclude = ["ebpf/hydra-ebpf"]`), the three crates, `ebpf/hydra-ebpf/*`, `scripts/{build-ebpf.sh,check-contracts.sh,check-architecture.py}`,
`contracts/hydra/{guard/v1/guard.proto,proxy/v1/proxy.proto}`, `crates/hydra-wire/{build.rs,src/lib.rs}`, `crates/hydra-domain/src/backend.rs`,
`apps/hydra-guard/src/*` with its module split, `apps/hydra-core/src/infrastructure/{proxy_client/capture.rs,backends/*}`,
`apps/hydra-core/src/modules/traffic/{ingest/, repository.rs}`, `migrations/0031_capture_source.sql`, Proxy rewrites, `config/guard.example.toml`, docs.

| Unit | Depends on | Build gate |
|---|---|---|
| `hydra-ebpf-common` | `no_std` types only | always built |
| `ebpf/hydra-ebpf` | ABI + aya-ebpf | standalone, pinned nightly |
| `hydra-capture` | `hydra-wire` + serialization | always built |
| `hydra-guard` | domain, wire, filter-engine, ABI, capture | `--features kernel` adds Aya |

**Unsafe policy, stated honestly.** Workspace `unsafe_code = "forbid"` stays. `hydra-ebpf-common` adds `#![forbid(unsafe_code)]` and avoids `unsafe impl Pod`
via primitive arrays + safe `decode`; `hydra-capture` and `hydra-guard` forbid it too. Only `ebpf/hydra-ebpf` may carry a **narrow, documented** exception for
the Aya/kernel boundary, reviewed in isolation; there is **no workspace-wide weakening**. **GAP:** `hydra-protocol-sdk` and `hydra-protocol-runtime` do **not**
inherit `[lints] workspace = true` and contain no `unsafe` token today (`wasmi` is a dependency, not our code). Do **not** blind-add `forbid`: first audit
whether the WASM ABI legitimately needs `unsafe`; if not, add the inherit (baseline #5); if it does, record a narrow allow with rationale and a test. That audit
is a recorded pre-M2 decision, not a claim that only the kernel crate may ever use `unsafe`.

## 12. Deferred, recorded decisions, and the gate

**Deferred:** decision map, packet-local literal match, drop (M4); netlink/clsact fallback with qdisc ownership (M4, only if TCX is unprobeable); stream
regex/checkers, SHADOW verdicts, badges (M3); independent mirror sink (M5, diagnostics only, no Core packet path); strict gate (M6, STRICT_RESPONSE unavailable
until real first-response/session/fault tests); Docker/bridge/DNAT, IPv6, multi-NIC, dedupe (post-M2). **Recorded, nothing open:** spool extraction approved
with acceptance gated on the durable path; live-only internal/test only; Option A codegen; TCX 6.6 by probe plus a real `SIGKILL` gate; topology refusals in
code; mixed-backend-scope rules already rejected; SDK/runtime lint audit before any `forbid` claim. **Gate:** r10 FAILED 35.19 s vs 15 s median; r11 built and
measurement-only with team1 timing pending; Gate 3, the 128-flow load gate, throughput and whole-machine 2 GiB remain **NOT RUN / NOT PASSED**. M2
implementation, build, SSH and runtime stay blocked; this document claims no implementation.
