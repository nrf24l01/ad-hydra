# Guard userspace implementation (M2, OBSERVE slice)

**Status:** real userspace implementation landed in `apps/hydra-guard`; local
static checks and pure unit tests pass. **Runtime, privileged and network checks
were NOT RUN** (see §6). This document describes what the code actually does and
what it does not claim.

Scope: `hydra-guard` is an optional Linux data plane. This slice is **OBSERVE
only**; it never enforces, never blocks, never forwards and never alters a
service response. The default deployment remains Core plus one data plane.

## 1. Module map (actual files)

```text
apps/hydra-guard/src/
├── main.rs              CLI, logging, signal → app::run
├── lib.rs               public composition, build/capture versions
├── app.rs               lifecycle: config → socket → state → spool → gRPC
├── config/
│   ├── mod.rs           TOML/JSON load, bounds, example-config test
│   └── scope.rs         capability/topology gate + packet→service index
├── capture/
│   ├── mod.rs           ABI record normalization, bounded ring drain
│   ├── task.rs          the daemon capture loop (ordered, bounded, cancellable)
│   ├── supervisor.rs    capture lifecycle: start/replace/detach, scope cutover
│   ├── kernel.rs        honest default `UnavailableKernel`; ABI decode
│   ├── kernel/aya.rs    TCX attach/scope/ring  (`--features kernel`, NOT COMPILED here)
│   ├── mirror_adapter.rs nonblocking capture→mirror enqueue
│   └── mirroring/       mirror peer's engine (untouched by this owner)
├── flows/               flow identity, coverage, TCP/UDP tracking
├── history/             Guard-owned bounded raw-preview store
├── inspection/          mode gate + supported-mode advertisement
├── enforcement/         mode/attach contract, apply+rollback manager
├── telemetry/           canonical-event encode, durable spool, pipeline
├── grpc/                GuardControl / GuardTelemetry / GuardDiagnostics
├── state/               persisted last-known-good, applied revision, ids
└── security/            protected UDS bind + peer-uid authorization
```

No `utils.rs`/`handlers.rs`/`common.rs` catch-all exists. Guard has **no SQLite**,
no migration and never imports `hydra-core`.

## 2. What is implemented and tested

| Area | Behaviour | Evidence |
|---|---|---|
| Config | TOML+JSON, unknown keys rejected, every bound validated, checked-in example parsed by a test | `config::tests::*` |
| Topology | one unicast service on one interface: IPv4 OBSERVE or INLINE, IPv6 INLINE only (kernel capture is IPv4-only); loopback/link-local/broadcast/multicast/v4-embedded/IPv6-OBSERVE/multi-interface refused with typed codes | `config::scope::tests::*` |
| Modes | `observe` accepted; `shadow`/`fast`/`strict_response`/unspecified refused, never downgraded | `inspection::tests::*`, `grpc::snapshot::tests::*` |
| Flow identity | deterministic UUIDv5 over instance+epoch+tuple+generation; stable on replay | `state::ids::tests::*` |
| Flow tracking | SYN start, retransmit ignore, overlap trim, bounded out-of-order (32/64 KiB), proven gap loss, FIN/RST close, idle expiry, tuple reuse → new generation, 256-flow bound | `flows::tests::*` |
| Coverage | five states separate from parse state; only `complete_for_scope` is definitive; zero-length UDP is complete, truncated preview is partial | `flows::coverage::tests`, `flows::tests`, `telemetry::encode::tests` |
| ABI decode | real `hydra-ebpf-common` decoder; rejects wrong version/length/ifindex/transport; exact truncated byte count | `capture::tests::*` |
| Capture loop | ordered publish (opened before messages), bounded drain, idle tick, explicit loss counters, cancellation between batches | `capture::task::tests::*` |
| Durability | every event admitted to the shared spool without awaiting; producer sequence cleared; replay yields identical event ids; mirror failure cannot affect capture | `telemetry::tests::*`, `capture::task::tests` |
| History | Guard-owned bounded preview store; zero-length found, expiry/eviction explicit, ACK does not erase | `history::tests::*` |
| Apply/rollback | applied revision only after real maps+links; failure restores last-known-good or reports degraded; objectless build refuses | `enforcement::manager::tests::*`, `state::runtime::tests`, `capture::kernel::tests` |
| gRPC | honest status on objectless build, refused apply, ACK/telemetry/diagnostics failed-precondition without capture, provenance validated, no fabricated flow history | `grpc::tests::*` |
| Socket | one UDS, 0600/0660 only, peer-uid authorization, bounded connections, no TCP | `security::tests::*` |
| Mirror seam | one normalized observation, nonblocking enqueue, completeness mapped without upgrading `unknown` | `capture::mirror_adapter::tests`, `telemetry::tests` |

Local result: **all Guard-owner modules pass** in an isolated compile harness
(`cargo test`, ordinary build and `--features kernel`, no root/BPF/interface):
`config`, `flows`, `capture::{task,supervisor,kernel,mirror_adapter,tests}`,
`telemetry`, `history`, `enforcement`, `state`, `security`, `inspection`, `grpc`
— **249 tests, 0 failures** (the mirror peer's `capture/mirroring/**` tests are
included). `cargo clippy --all-targets -- -D warnings` is clean for both feature
sets; `rustfmt --check` is clean. The delta re-review (C1, I1–I4) is addressed in
`docs/guard-userspace-review-response.md`.

## 3. Default build vs `--features kernel`

* **Default build (what ships unless explicitly requested).** No BPF object,
  no Aya, no nightly toolchain, no root. `KernelSource` is `UnavailableKernel`:
  `GuardStatus.kernel_available = false`, `tcx_probe = UNSUPPORTED`, no
  attachment row, and `ApplyServiceSnapshot` returns
  `applied=false, error_code="kernel_unavailable"`. There is **no fake applied
  revision**.
* **`--features kernel`.** Adds Aya 0.16 + the object built by the kernel peer
  (`target/generated/hydra-ebpf/guard-ebpf.o`). The adapter verifies the
  embedded SHA-256 against an optional operator pin, publishes the scope through
  the shared `hydra-ebpf-common` encoder, probes TCX by creating and immediately
  dropping one ingress link, then attaches exactly one explicit TCX ingress and
  one explicit TCX egress link with `LinkOrder::last()`. Links are fd-owned,
  never pinned; `take_link` keeps lifetime in the process. A real attach is
  refused unless a probe succeeded on that boot. No qdisc, netlink, routing,
  firewall or link-pin call exists.
* **Kernel-feature compile status: COMPILED in the isolated harness** against
  Aya 0.16 and the published object/ABI (both build variants: 224 tests, clippy
  clean). Runtime load/verifier/attach and `SIGKILL` detachment remain **NOT
  RUN**; they require the authorized team1 VM. The Aya loader is load-once
  (`AlreadyLoaded` is success) and the returned `Attachment` owns both link fds.

## 4. Contracts and ownership

Guard's gRPC surface is the integration peer's `contracts/hydra/guard/v1/guard.proto`
(`GuardControl`, `GuardTelemetry`, `GuardDiagnostics`), compiled by `hydra-wire`
into `hydra_wire::guard`. Guard reuses the folded `ApplyServiceSnapshotRequest`,
`ApplyResult`, `Event`, `EventBatch`, `AckCapture*`, `GetCaptureBody*`, and
`CaptureMessage.coverage = 35`; nothing is cloned or renumbered. The mirror
messages come from the same generated module. Guard does not create an app-local
proto.

Guard writes to the shared durable spool through `hydra-capture`'s public API;
the spool extraction and Core ingestion belong to the integration peer. Core
alone owns SQLite.

## 4.1 Peer seams now wired (not stubs)

* **Kernel (peer A, frozen).** `--features kernel` loads the published
  `guard-ebpf.o`, verifies the pinned SHA-256, probes TCX by creating and
  dropping one ingress link, publishes `SCOPE_COUNT = 0 -> SCOPES[0] -> count`
  in the documented order, attaches `guard_ingress`/`guard_egress` as explicit
  TCX links, and drains `EVENTS` through `AsyncFd`. Teardown sets
  `SCOPE_COUNT = 0`, drops both link fds, then the object. Nothing is pinned.
  Program, map and teardown names/order come from
  `docs/guard-kernel-implementation.md`. Attach is refused unless the probe
  succeeded on that boot; `kernel_available` is a real load result, never
  inferred from `uname`.
* **Mirror (peer D, frozen).** Trusted collectors are configured in
  `[mirror_trust]` (`config/guard.example.toml`): private Unix socket owner/mode
  or explicit lab loopback metadata-only. Remote HMAC/TLS is rejected with a
  typed code by the domain, never downgraded to plaintext. Guard's own collector
  tuple is labelled `MirrorOrigin::Mirrored`; a real-engine test proves the
  recursion guard drops it. `GuardControl.ApplyMirrorSnapshot` converts the
  wire snapshot with `hydra_wire::mirror::snapshot_from_wire`, applies it to
  `MirrorEngine::apply`, and reports the engine's own applied revision.
  `GetMirrorStatus` returns the engine's bounded status. The capture pipeline
  hands each normalized observation to `MirrorEngine::try_enqueue` through
  `EngineMirror`, once, nonblocking, after durable admission. Guard's own
  collector tuples are labelled `MirrorOrigin::Mirrored`, so the engine's
  recursion guard drops them; TCP collector tuples are additionally excluded by
  the engine's allowlist check. The trusted allowlist comes from
  `mirror_trust` in Guard config; a Core snapshot can narrow it but never widen
  it. Mirroring defaults off and never touches service/filter state.

The root workspace now lists `apps/hydra-guard` and `crates/hydra-ebpf-common`
(integration owner). This owner did not run a root-workspace build: the
integration owner compiles the whole workspace once all peer sources freeze.
See `docs/guard-userspace-review-response.md` for the fix-by-fix response to the
independent component review (B1–B11 and the Important findings).

## 5. Installation (authorized host only)

See `deploy/systemd/hydra-guard.service` and `config/guard.example.toml`.
Guard needs exactly `CAP_BPF` and `CAP_NET_ADMIN`; Core/UI never hold them.
Required kernel: Linux 6.6+ for TCX (probed at runtime, never assumed from
`uname`). No service port changes: Guard observes in place.
Inline enforcement requires `[capture].enabled = true`: the inline engine's
rule coordinator and checker pool are built with the capture pipeline, and
the combination is refused in config validation otherwise.

## 6. Honest verification status

**NOT RUN** (each requires the authorized team1 VM or a privileged job):

* Real TCX attach, capability probe on an actual kernel (kernel 6.8 host is
  >= 6.6 but TCX attach is still unproven there), and scope map publication
  against a live interface.
* `SIGKILL` TCX auto-detachment (`cleanup_verified` stays `false`; `bpftool net`
  before/after is an acceptance gate). The team1 capability preflight is
  documented in `docs/team1-guard-capability-preflight.md`; **no attachment was
  created there**.
* Byte-identical original-port service response, small/large/empty samples,
  saturation loss, Core reconnect/replay/ACK.
* Mirror off/on with an approved collector, slow/full/unavailable sink,
  disable-while-active, dedupe and recursion.
* Anything about throughput, latency, RSS or a 2 GiB whole-machine bound.

Not claimed: STRICT_RESPONSE, SHADOW or FAST behaviour; packet-level enforcement;
mirror forwarding or response substitution; a complete flow table beyond the
256-flow bound; any durability guarantee that survives power loss.

## 7. Python-decided INLINE verdicts (2026-12-12, honesty amendment)

A `filter_type: python` enforce rule on an INLINE scope is decided by the
bounded Python checker pool (`[capture.python]`), not by the regex engine.
The honesty contract for such scopes is:

* **First-packet enforcement is bounded by the checker deadline, not
  instantaneous.** The queued packet is held in the kernel NFQUEUE while the
  pool runs the program; the verdict (Match action, or `Unknown` → the rule's
  `inspection.on_error`) applies after the checker completes or the deadline
  (`capture.python.deadline_ms`, default 20 ms) expires. Python-governed
  scopes therefore never claim sub-deadline first-response enforcement, and
  queue overflow while packets are held stays counted (`queue_overflow`).
* **Every Unknown is counted, never silent.** No program, busy pool, timeout
  and missing pool fold into one `Unknown` outcome, applied as fail-open
  (`allow`) or fail-closed (`deny`) per rule and counted on
  `checker_fail_allow` / `checker_fail_deny` (additive `guard.proto` fields
  11/12). A fail-open is a visible counter, not a quiet accept.
* **Terminal regex decisions win.** An explicit Allow or a regex Drop the
  packet path can enforce ends evaluation before the checker runs; python
  only decides when regex made no terminal decision.
* **Program updates are live.** Core owns source and audit. Guard validates
  candidates in a fresh sandbox, atomically replaces the file and reports its
  SHA-256. Core repairs drift even with no rule revision change. Each worker
  selects the module by rule ID; the 16-entry cache checks inode and file times.
  The installer sets 250 ms because the configuration default of 20 ms can miss
  cold starts. Saturation at the new setting is **NOT RUN**.
* **Contract.** A frame contains a versioned JSON envelope (≤4 KiB), NUL and
  payload (≤1 MiB) after one big-endian length. Handler precedence is raw,
  HTTP, history; only `raw_filter` is active. `DROP` matches and `ACCEPT`
  continues; a partial negative is unknown. A `0x02` reply carries a bounded
  reason. Save checks syntax, duplicate/missing handlers, signature and
  obvious invalid returns without inventing packets. Data-dependent bad
  returns are runtime failures. See [authoring](CONFIGURATION.md#create-a-python-filter).

Live matrix evidence: `docs/guard-live-lab-check.md`, session addendum
2026-12-12; decision record DECISIONS060.

> **Updated 2026-12-12 (proxy removal).** Guard is the only data plane since the proxy plane was deleted product-wide (see `DECISIONS.md` 061); this document's Guard content is current.
