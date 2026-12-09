# Guard userspace — independent component review (C1/I1–I4 delta)

Date: 2026-12-04. Read-only delta re-review of the frozen repair in
`docs/guard-userspace-review-response.md` against the actual
`apps/hydra-guard/**` source. No root workspace build, codegen, test run, socket,
listener, capture, network, eBPF load/attach, SSH or Git write was performed. This
file is the only repository write.

**Verdict: APPROVE_COMPONENT (source review).** C1 and I1–I4 are fixed in the real
production code, the low-cost residuals are addressed, and the new regressions
drive the real handler → supervisor → pipeline → spool → diagnostics path. Six
non-blocking residuals remain (N1–N6); none breaks capture, mislabels the durable
stream beyond a bounded window, or fakes applied state. Root integration and every
privileged/runtime check are **NOT RUN**, and nothing here approves the kernel
object.

## 1. Scope and method

- Reviewed the frozen response and the actual source under
  `apps/hydra-guard/src/**` **except** `src/capture/mirroring/**` (mirror owner's
  frozen, currently moving module; separate review).
- Verified the lifecycle transition, status wiring, state, and the specific tests
  the response cites, plus the Aya 0.16 installed source for token/link semantics.
- The owner-reported isolated result (249 default + 249 kernel, clippy/fmt clean)
  is treated as **compile/unit evidence only**. A test-attribute count over
  `apps/hydra-guard/src` gives 157 non-mirroring + 92 mirroring = 249, which is
  consistent with the claim, but I did not re-run the suite.
- I reuse the prior review's architecture findings (B1–B11, C1, I1–I4) rather than
  re-deriving them. Only the delta and its regression surface are re-assessed.

Reviewed source hashes are in Appendix A. They match the response's owned-file
list exactly.

## 2. C1 — fixed

**Source.** `supervisor.rs:290-293` creates `let task_token = self.shutdown.child_token();`
and passes it to `spawn_capture`, which stores that same token in
`CaptureHandle.shutdown` (`supervisor.rs:377-424`). `CaptureHandle::stop`
(`supervisor.rs:49-61`) cancels only that handle token. `CaptureSupervisor::shutdown`
(`supervisor.rs:347-355`) cancels the parent first and then joins the current task.
There is no other `cancel()` or `stop()` call in the crate (checked).

**Semantics.** tokio-util 0.7.20 `child_token()` returns a child node; cancelling a
child does **not** cancel the parent, while cancelling the parent cancels every
child (tokio-util `cancellation_token.rs:167, 204-221`). A detach therefore stops
one task without poisoning later applies, and process shutdown still terminates a
live child even if the handle is replaced.

**Regression quality.** `capture/supervisor/tests.rs:253-287`
(`apply_after_detach_starts_a_fresh_capturing_task`) does apply PING → empty →
apply PONG and asserts both payloads are durable. `grpc/tests.rs:575-663`
(`apply_captures_again_after_a_detach`) does the same through the **real**
`apply_service_snapshot` handler and then reads the PONG back through the real
`get_capture_body`. Both would fail on the pre-fix source (the second task's token
was already cancelled). This is a genuine behavioural regression, not a unit stub.

## 3. I1 — fixed

**Source.** `apply_inner` takes `self.inner.lock().await` at `supervisor.rs:188`
and holds it through `detach_locked`/`teardown_locked`, the availability check,
interface resolution, `single_attach`, `probe`, `apply_plan`, `take_capture_source`,
task spawn, `scope.replace`, plan/state updates and `save_state`
(`supervisor.rs:188-309`). `detach` (`314-317`) and `shutdown` (`347-355`) take the
same lock. `teardown_locked` stops the task **while the lock is held**
(`supervisor.rs:331-341`); there is no `drop(inner)` before the stop.

**No deadlock.** The lock order is always `inner → attachment` (via
`kernel_status`/`apply_plan`/`with_kernel_mut`); `get_status` takes only the
attachment mutex and never `inner`, so status is not blocked by a transition and
there is no inverse order. `task.stop()` does not touch `inner`. The only cost is
that a second control call waits for a transition (bounded by the 5 s stop
timeout), which is the intended serialization.

**Regression quality.** `supervisor/tests.rs:290-337`
(`concurrent_detach_and_apply_never_leave_a_dead_task`) races `apply(empty)` and
`apply(non-empty)` with `tokio::join!` on a current-thread runtime, then requires a
final apply to produce a new durable record. The old code yields inside
`task.stop()` after dropping the lock, so the re-apply would take the ring from the
backend detach then destroys and the final apply would capture nothing; the test
therefore discriminates the former race rather than only "eventually recovering".
The window itself is now structurally unreachable because the guard is never
released.

## 4. I2 — fixed

**Source.** `LiveStats` gains five monotonic `AtomicU64` gauges
(`task.rs:39-49`) and `drain_loss_total()` (`task.rs:67-74`). `handle_records`
`fetch_add`s one per record for records/normalized/stale/decode/unsupported
(`task.rs:222-263`); `drain_once` adds the per-call delta
(`task.rs:280-303`). Both use the **shared** `Arc<LiveStats>` installed by
`with_live`, so a task replacement neither resets nor double-counts the running
total (each task starts from zero task-local counters but adds into the shared
atomics). The delta in `drain_once` is computed against `self.counters.drain`,
which only that path advances, so mixing paths cannot double count.

**Status.** `get_status` reads the live snapshot (`control.rs:39`), merges
`userspace_stale_scope`, `userspace_decode_rejected` and
`userspace_unsupported_shape` into the loss map (`control.rs:349-357`), folds their
sum into `dropped_events` (`control.rs:76-78`), and sets
`degraded = spool_degraded || drain_loss_total() > 0 || kernel.indicates_loss()`
(`control.rs:41-46`). `Rpc::with_supervisor` installs the same `LiveStats`
(`grpc/mod.rs:98-102`). The dead `CaptureHealth`/`capture_coverage` was removed
(no references remain).

**Regression quality.** `grpc/tests.rs:497-570`
(`userspace_drain_loss_is_surfaced_in_status`) builds a real cutover handle, feeds
a pre-cutover record and a direction-mismatch record through the real
`handle_records` sharing the RPC's live gauges, and asserts both loss reasons plus
`degraded = true` from the same `GetStatus`. This exercises the production path,
not a helper.

## 5. I3 — fixed

**Source.** `State` separates `desired_mirror_revision` from
`applied_mirror_revision` (`state/runtime.rs:20-23, 69-87`); `app::build` restores
only the **desired** value from LKG (`app.rs:88-100`); `get_status` derives
`applied_mirror_revision` and `mirror_enabled` from the engine
(`control.rs:47-56`); `GetMirrorStatus` already reads the engine
(`control.rs:282-295`). `persisted()` writes both values separately
(`runtime.rs:194-198`).

**Regression quality.** `app.rs:552-620`
(`a_fresh_engine_does_not_report_persisted_mirror_as_applied`) persists applied and
desired 7, rebuilds a fresh runtime with a fresh engine, and asserts
`GuardStatus.applied_mirror_revision == 0`, `GetMirrorStatus.applied_revision == 0`
and desired restored to 7. Both RPC surfaces are checked, so the previous
disagreement cannot silently return.

## 6. I4 — fixed

**Source.** On a degraded outcome (`manager.rs:146-205` returns
`applied=false, degraded=true` when the restore also fails) the supervisor calls
`teardown_locked` (stop task, replace backend → unpublish + drop links + drop
object), clears the plan, sets applied to 0, records the error and persists 0
(`supervisor.rs:230-247`). The take-source failure paths do the same
(`supervisor.rs:259-282`). `apply` also records `last_error` for every
`SupervisorError` (`supervisor.rs:175-181`).

**No stale applied on the ordinary failure paths.** A probe failure returns before
`apply_plan` (`supervisor.rs:222-227`), so applied is untouched; a map/attach
failure with a successful rollback restores the previous plan and leaves applied
unchanged (the plan really is still applied). A save failure after a successful
apply only logs (`supervisor.rs:357-364`) — applied is genuinely live in memory and
kernel, so that is not a fake claim.

**Regression quality.** `supervisor/tests.rs:341-378`
(`a_degraded_rollback_invalidates_applied_and_allows_recovery`) uses a scripted
backend whose attach #1 succeeds and #2/#3 fail, asserts
`applied_services_revision == 0`, no attachment, `last_error` contains
`rollback_failed`, and that a later apply starts a fresh task and captures
`RECOVER`. The per-instance call counters in `FakeKernel`
(`capture/testing.rs:191-210`) make the failure deterministic.

## 7. Residuals (non-blocking)

### N1 — The scope cutover timestamp is taken after the kernel attach

`supervisor.rs:229` applies the plan (publish + attach), then `supervisor.rs:252`
takes `cutover = monotonic_ns()`, then `supervisor.rs:300` publishes the index with
that instant. The kernel can emit a record between the last `bpf_link_create`
returning and that `monotonic_ns()` call; such a record has
`timestamp_ns < cutover` and is resolved to the **previous** index
(`capture/mod.rs:390-401`).

- First attach: the previous index is the empty one
  (`ScopeHandle::default()` → `new(empty, 0)`), so the record is counted as
  `userspace_unsupported_shape` loss and makes `degraded` true for the process
  lifetime (the gauges are monotonic by design). The record really was dropped, so
  the loss report is honest; the concern is that a single startup-window packet
  permanently flags capture degraded.
- Re-apply with the same interface/address/port reassigned to a different
  `service_id`: a record in that window is attributed to the **old** service id
  (a few packets mislabeled; the flow table then closes and reopens on
  `scope_changed`).

The window is only the return path of `apply_plan` — the manager drops the old
links before publishing (`manager.rs:118-135`), so nothing is emitted during the
map write — but it is nonzero on every apply.

**Minimal fix.** Take the cutover immediately **before** `self.state.apply_plan(...)`
(equivalently just before the publish). `SCOPE_COUNT = 0` during the publish means
no record can be emitted under the new table before that instant, so every record
the new links produce has `timestamp_ns > cutover` and resolves to the new index,
while everything captured under the old links keeps the previous index.

**Deterministic regression.** Record a `monotonic_ns()` inside
`FakeKernel::apply_scope` (the publish), add a test-only `ScopeHandle::since_ns()`,
and assert after `apply` that `since_ns() <= publish_instant`. Then feed a record
with `timestamp_ns == publish_instant` through `handle_records` and assert it
normalizes with the new service (today it resolves to the previous index and is
counted as loss). A second leg re-applies the same endpoint under a new service id
and asserts the publish-instant record carries the new id.

### N2 — Two post-attach error paths do not tear down

After `apply_plan` succeeds, `CaptureTask::from_limits` (`supervisor.rs:283-288`)
and `validated.plan.index(&ifindices)` (`supervisor.rs:296-299`) return `Err` with
`?` without `teardown_locked`. The attachment would then be live with no task and
the applied revision still naming the previous plan. Both are unreachable with a
validated config (`CaptureConfig::validate` runs `flow_limits().validate()`, and
every interface was resolved into `ifindices`), so this is defensive only.
**Fix (if touched):** route both through the same teardown/invalidate path as
`take_capture_source`.

### N3 — Parent-only cancellation is not exercised

`shutdown()` cancels the parent and then stops the handle explicitly
(`supervisor.rs:347-355`), and `app::run` always calls it after the serve select
(`app.rs:335-337`); the supervisor token is a fresh token, not the process token
(`app.rs:215-223`). So "cancelling the parent stops a live child" is not
load-bearing and no test isolates it. Optional regression: cancel the supervisor
token directly with a live task and assert the task ends without `stop()`.

### N4 — Two comments still say "durable" where admission is meant

`telemetry/mod.rs:189` ("copies of a *durable* event") and
`capture/mirror_adapter.rs:4` ("the durable copy has been admitted") contradict the
corrected `MirrorSink` doc (`telemetry/mod.rs:33-35`) and the response's residual 4.
Documentation only; the code gates history/mirror on `AdmissionOutcome::Admitted`
and never on an fsync.

### N5 — `apply_mirror_snapshot` uses the state slot for `current`

`control.rs:211` uses `self.state.applied_mirror_revision()` as `current` for the
error/`Stale` results, while `get_status` uses the engine. They agree in every
reachable state (the state slot is only written from a real engine result and the
engine never resets except at shutdown), but the engine is the authoritative
source. Using `engine.status().applied_revision` would remove the divergence
surface entirely.

### N6 — Guard endpoints reach `opposing` only from `config.snapshot`

`app.rs:137-151` adds each configured Guard service's `(address, port)` to the
engine's opposing set, but the documented Core-managed deployment leaves
`config.snapshot` empty and applies the scope over the UDS, so those endpoints are
not contributed. A collector still has to be in the operator-owned
`mirror_trust` allowlist and is additionally excluded by the `Mirrored` origin
label, so this is not client-reachable; it is a narrower guard than the comment
implies. Mirror-adjacent and outside this component's gate.

## 8. Verification status

| Check | Result |
|---|---|
| C1 / I1 / I2 / I3 / I4 in actual source | **verified fixed** |
| Production-path regressions (handler → supervisor → spool → body) | present and discriminating |
| Isolated `cargo test` 249 default / 249 kernel, clippy, fmt | owner-reported, **not re-run** here |
| **Root workspace build / `hydra-wire` codegen / full suite** | **NOT RUN** (integration owner) |
| **team1 TCX probe/attach, byte-identical echo, saturation loss, Core reconnect/ACK, mirror live, `SIGKILL` detach** | **NOT RUN** |
| Kernel object | **not reviewed/approved here** |

- The object on disk is now
  `732a71ce9dd9264eadf697754fc6151b640c263fd891708f417e4203c356e792`
  (172 592 B). It is the kernel owner's new artifact and its own source/object
  review is in progress; the previous `ffd0ba2a…` object is blocked and must not be
  loaded. I only confirmed read-only that the exported names the loader resolves
  (`guard_ingress`, `guard_egress`, `SCOPES`, `SCOPE_COUNT`, `EVENTS`, `COUNTERS`)
  and the `classifier`/`maps` sections are still present. **No object approval, no
  verifier or attach claim.** `crates/hydra-ebpf-common` (ABI v1) is unchanged.
- Mirror component (`apps/hydra-guard/src/capture/mirroring/**`,
  `crates/hydra-domain/src/mirroring.rs`) was not reviewed here; it is under active
  change by its owner (the subtree hash changed during this pass), so the mirror
  review's pin is stale and must be refreshed by that owner.
- A `--features kernel` compile is against whatever object is present at build
  time; the digest reported at runtime is computed from the embedded bytes, so a
  replaced object is re-embedded rather than silently pinned to a stale hash.

## 9. Recommendation

The component is source-approved for integrated compile and the future team1
matrix. Before the team1 run, fix N1 (one-line cutover move plus the two
regressions) and N2 while the supervisor is being touched; N3–N6 can ride along
with any later edit to the same files. Re-run the isolated suite, then the root
integration build, then the privileged matrix.

## Appendix A — Reviewed source identity

Guard is untracked in the worktree, so this review is pinned to these SHA-256
values at HEAD `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` plus the untracked files.
They match the response's owned-file list exactly.

```text
df0f9d81094464c12d8e782d3f670b35e1908edbb45e592f29de91d41e0761f6  src/app.rs
c2ef2d3d9f099be98f39ab345390046deef798c1f14f419e0033730ecabaaecb  src/capture/kernel/aya.rs
d6daf103a7bb3d4b8f22cd268841141ae2b22fc170e12afe148899932fcc72a3  src/capture/kernel.rs
c812d60d304d2787e4c28440de763bfe30abe6518b7b212906e96f5aacd1eb94  src/capture/mirror_adapter.rs
7d78c9733439fa312947cc2797da407fe2e2935b40bdaaabb46ecbcca0b5abea  src/capture/mod.rs
81ca6404ec3b9c3a5f7b123912fe7cb06a2a6b575fb9214e00307d86e3e87ccb  src/capture/supervisor.rs
558fd31ab0b63c5be03eb2fb541baa0aea2a3d4af432a9220b1a7a46e920f036  src/capture/supervisor/tests.rs
f7c5778def0fd0b2dbfd38568e43ebcf5a46b97b2e0005c9231d186c0560545a  src/capture/task.rs
f09f710479d527e600f825bb54b47155f115921e518587fb8d3a9631373495df  src/capture/testing.rs
21014a81d5a5d783219d5e9db7e798b25a37c1b036534e5d67d31c956bd8b62d  src/capture/tests.rs
ff7c37641ca0a6f4608fc4a363027b94666d0f16c8644bc433424d3c2e078cf6  src/config/mirror.rs
ffd1f6ea8ed897e64e82d69f2b479b366146cc7e1eda65821ae8e5ff723ab432  src/config/mod.rs
d625f8adfe012ebb45628fe0789d4434e2d072512c06eaa61374d340e3022a09  src/config/scope.rs
0a876b00ef9edba91fd601e153e7d9cd7d91e0f503a4941ce3023adfd0015369  src/enforcement/manager.rs
53a1e52a12fcb8f3ddf15a3b4fbf551fdba7fa2b184f49d257e7574274fb17aa  src/enforcement/mod.rs
05643018235986db5239069ce5fb494f397d53259a2ab07f137722c294f041d3  src/flows/coverage.rs
210ef7928d3066bf8bd879fd2c01236001f379d9b6e6423d9fe7cdf05b689661  src/flows/key.rs
8d02ade1c7940f94dc309b9c0a2bddd507ac26a3c0af4733a2178b6ec97302ac  src/flows/mod.rs
2cc66436f6d516bc57654b4ef009b019384b2a7c6fc85fd83975fbd12c7e9a6b  src/flows/table.rs
5d627da2c01ff2db3928e421946060f8f8aef36dbdd322254b5375845cfe535d  src/flows/tests.rs
d6487e0fb22f6877df78e292ae5a01a0c10a196e83f9836b5a79eaac72999f9a  src/grpc/control.rs
fff4aa34532821ca9f7e70f9606b02533d741c696ec3425e7dca19a380308759  src/grpc/diagnostics.rs
1dbbd7b703a41fdda07c20f472f87f73d85bb1e6bb7ad1ad882d8973b85f9a1d  src/grpc/mirror.rs
21c1a85417e7ba1bf292010f0d0d309ff02769887c21f2958f21051c2786b905  src/grpc/mirror/tests.rs
b0e3ea9dad2fe5f8ac22174098c3c76c21dbbf3be6954252b8364f009baab4ae  src/grpc/mod.rs
134989a0a9d20e4578ebf62be3ca2b6dc50afb2fc3de9855d21e1153509bbe0c  src/grpc/snapshot.rs
a5f70c6016e8b30e42fca87d97e9013d78c5a3f6b8376c9b590be1198bdc0599  src/grpc/telemetry.rs
7bc27ea7cedf074757018c2454f0f47992c28ad29545c6fc5f21042b7a587ac5  src/grpc/tests.rs
ad47894a27a48e745bee0c688c2c284c2b1bc708dcd7c012b345a3bd079204c4  src/history/mod.rs
4ffe9a16751a0e34ac8f049cecc2d0f8e55f2c9d837b17505a0e05d6997bde69  src/inspection/mod.rs
3313fcdc3776f2872e142bfbe605d8f4505bcdab82236020defb6959adaf14e0  src/lib.rs
3402eb97bb37fad570e4c0afa296cecbd487693bfbd372d431c100aa5c62a48f  src/main.rs
e8193a881355c6233730eae85acade4c14f06b7bb7410e02c6e5ef7a9945645e  src/security/mod.rs
790c086d194daf551b17b794630ff7ed4e2d0f5d4e0678159ac6e5690ca6fc6d  src/state/ids.rs
e6a384e457ff38151903720e88e4dd542c027e4e9fa2537ea770cb3c9b0616d6  src/state/mod.rs
ea697cbb9dbfc8a56406f82d882f2b4f79c214cbed1bde756fc7ebf5732f36b0  src/state/runtime.rs
c68f072f202590b0b5184a00ad61a894683c34613b445b1a4f8f8cd5106747fc  src/telemetry/encode.rs
9fe0a6359b6439128cf2592371731fb42611a77c6594daeb59a7ebe1e8f57ec4  src/telemetry/mod.rs
f4b5329586725710d007cab277e5b2af92c7f56f900bea8e87aa49f6629c6c3c  src/telemetry/spool.rs
b08654588616719aa0a08e0e8156a889316ab34e942d91f3427b377b0b5f39f3  src/telemetry/tests.rs
6f39813187c19542f77851108ecb28d5b6c23675c1d862ee672dc55811d3ebee  Cargo.toml
f88f62f4c37d40fe695ebd815898a05db46d433574afdd77b231ecbf40e0f13b  build.rs
37890f98ea0ad411cf17abf7d727c9e8a726264131221b616bac27c2d61110a8  config/guard.example.toml
8c306c90c97d7db3f49d6b5ef885a11f396f26979c91497076370cc4bd74ea61  deploy/systemd/hydra-guard.service
8ec2f598fa7bae80b29602ef4a1ed2f4325fc5dfe66c86038aaf980b8d93e3b3  contracts/hydra/guard/v1/guard.proto
8e9ac305e9cfdf58116aeeee110eaaf16bc5aa02bee7ce2044c5a78bbfae33e5  contracts/hydra/proxy/v1/proxy.proto
8b28c81be8de4378d2cdee4129dcb0a4f035ea43407121798e7a7439682b6c29  crates/hydra-ebpf-common/src/lib.rs
732a71ce9dd9264eadf697754fc6151b640c263fd891708f417e4203c356e792  target/generated/hydra-ebpf/guard-ebpf.o  (kernel owner; not approved here)
```

Excluded (other owner, separate pin): `src/capture/mirroring/**`
(combined `5d473a8e…` at review time, still moving) and
`crates/hydra-domain/src/mirroring.rs` (`2535dd3f…`).
