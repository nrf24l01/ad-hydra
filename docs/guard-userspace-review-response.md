# Guard userspace — response to the delta re-review (C1, I1–I4)

**Reviews addressed:**
[`docs/guard-userspace-review.md`](guard-userspace-review.md) (B1–B11, first pass)
and the delta re-review in the same file (C1 + I1–I4).

**Verdict addressed:** COMPONENT NOT APPROVED (delta). This document records the
fixes and the verification status. It is **source + isolated-unit evidence only**:
root integration and every privileged/runtime check are **NOT RUN** here.

## 1. What changed in this repair (one lifecycle bundle)

All five findings share one root: the capture lifecycle transition was not a
single serialized unit, and its state was not fully shared with status. The fix
is one coherent change to `capture/supervisor.rs`, `capture/task.rs`,
`grpc/control.rs`, `state/runtime.rs`, `app.rs`, plus focused tests.

### C1 (Critical) — detach no longer cancels the supervisor token

- Each task now runs on its own `self.shutdown.child_token()`
  (`supervisor.rs`, `apply_inner`). `CaptureHandle::stop` cancels only that child,
  so the supervisor token stays live and a later apply starts a fresh, **live**
  task. `supervisor.shutdown()` cancels the parent (terminating any live child)
  and then joins the current task.
- Regressions:
  - `capture::supervisor::tests::apply_after_detach_starts_a_fresh_capturing_task`
    — apply PING → empty → apply PONG; both durable.
  - `grpc::tests::apply_captures_again_after_a_detach` — the **production
    handler**: apply → durable PING → empty detach → apply → durable PONG →
    `GetCaptureBody` returns the PONG bytes.

### I1 (Important) — the whole transition is serialized

- `apply_inner`, `detach_locked` and `teardown_locked` hold the lifecycle lock
  across the **entire** transition: probe, map publish, link attach, ring take,
  task spawn, index swap, state save, and `task.stop().await`. A concurrent
  apply/detach therefore cannot observe a half-torn-down backend or bind a task
  to an object another transition destroys.
- Regression: `concurrent_detach_and_apply_never_leave_a_dead_task` races an empty
  detach against a non-empty apply, then a final apply must capture a fresh record
  (no stale `starting=false`).

### I2 (Important) — userspace drain loss reaches status

- `LiveStats` gains monotonic `AtomicU64` drain gauges (`drain_stale_scope`,
  `drain_decode_rejected`, `drain_unsupported_shape`, `drain_records`,
  `drain_normalized`). Each task `fetch_add`s into the **shared** gauges, so a
  task replacement never resets or double-counts the running total. The async
  `handle_records` and the synchronous `drain_once` both feed them.
- `get_status` merges them into `GuardCaptureStatus.loss` as
  `userspace_stale_scope`, `userspace_decode_rejected`,
  `userspace_unsupported_shape`, folds their sum into `dropped_events`, and marks
  `degraded` when there is userspace loss, kernel loss, or a degraded spool. The
  dead `CaptureHealth.coverage` computation was removed (residual #5).
- Regression: `grpc::tests::userspace_drain_loss_is_surfaced_in_status` feeds a
  stale (pre-cutover) record and a direction-mismatch record through the real
  `handle_records` path sharing the RPC's live gauges, then the same `GetStatus`
  reports both loss reasons and `degraded = true`.

### I3 (Important) — persisted mirror revision is not reported as applied

- `State` gains `desired_mirror_revision` (LKG intent) distinct from
  `applied_mirror_revision`. `app::build` restores only the **desired** value; it
  no longer sets the applied slot from persisted state.
- `get_status` derives `applied_mirror_revision` from the engine's own
  `status().applied_revision` (0 when the engine is absent), and `mirror_enabled`
  from the engine health. `GetMirrorStatus` already reads the engine, so both
  surfaces agree.
- Regression: `app::tests::a_fresh_engine_does_not_report_persisted_mirror_as_applied`
  persists applied/desired 7, rebuilds a fresh runtime with a fresh engine, and
  asserts `GuardStatus.applied_mirror_revision == 0`,
  `GetMirrorStatus.applied_revision == 0`, desired restored to 7.

### I4 (Important) — a failed rollback invalidates applied and cleans up

- When `apply_plan` returns `degraded` (new plan failed **and** restoring the
  previous plan also failed), the supervisor stops the task, replaces the backend
  (unpublish + drop links + drop object), clears the plan, sets the applied
  revision to 0, records the error and persists. `applied` never names a plan with
  no attachment.
- Regression: `a_degraded_rollback_invalidates_applied_and_allows_recovery` uses a
  scripted backend whose attach #1 succeeds and #2/#3 fail; asserts
  `applied_services_revision == 0`, no attachment, `last_error` contains
  `rollback_failed`, and a later apply starts a fresh task and captures.

## 2. Low-cost residuals addressed

1. **Objectless `kernel_unavailable`.** `apply_inner` checks kernel availability
   first and returns `kernel_unavailable` before interface resolution;
   `UnavailableKernel::probe` also returns `KernelError::unavailable()`.
   Regression: `app::tests::build_without_a_kernel_keeps_apply_refused` applies a
   snapshot through the supervisor and asserts `kernel_unavailable`.
2. **`last_error` on every failure.** The public `apply` sets `State.last_error`
   from any `SupervisorError`, so probe/interface/take-source/rollback failures
   are visible in `GuardStatus`.
3. **`state/ids.rs` doc.** Updated to state `run_id` is a fresh random UUID per run
   (never persisted) and that replay reads stored ids verbatim.
4. **"Durable admission" wording.** The mirror seam doc now says the copy is fed
   after spool **queue admission** (`try_admit` == `Admitted`), not an fsync; a
   refused admission is never mirrored or stored as history.
5. **Dead coverage.** Removed `CaptureHealth`/`capture_coverage`; the loss map and
   `degraded` are the wire surface.
6. **Mirror opposing endpoints.** `app::build` now adds each Guard service's
   observed local `(address, port)` to the engine's opposing set (a Guard service
   has no proxy upstream), so an approved collector cannot target the Guard
   service's own endpoint. This uses only the published domain/mirror API; the
   peer engine/domain were not edited.

## 3. Preserved prior fixes and semantics

B1–B11 from the first response remain in force (capture start from config and
apply, Aya load-once + link ownership, monotonic timebase, mirror apply wiring,
scope cutover, retained-prefix body identity, per-run id, live status, pending
account, empty detach, deploy/signal/socket hardening). Per-run identity is
unchanged: replay returns stored ids verbatim; new runs use a fresh `run_id`.

## 4. Verification status

| Check | Result |
|---|---|
| Isolated `cargo test` (default) | **249 passed, 0 failed** |
| Isolated `cargo test --features kernel` | **249 passed, 0 failed** |
| Isolated `cargo clippy --all-targets -- -D warnings` (both) | clean |
| `rustfmt --check` (owned files) | clean |
| **Root workspace build / wire codegen** | **NOT RUN** (integration owner) |
| **team1 TCX load/attach, byte integrity, SIGKILL detach** | **NOT RUN** |

The isolated harness compiles the real `apps/hydra-guard/src` against the current
`hydra-domain`/`hydra-wire`/`hydra-capture`/`hydra-ebpf-common`. The mirror engine
under `src/capture/mirroring/**` is the mirror peer's frozen module and was not
edited; it was concurrently updated by its owner during this pass (its
`record.rs` size test was transiently failing, then green again) — no action taken
here.

## 5. Owned-file source identity (this pass)

`src/capture/mirroring/**` is deliberately excluded (mirror owner, separate pin).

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
```

## 6. Honest limits

- The kernel object on disk is the kernel owner's, currently BLOCKED/being
  repaired; `--features kernel` is **source-compiled** only. No object is approved
  and nothing is loaded/attached.
- team1 TCX probe/attach, byte-identical echo, saturation loss, Core
  reconnect/ACK and `SIGKILL` detach remain **NOT RUN**.
- No throughput, latency or RSS claim is made.
