# Current development handoff

> **Current readiness — 2026-12-06 (docs-only reconciliation; no runtime, no new PASS, no release
> approval).** Latest executed runtime is **Team2 TB-05 distinct-UID run 5: BLOCKED before
> preflight — 0 phases, 0 gate rows** (`10.58.57.3` unreachable; [`PROCCESS.md`](../PROCCESS.md)
> §43). The bounded Guard baseline still stands on the same five frozen pins only — Guard
> `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`:
> Core+Guard smoke TCP 62/62 + UDP 62/62 `ok:true` (run 8), lifecycle five-case matrix `ok:true`
> with a bounded **TCP same-epoch** `upgrade_in_place` (OLD `4438e6f0…`→NEW `6f835ffa…`), mirror
> archive 19/19 + 31/31 + 31/31 and Unix collector 140 PASS. **Still open:** SAT-1 `spool_cap`
> **NOT RUN** — `ed9a7d78…` was **not restored** (offline bytes unreproducible; `rustc 1.100.0`
> absent), the replacement `9178105a…` is **separately component-approved** (`1142a1f4…`) with
> handoff `f0af57df…`, the harness round-4 pin is **done**, but the **full join is unreviewed** and
> the approved identity-list manifest `3e1a6c0f…` is **missing** ⇒ BLOCKED; SAT-2 `kernel_ring` /
> TB-RES `resource` **UNAVAILABLE by design — deferred, not waived**, TB-05 distinct-UID
> **BLOCKED**, resources **NOT RUN**, release bundle **NOT DONE**, phase commits **NOT DONE**.
> Mirroring is **partial** — dedupe and recursive self-capture are **implemented and
> unit/component-proven**, runtime **NOT RUN**, and real-path dedupe is **unreachable** today (the
> key includes a freshly minted `observation_id`), so the window looks **inert in production —
> under review, not confirmed, not waived, not fixed**; `SPEC.md` §15 secret/replay/credential
> obligations have no runtime proof. **M3 counters:** the probe is **component-approved**
> (`b70905c3…71ef51`) and the harness exists (rounds 0–3, 216 pure test functions) but round 2
> returned **`REQUEST_CHANGES`** and round 3 is **awaiting independent review**, so executable
> readiness is partial/unverified and M3 is **NOT RUN** with no saturation measurement. Actual
> NOT RUN items
> are the self-capture runtime scenario, the production distinct-UID collector, the §15 runtime
> obligations and production slow / full-queue pressure (M2's lab slow-reader gate is **not** M3
> queue pressure); HMAC/TLS collectors and FAST/STRICT_RESPONSE/SHADOW are
> **unsupported/future (not a new delivery gate)**. The raw `/tmp` run roots for
> run 8, lifecycle run 5, M1, M2 and UID run 4 are cleared: the repo reports carry the verdicts,
> but those bounded results cannot be re-inspected locally, and the obsolete FINAL tarball
> `9127b193…` must not be loaded, repacked or distributed. Nothing here is release, production,
> whole-product or auth/security approval; historical notices below are preserved unchanged.
> **Follow-up 2026-12-06 (later the same day):** this notice's earlier "mirror-status probe is
> unapproved" wording is superseded here — `b70905c3…71ef51` is now
> `APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST` (component/tool only); M3 remains **NOT RUN**
> because the harness is unreviewed and has no runtime adapter. No counter measurement,
> saturation, full-mirror or release claim is added. **Follow-up 2 — 2026-12-06 (third docs
> pass):** the earlier "`ed9a` restoration in progress" wording is superseded — the restore
> **failed**; `9178105a…` is component-approved via review `1142a1f4…` with handoff `f0af57df…`;
> the harness pin is updated but the join review and the missing identity list still block SAT-1.
> No availability, execution, counter, saturation or release claim is added. Of the bounded-run
> evidence artifacts, only the five frozen baseline identities plus the obsolete FINAL tarball
> remain; older archives and the `9178…` candidate exist locally but are not bounded-run evidence.
> **Status consolidation — 2026-12-06:** the authoritative current snapshot is now
> [`docs/DELIVERY_STATUS.md`](DELIVERY_STATUS.md); this handoff keeps the narrative. **Supersedes
> the follow-up-2 sentence above** about the join review and the identity list: SAT-1 harness/join
> round 7 = **`APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** (572 pure checks, `EXECUTABLE_RUNTIME_HARNESS_READY:
> YES`) with **two residual non-blocking Important** and **runtime NOT RUN**; the **identity record
> `e73ff881…` (review `813db99a…`) is approved and adopted**, replacing the missing `3e1a6c0f…`
> (still MISSING, never reconstructed); **M3 round 3 delivered and awaits review**; the
> **mirror-status probe is component-approved while its harness is unapproved**; **TB-05 run 5
> stayed BLOCKED** on connectivity. No gate is promoted and no runtime claim is added.

> **Delivery scope amendment — 2026-12-05 (explicit user direction).** Current user direction,
> quoted exactly: *"Proxy is deprecated, no proxy, we capture via ebpf"*. For this delivery the
> supported pair is **Core + Guard only**; Proxy is out of delivery — no Proxy **delivery**
> artifact, build, deploy, acceptance or release gate. Existing Proxy code, contracts, tests and
> every historical Core+Proxy result stay preserved and are labelled **out of delivery scope — not
> a new PASS and not a blocker**; workspace compilation and static/contract compatibility checks of
> that preserved code remain allowed where the host permits builds (preservation checks, not Proxy
> delivery gates; no new dedicated Proxy testing). Mixed Core+Proxy+Guard is out of delivery and is
> **not** claimed validated. Architecture, mode gates and the local-runtime restriction are
> unchanged, and any production process or service actually present on Team1 or Team2 must not be
> disrupted — Team2's preflight found no Hydra state, only its eight Docker CTF containers (~20
> listeners), and the Team1 PIDs 684/683 are a dated run-8 snapshot, not a permanent claim. Runtime
> evidence stays Guard-only on the authorized team VMs (Team1 and, under the narrow this-session
> authorization, Team2). Details: DECISIONS046, [`PROCCESS.md`](../PROCCESS.md) §29 and
> [`multi-backend-progress.md`](multi-backend-progress.md).

> **Current bounded baseline — 2026-12-05 (team1 run 8).** The latest executed runtime is
> **run 8** on Guard `6f835ffa…`: **TCP 62/62 PASS, UDP 62/62 PASS, acceptance `ok:true`**
> (see [`PROCCESS.md`](../PROCCESS.md) §28 and
> [`docs/team1-guard-runtime-run8.md`](team1-guard-runtime-run8.md)). This Core+Guard slice is
> also the delivery's **required two-process smoke, closed by this evidence** (DECISIONS046 D9) —
> it is bounded two-process/crash validation, **not** whole-product acceptance, auth/security
> review, or release/production readiness. Still **NOT RUN:** TB-02b restart/upgrade, mirroring,
> saturation/loss, distinct-UID and resource measurements. *(Superseded 2026-12-06: TB-02b and
> mirroring archive/collector are bounded PASS, distinct-UID is BLOCKED, saturation/loss and
> resources remain NOT RUN — see the readiness notice at the top of this file and
> [`PROCCESS.md`](../PROCCESS.md) §29.)* The Guard notice immediately below was
> written **before run 8** and is preserved verbatim as history; where it says runtime is NOT RUN
> or that run 7 (UDP 61 PASS / 1 FAIL) is current, this run-8 line supersedes it.

> **Guard delivery notice — 2026-12-05.** The Proxy-era notices below are
> **historical for the Guard delivery**. Guard is the current data plane:
> implementation/progress is in [`PROCCESS.md`](../PROCCESS.md) and
> [`docs/multi-backend-progress.md`](multi-backend-progress.md); runtime status is
> still **NOT RUN** for the current artifacts. Current static identities:
> kernel object `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`
> (182 368 B), kernel Guard **TEST pin** `6f835ffa…` (built from the reviewed UDP
> datagram-boundary + stale-epoch fixes; embeds `013e95e4…`), Core `89f41a8c…`,
> probe v4 `6c1d94da…`, example config `705c8eda…`. This Guard pin is an approved
> bounded-validation **test** artifact, **not** a production release (release
> stays blocked on TB-02b); the prior Guard `4438e6f0…` is historical. The
> obsolete FINAL tarball is **not** a load-test artifact. Run 7 still stands: TCP
> 62/62 PASS, UDP 61 PASS / 1 FAIL (`decoded_preview_and_coverage`), acceptance
> `ok: false`; TCP/UDP on the new Guard and TB-02b are **NOT RUN**, and no gate is
> promoted by this notice.

Documentation review: 2026-11-23. Code baseline: `7629be1` on `main`. This is a continuation snapshot, not a claim that every original acceptance target has been measured.

> **Current-state notice — 2026-12-03 (latest: r14).** **Gate 3 NOT PASSED; latency UNMEASURED.** The latest runtime is **r14 attempt 1** on team1: the r14 chain passed (stage `STAGED` 681 `revision_target r14` → verify `PASS` 8 absolute-path objects with distinct roots → one w1 gate, six boundaries, zero guard failures) and the r14 probe contract held (`sum(live_batch) == live_batches == 410`, 12/12 declared), but the probe's flow listing returned **0 rows** on both complete attempts, so `median_arrival_seconds` is **null** — no latency verdict, same measurement-selection class as r13. **No store-eviction attribution is made:** the `store_evicted` counts are the coverage sample, not the probe, and this export has no identity/body-call proof. The coalescer changed product SQL only and there is no new cache-hit counter, so no count of eliminated transactions is claimed and no latency fix is claimed. The last **measured** latency remains **r12 FAIL 39.058 s**; r13 and r14 are both UNMEASURED. Production counter-free identical (PIDs 684/683, `NRestarts=0`, 31 listeners, same NAT rule-text, 0 Hydra rules); Core and Proxy both exit 0.
>
> **Current-state notice — 2026-12-03 (r13, historical).** **Gate 3 NOT PASSED; latency UNMEASURED.** The r13 runtime was **r13 attempt 1** on team1: the r13 chain passed (stage `STAGED` 679 → verify `PASS` 8 absolute-path objects → one w1 gate) and the r13 probe contract held (`sum(live_batch) == live_batches == 414`, 12/12 declared), but the probe's flow listing returned **0 rows** on every complete poll, so `median_arrival_seconds` is **null** — no latency verdict. The earlier `store_evicted` cause is **WITHDRAWN**: a read-only query of the retained DB shows both probe flows **exist with `occurred_ms` inside** their exact windows; Core's `capture_floor` is empty, a Core-side fact that says nothing about the Proxy capture-store body budget (its 56 `store_evicted` are separate). Filter exclusion is now ALSO eliminated: a narrow authorised decode of the two candidate records gives client.port 40657 / 33317 exactly matching the probe, transport=1, upstream.ip=127.0.0.1, and no metadata_missing/synthetic, so identity is UUID-pinned and every listing predicate passes. Delayed visibility of the qualifying row is logically inferred; the persist time cannot be dated more precisely than after the last successful poll. The last **measured** latency remains **r12 FAIL 39.058 s**. **r11 (36.488 s) and r10 (35.19 s) are historical.** The r12 notice below is retained for its phase-split content, with its load/drain reading **withdrawn**.
>
> **Current-state notice — 2026-12-03 (r12, historical).** The r12 runtime was **r12 attempt 4** on team1: median capture-publish **39.058 s** vs the 15 s bound (FAIL; 60 s ceiling passed, `integrity_verified=1`, 7 848 requests / 0 errors). **r11 (36.488 s) and r10 (35.19 s) are historical.** The r12 probe measured the writer-loop phase split; the load/drain "two limiters" reading is **withdrawn** after independent review (see [r12 trace](multi-backend-team1-r12-trace.md) ATTEMPT 4 correction). M2–M7 not started and blocked in delivery order; baseline remains blocked.
>
> **Current-state notice — 2026-12-02.** `HEAD` remains **`ff6a2ae`**, with the existing dirty/untracked working tree preserved; no deployment, commit or push. **Gate 3 NOT PASSED; M2–M7 not started and blocked in delivery order; baseline remains blocked.** The retained December 1 notice and the r7/r8/r9 status language below are historical.
>
> **r10 source/artifact approved; latest runtime FAILED.** The approved r10 change is a **3-file Python-only scoped-lookup fixture correction**; the **exact r9 binaries were reused with no rebuild**. On team1 at workers=1 it **FAILED the unchanged 15 s median capture-publish bound at 35.19 s** (60 s ceiling passed). Attempt 2 selected and full-identity/URI-verified the **current** flow in **2.104 s**; attempt 1 returned **0 rows for 8 s** and is **UNKNOWN** because its fixture DB was deleted — no causality claim. Matrix **15/15**, **9220 requests / 0 client errors**, `integrity_verified=1`; Core and Proxy exited **0**, all join outcomes true, traces present with `overflowed=0`. RSS peak **93.3 MiB**; lab-scope peak **509 MiB**, no OOM inside the 2 GiB cgroup on a **~4 GiB host** — not a whole-machine 2 GiB proof. See [r10 runtime](multi-backend-team1-r10-trace.md).
>
> **Trace semantic withdrawal:** `Stage::Publish` is a **publication-entry** marker before checkpoint, `Telemetry::capture` and spool admission — **not admission**. Earlier "~25 ms admitted" claims are withdrawn as historical error. The selected response's `checkpoint_end` was **26.692 ms** (queue 967 µs, seal ~22 ms, serial/index 15 µs, blocking checkpoint 3.521 ms); Core commit/index was **98.145 ms**. The untraced remainder, `checkpoint_end` → Core batch start, is **~35.7–37.2 s**. Queue/fences were fast **for this probe only**; no all-workload claim. Locate admission, writer/fsync, network delivery, Core queue and prepare before attributing a cause; do not assume `events_core` is the limiter. See [publication review](multi-backend-r10-publication-review.md).
>
> **Counter-window defect confirmed:** the harness samples `status_after` after the probe but divides the durable delta by the **60.37 s load window**, yielding a false **258.79/s**. The actual status window is **~106–107 s**, i.e. **~145.5–146.8 events/s**. The earlier "Core keeps up 97.6%" inference is **WITHDRAWN** as not strong evidence; raw counters remain valid. The exact missing hop is unmeasured and a throughput deficit is **not ruled out**.
>
> **Next: r11 is MEASUREMENT ONLY and IN PROGRESS.** It adds the missing Core receive/prepare markers plus a bounded status window, durable head/ACK series and per-spool markers only if minimal. **No performance fix, queue/worker change, gate change or SLO relaxation is authorised; the build is HELD until source and pure tests are reviewed.** Preserve **8 s metadata / 15 s median / 60 s ceiling / 90 s publication wait**, reason, RSS and integrity thresholds.
>
> **Safety/retention:** no local Hydra/runtime/capture/e2e; runtime remains team1-only under operator authorization. r3–r10 artifacts retained. Production binaries, units and listeners were untouched; r10's **counter-free NAT snapshot had the same hash and 0 Hydra rules**, stronger than r9's counter-inclusive caveat — r9's historical caveat is not retroactively changed. The operator **MUST retain private owned failing DB/store until the manager releases it**; the harness does not auto-delete (r10's loss was operator cleanup), so no new "keep" feature is required. Source work is delegated only to subagents and manager-coordinated; no credential detail belongs in product docs.

> **Historical notice — 2026-12-01.** Code baseline is now **`ff6a2ae`** (`ff6a2aeadea747b3d0e141eedb7eabe2fad5242e`; local `HEAD` equals `origin/main`), verified by the baseline pass in [multi-backend-baseline.md](multi-backend-baseline.md). The `7629be1` line above and the 2026-11-28 notice below are historical.
>
> **What the baseline pass actually ran** (its host: Arch, 8 logical CPUs / 31 GiB, not the 2 vCPU / 2 GiB target; local `rustc`/`cargo` 1.100.0, pinned 1.99.0 not enforced because `rustup` is absent): `cargo fmt --all -- --check` clean; `scripts/check-architecture.py` OK; `scripts/check-contracts.sh` OK; `cargo check --locked --workspace --all-targets` pass with warnings; **`cargo clippy --locked --workspace --all-targets -- -D warnings` FAIL** (two dead-code errors in `apps/hydra-proxy/src/inspection/capture/store/mod.rs`, introduced by `38dc63b`); selected non-network unit modules **829 passed / 1 ignored / 1 flaky** (`modules::settings::tests:313`, a global-state isolation defect in `hydra-compression`); frontend `bun run typecheck` clean and `bun test` 224 pass / 1 skip.
>
> **What it did not run:** `cargo test --workspace` (the ~150 tests that bind sockets or spawn processes), every `tests/e2e/*` suite, the browser smoke, performance/load runs, release/musl builds, and the 128-flow UDP/capture stress. Those are **NOT RUN** by the baseline pass, not passing. CI for exactly `ff6a2ae` is run [46489194045](https://github.com/nrf24l01/ad-hydra/actions/runs/46489194045), **red at clippy**, with every later step skipped; the last green run is 45287978955 (`c253b7b`), and no run exists between them, so no e2e or capture gate in `74c2797..ff6a2ae` has CI evidence.
>
> **Load evidence for `ff6a2ae` exists, but only as agent-reported external artifacts.** A 2026-11-29 gate report outside the repository (summary at `/tmp/opencode/gate-reason-set-and-latency.md`; machine reports `/tmp/opencode/fh-logs/perf.json/report.json` and `visible-traffic/20261129T171544Z-e2e-release/report.json`) records a passing mixed run on release binaries rebuilt from `ff6a2ae`: 54,721 requests, 0 errors, 15/15 matrix, 22/22 release checks, 357.7 MiB peak combined RSS, 128-flow arrival 13.1 s. This documentation pass re-read those artifacts and their aggregates match the summary. It is **historical agent-reported evidence, not freshly reproduced**: no CI run, the binaries' SHA256 values appear only in the markdown summary (the JSON provenance carries no commit or hash field), the harness applied per-child `RLIMIT_AS`/affinity while the session cgroup had `memory_max=max`/`cpu_max=max`, so **no global 2 GiB / 2 vCPU bound is claimed**, and it is not an immutable frozen-release gate. It also records an earlier **36-error failure at 128 flows** on the same harness, so that flake is intermittent, not resolved. See the worklog appendix for the durable numbers. The green [PERFORMANCE.md](PERFORMANCE.md) measurements (2026-10-16: 221,030; Vue release 100,664) remain older-commit results.
>
> **128-flow status: never passed; the remaining failure is publish latency.** r3 failed on the probe. **r5/r6 now contain real F1 (bounded coalescing) plus F2**, and r6's chunk-ACK durability was reviewed and approved with documented capacity-resync limits ([multi-backend-r6-review.md](multi-backend-r6-review.md)). r6 at **workers=1** ([multi-backend-team1-r6-f1.md](multi-backend-team1-r6-f1.md)) passed matrix 15/15, byte-exact integrity, **0 client errors**, **0 flows without rows**, **0 evictions**, RSS ≈102 MiB — and failed **only** on capture-publish latency **52.971 s against the 15 s median bound** (the 60 s ceiling passed). Attempt 1 also missed the 8 s metadata lookup, so both stages are slow and separate; **where the time goes is not yet measured**. Segment averages (≈331 ev/s admitted, ≈323 ev/s ACKed, 459-event end backlog) do not explain a per-probe wait, and `reparse_lag 811` is a cumulative refused-job count, not final-queue latency. Full gates 1–2, the full 128-flow sweep and the release gate were **NOT RUN** on r6. **Gate 3 blocks M2.**
>
> **Runtime verification: r3 gates 1–2 PASSED (historical); r6 one level FAILED on latency; r7 built but its tracing run is ON HOLD.** The local restriction is unchanged: no local Hydra/capture/e2e runs. [multi-backend-team1-m1-r3.md](multi-backend-team1-m1-r3.md) records r3 binaries from `ff6a2ae`: Gate 1 `m1_mixed` 3/3 and `m1_backend_registry` 2/2, and Gate 2's six suites (`relay`, `proxy_runtime` with 8192 verified exchanges at 128 sessions, `udp_history`, `udp_accounting`, `capture_relay`, `utf8_dense_telemetry`) with zero skips. **Those gates were not re-run on r5/r6/r7** — they remain r3 evidence. r6's real-F1 build (`hydra-core 792cdb64…`, `hydra-proxy 55923725…` unchanged, source `3e504e36…` / 277 files) passed startup and CLI bootstrap and was reviewed as an ordered-gate candidate ([multi-backend-r6-review.md](multi-backend-r6-review.md)). **r7** ([multi-backend-r7-instrumentation.md](multi-backend-r7-instrumentation.md), source 279 files) is built but **cannot measure the probe**: its review ([multi-backend-r7-review.md](multi-backend-r7-review.md)) found the env prefix matches a random flow UUID rather than the URL tag, a 128-entry global ring that drops or de-identifies the probe across ~4 000 finals, and a Core trace rebuilt per commit with a per-batch clock and unbounded log lines. **The r7 tracing run is ON HOLD, no r7 measurement is usable and no new runtime outcome exists**; the owner is fixing identity, per-probe retention and the process clock with pure tests and static review before **r8**. Reported local test counts — r6 914, r7 925 — are implementer-reported and unverified here. Earlier r2/r4 history (linker defect, F2-only) is preserved in [multi-backend-team1-m1-attempt1.md](multi-backend-team1-m1-attempt1.md) and [multi-backend-team1-r4-f2.md](multi-backend-team1-r4-f2.md). Every run used a 2 GiB cgroup / 200 % CPU scope on the ~4 GiB host; that is **not** a whole-machine 2 GiB proof. Production binaries, units, listeners and NAT stayed byte-identical throughout.
>
> **Multi-backend amendment:** [ADR-041](adr/ADR-041-multi-backend-network-plane.md) (DECISIONS041) and the delivery ledger [multi-backend-progress.md](multi-backend-progress.md). No Guard, eBPF or mirroring code exists yet. Durable numbers for the 2026-11-29 gate are in the [worklog appendix](CTF_SANDBOX_WORKLOG.md#appendix-a--2026-11-29-capture-gate-report-agent-reported-outside-the-repository).
>
> **Reading counters:** `telemetry_dropped` is best-effort normal-channel loss, not capture or packet loss; `events_received` is live-only Core-side and `telemetry_dropped` is per Proxy epoch; `reparse_lag` is a cumulative refused-job count, not a lag; `inline_evicted`, `capture_dropped` and `capture_unsupported` are not exposed yet. See [telemetry-counters.md](telemetry-counters.md).
>
> **Corrections to retained text below** (history is not rewritten): (1) the "retained index caps at 8192" statement in *Capture rework — known limitations* is stale — since `38dc63b` the retained index is derived from the byte quota as `clamp(quota/8, 16 MiB, 128 MiB) / 2 KiB` entries, clamped **8192..=65536**, so 8192 is the floor and 65,536 (~113 MiB measured index RSS) the ceiling, while `active_cap` is unchanged (quota/4096, 16..=512); (2) the `capture_relay.py` "2 of 21 intermittent" note predates five capture-spool fixes (`5f77b71`, `7f15386`, `8696b5f`, `b42aaa0`, `38dc63b`) and is neither confirmed nor denied; (3) auth storage failures are now classified as `503`, not `401` (`186511e`), and the capture CI ingest gate has a measured budget and timeout diagnostic (`37bd9ef`), both after the old verification block.

> **Historical notice — 2026-11-28.** This file predates the Streams workspace deployment, the team1 live audit and the uncommitted UI/UTF-8 density fixes. For the dated evidence ledger, deployed hashes, capture configuration, corrected audit interpretations and continuation gates, read [CTF_SANDBOX_WORKLOG.md](CTF_SANDBOX_WORKLOG.md). Nothing in that worklog's uncommitted phase is deployed or verified; `HEAD` remains `c253b7b6a6897e70db5d16f012bd9a33d2445e83` and current team1 state is stale until inspected. The historical sections below are preserved unchanged.

## Implemented scope

| Area | Working implementation and reference |
| --- | --- |
| Runtime | Independent Rust Core and Proxy, gRPC over UDS, SQLite owned by Core, Vue embedded into Core; [development](DEVELOPMENT.md) |
| Transport | TCP full duplex/half-close, bounded UDP sessions, shared relay context, CPU-aware Tokio pools; [performance](PERFORMANCE.md) |
| TLS | Per-service TCP termination and upstream TLS, live certificate reload, API private-key redaction; [configuration](CONFIGURATION.md) |
| Inspection | Native raw/UTF-8/HTTP, framing profiles, versioned WASM parsers with schemas; [decoder guide](CUSTOM_DECODERS.md) |
| Traffic | Live updates, saved ordered TCP and datagram history, terminal/hex/decoded HTTP views, shared stream previews, favourites; [traffic](traffic-view.md) |
| Filtering | Shared service scope, AND/OR/NOT and per-condition direction, schema-driven fields, regex shortcut, Python checker editor, desired/applied state; [rules](rules-integration.md) and [checkers](REQUEST_CHECKERS.md) |
| Farm | Service/team catalogs, uploaded or pasted Binary/Python/Bash versions, uv dependencies, manual/scheduled runs, effectiveness matrix, retained logs; [farm](farm.md) |
| Flags | Exact regex matches from authorized Farm/manual sources, persistent queue, pagination, manual retry/batches, ForcAD/custom Python submitter and submission I/O; [flags](flags-operations.md) |
| Identity | Equal full privileges, CLI bootstrap and authenticated UI account creation, 60-second access JWT, rotating refresh with 10-hour absolute lifetime, audit |
| Distribution | Static x86_64 musl binaries, installer with public GitHub/authenticated Actions/S3/offline archive sources, systemd units, rollback; [install](INSTALL.md) |

New byte histories and logs use zstd; legacy gzip remains readable. Captured-byte history defaults to 128 MiB per service with a configurable compression level. Decoded traffic has a separate 256 MiB compressed payload budget per service at fixed zstd level 3. Favourite admission and capture bounds still apply. See [traffic retention](traffic-view.md#decoded-history-storage-2026-10-23).

## Compatibility and limits to preserve

- Unknown traffic passes unchanged unless an operator enables a rule, checker or substitution policy. Ordinary reverse proxying changes the backend-visible peer IP.
- Raw is a hex view, not fabricated parsed messages. UTF-8 is a separate decoder/view. HTTP/2 and WebSocket semantic decoding are not implemented; service TLS offers HTTP/1.1 ALPN. Old encrypted sessions cannot be decrypted by adding a certificate later.
- History is bounded and can be partial, dropped or rotated. A flag marker does not guarantee corresponding decoded or byte content remains available. Preserve explicit loss and availability states instead of displaying empty data as a complete capture.
- Audit remains append-only; there is no artificial shared SQLite size ceiling. Per-feature retention does not bound total database/index/audit size. Operators must monitor disk and backups.
- Proxy-observed flags are value-free presence markers. They must not enter the flag submission vault. Explicit substitution mappings have their own protected store and never enter the submission queue.
- Python/WASI request checkers are distinct from capture decoder plugins and Farm jobs. Their `/state` files persist; Python checkers run in networkless Bubblewrap workers. Farm host mode is an explicit option; missing sandbox prerequisites never silently select it.
- Upgrade Proxy before Core for additive wire features, including direction scopes and shared service rules. A downgrade across decoded-storage migrations requires a matching pre-migration database backup. Capture formats also have downgrade limits; consult the decisions and traffic guides.
- Farm host mode retains a shared home and uv cache, but its per-run working directory is removed. A dedicated per-checker/per-exploit persistent mount is not established by the current host runner; do not confuse it with traffic checkers’ `/state`. See [Farm storage](farm.md#host-runner-files-and-persistence).
- Short two-CPU relay measurements exist, but sustained competition-load behavior on a physical 2 GiB host and nginx-level performance parity are not established.

## Last recorded verification

> **Historical (2026-11-21).** Superseded for the current tree: `ff6a2ae` is red at clippy (run 46489194045), and the latest green run is 45287978955 for `c253b7b`. See the 2026-12-01 notice at the top.

[Actions run 44873454868](https://github.com/nrf24l01/ad-hydra/actions/runs/44873454868), for `7629be1`, completed successfully on 2026-11-21. It passed frontend checks, Rust formatting/check/Clippy/workspace tests, contracts, local service end-to-end fixtures, embedded Chromium smoke, release and static musl builds, artifact upload, and public GitHub release publication. Optional S3 publication was skipped by its configuration gate. This is historical evidence, not a fresh result for later commits.

The fixes preceding that run were a TLS fixture using the shared configuration revision after a filter mutation, a larger scrollable decoder-field dropdown, and browser assertions updated for required names and compact filter rows. Both binaries were redeployed during that session; current remote state must be inspected separately before any new deployment.

## Resume checklist

1. Inspect branch, working tree, remote changes and the user's next requested scope. Do not overwrite unrelated local work or assume a new PR has been merged.
2. Read the relevant feature guide and source; use the generated API and canonical protobuf for current interfaces.
3. Implement a focused change, update contracts/migrations if needed, and run the corresponding checks from [verification](VERIFICATION.md).
4. Record new evidence and limitations here or in [progress](../PROGRESS.md), and document compatibility decisions. Recheck current Actions after a push; previous success is not evidence for a new commit.

No new feature priority is inferred here. Continue the user's requested work; use unresolved limits above as constraints and investigate a concrete regression before changing behavior.

## Capture rework — current state (2026-11-29)

> **Historical section.** It describes `3d834ce`; the tree is now `ff6a2ae`, where clippy fails and no post-`c253b7b` CI run is green. The retained-index-cap sentence in *Known limitations* is corrected by the 2026-12-01 notice at the top; the rest is preserved as written.

Code baseline: `3d834ce` when this was written; other agents were still committing to the same
checkout, so re-check `git log` before relying on a line. Written by reading the source below and
running the gates, not from the previous plan. Accepted decisions:
[`docs/adr/ADR-C-capture-rework.md`](adr/ADR-C-capture-rework.md) and
[`DECISIONS.md` 039](../DECISIONS.md). Operator guide: [`docs/visible-traffic.md`](visible-traffic.md).

**What works now.** The earlier "not wired end to end" state is gone; these are all live paths.

- **Capability negotiation.** The legacy lifecycle stream stays on protocol version 0 *on purpose*
  (`apps/hydra-core/src/infrastructure/proxy_client/mod.rs`), because a capture-capable subscriber
  gets the durable spool stream instead of the live broadcast. A separate
  `proxy_client::capture::CaptureConsumer` requests `capture_protocol_version = 1`, resumes from
  Core's committed cursor, and is spawned at startup by `spawn_capture_consumer`
  (`apps/hydra-core/src/app.rs`). It is its own task and stream so it can never block, or be blocked
  by, control-plane reconciliation.
- **Status is real, end to end.** `ProxyStatus` capture fields are read from the live store, reparse
  workers and spool (`apps/hydra-proxy/src/grpc/control.rs`, `capture_status`), including the halt
  signals `capture_spool_halted`, `capture_halt_rejections`, `capture_spool_resumes`,
  `capture_degraded_events`, `capture_halted_ms`. Core maps every one of them into a nested
  `capture` block on `GET /api/v1/system/proxy` (`apps/hydra-core/src/api/mod.rs`), present only when
  `capture_protocol_version >= 1` so "not measured" never reads as a measured zero. The `hydra-core
  status` command prints the same `ProxyView`.
- **Durable spool and ACK.** `CaptureSpool::open` runs at process start in `open_capture`
  (`apps/hydra-proxy/src/app.rs`), beside the store and the reparse workers; a failure marks capture
  unavailable and the relay continues. `AckCapture` is implemented for real
  (`control.rs::ack_capture`): epoch-checked, 5 s bounded, `failed_precondition` on a foreign epoch,
  and the floor is applied on the spool writer thread after fsync. Core ACKs only after the batch's
  SQLite transaction committed.
- **Operator UI.** `frontend/src/features/traffic/CaptureStatusBanner.vue` (with
  `captureStatus.ts`, commit `f5992b3`) polls `/system/proxy` every 5 s, skips hidden tabs, and
  renders only when `spool_halted === true`, showing lifetime rejections and total halted time. A
  null/missing `capture` block, an old Proxy, or a failed poll renders nothing. The type is the
  generated `CaptureStatus` re-exported by `captureStatus.ts` (`3d834ce`), not a local copy.
- **Harnesses.** `tests/e2e/visible_traffic_release.py`, `tests/performance/visible_traffic.py`,
  `tests/e2e/capture_relay.py`, `tests/e2e/udp_accounting.py`, `tests/fixtures/visible_traffic_harness.py`.
  CI's `verify` job runs `capture_relay.py` and `udp_accounting.py`; the release and load harnesses
  are **not** in CI and are run by hand.

**Opt-in.** `capture.enabled` compiles to `false` (`apps/hydra-proxy/src/config/mod.rs`), with the
default root `/var/lib/hydra-proxy/capture-store` inside the unit's `ReadWritePaths`. A fresh install
enables it by writing an explicit `capture` block (`enabled: true`, that path) in
`scripts/install-hydra.sh`; an upgrade preserves `proxy.json` verbatim and therefore stays off until
an operator adds the block. Upgrade Core before Proxy for capture (ADR-C6).

**Known limitations.**

- The console is published on `127.0.0.1` only. `--core-port` changes the port, never the address,
  so remote access still needs a tunnel or reverse proxy.
- IPv6 capture is **undemonstrated**: every harness binds `127.0.0.1`, and no IPv6 fixture exists.
- 8 MiB per message (`MAX_MESSAGE_BYTES`) is a capture cap, not large-body prevention (PD-1 stays
  open). Above it capture stops with reason `message_cap` and the message is reported `incomplete`.
- 512 simultaneously active messages is a hard admission cap (store `active_cap`, clamped 16..=512;
  the retained index caps at 8192 — **corrected 2026-12-01: 8192 is the floor; the cap is derived
  from the byte quota and tops out at 65,536, see the notice at the top of this file**). Past it admission is refused with an explicit reason, never
  silently dropped.
- Plain release builds are byte-reproducible; `--features docs-ui` is not (the `utoipa-swagger-ui`
  build script embeds its own `OUT_DIR` path). The feature is default-off and never enabled for
  release artifacts. Details in [`VERIFICATION.md`](VERIFICATION.md).

**Remaining non-blocking gaps.**

- Degraded transitions and resumes are typed in `captureStatus.ts` but not displayed: there is no
  diagnostics area yet.
- `docs/visible-traffic.md` still says the pipeline is unwired and links to the old section anchor;
  it needs the same correction. (`frontend/src/generated/contracts.d.ts` had the same lag and was
  regenerated in `3d834ce`.)
- The load matrix and the 1 h soak have not been run; no RSS/CPU/load result is claimed. No
  fresh-VM install and no deployment were performed for this note.
- `tests/e2e/capture_relay.py` failed intermittently here (2 of 21 runs, at the Core-ingest wait)
  while other agents were rebuilding the shared binaries in this checkout; the other 19 runs were
  clean. Not diagnosed, and not claimed as a product defect.

**Evidence from this pass.** `capture_relay.py` passed (relay bytes exact, capture store prefixes
exact, durable sequence present, Core capture row with `body_ref`); `udp_accounting.py` passed (128
clients / 2560 datagrams, 0 lost, 0 mismatched); `visible_traffic_release.py` passed 22/22 cases on
the release binaries but reported `release_evidence: false` because the tree moved after those
binaries were built — a functional pass, not a release-provenance pass.

---

## 2026-12-03 — r12 team1 attempt: transfer + preflight PASS, smoke BLOCKED

**Executed on team1** under the manager's explicit authorization. Full record:
[`multi-backend-team1-r12-trace.md`](multi-backend-team1-r12-trace.md).

- **Transfer:** fresh `0700` `/root/hydra-mb-run-r12-20261203-1609`; three PAX archives
  verified byte-identical on arrival; all 36 manifest entries and all 17 operator files
  matched their pins; PAX nanosecond build mtimes preserved (`11:40:09.580…` /
  `11:38:05.754…`). r3–r11 fixtures untouched.
- **Preflight PASS:** `stage.py` → `STAGED`; `verify.py --trusted-source-execution` →
  `verdict PASS`, exit 0, canonical `4328b715…` and legacy `e25d4c1b…` (280 files)
  recomputed, no `NOT_CHECKED` left.
- **Real privileged smoke → `FATAL_NOT_RUN`, exit 3.** The frozen guard's delegation
  precondition cannot be met by the approved recipe: systemd nests slices
  (`hydra-lab.slice` → `hydra.slice/hydra-lab.slice`), and `Delegate=yes` grants
  permission but never pre-enables controllers. Measured both ways: driver inside the
  service cgroup → `write=FAIL` (no-internal-process rule); with
  `DelegateSubgroup=supervisor` → `write=OK` but `subtree_control` starts empty.
- **Gate NOT RUN.** The conditional one-worker diagnostic was not started; no
  `hydra-core`/`hydra-proxy`, fixture, capture or `HYDRA_CONSUMER_PROBE` run exists.
- **Production untouched:** identical binaries, PIDs 684/683, `NRestarts=0`, 31
  listeners, identical counter-free NAT rule-text hash, 0 Hydra rules.
- **Cleanup:** all `systemd-run` units used `--collect`; the empty `hydra-lab.slice`
  was stopped and removed; owned bridge closed.
- **Evidence:** `hydra-team1-r12-smoke-evidence.tar` SHA-256
  `1f8f4fd3e9cbd5a892b20a3f18009e2e57b1bf9e69e01b084e31c9cd70206aa5`, 8 files, no
  DB/JWT/key/payload bytes.

**Next step needs a manager decision, not an operator workaround:** amend the smoke
recipe to `--property=DelegateSubgroup=supervisor` plus pre-enabling `+memory +cpu` in
the service cgroup before the smoke's precondition runs. Gate 3 remains FAILED at
36.488 s; M2–M7 blocked.

---

## 2026-12-03 — r12 attempt 2: privileged smoke PASSED, gate blocked at operator setup

Full record: [`multi-backend-team1-r12-trace.md`](multi-backend-team1-r12-trace.md) ATTEMPT 2.

- **Frozen pins verified on arrival** (smoke closure `f4c6a8ad…`, main 17-manifest
  `3ef6724c…`, `run_gate.py` `71419c47…`, smoke `5dcddf35…`, launcher `2100ae2c…`,
  launcher manifest `eff378bc…`, artifact `1605dee5…`, handoff `d6b67242…`). Prior
  artifact bytes reused after re-verification — no rebuild.
- **New-root preflight PASS:** `stage.py` → `STAGED`; `verify.py
  --trusted-source-execution` → verdict `PASS`, exit 0.
- **REAL privileged smoke PASSED.** Launcher discovered the service cgroup itself (no
  operator path). `status COMPLETE`, `ready_for_gate_permit TRUE`, exit 0, `cgroup.kill`
  → `KILLED`, target 704786 / grandchild 704787 both reaped, `after.members []`,
  controller alive, `cpu.max` exact 2.0. All **12** assertions observed true. **F2
  join-before-exec proven on a real kernel.**
- **Gate stage BLOCKED at operator setup** (my error, not a guard defect):
  `stage.py --run-dir` extracted the source tree over the operator directory, so
  `run_gate.py` was missing and the unit exited 2 in 94 ms. **Zero Hydra, zero
  fixtures, zero gate artifacts.** Stopped per the standing rule — no retry, no bypass.
- **No r12 measurement.** Gate 3 remains **FAILED at 36.488 s**; M2–M7 blocked.
- **Production untouched:** identical binaries/PIDs/`NRestarts=0`/31 listeners,
  identical counter-free NAT rule-text hash, 0 Hydra rules.
- **Evidence:** `hydra-team1-r12-attempt2-evidence.tar` SHA-256
  `4b1c7965ca3d3e3e39838c552f25387e78a9a0915300cbbc39b35ca16b6db7ae`, 9 files.

**Next step needs manager authorization for one corrected gate attempt** with distinct
source-root and operator directories (receipt at `<root>/verify.json`).

---

## 2026-12-03 — r12 attempt 3: staging fixed; gate blocked by a frozen guard defect

Full record: [`multi-backend-team1-r12-trace.md`](multi-backend-team1-r12-trace.md) ATTEMPT 3.

- **Staging corrected** (distinct `artifact/`, `src/`, `operator/`; receipt bound to
  `src`; six pins exact; static preconditions `STATIC_FAIL=0`). The launcher built the
  intended argv and `run_gate.py` executed — so the previous staging error is resolved.
- **`run_gate.py` `71419c47…` has two fatal defects, proven read-only on team1:**
  1. **dict-shape mismatch** — `read_verify_receipt` (l.478-483) returns a flat dict with
     no `checks` key; `verify_staged_objects` (l.494) reads
     `receipt["checks"]["objects"]`, so it always gets `{}` and always refuses at
     l.495-496. **No `verify.py` receipt can satisfy both functions.**
  2. **object root mismatch** — objects resolve relative to `--root` (`src/`), but the
     artifact lives at `artifact/`; even correctly nested, it reports
     "archive.sha256: cannot locate the archive".
- **STOPPED per rule** — no retry, no flags, no receipt reshaping, no patch. The owning
  worker must fix `run_gate.py`.
- **Zero load:** no Hydra, no harness, no preflight, no fixture; unit exited 2 in 155 ms
  at the refusal.
- **Attempt 2's smoke proof still stands** (12/12 assertions, `cgroup.kill` on a
  `setsid`-escaped grandchild, F2 join-before-exec) and was reused, not repeated.
- **No r12 measurement.** Gate 3 **FAILED at 36.488 s**; M2–M7 blocked.
- **Production untouched:** identical binaries/PIDs/`NRestarts=0`/31 listeners,
  identical counter-free NAT rule-text hash, 0 Hydra rules.
- **Evidence:** `hydra-team1-r12-attempt3-evidence.tar` SHA-256
  `a208f67c0f1c51cf1f3756b775ae300ee70bd2f553879ec3ef11c5365067dc11`, 8 files.

**Next step is a source fix, not another attempt:** correct the receipt shape and the
object-root resolution in `run_gate.py`, then re-review.

---

## 2026-12-03 — r12 attempt 4: FIRST REAL MEASUREMENT (gate FAILED 39.058 s)

Full record: [`multi-backend-team1-r12-trace.md`](multi-backend-team1-r12-trace.md) ATTEMPT 4.

- **Receipt-chain fix proven end to end.** Static precheck through the real consumer
  chain (the exact path that blocked attempt 3) passed: 8 absolute-path objects,
  `verify_staged_objects` PASS, explicit re-hash of artifact and staged binaries
  matching the external handoff.
- **Gate ran and FAILED** at **39.058 s vs the 15 s median** (60 s ceiling passed,
  `integrity_verified=1`, 7 848 requests, 0 errors). Startup 0/0/0/0, preflight 0.
- **Phase shares of writer busy time** (123.223 s accounted, residual 0, 0 violations):
  **live ingest 67.2 %**, **SQLite tx 21.2 %**, recv_wait 9.3 %, prepare 1.4 %,
  ack_rpc 0.5 %, index 0.3 %. **Correction (independent review, 2026-12-03):** the
  earlier "load 75.0 % live / drain 58.7 % tx / a single per-event cost cannot produce
  both" reading is **withdrawn** — those were window artefacts (the "load" was the first
  61 intervals, spanning warm-up + load + ~29 s after). Corrected wall windows: load
  11–71 s = 87.9 % live; pure drain 113–121 s = 92.6 % tx, 0.0 % live. The **work mix**
  changes, not a proven limiter; live and tx share the same single SQLite connection mutex.
- Means (not marginal costs): live **5.470 ms/event**; tx **202.5 ms/commit** over
  117.7 rows (1.72 ms/row — a mean, cannot predict a 256-row commit). The `tx` and
  `commit_events` histograms are **marginal and cannot be joined**. `rows_accepted`
  15 189 == `delivered_events_in_commits` 15 189; ACK calls 129, 0 failures. No ACK
  delta used as a size proxy.
- **New finding (stands):** two whole-live cycles of **6.143 s** and **7.078 s**, each
  100 % live / 0 % tx / 0 capture commits; `live` has no span ≥ 256 ms, so each is many
  sub-256 ms live spans. No exact live-events-per-cycle counter — no per-event figure.
- Probe integrity: 80 × 1 Hz snapshots, `truncated=false`, max gap 7.078 s, units
  12/12 declared, parser PARSED, unfinished_cycles 1 (normal), 106 uncommitted
  (live-only) cycles.
- **Shutdown:** Core exit 0 (15.5 ms), Proxy exit 0 (64 ms), no forced kills.
- **Production untouched:** identical binaries/PIDs/`NRestarts=0`/31 listeners,
  identical counter-free NAT rule-text hash, 0 Hydra rules.
- **Fixture retained** `/tmp/opencode/hydra-visible-traffic-em6g0cgw` 0700, 225 MiB.
  All four r12 roots retained.
- **Evidence:** `hydra-team1-r12-attempt4-evidence.tar` SHA-256
  `652f457764c9f6ebee7e5f3a27afdf32dc01f63f0937396f92fc03e6d645eceb`, 9 files.

**No fix claimed.** Gate 3 remains **FAILED** at **39.058 s** (r12 attempt 4; r11's
36.488 s is historical); M2–M7 blocked. The M1 remainder is unchanged: 5 compatibility,
6 regression, the full 128-flow Gate 3 and release22.

**Next (manager-selected):** a bounded live SQL-batch hypothesis test, not another
measurement-only instrumentation run; no Core TX per-row work changes until the next
data.

---

## 2026-12-03 — r13 attempt 1: pipeline PASS, latency NOT MEASURED

Full record: [`multi-backend-team1-r13-trace.md`](multi-backend-team1-r13-trace.md).

- **The r13 chain works end to end.** Fresh root `/root/hydra-mb-run-r13-20261203-2030`, distinct
  `artifact/` `src/` `operator/`. `stage.py` dry-run `DRY_RUN_OK` (no writes), real run **`STAGED` 679
  members `revision_target r13`**, `verify.py` **exit 0 `PASS` with 8 absolute-path objects** and distinct
  declared roots, no `NOT_CHECKED`. Source at original build mtimes with ns intact; `src/` source-only.
- **r13 probe contract holds on real data** (parser `312ebce7…` unchanged): `mode r13`, `live_batch[ms]`,
  `sum == live_batches == 414` `OK`, 12/12 declared, no unknown fields, `PARSED`/`READY_DECLARED`.
- **Mechanism measured:** 18 630 live events -> **414 non-empty flushes** (mean 45, range 1–256), each one
  `ingest`/one transaction, all `Ok` (inferred). Cumulative live 40.981 s (43.1 %), tx 34.089 s (35.9 %),
  recv_wait 14.848 s (15.6 %), prepare 3.022 s (3.2 %), residual 0, 0 violations. Average live 2 199.73
  µs/event vs r12 5 469.81 — **not a controlled A/B** (r13's mixed segment offered 15 % fewer requests over
  the same 60.515 s; different spans). Longest writer cycle 1.309 s vs 7.078 s and 0 vs 5 cycles >= 2 s is
  **consistent with** the mechanism, not causal proof.
- **NO latency number.** `median_arrival_seconds` null, `integrity_verified` 0, both probe attempts returned
  `returned_rows: 0` / `selected_flow_id: null` — the listing returned nothing, so no message body was read.
  **The earlier `store_evicted` cause is WITHDRAWN** (it came from the mixed-*segment* sample, not the probe).
- **Retained-DB read-only query corrects the cause.** Both probe flows **exist** in `traffic_flows_zstd` with
  `occurred_ms` **inside** their exact windows (lo+2 ms, lo+1 ms), unique candidates, `visible-http` /
  `127.0.0.1`, full indexed lifecycles, non-stub `data` (343/342 B). "Never reached the DB" and "outside the
  window" are **eliminated**. `capture_floor` is **empty** — nothing was ever evicted. Leading cause:
  **delayed visibility** behind the durable-capture commit backlog (lag 6 408 / 4 445; store 49.89 %;
  `spool_degraded: false`). **Not excluded:** the listing's transport/destination filters (they read the
  `data` BLOB, not decoded). No plaintext port column, so identity is a unique-candidate match, not
  port-pinned.
- **Flow-metadata decode (two records only) PINS identity.** `data` decoded with a ctypes/libzstd decoder
  mirroring `hydra_compression::decode` (zstd `windowLogMax` 23, caps 65 792 B compressed / 65 536 B decoded,
  frame content size checked before allocation). Both records: **`client.port` 40 657 / 33 317 — exactly the
  probe ports**, `transport=1`, `client.ip=127.0.0.1`, `upstream.ip=127.0.0.1`, no `metadata_missing` /
  `synthetic`. **Filter exclusion eliminated**; every predicate passes; identity is UUID-pinned, not a
  candidate. **Delayed visibility** logically inferred (all complete polls returned 0 before the 8 s budget;
  the qualifying row exists later). `merge_flow_stub` (`repository.rs:1108-1141`) can hydrate a
  `metadata_missing` stub later, so "not yet inserted" vs "stub awaiting hydration" are both possible and are
  **not** separated by this export. **Scope guard:** Core's empty `capture_floor` is a Core-side fact and says
  nothing about the Proxy capture-store body budget — the 56 `store_evicted` are a separate Proxy-side
  body-eviction count.
- **414 is a measured flush count, not a DB transaction counter.** `live_batches` counts non-empty flushes;
  one `ingest` per flush does one `db.run` / one `tx.commit`, and `live_ingested == live_events` proves none
  returned `Err` — so 414 transactions is a source-derived **inference**. "Instead of 18 630" is a
  same-workload counterfactual; r12 actually ran 15 148 per-event transactions. 45 events/flush is a mean
  over a **1–256** range. `live_ingested == live_events` does **not** prove all events were stored (poison is
  possible and uncounted).
- **Observation, cause open:** tx rose while rows fell (194 commits at 68.8 rows vs 129 at 117.7; per-commit
  202.5 -> 175.7 ms). A cheaper live lane returning the writer to `recv()` sooner is consistent, but **queue
  depth is not instrumented** — hypothesis only, no Core TX regression claimed.
- **Production untouched:** identical binaries/PIDs/`NRestarts=0`/31 listeners, identical counter-free NAT
  rule-text hash, 0 Hydra rules. Core and Proxy both exit 0, no forced kill. RSS peak combined 93.7 MiB; CPU
  80.44 %/56.72 % of one core on 2 vCPU / ~4 GiB (lab bound). Fixture retained 0700, 215 MiB.
- **Evidence:** `team1-r13-w1-evidence.tar` SHA-256
  `2e35dfea90dde2aa95583ccc7bf61f56023659dbcd8185a3dc51c05953373552`, 17 files, re-verified, no secrets.

**Gate 3 remains NOT PASSED; the last measured latency is r12's 39.058 s.** M1 remainder unchanged (5
compatibility, 6 regression, full 128-flow Gate 3, release22); M2–M7 blocked.

**Cause closed:** filter exclusion is eliminated and the identity is UUID-pinned, so the remaining
explanation is **delayed visibility of the qualifying row**. What is still unknown is *how long* the row took
to qualify — the DB stores no row-creation timestamp, so it can only be bounded as "after the last successful
poll, before shutdown".

## 2026-12-03 — r14 attempt 1: pipeline PASS, latency NOT MEASURED

Full record: [`multi-backend-team1-r14-trace.md`](multi-backend-team1-r14-trace.md).

- **r14 chain works end to end.** Fresh root `/root/hydra-mb-run-r14-20261203-2300`, distinct
  `artifact/` `src/` `operator/`. `stage.py` dry-run `DRY_RUN_OK` (no writes), real run **`STAGED` 681
  `revision_target r14`**, `verify.py` **exit 0 `PASS` with 8 absolute-path objects** and distinct absolute
  roots, no `NOT_CHECKED`. r14 was accepted via the **generic non-empty-revision rule** — no version literal.
- **Arrival pins exact:** provenance `bff26322…`, manifest `74f9de66…` (51), Core `57fe3ef2…`, Proxy
  `a0879cb3…`, archive `becda811…` (554/127), stamp `37618932…`, handoff `321abace…`, operator
  `7060109b…` / `b1f63b0b…`. Source at original build mtimes with ns intact; `src/` source-only.
- **Probe contract held** (parser `312ebce7…`): `live_batch[ms]`, `sum == live_batches == 410` `OK`, 12/12
  declared, no unknown fields. Parser `mode: r13` is the metric-shape label, not a revision claim.
- **Phases:** live 42.786 s (45.7 %), tx 32.686 s (34.9 %), recv_wait 12.652 s (13.5 %), prepare 3.342 s
  (3.6 %); total 93.620 s, residual 0, violations 0, 246 completed, 1 unfinished, 83 uncommitted.
  `longest_cycle_us` 1.211 s.
- **NO latency number.** `median_arrival_seconds` null, `integrity_verified` 0, both attempts
  `last_query_complete: True` with `no_match` 36/37 and `selected_flow_id: null`.
- **Cause not attributed.** `store_evicted` (84/120 aggregate, 57/80 segment) is the **coverage sample**, not
  the probe; no identity/body-call proof exists here. The r13 DB finding (delayed visibility, all predicates
  matching) is **not re-derived** for r14. The 8 s metadata budget and 8/15/60/90 gates are unchanged.
- **Coalescer:** product SQL only; **no new counter** for cache hits/coalesced events, so no eliminated-TX
  count and no latency claim. `Phase::Live` may include a fast cache path, but the v0 copy is unmeasured. No
  projection-removal claim. Live totals not comparable across runs (r14 5 424 requests vs r13 6 660 vs r12
  7 848).
- **Production untouched**, clean shutdown (both exit 0), RSS peak combined 89.2 MiB, CPU 73.29 %/37.62 % of
  one core on a ~4 GiB host. Fixture retained 0700, 197 MiB.
- **Evidence:** `team1-r14-w1-evidence.tar` SHA-256
  `aafed1fd08a81f663adfd62b381f3cc9b1e7d0a92ef547ac1fd2c946cfe7aae6`, 15 files, verified, no secrets.

**Gate 3 remains NOT PASSED; r14 and r13 latency UNMEASURED; last measured r12 39.058 s.** M1 remainder
unchanged (5 compatibility, 6 regression, full 128-flow Gate 3, release22); M2–M7 blocked.

**Next is a manager decision, not another query.** The cause is known; what remains is choosing whether to
change the harness's metadata budget or its status label (`NOT_MEASURED_METADATA_BUDGET` with the observed
lag, never `store_evicted`) — and that needs authorisation because it touches the measurement path. The 8 s
metadata budget and the 8/15/60/90 gates are **unchanged**; no cap sweep, no re-run and no product change is
authorised.

> **Retired history (2026-12-12).** The proxy data plane was deleted product-wide (see `DECISIONS.md` 061); this document is a historical delivery record (pre proxy removal) and is not a current guide and is kept only as history.
