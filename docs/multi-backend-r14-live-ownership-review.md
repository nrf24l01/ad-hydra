# r14 live ownership review — the two-subscriber duplicate

Date: 2026-12-03. Read-only source review. No code, build, Cargo, Hydra, fixture,
network, SSH, cgroup write, subagent, commit or push. Source state: `HEAD
ff6a2ae` plus the uncommitted r13 capture changes. `4700cb1a` is **not a commit
object in this checkout** (`git cat-file` fails); every position below was
re-verified against the working tree, and it matches the r13 analysis.

**Verdict.** The duplicate is **proven**: Core runs two telemetry subscribers
against the same Proxy `broadcast(1024)`, and one `FlowOpened` emit reaches both
with the **same `event_id`**. R13 candidate 1 (“do not spawn `live_lane` for a
v1 subscriber”) is **refuted as contract-breaking** — the v1 contract is durable
capture **plus** live non-capture telemetry, codified by a committed test.
Candidate (A) is refuted: no existing request field selects durable-only. The
minimal contract-preserving fix is **(D)**, a bounded committed-`event_id`
coalescer at `Traffic::ingest`. It removes the second projection, transaction
and retention pass without touching the wire, the Proxy, auth/audit or the
two-process ownership. Whether that alone brings metadata under 8 s is
**unmeasured**; no gate or SLO is changed here.

## 1. Exact topology (current source)

| # | Stage | Position | Fact |
|---|---|---|---|
| 1 | Core reconcile spawns v0 | `apps/hydra-core/src/app.rs:246` | unconditional, every Core run; **not** a fallback/resync path |
| 2 | Core capture spawns v1 | `app.rs:258` | unconditional; waits 30 s if Proxy reports no capture |
| 3 | v0 request | `proxy_client/mod.rs:81-94` | `{max_events_per_batch:64, ..Default}` → `capture_protocol_version=0`, `spool_epoch_id=""`, `after_sequence=0` |
| 4 | v1 request | `proxy_client/capture.rs:230-236` | `{max_events_per_batch:128, capture_protocol_version:1, spool_epoch_id:<committed epoch or "">, after_sequence:<cursor or 0>}` |
| 5 | Proxy branch | `grpc/telemetry.rs:530` | `capture_capable = request.capture_protocol_version >= 1` |
| 6 | v0 lane | `telemetry.rs:614-733` | one legacy lane, `t.events.subscribe()` (`:540`), forwards every broadcast event; reconcile has no `events` enable flag (`mod.rs:270`) |
| 7 | v1 lanes | `telemetry.rs:560-612` | `durable_lane` (`:589`) **and** `live_lane` (`:602`) share one `mpsc(16)` (`:544`) |
| 8 | v1 live filter | `telemetry.rs:427-431` | skips `Payload::Capture` only; `live_only` zeroes `capture_sequence`/`spool_epoch_id` (`:196-200`) |
| 9 | One broadcast | `telemetry/mod.rs:204` and `grpc/telemetry.rs:540` | `broadcast::channel(1024)`, both handlers subscribe |
| 10 | One emit | `telemetry/mod.rs:672-697`, `:751` | `FlowOpened` gets one UUID (`:673`) and one `events.send` (`:694`) |

## 2. Proof: one emit, same `event_id`, two deliveries

`emit` creates the event once with `event_id = uuid::Uuid::new_v4()` and sends
that value to the broadcast. `live_only` mutates only `capture_sequence` and
`spool_epoch_id`; the v0 legacy lane does not mutate at all. Therefore both
subscribers receive clones with the **same `event_id`**, the same `service_id`,
`flow_id` and payload.

There is no test that opens v0 and v1 together. The committed test
`v1_live_lifecycle_is_delivered_once_with_sequence_zero`
(`telemetry_batching_tests.rs:1112-1190`) proves v1 delivers the lifecycle event
**once on its own stream**; it does not assert what v0 sees. The Core DB test
`persistent_ingest_deduplicates_and_preserves_typed_fields`
(`modules/traffic/tests.rs:73-110`) proves the second `ingest` of the same batch
returns `accepted=0` (duplicate). So the duplicate is **correct but not free**:
`ON CONFLICT(event_id) DO NOTHING` (`repository.rs:805`) rejects it at
`:824-826`, after a full projection and a full transaction.

**Clarification of the r13 evidence.** The duplicate cannot create two rows for
one flow — the second copy returns before the `flow_opened` branch
(`repository.rs:824-826`). The two “identity-pinned `flow_opened` rows” are two
**distinct flows** (ports 40657 / 33317), not two rows of one flow. The failure
is delayed visibility of two flow rows, not duplicated rows.

## 3. What each lane carries

| Payload | v0 legacy | v1 durable | v1 live |
|---|---|---|---|
| `FlowOpened` / `FlowClosed` / `RuleHit` / `Message` | yes | no | yes (same event) |
| `CaptureMessage` | no (spool installed) | yes, by sequence | never (filtered) |
| `EventLoss` from receiver lag | locally generated, new `event_id` | no | locally generated, new `event_id` |
| `FlagFinding` | no (critical spool, `mod.rs:681-692`) | no | no |

In production with a spool, `Telemetry::capture` sends capture events only to
the spool (`telemetry/mod.rs:451-490`), so the v0 lane never sees them. The two
live lanes are therefore **not complementary**: for metadata they are identical.
`telemetry_dropped` is the sum of each receiver’s independent lag, so the r13
figure 26 359 is a per-lane sum, not one queue depth.

## 4. Cost of the duplicate

One `Traffic::ingest` = per-event projection (`repository.rs:261-269`) + one
`db.run` (`:273-276`) + one transaction (`:277`, commit `:321`) + one retention
pass (`:296-298`). `db.run` takes a non-blocking 32-slot permit, then
`spawn_blocking`, then the **single connection mutex** (`db/mod.rs:83,98,106`),
and every commit is `synchronous=FULL`. The two paths share that one mutex.

R13 measured the v1 copy alone at **40.981 s** of `Phase::Live` over 95 s, 414
flushes / 18 630 events (`r13-phase-review` §4). The v0 copy is uninstrumented.
The duplicate adds a second projection, transaction and retention pass for
every live event on the same mutex; the v0 share is unmeasured.

## 5. Contract audit

| Claim | Evidence | Result |
|---|---|---|
| `StreamTelemetryRequest` fields unchanged | `proxy.proto:393-398`: `max_events_per_batchch=1`, `capture_protocol_version=2`, `spool_epoch_id=3`, `after_sequence=4` | unchanged |
| `Event` fields unchanged | `proxy.proto:409-424`: `event_id=1` … `spool_epoch_id=6`, payload `10..17` | unchanged |
| Working-tree proto diff is telemetry | `git diff contracts/.../proxy.proto` adds `ServiceConfig.backend=11` and M1 enums only | no telemetry change |
| An existing “durable-only” flag exists | none of the four fields has that meaning | **refuted** |
| v1 means durable-only | commit `1edadcd` message: “a separate live lane keeps lossy non-capture telemetry flowing”; `telemetry.rs:556-560`; test `:735-747`, `:1112-1190` | **refuted** |
| v1 with no spool | `telemetry.rs:543-558` → `unavailable("capture spool unavailable")` | unchanged |
| `max_events_per_batch > 128` | `telemetry.rs:524-526` → `invalid_argument` | unchanged |
| >4 subscribers | `telemetry.rs:533-536` → `resource_exhausted` | unchanged |
| Auth / audit | `ProxyTelemetry` has no actor field; UDS peer credentials only (`proxy.proto:6-9`) | unchanged |

**Documentation defect (independent of the fix).** The Core comment at
`proxy_client/mod.rs:82-86` says a capture-capable subscriber gets the durable
stream “*instead of* the live broadcast”. That is false for the current Proxy.
`git log` shows it was written in `99d06531` (11:45), three minutes before the
Proxy commit `1edadcd` (11:48) that implemented durable **plus** live. SPEC
§10/§11 is silent on v1 mixing, so the binding evidence is that committed test
and commit, not the draft design doc; the comment is stale either way.

## 6. Candidate evaluation

| Option | Contract | Loss risk | Verdict |
|---|---|---|---|
| **A** opt-in durable-only flag | would need a new additive field; none exists | none if added | **not minimal / not authorized**; proto change and external-client analysis required |
| **B** Core skips v1 live ingestion | Proxy contract preserved | **silent loss**: the two broadcast subscriptions lag independently, so no cross-stream watermark proves v0 saw the event | **reject** |
| **C** declare v1 durable-only | **contract change**; breaks the committed v1 test and any v1 client relying on live lifecycle | none | **reject without authorization** |
| **D** bounded committed-`event_id` coalescer | no wire/contract change | none: cache is populated only after commit; a failed commit caches nothing, so the other copy proceeds | **recommend** |
| R13 candidate 1 (no v1 `live_lane`) | same as C | none | **refuted** |

R13 candidate 2 (split the shared `mpsc(16)`) remains the next lever if D’s
measurement still misses the gate; it is a Proxy-internal queue change, not a
gate change. It is **not** proposed here because D is smaller and directly
targets the measured 40.981 s.

## 7. Recommended fix (D) — bounded coalescer

Put a bounded committed-`event_id` set in `Traffic` (shared by both tasks;
`Traffic` is `Clone` over `Arc`, `repository.rs:17-28`). In `Traffic::ingest`,
before `prepare`, drop events whose `event_id` is present; count them as
`duplicates`. Populate the set only **after** `tx.commit()` returns `Ok`, for
events that were accepted or were duplicates, never for `rejected`/`refused`.
The DB remains the authority: if the cache evicts or a concurrent copy races,
the existing `ON CONFLICT(event_id)` still dedups.

* **Bounds:** fixed entry cap plus TTL (proposal: 4 096 ids / 60 s, roughly
  0.4 MB). Eviction is harmless; it only re-enables a DB transaction.
* **Poison / failure:** nothing is recorded before commit. A failed transaction
  leaves no entry, so the other copy is not silently dropped.
* **Ownership / failover:** first committer wins per `event_id`; there is no
  connection-level owner to hand over. If either stream dies, the other still
  delivers; if the first commit fails, the second copy becomes the owner. No
  health transition, no new process, channel, worker or budget.
* **No actor/audit change:** `ingest` has no actor; `system_actor` is untouched.
* **Scope:** live events only. Durable capture uses `commit_durable`, not
  `ingest` (`capture.rs:571,804`), so the coalescer cannot affect ACK/cursor.

## 8. Test-first spec (RED before any fix; not written here)

All tests are in-memory / temp-dir unit tests. No TCP, no local server, no
Hydra, no fixture.

| # | Location | Handles | Action | Expected |
|---|---|---|---|---|
| P1 | `hydra-proxy/src/grpc/telemetry_batching_tests.rs` | `harness_v1()` → `rpc, telemetry, spool, dir`; `v0 = open(&rpc,64)`; `v1 = open_v1(&rpc,128,&epoch,0)` | `telemetry.emit("svc","flow-40657", Payload::FlowOpened{transport:1, client:{127.0.0.1,40657}, upstream:{127.0.0.1,39207}})`; drain v0 to one `FlowOpened`, record `id0`; drain v1 to one `FlowOpened`, record `id1` | `id0 == id1`; both `capture_sequence==0`; v0 `spool_epoch_id==""`; exactly one `FlowOpened` per stream |
| P2 | same | as P1 | after P1, drain both with a bounded timeout | no second `FlowOpened`; `telemetry.capture_capable()` true |
| C1 | `hydra-core/src/modules/traffic/tests.rs` | `setup()` → `t` | ingest one `FlowOpened` batch twice | first `accepted==1`; second `duplicates==1`; one `traffic_flows` row with `client_ip`, `upstream`, `transport` |
| C2 (RED for D) | same | `t`, `t.auth.db.commits_for_test()` | snapshot commits; ingest the same batch twice | second call adds **0** commits (coalescer hit) |
| C3 | same | `t` | fail the first commit (poison / DB busy), then ingest the same `event_id` on the other path | row exists; cache has the id only after the successful commit |
| C4 | same | `t` | insert `cap+1` distinct ids, re-ingest the evicted one | cache never exceeds cap; DB dedup still returns `duplicates==1` |

P1 is the decisive proof the r13 hypothesis needs. C2 is the RED test for D.
C3 is the no-silent-loss guard. C4 is the bound guard.

## 9. Not claimed / manager decisions

Not claimed: that the duplicate is the sole cause of the 8 s invisibility; that
D brings metadata under 8 s; any Gate 3 verdict; any SLO, timeout, store or
worker budget change; any runtime or network result. r13 remains unmeasured and
the last measured result is r12 **39.058 s FAIL**.

Decisions for the manager:

1. Approve **D** as the minimal contract-preserving fix and C2 as its RED test.
2. Correct the stale Core comment at `proxy_client/mod.rs:82-86` in the same
   change (documentation only).
3. If D’s measurement still misses, authorize R13 candidate 2 (split the shared
   `mpsc(16)`) as the next test-first change — not an 8 s timeout or SLO change.
4. A future durable-only request field (A) is a separate, additive proto change
   with external-client compatibility analysis; it is not authorized by this
   review.
