# Independent review — M3 Guard mirror saturation harness, round 6

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content (sandbox has no
write tool and read-only shell). Content verbatim.

**Verdict: REQUEST_CHANGES** (harness approval only — no runtime, counter, saturation, full-mirror
or release approval)

**Reviewed revision:** the on-disk candidate at `tests/operator/guard-mirror-saturation/` (41 files)
matching `new-filemanifest.json` / `source-reference-hashes.txt`. The reviewer could not hash the
tree (no shell); delivered files were verified **hunk-by-hunk against
`fix-round6.patch`/`prepost.diff`** for all 10 touched files plus the new
`test_round6_production.py`, and they match. `logs/green-final.log` ends `Ran 263 tests … OK`;
`logs/red-prefix-round6.log` (12 non-ok: 2 AttributeError + 10 behavioural) and
`logs/red-mutation.log` (C-A 7, C-B 7, C-C 1, I-A 1, I-F 1) match the report's counts. **Nothing was
executed by the reviewer.**

**Scope/limits:** read the round-6 diff, reports/manifests/logs, the whole current tree, the product
code the harness drives (`service.rs`, `http.rs`, `dto.rs`, `repository.rs`,
`infrastructure/guard_client/reconcile.rs`, `infrastructure/operations.rs`,
`hydra-domain/mirroring.rs`, guard `capture/mirroring/engine.rs`, `stats.rs`, `sink/collector.rs`),
the approved probe **source** (`tests/operator/guard-mirror-status-probe/src/project.rs`) and the
proven M1 harness (`guard-mirror/driver.sh`, `verify_mirror.py`). No Hydra, socket, netns, BPF,
route, SSH or VM action.

---

## 1. The round-6 claim, tested

The round's justification is "copy M1's revision semantics instead of re-deriving". Each fix was
checked against M1's **actual code** *and* the product source, not against the green tests. Result:
**C-A, C-B, C-C, I-A, I-B, I-C, I-D, I-F are genuinely closed** (details in §3). Two things the
round did not look at are not closed and are decisive (§2).

## 2. Critical findings

### C-1 (Critical, completability — pre-existing, not introduced this round) Case 2's overflow proof is unsatisfiable: the 3-sample window is taken **after** the paced client has finished, and the no-read collector guarantees a **permanent** sink error

Locations:
- `m3_runtime.py:856-864` — `_await_traffic_result(...)` (waits for the client to finish) runs **before** `_window_samples(...)`. The window therefore starts after the last frame has been observed.
- `m3_samples.py:783-787` — `overflow_proof` requires `last.dropped_records > first.dropped_records` **and** `last_error_present` false in *every* window sample.
- Product: `engine.rs:321-397` — admission drops require a **new** observation while the queue is full; `engine.rs:877-899` — the worker drops one record per sink error; `stats.rs:147-154` — `record_error` sets the engine `last_error` and **nothing ever clears it**; `sink/collector.rs:457-487` — a write timeout calls `note_error` + backoff; `tests/operator/guard-mirror/mirror_config.py:79-86` — `write_timeout_ms = 1000`; `m3_collector.py:45,212` — `SO_RCVBUF = 4096`, then never reads again.

Reasoning — the two branches are exhaustive:
- **(a)** The plan is 200 requests x 200 B ≈ 400 frames ≈ 100 KB. If that fits the sender's default `sndbuf` (~208 KB), the sink never stalls, the worker drains at the arrival rate (50 req/s, because of the new 20 ms pacing), and the 16-record queue **never fills** → `queue_records_never_at_the_record_bound`.
- **(b)** If the collector's 4 KiB `rcvbuf` binds first, the sink stalls, the worker blocks, the write times out at ~1 s, `record_error` sets `last_error` **permanently** → `last_error_present_so_not_admission_pressure`.

In both branches `queue_at_record_bound`, `drop_delta_positive`, `last_error_absent`,
`emitted_flat_in_window` are **NOT RUN**, so case 2 can never PASS. Even if the window were moved
earlier, an in-window `dropped_records` delta requires live traffic; a post-traffic window has a
delta of 0.

**Note on the I-A fix's side effect:** pacing at 20 ms lowers the offered rate to 50 req/s, so
overflow now depends *entirely* on the sink stalling — i.e. on the branch that produces the sink
error the proof forbids. `fix-report.md:58-63,118` presents pacing as a pure improvement and does not
mention this trade-off.

**Repro (pure):** feed `overflow_proof` three window samples with a constant `mirror.dropped_records`
→ `inconclusive`; or with `last_error_present=True` → `last_error_present_so_not_admission_pressure`.
Both are what a real Guard produces after the client exits.

**Minimal fix (choose one):**
1. Move `_window_samples(...)` to **before** `_await_traffic_result(...)` (while the paced client is still in flight), **and** replace the `no_read` collector with the already-supported **slow reader** (`m3_collector.py:72` `read_delay_ms`) so the sink keeps succeeding while the queue overflows; relax `collector_no_read_attached` (`m3_runner.py:351-358`) to "never reads more than the bounded profile / never sends a product response". Only this configuration can yield admission drops with `last_error_present == false`.
2. Or declare case 2 an expected NOT RUN in the run plan — but then it must not be described as "closer; not proven".

### C-2 (Important) Case 3 has the same structural defect: its drop delta is measured after the traffic has stopped

`m3_runtime.py:1027-1031` runs the bounded burst to completion (`_traffic`) and then takes 3
samples; `m3_samples.py:837-839` requires `last.dropped_records > first.dropped_records` across those
samples. With the collector socket absent, `connect` fails → 1 s backoff → every subsequent `write`
returns immediately → the worker drops each queued record in a burst that ends within ms of the last
frame. The 3 post-traffic samples will normally see a constant counter →
`dropped_records_did_not_increase` → NOT RUN. A lagging capture backlog can occasionally extend the
drain into the window, so this is *likely* rather than certain. Minimal fix: sample while the burst
is still running (same reordering as C-1).

## 3. Important findings

### I-1 (Important) Phase 2 compares the applied revision against the **phase-1 ACK**, not the phase-2 baseline; a benign phase-1 reconcile makes the gate FAIL for the wrong reason

- `m3_runtime.py:1161-1164` — `a_applied_after_rejection = (p2_after.applied != ack.applied_revision)`, gated `is False` (`m3_runner.py:597`). `ack` is the *phase-1* ACK (`m3_runtime.py:1090`).
- The B destination/policy created in phase 1 are **valid in a Core-allowlist-{A} snapshot**: `MirrorDestination::validate()` does not consult the allowlist (`hydra-domain/mirroring.rs:831-880`), the snapshot carries Core's allowlist (`repository.rs:819-824`), and `validate_against` skips non-enabled policies' allowlist checks (`mirroring.rs:1380-1384`). So the Guard **accepts** the phase-1 B-create snapshot and `record_applied` advances global `applied` to the new global revision (`repository.rs:695-731`).
- If that tick lands between `_create_policy("B")` (`m3_runtime.py:1100`) and `stop(self._core_process)` (`:1129`), `p2_after.applied != ack.applied` → `b_collector_never_applied_or_contacted` = FAIL, and `runtime_counters_unchanged` also fails (its digest includes `applied_revision`, `m3_runtime.py:1541-1549`), and the probe's **exact** policy-id set check would refuse (`project.rs:584-597`) → NOT RUN. All wrong-reason outcomes.
- Probability is low in the normal path (the ACK that `_wait_applied` observes is a reconcile tick, and the next tick is 2 s later; the code between runs in ~0.1–0.5 s), but it rises if the `p1_sample` probe is slow.
- **Minimal fix:** compare against `p2_baseline["applied_revision"]` (already recorded, `m3_runtime.py:1148`), not `ack`. That is the correct "did not advance" reference for phase 2.

### I-2 (Important) Phase-1 `applied_unchanged_by_toggle` can be invalidated by the same benign reconcile

`m3_runtime.py:1121-1123` compares `applied` across two status reads that straddle the toggle; at
that moment `desired (7) > applied (5)`, so a reconcile tick inside the ~5 ms window legitimately
advances `applied` → `phase1_core_rejects_b` = FAIL for an unrelated reason. Minimal fix: call
`_wait_applied(require_enabled=True)` after the B creates so `applied == desired` before taking
`p1_before_toggle`; then no pending apply exists and the equality is robust.

### I-3 (Important) The "dead `between_bounded_segments` clause removed" claim is only half true — the test keeps it alive, vacuously

- The **gate** clause is gone (`m3_runner.py:412-418`) ✓.
- `test_round3_production.py:671-673` still asserts `detail["in_flight"] is True or detail["scope"] == "between_bounded_segments"`; `scope` is always one of those two values (`m3_runtime.py:906-907`), so this test **can never fail** and is no evidence for I-A. `README.md:487-490` still describes the weaker scope. Fix: drop the alternative and the stale sentence, or remove the test (round 6's `IA_PacedInFlight` covers it).

### I-4 (Important) I-E evidence-presence is now location-qualified but still not verifiable, and the manifest is ambiguous

`fix-report.md:100-111` honestly says the round-3/4/5/6 artefacts live under
`/tmp/opencode/guard-mirror-saturation-harness-20261206/`. Nothing of that kind exists in the
delivered tree (no `fix-round*` anywhere). `new-filemanifest.json:10-17` still says
`"fix-round3": "present"` … without a location, which reads as "present in the delivery". The
reviewer could not read `/tmp` (permission denied), so the claim is unverified either way. Fix:
qualify each `evidence_presence` value with its location, or mark them `external/unverified`.

### I-5 (Important, minor) I-D is off by one on `sun_path`, and the token bound is undocumented

`m3_contract.py:160-181` refuses only when the guard socket path is **> 108** bytes. Linux `sun_path`
is 108 bytes **including** the NUL, so a 108-byte path passes validation and then fails at bind
(tokens of 63 chars). Use 107 (`>= MAX_SOCKET_PATH_BYTES` semantics). Also, the derived collector
path caps the token at 53 chars (`47 + len(token) ≤ 100`) but neither `README.md` nor `m3_main.py`
states it; an operator who supplies a 60-char token gets a NOT RUN at `prepare_lab` (fail-closed and
clearly reported via `case_exception`, but avoidable). Document the ≤53 bound.

### I-6 (Minor) Stale README row and a wrong citation

- `README.md:80` still lists `pretended_core_http_400` in the `run_limits` output (removed in round 5).
- `fix-report.md:29` and `review-package.md` cite `reconcile.rs:52`; the real path is `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs:52` (there is no `modules/mirroring/reconcile.rs`). Same wrong path in the round-5 review.

## 4. Prior-finding closure (verified against source, not tests)

| Finding | Status | Evidence |
|---|---|---|
| **C-A** per-policy toggle token | **Closed** | `m3_runtime.py:619-634` reads the target policy's own `desired_revision` from `/mirroring/status`; the product exposes it per policy (`dto.rs:271`) and CASes on it (`service.rs:341-345`, `http.rs:295`). M1 does the same from the create response (`driver.sh:658-666`). The fake now **enforces** the CAS **in the product's order** (CAS before allowlist, `test_round3_production.py:265-283` vs `service.rs:341` then `:351`) → 409 on a global token. Correct. |
| **C-B** per-policy pins, global expectation | **Closed** | `m3_runtime.py:665-686` selects `enabled && per-policy applied == per-policy desired` and keeps `applied_revision = global applied`. Product: per-policy applied = the policy token (`repository.rs:709-714`), global applied = sent revision (`:706`). Probe source confirms `--expect-applied-revision` is compared to `mirror.applied_revision` and to `status.applied_mirror_revision` (`project.rs:575-582, 606-611`) — i.e. the **global** value. Matches M1 `verify_mirror.py:501-526`. Correct. |
| **C-C** phase-1 before/after toggle | **Closed (gate), residual race** | `m3_runtime.py:1104-1125`; gate `m3_runner.py:580-587` uses `desired_unchanged_by_toggle` + `applied_unchanged_by_toggle` + the real 400 `collector_not_approved`. A wrongly-successful toggle cannot pass (status≠400 ⇒ `core_rejected` false). No global `desired == applied` requirement. Residual: I-2. |
| **I-A** real pacing + measured overlap | **Closed in code; case still blocked by C-1** | `m3_contract.py:137` (`20 ms`), `m3_traffic.py:161-191` (real sleep between requests, `--interval-ms` wired through), `m3_runtime.py:924-936`. Overlap = `alive_at_stop ∧ dead_now ∧ stop.ok ∧ client_alive_after_stop ∧ progress_after_stop` (`:873-875`), gated (`m3_runner.py:412-418`). Dead `or scope==…` clause removed. The report no longer claims pacing that isn't there. |
| **I-B** vacuous counters | **Closed** | Nested `phase1.runtime_counters_unchanged` removed (`m3_runtime.py:1108-1125`); top-level pre/post comparison kept (`:1166`), gated (`m3_runner.py:616-619`). |
| **I-C** applied wording | **Closed** | `m3_runtime.py:1158-1164` + `m3_runner.py:611-614` say "did not advance; A remains applied at the previous accepted revision". `applied_advanced` is a duplicate field (harmless). |
| **I-D** derived path bounds | **Closed** (off-by-one: I-5) | `m3_contract.py:164-181`, called first in `prepare_lab` (`m3_runtime.py:349-351`), before dirs/commands; failure surfaces as `case_exception` NOT RUN with the reason. `MAX_COLLECTOR_PATH_BYTES=100` matches `hydra-domain/mirroring.rs:75,910`. |
| **I-F** stale names / literal | **Closed (except I-3/I-6)** | `m3_contract.py:372-378` now emits `host_netns_inode_readable`, drops `host_route_table_unchanged`/`host_netns_fresh`; `m3_host.py:154` emits `route_table_digest`; `m3_runner.py:102` consumes the new name. `"collector-A"` fallback removed (`m3_runtime.py:1036-1038`), and `collector_error_evidence` handles `None` safely (`m3_samples.py:824-828`). |

## 5. Fake fidelity — what the new fakes model, and what they still hide

**Now modelled (good):** the toggle CAS on the per-policy token with 409 `mirror_revision_conflict`,
**in the product's evaluation order** (CAS before allowlist); per-policy `applied_revision` distinct
from the global; creates bump global desired without advancing applied (reconcile lag); allowlist
rejection with `collector_not_approved`.

**Still not modelled — name these for the next round:**
1. **The reconcile tick.** Nothing ever applies a pending desired, so `applied` can never catch up to `desired` after a create. This is exactly what hides I-1/I-2 (and the probe's exact policy-set refusal).
2. **A widened snapshot allowlist rejected on restart.** In the fake the phase-2 rejection is created by the *toggle* (`test_round3_production.py:293-300`); on a real host the restart with `{A,B}` already produces a rejection row on the first tick (`reconcile.rs:52-77`; `control.changed` is the *services* Control, so mirroring mutations wait for the 2 s tick). That is why the 1 s sleep looks adequate under test, and why `_guard_rejection` may attribute the evidence to the restart snapshot rather than the post-toggle one — sound (no false pass) but the gate does not check the newest entry's revision against the post-toggle desired.
3. **The Guard's applied policy set includes disabled policies** (`engine.rs:552-587`), which the probe compares as an **exact set** (`project.rs:584-597`). The fake's `enabled` is derived from `applied is not None` (`test_round3_production.py:328`), so it cannot represent "enabled but pending" or "disabled after applied".
4. **Sink errors, drop accounting and `last_error`** — the fake has no counters at all, so C-1/C-2 are invisible offline. This is the single largest remaining fake-fidelity gap.
5. `record_applied` clearing `applied` for omitted/suspended policies (`repository.rs:716-726`) and `adopt_guard_applied` (`repository.rs:380-384`) are unmodelled.
6. Create-response validation (limit rejection) is modelled only for `queue_records == 15` and the unknown field.

## 6. Standing invariants — unchanged and re-verified

Approved probe `b70905c3…71ef51`, 1 851 600 B, 0755,
`/var/tmp/hydra-pinned-20261208/bin/…` (`m3_contract.py:27-40`) ✓; staged copy then rehash before
**each** sample (`m3_probe.py:156-162`) ✓; same-token lab/evidence roots ✓; 0700 dirs and
`O_EXCL 0600` writes (`m3_runtime.py:107,493-494`) ✓; per-sample
health/eligibility/`!no_engine`/epoch/object `013e95e4…`/revision/policy (`m3_samples.py:523-555,
558-621`) ✓; heap-vs-wire units (`m3_contract.py:246-259`) ✓; four-part overflow conjunction and
"no proof ⇒ NOT RUN" (`m3_samples.py:751-812`) ✓; 12 MiB/9000/25 s/45 s (`m3_contract.py:263-266`) ✓;
owned service allowlist ✓; offline export after cleanup with fail-closed sanitisation, `run.json`
matching the acceptance loader, no caller override, `-O` refuses `_deps_factory`, no
route/qdisc/firewall mutation — all untouched by this diff ✓.

## 7. Per-case completability on a real Team2 host (skeptical; nothing executed)

| Case | Completable? | Single most likely remaining failure |
|---|---|---|
| `saturation-baseline` | **Probably** | Preflight, not the case: `host_frozen_pins` NOT RUN because the frozen artifact absolute paths (`m3_contract.py:48-65`, `/home/Technik12345/.guard-build/…`, `target/generated/hydra-ebpf/…`) do not exist on Team2 → `_preflight_gates` not all PASS → **every** case `case_not_started` NOT RUN. Inside the case: `baseline_zero_before_traffic` (a slow collector handshake leaving a nonzero queue/drop before the burst). |
| `saturation-queue-full` | **No** | **C-1**: the overflow window is post-traffic and a no-read collector makes `last_error_present` permanent, so `queue_at_record_bound`/`drop_delta_positive`/`last_error_absent`/`emitted_flat_in_window` cannot pass. The in-flight overlap (I-A) is now genuinely deterministic. |
| `saturation-collector-unavailable` | **Probably not** | **C-2**: `dropped_records` does not advance across 3 post-traffic samples → `collector_error_evidence` inconsistent → NOT RUN. |
| `saturation-limits-and-rejection` | **Probably** | **I-1**: if the phase-1 B-create snapshot is reconciled before the Core stop (a slow `p1_sample`), `a_applied_after_rejection` compares against the phase-1 ACK and FAILs — plus `runtime_counters_unchanged` and the probe's exact policy set. Otherwise phase 2 is more likely to pass than the report fears, because the restart's widened allowlist itself produces a `collector_not_approved` history row on the first tick. |

## 8. What the reviewer could not verify

- Could not run `./run_tests.sh`; "263 passed" and the RED logs are read, not reproduced.
- Could not hash the tree against `new-filemanifest.json` / `source-reference-hashes.txt`.
- Could not read `/tmp/opencode/guard-mirror-saturation-harness-20261206/` (permission denied), so the round-3/4/5/6 artefact claims (I-E) remain unverified.
- C-1's exact branch depends on AF_UNIX buffer accounting (sender `sndbuf` ≈ 208 KB vs the collector's 4 KiB `rcvbuf`); **both branches fail**, so the conclusion does not depend on which one binds, but the branch would be settled only by a real run.
- The frozen Core binary's exact `/mirroring/status` shape is still unproven; the harness now matches the reviewed source either way.
- Did not execute Hydra, open sockets, touch namespaces/BPF, or connect to any VM.

## 9. Decision

**REQUEST_CHANGES.** The round's nine findings are genuinely closed and are correctly mirrored from
M1 *and* the product source — this is real progress. But the harness still cannot produce two of the
four cases' evidence (C-1 case 2 decisively, C-2 case 3 probably), and case 4 carries a wrong-reason
failure (I-1/I-2) that will be blamed on the product when it fires. Sending this to Team2 would spend
a bounded run on NOT RUNs. Fix C-1 (window timing **and** a slow-reader collector profile), C-2, and
I-1/I-2 (use the phase-2 baseline applied; quiesce before the phase-1 before-snapshot), then
re-review. Harness approval only; no runtime, counter, saturation or release PASS is claimed.
