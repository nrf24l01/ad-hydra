# Review — M3 harness fix-round16 (persisted record)

Reviewer session: ses_da547b6b7ffeuqpCl0U4814F3S (wf-reviewer, bobr-cli-proxy/deepseek-v4.1-flash).
Review persisted by the parent; the reviewer session's parts were pruned from OpenCode storage — this text was recovered from the database WAL bytes and is verbatim (recovered 2026-12-09, ~16:45 MSK).

Verdict: **CHANGES_REQUIRED** (F1 blocking; notes 1-8 non-blocking). Parent disposition: **CHANGES_REQUIRED confirmed**, F1 corrections implemented directly by the parent as fix-round17 (see addendum).

---

## Parent addendum (2026-12-09, post-review)

**1. Mid-review mutation — resolved.** The reviewer observed `m3_samples.py` change mid-session
(LOSS_REASONS 15→17 codes, 15:08-15:18). Parent investigation: the concurrent writer was the
*other* agent session (opencode-pty daemon, pid 3014180, session `a117f6aa-7744-414a-b44d-f48a30f1aaa0`)
landing the DECISIONS 049 item 2 Guard product fix into the same checkout — not one of the parent's
subagents, and not the round-16 implementer (whose deltas were RED-verified before the mutation).
Resolution: the Guard fix was accepted (049.2), the harness round-17 corrections were re-based on
the merged tree, and the full suite was re-run on the merged bytes (below).

**2. F1 corrections (fix-round17, parent-implemented):**
- `m3_samples.py`: `AMBIENT_TOLERATED_LOSS` replaced by the pin-coupled map
  `AMBIENT_LOSS_BY_KERNEL_OBJECT` + `ambient_tolerated_loss(sha)` — old object `013e95e4…` →
  `kernel_unsupported_shape`; current object `e0e1ccc3…` → `kernel_ambient_non_ip`; unknown
  object → empty set (fail closed). The delta check additionally disqualifies on any counter
  *decrease* (`loss_counter_reset`), per note 3.
- `m3_samples.approved_sample`: new `ambient_degraded_ok` keyword suppressing exactly one
  problem (the degraded flag, including the bracket-side checks); every other problem is still
  enforced; default False.
- `m3_runner.py`: only the `saturation-baseline` case's `_provenance_gates` passes
  `ambient_degraded_ok=True` (gate detail records `ambient_degraded_ok:true,
  decision:"DECISIONS-049"`); every saturation path keeps the strict default.
- README §3 (pin-coupled semantics + counter-reset) and §case-1 (scoped provenance) rewritten;
  round-16 tests re-anchored to the current pinned object.
- `test_round17_production.py` added: 15 cases — pin-coupled tolerated set (current/superseded/
  unknown object), `kernel_unsupported_shape` in-scope under the current object, counter reset,
  `admission_busy` never tolerated, provenance scoping (default strict / baseline scoped /
  suppressed-only-degraded / halted still enforced), and the two end-to-end case-1 outcomes
  (stable ambient → both gates PASS; growing ambient → provenance PASS + eligibility NOT RUN).

**3. Evidence (parent-run, 2026-12-09):**
- Harness suite on the merged tree: **453 tests OK** (438 round-16 + 15 round-17), ~2.3 s,
  pure in-memory.
- Probe tests: 70 passed / 1 ignored (`cargo test --release`, recognition of the two new codes).
- Release builds: probe `639a1c1c…cdd5` (1,846,464 B), Guard `9e24c014…852f` (5,103,960 B),
  kernel object `e0e1ccc3…f7e62` (183,912 B, 9-slot COUNTERS verified in the maps section);
  `cargo check --workspace --all-targets` and clippy clean; `cargo test -p hydra-guard --lib`
  268, `-p hydra-capture` 77.
- Pins: `m3_contract.py` re-pinned (guard/core/config/kernel object + probe + probe store
  `/var/tmp/hydra-pinned-20261209`); `013e95e4…` and `6f835ffa…` recorded superseded-pending-run
  in `pinned-inputs.json`; `/var/tmp/hydra-pinned-20261208` untouched.

**4. Reviewer notes 1-8 — disposition:** note 3 (counter reset) implemented as
`loss_counter_reset`; notes 1/5/6 are absorbed by the pin-coupled map + scoped provenance +
recorded expectations; notes 2/4/7/8 recorded as future-round hardening items, non-blocking.

---

## Reviewer session (verbatim)

# Review — M3 harness fix-round16 (DECISIONS 049 item 1: delta-based baseline eligibility)

**Exact task ID:** `M3 harness fix-round16`
**Reviewed revision:** on-disk `/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/guard-mirror-saturation/` at HEAD `11cb3d6` (harness untracked), **as re-read at the end of this session** — see evidence limit 3, the file changed under me.
**Verdict: CHANGES_REQUIRED** (two scoped items; the delta *mechanism* itself is correct and I am not asking for a redesign).

## Evidence limits (explicit)
1. No shell (`permission.rejected`): I could not run the 438-test suite, reproduce RED/GREEN, or `cmp` 15→16. All claims below are from reading the on-disk tree plus the product/probe sources that the harness binds to.
2. `/tmp/opencode/.../fix-round16/` is `external_directory`-denied, so I could not diff the delta directory itself.
3. **The reviewed file changed during this review.** My first read of `m3_samples.py` showed `LOSS_REASONS` with 15 codes (lines 98-107) and `AMBIENT_TOLERATED_LOSS` at :654; a later read of the same path shows `LOSS_REASONS` with 17 codes (`admission_busy`, `kernel_ambient_non_ip` added) and every delta anchor shifted +1 (`:655`, `:662`, …). The parent's spot-check anchors (654/657/661) match the *earlier* bytes. The parent must pin a hash of the reviewed bytes and re-confirm the suite on them; my structural findings hold for both variants, but the schema-vs-product alignment below only became visible in the later variant.

---

## Q1 — Semantic completeness vs DECISIONS 049

**(a) Growth of any code, including ambient → disqualify.** Confirmed. `m3_samples.py:699-701` is `row["delta"] > 0` with no slack; 9→11 yields `loss_grew:kernel_unsupported_shape:9->11` (`test_round16_production.py:135-144`), 9→9 passes (`:108-127`). `window <= baseline` is the tolerated form, exactly the decision's wording.

**(b) New code → disqualify.** Confirmed. A new code is in the union at baseline 0, so it trips `loss_grew:<code>:0->n` (:700-701) and, if not ambient, `loss_code_not_tolerated` (:703-704). The tolerated set is a module `frozenset` (:655), and its exact membership is pinned by the test assertion `verdict["ambient_tolerated"] == ["kernel_unsupported_shape"]` (:122-123), so a second ambient code cannot be added silently. **But the set is pinned to the wrong code for the delivered product — see Finding 1(b).**

**(c) In-scope loss at any count, zero growth → disqualify.** Confirmed. `:703-704` uses `window > 0`, independent of delta, so `kernel_scope_miss 2→2` fails with `loss_code_not_tolerated:kernel_scope_miss` and explicitly *not* `loss_grew` (test `:155-165`). Same for `admission_queue_full`, `admission_quota_full`, `kernel_payload_read_failed`, `kernel_reserve_failed`, `kernel_config_invalid`, `userspace_decode_rejected`, `history_rejected` (`:167-179`).

**(d) Halted / completeness / truncated / omitted / unrecognized / unattributable degraded.** All retained in the shared path, in both modes: `capture_incomplete` :755-756, `capture_loss_truncated` :757-758, `capture_loss_omitted` :759-760, `capture_loss_unrecognized` :761-762, `capture_halted` :771-774; `capture_degraded_unattributed` :705-711 fails closed when `degraded` is true and the map is empty. Tests `:181-227`.

**(e) Did delta mode drop an absolute check?** Reason-by-reason against the absolute branch (`:777-795`):

| absolute-only reason | delta equivalent | verdict |
|---|---|---|
| `capture_health_reasons_present` | per-reason loop `:712-717` over `health.reasons` (enum-closed, `m3_samples.py:120-123`) | covered; only `capture_degraded`/`capture_loss_recorded` tolerated |
| `m3_gate_reasons_present` | per-reason loop `:715-717` (probe sets `m3_gate.reasons == capture_health.reasons`, `project.rs:496-501`) | covered |
| `capture_degraded` | attribution + delta (`:705-711`, `:699-704`) | intended |
| `m3_gate_not_eligible` | recorded only (`:817`) | intended |
| `capture_not_healthy`, `capture_health=<value>` | `degraded` flag + reasons + completeness | **no reachable gap**: the probe derives `healthy`/`health` from exactly those inputs (`project.rs:913-982`), so `health="incomplete"` implies a non-empty reason list or `completeness="partial"`, both judged |
| `capture_loss_entries_present` | loss map | **no reachable gap**: probe sets `loss_entries = max(loss_count)` (`project.rs:970`), i.e. entries exist iff the map is non-empty |

Everything else (`success`, tool SHA, uid 0, RPC set, `acked_floor<=durable_sequence`, `no_engine`, `enabled`, kernel object/epoch, identity-bracket stability, revision/policy pins, `atomic_snapshot`) lives in the shared path (`:744-774`, `:798-807`) and is unchanged. **No reachable over-relaxation of a consistent probe sample.** Two *inconsistent-but-schema-valid* shapes are tolerated only in delta mode (`health="incomplete"` with `completeness="complete_for_scope"`; `loss_entries>0` with empty maps) — unreachable from the probe, but `_validate_capture_health` (`:378-392`) could assert those cross-field invariants; see note 2.

---

## Q2 — MAX of the two bracket reads

`sample_loss_map` (`:662-674`) is the honest, conservative reading: kernel/user loss counts are cumulative per epoch, so the later bracket is normally ≥ the earlier, and `max()` only protects against a snapshot taken mid-flush. A code present only in `after` **is** included (window>0 → disqualified) — correct and required. A code at 5 before / 0 after yields 5; within one sample a counter reset cannot pass unnoticed because `epoch_id`/`spool_epoch_id` are in the `stable` drift list (`:510-519`). **Across samples it is not pinned**: the baseline case pins `instance` only (`m3_runner.py:442`), so a re-attach between T0 and the window would reset counters and a negative delta is silently tolerated (`:699-704` only looks at `> 0`). Low likelihood (Guard attaches once at startup), but a decrease means the series changed, not that nothing was lost — see note 3.

## Q3 — Is `before[0]` genuinely pre-traffic?

Yes. `m3_runtime.py:992-995`: `before = [self._sample() for _ in range(2)]`, then `burst = self._traffic(...)`, then `after`. T0 is taken after `_wait_applied` and collector join, so ambient counters may be *low* (not yet accumulated) — that direction is fail-closed (later growth disqualifies), never lax. One real consequence: because every sample from T0 is judged, ambient growth between `before[0]` and `before[1]` — still pre-burst — disqualifies the case. Fail-closed and acceptable, but it is a way for case 1 to be NOT RUN for a pre-burst frame; see note 4.

## Q4 — `ambient_degraded_ok` suppression scope

Correct and tightly scoped. `identity_pin_problems` suppresses only `bracket.<side>.capture.degraded` (`:524-525`); `halted` (`:522-523`), `ack_within_durable` (`:526-527`) and all pins (`:528-543`) still raise. The flag is passed only from `baseline_eligibility` when `baseline is not None` (`:806`); `approved_sample` keeps the strict default (`:624-628`) and its own `degraded` check (`:611-614`). `overflow_proof` (`:866-926`) never reads capture health, so the four-part conjunction is untouched. **However, the parent's model that `approved_sample` is "the saturation path" is incomplete — see Finding 1(a).**

## Q5 — Honesty of recorded evidence

The evaluated list is traced into evidence: `m3_runner.py:440-445` → gate `baseline_eligible` detail `:450-466` (`mode:"delta"`, `decision:"DECISIONS-049"`, `loss_baseline`, `loss_delta`, `ambient_tolerated`, `pre_traffic`, `measured_window`, per-sample `window` rows, `ineligible` rows) → `result["gates"]` (`:923`) → run record (`:1103`, `:1168`). Each per-sample row carries its own `loss_window`/`loss_delta`/`reasons`, so a reader can see *which* sample disqualified. One nuance: the top-level `loss_delta` is computed from the **last** sample only (`:448-449`), not the maximum over samples; with monotonic counters that is the maximum, and any earlier growth already forces NOT RUN — acceptable, but worth knowing. `m3_acceptance` does not consume `baseline_eligible`, the case gate-name list or the delta keys (it re-parses samples, hashes, cleanup, run-set), so **no acceptance change is needed** — confirmed.

## Q6 — Test quality

18 tests, matching the claimed 438 = 420 + 18. The discriminating pairs are real: 9→9 PASS / 9→11 `loss_grew` / new-code disqualify / `scope_miss 2→2` disqualify / `admission_queue_full` disqualify / halted / partial / unattributable / unrecognized / truncated / kernel-object pin / instance pin / absolute-mode unchanged / overflow conjunction untouched (by construction, `overflow_proof` has no health input). No test asserts against a real artifact hash. Weak spots: `test_the_pre_traffic_sample_itself_is_eligible` (`:129-133`) is near-tautological for the delta (a sample compared with itself always has delta 0) — it does still prove degraded-ambient tolerance; `test_admission_and_spool_codes_are_never_tolerated` (`:167-179`) enumerates 7 of the 13 non-ambient codes (behaviour is set membership, so representative — iterating `LOSS_REASONS - AMBIENT_TOLERATED_LOSS` would pin the closed set); `AMBIENT_TOLERATED_HEALTH_REASONS` is never asserted directly; and **nothing covers `kernel_ambient_non_ip` or `admission_busy`, nor the baseline case's overall verdict** — the gap that hides Finding 1.

## Q7 — Invariance and README

Pins unchanged: `PROBE_SHA256 = b70905c3…` (`m3_contract.py:28`), kernel object `013e95e4…` (`:68`) — consistent with the probe being untouched, and README:189 cites the same digest. README §3 (`:160-209`) and case 1 (`:269-276`) are mostly accurate on caps (`:300-301`, `:312`), case-4 reviewed NOT-RUN (`:364`), verdict precedence (`:379-380`) and the round-16 test summary (`:690-693`). Two inaccuracies: README:276 "**This is what makes a baseline possible on a live veth at all**" (false today — Finding 1) and the §3 claim that ambient frames surface as `kernel_unsupported_shape` (`:163-168`, `:174-176`), which the delivered product no longer does (Finding 1(b)). Rounds 9-15 byte-identity I could not `cmp`; I found no round-9..15 anchor shift.

---

# Findings

## Blocking

**F1 — After this round, `saturation-baseline` is still NOT RUN under *either* product state, and README:276 says otherwise.**

Location: `m3_runner.py:423` (`_provenance_gates(before + after, …)`) → `:404-410` → `:385-394` → `m3_samples.py:611-614`; `m3_samples.py:655`, `:703-704`; README:276.

Trigger and failure, branch (a) — currently pinned kernel object `013e95e4…` (`m3_contract.py:68`), i.e. the run-5 product:
- ambient ARP/IPv6 → `kernel_unsupported_shape` → `KernelCounters::indicates_loss()` true (`apps/hydra-guard/src/capture/mod.rs:262-268`) → capture `degraded` (`grpc/control.rs:386-392`) → the probe reports `degraded:true`.
- `baseline_eligible` now PASSes (delta, ambient 9→9).
- **but the same case's `probe_provenance` gate calls `approved_sample`, which hard-rejects `degraded` (`m3_samples.py:611-614`) → NOT RUN → `binding_eligible` false (`:925`) → case verdict NOT RUN (`:1103`) → `run_all` stops before case 2 (`:1112`).**
- So `run.json` would record a self-contradictory case 1: `baseline_eligible: PASS` alongside `probe_provenance: NOT RUN`.

Trigger and failure, branch (b) — the product this same delivery mandates (DECISIONS 049 item 2, already on disk):
- ambient frames are now counted as `ambient_non_ip` (`ebpf/hydra-ebpf/src/classify.rs:85-101`), surfaced as `kernel_ambient_non_ip` (`apps/hydra-guard/src/grpc/control.rs:370`), recognized by the probe (`tests/operator/guard-mirror-status-probe/src/lib.rs:116`), and accepted by the harness schema (`m3_samples.py:99-106`).
- capture is **not** degraded for them (`capture/mod.rs:259-261`, `control.rs:382-385`), so `probe_provenance` passes;
- **but `kernel_ambient_non_ip` is not in `AMBIENT_TOLERATED_LOSS` (`:655`), so `:703-704` emits `loss_code_not_tolerated:kernel_ambient_non_ip` → `baseline_eligible` NOT RUN → case 1 NOT RUN.** The run-5 blocker is renamed, not removed.

Second-order consequence of the same mis-binding: under the item-2 product, `kernel_unsupported_shape` is no longer ambient — it is *in-scope* loss (IPv4 fragments, non-TCP/UDP, malformed; `classify.rs:73-79`, `capture/mod.rs:262-268`). Tolerating it at non-growing counts (`:655`, `:703`) is therefore a relaxation of a code the product classifies as real in-scope loss.

Impact: the operator's next Team2 run still cannot bind case 1, so `run_all` stops at case 1 and cases 2-4 never execute; README §3/§5 asserts the opposite.

Required correction (architect-level, because DECISIONS 049 item 1 names a code that item 2 removes):
1. Bind the tolerated set to the deployed product: include `kernel_ambient_non_ip` (the product's own non-severity-driving ambient code) and stop tolerating `kernel_unsupported_shape` once the re-pinned object exposes the ambient slot — or record an explicit, dated pin-coupled rule if both object versions must be runnable.
2. Stop re-imposing the absolute `degraded` requirement in the baseline case's provenance gate (`:423`). The delta gate already judges `degraded` by attribution + growth + reason list, so a scoped provenance evaluation for `saturation-baseline` only (skip `capture.degraded`, keep success/SHA/uid/RPC/completeness/halted/truncated/unrecognized/ack/pins) closes branch (a) without touching `approved_sample`'s strict default for the saturation cases.
3. Correct README:160-209 / :272-276, and add tests for `kernel_ambient_non_ip` (tolerated at no-growth, disqualified on growth) and for a `saturation-baseline` case whose overall verdict is PASS.

## Notes (non-blocking)
1. **Revision instability.** `m3_samples.py` changed between two reads in this session (LOSS_REASONS 15→17 codes, anchors +1). Pin the reviewed bytes by hash and re-run the suite on them; the parent's spot-check anchors no longer match the current file.
2. **Cross-field consistency not asserted.** `_validate_capture_health` (`:378-392`) permits `health="incomplete"` with `completeness="complete_for_scope"`, or `loss_entries>0` with empty maps; delta mode would accept both (absolute mode rejects). Unreachable from the probe (`project.rs:913-982`), but a cheap fail-closed hardening.
3. **Negative delta is treated as "no growth".** A counter decrease can only mean the series changed (epoch/re-attach). Suggest `loss_counter_reset:<code>` → NOT RUN, or pin `epoch_id`/`spool_epoch_id` across the baseline case's samples (only `instance` is pinned, `m3_runner.py:442`).
4. **Ambient growth between the two pre-traffic samples disqualifies.** T0→`before[1]` is inside the judged window (`:436-445`), which is slightly wider than "during the measured window". Fail-closed, but record the expectation so a NOT RUN for a pre-burst frame is not later read as a product finding.
5. **`admission_busy` will disqualify case 1 on a single contention event** (`control.rs:345`, surfaced per 049 item 2a; run 5 observed exactly one such event mislabelled `admission_queue_full`). Fail-closed is the right semantics for real loss, but the operator should expect case 1 NOT RUN from one admission_busy during the burst.
6. **Top-level `loss_delta` is the last sample's, not the max over samples** (`:448-449`). Equivalent under monotonic counters; per-sample rows are recorded, so no honesty loss.
7. **Test-set pinning:** iterate `LOSS_REASONS - AMBIENT_TOLERATED_LOSS` instead of a hand list, and assert `AMBIENT_TOLERATED_HEALTH_REASONS` contents explicitly.
8. **`m3_acceptance` classifies a schema-refused sample as FAIL, not NOT RUN** (`m3_acceptance.py:154-159`, `:196-197`). With `LOSS_REASONS` now matching the probe this is less likely, but a future product code would turn honest ambient data into a FAIL record.

---

## Headline answer

**A genuine measurement-semantics correction in mechanism, mis-bound in code name — not a threshold move in intent.** The gate is delta-based with zero slack, the tolerated set is closed and pinned, growth of any code disqualifies, in-scope codes disqualify at any count, and the pre-049 absolute gate is preserved verbatim as the fail-closed default (`:777-795`) — that is exactly DECISIONS 049 item 1. What makes it *land* as a threshold move is that `AMBIENT_TOLERATED_LOSS` names the code that item 2 (same delivery) turns into in-scope loss, while the code that now carries ambient traffic (`kernel_ambient_non_ip`) is disqualified. Combined with `probe_provenance` still enforcing the old absolute health requirement on the same case, the change relaxes one code it should not and fails to unblock the case it exists for.

**Returning CHANGES_REQUIRED for `M3 harness fix-round16`, revision HEAD `11cb3d6` (harness untracked; current on-disk bytes, hash to be pinned by the parent).**

---

*End of reviewer session. Nothing below this line is reviewer-authored.*
