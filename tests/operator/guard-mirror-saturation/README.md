# Guard mirror saturation harness (M3) — bounded, pure-tested, NOT RUN

**Status: IMPLEMENTED + PURE-TESTED ONLY. NOT RUN.** No Hydra Core/Guard
process, Unix socket, listener, capture fixture, namespace, mount, BPF program,
container, SSH, VPN, route or VM command was started. No counter, saturation,
drop-rate, throughput, full-mirror, distinct-UID, least-privilege or release
PASS is claimed. The current operator restriction still blocks all Team2 VM
runtime (`docs/multi-backend-progress.md` §1: `10.58.57.3` unreachable).

**Approved component input (not a measurement):**

```text
guard-mirror-status-probe
SHA-256 639a1c1c4b8c1bed34865d2a8dcc65f3d64f686e84f171ad328b609a24c5cdd5
1,846,464 bytes, mode 0755, ELF x86-64 PIE, max GLIBC_2.34
APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST (scoped re-review round 1)
Rebuilt 2026-12-09: DECISIONS 049 item 2 loss-code recognition
(`admission_busy`, `kernel_ambient_non_ip`); prior bytes `b70905c3…`
superseded (pinned-inputs.json records the provenance).
```

That decision approves the **tool** for a bounded mirror-status test. It is not
a counter measurement, saturation result, full-mirror result, runtime proof or
release approval. This harness is a **new unreviewed candidate**: it does not
approve itself.

The original plan directory `/tmp/opencode/guard-mirror-counter-plan-20261205/`
is **absent from this host**. It was not fabricated or restored. Scope was taken
from the explicit assignment, `SPEC.md` §15, the approved probe's actual
README/schema/examples/CLI and the actual Guard/Core/domain sources. Requirement
wording that existed only in the missing brief cannot be verified against it.

---

## 1. What this directory is

A bounded, serial, four-case harness that consumes the approved probe's **actual**
JSON contract and evaluates M3 mirror counters. It is a test/operator artifact,
not a product command. It is not a member of the root Cargo workspace and adds no
proto, codegen, migration, endpoint, config key or product source.

| File | Responsibility |
| --- | --- |
| `m3_main.py` | Production entrypoint: strict CLI, refusal, `--dry-run`, `--execute` gate, `--accept` |
| `m3_runtime.py` | Concrete `ProductionRuntime` (11 methods + sequence) and `production_deps` wiring |
| `m3_acceptance.py` | Independent acceptance: recomputes sample hashes, schema, bindings, attestation |
| `m3_host.py` | Real host facts: /proc, cgroup v2, glibc, route digest, frozen pins |
| `m3_process.py` | Typed command runner, process manager, identity-before-signal, netns argv |
| `m3_probe.py` | Approved-probe subprocess runner: pins, roots, argv, parse, dedupe |
| `m3_traffic.py` | Bounded UDP echo fixture (client + bounded server entrypoint) |
| `m3_config.py` | Guard TOML and Core snapshot writers from the fixed service allowlist |
| `m3_contract.py` | Approved tool identity, frozen pins (`FROZEN_ARTIFACTS` + `artifact_pins`), exact paths/CLI, counter semantics, fixed load/sampling caps, four case definitions |
| `m3_frozen.py` | Pinned reuse closure, pinned executable, static import-boundary guard |
| `m3_bindings.py` | Per-sample run bindings, one common freeze tuple, realpath/sequence dedupe, post-cleanup host attestation |
| `m3_samples.py` | Strict actual-schema ingestion, baseline/approved eligibility, counter deltas, overflow conjunction, collector-error and reset semantics |
| `m3_collector.py` | Bounded owned Unix collector: explicit `--metadata-only`, `--slow-reader --read-delay-ms N` and `--no-read` profiles; no product response |
| `m3_runner.py` | Serial four-case orchestration, gate statuses, hard stop, cleanup/sanitise/attest/export ordering |
| `m3_evidence.py` | Fail-closed sanitisation, bounded read-only export, normalized host status, cleanup verification |
| `test_*.py` | Pure tests with fake deps/model/temp files; no socket, process or network |
| `run_tests.sh` | `python3 -m unittest discover`; no build and no network |

There is **no** `--runtime`, `--stub`, `--fake-provider`, `--probe-path`,
`--sha`, `--bind`, `--connect`, `--endpoint` or `--url` flag and no
caller-supplied executable. `m3_main` constructs exactly one
`ProductionRuntime` through `production_deps`; a test-only `deps_factory`
keyword is the only seam and is not reachable from the CLI.

---

## 1a. Runtime contract (the exact 11 methods + sequence)

The coordinator (`m3_runner`) depends on exactly these methods. The concrete
adapter `m3_runtime.ProductionRuntime` implements all of them; the test suite
implements the same shape with fakes.

| # | Method | Inputs | Output the coordinator reads |
| --- | --- | --- | --- |
| 1 | `host_preflight()` | — | `uid, glibc, cgroup_v2, cgroup_dir, cgroup_dir_source, cgroup_controllers, cgroup_delegated, cgroup_delegation_reason, cgroup_required_launch_command, memory_max_bytes, swap_max_bytes, cpu_max_quota_micros, free_bytes, docker_conflict, docker_observation, docker_opt_in, route_table_digest, netns_inode_readable, probe_sha256, frozen_pins_ok` |
| 2 | `prepare_lab(case, token, sequence_base)` | case, token, base | `queue{queue_bytes,queue_records}, workers, trust_workers, spool_quota_bytes, policy_id, expect_instance, expect_applied_revision, expect_policy_ids, burst{payload_bytes,requests}, sampling{interval_seconds,max_samples}, service{interface,address,transport,port,service_id}, collector_paths{core,guard}, sequence_base` |
| 3 | `run_baseline(token, prepared, plan, sampling, pins)` | as named | `case, before[], after[], collector{handshake,records_seen,sent_bytes,payload_exported,no_product_response}, burst{messages,application_bytes,seconds,service_bytes_identical,raised_after_failure}, measurement{rss_bytes,latency_ms}` |
| 4 | `run_queue_full(...)` | as named | `case, collector{bounded_profile,profile,no_read,handshake,records_seen,sent_bytes,product_responses_sent}, burst{...}, window[], recovery{seconds,final_queue_records,service_bytes_identical,latency_ms,fixture_timeout_ms}, core{stopped_during_traffic,stopped_after_policy_ack,stop_owned_pid,probe_direct_while_down,restart{acked,applied_revision,desired_revision,source,audit_row_present}}, core_down_samples[]` |
| 5 | `run_collector_unavailable(...)` | as named | `case, collector_observation{listener_present,readonly_observation,unowned_host_target,root_parent_checked,reconnect_bounded}, policy_ack{applied_revision,desired_revision}, samples[], poll{bounded_poll,fixed_sleep_seconds,interval_seconds}` |
| 6 | `run_limits(token, prepared)` | token, prepared | `case, core{queue_records_15{status,error_code},unknown_field{status}}, status_before, status_after_rejects, phase1{applied_revision,desired_revision,before_toggle_desired,before_toggle_applied,toggle_status,toggle_error_code,core_rejected,desired_unchanged_by_toggle,applied_unchanged_by_toggle}, phase2{baseline_applied_revision,before_toggle_applied,applied_reference,desired_revision,applied_revision,core_accepted,toggle_status,guard_error_code,guard_observable,snapshot_wide_rejection_observed,a_applied_after_rejection}, fixtures{core_paths,guard_trust_paths,root_owned_0700,arbitrary_or_opposing_host,self_reported}, guard_connections_to_b, guard_result, baseline_applied_revision, applied_revision_after_b, runtime_counters_unchanged, counter_comparison, samples, desired_after_b, desired_not_applied_recorded, audit_actor_id` |
| 7 | `cleanup(case, token)` | case, token | `ok, cleanup_attempted, children_stopped, markers_removed, evidence_preserved, verify{lab_root,marker,owned_pids_before,rm_result,evidence_root}` |
| 8 | `sanitize_evidence(case, token)` | case, token | `ok` (fail-closed) |
| 9 | `host_attestation(case, token)` | case, token | attestation with `raw_files`, `host_status{before,after,required_tools}`, `artifact_files`, `status_files` |
| 10 | `export_evidence(case, token)` | case, token | `ok, rows, whole_db_copied:false, private_auth_fields_included:false` |
| 11 | `make_binding(case, token, run_id, sequence, sample_sequences)` | as named | a `guard-mirror-saturation-binding-v1` object |

A `guard_result.observable:false` means the running Core does not expose the
Guard rejection code; the case is then **NOT RUN**, never a fabricated
`collector_not_approved`.

---

## 2. Reuse closure (frozen, read-only, actual content)

Only five immutable helper files are imported. They are not copied, edited or
re-exported. The closure is the **actual minimal import closure**:

```text
mirror_api       -> mirror_config
collector_frames -> mirror_archive
collector_stats  -> stdlib only
```

| Reused file | SHA-256 |
| --- | --- |
| `guard-mirror/mirror_config.py` | `2f28b458af5367cc8b5f73002e8b8c6f640f98d63551101aacc0161cfded18f2` |
| `guard-mirror/mirror_api.py` | `70cb74a2ad2b5904ded64c8b3a31966ddc0e5634a22c2c3349a0dd3e522f72ce` |
| `guard-mirror/mirror_archive.py` | `bd8e4dc25615cf8b2bb0f559374159822e453a57d1e2c7d6fccc051fc525a564` |
| `guard-mirror-collector/collector_frames.py` | `4db230551e1ba86d205dc01647c982205f5ef9653f86ace41a2a2f03668608e3` |
| `guard-mirror-collector/collector_stats.py` | `c032446d629ca21763e1a7b1d164a9b055c611bdbfa46f0fb4c8c96abaffe491` |

`m3_frozen.ensure_reuse_paths()` verifies every pin **before** adding the helper
directories to `sys.path`, so a swapped helper is refused before import.
`mirror_config` is in the closure (the earlier missing-closure bug is closed
here). The M2 **driver is never imported or executed**, and no Team1 read-only
constant is sourced into this Team2 harness. The executed auth helper
`guard-team1/bootstrap_user.py` is pinned separately
(`6c7ef600…d3ff2`) and verified before launch.

**Staging manifest count is declared from actual source, not copied history.**
The reuse closure is **5 files**. The harness source manifest adds the files in
this directory (7 harness modules + 7 test modules + `run_tests.sh` + this
README = **16** at delivery, so the combined manifest is **21** entries). The
historical M2 “17-file” number
and the assignment's illustrative `19+5+2=26` arithmetic do **not** describe this
minimal closure; no file was copied to make a number match. `m3_frozen` computes
the count and SHA at runtime from the actual files.

---

## 3. Approved probe CLI and output (authoritative, not guessed)

```text
guard-mirror-status-probe \
  --socket /root/hydra-mirror-saturation-<token>/run/guard.sock \
  --output /root/hydra-mirror-saturation-evidence-<same token>/artifacts/mirror-status/sample-<seq>.json \
  --sequence <0..999> \
  [--timeout-ms <100..2000>] \
  [--expect-instance <id>] \
  [--expect-applied-revision <n>] \
  [--expect-policy-id <id> ... (max 4)]
```

* Exactly three read-only RPCs: `GetStatus` → `GetMirrorStatus` → `GetStatus`
  over one UDS. No actor, API mutator, stdout sample mode or relaxation flag.
* The tool derives the evidence root as a **strict sibling** of the lab root from
  the **same token**. The harness never double-prefixes or guesses a root.
* Exit `0` success; `2` usage/path refusal; `3` connect/RPC/status/expectation/
  bracket/capture/output refusal. `success:true` is a valid read-only sample,
  **not** a health verdict.
* The sample is written root-owned `0600`, no-clobber (`create_new` +
  `hard_link`), sequence-named. Every ancestor is root `0700` and checked before
  the tool runs.

Join keys the harness uses: `sequence` + token, `provenance.probe_binary_sha256`,
`request_socket_path`, `rpc.calls`, `bracket.before/after`, `capture_health`,
`m3_gate`, `mirror.*`, `timing.*`, `units.*`. It does **not** join on
`observed_at` (wall clock, not unique).

### Baseline eligibility is delta-based (DECISIONS 049)

**The gate is delta-based, per DECISIONS 049 item 1 (operator, 2026-12-09).**
Run 5 proved the old zero-loss gate unsatisfiable: ambient ARP / IPv6 ND frames
on any live veth bump the product's `kernel_unsupported_shape` counter, so
capture reads `degraded` and the probe's per-sample
`m3_gate.eligible_for_baseline` is false — every pre-traffic sample was
ineligible and no baseline could be taken. DECISIONS 049 item 2 (same delivery)
then renamed the ambient loss code in the product itself: the kernel counts
out-of-scope non-IP frames in a dedicated `kernel_ambient_non_ip` slot and
`kernel_unsupported_shape` again means in-scope loss only.

The harness therefore baselines the ambient loss at the **pre-traffic sample T0**
(`before[0]`) and judges every sample from T0 through the post-burst window
against that baseline:

* **tolerated (pin-coupled, round-16 review F1):** which code carries ambient
  traffic is a property of the **pinned kernel object** the sample reports.
  Under the current DECISIONS 049 item 2 object (`e0e1ccc3…`) ambient non-IP
  frames surface as `kernel_ambient_non_ip`, and that code — and only that
  code — is tolerated, including the `capture_degraded` /
  `capture_loss_recorded` health reasons it causes. Under the superseded
  run-5 object (`013e95e4…`) the tolerated code was `kernel_unsupported_shape`.
  A kernel object outside this map tolerates **nothing** (fail closed);
* **non-severity, recorded (DECISIONS 051):** `kernel_preview_truncated` is
  counted for records that **reached** the ring with a bounded 128-byte preview
  shorter than the packet — designed bounded-capture behaviour, not capture
  loss (a record lost to a failed reserve is `kernel_reserve_failed`). The
  product itself excludes it from `KernelCounters::indicates_loss()` and
  `capture_degraded` ("reported, never severity-driving"). Run 6 measured
  `0 → 400` for the 200-byte-payload baseline burst, so DECISIONS 051 makes the
  code non-severity-driving here too: it is recorded in `loss_delta`, never a
  disqualifier. **Record loss is not in this class** — `mirror_dropped` and
  every other code below still disqualify on any growth;
* **disqualified:** any growth of a severity-driving code, any **decrease** of
  any code (`loss_counter_reset` — a dropping counter means the series changed
  (epoch change / re-attach), not that nothing was lost; this integrity check
  applies to every code, including the tolerated and non-severity ones), any
  code that is not the tolerated ambient code of the reported object
  (`kernel_scope_miss`, `kernel_unsupported_shape` under the current object,
  `admission_queue_full`, `admission_busy`, `admission_quota_full`,
  `mirror_dropped`, `kernel_payload_read_failed`,
  `kernel_reserve_failed`, `kernel_config_invalid`,
  `userspace_decode_rejected`, `history_rejected`, …)
  at **any** count, with or without growth; a new code appearing; a halted
  capture; a `partial` scope; an unattributable `degraded` capture; a truncated
  or unrecognized loss map; and any pin mismatch;
* **unchanged strict checks:** `success:true`, the approved tool SHA, uid 0, the
  fixed three RPC calls, `completeness:"complete_for_scope"`,
  `acked_floor <= durable_sequence` on both bracket reads,
  `mirror.no_engine:false`, `mirror.enabled:true`, the expected applied revision
  and exact policy-id set, `atomic_snapshot:false`, and the stable identity
  bracket (instance, epoch, kernel digest `e0e1ccc3…`, mode `observe`,
  revisions, build version, capture durability).

The verdict and the reasons are recorded truthfully in the `baseline_eligible`
gate detail: `mode:"delta"`, `decision:"DECISIONS-049"`, `loss_baseline`
(per-code T0 counts), `loss_delta` (`{baseline, window, delta}` per code),
`ambient_tolerated`, `pre_traffic`/`measured_window`, the per-sample `window`
rows and the `ineligible` rows. The probe's own absolute
`m3_gate.eligible_for_baseline` is recorded unchanged — it is the upstream
signal, not the gate.

A sample evaluated **without** a T0 baseline keeps the pre-049 strict gate
(zero loss, `healthy`, `m3_gate.eligible_for_baseline:true`), so nothing is
relaxed when there is no baseline to compare against.

Any failure is **INCONCLUSIVE → NOT RUN (exit 3)**, never `0` and never a probe
failure. A `capture` category exit means the Guard halted and there is no
measurement. A `status:unhealthy` sample with an expected `mirror_dropped` entry
is still a valid measurement, but it is not baseline-eligible. **The overflow
verdict conjunction (queue at the record bound + positive drop delta + no
`last_error` + flat emitted) is untouched by this change.**

---

## 4. Counter semantics (actual product source)

| Field | Actual meaning | Never read as |
| --- | --- | --- |
| `queue_bytes` | Retained heap weight = `encoded_len + 512` per queued record (`record.rs`, `RECORD_RETAINED_OVERHEAD`) | wire bytes, dropped bytes, payload bytes |
| `emitted_bytes` | Encoded wire bytes forwarded | retained heap |
| `queue_records` / `emitted_records` / `dropped_records` / `filtered_records` | record counts | bytes |
| `dropped_events` | capture aggregate (`dropped_admission + mirror_dropped + drain_loss_total`) | sum of the loss map |
| `spool_bytes` | bytes; `durable_sequence`/`acked_floor` records; loss counts events | one common unit |

* Minimum legal queue profile: `queue_bytes >= 65536`, `queue_records >= 16`
  (`config.rs`). At 16 records with small UDP observations the **record cap binds
  first**; the harness uses `65536/16` for the tiny profile.
* The engine worker count comes from `[mirror].workers` (configured `1`).
  `[mirror_trust].workers` is validated (`1..=8`) but **unused** by the engine
  (`app.rs` assigns `mirror_config.max_workers = config.mirror.workers`). The
  harness records both but **never claims a hard worker ceiling or liveness from
  the trust field**.
* Maximum policies is 32; the probe refuses more. `destinations` is always `[]`;
  the wire has no per-collector health, no worker liveness and **no per-reason
  drop-count map**.
* Per-policy counters reset on each **accepted** apply revision (fresh
  `PolicyCounters`). Global `dropped_records` is per Guard process and not
  monotonic across a restart. Compare per-policy counters only on the **same**
  active revision; a reset is not a loss.
* Samples may show capture counters advancing between the two `GetStatus` reads.
  That is valid for a non-atomic three-RPC bracket; the future gate uses a
  bounded stable **window**, never “sum fields as if they were one instant”.

### The only accepted queue-overflow proof (case 2)

A conjunction, all inside one bounded stable window and one active revision:

1. measured `queue_records == 16` (the record bound; not merely non-zero);
2. global `dropped_records` strictly increased;
3. `last_error_present == false` (so it is not a sink error);
4. per-policy `emitted_records` flat (no forwarding progress).

If any part is missing the case is **INCONCLUSIVE / NOT RUN**. The harness never
invents a `QueueFull` reason count, never raises the socket buffer or load after
a failure, and never retries until pass.

Collector-error (case 3) is the separate shape: queue near zero + a present
sanitized `last_error` (collector class) + a positive drop delta. It is labelled
**“bounded admission pressure consistent with a collector error”**; the gate
does **not** claim the reason level and does **not** call it queue overflow.

---

## 5. The four cases (serial, fresh labs, one run)

Every case is its own owned lab and evidence root derived from the **same
token**, with a common freeze tuple (run id, binding schema, job root, source
manifest) and a case count of four. A historical or duplicate binding is
refused. A case may have a fresh UID/root group; the current lab is root/root.

### 1. `saturation-baseline`

* Engine on: enabled policy ACKed and the bounded Guard mirror view ready.
* Eligibility is the **delta-based** gate of DECISIONS 049 (see §3,
  "Baseline eligibility is delta-based"): the
  pre-traffic sample T0 baselines the ambient code of the pinned kernel object
  (`kernel_ambient_non_ip` under the current object), and only growth, a
  counter reset, a non-tolerated code or an in-scope capture failure
  disqualifies. This is what makes a baseline possible on a live veth at all.
* The case's `probe_provenance` gate is scoped for this case only
  (round-16 review F1): it passes `ambient_degraded_ok` so a capture degraded
  by a *stable* ambient count does not re-impose the absolute degraded
  requirement the delta gate exists to judge; the gate detail records
  `ambient_degraded_ok:true, decision:"DECISIONS-049"`. Every other problem
  (synthetic/unapproved tool, halted capture, incomplete capture, ack-ahead,
  identity/pin drift) still fails the gate, and every saturation-window path
  keeps the strict default.
* Observed zeros **before** traffic from copied actual-tool samples (never a
  random zero assumption): queue bytes/records, global drops, per-policy
  emitted/dropped.
* A controlled small **UDP** selected-service fixture (`guard-udp`, one Guard
  service under the current boundary). The burst is **paced** at
  `BASELINE_CLIENT_INTERVAL_MS = 10` ms/request (DECISIONS 052): 200 requests
  take ~2 s, well inside the 25 s budget. The baseline contract is a
  zero-queue/zero-drop baseline at the pinned 64-record policy queue, and an
  unpaced burst overflows that queue on arrival rate alone (run 6 measured
  `mirror_dropped: 0 → 35` with 300 emitted and 64 queued); pacing keeps the
  queue near zero with the same plan, caps, queue pin and product defaults.
  TCP is out of scope; if included it must be labelled unobserved TCP and is
  not Guard enforcement proof.
* An immutable valid collector handshake in **metadata-only** mode: handshake
  parsed, frame counts/lengths/labels exported, zero payload bytes, zero product
  responses, zero sent bytes.
* Bounded RSS/latency raw measurements recorded; unit counters bounded after
  traffic.

### 2. `saturation-queue-full`

* Validated tiny queue `65536/16`; `[mirror].workers=1`, trust workers `1`
  (recorded, unused).
* Owned **slow-reader** Unix collector (`--slow-reader --read-delay-ms 200`):
  handshake, then reads one bounded batch per 200 ms — slower than the 20 ms
  client arrival cadence, so the 16-record queue fills and admission drops
  accumulate while the sink keeps *succeeding* (so `last_error` stays absent).
  A `--no-read` collector would produce a permanent sink error and make the
  `last_error_absent` gate impossible; that is why case 2 does not use it. The
  collector never sends a product response; bounded `SO_RCVBUF`; root peer.
* **Fixed before the test:** ≤12 MiB both directions application traffic,
  ≤9000 application messages, ≤25 s burst, ≤45 s recovery. One UDP echo request
  yields two application messages (request + response), so the request count is
  capped accordingly. No loop-until-pass and no load raise after failure.
* Sample every 0.1–0.25 s, bounded count, same active revision.
* Prove overflow with the four-part conjunction; release the collector through
  its **owned control file/signal**, poll ≤45 s, require queue recovery and
  service byte/latency within the existing fixture timeout (not an invented
  performance SLA).
* Deliberately `SIGTERM` the **owned** lab Core during traffic after the policy
  ACK, to show the Guard data path/mirror does not depend on a Core consumer.
  The Guard keeps its last-known-good snapshot. Use **only the direct probe**
  while Core is down. Capture spool quota is ≥64 MiB so ≤12 MiB traffic cannot
  accidentally saturate capture; if capture health degrades, the case is NOT
  RUN/M3-inconclusive, not PASS.
* Restart the **owned fixed** Core binary afterwards; require the canonical
  `/mirroring/status` ACK (not a cached projection) and the audit row. Same-UID
  root lab is allowed for M3 and is **not** a least-privilege proof.

### 3. `saturation-collector-unavailable`

* Approved owned UDS path with **no listener** or a controlled close; positive
  policy ACK; bounded UDP service fixture.
* The burst is driven by a continuous client and the three samples are taken
  **while it is still running** (after a progress barrier, before the result
  file), so the worker's sink-error drop burst falls inside the sampled window.
  Sampling only after the burst finished would miss it.
* Observe `last_error_present` plus a positive sink-drop delta; queue is
  bounded/near zero and drains best-effort. Do **not** call this queue overflow.
* No blind fixed sleep: bounded poll of actual counters/error with a typed
  observation. Unavailability is observed by read-only `lstat`/process checks,
  not by a literal `TRUE`, and never against an unowned host target.
* Raw `last_error` is redacted to class/errno/SHA-256/length only.

### 4. `saturation-limits-and-rejection`

* Local limit validation rejects `queue_records=15` and `queue_bytes=65535`
  (`invalid_budget` bounds), accepts `16/65536`.
* Actual Core API rejects `queue_records=15` with HTTP 400
  `{"error":{"code":"invalid_budget",...}}` and rejects an unknown field with
  HTTP 422 (`serde deny_unknown_fields`), preserving desired/applied revision
  and runtime counters.
* **Core operator allowlist is actually configured (two-phase, honest):** every
  Core start passes `--operations <lab>/core/operations.json`, whose
  `mirror_allowlist` lists only the owned-lab collector(s) with a `unix` endpoint
  under the lab and `unix_local_socket` `expected_uid` matching the lab uid
  (matching `render_guard_toml`). The shape is the real product schema
  (`operations.rs` `Settings` + `mirroring.rs` serde); no wildcard collector.
* **Phase 1 — Core allowlist {A} only.** The toggle CAS sends the **per-policy**
  `desired_revision` (M1 `driver.sh:656-666`), so it is not a 409. Enabling a
  policy that targets approved-collector **B** is refused by Core with HTTP 400
  `collector_not_approved`; the refused toggle advances **neither** the global
  desired nor applied revision (compared immediately before/after the toggle, not
  desired-vs-applied, because the B creates legitimately bump desired).
* **Phase 2 — restart the owned Core with allowlist {A,B}.** Enabling B is
  accepted by Core (2xx, desired advances). The Guard, whose `mirror_trust`
  contains **A only**, revalidates the **whole** snapshot allowlist and rejects it
  wholesale. The harness records `applied_revision` unchanged, the real history
  `error_code`, and explicitly that the **applied revision did not advance**
  (`a_applied_after_rejection: false`): A remains applied at the previous accepted
  revision R and is not applied at the new desired revision (snapshot-wide
  rejection). The harness does not claim "A stays applied at the new revision".
* The gate is `b_collector_never_applied_or_contacted` (with
  `snapshot_wide_rejection_observed`); `guard_rejects_b_only` is removed. A phase
  whose rejection reason cannot be observed is **NOT RUN**, never PASS.
* **Per-policy pins (M1 `verify_mirror.py:499-527`).** `_refresh_pins` selects a
  policy when it is enabled and its **per-policy** `applied_revision ==
  desired_revision`; `--expect-applied-revision` stays the **global** applied
  revision (the Guard's snapshot-level value). Per-policy applied is never
  compared to the global revision — they are different counters.
* **Case 2 pacing.** The queue-full client sleeps a bounded `--interval-ms`
  between requests so it is provably in flight when Core stops; the gate requires
  measured overlap (alive at stop **and** progress after stop), else NOT RUN.
* The audit actor is the JWT subject UUID from `/auth/me`, never the username.

---

## 6. Gate statuses, exit codes and acceptance

Gate statuses are `PASS`, `FAIL`, `NOT RUN`. Verdict precedence: any `FAIL` →
`FAIL`; else any `NOT RUN` → `NOT RUN`; else `PASS`.

| Exit | Meaning |
| --- | --- |
| `0` | every gate PASS (four cases, one freeze tuple, cleanup/attestation complete) |
| `1` | a gate FAILed or a case contract was violated (hard stop, no retry) |
| `3` | a required gate cannot be proven (INCONCLUSIVE / NOT RUN) — never a silent 0 |

Common gates: host root/glibc≥2.39/cgroup-v2/**bounded delegated cgroup**
(`host_cgroup_delegated`)/2 GiB memory/zero swap/200% CPU/≥1 GiB free headroom/
Docker precondition/unchanged route table/fresh netns, approved probe identity,
frozen pins (staged and re-verified), `host_reuse_closure` (advisory
volatile-helper drift), cleanup verified, evidence sanitised before export,
post-cleanup host attestation, private metadata-only export. `--accept` adds
`host_preflight_recorded` (the persisted Docker window decision). Case 2's
collector gate is `collector_bounded_profile` (slow-reader **or** no-read), not a
"no-read only" claim.

### Docker precondition semantics (`host_no_docker_conflict`)

The gate reads one bounded `docker ps --format` and never stops a container:

| Observation | Status | Meaning |
| --- | --- | --- |
| docker CLI genuinely absent (executable missing) | `PASS` | no container can be running |
| docker CLI exists but exits 127, or `docker ps` fails | `NOT RUN` | the host is not proven clean; fix the daemon/CLI |
| no running container | `PASS` | clean host |
| standing unrelated containers | `NOT RUN` | another lab is running and was **not** touched |
| standing unrelated containers **+ `--docker-window-safe`** | `PASS` | the operator declared the window safe; the measured container list and the assertion are both recorded in the gate detail |
| any Hydra container | `FAIL` | a real conflict; the operator declaration does not cover it |
| observation never performed (`no_runner`) | `NOT RUN` | an unobserved host is never a clean host |

`--docker-window-safe` is a recorded operator assertion, not a bypass: it does
not disable the observation, does not filter the list and does not stop another
lab.

**Where it is recorded (B1).** Every `--execute` run writes the measured host
preflight into `run.json` under `host_preflight`
(`m3_contract.HOST_PREFLIGHT_SCHEMA`), whatever the flag and whatever the
outcome:

```text
run.json
  host_preflight.schema                 guard-mirror-saturation-host-preflight-v1
  host_preflight.cgroup_dir             the process's own cgroup directory
  host_preflight.cgroup_dir_source      own_cgroup | own_init_parent | hierarchy_root
  host_preflight.cgroup_delegated       bool
  host_preflight.cgroup_delegation_reason
  host_preflight.memory_max_bytes / swap_max_bytes / cpu_max_quota_micros
  host_preflight.docker_observation     {status, containers, hydra_containers,
                                         observed_total, truncated, returncode}
  host_preflight.docker_gate            the full host_no_docker_conflict gate:
                                        {status, detail{observed_containers,
                                         observed_count, observed_truncated,
                                         hydra_containers,
                                         operator_declared_window_safe,
                                         operator_assertion, reason}}
  host_preflight.docker_opt_in          the --docker-window-safe value
```

`--accept` surfaces and validates it with the `host_preflight_recorded` gate: a
record that is missing is `NOT RUN` (the window decision cannot be audited), a
`PASS` over a standing container list without `operator_declared_window_safe` is
`FAIL`, and a `PASS` while a Hydra container was observed is `FAIL`. The
acceptance summary prints the docker status, the observed count and the
declaration. `--dry-run` starts nothing, so it states the declaration is only
recorded when `--execute` runs.

The host gate wording “free 30 actual routes” is not a product contract. The
harness records the actual route count/table digest and requires it unchanged;
it does **not** invent a minimum of 30 routes. This interpretation is explicit,
not silently substituted.

**Attestation** is built **after cleanup** from immutable raw status/source/
artifact/case/time file hashes. It is not a before/after sample, never reuses a
before file as an after file, and never accepts a raw self-PASS.

---

## 7. Safety and security boundary

* **Production network path implemented but NEVER executed locally; all local
  verification is mocked and performs no runtime action.** In production the
  harness opens: the approved lab UDS (`GetStatus`/`GetMirrorStatus`), the owned
  collector Unix socket, the **per-lab** Core HTTP loopback base
  (`127.0.0.1:<port>`, no proxy, no redirect), and a bounded UDP echo **inside the
  owned netns** to `192.0.2.10`. There is no host-network lab traffic.
* The service scope is a fixed allowlist (`lab0`, `192.0.2.10`, `guard-udp`
  `21090` / `guard-tcp` `21080`) derived from the frozen example config and the
  M1 fixture. The adapter must refuse any other interface/address/port; there is
  no arbitrary `--bind`/`--connect`/endpoint input.
* No SSH credential, password, JWT or bearer token is written to a file, env or
  argument. If the future Core API needs a token, it is held in memory as
  canonical JSON `0600` under an owned `0700` ephemeral path only when the
  existing approved API requires it, and never printed.
* HTTP has no environment proxy, no redirect, a 4 MiB response bound, explicit
  timeouts and a 60 s re-login bound with a stable actor. Typed error categories
  only; no raw server text or untrusted JWT message is printed.
* Sanitisation runs **before** record/DB/API-evidence copy, binding verification
  and export, and fails closed. Cleanup of physical owned processes/namespaces
  runs first even on failure.
* Export never copies the whole Core database. It performs bounded read-only
  `SELECT`s on allowlisted `audit`/`traffic`/`source` columns only, drops private
  auth fields and writes a metadata-only private file. No token-named file or
  private key is exported.
* Cleanup removes **only owned state, strictly inside the owned lab root**, after
  all owned children/namespaces are stopped; PIDs are re-checked by
  start-time+exe+netns inode. The lab root is harness-owned, and only the harness
  and its own spawned Guard/Core/fixture children write there, so teardown
  removes their contents recursively — databases, AF_UNIX sockets, spool segment
  files, lock dotfiles and nested directories — then the directories. It refuses
  a mount point, a traversal path or a symlinked lab root, unlinks a symlink
  instead of following it, treats ENOENT as already gone, and reports
  `removed_count`/`by_kind`/`notable` (sockets, FIFOs, files ≥1 KiB). A removal
  failure preserves the private evidence and fails the clean-host gate. No
  `SIGKILL` crash-proof cleanup guarantee is claimed (a trap is not crash-proof).
* No wildcard attachment, no qdisc/firewall/route/remount change, no arbitrary
  collector, no production traffic, no RCE/replay/secret/flag/submission and no
  response-forward selector. The same-UID root lab is **not** a UID security or
  global-capability claim.
* `STRICT_RESPONSE`, `SHADOW`, `FAST`, HMAC/TLS collectors and full mirroring
  are **not implemented or required** by this scope.

---

## 8. VM prerequisites for the future Team2 run (NOT RUN)

The route is currently missing and Team2 is unreachable. Do **not** run any
connectivity check, SSH, route, VPN, Tailscale or hypervisor change from this
host. When the operator restores the route and the parent reviews this exact
candidate, the VM stage requires:

1. Team2 `10.58.57.3`, scope `guard-mirror-saturation`, root identity, same-UID
   lab (not least privilege).
2. glibc ≥ 2.39 on the host; the approved probe itself needs only GLIBC 2.34.
3. cgroup v2 with the harness launched inside a **bounded, delegated systemd
   scope** (§8b). The probe reads `memory.max`/`memory.swap.max`/`cpu.max` from
   the process's **own** cgroup directory (derived from `/proc/self/cgroup`),
   never from the hierarchy root, which has no limit files. Required: 2 GiB
   memory, swap 0, CPU quota 200%.
4. Docker precondition per §6: no Hydra container; a standing unrelated lab is
   `NOT RUN` unless the operator records `--docker-window-safe`. Actual route
   table captured before and required unchanged; fresh netns inode; PID identity
   = start-time + exe + netns inode (no stale-PID reuse).
5. Frozen Guard `9e24c014…`, Core `89f41a8c…`, kernel object `e0e1ccc3…`,
   config `705c8eda…`; DECISIONS 049 item 2 rebuild (2026-12-09): Guard and
   kernel object re-pinned, Core and config byte-unchanged. No rebuild and no
   new pin beyond that record. The operator must make these four files
   available on the VM **locally** and point
   `HYDRA_M3_ARTIFACT_SOURCE` at the directory that holds them (each file named
   by its `relname`: `hydra-guard`, `hydra-core`, `guard-ebpf.o`,
   `guard.example.toml`). See §8a.
6. Create **each** lab/evidence directory explicitly `0700` root (do not rely on
   `mkdir -p` umask inheritance), including
   `/root/hydra-mirror-saturation-<token>/run`,
   `/root/hydra-mirror-saturation-evidence-<token>/artifacts/mirror-status`.
7. Validate the lab Guard TOML with the pinned `hydra-guard --config-check`
   later; do not start Core/Guard locally now. The rendered
   `[kernel].expected_object_sha256` is the kernel object's **SHA-256 digest**
   (computed at render time from the staged, pin-verified `guard-ebpf.o`), never
   its path: the pinned Guard requires 64 lowercase hex characters. The harness
   validates that field itself before `guard --check`, so a wrong value fails
   closed with the field name instead of an opaque config refusal (run-4 D1).
8. Copy-only approved probe binary; verify its SHA before the first sample.
9. Run the four cases serially under the parent harness review. A sample with
   ineligible baseline, a bracket exit, an unexpected loss/truncation or a
   policy-set mismatch is **NOT RUN**, not data.

---

## 8a. Frozen-artifact staging (portability, fail-closed)

The pins above are the **contract**. The *location* of the pinned bytes is not
part of the contract: the earlier harness hard-coded the original build host's
absolute paths, which do not exist on Team2, so `host_frozen_pins` was NOT RUN
and every case was `case_not_started`.

`m3_contract.resolve_artifact_source(name)` now resolves each artifact from
`HYDRA_M3_ARTIFACT_SOURCE/<relname>` when that env var is set, otherwise from
the documented `default_source` (a repo-relative default, e.g. the kernel
object, is anchored at the repo root). `m3_runtime._stage_frozen_artifacts()`
then, for **every** artifact:

1. reads the resolved source file, refusing (fail-closed, with the artifact name
   and path) if it is missing;
2. verifies its SHA-256 against the pin **before** use;
3. writes the lab-owned staged copy under `<lab>/frozen/<relname>` with the
   pinned mode (`0755`/`0644`);
4. **re-verifies** the staged copy's SHA-256 and refuses on any mismatch.

Only the staged copies are executed/passed to Guard/Core; the source path is
never used directly. There is no substitute binary and no relaxed pin: a drifted
or absent artifact is a hard, explicit failure, never a silent substitution. The
staged files are removed by the ordinary lab cleanup.

**Reused-helper pins and the volatile helper.** The five reused helper files in
§2 stay hard-pinned. `guard-identity/uid_probe.py` is declared **volatile**
(`contract.VOLATILE_REUSE`) because another workstream is actively editing it;
its drift is reported as a `host_reuse_closure` portability defect (advisory
detail, not a case blocker) instead of being silently re-pinned each round or
crashing the import. The parent settles that pin.

**Token bound.** `--token` is `[A-Za-z0-9._-]{1,53}`. The derived collector
socket path is `/root/hydra-mirror-saturation-<token>/run/collector/A.sock`,
whose prefix already spends 46 bytes of the product's 100-byte limit; 53 is the
largest token that keeps the path within it. The Guard socket path is checked
against `sun_path`'s 108 bytes **including the trailing NUL**, so a 108-byte
path is refused (`>= 108`), i.e. the path must be ≤ 107 bytes. An over-long
token is refused before any directory is created — never truncated.

---

## 8b. Required operator launch: bounded, delegated systemd scope

`--execute` **must** run inside a bounded, delegated cgroup. This is not a
convenience: cgroup v2 exposes `memory.max`/`memory.swap.max`/`cpu.max` only in
a non-root cgroup, and the kernel's no-internal-process rule forbids enabling a
controller in a cgroup that holds processes. The harness therefore reads the
real limits from its own scope and creates the lab child under that same scope.

The exact supported launch (this is also the string the preflight names when the
launch is wrong, `m3_contract.LAUNCH_COMMAND_TEMPLATE`):

```sh
systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  --property=Delegate=yes --unit=hydra-m3-<token> \
  --setenv=HYDRA_M3_OPERATOR_TOKEN=<operator-token> -- \
  python3 tests/operator/guard-mirror-saturation/m3_main.py \
  --token <token> --run-id <run-id> --job-root <job-root> --all --execute
```

Required properties and what each provides:

| Property | Why it is required |
| --- | --- |
| `-p MemoryMax=2G` | `memory.max` = `2147483648` in the harness's own cgroup (gate `host_memory_bound`) |
| `-p MemorySwapMax=0` | `memory.swap.max` = `0` (gate `host_swap_zero`) |
| `-p CPUQuota=200%` | `cpu.max` = `200000 100000` (gate `host_cpu_bound`) |
| `--property=Delegate=yes` | systemd does not manage the subtree; the harness may create cgroups below the scope |
| `--scope` | the harness process itself is placed in the bounded scope (not a transient service that exits) |

The entrypoint path is still repo-root-relative, so the operator launches from
the repository root; the fixture children no longer depend on that working
directory (they receive `PYTHONPATH=<harness dir>`), so a relaunch from the stage
root or `/root` imports them correctly (run-3 D1).

**What the preflight verifies (read-only).** `m3_host.resolve_cgroup_dir` derives
the process's own cgroup from `/proc/self/cgroup`; the probe reads
`cgroup.controllers` and the three limit files **there** and reports
`cgroup_delegated` with one of: `ok`, `no_cgroup_v2`, `hierarchy_root`,
`limits_unavailable`, `controllers_not_delegated`, `memory_not_bounded`,
`swap_not_zero`, `cpu_not_bounded`. Only `ok` passes `host_cgroup_delegated`; a
failure is `NOT RUN` with the reason, the observed values and the exact launch
command. A process at the hierarchy root (`0::/`) is reported honestly as
`hierarchy_root` — the harness does not invent limits the kernel does not
expose. A process already inside an owned `hydra-m3-<token>-init` cgroup reads
the limits from its parent scope.

**What the lab does at `prepare_lab`.** Before creating the per-case scope the
harness enables `+memory +cpu` in the scope's `cgroup.subtree_control`. Because
that cgroup holds the harness process, it first creates the owned child
`<scope>/hydra-m3-<token>-init` and moves itself into it; the ancestor
`memory.max` still bounds it hierarchically. It then creates
`<scope>/hydra-m3-<token>` with `memory.max`/`memory.swap.max`/`cpu.max` and
joins every owned Guard/Core/echo/collector PID to it. The `-init` cgroup holds
only the harness process and is released when the operator's systemd scope
exits; the per-case lab scope is removed by the harness. If the launch was not a
bounded delegated scope, `prepare_lab` fails closed with the same reason and
launch command instead of degrading. If the controllers-enable write itself
fails, the owned init cgroup is still recorded and reported by `destroy`
(`init_cgroup`, `reason: init_cgroup_remaining`), so `cleanup_verified` cannot
PASS while it exists; the cleanup parent is the stored scope, never re-derived
from `/proc/self/cgroup` after the move.

---

## 9. Tests (pure; fix-round tests written first, then mutation RED)

```sh
cd tests/operator/guard-mirror-saturation
./run_tests.sh
```

* 453 test functions; all pure. No socket, listener, process, namespace, mount,
  BPF, network, SSH or VM command. (Round 6 delivered 263; round 7 added the 17
  `test_round7_production` cases for C-1, C-2, I-1, I-2, I-5, portability and
  fake fidelity, for 280; round 8 adds the 18 `test_round8_reuse_pin` cases plus
  two explicit `host-snapshot.sh` pin cases in `test_frozen_closure`, for 300.
  The round-8 tests spawn only `bash`/`python3` over temp files: the pinned
  producer's `compare` and its sourced `filter_production_pids`. Round 9 adds 7
  own-cgroup/Docker cases in `test_m3_host` and 26 `test_round9_production`
  cases for the production command defaults, the delegated-cgroup preflight, the
  lab scope creation and the Docker window declaration, for 333. Round 10 adds
  one docker-127 case each in `test_m3_host`/`test_round9_production` and 19
  `test_round10_production` cases for the persisted host preflight, the
  unobserved/absent Docker distinction, the truncation marker and the lab-scope
  failure paths, for 354. Round 11 adds 21 `test_round11_production` cases for
  the CWD-independent fixture children, the post-exec identity stabilization and
  the `/run/netns` mount teardown; two of them run a real local
  `python3 -c "import m3_traffic|m3_collector"` from a foreign CWD, for 375.
  Round 12 adds 13 `test_round12_production` cases for the fail-closed identity
  cap, the (pid, starttime) anchor and the netns-exec proof, and the
  harness-inconclusive classification at stop/cleanup/in-flight/phase-2, for
  388; the round-11 cap-path assertion was inverted to the fail-closed shape.
  Round 13 adds 15 `test_round13_production` cases for the case-2 Core restart
  guard, the positive netns exec proof, the readable-`exe` requirement and the
  fail-closed `ip` argv detection, for 403. Round 14 adds 9
  `test_round14_production` cases for the rendered `expected_object_sha256`
  digest (run-4 D1) and its render-time validation, for 412. Round 15 adds 8
  `test_round15_production` cases for the recursive owned-state teardown
  (run-5 P2): the four Guard/Core-written shapes, the escaping-symlink and
  mount-point/path-escape refusals, and the cleanup integration, for 420.
  Round 16 adds 18 `test_round16_production` cases for the DECISIONS 049
  delta-based baseline gate (ambient no-growth tolerated, growth/new code/in-scope
  codes/halted/partial/unattributable/pin mismatch disqualified, the no-baseline
  strict fallback, and the recorded gate detail), for 438. Round 17 adds 15
  `test_round17_production` cases for the round-16 review F1 corrections: the
  ambient-tolerated set is coupled to the pinned kernel object (current object →
  `kernel_ambient_non_ip`, superseded run-5 object → `kernel_unsupported_shape`,
  unknown object → nothing), a decreasing counter disqualifies
  (`loss_counter_reset`), `admission_busy` is never tolerated, and the
  `ambient_degraded_ok` provenance scoping suppresses exactly one problem and is
  wired only into the baseline case's gate, for 453.)
* Fix-round tests were written **before** the C2/C5/C6/I4/I5/I6/I9 changes and
  watched fail, then implemented one unit at a time. The older round-0 RED was a
  **mutation test** of the delivered tree, not a pre-implementation RED; that
  wording is corrected in the fix-round report.
* Fixtures are the approved probe's own `examples/synthetic-*.json` (named
  synthetic) or production-shaped objects derived from them; no invented field
  is accepted (the strict key sets come from the actual schema).
* A mutation RED is also produced by mutating the behaviours into a naive draft
  in a temporary copy and running the same suite (see
  `/tmp/opencode/guard-mirror-saturation-harness-20261206/fix-round1/logs/`): probe
  `success` treated as health, `no_engine` ignored, unknown loss accepted, queue
  heap bytes equated with wire bytes, overflow accepted below the record bound,
  collector error called overflow, per-policy reset called loss, sanitise/export
  order weakened, host status empty treated as unavailable, historical bindings
  mixed, arbitrary guard error accepted. The correct sources are restored and
  the suite is GREEN; before/after hashes prove restoration.

---

## 9a. Executable status and remaining unimplemented paths

The concrete adapter is implemented but **not executed on a real system**. Local
verification is pure/offline only. The following paths are implemented against
the actual product interfaces but remain **unproven until Team2**:

* the Guard/Core start/stop lifecycle in the owned netns and the Core API apply
  loop (constructed argv is asserted in tests; the binaries are not run);
* the Core `--check`/bootstrap/login path (argv and stdin shape asserted only);
* the metadata-only collector frame capture against a live Guard sink;
* the recovery poll and the owned Core `SIGTERM`/restart sequence;
* the Guard rejection surface is `GET /api/v1/mirroring/history`
  (`entries[].{applied,error_code}`); if history itself is absent, `run_limits`
  returns `observable:false` and the case is **NOT RUN**, never a fabricated
  `collector_not_approved`;
* the netns/veth (`ip netns add`, `type veth`, `192.0.2.10/30`) and the
  delegated cgroup scope (enable `+memory +cpu` on the operator scope's
  `cgroup.subtree_control`, move the harness into the owned
  `hydra-m3-<token>-init` child, then create the bounded lab child) are created
  by `m3_labnet`; argv and file writes are asserted only;
* the echo server + client are launched through `ip netns exec` inside the owned
  netns; argv is asserted only. The fixture children (`python3 -m m3_traffic`,
  `python3 -m m3_collector`) receive `PYTHONPATH=<harness dir>[:inherited]`
  derived from `m3_process.default_harness_dir()` (never from the caller), so
  they import regardless of the operator's working directory; the child CWD is
  unchanged, and the echo-ready / progress / result / collector-socket paths are
  absolute lab-root paths either way;
* the owned-child identity is recorded **after** `ip netns exec` has settled
  (`ProcessManager.start` polls up to 2 s, requiring two consecutive identical
  reads, a ≥100 ms settle, a readable `exe`, and an accepted identity that is
  still the spawned kernel process — same `pid` + `starttime`; for an `ip netns
  exec` argv the accepted `netns_inode` must differ from the **harness's own**
  `/proc/self/ns/net` inode (read once at stabilization start), so the trampoline
  is never accepted, a parent descheduled past the exec cannot make a healthy
  child time out, and a reused pid is never adopted; if the harness inode cannot
  be read the proof fails closed). The **first observed identity** is kept as
  `spawn_identity` provenance (it may already be post-exec); the cap/timeout path
  fails closed (`identity: null`, `identity_reason: identity_settle_timeout`; a
  dead child is `identity_gone`); and `same_process` still detects a later
  genuine change (the stop report carries both identities). An unproven identity
  is **harness-inconclusive, never a product finding**: `stop()` reports
  `identity_not_stabilized` without signalling, `cleanup_verified` is NOT RUN
  (state preserved), the case-2 in-flight gate is NOT RUN, and both Core restart
  sites (case 2 and case 4 phase 2) abort before starting a second Core; a true
  `identity_changed` on a stabilized record stays a FAIL;
* `ip netns add` mounts a tmpfs at `/run/netns`; teardown removes it only when
  this run created it (recorded before the first `ip netns add`), never when it
  predates the run or holds foreign namespaces, and reports
  `run_netns{unmounted, removed, reason}`;
* the staged probe (`<lab>/bin/guard-mirror-status-probe`) is copied from the
  approved candidate and pinned; the binary is not executed;
* the `run.json` finalizer and `--accept` recompute hashes/schema/bindings but do
  not re-run the probe; `run.json` also carries the persisted host preflight
  (`host_preflight`), which `--accept` audits with `host_preflight_recorded`;
* the **full 14-item host snapshot** is captured before the lab and after
  physical teardown with the pinned `guard-identity/evidence/host-snapshot.sh`;
  each capture is verified by `uid_probe.host_capture_report()` and compared by
  `host-snapshot.sh compare` (no routes-only fallback); argv and digests are
  asserted only. Re-pinned 2026-12-09 to the UID-reviewed `a41300aa…7ea8` bytes
  (see `m3_contract.REUSE_EXECUTABLES`); those bytes still provide `capture`,
  `compare`, the 14 observations, `digests.txt`, the 8 may-be-empty entries and
  the compare keys, and their nft counter normalisation plus harness-self-PID
  filtering are proven not to weaken the host-hygiene gate
  (`test_round8_reuse_pin.py`: a real nft rule/policy/chain change and a foreign
  or vanished production process are still detected);
* every owned Guard/Core/echo/collector PID is joined to the cgroup v2 scope and
  the case fails if a join fails; the cgroup file writes are asserted only;
* the queue-full case drives one continuous bounded client with a progress
  barrier; Core is stopped while that client is still running and the timeline
  proves the overlap (`in_flight`). If the overlap cannot be proven the case is
  **NOT RUN** — the harness never substitutes a weaker, quiescent observation;
* the overflow window is sampled **before** collector release and recovery, so
  the record-bound conjunction sees the backpressure state;
* recovery integrity comes from a real post-recovery echo, not a literal;
* sequence exhaustion is a **NOT RUN**, never a FAIL or a reused sequence.

Probe expectation pins are derived from the **real Core ACK** (created policy
UUID + actual applied revision `>=2`), never a constant. `--accept` derives the
expected sequence **per sample path** from the filename. The host compare passes
`--lab-root` **before** the positionals; the re-pinned `a41300aa…` bytes accept
it on either side, and the reviewed form is kept unchanged.
Sequence exhaustion and typed probe refusals are **NOT RUN**, not FAIL.

**Pinned probe source (portability):** the staging source is the durable store
`/var/tmp/hydra-pinned-20261209/bin/guard-mirror-status-probe`
(`639a1c1c…cdd5`, 1,846,464 B, 0755; provenance in that store's
`pinned-inputs.json`). The harness no longer references any
`/tmp` review copy for execution or staging; the only remaining `/tmp` mentions
are the audit-trail provenance note above.

Probe refusals are classified by category: `expectation`/`status`/`bracket`/
`capture`/`connect`/`rpc` are measurement ineligibility (**NOT RUN**);
`tool_pin`/`output_missing`/`schema`/`usage`/`socket_path`/`output_path` are
harness or probe-contract violations (**FAIL**). `burst.seconds` is the client's
own measured runtime (with a non-zero message/byte lower bound) plus a separate
post-stop interval; the "Core stopped during traffic" proof requires measured
overlap (alive at stop **and** forward progress after stop). Preflight
`netns_inode_readable` only proves the inode is readable; the real lab-vs-host
netns freshness proof is in `prepare_lab`, and the route table is compared by the
14-item host snapshot, not a single self-read.

No product endpoint, log source, config key or codegen was changed to make any of
these observable. The following remain genuinely unimplemented/unproven until
Team2: live binary execution, live collector frame capture, live recovery/restart,
and any counter/saturation claim.

## 10. Non-claims and next step

* No measurement was taken. Every counter value in this repository is synthetic.
* No saturation, drop-rate, throughput, full-mirror, HMAC/TLS, distinct-UID,
  least-privilege, runtime, release or whole-product PASS.
* The probe is approved only as a tool for a bounded mirror-status test.
* This harness is a **new unreviewed candidate**; it does not self-approve, and
  synthetic tests are not runtime evidence.
* Next: parent independent harness review, then Team2 execution after the
  operator restores the route and grants host-exclusive UID conditions.
