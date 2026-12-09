# Review package — M3 harness fix round 4

**Candidate:** `tests/operator/guard-mirror-saturation/` (39 files, 233 pure tests)
**State:** production paths implemented; pure-tested only; **NOT RUN**; new
unreviewed candidate; no self-approval.
**Responds to:** `scoped-rereview-round3.md` (`REQUEST_CHANGES`, 2 Critical + 8
Important, all four cases "no").

## 1. Reproduce

```sh
cd tests/operator/guard-mirror-saturation
./run_tests.sh            # Ran 233 tests ... OK
```

RED evidence:
* `fix-round4/logs/red-prefix-round4.log` — 8 interface errors + 8 behavioural
  failures (round-4 tests against round-3 code).
* `fix-round4/logs/red-mutation.log` — 6 behavioural failures (C1/C2/I-3/I-5/I-7/I-8
  reverted in a scratch copy).

## 2. Per-finding closure

| Finding | Closure |
| --- | --- |
| C1 | pins from real ACK (`_wait_applied` → `_active_pins`); test asserts UUID id + revision 2 in probe argv, mismatch refused |
| C2 | acceptance derives the sequence per filename and checks the binding set; `sample_digests` per path; 4-sample accept + wrong-seq refuse |
| I-3 | `compare --lab-root <lab> <before> <after> <out>`; argv order asserted |
| I-4 | partial scope persisted + re-derived in `destroy`; real makedirs + failing write, dir removed |
| I-5 | state removed only when all owned children stopped; live PID keeps staged probe, gate fails |
| I-6 | applied/silent/pretended/readonly derived; silent-accept flagged |
| I-7 | `reconnect_bounded` → `sink_error_observed`; gate de-duplicated |
| I-8 | lab-vs-host netns inode freshness + per-sample object/epoch pins |
| I-9 | `burst.seconds` = client runtime; 25 s gate measured |
| I-10 | window-before-release call order + 14-entry capture via `host_capture_report` |

Non-blocking: docstring, `ProbeRefusal`→NOT RUN, unused deps removed, limits
schema gate, durable probe path.

## 3. Gate → producer → file → validator (all four cases)

| Case | Gate | Producer | File | Validator |
| --- | --- | --- | --- | --- |
| 1 baseline | probe_provenance / baseline_* | probe samples before/after | `sample-*.json` | `approved_sample`/`baseline_eligibility` |
| 1 baseline | collector_handshake_metadata_only | collector stats | `collector/stats.json` | summary check |
| 1 baseline | host_attested_after_cleanup | 14-item capture | `raw/host-*` | `host_capture_gate` |
| 2 queue-full | queue_at_record_bound etc. | window before release | `sample-*.json` | `overflow_proof` |
| 2 queue-full | core_stopped_during_traffic | continuous client timeline | runtime timeline | `in_flight` overlap |
| 2 queue-full | recovery_within_45s | real post-recovery echo | `sample-*.json` | `service_bytes_identical` |
| 2 queue-full | burst_plan_fixed_before_test | client `outcome.seconds` | — | 25 s budget |
| 3 collector-unavailable | collector_unavailable_observed | `lstat` + dir observation | — | derived booleans |
| 3 collector-unavailable | last_error_present/sink drop | probe samples | `sample-*.json` | `collector_error_evidence` |
| 4 limits/rejection | core_rejects_* | API responses | `raw/source-evidence` | status/code |
| 4 limits/rejection | guard_rejects_b_only | `/mirroring/history` | `raw/source-evidence` | history entry |
| 4 limits/rejection | audit_actor_uuid | `/auth/me` | `raw/source-evidence` | `actor_id_from_me` |
| all | cleanup_verified | stop/remove | cleanup record | `verify_cleanup` |
| all | run_record_written | `finalize_run` | `run.json` 0600 | `m3_acceptance.evaluate` |

## 4. Honest limits

* Not executed on a real system; route down; no connectivity check.
* `guard_connections_to_b` unobservable (`None`); no-attempt contract from the
  Guard A-only trust plus the history rejection.
* UID-specific `verify_uid` gates are not run; an M3-scoped wrapper over the same
  real host captures is used.
* Review scope: reviewer saw HEAD `11cb3d64`, not the round-3 diff; every finding
  was re-verified here.

## 5. Disposition

Independent parent re-review of this exact candidate. No runtime/saturation/
full-mirror/release PASS is claimed.