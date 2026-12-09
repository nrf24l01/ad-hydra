# Distinct-UID harness round 13 — blocking-only review

Persisted by the parent architect on 2026-12-09 from the reviewer's returned content (session had no
write tool and denied shell). Content verbatim.

**Verdict: APPROVE_FOR_BOUNDED_TEAM2_UID_RUN**

Approved: round-13 `uid_capture_works` bounded durability confirmation (`driver.sh:
capture_durable_series`, `CAPTURE_DURABLE_BOUND_MS=15000` with the backoff summing to the bound;
`verify_uid.py: _durable_problem`, `_confirmed_capture`, `gate_capture_works`) for a bounded team2
distinct-UID run — **not approved**: any change to product `control.rs` semantics, any
release/whole-product claim, and `spool_bytes` as a durability signal (recorded only).

## Findings

- `control.rs:58-61,69,82` confirms `durable = durable_seq > 0`, `epoch_id`/`spool_epoch_id` from the same spool, `spool_bytes = status().bytes` (pending occupancy) — the documented deviation is consistent with product truth.
- `verify_uid.py:782-808` requires `durable is True` + `durable_sequence > 0` + `acked_floor > 0`; no path returns PASS on a non-durable sample.
- `verify_uid.py:850-907`: empty samples → NOT RUN; missing/non-int/non-positive bound → NOT RUN; `bound_ms > 15000` → FAIL; identity (`instance_id`, `epoch_id`, `spool_path_hash`) pinned from the first sample and re-checked per sample, change → FAIL; durable sample with `elapsed_ms > bound` → FAIL; loop exhaustion → FAIL naming the last shortfall.
- `verify_uid.py:928-965`: Core agreement is enforced (non-empty `traffic_counts`, positive ACK, ACK not beyond the confirmed durable sequence, exactly one guard `capture_source` row, Guard epoch+instance equal to it). A post-durable Guard restart is still caught by `gate_source_identity` (`verify_uid.py:985-1023`) vs the `capture_source` row, so the "identity pinned only up to the first durable sample" ordering cannot yield a false PASS.
- Fallback (`verify_uid.py:839-849`) is byte-for-byte run-10 semantics (single `positive-after` snapshot must itself be durable), i.e. no more permissive.
- `driver.sh:1462-1558` always `rm -f`s the series first, writes every attempt (`ok:false`/`guard:null` on failure), records `bound_ms` = reviewed constant, and the evidence root must not pre-exist (`driver.sh:2304-2310`), so no stale `durable-sample-*` reuse. Failure to record the series only warns, landing in the stricter-or-equal fallback.
- Transient is emitted only alongside a real durable sample and is never consulted in the FAIL path.
- Gate list (`verify_uid.py:1781-1841`) is unchanged; DECISIONS047 capability contract, uid-0 root-row rule (`test_shell.sh:1947-1984`), 16-row preflight (`driver.sh:300,740`) and round-12 negative/traffic semantics are intact.
