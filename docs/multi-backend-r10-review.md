# r10 scoped lookup — frozen-source review

2026-12-02. **APPROVE PACKAGING + authorized team1 diagnostic.**
No must-fix issue found. This is a harness correction, not a product latency fix.
Gate 3 remains NOT PASSED; no runtime or later-milestone acceptance is implied.
Only this review document added. No product edits, Cargo/build/tests/runtime/SSH,
subagents, commits or pushes by this reviewer.

## Independently verified identity and delta

- Pure-I/O check:
  `python3 scripts/source-manifest.py --check d24dbbd38210cdae48958c3b48bcacbf67f888e13a959ee1effecf8fb2ebdfd1`
  → **OK**, 548 inputs.
- Compared current manifest entries with frozen r9 artifact manifest: same path set;
  **exactly three changed inputs**:
  `tests/fixtures/visible_traffic_harness.py`,
  `tests/performance/visible_traffic.py`,
  `tests/compatibility/visible_traffic_identity.py`.
- No Rust/product source, contract, migration, frontend or build configuration changed.
  Performance-file diff only attaches bounded lookup diagnostics to the existing
  `target.flow(... timeout=8)` call; other gate/assertion logic is byte-unchanged.
- Reproduced the exact legacy helper's ordered path/size/ns-mtime/bytes algorithm:
  **279 inputs**, unchanged
  `6bcc3c35d8559194f8ef4367baefc7baea2444908b1ac4f413084e60676f0cd3`.
  This deliberately excludes Python and does not identify the new harness.

## Query and identity correctness

- Real `CoreApi.flows` encodes `service_id`, `newest_first=true`, `limit=100`;
  scoped lookup additionally supplies `since_ms`, `until_ms`, `source_ip`,
  numeric `transport`, and `destination_ip`
  (`visible_traffic_harness.py:1166–1181,1699–1702`).
- Names/types match Core's existing Query DTO (`traffic/repository.rs:101–121`).
  SQL applies service and **inclusive** epoch-ms bounds, opening client IP, numeric
  transport and opening **upstream IP**, before sequence ORDER/LIMIT
  (`:332–359,541–578`). No listener/upstream substitution or new API is introduced.
- Bounds are the same reserved-connection start/receipt values already accepted by
  the exact predicate. The real r9 open times fall inside them; filtering does not
  require a parsed request or capture message. Full client port, upstream IP/port,
  non-stub metadata, reservation/time guards and ambiguity checks remain local
  (`visible_traffic_harness.py:1689–1751`).
- A stale old row cannot match while the new row is unindexed: SQL excludes older
  event times and the local guard independently rejects stale bounds. Empty/stub/
  multiple matches remain pending. A complete later qualifying result may select it.
  This fixture remains IPv4 loopback; no new family/UDP identity guarantee is claimed.

## Bounds, deadlines and unchanged audience

- At most **10 × 100 rows per poll**. Scoped incomplete/capped/repeated-pagination
  results cannot pass even if a visible candidate matches; unseen ambiguity is not
  ignored (`:1187–1239,1740–1751`). No all-DB/unlimited cursor crawl.
- Each page receives at most remaining metadata budget; selection after the absolute
  deadline is rejected. Existing HTTP socket/reauth behavior may still exceed wall
  time, but cannot turn that late response into an in-budget PASS. This is not a hard
  real-time cancellation guarantee. No budget or queue/worker enlargement.
- Diagnostics retain 32 page samples plus dropped-sample count and fixed rejection/
  aggregate counters, not response rows, body/URI, auth values or exception text.
  Query-error types and selected UUID are explicit; no per-flow payload log.
- Default `api.flows(service, token)` keeps the same newest **ingestion-sequence**
  1000-row scope. Generic newest-40 coverage remains unchanged and is explicitly
  tested; the probe window is not imposed on aggregate or release/manual callers.
- **8 s metadata / 15 s median / 60 s ceiling / 90 s publication**, integrity/body,
  reason and RSS assertions are unchanged. URI verification remains subsequent.

## Tests and evidence limits

Read pure tests, not just owner claims. The 2500-row dataset flows through actual
CoreApi URL/paging + Fixture selection, with only the HTTP boundary replaced by a
server-semantics in-memory implementation (`visible_traffic_identity.py:195–266`).
It exercises real encoded time filters, both probes buried beyond unfiltered 1000,
scoped multipage/cap/ambiguity, late-result refusal and 32-sample retention. Separate
tests cover old-first/new-later, metadata stubs, tuple/reference/URI identity and
unchanged newest-40 slice. Existing real SQLite tests cover endpoint/time filtering.
Retained `/tmp/opencode/hydra-r10-local-checks/` logs show owner-run **20 Python +
13 Rust passed**, architecture OK; formatting success is owner-reported (empty log).
These are not reviewer reruns or a fresh 124/941 test selection.

## Packaging recommendation

**Reuse exact r9 binaries; no rebuild required for these three Python-only changes.**
Independently rehashed retained r9 Core:
`8750afed9c7c0962c65fe7510b08279eb4b240617494ca8061daa4a4524219f1`;
Proxy:
`df29c7f171ef5b7dd11d119eb51c53842ab5fa0fe9f4108ae209825d28424857`.
Keep their original r9 build/stamp provenance. Add r10 canonical/harness hashes,
the exact three-file delta and explicit “r9 binaries + r10 harness” attribution;
do not imply a new product build. Verify the packed source/closure after packaging.
Team1 must establish actual metadata visibility and stage timing under unchanged
gates; source approval does not predict whether the corrected lookup will meet 8 s.

## Nonruntime artifact audit — 2026-12-02

**Artifact candidate APPROVED** for authorized team1 preflight/diagnostic. Static/pure-I/O
only; no binary executed, build, test, runtime, SSH or source edit by this reviewer.
Independently verified against `/tmp/opencode/hydra-r10-handoff.json`:

- Bundle **43,038,720 B**, `14bd4a72…26872b`; all **48 inventory entries** and all
  **61 safe tar entries/payloads** match, no escapes. Binary copies are the **exact r9**
  Core `8750afed…4219f1` / Proxy `df29c7f1…424857`, with original `mtime_ns` preserved.
- Original r9 stamp `5748da9d…1b9cae` is byte-identical, `new_stamp=false`; `created_at`
  remains the original `05:54:13Z`, not packaging time. No mtime adjustment or restamp.
- Provenance truthfully separates **binary-build canonical `2c268918…`** from
  **runtime-harness canonical `d24dbbd3…`**; both source identities round-trip.
- Source PAX **7,014,400 B**, `0eba2ee2…80ccc3`: **549 files = 548 `d24dbbd3…` inputs +
  unchanged stamp**. Independently reproduced the exact helper's **279-file ns-mtime**
  hash `6bcc3c35…676f0cd3` from the archive. No ELF, secrets, `.env`, DB or scratch.
- Harness closure **13 files** byte-identical to current r10 tree, includes `since_ms`/
  `until_ms`/`destination_ip` scoped lookup (not the stale 1000-cap helper); native
  `tests/performance/` path present, stale `tests/e2e` alias absent.
- Binaries remain coherent x86-64 static-PIE musl ELF (DYN/PT_DYNAMIC/`.rela.dyn`, no
  INTERP/NEEDED); earlier-approved hashes need no new ELF logic.
- RUNBOOK covers native paths, separate provenance, unchanged 8 s/15 s/60 s/90 s,
  integrity/RSS/reason and required `shutdown.json`/trace retention. Retained logs show
  targeted **20 Python + 13 Rust** owner results, not a fresh full 941 claim.
No critical mismatch found. Startup/preflight and Gate 3 remain **NOT RUN** here.
