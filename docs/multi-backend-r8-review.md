# r8 final Core identity — pre-build review

**Verdict: APPROVE BUILD.** The per-key grouping fix is in the source and both required tests assert all
three stages on each key. Manifest `6d1d5c7f…` verified (`--check` → OK, 547 inputs).

Source + pure-IO manifest only. No build/Cargo/tests/runtime/SSH/edits.

## Manifest — reproducible, and clean of user work

`python3 scripts/source-manifest.py --check 6d1d5c7f…49d` → **`OK`, exit 0** (supersedes `e082c1a9…`).
Recipe is in the script
(canonical JSON `{"schema":1,"files":[…]}`, POSIX paths byte-sorted, raw-bytes sha256 + size, no
timestamps/host paths/env). **547 inputs.**

- **0 user paths**: `crypter-grpc`, `scratch/`, `ad-test/`, `.VSCodeCounter/`, `IDEA.md` all absent.
  `plugins/examples/crypter-grpc/` is explicitly excluded by `EXCLUDE_PREFIXES`, and the two included
  plugin files (`length-prefixed/src/lib.rs`, `request-checker/main.rs`) are **tracked** sources, not
  user work.
- **No secrets**: suffix allowlist excludes `.env`/keys; name scan for `secret|credential|.pem|.key|id_rsa|
  jwt|password|token` → 0 hits. Only `config/*.example.json` is included, keys are
  `auto_submit_captured/checker/flag_pattern/sandbox/traffic_history_per_service_mib`.
- Correctly framed: **bytes-only audit**, not binary reproducibility. The mtime-based build stamp remains
  the separate perf-gate helper. Do not merge the two claims.

## Core phases — verified in the production path

`repository.rs:1598-1601` captures `batch_start_us` **after projection, before `db.run`** — time only, no
identity. `CommitEnd` is fed `published` (accepted rows only, `:1671`); `IndexReady` is fed
`accepted_rows = published.clone()` **after** the fan-out loop (`:1682-1694`), so a rejected/duplicate/
poison candidate can never claim visibility. One clock per batch; `batch_start_us()` is
`started.elapsed()` on the single process epoch.

**Revision correctness is proven by the tests**: `begin_end_and_index_share_one_accepted_row_fact`
(`:628`) asserts Begin (seeded from batch start) + End + Index all carry the *published* row's
`rev3`/`t1`; `a_later_terminal_revision_does_not_stitch_the_milestone` (`:493`) proves a higher-revision
terminal clears the milestone; `index_ready_is_only_recorded_for_rows_that_reached_the_fanout` (`:656`).

Terminal mapping is exact: flush prints `flow=… dir=… ord=…` plus `gen{}rev{}t{}` per stage
(`:381,395`), which matches the harness `row_message_id` (`flow:dir:ord`), `row_generation`,
`row_revision`, `parse_state`.

Counts: Core **15** + Proxy **10** = **25** tracer tests ⇒ **939 = 914 + 25**. Matches.

## RESOLVED — per-key grouping (was the build blocker)

`mark_rows_at` now groups candidates **by full `MessageKey`**, keeps each key's highest
`(revision, terminal)`, and marks **every** group (`:282-300` loop, per-key `match` at `:320-333`).
Confirmed at source: no global `reduce` remains; each key's own slot receives its own winner, and the
revision guard (`:337-345`) only resets that key.

**Both required tests present and asserting the exact keys:**
- `two_pinned_flows_in_one_batch_both_keep_full_timelines` (`:671`) — two pinned flows, `flowA` rev1 vs
  `flowB` rev9; asserts `flowB dir=2 ord=1` has `core_commit_begin@` + `core_commit_end@` +
  `core_index_ready@` and stays `rev9`, and `flowA dir=1 ord=1` keeps all three at `rev1`. This is the
  two-attempt scenario; a global reduce would fail it.
- `a_request_and_its_response_are_both_retained_in_one_batch` (`:710`) — request rev2 and response rev3,
  both terminal, both kept with their own revision. Covers the tie-at-equal-terminal, direction-only case.
- `index_ready_is_only_recorded_for_rows_that_reached_the_fanout` (`:736`) still holds: empty accepted
  set records nothing.

**Bounds (accurate, not the claimed 32):** `groups` is a `Vec<RowFacts>` filled by iterating the batch, so
its length is `min(pinned keys present, rows in batch)` ≤ 256 — bounded by the existing batch cap, not by
8×4. The `match` at `:320` prevents duplicate keys, and slot allocation still caps at
`MAX_FLOWS × MAX_MESSAGES = 32` with `overflowed` counted. **Bounded by batch, no unbounded memory.**

**Default OFF:** early return at `:237-239` precedes the `Vec::new()` at `:282`, so the disabled path takes
no allocation, no lock, no scan. Unchanged.

Counts: Core **17** + Proxy **10** = **27** ⇒ **941 = 914 + 27**. Matches (frozen corelib 250).

## Everything else approved

Proxy: probe-only `/p/zzprobe` (hex-only `token()`, matrix/load unreachable), full `MessageKey` +
`Pass`×`Stage` at all nine calls, 8 flows × 4 messages, overflow counted, no eviction. Core: single
`OnceLock`, one epoch, one flush at `app.rs:330` on the SIGTERM path, **no per-commit log line**.
Default OFF with cached flag, `queued_finals()` only under `tracing`, `probe_rows`/`accepted_rows`
snapshotted only when tracing — no queue scans or extra allocs on the hot path. Shared-state safety: the
tracer lock is only held for the mark, no user callback runs under it, so concurrent commits cannot clear
another key's stages (the DATABASE, not the tracer, serialises commits). Entry is fixed-size, ids/payloads
outside `Entry`, no read endpoint.

## Enable (unchanged)

```bash
export HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe
export RUST_LOG='hydra_proxy::inspection::capture::workers=info,hydra_core::app=info'
python3 tests/e2e/visible_traffic.py --no-concurrency-sweep --concurrency 1 --duration 60
grep -E 'capture probe trace|core ingest probe trace' <run>/logs/*.log
```

One `info` line per process at shutdown — no auth spam. Keep the stated limits: trace ends at **spool
admission** (no writer seq/fsync), and Core Begin is seeded from the batch start rather than captured
before the fence.

Gate 3 remains **NOT PASSED**.

---

## Artifact r8 — non-runtime verification (artifact candidate: APPROVED)

**Verdict: artifact candidate approved.** Hashes, both source identities, ELF coherence, harness closure,
archive safety and the bundled gate logs all verify. No runtime claim.

| Item | Result |
|---|---|
| `bin/hydra-core` | `182a0103…52ec1`, **22 279 440 B** — matches manifest |
| `bin/hydra-proxy` | `df29c7f1…f24857`, **12 875 232 B** — matches manifest |
| Canonical manifest | `python3 scripts/source-manifest.py --check 6d1d5c7f…49d` → **OK**, 547 inputs; bundled script byte-identical to the repo copy |
| Legacy mtime fingerprint | **279 files, `7a5ebeef…a4dea` — reproduced from the tree and from the tar** |
| ELF (both) | `DYN`, `PT_DYNAMIC` 1, `PT_INTERP` 0, `DT_NEEDED` 0; core relocs 27 894 × `R_X86_64_RELATIVE` only — same static-PIE recipe as r3 (all build flags unset) |
| Build stamp | binary mtime 2026-12-02T04:25:55Z > newest source 2026-12-01T22:58:12Z → guard satisfied |
| Archive | 282 files + 79 dirs, **0** absolute/`..` entries, no binaries, no `.pem`/`.key`/`.env`/db, no `scratch`/`ad-test`/`VSCodeCounter`/`crypter-grpc` |
| Harness closure | **12** files; 11 byte-identical, `visible_traffic.py` identical to the repo's `tests/performance/` file (same sha `6e19e1ae…`) |
| Prior artifacts | r3 `1d87d339…`, r4 `fca29552…`, r5 `08fd079b…`, r6 `792cdb64…`, r7 `d1a6b2fc…` all untouched |
| Safe-check logs | `fmt=0`, `clippy=0`, `contracts=0`, `architecture=0`, `frontend-gen=0`, `manifest-check=0` — read from `logs/*.log`, **not** re-run |

Counts: `941 = 914 + 27` (Proxy 10, Core 17), composition in `provenance.json` matches.

**Trace enablement verified as documented:** `HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe` (exact, probe-only;
hex-only tags elsewhere), `RUST_LOG=info,hydra_proxy::inspection::capture::workers=info,hydra_core::app=info`
scoped to the two flush targets, one line per process at shutdown. Field meanings (`@offset_us`,
`+generation`, `[aux]`, `rev`, `t`) parse as described.

**Limits recorded as required:** SIGKILL loses the trace (graceful SIGTERM only); Proxy coverage ends at
**spool admission** (no writer seq/fsync, no spool→Core hop); Core `core_commit_begin` is the **batch
start** attached post-hoc, not a per-row arrival clock; response-before-request is untraced and not
claimed; cross-process alignment is approximate.

**Not claimed:** no runtime, latency or gate result. `remote_startup` is NOT RUN; team1's one-level
diagnostic is the authority.
