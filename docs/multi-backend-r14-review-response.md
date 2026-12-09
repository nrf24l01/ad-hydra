# r14 — review response: I1 / I2 closure

Date: 2026-12-03. Response to
[`multi-backend-r14-code-review.md`](multi-backend-r14-code-review.md) (APPROVE BUILD
of `760f02c5…`, 553 inputs). The review raised two **Important** bundle-evidence
findings and six minor notes. **No product source changed** in response; the approved
canonical remains `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0`
(553 inputs). This file documents how each is closed.

## I1 — diff was against `HEAD`, not the 4700 baseline (CLOSED)

**Was.** `hydra-r14-code.diff` was generated against the working `HEAD`, so it
re-added pre-existing r12 consumer-probe work and `DECISIONS041`, none of which is
r14.

**Now.**

* The old file is retained as **`hydra-r14-CUMULATIVE-head.diff`** — explicit
  cumulative history, never described as the r14 scope.
* The exact r14 scope diff was regenerated from the **extracted r13 source archive**
  (`hydra-m1-gate3-source-r13.tar`, SHA-256 `d23ba32e…`, canonical `4700cb1a…`,
  551 inputs, extracted to a private `$HOME/.r14` dir):
  **`hydra-r14-scope.diff`**, SHA-256
  `e046982261434b3e1d988f4883c97f103f6852ac85ca15db94841814098e2051`.
* It is **exactly** two new files (`committed_ids.rs`, `live_cache_tests.rs`) and three
  modified files (`ingest/mod.rs`, `traffic/mod.rs`, `repository.rs`) — nothing else.
* Verified: applying it to a **fresh** `4700` extract reproduces all five files
  **byte-exactly** (`cmp` clean for all five).
* The `DECISIONS.md` addition (DECISIONS042) is a **separate** doc diff
  (`hydra-r14-decisions-doc.diff`); docs are excluded from the canonical source.
* The artifact now ships a `scope/` package (`baseline-4700/`, `current-760/`,
  `scope.json`) so a reviewer can see the five-file delta without a checkout.

## I2 — fmt/clippy predated the final test file (CLOSED)

**Was.** `clippy.log` (22:02:10) and the fmt log predated `live_cache_tests.rs`
(22:06:20, grown to 25 335 B), so `clippy --all-targets` and `fmt --check` on the
final 23-test file were not in the saved logs.

**Now.** On the exact `760` tree, with the repo-pinned toolchain:

| Command | Tool | Result |
|---|---|---|
| `cargo fmt --all -- --check` | cargo 1.99.0 / rustfmt | **exit 0** (no diff) |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | cargo 1.99.0 / clippy | **exit 0** |

Canonical source hash before and after the re-run: `760f02c5…`, 553 inputs — unchanged.
The full command, tool versions and both exit codes are in the packaged log
`logs/i2-fmt-clippy.log`. **No source fix was required.**

## Minor notes (M1–M6)

* **M1 (green snapshot pre-fmt).** `repository.rs.green` is `2ffe952e…` (106 746 B);
  the final reviewed file is `dce382a4…` (106 720 B). The only delta is a `rustfmt`
  line join in `fail_next_commit_for_test`. The RED mechanism and restored logic are
  identical; the implementation report now states "pre-fmt" explicitly.
* **M2 (retention test narrower than its name).** The D2 test deletes only
  `traffic_events_zstd` rows, not the full `retention.rs` flow-eviction branch. This
  is deliberate and sufficient: the cache key is the `event_id` and the suppression is
  independent of the flow row. The report now states this honestly and does **not**
  claim to exercise the full branch.
* **M3 (stale Core comment).** `proxy_client/mod.rs:82-86` still says v1 replaces the
  live broadcast "instead of" adding to it. Documentation-only; **not** changed here so
  the coalescer patch stays isolated. Recorded as a follow-up, not silently fixed.
* **M4 (ledger label).** `docs/multi-backend-progress.md` and the implementation report
  no longer present the cumulative diff as the r14 diff; they name
  `hydra-r14-scope.diff` as the scope and `hydra-r14-CUMULATIVE-head.diff` as history.
* **M5 (unsaved command logs).** The `--no-run`, architecture and contracts logs are
  saved under `/home/Technik12345/.r14/logs/` and referenced; the clippy workspace
  build already covers the Proxy compile and the two scripts are static.
* **M6 (filtered-test count off by two).** Corrected: `live_` is **50** (23 new
  live-cache + 27 pre-existing), not 48. The full-suite 440/0/1 result is unaffected.

## Verification after the doc edits

The canonical source hash was re-checked after every documentation change and remains
`760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0` (553 inputs):
docs (`.md`) and `DECISIONS.md` are excluded from the canonical source manifest, so no
code re-verification is implied beyond the fresh I2 run already recorded.

## Not claimed

No SLO/gate change, no latency number, no projection-cost claim. Gate 3 remains
**FAILED at r12's 39.058 s**; r13 **UNMEASURED**; r14 **NOT RUN**. No runtime, Hydra,
fixture, network, SSH, commit or push.
