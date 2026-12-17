# CTF sandbox worklog — Streams workspace, team1 capture, telemetry loss

> **Current-state notice — 2026-12-01.** The code baseline is now **`ff6a2ae`** (`ff6a2aeadea747b3d0e141eedb7eabe2fad5242e`, local `HEAD` equals `origin/main`), verified in [multi-backend-baseline.md](multi-backend-baseline.md). This ledger's snapshot below is 2026-11-28 at `c253b7b` and stays as written.
>
> **Corrections to retained entries** (history is not rewritten):
> 1. The UI workspace fix and the UTF-8 density fix, listed in §1 and §8 as "uncommitted, unbuilt, unverified", are **committed in `c080b70`**; `utf8_density.rs`, `workspaceState.ts`, `workspace-state.test.ts` and `utf8_dense_telemetry.py` are tracked.
> 2. §7's "no GREEN evidence exists for either fix" is superseded **only for the Rust unit half**: `cargo test -p hydra-protocol-runtime --test utf8_density` ran 9/9 green in the baseline pass (§4.2 of that report). The e2e half (`utf8_dense_telemetry.py`) remains **NOT RUN**.
> 3. Nothing in §5 or §9 is retracted: production telemetry loss is still not proven fixed, and the 128-flow D5/D7 failure is not resolved. A 2026-11-29 capture-gate run at `ff6a2ae` passed at 128 flows, but the same harness also recorded a 36-error failure at 128 flows, so the behaviour is **intermittent and unproven**, not fixed (Appendix A). That gate is `visible_traffic`, not `utf8_dense_telemetry`, so it says nothing about the telemetry-loss fix.
> 4. §2's "two permanent processes only" describes the pre-amendment product. ADR-041 now allows an optional `hydra-guard` data plane, with Core plus exactly one data plane as the default; no Guard code exists yet.
>
> **Evidence actually produced by the baseline pass** (its host: 8 CPUs / 31 GiB, not the 2 vCPU / 2 GiB target): `fmt` clean, architecture and contract checks pass, `cargo check --workspace --all-targets` pass with warnings, **clippy fails at `ff6a2ae`** on two dead-code helpers from `38dc63b`, selected non-network unit modules 829 passed / 1 ignored / 1 flaky, frontend typecheck and 224 unit tests pass. Every e2e, browser, performance and 128-flow run was **NOT RUN** by the baseline pass. CI for `ff6a2ae` is run 46489194045, red at clippy; the last green is 45287978955 (`c253b7b`), with no run between them, so no e2e gate in `74c2797..ff6a2ae` has CI evidence. A separate 2026-11-29 agent-reported gate did run `visible_traffic` and the release e2e on release binaries rebuilt from `ff6a2ae`; its durable numbers are in Appendix A. It is historical, not freshly reproduced, not CI-provenance and not a 2 GiB-constrained whole-machine result.
>
> **Runtime verification: team1-only under a dated operator restriction, and NOT RUN.** The current operator instruction (2026-12-01, recorded in [multi-backend-progress.md](multi-backend-progress.md) §1) forbids local Hydra/capture/e2e runs for this work window and allows runtime/network verification only on the team1 VM `10.58.57.1`; it is a session execution constraint, not permanent architecture. [multi-backend-team1-preflight.md](multi-backend-team1-preflight.md) records `10.58.57.1` reachable with a verified ED25519 host key, three public-key rejections, and no password auth because the only password-capable channel (`ssh-mcp`) does not verify host keys. No remote command or write occurred, so every runtime gate remains **NOT RUN**.
>
> **Amendment context:** [ADR-041](adr/ADR-041-multi-backend-network-plane.md) (DECISIONS041) and [multi-backend-progress.md](multi-backend-progress.md). No Guard, eBPF or mirroring code exists yet.

Snapshot date: **2026-11-28** (documentation-only pass). Repository: `/home/Technik12345/vscodeprojects/ad-hydra`,
branch `main`, `HEAD` = `c253b7b6a6897e70db5d16f012bd9a33d2445e83` (2026-11-24T02:20:33+03:00).

This is an evidence ledger, not a release note. It separates what is **committed, deployed and independently
verified** from what is **authored locally, unbuilt and untested**. Nothing in the uncommitted phase may be
described as fixed in production. Sanitized scratch reports are cited as optional supporting paths; they can be
garbage-collected, so the decisive numbers are repeated inline here. No credentials, tokens, SSH material,
`.env` files, game payloads or flag values are reproduced.

## 1. Executive state matrix

| Layer | Identifier | State | Evidence |
| --- | --- | --- | --- |
| Feature commit | `7a6514c27f4aa24d0feb507fb7fb0be5115be4a6` — `feat(traffic): add websocket streams workspace and retained search` | Committed, pushed, deployed, CI-green for later `c253b7b` | `git log`, Actions run 45287978955 |
| Test cleanup commit | `7862a18532e93f1be5d14d0810ea1aed5f3ec04c` — `test(frontend): restore browser globals between socket suites` | Committed, pushed | `git log` |
| Deployed HEAD | `c253b7b6a6897e70db5d16f012bd9a33d2445e83` — `test(browser): align smoke checks with websocket streams` | Committed, pushed, deployed to team1 on 2026-11-24 | Actions run 45287978955; binary readback 2026-11-24 |
| CI for deployed HEAD | Run **45287978955**, <https://github.com/nrf24l01/ad-hydra/actions/runs/45287978955> | Success: verify + GitHub publish; S3 job conditionally skipped (`HYDRA_PUBLISH_S3` not true) | Run page; artifact `hydra-linux-x86_64-musl-c253b7b…` id 14874116392 |
| Deployed Core binary | `fdbbad92b257e64f8bfd01c7af09f552d48eca0840a589ca49778693c2491639` | Deployed; last independently read back 2026-11-24 (PID 1118636 at that time) | Exact-disk and `/proc/<pid>/exe` readback, same hash |
| Deployed Proxy binary | `0c82f9d1f0df797d832c1a219d0586a36e4ce6a56f3f47684d4d1eac383364c5` | Deployed; last independently read back 2026-11-24 (PID 1122994 at that time) | Same readback method |
| Live team1 state today | — | **Unknown / stale.** No remote access was performed in this pass | PIDs and hashes are 2026-11-24 evidence only |
| UI workspace fix | `frontend/src/features/traffic/workspaceState.ts` (new), `TrafficPage.vue` (modified), `frontend/tests/workspace-state.test.ts` (new), `tests/e2e/browser_streams_workspace.py` (modified) | **Uncommitted, unbuilt, unverified** | `git status` / `git diff` 2026-11-28 |
| UTF-8 density fix | `crates/hydra-protocol-runtime/src/utf8.rs` (modified), ADR 038 in `DECISIONS.md`, `crates/hydra-protocol-runtime/tests/utf8_density.rs` (new), `tests/e2e/utf8_dense_telemetry.py` (new), one `.github/workflows/ci.yml` line | **Uncommitted, unbuilt; only a pre-fix RED baseline has run** | `hydra-utf8-density-red-baseline.md`, run log |
| Docs in working tree | `docs/traffic-workspace.md` (+21 lines), this file | Uncommitted documentation | `git diff --stat` |

Working-tree diff before this documentation pass: **6 tracked files changed, +899 / −33**. This pass adds
`docs/CTF_SANDBOX_WORKLOG.md` and a dated current-state notice in `docs/HANDOFF.md`; it changes no source, test or
CI file.

## 2. Scope, user amendments, architecture boundaries

- Product authority remains [`SPEC.md`](../SPEC.md); delivery order [`IMPLEMENTATION_PLAN.md` — the implementation plan (deleted, 06ca67d);
  interface drafts under `contracts/`. [`AGENTS.md`](../AGENTS.md) and
  [`REPOSITORY_STRUCTURE.md`](../REPOSITORY_STRUCTURE.md) are binding and were not modified.
- Authorized A/D CTF use only. All traffic work is against the explicit team1 allowlist; no arbitrary-host
  execution or packet injection was added.
- **Two permanent processes only**: `hydra-core` and `hydra-proxy`. They never link directly; the Proxy emits
  telemetry over gRPC/UDS, Core owns SQLite and migrations. No new process, crate or data-plane path was added
  by the Streams work (`axum` gained `ws`; `tokio-tungstenite` is a dev-dependency only).
- **User amendment: no custom decoders.** The earlier custom `minerfarm-lp` decoder was deactivated. team1 runs
  the built-in `utf8` decoder only. "Use UTF-8, no custom activation" is a standing constraint, not a bug.
- Frontend uses HTTP/OpenAPI plus the page-scoped WebSocket; it never touches internal gRPC.
- Data path must not block on Core, SQLite, gRPC or the UI. Every bounded resource must report loss explicitly
  rather than silently truncate. This is why the telemetry fix targets event grouping, not queue growth.
- Bounded capture limits are unchanged: raw history 64 KiB/direction, 128 KiB/flow, 1024 chunks/flow,
  128 MiB/service quota. Counters describe forwarded events, not raw capture.
- Public wire schema unchanged by both local fixes: same `utf8`/`text` names, same `utf8.text`/`utf8.spans`
  fields and `Value` types, no proto or OpenAPI edit. ADR 038 changes message granularity and clarifies span
  semantics only. See [`DECISIONS.md`](../DECISIONS.md) ADR 038 and
  [`traffic-workspace.md`](traffic-workspace.md) for the current written contracts.

## 3. Chronological phases

### Phase 1 — project and sandbox inspection (2026-11-23)

Read-only inspection of the repository, sandbox prerequisites and existing contracts produced the baseline
inventory used by later phases. No source change. Reports: `hydra-project-inspection.md`,
`hydra-sandbox-inspection.md` (sanitized metadata; may be pruned).

### Phase 2 — Streams workspace feature (2026-11-23 → 2026-11-24)

One authenticated WebSocket now carries Streams data: origin/subprotocol checks, in-band JWT, sid re-auth,
snapshot with generation and correlated request IDs, flow pagination/live updates, selected-message pages,
counters. The Proxy gained additive `active_history` RPC and `closed_history`. Bounded queues, 1 MiB frame /
4 MiB message / 64-frame / 16-per-actor / 2-global limits, sensitive audit fail-closed, retained literal
case-insensitive search (decoded values only, not raw bytes) resumable at 5000 rows / 750 ms / 32 MiB,
configured-regex-safe UTF-16 flag highlighting, explicit partial-history `pending`/`unavailable` with manual
retry, safe HTML rendering, and real metadata for selections outside the page. Legacy REST/SSE paths were
preserved.

Commits: `7a6514c27f4aa24d0feb507fb7fb0be5115be4a6` (feature), then CI-only/test fixes
`7862a18532e93f1be5d14d0810ea1aed5f3ec04c` (browser globals restored between socket suites) and
`c253b7b6a6897e70db5d16f012bd9a33d2445e83` (smoke checks aligned with the WebSocket streams UI). CI pin is
Bun 1.4.3; the local machine had 1.4.4, which caused a native-browser label mismatch that was fixed by changing
the primary text predicate, not by changing product behaviour.

CI evidence: run 45287978955 at
<https://github.com/nrf24l01/ad-hydra/actions/runs/45287978955> — success for verify and GitHub publish;
S3 publication skipped because `HYDRA_PUBLISH_S3` was not true. Artifact
`hydra-linux-x86_64-musl-c253b7b6a6897e70db5d16f012bd9a33d2445e83`, artifact id 14874116392. This is
historical evidence for that exact SHA, not for any later local change.

Recorded baseline at that point: Rust workspace **379 passed, 1 ignored** on a real Linux sandbox; frontend
**182 passed, 1 pre-existing skip**; native browser **3 tests**, new workspace browser **1 test**, all passing;
all required CI jobs green. The sandbox fixture uses a 32-hex UUID root mapped to a 16-hex private canonical
path of 60 bytes to stay under the 62-byte guard; two security regression tests were kept production-equivalent
(test-only, no bypass).

### Phase 3 — team1 deployment and backup (2026-11-24)

Deployed the CI-built musl binaries to team1. Backup handles and binary provenance are in §4. Observed update
behaviour: Core restart took **26 s** with an API gap while the Proxy kept forwarding; Proxy restart took
**26 s** and reset active connections. No `/etc` network configuration, game containers, other VMs, NAT rules
or service definitions were modified by the redeploy. Exact deployed hashes are in §1; PIDs from that day are
historical.

### Phase 4 — live audit of team1 capture (2026-11-24)

Fixed-window census, byte-integrity comparison, and a deployed-Chromium UI walk-through. Numbers and their
limits are in §5 and §6. The audit established that forwarding and raw capture were intact while *decoded
telemetry* could be dropped; it did **not** prove a per-flow cause for the earlier large HTTP flow.

### Phase 5 — root-cause discovery (2026-11-27)

Two independent read-only investigations at `c253b7b6`:

1. **Telemetry loss.** Reproduced locally: a 3 MiB invalid-UTF-8-dense echo produced
   `telemetry_dropped` +11,074 with `indexing_dropped` 0 and `events_received` 3,971, while an equal-size
   all-valid payload produced 0 drops. Cause: Proxy broadcast-ring subscriber lag driven by event *count* and
   per-event annotation cost from invalid-dense UTF-8, plus a secondary `original_size` attribution defect.
   Forwarding was byte-exact (`echo_exact: true`). The initial hypothesis that `stream.text` is repeated on the
   wire was **wrong** — `stream.text` exists only in the rule-evaluation map; it is a CPU/allocation amplifier,
   not a wire amplifier.
2. **UI findings.** Header counters were misleading by wording, not by data; the reported "0-item message page"
   was a harness key error (`messages` vs `items`); the "16/27 stale cards" were a stale target list, not a
   product pointer bug; the real defect was that `selectVisible()` destroyed an explicit selection whenever its
   row left the loaded window.

### Phase 6 — local UI fix and tests (2026-11-27)

Authored `workspaceState.ts` (`loadedTrafficSummary`, `pinnedLimit`, `pinScopeAllows`, `pinSelectedFlow`,
`nextSelection`), rewired `TrafficPage.vue` (single card list, header/list agreement, selection pinning,
same-scope Refresh, explicit scope reset), updated `docs/traffic-workspace.md`, added
`frontend/tests/workspace-state.test.ts` (7 tests) and extended `tests/e2e/browser_streams_workspace.py`
(+654 lines). Syntax/format checks only; **no build, no test run, no commit**.

### Phase 7 — local UTF-8 density fix and tests (2026-11-27)

Changed `Utf8Decoder` grouping from lossy-text/span-count bounds to **original input bytes**
(`SOURCE_BUDGET` 4096, `MAX_SPANS` 64, `MAX_CARRY` 3), coalescing adjacent invalid runs and compacting the
span list once per message into a single raw `Value::Bytes` segment. Added ADR 038 (with the compatibility note
that a `Bytes` span is a raw original-byte segment and may contain valid bytes after compaction), 9 Rust tests
in `utf8_density.rs`, a 300-line `tests/e2e/utf8_dense_telemetry.py`, and one CI step after
`proxy_runtime.py`. A follow-up fixed quadratic re-flattening by making compaction a one-way per-message
transition (`compacted` flag, `raw_append`), so each message pays one flatten, not ~65.

Only the **pre-fix RED** run exists (§7). All new Rust and E2E code is unexecuted; the earlier implementation
report's "~266 KiB per message" compaction cost is superseded by the follow-up.

### Phase 8 — documentation (2026-11-28)

This worklog, plus a dated pointer at the top of `docs/HANDOFF.md`. No source, test, CI or deployment change.

## 4. team1 capture configuration and rollback handles

- **Services:** 10 total — 9 TCP, 1 UDP. All use the built-in `utf8` decoder. Applied revision **20/20**.
  No custom decoder activations. The `minerfarm-lp` artifact is installed but **inactive**.
- **NAT:** 10 `PREROUTING` rules preserved through the redeploy. They are **not reboot-persistent**; a host
  reboot would require reapplication from the operator's own procedure.
- **Core database backup:** `/root/hydra-staging/core-backup-20261124T1153Z/hydra.sqlite3` —
  2,902,421,504 bytes, mode 0600, schema version 27, `PRAGMA quick_check` OK after 338 s. An old Core binary
  backup exists alongside it.
- **Proxy backup:** `/root/hydra-staging/proxy-backup-20261124T1153Z`.
- **Rollback:** restore the backed-up binaries and, if a downgrade crosses a decoded-storage migration, the
  matching pre-migration database backup. Upgrade Proxy before Core for additive wire features.
- **Not touched by the redeploy:** `/etc` network configuration, game containers, other VMs, service
  definitions, NAT rules.
- **Capacity:** the database is ~2.9 GB and grows with retained history, audit and index data. No artificial
  SQLite ceiling exists; retention is per-feature. Purging is **not** an approved remedy — measurements are
  conditional and the growth risk remains open.

## 5. Measurements, windows and limitations

| Measurement | Window / date | Result | Limitation |
| --- | --- | --- | --- |
| Stream census | fixed window 2026-11-24T14:43:31.746Z – 15:13:31.746Z; snapshot at 15:29:52 | 1,928 flows total across 10 services; 1,901 closed, 27 open; 110,316 messages (6,864 client→server, 103,452 server→client); every flow had ≥1 message in each direction | Metadata only; not proof of full body capture |
| Byte integrity | 8 closed flows, 2026-11-24 | 14 of 16 direction pairs byte-equal | Two pairs had 1-byte and 2-byte EOF tails omitted from decoded output because an incomplete UTF-8 tail was held, not flushed; raw bytes were intact. This is a real decoded omission, not "benign no loss" |
| Large `wow-http` flow | 2026-11-24 | Flow `2513ad8b-32ba-41ff-b345-e4ad63f851fc`, 1,126 messages, fully paginated in 12 pages; server→client 1,064,960 B forwarded, 444,270 B reconstructed; raw history tail truncated to 65,536 B | Original cause **unproven**; global drops cannot be attributed to this flow |
| Local RED probe | 2026-11-27 13:0x MSK | 3 MiB invalid-dense: `telemetry_dropped` +11,074, `indexing_dropped` 0, `events_received` 3,971, 1.34 s. Same size all-valid: 0 drops, 1,566 events, 0.106 s. Byte-exact echo in both | Local loopback, single run; event-shape counts measured with a scratch decoder crate |
| New E2E RED | 2026-11-27 13:48 MSK | `utf8_dense_telemetry.py` failed once at line 243: `9660 != 0` telemetry delta after exact 3 MiB echo; warm-up and closed history 200 | Core `indexing_dropped` and reconstruction assertions were **not reached**; no GREEN claim |
| Deployed UI walk | 2026-11-24 | 11 end-to-end selections plus 6 terminal checks in deployed Chromium (not necessarily 17 unique flows); one flow `54bb35a6…` exercised in 3 views; no true blank UI, no JS errors | Old problem IDs not found by list/search is **not** proof they expired |

Decoded-message visibility is bounded by code: up to 500 messages are loaded by the page while the WebSocket
history may hold the oldest 100 flows. Do not describe the Streams HTTP path as "falling back to the newest
500"; that framing is wrong.

## 6. UI, browser and audit findings (with corrections)

1. **Counters were mislabelled, not wrong.** `flows_open`, `flows_seen`, `messages_seen` are per-connection,
   event-derived counters with no DB backfill. `0 open` next to 101 loaded cards was truthful for "open events
   on this socket", not for open flows in the database. `36 messages` was not the 135 messages loaded for the
   selected flow. Fix: primary text is `Live · N sessions loaded` plus `· M decoded messages in selection`;
   raw session counters moved to the status element's title and screen-reader description with explicit
   event-scope wording.
2. **"0-item message page" was a harness bug.** The QA script read `frame["messages"]`; Core sends `items`.
   The same run recorded real decoded articles, so there was no empty page and no HTTP fallback.
3. **"16/27 stale cards" was a stale target list.** The list is legitimately replaced by a newest-100 snapshot
   on loss/resync; the harness collected IDs once and clicked minutes later. Not a product pointer bug.
4. **Real defect: selection bound to list membership.** `selectVisible()` cleared `selected`, messages and
   history whenever the selected row left the window, then auto-selected `visible[0]`, which could close or
   re-point the panel without a click. Fixed locally by `nextSelection` (keep the selection, adopt fresher
   metadata) and `pinSelectedFlow` (pin real metadata into the bounded card list, ≤500, deduplicated, page row
   wins, scope-checked so a pin cannot smuggle a row past a service/blocked/favourites filter).
5. **Refresh semantics.** Core's `subscribe` snapshot preserves `session.selected`; only an explicit `select`
   with a null flow clears it. The local page therefore treats same-scope Refresh as a re-subscribe that keeps
   the selection, its messages, its history and its server-side selection, and resets only on an explicit
   service/blocked/favourites/query change. A re-submitted identical query is a refresh, not a scope change.
6. **Earlier report errors, corrected.** `hydra-stream-missing-body-final-review.md` §6 used global
   `stream_sequence` gaps and minimum per-flow counts as loss proof — this is invalid and must not be repeated.
   The production share of the 100%/old reconstruction deficit attributed to `original_size` is unmeasured; the
   `original_size` defect is real in code but its production fraction is unknown.
7. **Loss closure fault.** The lost-closure fault observed in the browser harness was a WebSocket test artefact,
   not an HTTP bug. Screenshots were moved off `/tmp`; a click actionability issue required one dispatch.

## 7. Tests actually run vs not run

**Run (real output exists):**

- Pre-fix RED baseline: `python3 -u tests/e2e/utf8_dense_telemetry.py -v` — one run, exit 1, one failure at
  line 243 (`9660 != 0`), 12.694 s. Binaries were confirmed pre-fix by SHA/mtime: Core
  `153a9e6029088513560fa815bc218daac7d30049933dca6d85d6cccbe381cc62` (2026-11-24 01:31:39 MSK), Proxy
  `b52912be202910647029132431fb7a74d6147b24f0e7b78a8e22f62f90b4c763` (2026-11-23 23:46:53 MSK); SHAs and
  mtimes identical before and after the run.
- Earlier committed baseline (2026-11-21 → 2026-11-24): Rust workspace 379 passed / 1 ignored; frontend 182
  passed / 1 skip; native browser 3 tests; new workspace browser 1 test; CI run 45287978955 green.
- Syntax/format only: `python3 -m py_compile` on the E2E files, Bun TS parse of the unit test, rustfmt-style
  check on `utf8.rs`. These are **not** behavioural passes.

**Not run for the local changes:**

- `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `cargo test --locked -p hydra-protocol-runtime --test utf8_density`, `cargo test --locked --workspace`,
  `cargo build --locked --workspace`.
- `python3 tests/e2e/utf8_dense_telemetry.py` against a rebuilt binary; `python3 tests/e2e/utf8_telemetry.py`
  regression; `python3 tests/e2e/relay.py`.
- Frontend `bun test`, the workspace unit suite, and `tests/e2e/browser_streams_workspace.py` after the local
  edits.
- No GREEN evidence exists for either fix. No commit, push, CI run, backup or deployment was performed.

## 8. Current changed-file inventory

**Committed in `HEAD` (deployed):** the Streams workspace feature and its CI fixes across
`apps/hydra-core/src/modules/traffic/ws/`, `apps/hydra-proxy/src/{grpc,telemetry,transport}/`,
`frontend/src/features/traffic/`, `contracts/`, `tests/e2e/browser_streams_workspace.py` and
`frontend/tests/`. These are not part of the uncommitted review surface.

**Modified, uncommitted (owner: local fix phase):**

| File | Change | Status |
| --- | --- | --- |
| `frontend/src/features/traffic/TrafficPage.vue` | single card list, counter scope, selection pinning, same-scope Refresh, scope reset | authored, unbuilt |
| `crates/hydra-protocol-runtime/src/utf8.rs` | source-byte grouping, span coalescing, one-shot compaction | authored, unbuilt |
| `DECISIONS.md` | ADR 038 | documentation of unverified behaviour |
| `docs/traffic-workspace.md` | counter scope and selection invariant (+21 lines) | documentation of unverified behaviour |
| `tests/e2e/browser_streams_workspace.py` | workspace assertions (+654 lines) | authored, not run |
| `.github/workflows/ci.yml` | one added `utf8_dense_telemetry.py` step | not exercised |

**New, untracked (review surface):** `frontend/src/features/traffic/workspaceState.ts` (107 lines),
`frontend/tests/workspace-state.test.ts` (194 lines, 7 tests), `crates/hydra-protocol-runtime/tests/utf8_density.rs`
(490 lines, 9 tests), `tests/e2e/utf8_dense_telemetry.py` (300 lines, 1 test), `docs/CTF_SANDBOX_WORKLOG.md`
(this file).

**New, untracked, preserve but do not sweep into docs:** `IDEA.md`, `.VSCodeCounter/`, `ad-test/`,
`plugins/examples/crypter-grpc/`, `scratch/`, `docs/team1-capture-verification.md`. The last is separate user
work and must not be modified by this documentation stream.

## 9. Known unresolved issues

1. **Production telemetry loss is not proven fixed.** The mechanism is reproduced locally and the local fix is
   plausible, but no post-fix build, e2e GREEN run or production measurement exists. Do not claim resolution.
2. **`original_size` semantics unchanged.** Every message of a read still carries the whole read size, so byte
   sums over messages over-count. F3 (per-message attribution) was proposed and not implemented.
3. **`stream.text` cost unchanged.** F2 (one conversion per read, reused across messages) was proposed and not
   implemented; invalid-dense forwarding still pays per-message conversion.
4. **Loss counter is not attributable.** Lag and no-receiver drops share one `telemetry_dropped` counter; F4 was
   not implemented.
5. **EOF tail omission.** A held incomplete UTF-8 tail at EOF is not flushed; two team1 direction pairs lost
   1–2 decoded bytes. Out of scope for the current fix.
6. **`wow-http` flow cause unproven.** The mechanism matches, the exact production attribution does not.
7. **DB growth / capacity.** ~2.9 GB database with per-feature retention and no global ceiling; purge is not an
   approved remedy.
8. **NAT persistence.** 10 `PREROUTING` rules are runtime-only and would not survive a reboot.
9. **Stale live state.** Deployed hashes and PIDs are 2026-11-24 evidence; current team1 state is unknown.
10. **Search and history visibility.** "Not found in list/search" is not proof of expiry; the page loads at most
    500 messages while the socket history window may cover only the oldest 100 flows.

## 10. Continuation gates (ordered)

1. Re-check `git status`, branch and remote; confirm no one else changed the local fix files.
2. Build and test the local changes with the pinned toolchain: `cargo fmt --check`, `clippy -D warnings`,
   `cargo test --locked --workspace`, `cargo build --locked --workspace`.
3. Run `cargo test --locked -p hydra-protocol-runtime --test utf8_density` and require all 9 tests to pass.
4. Run `python3 tests/e2e/utf8_dense_telemetry.py` against the rebuilt pair; require 0 telemetry and 0 indexing
   deltas plus exact span reconstruction. Then run `utf8_telemetry.py` and `relay.py` regressions.
5. Run the frontend unit suite with Bun 1.4.3 and the native browser workspace test; fix failures in the authored
   files, not by weakening assertions.
6. Review the diff for scope, security and contract drift; confirm ADR 038 matches the final code.
7. Stage only the intended files; commit; push; watch the exact new SHA's Actions run and download its artifact.
8. Back up Core DB and Proxy directory, redeploy Proxy before Core, then read back both binary hashes and PIDs.
9. Validate the deployed UI: counter scope, pinned selection, same-scope Refresh, scope-change reset.
10. Only then measure production telemetry drops; keep any claim conditional on the measured window.

## 11. Evidence index (optional, ephemeral)

Named sanitized reports under `/home/Technik12345/.hermes/cache/scratch/`:
`hydra-telemetry-loss-fix-discovery.md`, `hydra-utf8-density-implementation.md`,
`hydra-utf8-density-compaction-followup.md`, `hydra-utf8-density-tests.md`,
`hydra-utf8-density-red-baseline.md`, `hydra-utf8-density-red-run.log`,
`hydra-ui-findings-fix-discovery.md`. Repo-local `scratch/` holds the Streams implementation and CI reports,
including `hydra-ws-precommit-final.md` and `hydra-ws-review-final.md`. Live-audit reports
(`hydra-team1-stream-census-final.{md,json}`, `hydra-team1-stream-byte-integrity.{md,json}`,
`hydra-team1-webui-empty-streams/report.md`) are referenced by name; they may be pruned. None of these paths is
authoritative on its own — the inline figures above are the durable record.

Procedural memory (not project code): the default-profile `hydra-capture-verification` skill now references
telemetry-loss, framing-regression tests and Streams workspace verification; `vue-frontend` references
test-environment isolation. These are notes for future sessions, not repository commits.

## Appendix A — 2026-11-29 capture gate report (agent-reported, outside the repository)

**Provenance and status of this appendix.** On 2026-12-01 a later documentation pass read an external gate
report and its machine artifacts and copied only aggregate, non-secret findings here, because the report lives
outside version control and may be pruned. Source paths at the time of reading:

- Summary: `/tmp/opencode/gate-reason-set-and-latency.md` (11,079 bytes, mtime 2026-11-29 20:17).
- Mixed capture matrix: `/tmp/opencode/fh-logs/perf.json/report.json` (`status: pass`, `kind:
  capture-performance-matrix`, `profile: release`, elapsed 133.598 s, started 2026-11-29T17:13:39Z).
- Release e2e: `/tmp/opencode/visible-traffic/20261129T171544Z-e2e-release/report.json` (`status: pass`,
  76.891 s, 22/22 checks, `failed_names: []`).
- Prior failing attempt: `/tmp/opencode/rs-logs/perf.json/report.json` (`status: failed`, 36 errors).

This is **historical agent-reported evidence**. It was **not** produced by the multi-backend baseline pass, was
**not** re-run by the documentation pass that copied it, has **no CI run** behind it, and is **not an immutable
frozen-release gate**. The JSON provenance records a fresh release build from `/tmp/opencode/final-head` with
`newest_source = apps/hydra-core/src/main.rs`, but it carries **no commit field and no binary hash**; the commit
mapping (`BASE 38dc63b` → parent `186511e` → `HEAD ff6a2ae`) and the binary hashes come from the markdown
summary alone.

**Commit context (as reported).** `BASE = 38dc63bba0d6e95919b9a127b9ccd85c55aab0db`,
parent `186511e71dfc49fd143352b8e8d154e1f6f2b8d8`, `HEAD = ff6a2aeadea747b3d0e141eedb7eabe2fad5242e`.
Only `tests/performance/visible_traffic.py` was committed (+276/−62); no product source, fixture, config or
contract was changed by that commit. Reported binary SHA256 (markdown only):
`hydra-core 57976866da147670a6377e1df1fa792e8b8b125013a2cff437104e41733b7c8c`,
`hydra-proxy ed329338de0930524a71100e8f097306b3caf6ca4c0b5a00a32b2d8f4cfd48f2`.

**Resource bound actually applied.** The harness pinned each child to CPUs `[0,1]` and set a per-child
`RLIMIT_AS` of 2 GiB, but the session cgroup was `memory_max=max`, `cpu_max=max`. The report's own condition
block states that **no global 2 GiB / 2 vCPU bound is claimed**, and that the two-process fixture therefore had a
4 vCPU / 4 GiB ceiling in total. Do not cite these numbers as 2 vCPU / 2 GiB target evidence.

| Result (passing run at `ff6a2ae`) | Value |
| --- | --- |
| Mixed requests / errors | **54,721 / 0** |
| Relayed bytes in the mixed phase | 2,740,647,877 |
| Matrix | **15/15 cells**, 0 failures |
| Release e2e | **22/22 checks**, 76.9 s |
| Peak combined RSS | 375,099,392 B ≈ **357.7 MiB** (harness bound 2,048 MiB, per-child `RLIMIT_AS`) |
| Arrival latency, 1 / 16 / 64 / 128 flows | 4.281 / 10.609 / 12.048 / **13.139 s** |
| Asserted latency bounds | median ≤ 15 s (observed 11.33 s), per-level ceiling ≤ 60 s (worst 13.14 s), 90 s wait budget |
| Coverage of 120 probe messages | visible 8, explicitly unavailable 112 (`store_evicted`), silently empty **0**, legitimately empty 0, flows without rows **0**, unknown reasons `[]` |
| Reason set | 55 enumerated reasons, each with `file:line` provenance |
| Retention depth | 9,041 messages, 268,239,590 B of 268,435,456 (99.93 %), 4.987 s of load |
| Segment integrity | 4/4 verified (row `prefix_len` equals exact relayed byte count) |

**Prior failing attempt (same harness, reported at `BASE 38dc63b`).** `status: failed`, 57,388 requests,
**36 client errors** in 135.032 s, all reported at `workers=128`:
`backend_record/MissingRecord 22`, `exchange/ConnectionResetError 10`, `receive_timeout/TimeoutError 3`,
`verify/PayloadMismatch 1`. Coverage in that attempt still reported `silently_empty 0`, `flows_without_rows 0`,
`unknown_reasons []`. The summary states an immediate retry on identical binaries passed, and a third run at
`ff6a2ae` passed, and attributes the errors to a pre-existing 128-concurrency fixture/relay flake rather than to
the committed harness change. That attribution is **the report's**, not independently verified here.

**What this appendix does not establish.** It does not prove the UTF-8 telemetry-loss fix (the gate is
`visible_traffic`, not `utf8_dense_telemetry`); it does not prove sustained-load or 1 h soak behaviour
(`soak_1h`, `queue_full`, `store_full`, `tmpfs_disk_full` are listed as not measured); it does not make
128-flow zero-error behaviour deterministic; it does not replace a CI or team1 run; and it does not prove
anything about the multi-backend amendment, Guard, eBPF or mirroring, none of which existed at that commit.

