# Current development handoff

Documentation review: 2026-11-23. Code baseline: `7629be1` on `main`. This is a continuation snapshot, not a claim that every original acceptance target has been measured.

> **Current-state notice — 2026-11-28.** This file predates the Streams workspace deployment, the team1 live audit and the uncommitted UI/UTF-8 density fixes. For the dated evidence ledger, deployed hashes, capture configuration, corrected audit interpretations and continuation gates, read [CTF_SANDBOX_WORKLOG.md](CTF_SANDBOX_WORKLOG.md). Nothing in that worklog's uncommitted phase is deployed or verified; `HEAD` remains `c253b7b6a6897e70db5d16f012bd9a33d2445e83` and current team1 state is stale until inspected. The historical sections below are preserved unchanged.

## Implemented scope

| Area | Working implementation and reference |
| --- | --- |
| Runtime | Independent Rust Core and Proxy, gRPC over UDS, SQLite owned by Core, Vue embedded into Core; [development](DEVELOPMENT.md) |
| Transport | TCP full duplex/half-close, bounded UDP sessions, shared relay context, CPU-aware Tokio pools; [performance](PERFORMANCE.md) |
| TLS | Per-service TCP termination and upstream TLS, live certificate reload, API private-key redaction; [configuration](CONFIGURATION.md) |
| Inspection | Native raw/UTF-8/HTTP, framing profiles, versioned WASM parsers with schemas; [decoder guide](CUSTOM_DECODERS.md) |
| Traffic | Live updates, saved ordered TCP and datagram history, terminal/hex/decoded HTTP views, shared stream previews, favourites; [traffic](traffic-view.md) |
| Filtering | Shared service scope, AND/OR/NOT and per-condition direction, schema-driven fields, regex shortcut, Python checker editor, desired/applied state; [rules](rules-integration.md) and [checkers](REQUEST_CHECKERS.md) |
| Farm | Service/team catalogs, uploaded or pasted Binary/Python/Bash versions, uv dependencies, manual/scheduled runs, effectiveness matrix, retained logs; [farm](farm.md) |
| Flags | Exact regex matches from authorized Farm/manual sources, persistent queue, pagination, manual retry/batches, ForcAD/custom Python submitter and submission I/O; [flags](flags-operations.md) |
| Identity | Equal full privileges, CLI bootstrap and authenticated UI account creation, 60-second access JWT, rotating refresh with 10-hour absolute lifetime, audit |
| Distribution | Static x86_64 musl binaries, installer with public GitHub/authenticated Actions/S3/offline archive sources, systemd units, rollback; [install](INSTALL.md) |

New byte histories and logs use zstd; legacy gzip remains readable. Captured-byte history defaults to 128 MiB per service with a configurable compression level. Decoded traffic has a separate 256 MiB compressed payload budget per service at fixed zstd level 3. Favourite admission and capture bounds still apply. See [traffic retention](traffic-view.md#decoded-history-storage-2026-10-23).

## Compatibility and limits to preserve

- Unknown traffic passes unchanged unless an operator enables a rule, checker or substitution policy. Ordinary reverse proxying changes the backend-visible peer IP.
- Raw is a hex view, not fabricated parsed messages. UTF-8 is a separate decoder/view. HTTP/2 and WebSocket semantic decoding are not implemented; service TLS offers HTTP/1.1 ALPN. Old encrypted sessions cannot be decrypted by adding a certificate later.
- History is bounded and can be partial, dropped or rotated. A flag marker does not guarantee corresponding decoded or byte content remains available. Preserve explicit loss and availability states instead of displaying empty data as a complete capture.
- Audit remains append-only; there is no artificial shared SQLite size ceiling. Per-feature retention does not bound total database/index/audit size. Operators must monitor disk and backups.
- Proxy-observed flags are value-free presence markers. They must not enter the flag submission vault. Explicit substitution mappings have their own protected store and never enter the submission queue.
- Python/WASI request checkers are distinct from capture decoder plugins and Farm jobs. Their `/state` files persist; Python checkers run in networkless Bubblewrap workers. Farm host mode is an explicit option; missing sandbox prerequisites never silently select it.
- Upgrade Proxy before Core for additive wire features, including direction scopes and shared service rules. A downgrade across decoded-storage migrations requires a matching pre-migration database backup. Capture formats also have downgrade limits; consult the decisions and traffic guides.
- Farm host mode retains a shared home and uv cache, but its per-run working directory is removed. A dedicated per-checker/per-exploit persistent mount is not established by the current host runner; do not confuse it with traffic checkers’ `/state`. See [Farm storage](farm.md#host-runner-files-and-persistence).
- Short two-CPU relay measurements exist, but sustained competition-load behavior on a physical 2 GiB host and nginx-level performance parity are not established.

## Last recorded verification

[Actions run 44873454868](https://github.com/nrf24l01/ad-hydra/actions/runs/44873454868), for `7629be1`, completed successfully on 2026-11-21. It passed frontend checks, Rust formatting/check/Clippy/workspace tests, contracts, local service end-to-end fixtures, embedded Chromium smoke, release and static musl builds, artifact upload, and public GitHub release publication. Optional S3 publication was skipped by its configuration gate. This is historical evidence, not a fresh result for later commits.

The fixes preceding that run were a TLS fixture using the shared configuration revision after a filter mutation, a larger scrollable decoder-field dropdown, and browser assertions updated for required names and compact filter rows. Both binaries were redeployed during that session; current remote state must be inspected separately before any new deployment.

## Resume checklist

1. Inspect branch, working tree, remote changes and the user's next requested scope. Do not overwrite unrelated local work or assume a new PR has been merged.
2. Read the relevant feature guide and source; use the generated API and canonical protobuf for current interfaces.
3. Implement a focused change, update contracts/migrations if needed, and run the corresponding checks from [verification](VERIFICATION.md).
4. Record new evidence and limitations here or in [progress](../PROGRESS.md), and document compatibility decisions. Recheck current Actions after a push; previous success is not evidence for a new commit.

No new feature priority is inferred here. Continue the user's requested work; use unresolved limits above as constraints and investigate a concrete regression before changing behavior.

## Capture rework — current state (2026-11-29)

Code baseline: `3d834ce` when this was written; other agents were still committing to the same
checkout, so re-check `git log` before relying on a line. Written by reading the source below and
running the gates, not from the previous plan. Accepted decisions:
[`docs/adr/ADR-C-capture-rework.md`](adr/ADR-C-capture-rework.md) and
[`DECISIONS.md` 039](../DECISIONS.md). Operator guide: [`docs/visible-traffic.md`](visible-traffic.md).

**What works now.** The earlier "not wired end to end" state is gone; these are all live paths.

- **Capability negotiation.** The legacy lifecycle stream stays on protocol version 0 *on purpose*
  (`apps/hydra-core/src/infrastructure/proxy_client/mod.rs`), because a capture-capable subscriber
  gets the durable spool stream instead of the live broadcast. A separate
  `proxy_client::capture::CaptureConsumer` requests `capture_protocol_version = 1`, resumes from
  Core's committed cursor, and is spawned at startup by `spawn_capture_consumer`
  (`apps/hydra-core/src/app.rs`). It is its own task and stream so it can never block, or be blocked
  by, control-plane reconciliation.
- **Status is real, end to end.** `ProxyStatus` capture fields are read from the live store, reparse
  workers and spool (`apps/hydra-proxy/src/grpc/control.rs`, `capture_status`), including the halt
  signals `capture_spool_halted`, `capture_halt_rejections`, `capture_spool_resumes`,
  `capture_degraded_events`, `capture_halted_ms`. Core maps every one of them into a nested
  `capture` block on `GET /api/v1/system/proxy` (`apps/hydra-core/src/api/mod.rs`), present only when
  `capture_protocol_version >= 1` so "not measured" never reads as a measured zero. The `hydra-core
  status` command prints the same `ProxyView`.
- **Durable spool and ACK.** `CaptureSpool::open` runs at process start in `open_capture`
  (`apps/hydra-proxy/src/app.rs`), beside the store and the reparse workers; a failure marks capture
  unavailable and the relay continues. `AckCapture` is implemented for real
  (`control.rs::ack_capture`): epoch-checked, 5 s bounded, `failed_precondition` on a foreign epoch,
  and the floor is applied on the spool writer thread after fsync. Core ACKs only after the batch's
  SQLite transaction committed.
- **Operator UI.** `frontend/src/features/traffic/CaptureStatusBanner.vue` (with
  `captureStatus.ts`, commit `f5992b3`) polls `/system/proxy` every 5 s, skips hidden tabs, and
  renders only when `spool_halted === true`, showing lifetime rejections and total halted time. A
  null/missing `capture` block, an old Proxy, or a failed poll renders nothing. The type is the
  generated `CaptureStatus` re-exported by `captureStatus.ts` (`3d834ce`), not a local copy.
- **Harnesses.** `tests/e2e/visible_traffic_release.py`, `tests/performance/visible_traffic.py`,
  `tests/e2e/capture_relay.py`, `tests/e2e/udp_accounting.py`, `tests/fixtures/visible_traffic_harness.py`.
  CI's `verify` job runs `capture_relay.py` and `udp_accounting.py`; the release and load harnesses
  are **not** in CI and are run by hand.

**Opt-in.** `capture.enabled` compiles to `false` (`apps/hydra-proxy/src/config/mod.rs`), with the
default root `/var/lib/hydra-proxy/capture-store` inside the unit's `ReadWritePaths`. A fresh install
enables it by writing an explicit `capture` block (`enabled: true`, that path) in
`scripts/install-hydra.sh`; an upgrade preserves `proxy.json` verbatim and therefore stays off until
an operator adds the block. Upgrade Core before Proxy for capture (ADR-C6).

**Known limitations.**

- The console is published on `127.0.0.1` only. `--core-port` changes the port, never the address,
  so remote access still needs a tunnel or reverse proxy.
- IPv6 capture is **undemonstrated**: every harness binds `127.0.0.1`, and no IPv6 fixture exists.
- 8 MiB per message (`MAX_MESSAGE_BYTES`) is a capture cap, not large-body prevention (PD-1 stays
  open). Above it capture stops with reason `message_cap` and the message is reported `incomplete`.
- 512 simultaneously active messages is a hard admission cap (store `active_cap`, clamped 16..=512;
  the retained index caps at 8192). Past it admission is refused with an explicit reason, never
  silently dropped.
- Plain release builds are byte-reproducible; `--features docs-ui` is not (the `utoipa-swagger-ui`
  build script embeds its own `OUT_DIR` path). The feature is default-off and never enabled for
  release artifacts. Details in [`VERIFICATION.md`](VERIFICATION.md).

**Remaining non-blocking gaps.**

- Degraded transitions and resumes are typed in `captureStatus.ts` but not displayed: there is no
  diagnostics area yet.
- `docs/visible-traffic.md` still says the pipeline is unwired and links to the old section anchor;
  it needs the same correction. (`frontend/src/generated/contracts.d.ts` had the same lag and was
  regenerated in `3d834ce`.)
- The load matrix and the 1 h soak have not been run; no RSS/CPU/load result is claimed. No
  fresh-VM install and no deployment were performed for this note.
- `tests/e2e/capture_relay.py` failed intermittently here (2 of 21 runs, at the Core-ingest wait)
  while other agents were rebuilding the shared binaries in this checkout; the other 19 runs were
  clean. Not diagnosed, and not claimed as a product defect.

**Evidence from this pass.** `capture_relay.py` passed (relay bytes exact, capture store prefixes
exact, durable sequence present, Core capture row with `body_ref`); `udp_accounting.py` passed (128
clients / 2560 datagrams, 0 lost, 0 mismatched); `visible_traffic_release.py` passed 22/22 cases on
the release binaries but reported `release_evidence: false` because the tree moved after those
binaries were built — a functional pass, not a release-provenance pass.
