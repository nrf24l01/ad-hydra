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

## Capture rework — IN PROGRESS (2026-11-29)

This section is a working-state note, not a completion claim. It records what exists, what is
default-off, and which gates still block "an operator enables capture and sees traffic".

**Baseline.** Working tree after `1269d4c` plus uncommitted capture work owned by other agents
(Core ingest/body route, Proxy relay/spool, proto, `config/proxy.example.json`, migration
`0028_capture_spool_state.sql`). Re-inspect `git status` and `git log` before relying on any line
below. Accepted decisions: [`docs/adr/ADR-C-capture-rework.md`](adr/ADR-C-capture-rework.md) and
[`DECISIONS.md` 039](../DECISIONS.md). Operator guide:
[`docs/visible-traffic.md`](visible-traffic.md).

**Present in the tree (read, not deployed).** Bounded capture store (RAM threshold, disk backing,
quota, TTL, recovery); reparse workers with geometric milestones plus a mandatory final pass that
re-reads the prefix from byte 0; relay capture hooks for TCP and UDP; additive
`CaptureMessage`/`GetCaptureBody`/`AckCapture` contracts; Core projection, reorder window and body
route; raw-first UI components with an allowlisted state/reason/availability label set; durable
spool and Core consumer as modules with unit tests.

**Open release gates — a default install does not show captured traffic.**

1. Capture is **off by default** (`apps/hydra-proxy/src/config/mod.rs:54`), and the installer writes
   `/etc/hydra/proxy.json` without a `capture` block
   (`scripts/install-hydra.sh:507`). An installed host shows no capture until an operator adds the
   block and restarts Proxy.
2. The default store path `/var/lib/hydra/proxy/capture-store` is outside the installer unit's
   writable paths (`ProtectSystem=strict`, `ReadWritePaths=/var/lib/hydra-proxy /run/hydra-proxy`,
   `scripts/install-hydra.sh:429`). Under the installer the path must be
   `/var/lib/hydra-proxy/capture-store`.
3. At this snapshot the live telemetry subscriber still requests protocol version 0
   (`apps/hydra-core/src/infrastructure/proxy_client/mod.rs:59`), so Proxy counts capture events as
   unsupported and drops them, and `CaptureConsumer::new` appears only in tests. Unless that wiring
   lands, enabling capture yields no Core rows. Re-verify before release.
4. `ProxyStatus` capture fields are declared in the proto but not populated
   (`apps/hydra-proxy/src/grpc/control.rs:37` uses `..Default::default()`), and Core's
   `ProxyView`/`hydra-core status` expose no capture counters. Until wired, verify enablement from
   the Proxy journal (`capture store opened` / `capture disabled by config`), not from status.
5. The durable spool is not opened at process start (`CaptureSpool::open` appears only in tests and
   the ack test), so the ACK/replay path is not live even though the code and `synchronous=FULL`
   check exist.
6. Task 14 harnesses (`tests/e2e/visible_traffic.py`, `tests/performance/capture.py`,
   `tests/resilience/capture_restart.py`, `scripts/check-visible-traffic.sh`) do not exist yet, and
   `.github/workflows/ci.yml` has no capture job. No CI job has verified this rework.

**Checks that do exist.** `cargo test -p hydra-proxy config::`, `cargo test -p hydra-proxy` capture
modules, `cargo test -p hydra-core` ingest/body modules, and `scripts/check-contracts.sh`. Run the
full sequence from [`VERIFICATION.md`](VERIFICATION.md) before any release claim.

**Not claimed.** No measured RSS/CPU/load result, no fresh-VM install, no deployment, and no
enforcement change. The 8 MiB cap is a capture limit, not large-body prevention (PD-1 stays open).
