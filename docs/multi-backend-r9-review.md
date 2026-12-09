# r9 frozen-source review

Date: 2026-12-02. **Verdict: APPROVE BUILD** for the diagnostic candidate below.
No release/runtime acceptance: **Gate 3 remains NOT PASSED; M2–M7 remain blocked.**
No must-fix issue found in the reviewed r9 paths. No optional polish blocks the team1 run.

## Provenance and scope

- Independently executed the authorized pure-I/O check:
  `python3 scripts/source-manifest.py --check 2c268918e9b297ed63971d9b15163ad66b004ee61ab04789920e7cf107531e2e`
  → **OK**. Frozen manifest reports **548 inputs**.
- Reviewed the actual source and pure test bodies, not just
  `docs/multi-backend-r9-identity-trace.md`. Only this review document was added.
- No Cargo, build, test execution, Hydra/runtime, SSH, source edits, subagents,
  commit or push performed by this reviewer. Existing dirty/untracked work preserved.

## Source findings

### 1. Probe identity correction is suitable for the next measurement

- `_identified_connection` reserves/binds the local TCP endpoint before sampling time,
  crosses an epoch-ms boundary before connect, retains exact local IP/port and listener,
  and records the upper bound after response receipt
  (`tests/fixtures/visible_traffic_harness.py:979–1045`).
- `ClientPort` stays int-compatible while retaining connection evidence. Performance and
  release probes pass it directly into `Fixture.flow`; neither casts it away.
- `Fixture.flow` validates service, numeric transport, upstream tuple, client endpoint,
  open-time bounds, listener/service association and non-stub metadata. A stale row alone
  is rejected while the new row is unindexed; multiple qualifying candidates return
  “not yet”, never newest/first (`:1606–1651`).
- The timestamp is the real FlowOpened event's UTC `occurred_ms`, not SQLite arrival time
  (`apps/hydra-core/src/modules/traffic/repository.rs:666–682,729–740`).
  Same-host clock bounds are appropriate for this IPv4 loopback fixture, not a general
  distributed-clock guarantee. Nonadvancing reservation and backwards final bounds fail.
- URI association occurs **after** metadata lookup; it does not move parsing into the
  metadata SLO. It also checks response flow/direction/canonical message key, positive
  revision, generation/prefix and body-reference agreement
  (`visible_traffic_harness.py:950–976`; performance `:614–695`; release `:1151–1165`).
- Fixed reply bytes remain tag-independent; r6's successful byte comparison still does
  not independently prove its connection UUID. Historical measurements are not discarded.
- Pure tests call the real lookup on old-first/new-later snapshots, delayed old metadata,
  tuple mismatches, same-ms boundary/stub rejection and ambiguity. Reservation is mocked
  without a socket; request association tests reject identical-response substitution
  (`tests/compatibility/visible_traffic_identity.py:24–146`).
- Legacy plain-int/manual-socket callers remain weaker, explicitly documented as lacking
  time proof; this is not the path used by the actual probes. No new UDP flow mapping,
  public arbitrary-host surface, service workload or load-generator change was introduced.

### 2. Core trace now accepts its actual production input

- `commit_durable` passes **accepted capture frames**, not projected rows
  (`repository.rs:1626–1717`). Production `capture_frame` omits ordinal/terminal but
  retains flow/message IDs, direction, revision, parse state and typed request fields;
  milestone updates use `capture_generation` (`:920–1018`).
- `row_facts` now derives missing ordinal using the exact full `flow:direction:` prefix
  and a bounded numeric suffix, including flow IDs containing colons; it reads update
  generation correctly (`ingest/probe_trace.rs:150–188`). Production frames supply the
  other validated projected metadata; the real builder regression proves this boundary
  rather than merely repeating the old invented frame shape (`repository.rs:1022–1040`).
- Terminal inference mirrors existing producer lifecycle states, not “anything opaque”:
  Opaque is an L1 terminal outcome (`hydra-proxy/.../capture/workers/mod.rs:163–170`);
  unknown/missing parse state does not become final. Actual probe HTTP final is explicit.
- Request-path pinning reads real typed accepted fields; grouping is per full message
  key and bounded by the 256-event commit. Retention stays 8 flows × 4 messages, with
  overflow reporting and no eviction (`ingest/probe_trace.rs:250–398`).
- OnceLock clock, default-OFF early return, no per-commit logs, and exactly-once enabled
  empty/nonempty summary are retained (`:128,191–203,256–258,401–444`).
  Empty counters mean **no timeline**, not causal completion. Response-before-request-pin
  remains explicitly untraced (`:20–25`); Proxy publish still means spool admission.

### 3. Cancellation change preserves the durable prefix

- Reader now selects shutdown/resync during byte-permit and queue admission
  (`infrastructure/proxy_client/capture.rs:267–303`). Cancelling an unadmitted batch
  drops its permit/send future; channel closure lets already-admitted work drain.
- Writer/FULL commit/cursor/ACK ordering is unchanged; no transaction abort or false ACK
  for unadmitted work. The pure full-queue regression drains through the real SQLite
  writer and asserts cursor/ACK stop at admitted sequence 1, not sequence 2
  (`capture/tests.rs:67–109`); idle cancellation also has a pending-stream test.
- Core keeps join outcomes until flush (`app.rs:320–353`). Harness retains Core-first
  stop, only signals its own child handles, and records timeout/kill/return-code evidence
  separately (`visible_traffic_harness.py:1523–1555`). No idle-stream hang is claimed fixed.

## Evidence and remaining gate

Inspected retained logs in `/tmp/opencode/hydra-r9-local-checks/`: Rust results
**30 + 55 + 1 + 13 + 12 + 13 = 124 passed**; Python **12 passed**; Clippy finished,
contracts/architecture and frontend-generation logs report success. These are **owner-run
logs inspected**, not reviewer reruns or a fresh 941-test selection. Formatting success
is owner-reported (empty retained fmt log); no new runtime/build artifact exists here.

Proceed with the frozen r9 release build, then authorized **team1** diagnostic evidence.
Retain `shutdown.json` before fixture cleanup. A 10 s kill window can still interrupt
bounded SQL/ACK draining; Core summary/exit outcomes and identity-verified stage timings
must establish what actually happened. Keep 8 s metadata, 15 s median, 60 s ceiling,
90 s publication wait, byte-integrity, RSS, reason assertions and all queue/worker budgets.

## Nonruntime artifact audit — 2026-12-02

**Artifact candidate APPROVED** for authorized team1 verification; no release/runtime claim.
Root: `/tmp/opencode/hydra-m1-artifacts-r9/`; handoff: `/tmp/opencode/hydra-r9-handoff.json`.
Independently checked bytes, JSON/tar metadata and `readelf`; no binaries executed.

- Full bundle: **47,360,000 bytes**,
  `e38f5110983848b0209e116434fc79200431c5c84483d2fd6833d2b72da6c7cd`.
  All **63 inventory entries** match hashes/sizes; full tar has **75 safe entries**
  and every regular payload matches the audited directory, with no extras.
- Core: **22,283,568 bytes**,
  `8750afed9c7c0962c65fe7510b08279eb4b240617494ca8061daa4a4524219f1`.
  Proxy: **12,875,232 bytes**,
  `df29c7f171ef5b7dd11d119eb51c53842ab5fa0fe9f4108ae209825d28424857` (r8-identical).
  Both independently read as x86-64 **DYN**, PT_DYNAMIC, `.rela.dyn`/RELATIVE relocations,
  no PT_INTERP and no DT_NEEDED. Structural coherence is not a startup test.
- Source PAX SHA:
  `2b070ff4a5c6b393a8ec55d9b368f86f69e48252766f5ff0f9606c7cd98708d9`.
  **676 safe entries = 127 directories + 549 regular files**: exactly 548 canonical
  source inputs plus stamp. No symlinks/devices/path escapes/duplicate normalized paths,
  ELF payloads, private runtime file paths or unrelated scratch/user files.
- Every archived source byte matches the approved current tree; canonical before/after
  manifests reproduce `2c268918…7531e2e`. Independently reproduced legacy **279-file**
  PAX-ns-mtime fingerprint `6bcc3c35…676f0cd3`, using the helper's Path-component ordering.
  Stamp copies match `5748da9d4d2d5f840983c5bab7492f090a85fd81a854db2cb68c0fb5dc1b9cae`.
- All **13 harness closure files** are byte-identical to reviewed sources, including
  the real ClientPort/helper correction, new pure test, release and performance paths.
  Changed untracked source is covered by the canonical manifest; Python is deliberately
  outside the narrower legacy fingerprint. No stale r8 helper substitution found.
- Retained build metadata/logs record approved plain locked release-musl command,
  pinned Rust/Cargo 1.99, flags/wrappers/CC/linker overrides unset, successful exit 0.
  Initial missing-musl failure and interrupted-then-resumed pinned-target history are
  preserved honestly. Stamp command is a generic template, not the actual musl recipe;
  build metadata is authoritative. This audit is not an independent reproducible rebuild.
- Packaged owner logs retain **124 Rust + 12 Python** targeted results and Clippy/contracts/
  architecture success, not a full 941 rerun. No new build/test/runtime was run here.

Checker-only initial assertions needed tar `./` normalization, directory allowance and
the helper's exact sort convention; corrected checks all passed, no artifact mismatch.
Startup and team1 gate results remain separate evidence; local startup **NOT RUN**.
