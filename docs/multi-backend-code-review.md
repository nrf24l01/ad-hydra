# Multi-backend backend abstraction — early code review (in progress, M1)

**Status:** read-only review of an **in-progress** tree. Not a completion gate. No edits, builds,
tests, runtime, SSH, subagents, commits or push. Implementer `ses_dcee963…` remains the sole code owner.
**Date:** 2026-12-01T10:52Z · base commit `ff6a2ae` (uncommitted work)
**Scope:** `crates/hydra-domain`, `crates/hydra-wire`, `crates/hydra-filter-engine`,
`apps/hydra-core/{infrastructure/backends,modules/services}`, `migrations/0030`, `contracts/`,
`frontend/src/{features/services,generated}`.

**Concurrency caveat.** Files changed *during* this review (`backend.rs`, `services/http.rs`,
`services/repository.rs`, `hydra-wire/src/lib.rs`). Findings below were re-verified against this snapshot:

| File | SHA256 (prefix) |
|---|---|
| `crates/hydra-domain/src/backend.rs` | `5659b05b0ce73446` |
| `apps/hydra-core/src/modules/services/http.rs` | `5109a4b6429e8502` |
| `apps/hydra-core/src/modules/services/repository.rs` | `9060baa6c36afbb2` |
| `crates/hydra-wire/src/lib.rs` | `b166b64c34a9f5e9` |
| `crates/hydra-filter-engine/src/capability.rs` | `c322294cb28f9c6f` |
| `apps/hydra-core/src/infrastructure/backends/mod.rs` | `76d65ec24622c7e8` |
| `migrations/0030_backend_instances.sql` | `48d97433c09718f1` |
| `contracts/hydra/proxy/v1/proxy.proto` | `61d4e70747533a41` |

Re-check hashes before acting; line numbers may have moved.

## Blockers

**B1 — PATCH drops the backend and turns a Guard service into an invalid Proxy service.**
`apps/hydra-core/src/modules/services/http.rs:337` — `backend: self.backend.map(Into::into).unwrap_or_default()`.
`into_service_with_previous` receives `previous` but consults it only for TLS (`:332`) and name, so an
update that omits `backend` resets it to `Backend::Proxy{None}`. This breaks the file's own documented
convention ("omitted on update preserves the current name"), and the current `ServiceForm` never sends
`backend`, so editing a Guard service fails with `proxy service requires a listen_address` and there is no
way for a pre-M1 client to keep the backend. No test covers it.
*Fix:* `self.backend.map(Into::into).or_else(|| previous.map(|p| p.backend.clone())).unwrap_or_default()`.

**B2 — Guard services are still sent to the Proxy, breaking pre-M1 Proxy compatibility.**
`apps/hydra-core/src/infrastructure/proxy_client/mod.rs:191` (`sync`) and `:281` (`apply_config`) build the
request from `desired.services` unfiltered. `backends::services_for`/`route` exist and are correct but are
used **only in tests** (`infrastructure/backends/tests.rs:129`). Consequences: (a) the deployed pre-M1 Proxy
parses `listen_address`/`upstream_address` with `""` → whole snapshot rejected (ADR-041 §7.7 requires older
Proxy deployments to stay compatible; the relay keeps last-good config but the applied revision stalls and
the operator sees an apply error); (b) the Proxy persists Guard config into its `last-good.json`, which an
older Proxy then cannot parse on rollback (`deny_unknown_fields`).
*Fix:* build the Proxy request from `services_for(snapshot, BackendKind::Proxy)`; keep the revision number.

**B3 — Guard local addresses accept wildcard and multicast.**
`crates/hydra-domain/src/backend.rs:212-217` validates only count. `0.0.0.0`, `::` and multicast are
accepted, contradicting "never a wildcard" (`SPEC.md` §15 identity/capture) and inconsistent with the proxy
path, which rejects `is_unspecified()`/`is_multicast()` for upstreams (`crates/hydra-domain/src/lib.rs`).
*Fix:* reject `is_unspecified()`/`is_multicast()` per address; add a domain test.

## Should fix

**S1 — `backend_instances` SQL is duplicated and half the registry is dead.** The identical
INSERT…ON CONFLICT appears in `repository.rs:136-141`, `:147-158`, `backends/mod.rs:126`, `:147`.
`Registry::{mark_applied, mark_error, status, services_snapshot}` have no production caller (`Registry::new`
is the only use). The two copies will drift, and the copy that survives is the one without `MAX()` guards on
`desired_revision` in the error path.
**S2 — Success path hardcodes `'proxy'`** (`repository.rs:147-158`). Correct today; at M2 a Guard ACK will
be recorded as proxy unless the writer becomes kind-aware. Make the kind a parameter now.
**S3 — Cross-service Guard scope overlap is unvalidated.** Two Guard services may claim the same
interface+port. SPEC §15 requires "no duplicate observation"; the domain validator is the natural place.

## Incomplete scope (not defects — clearly rejected or simply absent)

- No `/system/guard` endpoint (SPEC §10 lists it as additive); no Guard apply loop — `route()`/
  `services_for()` are seams only. Consistent with `docs/multi-backend-progress.md` M1 "in progress, no
  completion claim".
- Frontend has display helpers only (`backend.ts`); no create/edit form for Guard, so B1 is reachable only
  via the API today.
- Rollback note: once a Guard service exists, a pre-M1 Core cannot parse `control_state.services`
  (`deny_unknown_fields` on `Service`). Proxy-only installations are unaffected because plain proxy
  services serialize without `backend`. Must be stated in the release/rollback note.

## Verified correct (evidence)

- **Legacy JSON:** `backend` is skipped for plain proxy and `listen_address`/`upstream_address` stay
  present; `proxy_serialization_keeps_the_legacy_field_set` asserts the absence explicitly
  (`crates/hydra-domain/tests/backend_model.rs:61-73`). Legacy documents deserialize to Proxy.
- **Proto:** `optional ServiceBackend backend = 11` is additive; no existing field renumbered or reserved
  away. `BACKEND_KIND_UNSPECIFIED` → proxy; guard scope without a guard kind is refused
  (`crates/hydra-wire/src/lib.rs:56-80`).
- **Guard needs no endpoints:** absent `listen_address`/`upstream_address` validate; supplying one is a
  hard error (`validate_guard_service`, `crates/hydra-domain/src/lib.rs`).
- **Unavailable modes never advertised:** `strict_response` refused at domain validation, at
  `capability::validate`, and with a clear HTTP reason; `Capability::ResponseSuppression` is never in any
  advertised set (`backend.rs:116-160`); FAST omits `StreamRegex`/`SyntheticHttpStatus` so a decoded-field
  or synthetic-status rule is rejected (`crates/hydra-filter-engine/tests/capabilities.rs:137-160`).
- **Capability validation is pure and wired:** `capability::validate` is called from
  `CompiledSnapshot::compile` (`crates/hydra-filter-engine/src/lib.rs:102`), derives requirements from the
  expression/action and the *service's* backend, and rejects rather than reorders.
- **Bounds:** 128 services, 8 interfaces, 16 addresses, 32 ports, port ≠ 0, IFNAMSIZ 15, id ≤ 128 bytes,
  interface charset checked (`backend.rs:165-225`, `lib.rs:181-231`).
- **Persistence:** migration `0030` is the next number, checksum-guarded by `db.migrate`, backfills the
  proxy row from `services_applied_revision` and leaves Guard absent; `applied_revision` never moves
  backwards (`ON CONFLICT … MAX(...)`), covered by `backends/tests.rs:170-186`.
- **Boundaries:** `backend.rs` uses `serde` + `std` only, no new crate or dependency edge; SQLite access
  stays in Core; `hydra-filter-engine` gains no I/O. `ServiceInput.required` in `contracts/openapi.yaml`
  correctly excludes the new optional fields, and `frontend/src/generated/contracts.d.ts` matches.
- **Baseline blocker cleared:** the flaky settings test is isolated with a `COMPRESSION_GLOBAL` mutex
  (`apps/hydra-core/src/modules/settings/tests.rs`), assertions unchanged.

## Disposition

Backend abstraction is **structurally sound and honest about what is unimplemented**; the compatibility
defaults, proto additions and capability refusals are the strong part. **B1, B2 and B3 should be fixed
before M1 is called done**; S1–S3 are cheap and best taken in the same pass. Nothing here was verified by
building or running the tree — the implementer owns all execution evidence.

---

# Final M1 verification (frozen tree, HEAD `ff6a2ae`, no commits)

**Read-only source review.** No product edits, no Cargo build/test, no runtime, SSH or subagents.
The implementer's `docs/multi-backend-implementation.md` claims were re-derived from source, not accepted.

**Frozen hashes** (re-checked before and after this pass, identical):

| File | SHA256 |
|---|---|
| `crates/hydra-domain/src/backend.rs` | `cc33561ba735aab4` |
| `crates/hydra-domain/src/lib.rs` | `c6b5e57ee7be0291` |
| `apps/hydra-core/src/modules/services/http.rs` | `107dec9c76b91ff7` |
| `apps/hydra-core/src/modules/services/repository.rs` | `fa4410bfc8addc48` |
| `crates/hydra-wire/src/lib.rs` | `b166b64c34a9f5e9` |
| `crates/hydra-filter-engine/src/capability.rs` | `c322294cb28f9c6f` |
| `crates/hydra-filter-engine/src/lib.rs` | `cbdbdeef41623dfe` |
| `apps/hydra-core/src/infrastructure/backends/mod.rs` | `9e524f8ec1a836b7` |
| `apps/hydra-core/src/infrastructure/proxy_client/mod.rs` | `eadc07264f77c009` |
| `migrations/0030_backend_instances.sql` | `48d97433c09718f1` |
| `contracts/hydra/proxy/v1/proxy.proto` | `61d4e70747533a41` |
| `apps/hydra-core/src/modules/settings/tests.rs` | `c4b9d31d4d321ab6` |

## Blockers: none

All six prior findings are genuinely resolved in source.

| ID | Evidence |
|---|---|
| **B1** PATCH reset backend | `http.rs:337-344`: `self.backend.map(Into::into).or_else(|| previous.map(|p| p.backend.clone())).unwrap_or_default()`. Three tests at `http.rs:975-1035` go through `into_service_with_previous` (the production DTO path), covering guard-preserved, proxy-preserved (`updated == stored`) and explicit-override. |
| **B2** Guard reached Proxy | `proxy_client/mod.rs:50-68` `proxy_request` is the single choke point: `backends::snapshot_for` + `backends::rules_for` with `BackendKind::Proxy`, revision preserved. **Both production callers use it**: daemon `apply_config` (`:307`) and CLI `apply` (`:73`). `proxy_request_tests.rs` asserts no guard service, only proxy-scoped rules, an old-parser round trip, and byte-identical requests for proxy-only snapshots. |
| **B3** wildcard/multicast scope | `backend.rs:220-231` rejects `is_unspecified()`/`is_multicast()` per address, with the reason tied to the no-wildcard rule. |
| **S1** duplicated/dead SQL | One writer per outcome (`record_applied`/`record_error`/`record_unavailable`, `backends/mod.rs:120-180`); the HTTP ACK path calls them instead of inlining SQL (`repository.rs:141,157,173`). `Registry::status`/`attach` are used in production (`http.rs:414`). |
| **S2** hardcoded `'proxy'` | Writers take `BackendKind` and bind `kind.as_str()`; `backends/tests.rs:140-183` proves proxy and guard rows move independently. |
| **S3** Guard scope overlap | `lib.rs:223-244` refuses duplicate `(interface, port)` across services with a message naming the missing deduplication. |

## Invariants verified

- **Per-backend applied revision.** `record_applied` uses `MAX()` on both columns, so a stale ACK cannot regress; `record_error` sets `connected=0` without touching `applied_revision`; `record_unavailable` writes `desired` forward and `applied` **0**. `backends/tests.rs:140-183` asserts a stale 4 after a 9 leaves 9, and that a Guard row reads `applied=0, desired=11`.
- **No false "applied".** `http.rs:415-431`: `every_service_applied` compares each service's *own* backend row against the revision, and `every_rule_proxy_scoped` gates `fully_applied`. `apply_status` is `error | applied | pending` (`:532-539`) and the UI only claims applied on `apply_status === 'applied'` (`ServicesPage.vue:68`, `ServiceForm.vue:91`). A Guard service therefore reads **pending** with the structured `GUARD_UNAVAILABLE` reason (`repository.rs:23`).
- **Mixed-rule exclusion is not silently acknowledged.** `rules_for` drops any rule naming a service of the other backend whole; `has_non_proxy_rule_scope` then forces `fully_applied = false`, so the Proxy ACK of the filtered rule set never surfaces as "applied".
- **Old-client JSON.** `backend` is skipped for a plain proxy (`lib.rs:26-27`); endpoints stay present; `backend_model.rs:61-73` asserts `backend` is absent from proxy output and that a legacy document deserializes to Proxy.
- **Old-client proto.** `proxy.proto` diff is additive only — `optional ServiceBackend backend = 11` plus three new enums and two new messages; no field removed, renumbered or re-typed. `BACKEND_KIND_UNSPECIFIED` → proxy; guard scope without a guard kind is refused (`hydra-wire/src/lib.rs:56-80`).
- **Migration / old DB.** `0030` is the next number, checksum-guarded by `db.migrate`, backfills `proxy` from `services_applied_revision` with a `NOT EXISTS` fallback and leaves Guard absent; `backends/tests.rs:101-137` simulates a revision-4 pre-M1 install and asserts the backfilled row.
- **Settings lock.** `COMPRESSION_GLOBAL` is held across the full body of both tests that touch the process-global level (`settings/tests.rs:174,325`). No assertion changed. **It does not hide a race elsewhere:** in the `hydra-core` lib binary only `settings/tests.rs:373` reads `level()`, and `hydra-compression`'s own level test is a separate crate/binary (separate process).

## Should fix (not blockers for M1's documented scope)

1. **Mixed-scope rule is permanently "pending" with no structured rejection.** A rule whose scope spans a proxy *and* a guard service (`service_ids()` covers `additional_service_ids`, `rules.rs:111-114`) is excluded from both planes by `rules_for`, so it can never be applied and never errors. SPEC §15 requires unsupported combinations to be *rejected*, not left inert. `CompiledSnapshot::compile` already validates each scoped service, so the check belongs there: refuse a rule whose scope spans backends until a split-apply model exists.
2. **`record_error` does not advance `desired_revision`.** After a Proxy failure, `backend_instances.proxy.desired_revision` stays at the previous value while `control_state.revision` moved, so `status()` reports a stale desired. Cosmetic today (no reader compares them), but it is the kind of drift S2 was about.
3. **`record_unavailable` is only reached on the success branch** (`repository.rs:167-181`). A failed Proxy ACK leaves a pre-existing Guard row's `desired_revision` stale rather than refreshing it. `applied` correctly stays 0.
4. **`is_fully_proxy` deletes the Guard row** on every proxy-only ACK, discarding its `last_error` history. Deliberate per the comment; worth a line in the runbook so an operator is not surprised by a disappearing row.

## Coverage limitations

- **No execution evidence from this pass.** Nothing here is a build, test or runtime result. The implementer's `fmt`/`check`/`clippy`/`contracts`/`bun` results and the "60 new tests" count are **unverified by me**; I reviewed their source, not their outcome.
- **M1 is not release-done.** The user's bar is all milestones plus team1 testing. M1 code is reviewed; M2–M7 do not exist, and the runtime gate (two-process Core+Proxy smoke, mixed snapshot, pre-M1 Proxy acceptance) is **NOT RUN**. The 128-flow load gate remains unverified from the baseline.
- **Not reviewed here:** product code outside the M1 file set (proxy transport/capture edits, `docs/HANDOFF.md`/`CTF_SANDBOX_WORKLOG.md` notices), `tests/e2e/browser_streams_workspace.py`, and frontend behaviour beyond the display helpers.
- **Rollback caveat stands:** once a Guard service exists, a pre-M1 Core cannot parse `control_state.services` (`deny_unknown_fields`, no `backend`). Proxy-only installations are unaffected. Recorded in the implementation doc; not yet in `docs/INSTALL.md`.

---

# New team1 execution paths — pre-use review (read-only)

`scripts/multi-backend-team1-stage.sh` `7fec2ee9` · `scripts/multi-backend-team1-lab.sh` `16b7aa78`
· `tests/e2e/m1_mixed.py` `231bbb2f` · `docs/multi-backend-team1-results.md` `6e263954`.
Earlier runner approval (`multi-backend-team1-run.sh`) does **not** extend to the new lab script.
No execution of any kind was performed.

## Must-fix before remote use

**F1 — `m1_mixed.py` can never pass: no user is created.** `:150-155` logs in as `m1-test`, but
nothing creates that account; Core has no bootstrap user (`apps/hydra-core/src/app.rs:89-99` creates
users only via `hydra-core create user`). Every case fails at `login` with 401. `m1_mixed` is in the
lab's default suite list (`lab.sh:34,108`), so the default run fails. Add the CLI `create user` step
before `serve`, exactly as `tests/e2e/relay.py:228` does.

**F2 — case (b) cannot distinguish a scoped request from an unscoped one.** `:203-204` starts the
Proxy with `write_proxy_cfg(snapshot)` where `snapshot` is the **full mixed** document including the
Guard service. The Proxy therefore already holds revision 2 and `applied_services_revision == 2`
(`:222`) is true whether or not Core scoped anything — the new Proxy accepts guard config too. Boot
the Proxy with `{"revision":0,"services":[]}` so revision 2 can only arrive via Core's request, and
additionally assert the persisted `last-good-*.json` contains no `"guard"` backend.

**F3 — "Guard stays pending" is proven only by a 404.** `:225-229` treats `/system/guard` 404 as the
evidence. Absence is not evidence of pending. The real observable already exists: `/services`
returns `apply_status` (`http.rs:532-539`), which is `"pending"` for a mixed snapshot because the
Guard row has `applied_revision=0` (`repository.rs:167-181`). Assert
`services_resp["apply_status"] == "pending"` and that `web` and `game` are both present; keep the 404
as a secondary check only.

**F4 — case (c) never exercises the scoped request.** `:232-249` starts the pre-M1 Proxy with a
proxy-only config file and no Core at all. That proves the old binary can load a proxy-only file, not
that it accepts Core's scoped request. Start the pre-M1 Proxy with an empty snapshot and let Core
drive it; assert `applied_services_revision` reaches the mixed revision. As written it would also
pass with the B2 regression present.

**F5 — a skipped case is recorded as a suite PASS.** `:233-234` uses `skipTest`, which makes unittest
exit 0; the lab records `PASS` and `gate=M1 mixed backend acceptance` (`lab.sh:261,223`). That
violates "NOT RUN is never PASS" at the only level the summary shows. Either exit non-zero when (c)
skips, or have the lab parse `skipped=` and emit `SKIP`.

**F6 — `--phase` is inert but claims otherwise.** `lab.sh:46,59,124,237` only echo the value;
`:269` prints "NOT RUN by this lab: 128-flow performance gate unless --phase performance was used",
which implies `--phase performance` runs it. It does not, and no performance suite is in
`ALLOWED_SUITES` (`:34`), so the documented command in `results.md:§8`
(`--phase performance --suites <performance harness>`) is **refused as an unknown suite**. Validate
`--phase` against `baseline|performance`, and make the line state plainly that this script never runs
the 128-flow gate.

**F7 — Guard fixture uses production identifiers, not synthetic ones.** `:61-68` hardcodes
`interfaces:["ens18"]`, `local_addresses:["10.58.57.1"]`, `service_ports:[8080]` — team1's NIC, the
team1 address and the Core console port. Nothing binds at M1, but the fixture should use an
unassigned RFC 5737 address and a synthetic port so no future Guard run can attach to production
scope.

## Should-fix (feasibility / provenance)

**S1** `stage.sh:19-20` documents `source_head` in the manifest but never reads or transmits it, so a
staged artifact carries no provenance record on the remote host. Emit it into the payload and write
it next to the binaries.
**S2** `stage.sh:31,114` `CHUNK_BYTES` only sets base64 line width; the payload is one shell script
of ~4/3 × binary size (≈171 MiB for two 64 MiB binaries) with no total cap and no real chunking,
despite `results.md` §3 claiming "bounded base64 chunks". Either cap the total and chunk across
execs, or correct the claim.
**S3** `lab.sh:71-73` canonicalises `--stage-dir` but does not require `/root/hydra-mb-stage-*`,
unlike `stage.sh:53-56`. `--harness-src` (`:57,207-213`) is likewise unconstrained, so any directory
holding files named `relay.py`/`m1_mixed.py` is trusted.

## Verified sound

- Staging writes only under `/root/hydra-mb-stage-*`, refuses an existing dir, `mkdir -m 700`,
  `umask 077`, re-verifies SHA256 remotely, `rm -rf` only that validated dir, no install path
  touched.
- Lab: fresh `/root/hydra-mb-run-*` only, marker, copies (never symlinks) with hash re-check, mode
  0500, never overwrites production, pre-M1 binary copied read-only.
- Lab: fixed non-overridable team1 check; `systemd-run --scope` with `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` — the scope contains the child Hydra processes and suites, so the cap does cover them; per-suite process group plus a `pgrep` orphan detector that fails closed when unavailable; sequential suites; total deadline; no firewall/qdisc/route/service mutation anywhere.
- Fixture: synthetic loopback ports and temp-dir state, no production endpoint contacted; `ProxyView.applied_services_revision`, the `/services` item shape and `apply_status` match the real API; guard fields (`backend.kind/interfaces/local_addresses/service_ports/inspection_mode/on_unavailable`) match `BackendInput`; `expected_revision` is sent as required.

## F1–F7 recheck (frozen: stage `344a315d`, lab `b5dbcb3e`, fixture `9eb24187`, lab-safety `cde91b54`)

Safe execution: `team1_lab_safety.py` → **25 tests OK**; `team1_runner_safety.py` → **45 tests OK**; no
stray processes. Both suites are pure (`bash -n`, `py_compile`, fake binaries, refusal paths that die
before any `mkdir`). No Hydra, e2e, Cargo, SSH or runtime.

| # | Verdict | Evidence |
|---|---|---|
| F1 | **Fixed** | `create_user()` (`m1_mixed.py:126-138`) runs `hydra-core --database … --key … create user USER PASSWORD` before `serve`, same order as `relay.py:228`; top-level `Args` flags precede the subcommand, which clap requires. |
| F2 | **Fixed** | Proxy boots `EMPTY_SNAPSHOT` (`:94,266`), so revision 2 can only arrive via Core; plus persisted `last-good` asserted free of `"guard"` (`:304-311`). |
| F3 | **Fixed** | `apply_status == "pending"` (`:285`) and per-item `applied_revision`/`applied_enabled` (`:290-297`) — both fields exist and are backend-aware (`services/http.rs:486-500`). 404 is now secondary only. |
| F4 | **Fixed** | Pre-M1 proxy boots empty and Core drives it (`:330-339`); `wait_applied(2)` is real proof. |
| F5 | **Fixed** | Absent pre-M1 binary now `self.fail` (`:315-320`); `record()` maps `skipped=N` to a `skipped` row and `SKIPPED` forces exit 1 (`lab.sh:292-306,374`). |
| F6 | **Fixed** | `--phase` validated against `baseline|performance` (`lab.sh:38,76-78`); performance phase stages and runs the real `visible_traffic.py --duration 60` (`:334-343`). |
| F7 | **Fixed** | Synthetic `hydra-synth0` / `192.0.2.10` / port 21080 (`:43-45`). |

Perf staging verified correct: `visible_traffic.py` → `parents[2]` = run dir, imports
`tests/fixtures/visible_traffic_harness.py` (staged, `lab.sh:262-269`), harness `ROOT/target/<profile>`
resolves to the copied binaries; `--duration` and `--output` are real options and 60 s is split across
levels, well inside the 600 s suite bound.

## Remaining prerequisites (not code blockers)

**P1 — 32 MiB combined cap vs unknown release size.** `stage.sh:35,94-95` refuses when both binaries
exceed 32 MiB. Current release sizes are unmeasured, so this may refuse a legitimate artifact. Bound is
adjustable; verify against the built pair before the run.

**P2 — ~43 MiB payload in a single exec.** With the 32 MiB cap the emitted script is ≈43 MiB of base64
in **one** command (`CHUNK_BYTES` only sets base64 line width; `CHUNKS_PER_CALL` is unused). Delivered on
stdin or via SFTP this is fine; if the exec channel passes the command as argv, ARG_MAX (~2 MiB) will
fail. Confirm the delivery path before use.

**P3 — harness transfer has no provided path.** `stage.sh` transfers binaries only; `lab.sh` requires
`--harness-src` under `/root/hydra-mb-stage-*` holding `relay.py`, `utf8_telemetry.py`,
`capture_relay.py`, `udp_accounting.py`, `utf8_dense_telemetry.py`, `m1_mixed.py` (and, for
`--phase performance`, `visible_traffic.py` + `visible_traffic_harness.py`). `results.md:§8` says to
stage them but no mechanism is given. Files are small (~60 KB total), so argv is fine; the step is
manual and undocumented.

## M1 should-fix follow-up (source only, 2026-12-01T11:53Z)

Snapshot: `filter-engine/lib.rs` `e34fa50c` · `backends/mod.rs` `1eb8bf32` · `services/repository.rs`
`58e61328` · `services/http.rs` `628f7292` · `capability.rs` `c322294c` · `hydra-domain` `c6b5e57e`/
`cc33561b` · `proxy.proto` `61d4e707` · `hydra-wire` `b166b64c` · `proxy_client` `eadc0726` ·
`docs/multi-backend-implementation.md` `fe044395`. The three code files were written 1–2 min before this
pass; hashes were identical across the whole review and no build was running, so this is a **stable fresh
snapshot**, not an in-progress read. `HEAD` remains `ff6a2ae`.

| Gap | Disposition | Evidence |
|---|---|---|
| Mixed Proxy+Guard rule scope | **Fixed** | `filter-engine/lib.rs:94-118` rejects a rule whose `service_ids()` span two backends with a message naming both. Previously such a rule was dropped by `rules_for` on both planes and sat pending forever. Tests: `capabilities.rs:215` (rejected, names both) and `services/tests.rs:395-415` (surfaces through `put_rule`). |
| `record_error` desired/applied | **Fixed** | `backends/mod.rs` `record_error` now takes `desired_revision`, `VALUES(?1,?2,0,0,…)` for a fresh row and `desired_revision=MAX(...)` on conflict; `applied_revision` is absent from the SET clause, so a failure can neither advance nor regress it. Test `backends/tests.rs:257-296` proves desired 7 / applied 5 and a stale 3 leaving desired at 7. |
| Guard desired independent of Proxy ACK | **Fixed** | `repository.rs:171-186`: Guard bookkeeping moved out of the success branch to run for `kind == "services"` after either outcome. Test `services/tests.rs:303-365` fails the Proxy at revision N and asserts guard desired = N, applied = 0, connected = 0, structured reason present, and that a stale ACK for N-1 changes nothing. |

**No silent weakening.** `rules_for` still excludes any rule naming another backend's service whole
(`backends/mod.rs`), and `has_non_proxy_rule_scope` still gates `fully_applied` (`http.rs:427-431`), so a
guard-scoped rule keeps the list pending (`services/tests.rs:419`). Proxy-only shared rules keep their
existing semantics (`capabilities.rs:233`), as do guard-only shared rules. `proxy.proto`, `hydra-wire` and
`proxy_client` are byte-identical to the previous review, so old-client wire compatibility and the
`proxy_request` scoping choke point are unchanged.

**Behaviour change worth one doc line (not a blocker):** converting an existing proxy service to Guard
while a rule's scope spans it and another proxy service now fails the service PATCH with "spans services
of two backends". That is the intended explicit rejection — the rule must be edited first — but it is a
new operator-visible failure mode and should be stated in the runbook.

**Evidence gap (documentation, not code):** `docs/multi-backend-implementation.md` is dated 14:11 and
predates all three fixes. Its §4 disposition table still lists only B1–B3/S1–S3, and its §6 verification
table ("60 new tests", clippy/check/test counts) was produced before these changes, so none of it covers
the new code. The test files now hold 13 (`capabilities.rs`), 18 (`services/tests.rs`) and 7
(`backends/tests.rs`) cases. Re-run and re-record before the doc is used as M1 evidence.

**Verdict:** all three should-fix gaps are closed in source and test-covered; no blockers and no
regression of the previously verified invariants. Not an approval of runtime behaviour — nothing was
built or executed here.

## Artifact bundle verification (non-runtime, `/tmp/opencode/hydra-m1-artifacts`, 12:05Z)

**Immediate blocker for the bundle as shipped: `utf8_telemetry.py` is missing.**
`harness/tests/e2e/utf8_dense_telemetry.py:30` does `from utf8_telemetry import MAX_DIRECTION_BYTES,
read_exact`, but no `utf8_telemetry.py` exists anywhere in the bundle (repo copy is 32,221 B).
Consequences: RUNBOOK §5 Gate 2's `python3 tests/e2e/utf8_dense_telemetry.py` dies with
`ModuleNotFoundError`; `multi-backend-team1-lab.sh` would refuse staging at
`harness source missing: …/utf8_telemetry.py` (it is in `STAGED_FILES`). Add the file.

**Also inconsistent: two layouts.** The bundle nests files under `harness/tests/e2e/`, but `lab.sh`
requires them **flat** in `$HARNESS_SRC` (plus `visible_traffic.py`/`visible_traffic_harness.py` for
`--phase performance`); RUNBOOK §2 instead documents a manual overlay into `$RUN/tests/…`. Both are
safe, but only one can work per bundle — fix the file set and pick one procedure.

**Verified good.**
- Binaries match `artifact-manifest.json` exactly: core `3542817495…` (21,574,056 B), proxy `538431fb…`
  (12,294,264 B), `sha256sum` recomputed in the bundle.
- `source_head` `ff6a2ae` matches `git rev-parse HEAD`; tree dirty as declared.
- Product diff `f9913f0b…` **reproduced exactly** with `git diff -- ':!docs' ':!*.md'` (184,405 B,
  same sha256). All five files I reviewed still hash identically (`http.rs 628f7292`, `backends/mod.rs
  1eb8bf32`, `repository.rs 58e61328`, `filter-engine/lib.rs e34fa50c`, `services/tests.rs dc26a995`),
  and **no product file was modified after the 11:57:28Z build**, so the binaries were built from the
  reviewed tree.
- Provenance is honest: `"NOT a clean-release build"`, `tree_dirty: true`, static musl with the exact
  `RUSTFLAGS`, strip from `[profile.release]`, "no additional stripping or recompression".
- Transfer obstruction **resolved**: `stage.sh` (now `46dc4fad`) raises the cap to 128 MiB
  (`--max-bytes` overridable; bundle is 32.3 MiB) and defaults to an SFTP plan with a chunked-append
  fallback — no oversized single command.
- `m1_mixed.py` in the bundle is the corrected `9eb24187` I reviewed (empty-snapshot boot, `apply_status`
  pending, real pre-M1+Core case, fail-not-skip, synthetic scope).
- `m1_backend_registry.py` (`1a80b3c3`) is sound: CLI `create user` with global flags before the
  subcommand, ephemeral loopback ports, stdlib sqlite3 against its own temp DB, a real migration test
  (drops the table and `schema_migrations` 30, restarts, asserts re-add + backfill preserving the applied
  revision and no invented guard row), revision asserts via `/system/proxy`, and case (e) expecting the
  400 + "two backends" refusal and that the filter was not stored. `Error::Invalid → 400` confirmed in
  `services/http.rs`.
- `docs/multi-backend-implementation.md` is updated (`487c3f88`, identical to bundle
  `IMPLEMENTATION-NOTES.md`) with F1/F2 dispositions and a 63-new-test / 899-passed table.

**Not verifiable here:** no execution logs are bundled, so the doc's fmt/check/clippy/test counts remain
the implementer's claim, not evidence.

**Status amendment (artifact attempt 1):** the M1 bundle at `/tmp/opencode/hydra-m1-artifacts` is a
**failed runtime artifact, not a product regression**. Both binaries match the published hashes and the
product diff matches the reviewed tree, but they abort at ELF startup (`SIGSEGV`, `si_addr=NULL`, before
any syscall) because a static-PIE musl CRT was linked into a non-PIE static executable. Mechanism,
correction of the attempt-1 root-cause note, and the CI-matching fix are in
[`multi-backend-linker-review.md`](multi-backend-linker-review.md). No source-review disposition above
changes.
