# PROCCESS.md — Guard delivery process log

Working record of what was actually done, in what order, with what evidence, and
what is still open. Written for the current delivery: **eBPF Guard capture plus
independent diagnostic mirroring**, verified on the team1 VM.

- `SPEC.md` is product truth, `IMPLEMENTATION_PLAN.md` is delivery order,
  `REPOSITORY_STRUCTURE.md` is the source-tree/dependency contract.
- `PROGRESS.md` is the older (pre-Guard) project progress file. This document is
  the process journal for the Guard work and does not replace it.
- Historical results are not re-scored. A later fix does not turn an earlier
  FAIL into a PASS.

> **Delivery scope amendment — 2026-12-05 (explicit user direction).** The user's current
> direction is quoted exactly: *"Proxy is deprecated, no proxy, we capture via ebpf"*. For this
> delivery the supported pair is **Core + Guard only**: no Proxy **delivery** artifact, build,
> deploy, acceptance or release gate. Existing Proxy code, contracts, tests, artifacts and
> historical Core+Proxy results stay in the tree untouched and are **out of delivery scope — not a
> new PASS and not a blocker**; mixed Core+Proxy+Guard is likewise out of delivery and is not
> claimed validated. Workspace compilation and static/contract compatibility checks of the
> preserved Proxy code remain allowed where the host permits builds — they are preservation
> checks, not Proxy delivery gates, and no dedicated Proxy testing is required. Architecture, mode
> gates and the local-runtime restriction are unchanged, and production processes/services actually
> present on Team1 or Team2 must not be disrupted. See DECISIONS046.
>
> **Required two-process smoke: CLOSED by run 8.** The delivery's required Core+Guard two-process
> smoke ran as the run-8 slice — real Core control/snapshot/capture ingest/ACK plus real Guard TCP
> and UDP capture, byte integrity and crash — **TCP 62/62, UDP 62/62, `ok:true`** (§28,
> DECISIONS046 D9). That closes the *smoke obligation* only: it is not whole-product acceptance,
> authentication/security review, or release/production readiness, and TB-02b restart/upgrade,
> mirroring, saturation, distinct-UID and resources remain NOT RUN.
>
> **Next scope (supersedes the §8 ordering for this delivery).** Guard-only gates, in order:
> TB-02b restart/upgrade, then mirroring runtime, saturation/loss, distinct-UID, resource
> measurements and the release bundle. Full checklist and current evidence in §29.

> **Current readiness reconciliation — 2026-12-06 (docs only; no runtime, no new PASS, no
> release approval).** Latest executed runtime is **Team2 TB-05 distinct-UID run 5: BLOCKED
> before preflight, 0 phases, 0 gate rows** (`10.58.57.3` unreachable; §43). The bounded Guard
> baseline is unchanged and attached only to the same five frozen pins — Guard `6f835ffa…`,
> Core `89f41a8c…`, object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`: run-8 Core+Guard
> smoke TCP 62/62 + UDP 62/62 `ok:true` (§28, G0), lifecycle five-case matrix `ok:true` with a
> bounded **TCP same-epoch** `upgrade_in_place` OLD `4438e6f0…`→NEW `6f835ffa…` (§33), mirror
> archive 19/19 + 31/31 + 31/31 (§35) and Unix collector 140 PASS (§41).
> **Still open and not silently failed:** G8a SAT-1 `spool_cap` **NOT RUN**. The approved probe
> `ed9a7d78…` and its handoff `d6910093…` are **absent**, and the offline byte restore **failed**
> (exact bytes not reproducible here — `rustc 1.100.0` is not installed). The replacement
> `9178105a…beb0` (1,767,072 B) is **separately component-approved** by a **fresh** review
> (`1142a1f4…`, `APPROVE_PROBE_FOR_BOUNDED_GETSTATUS_TEST`), and the new handoff
> `f0af57df…` records that approval — it is **not** a restoration of `ed9a` and **not** a pin
> waiver. The harness **round-4 re-pin is done** (source pins `9178…`, refuses `ed9a`/`f8169a`),
> and the **identity-list gap is closed** by the measured record `e73ff881…` (15,725 B,
> `hydra-guard-baseline-identities/1`, review `813db99a…`,
> `APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING`), which the harness now pins and which
> **replaces** the missing `3e1a6c0f…` (that original stays MISSING and is never reconstructed).
> The harness/join itself is now **`APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** (round 7,
> `scoped-rereview-round7.md`) with **two residual non-blocking Important** items (request-URL
> traversal hardening and three vacuous assertions), but **no runtime, loss or monotonicity
> measurement exists** — SAT-1 remains **NOT RUN** and now waits only on the operator-restored lab
> route plus the run itself.
> G8b SAT-2 `kernel_ring` / TB-RES `resource` **UNAVAILABLE by design — deferred, not waived**;
> each needs a separately reviewed fix. G9 distinct-UID
> **BLOCKED on lab connectivity** (run-4 preflight 15/15 on the 15-row contract is a preflight,
> not a UID case pass; the round-7 16-row contract never executed; the
> round-7 harness approval is component-only and was never executed); G10 resources **NOT RUN**;
> G11 release bundle **NOT DONE**; G12 phase commits **NOT DONE**. Mirroring is **partial**:
> dedupe and recursive self-capture are **implemented and unit/component-proven** (dedupe window +
> `OriginMirrored`/self-capture guard), but runtime exercise is **NOT RUN**. On today's real
> capture path the dedupe window is **unreachable**: the key includes an `observation_id` that the
> adapter mints fresh per enqueue, so the window looks **inert in production — under review, not a
> confirmed bug, not waived, not fixed**, and no injection/replay gate is invented here. The
> `SPEC.md` §15 secret/replay/credential obligations remain unproven at runtime.
> **M3 mirror counters:** the probe component is approved
> (`APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST`, `b70905c3…71ef51`), and the **M3 harness**
> exists (`tests/operator/guard-mirror-saturation/`, rounds 0–3; 216 pure test functions at the
> last snapshot) — but round 2 returned **`REQUEST_CHANGES`**, round 3 is **awaiting independent
> review**, and the round-2 review recorded **no runtime adapter / not executable-ready**, so
> executable readiness is **partial/unverified** and M3 is **NOT RUN** with **no counter or
> saturation measurement**.
> **Triage of the mirroring remainder:** actual NOT RUN items are the self-capture runtime
> scenario, the **production** distinct-UID collector (BLOCKED on TB-05), the §15
> secret/replay/credential runtime obligations, and production slow / full-queue pressure (the M2
> lab slow-reader case `collector_slow_service_ok` is **not** M3 full-queue pressure). HMAC/TLS
> collectors and FAST/STRICT_RESPONSE/SHADOW are **unsupported/future (not a new delivery gate)**
> and are not features this delivery must implement.
> **Evidence durability:** the repo reports carry the counts and verdicts, but the raw `/tmp` run
> roots for run 8, lifecycle run 5, M1, M2 and UID run 4 have been cleared, so those bounded
> results cannot be re-inspected locally. Of the **bounded-run evidence artifacts**, only the five
> frozen baseline identities remain — Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`,
> config `705c8eda…`, probe v4 `6c1d94da…` — plus the obsolete FINAL tarball (must not be loaded,
> repacked or distributed). Older historical archives and the new `9178…` probe candidate also
> exist locally but are **not** bounded-run evidence and add no claim. Nothing here
> is release, production, whole-product or auth/security approval. Historical entries are
> preserved unchanged; where the run-8 notice above says TB-02b, mirroring and distinct-UID
> "remain NOT RUN", this dated notice supersedes that sentence only. **Follow-up 2026-12-06
> (later the same day):** this notice's earlier wording that the mirror-status probe was
> "unapproved" is superseded here — `b70905c3…71ef51` is now
> `APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST` (component/tool only); M3 remains **NOT RUN**
> because the harness is unreviewed and has no runtime adapter. **Follow-up 2 — 2026-12-06
> (third docs pass):** the earlier "`ed9a` restoration in progress" wording is superseded — the
> restore **failed**; `9178105a…` is component-approved via review `1142a1f4…` with handoff
> `f0af57df…`; the harness pin is updated but the join review and the missing identity list still
> block SAT-1. No availability, execution, counter, saturation, full-mirror or release claim is
> added by this follow-up.

> **Status consolidation — 2026-12-06 (docs only; authoritative snapshot now
> [`docs/DELIVERY_STATUS.md`](docs/DELIVERY_STATUS.md)).** The single entry point for current
> delivery status is `docs/DELIVERY_STATUS.md`; this journal remains the process history. **This
> entry supersedes the preceding follow-up-2 sentence** ("the join review and the missing identity
> list still block SAT-1"): the join is now reviewed and the identity list is now supplied by an
> approved record. Newest facts recorded here and there: (1) **SAT-1 harness/join round 7 =
> `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** (`EXECUTABLE_RUNTIME_HARNESS_READY: YES`, 572 pure checks)
> with **two residual non-blocking Important** items and **runtime NOT RUN**; (2) the **identity
> record `e73ff881…` (review `813db99a…`) is approved and adopted by the harness**, closing the
> former "`3e1a6c0f…` must be supplied" blocker — the original manifest stays MISSING; (3) **M3
> harness round 3 delivered** (production paths, 216 pure tests) and **awaiting independent
> review** after the round-2 `REQUEST_CHANGES`, so no counter measurement exists; (4) the
> **mirror-status probe `b70905c3…` is component-approved** while **its harness is unapproved**;
> (5) **TB-05 UID run 5 stayed BLOCKED on connectivity** (0 phases / 0 gates, `10.58.57.3`
> unreachable). No gate is promoted by this entry: G0–G6 stay bounded PASS, G7 stays PARTIAL,
> G8a/G8b/G9/G10 stay NOT RUN or blocked, G11/G12 stay NOT DONE.

Last updated: 2026-12-06 (readiness reconciliation + M3 probe-status follow-up + review-driven
follow-up 2; latest runtime evidence unchanged since UID run 5).

---

## 1. Objective and constraints

**Objective.** Deliver a usable Core + Guard installation that captures traffic
through eBPF on a scoped service, presents it in the UI, and can mirror it to an
approved collector as a diagnostic side channel.

**Explicit user constraints applied throughout**

| Constraint | How it was applied |
|---|---|
| DeepSeek V4.1 Flash subagents only | Every worker/subagent ran on `bobr-cli-proxy/deepseek-v4.1-flash`; parent acted as manager/architect/planner only |
| Long independent assignments, parallel | Work split by exclusive ownership areas instead of short serial handoffs |
| Commit by functional phase, never push | 7 checkpoint commits exist; nothing pushed |
| Preserve unrelated user work | Pre-existing Proxy code, `tests/e2e/browser_streams_workspace.py`, `.VSCodeCounter/`, `IDEA.md`, `ad-test/`, `scratch/`, `plugins/examples/crypter-grpc/`, retained `.r13/`/`.r14/` artifacts untouched |
| Proxy deprecated for this delivery | No Proxy **delivery** artifact/build/deploy/acceptance/release gate; Proxy is not a Guard prerequisite. Preserved Proxy code may still be compiled and statically/contract-checked where the host permits builds — preservation checks, not Proxy delivery gates, and no new dedicated Proxy testing |
| Runtime tests only on authorized team VMs | No local Hydra/Guard/probe execution, no local BPF, no local network fixtures. Narrow this-session authorization: Team1 **and** Team2 (`"You can also use team2 vm to parallel test"`), Guard-only lab tests; no gateway, no ForcAD, no other host (DECISIONS046 D7) |
| team1 fully authorized | “In team1 you can do anything”, “You can and should run and test data on team 1 vm” — no further permission requests |

**Product scope actually shipped in this delivery**

- Core always runs.
- Guard is an independent Linux data plane (Aya-first eBPF), usable without Proxy.
- Modes: **OBSERVE** (capture/visibility) and **diagnostic mirroring** only.
- **SHADOW**, **FAST**, **STRICT_RESPONSE** remain unavailable and are not
  advertised in UI/API; the STRICT_RESPONSE gates were not passed.
- Mirroring is diagnostics only: never forwarding, never a response selector,
  never flag substitution, defaults off, independently bounded.

---

## 2. Ownership model

Exclusive areas prevented merge conflicts and let work run in parallel.

| Role | Area | Session |
|---|---|---|
| Kernel | `crates/hydra-ebpf-common/`, `ebpf/hydra-ebpf/`, `scripts/build-ebpf.sh` | `ses_dc26c48dcffeV2uO1cgC5alTNZ` |
| Guard daemon | `apps/hydra-guard/` (except `src/capture/mirroring/`) | dedicated Guard worker |
| Integration / release | root Cargo + lock, `hydra-wire`, `hydra-domain`, shared `hydra-capture`, Core APIs, migrations, contracts, OpenAPI, artifact packaging | `ses_dc26cee20ffeSxqeLh8zvMb7fq` |
| Mirroring | `crates/hydra-domain/src/mirroring.rs`, `apps/hydra-guard/src/capture/mirroring/`, Core mirroring module | dedicated mirror worker |
| Frontend | Mirroring page, service/backend controls, HTTP client/types | dedicated UI worker |
| Harness | `tests/operator/guard-team1/` | `ses_dc26b8028ffefUjoltNmk2RM4u` |
| Diagnostic probe | `tests/operator/guard-load-only/` | probe owner |
| Independent review | kernel, probe, driver, mirroring, release | `ses_dc243eef0ffexEaD4yWYn7P0M4` and peers |
| Operations on team1 | VM staging and execution | `ses_dbe25f6f4ffexXiU5WIYOQjgoP` |

The original operator session `ses_dcad6160effe0M3SzQYy4R214H` was **cancelled
by the user and never resumed**. Its last SSH call had blocked ~12,303 s on a
dead loopback bridge (`127.0.0.1:44411`); that path was replaced.

---

## 3. Architecture delivered

```
apps/hydra-core        axum REST + static SPA, SQLite owner, policy/revision/audit
apps/hydra-guard       Aya eBPF data plane: config, capture, flows, enforcement
                       state, telemetry/gRPC, security, mirroring
apps/hydra-proxy       preserved, not extended for this delivery

crates/hydra-domain        shared domain types (+ mirroring model)
crates/hydra-wire          generated protobuf, build-time, repository-relative
crates/hydra-ebpf-common   kernel/userspace ABI, decode fixtures
crates/hydra-capture       durable spool shared by data planes
crates/hydra-filter-engine rule evaluation
crates/hydra-protocol-sdk  plugin interface
crates/hydra-protocol-runtime WASM host
ebpf/hydra-ebpf            Aya kernel programs: classify, capture, action, maps

contracts/hydra/proxy/v1/proxy.proto   preserved, field numbers unchanged
contracts/openapi.yaml                 checked-in snapshot, diff-checked
```

Dependency rules that were enforced and checked:

- Data planes never import each other or Core.
- Only Core owns SQLite and migrations.
- Guard keeps only bounded local state and last-known-good configuration.
- Frontend uses HTTP/OpenAPI only; no internal gRPC.
- Workspace `unsafe_code = "forbid"`; the isolated kernel crate carries the only
  documented exception.
- Generated protobuf lives at `<repo>/target/generated/hydra-wire` via exported
  `OUT_DIR` (DECISIONS040/041, ADR-041 §11), never hand-edited.

---

## 4. Implemented work

### 4.1 Kernel (`ebpf/hydra-ebpf`)

- Aya programs `guard_ingress` / `guard_egress`, TCX with `TCX_NEXT`.
- Maps: `COUNTERS`, `EVENTS`, `SCOPES`, `SCOPE_COUNT` (4 maps).
- Bounded classification, service-scope selection, capture metadata, bounded
  counters; no regex/parser/filesystem work in kernel.
- Event struct: 208 bytes total, 128-byte payload preview.
- Legacy map definitions kept intentionally (Aya-produced object is the
  supported artifact; it is not rewritten to satisfy libbpf).
- **Post-run-3 fix (current):** the variable-length copy was replaced by a full
  constant 128-byte preview copy, so the verifier can see the bound.

### 4.2 Guard daemon (`apps/hydra-guard`)

- `config`, `capture`, `flows`, `enforcement`, `inspection`, `telemetry`,
  `grpc`, `state`, `security` split.
- Lifecycle: startup/runtime capture, Aya link ownership, monotonic clocks,
  unique per-run identities, serialized state transitions, degraded rollback.
- Live loss/status reporting, empty detach/re-add, mirror RPC wiring.
- Startup self-checks and capability validation per service/backend/action.
- Bounded spool consumption; capture completeness tracked separately from
  verdicts (`complete_for_scope`, `partial`, `gap`, `opaque`, `unknown`).

### 4.3 Core (`apps/hydra-core`)

- `modules/{auth,users,services,filters,traffic,protocols,farm,flags,audit,mirroring}`
  with shared adapters under `infrastructure/`.
- Guard API surface, backend registry, typed capability validation.
- Traffic ingest projection, durable spool ingestion with group commit,
  duplicate-live-event suppression via bounded committed-ID cache.
- Mirroring: persistent global revisions, atomic snapshots, exact sent-version
  ACK matching, SQL compare-and-swap, transactional audit, approved-collector
  suspension/clearing, usable revoke/disable, persisted limits, truthful
  applied status.
- OpenAPI snapshot generated and diff-checked against handlers.

### 4.4 Frontend (`frontend/`)

- Mirroring page and service/backend controls wired to the real HTTP API.
- Saves desired raw policy before a separate explicit approval step.
- Preserves all eight limits; distinguishes global vs policy revisions; handles
  conflict responses instead of silently overwriting.
- Generated types/operations kept in sync (`frontend/src/generated/`).

### 4.5 Operator harness (`tests/operator/guard-team1/`)

- Isolated driver with two private namespaces + veth on `10.213.77.0/30`,
  TCP 21080, UDP 21090, out-of-scope 21999.
- Transient systemd scope: 2 GiB, no swap, 200% CPU.
- Root-owned `0600` authorization file; `--keep-lab`; explicit fail-closed gates.
- Baseline/postflight production snapshots (PIDs, listeners, iptables, nft,
  bpftool programs/links/maps, qdisc, mounts) with normalisation.
- Phase sequencing: phase in column 1, 7 required load gates; a FAIL blocks
  later phases and records `NOT RUN`, never PASS.
- `--phase load-only` (diagnostics), `--phase crash`, `--phase all`
  (mirror stage explicitly unfinished; `all` exits 3).

### 4.6 Diagnostic probe (`tests/operator/guard-load-only/`)

- Standalone Aya 0.16 helper, independent of product code.
- Loads maps, runs both `BPF_PROG_LOAD`, never attaches, never pins, drops FDs.
- One `guard-load-only/1` JSON object on stdout; stage/maps/program outcomes,
  `attached:false`, `pinned:false`; diagnostics on stderr.
- Exit semantics: program-load failure ⇒ verifier FAIL; earlier loader failure
  ⇒ verifier NOT RUN.

---

## 5. Chronology

### Phase A — foundation and functional checkpoints

Seven functional commits, nothing pushed:

| Commit | Content |
|---|---|
| `575c3d9` | Typed service backends with capability validation and a backend registry |
| `cf8f54b` | Durable capture spool with group commit and bounded Core ingestion |
| `23d7f5d` | Multi-backend operator harness, artifact provenance, traffic diagnostics |
| `37034b0` | Batch contiguous live capture events into one ingest transaction |
| `2734b40` | Skip re-committing duplicate live events with a bounded committed-ID cache |
| `1a06239` | Multi-backend network plane, service backends, telemetry counters docs |
| `11cb3d6` | Multi-backend phase commit ledger |

Earlier related fixes already in history: `ff6a2ae` (capture reason enumeration),
`186511e` (auth storage failure → 503), `38dc63b` (capture retention from byte
quota), `37bd9ef` (CI ingest gate budget), `07f4503` (labelled eviction).

### Phase B — Guard, Core mirroring, frontend (uncommitted)

Guard daemon, Core guard/mirroring APIs, mirroring domain + engine, frontend
integration, harness and probe were implemented and independently reviewed in
source. This work is currently in the working tree (230 entries:
174 untracked, 47 modified, 6 renamed, 3 renamed+modified) and not yet committed
as functional phases because runtime acceptance is still open.

### Phase C — static verification of the frozen candidate

Full integrated static suite on the frozen candidate:

| Check | Result |
|---|---|
| workspace `fmt` / `check` / strict `clippy` | pass |
| contract checks, dependency-direction checks | pass |
| Core tests | 488 passed, 1 ignored |
| Guard tests | 249 passed |
| Proxy tests | 327 passed, 1 ignored |
| `hydra-wire` | 44 passed |
| `hydra-capture` | 76 passed |
| `hydra-ebpf-common` | 19 passed |
| `hydra-domain` | 52 passed |
| mirror engine | 92 passed |
| frontend | 341 passed, 1 skipped; types/build/generated clean |
| harness shell checks | 104 passed (19 sequencing, 16 nft, 10 snapshot, …) |
| harness python | load_report 16/67, verify 11/26, secret 2/6, selftest 4 |

Release candidate built and independently approved:
`hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz`, 12,154,350 B,
SHA-256 `9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673`
(Core `db59dfc9…`, Guard `16ca775f…`).

Disclosed caveat: build toolchain was Rust/Cargo **1.100.0**, not the
repository-pinned 1.99. This is not claimed as a reproducible binary.

### Phase D — team1 runtime campaign

Access: direct pinned native SSH2 to `10.58.57.1:22`, user `root`, host key
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c`, 10 s ready timeout,
bounded exec, connection always closed. No MCP bridge, no password in
argv/env/files/logs. Credential is taken in memory from the retained
authenticated session and passed directly to SSH2.

Observed VM: glibc **2.39**, kernel **6.8.0-149**, x86-64.

**Run 1** — stopped before the verifier: `bpftool`/libbpf refused the
Aya-produced legacy map definitions. Production unchanged.

**Run 2** — root `/root/guard-team1-run2-20261204T162243Z-d327096a`

| Stage | Result |
|---|---|
| Preflight (13 checks) | 13/13 PASS (glibc, kernel, bpftool, hashes, helper pin, subnet) |
| `loader_opens_both_programs` | **PASS** — Aya created 4 maps (run-1 blocker fixed) |
| `verifier_accepts_both_programs` | **FAIL 0/2** — both `BPF_PROG_LOAD` returned `EACCES (13)`, `attached=false`, `pinned=false` |
| Capture / crash / mirror | **NOT RUN** (correctly blocked) |

Production unchanged. The fatal verifier line was lost: helper kept only the
first 8 KiB and each log ended in `[truncated]`.

**Diagnosis (from pinned Aya 0.16 source, not guesswork):** helper asked for
`VerifierLogLevel::VERBOSE | STATS` = kernel `log_level` 7 (per-instruction
state dump). Aya retries the log buffer to 10 KiB and grows it **only on
`ENOSPC`**; the rejection returns `EACCES`, so no growth happened. The state dump
filled the buffer before the fatal line, and the helper's head-keeping `bound()`
discarded the tail where the verdict lives.

**Fixes in the diagnostic path (no object change)**

- Probe v2: log level `DEBUG` (1), tail-retaining UTF-8-safe `bound()` with an
  explicit `[truncated <total> bytes; showing tail, limit <max>]` marker,
  whole string ≤ 8 KiB. Artifact `guard-load-only-v2-b4e56d970339`,
  SHA-256 `b4e56d9703395a796062921eddcde8daeb97759c4f26808b81c53b5809222911`,
  967,064 B, GLIBC 2.34. Independently approved.
- Harness: quote-aware `normalize_nft` so dynamic `counter packets N bytes M`
  no longer produces a false production-change FAIL, without touching rules,
  matches, actions, order, or quoted comments.
- Harness: one shared `SNAPSHOT_FILES` list drives both manifest generation and
  comparison, so `nft.normalized.txt` cannot be hashed under one name and looked
  up under another (that mismatch made `production_nft_unchanged` unpassable).

**Run 3** — root `/root/guard-team1-diag3-20261204T164211Z-6a32a2ba`

`--phase load-only --keep-lab`, exit 1, `PASS=29 FAIL=3 NOT_RUN=0`.
V2 helper received the full **436,244 B** (ingress) / **425,899 B** (egress)
verifier logs and kept the tail. Fatal reason, identical for both programs:

```
678: (73) *(u8 *)(r5 +0) = r0
invalid write to stack R5 off=0 size=1
processed 7511 insns (limit 1000000) max_states_per_insn 19 total_states 242 peak_states 137 mark_read 78
```

Egress: `processed 7401 insns … total_states 236 peak_states 131 mark_read 73`.

Interpretation: a byte-copy loop in callee frame 2 computes `r5 = r1 + r4` and
walks from `fp[1]-136`; at `r4 = 136` it reaches `fp[1]+0`, outside the 128-byte
slot. The verifier's range for the copy length is `R3 = [137, 0xffff]` — it
cannot see the 128-byte clamp.

Run-3 also confirmed the `production_nft_unchanged` FAIL was the harness
filename mismatch described above: normalised snapshots were byte-identical
(`843395f2…`), raw diff was 32 lines of Docker counters only.

Production unchanged through runs 2 and 3: Core PID 684 and Proxy PID 683 with
their original start times, `hydra-guard` inactive, only `127.0.0.1:8080`
listening, 28 system BPF programs / 1 link, 0 pins, no lab residue. Prior run
roots and evidence preserved.

### Phase E — root-cause fix of the verifier rejection

Verified from the actual object disassembly plus the run-3 log, not from source
reading alone:

- The fatal loop is the compiler-builtin **`memcpy`**, not the literal source
  `while` loop. Its body matches the log instruction-for-instruction:
  `r5=r1; r5+=r4; r0=r2; r0+=r4; w0=*(u8*)(r0); *(u8*)(r5)=w0; r4+=1; if r3>r4 goto`.
- Called from exactly one site: `memcpy(dst=fp-0x88 [event.bytes],
  src=fp-0x120 [payload], len=captured)` in `observe`, matching the log's
  `R1=fp[1]-136`, `R2=fp[1]-288`.
- Source (`build_event`, `ebpf/hydra-ebpf/src/classify.rs`) is logically correct
  (`captured = min(captured_len, 128, payload_len)`); the defect is that the
  clamp is not preserved through the variable-length `memcpy` lowering, so the
  verifier sees `[137, 0xffff]`.

**Fix:** `build_event` now copies the whole fixed 128-byte preview
(`bytes: *payload`); `read_payload` already zero-fills beyond `captured`, so
zero-after-captured is preserved and `captured_len` metadata is still clamped.
An intermediate constant-trip select loop exceeded the 512-byte stack limit and
was discarded.

**Object-level evidence for the new object**

- 128 contiguous constant-offset byte stores `r2+0x0..0x7f` and 128 matching
  loads `r1+0x0..0x7f`.
- Zero dynamic `rA+rB` stores; no `memcpy`/`memmove` relocation remains.
- Max stack `r10-440`, call chain 448 < 512.
- Unchanged: maps, program names, `TCX_NEXT`, helper set, ABI crate (byte
  identical ⇒ decode fixtures unchanged).
- New RED discriminator `scripts/check-ebpf-copy.py` fails on the old object and
  passes on the new one; the build fails if `memcpy`/`memmove` reappears.

New artifact (awaiting independent review, **NOT RUN** on team1):

```
target/generated/hydra-ebpf/guard-ebpf.o
size   172408
sha256 ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d
```

Two clean isolated rebuilds reproduce the SHA. Source bundle
`57e0747f6142ffc110139d38dfe309007e0080bf963e0b1941d7aad88d4f35cc`.
Changed vs the rejected build: `ebpf/hydra-ebpf/src/classify.rs`,
`scripts/build-ebpf.sh`, new `scripts/check-ebpf-copy.py`, plus docs.

Host verification: `hydra-ebpf-common` 19 passed; host tests over the exact
`classify.rs`/`action.rs` 33 passed (including boundary coverage for
captured_len 0/1/127/128/129/u16::MAX × payload_len 0/4/200/u16::MAX,
zero-fill beyond captured, header fields); clippy `-D warnings` and rustfmt
clean; `scripts/build-ebpf.sh` exit 0.

---

## 6. Current status matrix

| Area | Status | Evidence |
|---|---|---|
| Core/Guard/domain/wire/capture source | implemented, independently reviewed | review docs under `docs/` |
| Frontend mirroring + backend controls | implemented, matches real API | 341 passed / 1 skipped |
| Static checks (fmt, check, clippy, contracts, deps) | PASS | frozen-candidate run |
| Unit/integration suites | PASS | counts in §5 Phase C |
| Release bundle | **obsolete for load test** (Guard embeds the rejected object) | `9127b193…` |
| team1 preflight | PASS 13/13 (runs 2, 4) — Team1 runtime driver preflight | 13 checks (`tests/operator/guard-team1/README.md`); runs 2/4 |
| Team2 TB-05 preflight | runs 3–4 PASS **15/15 on the 15-row contract** | `docs/team2-guard-identity-run4.md` (exact contract); §40, §42. The **16-row round-7** contract (incl. `exec_stage_permitted`) has **never executed** — run 5 blocked before preflight (§43). Not a UID case pass |
| Aya map loading | PASS (4 maps) | runs 2, 3 and 4 |
| Kernel verifier, old object `56585906…` | **FAIL 0/2** | run 3 fatal log |
| Kernel verifier, new object `ff02c40c…` | **PASS (load-only, run 4)** | `verifier_accepts_both_programs` 2/2, §17 |
| Kernel verifier, current object `013e95e4…` | **PASS (load-only, runs 7 and 8)** | `verifier_accepts_both_programs` 2/2, 33/33 (run 7) and re-run inside both run-8 crash cases; §25, §28 |
| Object/helper/Guard artifact refresh (§8 item 2) | **DONE (static, independently approved)** | §14 build, §15 fixes, §16 approval |
| TCX attach / chain | **PASS (runs 5–8, TCP and UDP cases)** | `tcx_attachment_baseline` ids 401/402, 407/408 (run 7) and 413/414, 419/420 (run 8), chain counters both directions, `fixture_round_trip`; §19, §22, §25, §28 |
| Capture, byte integrity, preview/ACK | **TCP and UDP PASS (run 8)** | Guard `6f835ffa…`: TCP 62/62 (20 messages, 10 C2S + 10 S2C, ACK 40) and UDP 62/62 (24 messages, 12 per direction, lengths 0/4/127/128/129/200, ACK 27), non-empty `capture_source.instance_id`, no loss; acceptance `ok:true`; §28 |
| SIGKILL detach | **PASS (runs 5–8)** | both program ids released, `net_seen 1→0`, no pin, Core survived; §19, §22, §25, §28 |
| Live mirroring (collector, archive, slow, full, disable) | **PARTIAL — bounded PASS for archive and collector only** (reconciled 2026-12-06; row re-checked against sources in the 2026-12-06 docs review) | M1 run 3: off 19/19, archive-tcp 31/31, archive-udp 31/31, `ok:true` (§35); M2 run 3 Unix collector 20/36/36/26/22 = **140 PASS**, `ok:true` (§41), including the **lab** slow-reader gate `collector_slow_service_ok`. **Implemented + unit/component-proven:** dedupe window and recursive self-capture guard (M2 lab slow case is **not** M3 full-queue pressure). **Runtime NOT RUN:** self-capture runtime scenario, production slow / full-queue pressure, production distinct-UID collector, the `SPEC.md` §15 secret/replay/credential obligations. **Real-path dedupe is unreachable today** — the dedupe key includes a fresh `observation_id` minted per enqueue, so the window looks **inert in production: under review, not a confirmed bug, not waived, not fixed**; no injection/replay gate is invented. **Unsupported/future (not a new delivery gate):** HMAC/TLS collectors. Not a waiver |
| Saturation / loss | **NOT RUN** (SAT-1, harness approved); SAT-2 `kernel_ring` and TB-RES `resource` UNAVAILABLE by design — deferred, **not waived** | SAT-1: `ed9a` restore **failed** (exact bytes unreproducible; `rustc 1.100.0` absent); `9178105a…` **component-approved** (`1142a1f4…`) with handoff `f0af57df…`; harness round-4 pin **done**; identity record `e73ff881…` **approved** (`813db99a…`) and adopted, replacing the missing `3e1a6c0f…`; harness/join **round 7 = `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** with 2 residual non-blocking Important; **runtime NOT RUN**; `sat_loss_counters_monotonic` NOT RUN; no synthesized zero |
| Upgrade in place | **PASS — bounded, TCP same-epoch only** (reconciled 2026-12-06) | lifecycle run 5 case 5 accepted, 68 rows / 67 PASS / 1 pending NOT RUN, five-case matrix `ok:true` (§33); OLD `4438e6f0…`→NEW `6f835ffa…`, preserved epoch `d5576fa2…`; no UDP/stale-epoch claim, no production upgrade |
| Distinct-UID socket path | **BLOCKED on lab connectivity** (reconciled 2026-12-06) | run 5: 0 phases / 0 rows, `10.58.57.3` unreachable (§43); run 4 preflight 15/15 on the **15-row contract** then `/run` `noexec` (§42); round-7 harness APPROVE is component-only and was never executed |
| Production readiness | **NOT CLAIMED** | — |
| Functional-phase commits for Guard work | **pending** | 257 working-tree entries at the 2026-12-06 audit (a snapshot; other owners' new files change the count) |

Objects that must not be loaded: `673fcf7b…`, `ffd0ba2a…`, `732a71ce…`,
`56585906…`.

---

## 7. Blockers and risks

1. **Kernel verifier gate — resolved on the current object (2026-12-05).** The historical
   statement was that the shipped object was verifier-rejected on 6.8 with an unreviewed fix.
   Current: object `013e95e4…` passes load-only 33/33 (run 7) and both programs are accepted
   inside the run-8 crash cases (§25, §28). This does not transfer to any later rebuild.
2. **Release rebuild dependency (still open).** The reviewed object is approved for a load test
   and the current Guard `6f835ffa…` embeds it, so the load-only and capture gates could proceed.
   The shipped tarball `9127b193…` still embeds the rejected `56585906…`; rebuilding and
   repacking it remains a release-owner step and is **not** done (G11). Do not load, repack or
   distribute that tarball.
3. **Mirroring runtime — partly closed, remainder open (2026-12-06).** The old "driver mirror
   stage missing" blocker is superseded: the M1 archive and M2 Unix-collector harnesses ran
   bounded green (§35, §41). Dedupe and recursive self-capture are **implemented and
   unit/component-proven**; their **runtime** exercise is NOT RUN, and on the real capture path
   dedupe is **unreachable** because the key includes a freshly minted `observation_id` — the
   window looks **inert in production, under review, not confirmed, not waived, not fixed**. Also
   NOT RUN: self-capture runtime scenario, production slow / full-queue pressure (the M2 lab
   slow-reader gate is not M3 queue pressure), production distinct-UID collector and the
   `SPEC.md` §15 secret/replay/credential obligations. HMAC/TLS collectors and
   FAST/STRICT_RESPONSE are unsupported/future (not a new delivery gate). The mirror-status
   probe is component-approved (`APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST`, `b70905c3…71ef51`)
   and the M3 harness now exists (rounds 0–3, 216 pure test functions) but round 2 returned
   **`REQUEST_CHANGES`** and round 3 is **awaiting independent review**, so executable readiness
   is partial/unverified and M3 mirror counters have no runtime and no measurement.
4. **SAT-1 probe identity and join (2026-12-06; superseded by the consolidation entry below).**
   `ed9a7d78…` is **not restored** — the offline rebuild yields different bytes because
   `rustc 1.100.0` is absent. The replacement `9178105a…beb0` is separately **component-approved**
   (`1142a1f4…`) with handoff `f0af57df…`, and the harness round-4 pin is updated. At the time of
   writing, the full join was unreviewed and the approved identity-list manifest `3e1a6c0f…` was
   missing. *Dated status (status consolidation, 2026-12-06): both are now closed — the measured
   identity record `e73ff881…` (review `813db99a…`) is approved and adopted by the harness,
   replacing the missing `3e1a6c0f…` (still MISSING, never reconstructed), and the harness/join is
   `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN` (round 7) with two residual non-blocking Important items.
   SAT-1 stays **NOT RUN** for runtime; no measurement exists.* Nothing was reconstructed.
5. **Large uncommitted surface.** 257 working-tree entries at the 2026-12-06 audit (a snapshot,
   not a fixed count — other owners' new files change it), spanning apps, crates, contracts,
   frontend, docs and tests. Statically verified, not split into functional commits (G12).
6. **Toolchain disclosure.** Built with 1.100.0 rather than the pinned 1.99;
   reproducibility is claimed only for the kernel object (two clean rebuilds),
   not for the release archive.
7. **Historical evidence integrity.** Runs 1–3 are recorded as they happened.
   Fixes made afterwards do not retroactively change those verdicts. The raw `/tmp`
   roots for run 8, lifecycle run 5, M1, M2 and UID run 4 are cleared; the in-repo
   reports remain the durable record and cannot be re-inspected locally.
8. **Mirror configuration truthfulness — under review, not fixed, not waived (2026-12-06).**
   `[mirror_trust] workers` is validated in `apps/hydra-guard/src/config/mirror.rs` but the engine
   is set from `config.mirror.workers` in `apps/hydra-guard/src/app.rs`, so one validated surface
   is inert. It is a source-review minor under review, **not** a runtime gate; this docs pass makes
   no code change, no waiver and no new gate.

---

## 8. Next steps (in order)

1. ~~Independent review of the new kernel object `ff02c40c…`~~ — **done**
   (`APPROVE_COMPONENT_FOR_LOAD_TEST`, §13).
2. ~~Update the approved object pin in the probe/driver, rebuild the diagnostic
   helper and the kernel-enabled Guard through their owners, refresh hashes.~~
   — **complete** (static only): build §14, review fixes §15, independent
   **APPROVE** of the bounded artifact refresh §16. Bounded team1
   `--phase load-only` is now the next actionable step and needs an
   operator-authorized run; this journal does not authorize it.
3. ~~Bounded team1 `--phase load-only` with the new object; capture the full fatal
   tail on any failure. Stop at the first failed gate.~~ — **done 2026-12-04**
   (operator-authorized run 4, §17): **PASS 32/32**, verifier accepts both programs.
   The follow-on `--phase crash` run reached the capture chain and **FAILED** there
   (`unsupported_scope`: the driver's two-service config exceeds the Guard first
   slice's one-service attach plan) plus one independent harness arg bug; crash and
   mirror gates remain NOT RUN. See `docs/team1-guard-runtime-run4.md`.
4. On verifier PASS: TCX attach/chain, binary byte integrity, zero-length and
   127/128/129 preview boundaries, ACK, Core-persisted capture, then `SIGKILL`
   detach with PID start/exe identity checks. — **run 6 (§22)**: attach/chain,
   byte integrity, `SIGKILL` detach and **Core ingest** now **PASS** (10
   messages/flows, ACK 30); two gates remain **FAIL** — empty guard
   `capture_source.instance_id` (verifier↔product contract) and no
   ServerToClient message from the Guard. Four UDS wire tests **PASS 4/4** on
   the approved clean binary. Remaining work is a separate adjudication/
   root-cause task (F-A, F-B), then the two-case retest.
   *Dated status (2026-12-06): the F-A/F-B retest happened — run 7 and run 8
   (§25, §28); both gates PASS on `6f835ffa…` with TCP and UDP 62/62. The
   run-6 FAIL text above stays as history.*
5. Implement, review and run the missing mirroring runtime stage (collector,
   archive, slow/full/disable, dedupe, no self-capture).
   *Dated status (2026-12-06): archive (M1 run 3, §35) and Unix collector
   (M2 run 3, §41) are bounded green. Dedupe and recursive self-capture are
   implemented and unit/component-proven; runtime exercise is NOT RUN, and
   real-path dedupe is unreachable today (key includes a freshly minted
   `observation_id`), so the window looks inert in production — under review,
   not confirmed, not waived, not fixed. Also NOT RUN: self-capture runtime
   scenario, production slow / full-queue pressure (M2's lab slow-reader gate is
   not M3 queue pressure), production distinct-UID collector, `SPEC.md` §15
   obligations. Unsupported/future, not a new delivery gate: HMAC/TLS collectors.*
   *Follow-up 2026-12-06: the mirror-status probe is component-approved
   (`APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST`, `b70905c3…71ef51`); the M3
   harness has rounds 0–3 (216 pure test functions), round 2 returned
   REQUEST_CHANGES and round 3 awaits review, so M3 counters are still NOT RUN
   with no measurement.*
6. Saturation/loss, upgrade-in-place and distinct-UID tests.
   *Dated status (2026-12-06): upgrade-in-place is bounded PASS (lifecycle run
   5, TCP same-epoch, §33). Saturation/loss is NOT RUN: SAT-1 `ed9a` was not
   restored (bytes unreproducible), `9178105a…` is component-approved with
   handoff `f0af57df…`, the harness round-4 pin is done, but the join is
   unreviewed and the identity list `3e1a6c0f…` is missing; SAT-2/resource are
   deferred, not waived. Distinct-UID is BLOCKED on lab connectivity (§43).*
   *Status consolidation 2026-12-06: the two SAT-1 blockers named above are
   closed — identity record `e73ff881…` (review `813db99a…`) approved and adopted,
   harness/join `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN` (round 7, 2 residual
   non-blocking Important). SAT-1 is still NOT RUN for runtime and no measurement
   exists. See `docs/DELIVERY_STATUS.md`.*
7. Commit verified functional phases; do not push.
   *Dated status (2026-12-06): not done (G12); no commit was authorised.*

---

## 9. Artifact and hash inventory

| Artifact | Identity |
|---|---|
| Release candidate (FINAL tarball) | `hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz`, 12,154,350 B, SHA-256 `9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673` — **OBSOLETE for load testing** (Guard embeds `56585906…`) |
| Core binary (historical release) | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` |
| Core binary (capture-fixes current) | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd`, 23,741,976 B, GLIBC 2.39 |
| Core test binary (current, four wire tests compiled NOT RUN) | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed`, 484,423,872 B, GLIBC 2.39 |
| Guard binary (historical bundle) | `16ca775f1c53d211d95c835a7b57abe45fbda92ada3c8679707e6d0b92ca7503` — embeds the rejected object, DO NOT USE |
| Load-test Guard (historical runs 4–6) | `7c49999eb4d9a1618e3be4ebd0684139b00af78d4ce1614d9318111cb314c286`, 6,058,800 B, embeds `ff02c40c…` |
| Kernel Guard (capture-fixes current) | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f`, 6,075,872 B, GLIBC 2.34, embeds `013e95e4…` |
| Rejected kernel object | `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`, 171,008 B |
| Reviewed kernel object (historical runs 4–6, superseded) | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d`, 172,408 B |
| Reviewed kernel object (capture-fixes current) | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`, 182,368 B |
| Probe v1 (historical) | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2`, 966,784 B |
| Probe v2 (historical) | `b4e56d9703395a796062921eddcde8daeb97759c4f26808b81c53b5809222911`, 967,064 B, GLIBC 2.34 |
| Probe v3 (historical, superseded) | `7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4`, 967,064 B, GLIBC 2.34, pin `ff02c40c…` |
| Probe v4 (current) | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`, 967,560 B, GLIBC 2.34, pin `013e95e4…` |
| Example config (capture-fixes current) | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33`, 4,498 B |
| `driver.sh` | `1af60c064dd268f072d981ffd1ca9f4525796c0f7bbb190e48ae6634faaf40ba` |
| `lib.sh` | `8a624be73ecd7a46f7b9dd8b1f12c31f96334a5b82f14f662f778024b7c159c9` |
| `case_config.py` | `355e778e69f791e74c7f895307bc4b6c8ec7a029b643a714240a889f3025c379` |
| `test_case_config.py` | `bc4e79b8ef018123f7b1b4f04a0c1e184774992f70c283cf54b4b9fa3dc66feb` |
| `verify.py` | `159a88e127cf238e492539302323322e8d894313a6b530e0cad8893ad6980be3` |
| `fixture.py` | `61b12150b97ae095ee9d2d120cbb32d7d499a7794e4fa6733d4fc1210669333e` |
| `test_verify.py` | `5648467d8c2c165ddb10bb628148cf4685884f1e706fe90f2ab6b761048d8d57` |
| `test_shell.sh` | `14b92a1c7a46f442e6710d4f57dafaf7c3df9f7b5a372593cd7866196d625af2` |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` |
| Harness `README.md` (`tests/operator/guard-team1/README.md`) | `f3036a2cde0ac990c685aaf5a92d8be876613444f6748a1774c3763f058cf280` |
| `test_load_report.py` | `fc351bd612f265971018afc942fc1031a7a00d771caef366c1ee6cbb7303f034` |
| Kernel source bundle (historical run 4) | `57e0747f6142ffc110139d38dfe309007e0080bf963e0b1941d7aad88d4f35cc` |
| Kernel source bundle (capture-fixes current) | `8c43b9fb3acb5f9ce7e5b60aa7dc7a265a02ee45104c89900e2b033918cf3661` |
| team1 host key pin | `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` |
| Build host artifact dir | `/home/Technik12345/.guard-build/artifact/` |

**Identity scope.** The operator-file rows are SHA-256 of the working-tree
files under `tests/operator/guard-team1/` as of the **2026-12-05 capture-fixes
pin refresh** (this §24); the 2026-12-04 F1/F2/F3 values (§18/§18.1) are now
historical, and the previous pin refresh is §14. They are uncommitted content,
not a Git commit — re-run `sha256sum` on the staged copies before relying on
them. Run 4–6 artifact/object hashes in this table are retained as historical
values and are not rewritten.

**Superseded harness identities (historical, do not use for a run).** The
round-0 F1/F2/F3 values, replaced by §18.1, were: `driver.sh`
`a5f47936…f14bd8`, `lib.sh` `5e346a16…94f8918`, `case_config.py`
`b131786b…99c40926`, `test_case_config.py` `d3d64ac8…10cd64a7`,
`test_shell.sh` `75502136…4468adb3`, `README.md` `e1c37186…8a167650`. The
pre-F1 values (run-4 stage) are in §14. Only the values in the table above are
current.

The artifact rows above them are dated identities: superseded builds are labelled
historical/obsolete and kept as evidence, never rewritten to the current value.

Evidence roots on team1 (preserved, not overwritten):

- `/root/guard-team1-run2-20261204T162243Z-d327096a`
- `/root/guard-team1-diag3-20261204T164211Z-6a32a2ba`
- `/root/guard-team1-runtime-20261204T185649Z-69a3742f` (run 4 stage, all files
  hash-verified on the VM)
- `/root/hydra-guard-team1-20261204T185722Z-624f4dd5` (run 4 load-only lab, PASS)
- `/root/hydra-guard-team1-20261204T185741Z-626501a5` (run 4 capture-chain lab, FAIL)

---

## 10. How to reproduce

**Static checks (build host, no runtime)**

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
scripts/check-architecture.py
scripts/check-contracts.sh
cargo test --workspace
cd frontend && bun test && bun run typecheck && bun run build
cd tests/operator/guard-team1 && ./test_shell.sh
python3 tests/operator/guard-team1/test_load_report.py
python3 tests/operator/guard-team1/test_verify.py
python3 tests/operator/guard-team1/test_secret.py
python3 tests/operator/guard-team1/selftest.py
```

**Kernel object build**

```bash
scripts/build-ebpf.sh          # includes B3 (maps/ABI) and B5 (constant copy) checks
scripts/check-ebpf-copy.py target/generated/hydra-ebpf/guard-ebpf.o
```

**team1 diagnostic run (authorized host only — never on the build host)**

Exact CLI for the immediate next step (`load-only`). The driver's `parse_args`
accepts only `--core-bin`/`--guard-bin` (there is no `--core`/`--guard`),
`HYDRA_GUARD_TEAM1_CONFIRM=yes` and `--approved-scope` are both mandatory, and
the run must sit inside the bounded transient cgroup scope. This is the harness
README's command with `--phase load-only` instead of `--phase crash`.

```bash
HYDRA_GUARD_TEAM1_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-team1-$(date +%s) \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  /root/hydra-guard-team1-driver/driver.sh \
    --approved-scope /root/guard-team1-scope.txt \
    --core-bin /root/hydra-guard-team1-bundle/bin/hydra-core \
    --guard-bin /root/hydra-guard-team1-bundle/bin/hydra-guard \
    --load-helper /root/hydra-guard-team1-driver/guard-load-only \
    --load-helper-sha256 7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4 \
    --load-helper-glibc 2.34 \
    --phase load-only --keep-lab
```

Prerequisites (enforced or observed by the driver; full contract in
`tests/operator/guard-team1/README.md`):

- team1 only: the driver refuses unless the host owns `10.58.57.1`, runs as
  root inside the 2 GiB / 200% scope above, and is given a root-owned `0600`
  approved-scope file under `/root/`.
- staged layout: the whole driver directory (`driver.sh`, `lib.sh`, `*.py`) with
  the helper copied — never symlinked — beside it; `hydra-core` and the
  load-test `hydra-guard` in the bundle `bin/`; `config/guard.example.toml` at
  `d57660d2…`.
- verify every staged file's SHA-256 on the VM before starting, and check that
  `10.213.77.0/30` is free.
- `<guard-bin>` must be the loose kernel-enabled build that embeds `ff02c40c…`
  (`7c49999e…`), not the FINAL tarball's `bin/hydra-guard` (`16ca775f…`,
  obsolete because it embeds the rejected `56585906…`).

`--phase crash` (capture chain plus `SIGKILL` detach) is the following stage
after a green `load-only`. Never touch production services, host routing,
firewall, qdisc or unrelated BPF state.

---

## 11. Documentation map

| Document | Content |
|---|---|
| `docs/guard-first-work-plan.md` | priority, ownership, shared seams |
| `docs/guard-kernel-implementation.md` | kernel design, status, D-K decisions |
| `docs/guard-kernel-review.md` / `-response.md` | kernel review trail, object identities, B5 fix |
| `docs/guard-aya-load-probe.md` | probe protocol, artifact identities, logging revision |
| `docs/guard-aya-load-probe-review.md` | independent approvals (probe v2, driver sequencing, nft) |
| `docs/guard-team1-acceptance.md` / `-review.md` / `-review-response.md` | harness acceptance and fixes (§11 nft, §12 digest key) |
| `docs/team1-guard-runtime-run2.md` | run 2: maps PASS, verifier FAIL, truncation |
| `docs/team1-guard-runtime-run3.md` | run 3: exact verifier fatal reason |
| `docs/guard-core-mirroring-review*.md` | Core mirroring control/revision/audit review |
| `docs/guard-mirroring-review*.md` | mirror engine privacy/bounds/archive review |
| `docs/guard-release-artifacts.md` | release package identity, install caveats |
| `docs/guard-final-integration-verification.md` | frozen-candidate static checks and manifests |
| `docs/multi-backend-progress.md` | dated operator execution restriction |
| `docs/adr/ADR-041-multi-backend-network-plane.md` | normative multi-backend amendment |

---

## 12. Honest summary

Working and reviewed: the Core/Guard/mirroring/frontend source, the static and
unit evidence, the operator harness, and the diagnostic probe. The harness
correctly fails closed.

Not working yet: the kernel object currently shipped cannot load on the team1
6.8 verifier. That single defect blocks every capture, TCX, crash-detach and
mirroring runtime check, which is why those rows say NOT RUN rather than PASS.
A targeted fix exists and is frozen for review; it has not been verified on
team1 and is not part of any approved release.

No production service, route, firewall rule, qdisc or unrelated BPF state was
modified during any run. All earlier evidence roots are retained.

---

## 13. Kernel delta review #4 — object `ff02c40c…` — 2026-12-04 (static only)

Independent reviewer #4 (static review, isolated builds, non-network unit tests;
no Hydra/Guard process, capture or e2e fixture, BPF load/attach, SSH/VM or
network operation; no kernel/product/script/pin edit, commit or push). Full
record: `docs/guard-kernel-review.md` "Delta re-review #4 2026-12-04"; evidence
under `/tmp/opencode/kernel-review4-20261204/`.

**Result: `APPROVE_COMPONENT_FOR_LOAD_TEST`** for the exact object
`target/generated/hydra-ebpf/guard-ebpf.o`, 172 408 B, SHA-256
`ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d`, source
bundle `57e0747f6142ffc110139d38dfe309007e0080bf963e0b1941d7aad88d4f35cc`
(reproduced with the §5 command; Appendix-A method alone gives `7dfa0f25…`).

- **B5 fixed, verified from emitted code.** The rejected `memcpy` call site is
  gone; the preview is 128 contiguous constant-offset byte loads
  (`r1+0x0..0x7f`, `r1 = fp-0x118`) and stores (`r2+0x0..0x7f`,
  `r2 = fp-0x98`); no `memcpy`/`memmove` relocation remains (7 `memset` + 2
  `observe` calls only). The compiler `memset` keeps a variable index but every
  call site passes a literal length.
- **Delta vs the rejected `56585906…`** (authentic: byte-embedded at offset
  488 390 in `hydra-guard 16ca775f…` from the FINAL tarball): `classifier` and
  `maps` sections byte-identical, helper set `{1,2,5,8,26,68,131,132}`
  identical, header store offsets identical, both stubs `r0 = -1` (`TCX_NEXT`),
  compiler-builtin bodies identical; only `observe` changed (stack 464 → 440,
  chain 448).
- **No stale-byte disclosure.** Payload buffer is zeroed by the emitted 128-byte
  `memset`, only `min(payload_len,128)` bytes are read, the full 128-byte buffer
  is copied, and the 208-byte ring record is fully written (208/208 bytes) before
  submit.
- **Static predicates non-vacuous.** `check-ebpf-copy.py` rejects the old object
  and three doctored controls, accepts this object; `check-ebpf-b3.py` reports 0
  at both payload sites under two mutations. Both are tripwires, not the
  verifier.
- **Reproducible from the same path only.** Two clean same-path rebuilds
  (fresh `CARGO_TARGET_DIR`, scratch wrapper with only `repo_root`/`out_dir`
  changed, checkout artifact untouched) reproduce `ff02c40c…` byte-for-byte. A
  build from an isolated copy path gives `5d789be5…`/172 440 B with identical
  code sections (path-dependent crate disambiguator/debug strings) — a
  reproducibility caveat, not a defect.
- **Host evidence (fresh).** `hydra-ebpf-common` 19 passed; `host-tests` 33
  passed; clippy `-D warnings` and `rustfmt --check` clean; root workspace
  `cargo check -p hydra-ebpf-common` finished (only the pre-existing unrelated
  `hydra-protocol-runtime` manifest warning).

**Bounded meaning.** This satisfies only the review condition of §8 item 1. The
object is approved for the next step (bounded team1 `--phase load-only` through
the approved Aya helper), not for runtime acceptance. Verifier load, TCX
attach/chain, capture, byte integrity, preview boundaries, `SIGKILL` cleanup,
saturation and mirroring remain **NOT RUN**, and the status matrix in §6 is
unchanged: `ff02c40c…` is reviewed but not verified. §8 item 2 (pin update,
helper/Guard rebuild, hash refresh) was not performed by this pass and stays
with the release/integration owners. Objects `673fcf7b…`, `ffd0ba2a…`,
`732a71ce…` and `56585906…` remain DO NOT LOAD.

Evidence limits recorded: no B4 source snapshot is available in the checkout
(none was found under `/tmp` or `~/.guard-build`), so "unchanged vs B4" for
`kernel.rs`, `action.rs`, `programs.rs`, `main.rs` and
`host-tests/src/lib.rs` rests on the documented hashes plus the object-level
comparison; the two 12-byte `memset`s into the reserved ring record are
static-only (they sit after the old failure point).

---

## 14. §8 item 2 — artifact pin refresh and rebuild — 2026-12-04 (static only)

Bounded execution of `PROCCESS.md` §8 item 2 after §13 approved the object for a
load test. No new feature, no kernel change, no runtime. Scope: the diagnostic
probe pin, the operator harness pins/docs, and one loose kernel-enabled Guard
build. Evidence: `/tmp/opencode/guard-artifact-refresh-20261204/` (baseline git
status, object identity, build logs, extracted-object `cmp`, suite output).

**What was refreshed**

| Artifact | Before | After |
|---|---|---|
| probe compile pin (`guard-load-only/src/lib.rs`, usage text, test pin) | `56585906…` | `ff02c40c…` |
| `driver.sh` `APPROVED_OBJECT_SHA` | `56585906…` | `ff02c40c…` |
| `driver.sh` `APPROVED_GUARD_SHA` + default Guard path | `16ca775f…`, bundle bin | `7c49999e…`, loose load-test build |
| `test_shell.sh` fixture pin, `test_load_report.py` `OBJECT_SHA` | `56585906…` | `ff02c40c…` |
| probe artifact | v2 `b4e56d97…`, 967 064 B | v3 `7e2214ba…`, 967 064 B, GLIBC 2.34 |
| Guard artifact | bundle `16ca775f…` (rejected object) | loose `7c49999e…`, 6 058 800 B |

**Kernel-enabled Guard build (static proof of embedding)**

```text
cargo build -p hydra-guard --features kernel --release --offline
CARGO_TARGET_DIR=$HOME/.guard-build/artifact-refresh-20261204/target   exit 0 (1m 01s)
build-script stdout: cargo:rustc-env=HYDRA_GUARD_EBPF_SHA256=ff02c40c…c94d
embed_object.py: offset=488390 size=172408 sha256=ff02c40c…
cmp embedded vs target/generated/hydra-ebpf/guard-ebpf.o: identical
binary: 6 058 800 B, 7c49999e…, stripped x86-64, max GLIBC 2.34
```

Staged loose at `$HOME/.guard-build/artifact/guard-kernel-loadtest-7c49999eb4d9/`
with `PROVENANCE.txt`. No tarball was rebuilt or repacked; the FINAL tarball
`9127b193…` remains **obsolete** for load testing because its Guard embeds
`56585906…`. No kernel source and no approved object were modified (object still
`ff02c40c…`, 172 408 B, before and after).

**Behaviour change and TDD**

One behavioural change: the probe/driver accept only the newly reviewed object.
Tests were written first and observed RED against the old pins
(`approved_pin_is_the_reviewed_object_and_never_a_rejected_one` failed with
`56585906…` vs `ff02c40c…`; `test_shell.sh` reported 7 pin failures including
"pins a DO-NOT-LOAD object"), then the pins were updated. A new static
pin-consistency block in `test_shell.sh` ties the driver, the helper compile pin,
the helper usage text and the report-protocol fixtures to one reviewed object and
fails if any DO-NOT-LOAD object — or the obsolete `16ca775f…` Guard — is pinned
again. No refusal or mismatch path was weakened: the pin check, size bound,
SHA-256 comparison, typed `stage` classification and fail-closed gating are
untouched.

**Static checks (build host, non-network, no Hydra/Guard/probe execution)**

| Check | Result |
|---|---|
| `guard-load-only` `cargo test --offline` | **18 passed**, 0 failed |
| `guard-load-only` `cargo fmt --check` / `clippy --all-targets -D warnings` | clean |
| `test_shell.sh` | **115 checks pass** (was 104; +11 pin-consistency) |
| `test_load_report.py` | **16 tests / 67 checks pass** |
| `test_verify.py` | **11 tests / 26 checks pass** |
| `test_secret.py` | **2 tests / 6 checks pass** |
| `selftest.py` | **4 checks pass** |
| `bash -n` (driver, lib, load_only_inner, test_shell), `py_compile *.py` | clean |
| `embed_object.py list` on the loose Guard | one object, 172 408 B, `ff02c40c…` |

**Limits.** Toolchain `rustc`/`cargo` 1.100.0, not the pinned 1.99.0 (`rustup`
absent); no binary reproducibility is claimed — only the kernel object was shown
reproducible, and that claim is unchanged. The loose Guard binary was not
executed (no `--help`, no `--check`, no load, no attach).

**NOT RUN:** verifier load of `ff02c40c…`, TCX attach/chain, capture, byte
integrity, preview boundaries, `SIGKILL` detach, saturation, mirroring,
upgrade-in-place, two-process smoke, production readiness. All team1 work needs
an operator-authorized run. No runtime status is promoted by this entry.

---

## 15. Fix round 1 — independent review corrections — 2026-12-04 (docs/evidence only)

Independent task review of §14 returned **REQUEST_CHANGES** with four Important
findings, all documentation/evidence and no code, binary or artifact defect.
This round fixed I1–I4 only. Reviewer-deferred minors are **not** touched and
remain as recorded in the review. No source, binary, pin, fixture or kernel
object changed; no runtime gate moved.

| Finding | Correction |
|---|---|
| **I1** stale §9 hashes | §9 rows for `driver.sh`, `test_shell.sh` and the harness `README.md` now carry the current working-tree SHA-256 (`8f4b5fac…`, `a1808e07…`, `bc8d418e…`, `lib.sh`/`load_report.py` were already current). A scope note states these identify uncommitted working-tree files, not a Git commit, and that superseded artifact rows stay as dated evidence. |
| **I2** invalid §10 command | §10 now shows the exact accepted CLI — `--core-bin`/`--guard-bin`, mandatory `HYDRA_GUARD_TEAM1_CONFIRM=yes` and `--approved-scope`, the `systemd-run --scope` 2 GiB/200% wrapper, `--phase load-only` — plus the operator prerequisites. It is documented, not executed. |
| **I3** wrong load-only containment | `docs/guard-team1-acceptance.md` now describes `unshare -n` only (private network namespace, throwaway netns) with **no** mount, bpffs, pin or attach, in both the file table and the review checklist. Isolation wording is not weakened and no guarantee is added. |
| **I4** missing evidence logs | The probe `cargo test` (18 passed), `fmt --check`, `clippy -D warnings`, `bash -n`/`py_compile` and the probe release build were re-run and logged (`/tmp/opencode/guard-artifact-refresh-20261204/40-…44-…`). The rebuilt probe is byte-identical to `7e2214ba…`, so no pin changed. The report now cites real files, marks rerun rows, and no historical output was reconstructed. |

Evidence: `/tmp/opencode/guard-artifact-refresh-20261204/fix-round1/` (pre-fix
copies and before/after diffs) and `fix-report.md`. Static only: no Hydra/Guard/
probe execution, no BPF load/attach, no capture/e2e/network/VM work. Every
runtime gate in §6 remains **NOT RUN**.

---

## 16. Checkpoint — independent approval of the bounded artifact refresh — 2026-12-04

**Verdict: APPROVE** — scoped independent re-review of the Important I1–I4 fixes:
`/tmp/opencode/guard-artifact-refresh-review-20261204/scoped-rereview.md`
(raw checks
`/tmp/opencode/guard-artifact-refresh-review-20261204/scoped-rereview-evidence.txt`).
It resolves I1–I4 as claimed, confirms the fix diffs are faithful and minimal,
and confirms no collateral change, no status promotion and no silently "fixed"
minor.

**What this approval covers — and does not.** It covers the **bounded artifact
refresh only**: object pin selection, the rebuilt probe v3, the loose
kernel-enabled Guard build, the refreshed operator harness pins, and the
corrected handoff documentation. It is **not** whole-product approval, **not**
release approval (the FINAL tarball is still obsolete and unrepacked) and
**not** runtime approval. The earlier full review
(`/tmp/opencode/guard-artifact-refresh-review-20261204/report.md`, verdict
REQUEST_CHANGES, Important I1–I4) and its disposition
(`/tmp/opencode/guard-artifact-refresh-20261204/fix-report.md`, with the
before/after content baseline under `fix-round1/`) are part of this record.

**Current identities in effect** (measured, static reads only):

| Artifact | Identity |
|---|---|
| Reviewed kernel object | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d`, 172,408 B |
| Load-test Guard (loose) | `7c49999eb4d9a1618e3be4ebd0684139b00af78d4ce1614d9318111cb314c286`, 6,058,800 B, embeds that object byte-for-byte |
| Probe v3 | `7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4`, 967,064 B, GLIBC 2.34 |
| Core binary (unchanged) | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` |
| Example config (unchanged) | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` |
| FINAL tarball (obsolete) | `9127b193…`, Guard `16ca775f…` embeds the rejected `56585906…` |

**Evidence provenance — stated as uncertainty, not as fact.** The probe
release build was re-run offline to supply the missing I4 log
(`40`–`44-probe-*-rerun.log`); the environment configures
`rustc-wrapper = "kache"`, so **whether the compiler replayed cached output is
not established and is not claimed either way** (scoped re-review S1). The
evidence this checkpoint relies on is byte identity: the rebuilt probe is
`7e2214ba…`/967,064 B, `cmp`-identical to the published artifact whose mtime
predates the rebuild, and the Guard's embedded object is `cmp`-identical to
`target/generated/hydra-ebpf/guard-ebpf.o`. No timing-based inference is used.

**Deferred observations recorded, deliberately not fixed** (they are
documentation nits with no artifact or safety effect): **M1** stale 230-vs-231
working-tree count at §6/§7; **M2** `embed_object.py` size-window comment;
**M3** overbroad "everything below is historical" banners; **M4**
`driver.sh --help` `sed` range; **M5** build-host-only defaults; **M6**
Guard-hash not bound in the static pin block; **M7** 14-vs-15 file-count
wording; **M8** "real helper fixtures" wording; **M9** no pre-hash for
`docs/guard-loader-compatibility.md`; **S1** build-run provenance uncertainty
above; **S2** the §10 sentence about `--phase crash` reads as if it skipped
load-only, although phases are cumulative. Each is listed for a later cleanup
pass, not silently corrected.

**Runtime status is unchanged: NOT RUN.** Verifier load of `ff02c40c…`, TCX
attach/chain, capture and byte integrity, preview boundaries, Core-persisted
capture and ACK, `SIGKILL` detach, saturation/loss, mirroring,
upgrade-in-place, distinct-UID socket path, two-process smoke and production
readiness all remain **NOT RUN**. No gate was promoted by this task.

**Next exact action (from §8 item 3) — needs explicit operator authorization.**
A bounded team1 `--phase load-only` run of the reviewed object through the
approved Aya helper, using the exact command in §10, stopping at the first
failed gate and capturing the full fatal verifier tail. That is privileged
runtime work on the authorized VM: it requires a fresh explicit operator
authorization and is **not** inferred from any general instruction to continue,
so it is not performed here. Repacking the FINAL tarball with the new object is
a separate **release-owner handoff** and is likewise out of scope.

---

## 17. Team1 runtime run 4 — load-only PASS, capture chain FAIL — 2026-12-04

**Authorization.** Explicit operator authorization for **this run only** on team1
(`10.58.57.1`, vmid721). It is not a permanent lifting of the local-runtime
restriction in `docs/multi-backend-progress.md` §1 and does not authorize any other
host. Gateway/team2/forcad were not contacted. The root credential was passed only
through the SSH tool's credential field and is absent from every file, shell command,
argv, environment, log and report. Host key pin
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** Reviewed object `ff02c40c…` (172 408 B) inside the loose load-test Guard
`7c49999e…` (6 058 800 B); helper v3 `7e2214ba…` (967 064 B, GLIBC 2.34); Core
`db59dfc9…`; example config `d57660d2…`. Every staged file was SHA-256 re-verified on
the VM before execution; the five operator-file hashes matched §9. The obsolete FINAL
tarball was not used. Fresh stage
`/root/guard-team1-runtime-20261204T185649Z-69a3742f`; no earlier remote path touched.

**Run A — `--phase load-only`: PASS, driver exit 0, 32 PASS / 0 FAIL / 0 NOT RUN.**
Object identity, `guard-load-only/1` protocol, `attached=false`/`pinned=false`,
`maps_created=4`, `guard_ingress`+`guard_egress` `loaded=true` (2/2), 0 residual
programs, maps 1→1, all nine `production_*_unchanged` digests and
`no_stale_lab_mount` PASS. Lab `/root/hydra-guard-team1-20261204T185722Z-624f4dd5`.
This is the first verifier PASS for the reviewed object; run 3's `56585906…` FAIL is
not rewritten.

**Run B — `--phase crash` (cumulative): capture chain FAIL, driver exit 1,
47 PASS / 5 FAIL / 2 NOT RUN.** Load-only passed again. Real traffic round-tripped
byte-exactly (`fixture_round_trip` PASS, out-of-scope counter advanced both ways), but
Guard never attached:

> `WARN startup capture did not attach; Guard serves control only code="unsupported_scope" detail=the first Guard slice observes exactly one service on one interface`

The driver generates two services (`guard-tcp:21080`, `guard-udp:21090`) on one
interface; the first slice holds exactly one attach plan
(`apps/hydra-guard/src/grpc/snapshot.rs:96-117`). `last-good.json`
`applied_revision=0`/`kernel_available=false`, spool `durable_seq=0`, Core
`traffic_messages_zstd=0` corroborate it. Consequently `core_persisted_rows`,
`capture_after_counter_removal` and `core_capture_source_and_ack` FAIL; a separate
harness defect also fails `decoded_preview_and_coverage`
(`verify.py: unrecognized arguments: --service`, passed by `driver.sh:938-945` while
only the `db` subcommand defines it). `sigkill_auto_detach` and
`tcx_attachment_baseline` are **NOT RUN** — there was nothing attached to detach.
`production_mounts_unchanged` FAILed on exactly one line, `/run/netns`, self-bind-
mounted by `ip netns add` and not removed by driver cleanup.

**Cleanup.** Driver released all owned PIDs and both netns and kept both labs
(`--keep-lab`). The operator removed the `/run/netns` mount and empty directory
(`umount`, `rmdir`, both rc 0); the mount-table digest then equalled the driver's own
baseline `8e303ff6…c685c`. Final state: netns empty, `/run/netns` absent, 0 `guard_*`
programs, 0 pins, 28 BPF programs / 1 link, qdisc digest `9473a0ac…` unchanged,
`hydra-core` pid 684 and `hydra-proxy` pid 683 unchanged.

**Not run, never PASS.** Mirroring runtime stage, saturation/loss, upgrade in place,
distinct-UID socket path, Core+Proxy / mixed three-process smoke, production readiness.

**Handoff.** Three findings need a separate debugging task, not this runtime run:
**F1** the two-service vs one-service attach mismatch (product-owner decision),
**F2** the `verify.py api --service` harness bug, **F3** the `/run/netns` cleanup gap.
Full evidence: `/tmp/opencode/team1-runtime-20261204-69a3742f/report.md`
and `docs/team1-guard-runtime-run4.md`.

---

## 18. Team1 harness F1/F2/F3 bounded fix — 2026-12-04 (static/non-network only)

**Authorization and scope.** Parent manager/architect adjudicated the run-4
diagnosis; this pass implements only the harness/tests/docs correction. No
product source, Cargo/lock, contract, migration, kernel object, frontend,
deploy, product binary or pin changed. The dirty checkout was preserved (no
stage/commit/reset/stash/push); no Hydra/Guard/fixture/eBPF/SSH/VM/network run
was performed. Runtime remains **NOT RUN** for the corrected harness.

**Architect ruling (F1).** The one-service Guard slice is intentionally
supported scope, and the harness must not relax `unsupported_scope` or
`single_attach`. TCP and UDP are therefore exercised as **two sequential
single-service cases** (TCP `guard-tcp:21080`, UDP `guard-udp:21090`), each with
exactly one Guard service and one Core desired service, a case-scoped fixture,
DB/API checks, and a fresh lab. Both case reports are mandatory; a TCP-only or
UDP-only report is not acceptance. Rationale: this preserves both protocol
gates without inventing simultaneous multi-service attach. Cost: two operator
runs (one per transport) and a small pure config/acceptance helper
(`case_config.py`); no product feature expansion.

**F1 implementation.** `case_config.py` renders the single-service Guard TOML
and Core JSON, rejects the run-4 two-service shape (TOML/JSON parsed with
`tomllib`/`json`) before Guard starts, and aggregates the two case reports.
`driver.sh` requires `--transport` for `capture-chain`/`crash`/`mirror`/`all`,
records `case_transport`, passes the case service to `db`/`api`/fixture checks,
and filters `db_total`/`wait_for_rows`/`stable_count` to the case service.
`fixture.py client --transport` sends only the case protocol plus the
out-of-scope UDP 21999 exchange. `verify.py fixture --transport` requires the
zero-byte datagram only for UDP.

**F2 implementation.** `verify.py api` now has `--service` (append, required)
and `--transport`; `_attach` preserves the flow `service_id`; `service_scope`
requires every returned flow/message to belong to the expected set;
`expected_services_present` replaces `both_services_present`; the flows fetch
stays **unfiltered** so `no_out_of_scope_capture` still sees foreign/out-of-scope
rows. RED tests prove a foreign-service row, a missing expected service, and an
out-of-scope row labelled with the expected service all fail; a CLI-only flag
would not pass them.

**F3 implementation.** Capture phases re-exec once under
`unshare --mount --propagation private` with the original argv, then refuse if
`/proc/self/ns/mnt` equals `/proc/1/ns/mnt` or any mount is shared. The marker
is anti-recursion only: a marker without a private namespace is a hard refusal,
never a bypass. Baseline `/run/netns` presence/mount id/fstype/directory is
captured before `ip netns add`; cleanup leaves a pre-existing mount untouched
and removes only an empty tmpfs mount this driver created, after tracked-netns,
other-entry, mount-id, fstype and empty-directory checks. No `umount -l`, no
`rm -rf /run/netns`, no filtering of `/run/netns` out of the mount baseline.
The load-only helper keeps its existing `unshare -n` network-namespace behavior.

**TDD / regression evidence (local, static).** RED was observed for each fix
before implementation (`case_config` import missing; `verify` missing
`service_scope`/`expected_services_present`/`evaluate_fixture`; shell helpers
missing). GREEN: `bash -n` ×4 clean; `python3 -B -m py_compile` clean;
`test_shell.sh` **147 checks pass**; `test_case_config.py` **7 tests pass**;
`test_verify.py` **18 tests pass**; `test_load_report.py` **16 tests / 67 checks
pass**; `test_secret.py` **2 tests pass**; `selftest.py` **4 checks pass**.
Privileged mount/netns/TCX behavior is **NOT RUN** locally (static/pure tests
only).

**Artifact invariants.** Reviewed kernel object `ff02c40c…` (172 408 B), load-test
Guard `7c49999e…`, load helper `7e2214ba…`, Core `db59dfc9…`, example config
`d57660d2…` are byte-identical to §9. Harness working-tree pins were refreshed in
§9 for `driver.sh`, `lib.sh`, `case_config.py`, `test_case_config.py`,
`verify.py`, `fixture.py`, `test_verify.py`, `test_shell.sh` and `README.md`.
The stage tarball was **not** rebuilt or repacked; a fresh stage must be produced
and hash-verified before the retest. Run-4 docs/evidence are historical and not
rewritten.

**Next gate.** Independent review of this harness change, then operator
authorization for a fresh stage and the sequential TCP/UDP `--phase crash` runs
on team1. Required prerequisites and commands are in
`docs/team1-guard-runtime-run5.md`; no retest has been run.

### 18.1 Fix round 1 — independent review I1/I2/I3 — 2026-12-04 (static only)

The independent review (`/tmp/opencode/team1-harness-fix-review-20261204/report.md`)
returned **conditional APPROVE** with three Important findings; the parent ruled
them acceptance-correctness gaps to fix before the retest. Only the harness,
tests and docs changed again. No product/artifact/pin change, no runtime,
network, SSH, BPF, stage or commit.

- **I1 — acceptance gate contract.** `case_config.py` now carries
  `REQUIRED_GATES_BY_PHASE` (preflight, load-only, capture-chain, crash,
  postflight) and `case_required_gates("crash")`; `acceptance --phase crash`
  requires every gate present **exactly once**, under its own phase, with
  `PASS`, and rejects empty/truncated/sparse reports, duplicate or
  duplicate-conflicting rows, mis-phased rows, stray phases and duplicate
  transports. `netns_mount_owned|netns_mount_preexisting` is an explicit
  mutually-exclusive alternative group (exactly one). Gates a crash report
  legitimately lacks (mirror stage, `capture_after_counter_removal_baseline`,
  `load_only_prerequisite`) are not required. The contract is mirrored literally
  in `test_case_config.py` and cross-checked against `driver.sh`/`lib.sh`, so
  drift is a test failure. A report containing only `case_transport` now fails.
- **I2 — truthful ownership branch.** `netns_mount_owned` is recorded only when
  the driver's own `ip netns add` created the mount; an inherited mount records
  `netns_mount_preexisting` with its baseline id/fstype and is never labelled
  owned. `netns_ownership_outcome` is a pure decision (`owned`/`preexisting`/
  `fail`; empty id or unknown fstype is `fail`), and cleanup re-verifies the
  pre-existing mount's id/fstype with `netns_preexisting_intact` — a changed or
  vanished pre-existing mount is `netns_dir_cleanup` FAIL, not a silent pass.
- **I3 — measurement scope honesty.** `README.md`, `docs/guard-team1-acceptance.md`
  and `docs/team1-guard-runtime-run5.md` now state that
  `production_mounts_unchanged` is measured **inside the private mount
  namespace**, that host mount invariance is **structural**, and that the
  operator records an independent host before/after digest (`host-mounts-before`
  / `host-mounts-after`, run-5 §5). No document claims the driver measured the
  host.

**TDD.** RED before the fix: `case_required_gates` absent; the sparse-report
probe printed `both_cases_green: True` (defect proven); the pre-existing
ownership probe printed `rc=0 id=''` (vacuous PASS); 16 shell checks failed
(ownership truth table, ownership gate wiring, doc honesty). GREEN after:
`test_shell.sh` **164 checks**, `test_case_config.py` **15 tests**, both probes
now reject; `test_verify.py` 18, `test_load_report.py` 16/67, `test_secret.py` 2,
`selftest.py` 4; `bash -n` and `py_compile` clean; scoped `git diff --check`
clean. Runtime remains **NOT RUN**.

**Deferred minors (recorded, not fixed here):** M-1 no explicit test for a
`service_id`-absent row (it fails closed); M-2 no pure test of
`transport_required`/`validate_transport` (covered statically); M-3
`no_foreign_service` scans combined file text (fail-closed only); M-4 a failing
`exec unshare` returns 1 with no status file; M-5 `NETNS_DIR` is hard-coded to
`/run/netns`; M-6 the re-exec-ordering check is a line-number grep. None can turn
a failure into a pass.

**Artifact identity.** Harness working-tree pins refreshed in §9 for
`case_config.py`, `test_case_config.py`, `test_shell.sh`, `README.md`, `lib.sh`,
`driver.sh`. Object/Guard/helper/Core/example-config pins unchanged; no stage
tarball rebuilt. Runtime remains **NOT RUN**; run 4 remains the latest runtime
record.

---

## 19. Team1 runtime run 5 — corrected harness, TCP case FAIL at Core ingest — 2026-12-04

**Authorization.** The standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721) covered this bounded retest; it does not lift the local
restriction in `docs/multi-backend-progress.md` §1 and does not authorize any
other host. Gateway/team2/forcad were not contacted. The credential was passed
only through the SSH tool's credential field; it is absent from every file,
command, argv, environment, log and document. Host key pin
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** Corrected harness (`driver.sh d5249e8d…`, `lib.sh 8a624be7…`,
`case_config.py 355e778e…`, `verify.py 159a88e1…`, `fixture.py 61b12150…`,
`test_shell.sh 52d5baf7…`, `README.md 49dc2a99…` — identical to the scoped
re-review) and unchanged artifacts object `ff02c40c…` (172 408 B), Guard
`7c49999e…`, helper `7e2214ba…`, Core `db59dfc9…`, config `d57660d2…`. Fresh
stage `/root/guard-team1-runtime-run5-20261204-2bfc4784` (20 files, all hashed
on the VM); the run-4 stage was not reused. Dirty checkout preserved at **233**
porcelain entries; no product/artifact/pin change, no git write.

**Static.** Locally and on the VM: `bash -n` ×4, `py_compile`, `case_config` 15,
`verify` 18, `load_report` 16, `secret` 2, `selftest` 4, one embedded object
`ff02c40c…` 172 408 B. `test_shell.sh` is green in the repo tree (164 checks);
on the VM stage 161/164 — the three failures read repo-tree paths absent from a
stage (probe `src/lib.rs`, `src/main.rs`, this doc). Recorded, not fixed.

**Run (TCP only, cumulative `--phase crash --transport tcp --keep-lab`).**
Driver exit **1**, lab `/root/hydra-guard-team1-20261204T204436Z-ea3724fd`,
≈ 60.6 s, **58 PASS / 4 FAIL / 0 NOT RUN**.

- **Harness fixes verified on the VM.** `guard_config_single_service` and
  `case_config_render` PASS (one `guard-tcp` service in both snapshots — F1);
  `mount_namespace_private` PASS (`mnt:[4026532808]`, no shared mounts),
  `netns_mount_owned` PASS (`id=857 fstype=tmpfs`), `netns_dir_cleanup` PASS
  (F3); `verify.py api --service` accepted the case service and produced
  structured gates (F2).
- **Kernel path green.** Verifier 2/2, `tcx_attachment_baseline` (ids 360/361),
  `sigkill_auto_detach` (both released, `net_seen 1→0`), `no_bpf_pin_created`,
  `core_survives_guard_crash`; Guard logs `guard capture started from startup
  snapshot revision=1 started=true`; `last-good.json` `kernel_available: true`,
  `applied_revision: 1`, `last_good: [guard-tcp]`. `fixture_round_trip` PASS —
  byte-exact TCP round trip, out-of-scope echoed and never in scope.
- **Four failures, one boundary.** `core_persisted_rows` (no rows in 30 s),
  `capture_after_counter_removal` (0→0), `core_capture_source_and_ack`,
  `decoded_preview_and_coverage`. Guard's spool reached `durable_seq: 30`,
  `resolved_through: 30`, `holes_complete: true` with an 8 653 B segment holding
  `guard-tcp` records, while Core had `capture_source`/`capture_ack`/
  `capture_loss` = 0/0/0, `traffic_*` = 0, `sources: []`, and `core.log` showed
  59 `proxy disconnected; retrying` warnings with **zero** Guard lines (Core's
  Guard client logs failures only at `debug`, `guard_client/reconcile.rs:418`).
  The failure is downstream of kernel capture and of Guard's durable spool
  commit, in the Core↔Guard telemetry ingest path. **Root cause not established
  by this run**; no code/config/pin/harness change was made.

**Acceptance (machine-checked, no override).**
`case_config.py acceptance --phase crash --status <tcp-lab>/status.tsv` →
`ok: false`, exit 1, `required_gates_present: true` (62 rows),
`required_gates_pass: false` naming the four gates, `tcp_case_present: true`,
`udp_case_present: false`. UDP was **NOT RUN** per the stop rule; acceptance is
**NOT ACCEPTED**.

**Host invariance (independent, run-5 §5).** Host mount digest
`8e303ff6…c685c` before and after (`diff` empty); `/run/netns` mount absent
throughout and the empty directory the driver leaves was removed by the operator
so the host matches the pre-run baseline exactly; netns list empty; BPF 28/1/1/0
unchanged; qdisc digest unchanged; production `hydra-core` pid 684 and
`hydra-proxy` pid 683 unchanged, no `hydra-guard`; iptables and nft rule sets
byte-identical after independent re-normalisation (raw digests differ only in
packet counters). Every owned PID and netns was released; the lab is preserved
as evidence.

**Still NOT RUN / not claimed.** Mirroring runtime stage, saturation/loss,
upgrade in place, distinct-UID socket path, Core+Proxy and mixed three-process
smoke, production readiness. This run is a bounded capture/crash slice, not a
whole-product statement.

**Deferred minors recorded, not fixed.** M-1…M-6 and N-1…N-5 from the fix round
and scoped re-review, plus the VM-stage `test_shell.sh` repo-path failures.

**Next exact task.** A separate root-cause task for the Core↔Guard capture
ingest boundary (Guard spool → Core `capture_source`/`capture_ack` →
`traffic_*`), without touching the kernel object, pins or the acceptance
contract; then re-run the two-case contract on a fresh stage. Evidence:
`/tmp/opencode/team1-runtime-run5-20261204-2bfc4784/report.md` and
`docs/team1-guard-runtime-run5.md` §8.

## 20. Core↔Guard capture-session transport fix — 2026-12-05 (static/non-network only)

**Authorization and scope.** Core-only completion of the approved design §7 seam
(`docs/multi-backend-guard-capture-design.md`), following the read-only diagnosis
`/tmp/opencode/guard-core-ingest-diagnosis-20261204/report.md`. No Guard, kernel,
proto, contract, migration or frontend change; no gate weakened; no mode enabled.
The local-runtime restriction in `docs/multi-backend-progress.md` §1 remains in force:
no Hydra process, UDS/TCP integration, capture or e2e fixture was executed locally.
The 233 pre-existing dirty entries were preserved; no Git write. Decision: DECISIONS044.

**Root cause fixed (established 2026-12-04).** The shared Core `CaptureConsumer`
hard-wired `proxy_client::connect` + `ProxyTelemetryClient`; the Guard consumer reused
it on the Guard UDS, so its first RPC was `hydra.proxy.v1.ProxyControl/GetStatus`
against a server that serves only `hydra.guard.v1.*`. Every session ended
`UNIMPLEMENTED` before a stream existed and was logged only at `debug` — exactly run 5
(healthy Guard spool, zero Core rows/source/ack, silent `core.log`).

**Implemented.** `infrastructure/capture_session.rs` (neutral `CaptureSession`:
`source`/`readiness`/`open`, shared `CAPTURE_PROTOCOL_VERSION`), `ProxyCaptureSession`
(same behavior as before), `GuardCaptureSession` (`GuardControl/GetStatus` +
`GuardTelemetry/StreamTelemetry`; readiness = `capture.spool_epoch_id` non-empty and
`!halted`, no invented Proxy version field), and `CaptureConsumer` now takes
`Arc<dyn CaptureSession>`; `new_for_source` removed. Storage/ACK/epoch/commit semantics
unchanged (both adapters report an empty `instance_id`; superseded for Guard by §23). One
WARN per consecutive failure streak (then debug) so a silent ingest failure is visible once,
bounded.

**Static verification actually run.** `cargo check -p hydra-core --all-targets` (exit 0),
`cargo clippy -p hydra-core --all-targets -- -D warnings` (exit 0),
`cargo fmt -p hydra-core -- --check` (exit 0), `python3 scripts/check-architecture.py`
(exit 0). Socket-free tests green: 57 `proxy_client::capture` tests (including
injected-session selection, per-source resume, readiness gate and rate-bounded WARN),
2 Guard readiness/source tests, 2 Proxy readiness/source tests. **RED** re-derived by
compiling the same tests against the pre-fix files: exit 101,
`E0432 unresolved import crate::infrastructure::capture_session` (the pre-fix wiring
cannot express an injected session). `scripts/check-contracts.sh` **NOT RUN**: it
executes the Core binary and no proto/OpenAPI surface changed.

**Wire tests written, compiled, NOT RUN.** Temp-UDS Guard tests
(`guard_capture_session_ingests_guard_telemetry`,
`guard_capture_session_waits_when_spool_unavailable`) and the Proxy stream-shape test
(`proxy_capture_session_still_streams_proxy_telemetry`) compile with `--no-run` into
the `hydra-core` lib test binary; they are runtime tests and are pending the separately
authorized team1 VM task. Compilation is not a behavior claim.

**Artifact and pins.** New Core release build from `HEAD 11cb3d6` + the dirty tree:
`hydra-core` `0ab8fcb256ec8aa1ec0a01b309aa353d82219fb4fe8e20ddbc05ef272d2e9250`, `23 733 912` B, GLIBC `2.39`,
`rustc 1.100.0`; built with
`CARGO_TARGET_DIR=$HOME/.guard-build/core-ingest-fix-20261205/target` (incremental
release build; no clean-build or reproducibility claim). Active pins updated:
`tests/operator/guard-team1/driver.sh` `APPROVED_CORE_SHA` and the README default-hash
text. Guard `7c49999e…`, object `ff02c40c…`, helper `7e2214ba…` and example config
`d57660d2…` are byte-identical and unchanged; the obsolete FINAL tarball labelling and
all historical evidence are preserved.

**Still NOT RUN / not claimed.** Any Hydra runtime, UDS/TCP capture chain, e2e,
mirroring, saturation, upgrade-in-place, production readiness. The Guard stale-epoch
`FAILED_PRECONDITION` asymmetry (Guard rejects a stale epoch where the Proxy resets to
`after = 0`) is a separate follow-up; no restart recovery is claimed.

**Next exact task.** Independent review of this diff and pin refresh, then the bounded
team1 retest with the new Core pin: `--phase crash --transport tcp`, then `udp` on
success, `case_config.py acceptance --phase crash` must be `ok: true`. Evidence package:
`/tmp/opencode/core-guard-ingest-fix-20261205/{report.md,review-package.md}`.

## 21. Core↔Guard capture-session fix — independent review round 1 — 2026-12-05 (tests/docs only)

**Inputs.** Independent review `/tmp/opencode/core-guard-ingest-review-20261205/{report,
verification-provenance}.md` (conditional APPROVE, Important I1–I5, Minor M1–M8) on the §20 fix.
**Scope of this round: tests and documents only.** No product source, release artifact, pin,
proto, Guard, kernel, migration, contract or frontend change; no Git write; the dirty tree
(236 porcelain entries) is preserved. Local runtime restriction unchanged: no Hydra process,
UDS/TCP integration, capture or e2e fixture executed.

**I1 — `capture_epoch_for` SQL: finding rejected on byte evidence; the test gap is fixed.**
The review read the join as `s.epo.spool_epoch_id`. The checked-in bytes are
`ON s.epoch=a.spool_epoch_id` (no spaces around `=`): ON-clause hex
`4f4e20732e65706f63683d612e73706f6f6c5f65706f63685f6964205c`, ordinal read
`O N space s . e p o c h = a . s p o o l _ e p o c h _ i d space backslash`
(`fix-round1/evidence/repository-1843-onclause.bin`). The `s.epo.` rendering drops `=a` — the same
display artifact class the task warned about, which also mangles quoted text in terminal output.
No product SQL was changed. The valid half of the finding — the fixture could not distinguish a
per-source query from a latest-epoch one — is closed by three socket-free SQLite tests: a mixed
fixture with the **Proxy** epoch newest asserting both sources' epochs and cursors, a companion
test showing a kind-agnostic query returns the Proxy epoch on that fixture, and a test that
extracts the **exact** product query literal from `repository.rs` (`include_str!`) and prepares it
on the real schema. **RED** re-derived: restoring the old Guard-newest fixture makes the
discrimination test fail (exit 101, `left: "guard-epoch"`, `right: "proxy-epoch"`); restoring the
Proxy-newest fixture rebuilds to the identical binary hash.

**I2 — clean test-build provenance.** `cargo test -p hydra-core --lib --no-run --offline
--message-format=json` into a **fresh, empty** `CARGO_TARGET_DIR` with the kache wrapper
explicitly disabled (`RUSTC_WRAPPER=`, `CC/CXX/HOST_CC/HOST_CXX=cc/c++`), sequential, same
checkout `HEAD 11cb3d6`. The artifact path was taken from the JSON record, not a glob:
`…/fix-round1-target/debug/build/hydra-core/df334fa627298f6b/out/hydra_core-df334fa627298f6b`,
sha256 `04c90f6ea139e58e7a5b15c12f68f3f289005c58163bfdc2a0589bbdecbdaac9`, 483 761 976 B,
GLIBC 2.39. The earlier "final" test binary is superseded. Note the trap found and avoided:
`cp -p` restoring a mutated test file keeps its old mtime, so cargo kept a stale binary; the
source mtime was forced forward and the rebuild produced the identical hash, proving the restore
byte-exact.

**I3 — Guard request shape asserted.** The Guard stub records every `StreamTelemetryRequest`;
the fresh-source test asserts `capture_protocol_version=1`, `spool_epoch_id=""`,
`after_sequence=0`, `max_events_per_batch=128`, and a new resumed test seeds `guard-epoch@5` and
asserts `spool_epoch_id="guard-epoch"`, `after_sequence=5`, ACK `("guard-epoch",6)`. The not-ready
test now asserts the `GetStatus` path was observed before cancellation and that **zero** stream
requests were sent.

**I4 — VM-pending, unchanged.** Four temp-UDS tests are compiled and NOT RUN. Exact filters and
the copy-only staging rule (no VM rebuild; `getconf GNU_LIBC_VERSION` ≥ 2.39 preflight) are in
`/tmp/opencode/core-guard-ingest-fix-20261205/fix-report.md` §4.

**I5/M4–M7.** VM-rebuild instruction removed; resume-test comment rewritten to describe the
Proxy-newest fixture; connection count corrected to three channels (ACK, readiness, stream)
versus two; the diff label corrected with a complete `git diff` snapshot added; the GLIBC
statement demoted to an explicit preflight gate. **M3 kept as-is and documented:** the WARN streak
counter resets on any `Ok(())`, so alternating open-then-EOF/open-failure can log one WARN per
retry interval — bounded per interval, error string only, no payload or secret.

**Gates run (all exit 0).** `cargo check -p hydra-core --all-targets --offline`,
`cargo clippy -p hydra-core --all-targets --offline -- -D warnings`,
`cargo fmt -p hydra-core -- --check`, `python3 scripts/check-architecture.py`. Tests on the clean
binary: 59 `proxy_client::capture` tests, 2 Guard pure, 2 Proxy pure — all pass.
`scripts/check-contracts.sh` NOT RUN (executes Core; no contract change).

**Artifact.** Release `hydra-core` `0ab8fcb2…` (23 733 912 B) stands unchanged because no product
source changed; active pins are untouched. Guard `7c49999e…`, object `ff02c40c…`, helper
`7e2214ba…`, config `d57660d2…` byte-identical. FINAL tarball not repacked.

**Still NOT RUN / not claimed.** Any runtime, the four wire tests, Team1 acceptance, mirroring,
saturation, upgrade, production readiness. The Guard stale-epoch asymmetry remains a separate
follow-up.

**Next exact task.** Independent scoped re-review of this round, then the bounded Team1 run:
copy the clean test binary (hash-verified), run the four wire tests, then
`--phase crash --transport tcp` → `udp` → `case_config.py acceptance --phase crash` = `ok: true`.
Evidence: `/tmp/opencode/core-guard-ingest-fix-20261205/{fix-report.md,fix-review-package.md}`.

### 21a. Checkpoint — scoped re-review APPROVED for bounded Team1 validation — 2026-12-05 (docs only)

**Input.** `/tmp/opencode/core-guard-ingest-review-20261205/scoped-rereview.md`: **APPROVE for
bounded Team1 validation of the transport fix**, conditional on the operator using the clean test
binary `04c90f6e…` and on correcting the handoff report. **This is an approval to run a bounded
test, not a runtime result.** The four wire tests remain **NOT RUN**; no acceptance gate, mode,
kernel or product claim is promoted by this checkpoint.

**Reviewer outcomes adopted.**
- **I1 SQL half RETRACTED** after independent hex re-read: `repository.rs:1843` already links by
  epoch; the round-0 finding came from a probe written with the rendering-corrupted string. Product
  SQL was never changed.
- **I1 test half closed** (discriminating Proxy-newest fixture, both directions, exact-literal query
  test, behavioural RED reproduced).
- **I2 closed** (clean wrapper-free isolated build, `04c90f6e…`, 483 761 976 B, GLIBC 2.39).
- **I3 closed** (recorded `StreamTelemetry` request assertions; deterministic not-ready).
- **I5 closed** in the report body; one residual **documentation** defect remained — report §11 still
  pointed at the superseded `1b1e6759…` binary and listed three of four filters.
- **I4 remains the acceptance gate** (VM-pending). M3 and M8 remain documented limitations.

**Corrected in this docs-only pass.** `report.md` §11 item 2 now names the clean binary
(`fix-round1-target/…/hydra_core-df334fa627298f6b`, sha256
`04c90f6ea139e58e7a5b15c12f68f3f289005c58163bfdc2a0589bbdecbdaac9`, 483 761 976 B, GLIBC ≥ 2.39),
lists **all four** `--exact` wire filters including the resumed-source test, states copy-only staging
with no VM build and a `getconf GNU_LIBC_VERSION` ≥ 2.39 preflight, and labels the old
`1b1e6759…` binary explicitly **historical, do not use**. The task ledger's superseded-binary entry
is likewise marked historical. The old binary and every historical record are preserved.

**Verification for this pass (no build, no test execution, no VM/network).** Target binary exists,
`sha256sum` = `04c90f6e…`, `stat` size 483 761 976 B, `objdump -T` max `GLIBC_2.39`; the four filter
strings are present in the binary's `--list` metadata and in the test sources. No UDS test was run.

**Not claimed.** Wire behavior, capture chain, acceptance, mirroring, saturation, upgrade, production
readiness. Product source, release `0ab8fcb2…`, all pins, Guard/object/helper/config unchanged; no
repack; no Git write.

---

## 22. Team1 runtime run 6 — ingest fix: wire tests PASS, TCP case 2 gates FAIL — 2026-12-05

**Authorization.** The standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721) covered this bounded validation; it does not lift the
local restriction in `docs/multi-backend-progress.md` §1 and does not authorize
any other host. Gateway/team2/forcad were not contacted. The credential was passed
only through the SSH tool's credential field; it is absent from every file,
command, argv, environment, log and document. Host key pin
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** New Core `0ab8fcb256ec8aa1ec0a01b309aa353d82219fb4fe8e20ddbc05ef272d2e9250`
(23 733 912 B), clean wire test binary
`04c90f6ea139e58e7a5b15c12f68f3f289005c58163bfdc2a0589bbdecbdaac9` (483 761 976 B),
unchanged Guard `7c49999e…`, object `ff02c40c…`, helper `7e2214ba…`, config
`d57660d2…`. Fresh stage `/root/team1-run6-20261205-139a32f3`; run-5 stage not
reused; the superseded test binary `1b1e6759…` and old Core `db59dfc9…` were not
staged. `driver.sh`/`README.md` differ from run 5 only in the Core pin. Dirty
checkout preserved at **236** porcelain entries; no git write, no product/pin
edit.

**Phase A — four UDS wire tests: PASS 4/4.** On the approved clean binary under
`MemoryMax=2G CPUQuota=200%` + `timeout -k 10 300`, dedicated temp dir, no
root/BPF/netns/network: ingest, resume-at-committed-epoch-and-cursor,
waits-when-spool-unavailable, and proxy-streams telemetry each reported
`1 passed` (exit 0). Regression groups: `proxy_client::capture::tests` 59,
`guard_client::session::tests` 2, `proxy_readiness_requires_the_durable_protocol_version` 1,
`the_proxy_session_stamps_proxy_source` 1. **S1** operator setup error recorded:
a first attempt used a 44-char `TMPDIR`, whose
`hydra-guard-capture-<uuid>/guard.sock` exceeded `sun_path` (108 B) and panicked
at `session_tests.rs:217`; re-run with a 10-char `TMPDIR`, same binary/filters/
scope, all PASS. UDS temp dirs cleaned.

**Phase B — TCP case: 60 PASS / 2 FAIL / 0 NOT RUN** (driver exit 1, lab
`/root/hydra-guard-team1-20261204T224335Z-6eb89148`, ≈8.5 s). **The transport fix
is proven:** `core_persisted_rows` PASS (10 messages / 10 flows / 20 events),
`capture_after_counter_removal` PASS (5 → 10), ACK **30**, a guard `capture_source`
row present, no loss; attach/`SIGKILL`/byte-integrity still PASS.

- **F-A — `core_capture_source_and_ack`.** `guard_capture_source_present` false
  because `capture_source.instance_id = ""`; `verify.py` requires non-empty.
  Core's Guard session is `CaptureSource::guard("")`
  (`guard_client/session.rs:48`, asserted empty at `:123`). ACK advanced and rows
  exist, so this is a **verifier↔product contract mismatch**, not an ingest
  failure. Needs a decision: record the Guard `instance_id` (available at
  `guard_client/reconcile.rs:345`) or accept `backend_kind`+`epoch`.
- **F-B — `decoded_preview_and_coverage`.** `tcp_binary_direction` false: all 10
  messages are `direction: 1`; no ServerToClient message. Not a Core drop — spool
  `durable_seq 30`/`resolved_through 30`/`acked_floor 30`/`holes_complete`, ACK 30,
  DB holds exactly 30 records (20 flow events + 10 messages). Egress traffic did
  flow (clsact egress counter 2 → 22), so the cause is on the **Guard capture
  side** and is **not established** here; `ScopeIndex::match_packet` has a
  ServerToClient branch, so it needs a dedicated Guard-side investigation.

**Acceptance (machine-checked, no override).**
`case_config.py acceptance --phase crash --status <tcp-lab>/status.tsv` →
`ok: false`, exit 1, `required_gates_present: true` (62 rows),
`required_gates_pass: false` naming the two gates, `tcp_case_present: true`,
`udp_case_present: false`. UDP was **NOT RUN** per the stop rule; acceptance is
**NOT ACCEPTED**.

**Host invariance (independent, after the case).** Host mount digest
`8e303ff6…c685c` identical before/after; `/run/netns` mount absent throughout and
the empty directory the driver leaves was removed by the operator; netns empty;
BPF 28/1/1/0 unchanged; qdisc unchanged; production `hydra-core` 684 /
`hydra-proxy` 683 unchanged, no `hydra-guard`; listeners 31; iptables
`dc7db177…` and nft `843395f2…` rule sets byte-identical after independent
re-normalisation (equal to the run-5 rule identity). Owned PIDs/netns released;
lab and stage preserved.

**Still NOT RUN / not claimed.** Mirroring runtime stage, saturation/loss,
upgrade in place, distinct-UID socket path, Core+Proxy and mixed three-process
smoke, production readiness. Guard stale-epoch asymmetry (M8) remains a separate
pending item; no restart-recovery claim.

**Next exact task.** Separate adjudication/root-cause task for F-A (guard
`capture_source` identity contract) and F-B (Guard ServerToClient capture
emission), with no kernel/pin/contract change, then the two-case retest on a fresh
stage. Evidence: `/tmp/opencode/team1-runtime-run6-20261205-139a32f3/report.md`
and `docs/team1-guard-runtime-run6.md`.

---

## 23. F-A advertised Guard source identity — 2026-12-05 (source + static tests; docs consolidated)

**Scope.** Core only. Implementation
`/tmp/opencode/core-source-identity-fix-20261205/report.md`; independent review
`/tmp/opencode/core-source-identity-review-20261205/report.md`; decision DECISIONS044
review-round-2 addendum. No proto, migration, OpenAPI, frontend, Guard, kernel, pin or binary
change; no gate weakened; no Git write.

**Change.** `CaptureReadiness` now carries the `CaptureSource` resolved from the **same** Guard
`GetStatus` observation that proved readiness, and `CaptureSession::source()` is removed. The
Guard batch is stamped with the advertised `instance_id`; the Proxy source keeps its current
empty id. A ready Guard that advertises an empty id fails closed (no stream, no commit, no ACK,
one WARN per streak); a Guard with no spool still waits. `capture_source` remains one row per
epoch naming the latest non-empty serving instance — not per-batch history, no schema change,
no multi-instance claim. Core truncates to 128 characters; it does not enforce the Guard's
128-byte validator (deferred F-2).

**Verification (static only).** `cargo fmt -p hydra-core -- --check`,
`cargo check -p hydra-core --all-targets`, `cargo clippy -p hydra-core --all-targets -- -D
warnings`, `cargo test -p hydra-core --lib --no-run` and
`python3 scripts/check-architecture.py` pass. Affected tests: **78 distinct green across 5
filtered runs (82 executions)**. Wire tests compiled, **NOT RUN**; `check-contracts.sh` **NOT
RUN**; runtime acceptance **NOT RUN**.

**Artifacts and gate.** Approved Core `0ab8fcb2…` predates this change; a new Core/test build
is required for the team1 re-run. No pins refreshed, no binary/tarball rebuilt. The run-6
result is unchanged: TCP 60 PASS / 2 FAIL (F-A, F-B), UDP **NOT RUN**, acceptance `ok: false`.
F-A's `guard_capture_source_present` stays red until Phase A/B validates the new build. The
separate egress diagnostic confirmed `kernel_payload_read_failed` 0 → 5 → 10
(`/tmp/opencode/team1-egress-diagnostic-20261205-b9aa232a/report.md`); it is diagnostic only
and no kernel fix, object, review, approval or runtime pass is claimed here.

**Next exact task.** Build the new Core/test artifact in the consolidated artifact task, then
run team1 Phase A (four UDS wire tests; assert `capture_source.instance_id == "guard-wire-test"`)
and Phase B (fresh stage; assert the durable Guard row's id equals the configured/persisted id),
followed by the two-case retest once F-B's separate kernel fix is ready. Do not mark F-A green
from source evidence.

---

## 24. Capture-fixes consolidated artifact integration — 2026-12-05 (review/build status only; runtime NOT RUN)

**Scope.** Artifact/pin integration of the approved kernel egress fix (delta
review #5) and the approved Core F-A identity source fix. Inputs:
`/tmp/opencode/kernel-egress-review-20261205/report.md`,
`/tmp/opencode/kernel-egress-fix-20261205/{report,review-package}.md`,
`/tmp/opencode/core-source-identity-review-20261205/report.md`,
`/tmp/opencode/core-identity-artifacts-20261205/{report.md,artifact-manifest.json}`.
Integration record: `/tmp/opencode/capture-fixes-integration-20261205/`. No
kernel/Core source edit, no proto/OpenAPI/migration/frontend change, no mode
enabled, no runtime, no Git write; the 237-entry dirty tree is preserved.

**Review status.**

- Kernel delta review #5: **APPROVE_COMPONENT_FOR_LOAD_TEST** for object
  `013e95e4…` (182 368 B), *component only*. It authorizes exactly one bounded
  Team1 `--phase load-only` verifier test of that hash; it is not verifier,
  capture, byte-integrity, UDP, `SIGKILL` or production acceptance.
- Core F-A identity review: **APPROVE** for the consolidated build + Team1
  validation (static/source only). The four temp-UDS wire tests remain
  **compiled, NOT RUN**.

**Artifacts (static identity; no binary executed here).**

| Item | Value |
|---|---|
| Kernel object (promoted) | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`, 182 368 B; sidecar `ca893c3d…` |
| Kernel Guard | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f`, 6 075 872 B, GLIBC 2.34; embeds the object at offset 495278 (`cmp` identical) |
| Core | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd`, 23 741 976 B, GLIBC 2.39 (reused reviewed build; no redundant LTO) |
| Core test binary | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed`, 484 423 872 B, GLIBC 2.39 |
| Probe v4 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`, 967 560 B, GLIBC 2.34, pin `013e95e4…` |
| Example config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33`, 4 498 B |
| Staged root | `$HOME/.guard-build/artifact/capture-fixes-20261205/` (`bin/`, `config/`, `guard-load-only/`, `testbin/`) |

The reviewed object bytes were promoted to
`target/generated/hydra-ebpf/guard-ebpf.o` + sidecar by the existing atomic
publication procedure (no rebuild). Historical copies of the replaced identities
(`ff02c40c…`, `7c49999e…`, `7e2214ba…`, `0ab8fcb2…`, `d57660d2…`) are preserved
under the integration directory; the obsolete FINAL tarball banner is unchanged.

**Static verification (all non-network; no listener/Hydra/capture/e2e/UDS/SSH/BPF).**

| Check | Result |
|---|---|
| Probe tests | **19 passed / 0**; old-object refusal was **RED** (18/1) before the pin refresh and **GREEN** after |
| Probe fmt / clippy | clean |
| Kernel host tests | **43 passed / 0** |
| `hydra-ebpf-common` ABI | **19 passed / 0** |
| `check-ebpf-b3.py` / `check-ebpf-copy.py` | pass (10 callsites ≥1; 128-byte fixed copy); non-vacuity controls per delta #5 |
| `test_shell.sh` | **166 checks pass** |
| `test_case_config.py` / `test_verify.py` | **15** / **18** passed |
| `test_load_report.py` | **16 tests / 67 checks** |
| `test_secret.py` / `selftest.py` | **2** / **4** passed |
| `embed_object.py` extract + `cmp` | one object, 182 368 B, identical to the candidate |
| Kernel fmt (current) | `rustfmt --check` empty, rc 0 (stale prior logs superseded) |
| Core identity 6 files / kernel 4 files | re-hashed unchanged |

Toolchain disclosure: host `rustc`/`cargo` 1.100.0; the repo-pinned 1.99.0 is
not active (`rustup` absent). The kernel object build used isolated
`nightly-2026-10-23` / `bpf-linker 0.13.0`. Builds were offline and sequential
with the kache wrapper disabled; no byte-reproducibility or clean-build claim is
derived from timing. The Guard build used a fresh isolated target; the object
hash remains path-sensitive (known N1).

**Runtime unchanged.** Run 6 still stands: TCP **60 PASS / 2 FAIL** (F-A, F-B),
UDP **NOT RUN**, acceptance `ok: false`. This integration does **not** mark F-A or
F-B green; no verifier load, TCX attach/chain, capture, byte integrity, UDP,
`SIGKILL`, saturation, mirroring, upgrade or production gate was run. The Guard
stale-epoch asymmetry remains pending, as do the other stages.

**Next exact task.** Independent review of this integration, then Team1 in order:
copy-only the hash-verified test binary and run the four wire tests; bounded
`--phase load-only` with object `013e95e4…`; then `--phase crash --transport tcp`
→ `udp` with capture/byte-integrity/crash gates. Stop at the first failure; no
self-approval of runtime.

---

## 25. Team1 runtime run 7 — integrated fixes: load-only PASS, wire 4/4, TCP PASS, UDP FAIL — 2026-12-05

**Authorization.** Standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721). No other host; nothing local. The credential was passed
only through the SSH tool's credential field and is absent from every file,
command, argv, environment, log and document. Host key pin
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** Independent integration review
`/tmp/opencode/capture-fixes-integration-review-20261205/report.md` (**APPROVE**
for exactly this bounded sequence) and the integration package. Artifacts
re-hashed on both ends: object `013e95e4…` (182 368 B), Guard `4438e6f0…`
(6 075 872 B, GLIBC 2.34), Core `89f41a8c…` (23 741 976 B, GLIBC 2.39), test
binary `1a02740d…` (484 423 872 B, GLIBC 2.39), probe v4 `6c1d94da…` (967 560 B,
GLIBC 2.34), config `705c8eda…`. Fresh stage
`/root/team1-run7-20261205-447f1307`; copy-only, no VM build; the obsolete FINAL
tarball was not used or repacked. Dirty checkout preserved (237 porcelain entries
before this task).

**Phase 1 — `--phase load-only`: PASS 33/33** (exit 0). First verifier PASS for
object `013e95e4…`: `guard-load-only/1 stage=ok`, `attached=false`,
`pinned=false`, `maps_created=4`, `verifier_accepts_both_programs` 2/2, no
residual programs/maps, all nine `production_*_unchanged` and
`no_stale_lab_mount` PASS. Lab `/root/hydra-guard-team1-20261205T121622Z-6a6f6a39`.

**Phase 2 — four UDS wire tests: PASS 4/4** on `1a02740d…`, each `1 passed`
(508 filtered), under the 2 GiB / 200 % scope with a short `TMPDIR`. The fresh and
resume tests assert `capture_source.instance_id == "guard-wire-test"`, so the
persisted Guard identity is proven at the wire layer.

**Phase 3a — TCP `--phase crash --transport tcp`: PASS 62/62** (exit 0, lab
`…T121758Z-78eacef6`). Both historical blockers fixed and measured:
`capture_source.instance_id = "guard-team1-78eacef6"` (non-empty, equal to the
Guard's advertised id), ACK 40, 20 messages (**10 C2S + 10 S2C**, 5 per direction
per client), byte-exact lengths with preview 128 cap and truthful truncation,
spool `durable_seq 40` = ACK = DB 40 records (predicted 40 vs the old 30).
Kernel counters: `payload_read_failed` **0** (was 0→10), `preview_truncated` 12
(6 per run, was 3), `reserve_failed` 0. Crash gates all PASS (ids 401/402,
`net_seen 1→0`, no pin, Core survived).

**Phase 3b — UDP `--phase crash --transport udp`: FAIL 61/1/0** (exit 1, lab
`…T121908Z-2dd36e8f`). `decoded_preview_and_coverage` fails:
`udp_len_127/128/129/200` false. Fixture round trip PASS (all six lengths
0/4/127/128/129/200 echoed exactly); Core stored only **16 messages (8 per
direction) with lengths 0, 4, 123, 1** per direction per run; kernel
`scope_matched` 24 (12 per run = 6 × 2 directions), `payload_read_failed` **0**,
`preview_truncated` 8 (4 per run), `reserve_failed` 0; no `capture_loss` rows.
The kernel therefore matched and submitted both directions yet Core persisted
four of six lengths with two wrong lengths — a **UDP-specific record length/count
discrepancy**, not the fixed TCP egress linearisation bug. Root cause **not
established**; separate task required. No retry, no workaround.

**Acceptance (machine-checked, no override).** Both status files, 62 rows each:
`ok: false`, exit 1 — TCP problems `[]`, UDP problems
`["gate decoded_preview_and_coverage is FAIL"]`, `both_cases_green: false`.
**NOT ACCEPTED.**

**Host invariance (independent, per phase).** Host mount digest
`8e303ff6…c685c` unchanged after every phase; `/run/netns` mount absent
throughout; netns 0; BPF 28/1/1/0 (`hid_jmp_table` only); qdisc unchanged;
production `hydra-core` 684 / `hydra-proxy` 683 unchanged, no `hydra-guard`;
listeners 31; iptables `dc7db177…` and nft `843395f2…` identical. Owned PIDs and
netns released; the empty `/run/netns` directory removed (`rmdir`, rc 0) and
`/tmp/run7w` removed; final digest equals baseline. Stage and three labs preserved.

**Not run / not claimed.** Guard stale-epoch/restart recovery, mirroring,
saturation/loss, upgrade in place, distinct-UID path, Core+Proxy/mixed smoke,
production readiness — all NOT RUN. Bounded slice only; not whole-product
completion.

**Deferred review minors (recorded, not fixed):** M-1…M-6 as listed by the
integration review (stale evidence hashes, contradictory pin line, manifest
self-exclusion, missing README Phase-A section, HANDOFF wording, missing exact
Guard-pin assertion).

**Next exact task.** Separate root-cause task for the UDP record length/count
discrepancy (datagram boundaries under GSO/GRO vs payload-length/offset
computation), then the two-case re-run on a fresh stage. Evidence:
`/tmp/opencode/team1-runtime-run7-20261205-447f1307/report.md` and
`docs/team1-guard-runtime-run7.md`.

---

## 26. Guard stale-epoch reviewed source — documentation prerequisite P1 — 2026-12-05 (docs only; runtime NOT RUN)

**Scope.** Documentation integration of the independently reviewed Guard stale-epoch source fix
(DECISIONS044 review-round-3 addendum). No source, test, artifact, pin, harness config, contract,
codegen, build or Git write. Files: `DECISIONS.md` (044 addendum + historical scoping of the old
"NOT fixed here" bullet), `docs/guard-shared-interfaces.md` (epoch-mismatch contract), this entry
and `docs/multi-backend-progress.md`. The 238-entry dirty tree was preserved.

**Inputs.** Implementer `/tmp/opencode/guard-stale-epoch-fix-20261205/report.md`; independent
review `/tmp/opencode/guard-stale-epoch-review-20261205/report.md` (**APPROVE — source-level**,
for a future Guard build and TB-02b only). Current reviewed bytes: `telemetry.rs`
`89dd4723…589fad7a`, `tests.rs` `d00d3e3e…bc5cdc6`; `control.rs`/`mod.rs` unchanged.

**Reviewed contract recorded.** A non-empty `spool_epoch_id` that differs from the current Guard
epoch is a capture-epoch change: the stream serves the **current** epoch from sequence 0 and
stamps every batch with it; the stale cursor is never resumed. Matching and empty epochs keep
their exact cursor semantics. ACK stays strict on the current epoch, so old-epoch data is never
ACKed as new; there is no silent merge/renumber. A new empty spool opens idle; Core learns the
new epoch from the first **delivered batch** (not `GetStatus`) and records the
`spool_epoch_change` reset then. That row's count is the reorder-window drop count and its range
is the fixed `1..1` marker, not a quantified old-epoch loss. `capture_source` remains one row per
`(backend_kind, epoch)` with the latest non-empty serving `instance_id` (round-2 addendum).

**Historical scoping, not erasure.** The earlier transport (§20/§21) and identity (§23) slices did
**not** fix the epoch asymmetry; their "separate follow-up / no restart recovery" statements are
retained as the truthful state of those slices. This pass records the follow-up as
**source-reviewed**, not as runtime-proven.

**Evidence boundary.** The fix is **not** in run-7 Guard `4438e6f0…` or the current pin. No
artifact was rebuilt, no Guard hash exists for a future build (unknown, not invented), and no
runtime/restart/upgrade/capture case was run. Normative artifacts remain Core `89f41a8c…` and
kernel object `013e95e4…`. Run-7's bounded facts stand: TCP `62/62` PASS, UDP `61 PASS / 1 FAIL`
(`decoded_preview_and_coverage`), acceptance `ok: false`.

**Gate effect.** Review finding **P1** (stale documentation) is closed, so the documentation
prerequisite for a future release/pin is met. Production release/pinning remains **blocked** pending
TB-02b (the bounded *test* pin is a separate, narrower approval — see §27):
same-epoch resume, new-epoch reset (one explicit loss row, no old-epoch ACK), empty-new-spool
idle/first-batch, Core restart, upgrade in place and host hygiene are all **NOT RUN**. Review
**P2** (missing empty-new-spool unit test) is deferred to a focused test/runtime case;
**P3/P6/P7** are accepted minors with no code change here. Review **P4** (the RED log ran a
slightly earlier revision of the new tests — huge-cursor panic at `tests.rs:830` versus the final
`:840`) and **P5** (the fix report's absolute "nothing staged" wording, when the index already had
9 pre-existing `R100` spool-extraction renames, and the tests patch adds **313** lines, not 298)
are recorded here as report corrections; the original fix report and raw logs were not edited
(different owner).

**Next exact task.** Parent-owned consolidated build, then TB-02b on team1 under operator
authorization. Do not mark restart recovery green from this docs pass or from unit tests alone.

## 27. Guard UDP + stale-epoch TEST-pin integration — 2026-12-05 (build/static only; runtime NOT RUN)

**Scope.** Build one kernel-feature Guard from the four reviewed Guard sources
(UDP datagram-boundary fix `flows/table.rs`/`flows/tests.rs`; stale-epoch fix
`grpc/telemetry.rs`/`grpc/tests.rs`), derive its actual identity, and refresh the
active Guard **TEST** pin (driver/README/acceptance/inventory). Inputs:
`/tmp/opencode/udp-datagram-review-20261205/report.md` (**APPROVE**, source),
`/tmp/opencode/guard-stale-epoch-review-20261205/report.md` (**APPROVE**, source),
`/tmp/opencode/guard-epoch-docs-20261205/report.md` (P1 doc prerequisite closed).
Integration record: `/tmp/opencode/udp-epoch-guard-integration-20261205/`. No
product source/test/kernel/Core/probe/config change, no proto/OpenAPI/migration/
frontend change, no runtime, no Git write; the 238-entry dirty tree and the 9
pre-existing staged renames are preserved.

**Reviewed source (re-hashed).** `flows/table.rs` `b9ebb8ea…`, `flows/tests.rs`
`1e83624b…`, `grpc/telemetry.rs` `89dd4723…`, `grpc/tests.rs` `d00d3e3e…`; all
four match the approved post-images exactly.

**New artifact (static identity; no binary executed here).** Guard
`6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd`, 6 075 760 B,
GLIBC 2.34; embeds kernel object `013e95e4…` (182 368 B at offset 495225, `cmp`
identical to the promoted object). Built `cargo build -p hydra-guard --features
kernel --release --locked --offline` in a fresh isolated target with kache
bypassed and zero network fetch. Core `89f41a8c…`, test binary `1a02740d…`,
probe v4 `6c1d94da…`, and config `705c8eda…` are **unchanged** (re-hashed, no
rebuild). Old Guard `4438e6f0…` is preserved immutable as historical, not
rejected.

**TEST pin vs release.** This pin is an **approved bounded-validation TEST
artifact** for the upcoming Team1 TCP/UDP crash validation. It is **not** a
production release approval. Production release remains **BLOCKED** on TB-02b
runtime. Staging the test artifact must not be read as production release
approval, and the earlier "release/pin blocked pending runtime" statement must
not circularly block staging this test artifact.

**Evidence boundary.** Run-7 facts stand unchanged: TCP `62/62` PASS, UDP
`61 PASS / 1 FAIL` (`decoded_preview_and_coverage`), acceptance `ok:false`. The
new Guard has **no runtime evidence**: TCP/UDP on the new Guard are **NOT RUN**,
and TB-02b restart/upgrade is **NOT RUN**. Report corrections carried here (the
original UDP owner report and raw logs were not rewritten): **257** pre-existing
+ **7** new = **264** tests (six defect-revealing RED tests + one prior-passing
truncation-prefix contract guard); coverage is **per-message at emission**, not
final flow aggregate; the `scope_changed` path uses `start_observed=false` for
UDP too (still non-definitive/partial). Other review minors are deferred.

**Next exact task.** Parent assigns an independent review of this integration,
then the Team1 TCP/UDP crash run on the new Guard, then a **separate** restart
gate (TB-02b). Do not claim a whole-release or runtime PASS from this build.

---

## 28. Team1 runtime run 8 — Guard `6f835ffa…`: TCP 62/62 PASS, UDP 62/62 PASS, acceptance `ok:true` — 2026-12-05

**Authorization.** Standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721). No other host; nothing local. The credential was passed only
through the SSH tool's credential field and is absent from every file, command, argv,
environment, log and document. Host key pin
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** `/tmp/opencode/udp-epoch-integration-review-20261205/report.md` (**APPROVE**
for this bounded TCP/UDP crash validation; M1–M9 deferred; runtime NOT RUN) and the
integration record `/tmp/opencode/udp-epoch-guard-integration-20261205/{report.md,
artifact-manifest.json}` (83 entries). Artifacts re-hashed on both ends: Guard
`6f835ffa…` (6 075 760 B, GLIBC 2.34), Core `89f41a8c…` (23 741 976, 2.39), test binary
`1a02740d…` (484 423 872, 2.39), probe v4 `6c1d94da…` (967 560, 2.34), config
`705c8eda…` (4 498), embedded object `013e95e4…` (182 368 B at offset 495 225). Fresh
stage `/root/team1-run8-20261205-74464eb9`, copy-only, no VM build. The concurrently
written `guard-lifecycle` harness was **not** present in the tree and was not run.

**Review M2 handled as instructed.** The driver's `DEFAULT_CORE_BIN` still resolves to
`capture-fixes-20261205`, so every artifact byte was staged and **all paths passed
explicitly** (`--core-bin`, `--guard-bin`, `--load-helper`, `--load-helper-sha256`);
nothing relied on a driver default or a build-host path.

**TCP `--phase crash --transport tcp`: PASS 62/62** (exit 0, lab
`…T131131Z-03c212cc`, ≈8.5 s). Cumulative load-only gates re-ran and PASS
(`013e95e4…`, 2/2). 20 messages (10 C2S + 10 S2C), 10 flows, 20 events, lengths
127/128/129/200/200 per direction per run, preview 128 cap with truthful truncation;
`capture_source.instance_id = "guard-team1-03c212cc"` (equal to the Guard's advertised
id), spool `durable_seq 40` = ACK 40, no loss; crash gates ids 413/414,
`sigkill_auto_detach` (`net_seen 1→0`), no pin, Core survived. **Identical to run 7 —
no regression.**

**UDP `--phase crash --transport udp`: PASS 62/62** (exit 0, lab
`…T131207Z-973d3d91`, ≈7.8 s). The run-7 failure is fixed: `udp_len_127/128/129/200`
now PASS alongside `udp_len_0/4`, `udp_preview_bound`, `udp_zero_flow_distinct`.
Measured **24 messages** (12 per direction), lengths `{0:4,4:4,127:4,128:4,129:4,200:4}`,
**3 flows**, `body_bytes_seen` equal to the exact sent length for all 24, preview
`min(len,128)`, truncation only for 129/200, coverage `partial` **per message**
(no flow-wide complete claim), `entire_parse` false. Identity
`capture_source.instance_id = "guard-team1-973d3d91"` = Guard `last-good`; spool
`durable_seq 27` = `acked_floor 27` = Core ACK 27; `holes_complete`; no loss rows.

**Prediction vs actual (honest).** Predicted 24 messages / 3 flows / 27 events.
Messages and flows match; the **27 durable/spool records** match at durable/ACK level
(**3 `flow_opened` + 24 message observations**), while `traffic_messages_zstd` holds
**24** rows and the persisted `traffic_events_zstd` table holds **19** rows (**3
`flow_opened` + 16 `capture_terminal`**). The 24 message observations are **16 final +
8 partial**; only final states write a lifecycle marker, so the 8 messages lacking a
terminal row are exactly the 8 partial-coverage datagrams (129 ×4, 200 ×4) — a `partial`
state is not a producer terminal state, and the message row is retained with its
coverage detail. No loss: every message row exists with the correct length, ACK equals
durable, `capture_loss` empty. The historical "27 events" prediction means *27
durable/semantic records*, not a SQL event-row count. *Correction 2026-12-05:* an earlier
revision of this entry said "27 = 3 `flow_opened` + 24 `capture_terminal`", mislabelling
the 24 message observations as terminal rows; corrected after the independent evidence
audit and re-proved from the preserved lab DB by read-only row export
(`/tmp/opencode/run8-accounting-correction-20261205/report.md`). No gate, artifact or
pass/fail result changed. Kernel counters were **not** collected this run (optional; it
would have required repeating the case solely for the counter); run-7's validated sampler
values are prior context only.

**Acceptance (machine-checked, no override).** Both status files, 62 rows each:
`ok: true`, exit 0 — `problems: []` for both, `required_gates_present`,
`required_gates_pass`, `both_cases_green`, `no_duplicate_cases` all true, one
ownership branch each.

**Host invariance (independent, before/after each case).** Host mount digest
`8e303ff6…c685c` unchanged every time; `/run/netns` mount absent throughout (empty
directory removed, rc 0); netns 0; BPF 28/1/1/0 (`hid_jmp_table` only); qdisc
unchanged; production `hydra-core` 684 / `hydra-proxy` 683 unchanged, no
`hydra-guard`; listeners 31; iptables `dc7db177…` and nft `843395f2…` identical.
Owned PIDs/netns released; final digest equals baseline. Stage and both labs preserved;
prior labs/stages untouched.

**Not run / not claimed.** TB-02b restart/upgrade (`guard_restart_same_epoch`,
`guard_restart_new_epoch`, `guard_restart_new_epoch_empty_spool`, `core_restart`,
`upgrade_in_place`), the `guard-lifecycle` harness, mirroring, saturation/loss,
distinct-UID path, Core+Proxy/mixed smoke, resource measurements, production readiness —
all NOT RUN. The Guard contains the stale-epoch fix, but the crash phase has no restart,
so no stale-epoch or recovery behaviour is exercised or claimed. Bounded slice only; not
whole-product completion, not a release approval. FINAL tarball neither used nor repacked.

**Deferred review minors (recorded, not fixed):** M1 stale post tracked-diff snapshot
(live `5d7b83eb…`, not `eb5316c8…`); M2 "consolidated" tree vs driver Core default /
load-report fixture path (mitigated by explicit paths + full staging); M3 residual
"current" labels; M4 help text calls the Guard SHA default a release hash; M5
`EMBEDDED_SHA256` wording; M6 toolchain 1.100.0 vs pinned 1.99.0; M7 `__pycache__`
hygiene; M8 stale-epoch approval scope vs the crash gate; M9 `test_shell.sh` does not
bind the pin to the staged artifact. UDP/epoch P2–P7 remain deferred.

**Next exact task.** TB-02b restart/upgrade runtime gate — separate task requiring the
reviewed lifecycle harness (another agent is writing it; not reviewed or run here) and
its own operator authorization. Evidence:
`/tmp/opencode/team1-runtime-run8-20261205-74464eb9/report.md` and
`docs/team1-guard-runtime-run8.md`.

## 29. Delivery scope amendment — Guard-only, no Proxy gates — 2026-12-05 (docs only; runtime NOT RUN)

**Authority.** Explicit user delivery amendment, quoted exactly: *"Proxy is deprecated, no proxy,
we capture via ebpf"*. Decision record: DECISIONS046. This narrows DECISIONS043 and
`docs/guard-first-work-plan.md` and supersedes the Core+Proxy default-pair assumptions for **this
delivery only**. No source, artifact, pin, contract, codegen, build, runtime, network, SSH, BPF or
Git write was made for this entry; the 239-entry dirty tree is preserved.

**What changes.**

- Supported pair: `hydra-core` + `hydra-guard` only. The only required two-process smoke is
  Core+Guard, and it is **CLOSED by run 8** — see G0 below and DECISIONS046 D9.
- Proxy **delivery** artifacts, build, deploy, acceptance and release gates leave the delivery
  checklist. The Proxy is not a Guard prerequisite and is not part of this delivery. Workspace
  compilation and static/contract compatibility checks of the preserved Proxy code remain allowed
  where the host already permits builds; they are preservation checks, not Proxy delivery gates,
  and they create no new dedicated Proxy testing requirement.
- Mixed Core+Proxy+Guard is out of delivery and is **not** claimed validated.

**What does not change.**

- Proxy code, `contracts/hydra/proxy/v1/proxy.proto` (field numbers), Proxy tests, docs, artifacts
  and every historical Core+Proxy result are preserved as-is; nothing is deleted or rewritten.
- Historical Core+Proxy results are labelled **out of delivery** — not re-scored, not a new PASS,
  not blockers; their thresholds are unchanged.
- Core remains the only SQLite owner; Guard stays independent with bounded local state; kernel
  observations stay bounded; OBSERVE plus diagnostic mirroring only; SHADOW/FAST/STRICT_RESPONSE
  stay unavailable and unadvertised; mirroring stays diagnostics-only, default-off and
  independently bounded.
- Local runtime remains forbidden (2026-12-01 restriction). Runtime evidence is produced only on
  the authorized team VMs.

**Runtime authorization for this session (narrow).** Local runtime remains forbidden (2026-12-01
restriction). The user's exact words for the second VM are *"You can also use team2 vm to parallel
test"*; applied narrowly for **this session only**, that plus the existing Team1 authorization
covers **Team1 and Team2 as target VMs** for **Guard-only** lab runtime work inside the delivery
target scope. It does not lift the local restriction, does not cover the gateway or ForcAD, does
not authorize any other host, and does not cover Proxy or mixed runtime gates. Recorded as the
user's quote plus the applied scope (DECISIONS046 D7).

**Production processes and services untouched.** On **Team1**, the run-8 observation of production
`hydra-core` 684 / `hydra-proxy` 683 (no `hydra-guard`) is a dated snapshot, not a permanent
current-state claim, and those processes must not be killed, restarted, reconfigured or attached
to. On **Team2** the 2026-12-05 preflight found **no Hydra state at all** (0 hydra units, 0
matching processes, 0 netns, no Hydra BPF/qdisc/firewall/pins), while eight existing Docker CTF
containers and their ~20 published listeners are live operator services and must be preserved
untouched. This scope change is **not** authorization to disrupt any process or service actually
present.

**Current Guard-only gate checklist (no *new* gate is promoted by this entry; G0 restates the
parent ruling and the prior run-8 evidence, DECISIONS046 D9).**

| # | Gate | Status | Evidence |
|---|---|---|---|
| G0 | **Core+Guard two-process smoke** (delivery-required; real Core control/startup with a validated one-service config, capture ingest/ACK + real Guard TCP/UDP capture, byte integrity, crash) | **CLOSED by run 8 — bounded** (closed by that prior run, not promoted here) | TCP 62/62 and UDP 62/62, acceptance `ok:true`, Guard `6f835ffa…`; `docs/team1-guard-runtime-run8.md`, §28, DECISIONS046 D9. Closes the smoke obligation only: not whole-product acceptance, auth/security review, or release/production readiness |
| G1 | Load-only verifier, object `013e95e4…` | PASS (bounded, runs 7–8) | `verifier_accepts_both_programs` 2/2 (run 8 re-run); 33/33 load-only (run 7) |
| G2 | TCX attach/chain, TCP and UDP | PASS (run 8) | ids 413/414 and 419/420 |
| G3 | Capture, byte integrity, preview/ACK, Core ingest — TCP | **PASS 62/62** (run 8, `ok:true`) | Guard `6f835ffa…`, 20 messages, ACK 40 |
| G4 | Capture, byte integrity, preview/ACK, Core ingest — UDP | **PASS 62/62** (run 8, `ok:true`) | 24 messages / 3 flows; 27 **durable/ACK records** = 3 `flow_opened` + 24 message observations, stored as **24 message rows** and **19 event rows** (16 `capture_terminal`); the 8 partial-coverage datagrams have no terminal row. Not 27 event rows |
| G5 | `SIGKILL` auto-detach, no pin, Core survives | PASS (runs 5–8) | `net_seen 1→0` |
| G6 | TB-02b restart/upgrade (`guard_restart_same_epoch`, `guard_restart_new_epoch`, `guard_restart_new_epoch_empty_spool`, `core_restart`, `upgrade_in_place`) | **PASS — bounded; five-case matrix `ok:true`** (reconciled 2026-12-06) | lifecycle run 5 case 5 accepted: 68 rows / 67 PASS / 1 pending NOT RUN (`host_hygiene_operator`); OLD `4438e6f0…`→NEW `6f835ffa…` with preserved epoch `d5576fa2…`; `docs/team1-guard-lifecycle-run5.md`, §33. **Boundary:** TCP **same epoch** only — no UDP, stale-epoch, restart-recovery, production-upgrade or release claim |
| G7 | Live mirroring — collector, archive, slow/full/disable, dedupe, no self-capture, **plus the `SPEC.md` §15 obligations that must hold before any future PASS**: never replay observed production requests, never submit observed secrets, credentials are references never logged or returned, sensitive content/flags/credentials masked by default, raw capture access audited | **PARTIAL — archive and Unix collector bounded PASS; remainder NOT RUN** (reconciled 2026-12-06; row re-checked against sources in the 2026-12-06 docs review) | M1 run 3: off 19/19, archive-tcp 31/31, archive-udp 31/31, `ok:true` (§35). M2 run 3: 20/36/36/26/22 = **140 PASS**, `ok:true` (§41), incl. lab `collector_slow_service_ok`. **Implemented + unit/component-proven:** dedupe window and recursive self-capture guard. **Runtime NOT RUN:** self-capture runtime scenario, production slow / full-queue pressure (M2 lab slow ≠ M3 queue pressure), production distinct-UID collector, all §15 secret/replay/credential obligations. **Real-path dedupe unreachable today** — the key includes a fresh `observation_id` minted per enqueue, so the window looks **inert in production: under review, not a confirmed bug, not waived, not fixed**; no injection/replay gate is invented. **Unsupported/future (not a new delivery gate):** HMAC/TLS collectors. **M3 counters:** `b70905c3…71ef51` = `APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST` (component/tool only); the harness has rounds 0–3 (216 pure test functions), round 2 returned **`REQUEST_CHANGES`**, round 3 is **awaiting independent review**, so executable readiness is partial/unverified and M3 has **no runtime and no measurement**. No waiver is claimed |
| G8 | Saturation / loss | **NOT RUN** (SAT-1, harness approved); SAT-2 `kernel_ring` and TB-RES `resource` UNAVAILABLE by design — deferred, **not waived** | SAT-1: `ed9a7d78…` **not restored** (offline rebuild differs; `rustc 1.100.0` absent); `9178105a…` **component-approved** (`1142a1f4…`) with handoff `f0af57df…`; harness round-4 pin **done**; identity record `e73ff881…` **approved** (`813db99a…`) and adopted, replacing the missing `3e1a6c0f…`; harness/join **round 7 = `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** (572 pure checks) with 2 residual non-blocking Important; **runtime NOT RUN**; `sat_loss_counters_monotonic` NOT RUN; no synthesized zero |
| G9 | Distinct-UID socket path | **BLOCKED on lab connectivity** (reconciled 2026-12-06) | run 5: 0 phases / 0 rows, `10.58.57.3` unreachable (§43); run 4: preflight 15/15 on the **15-row contract** then case TCP blocked by `/run` `noexec` (§42). Round-7 harness **APPROVE** is component-only and was never executed; run-4 preflight is not a UID case pass |
| G10 | Resource measurements (RAM/CPU on the 2 vCPU / 2 GiB target) | **NOT RUN** | — (no threshold invented here; report measured values when run) |
| G11 | Release bundle rebuilt/repacked from the current reviewed object | **NOT DONE** | FINAL tarball obsolete |
| G12 | Functional-phase commits | **pending** | dirty tree |

**Out of delivery (not blockers, not PASS).** R5/TB-06 — the **Core+Proxy** two-process smoke
decision/run, class C, required only if the Proxy pair is advertised and it is not advertised in
this delivery — is out of delivery; its Team2 attempt is BLOCKED on artifact provenance. It is a
*different pair* from the run-8 Core+Guard smoke closed in G0 and is not part of that closure.
Also out of delivery: Proxy Gate 3 latency (historical r12 39.058 s FAIL, r13/r14 UNMEASURED);
Proxy release repack; mixed three-process ownership proof; any Proxy performance or visibility gate.
These stay recorded and unchanged, and their absence is not evidence of success.

**Next exact task (as of this 2026-12-05 entry).** TB-02b restart/upgrade runtime gate, Guard-only,
on the authorized team VMs, with the reviewed lifecycle harness. Evidence for the current baseline:
`docs/team1-guard-runtime-run8.md` and
`/tmp/opencode/team1-runtime-run8-20261205-74464eb9/report.md`.
*Superseded 2026-12-06 (twice: readiness reconciliation, then status consolidation). TB-02b is now
bounded PASS (G6, §33). The current next tasks are **SAT-1** — its probe re-pin and identity list
are done (component-approved `9178105a…`, approved record `e73ff881…`) and the harness/join is
`APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`, so only the operator-restored lab route and the run itself
remain — **TB-05 distinct-UID** after that same route restore (run-5 diagnostics also saw
neighbours `.1/.2/.4` DOWN; Team1 has not been re-checked since, so no connectivity is claimed
either way), and **M3 mirror counters** once the round-3 harness is reviewed and given a runtime
adapter. The probe itself is already component-approved. No runtime, counter or release claim
follows from this pointer; see [`docs/DELIVERY_STATUS.md`](docs/DELIVERY_STATUS.md) and the
2026-12-06 notices at the top of this file.*

---

## 29. Team1 Guard lifecycle run 1 — case 1 green in substance, BLOCKED by a harness duplicate-gate defect — 2026-12-05

**Authorization.** Standing explicit user authorization for Team1 (`10.58.57.1`), Guard/eBPF
only, no Proxy. No other host; nothing local. The credential was passed only through the SSH
tool's credential field and is absent from every file, command, argv, environment and log.
Host key pin `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round2.md`
(**APPROVE** the bounded 4 cases; runtime NOT RUN) and
`/tmp/opencode/guard-lifecycle-harness-20261205/fix-round2/{fix-report,fix-review-package}.md`.
Prerequisite met: run-8 TCP and UDP each 62/62 PASS. Staged harness re-hashed on both ends:
`driver.sh 0c0037d0…`, `lifecycle_lib.sh 92de8248…`, `cases.sh b8deaf80…`,
`lifecycle.py 1e39a4e5…`, `test_lifecycle.py f28e52b5…`, `README.md fc387eb5…`,
`test_shell.sh 9c34b25c…`, helper `6c1d94da…`; Guard `6f835ffa…`, Core `89f41a8c…`,
config `705c8eda…`, manifest `34e1d019…`. Local suites reproduced 114 shell checks / 81
Python tests. Layout had to be sibling to `guard-team1` (`driver.sh:44` resolves
`$SCRIPT_DIR/../guard-team1`). A separate `scope=guard-lifecycle` attestation was created at
`/root/guard-lifecycle-scope.txt` (`0600 root:root`) and accepted.

**Case 1 `guard_restart_same_epoch` — executed, substantively green.** Lab
`/root/hydra-guard-lifecycle-20261205T143919Z-c1`, exit 3, `PASS=65 FAIL=0 NOT_RUN=1`,
66 rows, **65 distinct required gates all PASS**: same epoch `b7c39ca9…` preserved,
`instance_id` `guard-team1-08c7e81c` preserved, durable 0→40, ACK 20→40, applied revision
1/1, resume from committed cursor with 0 duplicate rows, no epoch-change loss, single
`capture_source` row, object `013e95e4…`, observe-only, Guard restarted with an owned fresh
PID (1817813), Core survived, fixture round trip PASS. API after: durable 40 / acked 40 /
`degraded true` with `kernel_preview_truncated 6` + `kernel_unsupported_shape 3` (expected).

**BLOCKER — duplicate required gate.** Machine acceptance returns `ok:false` with exactly
`gate no_unowned_lab_process recorded 2 times (expected exactly once)`. Root cause is a
deterministic contract/producer ordering defect in the reviewed harness:
`no_unowned_lab_process` is a **lifecycle**-phase gate in `COMMON_SHELL_CONTRACT`, but
`driver.sh:417` runs `lifecycle_fill_missing_not_run "lifecycle"` **before** the only
producer, `lifecycle_no_unowned_lab_process()` (`driver.sh:421`), which hard-codes
`record lifecycle`. The filler therefore writes `NOT RUN` and the producer then writes
`PASS` — two rows for one gate. `POSTFLIGHT_GATES` does not contain the gate, so no
alternative phase absorbs it. The ordering is unconditional, so **all five cases** are
affected and none can reach `ok:true`. No harness edit, no `status.tsv` edit and no retry
were made. Suggested owner fix (not applied): move the producer call before the fill, or
record it under `postflight` and add it to `POSTFLIGHT_GATES`.

**Secondary finding — `host_hygiene_operator` ordering.** The gate compares the two digests
**at driver start** (`lifecycle_lib.sh:1024-1035`), yet the README asks for a measurement
immediately before and after the case, so a truthful after value cannot exist at argv time in
one pass. Handled without fabrication: measured before, supplied for both flags, then measured
again and verified equality — raw before and after are byte-identical,
`54d1b6dfadb54de96b286b3a29359ec4d9cba540f5220de260c8d4f069fb192e`, 185 lines each, `diff`
empty. The recorded PASS is therefore verified true, and raw outputs (not a summary) are
preserved, addressing the run-8 audit's evidence-quality limit.

**Host state.** Host mount digest `8e303ff6…c685c` unchanged; `/run/netns` absent before, empty
dir after, removed (`rmdir` rc 0); netns 0; BPF 28/1/1/0; qdisc unchanged; production
`hydra-core` 684 / `hydra-proxy` 683 unchanged, no `hydra-guard`; listeners 31; iptables
`dc7db177…` and nft `843395f2…` identical. Driver reported `owned_resources_released`,
`netns_dir_cleanup`, `no_stale_lab_mount` and all nine `production_*_unchanged` PASS. Stage,
lab and scope file preserved; prior run-4…run-8 labs untouched.

**Case matrix.** 1 EXECUTED (65/65 gates PASS, acceptance `ok:false` on the duplicate);
2, 3, 4 **NOT RUN** (stopped after the harness defect); 5 `upgrade_in_place` **NOT RUN** (no
distinct approved old/new pair). No restart-recovery, upgrade, mirroring, saturation/loss,
distinct-UID, mixed Core+Proxy or production-readiness claim; no release claim.

**Next exact task.** Harness owner fixes the `no_unowned_lab_process` double-record and the
`host_hygiene` after-digest ordering; scoped re-review; then a fresh serial run of cases 1–4.
Evidence: `/tmp/opencode/team1-lifecycle-run1-20261205-0b2d0077/report.md` and
`docs/team1-guard-lifecycle-run1.md`.

---

## 30. Team1 Guard lifecycle run 2 — cases 1–3 accepted, case 4 blocked by a harness spool-reader defect — 2026-12-05

**Authorization.** Standing explicit user authorization for Team1 (`10.58.57.1`), Guard/eBPF
only, no Proxy. No other host; nothing local. The credential was passed only through the SSH
tool's credential field and is absent from every file, command, argv, environment and log.
Host key pin `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round3.md`
(**APPROVE** bounded cases 1–4; F1 duplicate-gate and F2 two-phase host attestation verified
fixed; C1/I1/I2 unchanged; runtime NOT RUN) plus the round-3 fix package. Staged harness
re-hashed on both ends and equal to the accepted round-3 hashes: `driver.sh 7551e1a2…`,
`lifecycle_lib.sh 1c329250…`, `lifecycle.py 9896fb55…`, `test_lifecycle.py b30d17c3…`,
`test_shell.sh b9700dbe…`, `README.md da6923e4…`, `cases.sh b8deaf80…` (unchanged). Artifacts
unchanged: Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, probe v4 `6c1d94da…`,
config `705c8eda…`, manifest `34e1d019…`. Local suites reproduced 124 shell checks / 96 Python
tests. On the VM the removed `--host-*-digest` flags are refused (rc=2), `host_hygiene_operator`
is a pending lifecycle gate and `no_unowned_lab_process` is postflight-only — F1/F2 confirmed
live.

**Cases 1–3: accepted.** Each ran in a fresh lab inside the 2 GiB / 200 % scope, driver exit
**3** (the documented pending host attestation only, no other FAIL/NOT RUN/duplicate), then
`lifecycle.py finalize` (raw status bound by sha256, before/after evidence hashes and mtimes,
source identity) and `acceptance --attestation` returned **`ok:true`**:
- `guard_restart_same_epoch` — 64 PASS / 1 NOT RUN (host); epoch `8e3e7ad4…` preserved,
  instance preserved, durable 0→40, ACK 20→40, applied 1/1, resume at committed cursor with
  0 duplicate rows, no epoch-change loss, single `capture_source`.
- `guard_restart_new_epoch` — 66 PASS / 1 NOT RUN; E1 `bd1f3555…` → E2 `fc325a48…`, first new
  sequence **1**, **exactly one `spool_epoch_change`** marker (range 1..1, presence/range only),
  **old epoch not ACKed** (20→20), one source row per epoch, no silent merge.
- `guard_restart_new_epoch_empty_spool` — 65 PASS / 1 NOT RUN; bounded 10 s / 21-sample idle
  with **no error, no premature ACK, no reset row**, then first batch seq 1 with the reset row
  present; old epoch not ACKed.

**Case 4 `core_restart`: FAIL — harness defect, not product.** Driver exit 1, 46 PASS /
**1 FAIL** / 16 NOT RUN. `core_stopped_clean` PASS, then `core_restarted` FAIL "Guard
durable_sequence did not advance while Core was down". The product was correct:
`spool/state.json` showed `durable_seq 40 / acked_floor 20 / holes_complete`, the
during-Core-down client echoed 5/5 exchanges exactly, and ACK correctly stayed at 20. Root
cause: `lifecycle_lib.sh:813-823` `lifecycle_spool_durable` reads `data.get("durable_seq")` at
the **top level**, but the real file nests it under `state` (`lifecycle.py:2089` reads it
correctly). A read-only replay returns **0** instead of **40**, so `lifecycle_wait_spool_durable`
(needs `> 0`) always times out at 60 s. The helper is used **only** by `case_core_restart`
(`cases.sh:424,432`), which is why cases 1–3 were unaffected. Not fixed here; no attestation was
produced for case 4 because that would misrepresent a real FAIL.

**Matrix.** `ok:false` over the four supported cases: three green, `core_restart` not green
(real FAIL + missing attestation), `upgrade_in_place` `covered:false` — **NOT RUN**, no distinct
approved old/new pair (the historical `4438e6f0…` is not automatically an approved upgrade pair).

**Host evidence and cleanup.** Raw host snapshots outside the lab namespace before and after each
case with a deterministic counter-normalised script plus paired raw audit files: normalised digest
`63b1f9c1261d7f45…` identical for every case; mount digest `8e303ff6…` unchanged; `/run/netns`
mount absent and its empty directory recorded per stage then removed (baseline none); netns 0;
BPF 28/1/1/0; qdisc unchanged; production `hydra-core` 684 / `hydra-proxy` 683 unchanged, no
`hydra-guard`; listeners 31; iptables/nft identical; Docker 8. Every case reported
`owned_resources_released`, `netns_dir_cleanup`, `no_unowned_lab_process`, `no_stale_lab_mount`
and all nine `production_*_unchanged` PASS. Run-1 and all prior run-4…run-8 labs untouched.

**Not run / not claimed.** Restart-recovery beyond these cases, upgrade, mirroring,
saturation/loss, distinct-UID, resource/soak, mixed Core+Proxy and production readiness are
**NOT RUN**. Bounded lifecycle slice only — not whole-product completion, not a release approval.

**Next exact task.** Harness owner fixes `lifecycle_spool_durable` to read `state.durable_seq`
(matching `lifecycle.py:2089`) and adds a shell regression test on the real nested schema; scoped
re-review; then a fresh `core_restart` run with its own attestation and a complete four-case
matrix. Evidence: `/tmp/opencode/team1-lifecycle-run2-20261205-5654a2b3/report.md` and
`docs/team1-guard-lifecycle-run2.md`.

---

## 31. Team1 Guard lifecycle run 3 — fresh `core_restart` accepted; four supported cases green — 2026-12-05

**Authorization.** Standing explicit user authorization for Team1 (`10.58.57.1`), Guard/eBPF
only, no Proxy. No other host; nothing local. The credential was passed only through the SSH
tool's credential field and is absent from every file, command, argv, environment and log.
Host key pin `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round4.md`
(**APPROVE** a fresh `core_restart` plus reuse of the accepted run-2 cases 1–3 in a four-case
matrix; case 5 stays NOT RUN) and the round-4 fix package. Staged harness re-hashed both ends
and equal to the accepted round-4 post-hashes: `driver.sh 7551e1a2…` (unchanged),
`lifecycle_lib.sh 7dd94353…`, `cases.sh d01bae77…`, `lifecycle.py 14eb132c…`,
`test_lifecycle.py d06cb379…`, `test_shell.sh d20a807d…`, `README.md 924b5a60…`. Artifacts
unchanged: Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, probe `6c1d94da…`, config
`705c8eda…`, manifest `34e1d019…`. Local suites reproduced **148 shell checks / 107 Python
tests**. The round-4 readers return the real nested envelope values from the preserved run-2
case-4 spool file (`durable_seq 40`, `acked_floor 20`); the removed `--host-*-digest` flags are
still refused (rc=2).

**Fresh `core_restart` (case 4): PASS.** Lab `/root/hydra-guard-lifecycle-20261205T153330Z-c4`,
fresh, serial, 2 GiB / 200 % scope, `scope=guard-lifecycle` attestation, driver exit **3**
(pending host gate only). Raw status **63 rows: 62 PASS / 0 FAIL / 1 NOT RUN**, no duplicate
gates, only preflight/lifecycle/postflight. `core_stopped_clean`, `core_pid_replaced_owned`
(1847803 → 1848210), `core_restarted` (Guard reattached, epoch `6583849f…`),
`guard_survives_core_restart`, `fixture_round_trip_after_core_restart`,
`core_restart_persisted_epoch`, `core_restart_resume_from_committed_cursor` (ack_floor 20,
max 20→60, rows ≤ ack 10→10), `core_restart_no_duplicate_rows` (0/0),
`core_restart_ack_advances` (20→60), `core_restart_no_epoch_change` (0 reset rows),
**`capture_continued_while_core_down` (spool durable 20→40 — the exact run-2 blocker)**,
`core_restart_no_loss` (0), `core_restart_identity_matches` — all PASS. During-Core-down
client 5/5 exact exchanges; spool ended nested `durable_seq 60 / acked_floor 60`; API before
`durable 0/acked 0`, after `durable 40/acked 20`, same epoch. Finalize PASS with the full
round-4 source identity (9 files incl. the manifest and host-snapshot script), raw status
sha256 `ebb2c559…` bound; **acceptance `ok:true`, exit 0, `problems: []`**.

**Host evidence.** Raw snapshots outside the lab namespace before and after: normalised digest
`63b1f9c1261d7f45…` identical (`diff` empty); mount digest `8e303ff6…` unchanged; `/run/netns`
absent → empty dir → removed (recorded per stage); netns 0; BPF 28/1/1/0; qdisc unchanged;
production `hydra-core` 684 / `hydra-proxy` 683 unchanged, no `hydra-guard`; listeners 31;
iptables/nft identical; Docker 8; 0 lab processes. Driver reported `owned_resources_released`,
`netns_dir_cleanup`, `no_unowned_lab_process`, `no_stale_lab_mount` and all nine
`production_*_unchanged` PASS.

**Four-case matrix (run-2 originals + fresh case 4).** `core_restart`,
`guard_restart_new_epoch`, `guard_restart_new_epoch_empty_spool` and
`guard_restart_same_epoch` are all `covered:true, green:true, problems:[]`; each per-case
acceptance is `ok:true` (65/67/66/63 rows). Run-2 cases 1–3 were **not re-run** and their
original raw statuses and attestations were **not modified**. `upgrade_in_place` is
`covered:false, not_run:true` (no distinct approved old/new pair). The harness's aggregate
`matrix.ok` is `false` **solely** because case 5 is uncovered — `matrix()` requires all five
green by design (its own tests `test_matrix_never_assumes_a_missing_case` /
`test_matrix_is_green_only_when_all_five_cases_are_green` assert this). No matrix relaxation
and no harness edit were applied to force a green.

**Not run / not claimed.** Mirroring, saturation/loss, distinct-UID, resource/soak, release
bundle, actual upgrade and production readiness remain **NOT RUN**. Bounded lifecycle slice
only — not whole-product completion, not a release approval.

**Next exact task.** `upgrade_in_place` requires a distinct approved old→new Guard pair with an
approved manifest (the historical `4438e6f0…` is not automatically such a pair) and its own
review; only then can the five-case matrix reach `ok:true`. Evidence:
`/tmp/opencode/team1-lifecycle-run3-20261205-4e0b5291/report.md` and
`docs/team1-guard-lifecycle-run3.md`.

## 32. Team2 Guard mirror M1 run 1 — preflight PASS, `mirror-off` BLOCKED at Core login by a harness token-file defect — 2026-12-05

**Team2-only, Guard-only, bounded.** Explicit user authorization *"You can also use team2 vm
to parallel test"*; no Proxy artifact/build/test/deploy and no product/pin/config change.
Input: independent re-review **APPROVE** for the three-case Team2 M1 archive run
(`/tmp/opencode/guard-mirror-review-20261205/scoped-rereview-round2.md`) and harness fix
round 2. Report: `docs/team2-guard-mirror-run1.md`; evidence
`/tmp/opencode/team2-mirror-run1-20261205-1555-7c4a/`.

- **Integrity (both ends).** 15/15 harness files match `manifest-post-fix.txt`; 21/21 product
  source refs unchanged (0 drift); stage tar `a2f0ac4e…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B) identical both ends; VM has no
  Rust toolchain (copy-only).
- **Fresh Team2 preflight.** Owns `10.58.57.3`, **not** `10.58.57.1`; Ubuntu 24.04.2, kernel
  `6.8.0-149`, glibc **2.39**; 2 vCPU, 3 915 MiB, 0 swap, `MemAvailable` 2 764 MiB, 18 G free;
  all required tools; cgroup2; `10.213.77.0/30` free; 8 Docker containers, 20 listeners; 0
  Hydra units/processes; 0 netns; 0 BPF pins. Private `/root/guard-mirror-scope.txt` (`root 600`,
  `scope=guard-mirror team=team2 address=10.58.57.3 vmid=722 authorized=yes`).
- **Driver `preflight`: PASS** (rc 0, 10/10; `memory.max=2147483648`, `cpu.max=200000 100000`,
  `MemorySwapMax=0`).
- **`mirror-off`: FAILED at Core login** before any gate-producing traffic. Report 19 rows =
  **14 PASS / 1 FAIL / 4 NOT RUN** (FAIL `mirror_lab_removed` = lab kept on failure by design;
  NOT RUN `mirror_no_engine`, `mirror_no_archive_root`, `mirror_status_not_applied`,
  `mirror_service_bytes_identical`).
- **Cause (harness, not product).** `mirror_api.py:569` writes
  `{"access_token":"<jwt>"}` to `--token-out`; `read_token_file` (`:439-450`) returns raw text;
  consumers (`:573`) send `Bearer <raw text>` → `ValueError: Invalid header value`. Login and
  user creation succeeded; Core API was ready; Guard captured from the startup snapshot. Pure
  tests only ever write a **raw** token, so the writer/reader mismatch is uncovered.
- **Secondary.** The header `ValueError` echoed the short-lived JWT into `logs/me.log`,
  violating the harness "token never in a log" contract. Collected evidence was sanitized; the
  raw on-host log is secret-bearing until the harness redacts it.
- **Acceptance.** `mirror_acceptance.py --phase archive <off>/status.tsv` → **`ok:false`, exit
  1** (NOT RUN/FAIL rows + missing tcp/udp cases). No bindings (failed before
  `write_run_bindings`). No M1 gate is PASS.
- **Host/cleanup.** Independent host snapshots (host init mount namespace) before/after each
  phase are **identical to baseline**; all 10 `host_*_unchanged` PASS. Owned lab removed with
  reviewed semantics; 0 labs, 0 netns, 0 Hydra processes; stage and evidence retained.
- **Not run.** `mirror-archive-tcp`, `mirror-archive-udp`, acceptance, M2 collector, M3
  saturation/counters, dedupe, HMAC/TLS, distinct-UID, resources, upgrade, production readiness.
  No whole-mirror or release approval.
- **Next exact task.** Reviewed harness **fix round 3**: make the token writer/reader agree
  (raw token, or parse the JSON), redact the JWT from error text before logging, and add a
  producer-shaped `login`→`me`→`status` test asserting `Authorization: Bearer <raw token>` plus
  a log-redaction test. Re-review, re-issue the manifest, then re-run the same three cases on
  Team2. Do not patch the staged harness in place.

---

## 32. Team1 Guard lifecycle run 4 — case 5 `upgrade_in_place`: BLOCKED by a harness cross-source gate defect — 2026-12-05

**Authorization.** Standing explicit user authorization for Team1 (`10.58.57.1`), Guard/eBPF
only, no Proxy. No other host; nothing local. The credential was passed only through the SSH
tool's credential field and is absent from every file, command, argv, environment and log.
Host key pin `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round5.md`
(**APPROVE** a bounded fresh `upgrade_in_place`), `/tmp/opencode/guard-upgrade-compatibility-review-20261205/`
(`APPROVE_PAIR_FOR_BOUNDED_UPGRADE_TEST`, pair manifest `3e1a6c0f…`) and the round-5 fix
package. Staged harness re-hashed both ends and equal to the accepted round-5 post-hashes:
`driver.sh 6ee091b0…`, `cases.sh ae16b5ce…`, `lifecycle.py 9f8b1469…`,
`test_lifecycle.py 184381c5…`, `README.md 5ca64436…`, `lifecycle_lib.sh 7dd94353…` and
`test_shell.sh d20a807d…` unchanged. 148 shell checks / 127 Python tests reproduced.

**Exact pair.** OLD `4438e6f0…` 6 075 872 B BuildID `262ea302…` → NEW `6f835ffa…` 6 075 760 B
BuildID `e729f84e…`; both GLIBC 2.34, both embedding `013e95e4…` (182 368). Core `89f41a8c…`,
kernel object `013e95e4…`, probe `6c1d94da…`, config `705c8eda…` unchanged. The historical
`0444` artifact was **never chmod'd**; an owned `0755` copy was staged beside `artifact/config/`
so the driver's `$(dirname old)/../config/guard.example.toml` resolves (`guard_example_config`
PASS).

**Case 5 result: 68 rows — 66 PASS / 1 FAIL / 1 NOT RUN** (lab
`/root/hydra-guard-lifecycle-20261205T161158Z-c5`, driver exit 1). The upgrade itself was
correct on every substantive gate: new binary verified, old Guard stopped cleanly, new Guard on
a fresh owned pid, **preserved epoch `659724ae…` and instance**, applied 1→1, Core survived,
fixture round trip exact, staged identity unchanged, `upgrade_capture_works` (events 10→20),
no `spool_epoch_change`, `upgrade_no_duplicate_rows` (20/20 events, 20/20 messages, dups 0),
`upgrade_no_extra_loss` (0 rows), `bad_config_refused` (check_rc=1 run_rc=1, socket preserved,
live Guard alive) and `bad_config_rollback_state_preserved`. DB after-snapshot: single epoch,
`capture_loss: []`, `events 20 / flows 10 / messages 20`; spool `durable_seq 40 /
resolved_through 40 / acked_floor 40 / holes_complete`.

**The single FAIL is a harness cross-source defect.** `upgrade_ack_advances_within_durable`
compares the **Core DB ACK (40)** from `capture_ack` against the **Guard REST cached
`durable_sequence` (20)** from `/api/v1/system/guard`, so it reported "ack exceeds the durable
watermark". The same after-snapshot's `spool.state.durable_seq` is **40**, so the truthful
invariant holds like-for-like (DB 40 ≤ 40; API 20 ≤ 20). `wait-upgrade.json` shows the API
cache only reaching durable 20 / acked 20 while the DB had committed ack 40 — Core serves that
view on a ≈2 s reconcile tick and `lifecycle_wait_ack` waits on the DB ACK, not the cache.
Not fixed here; no gate weakening.

**No attestation fabricated.** `finalize` was deliberately **not** run for a failing status.
Read-only verdicts: `acceptance` → `ok:false` (`gate upgrade_ack_advances_within_durable is
FAIL` + attestation missing); five-case matrix (run-2 cases 1–3 originals + run-3 case 4
original + this case 5, original paths/mtimes) → the four earlier cases **green** with
`problems: []`, `upgrade_in_place` not green, `matrix.ok:false`. No old status or attestation
was copied, edited or recomputed.

**Host hygiene.** Host normalised digest `63b1f9c1261d7f45…` identical before, post-driver and
after (`diff` empty); mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir →
removed (recorded per stage); netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core`
684 / `hydra-proxy` 683 read fresh and untouched, no `hydra-guard`; iptables/nft identical;
Docker 8; 0 lab processes. No production binary or unit was upgraded (lab-side copies only).
Failure lab and raw `status.tsv` (sha256 `07a81522…`) preserved unmodified.

**Not run / not claimed.** No actual-upgrade PASS, restart-recovery, release or whole-product
approval. Mirroring (blocked on auth), collector, saturation/loss, distinct-UID, resources/soak,
bundle and production readiness remain **NOT RUN**.

**Next exact task.** Harness owner makes `upgrade_ack_advances_within_durable` compare
like-for-like sources (DB `capture_ack` vs the spool/DB `durable_seq` already in `after_db`),
with a regression test reproducing the `ack=40 / api-durable=20 / spool-durable=40` shape; then
scoped re-review and a fresh case-5 run with its own attestation and the five-case matrix.
Evidence: `/tmp/opencode/team1-lifecycle-run4-20261205-e02c0eba/report.md` and
`docs/team1-guard-lifecycle-run4.md`.

---

## 33. Team1 Guard lifecycle run 5 — case 5 `upgrade_in_place` ACCEPTED after the round-6 watermark fix — 2026-12-05

**Authorization.** Standing explicit user authorization for Team1 (`10.58.57.1`), Guard/eBPF
only, no Proxy. No other host; nothing local. The credential was passed only through the SSH
tool's credential field and is absent from every file, command, argv, environment and log. Host
key pin `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` matched.

**Inputs.** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round6.md`
(**APPROVE** a fresh bounded `upgrade_in_place`), the round-6 fix package
(`fix-round6`: same-source ACK/durable gate) and the pair review
(`APPROVE_PAIR_FOR_BOUNDED_UPGRADE_TEST`, manifest `3e1a6c0f…`). Staged harness re-hashed both
ends: `driver.sh 6ee091b0…`, `lifecycle_lib.sh 7dd94353…`, `cases.sh ae16b5ce…` (unchanged),
`lifecycle.py 99a50d84…`, `test_lifecycle.py a8aeba5c…`, `README.md 58fd971c…` (round-6 post),
`test_shell.sh d20a807d…` (unchanged), helper `6c1d94da…`. 148 shell checks / 136 Python tests
reproduced.

**Exact pair.** OLD `4438e6f0…` 6 075 872 B BuildID `262ea302…` → NEW `6f835ffa…` 6 075 760 B
BuildID `e729f84e…`; both GLIBC 2.34, both embedding `013e95e4…` (182 368). Core `89f41a8c…`,
kernel object `013e95e4…`, probe `6c1d94da…`, config `705c8eda…`, pair manifest `3e1a6c0f…`
(`0444` copy) and artifact manifest `34e1d019…` unchanged. The historical `0444` artifact was
**never chmod'd**; an owned `0755` copy was staged beside `artifact/config/` so
`guard_example_config` resolves.

**Case 5 result: 68 rows — 67 PASS / 0 FAIL / 1 pending NOT RUN** (lab
`/root/hydra-guard-lifecycle-20261205T163413Z-c5`, driver exit 3, 9 s). Raw status SHA-256
`788d450f…`, 14 preflight / 41 lifecycle / 13 postflight, no duplicates or stray gates. The
fixed gate reported `db_ack_before=20 db_ack_after=40 spool_durable=40` (epoch `d5576fa2…`) →
**PASS**, with the cached REST pair (`api_ack=40 api_durable=40`) as a diagnostic only. Upgrade
semantics all PASS: new binary verified, old Guard stopped cleanly (pid 1874311), new Guard on a
fresh owned pid 1874600, **preserved epoch `d5576fa2…` and instance `guard-team1-daa238bb`**,
applied 1→1, Core survived, exact fixture round trip, staged identity unchanged,
`upgrade_capture_works` (events 10→20), no `spool_epoch_change`, no duplicate rows (20/20 events,
20/20 messages), no extra loss, bad config refused (`check_rc=1 run_rc=1`, socket preserved,
live Guard alive) with state preserved. DB after-snapshot: single epoch, `capture_loss: []`,
`events 20 / flows 10 / messages 20`; spool `durable_seq 40 / acked_floor 40 / holes_complete`.

**Finalize / acceptance / matrix.** `finalize` bound the immutable raw status (`788d450f…`), both
host digests (`63b1f9c1…`) and 12 source-identity files (7 harness files + `guard-load-only` +
approved pair manifest `3e1a6c0f…` + artifact manifest `34e1d019…` + `host-snapshot.sh` +
`netns-dir-state.sh`) → **PASS**. `acceptance --case upgrade_in_place` → **`ok:true`,
`problems: []`**. Five-case matrix with the original accepted statuses/mtimes and each case's own
attestation (run-2 cases 1–3, run-3 case 4, fresh run-5 case 5) → **`matrix.ok = true`**, all five
green, `problems: []`. Run-4's failing status (`07a81522…`) was not used, edited or
reinterpreted.

**Host hygiene.** Host normalised digest `63b1f9c1261d7f45…` identical before, post-driver and
after (`diff` empty); mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir (0
entries) → removed → absent, all stages recorded; netns 0; BPF 28/1/1/0; qdisc unchanged;
production `hydra-core` 684 / `hydra-proxy` 683 read fresh and untouched, no `hydra-guard`;
iptables/nft identical; Docker 8; 0 lab processes. No production binary or unit upgraded
(lab-side copies only). Host-after evidence postdates the raw status.

**Not run / not claimed.** Bounded **TCP same-epoch** upgrade only; no UDP or stale-epoch claim.
No production upgrade, restart-recovery, release or whole-product approval. Mirroring (blocked on
auth), collector, saturation/loss, distinct-UID, resources/soak, bundle and production readiness
remain **NOT RUN**.

Evidence: `/tmp/opencode/team1-lifecycle-run5-20261205-906d5717/report.md` and
`docs/team1-guard-lifecycle-run5.md`.

## 34. Team2 Guard mirror M1 run 2 — `mirror-off` PASS 19/19, `mirror-archive-tcp` BLOCKED by a lagging Core projection — 2026-12-05

**Team2-only, Guard-only, bounded rerun** after the approved auth/security fix (round 4).
Explicit user authorization *"You can also use team2 vm to parallel test"*; no Proxy
artifact/build/test/deploy and no product/pin/config change. Input: independent re-review
**APPROVE** for the three-case rerun (`scoped-rereview-round4.md`) and harness fix round 4.
Report: `docs/team2-guard-mirror-run2.md`; evidence
`/tmp/opencode/team2-mirror-run2-20261205-2005-9d3f/`.

- **Integrity both ends.** 15/15 harness files match `fix-round4/manifest-post-fix.txt`;
  21/21 product source refs unchanged; stage tar `86e6aeef…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`
  (182 368 B) identical both ends; no VM toolchain. Pure suites green locally; contract
  counts 19/31/31.
- **Fresh Team2 preflight PASS.** Owns `10.58.57.3`, not `10.58.57.1`; Ubuntu 24.04.2,
  kernel `6.8.0-149`, glibc 2.39; `MemAvailable` 2 837 MiB; `10.213.77.0/30` free; fresh
  baseline 8 containers / 20 listeners; 0 Hydra units/processes; 0 netns; 28/1/1/0 BPF.
  Private scope attestation `root 0600`. Driver `preflight` rc 0, 10/10.
- **`mirror-off`: PASS 19/19** (default off, no engine, no archive root, applied_revision 0,
  TCP+UDP byte-exact, lab removed, 10 host groups unchanged).
- **`mirror-archive-tcp`: 30 PASS / 1 FAIL.** Real `HYMARCH1` v1 archive (1 778 B, dir 0700 /
  file 0600), 10 records parsed from the actual bytes, metadata-only with `captured_len=0`,
  capture-scope completeness truthful (127/128 complete; 129/200 partial + source
  `truncated`), TCP length matrix and binary payload byte-exact, off/on byte-identical,
  disable advanced applied 4→5 and stopped copies, four audit actions on the **JWT subject**
  `663c1710-9805-47cf-ac64-a1320cc1b07a`, no out-of-scope records.
- **The FAIL is a harness/evaluator defect, not product.** `mirror_apply_acked` requires
  `/api/v1/system/guard.mirror_enabled=true`, a Core projection refreshed only on the next
  2 s reconcile tick (`reconcile.rs`: `tick_once` → `view.record` → `apply_mirror`;
  `api/guard.rs::GuardView::record`). The driver read it 181 ms after the ACK. Core
  `status-enabled.json` already showed `desired=applied=4`, `has_enabled_policy=true`, and
  history 1/3/4/5 all `applied=true`. Evaluator path unchanged:
  `verify_mirror.py:566-581`.
- **`mirror-archive-udp`: NOT RUN** (stopped at first FAIL). **Acceptance: `ok:false`,
  exit 1** (`failed_row=true`, `missing_cases=["mirror-archive-udp"]`); bindings present
  and valid for both reports.
- **Host/cleanup.** Independent snapshots (host init mount namespace) before/after every
  phase: all groups identical to baseline except `fwupd.service` idle-exit (host daemon
  churn, not a driver host gate); per-case diffs 0. Residual 0 labs, 0 netns, 0 Hydra
  processes, 8 containers, 20 listeners.
- **Secrets.** `sanitize-evidence` `ok:true` per case and before export; no `token*` file;
  count-only scan evidence roots 0 hits, export 344 files 0 hits.
- **Not run.** `mirror-archive-udp`, three-case acceptance, M2 collector, M3 counters,
  dedupe real-path, HMAC/TLS, distinct-UID, resources, upgrade, production readiness.
  Team1's five-case lifecycle green is its own run-5 evidence, not re-run here.
- **Next exact task.** Reviewed harness **fix round 5** for `gate_apply_acked` (ACK from
  `/api/v1/mirroring/status`, or bounded poll of `/system/guard`, or Guard
  `GetMirrorStatus`) plus a pinning test, then a fresh three-case rerun. No inline patch.

## 35. Team2 Guard mirror M1 run 3 — all three cases green, acceptance `ok:true` — 2026-12-05

**Team2-only, Guard-only, bounded rerun** after the approved round-5 readiness fix. Explicit
user authorization *"You can also use team2 vm to parallel test"*; no Proxy
artifact/build/test/deploy and no product/pin/config change. Input: independent re-review
**APPROVE** (`scoped-rereview-round5.md`) and harness fix round 5. Report:
`docs/team2-guard-mirror-run3.md`; evidence
`/tmp/opencode/team2-mirror-run3-20261205-2030-5b21/`.

- **Integrity both ends.** 15/15 harness files match `fix-round5/manifest-post-fix.txt`;
  21/21 product source refs unchanged; stage tar `b510f6e3…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`
  (182 368 B) identical both ends; no VM toolchain. Pure suites green before staging
  (contract counts 19/31/31).
- **Fresh Team2 preflight PASS.** Owns `10.58.57.3`, not `10.58.57.1`; Ubuntu 24.04.2,
  kernel `6.8.0-149`, glibc 2.39; `MemAvailable` 2 848 MiB; `10.213.77.0/30` free; fresh
  baseline 8 containers / 20 listeners; 0 Hydra units/processes; 0 netns; 28/1/1/0 BPF;
  scope attestation `root 0600`. Driver `preflight` rc 0, 10/10.
- **`mirror-off`: PASS 19/19.**
- **`mirror-archive-tcp`: PASS 31/31.** 10 records parsed from a real `HYMARCH1` v1 file
  (1 778 B); metadata-only (`captured_len=0`), 127/128 `complete`, 129/200 `partial` +
  source `truncated`; length matrix and binary payload byte-exact; off/on byte-identical;
  disable 4→5 and copies stop; four audit actions on the JWT subject.
- **`mirror-archive-udp`: PASS 31/31.** 12 records parsed from a real `HYMARCH1` v1 file
  (2 122 B); zero-length datagram mirrored (2 empty records); 0/4/127/128 `complete`,
  129/200 `partial` + `truncated`; length matrix both directions.
- **Run-2 defect fixed.** `mirror_apply_acked` PASS in both archive cases after the bounded
  readiness poll caught up (sample 8) instead of reading the ~2 s-lagging `/system/guard`
  projection once; a timeout still maps to NOT RUN, never PASS.
- **Acceptance: `ok:true`, exit 0** over the three original reports + valid bindings
  (`actual.guard == pins.guard`, `actual.core == pins.core`); no failed/unproven/misphased/
  stray/duplicate rows.
- **Host/cleanup.** Independent snapshots (host init mount namespace) before/after each
  phase: per-case diff 0; final vs baseline all 13 groups SAME. Residual 0 labs, 0 netns,
  0 Hydra processes, 8 containers, 20 listeners, 0 BPF pins.
- **Secrets.** `sanitize-evidence` `ok:true` per case and before export; no `token*` file;
  count-only scan evidence roots 0 hits, export 486 files 0 hits. Run-1 (contained) and
  run-2 evidence preserved untouched.
- **Not run.** M2 collector (stub), M3 counters/saturation, real-path dedupe, HMAC/TLS,
  distinct-UID, resources, upgrade, production readiness. Team1's five-case lifecycle green
  is its own run-5 evidence, not re-run here.
- **Next exact task.** M2 (approved Unix collector) and M3 (counter visibility) each need
  their own reviewed harness slice; neither is started here.

## 36. Team2 TB-05 distinct-UID Guard run 1 — BLOCKED at preflight by a reviewed-harness brace-expansion defect — 2026-12-05

**Team2-only, Guard-only, bounded.** Explicit user authorization *"You can also use team2 vm
to parallel test"*; no Proxy artifact/build/test/deploy and no product/pin/config change.
Input: independent re-review **APPROVE** for bounded Team2 UID TCP/UDP
(`guard-identity-review-20261205/scoped-rereview-round1.md`) and harness fix round 1.
Report: `docs/team2-guard-identity-run1.md`; evidence
`/tmp/opencode/team2-identity-run1-20261205-2140-c7d2/`.

- **Integrity both ends.** 11/11 harness files match `fix-round1/newfile-manifest.txt`;
  14/14 product source refs present; stage tar `10b8cc42…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`, config
  `705c8eda…`, probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all match; no VM
  toolchain. Pure suites green locally (`test_uid.py` 152/0, `test_shell.sh` PASS,
  `--dry-run` correct).
- **Host preflight facts.** Team2 owns `10.58.57.3`, not `10.58.57.1`; glibc 2.39; kernel
  `6.8.0-149`; cgroup2; `/run` writable; all required tools present. Candidate ids
  `61000..61006` free — no passwd/group entry, no live process, `getent` full enumeration
  exit 0 (NSS healthy), per-id exit 2 (not found), never 1 (service error). Fresh baseline
  8 containers / 20 listeners.
- **BLOCKED at `preflight`, exit 2, zero gate rows.** `uid_lib.sh:385-391`
  `create_evidence_layout` builds its directory list with a brace expansion split across
  newlines; a newline terminates the word, so the literal `{…}` reaches `mkdir`
  (ENOENT) and `|| die` aborts. Reproduced on Team2 in isolation (single-line EXPANDED,
  multi-line NOT_EXPANDED). Both entry points call it (`driver.sh:511` preflight,
  `driver.sh:1306` distinct-uid), so every phase is blocked. The staged file hashes
  `3a26935a…` = reviewed manifest: the defect is in the reviewed artifact, not the host.
  The round-1 review's `--dry-run`/pure tests cannot reach the layout writer.
- **Nothing was created.** No lab, netns/veth, process, BPF attach or pin; the empty
  evidence root was removed after verification. `/etc/passwd` and `/etc/group` unchanged.
  Independent host snapshots before/after cleanup: **14/14 groups identical**. Count-only
  secret scan 70 files / 0 hits.
- **Not run.** `distinct-uid` tcp and udp, acceptance, and every UID gate (capability,
  capture/ACK, audit, boundary, secret, host) — all unreached. No whole-UID, production or
  release claim. Team1's five-case lifecycle green and M1 mirror run-3 remain prior
  evidence.
- **Environment note.** Team2 `setpriv` is util-linux 2.39.3 vs the README's 2.42.4; the
  caps gate measures actual `/proc` vectors, so a difference would surface as a real gate
  result — untested here, watch on rerun.
- **Next exact task.** Reviewed harness **fix round 2** for `create_evidence_layout`
  (single-line brace list or explicit `install -d` loop) plus a shell test that invokes
  it against a temporary `EVIDENCE_ROOT`, then a fresh manifest and a fresh three-phase
  Team2 run. No inline patch.

## 37. Team2 TB-05 distinct-UID Guard run 2 — BLOCKED at preflight by a mutually-exclusive gate pair (`numeric_uid_resolution`) — 2026-12-05

**Team2-only, Guard-only, bounded retry** after the approved round-2 layout fix. Explicit user
authorization *"You can also use team2 vm to parallel test"*; no Proxy
artifact/build/test/deploy and no product/pin/config change. Input: independent re-review
**APPROVE** (`scoped-rereview-round2.md`) and harness fix round 2. Report:
`docs/team2-guard-identity-run2.md`; evidence
`/tmp/opencode/team2-identity-run2-20261205-2210-a4f7/`.

- **Round-2 fix CONFIRMED WORKING.** `create_evidence_layout` built the real 18-directory
  `0700` evidence tree on Team2 with no literal-brace directory and emitted
  `preflight/status.tsv`. The run-1 blocker is genuinely gone.
- **Integrity both ends.** 11/11 harness files match `fix-round2/newfile-manifest.txt`;
  14/14 product source refs present; stage tar `73679212…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), embedded object `013e95e4…`,
  config `705c8eda…`, probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all match;
  no VM toolchain. Pure suites green locally (152 checks / 0 failed; shell 150 `ok`).
- **BLOCKED at `preflight`, exit 1, 14 PASS / 1 FAIL / 0 NOT RUN (15 rows).** `driver.sh:379-389`
  `numeric_uid_resolution` probes `id -u 61001…61006`, but GNU coreutils `id` resolves only
  a uid that **has** a passwd entry (measured: 0→root rc0, 65534→nobody rc0, 1000→error rc1,
  61001→`no such user` rc1). The ids themselves are fine — `setpriv --reuid 61001 …
  /proc/self/status` yields `Uid: 61001`. The gate is **mutually exclusive** with
  `lab_ids_available` (which requires no such entry), so preflight can never pass, and it has
  **zero test coverage** (`grep numeric_uid_resolution test_uid.py test_shell.sh` → 0).
  Both reviews read the code and ran the pure suites; run 1 blocked earlier so it was never
  reached.
- **Host/cleanup.** Preflight ran in the driver's private mount namespace; independent host
  snapshots before/after **14/14 groups identical** including `/etc/passwd` and `/etc/group`;
  no global accounts created; 0 labs, 0 netns, 0 Hydra processes, 0 pins. Baseline verified
  8 containers / 20 listeners. `collision.json` `ok=true` with
  `source=getent+passwd+group+proc` and NSS exit 2 (not found). Secret scan 76 files / 0 hits.
- **Environment note.** Team2 `setpriv` is util-linux 2.39.3 with all required flags present;
  the documented 2.42.4 ordering is **NOT RUN** — the harness measures actual `/proc`
  vectors, so a difference must surface in `uid_guard_caps_exact`.
- **Not run.** `distinct-uid` tcp/udp, acceptance, and every UID gate (capability, socket,
  connect, capture/ACK, audit, boundary, negative peers, secrets, postflight) — unreached.
  No whole-UID, least-privilege, production or release claim. Team1 lifecycle five-case green
  and M1 mirror run-3 green remain prior evidence.
- **Next exact task.** Reviewed harness **fix round 3**: replace the `id -u <num>` probe with
  a bare-numeric-capable probe (e.g. `setpriv --reuid <uid> --regid <gid> --clear-groups` +
  `/proc/self/status`) and pin the gate with a test (or drop the gate, since the case phases
  already prove `setpriv` launches). Then re-review, re-issue the manifest, rerun on Team2.

## 38. Team2 M2 Guard Unix collector run 1 — BLOCKED at case 1 by a missing read-only runtime dependency — 2026-12-05

**Team2-only, Guard-only, bounded, exclusive host.** Explicit user authorization *"You can
also use team2 vm to parallel test"*; no Proxy artifact/build/test/deploy and no
product/pin/config change. Input: independent re-review **APPROVE** for the five-case run
(`scoped-rereview-round2.md`) and harness fix round 2. Report:
`docs/team2-guard-collector-run1.md`; evidence
`/tmp/opencode/team2-collector-run1-20261205-2235-b8e1/`.

- **Integrity both ends.** 17/17 collector harness files match
  `fix-round2/manifest-post.txt`; 6/6 reused helpers match the frozen manifest; stage tar
  `666480d6…` identical local/remote; Guard `6f835ffa…` (6 075 760 B), Core `89f41a8c…`
  (23 741 976 B), object `013e95e4…`, config `705c8eda…`, probe v4 `6c1d94da…`,
  identity-pair manifest `3e1a6c0f…` all match; no VM toolchain. Pure suites green locally
  (87 Python + 78 shell; acceptance self-check `ok:true` with 20/36/36/26/22).
- **E1 (review condition) executed before any case.** One frozen 23-entry SHA manifest
  (`20df0c1b…`), re-hashed on the host 23/23 OK, plus an operator run-identity sidecar with
  pins and the five planned roots. **Correction recorded:** the harness doubles the
  evidence prefix (`…-evidence-hydra-mirror-collector-<utc>-<token>-<suffix>`), so the
  sidecar's `evidence_root` field was mis-mapped; no wrong path was used (no acceptance
  ran) and the corrected mapping is in the run's
  `acceptance/evidence-root-mapping-CORRECTION.md`. Acceptance still does not
  cryptographically enforce a common run; the sidecar is an operator record only.
- **Preflight PASS** (identity, private scope `guard-mirror-collector`, bounds
  `MemoryMax=2G`/`MemorySwapMax=0`/`CPUQuota=200%`, pins, free `/30`).
- **`collector-off` REFUSED, exit 1, 0 gate rows.** `mirror_api.py:52`
  `from mirror_config import POLICY_LIMITS, case_spec, validate_limits` →
  `ModuleNotFoundError: No module named 'mirror_config'`. The reviewed staging list names
  four read-only M1 files and omits `mirror_config.py` (stdlib-only, sha
  `2f28b458…`), so login fails; the fail-closed sanitizer hits the same import and keeps
  the lab/evidence, skipping verification and bindings. Guard, Core and the lab-user
  bootstrap all succeeded, so this is purely the helper import closure. Cases 2–5 were not
  invoked (stop rule).
- **Counts.** 0 PASS / 0 FAIL / 0 NOT RUN gate rows; expected complete contract
  20/36/36/26/22; acceptance impossible (no `status.tsv`, no bindings).
- **Host/cleanup.** Independent snapshots before/after **14/14 groups identical** including
  `/etc/passwd` and `/etc/group`; no global accounts; 0 owned processes, 0 netns, 0 pins;
  baseline 8 containers / 20 listeners. Failure lab
  `/root/hydra-mirror-collector-20261205T1935-b8e1a4f7-off` (`0700`) and its evidence root
  retained per the reviewed fail path; no `token*` file; secret scan 116 files / 0 hits.
- **Not run.** All five collector gates, acceptance, M3 counters, saturation, dedupe,
  HMAC/TLS, distinct-UID production, Proxy/mixed, release and production readiness. M1
  run-3 green, Team1 lifecycle five-case green and the UID BLOCKED runs are unchanged.
- **Next exact task.** Either (A) a fresh stage adding the read-only `mirror_config.py`,
  re-freezing the E1 manifest to 24 entries and re-issuing the sidecar with corrected
  evidence-root names; or (B) a reviewed harness change decoupling the collector's
  `mirror_api` use from `mirror_config` with an import-closure test. Note `--phase all`
  does not stop at the first failure, so cases stay explicit/serial.

## 39. Team2 M2 Guard Unix collector run 2 — Option A staging fix VERIFIED; BLOCKED at case 2 by a stats-snapshot unlink defect — 2026-12-05

**Team2-only, Guard-only, exclusive host; staging-only correction (no harness or product
source change).** Explicit user authorization *"You can also use team2 vm to parallel
test"*. Report: `docs/team2-guard-collector-run2.md`; evidence
`/tmp/opencode/team2-collector-run2-20261205-2300-c91d/`.

- **Staging correction VERIFIED.** The runtime import closure was derived by AST graph,
  not assumed: **10 Python modules** (6 collector + `mirror_api`, `mirror_archive`,
  **`mirror_config`**, `verify_mirror`) + `mirror_lab.sh` + 2 Team1 helpers = **24**
  staged files. Key edges the review's list missed: `collector_frames → mirror_archive`
  and `verify_collector → verify_mirror → mirror_api → mirror_config`. `mirror_config.py`
  is at the approved hash `2f28b458…`; the 17 collector files remain 17/17; the 4 reused
  M1 files are byte-identical to run 1; frozen 24-entry manifest `5fa6049c…` re-hashed
  24/24 on the host. Standalone import proof on host Python 3.12.3 with a negative
  control that reproduces the run-1 `ModuleNotFoundError`.
- **`collector-off`: PASS 20/20** (first green M2 case in this sequence).
- **`collector-on-tcp`: 16 PASS / 19 NOT RUN / 1 FAIL (36 rows), rc 1.** The 16 PASS are
  the real pre-traffic gates; the FAIL is `collector_lab_removed` (lab kept on purpose).
- **Blocking defect (harness, deterministic).** `snapshot_collector_stats`
  (`driver.sh:687-701`) runs `rm -f -- "$out"` **then** signals SIGUSR1 and polls for the
  path to reappear, but `collector_fixture.py` opens the stats file **once at startup**
  (`:549-556`, `O_TRUNC`) and writes through that **held fd** (`:741-747`), never
  reopening it. The write therefore lands in an **unlinked inode** and the path never
  returns. Excluded: fixture dead (identity check passed), fd missing (ready is written
  after the fd opens), timing (flag serviced in ≤0.5 s vs a 5 s poll). Affected call
  sites: `:792/:805/:814` (tcp/udp) and `:880` (owner-mismatch); `collector_peercred_attempt`
  (`:558-578`) does not unlink and is unaffected.
- **E1.** Frozen 24-entry manifest written before cases; the five roots were derived from
  the driver's own functions (doubles-prefix form) and **reality confirmed the
  prediction** (`-off` and `-tcp` created exactly as computed), so the run-1 sidecar
  mapping error is corrected by proof; run-1 history preserved. No cryptographic
  common-run enforcement is claimed.
- **Host/cleanup.** 14/14 groups identical before/after each case (incl. `/etc/passwd`,
  `/etc/group`); 0 owned processes, 0 netns, 0 pins; 8 containers / 20 listeners; `-off`
  and `-tcp` evidence retained plus the `-tcp` failure lab (`0700`); no `token*` file;
  secret scan 279 files / 0 real hits. The driver does not set
  `PYTHONDONTWRITEBYTECODE`, so 8 `__pycache__` files appeared during the runs; removed
  and the 24 frozen files re-verified 24/24 (no source change).
- **Not run.** Cases 3–5, acceptance, every post-traffic collector gate, M3 counters,
  saturation, dedupe, HMAC/TLS, distinct-UID production, Proxy/mixed, release.
- **Next exact task.** Reviewed **harness fix round 3**: replace the `rm -f` with a
  **freshness check** (mtime-ns + size must change, then parse as JSON) — deleting the
  unlink alone would let a stale previous snapshot satisfy `[ -s ]`; keep the fixture's
  pre-opened fd (needed after the peercred uid drop). Add a producer-shaped test that
  drives the real `snapshot_collector_stats` and rejects a stale second snapshot;
  optionally export `PYTHONDONTWRITEBYTECODE`. Then re-review, re-issue the manifest and
  rerun the five cases serially.

## 40. Team2 TB-05 distinct-UID run 3 — preflight PASS 15/15 (numeric-launch fix verified); BLOCKED at case TCP by two case-phase defects — 2026-12-05

**Team2-only, Guard-only, exclusive host.** Explicit user authorization *"You can also use
team2 vm to parallel test"*; no Proxy artifact/build/test/deploy and no
product/pin/config change. Input: independent re-review **APPROVE**
(`scoped-rereview-round3.md`) and harness fix round 3. Report:
`docs/team2-guard-identity-run3.md`; evidence
`/tmp/opencode/team2-identity-run3-20261205-2345-e26b/`.

- **Round-3 numeric-launch fix VERIFIED on the real host.** `preflight` **15/15 PASS**,
  including `numeric_uid_launch`, which measured all six roles from each child's own
  `/proc/self/status` with **all five capability vectors exactly zero** (guard
  61001:61000+none, core 61002:61002+[61000], wrong-uid 61003, wrong-group 61004+[61000],
  untrusted 61005, fixture 61006). Collision clean before/after launch; the
  `/run/hydra-guard-uid-probe-<token>/` helper was removed; no account or group created.
  **Both prior preflight blockers (run 1 layout, run 2 unsatisfiable NSS gate) are closed**,
  and the review's open `setpriv` 2.39.3 ordering question is now answered **by
  measurement for the probe child** (not for the Guard/Core case gates).
- **Integrity:** 11/11 harness files match `fix-round3/newfile-manifest.txt`; frozen
  28-file source manifest `36e26ab4…` re-hashed 28/28 on host; stage tar `688e9952…`
  identical; all five pins match; no VM toolchain. Pure suites `test_uid.py` 172/0 and
  `test_shell.sh` 197 ok (the review's counts).
- **BLOCKED at case TCP, rc 2, 0 gate rows** on two defects that four review rounds could
  not see because no run had ever reached a case phase (both in files byte-identical to
  round 2, `uid_lib.sh` `64d52c9c…`):
  - **A (fatal, observed).** The fixture runs as uid `61006` `--clear-groups`
    (`driver.sh:904-915`) and must traverse the `0750 root:61000` lab root
    (`uid_lib.sh:371`) → `python3: can't open file '/run/hydra-guard-uid-<token>/fixture/fixture.py':
    [Errno 13] Permission denied` → `REFUSED: fixture server did not become ready`. The
    review's permission walk omitted the fixture role, which also lacks group 61000.
  - **B (mandatory NOT RUN).** `capture_host` (`uid_lib.sh:584-587`) calls
    `evidence/host-snapshot.sh <dir>` while the script requires `capture <dir>`
    (`:217-226`, exit 2); both call sites (`driver.sh:1177`, `:1447`) therefore leave
    `artifacts/host/{before,after}` **empty** (0 files) and
    `startup-attestation.host_before_digests_sha256` empty, so `uid_host_unchanged` can
    never be PASS.
- **UDP NOT RUN** (shares the same lab layout and fixture; would fail identically).
  Acceptance impossible (no `status.tsv`, no bindings).
- **Host/cleanup:** independent snapshots **15/15 groups identical** (incl. `run-hydra`,
  `/etc/passwd`, `/etc/group`); case before/after diff 0; zero owned residue (0 labs,
  0 probes, 0 netns, 0 pins, 0 processes); 8 containers / 20 listeners; no `token*` file;
  secret scan 158 files / 0 hits.
- **Next exact task.** Reviewed **harness fix round 4**: (1) let the fixture reach its
  script — launch with `--groups 61000`, or stage it outside the `0750` lab root like the
  probe helper, while keeping 61003 (no group) denied; (2) pass the `capture` subcommand
  in `capture_host`; (3) add tests that assert the exact `capture_host` argv and exercise
  `start_fixture`'s privilege model against a real `0750` lab root. Then re-review,
  re-issue the manifest and rerun preflight + TCP + UDP.

## 41. Team2 M2 Guard Unix-collector run 3 — all five cases PASS, acceptance `ok:true` — 2026-12-05

**Team2-only, Guard-only, exclusive host.** Explicit user authorization *"You can also use
team2 vm to parallel test"*; no Proxy artifact/build/test/deploy and no product/pin/config
change. Input: independent re-review **APPROVE** (`scoped-rereview-round3.md`) and harness
fix round 3. Report: `docs/team2-guard-collector-run3.md`; evidence
`/tmp/opencode/team2-collector-run3-20261205-2350-b7c4e1a2/`.

- **All five cases green, serial, explicit (never `--phase all`):** `collector-off` **20/20**,
  `collector-on-tcp` **36/36**, `collector-on-udp` **36/36**,
  `collector-peer-uid-mismatch` **26/26**, `collector-negatives` **22/22** — **140 PASS / 0
  FAIL / 0 NOT RUN**. Each case `rc 0`, `{"FAIL":0,"NOT RUN":0}`, lab removed, zero residue.
- **Acceptance PASS:** `collector_acceptance.py --phase collector --require-bindings` on
  exactly the five fresh evidence paths → **rc 0, `ok:true`, verdict `pass`**,
  `bindings.matched:true`, **11/11** acceptance gates true (present, no dup case/gate, no
  failed/unproven/misphased/missing/stray row, attributable, readable).
- **Round-3 stats-freshness fix VERIFIED on the VM:** each snapshot accepted by the new
  helper (`schema guard-mirror-collector-stats-fresh-v1`, `reason "fresh"`, strict generation
  advance `prior 2 → 3`); stats artifacts are v2 (`guard-mirror-collector-fixture-v2`,
  `stats_snapshot_generation 4`, `observed_ns >= request_ns`); no unlink/rename/reopen. The
  run-2 `-tcp` blocker is closed.
- **Authoritative gate evidence:** `collector_handshake` = **HYMCOL1 v1 handshake for
  `lab-collector` accepted once**; `collector_peer_uid_positive` = VM OS `SO_PEERCRED`
  observation (socket owner == expected_uid, fixture accepted Guard peer uid); uid case
  proves `owner_mismatch_refused`, `peercred_mismatch_refused`, service still served, **no
  frames**; off/on byte-identical; completeness truthful (no truncated capture claimed
  complete); disable stops writes; actor audited; negatives 401/unapproved rejected.
- **Integrity:** 19/19 harness vs `fix-round3/manifest-post.txt` (local + host), 5/5 M1 vs
  round-5 manifest, frozen **26-file** manifest `3e1f104c…` re-hashed **26/26** before and
  after on host; stage tar `c062b86f…` identical; pins guard `6f835ffa…`, core `89f41a8c…`,
  object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`, pair `3e1a6c0f…`; no VM
  toolchain. AST closure 7 harness + 4 M1 + `mirror_lab.sh` + 2 Team1; host import proof
  from cwd `/` with `PYTHONPATH` unset (all 11 OK, negative control reproduces
  `ModuleNotFoundError`).
- **E1:** single 26-file manifest frozen before cases, five roots derived from the driver's
  own functions and confirmed by `--dry-run` and by the created directories; sidecar records
  run id/UTC/roots. Operator record only — no cryptographic common-run enforcement claimed.
  No historical evidence mixed in.
- **Host/cleanup:** independent RAW snapshots (init mount ns) — each case before/after
  **IDENTICAL**, baseline→final **15/15 groups SAME** (incl. passwd, group); 0 owned
  processes/netns/pins; 8 docker / 20 listeners; transient uid 60044 available (2/2/1), NSS
  ok; `PYTHONDONTWRITEBYTECODE=1` → **0** `__pycache__` on stage; no `token*`; secret scan
  699 files / 3 source-fixture hits / **0 evidence hits**.
- **Not run / not claimed:** M3 counters, saturation, dedupe-through-capture, HMAC/TLS,
  distinct-UID production, Proxy/mixed, `STRICT_RESPONSE`/`SHADOW`/`FAST`, full mirror,
  release, production.

## 42. Team2 TB-05 distinct-UID run 4 — preflight PASS 15/15 (round-6 capture fix verified); BLOCKED at case TCP by `/run` being `noexec` — 2026-12-05/06

**Team2-only, Guard-only, exclusive host.** Input: independent re-review **APPROVE**
(`scoped-rereview-round6.md`); fresh stage of the round-6 harness (11 files) + 3 Team1 +
14 product, **not** the run-3 stage. Report: `docs/team2-guard-identity-run4.md`; evidence
`/tmp/opencode/team2-identity-run4-20261206-0015-a1b2c3/`.

- **Preflight PASS 15/15** (exact contract, one row each). `numeric_uid_launch` now shows the
  Defect-A correction **`fixture=61006:61006+61000`**, measured from each child's
  `/proc/self/status` with all five capability vectors zero; `lab_ids_available` PASS
  (61000–61006 unowned by accounts/groups/processes), `/etc/passwd`+`/etc/group` unchanged.
- **Round-6 host-capture fix VERIFIED on Team2:** case-phase `before.capture.json` = `ok:true`,
  `manifest_entries: 14`, `empty_files: ['bpf-pins.txt']`, `content_files_verified: 13`,
  `producer_order_matched: true`, `problems: []`; `digests.txt` in producer order with
  `facts.txt` last. The round-5 Critical/Important are closed at runtime.
- **BLOCKED at case TCP, rc 2, 0 gate rows.** Team2's **`/run` is mounted `noexec`**
  (`findmnt`: `rw,nosuid,nodev,noexec,…`; root exec under `/run` → `Permission denied`, rc
  126). The harness hard-codes the lab root to `/run/hydra-guard-uid-<token>`
  (`uid_lib.sh:16,21`) and `stage_runtime_tools` (`driver.sh:851-857`) installs
  `hydra-guard`/`hydra-core` into `$LAB_ROOT/bin/` to be **executed** by the non-root
  services, so Guard start fails: `setpriv: failed to execute
  /run/hydra-guard-uid-u4t9k2mq/bin/hydra-guard: Permission denied`. Preflight cannot see it
  because its only `setpriv` exec is `python3 "$helper" self-identity` (`driver.sh:460`)
  where `python3` lives in `/usr/bin` and the helper `.py` under `/run` is only read. No
  remount/`mount -o exec`/bind-mount escape exists in the harness (grep-confirmed); the
  README precondition is *traversable*, not exec.
- **Attempt 1 (my argument error, not a harness defect):** token `run4tcpa1b2c` (12 chars) →
  `vhid<token>s` = 17 > 15 → `uid_config` correctly refused at config render; nothing was
  created. Rerun **once** with an 8-char token (corrected argument, no code/config change).
- **UDP NOT RUN** (same lab layout/binaries). Acceptance impossible (no `status.tsv`).
- **Integrity:** 11/11 harness (`fix-round6`), 25/25 source manifest `49ba78ac…`, 33/33
  stage manifest `18af3ea8…` before and after, stage tar `fab32cd7…` identical; pins guard
  `6f835ffa…`, core `89f41a8c…`, object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`,
  pair `3e1a6c0f…`; no VM toolchain; pure suites 212/0 and 254 ok.
- **Host/cleanup:** independent RAW snapshots 16 groups — 15 SAME; the only DIFF is
  `production-pids` (kernel-worker name churn + my own `sleep`/`bash`/`ps` + one transient
  CTF-container `php`), **0** hydra/fixture rows; zero owned residue (0 labs/probes/p61003,
  0 netns, 0 pins, 0 processes); 8 docker / 20 listeners; passwd/group unchanged; PWB1 →
  0 `__pycache__`; secret scan 214 files / 6 stage-source hits / **0 evidence hits**.
- **Next exact task.** Reviewed round 7 / operator decision: (1) allow `exec` on `/run` on
  the lab host, or (2) reviewed harness change to execute from an `exec`-capable path
  (e.g. `/root/hydra-guard-uid-bin-<token>/` via the shared group, or a bind-mounted `exec`
  region in the private mount ns) keeping the 0750 lab root, `61003` denial and privacy
  invariants, and (3) add a preflight gate `run_exec_permitted` that execs a tiny helper
  under the lab prefix as root and 61001:61000. Then rerun preflight + TCP + UDP.

## 43. Team2 TB-05 distinct-UID run 5 — BLOCKED before preflight: Team2 `10.58.57.3` unreachable — 2026-12-06

**Team2-only, Guard-only.** Input: independent re-review **APPROVE**
(`scoped-rereview-round7.md`, `/opt` exec staging). Report:
`docs/team2-guard-identity-run5.md`; evidence
`/tmp/opencode/team2-identity-run5-20261206-0851-u5k7m2xq/`.

- **BLOCKED at connectivity — 0 phases, 0 rows.** `10.58.57.3` (vmid 722) never answered:
  **100 % ICMP loss**, **TCP/22 timeout**, **four SSH-MCP handshake timeouts** (`u5`, `u5b`,
  `u5c` @120 s, `u5d` @45 s). The lab prefix is now routed via the **public** default gateway
  (`ip route get` → `via 192.168.10.1`; traceroute dies at the ISP), **no** route exists in
  any table, **0** of 25 Tailscale peers advertise `10.58.x`, and neighbours `.1/.2/.4` are
  all DOWN. **Control:** local gateway `192.168.10.1` answers 0 % loss / 0.31 ms, so the
  workstation network is healthy — this is an environment outage, not a harness/credential
  issue. Last good contact was run 4 at 2026-12-05 ≈21:05Z; the round-7 package appeared
  08:36Z and this run started 08:51Z.
- **Team2 untouched:** no `/opt` stage, `/run` lab, account, mount, process or file was
  created/changed/removed. **No global state change attempted** (no route add, no
  Tailscale/VPN change, no hypervisor access, no remount) — forbidden and out of scope.
- **Round-7 harness verified (static):** 11/11 vs `fix-round7/newfile-manifest.txt`, `post/`
  == current tree; `test_uid.py` **258/0**, `test_shell.sh` **342 ok**; `bash -n` +
  `py_compile` clean; staged modules import from cwd `/` (5/5); contract **16 preflight /
  46 distinct-uid + 7 postflight / 9 diagnostics / 25 source files**. **m1 is prose-only:**
  `PREFLIGHT_GATES` and `run_preflight` place `exec_stage_permitted` **after
  `approved_scope`** — the code and 16-row contract are correct. `pre/` baseline
  **UNAVAILABLE**; no forward diff invented.
- **Fresh stage built, frozen, static-checked (ready):** 11 round-7 harness + 3 Team1 + 14
  product + copy-only artifacts; 25-file source manifest `86fd24f3…` (25/25); 32-file stage
  manifest `26131d7e…`; stage tar `ffa0a957…` (31 610 880 B); token **`u5k7m2xq` (8 chars,
  `vhid<token>s`=13≤15** — run-4 over-length mistake avoided); pins guard `6f835ffa…`, core
  `89f41a8c…`, probe `6c1d94da…`, config `705c8eda…`, object `013e95e4…`; no VM toolchain.
  `approved-pair-manifest.json` **absent** (`/tmp` cleanup) → **omitted, not forged**;
  `3e1a6c0f…` constant unchanged.
- **Not run:** preflight (16), `distinct-uid tcp` (46+7), `distinct-uid udp`, acceptance
  `--require-both --require-bindings`, and every UID capability/connect/capture/ACK/audit/
  boundary/postflight gate. Round-7's **Important** (`/opt` install→marker→audit→probe→
  cleanup never exercised on a real host; m3 unchecked marker write) stands unexercised.
- **Next exact task.** Restore the `10.58.57.0/24` path to vmid 722 (host-side/operator,
  outside this task's scope), then run this exact frozen stage: preflight (expect 16/16 with
  `exec_stage_permitted` PASS), `distinct-uid --transport tcp`, `--transport udp` (fresh
  token), `verify_uid.py acceptance --require-both --require-bindings`; confirm `/opt` holds
  no `hydra-guard-uid-*` afterwards. No inline fix, no mount/config/status workaround.

## 44. Team2 TB-05 distinct-UID run 6 — BLOCKED at preflight by an `exec_stage_permitted` capability-retention defect — 2026-12-08

**Team2-only, Guard-only.** Input: independent re-review **APPROVE**
(`scoped-rereview-round7.md`, `/opt` exec staging). Report:
`docs/team2-guard-identity-run6.md`; evidence
`/tmp/opencode/team2-identity-run6-20261208-w66ibh6u/`. Token `w66ibh6u` (8 chars, host had
zero residue). Stage `stage.tar` `ffa0a957…` **verified on host before extraction**;
`source-25-FROZEN` **25/25**, `stage-all-FROZEN` **32/32**; pins guard `6f835ffa…`, core
`89f41a8c…`, probe `6c1d94da…`, config `705c8eda…`, object `013e95e4…`. `approved-pair-manifest.json`
`3e1a6c0f…` absent and **optional** → omitted, not forged.

- **BLOCKED at preflight — 1 genuine FAIL, 0 case phases, 0 case rows.** Attempt 1 (plain SSH
  session scope) was **12/16** — three cgroup FAILs were my environment error. Attempt 2 in
  the documented bounded scope (`systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p
  CPUQuota=200%`) was **15/16**, and the **only** remaining FAIL is
  `exec_stage_permitted` (`wrong-uid/main was expected to be denied but rc=0`). The driver
  refuses the case on a non-`ok` verdict, so the run stopped at preflight.
- **Root cause (measured).** The reviewed `exec_stage_argv` (`--bounding-set=-all
  --inh-caps=-all --ambient-caps=-all --nnp`) leaves `CAP_DAC_OVERRIDE` effective on the
  `setpriv` process at `execve`, so uid `61003` **executes** the `0750 root:61000` stage; the
  new image then starts with `CapEff=0` (why `numeric_uid_launch` passes). Discriminator on a
  `0700 root:root` copy of `/usr/bin/true`: reviewed `setpriv` argv → **rc 0**; Python
  `setgid/setuid/execv` (caps cleared) → **EACCES**; 61002+group 61000 control → rc 0.
  Read/write DAC is normal (`/etc/shadow`, `/root` denied as 61003), so this is exec-path
  specific, not a broken-DAC host. `uid_config.py` uses the same `-all` shape for non-Guard
  roles, so the case launchers share the defect. This is the round-7 **Important** watch item
  (the `/opt` install→marker→audit→probe→cleanup sequence was stubbed in unit tests) failing
  on its first real-host execution. Fail-closed (a FAIL row, not a false PASS).
- **Host untouched.** `nft` byte-identical ignoring live counters (only counter deltas on
  pre-existing Docker rules); 0 `hydra-*` procs; 0 `/run` lab, 0 `/opt` stage, 0 netns, 0
  `vhid*` veth; `/etc/passwd`+`/etc/group` byte-identical; ids 61000–61006 never owned; no
  mount/remount/bind; no global state change. Secrets: 109 files, **0 hits**; SSH credential
  via transient `0600` `sshpass -f` file (never argv/env/log), deleted.
- **Not run:** `distinct-uid tcp` (46+7), `distinct-uid udp`, `postflight`, acceptance
  `--require-both --require-bindings` (rc 2, no status.tsv), and every UID capability/connect/
  capture/ACK/audit/boundary/postflight gate. All diagnostics remain NOT RUN.
- **Next exact task.** Reviewed round-8 harness fix: force the effective/permitted capability
  set to zero **before** `execve` (caps-clearing `setuid` exec path or a proven argv/securebits
  combination), add a unit test driving `exec_stage_preflight_check` end-to-end, then re-run
  preflight (expect 16/16) → tcp → udp (fresh token) → acceptance on Team2. No inline fix, no
  mount/config/status workaround, no permission weakening.

## 45. Team2 TB-05 distinct-UID run 7 — BLOCKED at preflight: uid-0 root row launches the exec shim without `--allow-uid-zero` — 2026-12-08

**Team2-only, Guard-only.** Inputs: round-9 harness + round-8 review + round-9 fix-review
package. Report: `docs/team2-guard-identity-run7.md`; evidence
`/tmp/opencode/team2-identity-run7-20261208-olvb6h9x/`. Token `olvb6h9x` (8 chars, host had
zero residue). Stage **regenerated from the current harness** (never the run-5 tarball):
`source-26` **26/26** (`292b7dde…`), `stage-all` **33/33** (`1fa01bfc…`) verified locally and
again on the host; pins guard `6f835ffa…`, core `89f41a8c…`, config `705c8eda…`, probe
`6c1d94da…` exact (object `013e95e4…` verified by `guard_embeds_object`).

- **BLOCKED at preflight — 15/16, 0 case phases, 0 rows, acceptance exit 2.** The only FAIL is
  `exec_stage_permitted`: `root/main has no verified pre-exec capability record; root/main was
  expected to execute but rc=125`. The driver refuses the distinct-uid case on a non-`ok`
  verdict.
- **Real harness defect (round 9 incomplete).** `uid_lib.exec_stage_argv` builds
  `uid_exec.py drop-exec --uid 0 …` **without `--allow-uid-zero`**, so the shim refuses uid 0
  by design (rc 125, no record). Measured on Team2: without the flag → rc 125 + refusal;
  with it → rc 0, `verified`, `CapBnd=CapAmb=0`, `CapPrm=CapEff=0x1ffffffffff` (recorded, not
  judged — exactly the reviewed uid-0 rule). The case-phase builder
  (`uid_config.probe_launch_argv`) *does* pass the flag and is unit-tested (`test_uid.py:1427`);
  `exec_stage_argv` is tested only for uids 61001/61002 (`test_shell.sh:1527,1543`), so the gap
  is untested. Round 9's C1 verdict relaxation exposed it. No operator-side opt-in exists →
  deterministic on any host; fail-closed.
- **Round-9 fixes confirmed working:** `61003/main` now returns **rc=126 (denied)** where run 6
  measured rc=0; the uid-0 judgement follows the reviewed rule (no deviation observed); fixture
  client groups change not exercised (no case ran).
- **Host untouched.** `nft` byte-identical ignoring live counters; 0 `hydra-*` procs; 0 `/run`
  lab, 0 `/opt` stage, 0 netns, 0 `vhid*` veth; `passwd`/`group` unchanged; ids 61000–61006
  never owned; no remount/bind/setcap; no global state change. Secrets: 81 files, **0 hits**.
- **Not run:** `distinct-uid tcp` (46+7), `udp`, `postflight`, acceptance, and every UID
  capability/connect/capture/ACK/audit/boundary/postflight gate; `uid_kernel_capability_probe`
  never reached, so no Guard/Core capability fact is claimed. All nine diagnostics NOT RUN.
- **Next exact task.** Reviewed round-10 fix: append `--allow-uid-zero` in `exec_stage_argv`
  **iff** the reviewed role is the uid-0 root peer, plus shell assertions for the root argv and
  a negative assertion for non-root rows; then preflight (expect 16/16) → tcp → udp (fresh
  token) → acceptance on Team2. No inline fix, no workaround, no permission weakening.

## 46. Team1 SAT-1 `spool_cap` run 1 — BLOCKED at preflight/Core start (2026-12-08)

**Team1-only, Guard-only, bounded.** Authority: round-8 harness review
`APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN` (harness only) + round-7 review. Harness at HEAD
`11cb3d64fa8e…`; local pure suite passed. Pinned inputs `/var/tmp/hydra-pinned-20261208/`
and all five product artifacts verified byte-for-byte before and after staging. Report:
[`docs/team1-guard-sat1-run-1.md` — `team1-guard-sat1-run-1.md` (deleted); evidence
`/tmp/opencode/team1-sat1-run-20261208-4f7c2a91/`. Token `4f7c2a91`.

- **BLOCKED / INCONCLUSIVE, acceptance exit 1.** 5/5 preflight PASS; Guard attached
  ingress+egress; pre-burst fixture `ok:true`; peak sampler started ≈5 ms **before** the
  burst with 1 pre-burst sample; 30,000 UDP × 512 B (15,360,000 B, 750 pps, 40 s) with
  byte-identical sender/sink digests; spool peak **8,388,751 B** over an 8,388,608 B quota;
  T1 `durable_seq=15446`, ACK 0, holes complete. Then **Core did not start**:
  `database parent must be an owned private directory (0700)` because the lab `core/` is
  0755. No saturation gate was recorded.
- **Status:** **7 PASS / 3 FAIL / 22 NOT RUN.** FAIL `artifacts_unchanged_after`,
  `netns_dir_cleanup`, `owned_resources_released`. Every saturation gate and
  `host_attestation_operator` NOT RUN. `sat_loss_counters_monotonic` NOT RUN (probe T0 was
  not executed); no loss claim. `finalize` exit 2 (no executed identity); `acceptance` exit 1
  (`ok:false`, `inconclusive:true`). Failed report preserved as produced.
- **Real harness defects (not fixed inline):** D1 `core/` never made 0700 → deterministic
  Core start failure; D2 `sat_create_netns` never records `/run/netns` ownership → cleanup
  and owned-resources FAIL when the mount was absent at baseline; D3 probe check accepts a
  non-executable 0400 file and misreports `exit 0`; D4 missing executed-identity reported as
  "artifact changed". The probe was also staged 0400 by this run instead of 0700 (operator
  error; D3 should have refused it).
- **Host clean.** Before/after host snapshots identical (`state_sha256=c7c5decc…9fd9`,
  `state_complete=1`); after teardown no Guard/fixture/probe processes, no netns, 0 BPF pins,
  no resilience cgroup, `/run/netns` absent, lab/stage/scope removed. Production
  `hydra-core` pid 684 untouched; prior historical labs untouched. Evidence secrets scan: 61
  files, **0 hits**.
- **Saturation verdict:** physically observed pressure but **INCONCLUSIVE / NOT RUN** at the
  gate level; no load increase, no threshold change, no retry.
- **Next exact task.** Reviewed fix for D1/D2 (+D3/D4 diagnostics), re-run the pure suite,
  then preflight → sampler-before-burst burst → T0/T1/T2 probe → pressure → recovery →
  postflight → acceptance on Team1 with the probe staged **0700**. No inline fix, no gate
  weakening, no pin change.

## 46. Team2 TB-05 distinct-UID run 8 — preflight 16/16 PASS; TCP BLOCKED by a Guard eBPF verifier rejection — 2026-12-08

**Team2-only, Guard-only.** Inputs: round-10 harness. Report: `docs/team2-guard-identity-run8.md`;
evidence `/tmp/opencode/team2-identity-run8-20261208-lep32ocn/`. Token `lep32ocn` (8 chars; host had
zero residue). Stage **regenerated from the round-10 harness**: `source-26` **26/26**
(`1be18a95…`), `stage-all` **33/33** (`f378c9d3…`) locally and on host; pins guard `6f835ffa…`
(6 075 760), core `89f41a8c…` (23 741 976), config `705c8eda…`, probe `6c1d94da…`, object
`013e95e4…` (`guard_embeds_object` PASS). Identity-pair `3e1a6c0f…` MISSING/optional — not
reconstructed.

- **Preflight PASS 16/16, rc 0.** `exec_stage_permitted` PASS: uid-0 root row renders
  `--allow-uid-zero`, record verified, 61003 denied on main (EACCES) and allowed on its client
  stage, both stages removed. **Round-10 fix confirmed on the real host** (run 7 failed rc=125).
- **`distinct-uid --transport tcp` FAIL rc 1**: 45 PASS / **6 FAIL** / 2 required NOT RUN / 9
  diagnostics NOT RUN. FAILs: `uid_capture_source_identity` (0 rows), `uid_capture_works`,
  `uid_core_connect_allowed` (`applied_revision=0`), `uid_positive_continues_after_negative`,
  `uid_traffic_rows_scoped` (`[]` != `['guard-tcp']`), `uid_production_unchanged`.
- **Root cause — real product defect.** Guard's embedded eBPF program is **rejected by the kernel
  verifier**: `BPF_PROG_LOAD` → `EACCES`, `pointer arithmetic with it prohibited for !root`; Guard
  logs `startup capture did not attach; Guard serves control only`. Measured: Guard ran as
  61001:61000 with **exactly CAP_BPF+CAP_NET_ADMIN** (`0x8000001000`), **no CAP_PERFMON (38)**,
  `unprivileged_bpf_disabled=2`. The verifier only permits map-pointer arithmetic when
  `allow_ptr_leaks` is set, which needs CAP_PERFMON/root — so the reviewed object cannot load under
  the binding capability contract. Deterministic; first run to reach the case with a passing
  preflight. The harness README's stop condition ("Guard cannot run non-root with exactly
  CAP_BPF+CAP_NET_ADMIN … stop and report the deployment blocker") is exactly what happened.
- **`uid_production_unchanged` is a false FAIL (harness measurement defect, non-blocking).** nft
  rules are byte-identical ignoring live counters (only Docker-bridge counter values moved) and
  `production-pids` differs only by the snapshot's own process. **No host mutation.** Worth fixing
  so busy hosts stop producing false negatives.
- **Round-9/10 fixes verified working:** `uid_wrong_uid_refused` (61003 eacces),
  `uid_wrong_group_uid_refused` (61004 drop), `uid_root_not_authorized` (uid 0 drop — the round-10
  connect-probe fix), `uid_guard_caps_exact`/`_least`, `uid_artifact_pins`.
- **Host untouched and clean:** 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*` procs, 0 netns, 0 veth;
  `passwd`/`group` unchanged; ids 61000–61006 never owned; no remount/bind/setcap; pinned store
  untouched. Secrets: 219 files, **0 hits**.
- **Not run:** udp, postflight, acceptance (exit **3**, NOT RUN), all 9 diagnostics. No
  capture/ACK/durability/traffic/applied-revision fact is claimed.
- **Next exact task.** (1) Product: make the kernel object verifier-clean without CAP_PERFMON-only
  pointer arithmetic, or formally re-decide the capability contract. (2) Harness: make
  `uid_production_unchanged` counter/pid-insensitive. Then preflight → tcp → udp (fresh token) →
  acceptance on Team2.

## 47. Team1 SAT-1 `spool_cap` run 2 — BLOCKED at admin-user bootstrap (`database is locked`) — 2026-12-08

**Team1-only, Guard-only, bounded.** Authority: round-9 review
`APPROVE_FOR_TEAM1_SAT1_RERUN` (harness only). Every harness behaviour file re-verified
byte-identical to round 9 (`driver.sh 5582f42d…`, `saturation_lib.sh 7a52196e…`,
`verify_saturation.py 6093ebba…`, `test_shell.sh 0a635cbd…`, `test_host_snapshot.sh
e4deaed3…`, `README.md 57e7dea1…`); only `test_producer_integration.sh` differs (round 10,
`720ca19f…`, 43 checks). Pins/artifacts verified on the build host and on staged bytes.
Report: [`docs/team1-guard-sat1-run-2.md` — `team1-guard-sat1-run-2.md` (deleted); evidence
`/tmp/opencode/team1-sat1-run2-20261208-b2d6dedc/`. Token `b2d6dedc`.

- **BLOCKED / INCONCLUSIVE, acceptance exit 1.** Preflight 5/5 PASS; Guard ingress+egress
  attached; pre-burst fixture `ok:true`; peak sampler started **before** the burst
  (`started_at=1796762787.9324` vs `burst_start=1796762787.9835`, 1 pre-burst sample, 260
  post-burst, max gap 0.251 s); 30,000 UDP × 512 B = 15,360,000 B at 750 pps for 40 s with
  identical sender/sink digests; spool peak **8,388,766 B** over the 8,388,608 B quota; T1
  `durable_seq=15446`, ACK 0, holes complete.
- **Round-9 fixes all confirmed working.** Exact 0700 lab layout (D1); `netns_dir_cleanup`
  **PASS** and `owned_resources_released` **PASS** on the absent-baseline host (D2); staged
  probe executable and executed (D3); `artifacts_unchanged_after` reports the honest
  "executed identity artifact is missing" (D4).
- **First real probe evidence.** T0: `dropped_events 0`, `loss {kernel_unsupported_shape: 2}`.
  T1: `dropped_events 14,572`, `loss {admission_quota_full: 14572, kernel_preview_truncated:
  30004, kernel_scope_miss: 53, kernel_unsupported_shape: 20}`, `loss_truncated false`,
  `loss_omitted_count 0`, `instance_match`/`epoch_match` true. Complete loss map; every code
  preserved with its count, **none zeroed**. No loss PASS is claimed (gate NOT RUN).
- **New blocker D5.** Core started (`core management API ready` on 127.0.0.1:31029; DB
  7,286,784 B, WAL, migrations 34) but `sat_bootstrap_user` failed with **`Error code 5:
  database is locked`** and `users = 0`: the `create user` CLI re-opens the DB and runs
  migrations in a write transaction while live Core is still seeding startup state
  (`app.rs:96-104`, `db/mod.rs:28-60`, `busy_timeout` 3 s). The harness then records the
  misleading `core_start FAIL (Core did not start)` and returns before any saturation gate.
- **Status:** **9 PASS / 1 FAIL / 22 NOT RUN.** FAIL `artifacts_unchanged_after`. All 21
  saturation gates + `host_attestation_operator` NOT RUN; `sat_spool_bytes_bounded` NOT RUN
  (no complete-window evaluation); `sat_loss_counters_monotonic` NOT RUN (T2 absent);
  `sat_loss_reported` NOT RUN (needs T2). `finalize` exit 2; `acceptance` exit 1
  (`ok:false`, `inconclusive:true`). Failed report preserved.
- **Host clean.** Before/after snapshots identical (`state_sha256=c7c5decc…9fd9`,
  `state_complete=1`); after teardown no Guard/fixture/probe processes, no netns,
  `/run/netns` absent, 0 BPF pins, no resilience cgroup, lab/stage/scope removed; production
  `hydra-core` pid 684 untouched; prior labs untouched. Secrets scan: 72 files, **0 hits**.
- **Next exact task.** Reviewed fix for D5 (bounded wait for Core DB readiness and/or bounded
  `SQLITE_BUSY` retry for bootstrap, with a test and an honest diagnostic distinct from
  "Core did not start"), then re-run preflight → sampler-before-burst burst → T0/T1/T2 probe
  → pressure → recovery → postflight → acceptance on Team1. No inline fix, no gate weakening.

## 47. Team2 TB-05 distinct-UID run 9 — preflight 16/16; Guard attaches with CAP_PERFMON and capture is durable; TCP blocked by zero projected traffic rows — 2026-12-09

**Team2-only, Guard-only.** Inputs: round-11 harness + DECISIONS 047. Report:
`docs/team2-guard-identity-run9.md`; evidence
`/tmp/opencode/team2-identity-run9-20261208-qkye4glt/`. Token `qkye4glt`; host had zero residue.
Stage regenerated from the round-11 harness: `source-26` **26/26** (`acdb7010…`), `stage-all`
**33/33** (`9a31d315…`) locally and on host; pins guard `6f835ffa…` (6 075 760), core `89f41a8c…`
(23 741 976), config `705c8eda…`, probe `6c1d94da…`, object `013e95e4…` (`guard_embeds_object`
PASS). Identity-pair `3e1a6c0f…` MISSING/optional. Local pinned store untouched.

- **Preflight PASS 16/16, rc 0.** `exec_stage_permitted` PASS; `guard_embeds_object` PASS.
- **DECISIONS 047 confirmed on the live Guard.** CapInh/Prm/Eff/Bnd/Amb all
  `0x000000c000001000` = **CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON**, `NoNewPrivs=1`, uid 61001:61000;
  `uid_guard_caps_exact` PASS (exact match), `uid_guard_caps_least` PASS.
- **Capture attached and became durable.** `attachments` ingress+egress on `vhid73a916a9s`,
  `tcx_probe=ok`, `durable=true`, `durable_sequence` **20→40**, `acked_floor=40`; Guard log
  `INFO guard capture started from startup snapshot revision=1 started=true`; Core
  `connected=true`, `applied_revision=1`, `capture_source` row, `capture_ack=40`.
- **TCP FAIL rc 1**: 49 PASS / **4 FAIL** / 0 required NOT RUN / 9 diagnostics NOT RUN. FAILs:
  `uid_capture_works` (Core traffic rows empty `{}`), `uid_traffic_rows_scoped` (`[]` !=
  `['guard-tcp']`), `uid_positive_continues_after_negative` (empty), `uid_negative_no_telemetry`
  (61004 window: `kernel_unsupported_shape` 18→19).
- **Product fact:** capture is `degraded: true` with `kernel_unsupported_shape` 18–24,
  `kernel_preview_truncated` 6–12, `kernel_scope_miss` 2; Core **ACKed 40 capture records** yet
  its own `traffic_flows`/`traffic_messages` are empty (`traffic_rows=0`, `traffic_counts={}`).
  The harness queries the product tables directly, so this is a product capture→ingest→projection
  outcome. **Attribution not over-claimed:** `normalize()` collapses kernel-`UnsupportedShape` and
  scope-`match_packet=None` into one loss reason and `preview_bytes=128` truncates 129–200-byte
  fixture payloads; discriminating needs a retained spool/DB, which the harness deletes and the
  stop rule forbids re-running for. Recommended (non-workaround) harness improvement: retain a
  bounded spool sample + Core `traffic_*` counts on failure.
- **Secondary (harness measurement):** `uid_negative_no_telemetry` compares volatile,
  **non-monotonic** kernel loss counters (`unsupported_shape` 20→18→18→19) and can FAIL spuriously.
- **Round-11 `uid_production_unchanged` fix confirmed:** host compare all-`true` incl. `nft` and
  `production_pids` (run 8's false FAIL gone).
- **Host untouched/clean:** 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*` procs, 0 netns, 0 veth;
  `passwd`/`group` unchanged; ids 61000–61006 never owned; no remount/bind/setcap. Secrets: 219
  files, **0 hits**.
- **Not run:** udp, postflight, acceptance (exit **1**), all 9 diagnostics.
- **Next exact task.** Product: investigate capture→projection (40 ACKed records → 0 traffic rows,
  `degraded` + `unsupported_shape`); retain spool/Core counts on failure to discriminate
  classification vs projection. Harness: make `uid_negative_no_telemetry` counter-stable. Then
  preflight → tcp → udp (fresh token) → acceptance on Team2.

## 48. Team2 TB-05 distinct-UID run 10 — preflight 16/16; zstd traffic rows genuinely projected; one transient Guard-status read fails `uid_capture_works` — 2026-12-09

**Team2-only, Guard-only.** Inputs: round-12 harness. Report:
`docs/team2-guard-identity-run10.md`; evidence
`/tmp/opencode/team2-identity-run10-20261209-v9nahg6x/`. Token `v9nahg6x`; host had zero residue.
Stage regenerated from the round-12 harness: `source-26` **26/26** (`d537ac9f…`), `stage-all`
**33/33** (`085f19da…`) locally and on host; pins guard `6f835ffa…`, core `89f41a8c…`, config
`705c8eda…`, probe `6c1d94da…`, object `013e95e4…`. Static suites `test_uid.py` 533/0,
`test_shell.sh` all passed; 16-row preflight, `GUARD_CAP_MASK` `0xc000001000`.

- **Preflight PASS 16/16, rc 0** (`exec_stage_permitted` PASS).
- **Round-12 storage fix CONFIRMED.** `traffic_storage = "zstd"`; positive `flows=5 messages=10
  rows=5 services=["guard-tcp"] ack=20`; after negatives `flows=10 messages=20 rows=10 ack=40`;
  all three negative peers `rows=0 {flows:0,messages:0} services []`. **Run 9's zero rows was the
  probe's `type='table'` bug, now fixed** — the `preview_bytes=128`/classification hypotheses are
  not the failure mode. `uid_traffic_rows_scoped` PASS.
- **Capture durable.** ingress+egress attached on `vhid108dd004s`, `tcx_probe=ok`, same
  instance/epoch/spool hash in all 8 snapshots, Core `capture_ack` 20→40, `capture_source` row,
  `backend_guard.connected=true applied_revision=1`, `wait_for_capture` succeeded. Guard caps
  exactly `0xc000001000` (CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON), `NoNewPrivs=1`.
- **TCP FAIL rc 1: 52 PASS / 1 FAIL / 0 required NOT RUN / 9 diagnostics NOT RUN.** The only FAIL
  is `uid_capture_works`. `positive-after` (21:19:51) reported `durable=false seq=0 acked_floor=0
  spool_bytes=0` for instance `b0f94be1-…`/epoch `51b43114-…`/spool `85f010ab…`; the **same
  instance/epoch** reported `durable=true seq=20 ack=20` at 21:19:53, and the Core DB already had
  `flows=5 messages=10 ack=20`. Mechanism (`grpc/control.rs:57-70`): `durable` derives from
  in-memory `spool.status().durable_seq` while `epoch_id` comes from the persisted epoch, so a
  capture restart/cutover (Core applies revision 1 after connect) can briefly serve a valid epoch
  with zeroed counters, self-healing in ~2 s. **Product `/status` transient + single-sample gate**;
  reported, not worked around.
- **Negative telemetry PASS** with the new semantics: no projected row, no rejected/dropped
  increase, `durable_sequence` 20→20; kernel counters recorded not judged (`61003: 9→15`,
  `root: 15→17` unsupported_shape).
- **Host untouched/clean:** compare all-`true`; 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*` procs, 0
  netns, 0 veth; `passwd`/`group` unchanged; ids 61000–61006 never owned. Secrets 221 files, 0 hits.
- **Not run:** udp, postflight, acceptance (exit **1**), all 9 diagnostics.
- **Next exact task.** Choose ONE reviewed fix: (a) harness — bounded confirmation read for
  `uid_capture_works` (or accept durability from the `wait_for_capture` success path); or
  (b) product — stop publishing zeroed in-memory spool counters under a valid persisted epoch.
  Then preflight → tcp → udp (fresh token) → acceptance on Team2.

## 48. Team1 SAT-1 `spool_cap` run 3 — 30 PASS / 2 NOT RUN, acceptance exit 1 (out-of-scope scan cap) — 2026-12-09

**Team1-only, Guard-only, bounded.** Authority: round-11 review (one blocking finding B1) plus the
parent-verified round-12 fix. Harness `driver.sh cf7906fd…`, `saturation_lib.sh 0ff690f7…`,
`verify_saturation.py 6093ebba…` (unchanged), `test_shell.sh cea36226…`,
`test_producer_integration.sh 4af5bf6f…`, `README.md 8c059958…`; local suites green (53
producer-integration checks + saturation/shell/host/resource/selftest). Pins and all five product
artifacts verified on the build host and on staged bytes. Report:
[`docs/team1-guard-sat1-run-3.md` — `team1-guard-sat1-run-3.md` (deleted); evidence
`/tmp/opencode/team1-sat1-run3-20261209-c66e3366/`. Token `c66e3366`.

- **First run to evaluate the full saturation phase: 30 PASS / 0 FAIL / 2 NOT RUN.** Preflight 5/5;
  Guard ingress+egress attached; pre/post fixtures `ok:true`; sampler started **3.3 ms before** the
  burst (1 pre-burst sample, 260 post-burst, max gap 0.252 s, `complete_window`); 30,000 UDP × 512 B
  = 15,360,000 B at 750 pps for 40 s with identical sender/sink digests; spool 6,366 → **8,388,982 B**
  over the 8,388,608 B quota.
- **Probe T0/T1/T2 all measured** with complete untruncated loss maps. T1/T2 `dropped_events 14,572`;
  `loss {admission_quota_full:14572, kernel_preview_truncated:30004, kernel_scope_miss:53,
  kernel_unsupported_shape:24/25}`; T0 `{kernel_unsupported_shape:3}`. `sat_loss_counters_monotonic`
  **PASS** (`dropped=[0,14572,14572]`, all 4 reasons non-decreasing, `t0<=burst<=t1<core<=t2`); every
  code preserved with its count, none zeroed. Core drained `ack=15446=durable`, holes empty, no
  semantic/unknown/other-epoch/other-service loss, no duplicates (messages 15441/15441, flows 3/3,
  events 13/13), correct capture-source identity, recovery 0 → 15,453, no OOM.
- **Round-11/12 fixes confirmed:** readiness waits for `core management API ready`; `bootstrap_user`
  is a separate diagnostic; bounded busy retry fired (attempts 1–3 `database is locked`, attempt 4
  created the user) at the reviewed bound; B1 row split present and the production row emitted PASS.
- **Acceptance exit 1 (`ok:false`, `inconclusive:true`), finalize exit 0 (`result: PASS`, host
  unchanged).** The single problem is `sat_out_of_scope_untouched` **NOT RUN**; `host_attestation_operator`
  is NOT RUN by design.
- **Real harness defect D6.** `verify_saturation.py MAX_MESSAGE_PAGES_PER_FLOW = 8` (800 messages)
  cannot exhaust a legitimate burst flow — this run had one flow with **15,429 messages**, so the
  scan returned `complete=false` and the gate is structurally unreachable on a successful
  `spool_cap` run. It fails closed (no false PASS). Candidate fixes: raise the per-flow cap within
  `MAX_TOTAL_MESSAGE_PAGES = 2048`, scale it with the durable sequence, or prove the property at flow
  granularity.
- **Host clean.** Before/after snapshots identical (`state_sha256=c7c5decc…9fd9`, `state_complete=1`,
  after bound to status `c6bbf4bc…dfc6`); after teardown no Guard/fixture/probe processes, no netns,
  `/run/netns` absent, 0 BPF pins, no resilience cgroup, lab/stage/scope removed; production
  `hydra-core` pid 684 untouched; prior labs untouched. Secrets scan: 100 files, **0 hits**.
- **Next exact task.** Reviewed round-13 fix for D6 (burst-shaped per-flow message page budget with a
  test that a 15k-message flow scans complete and that an incomplete scan still fails closed), then
  re-run preflight → sampler-before-burst burst → T0/T1/T2 probe → pressure → recovery → postflight →
  acceptance on Team1. No inline fix, no gate weakening, no threshold movement.

## 49. Team1 SAT-1 `spool_cap` run 4 — 31 PASS / 1 NOT RUN, acceptance exit 0 (`ok:true`) — 2026-12-09

**Team1-only, Guard-only, bounded.** Authority: round-13 review
`APPROVE_FOR_TEAM1_SAT1_RERUN` (no blocking findings). Harness `driver.sh 207e1a93…`,
`saturation_lib.sh bbbe354f…`, `verify_saturation.py 4236c233…`, `test_shell.sh c66e4b67…`,
`test_producer_integration.sh 4af5bf6f…`, `README.md 8471d7c6…`; local suites green (53
producer-integration checks + saturation/shell/host/resource/selftest). Pins and all five product
artifacts verified on the build host and on staged bytes. Report:
[`docs/team1-guard-sat1-run-4.md` — `team1-guard-sat1-run-4.md` (deleted); evidence
`/tmp/opencode/team1-sat1-run4-20261209-4bf3348f/`. Token `4bf3348f`.

- **All 21 saturation gates PASS, including the two that blocked runs 1–3.** `finalize` exit 0
  (`result: PASS`, host unchanged, after bound to `status_sha256=19c1dd05…`); `acceptance` exit
  **0** with `ok:true`, `inconclusive:false`, `problems:[]`; driver exit **3** only because
  `host_attestation_operator` is NOT RUN.
- **`sat_out_of_scope_untouched` completed and PASSED** — `complete:true`, `unscanned_flows:0`,
  `message_page_allowance:157`, `pages:158`, `messages:15441`, `captured:false`. The dominant flow
  held **15,429** messages (155 message pages), so round 13's durable-derived allowance
  (`ceil(15446/100)+2 = 157`) is exactly what let the scan exhaust every `next_cursor`. No cap,
  threshold or detection rule was changed by this run and no load was raised. Read-only
  corroboration: all 5 lab flows carry `upstream_port 21090`; zero flows with 21999.
- **`sat_loss_counters_monotonic` PASS** with **five** loss reasons from the real probe:
  `admission_queue_full:1`, `admission_quota_full:14571`, `kernel_preview_truncated:30004`,
  `kernel_scope_miss:52`, `kernel_unsupported_shape:24` (T0 `{kernel_unsupported_shape:2}`),
  `dropped=[0,14572,14572]`, all non-decreasing, `t0<=burst<=t1<core<=t2`, maps untruncated
  (`loss_truncated:false`, `loss_omitted_count:0`), every code preserved with its count.
- **Measured:** preflight 5/5; Guard ingress+egress attached; pre/post fixtures `ok:true`; sampler
  started 3.3 ms **before** the burst (1 pre-burst sample, 260 post-burst, max gap 0.252 s,
  `complete_window`); 30,000 UDP × 512 B = 15,360,000 B at 750 pps for 40 s with identical
  sender/sink digests; spool 6,351 → **8,388,955 B** over the 8,388,608 B quota (+347 B, an
  observation, not a threshold change); Core drained `ack=15446=durable`, holes empty, no
  semantic/unknown/other-epoch/other-service loss rows, no duplicates (messages 15441/15441, flows
  3/3, events 13/13), correct capture-source identity, recovery 0 → 15,453, no OOM.
- **No harness defect found in this run.** Round 13's allowance behaved exactly as reviewed; the
  earlier D1–D6 fixes were re-verified in production. Non-blocking: the bootstrap busy retry fired
  again (attempts 1–3 `database is locked`, attempt 4 succeeded) inside the reviewed bound; T1/T2
  report `degraded:true` with `kernel_preview_truncated 30004` and `kernel_scope_miss 52` — real
  measured facts that must not be silently dropped later.
- **Host clean.** Before/after snapshots identical (`state_sha256=c7c5decc…9fd9`, `state_complete=1`);
  after teardown no Guard/fixture/probe processes, no netns, `/run/netns` absent, 0 BPF pins, no
  resilience cgroup, lab/stage/scope removed; production `hydra-core` pid 684 untouched; prior labs
  untouched. Secrets scan: 97 files, **0 hits**. Evidence package kept compact (576 KB) — the 19 MB
  lab DB and the staged probe copy were not retained, per instruction.
- **Remaining NOT RUN:** `host_attestation_operator` only (external operator attestation; a raw PASS
  is rejected by design). SAT-2 `kernel_ring` and TB-RES `resource` stay UNAVAILABLE by design;
  Proxy/mixed/mirror/SHADOW/FAST/STRICT_RESPONSE/TB-05 out of scope. No release claim, no
  self-approval.
- **Evidence durability note.** The run-4 and run-3 packages verify intact against their own
  `package-sha256.txt` (99/99 and 103/103 files). The **`raw/` subtrees of the run-1 and run-2
  packages were removed by something outside this run's commands at 00:37:08** (both directories
  share that exact ctime/mtime; no such deletion was issued here, and `systemd-tmpfiles-clean` last
  ran at 20:59 the previous evening). Their top-level deliverables (report, gate table, `status.tsv`,
  acceptance, host before/after, hash manifests) all still verify, and the measured numbers survive
  in `docs/team1-guard-sat1-run-1.md` / `run-2.md` and `PROCCESS.md` §46–§47. Recorded so the ledger
  does not imply those raw subtrees are still inspectable.
- **Next exact task.** Obtain the independent external operator attestation and re-run
  `finalize` + `acceptance` on this retained evidence; do not synthesise the gate.

## 49. Team2 TB-05 distinct-UID run 11 — TCP PASS 53/53; UDP blocked by a round-13 confirmation-gate defect — 2026-12-09

**Team2-only, Guard-only.** Authority: `.review-20261208/uid-round13/review.md`
(APPROVE_FOR_BOUNDED_TEAM2_UID_RUN). Report: `docs/team2-guard-identity-run11.md`; evidence
`/tmp/opencode/team2-identity-run11-20261209-omq6vkis/`. Tokens TCP `omq6vkis`, UDP `m5xly23m`;
host had zero residue. Stage regenerated from the round-13 harness: `source-26` **26/26**
(`6a8fb8f4…`), `stage-all` **33/33** (`0a4916d1…`); pins guard `6f835ffa…` (6 075 760), core
`89f41a8c…` (23 741 976), config `705c8eda…`, probe `6c1d94da…`, object `013e95e4…`. Static
suites `test_uid.py` 553/0, `test_shell.sh` all passed; 16-row preflight; `GUARD_CAP_MASK`
`0xc000001000`.

- **Preflight PASS 16/16, rc 0** (`exec_stage_permitted` PASS).
- **TCP PASS, rc 0: 53 PASS / 0 FAIL.** `uid_capture_works` PASS via the confirmation series with
  the transient **recorded**: first sample `durable=False seq=0 ack=0`, durable `seq=20` after
  **1289 ms** on the same instance/epoch/spool. `traffic_storage="zstd"`; positive `flows=5
  messages=10` ack 20; after negatives `flows=10 messages=20` ack 40; negatives rows=0. Guard caps
  exactly `0xc000001000`, `NoNewPrivs=1`. `uid_negative_no_telemetry` PASS with kernel counters
  recorded (61003 16→17, 61004 17→18).
- **UDP FAIL, rc 1: 52 PASS / 1 FAIL.** `uid_capture_works` = **`ACK 16 is beyond the durable
  sequence 14`**. **Real harness defect:** `_confirmed_capture` returns the *first* durable sample
  (seq 14 @1279 ms) and `gate_capture_works` compares Core's ACK against it, but capture keeps
  advancing — the **same series** reaches `seq 16 ack 16` at 12061 ms and 14807 ms (inside the
  15 s bound) and Core `ack=16`. The product is consistent (Guard reaches 16, Core ACKs 16, UDP
  `uid_traffic_rows_scoped` and `uid_positive_continues_after_negative` PASS; `traffic_storage
  zstd`, positive `flows=2 messages=12` ack 16, after negatives `flows=4 messages=24` ack 30).
  Not worked around: no re-run, no harness edit.
- **postflight NOT RUN** (stop on first FAIL). **Acceptance exit 1** — both bindings accepted, FAIL
  only on the UDP status.
- **Host untouched/clean:** compare all-`true` (incl. nft, production_pids); 0 `/run` lab, 0 `/opt`
  stage, 0 `hydra-*` procs, 0 netns, 0 veth; `passwd`/`group` unchanged; ids 61000–61006 never
  owned; pinned store untouched. Secrets 99 files, 0 hits. Evidence package kept small (556 K, no
  bulk raw lab copies).
- **Not run:** postflight, all 9 diagnostics on both transports.
- **Next exact task.** Reviewed round-14 fix: compare Core's ACK against the **latest/max** durable
  sequence in the series (early stop ends sampling, it must not freeze the expected sequence); keep
  identity pinning, durable/seq/ack requirements, Core agreement, bound cap, transient recording,
  and add a 14→16 advancing-series test expecting PASS. Then preflight → tcp → udp (fresh tokens) →
  postflight → acceptance on Team2.

## 50. Delivery-status consolidation — 2026-12-09 (docs only; no runtime, no build)

**What this entry is.** A dated additive pointer for the 2026-12-09 update of
[`docs/DELIVERY_STATUS.md`](docs/DELIVERY_STATUS.md) (now snapshot date 2026-12-09). It adds no run, no
measurement and no gate; every fact below already exists in §46–§49, the run reports or a review
artifact. Historical entries above are unchanged.

- **SAT-1 G8a is substantially green, not accepted.** Run 4: **31 PASS / 0 FAIL / 1 NOT RUN** over
  32 required rows, `acceptance` exit **0** (`ok:true`, `inconclusive:false`, `problems:[]`), driver
  exit **3** only for `host_attestation_operator`. That single NOT RUN needs an **independent external
  operator attestation**; it is not synthesised and no raw PASS substitutes for it. After the
  attestation, `finalize` + `acceptance` are re-run **on the retained run-4 evidence** — run 4 is not
  repeated and no cap, allowance, threshold or load is moved. SAT-2 `kernel_ring` and TB-RES
  `resource` stay **UNAVAILABLE by design** and are untouched by this result.
- **Distinct-UID G9 is substantial progress, not accepted.** Runs 9–10: preflight **16/16**, Guard
  attached with exactly `CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON` (DECISIONS 047), capture durable,
  `traffic_storage "zstd"` with genuine projection (positive `5/10/20`, after negatives `10/20/40`,
  negative peers `0`). Run 10's single FAIL was a single-sample durability gate over a legitimate
  startup transient; **round 13** replaced it with a bounded confirmation series
  (`APPROVE_FOR_BOUNDED_TEAM2_UID_RUN`, `.review-20261208/uid-round13/review.md`). **Run 11 was
  still in progress when this entry was written and is deliberately not consumed here — it is not a
  result of this entry** (its own dated entry is the record); UDP/postflight/both-transport
  acceptance remain unreported as of this entry.
- **M3 counters are approved, not run.** Harness **round 7** is
  `APPROVE_FOR_BOUNDED_TEAM2_M3_RUN` (`.review-20261208/m3-round7/review.md`, no false-PASS path
  found); case 4 is **expected to report NOT RUN** on the probe's exact policy-set pin after the
  phase-1 quiescence. **No counter, saturation, queue-full or drop-rate measurement exists.**
- **Evidence-deletion ownership — clarified, not a mystery.** §49 recorded that the `raw/` subtrees
  of the SAT-1 run-1 and run-2 `/tmp` packages disappeared at ~00:37:08 "by something outside this
  run's commands". That was the **parent session's deliberate `/tmp` cleanup**, because both packages
  are **superseded by run 3** (whose report, gate table, acceptance output and hash manifests were
  retained). It was **not** any run's own command and **not** `systemd-tmpfiles-clean`. Run-3/run-4
  packages verify fully (103/103 and 99/99 files), the run-1/run-2 top-level deliverables still
  verify, and their measured numbers survive in §46–§47 and the run reports.
- **No promotion.** This consolidation does not approve release, production, whole-product,
  least-privilege, Proxy or mixed-plane anything; it does not accept distinct-UID, M3 or SAT-2; and
  it does not re-score runs 1–3, whose failures stay recorded as failures.

## 50. Team2 TB-05 distinct-UID run 12 — TCP PASS 53/53; UDP 52 PASS with one mandatory NOT RUN (`uid_root_not_authorized`); acceptance NOT RUN — 2026-12-09

**Team2-only, Guard-only.** Authority: `.review-20261208/uid-round14/review.md`
(APPROVE_FOR_BOUNDED_TEAM2_UID_RUN). Report: `docs/team2-guard-identity-run12.md`; evidence
`/tmp/opencode/team2-identity-run12-20261209-3toqdz3p/`. Tokens TCP `3toqdz3p`, UDP `gy0vk9r1`;
host had zero residue. Stage regenerated from the round-14 harness: `source-26` **26/26**
(`2bcd0946…`), `stage-all` **33/33** (`d4f01f9d…`); pins guard `6f835ffa…` (6 075 760), core
`89f41a8c…` (23 741 976), config `705c8eda…`, probe `6c1d94da…`, object `013e95e4…`. Static
suites `test_uid.py` 569/0, `test_shell.sh` all passed; 16-row preflight; `GUARD_CAP_MASK`
`0xc000001000`.

- **Preflight PASS 16/16, rc 0.**
- **TCP PASS rc 0: 53 PASS / 0 FAIL.** `uid_capture_works` PASS — transient recorded: durable
  `seq=20 ack=20` after **1375 ms** (first sample durable=False seq=0). `traffic_storage="zstd"`,
  positive `flows=5 messages=10` ack 20, after negatives `flows=10 messages=20` ack 40, negatives
  rows=0. Postflight rows **7/7 PASS**.
- **UDP NOT RUN rc 3: 52 PASS / 0 FAIL / 1 mandatory NOT RUN.** `uid_capture_works` PASS — the
  round-14 fix confirmed: durable `seq=14` after 1284 ms, **advanced to `seq=16` at 12157 ms**, ACK
  compared against `durable_sequence_max` (this is exactly the run-11 failure shape, now passing).
  `traffic_storage="zstd"`, positive `flows=2 messages=12` ack 16, after negatives `flows=4
  messages=24` ack 30. Postflight rows **7/7 PASS**. Guard caps exactly `0xc000001000` on both.
- **The NOT RUN is a harness defect (fail-closed).** `uid_root_not_authorized` =
  *"negative-0: Core reports a connect failure, not an accepted-then-dropped peer"*. OS connect was
  `connected_then_eof`, `bytes_sent=0`, uid 0/gid 0/groups [61000]; `guard_source_rows=0`,
  `traffic_rows=0` — the security property holds. Core persisted the **bare**
  `"guard backend is not connected"` (connect-failure shape) instead of `"guard status failed: …"`.
  `reconcile.rs:252-292` writes the bare string on `connect()` error and the status shape on a
  post-connect `status()` error; both follow the Guard's accept-then-drop of uid 0, so which one
  Core records is racy. **Within-run control:** the *same UDP run* PASSed negative-61004 with
  "OS connect succeeded + Guard status failure (drop)" — so the path works and root lost the race.
  Also noted: `classify_probe`'s docstring claims the persisted shape carries `: <connect error>`,
  but the product persists the bare string (classification still correct; docstring inaccurate).
- **Acceptance `--require-both --require-bindings`: NOT RUN, exit 3** (both bindings accepted; only
  the UDP NOT RUN row fails the run).
- **Host untouched/clean:** compare all-`true`; 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*` procs, 0
  netns, 0 veth; `passwd`/`group` unchanged; ids 61000–61006 never owned; pinned store untouched.
  Secrets 98 files, 0 hits. Evidence package kept small (552 K, no bulk raw lab copies).
- **Not run:** all 9 diagnostics on both transports.
- **Next exact task.** Reviewed round-15 fix: accept the bare `"guard backend is not connected"` as
  accept-then-drop **only when** OS connect is `connected_then_eof`/`connected_open` with
  `bytes_sent=0`, `guard_source_rows=0` and `traffic_rows=0` for that peer (the OS probe already
  proves the socket opened then closed); keep every FAIL condition and add tests for both Core
  shapes. Then preflight → tcp → udp (fresh tokens) → postflight → acceptance on Team2.

## 51. Team2 TB-05 distinct-UID run 13 — BOTH transports PASS (53/53 each), postflight 7/7 both, acceptance PASS rc 0 — 2026-12-09

**Team2-only, Guard-only.** Authority: `.review-20261208/uid-round15/review.md`
(APPROVE_FOR_BOUNDED_TEAM2_UID_RUN). Report: `docs/team2-guard-identity-run13.md`; evidence
`/tmp/opencode/team2-identity-run13-20261209-476ncnou/`. Tokens TCP `476ncnou`, UDP `pl4o855q`;
host had zero residue. Stage regenerated from the round-15 harness: `source-26` **26/26**
(`a2918264…`), `stage-all` **33/33** (`2a920e57…`); pins guard `6f835ffa…` (6 075 760), core
`89f41a8c…` (23 741 976), config `705c8eda…`, probe `6c1d94da…`, object `013e95e4…`. Static
suites `test_uid.py` 592/0, `test_shell.sh` all passed; 16-row preflight; `GUARD_CAP_MASK`
`0xc000001000`.

- **Preflight PASS 16/16, rc 0.**
- **TCP PASS rc 0: 53 PASS / 0 FAIL.** `uid_capture_works` PASS — durable `seq=20 ack=20` after
  **1324 ms**; `traffic_storage="zstd"`, positive `flows=5 messages=10` ack 20, after negatives
  `flows=10 messages=20` ack 40, negatives rows=0. Postflight rows **7/7 PASS**.
- **UDP PASS rc 0: 53 PASS / 0 FAIL.** `uid_capture_works` PASS — durable `seq=14` after **1293 ms**,
  **advanced to `seq=16` at 12118 ms**, ACK compared against the latest; `traffic_storage="zstd"`,
  positive `flows=2 messages=12` ack 16, after negatives `flows=4 messages=24` ack 30. Postflight
  rows **7/7 PASS**.
- **Root peer PASS on both:** *"negative-0: OS connect succeeded + Guard status failure (drop)"*
  (Core persisted the `guard status failed` shape; `guard_source_rows=0`, `traffic_rows=0`, OS
  `connected_then_eof` bytes_sent=0 uid 0). The round-15 bare-shape acceptance path was **not
  exercised** this run; its unconditional FAIL conditions did not fire.
- **Guard caps** exactly `0xc000001000` (CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON), `NoNewPrivs=1`, both.
- **Acceptance `--require-both --require-bindings`: PASS, exit 0** — both status files 53 PASS /
  0 FAIL, both bindings re-hashed cleanly (`PASS distinct-uid acceptance`).
- **Host untouched/clean:** compare all-`true`; 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*` procs, 0
  netns, 0 veth; `passwd`/`group` unchanged; ids 61000–61006 never owned; pinned store untouched.
  Secrets 101 files, 0 hits. Evidence package kept small (564 K, no bulk raw lab copies).
- **Not claimed:** the nine diagnostics remain NOT RUN on both transports; no whole-product or
  release claim (bounded TB-05 distinct-UID gate only).
- **Defects:** none observed.

## 52. Team2 M3 Guard mirror saturation run 1 — BLOCKED before preflight (no case started) — 2026-12-09

**Team2-only.** Authority `.review-20261208/m3-round7/review.md`
(APPROVE_FOR_BOUNDED_TEAM2_M3_RUN). Report `docs/team2-guard-m3-run1.md`; evidence
`/tmp/opencode/team2-m3-run1-20261209-m3b1/` (76 K, secrets CLEAN). **0 of 4 cases started, 0 gate
rows, 0 probe samples, 0 counters.** Nothing measured; no PASS/INCONCLUSIVE/NOT RUN case result.

- **Blocker B1 — no SSH credential.** Team2 reachable (TCP/22, `SHA256:Rooligim…9jJQw`), server
  advertises `publickey,password`; all nine local keys rejected, no agent, no
  `TEAM2|HYDRA_M3|SSH_PASS|ROOT_PASS` variable in any readable process environment, no credential
  file. Nothing guessed or mined.
- **Blocker B2 — harness pin drift.** `m3_main.verify_production_inputs` refuses `--execute`
  (exit 2): `host-snapshot.sh` on disk is `a41300aa…7ea8`, pinned `36e77c43…a33e`; mtime
  **2026-12-08 23:42**, after the **23:02** M3 review — a post-review edit by the distinct-UID
  workstream (nft counter normalisation + self-PID filtering). Suite now **279/280**. Not worked
  around; needs a reviewed re-pin or an authorised staged copy of the pinned bytes.
- **Ready:** probe `b70905c3…` (1 851 600, 0755), guard `6f835ffa…` (6 075 760), core
  `89f41a8c…` (23 741 976), object `013e95e4…` (182 368), config `705c8eda…` (4 498) all exact;
  5 hard-pinned helpers and `bootstrap_user.py` exact; closure `ok:True`.
- **Case 4** remains expected to report NOT RUN on the probe's exact policy-set pin; that path was
  not exercised.
- **Host untouched:** no SSH session, lab, netns, cgroup, stage, process or socket on Team2; no
  fabricated attestation. Local `/tmp/m3-*` scratch removed.
- **Not claimed:** no counter, saturation, mirroring, capability or release claim; `DELIVERY_STATUS.md`
  untouched.

## 53. Team2 M3 Guard mirror saturation run 2 — BLOCKED: production entrypoint cannot start a case — 2026-12-09

**Team2-only.** Authority `.review-20261208/m3-round7/review.md`
(APPROVE_FOR_BOUNDED_TEAM2_M3_RUN); pin drift resolved, re-pin `host-snapshot.sh` `a41300aa…`
verified. Report `docs/team2-guard-m3-run2.md`; evidence
`/tmp/opencode/team2-m3-run2-20261209-m3r2k9x/` (372 K, 64 files, secrets CLEAN). **0 of 4 cases
measured, 0 probe samples, 0 mirror counters.**

- **D1 (decisive).** `m3_runtime.py:1812-1819` has no production default for `seams["runner"]` /
  `seams["spawn"]`; `m3_main.py:156-158` passes no seams, so `--execute` raises `KeyError: 'runner'`
  on the first `docker ps -q`. `case_exception` NOT RUN, `lab_started:false`, no `run.json`
  (`evidence_root_missing`); the top `FAIL` is the sanitize-of-a-missing-root cascade, not a product
  failure. No test exercises `production_deps` without seams.
- **D2.** `m3_host.py:18,120-122` reads `/sys/fs/cgroup/{memory,swap,cpu}.max` at the hierarchy
  root, where cgroup v2 has no limit files → three NOT RUN gates (root: `null`; bounded cgroup
  namespace: `2147483648`/`0`/`200000 100000`).
- **D3.** `m3_labnet.py:90-100,165-179` creates the lab cgroup under the harness's own cgroup; the
  parent holds the process, so no controllers can be enabled and the child has no `memory.max`
  (`PermissionError` from session scope, delegated scope and cgroup namespace; OK only from the
  hierarchy root, where D2 fails). **D2/D3 are mutually incompatible as written.**
- **D4.** `host_no_docker_conflict` NOT RUN: Team2 runs a standing 8-container CTF lab
  (`/srv/ctf-services/*`, up 4 days). Not stopped — another standing lab, and `containers.txt` is
  attested.
- **Ready:** probe/guard/core/object/config exact; closure `ok:True`; 300 tests OK; stage 56/56
  identical (`3c75ef4c…`); real raw host before/after compare all true; `--accept` NOT RUN (exit 3).
- **Host clean:** no stage/lab/netns/cgroup/process residue, docker 8 unchanged, routes unchanged;
  credential deleted and confirmed; local scratch 63 M removed.
- **Case 4** reviewed NOT-RUN expectation not exercised.
- **Not claimed:** no counter, saturation, mirroring, capability or release claim; no harness/pin/
  flag change; `DELIVERY_STATUS.md` untouched.

## 54. Team2 M3 Guard mirror saturation run 3 — BLOCKED: production entrypoint cannot start case 1 (two harness defects) — 2026-12-09

**Team2-only.** Harness `tests/operator/guard-mirror-saturation/` at the round-7 approval plus the
reviewed round-8/9/10 deltas; no harness file edited, no cap or flag changed. Report
`docs/team2-guard-m3-run3.md`; evidence `/tmp/opencode/team2-m3-run3-20261209-m3r3k2p9/` (660 K,
secrets CLEAN). **0 of 4 cases measured, 0 probe samples, 0 mirror counters.** Case 1 FAIL (exit 1),
cases 2–4 not attempted.

- **D1 (decisive).** Fixture children are spawned as `python3 -m m3_traffic` / `-m m3_collector`
  (`m3_traffic.py:100,120`, `m3_runtime.py:177`) with `env=None, cwd=None`
  (`m3_process.py:104-109`), so they inherit the harness CWD; `LAUNCH_COMMAND_TEMPLATE`
  (`m3_contract.py:400-406`) uses a repo-root-relative entrypoint path and names no working
  directory. Measured `No module named m3_traffic` from the stage root and `/root`, `rc=0` only from
  the harness directory. The echo server dies at import, `echo-ready` is never written, and
  `_start_echo_server` raises after 10.0 s (`m3_runtime.py:801-820`) — `lab-marker` 23:33:44.547 →
  `run.json` 23:33:54.975 (10.43 s). Guard/Core never started (no `run/guard.sock`).
- **D2 (decisive, independent).** `ProcessManager.start` records `pid_identity` before
  `ip netns exec` performs `setns`+`exec` (`m3_process.py:140-150`), changing `exe` and
  `netns_inode`, both compared by `same_process` (`m3_evidence.py:299-327`). Cleanup measured
  `identity_changed` on the spawned pid with recorded `exe=/usr/bin/ip`, `netns_inode=4026531840` —
  the **initial** netns (`readlink /proc/self/ns/net`). `cleanup_verified` FAIL, owned lab state
  preserved, and `alive()` would also be false for a live echo/client (case 2 `in_flight`). A
  CWD-only relaunch would still fail.
- **D3 (minor).** `ip netns add` leaves an empty `tmpfs` at `/run/netns`; removed by the operator.
- **Now proven on a real host:** the bounded delegated scope (`own_cgroup`,
  `memory.max=2147483648`, `swap.max=0`, `cpu.max=200000 100000`, `reason: ok`), the clean-host
  docker gate (`observed_count: 0`, no `--docker-window-safe`), the round-10 `run.json` +
  `host_preflight` record, `verify_production_inputs()` clean, 112/112 stage files identical
  (`39067625…41b1a7`), 354 harness tests OK, `--accept` FAIL exit 1 (`case_count` 1 vs 4).
- **Host bracket (DECISIONS 048):** standing 8-container list recorded first; `docker stop` →
  0 running; restore `systemctl restart ctf-services.service` → **8/8 same IDs/names**; real raw
  before/after with the pinned producer, six `false` items all attributable to the authorized
  restart (image-ID column, `veth*`/`docker-proxy`/`sd_*` reload) and identical after normalising
  only the restart token; harness-internal pair true on 12/13 (only the owned nsfs mounts removed).
- **Host left clean:** no stage/lab/evidence/pinned store, no netns/`/run/netns`/cgroup/process
  residue, 8 CTF containers running; ≈101 MB removed on Team2, 68 M local scratch removed, 660 K
  package kept; credential never printed/copied (0 package hits) and left in place.
- **Case 4** reviewed NOT-RUN expectation not exercised. **Not claimed:** no counter, saturation,
  mirroring, capability or release claim; `DELIVERY_STATUS.md` untouched.

## 2026-12-09 — Team2 M3 Guard mirror saturation run 4 (BLOCKED: case 1 FAIL, 0 cases measured)

Bounded M3 run 4 on Team2 `10.58.57.3` under the round-7 + rounds 8–13 reviewed harness at HEAD
`11cb3d6` (no harness file edited, no cap/flag/pin changed). **Result: BLOCKED — 0 of 4 cases, 0 probe
samples, 0 mirror counters.** Case 1 `saturation-baseline` is a measured **FAIL** (exit 1) ~1 s after
`prepare_lab`; cases 2–4 not attempted (`run_all` hard-stops). **Cause (measured):** `prepare_lab`
writes the kernel object's **path** into `[kernel].expected_object_sha256`
(`m3_runtime.py:420` → `:478` → `m3_config.py:123`) while the pinned Guard requires a 64-hex digest
(`apps/hydra-guard/src/config/mod.rs:158-162`); `hydra-guard --config <rendered> --check` → rc 1
`expected_object_sha256 must be 64 hex characters`, `m3_runtime.py:639` → `RuntimeContractError` →
`case_exception` FAIL. Same bytes with `expected_object_sha256 = 013e95e4…b410` → `guard config is
valid`, rc 0. **New harness defect** (rounds 9–13 asserted argv/config text only); minimal fix shape
`object_sha=contract.sha256_file(self._kernel_object)` **not applied**, no workaround, no retry.
- **First real-host proof of the round-11/12/13 fixes:** echo fixture child reaches
  `exe=/usr/bin/python3.12` inside the lab netns (D1 CWD/PYTHONPATH); `owned_pids_spawn_identity`
  records the `ip` trampoline in the host netns and `owned_pids_before` the accepted post-exec
  identity in lab netns `4026532285`, `stop()` `{"ok": true, "reason": "terminated"}` (D2/identity);
  `/run/netns` `unmounted: true, removed: true, umount_rc: 0` (D3).
- **Preflight/scope/staging:** delegated `hydra-m3-m3r4d9k2.scope`, `own_cgroup`, `reason: ok`,
  `memory.max=2147483648`, `swap.max=0`, `cpu.max=200000 100000`; `host_no_docker_conflict` PASS
  `observed_count: 0` with **no** `--docker-window-safe`; all five pins exact, 133/133 stage files
  identical (`061fa7b0…7042`), 403 harness tests OK on Team2 and on the build host; reuse closure
  `ok: true` with only the declared-volatile `uid_probe.py` drift.
- **Cleanup/attestation:** cleanup `ok: true`, `not_run: false`, independent verify present; harness
  internal host pair 12/13 `true` (only the owned `/run/netns` mount). `--accept` FAIL exit 1
  (`case_count` 1 vs 4). Case 4's reviewed NOT-RUN expectation **not exercised**.
- **DECISIONS 048 bracket:** standing 8-container list recorded first; `docker stop` → 0 running,
  daemon active; restore `systemctl restart ctf-services.service` → **8/8 same IDs/names**, unit
  active; operator before/after raw compare 9 `true` / 5 `false`, all five attributable to the
  authorized restart (docker-proxy listener fds, `veth*` names in routes/qdisc, `/run/docker/netns`
  names, systemd/docker `sd_*` BPF progs) with no Hydra object anywhere.
- **Host left clean:** no `m3r4-*`/lab/evidence/pinned store/stage/netns/`/run/netns`/cgroup/unit or
  Hydra process on Team2; 8 CTF containers running; ≈103 MB removed there, local scratch removed,
  package kept (secrets scan 0 hits / 71 files). Credential only `sshpass -f`, never printed or copied;
  `/var/tmp/.lab-cred-t2` and the build-host pinned store untouched.
- **Evidence gap for the parent:** `run.json` persists no per-case gate rows
  (`m3_runtime.finalize_run:1665-1703`), so the `case_exception` reason is not self-describing after
  exit; this run's cause was re-derived with a bounded read-only `--check`.
- **Not claimed:** no counter, saturation, mirroring, capability, least-privilege, runtime or release
  claim; no case PASS or INCONCLUSIVE; `docs/DELIVERY_STATUS.md` untouched; no self-approval.

## 2026-12-09 — Team2 M3 Guard mirror saturation run 5 (BLOCKED: case 1 FAIL; capture degraded + new cleanup defect)

Round-14 harness (HEAD `11cb3d6`, untracked) on Team2 `10.58.57.3`, DECISIONS 048 quiesce bracket, one
`--execute`, four cases defined. **0 of 4 cases PASS, 0 eligible probe samples, 0 saturation counters.**
Case 1 `saturation-baseline` verdict **FAIL** (exit 1); cases 2–4 **not attempted** (`run_all` stops at
the first non-PASS). No case is INCONCLUSIVE/NOT RUN by verdict.
- **Round-14 D1 fix works, and round-14 review note 1 resolved in the good direction:** the rendered
  `[kernel].expected_object_sha256` passed `guard --check`, Guard **attached**, and every sample shows
  `kernel_object_sha256 = 013e95e4…b410` (== the staged, pin-verified `guard-ebpf.o`),
  `kernel_available: true`, `attachment_count: 1`, `tcx_probe: ok` — the attach-time digest
  **equality** against the object embedded in `hydra-guard` held; no `kernel_object_mismatch`.
- **P1 (measurement ineligibility):** capture is `degraded` on every sample with one recognized loss
  entry `kernel_unsupported_shape` (count 9) that exists **before** the baseline burst;
  `durable_sequence: 0`, `spool_bytes: 0`, `dropped_events: 0`, `capture_durable: false`. Probe gate
  `eligible_for_baseline: false` (`capture_degraded`, `capture_loss_recorded`); all 4 samples
  (sequences 0–3) ineligible, so the baseline gates are NOT RUN and the 400-message / 80 000-byte
  baseline burst produced no durable capture record. Core side was healthy: destination + policy
  created/enabled, guard history revision 2 and 5 `applied: true`, expected policy id, probe RPCs ok.
- **P2 (new harness defect, blocking):** `cleanup_verified` **FAIL** —
  `m3_runtime._remove_owned_state` unlinks a fixed file list plus only the **direct children** of
  `guard/spool`, so the Guard-created `guard/spool/segments/` (`0000000000000001.seg`, 248 218 B,
  sha256 `252193d6…c959`), `run/guard.sock`, and Core's `core/exploits/.lock` /
  `core/protocols/.lock` survive; failures are `…/guard/spool/segments` and `owned dir not empty` for
  `guard/spool`, `guard`, `core`, `run`. State was preserved (fail-closed) and then removed by the
  operator after the evidence copy. Rounds 9–14 never reached this path (Guard/Core never ran);
  **no fix applied, no workaround, no retry**.
- **Preflight/scope/staging:** delegated `hydra-m3-m3r5d9k2.scope` (`own_cgroup`, `reason: ok`,
  `memory.max=2147483648`, `swap.max=0`, `cpu.max=200000 100000`, headroom 17 626 136 576 B);
  `host_no_docker_conflict` PASS `observed_count: 0` with no `--docker-window-safe`; all five pins
  exact before and after copy, 134/134 stage files identical; reuse closure `ok: true` (only the
  declared-volatile `uid_probe.py` drift); **412 harness tests OK on Team2** (and locally).
- **Acceptance:** `--accept` **FAIL (exit 1)** — `production_marker`/`production_root`/`token` PASS,
  `case_count` FAIL (1 vs 4); it returns at `case_count`, so sample/cleanup/attestation/
  `host_preflight_recorded` are not evaluated for this run.
- **DECISIONS 048 bracket:** standing 8-container list recorded first; `docker stop` → 0 running,
  daemon active; restore → **8/8 same IDs/names**, `ctf-services` active. Operator before/after raw
  compare **9 true / 5 false**, all five attributable to the authorized restart (veth names in
  routes/qdisc, `/run/docker/netns` names, docker-proxy listener pids, systemd/docker `sd_*` BPF
  progs); no Hydra object; harness-internal pair 12/13 true (only `mounts`).
- **Host left clean:** no `m3r5-*`/lab/evidence/pinned store/stage/netns/`/run/netns`/cgroup/unit or
  Hydra process; `/opt` unchanged; 8 CTF containers running. ≈71 MB removed on Team2, ≈68 MB local
  scratch removed; package kept (460 K, 76 files, secrets 0 hits). Credential only `sshpass -f`,
  never printed/copied; `/var/tmp/.lab-cred-t2` and the build-host pinned store untouched.
- **Not claimed:** no counter, saturation, mirroring, capability, least-privilege, runtime or release
  claim; no case PASS or INCONCLUSIVE; case 4's reviewed NOT-RUN expectation still unexercised;
  `docs/DELIVERY_STATUS.md` untouched; no self-approval. Report:
  [`docs/team2-guard-m3-run5.md` — `team2-guard-m3-run5.md` (deleted).
