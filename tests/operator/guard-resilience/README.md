# Guard resilience harness — TB-04 SAT-1 `spool_cap` (SAT-2 and TB-RES UNAVAILABLE)

**Current status: round 13 (D6: the out-of-scope scan derives its per-flow
message allowance from the observed durable sequence, so a legitimate burst flow
can be exhausted and `sat_out_of_scope_untouched` is reachable, still bounded and
fail-closed). SAT-1 runtime is NOT approved and was NOT run by this round.** No
saturation, loss, monotonicity or resource PASS is claimed.

| Round | Scope | State |
|---|---|---|
| 1 | C1–C8 + Important fixes for SAT-1 | superseded |
| 2 | probe contract, no-stub safety, host correctness | superseded |
| 3 | probe join (actual CLI/JSON), host empty sets, ordering, provenance | preserved |
| 4 | probe re-pin to the approved `9178105a` tool | preserved |
| 5 | baseline identity record `e73ff881` replaces the missing pair manifest | preserved |
| 6 | executable-join fixes C1/C2 + I1–I4 | preserved |
| 7 | strict peak coverage (I-C2) + strict API base/port (I-I2) + cleanup/persist/TOC hardening | preserved |
| 8 | durable pinned store `/var/tmp/hydra-pinned-20261208` + new handoff record for the same approved bytes | preserved |
| 9 | run-1 blocker fixes: D1 Core `core/` 0700, D2 netns ownership at creation, D3 probe staging/exec, D4 missing-identity reporting | preserved |
| 10 | round-9 delivered-test defects: `expect_eq` silent pass, umask claim, Core-predicate wording | preserved |
| 11 | run-2 blocker fix D5: genuine Core readiness, bounded bootstrap retry, separate attribution, aborted-before-finalize postflight | preserved |
| 12 | B1: emit `NOT RUN` as the result column (not `NOT`); explicit Core `RUST_LOG`; row-level tests; backoff-test accuracy | preserved |
| **13** | **D6: per-flow message pagination derived from the observed durable sequence, so the out-of-scope gate can complete on a legitimate burst** | **current** |

**Probe.** The status probe component is independently approved **as a tool**
(`9178105a…`, durable handoff `fd217881…`). That is component approval only — not SAT-1
join or runtime approval. Until a real probe measurement exists,
`sat_loss_counters_monotonic` is **NOT RUN** and SAT-1 is **INCONCLUSIVE**. No
zero is synthesized.

**Identity.** The original pair manifest `3e1a6c0f…` is **MISSING** and is never
a fallback. The trust input is now the independently measured identity record
`e73ff881…` (15,725 B), approved by external review `813db99a…`
(`APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING`). The record is identity
metadata only: not runtime, pair, release or product approval, and it grants no
authority by itself. Its own `record_status: PENDING_EXTERNAL_TRUST_REVIEW` stays
historical and is never rewritten.

**SAT-2 `kernel_ring` and TB-RES `resource` are UNAVAILABLE** (exit 3 before any
mutation). Their contracts are preserved; nothing is waived.

**Every runtime gate in this directory is NOT RUN.** No VM, runtime, network,
SSH, BPF, Hydra process, listener, netns or mount has been used on the build
host. Runtime requires an independent review of this join and a separate
authorization.

---

## 0. Round 5 — baseline identity record adoption

The five product identities are unchanged and were re-measured independently:

| Role (record key) | SHA-256 | Size |
|---|---|---|
| `guard_new` | `6f835ffa…` | 6,075,760 |
| `core` | `89f41a8c…` | 23,741,976 |
| `kernel_object` | `013e95e4…` | 182,368 |
| `probe_v4` (load-only) | `6c1d94da…` | 967,560 |
| `example_config` | `705c8eda…` | 4,498 |

`probe_v4` is the **load-only** verifier and is never substituted by the status
probe `9178105a…`; the two are bound by different constants.

Adoption rules enforced in code (`verify_saturation.py`):

- `TRUSTED_MANIFEST_SHA = e73ff881…`, `TRUSTED_MANIFEST_SIZE = 15725`,
  `TRUSTED_MANIFEST_SCHEMA = hydra-guard-baseline-identities/1`;
- the **external review report bytes** (`813db99a…`) are pinned and must carry the
  verdict and the exact record SHA — a self-asserted field in the record cannot
  authorise anything;
- `--manifest` selects only a *path*; the bytes must equal the reviewed record.
  There is no `--manifest-sha256`, no "accept any" mode and no fallback to
  `3e1a6c0f…` (explicitly refused as superseded);
- the five role keys are exactly `guard_new`, `core`, `kernel_object`,
  `probe_v4`, `example_config`; an unknown sixth role is refused; a declared
  `size_bytes` must equal the measured size;
- missing/unreadable file, hash mismatch, size mismatch or schema mismatch all
  fail closed.

**Not executed here:** the future VM staging gate must verify the *actual staged
bytes*, root ownership and modes on the host. The local record is uid-1000
metadata and is **not** evidence of root VM staging.

---

## 0a. Round 6 — executable-join fixes

The full-join review found the harness non-executable; these are fixed and
covered by the new `test_producer_integration.sh`, which runs the **real** shell
functions with the real artifacts and a fresh non-existent lab.

| ID | Defect | Fix |
|---|---|---|
| **C1** | read-only preflight wrote `artifact-verify.json` into the not-yet-created lab | the verification JSON is buffered in a private `0700` temp dir and persisted only after `sat_prepare_lab_root`; a failed preflight cleans the buffer and creates no lab |
| **C2** | peak validator required `started <= burst`, which the real producer never satisfies | the sampler now starts **before** the burst with a ready handshake; the validator requires the production shape (`started <= burst <= ended`, ≥1 pre-burst sample), and **round 7 tightened this**: the mandatory `sat_spool_bytes_bounded` gate requires `coverage == complete_window` with `started_at <= burst_start` and `ended_at >= burst_end`. A partial window is reported as a sampled peak with an explicit coverage label and the gate is **NOT RUN**, never PASS. |
| **I1** | `sat_probe_tool_check ... || true` swallowed a bad probe approval | a supplied-but-invalid probe is a hard stop (exit 2) before any lab; probe execution is gated on `SAT_PROBE_TOOL_OK`; the binary is never executed |
| **I2** | default `urllib` opener honoured proxy env and followed redirects | one bounded opener: `ProxyHandler({})`, redirect refusal, short timeouts and a body bound; typed errors with no raw body. **Round 7 tightened this**: the base must be exactly `http://127.0.0.1:<owned API port>` (no `localhost`, no other/default port, no userinfo/query/fragment/base path), and every request URL must stay on that numeric host and exact port with an `/api/v1/` path. |
| **I3** | `date +%s` second granularity made ordering flaky | sub-second `date +%s.%N` for burst start/end and Core start |
| **I4** | a failed `ps` was masked as a valid empty set | `ps` output is captured first and its own exit status checked; failure/timeout marks `hydra-procs` unavailable |

The probe and identity pins are unchanged in value (`9178105a`/`1142a1f4`,
`e73ff881`/`813db99a`); only the handoff record and the file locations moved to
the durable store (round 8). The superseded `ed9a`/`f8169a`/`d691`/`3e1a` remain
refused. No runtime, VM or network was used.

---

## 0b. Round 7 — strict coverage, strict API base, cleanup hardening

The round-6 re-review confirmed the production path ready and asked for two
Important tightening fixes plus safety minors.

| ID | Defect | Fix |
|---|---|---|
| **I-C2** | the `post_burst_start` fallback could PASS the mandatory bound gate on a partial window | the bound gate now requires `coverage == complete_window`: `started_at <= burst_start`, ≥1 pre-burst sample and `ended_at >= burst_end`. Every partial window (`post_burst_start`, `no_preburst_sample`, `partial_end`, `unbounded_end`) is a *sampled* peak reported as **NOT RUN** with the coverage label in the reason. |
| **I-I2** | the URL allowlist accepted `localhost`, any port, fragments and base paths | `validate_api_base(base, expected_port)` accepts only `http://127.0.0.1:<owned port>`; `validate_api_request_url(url, expected_port)` requires that numeric host + exact port and an `/api/v1/` path; `api_request` validates against the **owned** port, never the URL's own. The driver passes `--api-port "$API_PORT"`. |
| **M-persist** | a failed buffer copy was swallowed | the copy failure now fails `sat_artifacts_unchanged` and the record. |
| **M-cleanup** | cleanup used `rm -rf` on a shell variable with no proof | `sat_preflight_buffer_removable` requires the derived prefix, a normalised exact path, a real directory, no symlink, the current uid and mode `0700`; anything else is kept as evidence and reported. |
| **M-trap** | `sat_prepare_lab_root` ran before the cleanup trap | the trap is installed immediately after the buffer is created. |
| **M-TOC** | the probe was hashed only at preflight | `sat_probe_tool_reverify` re-checks owner/mode/no-symlink/size/SHA immediately before **each** execution. |
| **M-burst-end** | `burst_end` was recorded after the sampler drain | it is recorded at the real traffic end, before the sink stop and sampler drain. |

Peak policy, stated plainly: **only a complete-window sample is a bounded
whole-burst claim.** A partial window is a measured sample and is never presented
as a whole-burst maximum.

---

## 0c. Round 8 — durable pinned store and a new handoff record

`/tmp` was cleared twice, taking the pinned inputs with it. The pinned inputs now
live in a durable store and the harness points there; `/tmp` copies are
disposable.

```
/var/tmp/hydra-pinned-20261208/          (current-user owned, uid 1000, mode 0700)
  bin/guard-status-probe                9178105a…  1,767,072 B  0755
  bin/guard-status-probe.sha256         sidecar
  artifacts/identity-list.json          e73ff881…  15,725 B
  reviews/guard-status-probe-rebuild-review.md   1142a1f4…
  reviews/guard-baseline-identity-review.md      813db99a…
  reviews/guard-resilience-round7.md             c23a72a2…
  approved-tool-handoff.json            fd217881…  4,226 B
  pinned-inputs.json                    manifest (role/path/sha256/size/mode/source/copied_at)
```

**New handoff record.** The prior record `f0af57df…` is missing and cannot be
reproduced byte-exactly (it embeds its own creation UTC). The durable record
`fd217881…` is a **new handoff for the same already-approved binary bytes**: it
names component `9178105a…` / 1,767,072 B, binds review `1142a1f4…`, records
`self_approval: false` and `not_a_sat1_approval: true`, states that it is not a
restoration of `f0af57df…`, and is not SAT-1 runtime approval.

**Harness pins (round 8).**

| Constant | Value |
|---|---|
| `DURABLE_STORE` | `/var/tmp/hydra-pinned-20261208` |
| `TRUSTED_MANIFEST_PATH` | `<store>/artifacts/identity-list.json` |
| `IDENTITY_REVIEW_REPORT` | `<store>/reviews/guard-baseline-identity-review.md` |
| `PROBE_APPROVAL_REPORT` | `<store>/reviews/guard-status-probe-rebuild-review.md` |
| `PROBE_HANDOFF_PATH` | `<store>/approved-tool-handoff.json` |
| `PROBE_HANDOFF_SHA` | `fd217881ed77683451233abc2dc29fe849c0fc1b460e8b5b7cf6e8a977133b45` |
| `PROBE_HANDOFF_SIZE` | `4226` |
| `PROBE_PRIOR_HANDOFF_MISSING_SHA` | `f0af57df…` (recorded, never accepted) |

Unchanged: `PROBE_CANDIDATE_SHA` `9178105a…`, `PROBE_CANDIDATE_SIZE` 1,767,072,
`PROBE_SOURCE_MANIFEST_SHA` `4cc9bed6…` (18 files), `TRUSTED_MANIFEST_SHA`
`e73ff881…`, `TRUSTED_MANIFEST_SIZE` 15,725, `TRUSTED_MANIFEST_SCHEMA`,
`IDENTITY_REVIEW_SHA` `813db99a…`, `PROBE_APPROVAL_REPORT_SHA` `1142a1f4…`, and
every superseded-set refusal.

**Store ownership caveat.** This host has no root privilege, so the store is
current-user `0700`. That is not evidence of root VM staging; the future VM gate
must still verify actual staged bytes, owner, modes and no-symlink.

---

## 0d. Round 9 — run-1 blocker fixes (D1–D4)

Team1 run 1 reached real measurements (preflight 5/5, Guard ingress+egress
attached, 30,000×512 B UDP, spool peak 8,388,751 B against an 8,388,608 B quota,
T1 `durable_seq=15446`, ACK 0, holes complete) and then aborted on four
deterministic harness defects. This round fixes them without weakening any gate.

**D1 — Core's database parent is now an owned private 0700.** `sat_prepare_lab_root`
previously left `core/` at `0755`, so Core failed every time with
`database parent must be an owned private directory (0700)`
(`apps/hydra-core/src/infrastructure/db/mod.rs` `protect_storage`: `uid == euid`
and `mode & 0o077 == 0`). The new `sat_apply_lab_layout` creates the lab and
`chmod 0700` the root, `run/`, `guard/`, `core/` and `artifacts/`, then asserts
`core/` is owned by the running uid at `0700`. Core's requirement is unchanged;
there is no runtime chmod workaround.

**D2 — `/run/netns` ownership is recorded at creation.** `sat_create_netns` now
calls `record_netns_ownership` immediately after the first `ip netns add`, so a
mount created on a host without a baseline `/run/netns` is attributed to this
run (`NETNS_CREATED_MOUNT_ID` set). `cleanup_netns_mount` then removes exactly
that mount (id+fstype match, no tracked netns, empty dir) and `rmdir`s the
directory only when it did not exist at baseline. A pre-existing foreign mount
is classified `preexisting` and is never unmounted.

**D3 — probe staging and exec diagnostics.** The operator-supplied probe source
may be staged at any safe mode; the harness copies it into the private lab
(`run/guard-status-probe`) with `chmod 0700` (`sat_stage_probe`) and executes
that copy, so a `0400` source can no longer cause `Permission denied`.
`sat_staged_file_decision` now returns `not-executable` for a staged file without
an execute bit (the source check passes `require_exec=0`; the executed copy is
checked with `require_exec=1`). `sat_probe_call` captures the real exit status
before any negation, so a failed exec is reported as `exit N`, never `exit 0`.

**D4 — missing executed identity is named.** `sat_artifacts_verdict` (used by
`sat_postflight`) reports `executed identity artifact is missing: <path>` instead
of the misleading `an artifact or executed identity changed`.

**Observation preserved, not "fixed".** Run 1's spool peak exceeded the quota by
143 bytes (8,388,751 vs 8,388,608). That is within the peak-sampler window and is
recorded as observed pressure; the quota threshold was not moved and
`sat_spool_bytes_bounded` still requires `coverage == complete_window`.

New tests: `test_shell.sh` (staged-file exec-bit decisions, `sat_artifacts_verdict`)
and `test_producer_integration.sh` (real `sat_apply_lab_layout` 0700 + Core
predicate, `sat_create_netns` ownership attribution, foreign-mount never removed,
`sat_stage_probe` 0700 from `0400`, `sat_probe_call` real exit code).

---

## 0e. Round 11 — run-2 blocker fix D5

Team1 run 2 produced the first real probe evidence (T0/T1 complete, untruncated
loss maps) and then aborted: Core started and served its API, but the lab admin
user bootstrap hit `database is locked`, and the harness reported that as
`core_start FAIL (Core did not start)`.

**D5.1 — genuine readiness.** `lifecycle_start_core` waits only for the API port
to listen (`lifecycle_wait_api_ready` → `ss`). In
`apps/hydra-core/src/app.rs` the port is bound at `:247`, while the
startup-complete log `core management API ready` is emitted at `:304` — after
`Database::open` migrations, every module open, `control.seed_snapshot` and the
background task spawns. `sat_start_core` now also waits, bounded (20 s), for that
source-verified marker (`sat_wait_core_startup_complete`), so "port listening"
is no longer treated as "Core finished starting". There is **no** unauthenticated
readiness endpoint: `/api/v1/system/proxy` (`api/mod.rs:187`) and
`/api/v1/system/guard` (`:258`) both require a Bearer token, and no user exists
before the bootstrap, so an endpoint cannot be the pre-bootstrap signal. The only
true "DB quiescent" check is acquiring the write lock; that is deliberately not
the readiness gate (after `:304` the capture consumer drains the spool and
`resume_favorites` writes every 2 s), and is instead demanded exactly where it is
needed — by the bounded retry below. The child-identity and lab-uid checks are
kept.

**D5.2 — bounded bootstrap retry.** `sat_bootstrap_user` retries the same
reviewed `bootstrap_user.py` CLI on `SQLITE_BUSY`/`database is locked` only:
**5 attempts**, backoff **1/2/4/8/16 s** — the loop sleeps only before a further
attempt exists, so the real wait is **15 s** (the declared values sum to 31 s),
then fails closed with the **real** error line in `BOOTSTRAP_ERROR`. A non-busy error is
never retried. Core's `busy_timeout`, WAL mode and the user-creation path are
untouched — no direct SQL, no pre-created user. The first attempt keeps the
established `logs/bootstrap-user.log` path.

**D5.3 — correct attribution.** Core start and user bootstrap are separate
diagnostics: `core_start` (with a precise reason — "process did not start" vs
"process is running but never logged startup-complete") and
`bootstrap_user FAIL <real error> (Core is running)`. `SAT_ABORT_STAGE` records
which stage aborted, and the saturation NOT RUN reason in `status.tsv` names it
(`case aborted before finalize (stage: bootstrap_user)`), so the two failures are
separable in the gate contract as well as in the report.

**D5.4 — postflight semantics.** `artifacts_unchanged_after` is **NOT RUN** when
the case aborted before finalize (the executed identity was legitimately never
written; the stage is named), and still **FAIL** when a completed run lost its
identity. The default keeps every other caller strict.

Tests: `test_shell.sh` (readiness marker/completeness/bound, busy classification,
retry bounds, error line, attribution, NOT RUN reason separation, postflight
semantics) and `test_producer_integration.sh` (live bounded readiness wait,
retry-then-succeed, permanently-busy fail-closed, non-busy not retried, password
cleared, abort→NOT RUN, completed→FAIL).

---

## 0f. Round 12 — B1 emitted-row fix, Core `RUST_LOG`, test accuracy

Round-11 review found one blocking defect in the delivered wiring (not in the
harness design) plus cheap hardening.

**B1 — the aborted-run postflight row was emitted as `NOT`.** `sat_artifacts_verdict`
returns a space-separated `"<RESULT> <reason>"` string and `NOT RUN` is two words,
so `${verdict%% *}` split at the first space and `record` received result `NOT`
with reason `RUN case aborted…`. Every consumer treated that as an unknown result:
`_acceptance_impl` reported `gate artifacts_unchanged_after is NOT` and left
`inconclusive=False`, `record` printed nothing so the gate vanished from the
console, and `result_count "NOT RUN"` / `final_exit_code` never saw the row.

The split now lives in `sat_record_artifacts_verdict`, which handles the two-word
prefix explicitly:

```
postflight<TAB>artifacts_unchanged_after<TAB>NOT RUN<TAB>case aborted before finalize (stage: bootstrap_user); executed identity was never written
```

`PASS` and `FAIL` are unchanged, and the helper's return format is unchanged for
every other caller. The whole artifact gate moved into
`sat_postflight_artifacts` so the tests exercise the real recording path and
assert the **emitted row**, not a re-joined string.

**O1 — explicit `RUST_LOG` for the Core child.** The readiness wait needs Core's
info-level `core management API ready` line; an inherited `RUST_LOG=warn` in the
operator shell would abort every run at `core_start`. `sat_start_core` now runs
`RUST_LOG="$(sat_core_rust_log)" lifecycle_start_core …` (`sat_core_rust_log`
defaults to `info`, override with `SAT_CORE_RUST_LOG`), which sets the level for
the Core child only and restores the caller's value afterwards. The operator's
environment is untouched and product logging is unchanged.

**O2 — docs.** The `NOT RUN` wording is now accurate. The `core_start` failure
reason no longer says "on the lab port" (the marker is not port-related):
`Core process is running (pid N) but never logged its startup-complete line`.

**O4 — backoff test.** The test summed all five declared values (31 s) while the
loop actually sleeps 15 s. It now measures the real sleeps and asserts
`declared − backoff(last) == slept`.

---

## 0g. Round 13 — D6: the out-of-scope scan can complete on a legitimate burst

Run 3 evaluated the whole saturation phase: **30 PASS / 0 FAIL / 2 NOT RUN**. The
single structural defect left was the out-of-scope scan.

**D6 — the per-flow message cap made the gate unreachable.** `scan_out_of_scope`
used a fixed `MAX_MESSAGE_PAGES_PER_FLOW = 8` (800 messages at 100/page), but one
legitimate `spool_cap` burst flow held **15,429 messages**. Run 3's
`artifacts/flows.json` was therefore
`{"complete": false, "pages": 11, "flows": 3, "messages": 812, "unscanned_flows": 1}`,
so `sat_out_of_scope_untouched` was NOT RUN — honest, but structurally unreachable
on any successful run.

**The API has no size.** The Core messages endpoint returns
`Page { items, next_cursor }` (`apps/hydra-core/src/modules/traffic/repository.rs:157-161`,
`contracts/openapi.yaml` `Page`). There is **no** total and **no** per-flow message
count; `next_cursor` says only "more exists". So the scan cannot ask the API how
big a flow is.

**The derived allowance.** The sound upper bound on one flow's message count is
the observed **durable sequence** — a global, monotonically increasing row id, so
no single flow can hold more messages than the whole database:

```
allowance = min( ceil(durable_seq / page_size) + MESSAGE_PAGE_MARGIN, MAX_TOTAL_MESSAGE_PAGES )
```

with `MESSAGE_PAGE_MARGIN = 2` pages. For run 3's `durable_seq = 15,446` this is
`ceil(154.46) + 2 = 157` pages = 15,700 messages per flow, which covers the 15,429
message flow. The driver passes `max(T1 durable, T2 durable)` via
`sat_scan_durable_bound` → `verify_saturation.py flows --durable-seq`; without an
observed sequence the fixed 8-page floor still applies, so any other caller stays
fail-closed.

**Still bounded and still fail-closed.** `MAX_TOTAL_MESSAGE_PAGES = 2048` remains
the global bound and caps the derived allowance; `MAX_SCAN_PAGES = 64` still bounds
flow pagination; a new `MAX_SCAN_SECONDS = 600` wall-clock budget makes the whole
scan bounded in time as well as pages and memory (a page is counted, never
retained). Hitting **any** of those — the per-flow allowance, the global bound, the
flow-page bound or the time budget — yields `complete: false`, and the caller
reports **NOT RUN**. No short scan can claim completeness.

**Detection semantics unchanged.** A flow or message whose `upstream.port` equals
the out-of-scope port, or whose `preview` contains the marker, still sets
`captured = true`; the gate is unchanged (`PASS` requires
`complete && captured is False && fixture echoed`).

**Run-3 observation (supporting evidence, not a gate claim).** All five lab flows
carried `upstream_port = 21090` and none carried the out-of-scope port `21999`.
That is consistent with "out-of-scope never captured", but it is **not** a
substitute for the complete scan: the gate still requires `complete: true`.

**Tests.** `test_saturation.py` (`test_out_of_scope_production_shape`): the
15,429-message / 155-page flow completes and the gate PASSes; a flow beyond the
derived allowance is incomplete; the global bound still fails closed; the
out-of-scope port and the marker are still detected; an empty scope completes; an
exceeded wall-clock budget fails closed. `test_shell.sh` covers
`sat_scan_durable_bound` and that `sat_flows_scan` forwards `--durable-seq` only
when a real observed bound exists.

---

## 1. Change history — round 2

| Finding | Resolution |
|---|---|
| **Critical 1 — C5 logical zero** | `sat_loss_counters_monotonic` is a real two-point proof from a **pre-Consumer GuardStatus probe** (typed JSON, T0 and T1). Without the probe the gate is **NOT RUN** and the case is INCONCLUSIVE. There is no synthesized zero. |
| **Critical 2 — stub mode root path** | `--stub-mode`, `--stub-dir`, `--stub-fault`, `--artifact-core`/`--artifact-guard` and the `SAT_STUB_LAB_PREFIX` environment override are **removed**. The production driver always runs confirm/root/Team1/scope/bounds/private-mount-namespace before any child or lab. The test harness is a separate `selftest/` entry point that runs no driver and executes no vendor binary; the public `acceptance` path **always** rejects synthetic evidence and has no bypass flag. |
| **Critical 3 — executed vs identity file** | There is no artifact override. `--core-bin`/`--guard-bin` **are** the identity files: they are hashed, must be root-owned non-symlink non-writable files when root, and `/proc/<pid>/exe` is verified to resolve to the same file (hash of the running executable recorded). The postflight re-hashes the executed files and re-checks the recorded identity. |
| **Critical 4 — host attestation on unverified facts** | `host-snapshot.sh` is tri-state per item. A missing/failed/unreadable item is listed in `unavailable_items` with `state_complete=0`; `finalize` then returns **NOT RUN**, never PASS. nft/iptables counters are normalized (only counter packet/byte fields); rules, commands, routes and policy text are preserved. RAW facts are kept for review, with per-item digests. |
| **I-1 pagination** | The out-of-scope scan uses the real `after` cursor for both flows and messages, bounded by a page cap; exceeding the cap is `complete=false` → NOT RUN. |
| **I-2 cgroup identity** | Every T0/T1/T2 sample records `cgroup_path`, `cgroup_inode`, `memory.max` and `memory.swap.max`; all three must match and `swap.max == 0` at every point. |
| **I-3 peak sampler** | The spool peak sampler records its window, `burst-start` binding, own PID/starttime and the maximum sample gap; the gate requires a real post-burst sample. |
| **I-4 source identity** | `finalize` requires a complete harness **source manifest** (every file hashed, coverage checked) plus the trusted artifact manifest and git HEAD context. |
| **I-6 Core DTO** | `check_core_snapshot` rejects unknown service/backend keys exactly as the serde `deny_unknown_fields` DTOs would. |
| **I-7 spool strictness** | Unknown spool state fields are **rejected**, the epoch must be a UUID, and loss rows for another epoch/service in the lab DB fail the no-hole gate. |
| **I-8 diagnostics** | `evaluate_case` returns required and diagnostic rows separately; the driver writes diagnostics to `artifacts/diagnostics.tsv`, never `status.tsv`. |

---

## 2. Pre-Consumer probe join (C5 / PJ-1..PJ-8)

The probe lives in `tests/operator/guard-status-probe`. Its **component** is
independently approved for a bounded read-only `GetStatus` test.

**Round 4 re-pin (honest hash chain).** The previously approved bytes
`ed9a7d78…` and their handoff `d6910093…` were **cleared from this host** and are
**absent**. A byte-identical restore was attempted and failed (rustc 1.100.0
unavailable), so the replacement is **different bytes** and was reviewed fresh:

| Item | Value |
|---|---|
| Review | `/var/tmp/hydra-pinned-20261208/reviews/guard-status-probe-rebuild-review.md` |
| Review SHA-256 | `1142a1f4484f29f26963d78ee90e637eb10440e929dc9ce0abd3c9ab0e0262bf` |
| Verdict | `APPROVE_PROBE_FOR_BOUNDED_GETSTATUS_TEST` (component only) |
| Binary | `/var/tmp/hydra-pinned-20261208/bin/guard-status-probe` |
| Binary SHA-256 | `9178105a190b3f723a8ae2cfc00934ac2790bad31c2e08265689d47bdc0fbeb0` |
| Binary size | `1,767,072` bytes (rustc 1.100.1, GLIBC ≤ 2.34) |
| Source manifest | 18 files, `4cc9bed688ae2ad4b5d4a7c63268190cab421559c6b3f05c692f7500e8d68b7d` |
| Handoff | `/var/tmp/hydra-pinned-20261208/approved-tool-handoff.json` |
| Handoff SHA-256 | `fd217881ed77683451233abc2dc29fe849c0fc1b460e8b5b7cf6e8a977133b45` (4,226 B) |
| Prior handoff (missing) | `f0af57df…` — absent, never reproduced, never accepted |

This is a **fresh approval of new bytes**, not a restoration and not an identity
waiver of `ed9a7d78…`. The original `ed9a` metadata is **MISSING** and cannot be
re-verified from disk. Both `f8169a92…` and `ed9a7d78…` are classified
**superseded / unapproved historical** and are never an accepted fallback.

**This is not SAT-1 runtime approval.** The join below still needs its own
review.

The handoff digest is now pinned to the **durable** record (`fd217881…`), and the
probe approval verdict returns APPROVED for the 917 binary and refuses the
superseded `ed9a`/`f8169a` bytes and the cleared `d6910093…` handoff. The prior
record `f0af57df…` is missing and is never accepted. This is component identity
metadata only; SAT-1 runtime is still blocked pending review of this join.

### 2.0 Identity trust input (round 5, resolved)

The five product artifact hashes are verified **directly** and bind to the
approved identity record `e73ff881…` (see §0). The original pair manifest
`3e1a6c0f…` is **absent** and is explicitly refused as superseded — there is no
fallback and nothing is reconstructed.

If the record or its review report is missing, the driver fails closed and names
the requirement, e.g.:

```
identity record unavailable at <path>; the approved baseline identity record is
required (the original pair manifest is MISSING and is not reconstructed)
```

### 2.1 Exact CLI (no aliases)

```
guard-status-probe --point t0|t1|t2 --socket <lab>/run/guard.sock \
  [--expect-instance ID --expect-epoch UUID] \
  --timeout-ms N --output <lab>/artifacts/<bounded>.json
```

- `t0` learns `instance_id`/`epoch_id` and must not carry pins.
- `t1` and `t2` **require both pins**; a mismatch is a refusal.
- The probe writes only `<socket-lab>/artifacts/<bounded>.json`, `0600`,
  no-clobber. The driver uses fresh per-run names
  `status-<token>-{t0,t1,t2}.json` and refuses to overwrite.
- The driver sets `<lab>`, `<lab>/run`, `<lab>/guard` and `<lab>/artifacts` to
  `0700` before any probe call.

### 2.2 Measurement schema (`guard-status-probe/1`, nested)

```json
{
  "probe_protocol_version": "guard-status-probe/1",
  "observed_at": "2026-12-05T00:00:00.000Z",
  "monotonic_elapsed_ms": 3,
  "request_socket_path": "/root/hydra-guard-resilience-<id>/run/guard.sock",
  "peer_euid": 0,
  "point": "t0",
  "success": true,
  "rpc": {"status": "ok", "code": 0, "category": "ok"},
  "provenance": {
    "job": "guard-status-probe/1",
    "source": "sat1-guard-status-readonly",
    "probe_binary_sha256": "<64 hex or null>",
    "guard_build_version": "hydra-guard/0.1.0"
  },
  "instance_id": "...", "expected_instance_id": null, "instance_match": null,
  "epoch_id": "<uuid>", "expected_epoch_id": null, "epoch_match": null,
  "mode": "observe",
  "supported_inspection_modes": ["observe"],
  "capability": {"kernel_available": true, "kernel_object_sha256": "<64 hex>",
                 "abi_version": 1, "tcx_probe": "ok"},
  "capture": {"spool_epoch_id": "<uuid>", "durable": true, "durable_sequence": 0,
              "acked_floor": 0, "spool_bytes": 0, "halted": false,
              "degraded": false, "dropped_events": 0, "loss": {},
              "loss_truncated": false, "loss_omitted_count": 0},
  "units": {"monotonic_elapsed_ms": "milliseconds",
            "capture": {"durable_sequence": "records", "acked_floor": "records",
                        "spool_bytes": "bytes", "dropped_events": "events",
                        "loss": "events"}}
}
```

Validation (strict; unknown fields are rejected):

- `probe_protocol_version`, `success`, and all three `rpc` values must be exact;
- `provenance.job`/`source` are the fixed constants; `probe_binary_sha256` must
  equal the pinned binary hash (null is refused);
- `epoch_id` is a UUID, equals `capture.spool_epoch_id`, and is the same across
  points; `instance_id` and `request_socket_path` are the same across points;
- `capability.kernel_object_sha256` must be the approved object
  `013e95e4…`, `abi_version == 1`, `tcx_probe == "ok"`, `mode == "observe"`;
- `loss_truncated: true` at `t1`/`t2` is **NOT RUN** (an incomplete map);
- every `loss` count and `dropped_events` must be a u64 integer (booleans
  refused); units must match exactly;
- `dropped_events` is **not** `sum(loss)` — they are separate measurements with
  separate units and are never equated.

### 2.3 Ordering proof

Ordering uses each measurement's `observed_at` wall clock, **not**
`monotonic_elapsed_ms` (which is only the RPC duration):

```
t0 <= burst_start <= burst_end <= t1 < core_start <= t2
```

The driver records `burst_start_epoch`, `burst_end_epoch` and `core_start_epoch`
from real event times. Any violation, or a missing timestamp, is FAIL/NOT RUN.

### 2.4 Monotonicity

`sat_loss_counters_monotonic` requires all three points, matching
instance/epoch/socket, a valid order, and non-decreasing `dropped_events` and
every loss reason. An absent reason is absent (never a synthesized zero); a
reason present at `t1` and absent at `t2` is a decrease → FAIL. Without a probe
measurement the gate is **NOT RUN** and SAT-1 is INCONCLUSIVE.

`peer_euid` is the **probe (caller) effective uid** (`0` on the root lab), i.e.
the identity the Guard's own SO_PEERCRED check compares; it is not a server-side
peer read.

## 3. Gate contract (single producer)

`verify_saturation.py` produces the saturation-phase gates; the driver records
only preflight and postflight/provenance gates. Diagnostics are separate.

Phases: `preflight`, `saturation`, `postflight`.

- preflight: `sat_case_id`, `sat_artifacts_unchanged`, `sat_scope_attestation`,
  `sat_bounds_scope`, `sat_network_isolated`.
- saturation: `sat_case_transport_udp`, `sat_config_tiny_budget`,
  `sat_config_check_ok`, `sat_guard_ready`, `sat_core_not_consuming_during_burst`,
  `sat_fixture_bounded`, `sat_service_bytes_unchanged`,
  `sat_guard_capturing_without_core`, `sat_spool_pressure_observed`,
  `sat_loss_reported`, `sat_spool_bytes_bounded`, `sat_no_oom`,
  `sat_core_drains_after_burst`, `sat_ack_within_durable`, `sat_no_semantic_hole`,
  `sat_no_duplicate_rows`, `sat_capture_source_identity`,
  `sat_loss_counters_monotonic`, `sat_recovery_capture`,
  `sat_out_of_scope_untouched`, `sat_no_forward_loss_in_observe`.
- postflight: `owned_resources_released`, `netns_dir_cleanup`,
  `artifacts_unchanged_after`, `no_bpf_pin_created`, `no_stale_lab_mount`,
  `host_attestation_operator`.

Every required gate appears exactly once, in phase, PASS. The single exception is
`host_attestation_operator`, which must be a raw NOT RUN pending row satisfied
only by the external attestation; a raw PASS is rejected.

Diagnostics (separate file, never required): `sat_admission_queue_full_observed`,
`sat_channel_backpressure_observed`, `sat_kernel_ring_counter_crosscheck`,
`sat_loss_reset_across_core`.

---

## 4. Files

```
tests/operator/guard-resilience/
  README.md                  this file
  driver.sh                  SAT-1 orchestration (production; no stub path)
  saturation_lib.sh          lab, config/snapshot, probe, evidence, cleanup
  resource_lib.sh            TB-RES helpers (future; driver refuses the case)
  saturate.py                bounded UDP sender/sink + lab allowlist
  kernel_counters.py         read-only COUNTERS sampler (future SAT-2)
  verify_saturation.py       single producer + acceptance (always real)
  guard_pair.py              /proc + cgroup sampler (future TB-RES)
  test_saturation.py         pure unit tests
  test_selftest.py           tests for the simulated harness
  test_guard_pair.py         pure TB-RES tests (future)
  test_shell.sh              pure shell + driver availability/refusal tests
  selftest/run_selftest.py   SIMULATED entry point (not delivery evidence)
  evidence/host-snapshot.sh  canonical tri-state host snapshot
```

**Staging layout.** `saturation_lib.sh` resolves the two sibling helper
directories relative to itself, so keep:

```
/root/hydra-guard-resilience-driver/
  guard-resilience/
  guard-team1/
  guard-lifecycle/
```

Pass every binary/artifact path explicitly; the `$HOME` defaults are convenience
only and are not used for a real run.

---

## 5. Runtime prerequisites

- Team1 `10.58.57.1`, root, cgroup v2, private mount namespace, `ip`, `tc`, `ss`,
  `python3` 3.11+, `sha256sum`, `systemd-run`; `bpftool` for real attachment
  evidence (absent ⇒ `sat_guard_ready` NOT RUN).
- Root-owned scope file `/root/guard-resilience-scope.txt` (0600/0400), exact
  lines `scope=guard-resilience`, `address=10.58.57.1`, `authorized=yes`,
  `operator=<name>`.
- The five approved artifacts staged root-owned and not writable; the baseline
  identity record `e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903`
  (15,725 B) and the external review report
  `813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989` staged with it.
- The approved pre-Consumer probe binary (SHA-256 `9178105a…`, size 1,767,072)
  staged root-owned and not writable (any safe mode; the harness copies it into
  the private lab at `0700` and executes that copy), plus the approved-tool
  handoff JSON (`fd217881…`, 4,226 B, durable store). Component approval only;
  SAT-1 runtime stays blocked until this join is reviewed. The original pair
  manifest `3e1a6c0f…` is absent and is not a fallback.
- `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`.

---

## 6. Runtime procedure (only after the probe and a separate authorization)

```bash
# 0. independent host measurement, outside the lab
evidence/host-snapshot.sh --out /root/host-before.txt

# 1. SAT-1
HYDRA_GUARD_RESILIENCE_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-resilience-$(date +%s) \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  /root/hydra-guard-resilience-driver/guard-resilience/driver.sh \
    --case spool_cap \
    --approved-scope /root/guard-resilience-scope.txt \
    --lab-root /root/hydra-guard-resilience-$(date -u +%Y%m%dT%H%M%SZ)-token \
    --core-bin <staged>/bin/hydra-core \
    --guard-bin <staged>/bin/hydra-guard \
    --object <staged>/guard-ebpf.o \
    --probe <staged>/bin/guard-load-only \
    --config <staged>/config/guard.example.toml \
    --manifest <staged>/identity-list.json \
    --identity-review <staged>/identity-review-report.md \
    --probe-tool <staged>/bin/guard-status-probe \
    --probe-approval <staged>/approved-tool-handoff.json \
    --keep-lab

# 2. after owned cleanup, an independent host measurement bound to the run
evidence/host-snapshot.sh --out /root/host-after.txt \
  --bind-status <lab>/status.tsv

# 3. finalize + acceptance (acceptance is always real)
python3 verify_saturation.py finalize --case spool_cap \
  --status <lab>/status.tsv --host-before /root/host-before.txt \
  --host-after /root/host-after.txt \
  --source-manifest <lab>/artifacts/source-manifest.txt \
  --artifact-manifest <staged>/identity-list.json \
  --git-head <HEAD> \
  --executed-identity <lab>/artifacts/executed-identity.json \
  --out <lab>/attestation.json
python3 verify_saturation.py acceptance --case spool_cap \
  --status <lab>/status.tsv --attestation <lab>/attestation.json
```

Exit codes: `0` all required gates PASS; `1` a gate FAILed; `2` refused; `3` a
required gate is NOT RUN (including the probe gate) or the case is UNAVAILABLE.

`--dry-run` prints the plan and creates nothing.

---

## 7. Self-test (no privilege, simulated)

```bash
python3 tests/operator/guard-resilience/test_saturation.py
python3 tests/operator/guard-resilience/test_guard_pair.py
python3 tests/operator/guard-resilience/test_selftest.py
python3 tests/operator/guard-resilience/selftest/run_selftest.py
bash    tests/operator/guard-resilience/test_shell.sh
```

`selftest/run_selftest.py` is **SIMULATED — NOT DELIVERY EVIDENCE**. It uses the
real validators with fixed synthetic probe/host/executed-identity records. It
does not run the driver and does not execute any binary.

The suite covers, among others: the probe gate NOT RUN without a measurement; a
decreasing or wrong-epoch probe; a T0 captured after the burst; non-empty holes;
unknown loss reasons; cross-epoch and cross-service loss; post-burst OOM; a
missing cgroup identity / swap enabled; a spool peak not bound to the burst; an
incomplete host snapshot; an incomplete source manifest; pagination with `after`
over 101 flows and an endless stream; Core DTO unknown keys; spool unknown keys
and non-UUID epoch; `nft` counter normalization (counter-only changes equal, rule
changes visible); synthetic attestation rejection by the public path; and the
removed stub/override flags being refused with exit 2 and no lab.

---

## 8. Explicit NOT RUN / UNAVAILABLE

- `spool_cap`: **NOT RUN**; the pre-Consumer probe integration is pending, so the
  monotonic gate is NOT RUN until that separate deliverable lands.
- `kernel_ring`: **UNAVAILABLE / NOT RUN** (exit 3; future reviewed fix).
- `resource`: **UNAVAILABLE / NOT RUN** (exit 3; future reviewed fix).
- Proxy, mixed three-process, mirror runtime, `STRICT_RESPONSE`/`SHADOW`/`FAST`:
  out of scope, NOT RUN.
- Distinct-UID socket path (TB-05): separate task.
- Whole-machine 2 GiB claim: not made.