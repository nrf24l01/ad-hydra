# Fix round 9 — Team1 SAT-1 run-1 blocker fixes (D1–D4)

**Status: all four defects fixed and covered by new RED-then-GREEN tests. SAT-1
runtime is NOT approved and was NOT run by this round.** No saturation, loss,
monotonicity or resource PASS is claimed. Run 1's honest
`7 PASS / 3 FAIL / 22 NOT RUN` result is preserved as produced; this round only
fixes the harness so a rerun can reach the gates.

- **Repository:** `/home/Technik12345/vscodeprojects/ad-hydra`
- **HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- **Input evidence:** `/tmp/opencode/team1-sat1-run-20261208-4f7c2a91/`
  (`report.md`, `gate-table.tsv`, `status.tsv`, `acceptance.out`, `raw/`).
- **Scope:** only `tests/operator/guard-resilience/` and this package. **0 tracked
  modifications attributable to this task** (the directory is untracked in Git;
  the shared workspace's pre-existing tracked changes are unrelated and untouched).
- **No** build, Git write, VM/SSH/network/socket/Hydra/capture/BPF/netns/cgroup/
  mount operation, and no connectivity check. All tests are offline with mocked
  effects.
- **Changed:** `saturation_lib.sh`, `driver.sh`, `test_shell.sh`,
  `test_producer_integration.sh`, `README.md`.
- **Chain:** `fix-round8/post == fix-round9/pre` (the pre snapshot is the
  round-8 tree).

---

## 1. What run 1 actually produced (preserved, not upgraded)

Run 1 reached real measurements and then aborted at `core_start`:

- preflight 5/5 PASS; Guard ingress+egress attached; pre-burst fixture ok;
  sampler started ~5 ms before the burst with one pre-burst sample; 30,000 UDP ×
  512 B over 40 s; spool peak **8,388,751 B** against an 8,388,608 B quota;
  T1 `durable_seq=15446`, ACK 0, holes complete.
- `core.log`: `Error: database parent must be an owned private directory (0700)`.
- `status.tsv`: **7 PASS / 3 FAIL / 22 NOT RUN**. `sat_spool_bytes_bounded` and
  every saturation gate are **NOT RUN**, not PASS. The run is **INCONCLUSIVE**.

The 143-byte overshoot (8,388,751 vs 8,388,608) is **within the peak-sampler
window** and is recorded as observed pressure. The quota threshold was **not**
moved; `sat_spool_bytes_bounded` still requires `coverage == complete_window`
with `started_at <= burst_start` and `ended_at >= burst_end`. The factual
measurement is preserved.

## 2. D1 — Core's database parent was 0755 (blocking, deterministic)

**Verified in source.** `sat_prepare_lab_root` created the lab with
`mkdir -p .../{run,guard,core,logs,...}` and only `chmod 0700` the lab root; no
step made `core/` private. Core's `protect_storage`
(`apps/hydra-core/src/infrastructure/db/mod.rs`) requires
`directory.uid() == euid && mode & 0o077 == 0`; `0755` fails on the group/world
bits, so Core never started.

**Before** (`core/` = `0755`, run-1 `core.log`):

```
Error: database parent must be an owned private directory (0700)
```

**After.** New `sat_apply_lab_layout <root>` creates the lab, `chmod 0700` the
root, `run/`, `guard/`, `core/` and `artifacts/`, then **asserts** `core/` is
owned by the running uid at `0700` (`stat -c '%u'`/`'%a'`) and returns non-zero
otherwise. `sat_prepare_lab_root` calls it and dies if it fails. Core's
requirement is unchanged; there is **no** runtime chmod workaround and no
relaxation of Core.

**Test.** `test_producer_integration.sh` "D1": real `sat_apply_lab_layout` on a
temp lab; asserts `core/`, `run/`, `guard/`, `artifacts/` are `0700`, and the
Core predicate (`owner == uid`, `mode & 077 == 0`) holds. Also verified the mode
is umask-independent (`umask 000` still yields `700`).

## 3. D2 — `/run/netns` ownership was never recorded (blocking, deterministic)

**Verified in source.** `sat_create_netns` called `capture_netns_baseline` and
`track_netns` but never `record_netns_ownership()`. On a host without a baseline
`/run/netns`, `ip netns add` creates a tmpfs mount that stayed untracked:
`NETNS_CREATED_MOUNT_ID` empty, so `cleanup_netns_mount` refused to unmount.

**Before** (run-1 `status.tsv`):

```
netns_dir_cleanup      FAIL  refusing to unmount /run/netns (tracked=0 other=0 id_ok=0 fstype=tmpfs empty=1)
owned_resources_released FAIL an owned process or netns survived
```

**After.** `sat_create_netns` calls `record_netns_ownership` immediately after
the first successful `ip netns add`. For the absent-baseline case
(`NETNS_BASELINE_PRESENT=0`) the created tmpfs mount is classified `owned` and
`NETNS_CREATED_MOUNT_ID`/`NETNS_CREATED_FSTYPE` are recorded. `cleanup_netns_mount`
then removes **exactly** that mount (id+fstype must match, no tracked netns may
remain, the directory must be empty) and `rmdir`s the directory only when it did
not exist at baseline (`NETNS_BASELINE_DIR_PRESENT=0`). A **pre-existing foreign**
mount is classified `preexisting`, `NETNS_CREATED_MOUNT_ID` stays empty, and the
baseline-present branch verifies it intact and **never unmounts** it.

**Tests.** `test_producer_integration.sh` "D2":
- absent baseline: real `sat_create_netns` (mocked `ip`, mount introspection) →
  `OWNERSHIP=owned`, `CREATED_ID=4242`.
- both states via the pure classifier: `netns_ownership_outcome(1,…)=preexisting`,
  `netns_ownership_outcome(0,…)=owned`.
- present baseline: real `cleanup_netns_mount` with a mocked `umount` sentinel →
  `CLEANUP_OK`, `UMOUNT_CALLED=0`, `LEFT_UNTOUCHED` (a foreign mount is never
  removed).

## 4. D3 — non-executable probe accepted; exec failure masked (minor, real)

**Verified in source.**
- `sat_staged_file_decision` required regular/owned/non-writable but **not** the
  execute bit, so a staged `0400` probe passed and then
  `timeout … Permission denied` (`logs/probe-t0.stderr`).
- `sat_probe_call` did `if ! timeout … ; then sat_diag … "exit $?"` — `$?` after
  `!` is `0`, so the diagnostic read `probe invocation failed (exit 0)`.

**Before:**

```
timeout: failed to run command '…/bin/guard-status-probe': Permission denied
… DIAG sat_probe_t0 FAIL probe invocation failed (exit 0)   # masked
```

**After.**
- `sat_staged_file_decision` gains `not-executable` (`mode & 0111 == 0`) and a
  `require_exec` argument. The **staged/executed** file is checked with
  `require_exec=1`; the operator **source** is checked with `require_exec=0`.
- The harness stages the source into the private lab at `0700` (`sat_stage_probe`
  = `cp` + `chmod 0700`; `sat_probe_stage_tool` stages once and switches
  `PROBE_TOOL` to the copy) and re-hashes the copy before each execution. A
  `0400` source now yields a `0700` executable — the mode is set by the harness,
  not the operator.
- `sat_probe_call` captures the real status before any negation and reports
  `exit N`, never `exit 0`.

**Tests.** `test_shell.sh`: `sat_staged_file_decision … 0400 … 1 = not-executable`,
`0700 = ok`, source `0400 … 0 = ok`, staged `0400 … 1 = not-executable`.
`test_producer_integration.sh`: real `sat_stage_probe` turns a `0400` source into
a `0700` copy (`MODE=700`, `BYTES=same`); `sat_probe_call` with a mock probe that
exits `7` records `exit 7` (and **not** `exit 0`) and returns non-zero.

**Security note.** The source is still required to be the pinned bytes
(sha256+size), root-owned, not writable, not a symlink, with an approved handoff.
The only relaxation is the source exec bit, which the harness fixes by staging a
`0700` copy that is re-hashed before every execution. No gate is weakened.

## 5. D4 — missing executed-identity reported as "changed" (minor)

**Verified in source.** `sat_postflight` treated a missing
`artifacts/executed-identity.json` identically to a changed artifact:
`record … FAIL "an artifact or executed identity changed"`.

**Before:** `artifacts_unchanged_after  FAIL  an artifact or executed identity changed`

**After.** New pure `sat_artifacts_verdict` (used by `sat_postflight`) reports the
specific cause:

```
artifacts_unchanged_after  FAIL  executed identity artifact is missing: <lab>/artifacts/executed-identity.json
```

A present-but-mismatched identity reports `executed identity does not match the
executed binary`; a changed binary still reports `an artifact changed`; a fully
matching run reports `PASS executed binaries re-hashed and /proc identity
matched`.

**Test.** `test_shell.sh` D4: four `sat_artifacts_verdict` cases (missing, pass,
mismatch, changed).

## 6. RED-before-GREEN (actual)

Run against the unchanged source (`fix-round9/pre`). Classified
interface-missing vs behavioural:

| Defect | RED evidence | Class |
|---|---|---|
| D1 | `RC=127` (`sat_apply_lab_layout` absent), `CORE_BAD` | interface-missing |
| D2 | `OWNERSHIP=fail CREATED_ID=unset` after `sat_create_netns` | behavioural |
| D3 | `STAGE_FAIL` (helper absent) **and** `SAW_EXIT0` (masked exit) | interface-missing + behavioural |
| D4 | `sat_artifacts_verdict` absent → empty | interface-missing |

RED totals: `test_shell.sh` **7 FAIL** (3 exec-bit + 4 D4), `test_producer_integration.sh`
**8 FAIL** (5 D1 + 1 D2 + 2 D3). Logs: `logs/red-*.log`.

## 7. GREEN (actual)

| Suite | Round 8 | Round 9 |
|---|---|---|
| `test_saturation.py` | 359 | 359 |
| `test_guard_pair.py` | 49 | 49 |
| `test_selftest.py` | 20 | 20 |
| `selftest/run_selftest.py` | 8 | 8 |
| `test_shell.sh` | 117 | **126** |
| `test_host_snapshot.sh` | 30 | 30 |
| `test_producer_integration.sh` | 24 | **33** |
| **TOTAL** | **607** | **625** |

All `EXIT=0`. Also: `py_compile` all `*.py` OK; `bash -n` all `*.sh` OK; driver
`--dry-run` rc 0 (probe still reported absent without `--probe-tool`); refusals
`kernel_ring` rc 3, `resource` rc 3, no-confirm rc 2. Logs: `logs/green-*.log`.

## 8. Approved behaviours preserved

- **`complete_window`-only spool bound gate** — unchanged (`verify_saturation.py`
  not touched; `sat_spool_bytes_bounded` still requires a complete window).
- **Strict API base** `http://127.0.0.1:<owned port>` with `/api/v1/` paths —
  unchanged.
- **Staged probe rehash before each execution** — now re-hashes the `0700` lab
  copy immediately before each call (`sat_probe_tool_reverify`).
- **Preflight buffering until lab creation** — unchanged.
- **Probe gating on approval** — `sat_probe_tool_check` still requires the
  approved handoff and pinned bytes; `sat_probe_stage_tool` runs only when
  `SAT_PROBE_TOOL_OK=1`, so an unapproved probe is never staged or executed.
- **ps-failure vs valid-empty host facts** — unchanged.
- **Durable-store pins** — unchanged: probe `9178105a…`/1,767,072, handoff
  `fd217881…`/4,226, identity `e73ff881…`/15,725, reviews `1142a1f4…`,
  `813db99a…`, `c23a72a2…`; superseded refusals `ed9a`/`f8169a`/`d691`/`3e1a`
  intact. `verify_saturation.py` was **not** modified.

**Harness-internal manifests.** There is no checked-in harness manifest; the
runtime `artifacts/source-manifest.txt` is regenerated from the current tree by
`write_source_manifest` at run time. The probe **source** manifest `4cc9bed6…`
(18 files) is a probe pin, unchanged and not regenerated.

## 9. What run 2 would evaluate (not pre-claimed)

Run 1 aborted at `core_start`, so the 21 saturation gates and 3 postflight gates
were NOT RUN. With D1–D4 fixed, `sat_run_spool_cap` proceeds past `core_start`,
writes `executed-identity.json`, and records:

- **5 preflight** — already PASS; re-evaluated.
- **21 saturation gates** — `sat_case_transport_udp`, `sat_config_tiny_budget`,
  `sat_config_check_ok`, `sat_guard_ready`,
  `sat_core_not_consuming_during_burst`, `sat_fixture_bounded`,
  `sat_service_bytes_unchanged`, `sat_guard_capturing_without_core`,
  `sat_spool_pressure_observed`, `sat_loss_reported`, `sat_spool_bytes_bounded`,
  `sat_no_oom`, `sat_core_drains_after_burst`, `sat_ack_within_durable`,
  `sat_no_semantic_hole`, `sat_no_duplicate_rows`, `sat_capture_source_identity`,
  `sat_loss_counters_monotonic`, `sat_recovery_capture`,
  `sat_out_of_scope_untouched`, `sat_no_forward_loss_in_observe`.
- **5 postflight** — `artifacts_unchanged_after` (now accurate),
  `netns_dir_cleanup` (now attributable), `owned_resources_released`,
  `no_bpf_pin_created`, `no_stale_lab_mount`.
- **`host_attestation_operator`** — remains **NOT RUN** until an independent
  external operator host attestation is produced.

So the honest expectation is **7 PASS / 3 FAIL / 22 NOT RUN → a full gate run**
in which the 22 NOT RUN collapse to the single external `host_attestation_operator`
(plus whatever the measurements decide). **No gate is pre-declared PASS**; the
spool-peak observation above must be recorded exactly as measured.

## 10. Package contents

```
fix-report.md              this narrative
fix-review-package.md      reviewer index
prepost.diff               combined unified diff, pre → post
diffs/                     per-file unified diffs (5 files)
pre/                       round-8 snapshot + pre-sha256 + pre-manifest
post/                      post-sha256 + post-manifest
full-source/               full current guard-resilience tree (16 files)
logs/                      RED, GREEN, dry-run, refusals
```

## 11. Remaining limitations (accurate)

- SAT-1 runtime is still **blocked**: it needs an independent review of this
  round and an authorized Team1 route, then a rerun. Not this task.
- The store is current-user `0700`; the VM gate must still verify staged
  bytes/owner/modes on the host.
- The probe source exec bit is no longer required (the harness stages `0700`); the
  executed copy is still re-hashed and exec-checked. This is a deliberate,
  documented behaviour change, not a gate relaxation.
- No self-approval: this round is **READY FOR INDEPENDENT REVIEW**, not accepted.
