# Fix round 9 — review package (Team1 SAT-1 run-1 blockers D1–D4)

Reviewer-facing index for `fix-report.md`. **Impl is READY FOR INDEPENDENT
REVIEW, not accepted. No self-approval. SAT-1 runtime NOT approved / NOT run.**

## Base / workspace

- Repository: `/home/Technik12345/vscodeprojects/ad-hydra`
- HEAD: `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- Scope: `tests/operator/guard-resilience/` only.
- Tracked modifications attributable to this task: **0** (the directory is
  untracked in Git). No product/Guard/Core/kernel/config, probe-source, contract,
  shared-doc or other-harness edit. No build, Git write, runtime, VM, network,
  SSH, socket, BPF, Hydra, capture, netns, cgroup or mount operation.
- Chain: `fix-round8/post == fix-round9/pre`.

## Input evidence

`/tmp/opencode/team1-sat1-run-20261208-4f7c2a91/` — run 1 (`report.md`,
`gate-table.tsv`, `status.tsv`, `acceptance.out`, `raw/`). Preserved as produced.

## Changed files (diffstat) — `diffs/`, `prepost.diff`

```
saturation_lib.sh.diff             +112 -19
driver.sh.diff                     +19 -18
test_shell.sh.diff                 +32 -1
test_producer_integration.sh.diff  +152 -1
README.md.diff                     +61 -9
```

## Per-defect closure

| ID | Defect (verified in source) | Before | After | Test |
|---|---|---|---|---|
| **D1** | `sat_prepare_lab_root` left `core/` `0755`; Core needs an owned private `0700` DB parent | Core: `database parent must be an owned private directory (0700)`; `core/` 0755 | `sat_apply_lab_layout` chmods root/`run`/`guard`/`core`/`artifacts` `0700` and asserts `core` owner+mode; Core unchanged | real layout 0700 + Core predicate; umask-independent |
| **D2** | `sat_create_netns` never called `record_netns_ownership` | `netns_dir_cleanup FAIL tracked=0 other=0 id_ok=0`; `owned_resources_released FAIL` | ownership recorded after first `ip netns add`; cleanup removes exactly its mount, rmdir only if dir absent at baseline; foreign mount never removed | absent-baseline attribution; both-state classifier; foreign-mount never unmounted |
| **D3** | checker accepted `0400`; `sat_probe_call` printed `exit 0` | `Permission denied`; diag `exit 0` | `not-executable` verdict; harness stages a `0700` lab copy and re-hashes it; `sat_probe_call` reports real `exit N` | staged decision 0400/0700; `sat_stage_probe` 0400→0700; exec exit 7 surfaced |
| **D4** | missing `executed-identity.json` reported as "changed" | `an artifact or executed identity changed` | `executed identity artifact is missing: <path>` | 4 `sat_artifacts_verdict` cases |

## RED → GREEN (actual)

RED (unchanged source, `logs/red-*.log`):

```
test_shell.sh                 7 FAIL (3 exec-bit, 4 D4)      EXIT=1
test_producer_integration.sh  8 FAIL (5 D1, 1 D2, 2 D3)      EXIT=1
```

Classification: D1 interface-missing (`RC=127`); D2 behavioural; D3
interface-missing + behavioural (`SAW_EXIT0`); D4 interface-missing.

GREEN (`logs/green-*.log`):

```
test_saturation.py            359 ok  EXIT=0
test_guard_pair.py             49 ok  EXIT=0
test_selftest.py               20 ok  EXIT=0
selftest/run_selftest.py        8 ok  EXIT=0
test_shell.sh                 126 ok  EXIT=0   (was 117, +9)
test_host_snapshot.sh          30 ok  EXIT=0
test_producer_integration.sh   33 ok  EXIT=0   (was 24, +9)
TOTAL 625 (round-8 baseline 607; +18)
```

Also: `py_compile` all `*.py` OK; `bash -n` all `*.sh` OK; `--dry-run` rc 0;
`kernel_ring` rc 3; `resource` rc 3; no-confirm rc 2.

## Approved behaviours preserved

`complete_window`-only spool bound gate; strict `http://127.0.0.1:<port>` +
`/api/v1/`; staged-probe rehash before each execution (now on the `0700` copy);
preflight buffering; probe gating on approval (staging only when
`SAT_PROBE_TOOL_OK=1`); ps-failure vs valid-empty; durable pins
(`9178105a`/1767072, `fd217881`/4226, `e73ff881`/15725, `1142a1f4`,
`813db99a`, `c23a72a2`) and superseded refusals (`ed9a`/`f8169a`/`d691`/`3e1a`).
`verify_saturation.py` was **not** modified.

**Intentional, documented behaviour change:** the operator probe **source** no
longer needs the exec bit; the harness stages a `0700` copy and re-hashes it
before every execution. The source must still be the pinned, owned,
non-writable, non-symlink bytes with an approved handoff.

**Observation preserved:** run-1 spool peak 8,388,751 B > 8,388,608 B quota by
143 B is within the sampler window; the threshold was not moved.

## Reviewer checklist

1. Confirm HEAD unchanged and 0 tracked modifications attributable to this task.
2. Confirm D1 does not relax Core and does not chmod at runtime; layout asserts
   `core/` owner+mode.
3. Confirm D2 records ownership only after creation, and cleanup removes only the
   created mount / never a pre-existing foreign one.
4. Confirm D3's source-exec relaxation is compensated by a `0700` staged copy that
   is re-hashed and exec-checked before each execution.
5. Confirm D4 names the missing artifact and does not alter PASS semantics.
6. Confirm 625 green with no deleted/skipped test; RED logs present.
7. Note: `host_attestation_operator` remains NOT RUN until external attestation.

## Package contents

```
fix-report.md  fix-review-package.md  prepost.diff
diffs/  pre/  post/  full-source/  logs/
```
