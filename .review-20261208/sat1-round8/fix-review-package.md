# Fix round 8 — review package (durable pinned inputs; new handoff record)

Reviewer-facing index for `fix-report.md`. **Impl is READY FOR INDEPENDENT
REVIEW, not accepted. No self-approval. SAT-1 runtime NOT approved / NOT run.**

## Base / workspace

- Repository: `/home/Technik12345/vscodeprojects/ad-hydra`
- HEAD: `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`
- Scope: `tests/operator/guard-resilience/` only.
- Tracked modifications attributable to this task: **0**. The directory is
  untracked in Git (`?? tests/operator/guard-resilience/`), so no tracked file
  changed; no product, Guard/Core/kernel/config, probe-source, contract,
  shared-doc or other harness edit. The shared workspace has 61 **pre-existing**
  tracked modifications in unrelated paths (all predate this session; newest mtime
  2026-12-06 22:23; none edited by this task). No build, Git write, runtime, VM,
  network, SSH, socket, BPF, Hydra launch, capture or UID operation.
- Chain: `fix-round7/post == fix-round8/pre` byte-identical (verified).

## Durable store (the durable authority; `/tmp` copies are disposable)

```
/var/tmp/hydra-pinned-20261208/   owner Technik12345 uid 1000, mode 0700
```

| Role | Path | SHA-256 | Size | Mode |
|---|---|---|---|---|
| probe binary | `bin/guard-status-probe` | `9178105a190b3f723a8ae2cfc00934ac2790bad31c2e08265689d47bdc0fbeb0` | 1,767,072 | 0755 |
| sidecar | `bin/guard-status-probe.sha256` | verifies binary | — | 0644 |
| identity record | `artifacts/identity-list.json` | `e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903` | 15,725 | 0644 |
| probe review | `reviews/guard-status-probe-rebuild-review.md` | `1142a1f4484f29f26963d78ee90e637eb10440e929dc9ce0abd3c9ab0e0262bf` | 21,020 | 0644 |
| identity review | `reviews/guard-baseline-identity-review.md` | `813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989` | 13,962 | 0644 |
| round-7 review | `reviews/guard-resilience-round7.md` | `c23a72a2b8c08e03daaff4f9868f8015e0806962b05f880d31ff0cc13e949073` | 17,938 | 0644 |
| handoff (new) | `approved-tool-handoff.json` | `fd217881ed77683451233abc2dc29fe849c0fc1b460e8b5b7cf6e8a977133b45` | 4,226 | 0644 |
| store manifest | `pinned-inputs.json` | `c5198929f6853d6a6a2f236ff8ee18dd21d46add1ec16384fe12b719deefac29` | 3,802 | 0644 |

**Ownership caveat:** current-user `0700` (no root on this host). The VM staging
gate must still verify actual staged bytes/owner/modes/no-symlink on the host.

**Not mine:** the same directory also contains unrelated files from a concurrent
task (`stages/`, `bin/guard-mirror-status-probe*`); they are not in
`pinned-inputs.json` and were not created or modified by this task.

## What changed (diffstat) — `diffs/`

```
driver.sh.diff                     +10 -7
README.md.diff                     +69 -15
test_host_snapshot.sh.diff         +29 -1
test_producer_integration.sh.diff  +7 -5
test_saturation.py.diff            +134 -18
verify_saturation.py.diff          +40 -25
```

Pin changes are **location-only** except the handoff record:

- `DURABLE_STORE` / `DURABLE_STORE_MANIFEST` added; `TRUSTED_MANIFEST_PATH`,
  `IDENTITY_REVIEW_REPORT`, `PROBE_APPROVAL_REPORT`, `PROBE_HANDOFF_PATH` →
  store paths.
- `PROBE_HANDOFF_SHA` `f0af57df…` → `fd217881…`; `PROBE_HANDOFF_SIZE` `23274` → `4226`.
- `PROBE_PRIOR_HANDOFF_MISSING_SHA = f0af57df…` recorded; never accepted.
- `driver.sh`: `DURABLE_STORE`, `DEFAULT_PROBE_APPROVAL`, repointed defaults.
- `cmd_identity`: resolves `manifest_trust` first → missing record reports the
  named requirement at rc 1 (stricter).

**Unchanged values:** `9178105a…`, `1,767,072`, `4cc9bed6…` (18 files),
`e73ff881…`, `15,725`, `813db99a…`, `1142a1f4…`; superseded refusals
`ed9a7d78`/`f8169a92`/`d6910093`/`3e1a6c0f`; no caller override; exact-bytes +
size + schema + component-binding + review-binding + fail-closed all retained.

## The new handoff record

`fd217881…` (4,226 B) is a **new record for the same already-approved bytes**:
component `9178105a…`/1,767,072, review `1142a1f4…`, `self_approval: false`,
`not_a_sat1_approval: true`, `new_record_for_already_approved_bytes: true`,
`not_a_restoration: true`, GetStatus-only. `f0af57df…` is missing, cannot be
byte-reproduced (embeds its creation UTC), is not restored and is never accepted.

## RED-before-GREEN (pre-fix module)

```
FAIL probe pin: the handoff digest is the durable fd217881 record
FAIL probe pin: the durable handoff size is 4,226
FAIL probe pin: the handoff lives in the durable store
AttributeError: module 'verify_saturation' has no attribute 'PROBE_PRIOR_HANDOFF_MISSING_SHA'   EXIT=1
AttributeError: module 'verify_saturation' has no attribute 'DURABLE_STORE_MANIFEST'            EXIT=1
```

## GREEN (actual runs) — `logs/green-*.log`

```
test_saturation.py            359 ok  EXIT=0
test_guard_pair.py             49 ok  EXIT=0
test_selftest.py               20 ok  EXIT=0
selftest/run_selftest.py        8 ok  EXIT=0
test_shell.sh                 117 ok  EXIT=0
test_host_snapshot.sh          30 ok  EXIT=0
test_producer_integration.sh   24 ok  EXIT=0
TOTAL 607 (round-7 baseline 572; +35)
```

Also: `py_compile` all `*.py` OK; `bash -n` all `*.sh` OK; `identity` CLI
durable-defaults `ok=True`; `manifest` CLI `ok=True`; dry-run `spool_cap` rc 0;
refusals `kernel_ring` rc 3 / `resource` rc 3 / no-confirm rc 2 / invalid probe
rc 2; missing-record CLI rc 1 with named reason; preflight `/tmp` litter 0.

## Package contents

```
fix-report.md                 this narrative
fix-review-package.md         this index
diffs/                        unified diffs, pre → post (6 files)
pre/                          pre snapshot + full + pre-sha256 + pre-manifest
post/                         post-sha256 + post-manifest
full-source/                  full current guard-resilience tree (16 files)
logs/                         RED, GREEN, dry-run, refusals, identity CLI
pinned-inputs.json            byte copy of the store manifest (c5198929…)
approved-tool-handoff.json    byte copy of the durable handoff (fd217881…)
```

## Reviewer checklist

1. Confirm HEAD unchanged and 0 tracked modifications.
2. Re-derive every store hash and the `pinned-inputs.json` / handoff copies.
3. Confirm new handoff is a *new record* (not a claimed restoration) and binds
   `9178105a…` + `1142a1f4…` with `self_approval:false`, `not_a_sat1_approval:true`.
4. Confirm no gate was weakened (unchanged values + superseded refusals + exact
   byte/size pins + fail-closed).
5. Confirm round-8 counts (+35) with no deleted/skipped test.
6. Note the store ownership caveat (uid 1000, not root) for the VM gate.