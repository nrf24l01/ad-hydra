# Fix round 8 — durable pinned inputs and a new handoff record for the same approved bytes

**Status: complete and green. SAT-1 runtime is NOT approved and was NOT run.**
No saturation, loss, monotonicity or resource PASS is claimed. This round only
makes SAT-1's pinned probe/identity inputs durable after `/tmp` was cleared a
second time, re-points the harness at the durable store, and writes a **new**
handoff record for the already-approved probe bytes.

- **Repository:** `/home/Technik12345/vscodeprojects/ad-hydra`
- **HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- **Scope:** only `tests/operator/guard-resilience/`. **0 tracked modifications
  attributable to this task** — `tests/operator/guard-resilience/` is untracked in
  Git (`git status --short` shows a single `?? tests/operator/guard-resilience/`),
  so no tracked file, product, Guard/Core/kernel/config, probe-source, contract,
  shared-doc or other harness was touched. The shared workspace does carry **61
  pre-existing tracked modifications in unrelated paths** (`apps/hydra-core`,
  `apps/hydra-proxy`, `crates/*`, `contracts/*`, `frontend/*`, docs, scripts); all
  predate this session (newest mtime 2026-12-06 22:23) and **none** was edited by
  this task.
- **No** build, Git write, runtime, VM, network, SSH, socket, BPF, Hydra launch,
  capture, or UID operation. No product-code or contract change.
- **Chain:** `fix-round7/post == fix-round8/pre` (verified byte-identical before
  any edit).

---

## 1. Why this round exists

`/tmp` was cleaned twice. The second clean removed the round-7 pinned inputs:

- the probe binary `9178105a…` (1,767,072 B) under `…-restored-20261206/`,
- the identity record `e73ff881…`,
- both independent reviews,
- the handoff `f0af57df…`.

The harness still compiled, but its pins pointed at absent `/tmp` paths, so
`probe_approval_verdict` returned `approved: False` (`… No such file or
directory`) and the durable inputs were one `rm` away from being unrecoverable
again. Verified pre-fix:

```
OLD PROBE_HANDOFF_PATH: /tmp/opencode/guard-status-probe-restored-20261206/approved-tool-handoff-new-approval.json
exists: False
OLD verdict approved: False
OLD reason: probe approval handoff unreadable: [Errno 2] No such file or directory: '…'
OLD identity record exists: True   # but under disposable /tmp
```

## 2. Durable pinned store

The SAT-1 pinned inputs now live in a durable store (owner `Technik12345`
uid 1000, store root mode `0700`). Only the files below are this task's pinned
inputs and only they appear in `pinned-inputs.json`:

```
/var/tmp/hydra-pinned-20261208/
  bin/guard-status-probe                 9178105a…  1,767,072 B  0755
  bin/guard-status-probe.sha256          sidecar, verifies the adjacent binary
  artifacts/identity-list.json           e73ff881…  15,725 B   schema hydra-guard-baseline-identities/1
  reviews/guard-status-probe-rebuild-review.md   1142a1f4…  (APPROVE, component only)
  reviews/guard-baseline-identity-review.md      813db99a…  (APPROVE, bounded staging)
  reviews/guard-resilience-round7.md             c23a72a2…  (round-7 scoped re-review; context, not approval)
  approved-tool-handoff.json             fd217881…  4,226 B
  pinned-inputs.json                     c5198929…  3,802 B   (hydra-pinned-inputs/1 manifest)
```

**Not mine / not touched.** The same directory also holds files from a
concurrent, unrelated task (`stages/uid-stage-*.tar`, `stages/uid-run5-*`, and
`bin/guard-mirror-status-probe*`). They are **not** this task's inputs, are **not**
in `pinned-inputs.json`, and were neither created nor modified by this task. They
are left in place untouched.

Every copy was SHA-verified **after** copying; the sidecar verifies the binary.

`pinned-inputs.json` records, per file: `role`, `path`, `sha256`, `size`, `mode`,
`source_path`, `copied_at_utc`, `note`. It also records `store_root`,
`store_owner`, `store_mode`, and `not_a_runtime_approval: true`.

**Ownership caveat (reported, not hidden).** This host has no root privilege, so
the store is current-user (`uid 1000`) `0700`. That is **not** evidence of root
VM staging. The future Team1 VM gate must still verify the actual staged bytes,
owner, modes and no-symlink property on the host before any runtime test.

## 3. New handoff record — a new record for the same approved bytes

The prior record `f0af57df…` (23,274 B) is **missing** and **cannot be
reproduced byte-exactly** because it embeds its own creation UTC. It is therefore
**not** restored and **is never accepted**. `f0af57df…` is recorded only as
`PROBE_PRIOR_HANDOFF_MISSING_SHA`; the prior handoff path constant was removed
from the accept path.

The durable record `fd217881…` is a **new handoff for the same already-approved
binary bytes**, authored in this store:

- `schema`: `hydra-approved-tool-handoff/1`
- `component`: `guard-status-probe`, sha256 `9178105a…`, size `1,767,072`
- `independent_review.report_sha256`: `1142a1f4…`
- `approval.verdict`: contains `APPROVE`
- `approval.self_approval: false`, `approval.not_a_sat1_approval: true`
- `new_record_for_already_approved_bytes: true`, `not_a_restoration: true`
- GetStatus-only; not SAT-1 runtime approval, not release approval

`created_utc` of the new record is `2026-12-08T18:20:00Z` (this authoring), which
is why it is a *new* record and not the old one. `fix-round8/approved-tool-handoff.json`
is a byte copy of the durable record (same SHA).

The 18-file probe-source manifest digest `4cc9bed6…` is **unchanged and carried
as-is**; the source manifest file is not present on this host, so the digest was
not re-derived. This is stated inside the store manifest `source_identity`.

## 4. Harness pin changes (only the locations + the handoff record moved)

| Constant | Round 7 | Round 8 |
|---|---|---|
| `DURABLE_STORE` | — | `/var/tmp/hydra-pinned-20261208` |
| `DURABLE_STORE_MANIFEST` | — | `<store>/pinned-inputs.json` |
| `TRUSTED_MANIFEST_PATH` | `/tmp/…identity-record-20261206/identity-list.json` | `<store>/artifacts/identity-list.json` |
| `IDENTITY_REVIEW_REPORT` | `/tmp/…identity-review-20261206/report.md` | `<store>/reviews/guard-baseline-identity-review.md` |
| `PROBE_APPROVAL_REPORT` | `/tmp/…rebuild-review-20261206/report.md` | `<store>/reviews/guard-status-probe-rebuild-review.md` |
| `PROBE_HANDOFF_PATH` | `/tmp/…restored-20261206/approved-tool-handoff-new-approval.json` | `<store>/approved-tool-handoff.json` |
| `PROBE_HANDOFF_SHA` | `f0af57df…` | `fd217881ed77683451233abc2dc29fe849c0fc1b460e8b5b7cf6e8a977133b45` |
| `PROBE_HANDOFF_SIZE` | `23274` | `4226` |
| `PROBE_PRIOR_HANDOFF_MISSING_SHA` | — | `f0af57df…` (recorded, never accepted) |

**Unchanged values (no behavioural weakening):** `PROBE_CANDIDATE_SHA`
`9178105a…`, `PROBE_CANDIDATE_SIZE` 1,767,072, `PROBE_SOURCE_MANIFEST_SHA`
`4cc9bed6…` (18 files), `TRUSTED_MANIFEST_SHA` `e73ff881…`,
`TRUSTED_MANIFEST_SIZE` 15,725, `TRUSTED_MANIFEST_SCHEMA`,
`IDENTITY_REVIEW_SHA` `813db99a…`, `PROBE_APPROVAL_REPORT_SHA` `1142a1f4…`, and
every superseded-set refusal (`ed9a7d78` / `f8169a92` / `d6910093` / `3e1a6c0f`).
No caller override exists; the exact-bytes + size pins, schema check, component
SHA/size binding, review binding and fail-closed behaviour are all retained.

`driver.sh` defaults repointed (`DURABLE_STORE`, `DEFAULT_MANIFEST`,
`DEFAULT_IDENTITY_REVIEW`, new `DEFAULT_PROBE_APPROVAL`) and the
`--probe-approval` help text names the durable path. `test_producer_integration.sh`
path block repointed to the store.

`cmd_identity` now resolves `manifest_trust` **before** reading, so a missing
durable record reports the named requirement
(`identity record unavailable at …; the approved baseline identity record is
required …`) at rc 1 instead of a raw `OSError`. This is stricter, not looser.

## 5. RED-before-GREEN evidence

The new assertions were run against the pre-fix module
(`fix-round8/red-root`, copied from `pre/guard-resilience-snapshot` plus the new
`test_saturation.py` / `test_producer_integration.sh`):

```
FAIL probe pin: the handoff digest is the durable fd217881 record
FAIL probe pin: the durable handoff size is 4,226
FAIL probe pin: the handoff lives in the durable store
AttributeError: module 'verify_saturation' has no attribute 'PROBE_PRIOR_HANDOFF_MISSING_SHA'
EXIT=1
```

Focused new-durable tests against the pre-fix module:

```
ok   durable: a missing identity record is not trusted
ok   durable: the missing-record reason names the requirement
ok   durable: a missing identity review is refused
ok   durable: a wrong review digest is refused
ok   durable: a missing handoff is refused
ok   durable: the superseded pair manifest is refused, not reconstructed
AttributeError: module 'verify_saturation' has no attribute 'DURABLE_STORE_MANIFEST'
EXIT=1
```

`test_producer_integration.sh` was **not** a RED case this round: its path block
already pointed at the (present) store, so it passed on both trees; it is green
evidence, not RED evidence.

## 6. New tests added (fail-closed + durable-store agreement)

- `test_missing_durable_input_fails_closed` — replaces the round-4 dead test that
  asserted a stale message and was never invoked from `main()`. Asserts all of:
  missing identity record not trusted with the requirement named; missing review
  refused; wrong review digest refused; missing handoff refused (`unreadable`);
  superseded pair manifest refused and not reconstructed; and, when the five
  product artifacts exist on the host, that their direct hashes still verify.
- `test_durable_store_manifest` — the store manifest is present, schema
  `hydra-pinned-inputs/1`, `store_root` matches the constant, explicitly not a
  runtime approval, lists every required role, every listed file matches its
  recorded sha/size/mode, and every harness pin equals the manifest entry.
- `test_probe_handoff_pinned_flow` extended: a handoff naming the wrong component
  size is refused; a wrong pinned handoff size is refused before content checks.
- `test_host_snapshot.sh` "Round 8" block at the real CLI: missing identity
  record / review fail closed with a clear reason, the durable defaults verify
  end to end, and no caller-supplied manifest-hash flag exists.

## 7. Validation (actual runs)

| Suite | Round 7 | Round 8 |
|---|---|---|
| `test_saturation.py` | 328 | **359** |
| `test_guard_pair.py` | 49 | 49 |
| `test_selftest.py` | 20 | 20 |
| `selftest/run_selftest.py` | 8 | 8 |
| `test_shell.sh` | 117 | 117 |
| `test_host_snapshot.sh` | 26 | **30** |
| `test_producer_integration.sh` | 24 | 24 |
| **TOTAL** | **572** | **607** |

(All green, `EXIT=0`; full logs under `fix-round8/logs/green-*.log`.)

Other checks:

- `python3 -m py_compile` on every `*.py` and `bash -n` on every `*.sh`: OK.
- `verify_saturation.py identity` (durable defaults): `ok=True`, rc 0.
- `verify_saturation.py manifest --manifest <store>/artifacts/identity-list.json`:
  `ok=True`.
- Driver dry-run `spool_cap`: rc 0, identity/review resolve to the store.
- Refusals preserved: `kernel_ring` rc 3, `resource` rc 3, no-confirm rc 2,
  invalid `--probe-approval /dev/null` rc 2.
- `verify_saturation.py identity --record <absent>`: rc 1 with the named reason.
- `probe_approval_verdict` approves the durable handoff for `9178105a…` and
  refuses the superseded `ed9a…` set.
- `/tmp/hydra-guard-resilience-preflight.*` litter: 0.

## 8. What was removed

Only this task's own superseded scratch, older than `fix-round6`:

```
du -sh /tmp/opencode/guard-resilience-harness-20261205   before: 12M
  fix-round4  508K   (deleted)
  fix-round5  2.0M   (deleted)
  fix-round6  3.5M   (kept)
  fix-round7  2.0M   (kept)
  fix-round8  2.9M   (this round, after __pycache__ clean)
du -sh /tmp/opencode/guard-resilience-harness-20261205   after:  8.3M
  fix-round6  3.5M / fix-round7 2.0M / fix-round8 2.9M
```

`fix-round4/` and `fix-round5/` were deleted (own scratch only). `fix-round6`,
`fix-round7`, `fix-round8` and the raw logs were kept. No other agent's directory
was touched.

## 9. Remaining limitations (accurate, unchanged)

- SAT-1 runtime is **blocked**: it needs an independent review of this join and
  an authorized network route on the Team1 VM. Neither exists here.
- Store is current-user `0700`, not root-staged; the VM gate must re-verify.
- Probe source manifest file absent on host; digest `4cc9bed6…` carried, not
  re-derived. This is disclosed in the store manifest `source_identity`.
- `f0af57df…` is permanently missing; it is never accepted and never pretended
  to be restored.
- No self-approval: this round is READY FOR INDEPENDENT REVIEW, not accepted.