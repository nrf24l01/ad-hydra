# Core ↔ Guard mirroring — B2/B3 final delta review

**Scope:** the B2/B3 delta only, against the frozen source named in
[`docs/guard-core-mirroring-review-response.md`](guard-core-mirroring-review-response.md) and
[`docs/guard-final-integration-verification.md`](guard-final-integration-verification.md).
B1 and the data path are unchanged and remain **APPROVE_COMPONENT**; C1/C2/M1–M6 and I1/I2/I4 are
**not** re-audited here.

**NOT RUN:** Hydra/Guard processes, UDS, capture fixtures, network, eBPF load/attach, VM/SSH, e2e,
root `cargo`/clippy/fmt/contracts, codegen. No source edits, no builds, no git operations, no
subagents. The owner's static/unit results are their evidence, read — not reproduced — by me. Nothing
in this document is a runtime PASS. The sole Integration owner's concurrent frozen-source build is
unaffected: I read only.

## Verdict

> **APPROVE_COMPONENT — final.** B2 and B3 are fixed correctly and narrowly. The clearing of a
> suspended policy's stale `applied_revision` is captured from the **same atomic read** as the
> snapshot, carried as immutable `(id, desired token)` identities, and applied **only** in the
> successful exact-revision ACK transaction with an exact-version guard — so a stale ACK cannot clear
> a newer version and a concurrent edit/re-approval is not clobbered, and a Guard that is unreachable
> never produces a clearing claim. The suspension status row now sits after the `needs_apply` gate,
> uses a distinct `collector_suspended` code and is deduped by `(revision, code)`.
> Exactly four files changed; no DTO, schema, migration, wire or frontend change. Two documentation
> nits only (one stale hash row, one over-claiming sentence) — neither touches source.

## 1. Hash manifest — actual source vs. the frozen manifest

Actual working-tree hashes (computed this pass):

| File | sha256 | in delta? |
|---|---|---|
| `apps/hydra-core/src/modules/mirroring/repository.rs` | `cd39df5764d079016984ac1ba3a6527dd4b40809448a17f5c5aadee320c5cb77` | **changed** |
| `apps/hydra-core/src/modules/mirroring/service.rs` | `e405c03e8a4d542212be8c34f2d4e38e899157a8e4aee007bb451547e28bd639` | **changed** |
| `apps/hydra-core/src/modules/mirroring/service/tests.rs` | `a5baa56371fd0320d15a8d89bf992e7ae63deafe45a2dc4be1ea34ff5e9105a1` | **changed** |
| `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs` | `04a9550ffd3b670392e8e4993feb8ad5720bbc5017f4db7e392267ee7a26cccf` | **changed** |
| `apps/hydra-core/src/modules/mirroring/dto.rs` | `7219a16a9f8f743ed984e60a18cd519417135e0c2e75feae17b6e6bb89d720ff` | unchanged |
| `apps/hydra-core/src/modules/mirroring/http.rs` | `a091363f98b464591c2b9b3c0ab2e2735d5f8c0704301c041524d4dc9223a8ce` | unchanged |
| `apps/hydra-core/src/modules/mirroring/mod.rs` | `13ef7b75fcaed464bc8a0899e6dc93647518859e65bbe1839f67ed18ac50c331` | unchanged |
| `apps/hydra-core/src/infrastructure/guard_client/mod.rs` | `6aa553c07bea7e4f53a21afa5af7b782f05845ca92866dcdf6e45dc103283816` | unchanged |
| `apps/hydra-core/src/infrastructure/guard_client/tests.rs` | `e1a09d156c5193b51b677e5924196a80102079f006d50069b3ca86bf02987dbd` | unchanged |
| `apps/hydra-core/src/api/guard.rs` | `c0bc16afe3a2f0356e81d2adf8827c296ed3a6aef934d7049ecf6eb8a55721a8` | unchanged |
| `migrations/0034_mirror_config_revision.sql` | `3e9a1e9bab1cecb3aa6ccf23f08af4dd7de89aca8c1dae393989364124188079` | unchanged |
| `migrations/0032_mirroring.sql` | `6f2d1a51bc52f4e8c57426577f451728f0794578cd1278f531fbd4f069645854` | unchanged |
| `crates/hydra-wire/src/mirror.rs` | `469ac4115d2a94c429cf60fac3ed13825d02ebf9b0f4f829be341106f657758a` | unchanged |
| `crates/hydra-domain/src/mirroring.rs` | `2535dd3f7e1164b5d0209be14995dab223e0c5d9037b30a7935140e1fc2b4ecf` | unchanged (frozen) |
| `contracts/openapi.yaml` | `9cdc11b5d24dfc1d88cd40cf6a202cf3953c865b54d87ec2e6ca598049f3094f` | unchanged |

I checked this against the owner's own manifests
(`$HOME/.guard-build/integration/candidate-manifest-{pre,post}.txt`): the pre→post diff is **exactly**
those four files, and every post hash equals the actual working-tree hash above. The three unchanged
Core-mirroring hashes plus `openapi.yaml` also match the earlier approved pass, so **no DTO, HTTP,
schema, migration, wire or frontend contract change** — confirmed by content, not by assertion.

**Doc nit (D1).** The verification doc's §1 table lists `service/tests.rs` post as `30d07fe9…46a0`.
The frozen manifest and the actual file are `a5baa563…105a1`. The table row is stale (it predates the
added approve-gap test); the manifest is right. Source is unaffected — I verified against
`a5baa563…`, which is also the hash the parent named. Worth correcting before the doc is cited as a
release artifact.

## 2. B2 verified — omitted identities, exact-version clear, ACK-gated

### 2.1 Captured from the same atomic read

`Mirroring::snapshot_with_omitted()` (`service.rs:596-635`) calls `repository.snapshot()` **once**
(still one `Database::run`, one transaction — the I1 property is preserved), materialises `all` =
`(id, desired_revision)` for every stored policy **before** the retain filter, applies the same
two-case omission (`RawContentNotApproved`, `is_allowlist_suspended`), then computes
`omitted = all − emitted` by id. So the omitted identities and the snapshot's revision and membership
come from one read; there is no second query that could observe a different state. `snapshot()`
(`service.rs:586-590`) is now a thin wrapper that discards the omitted list, so every existing caller
is unchanged.

### 2.2 Cleared only in the successful exact ACK transaction

`reconcile::apply_mirror` keeps `omitted` from that read (`reconcile.rs:92`, re-read on the I2 adopt
path at `:113-125`) and passes it to `record_apply_result(revision, sent, omitted, acked_exact, …)`
(`:171`, and `false` on the transport-failure path `:177-183`). `record_apply_result`
(`service.rs:643-662`) only calls `repository::record_applied` when `applied` is true. Inside
`record_applied` (`repository.rs:695-731`), one transaction does:

```sql
UPDATE mirror_config SET applied_revision=MAX(applied_revision,?1) WHERE id=1;
-- per sent policy: mark applied iff still at the sent token
UPDATE mirror_policies SET applied_revision=?1 WHERE id=?2 AND desired_revision=?1;
-- per omitted policy: withdraw the stale claim iff still at the sent token
UPDATE mirror_policies SET applied_revision=NULL WHERE id=?1 AND desired_revision=?2;
```

The exact-version predicate is the whole safety property: a token that moved (edit, toggle, re-approve
— all bump `desired_revision`) is left untouched, so a stale or out-of-order ACK can never withdraw a
newer version's applied state, and a re-approved policy is not silently re-suspended in the DB.

### 2.3 Truthfulness cases I traced

| Case | Behaviour | Truthful? |
|---|---|---|
| Clearing ACK for the exact sent revision | omitted policy → `applied_revision = NULL`; emitted policies → applied at their tokens; global applied advances | **yes** — the Guard's policy map was replaced without it (`engine.rs:466-471`) |
| Stale ACK whose omitted token is old | `desired_revision` no longer matches → no write | **yes** (test `stale_ack_does_not_clear_a_newer_version`) |
| Omitted policy edited/re-approved after the send | token bumped → no clear | **yes** |
| Another mutation bumps the global revision while the omitted policy is unchanged | ACK of the earlier revision still clears it — correct, because the policy is still omitted at the newer revision too | **yes** |
| ACK `applied=true` but `applied_revision != revision` | `acked_exact = false` → no clear, no global advance, `mirror_ack_revision_mismatch` recorded | **yes** (conservative) |
| Guard socket/status unreachable | returns at `reconcile.rs:102-109`, **before** any status write or ACK | **yes** — no clearing claim; the suspended policy keeps its last applied value, which is the last state the (offline) Guard actually holds |
| Snapshot genuinely invalid | `record_snapshot_error` with the known desired revision, `Vec::new()` sent/omitted, no RPC | **yes** |

The B2 symptom itself is gone: `applied_revision` reads `NULL`, so the shipped
`applied >= desired` heuristic (`frontend/src/features/mirroring/contract.ts:479-482`) renders
"Pending apply" instead of a green "Applied" badge — **with no frontend change**, which is why the
"no DTO/schema/frontend delta" constraint holds.

### 2.4 Test quality

`suspended_policy_reports_no_applied_revision` (`tests.rs:1833-1930`) is a genuine end-to-end
regression: it applies and ACKs a collector policy **and** an unrelated archive policy, de-authorises
the collector by re-opening with an empty allowlist, captures the clearing snapshot through
`snapshot_with_omitted()`, sends through the production `capture_send`, records a successful ACK, and
asserts the suspended policy is `None` while the archive policy stays applied at its own token. It
fails on the pre-fix source (which retained `Some(token)`).

`stale_ack_does_not_clear_a_newer_version` (`:1934-1991`) edits the policy between send and ACK and
asserts the newer applied value survives. Note it fabricates `rev + 1` as the ACK revision, which
bypasses the reconcile's exact-revision gate — acceptable for pinning the *token* guard, but it does
not exercise the global-applied guard (that one is pinned by the C2 tests and the `acked_exact` logic).
Not a defect.

`approve_on_enabled_deauthorized_collector_is_a_hard_error` (`:2038-2074`) closes the test gap I
raised: approving raw on an **enabled** policy whose collector was removed is a hard
`collector_not_approved`, so approval cannot be used to bypass the allowlist. This is the correct
privilege direction and it complements the existing disable/revoke-tolerated cases.

## 3. B3 verified — gated, deduped, distinct code

Ordering in `reconcile::apply_mirror` is now: snapshot → connect → status → (adopt) →
**`needs_apply` early return** (`:130-132`) → suspension status (`:133-145`) → `capture_send` → RPC →
`record_apply_result`. Consequences, all confirmed:

- after a **successful** clearing the next tick returns at `needs_apply`, so no "not applied" row can
  contradict the converged status envelope — the contradiction I reported is gone;
- with the Guard unreachable the function returns earlier still, so no suspension row is invented;
- `record_suspension_status` (`service.rs:665-687`) uses the distinct code `collector_suspended`
  (not a failed-apply code) and skips the write when `latest_status()` (`repository.rs:735-753`) already
  reports the same `(revision, code)`;
- no new in-memory state: dedupe reads one row from the bounded history table.

`suspension_status_is_deduped` (`tests.rs:1996-2033`) writes three times at revision 5 and asserts one
row, then one at revision 6 and asserts two — it fails on the pre-fix source (three and four).

**Residual (R1, minor, non-blocking).** The dedupe key is `(revision, code)` against the *newest row
only*. While an apply keeps **failing** (rejected config), the sequence per tick is
`suspended → apply-result(rejected) → suspended → …`, because the intervening result row defeats the
dedupe; history then grows two rows per tick instead of one. This is the pre-existing
rejected-config retry churn (already recorded as a Minor), not a new regression: the successful path is
now quiet, which was B3's actual defect. If it matters, dedupe against the newest row *with the
suspension code* rather than the newest row overall.

**Doc nit (D2).** The response claims "a changed revision/deauth list writes a fresh row"; the key is
`(revision, code)` only, so a changed deauth list at an unchanged revision would be swallowed. In
practice a changed suspended set requires a policy/allowlist/destination mutation, all of which bump
the revision, so the key is adequate — the sentence over-claims slightly.

## 4. Regression sweep of the delta

- **Signature change propagated:** `record_apply_result` gained `omitted`; the only production caller
  is `reconcile.rs:171` (plus `:221` for the snapshot-error path, `Vec::new()`), and all 11 test call
  sites pass an explicit `Vec::new()` or the captured list. `repository::record_applied` gained
  `omitted` and is called only from `service.rs:654`. No stale call site.
- **I1 property preserved:** `snapshot_with_omitted` still performs exactly one `repository.snapshot()`
  → one `Database::run`; `snapshot_is_a_single_db_operation` still holds by construction.
- **C2 property preserved:** `sent` is still `capture_send(&snapshot)` (production function) and the
  per-policy mark still requires an exact token match.
- **M6/audit unchanged:** no new mutation path; the omitted clear is part of the ACK transaction, not a
  new audited mutation (it reflects a real acknowledgement, like the existing sent-marks).
- **No schema/migration change:** `0034` byte-identical, no new table or column — `NULL` was already
  the allowed "never applied" value (`0032:41`).
- **No API change:** `dto.rs`/`http.rs`/`openapi.yaml` byte-identical; `MirrorStatusView` unchanged, so
  the `has_enabled_policy` semantics note still stands (it means "at least one policy is enabled", not
  "applied", which is now consistent with the per-policy badges).

## 5. Verdict

**APPROVE_COMPONENT** for the Core mirroring component at the frozen hashes in §1
(`repository.rs cd39df57…`, `service.rs e405c03e…`, `service/tests.rs a5baa563…`,
`guard_client/reconcile.rs 04a9550f…`).

Two documentation nits only: **D1** the verification doc's `service/tests.rs` post hash is stale
(`30d07fe9…` vs actual `a5baa563…`); **D2** the response over-claims that a changed deauth list writes a
fresh status row (the dedupe key is `(revision, code)`). One non-blocking residual **R1**: history can
still alternate two rows per tick while an apply is repeatedly rejected. None of these affects the data
path, the clearing semantics, or the operator-truthfulness fix.

All live gates — Core+Guard two-process smoke, mirror off/on with binary/empty traffic, bounded
archive, approved collector, disable/de-authorise-while-active, upgrade-in-place, eBPF load/attach,
SIGKILL cleanup — remain **NOT RUN** and must run on the authorized team1 VM after this sign-off and
the artifact verification. No deployment is implied by this review.
