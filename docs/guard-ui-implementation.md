# Guard-first frontend — Mirroring page, Guard service scope, capture provenance

**Date:** 2026-12-04
**Owner:** Interface subagent (frontend only)
**Status:** aligned to the **actual** Core mirroring REST API + `GuardView`; generated types
regenerated from the OpenAPI snapshot; typecheck/tests/build green locally. Final compatibility
followup applied for the persistent global revision + `has_enabled_policy` rename + 409 codes
(`docs/guard-core-mirroring-review-response.md`).
**Inputs:** `docs/guard-first-work-plan.md`, `docs/guard-shared-interfaces.md`, `AGENTS.md`,
`REPOSITORY_STRUCTURE.md`, `docs/HYDRA_MULTI_BACKEND_SPEC.md` §7/§8, `SPEC.md` §15,
`apps/hydra-core/src/modules/mirroring/{http.rs,dto.rs,service.rs}`,
`apps/hydra-core/src/api/guard.rs`, `crates/hydra-domain/src/{mirroring.rs,capture.rs}`,
`contracts/openapi.yaml`.
**Not touched:** Core/domain Rust, contracts, `contracts/openapi.yaml`, root Cargo/lockfile, Guard
userspace/kernel, other peers' files, `tests/e2e/browser_streams_workspace.py`, `docs/HANDOFF.md`,
`docs/multi-backend-progress.md`. No commits, no push, no network, no live server, no Cargo.

## 1. What changed in this integration pass

- **Final compatibility (persistent global revision):** regenerated types; `MirrorStatusView` now
  parses `has_enabled_policy` (the real JSON rename, not a helper) instead of `enabled`; global
  `desired_revision`/`applied_revision` are shown only as the snapshot badge, while every policy write
  uses that **policy's** `desired_revision` as `expected_revision` (never the global counter).
  Policy `PUT`/`DELETE`/`toggle`, destination `PUT`/`DELETE` and `/raw-approval` may return `409`
  (`mirror_revision_conflict`, `mirror_destination_in_use`, approval CAS): the UI refreshes the list
  and keeps the server message visible, never treating 409 as success.
- Replaced the draft mirroring contract with the **actual** REST shapes: flat `PolicyView` (with
  required `limits: LimitsView`), `DestinationView` (kind string + `target_id`), `MirrorStatusView`,
  `PoliciesResponse`, `DestinationsResponse`, `ToggleInput`, `RawApprovalInput`, `HistoryResponse`.
  Actor fields are plain id strings; there are **no runtime counters**.
- `PolicyView.limits` (required `LimitsView`, 8 fields identical to `LimitsInput`) is strictly
  parsed and round-tripped: `policyToInput` copies `{...policy.limits}` so a rename/toggle/selection
  edit preserves every persisted budget; `defaultLimits()` is only for a new policy.
- Rewrote the adapter to the real routes/methods: `GET/POST/PUT/DELETE` destinations,
  `GET/POST/PUT/DELETE` policies, `POST …/toggle`, `POST …/raw-approval`, `GET …/history?limit=`,
  `GET …/status`, `GET /system/guard`.
- Raw approval is now the dedicated audited route, never a body field. `needsRawApproval` closes the
  review gap: `full_frame` + `captured_prefix > 128` needs approval, not only `raw_captured`;
  `preview ≤128` and `metadata_only` are unapproved.
- **Corrected save order (Core stores pending).** Core's `persist_policy` stores a raw-exposure
  policy as *pending approval* (`raw_content_approved=false`, `applied_revision=null`, excluded from
  the Guard snapshot), and `MirrorPolicy::revise` clears approval when redaction/capture
  level/selection/destination change. The page therefore **persists the desired spec first** (create
  or update with the real exposure), then — only when the operator explicitly ticks consent — calls
  the dedicated `/raw-approval` route. The old create(metadata)→approve→update sequence is removed
  because the later update cleared the approval again. Approval failure keeps the saved pending
  policy visible with a warning; it never claims success or enables raw.
- Policies show **pending raw approval** as a state distinct from **pending apply**
  (`policyStatusView`: `pending_approval` vs `pending_apply` vs `applied`), with row actions
  *Approve raw* / *Revoke approval*. Revoking returns the policy to pending (`applied_revision=null`).
- After save/approval/revocation the list is reloaded from the actual response/list, so the next edit
  uses the current `desired_revision` (approval bumps it) instead of a stale value.
- Destinations use **identity inputs only** (collector identity or managed-archive UUID); no host,
  path, UID, secret or auth-protocol input. Help text documents the one-active-policy-per-archive
  rule; the backend error is rendered verbatim.
- Removed the fabricated counter component (`MirrorStatus.vue`); the page shows revisions + bounded
  apply history only.
- Services: a **new** GUI service defaults to **Guard**; an existing service keeps its stored
  backend; every save still sends an explicit `backend` so Guard→Proxy never silently stays Guard.
  Guard-only controls stay hidden for Proxy and vice versa.
- `shared/guard.ts` parses the published `GuardView` (`installed`, `connected`,
  `supported_inspection_modes`, revisions, `kernel_available`, `mirror_enabled`, `last_error`).

## 2. Actual contract the UI uses

See `docs/guard-ui-api-needs.md` for the full table. Summary:

- `GET /api/v1/mirroring/status` → `MirrorStatusView{desired_revision,applied_revision,enabled,policies,destinations}`.
- `GET/POST/PUT/DELETE /api/v1/mirroring/destinations[/{id}]` with `DestinationInput`.
- `GET/POST/PUT/DELETE /api/v1/mirroring/policies[/{id}]` with flat `PolicyInput{…,limits,expected_revision}`;
  `PolicyView` returns the persisted `limits` so edits round-trip them.
- `POST /api/v1/mirroring/policies/{id}/toggle {enabled,expected_revision}`.
- `POST /api/v1/mirroring/policies/{id}/raw-approval {approved}`.
- `GET /api/v1/mirroring/history?limit=`.
- `GET /api/v1/system/guard` → `GuardView`.

## 3. Truthfulness rules encoded in source

- **Mirroring ≠ forwarding.** Explicit diagnostics copy; never the historical “TCP mirroring”.
- **Default off / metadata only.** New policy `enabled:false`, `capture_level:metadata_only`,
  `redaction:metadata_only`.
- **Raw is separate and audited.** A body cannot set approval; the UI requests the dedicated route,
  and only after the operator explicitly consents. The desired spec is persisted first, then approval
  is requested; approval failure keeps the policy pending and unapplied with a warning.
- **Pending approval ≠ pending apply.** `policyStatusView` separates `pending_approval` (stored,
  excluded from the snapshot) from `pending_apply` (approved but not yet reconciled) and `applied`.
  Revoking approval returns the policy to pending.
- **Approval is exposure-scoped.** Any redaction/capture-level/selection/destination change clears
  approval server-side; the form detects the same change and re-requests consent. A name-only or
  enabled-only edit preserves it. A verbatim captured prefix is never labelled “redacted”.
- **Identities only.** Collector identity / archive UUID; Core validates against the allowlist.
- **Revisions honest.** `applied_revision` null/lower than desired → Pending; history shows rejected
  applies with their code/message; no fabricated counters. After save/approval/revocation the list is
  reloaded from the response so the next edit uses the current `desired_revision`.
- **Guard capability conditional.** OBSERVE requestable; SHADOW/FAST/STRICT_RESPONSE disabled unless
  advertised; observation never called blocking.
- **No silent backend conversion.** Explicit backend on every save; new service defaults Guard;
  legacy Proxy untouched.
- **Coverage ≠ verdict.** Source + five-state coverage independent of enforcement; 128-byte preview
  is `partial`, legacy/`unspecified` is `unknown`.
- **Full rights, central auth.** No new roles; existing JWT refresh/CSRF/error mapping reused.

## 4. Verification (local, non-network)

```
cd frontend
python3 ../scripts/generate-frontend.py --check   → Frontend OpenAPI helpers/types: OK
bunx vue-tsc --noEmit                             → exit 0, no diagnostics
bun test                                          → 341 pass, 1 skip, 0 fail (342 tests / 50 files)
bun run build                                     → exit 0 (dist/ ignored, embedded by Core)
```

Tests use fixtures copied from the actual DTO serde shape (not hand-invented):
- `tests/mirroring.test.ts` — flat `PolicyView`/`DestinationView` parsing, required persisted
  `limits` read/validate, `MirrorStatusView.has_enabled_policy` (old `enabled` rejected), global vs
  policy revision separation, missing/malformed limits → `MirrorContractError`, null applied → Pending,
  missing field → `MirrorContractError`, unknown enum rejected, `needsRawApproval` review fix,
  `pendingRawApproval`, `exposureChanged` (name-only vs capture/redaction/selection/destination),
  `policyStatusView` pending_approval vs pending_apply vs applied, persisted-limits round-trip on
  rename/enable/selection (all 8 non-default), no aliasing of the original policy, new-policy
  defaults unchanged, policy/destination validation, identity/UUID rules, revision/label/format.
- `tests/mirroring-workflow.test.ts` — policy writes use the policy desired token (not global),
  corrected save order (persist actual exposure **then** approve),
  no approval without explicit consent, approval failure keeps pending + reports error, already
  approved unchanged exposure needs none, truthful notices, approve/revoke route calls, revocation
  returns pending.
- `tests/mirroring-api.test.ts` — real method/path/query, flat `PolicyInput` body with limits,
  rename `PUT` preserving all 8 persisted limits, toggle `{enabled,expected_revision}`, raw-approval
  `{approved}`, history `?limit=`, 404-unavailable vs 409/400 passthrough, wrong-shape contract error,
  no raw-approval field in a policy body.
- `tests/guard-capability.test.ts` — `GuardView` fields, mode availability, observation ≠ blocking.
- `tests/guard-backend.test.ts` — scope round-trip, wildcard/multicast/port rejection, explicit
  backend payload (Proxy sent explicitly; Guard without a scope throws).
- `tests/traffic-provenance.test.ts` — five coverage states, nested + flattened, `unspecified` →
  unknown, gap/opaque never a verdict.

Not run (standing restriction/ownership): live Hydra, capture fixtures, browser/e2e, privileged
Guard, root Cargo, `scripts/check-contracts.sh` (it invokes `cargo run`). Browser cases for this UI
remain for team1 after review.

## 5. Remaining server-side unknowns (non-blocking)

- Domain error-code enumeration is being extended (e.g. `dup_archive_target`); the UI renders the
  server `error.message`/`code` generically, so no UI change is needed and the root owner
  regenerates the final snapshot + frontend types after the domain fix.
- No allowlist-listing endpoint exists; identity inputs are intentional, not a missing feature.
- No runtime mirror counters exist in this API; none are shown.

## 6. Files changed/created (frontend/docs only)

Modified: `frontend/src/app/router/index.ts`, `frontend/src/components/layout/ConsoleLayout.vue`,
`frontend/src/features/services/{ServiceForm.vue,ServicesPage.vue,decoders.ts}`,
`frontend/src/features/traffic/{SessionList.vue,FlowConversation.vue,traffic.ts}`,
`frontend/src/generated/{operations.ts,contracts.d.ts}`.
Created: `frontend/src/features/mirroring/{contract.ts,mirroringApi.ts,mirroringWorkflow.ts,MirroringPage.vue,
MirrorPolicyForm.vue,MirrorDestinationForm.vue}`,
`frontend/src/features/services/guardBackend.ts`, `frontend/src/shared/guard.ts`,
`frontend/src/features/traffic/provenance.ts`,
`frontend/tests/{mirroring,mirroring-api,mirroring-workflow,guard-capability,guard-backend,traffic-provenance}.test.ts`,
`docs/guard-ui-api-needs.md`, `docs/guard-ui-implementation.md`.
Removed: `frontend/src/features/mirroring/MirrorStatus.vue` (fabricated counters, not in the API).
