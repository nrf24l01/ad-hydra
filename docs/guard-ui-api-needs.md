# Mirroring + Guard UI — actual API contract (implemented)

**Status:** the Core mirroring REST API and `GuardView` are published; the frontend is aligned to
them and its generated types were regenerated from `contracts/openapi.yaml` with the static
generator (`scripts/generate-frontend.py`). This file now records the **actual** contract the UI
uses, plus the few server-side unknowns. It is not a second spec: source wins.

Source of truth: `apps/hydra-core/src/modules/mirroring/{http.rs,dto.rs}`,
`apps/hydra-core/src/api/guard.rs`, `crates/hydra-domain/src/mirroring.rs`, `contracts/openapi.yaml`.

## 0. Generated types

`python3 scripts/generate-frontend.py` reads `contracts/openapi.yaml` only (no server, no Cargo) and
regenerated `frontend/src/generated/{operations.ts,contracts.d.ts}` — additive only (77 insertions,
0 deletions). `--check` passes. The frontend imports `PolicyView`, `PolicyInput`, `LimitsView`,
`DestinationView`, `DestinationInput`, `MirrorStatusView`, `PoliciesResponse`, `DestinationsResponse`,
`ToggleInput`, `RawApprovalInput`, `HistoryResponse`, `HistoryEntryView`, `GuardView` from there and
wraps them in strict parsers (`frontend/src/features/mirroring/contract.ts`) that reject a missing
field or an unknown enum instead of casting.

## 1. Guard status

`GET /api/v1/system/guard` → `GuardView`:

```
installed, connected, instance_id, epoch_id, desired_revision, applied_revision,
supported_inspection_modes[], kernel_available, build_version, active_flows, rejected_flows,
dropped_telemetry_events, last_error?, mirror_enabled, capture?{…}
```

- `installed`/`connected` are booleans; absent capability is "unavailable", never `true`.
- `supported_inspection_modes` lists only implemented modes; `strict_response` never appears until
  its gates pass. OBSERVE is labelled observation-only, not blocking.
- `last_error` is the bounded reason; no kernel/socket/fd path is returned.

## 2. Mirroring routes (actual)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/v1/mirroring/status` | — | `MirrorStatusView` |
| GET | `/api/v1/mirroring/destinations` | — | `DestinationsResponse` |
| POST | `/api/v1/mirroring/destinations` | `DestinationInput` | `DestinationView` |
| PUT | `/api/v1/mirroring/destinations/{id}` | `DestinationInput` | `DestinationView` |
| DELETE | `/api/v1/mirroring/destinations/{id}` | — | 204 |
| GET | `/api/v1/mirroring/policies` | — | `PoliciesResponse` |
| POST | `/api/v1/mirroring/policies` | `PolicyInput` | `PolicyView` |
| PUT | `/api/v1/mirroring/policies/{id}` | `PolicyInput` (`expected_revision`) | `PolicyView` |
| DELETE | `/api/v1/mirroring/policies/{id}` | — | 204 |
| POST | `/api/v1/mirroring/policies/{id}/toggle` | `ToggleInput{enabled, expected_revision}` | `PolicyView` |
| POST | `/api/v1/mirroring/policies/{id}/raw-approval` | `RawApprovalInput{approved}` | `PolicyView` |
| GET | `/api/v1/mirroring/history?limit=` | — | `HistoryResponse` |

409 (`mirror_revision_conflict`, `mirror_destination_in_use`, or the raw-approval CAS conflict) is
documented for destination `PUT`/`DELETE`, policy `PUT`/`DELETE`/`toggle`, and `/raw-approval`. The UI
refreshes the list from the response on any 409 and keeps the server message visible; it never treats
a 409 as success.

`MirrorStatusView { desired_revision, applied_revision, has_enabled_policy, policies: PolicyView[], destinations: DestinationView[] }`.

`desired_revision`/`applied_revision` here are the **global** snapshot counter (persistent, strictly
increasing on every snapshot-affecting mutation); `has_enabled_policy` only means "at least one
policy is enabled" and is **not** "applied". Each `PolicyView` keeps its own `desired_revision`/
`applied_revision` token; the UI uses the **policy** token as `expected_revision` for that policy's
writes and never compares a policy token to the global counter. The global pair is displayed only as
the snapshot status badge.

`PoliciesResponse { desired_revision, applied_revision, policies: PolicyView[] }`;
`DestinationsResponse { destinations: DestinationView[] }`.

### `PolicyView` (flat — not the domain's nested spec)

```
id, name, enabled, destination_id,
selection{ service_ids[], directions[], transport?, local_ports[], remote_ports[] },
capture_level: "metadata_only"|"preview"|"full_frame",
redaction{ kind, max_bytes? },
limits: LimitsView { queue_bytes, queue_records, retention_bytes, retention_records,
                     retention_ms, connect_timeout_ms, write_timeout_ms, drain_timeout_ms },
desired_revision, applied_revision: number|null,
raw_content_approved: bool,
created_by: string (actor id), updated_by: string (actor id),
created_at_ms, updated_at_ms
```

`limits` is **required** and carries the actually persisted budgets; its 8 fields are identical to
`LimitsInput`, so an edit form copies them straight back into a `PUT` and no budget is lost on an
unrelated change (rename/toggle/selection). `defaultLimits()` is used only for a brand-new policy.

There are **no runtime counters** in this API. The UI shows desired vs applied revision and the
bounded apply `history`; it does not fabricate queue/forwarded/error counters.

### `PolicyInput` (create/update body — flat)

```
name, enabled, selection{…}, capture_level, redaction{kind,max_bytes?}, destination_id,
limits{queue_bytes,queue_records,retention_bytes,retention_records,retention_ms,
       connect_timeout_ms,write_timeout_ms,drain_timeout_ms},
expected_revision   // read on update; create ignores it (0)
```

`deny_unknown_fields`: the body cannot carry `id`, actor, revision or `raw_content_approved`.

### `DestinationView`

```
id, name, kind: "managed_archive"|"approved_collector", target_id,
enabled, credential_configured: bool, owner: string (actor id), created_at_ms, updated_at_ms
```

### `DestinationInput`

```
name, kind{kind:"managed_archive",archive_id} | {kind:"approved_collector",collector_id},
enabled, credential_ref?: "scheme:name"
```

## 3. Raw-content approval (review fix)

Core owns `raw_content_approved`; it is never a policy body field. The UI computes
`needsRawApproval(spec)` and drives the dedicated audited route:

- `redaction.kind == "raw_captured"` → needs approval.
- `redaction.kind == "captured_prefix"` at `capture_level == "full_frame"` with `max_bytes > 128`
  → needs approval (this closes the previous bypass where only `raw_captured` required it).
- `preview` prefix ≤128 bytes and `metadata_only` → allowed unapproved.

Save flow the UI performs (Core stores a raw-exposure policy as **pending approval**):
- Persist the desired spec first: `POST`/`PUT` with the actual exposure. Core stores it pending
  (`raw_content_approved=false`, `applied_revision=null`, excluded from the Guard snapshot).
- Only if the operator **explicitly consents** and the stored policy still needs approval →
  `POST …/raw-approval {approved:true}`. On failure the policy stays pending and unapplied; the UI
  keeps it visible and reports the error, never claiming success.
- No consent → leave it pending. No approval is ever inferred from merely selecting raw in the form.
- `MirrorPolicy::revise` clears approval when redaction/capture level/selection/destination change, so
  an exposure edit needs re-approval; a name-only or enabled-only edit preserves it.
- Revoking approval (`{approved:false}`) returns the policy to pending.
- `raw-approval` bumps `desired_revision`; the UI reloads from the response/list before the next edit.

## 4. Destinations: identities only

There is **no** endpoint that lists approved collector identities or managed archives. The
destination form therefore takes a **collector identity** (`collector_id`, `[A-Za-z0-9._-]{1,128}`)
or a **managed archive UUID** (canonical lowercase UUID v1–v5, RFC 4122 variant) and Core validates
it against the operator allowlist. No host, path, UID, secret or auth-protocol input exists; HMAC/TLS
collector auth is unsupported and cannot be chosen. `credential_ref` is an opaque `scheme:name`
reference for a collector, never key material, and is rejected for archives.

Only one enabled policy may target a given physical managed archive (domain `dup_archive_target`).
The destination help text says so: choose another archive or merge the services so a hidden policy
is not silently dropped. Core rejects it; the UI renders the server error message (no code-specific
handling, no new API).

## 5. Traffic capture provenance (Streams)

`CaptureCoverage` (`crates/hydra-domain/src/capture.rs`) is projected by Core ingest into flattened
columns `coverage_state`, `coverage_truncated_bytes`, `coverage_records_truncated`
(`apps/hydra-core/src/modules/traffic/ingest/projection.rs`). The UI parser accepts the flattened
row fields or a nested `coverage` object:

```
state: "complete_for_scope"|"partial"|"gap"|"opaque"|"unknown",
truncated_bytes, records_truncated, reason
```

`unspecified`/absent → `unknown`, never `complete_for_scope`. Source (`backend_kind`/`source`) and
coverage are shown as independent badges from enforcement/verdict; a 128-byte preview is `partial`.

## 6. Remaining server-side unknowns (non-blocking)

- The domain error-code enumeration is being extended (e.g. `dup_archive_target`). The UI renders the
  server `error.message`/`code` generically, so a new code needs no UI change; the root owner
  regenerates the final snapshot + frontend types after the domain fix.
- The operator allowlist is Core **configuration** (`Settings.mirror_allowlist`, validated at startup
  and re-checked on snapshot), not an editable HTTP view. It is deliberately hidden from the UI; the
  destination form only takes a collector identity and Core rejects one outside the allowlist.
- No allowlist-listing endpoint exists; the UI intentionally uses identity inputs rather than a
  dropdown it cannot populate.
- Runtime counters are not part of this API; none are shown.
