# Service backends and downgrade safety

Operator note for milestone M1 (backend abstraction) of the 2026-12-01 multi-backend amendment.
Decision record: [`adr/ADR-041-multi-backend-network-plane.md`](adr/ADR-041-multi-backend-network-plane.md)
(DECISIONS041). Product rules: `SPEC.md` §15.

**Guard is not part of this release.** There is no `hydra-guard` binary, no Guard apply loop and no
`/system/guard` endpoint. Nothing in this document describes an installation path for Guard, and the
installer does not offer one. A service configured for the `guard` backend is validated and stored,
then reported as unavailable with an explicit reason.

## What M1 added

- An optional typed `backend` block on a service. `proxy` is the default, and a plain proxy service
  serializes **without** a `backend` key, so existing stored services and existing API clients are
  byte-compatible.
- `inspection_mode` (`observe`, `shadow`, `fast`, `strict_response`) is separate from the backend
  kind. `strict_response` is refused at domain validation and at capability validation, and the API
  reports the refusal reason, because no scope has passed its acceptance gate. A rejected
  `strict_response` is the documented state, not a UI defect.
- Migration `0030_backend_instances`: one row per data plane, holding desired and applied revision,
  connectivity and the last structured error. On an existing installation the `proxy` row is
  backfilled from the current `services_applied_revision`; no `guard` row is created.
- A per-service fail policy (`on_unavailable`) whose **consequence** is shown in the console, for
  example "on unavailable: allow · the service stays reachable" versus "deny · the service is
  refused when Guard cannot inspect it".

## Proxy-only installations are unchanged

- A service record written before this change has no `backend` key and still deserializes to the
  proxy backend. It serializes back with both endpoints and no `backend` key.
- Core scopes every Proxy request to proxy-owned services and proxy-scoped rules before conversion,
  so an older Proxy receives exactly the proxy-only snapshot it received before this change. The
  reverse direction is also safe: an older Core's snapshot has no backend field and the newer Proxy
  reads it as proxy.
- The migration only adds a table. No existing row changes meaning, no audit row is rewritten, and
  the Proxy's own `last-good.json` format is untouched for proxy-only installations.

## Before changing a service's backend: narrow or split shared filters

A filter can be attached to more than one service (its primary `service_id` plus
`additional_service_ids`). One filter is compiled for one data plane, so a filter whose service set
spans **both** a proxy service and a Guard service cannot be applied. Validation rejects it with
HTTP `400`: *"filter … spans services of two backends (proxy and guard); one filter can only be
applied by one data plane"*, and nothing is stored.

Operator procedure, in this order:

1. Identify every filter that lists the service you are about to move to `guard` **and** at least
   one other service that will stay on `proxy`.
2. Narrow that filter to the services that will share the new backend, or split it into two filters
   — one proxy-scoped, one Guard-scoped — with the intended actions.
3. Only then change the service's backend. If you reverse the order, the change is refused and you
   have to fix the filters and retry; the rejection is deliberate, not a transient error.

The same rule applies when creating a mixed-service filter later: a single filter must stay within
one backend. This is enforced by the compiler, not only by the console.

## Applied state belongs to the data plane that owns the service

`backend_instances` has one row per data plane, and each service's applied state is read from the
backend that owns it:

- A proxy-only snapshot is acknowledged by the Proxy and the `proxy` row advances.
- A snapshot that also contains a Guard-backed service leaves that service with
  `applied_enabled = null` and its `guard` row at `applied_revision = 0` with the reason
  `guard data plane is not available in this build; the service is configured but not applied`.
- The list-level `apply_status` is `pending` for such a mixed snapshot. **A pending Guard service is
  not a Proxy failure.** The Proxy applied everything it owns; do not treat `pending` as a Proxy
  error, do not roll back the Proxy, and do not retry the Proxy to "clear" it.

When no Guard-backed service remains, the `guard` row is **deleted** rather than left behind as a
phantom connected backend. That is bookkeeping for per-backend applied state only:

- The service records, the append-only audit trail and the traffic history are not touched.
- Re-creating a Guard-backed service creates the row again.
- Losing the row is therefore not an audit or data loss event; there is nothing to restore.

## Downgrading to a Core build from before this change

The risk is the **Core**, not the Proxy. A pre-M1 Core parses `control_state.services` with
`deny_unknown_fields` and has no `backend` field, so once a service record carries a `backend` key
that Core cannot deserialize the stored configuration: its Services and Filters views and its Proxy
reconciliation fail with a deserialization error, leaving the installation unmanageable for those
features even though the process starts. Proxy-only installations are unaffected because plain proxy
services serialize without the key.

Choose one of these before downgrading:

1. **Restore a coherent pre-M1 backup.** Use a Core database and configuration backup taken *before*
   any Guard-backed service existed, and restore the matching binaries. The installer's automatic
   backup (see below) is suitable if it predates the change and is restored as a set — database,
   configuration and binaries from the same point in time.
2. **Remove the Guard-backed services first, while the current Core is running.** Use the
   authenticated console or `DELETE /api/v1/services/{id}?expected_revision=<n>`. Each deletion is
   audited with the acting user. Confirm the service list shows no `guard` backend before you swap
   binaries.

Do **not** delete rows, drop the table or hand-edit `control_state` in SQLite to force a downgrade.
That bypasses the audit trail, can desynchronize the revision counters and is not a supported
recovery path.

## Backups, data and secrets

- The installer backs up under `/var/backups/hydra/<UTC timestamp>-<random>/`, created root-only
  (mode `0700`). It stops Core, takes a consistent SQLite copy, and includes the binaries, systemd
  units, `proxy.json`, `operations.json`, the TLS certificate and key, `jwt.pem` and the initial
  credential file. A failed installation restores them and restarts services that were running.
- If Core uses custom database, key or operations paths, the installer refuses and asks you to use
  your normal deployment procedure; back up the real database yourself in that case.
- Treat the backup directory as sensitive: it contains `jwt.pem`, the TLS private key and the
  initial credential file. Keep it root-private, never copy it to a shared host, and never paste its
  contents into tickets, chat or command arguments.
- Deleting a service through the API removes its configuration and its per-item attribution row,
  and records a `control.delete` audit entry with the acting user. It does not delete traffic
  history or the append-only audit history, and it is the only supported way to clear a
  Guard-backed service.

## Verifying a downgrade is safe

On the running current Core, list services and confirm every item reports the `proxy` backend. If
any reports `guard`, use option 1 or 2 above. Runtime verification of the downgrade itself has not
been performed for this milestone and must be done on an authorized host, not assumed from unit
tests.

> **Retired history (2026-12-12).** The proxy data plane was deleted product-wide (see `DECISIONS.md` 061); this document describes the pre-removal multi-backend registry semantics and is kept only as history.
