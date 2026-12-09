/**
 * Mirroring REST contract and view helpers.
 *
 * These types and parsers mirror the **actual** Core HTTP shapes published in
 * `contracts/openapi.yaml` and `apps/hydra-core/src/modules/mirroring/dto.rs`:
 *
 *   PolicyView / PoliciesResponse / PolicyInput
 *   DestinationView / DestinationsResponse / DestinationInput
 *   MirrorStatusView (GET /api/v1/mirroring/status)
 *   ToggleInput, RawApprovalInput, HistoryResponse / HistoryEntryView
 *
 * The REST views are flat (not the domain's nested `spec`): `created_by`,
 * `updated_by` and `owner` are actor **ids** (strings), `kind` is a string plus a
 * separate `target_id`, and there are **no** runtime counters — only revisions.
 * `PolicyView.limits` (`LimitsView`) is required and carries the **persisted**
 * budgets with the same 8 fields as `LimitsInput`, so an edit round-trips them.
 *
 * Parsers validate the payload instead of casting it: a missing required field or
 * an unknown enum value is a visible `MirrorContractError`, never a zero, a
 * fabricated "applied" state or a blind `as` cast. Raw-content approval is a
 * separate, Core-owned, audited route; it is never a field of `PolicyInput`.
 */

import type {
  CaptureLevelInput,
  DestinationInput,
  DestinationKindInput,
  DestinationView,
  DirectionInput,
  HistoryEntryView,
  HistoryResponse,
  LimitsInput,
  LimitsView,
  MirrorStatusView,
  PoliciesResponse,
  DestinationsResponse,
  PolicyInput,
  PolicyView,
  RawApprovalInput,
  RedactionInput,
  RedactionView,
  SelectionInput,
  SelectionView,
  ToggleInput,
  TransportInput,
} from '@/generated/contracts'

export type {
  CaptureLevelInput,
  DestinationInput,
  DestinationKindInput,
  DestinationView,
  DirectionInput,
  HistoryEntryView,
  HistoryResponse,
  LimitsInput,
  LimitsView,
  MirrorStatusView,
  PoliciesResponse,
  DestinationsResponse,
  PolicyInput,
  PolicyView,
  RawApprovalInput,
  RedactionInput,
  RedactionView,
  SelectionInput,
  SelectionView,
  ToggleInput,
  TransportInput,
}

export type CaptureLevel = CaptureLevelInput
export type MirrorDirection = DirectionInput
export type MirrorTransport = TransportInput

/** A bounded status history entry (last apply results). */
export type HistoryEntry = HistoryEntryView

/** Limits mirror `MirrorPolicyLimits::default()`. */
export function defaultLimits(): LimitsInput {
  return {
    queue_bytes: 1024 * 1024,
    queue_records: 4096,
    retention_bytes: 256 * 1024 * 1024,
    retention_records: 100_000,
    retention_ms: 60 * 60 * 1000,
    connect_timeout_ms: 500,
    write_timeout_ms: 1000,
    drain_timeout_ms: 2000,
  }
}

/** A new policy draft: metadata-only, disabled, no destination yet. */
export function policyDraft(): PolicyInput {
  return {
    name: '',
    enabled: false,
    selection: {
      service_ids: [],
      directions: ['client_to_server', 'server_to_client'],
      local_ports: [],
      remote_ports: [],
    },
    capture_level: 'metadata_only',
    redaction: { kind: 'metadata_only' },
    destination_id: '',
    limits: defaultLimits(),
    expected_revision: 0,
  }
}

/**
 * Copy a stored `PolicyView` into an editable `PolicyInput` at the given revision.
 *
 * `limits` is a fresh copy of the **persisted** `LimitsView` so an unrelated edit
 * (rename, toggle, selection change) round-trips every budget instead of silently
 * resetting them to defaults. `defaultLimits()` is only for a new policy.
 */
export function policyToInput(policy: PolicyView, expectedRevision: number): PolicyInput {
  return {
    name: policy.name,
    enabled: policy.enabled,
    selection: {
      service_ids: [...policy.selection.service_ids],
      directions: [...policy.selection.directions] as DirectionInput[],
      transport: (policy.selection.transport ?? undefined) as TransportInput | undefined,
      local_ports: [...policy.selection.local_ports],
      remote_ports: [...policy.selection.remote_ports],
    },
    capture_level: policy.capture_level as CaptureLevel,
    redaction: redactionFromView(policy.redaction),
    destination_id: policy.destination_id,
    limits: { ...policy.limits },
    expected_revision: expectedRevision,
  }
}

function redactionFromView(view: RedactionView): RedactionInput {
  if (view.kind === 'captured_prefix') {
    return { kind: 'captured_prefix', max_bytes: view.max_bytes ?? 128 }
  }
  if (view.kind === 'raw_captured') return { kind: 'raw_captured' }
  return { kind: 'metadata_only' }
}

/** A new destination draft: approved collector identity, disabled. */
export function destinationDraft(): DestinationInput {
  return {
    name: '',
    kind: { kind: 'approved_collector', collector_id: '' },
    enabled: false,
  }
}

/** Copy a stored `DestinationView` into an editable `DestinationInput`. */
export function destinationToInput(destination: DestinationView): DestinationInput {
  const kind: DestinationKindInput =
    destination.kind === 'managed_archive'
      ? { kind: 'managed_archive', archive_id: destination.target_id }
      : { kind: 'approved_collector', collector_id: destination.target_id }
  return { name: destination.name, kind, enabled: destination.enabled }
}

// ---------------------------------------------------------------------------
// Raw-content approval
// ---------------------------------------------------------------------------

/**
 * Whether this spec needs Core's audited raw-content approval.
 *
 * The domain requires `raw_content_approved` for a `RawCaptured` redaction and,
 * after the review fix, for a `CapturedPrefix` above the 128-byte preview bound
 * at the `full_frame` capture level. A `Preview` prefix (≤128 bytes) and
 * `metadata_only` are allowed unapproved. This is a UI predicate only; Core is
 * the authority and validates again.
 */
export interface ExposureLike {
  capture_level: string
  redaction: { kind: string; max_bytes?: number | null }
}

export function needsRawApproval(input: ExposureLike): boolean {
  if (input.redaction.kind === 'raw_captured') return true
  const maxBytes = input.redaction.max_bytes
  if (
    input.redaction.kind === 'captured_prefix' &&
    input.capture_level === 'full_frame' &&
    typeof maxBytes === 'number' &&
    maxBytes > PREVIEW_BYTES
  ) {
    return true
  }
  return false
}

/** A stored policy that needs raw approval and does not currently hold it. */
export function pendingRawApproval(policy: PolicyView): boolean {
  return needsRawApproval(policy) && !policy.raw_content_approved
}

/** The exposure-bearing fields whose change clears Core's stored approval. */
export interface ExposureSpec {
  capture_level: string
  redaction: { kind: string; max_bytes?: number | null }
  selection: {
    service_ids: string[]
    directions: string[]
    transport?: string | null
    local_ports?: number[]
    remote_ports?: number[]
  }
  destination_id: string
}

/**
 * True when an edit changes raw exposure (redaction, capture level, selection or
 * destination). Core's `MirrorPolicy::revise` clears `raw_content_approved` for
 * exactly these fields, so the UI must re-request approval instead of assuming it
 * carries over. A name-only or enabled-only edit preserves approval.
 */
export function exposureChanged(a: ExposureSpec, b: ExposureSpec): boolean {
  const norm = (spec: ExposureSpec) => ({
    capture_level: spec.capture_level,
    destination_id: spec.destination_id,
    redaction: { kind: spec.redaction.kind, max_bytes: spec.redaction.max_bytes ?? null },
    transport: spec.selection.transport ?? null,
    service_ids: spec.selection.service_ids,
    directions: spec.selection.directions,
    local_ports: spec.selection.local_ports ?? [],
    remote_ports: spec.selection.remote_ports ?? [],
  })
  return JSON.stringify(norm(a)) !== JSON.stringify(norm(b))
}

/** The preview capture bound (`PREVIEW_CAPTURE_BYTES`). */
export const PREVIEW_BYTES = 128
/** The full-frame capture bound (`MAX_MIRROR_RECORD_BYTES`). */
export const FULL_FRAME_BYTES = 64 * 1024

// ---------------------------------------------------------------------------
// Validation (mirrors the domain bounds; Core re-validates)
// ---------------------------------------------------------------------------

const MAX_QUEUE_BYTES = 8 * 1024 * 1024
const MAX_QUEUE_RECORDS = 65_536
const MAX_RETENTION_BYTES = 4 * 1024 * 1024 * 1024
const MAX_RETENTION_RECORDS = 1_000_000
const MAX_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
const MIN_TIMEOUT_MS = 50
const MAX_TIMEOUT_MS = 60_000
const MAX_NAME_BYTES = 200
const MAX_SERVICE_IDS = 64
const MAX_PORTS_PER_SIDE = 32

function byteLength(value: string): number {
  return new TextEncoder().encode(value).length
}

function unique<T>(values: T[]): T[] {
  return [...new Set(values)]
}

export interface PolicyValidationOptions {
  /** Enabled destination ids currently reported by Core. */
  enabledDestinationIds: string[]
}

export function validatePolicyInput(input: PolicyInput, options: PolicyValidationOptions): string {
  const name = input.name.trim()
  if (!name) return 'Enter a policy name.'
  if (byteLength(name) > MAX_NAME_BYTES) return `Policy name must be at most ${MAX_NAME_BYTES} UTF-8 bytes.`
  if (input.selection.service_ids.length === 0) return 'Select at least one source service.'
  if (input.selection.service_ids.length > MAX_SERVICE_IDS) return `At most ${MAX_SERVICE_IDS} source services are allowed.`
  if (unique(input.selection.service_ids).length !== input.selection.service_ids.length) {
    return 'A source service is selected more than once.'
  }
  if (input.selection.directions.length === 0) return 'Select at least one direction.'
  if (unique(input.selection.directions).length !== input.selection.directions.length) {
    return 'A direction is selected more than once.'
  }
  if (!input.destination_id) return 'Select a destination.'
  if (!options.enabledDestinationIds.includes(input.destination_id)) {
    return 'Select a destination that Core currently reports as enabled.'
  }
  if (!isCaptureLevel(input.capture_level)) return 'Select a valid capture level.'
  const local = input.selection.local_ports ?? []
  const remote = input.selection.remote_ports ?? []
  if (local.length > MAX_PORTS_PER_SIDE || remote.length > MAX_PORTS_PER_SIDE) {
    return `At most ${MAX_PORTS_PER_SIDE} ports are allowed per side.`
  }
  for (const port of [...local, ...remote]) {
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return 'Ports must be integers from 1 to 65535.'
  }
  if (unique(local).length !== local.length || unique(remote).length !== remote.length) {
    return 'A port appears more than once.'
  }
  const redaction = input.redaction
  if (input.capture_level === 'metadata_only' && redaction.kind !== 'metadata_only') {
    return 'A metadata-only capture cannot emit payload bytes.'
  }
  if (redaction.kind === 'captured_prefix') {
    const bound = input.capture_level === 'full_frame' ? FULL_FRAME_BYTES : PREVIEW_BYTES
    if (!Number.isSafeInteger(redaction.max_bytes) || redaction.max_bytes < 1 || redaction.max_bytes > bound) {
      return `Captured prefix must be from 1 to ${bound} bytes for this capture level.`
    }
  }
  if (redaction.kind === 'raw_captured' && input.capture_level !== 'full_frame') {
    return 'Raw captured content requires the full-frame capture level.'
  }
  return validateLimits(input.limits)
}

function validateLimits(limits: LimitsInput): string {
  if (!Number.isSafeInteger(limits.queue_bytes) || limits.queue_bytes < 64 * 1024 || limits.queue_bytes > MAX_QUEUE_BYTES) {
    return `Queue bytes must be from 65536 to ${MAX_QUEUE_BYTES}.`
  }
  if (!Number.isSafeInteger(limits.queue_records) || limits.queue_records < 16 || limits.queue_records > MAX_QUEUE_RECORDS) {
    return `Queue records must be from 16 to ${MAX_QUEUE_RECORDS}.`
  }
  if (!Number.isSafeInteger(limits.retention_bytes) || limits.retention_bytes < 1024 * 1024 || limits.retention_bytes > MAX_RETENTION_BYTES) {
    return `Retention bytes must be from 1048576 to ${MAX_RETENTION_BYTES}.`
  }
  if (!Number.isSafeInteger(limits.retention_records) || limits.retention_records < 1 || limits.retention_records > MAX_RETENTION_RECORDS) {
    return `Retention records must be from 1 to ${MAX_RETENTION_RECORDS}.`
  }
  if (!Number.isSafeInteger(limits.retention_ms) || limits.retention_ms < 1000 || limits.retention_ms > MAX_RETENTION_MS) {
    return `Retention must be from 1000 to ${MAX_RETENTION_MS} ms.`
  }
  for (const [label, value] of [
    ['Connect timeout', limits.connect_timeout_ms],
    ['Write timeout', limits.write_timeout_ms],
    ['Drain timeout', limits.drain_timeout_ms],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < MIN_TIMEOUT_MS || value > MAX_TIMEOUT_MS) {
      return `${label} must be from ${MIN_TIMEOUT_MS} to ${MAX_TIMEOUT_MS} ms.`
    }
  }
  return ''
}

/**
 * Validate a destination body. There is no allowlist-listing endpoint, so collector
 * identities and archive UUIDs are entered as identities and validated by shape;
 * Core rejects an unknown/unapproved identity against the operator allowlist.
 */
export function validateDestinationInput(input: DestinationInput): string {
  const name = input.name.trim()
  if (!name) return 'Enter a destination name.'
  if (byteLength(name) > MAX_NAME_BYTES) return `Destination name must be at most ${MAX_NAME_BYTES} UTF-8 bytes.`
  if (input.kind.kind === 'approved_collector') {
    if (!input.kind.collector_id) return 'Enter an approved collector identity.'
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(input.kind.collector_id)) {
      return 'Collector identity may contain only letters, digits, dot, underscore or dash (1–128).'
    }
    const reference = input.credential_ref?.trim() ?? ''
    if (reference && !/^[a-z][a-z0-9_-]{0,31}:[A-Za-z0-9._:-]{1,127}$/.test(reference)) {
      return 'Credential reference must look like scheme:name, such as env:HYDRA_MIRROR_COLLECTOR. It is never key material.'
    }
  }
  if (input.kind.kind === 'managed_archive') {
    if (!input.kind.archive_id) return 'Enter a managed archive id.'
    if (!isManagedArchiveId(input.kind.archive_id)) {
      return 'Archive id must be a canonical lowercase UUID; a filesystem path is not accepted.'
    }
    if (input.credential_ref) return 'A managed archive does not use collector credentials.'
  }
  return ''
}

/** Canonical lowercase UUID v1–v5 with RFC 4122 variant (`is_managed_archive_id`). */
export function isManagedArchiveId(value: string): boolean {
  if (value.length !== 36) return false
  for (let i = 0; i < value.length; i += 1) {
    const c = value[i]
    if (i === 8 || i === 13 || i === 18 || i === 23) {
      if (c !== '-') return false
    } else if (!/[0-9a-f]/.test(c ?? '')) {
      return false
    }
  }
  return /^[1-5]$/.test(value[14] ?? '') && /[89ab]/.test(value[19] ?? '')
}

export function isCaptureLevel(value: unknown): value is CaptureLevel {
  return value === 'metadata_only' || value === 'preview' || value === 'full_frame'
}

// ---------------------------------------------------------------------------
// Presentation helpers
// ---------------------------------------------------------------------------

export function captureLevelLabel(level: CaptureLevel): string {
  return level === 'metadata_only'
    ? 'Metadata only'
    : level === 'preview'
      ? 'Captured preview (≤128 B)'
      : 'Full bounded frame (≤64 KiB)'
}

export function captureLevelDetail(level: CaptureLevel): string {
  return level === 'metadata_only'
    ? 'No payload bytes are copied; only event metadata and completeness leave the data plane.'
    : level === 'preview'
      ? 'At most the bounded 128-byte capture preview is emitted. This is not the whole TCP payload.'
      : 'At most one bounded 64 KiB captured frame is emitted. Incomplete captures stay incomplete.'
}

export function redactionLabel(redaction: RedactionInput | RedactionView): string {
  if (redaction.kind === 'captured_prefix') {
    const bytes = 'max_bytes' in redaction && redaction.max_bytes != null ? redaction.max_bytes : undefined
    return bytes === undefined ? 'Captured prefix' : `Captured prefix · ${bytes} B (verbatim bytes)`
  }
  if (redaction.kind === 'raw_captured') return 'Raw captured · full bounded frame (audited)'
  return 'Metadata only · no payload bytes'
}

export function directionLabel(direction: MirrorDirection | string): string {
  return direction === 'client_to_server' ? 'Client → server' : 'Server → client'
}

export function transportLabel(transport: string | null | undefined): string {
  if (transport === 'tcp') return 'TCP'
  if (transport === 'udp') return 'UDP'
  return 'Any transport'
}

export type RevisionState = 'applied' | 'pending'

export interface RevisionView {
  state: RevisionState
  label: string
  detail: string
}

/**
 * Desired and applied revisions stay separate. `applied_revision` is null until a
 * real Guard acknowledges; it is never treated as applied by default.
 */
export function revisionView(policy: Pick<PolicyView, 'desired_revision' | 'applied_revision'>): RevisionView {
  const applied = policy.applied_revision
  if (applied !== null && applied !== undefined && applied >= policy.desired_revision) {
    return { state: 'applied', label: 'Applied', detail: `Revision ${applied}.` }
  }
  return {
    state: 'pending',
    label: 'Pending',
    detail:
      applied === null || applied === undefined
        ? `Desired revision ${policy.desired_revision}; the data plane has not reported an applied revision.`
        : `Desired revision ${policy.desired_revision}; applied ${applied}.`,
  }
}

export type PolicyState = 'pending_approval' | 'applied' | 'pending_apply'

export interface PolicyStatusView {
  state: PolicyState
  label: string
  detail: string
}

/**
 * Operator-facing state for one policy.
 *
 * A policy whose raw exposure needs approval and does not hold it is
 * `pending_approval`: Core stores it but excludes it from the applied snapshot.
 * That is a distinct reason from a policy that is approved (or needs no approval)
 * but whose revision has not been applied yet. The two are never conflated.
 */
export function policyStatusView(policy: PolicyView): PolicyStatusView {
  if (pendingRawApproval(policy)) {
    return {
      state: 'pending_approval',
      label: 'Pending raw approval',
      detail:
        'Raw payload exposure is stored but excluded from the applied snapshot until an operator approves it. It is not applied and not blocking anything.',
    }
  }
  const applied = policy.applied_revision
  if (applied !== null && applied !== undefined && applied >= policy.desired_revision) {
    return { state: 'applied', label: 'Applied', detail: `Revision ${applied}.` }
  }
  return {
    state: 'pending_apply',
    label: 'Pending apply',
    detail:
      applied === null || applied === undefined
        ? `Desired revision ${policy.desired_revision}; the data plane has not reported an applied revision.`
        : `Desired revision ${policy.desired_revision}; applied ${applied}.`,
  }
}

const counters = new Intl.NumberFormat('en-US')

export function formatCount(value: number | undefined): string {
  return value === undefined ? '—' : counters.format(Math.max(0, Math.trunc(value)))
}

export function formatBytes(value: number | undefined): string {
  if (value === undefined) return '—'
  const bytes = Math.max(0, Math.trunc(value))
  if (bytes < 1024) return `${counters.format(bytes)} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let size = bytes / 1024
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit += 1
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unit]}`
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.trunc(ms))} ms`
  const seconds = ms / 1000
  if (seconds < 60) return `${Math.round(seconds)}s`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h`
  return `${Math.round(seconds / 86400)}d`
}

/** Millisecond timestamps from the DTO; invalid values never render as "now". */
export function formatTimestamp(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—'
  return new Date(ms).toISOString()
}

// ---------------------------------------------------------------------------
// Strict parsers (validate the real payload; never blind-cast)
// ---------------------------------------------------------------------------

export class MirrorContractError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'MirrorContractError'
  }
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function fail(path: string, expected: string): never {
  throw new MirrorContractError(`Mirroring API contract: ${path} must be ${expected}.`)
}

function reqString(source: Record<string, unknown>, key: string, path: string): string {
  const value = source[key]
  if (typeof value !== 'string') fail(`${path}.${key}`, 'a string')
  return value
}

function nonEmptyString(source: Record<string, unknown>, key: string, path: string): string {
  const value = reqString(source, key, path)
  if (value.trim() === '') fail(`${path}.${key}`, 'a non-empty string')
  return value
}

function optString(source: Record<string, unknown>, key: string): string | undefined {
  const value = source[key]
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'string') fail(key, 'a string when present')
  return value
}

function reqNumber(source: Record<string, unknown>, key: string, path: string): number {
  const value = source[key]
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    fail(`${path}.${key}`, 'a non-negative integer')
  }
  return value
}

function optNumber(source: Record<string, unknown>, key: string): number | undefined {
  const value = source[key]
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    fail(key, 'a non-negative integer when present')
  }
  return value
}

function optNullableNumber(source: Record<string, unknown>, key: string, path: string): number | null {
  const value = source[key]
  if (value === undefined || value === null) return null
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    fail(`${path}.${key}`, 'a non-negative integer or null')
  }
  return value
}

function reqBoolean(source: Record<string, unknown>, key: string, path: string): boolean {
  const value = source[key]
  if (typeof value !== 'boolean') fail(`${path}.${key}`, 'a boolean')
  return value
}

function stringArray(source: Record<string, unknown>, key: string, path: string): string[] {
  const value = source[key]
  if (!Array.isArray(value) || value.some(item => typeof item !== 'string')) {
    fail(`${path}.${key}`, 'an array of strings')
  }
  return value as string[]
}

function portArray(source: Record<string, unknown>, key: string, path: string): number[] {
  const value = source[key]
  if (value === undefined || value === null) return []
  if (!Array.isArray(value) || value.some(item => typeof item !== 'number' || !Number.isSafeInteger(item) || item < 0 || item > 65535)) {
    fail(`${path}.${key}`, 'an array of ports')
  }
  return value as number[]
}

function parseSelectionView(value: unknown, path: string): SelectionView {
  const source = record(value)
  const transport = source.transport
  if (transport !== undefined && transport !== null && typeof transport !== 'string') {
    fail(`${path}.selection.transport`, 'a string or null')
  }
  return {
    service_ids: stringArray(source, 'service_ids', `${path}.selection`),
    directions: stringArray(source, 'directions', `${path}.selection`),
    transport: typeof transport === 'string' ? transport : null,
    local_ports: portArray(source, 'local_ports', `${path}.selection`),
    remote_ports: portArray(source, 'remote_ports', `${path}.selection`),
  }
}

function parseRedactionView(value: unknown, path: string): RedactionView {
  const source = record(value)
  const kind = nonEmptyString(source, 'kind', `${path}.redaction`)
  if (kind === 'captured_prefix') {
    return { kind, max_bytes: optNullableNumber(source, 'max_bytes', `${path}.redaction`) }
  }
  if (kind === 'metadata_only' || kind === 'raw_captured') {
    return { kind, max_bytes: optNullableNumber(source, 'max_bytes', `${path}.redaction`) }
  }
  return fail(`${path}.redaction.kind`, 'metadata_only, captured_prefix or raw_captured')
}

/** Strictly parse the required `LimitsView` (8 persisted budgets). */
export function parseLimitsView(value: unknown): LimitsView {
  const source = record(value)
  const path = 'policy.limits'
  return {
    queue_bytes: reqNumber(source, 'queue_bytes', path),
    queue_records: reqNumber(source, 'queue_records', path),
    retention_bytes: reqNumber(source, 'retention_bytes', path),
    retention_records: reqNumber(source, 'retention_records', path),
    retention_ms: reqNumber(source, 'retention_ms', path),
    connect_timeout_ms: reqNumber(source, 'connect_timeout_ms', path),
    write_timeout_ms: reqNumber(source, 'write_timeout_ms', path),
    drain_timeout_ms: reqNumber(source, 'drain_timeout_ms', path),
  }
}

export function parsePolicyView(value: unknown): PolicyView {
  const source = record(value)
  const path = 'policy'
  const capture = nonEmptyString(source, 'capture_level', path)
  if (!isCaptureLevel(capture)) fail(`${path}.capture_level`, 'metadata_only, preview or full_frame')
  return {
    id: nonEmptyString(source, 'id', path),
    name: reqString(source, 'name', path),
    enabled: reqBoolean(source, 'enabled', path),
    destination_id: nonEmptyString(source, 'destination_id', path),
    selection: parseSelectionView(source.selection, path),
    capture_level: capture,
    redaction: parseRedactionView(source.redaction, path),
    limits: parseLimitsView(source.limits),
    desired_revision: reqNumber(source, 'desired_revision', path),
    applied_revision: optNullableNumber(source, 'applied_revision', path),
    raw_content_approved: reqBoolean(source, 'raw_content_approved', path),
    created_by: reqString(source, 'created_by', path),
    updated_by: reqString(source, 'updated_by', path),
    created_at_ms: reqNumber(source, 'created_at_ms', path),
    updated_at_ms: reqNumber(source, 'updated_at_ms', path),
  }
}

export function parseDestinationView(value: unknown): DestinationView {
  const source = record(value)
  const path = 'destination'
  const kind = nonEmptyString(source, 'kind', path)
  if (kind !== 'managed_archive' && kind !== 'approved_collector') {
    fail(`${path}.kind`, 'managed_archive or approved_collector')
  }
  return {
    id: nonEmptyString(source, 'id', path),
    name: reqString(source, 'name', path),
    kind,
    target_id: reqString(source, 'target_id', path),
    enabled: reqBoolean(source, 'enabled', path),
    credential_configured: reqBoolean(source, 'credential_configured', path),
    owner: reqString(source, 'owner', path),
    created_at_ms: reqNumber(source, 'created_at_ms', path),
    updated_at_ms: reqNumber(source, 'updated_at_ms', path),
  }
}

function policyArray(source: Record<string, unknown>, key: string, path: string): PolicyView[] {
  const value = source[key]
  if (!Array.isArray(value)) fail(`${path}.${key}`, 'an array')
  return value.map(parsePolicyView)
}

function destinationArray(source: Record<string, unknown>, key: string, path: string): DestinationView[] {
  const value = source[key]
  if (!Array.isArray(value)) fail(`${path}.${key}`, 'an array')
  return value.map(parseDestinationView)
}

export function parsePoliciesResponse(value: unknown): PoliciesResponse {
  const source = record(value)
  return {
    desired_revision: reqNumber(source, 'desired_revision', 'policies'),
    applied_revision: reqNumber(source, 'applied_revision', 'policies'),
    policies: policyArray(source, 'policies', 'policies'),
  }
}

export function parseDestinationsResponse(value: unknown): DestinationsResponse {
  const source = record(value)
  return { destinations: destinationArray(source, 'destinations', 'destinations') }
}

export function parseMirrorStatus(value: unknown): MirrorStatusView {
  const source = record(value)
  return {
    desired_revision: reqNumber(source, 'desired_revision', 'status'),
    applied_revision: reqNumber(source, 'applied_revision', 'status'),
    // `has_enabled_policy` means "at least one policy is enabled", NOT "mirroring is applied".
    has_enabled_policy: reqBoolean(source, 'has_enabled_policy', 'status'),
    policies: policyArray(source, 'policies', 'status'),
    destinations: destinationArray(source, 'destinations', 'status'),
  }
}

export function parseHistoryEntry(value: unknown): HistoryEntryView {
  const source = record(value)
  const path = 'history entry'
  return {
    revision: reqNumber(source, 'revision', path),
    applied: reqBoolean(source, 'applied', path),
    error_code: reqString(source, 'error_code', path),
    error_message: reqString(source, 'error_message', path),
    at_ms: reqNumber(source, 'at_ms', path),
  }
}

export function parseHistoryResponse(value: unknown): HistoryResponse {
  const source = record(value)
  const entries = source.entries
  if (!Array.isArray(entries)) fail('history.entries', 'an array')
  return { entries: entries.map(parseHistoryEntry) }
}
