import { describe, expect, test } from 'bun:test'
import {
  MirrorContractError,
  defaultLimits,
  destinationDraft,
  destinationToInput,
  exposureChanged,
  formatBytes,
  formatDuration,
  formatTimestamp,
  isManagedArchiveId,
  needsRawApproval,
  parseDestinationsResponse,
  parseHistoryResponse,
  parseMirrorStatus,
  parsePoliciesResponse,
  parsePolicyView,
  pendingRawApproval,
  policyDraft,
  policyStatusView,
  policyToInput,
  redactionLabel,
  revisionView,
  validateDestinationInput,
  validatePolicyInput,
  type DestinationView,
  type PolicyInput,
  type PolicyView,
} from '../src/features/mirroring/contract'

// Fixtures copied from the actual Core DTO serde shape
// (`apps/hydra-core/src/modules/mirroring/dto.rs`), not a hand-invented shape.
// `limits` is now required (LimitsView) and carries non-default persisted budgets.
const persistedLimits = {
  queue_bytes: 2 * 1024 * 1024,
  queue_records: 8_192,
  retention_bytes: 512 * 1024 * 1024,
  retention_records: 250_000,
  retention_ms: 2 * 60 * 60 * 1000,
  connect_timeout_ms: 750,
  write_timeout_ms: 1500,
  drain_timeout_ms: 3000,
}

const policyView: PolicyView = {
  id: '3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b',
  name: 'Lab web',
  enabled: false,
  destination_id: '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d',
  selection: {
    service_ids: ['web'],
    directions: ['client_to_server', 'server_to_client'],
    transport: 'tcp',
    local_ports: [8000],
    remote_ports: [],
  },
  capture_level: 'metadata_only',
  redaction: { kind: 'metadata_only', max_bytes: null },
  limits: persistedLimits,
  desired_revision: 3,
  applied_revision: 2,
  raw_content_approved: false,
  created_by: 'alice',
  updated_by: 'bob',
  created_at_ms: 1_700_000_000_000,
  updated_at_ms: 1_700_000_100_000,
}

const destinationView: DestinationView = {
  id: '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d',
  name: 'Team sink',
  kind: 'approved_collector',
  target_id: 'lab-diagnostics',
  enabled: true,
  credential_configured: true,
  owner: 'alice',
  created_at_ms: 1_700_000_000_000,
  updated_at_ms: 1_700_000_050_000,
}

function validInput(): PolicyInput {
  return {
    name: 'Lab web',
    enabled: false,
    selection: {
      service_ids: ['web'],
      directions: ['client_to_server', 'server_to_client'],
      local_ports: [],
      remote_ports: [],
    },
    capture_level: 'metadata_only',
    redaction: { kind: 'metadata_only' },
    destination_id: 'dest',
    limits: defaultLimits(),
    expected_revision: 0,
  }
}
const opts = { enabledDestinationIds: ['dest'] }

describe('policy parsing against the actual PolicyView', () => {
  test('parses the flat view with actor ids and revisions', () => {
    const parsed = parsePolicyView(policyView)
    expect(parsed.created_by).toBe('alice')
    expect(parsed.updated_by).toBe('bob')
    expect(parsed.selection.transport).toBe('tcp')
    expect(parsed.desired_revision).toBe(3)
    expect(parsed.applied_revision).toBe(2)
  })

  test('reads and validates the required persisted limits', () => {
    const parsed = parsePolicyView(policyView)
    expect(parsed.limits).toEqual(persistedLimits)
  })

  test('missing limits is a visible contract error (required schema)', () => {
    const broken: Record<string, unknown> = { ...policyView }
    delete broken.limits
    expect(() => parsePolicyView(broken)).toThrow(MirrorContractError)
  })

  test('malformed limits (missing or non-integer field) is rejected', () => {
    expect(() => parsePolicyView({ ...policyView, limits: { queue_bytes: 1 } })).toThrow(MirrorContractError)
    expect(() =>
      parsePolicyView({
        ...policyView,
        limits: { ...persistedLimits, queue_records: 'many' },
      }),
    ).toThrow(MirrorContractError)
    expect(() =>
      parsePolicyView({
        ...policyView,
        limits: { ...persistedLimits, retention_ms: -1 },
      }),
    ).toThrow(MirrorContractError)
  })

  test('a null applied revision is Pending, never Applied', () => {
    const parsed = parsePolicyView({ ...policyView, applied_revision: null })
    expect(parsed.applied_revision).toBeNull()
    expect(revisionView(parsed)).toMatchObject({ state: 'pending' })
  })

  test('a missing required field is a visible contract error', () => {
    const broken: Record<string, unknown> = { ...policyView }
    delete broken.raw_content_approved
    expect(() => parsePolicyView(broken)).toThrow(MirrorContractError)
  })

  test('an unknown capture level is rejected, not silently accepted', () => {
    expect(() => parsePolicyView({ ...policyView, capture_level: 'telepathy' })).toThrow(MirrorContractError)
  })

  test('an unknown redaction kind is rejected', () => {
    expect(() => parsePolicyView({ ...policyView, redaction: { kind: 'leak', max_bytes: null } })).toThrow(MirrorContractError)
  })

  test('the policies envelope keeps the desired/applied revisions', () => {
    const parsed = parsePoliciesResponse({
      desired_revision: 7,
      applied_revision: 5,
      policies: [policyView],
    })
    expect(parsed.desired_revision).toBe(7)
    expect(parsed.applied_revision).toBe(5)
    expect(parsed.policies).toHaveLength(1)
  })
})

describe('destination parsing against the actual DestinationView', () => {
  test('parses kind + target_id + credential_configured', () => {
    const parsed = parseDestinationsResponse({ destinations: [destinationView] })
    expect(parsed.destinations[0]?.kind).toBe('approved_collector')
    expect(parsed.destinations[0]?.target_id).toBe('lab-diagnostics')
    expect(parsed.destinations[0]?.credential_configured).toBe(true)
  })

  test('an unknown kind is rejected', () => {
    expect(() => parseDestinationsResponse({ destinations: [{ ...destinationView, kind: 'carrier-pigeon' }] }))
      .toThrow(MirrorContractError)
  })

  test('destinationToInput maps kind + target_id back into the tagged input', () => {
    const input = destinationToInput(destinationView)
    expect(input.kind).toEqual({ kind: 'approved_collector', collector_id: 'lab-diagnostics' })
    const archive = destinationToInput({ ...destinationView, kind: 'managed_archive', target_id: '6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab' })
    expect(archive.kind).toEqual({ kind: 'managed_archive', archive_id: '6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab' })
  })
})

describe('status + history parsing', () => {
  test('MirrorStatusView carries global revisions, has_enabled_policy, policies and destinations', () => {
    const parsed = parseMirrorStatus({
      desired_revision: 4,
      applied_revision: 3,
      has_enabled_policy: true,
      policies: [policyView],
      destinations: [destinationView],
    })
    expect(parsed.has_enabled_policy).toBe(true)
    expect(parsed.desired_revision).toBe(4)
    expect(parsed.applied_revision).toBe(3)
    expect(parsed.policies).toHaveLength(1)
    expect(parsed.destinations).toHaveLength(1)
  })

  test('the old `enabled` field is not accepted as has_enabled_policy (renamed contract)', () => {
    expect(() =>
      parseMirrorStatus({
        desired_revision: 4,
        applied_revision: 3,
        enabled: true,
        policies: [],
        destinations: [],
      }),
    ).toThrow(MirrorContractError)
  })

  test('history entries keep the apply result and error text', () => {
    const parsed = parseHistoryResponse({
      entries: [
        { revision: 4, applied: false, error_code: 'collector_not_approved', error_message: 'collector "x" is not approved', at_ms: 1_700_000_200_000 },
      ],
    })
    expect(parsed.entries[0]?.applied).toBe(false)
    expect(parsed.entries[0]?.error_code).toBe('collector_not_approved')
  })

  test('a history entry missing a field is a contract error', () => {
    expect(() => parseHistoryResponse({ entries: [{ revision: 1, applied: true }] })).toThrow(MirrorContractError)
  })
})

describe('raw approval predicate (review fix)', () => {
  test('raw_captured always needs approval', () => {
    expect(needsRawApproval({ capture_level: 'full_frame', redaction: { kind: 'raw_captured' } })).toBe(true)
  })

  test('a captured prefix above 128 bytes at full-frame needs approval (previous bypass closed)', () => {
    expect(needsRawApproval({ capture_level: 'full_frame', redaction: { kind: 'captured_prefix', max_bytes: 200 } })).toBe(true)
    expect(needsRawApproval({ capture_level: 'full_frame', redaction: { kind: 'captured_prefix', max_bytes: 129 } })).toBe(true)
  })

  test('a preview prefix up to 128 bytes is allowed unapproved', () => {
    expect(needsRawApproval({ capture_level: 'preview', redaction: { kind: 'captured_prefix', max_bytes: 128 } })).toBe(false)
    expect(needsRawApproval({ capture_level: 'full_frame', redaction: { kind: 'captured_prefix', max_bytes: 128 } })).toBe(false)
  })

  test('metadata-only never needs approval', () => {
    expect(needsRawApproval({ capture_level: 'metadata_only', redaction: { kind: 'metadata_only' } })).toBe(false)
  })

  test('a PolicyView with null max_bytes is treated as metadata-only, never raw', () => {
    expect(needsRawApproval({ capture_level: 'full_frame', redaction: { kind: 'captured_prefix', max_bytes: null } })).toBe(false)
  })

  test('pendingRawApproval is true only for an unapproved exposure that needs approval', () => {
    expect(pendingRawApproval({ ...policyView, capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: false })).toBe(true)
    expect(pendingRawApproval({ ...policyView, capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: true })).toBe(false)
    expect(pendingRawApproval(policyView)).toBe(false)
  })
})

describe('exposure change predicate (approval clearing)', () => {
  const base = {
    capture_level: 'full_frame',
    redaction: { kind: 'raw_captured' as const, max_bytes: null },
    selection: { service_ids: ['web'], directions: ['client_to_server'], transport: 'tcp' as string | null, local_ports: [8000], remote_ports: [] },
    destination_id: 'd1',
  }

  test('a name-only edit is not an exposure change', () => {
    expect(exposureChanged(base, { ...base })).toBe(false)
  })

  test('a capture-level change is an exposure change', () => {
    expect(exposureChanged(base, { ...base, capture_level: 'preview' })).toBe(true)
  })

  test('a redaction change is an exposure change', () => {
    expect(exposureChanged(base, { ...base, redaction: { kind: 'captured_prefix', max_bytes: 64 } })).toBe(true)
  })

  test('a selection change (service/port/transport) is an exposure change', () => {
    expect(exposureChanged(base, { ...base, selection: { ...base.selection, service_ids: ['web', 'api'] } })).toBe(true)
    expect(exposureChanged(base, { ...base, selection: { ...base.selection, local_ports: [8000, 9000] } })).toBe(true)
    expect(exposureChanged(base, { ...base, selection: { ...base.selection, transport: 'udp' } })).toBe(true)
  })

  test('a destination change is an exposure change (re-approval required)', () => {
    expect(exposureChanged(base, { ...base, destination_id: 'd2' })).toBe(true)
  })

  test('undefined optional arrays normalize to empty, so they do not count as a change', () => {
    const a = { ...base, selection: { service_ids: ['web'], directions: ['client_to_server'] } }
    const b = { ...base, selection: { service_ids: ['web'], directions: ['client_to_server'], local_ports: [], remote_ports: [] } }
    expect(exposureChanged(a, b)).toBe(false)
  })
})

describe('policy status view (pending approval vs pending apply)', () => {
  test('an unapproved raw exposure is pending_approval, not pending_apply', () => {
    const view = policyStatusView({ ...policyView, capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: false, applied_revision: null })
    expect(view.state).toBe('pending_approval')
    expect(view.label).toBe('Pending raw approval')
    expect(view.detail).toContain('not applied')
  })

  test('an approved policy with a matching revision is applied', () => {
    expect(policyStatusView({ ...policyView, desired_revision: 3, applied_revision: 3 }).state).toBe('applied')
  })

  test('an approved policy behind its desired revision is pending_apply', () => {
    const view = policyStatusView({ ...policyView, capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: true, desired_revision: 5, applied_revision: 3 })
    expect(view.state).toBe('pending_apply')
  })
})

describe('policy input validation', () => {
  test('a minimal metadata-only policy is accepted', () => {
    expect(validatePolicyInput(validInput(), opts)).toBe('')
  })

  test('needs a source service and a destination', () => {
    expect(validatePolicyInput({ ...validInput(), selection: { ...validInput().selection, service_ids: [] } }, opts)).toContain('source service')
    expect(validatePolicyInput({ ...validInput(), destination_id: 'missing' }, opts)).toContain('enabled')
  })

  test('duplicate services and ports are refused', () => {
    const dup = validInput()
    expect(validatePolicyInput({ ...dup, selection: { ...dup.selection, service_ids: ['web', 'web'] } }, opts)).toContain('more than once')
    expect(validatePolicyInput({ ...dup, selection: { ...dup.selection, local_ports: [80, 80] } }, opts)).toContain('more than once')
  })

  test('metadata-only capture cannot emit payload bytes', () => {
    expect(validatePolicyInput({ ...validInput(), redaction: { kind: 'captured_prefix', max_bytes: 16 } }, opts)).toContain('metadata-only')
  })

  test('a captured prefix is bounded by the capture level', () => {
    const preview = { ...validInput(), capture_level: 'preview' as const, redaction: { kind: 'captured_prefix' as const, max_bytes: 128 } }
    expect(validatePolicyInput(preview, opts)).toBe('')
    expect(validatePolicyInput({ ...preview, redaction: { kind: 'captured_prefix', max_bytes: 129 } }, opts)).toContain('128')
  })

  test('raw captured content requires the full-frame level', () => {
    const preview = { ...validInput(), capture_level: 'preview' as const, redaction: { kind: 'raw_captured' as const } }
    expect(validatePolicyInput(preview, opts)).toContain('full-frame')
  })

  test('limits mirror the domain bounds', () => {
    const limits = defaultLimits()
    expect(validatePolicyInput({ ...validInput(), limits: { ...limits, queue_bytes: 0 } }, opts)).toContain('Queue bytes')
    expect(validatePolicyInput({ ...validInput(), limits: { ...limits, queue_records: 8 } }, opts)).toContain('Queue records')
    expect(validatePolicyInput({ ...validInput(), limits: { ...limits, retention_ms: 10 } }, opts)).toContain('Retention')
    expect(validatePolicyInput({ ...validInput(), limits: { ...limits, connect_timeout_ms: 1 } }, opts)).toContain('Connect timeout')
  })
})

describe('destination input validation (identities only)', () => {
  test('collector identity shape is enforced', () => {
    const collector = { ...destinationDraft(), name: 'C', kind: { kind: 'approved_collector' as const, collector_id: '' } }
    expect(validateDestinationInput(collector)).toContain('collector identity')
    expect(validateDestinationInput({ ...collector, kind: { kind: 'approved_collector', collector_id: 'http://evil' } })).toContain('may contain only')
    expect(validateDestinationInput({ ...collector, kind: { kind: 'approved_collector', collector_id: 'lab-diagnostics' } })).toBe('')
  })

  test('an archive requires a canonical lowercase UUID, never a path', () => {
    const archive = { ...destinationDraft(), name: 'A', kind: { kind: 'managed_archive' as const, archive_id: '' } }
    expect(validateDestinationInput(archive)).toContain('archive id')
    expect(validateDestinationInput({ ...archive, kind: { kind: 'managed_archive', archive_id: '/etc/passwd' } })).toContain('UUID')
    expect(validateDestinationInput({ ...archive, kind: { kind: 'managed_archive', archive_id: '6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab' } })).toBe('')
  })

  test('an archive never carries collector credentials', () => {
    const archive = {
      ...destinationDraft(),
      name: 'A',
      kind: { kind: 'managed_archive' as const, archive_id: '6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab' },
      credential_ref: 'env:X',
    }
    expect(validateDestinationInput(archive)).toContain('does not use collector credentials')
  })

  test('a credential reference is a scheme:name lookup, never key material', () => {
    const collector = { ...destinationDraft(), name: 'C', kind: { kind: 'approved_collector' as const, collector_id: 'lab' } }
    expect(validateDestinationInput({ ...collector, credential_ref: 'team collector' })).toContain('scheme:name')
    expect(validateDestinationInput({ ...collector, credential_ref: 'PASSWORD=hunter2' })).toContain('scheme:name')
    expect(validateDestinationInput({ ...collector, credential_ref: 'env:HYDRA_MIRROR_COLLECTOR' })).toBe('')
  })

  test('isManagedArchiveId rejects uppercase and non-v1–v5 UUIDs', () => {
    expect(isManagedArchiveId('6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab')).toBe(true)
    expect(isManagedArchiveId('6F1C2D3E-4A5B-4C6D-8E7F-9012345678AB')).toBe(false)
    expect(isManagedArchiveId('6f1c2d3e-4a5b-9c6d-8e7f-9012345678ab')).toBe(false)
    expect(isManagedArchiveId('nope')).toBe(false)
  })
})

describe('presentation helpers', () => {
  test('revisionView distinguishes applied from pending', () => {
    expect(revisionView({ desired_revision: 3, applied_revision: 3 }).state).toBe('applied')
    expect(revisionView({ desired_revision: 3, applied_revision: 2 }).state).toBe('pending')
    expect(revisionView({ desired_revision: 3, applied_revision: null }).state).toBe('pending')
  })

  test('redactionLabel never calls a verbatim prefix "redacted"', () => {
    expect(redactionLabel({ kind: 'captured_prefix', max_bytes: 64 })).toContain('verbatim')
    expect(redactionLabel({ kind: 'raw_captured' })).toContain('audited')
    expect(redactionLabel({ kind: 'metadata_only' })).toContain('no payload')
  })

  test('formatting is bounded and honest for invalid timestamps', () => {
    expect(formatBytes(1024)).toBe('1.0 KiB')
    expect(formatDuration(3_600_000)).toBe('1h')
    expect(formatTimestamp(0)).toBe('—')
    expect(formatTimestamp(1_700_000_000_000)).toBe('2023-11-14T22:13:20.000Z')
  })

  test('policyToInput copies the view at its own desired revision', () => {
    const input = policyToInput(policyView, policyView.desired_revision)
    expect(input.expected_revision).toBe(3)
    expect(input.redaction).toEqual({ kind: 'metadata_only' })
    expect(policyDraft().enabled).toBe(false)
  })
})

describe('persisted limits round-trip (rename / enable / selection edits)', () => {
  test('policyToInput carries the stored limits, not defaults', () => {
    const input = policyToInput(policyView, policyView.desired_revision)
    expect(input.limits).toEqual(persistedLimits)
    // Defaults differ from the persisted fixture, so this would fail if defaults were used.
    expect(input.limits).not.toEqual(defaultLimits())
  })

  test('a rename preserves all 8 non-default budgets in the outgoing PUT body', () => {
    const input = policyToInput(policyView, policyView.desired_revision)
    input.name = 'Renamed policy'
    expect(input.limits).toEqual(persistedLimits)
  })

  test('an enable toggle preserves all 8 non-default budgets in the outgoing PUT body', () => {
    const input = policyToInput(policyView, policyView.desired_revision)
    input.enabled = true
    expect(input.limits).toEqual(persistedLimits)
  })

  test('a selection edit preserves all 8 non-default budgets in the outgoing PUT body', () => {
    const input = policyToInput(policyView, policyView.desired_revision)
    input.selection = { ...input.selection, service_ids: ['web', 'api'] }
    expect(input.limits).toEqual(persistedLimits)
  })

  test('the limits copy is not aliased to the original policy (no mutation leaks back)', () => {
    const input = policyToInput(policyView, policyView.desired_revision)
    expect(input.limits).not.toBe(policyView.limits)
    input.limits.queue_bytes = 1
    input.limits.drain_timeout_ms = 9
    // The stored view is untouched.
    expect(policyView.limits).toEqual(persistedLimits)
  })

  test('a new-policy draft keeps the documented defaults', () => {
    const draft = policyDraft()
    expect(draft.limits).toEqual(defaultLimits())
    expect(draft.limits).toEqual({
      queue_bytes: 1024 * 1024,
      queue_records: 4096,
      retention_bytes: 256 * 1024 * 1024,
      retention_records: 100_000,
      retention_ms: 60 * 60 * 1000,
      connect_timeout_ms: 500,
      write_timeout_ms: 1000,
      drain_timeout_ms: 2000,
    })
  })
})

