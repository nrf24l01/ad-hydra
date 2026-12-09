import { describe, expect, test } from 'bun:test'
import {
  canApproveRaw,
  canRevokeRaw,
  approveRawPolicy,
  revokeRawPolicy,
  saveNotice,
  savePolicyWithApproval,
  type PolicyWriteApi,
} from '../src/features/mirroring/mirroringWorkflow'
import { defaultLimits, type PolicyInput, type PolicyView } from '../src/features/mirroring/contract'
import { ApiError } from '../src/shared/api/client'

// Actual DTO fixture shape (mirroring dto.rs), including required persisted limits.
function policy(overrides: Partial<PolicyView> = {}): PolicyView {
  return {
    id: 'p1',
    name: 'Lab web',
    enabled: false,
    destination_id: 'd1',
    selection: { service_ids: ['web'], directions: ['client_to_server'], transport: 'tcp', local_ports: [], remote_ports: [] },
    capture_level: 'metadata_only',
    redaction: { kind: 'metadata_only', max_bytes: null },
    limits: {
      queue_bytes: 2 * 1024 * 1024,
      queue_records: 8_192,
      retention_bytes: 512 * 1024 * 1024,
      retention_records: 250_000,
      retention_ms: 2 * 60 * 60 * 1000,
      connect_timeout_ms: 750,
      write_timeout_ms: 1500,
      drain_timeout_ms: 3000,
    },
    desired_revision: 1,
    applied_revision: null,
    raw_content_approved: false,
    created_by: 'alice',
    updated_by: 'alice',
    created_at_ms: 1,
    updated_at_ms: 2,
    ...overrides,
  }
}

function rawInput(): PolicyInput {
  return {
    name: 'Raw policy',
    enabled: true,
    selection: { service_ids: ['web'], directions: ['client_to_server'], local_ports: [], remote_ports: [] },
    capture_level: 'full_frame',
    redaction: { kind: 'raw_captured' },
    destination_id: 'd1',
    limits: defaultLimits(),
    expected_revision: 0,
  }
}

interface FakeApi extends PolicyWriteApi {
  calls: string[]
}

/** Test-only fake API: records the exact call order. */
function fakeApi(options: {
  created?: PolicyView
  updated?: PolicyView
  approved?: PolicyView
  failApproval?: boolean
}): FakeApi {
  const calls: string[] = []
  return {
    calls,
    async createPolicy(input) {
      calls.push('createPolicy')
      return options.created ?? policy({ desired_revision: 1 })
    },
    async updatePolicy(id, input) {
      calls.push('updatePolicy')
      return options.updated ?? policy({ desired_revision: 2 })
    },
    async setRawApproval(id, approved) {
      calls.push(`setRawApproval:${approved}`)
      if (options.failApproval) throw new ApiError('raw_content_not_approved', 400)
      return options.approved ?? policy({ raw_content_approved: approved, desired_revision: 3, applied_revision: null })
    },
  }
}

describe('savePolicyWithApproval: persist first, then approve', () => {
  test('a non-raw policy is created without any approval call', async () => {
    const api = fakeApi({ created: policy({ capture_level: 'preview', redaction: { kind: 'captured_prefix', max_bytes: 64 }, desired_revision: 1 }) })
    const result = await savePolicyWithApproval(api, undefined, { ...rawInput(), capture_level: 'preview', redaction: { kind: 'captured_prefix', max_bytes: 64 } }, false)
    expect(result.approval).toBe('not_needed')
    expect(api.calls).toEqual(['createPolicy'])
  })

  test('a raw create with consent persists the real exposure FIRST, then approves', async () => {
    const pending = policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, desired_revision: 1, applied_revision: null })
    const api = fakeApi({ created: pending })
    const result = await savePolicyWithApproval(api, undefined, rawInput(), true)
    // Order matters: create (actual exposure) before approval.
    expect(api.calls).toEqual(['createPolicy', 'setRawApproval:true'])
    expect(result.approval).toBe('approved')
  })

  test('a raw create without consent stays pending and never calls approval', async () => {
    const pending = policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, desired_revision: 1, applied_revision: null })
    const api = fakeApi({ created: pending })
    const result = await savePolicyWithApproval(api, undefined, rawInput(), false)
    expect(api.calls).toEqual(['createPolicy'])
    expect(result.approval).toBe('pending')
    expect(result.saved.raw_content_approved).toBe(false)
  })

  test('a raw update with consent persists the exposure before approving (no pre-approve)', async () => {
    const editing = policy({ capture_level: 'metadata_only', raw_content_approved: true, desired_revision: 2 })
    const pending = policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: false, desired_revision: 3 })
    const api = fakeApi({ updated: pending })
    const result = await savePolicyWithApproval(api, editing, rawInput(), true)
    // Update comes first because a prior approval would be cleared by the exposure change.
    expect(api.calls).toEqual(['updatePolicy', 'setRawApproval:true'])
    expect(result.approval).toBe('approved')
  })

  test('approval failure keeps the saved pending policy and reports the error', async () => {
    const pending = policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: false, desired_revision: 1 })
    const api = fakeApi({ created: pending, failApproval: true })
    const result = await savePolicyWithApproval(api, undefined, rawInput(), true)
    expect(result.approval).toBe('failed')
    expect(result.approvalError).toContain('raw_content_not_approved')
    expect(result.saved.raw_content_approved).toBe(false)
  })

  test('an already-approved unchanged exposure needs no new approval', async () => {
    const approved = policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: true, desired_revision: 4 })
    const api = fakeApi({ updated: approved })
    const result = await savePolicyWithApproval(api, approved, rawInput(), false)
    expect(api.calls).toEqual(['updatePolicy'])
    expect(result.approval).toBe('not_needed')
  })

  test('policy writes use the POLICY desired token, never a global snapshot revision', async () => {
    // Global snapshot revision is unrelated to the per-policy token under the new model.
    const editing = policy({ desired_revision: 7 })
    const captured: number[] = []
    const api: PolicyWriteApi = {
      async createPolicy() {
        throw new Error('unexpected create')
      },
      async updatePolicy(id, input) {
        captured.push(input.expected_revision ?? -1)
        return policy({ desired_revision: 8 })
      },
      async setRawApproval() {
        throw new Error('unexpected approval')
      },
    }
    await savePolicyWithApproval(api, editing, { ...rawInput(), capture_level: 'metadata_only', redaction: { kind: 'metadata_only' } }, false)
    expect(captured).toEqual([7])
  })
})

describe('saveNotice truthfulness', () => {
  test('failed approval is a warning, never a success claim', () => {
    const notice = saveNotice({ saved: policy(), approval: 'failed', approvalError: 'boom' }, false)
    expect(notice.tone).toBe('warning')
    expect(notice.text).toContain('raw approval failed')
    expect(notice.text).toContain('not applied')
  })

  test('pending is a warning stating it is not applied', () => {
    const notice = saveNotice({ saved: policy(), approval: 'pending' }, true)
    expect(notice.tone).toBe('warning')
    expect(notice.text).toContain('pending raw approval')
    expect(notice.text).toContain('not applied')
  })

  test('approved is a success', () => {
    expect(saveNotice({ saved: policy(), approval: 'approved' }, true).tone).toBe('success')
  })
})

describe('approve / revoke actions', () => {
  test('canApproveRaw is true only for pending approval', () => {
    expect(canApproveRaw(policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: false }))).toBe(true)
    expect(canApproveRaw(policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: true }))).toBe(false)
    expect(canApproveRaw(policy())).toBe(false)
  })

  test('canRevokeRaw is true only for an approved raw exposure', () => {
    expect(canRevokeRaw(policy({ capture_level: 'full_frame', redaction: { kind: 'raw_captured', max_bytes: null }, raw_content_approved: true }))).toBe(true)
    expect(canRevokeRaw(policy())).toBe(false)
  })

  test('approve and revoke call the dedicated route with the right boolean', async () => {
    const api = fakeApi({})
    await approveRawPolicy(api, policy())
    await revokeRawPolicy(api, policy())
    expect(api.calls).toEqual(['setRawApproval:true', 'setRawApproval:false'])
  })

  test('revocation returns the policy to pending (applied_revision null, not approved)', async () => {
    const api = fakeApi({ approved: policy({ raw_content_approved: false, applied_revision: null, desired_revision: 5 }) })
    const revoked = await revokeRawPolicy(api, policy())
    expect(revoked.raw_content_approved).toBe(false)
    expect(revoked.applied_revision).toBeNull()
  })
})
