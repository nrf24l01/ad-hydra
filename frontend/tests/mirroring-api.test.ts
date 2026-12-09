import { describe, expect, test } from 'bun:test'
import {
  createMirroringApi,
  isMirroringUnavailable,
  MIRRORING_ROUTES,
  type MirroringTransport,
} from '../src/features/mirroring/mirroringApi'
import { MirrorContractError, defaultLimits, policyToInput, type PolicyInput, type PolicyView } from '../src/features/mirroring/contract'
import { ApiError } from '../src/shared/api/client'

interface Call {
  method: string
  path: string
  body?: unknown
}

/** Explicit, test-only fake transport. Nothing here is a runtime mock. */
function fakeTransport(routes: Record<string, unknown>): MirroringTransport & { calls: Call[] } {
  const calls: Call[] = []
  const pick = (method: string, path: string) => {
    const key = `${method} ${path}`
    if (!(key in routes)) throw new ApiError('not found', 404)
    return routes[key]
  }
  const transport: MirroringTransport = {
    async get(path) {
      calls.push({ method: 'GET', path })
      return pick('GET', path)
    },
    async post(path, body) {
      calls.push({ method: 'POST', path, body })
      return pick('POST', path)
    },
    async put(path, body) {
      calls.push({ method: 'PUT', path, body })
      return pick('PUT', path)
    },
    async delete(path) {
      calls.push({ method: 'DELETE', path })
      return pick('DELETE', path)
    },
  }
  return Object.assign(transport, { calls })
}

// Actual DTO fixtures (mirroring dto.rs serde shape).
const policyView = {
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
  desired_revision: 3,
  applied_revision: 2,
  raw_content_approved: false,
  created_by: 'alice',
  updated_by: 'alice',
  created_at_ms: 1,
  updated_at_ms: 2,
}
const destinationView = {
  id: 'd1',
  name: 'Team sink',
  kind: 'approved_collector',
  target_id: 'lab',
  enabled: true,
  credential_configured: false,
  owner: 'alice',
  created_at_ms: 1,
  updated_at_ms: 2,
}
const policiesResponse = { desired_revision: 3, applied_revision: 2, policies: [policyView] }
const destinationsResponse = { destinations: [destinationView] }
const statusView = { desired_revision: 3, applied_revision: 2, has_enabled_policy: true, policies: [policyView], destinations: [destinationView] }
const historyResponse = { entries: [{ revision: 2, applied: true, error_code: '', error_message: '', at_ms: 5 }] }

function policyInput(): PolicyInput {
  return {
    name: 'Lab web',
    enabled: false,
    selection: { service_ids: ['web'], directions: ['client_to_server'], local_ports: [], remote_ports: [] },
    capture_level: 'metadata_only',
    redaction: { kind: 'metadata_only' },
    destination_id: 'd1',
    limits: defaultLimits(),
    expected_revision: 0,
  }
}

describe('mirroring HTTP adapter uses the actual routes/methods', () => {
  test('GET /mirroring/status parses MirrorStatusView (global revisions + has_enabled_policy)', async () => {
    const transport = fakeTransport({ 'GET /mirroring/status': statusView })
    const api = createMirroringApi(transport)
    const status = await api.getStatus()
    expect(status.has_enabled_policy).toBe(true)
    expect(status.desired_revision).toBe(3)
    expect(status.applied_revision).toBe(2)
    expect(status.policies).toHaveLength(1)
    expect(transport.calls[0]).toEqual({ method: 'GET', path: '/mirroring/status' })
  })

  test('destinations: GET, POST, PUT, DELETE with the real paths', async () => {
    const transport = fakeTransport({
      'GET /mirroring/destinations': destinationsResponse,
      'POST /mirroring/destinations': destinationView,
      'PUT /mirroring/destinations/d1': destinationView,
      'DELETE /mirroring/destinations/d1': undefined,
    })
    const api = createMirroringApi(transport)
    await api.listDestinations()
    await api.createDestination({ name: 'Team sink', kind: { kind: 'approved_collector', collector_id: 'lab' }, enabled: true })
    await api.updateDestination('d1', { name: 'Team sink', kind: { kind: 'approved_collector', collector_id: 'lab' }, enabled: false })
    await api.deleteDestination('d1')
    expect(transport.calls.map(c => `${c.method} ${c.path}`)).toEqual([
      'GET /mirroring/destinations',
      'POST /mirroring/destinations',
      'PUT /mirroring/destinations/d1',
      'DELETE /mirroring/destinations/d1',
    ])
  })

  test('policies: GET, POST, PUT, DELETE and the flat PolicyInput body', async () => {
    const transport = fakeTransport({
      'GET /mirroring/policies': policiesResponse,
      'POST /mirroring/policies': policyView,
      'PUT /mirroring/policies/p1': policyView,
      'DELETE /mirroring/policies/p1': undefined,
    })
    const api = createMirroringApi(transport)
    await api.listPolicies()
    const created = await api.createPolicy(policyInput())
    await api.updatePolicy('p1', { ...policyInput(), expected_revision: 3 })
    await api.deletePolicy('p1')
    expect(created.id).toBe('p1')
    const post = transport.calls.find(c => c.method === 'POST')
    expect(post?.path).toBe('/mirroring/policies')
    const body = post?.body as Record<string, unknown>
    expect(body).toHaveProperty('name')
    expect(body).toHaveProperty('selection')
    expect(body).toHaveProperty('limits')
    // Raw approval is never a policy body field; it is the dedicated route.
    expect(body).not.toHaveProperty('raw_content_approved')
    expect(body).not.toHaveProperty('approve_raw_content')
  })

  test('a rename PUT preserves all 8 non-default persisted limits', async () => {
    const transport = fakeTransport({ 'PUT /mirroring/policies/p1': policyView })
    const api = createMirroringApi(transport)
    const input = policyToInput(policyView as PolicyView, policyView.desired_revision)
    input.name = 'Renamed policy'
    await api.updatePolicy('p1', input)
    const body = transport.calls[0]?.body as Record<string, unknown>
    expect(body.limits).toEqual(policyView.limits)
    expect(body.limits).not.toEqual(defaultLimits())
  })

  test('toggle posts {enabled, expected_revision} to /toggle', async () => {
    const transport = fakeTransport({ 'POST /mirroring/policies/p1/toggle': policyView })
    const api = createMirroringApi(transport)
    await api.togglePolicy('p1', true, 3)
    expect(transport.calls[0]).toEqual({
      method: 'POST',
      path: '/mirroring/policies/p1/toggle',
      body: { enabled: true, expected_revision: 3 },
    })
  })

  test('raw approval posts {approved} to /raw-approval', async () => {
    const transport = fakeTransport({ 'POST /mirroring/policies/p1/raw-approval': policyView })
    const api = createMirroringApi(transport)
    await api.setRawApproval('p1', true)
    expect(transport.calls[0]).toEqual({
      method: 'POST',
      path: '/mirroring/policies/p1/raw-approval',
      body: { approved: true },
    })
  })

  test('history adds the optional limit query', async () => {
    const transport = fakeTransport({ 'GET /mirroring/history?limit=25': historyResponse })
    const api = createMirroringApi(transport)
    const history = await api.history(25)
    expect(history.entries).toHaveLength(1)
    expect(transport.calls[0]?.path).toBe('/mirroring/history?limit=25')
  })

  test('guard status uses the real /system/guard path', async () => {
    const transport = fakeTransport({ 'GET /system/guard': { installed: true, connected: true, supported_inspection_modes: ['observe'] } })
    const api = createMirroringApi(transport)
    await api.getGuard()
    expect(transport.calls[0]).toEqual({ method: 'GET', path: MIRRORING_ROUTES.guard })
  })
})

describe('mirroring adapter error handling', () => {
  test('an unavailable route (404) is recognised, not reported as a contract failure', async () => {
    const api = createMirroringApi(fakeTransport({}))
    let caught: unknown
    try {
      await api.listPolicies()
    } catch (error) {
      caught = error
    }
    expect(isMirroringUnavailable(caught)).toBe(true)
  })

  test('a 200 with the wrong shape fails loudly', async () => {
    const api = createMirroringApi(fakeTransport({ 'GET /mirroring/policies': { desired_revision: 1 } }))
    await expect(api.listPolicies()).rejects.toBeInstanceOf(MirrorContractError)
  })

  test('a 409 conflict is surfaced as an ApiError, not swallowed', async () => {
    const transport: MirroringTransport = {
      get: async () => policiesResponse,
      post: async () => {
        throw new ApiError('mirror_revision_conflict', 409)
      },
      put: async () => policyView,
      delete: async () => undefined,
    }
    const api = createMirroringApi(transport)
    await expect(api.togglePolicy('p1', true, 1)).rejects.toBeInstanceOf(ApiError)
    expect(isMirroringUnavailable(new ApiError('conflict', 409))).toBe(false)
  })

  test('a domain validation error code is preserved for display', async () => {
    const transport: MirroringTransport = {
      get: async () => policiesResponse,
      post: async () => {
        throw new ApiError('raw_content_not_approved', 400)
      },
      put: async () => policyView,
      delete: async () => undefined,
    }
    const api = createMirroringApi(transport)
    let caught: unknown
    try {
      await api.createPolicy(policyInput())
    } catch (error) {
      caught = error
    }
    expect(caught instanceof ApiError && caught.status).toBe(400)
    expect((caught as ApiError).message).toBe('raw_content_not_approved')
  })
})
