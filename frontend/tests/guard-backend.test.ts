import { describe, expect, test } from 'bun:test'
import {
  backendPayload,
  buildGuardBackend,
  guardDraft,
  splitList,
  splitPorts,
  validateGuardScope,
  type GuardScopeDraft,
} from '../src/features/services/guardBackend'
import type { GuardCapability } from '../src/shared/guard'

const status: GuardCapability = {
  installed: true,
  connected: true,
  supported_modes: ['observe'],
}

const draft: GuardScopeDraft = {
  interfaces: 'lab0, eth1',
  local_addresses: '192.0.2.10, 2001:db8::10',
  service_ports: '8000, 8443',
  inspection_mode: 'observe',
  on_unavailable: 'allow',
}

describe('guard scope draft', () => {
  test('a legacy proxy service has an empty scope and no implicit interface', () => {
    expect(guardDraft(undefined)).toMatchObject({ interfaces: '', local_addresses: '', service_ports: '', inspection_mode: 'observe' })
    expect(guardDraft({ kind: 'proxy' })).toMatchObject({ interfaces: '' })
  })

  test('an existing guard backend round-trips into the form', () => {
    expect(
      guardDraft({
        kind: 'guard',
        interfaces: ['lab0'],
        local_addresses: ['192.0.2.10'],
        service_ports: [8080],
        inspection_mode: 'observe',
        on_unavailable: 'deny',
      }),
    ).toMatchObject({ interfaces: 'lab0', local_addresses: '192.0.2.10', service_ports: '8080', on_unavailable: 'deny' })
  })

  test('comma-separated lists are trimmed and empty entries removed', () => {
    expect(splitList(' a, ,b ,')).toEqual(['a', 'b'])
    expect(splitPorts('80, 443')).toEqual([80, 443])
  })
})

describe('guard scope validation', () => {
  test('a valid scope normalises to the domain shape', () => {
    const result = validateGuardScope(draft, status)
    expect(result.error).toBe('')
    expect(result.value).toEqual({
      interfaces: ['lab0', 'eth1'],
      local_addresses: ['192.0.2.10', '2001:db8::10'],
      service_ports: [8000, 8443],
    })
  })

  test('an empty interface list is refused (no wildcard default)', () => {
    expect(validateGuardScope({ ...draft, interfaces: '' }, status).error).toContain('interface')
  })

  test('wildcard and multicast addresses are refused', () => {
    expect(validateGuardScope({ ...draft, local_addresses: '0.0.0.0' }, status).error).toContain('wildcard')
    expect(validateGuardScope({ ...draft, local_addresses: '::' }, status).error).toContain('wildcard')
    expect(validateGuardScope({ ...draft, local_addresses: '239.1.1.1' }, status).error).toContain('multicast')
  })

  test('invalid ports and duplicate ports are refused', () => {
    expect(validateGuardScope({ ...draft, service_ports: '0' }, status).error).toContain('65535')
    expect(validateGuardScope({ ...draft, service_ports: '70000' }, status).error).toContain('65535')
    expect(validateGuardScope({ ...draft, service_ports: '80, 80' }, status).error).toContain('more than once')
  })

  test('an unsupported inspection mode is refused with the server reason', () => {
    expect(validateGuardScope({ ...draft, inspection_mode: 'fast' }, status).error).toMatch(/FAST is disabled/)
  })

  test('a stored unsupported mode is preserved but a different unsupported mode is refused', () => {
    const stored = validateGuardScope({ ...draft, inspection_mode: 'shadow' }, status, 'shadow')
    expect(stored.error).toBe('')
    // Even with a stored mode, a different unsupported mode cannot be introduced.
    expect(validateGuardScope({ ...draft, inspection_mode: 'fast' }, status, 'shadow').error).toMatch(/FAST is disabled/)
  })

  test('OBSERVE remains requestable when guard status is unavailable', () => {
    expect(validateGuardScope({ ...draft, inspection_mode: 'observe' }, undefined).error).toBe('')
    expect(validateGuardScope({ ...draft, inspection_mode: 'shadow' }, undefined).error).toMatch(/status is unavailable/)
  })

  test('buildGuardBackend emits the generated tagged shape', () => {
    const value = validateGuardScope(draft, status).value!
    expect(buildGuardBackend(draft, value)).toEqual({
      kind: 'guard',
      interfaces: ['lab0', 'eth1'],
      local_addresses: ['192.0.2.10', '2001:db8::10'],
      service_ports: [8000, 8443],
      inspection_mode: 'observe',
      on_unavailable: 'allow',
    })
  })

  test('a proxy save sends an explicit proxy backend so Core does not keep a stored Guard backend', () => {
    const value = validateGuardScope(draft, status).value!
    expect(backendPayload('proxy', draft, value)).toEqual({ kind: 'proxy' })
    expect(backendPayload('guard', draft, value)).toMatchObject({ kind: 'guard' })
    // Guard without a validated scope is a programming error, never a silent Proxy downgrade.
    expect(() => backendPayload('guard', draft, undefined)).toThrow()
  })
})
