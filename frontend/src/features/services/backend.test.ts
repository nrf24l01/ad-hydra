import { backendLabel, scopeLabel, unavailableLabel, type ServiceLike } from './backend'
import { describe, expect, test } from 'bun:test'

function guard(overrides: Partial<ServiceLike['backend']> = {}): ServiceLike {
  return { id: 'g', transport: 'tcp', backend: { kind: 'guard', interfaces: ['lab0'], service_ports: [8080], inspection_mode: 'observe', ...overrides } }
}

test('backendLabel names the mode and never presents an unavailable mode as working', () => {
  expect(backendLabel(guard())).toBe('Guard · observe')
  expect(backendLabel(guard({ inspection_mode: 'strict_response' }))).toBe(
    'Guard · strict_response (unavailable)'
  )
  expect(backendLabel({ id: 'x', transport: 'tcp' })).toBe('Guard')
})

test('scopeLabel renders the in-place scope or an explicit dash', () => {
  expect(scopeLabel(guard())).toBe('lab0 · 8080')
  expect(scopeLabel(guard({ service_ports: [] }))).toBe('lab0')
  expect(scopeLabel(guard({ interfaces: [] }))).toBe('8080')
  expect(scopeLabel(guard({ interfaces: [], service_ports: [] }))).toBe('—')
  expect(scopeLabel({ id: 'x', transport: 'tcp' })).toBe('—')
})

test('unavailableLabel explains the fail policy', () => {
  expect(unavailableLabel(guard({ on_unavailable: 'deny' }))).toBe(
    'on unavailable: deny · the service is refused when Guard cannot inspect it'
  )
  expect(unavailableLabel(guard())).toBe(
    'on unavailable: allow · the service stays reachable'
  )
  expect(unavailableLabel({ id: 'x', transport: 'tcp' })).toBe('')
})
