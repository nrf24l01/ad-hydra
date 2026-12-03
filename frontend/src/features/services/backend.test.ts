import { describe, expect, test } from 'bun:test'
import { backendLabel, listenerLabel, unavailableLabel, type ServiceLike } from './backend'

const proxy: ServiceLike = {
  id: 'web',
  transport: 'tcp',
  listen_address: '0.0.0.0:9000',
  upstream_address: '127.0.0.1:19000',
}

const guard: ServiceLike = {
  id: 'game',
  transport: 'tcp',
  backend: {
    kind: 'guard',
    interfaces: ['lab0'],
    local_addresses: ['192.0.2.10'],
    service_ports: [8080],
    inspection_mode: 'observe',
    on_unavailable: 'allow',
  },
}

describe('service backend presentation', () => {
  test('a legacy service without a backend field reads as proxy', () => {
    expect(backendLabel(proxy)).toBe('Proxy')
  })

  test('a guard service is labelled with its inspection mode', () => {
    expect(backendLabel(guard)).toBe('Guard · observe')
  })

  test('a legacy service shows its listener', () => {
    expect(listenerLabel(proxy)).toBe('0.0.0.0:9000')
  })

  test('a guard service shows its in-place scope instead of a fake listener', () => {
    expect(listenerLabel(guard)).toBe('lab0 · 8080')
  })

  test('an unenforced strict request is never labelled as working', () => {
    const strict: ServiceLike = {
      ...guard,
      backend: { ...guard.backend!, inspection_mode: 'strict_response' },
    }
    expect(backendLabel(strict)).toBe('Guard · strict_response (unavailable)')
  })

  test('a missing listener never renders as an empty string', () => {
    expect(listenerLabel({ id: 'x', transport: 'tcp' })).toBe('—')
  })

  test('a guard service states its fail policy and the consequence', () => {
    expect(unavailableLabel(guard)).toBe(
      'on unavailable: allow · the service stays reachable',
    )
    const guardBackend = guard.backend as Extract<
      NonNullable<ServiceLike['backend']>,
      { kind: 'guard' }
    >
    const deny: ServiceLike = {
      ...guard,
      backend: { ...guardBackend, on_unavailable: 'deny' },
    }
    expect(unavailableLabel(deny)).toBe(
      'on unavailable: deny · the service is refused when Guard cannot inspect it',
    )
  })

  test('a proxy service has no guard fail policy to show', () => {
    expect(unavailableLabel(proxy)).toBe('')
  })
})
