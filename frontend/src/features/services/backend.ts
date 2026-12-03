// Presentation helpers for the service backend model (milestone M1).
//
// A guard-backed service has no proxy listener, so the Services table must never render an empty
// string as if it were a real endpoint, and an unavailable mode must never look like it works.

export type ServiceBackendLike =
  | { kind: 'proxy'; inspection_mode?: string | null }
  | {
      kind: 'guard'
      interfaces?: string[]
      local_addresses?: string[]
      service_ports?: number[]
      inspection_mode?: string | null
      on_unavailable?: string | null
    }

export type ServiceLike = {
  id: string
  transport: string
  listen_address?: string | null
  upstream_address?: string | null
  backend?: ServiceBackendLike | null
}

const UNAVAILABLE_MODES = new Set(['strict_response'])

/** Short backend label for the services table and detail headers. */
export function backendLabel(service: ServiceLike): string {
  const backend = service.backend
  if (!backend || backend.kind === 'proxy') return 'Proxy'
  const mode = backend.inspection_mode ?? 'unspecified'
  return UNAVAILABLE_MODES.has(mode)
    ? `Guard · ${mode} (unavailable)`
    : `Guard · ${mode}`
}

/** The listener column: a proxy endpoint, an in-place guard scope, or an explicit dash. */
export function listenerLabel(service: ServiceLike): string {
  const backend = service.backend
  if (backend?.kind === 'guard') {
    const interfaces = (backend.interfaces ?? []).join(', ')
    const ports = (backend.service_ports ?? []).join(', ')
    if (interfaces && ports) return `${interfaces} · ${ports}`
    if (interfaces) return interfaces
    if (ports) return ports
    return '—'
  }
  return service.listen_address?.trim() ? service.listen_address : '—'
}

/**
 * The configured fail policy and its consequence for a Guard-backed service.
 *
 * The operator must see what happens when Guard cannot inspect the service, not just the word
 * "allow"/"deny". A proxy service has no such policy, so it renders nothing.
 */
export function unavailableLabel(service: ServiceLike): string {
  const backend = service.backend
  if (backend?.kind !== 'guard') return ''
  return backend.on_unavailable === 'deny'
    ? 'on unavailable: deny · the service is refused when Guard cannot inspect it'
    : 'on unavailable: allow · the service stays reachable'
}

/** The destination column: never fabricate an upstream for a service that has none. */
export function destinationLabel(service: ServiceLike): string {
  if (service.backend?.kind === 'guard') return 'in place'
  return service.upstream_address?.trim() ? service.upstream_address : '—'
}
