// Presentation helpers for the service backend model.
//
// Guard is the only data plane: the Services table renders the in-place scope
// and the unavailable mode must never look like it works.

export type ServiceBackendLike = {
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
  backend?: ServiceBackendLike | null
}

const UNAVAILABLE_MODES = new Set(['strict_response'])

/** Short backend label for the services table and detail headers. */
export function backendLabel(service: ServiceLike): string {
  const backend = service.backend
  if (!backend || backend.kind !== 'guard') return 'Guard'
  const mode = backend.inspection_mode ?? 'unspecified'
  return UNAVAILABLE_MODES.has(mode)
    ? `Guard · ${mode} (unavailable)`
    : `Guard · ${mode}`
}

/** The scope column: the in-place guard scope, or an explicit dash. */
export function scopeLabel(service: ServiceLike): string {
  const backend = service.backend
  if (backend?.kind !== 'guard') return '—'
  const interfaces = (backend.interfaces ?? []).join(', ')
  const ports = (backend.service_ports ?? []).join(', ')
  if (interfaces && ports) return `${interfaces} · ${ports}`
  if (interfaces) return interfaces
  if (ports) return ports
  return '—'
}

/**
 * The configured fail policy and its consequence for a Guard-backed service.
 *
 * The operator must see what happens when Guard cannot inspect the service, not just the word
 * "allow"/"deny".
 */
export function unavailableLabel(service: ServiceLike): string {
  const backend = service.backend
  if (backend?.kind !== 'guard') return ''
  return backend.on_unavailable === 'deny'
    ? 'on unavailable: deny · the service is refused when Guard cannot inspect it'
    : 'on unavailable: allow · the service stays reachable'
}
