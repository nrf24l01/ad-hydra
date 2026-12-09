/**
 * Guard service scope helpers.
 *
 * The generated `BackendInput` is the wire type; this module converts the
 * form's comma-separated fields into that type and validates the same bounds
 * the domain model enforces. There is deliberately no default interface,
 * wildcard address or implicit mode: an empty scope is an error.
 */

import type { BackendInput, InspectionModeInput, UnavailablePolicyInput } from '@/generated/contracts'
import { guardModeOptions, isInspectionMode, type GuardCapability, type InspectionMode } from '@/shared/guard'

export interface GuardScopeDraft {
  interfaces: string
  local_addresses: string
  service_ports: string
  inspection_mode: InspectionMode
  on_unavailable: UnavailablePolicyInput
}

export const MAX_GUARD_INTERFACES = 8
export const MAX_GUARD_LOCAL_ADDRESSES = 16
export const MAX_GUARD_SERVICE_PORTS = 32
const MAX_INTERFACE_NAME_BYTES = 15

export function guardDraft(backend: BackendInput | null | undefined): GuardScopeDraft {
  if (backend?.kind !== 'guard') {
    return {
      interfaces: '',
      local_addresses: '',
      service_ports: '',
      inspection_mode: 'observe',
      on_unavailable: 'allow',
    }
  }
  return {
    interfaces: backend.interfaces.join(', '),
    local_addresses: backend.local_addresses.join(', '),
    service_ports: backend.service_ports.join(', '),
    inspection_mode: backend.inspection_mode,
    on_unavailable: backend.on_unavailable ?? 'allow',
  }
}

export function splitList(value: string): string[] {
  return value
    .split(',')
    .map(item => item.trim())
    .filter(Boolean)
}

export function splitPorts(value: string): number[] {
  return splitList(value).map(Number)
}

type IpKind = 'v4' | 'v6'

function ipKind(value: string): IpKind | undefined {
  if (value.includes('%')) return undefined
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    const octets = value.split('.').map(Number)
    return octets.every(octet => octet >= 0 && octet <= 255) ? 'v4' : undefined
  }
  if (!value.includes(':')) return undefined
  try {
    const parsed = new URL(`http://[${value}]`)
    return parsed.hostname.startsWith('[') ? 'v6' : undefined
  } catch {
    return undefined
  }
}

function isUnspecified(value: string, kind: IpKind): boolean {
  const normalized = value.toLowerCase()
  return kind === 'v4'
    ? normalized === '0.0.0.0'
    : normalized === '::' || normalized === '0:0:0:0:0:0:0:0'
}

function isMulticast(value: string, kind: IpKind): boolean {
  const normalized = value.toLowerCase()
  if (kind === 'v4') {
    const first = Number(normalized.split('.')[0])
    return first >= 224 && first <= 239
  }
  return normalized.startsWith('ff')
}

export interface GuardScopeValidation {
  interfaces: string[]
  local_addresses: string[]
  service_ports: number[]
}

/**
 * Validate and normalise a Guard scope. Returns a message instead of throwing so
 * the form can show it next to the fields.
 *
 * `storedMode` is the mode already saved for this service. It stays selectable
 * when a newer Guard build stops advertising it, so editing an unrelated field
 * does not silently downgrade the stored intent; switching to any other
 * unsupported mode is still refused.
 */
export function validateGuardScope(
  draft: GuardScopeDraft,
  status: GuardCapability | undefined,
  storedMode?: InspectionMode,
): { error: string; value?: GuardScopeValidation } {
  const interfaces = splitList(draft.interfaces)
  if (interfaces.length === 0 || interfaces.length > MAX_GUARD_INTERFACES) {
    return { error: `Enter 1 to ${MAX_GUARD_INTERFACES} interface names.` }
  }
  for (const name of interfaces) {
    if (
      name.length > MAX_INTERFACE_NAME_BYTES ||
      name.includes('/') ||
      /\s/.test(name)
    ) {
      return { error: `Interface ${JSON.stringify(name)} is not a valid Linux interface name.` }
    }
  }
  const localAddresses = splitList(draft.local_addresses)
  if (localAddresses.length === 0 || localAddresses.length > MAX_GUARD_LOCAL_ADDRESSES) {
    return { error: `Enter 1 to ${MAX_GUARD_LOCAL_ADDRESSES} concrete local addresses.` }
  }
  for (const address of localAddresses) {
    const kind = ipKind(address)
    if (!kind) return { error: `Local address ${JSON.stringify(address)} is not a valid IPv4 or IPv6 address.` }
    if (isUnspecified(address, kind)) {
      return { error: 'A wildcard address is not a Guard scope. Enter a concrete local unicast address.' }
    }
    if (isMulticast(address, kind)) {
      return { error: 'A multicast address is not a Guard scope. Enter a concrete local unicast address.' }
    }
  }
  const ports = splitPorts(draft.service_ports)
  if (ports.length === 0 || ports.length > MAX_GUARD_SERVICE_PORTS) {
    return { error: `Enter 1 to ${MAX_GUARD_SERVICE_PORTS} service ports.` }
  }
  if (ports.some(port => !Number.isSafeInteger(port) || port < 1 || port > 65535)) {
    return { error: 'Service ports must be integers from 1 to 65535.' }
  }
  if (new Set(ports).size !== ports.length) return { error: 'A service port is listed more than once.' }
  if (!isInspectionMode(draft.inspection_mode)) return { error: 'Select an inspection mode.' }
  const option = guardModeOptions(status, storedMode).find(item => item.value === draft.inspection_mode)
  if (option?.disabled) return { error: option.reason }
  return { error: '', value: { interfaces, local_addresses: localAddresses, service_ports: ports } }
}

export function buildGuardBackend(
  draft: GuardScopeDraft,
  value: GuardScopeValidation,
): Extract<BackendInput, { kind: 'guard' }> {
  return {
    kind: 'guard',
    interfaces: value.interfaces,
    local_addresses: value.local_addresses,
    service_ports: value.service_ports,
    inspection_mode: draft.inspection_mode as InspectionModeInput,
    on_unavailable: draft.on_unavailable,
  }
}

/**
 * The backend selector sent on every save.
 *
 * Core preserves the stored backend when the field is omitted, so a Proxy save
 * must send `{ kind: 'proxy' }` explicitly. Omitting it would silently keep a
 * Guard service when the operator switched to Proxy.
 */
export function backendPayload(
  kind: 'proxy' | 'guard',
  draft: GuardScopeDraft,
  value: GuardScopeValidation | undefined,
): BackendInput {
  if (kind === 'guard') {
    // Never downgrade a requested Guard backend to Proxy: that would silently change enforcement
    // ownership. The form validates first, so reaching this without a scope is a programming error.
    if (!value) throw new Error('Guard backend requested without a validated scope')
    return buildGuardBackend(draft, value)
  }
  return { kind: 'proxy' }
}
