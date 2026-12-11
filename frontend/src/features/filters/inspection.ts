// Guard content-filter draft validation, shared by the filter editor.
//
// The wire vocabulary is owned by Core (`FilterInspectionInput`): scope
// packet_payload|datagram|stream_window|legacy_fields, direction
// both|client_to_server|server_to_client, fallbacks allow|deny, version 1.
// These helpers keep the UI from offering combinations the server must refuse,
// and keep the enforcement-truthfulness wording in exactly one place.

export const INSPECTION_SCOPES = ['packet_payload', 'datagram', 'stream_window'] as const
export type InspectionScopeOption = (typeof INSPECTION_SCOPES)[number]

export const INSPECTION_DIRECTIONS = ['both', 'client_to_server', 'server_to_client'] as const
export type InspectionDirectionOption = (typeof INSPECTION_DIRECTIONS)[number]

export const INSPECTION_FALLBACKS = ['allow', 'deny'] as const
export type InspectionFallbackOption = (typeof INSPECTION_FALLBACKS)[number]

export interface InspectionDraft {
  scope: InspectionScopeOption
  direction: InspectionDirectionOption
  on_incomplete: InspectionFallbackOption
  on_error: InspectionFallbackOption
  window_bytes: number | null
}

export interface ServiceBackendInfo {
  kind: 'proxy' | 'guard'
  inspection_mode?: string
}

/** A service participates in packet-level INLINE enforcement. */
export function isGuardInline(backend: ServiceBackendInfo | undefined): boolean {
  return backend?.kind === 'guard' && backend.inspection_mode === 'inline'
}

/** Every selected service must support a packet-level action for it to be offered. */
export function supportsDropPacket(backends: Array<ServiceBackendInfo | undefined>): boolean {
  return backends.length > 0 && backends.every(isGuardInline)
}

export const DEFAULT_INSPECTION: InspectionDraft = {
  scope: 'packet_payload',
  direction: 'both',
  on_incomplete: 'allow',
  on_error: 'allow',
  window_bytes: null,
}

export const STREAM_WINDOW_MIN_BYTES = 64
export const STREAM_WINDOW_MAX_BYTES = 262_144

/**
 * The enforcement-honesty banner for packet-level scopes. Split TCP messages
 * may pass; bytes already delivered are never recalled.
 */
export const PACKET_ENFORCEMENT_BANNER =
  'Packet-level enforcement: split messages may pass; previous bytes remain delivered.'

/**
 * Client-side mirror of the server's combo refusals. Returns an error string
 * or '' when the draft is acceptable. `drop_packet` requires the packet scope
 * on every selected guard-inline service; UDP-only scopes are refused for TCP.
 */
export function validateInspectionDraft(
  draft: InspectionDraft,
  transports: Array<'tcp' | 'udp'>,
  dropPacketSelected: boolean,
): string {
  if (transports.length === 0) return 'Choose a service.'
  if (!INSPECTION_SCOPES.includes(draft.scope)) return 'Select an inspection scope.'
  if (draft.scope === 'datagram' && transports.some(transport => transport === 'tcp')) {
    return 'Datagram scope applies to UDP services only. Choose packet_payload or stream_window for TCP.'
  }
  if (draft.scope === 'stream_window') {
    const bytes = draft.window_bytes
    if (
      bytes !== null &&
      (!Number.isSafeInteger(bytes) || bytes < STREAM_WINDOW_MIN_BYTES || bytes > STREAM_WINDOW_MAX_BYTES)
    ) {
      return `Window size must be between ${STREAM_WINDOW_MIN_BYTES} and ${STREAM_WINDOW_MAX_BYTES} bytes, or empty for the Guard default.`
    }
  }
  if (dropPacketSelected && draft.scope !== 'packet_payload') {
    return 'Drop packet applies to the packet_payload scope only.'
  }
  return ''
}

/** The DTO body sent with the rule; `window_bytes` omitted when unset. */
export function inspectionPayload(draft: InspectionDraft): {
  version: 1
  scope: InspectionScopeOption
  direction: InspectionDirectionOption
  on_incomplete: InspectionFallbackOption
  on_error: InspectionFallbackOption
  window_bytes?: number
} {
  const payload = {
    version: 1 as const,
    scope: draft.scope,
    direction: draft.direction,
    on_incomplete: draft.on_incomplete,
    on_error: draft.on_error,
  }
  return draft.window_bytes === null ? payload : { ...payload, window_bytes: draft.window_bytes }
}

/**
 * The `filter_type`/`inspection` part of the filter payload. Guard rules
 * declare both; proxy rules keep the legacy shape (neither field).
 *
 * An existing python rule keeps its type on edit: its verdict is decided by
 * the provisioned checker program, never by the pattern field, so rewriting
 * it as regex would silently change what decides packets. Its inspection
 * draft (notably "On inspection error", the checker-fail disposition) is
 * still editable whenever the guard controls are shown; without them the type
 * is preserved and inspection is left untouched rather than guessed.
 */
export type GuardInspectionPart =
  | { filter_type: string; inspection: ReturnType<typeof inspectionPayload> }
  | { filter_type: string }
  | Record<string, never>

export function guardInspectionPayloadPart(
  savedFilterType: string | null | undefined,
  showControls: boolean,
  draft: InspectionDraft,
): GuardInspectionPart {
  if (savedFilterType === 'python') {
    return showControls
      ? { filter_type: 'python', inspection: inspectionPayload(draft) }
      : { filter_type: 'python' }
  }
  return showControls
    ? { filter_type: 'regex', inspection: inspectionPayload(draft) }
    : {}
}

