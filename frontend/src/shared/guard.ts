/**
 * Guard status vocabulary shared by the Services and Mirroring screens.
 *
 * The wire shape is owned by Core (`apps/hydra-core/src/api/guard.rs::GuardView`).
 * This module only narrows an unknown response into an operator-facing view. It
 * never upgrades a missing or partial report into a capability claim: an absent
 * response is "unavailable", not "observe works".
 *
 * The published `GuardView` has no single `mode` field. It reports
 * `supported_inspection_modes` plus per-service `inspection_mode` on the service
 * row, so this module never invents one current mode for the whole Guard.
 */

export const INSPECTION_MODES = ['observe', 'inline', 'shadow', 'fast', 'strict_response'] as const

export type InspectionMode = (typeof INSPECTION_MODES)[number]

export interface GuardCapability {
  installed: boolean
  connected: boolean
  supported_modes: InspectionMode[]
  desired_revision?: number
  applied_revision?: number
  kernel_available?: boolean
  mirror_enabled?: boolean
  build_version?: string
  instance_id?: string
  reason?: string
  /** Cumulative INLINE packet-decision counters, when Guard reported them. */
  inline_counters?: InlineGuardCounters
}

/** The five operator-facing INLINE counters; absent fields are omitted, never zero-filled. */
export interface InlineGuardCounters {
  dropped: number
  accepts: number
  checker_fail_allow: number
  checker_fail_deny: number
  queue_overflow: number
}

export interface GuardModeOption {
  value: InspectionMode
  label: string
  disabled: boolean
  reason: string
}

const MODE_LABELS: Record<InspectionMode, string> = {
  observe: 'Observe (report only)',
  inline: 'Inline (NFQUEUE packet enforcement)',
  shadow: 'Shadow (hypothetical verdicts, no blocking)',
  fast: 'Fast (supported packet/network enforcement)',
  strict_response: 'Strict response (held-response suppression)',
}

const MODE_OFF_REASONS: Record<InspectionMode, string> = {
  observe: 'Observe reports captured traffic only; it does not block.',
  inline: 'INLINE is disabled: the installed Guard build does not advertise NFQUEUE packet enforcement.',
  shadow: 'SHADOW is disabled: the installed Guard build does not advertise hypothetical verdicts.',
  fast: 'FAST is disabled: packet-level enforcement has not passed its gates in the installed build.',
  strict_response:
    'STRICT_RESPONSE is disabled: first-response, persistent-session, multiple-outstanding-request, incomplete-scope and fault gates have not passed.',
}

const MODE_ON_REASONS: Record<InspectionMode, string> = {
  observe: 'Observation only: captured traffic is reported, never blocked.',
  inline: 'The installed build advertises synchronous NFQUEUE packet drops; packets are dropped before delivery, but already-delivered bytes are never recalled.',
  shadow: 'The installed build advertises hypothetical verdicts; no packet is blocked.',
  fast: 'The installed build advertises packet-level enforcement for supported predicates only.',
  strict_response:
    'The installed build advertises held-response suppression. Verify the acceptance evidence before relying on it.',
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

export function isInspectionMode(value: unknown): value is InspectionMode {
  return typeof value === 'string' && (INSPECTION_MODES as readonly string[]).includes(value)
}

function optionalCount(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined
}

/**
 * Narrow the INLINE counter message. A partial or malformed report is
 * omitted wholesale: a missing counter is "not reported", never a zero.
 */
function inlineCounters(value: unknown): InlineGuardCounters | undefined {
  const source = record(value)
  const dropped = optionalCount(source.dropped)
  const accepts = optionalCount(source.accepts)
  const checkerFailAllow = optionalCount(source.checker_fail_allow)
  const checkerFailDeny = optionalCount(source.checker_fail_deny)
  const queueOverflow = optionalCount(source.queue_overflow)
  if (
    dropped === undefined ||
    accepts === undefined ||
    checkerFailAllow === undefined ||
    checkerFailDeny === undefined ||
    queueOverflow === undefined
  ) {
    return undefined
  }
  return {
    dropped,
    accepts,
    checker_fail_allow: checkerFailAllow,
    checker_fail_deny: checkerFailDeny,
    queue_overflow: queueOverflow,
  }
}

/**
 * Narrow `GET /system/guard` (`GuardView`). Returns `undefined` when the response
 * does not state whether Guard is installed, so callers show "unavailable"
 * rather than guessing.
 */
export function parseGuardCapability(value: unknown): GuardCapability | undefined {
  const source = record(value)
  const installed = typeof source.installed === 'boolean' ? source.installed : undefined
  if (installed === undefined) return undefined
  const rawModes = Array.isArray(source.supported_inspection_modes)
    ? source.supported_inspection_modes
    : Array.isArray(source.supported_modes)
      ? source.supported_modes
      : []
  return {
    installed,
    connected: source.connected === true,
    supported_modes: [...new Set(rawModes.filter(isInspectionMode))],
    desired_revision: optionalCount(source.desired_revision),
    applied_revision: optionalCount(source.applied_revision),
    kernel_available: typeof source.kernel_available === 'boolean' ? source.kernel_available : undefined,
    mirror_enabled: typeof source.mirror_enabled === 'boolean' ? source.mirror_enabled : undefined,
    build_version: typeof source.build_version === 'string' && source.build_version.trim() !== '' ? source.build_version : undefined,
    instance_id: typeof source.instance_id === 'string' && source.instance_id !== '' ? source.instance_id : undefined,
    reason: typeof source.last_error === 'string' && source.last_error.trim() !== ''
      ? source.last_error
      : typeof source.reason === 'string' && source.reason.trim() !== ''
        ? source.reason
        : undefined,
    inline_counters: inlineCounters(source.inline_counters),
  }
}

/**
 * Mode options for the service form. OBSERVE remains requestable when the
 * status endpoint is unavailable, because it is the weakest explicit intent;
 * every stronger mode stays disabled until the server advertises it.
 */
export function guardModeOptions(
  status: GuardCapability | undefined,
  current?: InspectionMode,
): GuardModeOption[] {
  return INSPECTION_MODES.map(value => {
    const supported = status?.supported_modes.includes(value) === true
    const isCurrent = current === value
    if (!status) {
      return {
        value,
        label: MODE_LABELS[value],
        disabled: value !== 'observe',
        reason:
          value === 'observe'
            ? 'Guard status is unavailable. OBSERVE can be saved, but the service stays unapplied until Guard reports support.'
            : 'Guard status is unavailable; only OBSERVE can be requested.',
      }
    }
    if (supported) {
      return { value, label: MODE_LABELS[value], disabled: false, reason: MODE_ON_REASONS[value] }
    }
    return {
      value,
      label: MODE_LABELS[value],
      disabled: !isCurrent,
      reason: isCurrent
        ? `${MODE_OFF_REASONS[value]} The stored mode is shown unchanged; choose a supported mode to save.`
        : MODE_OFF_REASONS[value],
    }
  })
}

/** Short, truthful status line. Never describes observation as blocking. */export function guardStatusLabel(status: GuardCapability | undefined): string {
  if (!status) return 'Guard status unavailable'
  if (!status.installed) return 'Guard is not installed in this build'
  if (!status.connected) return 'Guard is installed but not connected'
  const revisions =
    status.applied_revision !== undefined && status.desired_revision !== undefined
      ? ` · revision ${status.applied_revision}/${status.desired_revision}`
      : ''
  return `Guard connected${revisions}`
}

/** Consequence text kept separate from the label and from capture coverage. */
export function guardStatusDetail(status: GuardCapability | undefined): string {
  if (!status) {
    return 'Core has not published Guard capability. No capture, enforcement or mirroring capability is claimed.'
  }
  if (!status.installed) {
    return 'Guard services stay configured but unapplied. No kernel capture is running for them.'
  }
  if (!status.connected) {
    return 'Guard is installed but has no active connection. No packets are observed until it connects.'
  }
  const modes = status.supported_modes.length
    ? `Advertised modes: ${status.supported_modes.join(', ')}.`
    : 'The Guard build advertises no inspection mode; services stay unapplied.'
  const kernel = status.kernel_available === false ? ' Kernel capture is unavailable on this host.' : ''
  const mirror = status.mirror_enabled === true ? ' Diagnostic mirroring is enabled.' : ''
  return `${modes}${kernel} Capture completeness is reported per observation and is never a verdict.${
    status.supported_modes.includes('observe') ? ' OBSERVE is observation only, not a blocking or strict-response guarantee.' : ''
  }${mirror}${status.reason ? ` Last error: ${status.reason}` : ''}`
}
