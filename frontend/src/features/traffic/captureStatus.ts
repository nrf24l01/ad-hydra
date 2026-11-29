/**
 * Capture-spool status as published by Core's `ProxyView.capture`.
 *
 * Field names and semantics mirror `CaptureStatus` in
 * `apps/hydra-core/src/api/mod.rs` exactly. The generated OpenAPI declarations
 * are refreshed separately; this traffic-owned type keeps the operator-facing
 * halt signal available without editing generated files.
 *
 * `capture` is absent (or `null`) for a Proxy that never sent the additive
 * fields, so "not measured" is never rendered as a measured zero.
 */
export interface CaptureStatus {
  store_bytes: number
  store_messages: number
  store_evicted: number
  spool_path_hash: string
  spool_durable_sequence: number
  spool_acked_floor: number
  spool_degraded: boolean
  spool_halted: boolean
  spool_halt_rejections: number
  spool_resumes: number
  spool_degraded_events: number
  spool_halted_ms: number
  worker_queue_depth: number
  reparse_lag: number
  protocol_version: number
}

/** Operator-facing "capture is halted" block; `undefined` means nothing to show. */
export interface CaptureHaltView {
  title: string
  summary: string
  /** Admissions refused while halted, or undefined when the Proxy did not report it. */
  rejections: string | undefined
  /** Total halted time, or undefined when the Proxy did not report it. */
  haltedFor: string | undefined
}

const group = new Intl.NumberFormat('en-US')

function count(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.max(0, Math.trunc(value))
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return Math.max(0, Math.trunc(parsed))
  }
  return undefined
}

/**
 * Readable duration for a halted episode total. Exact milliseconds are kept for
 * sub-second values; larger values stay short enough for a status line.
 */
export function formatHaltedDuration(value: number): string {
  const ms = Math.max(0, Math.trunc(value) || 0)
  if (ms < 1_000) return `${group.format(ms)} ms`
  const seconds = Math.floor(ms / 1_000)
  if (seconds < 60) return `${group.format(seconds)}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) {
    const rest = seconds % 60
    return rest ? `${group.format(minutes)}m ${rest}s` : `${group.format(minutes)}m`
  }
  const hours = Math.floor(minutes / 60)
  const rest = minutes % 60
  return rest ? `${group.format(hours)}h ${rest}m` : `${group.format(hours)}h`
}

/**
 * Build the halt indicator from a `capture` block.
 *
 * Only an explicit `spool_halted === true` produces a view. A missing block, an
 * old Proxy without the field, or a healthy spool all render nothing: absence
 * of a measurement must never look like measured health.
 */
export function captureHaltView(capture: unknown): CaptureHaltView | undefined {
  if (!capture || typeof capture !== 'object') return undefined
  const block = capture as Record<string, unknown>
  if (block.spool_halted !== true) return undefined
  const rejections = count(block.spool_halt_rejections)
  const haltedMs = count(block.spool_halted_ms)
  const summary = rejections === undefined
    ? 'Spool admission is stopped after a persistent write failure; new captures are not being accepted.'
    : `Spool admission is stopped after a persistent write failure; ${group.format(rejections)} ${rejections === 1 ? 'capture admission has' : 'capture admissions have'} been refused since start.`
  return {
    title: 'Capture halted',
    summary,
    rejections: rejections === undefined ? undefined : `${group.format(rejections)} ${rejections === 1 ? 'rejection' : 'rejections'}`,
    // Core reports every halted episode including the current one, so the label
    // must say "total", never imply only the current episode.
    haltedFor: haltedMs === undefined ? undefined : formatHaltedDuration(haltedMs),
  }
}
