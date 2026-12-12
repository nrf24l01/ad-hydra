/**
 * Guard capture-spool status as published by Core's `/system/guard` view.
 *
 * `capture` is absent (or `null`) when the Guard has not reported capture
 * health, so "not measured" is never rendered as a measured zero.
 */

/** Operator-facing "capture is halted/degraded" block; `undefined` means nothing to show. */
export interface CaptureHaltView {
  title: string
  summary: string
  /** Admissions refused while halted, or undefined when the Guard did not report it. */
  rejections: string | undefined
  /** Total halted time, or undefined when the Guard did not report it. */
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
 * Build the halt indicator from a Guard `capture` block.
 *
 * Only an explicit `halted === true` produces a view. A missing block, a Guard
 * that has not reported capture health, or a healthy spool all render nothing:
 * absence of a measurement must never look like measured health.
 */
export function captureHaltView(capture: unknown): CaptureHaltView | undefined {
  if (!capture || typeof capture !== 'object') return undefined
  const block = capture as Record<string, unknown>
  if (block.halted !== true) return undefined
  const summary = 'Guard spool admission is stopped after a persistent write failure; new captures are not being accepted.'
  return {
    title: 'Capture halted',
    summary,
    rejections: undefined,
    // Core reports every halted episode including the current one, so the label
    // must say "total", never imply only the current episode.
    haltedFor: undefined,
  }
}
