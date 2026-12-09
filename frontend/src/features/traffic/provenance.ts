/**
 * Traffic capture source and completeness labels.
 *
 * `coverage` is the additive `CaptureCoverage` object published in
 * `crates/hydra-domain/src/capture.rs`:
 *
 * ```json
 * { "state": "complete_for_scope|partial|gap|opaque|unknown",
 *   "truncated_bytes": 0, "records_truncated": 0, "reason": "" }
 * ```
 *
 * Capture completeness is a property of the observation, not of the verdict or
 * enforcement. These helpers therefore never read `blocked`/`action` and never
 * turn `complete_for_scope` into "safe". A missing state is `unknown`, never an
 * implied `complete_for_scope`.
 */

export const CAPTURE_SOURCES = ['guard', 'proxy'] as const
export type CaptureSource = (typeof CAPTURE_SOURCES)[number]

export const COVERAGE_STATES = ['complete_for_scope', 'partial', 'gap', 'opaque', 'unknown'] as const
export type CoverageState = (typeof COVERAGE_STATES)[number]

export interface CaptureProvenance {
  source?: CaptureSource
  coverage: CoverageState
  truncatedBytes?: number
  recordsTruncated?: number
  reason?: string
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function count(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value
  return undefined
}

export function isCoverageState(value: unknown): value is CoverageState {
  return typeof value === 'string' && (COVERAGE_STATES as readonly string[]).includes(value)
}

export function isCaptureSource(value: unknown): value is CaptureSource {
  return typeof value === 'string' && (CAPTURE_SOURCES as readonly string[]).includes(value)
}

/** Read source and coverage from either the nested domain object or the flattened REST row. */
export function captureProvenance(value: unknown): CaptureProvenance {
  const source = record(value)
  const coverage = record(source.coverage)
  const rawSource = text(source.backend_kind) || text(source.source) || text(source.capture_source)
  const rawState =
    text(coverage.state) || text(source.coverage_state) || text(source.coverage) || text(source.completeness)
  return {
    source: isCaptureSource(rawSource) ? rawSource : undefined,
    coverage: isCoverageState(rawState) ? rawState : 'unknown',
    truncatedBytes:
      count(coverage.truncated_bytes) ??
      count(source.coverage_truncated_bytes) ??
      count(source.truncated_bytes),
    recordsTruncated: count(coverage.records_truncated) ?? count(source.coverage_records_truncated),
    reason: text(coverage.reason) || text(source.coverage_reason) || undefined,
  }
}

export function sourceLabel(source: CaptureSource | undefined): string {
  if (source === 'guard') return 'Source: Guard'
  if (source === 'proxy') return 'Source: Proxy'
  return 'Source: not reported'
}

export function coverageLabel(state: CoverageState): string {
  const labels: Record<CoverageState, string> = {
    complete_for_scope: 'Complete for scope',
    partial: 'Partial',
    gap: 'Gap',
    opaque: 'Opaque',
    unknown: 'Unknown',
  }
  return labels[state]
}

/** One sentence that never promises more than the observed scope. */
export function coverageDetail(provenance: CaptureProvenance): string {
  const bytes =
    provenance.truncatedBytes !== undefined && provenance.truncatedBytes > 0
      ? ` ${provenance.truncatedBytes.toLocaleString('en-US')} bytes were not inspected.`
      : ''
  switch (provenance.coverage) {
    case 'complete_for_scope':
      return `Every byte inside the declared capture scope was observed.${bytes}`
    case 'partial':
      return `Only part of this observation was captured; the missing bytes were not inspected.${bytes}`
    case 'gap':
      return `A definitive capture gap exists in this observation. No verdict is implied for the missing bytes.${bytes}`
    case 'opaque':
      return `The payload stayed opaque to the capture pipeline; completeness cannot be established.${bytes}`
    default:
      return `This source did not report capture completeness. A 128-byte preview is not the entire TCP payload.`
  }
}

/** Compact indicator: source and completeness stay independent of enforcement. */
export function provenanceBadges(value: unknown): { source: string; coverage: string; detail: string } {
  const provenance = captureProvenance(value)
  return {
    source: sourceLabel(provenance.source),
    coverage: coverageLabel(provenance.coverage),
    detail: coverageDetail(provenance),
  }
}
