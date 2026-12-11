/**
 * Per-message inspection records from the guard content-filtering path.
 *
 * The stored row carries `inspection: { hits: [{rule_id, action, outcome,
 * reason}], hits_truncated }` — written by Core's projection from the
 * producer's `CaptureMessage.inspection_hits`. Absent/null means the sender
 * never evaluated this payload; it is never read as "evaluated, nothing hit".
 */

export interface InspectionHit {
  rule_id: string
  action: string
  outcome: 'hit' | 'unknown'
  reason: string
}

export interface MessageInspection {
  hits: InspectionHit[]
  hitsTruncated: boolean
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function outcome(value: unknown): InspectionHit['outcome'] {
  return value === 'unknown' ? 'unknown' : 'hit'
}

/** Narrow one wire/projection hit record; unknown shapes are dropped. */
function hit(value: unknown): InspectionHit | undefined {
  const source = record(value)
  const ruleId = text(source.rule_id)
  if (!ruleId) return undefined
  return {
    rule_id: ruleId,
    action: text(source.action) || 'unknown_action',
    outcome: outcome(source.outcome),
    reason: text(source.reason),
  }
}

/**
 * Read `inspection` off either a live event payload or the flattened REST row.
 * Returns `undefined` when the message carries no evaluation records.
 */
export function messageInspection(value: unknown): MessageInspection | undefined {
  const summary = record(record(value).inspection)
  const rawHits = summary.hits
  if (!Array.isArray(rawHits)) return undefined
  const hits = rawHits
    .map(hit)
    .filter((item): item is InspectionHit => item !== undefined)
  return { hits, hitsTruncated: summary.hits_truncated === true }
}

/** Compact badge text: `rule · action`, unknowns keep their reason. */
export function inspectionBadge(hitRecord: InspectionHit): string {
  if (hitRecord.outcome === 'unknown') {
    return hitRecord.reason ? `${hitRecord.rule_id} · unknown (${hitRecord.reason})` : `${hitRecord.rule_id} · unknown`
  }
  return `${hitRecord.rule_id} · ${hitRecord.action}`
}

/** True when any recorded outcome is a hit (unknowns are never hits). */
export function hasInspectionHit(inspection: MessageInspection | undefined): boolean {
  return inspection?.hits.some(item => item.outcome === 'hit') === true
}
