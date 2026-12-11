import { describe, expect, it } from 'bun:test'
import { hasInspectionHit, inspectionBadge, messageInspection } from './inspection'

describe('message inspection records', () => {
  it('absent or null inspection means no evaluation, not no hits', () => {
    expect(messageInspection({})).toBeUndefined()
    expect(messageInspection({ inspection: null })).toBeUndefined()
    expect(messageInspection({ inspection: {} })).toBeUndefined()
    expect(messageInspection({ inspection: { hits: [] } })?.hits).toEqual([])
  })

  it('round-trips hit and unknown records from the projected row', () => {
    const row = {
      inspection: {
        hits: [
          { rule_id: 'flag-rule', action: 'alert', outcome: 'hit', reason: '' },
          { rule_id: 'slow-rule', action: 'alert', outcome: 'unknown', reason: 'timeout' },
        ],
        hits_truncated: true,
      },
    }
    const inspection = messageInspection(row)
    expect(inspection?.hits).toHaveLength(2)
    expect(inspection?.hits[0]).toEqual({ rule_id: 'flag-rule', action: 'alert', outcome: 'hit', reason: '' })
    expect(inspection?.hits[1]?.outcome).toBe('unknown')
    expect(inspection?.hitsTruncated).toBe(true)
  })

  it('drops malformed records instead of inventing rule ids', () => {
    const inspection = messageInspection({
      inspection: { hits: [{ action: 'alert' }, { rule_id: 'ok-rule', outcome: 'hit' }] },
    })
    expect(inspection?.hits).toHaveLength(1)
    expect(inspection?.hits[0]?.rule_id).toBe('ok-rule')
    expect(inspection?.hits[0]?.action).toBe('unknown_action')
  })

  it('keeps unknown outcomes out of hit detection and labels them', () => {
    const unknownOnly = messageInspection({
      inspection: { hits: [{ rule_id: 'r', action: 'alert', outcome: 'unknown', reason: 'busy' }] },
    })
    expect(hasInspectionHit(unknownOnly)).toBe(false)
    expect(inspectionBadge(unknownOnly!.hits[0])).toBe('r · unknown (busy)')
    const hitOnly = messageInspection({
      inspection: { hits: [{ rule_id: 'r', action: 'drop_packet', outcome: 'hit', reason: '' }] },
    })
    expect(hasInspectionHit(hitOnly)).toBe(true)
    expect(inspectionBadge(hitOnly!.hits[0])).toBe('r · drop_packet')
  })
})
