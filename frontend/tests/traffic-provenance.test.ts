import { describe, expect, test } from 'bun:test'
import { messageRows } from '../src/features/traffic/traffic'
import {
  captureProvenance,
  coverageDetail,
  coverageLabel,
  provenanceBadges,
  sourceLabel,
} from '../src/features/traffic/provenance'

describe('capture provenance', () => {
  test('guard rows label source and five-state coverage independently', () => {
    const row = { backend_kind: 'guard', coverage: { state: 'complete_for_scope', truncated_bytes: 0 } }
    expect(captureProvenance(row)).toEqual({
      source: 'guard',
      coverage: 'complete_for_scope',
      truncatedBytes: 0,
      recordsTruncated: undefined,
      reason: undefined,
    })
    expect(sourceLabel('guard')).toBe('Source: Guard')
    expect(coverageLabel('complete_for_scope')).toBe('Complete for scope')
  })

  test('a preview never implies complete coverage', () => {
    const badges = provenanceBadges({ backend_kind: 'guard', coverage: { state: 'partial', truncated_bytes: 2048 } })
    expect(badges.coverage).toBe('Partial')
    expect(badges.detail).toContain('2,048 bytes were not inspected')
  })

  test('an unlabelled legacy row is Unknown, never Complete', () => {
    expect(captureProvenance({}).coverage).toBe('unknown')
    expect(sourceLabel(undefined)).toBe('Source: not reported')
    expect(coverageDetail(captureProvenance({}))).toContain('128-byte preview')
  })

  test('each of the five coverage states has a distinct label', () => {
    expect(
      ['complete_for_scope', 'partial', 'gap', 'opaque', 'unknown'].map(value =>
        coverageLabel(captureProvenance({ coverage: { state: value } }).coverage),
      ),
    ).toEqual(['Complete for scope', 'Partial', 'Gap', 'Opaque', 'Unknown'])
  })

  test('coverage is read from the additive nested object or the flattened REST row', () => {
    expect(captureProvenance({ source: 'proxy', coverage: { state: 'gap', truncated_bytes: 5 } }).coverage).toBe('gap')
    expect(captureProvenance({ source: 'proxy', coverage: { state: 'gap' }, truncated_bytes: 9 }).truncatedBytes).toBe(9)
    expect(captureProvenance({ backend_kind: 'guard', coverage_state: 'partial', coverage_truncated_bytes: 64 }).truncatedBytes).toBe(64)
    expect(captureProvenance({ backend_kind: 'other' }).source).toBeUndefined()
  })

  test('the SQL "unspecified" sentinel is Unknown, never Complete', () => {
    expect(captureProvenance({ coverage_state: 'unspecified' }).coverage).toBe('unknown')
  })

  test('messageRows preserves provenance so the message header can render it', () => {
    const row = messageRows({
      items: [
        {
          message_id: 'm1',
          backend_kind: 'guard',
          coverage_state: 'partial',
          coverage_truncated_bytes: 96,
          coverage_records_truncated: 1,
        },
      ],
      next_cursor: null,
    })[0]!
    const provenance = captureProvenance(row)
    expect(provenance.source).toBe('guard')
    expect(provenance.coverage).toBe('partial')
    expect(provenance.truncatedBytes).toBe(96)
    expect(provenance.recordsTruncated).toBe(1)
  })

  test('coverage copy never turns a gap or opaque sample into a safe verdict', () => {
    expect(coverageDetail({ coverage: 'gap' })).toContain('No verdict')
    expect(coverageDetail({ coverage: 'opaque' })).toContain('cannot be established')
  })

  test('hidden rows with default provenance render no badge', () => {
    const badges = provenanceBadges({})
    expect(badges.source).toBe('Source: not reported')
    expect(badges.coverage).toBe('Unknown')
  })
})
