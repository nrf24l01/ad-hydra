import { describe, expect, it } from 'bun:test'
import {
  DEFAULT_INSPECTION,
  PACKET_ENFORCEMENT_BANNER,
  inspectionPayload,
  isGuardInline,
  supportsDropPacket,
  validateInspectionDraft,
} from './inspection'

describe('guard inspection draft validation', () => {
  it('accepts the default packet_payload draft on tcp and udp', () => {
    expect(validateInspectionDraft(DEFAULT_INSPECTION, ['tcp'], false)).toBe('')
    expect(validateInspectionDraft(DEFAULT_INSPECTION, ['udp'], false)).toBe('')
  })

  it('refuses datagram scope for tcp services (server would reject)', () => {
    const draft = { ...DEFAULT_INSPECTION, scope: 'datagram' as const }
    expect(validateInspectionDraft(draft, ['tcp'], false)).toContain('UDP')
    expect(validateInspectionDraft(draft, ['udp'], false)).toBe('')
    expect(validateInspectionDraft(draft, ['tcp', 'udp'], false)).toContain('UDP')
  })

  it('bounds the stream window like the server', () => {
    const draft = { ...DEFAULT_INSPECTION, scope: 'stream_window' as const }
    expect(validateInspectionDraft({ ...draft, window_bytes: 63 }, ['tcp'], false)).toContain('Window size')
    expect(validateInspectionDraft({ ...draft, window_bytes: 262_145 }, ['tcp'], false)).toContain('Window size')
    expect(validateInspectionDraft({ ...draft, window_bytes: 4096 }, ['tcp'], false)).toBe('')
    expect(validateInspectionDraft({ ...draft, window_bytes: null }, ['tcp'], false)).toBe('')
  })

  it('requires the packet scope for drop_packet', () => {
    const draft = { ...DEFAULT_INSPECTION, scope: 'stream_window' as const }
    expect(validateInspectionDraft(draft, ['tcp'], true)).toContain('packet_payload')
    expect(validateInspectionDraft({ ...draft, scope: 'packet_payload' as const }, ['tcp'], true)).toBe('')
  })

  it('offers drop_packet only when every selected service is guard-inline', () => {
    expect(isGuardInline(undefined)).toBe(false)
    expect(isGuardInline({ kind: 'guard', inspection_mode: 'observe' })).toBe(false)
    expect(isGuardInline({ kind: 'guard', inspection_mode: 'inline' })).toBe(true)
    expect(isGuardInline({ kind: 'proxy' })).toBe(false)
    expect(supportsDropPacket([])).toBe(false)
    expect(supportsDropPacket([{ kind: 'guard', inspection_mode: 'inline' }])).toBe(true)
    expect(
      supportsDropPacket([{ kind: 'guard', inspection_mode: 'inline' }, { kind: 'proxy' }]),
    ).toBe(false)
  })

  it('builds the version-1 payload and omits an unset window', () => {
    expect(inspectionPayload(DEFAULT_INSPECTION)).toEqual({
      version: 1,
      scope: 'packet_payload',
      direction: 'both',
      on_incomplete: 'allow',
      on_error: 'allow',
    })
    expect(inspectionPayload({ ...DEFAULT_INSPECTION, window_bytes: 4096 })).toEqual({
      version: 1,
      scope: 'packet_payload',
      direction: 'both',
      on_incomplete: 'allow',
      on_error: 'allow',
      window_bytes: 4096,
    })
  })

  it('keeps the enforcement-honesty wording in one place', () => {
    expect(PACKET_ENFORCEMENT_BANNER).toContain('split messages may pass')
    expect(PACKET_ENFORCEMENT_BANNER).toContain('previous bytes remain delivered')
  })
})
