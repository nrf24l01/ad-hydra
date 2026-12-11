import { describe, expect, it } from 'bun:test'
import { parseGuardCapability } from './guard'

describe('parseGuardCapability inline counters', () => {
  it('narrows the inline counter message when present', () => {
    const status = parseGuardCapability({
      installed: true,
      connected: true,
      supported_inspection_modes: ['observe', 'inline'],
      inline_counters: {
        dropped: 3,
        accepts: 10,
        scope_miss: 1,
        incomplete_allow: 0,
        incomplete_deny: 2,
        unavailable_allow: 0,
        parse_failed_allow: 0,
        admission_full: 0,
        verdict_errors: 0,
        queue_overflow: 0,
        checker_fail_allow: 4,
        checker_fail_deny: 5,
      },
    })
    expect(status?.inline_counters).toEqual({
      dropped: 3,
      accepts: 10,
      checker_fail_allow: 4,
      checker_fail_deny: 5,
      queue_overflow: 0,
    })
  })

  it('omits counters when absent or malformed, never invents zeros', () => {
    expect(parseGuardCapability({ installed: true, connected: true })?.inline_counters).toBeUndefined()
    expect(
      parseGuardCapability({ installed: true, connected: true, inline_counters: 'nope' })
        ?.inline_counters,
    ).toBeUndefined()
    expect(
      parseGuardCapability({
        installed: true,
        connected: true,
        inline_counters: { dropped: 'many', checker_fail_allow: 1 },
      })?.inline_counters,
    ).toBeUndefined()
  })
})
