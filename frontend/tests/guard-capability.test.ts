import { describe, expect, test } from 'bun:test'
import {
  guardModeOptions,
  guardStatusDetail,
  guardStatusLabel,
  parseGuardCapability,
  type GuardCapability,
} from '../src/shared/guard'

const connected: GuardCapability = {
  installed: true,
  connected: true,
  supported_modes: ['observe'],
  desired_revision: 4,
  applied_revision: 4,
}

describe('guard capability parsing', () => {
  test('an absent capability report is undefined, never installed', () => {
    expect(parseGuardCapability({})).toBeUndefined()
    expect(parseGuardCapability(null)).toBeUndefined()
    expect(guardStatusLabel(undefined)).toBe('Guard status unavailable')
  })

  test('installed without connected is isolated from capture capability', () => {
    const parsed = parseGuardCapability({ installed: true, connected: false, supported_inspection_modes: ['observe'] })
    expect(parsed).toMatchObject({ installed: true, connected: false })
    expect(guardStatusLabel(parsed)).toContain('not connected')
    expect(guardStatusDetail(parsed)).toContain('No packets are observed')
  })

  test('the published GuardView field names are read, including last_error as the reason', () => {
    const parsed = parseGuardCapability({
      connected: true,
      installed: true,
      instance_id: 'guard-1',
      desired_revision: 9,
      applied_revision: 8,
      supported_inspection_modes: ['observe', 'bogus'],
      kernel_available: false,
      build_version: '0.1.0',
      mirror_enabled: true,
      last_error: 'tc attach failed',
    })
    expect(parsed).toMatchObject({
      installed: true,
      connected: true,
      supported_modes: ['observe'],
      desired_revision: 9,
      applied_revision: 8,
      kernel_available: false,
      mirror_enabled: true,
      reason: 'tc attach failed',
    })
  })
})

describe('guard mode availability', () => {
  test('strict response is disabled and clearly explained when not supported', () => {
    const options = guardModeOptions(connected)
    const strict = options.find(option => option.value === 'strict_response')
    expect(strict?.disabled).toBe(true)
    expect(strict?.reason).toContain('disabled')
    expect(strict?.reason).toContain('persistent-session')
  })

  test('shadow and fast are disabled when the build does not advertise them', () => {
    const options = guardModeOptions(connected)
    expect(options.find(option => option.value === 'shadow')?.disabled).toBe(true)
    expect(options.find(option => option.value === 'fast')?.disabled).toBe(true)
    expect(options.find(option => option.value === 'observe')?.disabled).toBe(false)
  })

  test('without a status report only OBSERVE may be requested', () => {
    const options = guardModeOptions(undefined)
    expect(options.find(option => option.value === 'observe')?.disabled).toBe(false)
    expect(options.find(option => option.value === 'fast')?.disabled).toBe(true)
  })

  test('a currently stored unsupported mode stays selectable, others stay disabled', () => {
    const options = guardModeOptions(connected, 'shadow')
    expect(options.find(option => option.value === 'shadow')?.disabled).toBe(false)
    expect(options.find(option => option.value === 'fast')?.disabled).toBe(true)
  })

  test('an advertised mode is enabled with a truthful reason', () => {
    const options = guardModeOptions({ ...connected, supported_modes: ['observe', 'fast'] })
    const fast = options.find(option => option.value === 'fast')
    expect(fast?.disabled).toBe(false)
    expect(fast?.reason).toContain('supported predicates')
  })

  test('observe status is never described as blocking', () => {
    expect(guardStatusDetail(connected)).toContain('observation only')
    expect(guardStatusDetail(connected)).toContain('not a blocking')
    expect(guardStatusLabel(connected)).toBe('Guard connected · revision 4/4')
  })
})
