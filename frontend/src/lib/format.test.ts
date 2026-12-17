import { describe, expect, it } from 'vitest'
import { ago, compact, duration, isOpen, techniqueUrl } from './format'

describe('format helpers', () => {
  const now = Date.parse('2026-12-17T12:00:00Z')

  it('renders relative times', () => {
    expect(ago('2026-12-17T11:59:50Z', now)).toBe('10s ago')
    expect(ago('2026-12-17T11:55:00Z', now)).toBe('5m ago')
    expect(ago('2026-12-17T09:00:00Z', now)).toBe('3h ago')
    expect(ago('2026-12-10T12:00:00Z', now)).toBe('7d ago')
    expect(ago('2026-12-17T12:00:10Z', now)).toBe('0s ago')
  })

  it('formats rule windows', () => {
    expect(duration(300)).toBe('5 min')
    expect(duration(3600)).toBe('1h')
    expect(duration(45)).toBe('45s')
  })

  it('links sub-techniques to MITRE ATT&CK', () => {
    expect(techniqueUrl('T1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/')
    expect(techniqueUrl('T1078')).toBe('https://attack.mitre.org/techniques/T1078/')
  })

  it('knows which statuses are open', () => {
    expect(isOpen('new')).toBe(true)
    expect(isOpen('investigating')).toBe(true)
    expect(isOpen('closed_false_positive')).toBe(false)
    expect(compact(12_400)).toBe('12.4K')
  })
})
