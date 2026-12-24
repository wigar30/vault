import { beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({
  native: false,
  impact: vi.fn(async () => {}),
}))

vi.mock('@capacitor/core', () => ({
  Capacitor: {
    isNativePlatform: () => state.native,
  },
  registerPlugin: () => ({}),
}))

vi.mock('@capacitor/haptics', () => ({
  Haptics: {
    impact: (opts: unknown) => state.impact(opts),
  },
  ImpactStyle: { Light: 'LIGHT' },
}))

import { getApiBaseUrl, isCapacitorNative, setApiBaseUrl, triggerLightHaptic } from '../nativeBridge'

describe('nativeBridge', () => {
  beforeEach(() => {
    state.native = false
    state.impact = vi.fn(async () => {})
    window.localStorage.clear()
  })

  it('no-ops on web platform', async () => {
    expect(isCapacitorNative()).toBe(false)
    await triggerLightHaptic()
    expect(state.impact).not.toHaveBeenCalled()
    setApiBaseUrl('https://vault.example.com/')
    expect(getApiBaseUrl()).toBe('')
  })

  it('handles haptics and api base url persistence on native platform', async () => {
    state.native = true
    expect(isCapacitorNative()).toBe(true)

    await triggerLightHaptic()
    expect(state.impact).toHaveBeenCalledTimes(1)

    state.impact.mockRejectedValueOnce(new Error('no actuator'))
    await expect(triggerLightHaptic()).resolves.toBeUndefined()

    setApiBaseUrl('  https://vault.example.com///  ')
    expect(getApiBaseUrl()).toBe('https://vault.example.com')

    setApiBaseUrl('   ')
    expect(getApiBaseUrl()).toBe('')

    // Storage errors swallowed cleanly
    const origGet = Storage.prototype.getItem
    const origSet = Storage.prototype.setItem
    Storage.prototype.getItem = () => {
      throw new Error('denied')
    }
    Storage.prototype.setItem = () => {
      throw new Error('denied')
    }
    try {
      expect(getApiBaseUrl()).toBe('')
      expect(() => setApiBaseUrl('https://x.com')).not.toThrow()
    } finally {
      Storage.prototype.getItem = origGet
      Storage.prototype.setItem = origSet
    }
  })
})
