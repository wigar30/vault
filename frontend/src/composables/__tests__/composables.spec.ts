import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, ref } from 'vue'
import { useKeyboardNumpad } from '@/composables/useKeyboardNumpad'
import { useToastStore } from '@/stores/toast'

const bridgeState = vi.hoisted(() => ({
  isNative: false,
  systemToastShown: true,
  throwOnCopy: false,
  copySensitive: vi.fn(),
  triggerLightHaptic: vi.fn(async () => {}),
}))

const capState = vi.hoisted(() => ({
  listeners: new Map<string, (payload: unknown) => void>(),
  minimizeApp: vi.fn(async () => {}),
  remove: vi.fn(async () => {}),
}))

vi.mock('@/services/platform/nativeBridge', () => ({
  isCapacitorNative: () => bridgeState.isNative,
  triggerLightHaptic: () => bridgeState.triggerLightHaptic(),
  getApiBaseUrl: () => '',
  setApiBaseUrl: vi.fn(),
  VaultNativeSecurity: {
    copySensitive: (opts: { text: string }) => bridgeState.copySensitive(opts),
    getBiometricStatus: vi.fn(async () => ({ available: false, enrolled: false })),
    wipeBiometricKey: vi.fn(async () => {}),
    hasHardwareKey: vi.fn(async () => ({ exists: false })),
    wipeHardwareKey: vi.fn(async () => {}),
  },
}))

vi.mock('@capacitor/app', () => ({
  App: {
    addListener: vi.fn(async (event: string, cb: (payload: unknown) => void) => {
      capState.listeners.set(event, cb)
      return { remove: capState.remove }
    }),
    minimizeApp: () => capState.minimizeApp(),
  },
}))

import { useAutoLock } from '@/composables/useAutoLock'
import { useVaultClipboard } from '@/composables/useVaultClipboard'
import { useSessionStore } from '@/stores/session'

describe('useKeyboardNumpad', () => {
  it('handles digits, backspace, escape, disabled state, and input targets', () => {
    const enabled = ref(true)
    const digits: string[] = []
    let backspaces = 0
    let escapes = 0

    const Host = defineComponent({
      setup() {
        useKeyboardNumpad({
          enabled,
          onDigit: (d) => digits.push(d),
          onBackspace: () => backspaces++,
          onEscape: () => escapes++,
        })
        return () => null
      },
    })

    const wrapper = mount(Host)

    window.dispatchEvent(new KeyboardEvent('keydown', { key: '5' }))
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Backspace' }))
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(digits).toEqual(['5'])
    expect(backspaces).toBe(1)
    expect(escapes).toBe(1)

    // Ignore keys inside <input> except Escape
    const input = document.createElement('input')
    document.body.appendChild(input)
    input.dispatchEvent(new KeyboardEvent('keydown', { key: '9', bubbles: true }))
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    document.body.removeChild(input)
    expect(digits).toEqual(['5'])
    expect(escapes).toBe(2)

    // Disabled ignores all keys
    enabled.value = false
    window.dispatchEvent(new KeyboardEvent('keydown', { key: '3' }))
    expect(digits).toEqual(['5'])

    wrapper.unmount()
    enabled.value = true
    window.dispatchEvent(new KeyboardEvent('keydown', { key: '1' }))
    expect(digits).toEqual(['5'])
  })
})

describe('useVaultClipboard', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    bridgeState.isNative = false
    bridgeState.systemToastShown = true
    bridgeState.throwOnCopy = false
    bridgeState.copySensitive = vi.fn(async () => {
      if (bridgeState.throwOnCopy) throw new Error('native fail')
      return { systemToastShown: bridgeState.systemToastShown }
    })
    bridgeState.triggerLightHaptic = vi.fn(async () => {})
  })

  it('returns false on empty value', async () => {
    const { copyText } = useVaultClipboard()
    expect(await copyText('')).toBe(false)
  })

  it('skips duplicate white toast on Android 13+ native copy and shows on Android <= 12', async () => {
    bridgeState.isNative = true
    bridgeState.systemToastShown = true
    const { copyText } = useVaultClipboard()
    const toast = useToastStore()

    expect(await copyText('secret-1')).toBe(true)
    expect(bridgeState.copySensitive).toHaveBeenCalledWith({ text: 'secret-1' })
    expect(toast.visible).toBe(false)

    bridgeState.systemToastShown = false
    expect(await copyText('secret-2', 'Copied')).toBe(true)
    expect(toast.visible).toBe(true)
    expect(toast.message).toBe('Copied')
  })

  it('uses web clipboard, fallback execCommand, and handles failure', async () => {
    const toast = useToastStore()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })

    const { copyText } = useVaultClipboard()
    expect(await copyText('web-secret')).toBe(true)
    expect(writeText).toHaveBeenCalledWith('web-secret')
    expect(toast.message).toBe('Copied')

    // Fallback when navigator.clipboard is unavailable
    Object.assign(navigator, { clipboard: undefined })
    document.execCommand = vi.fn(() => true)
    expect(await copyText('fallback-secret')).toBe(true)
    expect(document.execCommand).toHaveBeenCalledWith('copy')

    // Native error falls back to execCommand; execCommand error shows Copy failed
    bridgeState.isNative = true
    bridgeState.throwOnCopy = true
    expect(await copyText('fallback-2')).toBe(true)

    document.execCommand = vi.fn(() => {
      throw new Error('blocked')
    })
    expect(await copyText('fail')).toBe(false)
    expect(toast.message).toBe('Copy failed')
  })
})

describe('useAutoLock native and page lifecycle branches', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
    capState.listeners.clear()
    capState.minimizeApp.mockClear()
    capState.remove.mockClear()
    bridgeState.isNative = false
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('handles web activity, visibilitychange, and pagehide hardLogout', async () => {
    const session = useSessionStore()
    session.phase = 'unlocked'
    const hardLogoutSpy = vi.spyOn(session, 'hardLogoutAndWipe').mockResolvedValue(undefined)
    const lockSpy = vi.spyOn(session, 'lockSession').mockResolvedValue(undefined)

    const Host = defineComponent({
      setup() {
        useAutoLock()
        return () => null
      },
    })
    const wrapper = mount(Host)

    await vi.advanceTimersByTimeAsync(200_000)
    window.dispatchEvent(new Event('pointerdown'))
    await vi.advanceTimersByTimeAsync(200_000)
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true })
    document.dispatchEvent(new Event('visibilitychange'))
    expect(lockSpy).not.toHaveBeenCalled()

    window.dispatchEvent(new Event('pagehide'))
    expect(hardLogoutSpy).toHaveBeenCalledWith(true)
    wrapper.unmount()
  })

  it('handles native appStateChange, backButton, and skips pagehide hardLogout', async () => {
    bridgeState.isNative = true
    const session = useSessionStore()
    session.phase = 'unlocked'
    const hardLogoutSpy = vi.spyOn(session, 'hardLogoutAndWipe').mockResolvedValue(undefined)
    const lockSpy = vi.spyOn(session, 'lockSession').mockResolvedValue(undefined)
    const onBack = vi.fn().mockReturnValueOnce(true).mockReturnValueOnce(false)

    const Host = defineComponent({
      setup() {
        useAutoLock(onBack)
        return () => null
      },
    })
    const wrapper = mount(Host)
    await Promise.resolve()
    await Promise.resolve()

    window.dispatchEvent(new Event('pagehide'))
    expect(hardLogoutSpy).not.toHaveBeenCalled()

    capState.listeners.get('backButton')?.({ canGoBack: false })
    expect(capState.minimizeApp).not.toHaveBeenCalled()
    capState.listeners.get('backButton')?.({ canGoBack: false })
    expect(capState.minimizeApp).toHaveBeenCalledTimes(1)

    await vi.advanceTimersByTimeAsync(310_000)
    capState.listeners.get('appStateChange')?.({ isActive: true })
    expect(lockSpy).toHaveBeenCalled()

    wrapper.unmount()
    expect(capState.remove).toHaveBeenCalled()
  })
})
