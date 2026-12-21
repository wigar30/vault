import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, nextTick } from 'vue'
import { useAutoLock } from '@/composables/useAutoLock'
import { useSessionStore } from '@/stores/session'

describe('useAutoLock', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('resets lastActivityAt after unlocking from pin-lock so it does not immediately re-lock', async () => {
    const session = useSessionStore()
    session.phase = 'unlocked'
    const lockSpy = vi.spyOn(session, 'lockSession').mockImplementation(async () => {
      session.phase = 'pin-lock'
    })

    const TestHost = defineComponent({
      setup() {
        useAutoLock()
        return () => null
      },
    })

    const wrapper = mount(TestHost)

    // 1. Trigger 5-minute inactivity auto-lock
    await vi.advanceTimersByTimeAsync(305_000)
    expect(lockSpy).toHaveBeenCalledTimes(1)
    expect(session.phase).toBe('pin-lock')

    // 2. Stay locked, then unlock via PIN
    await vi.advanceTimersByTimeAsync(60_000)
    session.phase = 'unlocked'
    await nextTick()

    // 3. Advance past 2 interval ticks and trigger focus — must NOT re-lock immediately
    await vi.advanceTimersByTimeAsync(30_000)
    window.dispatchEvent(new Event('focus'))
    expect(lockSpy).toHaveBeenCalledTimes(1)
    expect(session.phase).toBe('unlocked')

    // 4. Advance remaining time past 5 minutes idle since unlock — must lock again
    await vi.advanceTimersByTimeAsync(285_000)
    expect(lockSpy).toHaveBeenCalledTimes(2)
    expect(session.phase).toBe('pin-lock')

    wrapper.unmount()
  })
})
