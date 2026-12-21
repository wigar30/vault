import { App as CapacitorApp, type AppState } from '@capacitor/app'
import type { PluginListenerHandle } from '@capacitor/core'
import { onBeforeUnmount, onMounted, watch } from 'vue'
import { isCapacitorNative } from '@/services/platform/nativeBridge'
import { useSessionStore } from '@/stores/session'

// Non-negotiable security invariant: fixed 5-minute inactivity auto-lock (NO UI setting).
export const AUTO_LOCK_MS = 300_000
const CHECK_INTERVAL_MS = 15_000

const ACTIVITY_EVENTS: Array<keyof WindowEventMap> = [
  'pointerdown',
  'keydown',
  'input',
  'scroll',
  'touchstart',
]

export function useAutoLock(onBackButton?: () => boolean): void {
  const session = useSessionStore()
  let lastActivityAt = Date.now()
  let intervalId: ReturnType<typeof setInterval> | null = null
  const capHandles: PluginListenerHandle[] = []

  function recordActivity(): void {
    if (session.phase === 'unlocked') {
      lastActivityAt = Date.now()
    }
  }

  // Reset idle clock whenever session transitions into 'unlocked' (e.g. after PIN unlock).
  watch(
    () => session.phase,
    (nextPhase) => {
      if (nextPhase === 'unlocked') {
        lastActivityAt = Date.now()
      }
    },
    { immediate: true },
  )

  function checkWallClockExpiry(): void {
    if (session.phase !== 'unlocked') return
    if (Date.now() - lastActivityAt >= AUTO_LOCK_MS) {
      void session.lockSession()
    }
  }

  function handleVisibilityChange(): void {
    if (document.visibilityState === 'visible') {
      checkWallClockExpiry()
    }
  }

  function handlePageClose(): void {
    // On Capacitor Android APK, cold-start PIN uses Android Keystore so we keep the hardware wrapper.
    if (isCapacitorNative()) return
    if (
      session.phase === 'unlocked' ||
      session.phase === 'pin-lock' ||
      session.phase === 'pin-setup' ||
      session.phase === 'passkey-offer'
    ) {
      void session.hardLogoutAndWipe(true)
    }
  }

  onMounted(async () => {
    lastActivityAt = Date.now()
    for (const evt of ACTIVITY_EVENTS) {
      window.addEventListener(evt, recordActivity, { passive: true })
    }
    window.addEventListener('focus', checkWallClockExpiry)
    document.addEventListener('visibilitychange', handleVisibilityChange)
    window.addEventListener('pagehide', handlePageClose)
    window.addEventListener('beforeunload', handlePageClose)
    intervalId = setInterval(checkWallClockExpiry, CHECK_INTERVAL_MS)

    if (isCapacitorNative()) {
      try {
        const stateHandle = await CapacitorApp.addListener('appStateChange', (state: AppState) => {
          if (state.isActive) {
            checkWallClockExpiry()
          }
        })
        capHandles.push(stateHandle)

        const backHandle = await CapacitorApp.addListener('backButton', ({ canGoBack }) => {
          if (onBackButton && onBackButton()) {
            return
          }
          if (!canGoBack) {
            void CapacitorApp.minimizeApp()
          }
        })
        capHandles.push(backHandle)
      } catch {
        // Ignore plugin listener errors outside Android runtime.
      }
    }
  })

  onBeforeUnmount(() => {
    for (const evt of ACTIVITY_EVENTS) {
      window.removeEventListener(evt, recordActivity)
    }
    window.removeEventListener('focus', checkWallClockExpiry)
    document.removeEventListener('visibilitychange', handleVisibilityChange)
    window.removeEventListener('pagehide', handlePageClose)
    window.removeEventListener('beforeunload', handlePageClose)
    if (intervalId) {
      clearInterval(intervalId)
      intervalId = null
    }
    for (const h of capHandles) {
      void h.remove()
    }
    capHandles.length = 0
  })
}
