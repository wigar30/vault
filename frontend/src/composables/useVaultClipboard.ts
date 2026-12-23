import { isCapacitorNative, triggerLightHaptic, VaultNativeSecurity } from '@/services/platform/nativeBridge'
import { useToastStore } from '@/stores/toast'

// Web: Standard OS Clipboard (no 30-second auto-clear timer).
// Android APK: ClipDescription.EXTRA_IS_SENSITIVE via VaultNativeSecurity + light haptic.
export function useVaultClipboard() {
  const toast = useToastStore()

  async function copyText(value: string, label = 'Copied'): Promise<boolean> {
    if (!value) return false
    try {
      let systemToastShown = false
      if (isCapacitorNative()) {
        const res = await VaultNativeSecurity.copySensitive({ text: value })
        systemToastShown = Boolean(res?.systemToastShown)
        void triggerLightHaptic()
      } else if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(value)
      } else {
        fallbackCopy(value)
      }
      if (!systemToastShown) {
        toast.show(label, 1500)
      }
      return true
    } catch {
      try {
        fallbackCopy(value)
        toast.show(label, 1500)
        return true
      } catch {
        toast.show('Copy failed', 1500)
        return false
      }
    }
  }

  return { copyText }
}

function fallbackCopy(text: string): void {
  const el = document.createElement('textarea')
  el.value = text
  el.setAttribute('readonly', '')
  el.style.position = 'fixed'
  el.style.opacity = '0'
  document.body.appendChild(el)
  el.select()
  document.execCommand('copy')
  document.body.removeChild(el)
}
