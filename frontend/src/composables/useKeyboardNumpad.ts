import { onBeforeUnmount, onMounted, type Ref } from 'vue'

export function useKeyboardNumpad(options: {
  enabled: Ref<boolean>
  onDigit: (digit: string) => void
  onBackspace: () => void
  onEscape?: () => void
}): void {
  function onKeyDown(e: KeyboardEvent): void {
    if (!options.enabled.value) return
    const target = e.target as HTMLElement | null
    if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable)) {
      if (e.key === 'Escape' && options.onEscape) options.onEscape()
      return
    }
    if (/^[0-9]$/.test(e.key)) {
      e.preventDefault()
      options.onDigit(e.key)
    } else if (e.key === 'Backspace') {
      e.preventDefault()
      options.onBackspace()
    } else if (e.key === 'Escape' && options.onEscape) {
      e.preventDefault()
      options.onEscape()
    }
  }

  onMounted(() => window.addEventListener('keydown', onKeyDown))
  onBeforeUnmount(() => window.removeEventListener('keydown', onKeyDown))
}
