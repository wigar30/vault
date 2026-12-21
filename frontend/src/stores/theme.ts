import { defineStore } from 'pinia'
import { ref } from 'vue'
import { WebRamStorageAdapter } from '@/services/storage/webRamStorage'

const storage = new WebRamStorageAdapter()

export const useThemeStore = defineStore('theme', () => {
  const isDark = ref(false)

  function applyDom(): void {
    if (typeof document !== 'undefined') {
      document.documentElement.classList.toggle('dark', isDark.value)
    }
  }

  function init(): void {
    const saved = storage.getThemePreference()
    if (saved) {
      isDark.value = saved === 'dark'
    } else if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      isDark.value = window.matchMedia('(prefers-color-scheme: dark)').matches
    }
    applyDom()
  }

  function toggle(): void {
    isDark.value = !isDark.value
    storage.setThemePreference(isDark.value ? 'dark' : 'light')
    applyDom()
  }

  function setDark(val: boolean): void {
    isDark.value = val
    storage.setThemePreference(val ? 'dark' : 'light')
    applyDom()
  }

  return { isDark, init, toggle, setDark }
})
