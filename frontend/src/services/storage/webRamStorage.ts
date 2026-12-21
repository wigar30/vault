import type { StorageAdapter } from '../crypto/types'

const THEME_STORAGE_KEY = 'vault_theme'

export class WebRamStorageAdapter implements StorageAdapter {
  readonly mode = 'web-ram' as const

  getThemePreference(): 'light' | 'dark' | null {
    try {
      const value = window.localStorage.getItem(THEME_STORAGE_KEY)
      return value === 'light' || value === 'dark' ? value : null
    } catch {
      return null
    }
  }

  setThemePreference(theme: 'light' | 'dark'): void {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme)
    } catch {
      // Ignore storage quota/privacy mode errors.
    }
  }

  async clearAllLocal(): Promise<void> {
    // Web RAM mode never persists secrets in browser storage.
    // Non-sensitive theme preference is intentionally preserved.
  }
}
