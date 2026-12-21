import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import DeleteConfirmSheet from '@/components/sheets/DeleteConfirmSheet.vue'
import CredentialFormSheet from '@/components/sheets/CredentialFormSheet.vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import ApplicationItem from '@/components/vault/ApplicationItem.vue'
import { AUTO_LOCK_MS } from '@/composables/useAutoLock'
import { useThemeStore } from '@/stores/theme'
import { useToastStore } from '@/stores/toast'

describe('Vault UI & Security Invariants', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
  })

  it('enforces fixed 5-minute AUTO_LOCK_MS constant', () => {
    expect(AUTO_LOCK_MS).toBe(300_000)
  })

  it('displays plaintext password and custom PINs with zero masking or reveal toggle', async () => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    })

    const wrapper = mount(ApplicationItem, {
      props: {
        editMode: false,
        app: {
          id: 'app-1',
          parentId: 'grp-1',
          appName: 'Gmail',
          password: 'k9!mP#4vQz2x',
          pins: [
            { id: 'pin-1', label: 'PIN Gmail', value: '123456' },
            { id: 'pin-2', label: 'PIN Recovery', value: '884920' },
          ],
          sortOrder: '000000',
          version: 1n,
          syncVersion: 1n,
          isDeleted: false,
          updatedAtUnix: 1n,
        },
      },
    })

    const html = wrapper.html()
    expect(html).toContain('k9!mP#4vQz2x')
    expect(html).toContain('123456')
    expect(html).toContain('884920')
    expect(html).not.toContain('visibility_off')
    expect(html).not.toContain('••••')

    await wrapper.find('.text-credential-value').trigger('click')
    await Promise.resolve()
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('k9!mP#4vQz2x')
    expect(useToastStore().visible).toBe(true)
    expect(useToastStore().message).toBe('Copied')
  })

  it('uses type="text" (zero masking) in CredentialFormSheet password field', () => {
    const wrapper = mount(CredentialFormSheet, {
      props: {
        existingIdentities: ['test@mail.com'],
        initialIdentity: 'test@mail.com',
      },
    })

    const pwInput = wrapper.find('#cred-password')
    expect(pwInput.attributes('type')).toBe('text')
    expect(pwInput.attributes('autocomplete')).toBe('off')
    expect(wrapper.findAll('input[type="password"]')).toHaveLength(0)
  })

  it('renders DeleteConfirmSheet as alertdialog with destructive confirm button', async () => {
    const wrapper = mount(DeleteConfirmSheet, {
      props: {
        title: 'Delete Gmail?',
        description: 'Permanent deletion.',
        confirmLabel: 'Delete Application',
      },
    })

    const dialog = wrapper.find('[role="alertdialog"]')
    expect(dialog.exists()).toBe(true)
    expect(dialog.text()).toContain('Delete Gmail?')
    await wrapper.find('button').trigger('click')
    expect(wrapper.emitted('confirm')).toHaveLength(1)
  })

  it('persists ONLY vault_theme in localStorage', () => {
    const theme = useThemeStore()
    theme.setDark(true)
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(Object.keys(localStorage)).toEqual(['vault_theme'])
    expect(localStorage.getItem('vault_theme')).toBe('dark')
  })

  it('renders downloaded local SVG icons via VaultIcon without material-symbols font or inline SVG paths', () => {
    const wrapper = mount(VaultIcon, {
      props: { name: 'lock', size: 20 },
    })
    expect(wrapper.attributes('data-icon')).toBe('lock')
    expect(wrapper.html()).not.toContain('material-symbols-outlined')
    expect(wrapper.find('svg').exists()).toBe(false)
    expect(wrapper.attributes('style')).toContain('mask-image')
  })
})
