<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useVaultClipboard } from '@/composables/useVaultClipboard'
import { generateRecoveryKey } from '@/services/crypto'
import { useSessionStore } from '@/stores/session'
import { useThemeStore } from '@/stores/theme'

const session = useSessionStore()
const theme = useThemeStore()
const { copyText } = useVaultClipboard()

const recoveryKey = ref('')
const confirmedSaved = ref(false)
const bootstrapToken = ref('')
const serverUrlInput = ref(session.serverUrl)
const localError = ref('')
const isLocalMode = computed(() => session.isNative && session.isLocalOnlyMode)

function regenerate(): void {
  const generated = generateRecoveryKey()
  recoveryKey.value = generated.formatted
  confirmedSaved.value = false
  localError.value = ''
}

onMounted(() => {
  regenerate()
})

async function handleCreate(): Promise<void> {
  localError.value = ''
  if (!confirmedSaved.value) {
    localError.value = 'Please confirm you saved your Recovery Key.'
    return
  }
  if (isLocalMode.value) {
    await session.bootstrapLocalVault(recoveryKey.value)
    return
  }
  if (session.isNative) {
    session.updateServerUrl(serverUrlInput.value)
  }
  if (!bootstrapToken.value.trim()) {
    localError.value = 'Setup bootstrap token is required.'
    return
  }
  await session.bootstrapVault(recoveryKey.value, bootstrapToken.value)
}
</script>

<template>
  <div class="min-h-screen bg-surface text-on-surface flex flex-col">
    <main class="max-w-[480px] w-full mx-auto flex-1 flex flex-col px-page-margin py-8">
      <header class="flex items-center justify-between mb-8">
        <span class="text-headline-lg text-on-surface inline-flex items-center gap-2.5">
          <VaultIcon name="vault_logo" :size="28" class="text-on-surface" />
          <span>Vault</span>
        </span>
        <button
          type="button"
          aria-label="Toggle dark mode"
          class="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
          @click="theme.toggle()"
        >
          <VaultIcon :name="theme.isDark ? 'light_mode' : 'dark_mode'" :size="20" />
        </button>
      </header>

      <section class="flex-1 flex flex-col justify-center">
        <h1 class="text-headline-md text-on-surface mb-2">
          {{ isLocalMode ? 'Create Local Vault' : 'Initialize Vault' }}
        </h1>
        <p class="text-body-md text-on-surface-variant mb-6">
          {{
            isLocalMode
              ? 'Save this generated 256-bit Recovery Key offline. Your credentials stay encrypted locally on this device.'
              : 'Save this generated 256-bit Recovery Key offline. It is the master fallback to unlock your encrypted Vault.'
          }}
        </p>

        <div class="rounded-[12px] bg-surface-container-low border border-outline-variant p-4 mb-4">
          <div class="flex items-center justify-between mb-2">
            <span class="text-label-sm text-on-surface-variant">Recovery Key (256-bit Base32)</span>
            <div class="flex items-center gap-1">
              <button
                type="button"
                class="inline-flex items-center gap-1 px-2 py-1 rounded-[6px] text-label-sm text-on-surface hover:bg-surface-container transition-colors"
                @click="copyText(recoveryKey, 'Copied')"
              >
                <VaultIcon name="content_copy" :size="16" />
                Copy
              </button>
              <button
                type="button"
                aria-label="Generate new key"
                class="inline-flex items-center justify-center w-7 h-7 rounded-[6px] text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors"
                @click="regenerate"
              >
                <VaultIcon name="refresh" :size="16" />
              </button>
            </div>
          </div>
          <p
            data-testid="recovery-key-display"
            class="text-credential-value text-on-surface break-all select-all leading-6"
          >
            {{ recoveryKey }}
          </p>
        </div>

        <label class="flex items-start gap-2.5 mb-5 cursor-pointer select-none">
          <input
            v-model="confirmedSaved"
            type="checkbox"
            class="mt-0.5 h-4 w-4 rounded border-outline accent-primary"
          />
          <span class="text-body-md text-on-surface">I have saved my Recovery Key</span>
        </label>

        <div v-if="session.isNative && !isLocalMode" class="flex flex-col gap-1.5 mb-4">
          <label for="bootstrap-server-url" class="text-label-md text-on-surface-variant">
            Server URL (HTTPS)
          </label>
          <input
            id="bootstrap-server-url"
            v-model="serverUrlInput"
            type="url"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            placeholder="https://vault.example.com"
            class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
          />
        </div>

        <div v-if="!isLocalMode" class="flex flex-col gap-1.5 mb-5">
          <label for="bootstrap-token-input" class="text-label-md text-on-surface-variant">
            Setup Bootstrap Token
          </label>
          <input
            id="bootstrap-token-input"
            v-model="bootstrapToken"
            type="text"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            placeholder="Paste VAULT_BOOTSTRAP_TOKEN"
            class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
          />
        </div>

        <p v-if="localError || session.errorMessage" class="text-label-sm text-error mb-4" role="alert">
          {{ localError || session.errorMessage }}
        </p>

        <button
          type="button"
          :disabled="session.busy"
          class="w-full h-12 rounded-[10px] bg-primary text-on-primary text-body-md font-medium hover:opacity-90 active:scale-[0.99] transition-all disabled:opacity-50"
          @click="handleCreate"
        >
          {{
            session.busy
              ? 'Creating Vault...'
              : isLocalMode
                ? 'Create Local Vault'
                : 'Create Vault'
          }}
        </button>

        <div v-if="session.isNative" class="mt-4 text-center">
          <button
            type="button"
            class="text-label-md text-on-surface-variant hover:text-on-surface transition-colors duration-100"
            @click="session.openNativeSetup()"
          >
            Back to setup options
          </button>
        </div>

        <p class="text-label-sm text-on-surface-variant text-center mt-5">
          Recovery Key cannot be reset. Losing it means permanent data loss.
        </p>
      </section>
    </main>
  </div>
</template>
