<script setup lang="ts">
import { computed, ref } from 'vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useSessionStore } from '@/stores/session'
import { useThemeStore } from '@/stores/theme'

const session = useSessionStore()
const theme = useThemeStore()

const recoveryInput = ref('')
const serverUrlInput = ref(session.serverUrl)

const canUsePasskey = computed(
  () => session.webAuthnPrfSupported && session.passkeyHints.length > 0,
)

async function handleUnlock(): Promise<void> {
  if (session.isNative && !session.isLocalOnlyMode) {
    session.updateServerUrl(serverUrlInput.value)
  }
  if (!recoveryInput.value.trim()) return
  const ok = await session.unlockWithRecoveryKey(recoveryInput.value)
  if (ok) {
    recoveryInput.value = ''
  }
}

async function handlePasskey(): Promise<void> {
  await session.unlockWithPasskey()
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
        <h1 class="text-headline-md text-on-surface mb-2">Unlock Vault</h1>
        <p class="text-body-md text-on-surface-variant mb-6">
          {{
            canUsePasskey
              ? 'Use your enrolled passkey or enter your 256-bit Recovery Key.'
              : 'Enter your 256-bit Recovery Key to decrypt this session.'
          }}
        </p>

        <button
          v-if="canUsePasskey"
          type="button"
          :disabled="session.busy"
          class="w-full h-12 rounded-[10px] bg-primary text-on-primary text-body-md font-medium inline-flex items-center justify-center gap-2 hover:opacity-90 transition-all disabled:opacity-50 mb-5"
          @click="handlePasskey"
        >
          <VaultIcon name="passkey" :size="20" />
          Unlock with Passkey
        </button>

        <div v-if="canUsePasskey" class="flex items-center gap-3 mb-5">
          <div class="flex-1 h-px bg-outline-variant" />
          <span class="text-label-sm text-on-surface-variant">or use Recovery Key</span>
          <div class="flex-1 h-px bg-outline-variant" />
        </div>

        <form class="flex flex-col gap-4" @submit.prevent="handleUnlock">
          <div v-if="session.isNative && !session.isLocalOnlyMode" class="flex flex-col gap-1.5">
            <label for="unlock-server-url" class="text-label-md text-on-surface-variant">
              Server URL (HTTPS)
            </label>
            <input
              id="unlock-server-url"
              v-model="serverUrlInput"
              type="url"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              placeholder="https://vault.example.com"
              class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
            />
          </div>

          <div class="flex flex-col gap-1.5">
            <label for="recovery-key-input" class="text-label-md text-on-surface-variant">
              Recovery Key
            </label>
            <textarea
              id="recovery-key-input"
              v-model="recoveryInput"
              rows="2"
              autocomplete="off"
              autocapitalize="characters"
              spellcheck="false"
              placeholder="XXXX-XXXX-XXXX-..."
              class="w-full px-3.5 py-2.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-credential-value text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary resize-none"
            />
          </div>

          <p v-if="session.errorMessage" class="text-label-sm text-error" role="alert">
            {{ session.errorMessage }}
          </p>

          <button
            type="submit"
            :disabled="session.busy || !recoveryInput.trim()"
            class="w-full h-12 rounded-[10px] text-body-md font-medium transition-all disabled:opacity-50"
            :class="
              canUsePasskey
                ? 'bg-secondary-container text-on-secondary-container hover:bg-surface-container-high'
                : 'bg-primary text-on-primary hover:opacity-90'
            "
          >
            {{ session.busy ? 'Unlocking...' : 'Unlock' }}
          </button>
        </form>

        <div v-if="session.hasPin" class="mt-5 text-center">
          <button
            type="button"
            class="text-label-md text-on-surface-variant hover:text-on-surface transition-colors duration-100"
            @click="session.switchToPinLock()"
          >
            Unlock with 6-digit PIN
          </button>
        </div>

        <div v-if="session.isNative && !session.isLocalOnlyMode && !session.isBootstrapped" class="mt-4 text-center">
          <button
            type="button"
            class="text-label-md text-on-surface-variant hover:text-on-surface transition-colors duration-100"
            @click="session.openNativeSetup()"
          >
            Back to setup options
          </button>
        </div>

        <p class="text-label-sm text-on-surface-variant text-center mt-6">
          {{
            session.isNative
              ? 'Encrypted on this device. Keys remain in RAM only while unlocked.'
              : 'Keys remain in RAM only. Closing this tab locks Vault immediately.'
          }}
        </p>
      </section>
    </main>
  </div>
</template>
