<script setup lang="ts">
import { ref } from 'vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useSessionStore } from '@/stores/session'
import { useThemeStore } from '@/stores/theme'

const session = useSessionStore()
const theme = useThemeStore()

const serverUrlInput = ref(session.serverUrl)

function handleUseOffline(): void {
  session.startLocalOfflineBootstrap()
}

async function handleConnectServer(): Promise<void> {
  await session.connectServerAndDetect(serverUrlInput.value)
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
        <h1 class="text-headline-md text-on-surface mb-2">Welcome to Vault</h1>
        <p class="text-body-md text-on-surface-variant mb-6">
          Start completely offline on this device, or connect an HTTPS Vault server to sync across devices.
        </p>

        <button
          type="button"
          :disabled="session.busy"
          class="w-full h-12 rounded-[10px] bg-primary text-on-primary text-body-md font-medium inline-flex items-center justify-center gap-2 hover:opacity-90 active:scale-[0.99] transition-all disabled:opacity-50"
          @click="handleUseOffline"
        >
          <VaultIcon name="lock" :size="20" />
          Use Offline on This Device
        </button>
        <p class="text-label-sm text-on-surface-variant text-center mt-2.5 mb-6">
          Encrypted locally in SQLite and protected by an Android Keystore 6-digit PIN. No server required.
        </p>

        <div class="flex items-center gap-3 mb-5">
          <div class="flex-1 h-px bg-outline-variant" />
          <span class="text-label-sm text-on-surface-variant">or sync with a server</span>
          <div class="flex-1 h-px bg-outline-variant" />
        </div>

        <form class="flex flex-col gap-4" @submit.prevent="handleConnectServer">
          <div class="flex flex-col gap-1.5">
            <label for="setup-server-url" class="text-label-md text-on-surface-variant">
              Server URL (HTTPS)
            </label>
            <input
              id="setup-server-url"
              v-model="serverUrlInput"
              type="url"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              placeholder="https://vault.example.com"
              class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
            />
          </div>

          <p v-if="session.errorMessage" class="text-label-sm text-error" role="alert">
            {{ session.errorMessage }}
          </p>

          <button
            type="submit"
            :disabled="session.busy || !serverUrlInput.trim()"
            class="w-full h-12 rounded-[10px] bg-secondary-container text-on-secondary-container text-body-md font-medium inline-flex items-center justify-center gap-2 hover:bg-surface-container-high active:scale-[0.99] transition-all disabled:opacity-50"
          >
            <VaultIcon name="cloud_sync" :size="20" />
            {{ session.busy ? 'Connecting...' : 'Connect Server' }}
          </button>
        </form>
      </section>
    </main>
  </div>
</template>
