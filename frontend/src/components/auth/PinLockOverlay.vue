<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useKeyboardNumpad } from '@/composables/useKeyboardNumpad'
import { useSessionStore } from '@/stores/session'
import { useThemeStore } from '@/stores/theme'
import PinDots from './PinDots.vue'
import PinNumpad from './PinNumpad.vue'

const session = useSessionStore()
const theme = useThemeStore()

const digits = ref('')
const isError = ref(false)
const shaking = ref(false)
const errorText = ref('')
const submitting = ref(false)

const numpadEnabled = computed(() => session.phase === 'pin-lock' && !submitting.value)

async function handleDigit(d: string): Promise<void> {
  if (submitting.value || digits.value.length >= 6) return
  if (Date.now() < session.pinLockoutUntil) {
    errorText.value = 'Wait a moment before trying again.'
    return
  }
  isError.value = false
  errorText.value = ''
  digits.value += d
  if (digits.value.length === 6) {
    submitting.value = true
    const pinAttempt = digits.value
    const result = await session.unlockSessionWithPin(pinAttempt)
    submitting.value = false
    if (result === 'ok' || result === 'wiped') {
      digits.value = ''
      return
    }
    isError.value = true
    shaking.value = true
    errorText.value =
      result === 'backoff'
        ? 'Wait a moment before trying again.'
        : session.pinRemainingAttempts > 0
          ? `Incorrect PIN. ${session.pinRemainingAttempts} ${session.pinRemainingAttempts === 1 ? 'attempt' : 'attempts'} remaining.`
          : 'Incorrect PIN. Try again'
    setTimeout(() => {
      shaking.value = false
    }, 320)
    setTimeout(() => {
      digits.value = ''
      isError.value = false
    }, 400)
  }
}

function handleBackspace(): void {
  if (submitting.value || digits.value.length === 0) return
  digits.value = digits.value.slice(0, -1)
}

async function handleBiometric(): Promise<void> {
  if (submitting.value || !session.isNative || !session.biometricEnabled) return
  submitting.value = true
  isError.value = false
  errorText.value = ''
  const result = await session.unlockWithBiometric()
  submitting.value = false
  if (result === 'ok' || result === 'cancelled') {
    return
  }
  if (result === 'invalidated') {
    isError.value = true
    errorText.value = 'Biometrics changed on device. Unlock with PIN to re-enable.'
    return
  }
  isError.value = true
  errorText.value = 'Biometric unlock failed. Use your PIN.'
}

onMounted(() => {
  if (session.isNative && session.biometricEnabled) {
    void handleBiometric()
  }
})

useKeyboardNumpad({
  enabled: numpadEnabled,
  onDigit: (d) => void handleDigit(d),
  onBackspace: handleBackspace,
})
</script>

<template>
  <div class="fixed inset-0 z-50 bg-surface text-on-surface flex flex-col vault-fixed-safe">
    <div class="max-w-[480px] w-full mx-auto flex-1 flex flex-col px-page-margin py-6">
      <header class="flex justify-end">
        <button
          type="button"
          aria-label="Toggle dark mode"
          class="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
          @click="theme.toggle()"
        >
          <VaultIcon :name="theme.isDark ? 'light_mode' : 'dark_mode'" :size="20" />
        </button>
      </header>

      <section class="flex-1 flex flex-col items-center justify-center text-center">
        <VaultIcon name="vault_logo" :size="36" class="text-on-surface mb-4" />
        <h1 class="text-headline-md text-on-surface mb-2">Enter PIN</h1>
        <p class="text-label-md text-on-surface-variant mb-6">Vault</p>

        <PinDots :count="digits.length" :is-error="isError" :shaking="shaking" class="mb-3" />

        <p class="text-label-sm min-h-[18px] text-error" role="alert">
          {{ errorText }}
        </p>
      </section>

      <section class="pb-6 flex flex-col items-center gap-6">
        <PinNumpad
          :disabled="submitting"
          :show-biometric="session.isNative && session.biometricEnabled"
          @digit="handleDigit"
          @backspace="handleBackspace"
          @biometric="handleBiometric"
        />

        <button
          type="button"
          class="text-label-md text-on-surface-variant hover:text-on-surface transition-colors duration-100"
          @click="session.switchToRecoveryUnlock()"
        >
          {{ session.isNative ? 'Use Recovery Key' : 'Use Passkey / Recovery Key' }}
        </button>
      </section>
    </div>
  </div>
</template>
