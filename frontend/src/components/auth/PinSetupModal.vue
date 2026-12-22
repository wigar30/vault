<script setup lang="ts">
import { computed, ref } from 'vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useKeyboardNumpad } from '@/composables/useKeyboardNumpad'
import { useSessionStore } from '@/stores/session'
import PinDots from './PinDots.vue'
import PinNumpad from './PinNumpad.vue'

const props = defineProps<{
  asModal?: boolean
}>()

const emit = defineEmits<{
  done: []
  cancel: []
}>()

const session = useSessionStore()

const step = ref<1 | 2>(1)
const firstPin = ref('')
const digits = ref('')
const isError = ref(false)
const shaking = ref(false)
const errorText = ref('')
const busy = ref(false)

const enabled = computed(() => !busy.value)

async function handleDigit(d: string): Promise<void> {
  if (busy.value || digits.value.length >= 6) return
  isError.value = false
  errorText.value = ''
  digits.value += d

  if (digits.value.length === 6) {
    if (step.value === 1) {
      firstPin.value = digits.value
      setTimeout(() => {
        digits.value = ''
        step.value = 2
      }, 120)
      return
    }

    if (digits.value !== firstPin.value) {
      isError.value = true
      shaking.value = true
      errorText.value = 'PINs do not match. Try again.'
      setTimeout(() => {
        shaking.value = false
      }, 320)
      setTimeout(() => {
        digits.value = ''
        firstPin.value = ''
        isError.value = false
        step.value = 1
      }, 450)
      return
    }

    busy.value = true
    const ok = await session.setupSessionPin(digits.value)
    busy.value = false
    digits.value = ''
    firstPin.value = ''
    if (ok) {
      emit('done')
    } else {
      errorText.value = session.errorMessage || 'Unable to set PIN.'
      step.value = 1
    }
  }
}

function handleBackspace(): void {
  if (busy.value || digits.value.length === 0) return
  digits.value = digits.value.slice(0, -1)
}

useKeyboardNumpad({
  enabled,
  onDigit: (d) => void handleDigit(d),
  onBackspace: handleBackspace,
  onEscape: props.asModal ? () => emit('cancel') : undefined,
})
</script>

<template>
  <div class="fixed inset-0 z-50 bg-surface text-on-surface flex flex-col vault-fixed-safe">
    <div class="max-w-[480px] w-full mx-auto flex-1 flex flex-col px-page-margin py-6">
      <header v-if="asModal" class="flex justify-end">
        <button
          type="button"
          aria-label="Close"
          class="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
          @click="emit('cancel')"
        >
          <VaultIcon name="close" :size="20" />
        </button>
      </header>

      <section class="flex-1 flex flex-col items-center justify-center text-center">
        <h1 class="text-headline-md text-on-surface mb-2">
          {{ step === 1 ? 'Create Security PIN (1/2)' : 'Confirm Security PIN (2/2)' }}
        </h1>
        <p class="text-body-md text-on-surface-variant max-w-[300px] mb-6">
          {{
            step === 1
              ? 'Enter a 6-digit numeric PIN for quick in-session unlock.'
              : 'Re-enter your 6-digit PIN to confirm.'
          }}
        </p>

        <PinDots :count="digits.length" :is-error="isError" :shaking="shaking" class="mb-3" />

        <p class="text-label-sm min-h-[18px] text-error" role="alert">
          {{ errorText }}
        </p>
      </section>

      <section class="pb-6 flex flex-col items-center gap-6">
        <PinNumpad
          :disabled="busy"
          @digit="handleDigit"
          @backspace="handleBackspace"
        />

        <p class="text-label-sm text-on-surface-variant text-center">
          Auto-locks automatically after 5 minutes of inactivity.
        </p>
      </section>
    </div>
  </div>
</template>
