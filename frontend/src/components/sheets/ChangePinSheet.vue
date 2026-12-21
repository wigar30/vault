<script setup lang="ts">
import { computed, ref } from 'vue'
import PinDots from '@/components/auth/PinDots.vue'
import PinNumpad from '@/components/auth/PinNumpad.vue'
import { useKeyboardNumpad } from '@/composables/useKeyboardNumpad'
import { useSessionStore } from '@/stores/session'
import BaseBottomSheet from './BaseBottomSheet.vue'

const emit = defineEmits<{
  close: []
}>()

const session = useSessionStore()
const step = ref<1 | 2 | 3>(1)
const newPin = ref('')
const digits = ref('')
const isError = ref(false)
const shaking = ref(false)
const errorText = ref('')
const busy = ref(false)

const title = computed(() => {
  if (step.value === 1) return 'Enter Current PIN'
  if (step.value === 2) return 'New PIN'
  return 'Confirm New PIN'
})

const subtitle = computed(() => `Step ${step.value} of 3`)
const enabled = computed(() => !busy.value)

function triggerError(msg: string, resetStep?: 2): void {
  isError.value = true
  shaking.value = true
  errorText.value = msg
  setTimeout(() => {
    shaking.value = false
  }, 320)
  setTimeout(() => {
    digits.value = ''
    isError.value = false
    if (resetStep) {
      newPin.value = ''
      step.value = resetStep
    }
  }, 400)
}

async function handleDigit(d: string): Promise<void> {
  if (busy.value || digits.value.length >= 6) return
  isError.value = false
  errorText.value = ''
  digits.value += d

  if (digits.value.length === 6) {
    if (step.value === 1) {
      busy.value = true
      const ok = await session.verifyCurrentPin(digits.value)
      busy.value = false
      if (session.phase !== 'unlocked') {
        // Wiped after 5 failures -> redirect handled by session store.
        emit('close')
        return
      }
      if (!ok) {
        triggerError('Incorrect PIN. Try again')
        return
      }
      digits.value = ''
      step.value = 2
      return
    }

    if (step.value === 2) {
      newPin.value = digits.value
      setTimeout(() => {
        digits.value = ''
        step.value = 3
      }, 120)
      return
    }

    if (digits.value !== newPin.value) {
      triggerError('PINs do not match. Try again.', 2)
      return
    }

    busy.value = true
    const updated = await session.changeSessionPin(digits.value)
    busy.value = false
    if (updated) {
      emit('close')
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
  onEscape: () => emit('close'),
})
</script>

<template>
  <BaseBottomSheet :title="title" :subtitle="subtitle" @close="emit('close')">
    <div class="flex flex-col items-center gap-5 py-2">
      <PinDots :count="digits.length" :is-error="isError" :shaking="shaking" />

      <p class="text-label-sm min-h-[18px] text-error" role="alert">
        {{ errorText }}
      </p>

      <PinNumpad
        :disabled="busy"
        @digit="handleDigit"
        @backspace="handleBackspace"
      />

      <p class="text-label-sm text-on-surface-variant text-center">
        5-minute inactivity auto-lock remains unchanged.
      </p>
    </div>
  </BaseBottomSheet>
</template>
