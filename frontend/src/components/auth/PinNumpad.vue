<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'

defineProps<{
  disabled?: boolean
  showBiometric?: boolean
}>()

const emit = defineEmits<{
  digit: [value: string]
  backspace: []
  biometric: []
}>()

const rows = [
  ['1', '2', '3'],
  ['4', '5', '6'],
  ['7', '8', '9'],
]
</script>

<template>
  <div class="w-full max-w-[296px] mx-auto grid grid-cols-3 gap-y-4 gap-x-6 select-none">
    <template v-for="(row, rIdx) in rows" :key="rIdx">
      <button
        v-for="d in row"
        :key="d"
        type="button"
        :disabled="disabled"
        class="h-16 w-16 mx-auto rounded-full flex items-center justify-center text-numpad-key text-on-surface hover:bg-surface-container active:bg-surface-container-high transition-colors duration-100 disabled:opacity-40"
        @click="emit('digit', d)"
      >
        {{ d }}
      </button>
    </template>

    <button
      v-if="showBiometric"
      type="button"
      aria-label="Unlock with Biometrics"
      :disabled="disabled"
      class="h-16 w-16 mx-auto rounded-full flex items-center justify-center text-on-surface-variant hover:bg-surface-container active:bg-surface-container-high transition-colors duration-100 disabled:opacity-40"
      @click="emit('biometric')"
    >
      <VaultIcon name="fingerprint" :size="26" />
    </button>
    <div v-else aria-hidden="true" />

    <button
      type="button"
      :disabled="disabled"
      class="h-16 w-16 mx-auto rounded-full flex items-center justify-center text-numpad-key text-on-surface hover:bg-surface-container active:bg-surface-container-high transition-colors duration-100 disabled:opacity-40"
      @click="emit('digit', '0')"
    >
      0
    </button>

    <button
      type="button"
      aria-label="Backspace"
      :disabled="disabled"
      class="h-16 w-16 mx-auto rounded-full flex items-center justify-center text-on-surface-variant hover:bg-surface-container active:bg-surface-container-high transition-colors duration-100 disabled:opacity-40"
      @click="emit('backspace')"
    >
      <VaultIcon name="backspace" :size="24" />
    </button>
  </div>
</template>
