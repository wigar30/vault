<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue'

defineProps<{
  title: string
  description: string
  confirmLabel: string
  busy?: boolean
}>()

const emit = defineEmits<{
  confirm: []
  cancel: []
}>()

function onKeyDown(e: KeyboardEvent): void {
  if (e.key === 'Escape') {
    emit('cancel')
  }
}

onMounted(() => window.addEventListener('keydown', onKeyDown))
onBeforeUnmount(() => window.removeEventListener('keydown', onKeyDown))
</script>

<template>
  <div
    class="fixed inset-0 z-[60] flex items-center justify-center px-4 bg-scrim vault-fixed-safe"
    @click.self="emit('cancel')"
  >
    <div
      role="alertdialog"
      aria-modal="true"
      :aria-label="title"
      class="w-full max-w-[440px] rounded-[16px] bg-surface text-on-surface border border-outline-variant p-6 shadow-lg"
    >
      <h2 class="text-title-md text-on-surface mb-2">{{ title }}</h2>
      <p class="text-body-md text-on-surface-variant mb-6">{{ description }}</p>

      <div class="flex flex-col gap-2.5">
        <button
          type="button"
          :disabled="busy"
          class="w-full h-11 rounded-[10px] bg-error text-on-error text-body-md font-medium hover:opacity-90 active:scale-[0.99] transition-all disabled:opacity-50"
          @click="emit('confirm')"
        >
          {{ busy ? 'Deleting...' : confirmLabel }}
        </button>

        <button
          type="button"
          :disabled="busy"
          class="w-full h-11 rounded-[10px] bg-secondary-container text-on-secondary-container text-body-md font-medium hover:bg-surface-container-high transition-colors disabled:opacity-50"
          @click="emit('cancel')"
        >
          Cancel
        </button>
      </div>
    </div>
  </div>
</template>
