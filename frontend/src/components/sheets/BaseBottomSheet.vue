<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'
import { onBeforeUnmount, onMounted } from 'vue'

defineProps<{
  title: string
  subtitle?: string
}>()

const emit = defineEmits<{
  close: []
}>()

function onKeyDown(e: KeyboardEvent): void {
  if (e.key === 'Escape') {
    emit('close')
  }
}

onMounted(() => window.addEventListener('keydown', onKeyDown))
onBeforeUnmount(() => window.removeEventListener('keydown', onKeyDown))
</script>

<template>
  <div
    class="fixed inset-0 z-40 flex items-end justify-center bg-scrim"
    @click.self="emit('close')"
  >
    <div
      role="dialog"
      aria-modal="true"
      :aria-label="title"
      class="w-full max-w-[480px] max-h-[85vh] bg-surface text-on-surface rounded-t-sheet flex flex-col shadow-lg animate-sheet-enter overflow-hidden"
    >
      <div class="pt-3 pb-1 flex justify-center shrink-0">
        <div class="w-10 h-1 rounded-full bg-outline-variant" />
      </div>

      <header class="flex items-start justify-between gap-3 px-page-margin pt-2 pb-4 border-b border-outline-variant shrink-0">
        <div class="min-w-0">
          <h2 class="text-title-md text-on-surface truncate">{{ title }}</h2>
          <p v-if="subtitle" class="text-label-sm text-on-surface-variant mt-0.5">
            {{ subtitle }}
          </p>
        </div>

        <div class="flex items-center gap-1 shrink-0">
          <slot name="header-action" />
          <button
            type="button"
            aria-label="Close"
            class="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors"
            @click="emit('close')"
          >
            <VaultIcon name="close" :size="20" />
          </button>
        </div>
      </header>

      <div
        class="flex-1 overflow-y-auto px-page-margin py-5"
        :class="{ 'vault-sheet-body-safe': !$slots.footer }"
      >
        <slot />
      </div>

      <div v-if="$slots.footer" class="px-page-margin pt-3 vault-sheet-footer border-t border-outline-variant shrink-0">
        <slot name="footer" />
      </div>
    </div>
  </div>
</template>
