<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useToastStore } from '@/stores/toast'

const toast = useToastStore()
</script>

<template>
  <div
    v-if="toast.visible"
    role="status"
    aria-live="polite"
    class="fixed vault-toast-anchor left-1/2 -translate-x-1/2 z-[90] inline-flex items-center gap-1.5 rounded-full bg-inverse-surface text-inverse-on-surface px-4 py-2 shadow-sm animate-toast-in pointer-events-none"
  >
    <VaultIcon name="check" :size="16" />
    <span class="text-label-md font-medium whitespace-nowrap">{{ toast.message }}</span>
  </div>
</template>
