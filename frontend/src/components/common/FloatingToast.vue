<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useToastStore } from '@/stores/toast'

const toast = useToastStore()
</script>

<template>
  <div
    v-if="toast.visible"
    class="fixed inset-x-0 vault-toast-anchor z-[90] flex justify-center px-4 pointer-events-none"
  >
    <div
      role="status"
      aria-live="polite"
      class="inline-flex items-center gap-1.5 rounded-full bg-inverse-surface text-inverse-on-surface px-4 py-2 shadow-sm animate-toast-in"
    >
      <VaultIcon name="check" :size="16" />
      <span class="text-label-md font-medium whitespace-nowrap">{{ toast.message }}</span>
    </div>
  </div>
</template>
