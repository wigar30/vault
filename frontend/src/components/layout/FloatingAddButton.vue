<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'

const emit = defineEmits<{
  click: []
}>()
</script>

<template>
  <div class="fixed inset-x-0 vault-fab-anchor z-30 pointer-events-none">
    <div class="max-w-[480px] mx-auto px-page-margin flex justify-end">
      <button
        type="button"
        aria-label="Add credential"
        class="pointer-events-auto inline-flex items-center justify-center w-14 h-14 rounded-full bg-primary text-on-primary shadow-md hover:opacity-90 active:scale-95 transition-all duration-100"
        @click="emit('click')"
      >
        <VaultIcon name="add" :size="26" />
      </button>
    </div>
  </div>
</template>
