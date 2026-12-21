<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'

const emit = defineEmits<{
  addFirst: []
}>()
</script>

<template>
  <section class="flex-1 flex flex-col items-center justify-center text-center py-20 px-4">
    <p class="text-title-md text-on-surface mb-2">No credentials saved yet</p>
    <p class="text-body-md text-on-surface-variant max-w-[280px] mb-6">
      Group your apps, passwords, and PINs by email or username.
    </p>
    <button
      type="button"
      class="inline-flex items-center gap-1.5 h-11 px-5 rounded-[10px] bg-primary text-on-primary text-body-md font-medium hover:opacity-90 active:scale-[0.99] transition-all"
      @click="emit('addFirst')"
    >
      <VaultIcon name="add" :size="18" />
      Add First Credential
    </button>
  </section>
</template>
