<script setup lang="ts">
defineProps<{
  count: number
  isError?: boolean
  shaking?: boolean
}>()
</script>

<template>
  <div
    class="flex items-center justify-center gap-4"
    :class="{ 'animate-shake': shaking }"
    role="status"
    :aria-label="`${count} of 6 digits entered`"
  >
    <span
      v-for="i in 6"
      :key="i"
      class="w-3 h-3 rounded-full transition-colors duration-100"
      :class="[
        isError
          ? 'bg-error border border-error'
          : i <= count
            ? 'bg-primary border border-primary'
            : 'bg-transparent border border-outline',
      ]"
    />
  </div>
</template>
