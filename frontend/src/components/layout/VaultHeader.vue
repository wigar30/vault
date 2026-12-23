<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useThemeStore } from '@/stores/theme'

defineProps<{
  editMode: boolean
}>()

const emit = defineEmits<{
  toggleEdit: []
  openHistory: []
  openPinAction: []
}>()

const theme = useThemeStore()
</script>

<template>
  <header class="flex items-center justify-between mb-5 pt-1">
    <h1 class="text-headline-lg text-on-surface select-none flex items-center gap-2.5">
      <VaultIcon v-if="!editMode" name="vault_logo" :size="28" class="text-on-surface" />
      <span>{{ editMode ? 'Edit Mode' : 'Vault' }}</span>
    </h1>

    <div v-if="!editMode" class="flex items-center gap-1">
      <button
        type="button"
        aria-label="Toggle dark mode"
        class="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
        @click="theme.toggle()"
      >
        <VaultIcon :name="theme.isDark ? 'light_mode' : 'dark_mode'" :size="20" />
      </button>

      <button
        type="button"
        aria-label="Change history"
        class="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
        @click="emit('openHistory')"
      >
        <VaultIcon name="history" :size="20" />
      </button>

      <button
        type="button"
        aria-label="Change PIN"
        class="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
        @click="emit('openPinAction')"
      >
        <VaultIcon name="key" :size="20" />
      </button>

      <button
        type="button"
        class="px-2.5 py-1.5 rounded-[10px] text-label-md font-medium text-on-surface hover:bg-surface-container transition-colors duration-100"
        @click="emit('toggleEdit')"
      >
        Edit
      </button>
    </div>

    <div v-else class="flex items-center">
      <button
        type="button"
        class="px-3 py-1.5 rounded-[10px] text-label-md font-medium text-on-surface hover:bg-surface-container transition-colors duration-100"
        @click="emit('toggleEdit')"
      >
        Done
      </button>
    </div>
  </header>
</template>
