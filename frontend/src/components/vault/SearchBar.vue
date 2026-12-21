<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'

const model = defineModel<string>({ default: '' })

defineProps<{
  matchingApps: number
  matchingGroups: number
}>()
</script>

<template>
  <div class="mb-7">
    <div class="relative flex items-center w-full rounded-[10px] bg-surface-container-low border border-outline-variant focus-within:border-primary transition-colors">
      <span class="pl-3.5 text-on-surface-variant shrink-0 flex items-center">
        <VaultIcon name="search" :size="18" />
      </span>
      <input
        v-model="model"
        type="text"
        autocomplete="off"
        autocorrect="off"
        autocapitalize="off"
        spellcheck="false"
        placeholder="Search email, app, or PIN..."
        aria-label="Search email, app, or PIN"
        class="w-full h-11 px-2.5 bg-transparent text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none"
      />
      <button
        v-if="model"
        type="button"
        aria-label="Clear search"
        class="inline-flex items-center justify-center w-9 h-9 mr-1 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors"
        @click="model = ''"
      >
        <VaultIcon name="close" :size="18" />
      </button>
    </div>

    <p v-if="model.trim()" class="text-label-sm text-on-surface-variant mt-2 px-1 tabular-nums">
      {{ matchingApps }} matching {{ matchingApps === 1 ? 'app' : 'apps' }} across
      {{ matchingGroups }} {{ matchingGroups === 1 ? 'group' : 'groups' }}
    </p>
  </div>
</template>
