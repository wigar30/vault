<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useVaultClipboard } from '@/composables/useVaultClipboard'
import type { ApplicationEntity } from '@/services/sync/syncEngine'

defineProps<{
  app: ApplicationEntity
  editMode: boolean
}>()

const emit = defineEmits<{
  edit: [app: ApplicationEntity]
  requestDelete: [app: ApplicationEntity]
}>()

const { copyText } = useVaultClipboard()
</script>

<template>
  <div class="py-3">
    <div class="flex items-center justify-between gap-3 mb-1.5">
      <h3 class="text-body-lg text-on-surface font-medium truncate">
        {{ app.appName }}
      </h3>
      <div v-if="editMode" class="flex items-center gap-1 shrink-0">
        <button
          type="button"
          :aria-label="`Edit ${app.appName}`"
          class="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors duration-100"
          @click="emit('edit', app)"
        >
          <VaultIcon name="edit" :size="18" />
        </button>
        <button
          type="button"
          :aria-label="`Delete ${app.appName}`"
          class="inline-flex items-center justify-center w-8 h-8 rounded-full text-error hover:bg-error-container transition-colors duration-100"
          @click="emit('requestDelete', app)"
        >
          <VaultIcon name="close" :size="18" />
        </button>
      </div>
    </div>

    <div class="flex flex-col gap-1.5">
      <!-- Zero masking once unlocked: password displayed directly in plaintext -->
      <div
        v-if="app.password"
        class="flex items-center justify-between gap-3 rounded-[6px] -mx-1.5 px-1.5 py-1 transition-colors duration-100"
        :class="!editMode ? 'hover:bg-surface-container-low cursor-pointer' : ''"
        @click="!editMode && copyText(app.password, 'Copied')"
      >
        <span class="text-label-md text-on-surface-variant shrink-0">Password</span>
        <div class="flex items-center gap-2 min-w-0">
          <span class="text-credential-value text-on-surface truncate select-all">
            {{ app.password }}
          </span>
          <VaultIcon
            v-if="!editMode"
            name="content_copy"
            :size="16"
            class="text-on-surface-variant"
          />
        </div>
      </div>

      <!-- Custom PIN rows (0..N), plaintext + tabular-nums -->
      <div
        v-for="pin in app.pins"
        :key="pin.id"
        class="flex items-center justify-between gap-3 rounded-[6px] -mx-1.5 px-1.5 py-1 transition-colors duration-100"
        :class="!editMode ? 'hover:bg-surface-container-low cursor-pointer' : ''"
        @click="!editMode && copyText(pin.value, 'Copied')"
      >
        <span class="text-label-md text-on-surface-variant truncate">{{ pin.label || 'PIN' }}</span>
        <div class="flex items-center gap-2 shrink-0">
          <span class="text-pin-value text-on-surface select-all">{{ pin.value }}</span>
          <VaultIcon
            v-if="!editMode"
            name="content_copy"
            :size="16"
            class="text-on-surface-variant"
          />
        </div>
      </div>
    </div>
  </div>
</template>
