<script setup lang="ts">
import type { HistoryEntity } from '@/services/sync/syncEngine'
import BaseBottomSheet from './BaseBottomSheet.vue'

defineProps<{
  entries: HistoryEntity[]
}>()

const emit = defineEmits<{
  close: []
  requestClear: []
}>()

function formatTime(unixSec: number): string {
  const d = new Date(unixSec * 1000)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  return `${hh}:${mm}`
}
</script>

<template>
  <BaseBottomSheet
    title="Change History"
    :subtitle="`${entries.length} ${entries.length === 1 ? 'recent change' : 'recent changes'}`"
    @close="emit('close')"
  >
    <template #header-action>
      <button
        v-if="entries.length > 0"
        type="button"
        class="px-2.5 py-1 rounded-[6px] text-label-md text-error hover:bg-error-container transition-colors"
        @click="emit('requestClear')"
      >
        Clear
      </button>
    </template>

    <div v-if="entries.length === 0" class="py-12 text-center">
      <p class="text-body-md text-on-surface-variant">No changes recorded yet</p>
    </div>

    <ul v-else class="divide-y divide-outline-variant">
      <li
        v-for="item in entries"
        :key="item.id"
        class="py-3 flex items-start justify-between gap-3"
      >
        <div class="min-w-0 flex flex-col gap-0.5">
          <div class="flex items-center gap-2 min-w-0">
            <span
              v-if="item.destructive"
              class="text-label-sm text-error shrink-0"
            >
              {{ item.action }}
            </span>
            <span class="text-body-md text-on-surface truncate">{{ item.title }}</span>
          </div>
          <span v-if="item.detail" class="text-label-sm text-on-surface-variant truncate">
            {{ item.detail }}
          </span>
        </div>

        <span class="text-label-sm text-on-surface-variant tabular-nums shrink-0 pt-0.5">
          {{ formatTime(item.timestampUnix) }}
        </span>
      </li>
    </ul>
  </BaseBottomSheet>
</template>
