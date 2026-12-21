<script setup lang="ts">
import type { SyncConflictEntity } from '@/services/sync/syncEngine'
import BaseBottomSheet from './BaseBottomSheet.vue'

defineProps<{
  conflicts: SyncConflictEntity[]
  duplicateCount: number
}>()

const emit = defineEmits<{
  close: []
  resolve: [conflictId: string, choice: 'mine' | 'server']
  mergeDuplicates: []
}>()

function labelForPayload(payload: unknown): string {
  if (!payload || typeof payload !== 'object') return 'Unavailable'
  const p = payload as Record<string, unknown>
  if (typeof p.app_name === 'string') return p.app_name
  if (typeof p.identity === 'string') return p.identity
  if (typeof p.title === 'string') return p.title
  return 'Record'
}
</script>

<template>
  <BaseBottomSheet title="Sync Conflicts" subtitle="Choose which version to keep" @close="emit('close')">
    <div v-if="duplicateCount > 0" class="rounded-[12px] bg-surface-container-low border border-outline-variant p-4 mb-4">
      <p class="text-body-md text-on-surface mb-2">
        {{ duplicateCount }} duplicate identity {{ duplicateCount === 1 ? 'group' : 'groups' }} detected.
      </p>
      <button
        type="button"
        class="h-9 px-4 rounded-[10px] bg-primary text-on-primary text-label-md font-medium hover:opacity-90"
        @click="emit('mergeDuplicates')"
      >
        Merge Duplicate Groups
      </button>
    </div>

    <div v-if="conflicts.length === 0 && duplicateCount === 0" class="py-10 text-center">
      <p class="text-body-md text-on-surface-variant">All records are in sync.</p>
    </div>

    <div v-else class="flex flex-col gap-4">
      <div
        v-for="c in conflicts"
        :key="c.id"
        class="rounded-[12px] border border-outline-variant p-4 flex flex-col gap-3"
      >
        <div>
          <p class="text-body-md font-medium text-on-surface">
            {{ labelForPayload(c.localMutation.payload) }}
          </p>
          <p class="text-label-sm text-on-surface-variant">
            {{ c.recordType }} · Expected v{{ c.expectedVersion }}
          </p>
        </div>

        <div class="grid grid-cols-2 gap-2">
          <button
            type="button"
            class="h-10 rounded-[10px] bg-primary text-on-primary text-label-md font-medium hover:opacity-90"
            @click="emit('resolve', c.id, 'mine')"
          >
            Keep Mine
          </button>
          <button
            type="button"
            class="h-10 rounded-[10px] bg-secondary-container text-on-secondary-container text-label-md font-medium hover:bg-surface-container-high"
            @click="emit('resolve', c.id, 'server')"
          >
            Use Server
          </button>
        </div>
      </div>
    </div>
  </BaseBottomSheet>
</template>
