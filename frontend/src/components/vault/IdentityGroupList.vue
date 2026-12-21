<script setup lang="ts">
import { ref } from 'vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import { useVaultClipboard } from '@/composables/useVaultClipboard'
import type { ApplicationEntity } from '@/services/sync/syncEngine'
import type { HydratedGroup } from '@/stores/vault'
import ApplicationItem from './ApplicationItem.vue'

const props = defineProps<{
  groups: HydratedGroup[]
  editMode: boolean
  reorderMode: boolean
  showSyncToggle?: boolean
  disabledSyncGroupIds?: string[]
}>()

const emit = defineEmits<{
  editIdentity: [group: HydratedGroup]
  deleteGroup: [group: HydratedGroup]
  toggleGroupSync: [groupId: string]
  addAppToGroup: [identity: string]
  editApp: [app: ApplicationEntity, identity: string]
  deleteApp: [app: ApplicationEntity]
  reorderGroups: [orderedIds: string[]]
}>()

const { copyText } = useVaultClipboard()
const draggedIdx = ref<number | null>(null)
const dragOverIdx = ref<number | null>(null)

function moveGroup(fromIdx: number, toIdx: number): void {
  if (fromIdx === toIdx || toIdx < 0 || toIdx >= props.groups.length) return
  const ids = props.groups.map((g) => g.id)
  const [moved] = ids.splice(fromIdx, 1)
  if (!moved) return
  ids.splice(toIdx, 0, moved)
  emit('reorderGroups', ids)
}

function onDragStart(idx: number, e: DragEvent): void {
  draggedIdx.value = idx
  if (e.dataTransfer) {
    e.dataTransfer.effectAllowed = 'move'
    e.dataTransfer.setData('text/plain', String(idx))
  }
}

function onDragOver(idx: number, e: DragEvent): void {
  if (draggedIdx.value === null) return
  e.preventDefault()
  dragOverIdx.value = idx
}

function onDrop(idx: number, e: DragEvent): void {
  e.preventDefault()
  const from = draggedIdx.value
  draggedIdx.value = null
  dragOverIdx.value = null
  if (from !== null && from !== idx) {
    moveGroup(from, idx)
  }
}

function onDragEnd(): void {
  draggedIdx.value = null
  dragOverIdx.value = null
}
</script>

<template>
  <!-- Auto-collapse Reorder Groups State -->
  <div v-if="reorderMode" class="flex flex-col">
    <p class="text-label-sm text-on-surface-variant mb-4">
      Apps collapsed. Drag a handle or use arrows to reorder identity groups.
    </p>

    <div class="divide-y divide-outline-variant border-y border-outline-variant">
      <div
        v-for="(group, idx) in groups"
        :key="group.id"
        draggable="true"
        class="flex items-center justify-between gap-3 py-3.5 px-2 transition-all duration-100 rounded-[6px]"
        :class="[
          draggedIdx === idx ? 'bg-surface-container-high shadow-sm opacity-90' : 'bg-surface',
          dragOverIdx === idx && draggedIdx !== idx ? 'bg-surface-container' : '',
        ]"
        @dragstart="onDragStart(idx, $event)"
        @dragover="onDragOver(idx, $event)"
        @drop="onDrop(idx, $event)"
        @dragend="onDragEnd"
      >
        <div class="flex items-center gap-3 min-w-0">
          <VaultIcon
            name="drag_handle"
            :size="20"
            class="text-on-surface-variant cursor-grab active:cursor-grabbing"
          />
          <span class="text-body-md text-on-surface truncate">{{ group.identity }}</span>
        </div>

        <div class="flex items-center gap-1 shrink-0">
          <span class="text-label-sm text-on-surface-variant tabular-nums mr-1">
            {{ group.apps.length }} {{ group.apps.length === 1 ? 'app' : 'apps' }}
          </span>
          <button
            type="button"
            aria-label="Move group up"
            :disabled="idx === 0"
            class="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface disabled:opacity-30 transition-colors"
            @click="moveGroup(idx, idx - 1)"
          >
            <VaultIcon name="arrow_upward" :size="18" />
          </button>
          <button
            type="button"
            aria-label="Move group down"
            :disabled="idx === groups.length - 1"
            class="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface disabled:opacity-30 transition-colors"
            @click="moveGroup(idx, idx + 1)"
          >
            <VaultIcon name="arrow_downward" :size="18" />
          </button>
        </div>
      </div>
    </div>
  </div>

  <!-- Normal View Mode & Edit Mode (Always-Expanded 3-level hierarchy) -->
  <div v-else class="flex flex-col gap-group-gap">
    <section
      v-for="group in groups"
      :key="group.id"
      class="flex flex-col"
    >
      <!-- Level 1: Identity Group Header + 1px hairline divider -->
      <div class="flex items-center justify-between gap-2 pb-2 border-b border-outline-variant">
        <div
          class="flex items-center gap-2 min-w-0"
          :class="!editMode ? 'cursor-pointer hover:opacity-80 transition-opacity' : ''"
          @click="!editMode && copyText(group.identity, 'Copied')"
        >
          <VaultIcon
            v-if="editMode"
            name="drag_handle"
            :size="18"
            class="text-on-surface-variant"
          />
          <span class="text-label-md text-on-surface-variant truncate select-all">
            {{ group.identity }}
          </span>
        </div>

        <div v-if="editMode" class="flex items-center gap-0.5 shrink-0">
          <button
            v-if="showSyncToggle"
            type="button"
            :aria-label="`Toggle sync for ${group.identity}`"
            :title="disabledSyncGroupIds?.includes(group.id) ? 'Local only (sync off)' : 'Synced to server'"
            class="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors"
            @click="emit('toggleGroupSync', group.id)"
          >
            <VaultIcon
              :name="disabledSyncGroupIds?.includes(group.id) ? 'cloud_off' : 'cloud_sync'"
              :size="18"
            />
          </button>
          <button
            type="button"
            :aria-label="`Edit ${group.identity}`"
            class="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors"
            @click="emit('editIdentity', group)"
          >
            <VaultIcon name="edit" :size="18" />
          </button>
          <button
            type="button"
            :aria-label="`Delete ${group.identity}`"
            class="inline-flex items-center justify-center w-8 h-8 rounded-full text-error hover:bg-error-container transition-colors"
            @click="emit('deleteGroup', group)"
          >
            <VaultIcon name="close" :size="18" />
          </button>
        </div>
      </div>

      <!-- Level 2 & 3: Always-expanded applications -->
      <div class="divide-y divide-outline-variant/60">
        <ApplicationItem
          v-for="app in group.apps"
          :key="app.id"
          :app="app"
          :edit-mode="editMode"
          @edit="emit('editApp', app, group.identity)"
          @request-delete="emit('deleteApp', app)"
        />
      </div>

      <button
        v-if="editMode"
        type="button"
        class="self-start inline-flex items-center gap-1 mt-2 py-1 text-label-md text-on-surface-variant hover:text-on-surface transition-colors"
        @click="emit('addAppToGroup', group.identity)"
      >
        <VaultIcon name="add" :size="16" />
        Add app to this group
      </button>
    </section>
  </div>
</template>
