<script setup lang="ts">
import VaultIcon from '@/components/common/VaultIcon.vue'
import { computed, ref } from 'vue'
import type { PinItem } from '@/services/crypto'
import type { ApplicationEntity } from '@/services/sync/syncEngine'
import BaseBottomSheet from './BaseBottomSheet.vue'

const props = defineProps<{
  existingIdentities: string[]
  initialIdentity?: string
  editingApp?: ApplicationEntity | null
  saving?: boolean
}>()

const emit = defineEmits<{
  close: []
  save: [payload: { editingAppId?: string; identity: string; appName: string; password: string; pins: PinItem[] }]
  requestDelete: [app: ApplicationEntity]
}>()

const identity = ref(props.initialIdentity ?? '')
const appName = ref(props.editingApp?.appName ?? '')
const password = ref(props.editingApp?.password ?? '')
const pins = ref<PinItem[]>(
  props.editingApp?.pins
    ? props.editingApp.pins.map((p) => ({ ...p }))
    : [],
)
const errorText = ref('')

const title = computed(() => (props.editingApp ? 'Edit Credential' : 'Add Credential'))

function addPinRow(): void {
  pins.value.push({ id: crypto.randomUUID(), label: '', value: '' })
}

function removePinRow(idx: number): void {
  pins.value.splice(idx, 1)
}

function handleSave(): void {
  errorText.value = ''
  if (!identity.value.trim()) {
    errorText.value = 'Email or username is required.'
    return
  }
  if (!appName.value.trim()) {
    errorText.value = 'Application name is required.'
    return
  }
  emit('save', {
    editingAppId: props.editingApp?.id,
    identity: identity.value,
    appName: appName.value,
    password: password.value,
    pins: pins.value,
  })
}
</script>

<template>
  <BaseBottomSheet :title="title" @close="emit('close')">
    <form id="credential-form" class="flex flex-col gap-4" @submit.prevent="handleSave">
      <div class="flex flex-col gap-1.5">
        <label for="cred-identity" class="text-label-md text-on-surface-variant">
          Email / Username
        </label>
        <input
          id="cred-identity"
          v-model="identity"
          list="vault-identity-options"
          type="text"
          autocomplete="off"
          autocorrect="off"
          autocapitalize="off"
          spellcheck="false"
          placeholder="Select or type email / username"
          class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
        />
        <datalist id="vault-identity-options">
          <option v-for="idOpt in existingIdentities" :key="idOpt" :value="idOpt" />
        </datalist>
      </div>

      <div class="flex flex-col gap-1.5">
        <label for="cred-app-name" class="text-label-md text-on-surface-variant">
          Application Name
        </label>
        <input
          id="cred-app-name"
          v-model="appName"
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="e.g., Gmail, GitHub, BCA Mobile"
          class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
        />
      </div>

      <!-- Zero masking once unlocked: plaintext text input with zero reveal toggle -->
      <div class="flex flex-col gap-1.5">
        <label for="cred-password" class="text-label-md text-on-surface-variant">
          Password (Optional)
        </label>
        <input
          id="cred-password"
          v-model="password"
          type="text"
          autocomplete="off"
          autocorrect="off"
          autocapitalize="off"
          spellcheck="false"
          placeholder="Leave blank if PIN-only"
          class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-credential-value text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
        />
      </div>

      <div class="flex flex-col gap-2.5 pt-1">
        <span class="text-label-md text-on-surface-variant">PINs</span>

        <div
          v-for="(pin, idx) in pins"
          :key="pin.id"
          class="flex items-center gap-2"
        >
          <input
            v-model="pin.label"
            type="text"
            autocomplete="off"
            spellcheck="false"
            placeholder="PIN Label"
            aria-label="PIN label"
            class="flex-1 min-w-0 h-11 px-3 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
          />
          <input
            v-model="pin.value"
            type="text"
            inputmode="numeric"
            autocomplete="off"
            autocorrect="off"
            autocapitalize="off"
            spellcheck="false"
            placeholder="PIN Number"
            aria-label="PIN value"
            class="w-[128px] shrink-0 h-11 px-3 rounded-[10px] bg-surface-container-low border border-outline-variant text-pin-value text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
          />
          <button
            type="button"
            aria-label="Remove PIN"
            class="inline-flex items-center justify-center w-9 h-9 rounded-full text-error hover:bg-error-container shrink-0 transition-colors"
            @click="removePinRow(idx)"
          >
            <VaultIcon name="close" :size="18" />
          </button>
        </div>

        <button
          type="button"
          class="self-start inline-flex items-center gap-1.5 px-3 py-2 rounded-[10px] bg-secondary-container text-on-secondary-container text-label-md hover:bg-surface-container-high transition-colors"
          @click="addPinRow"
        >
          <VaultIcon name="add" :size="16" />
          Add PIN
        </button>
      </div>

      <p v-if="errorText" class="text-label-sm text-error" role="alert">
        {{ errorText }}
      </p>
    </form>

    <template #footer>
      <div class="flex flex-col gap-2.5">
        <button
          type="submit"
          form="credential-form"
          :disabled="saving"
          class="w-full h-12 rounded-[10px] bg-primary text-on-primary text-body-md font-medium hover:opacity-90 active:scale-[0.99] transition-all disabled:opacity-50"
        >
          {{ saving ? 'Saving...' : 'Save' }}
        </button>

        <button
          v-if="editingApp"
          type="button"
          class="w-full h-10 rounded-[10px] text-label-md text-error hover:bg-error-container transition-colors"
          @click="emit('requestDelete', editingApp)"
        >
          Delete Application
        </button>
      </div>
    </template>
  </BaseBottomSheet>
</template>
