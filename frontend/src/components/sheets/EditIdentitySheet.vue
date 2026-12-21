<script setup lang="ts">
import { ref } from 'vue'
import BaseBottomSheet from './BaseBottomSheet.vue'

const props = defineProps<{
  currentIdentity: string
  saving?: boolean
}>()

const emit = defineEmits<{
  close: []
  save: [newIdentity: string]
}>()

const identityInput = ref(props.currentIdentity)
const errorText = ref('')

function handleSave(): void {
  errorText.value = ''
  if (!identityInput.value.trim()) {
    errorText.value = 'Email or username cannot be empty.'
    return
  }
  emit('save', identityInput.value.trim())
}
</script>

<template>
  <BaseBottomSheet title="Edit Email / Username" @close="emit('close')">
    <form id="edit-identity-form" class="flex flex-col gap-3" @submit.prevent="handleSave">
      <label for="edit-identity-input" class="text-label-md text-on-surface-variant">
        Identity Label
      </label>
      <input
        id="edit-identity-input"
        v-model="identityInput"
        type="text"
        autocomplete="off"
        autocorrect="off"
        autocapitalize="off"
        spellcheck="false"
        class="w-full h-11 px-3.5 rounded-[10px] bg-surface-container-low border border-outline-variant text-body-md text-on-surface focus:outline-none focus:border-primary"
      />
      <p v-if="errorText" class="text-label-sm text-error" role="alert">
        {{ errorText }}
      </p>
    </form>

    <template #footer>
      <button
        type="submit"
        form="edit-identity-form"
        :disabled="saving"
        class="w-full h-12 rounded-[10px] bg-primary text-on-primary text-body-md font-medium hover:opacity-90 active:scale-[0.99] transition-all disabled:opacity-50"
      >
        {{ saving ? 'Saving...' : 'Save' }}
      </button>
    </template>
  </BaseBottomSheet>
</template>
