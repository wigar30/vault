<script setup lang="ts">
import { computed } from 'vue'

export type VaultIconName =
  | 'add'
  | 'arrow_downward'
  | 'arrow_upward'
  | 'backspace'
  | 'check'
  | 'chevron_right'
  | 'close'
  | 'cloud_off'
  | 'cloud_sync'
  | 'content_copy'
  | 'dark_mode'
  | 'drag_handle'
  | 'edit'
  | 'fingerprint'
  | 'history'
  | 'key'
  | 'light_mode'
  | 'lock'
  | 'passkey'
  | 'refresh'
  | 'search'
  | 'swap_vert'
  | 'vault_logo'

const props = withDefaults(
  defineProps<{
    name: VaultIconName
    size?: number
  }>(),
  { size: 20 },
)

const iconModules = import.meta.glob<string>('@/assets/icons/*.svg', {
  eager: true,
  import: 'default',
})

const iconUrl = computed(() => iconModules[`/src/assets/icons/${props.name}.svg`] ?? '')

const maskStyle = computed(() => ({
  width: `${props.size}px`,
  height: `${props.size}px`,
  maskImage: `url("${iconUrl.value}")`,
  WebkitMaskImage: `url("${iconUrl.value}")`,
  maskRepeat: 'no-repeat',
  WebkitMaskRepeat: 'no-repeat',
  maskPosition: 'center',
  WebkitMaskPosition: 'center',
  maskSize: 'contain',
  WebkitMaskSize: 'contain',
}))
</script>

<template>
  <span
    :data-icon="name"
    aria-hidden="true"
    class="inline-block shrink-0 align-middle bg-current"
    :style="maskStyle"
  />
</template>
