import { defineStore } from 'pinia'
import { ref } from 'vue'

export const useToastStore = defineStore('toast', () => {
  const visible = ref(false)
  const message = ref('')
  let timer: ReturnType<typeof setTimeout> | null = null

  function show(text: string, durationMs = 1500): void {
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
    message.value = text
    visible.value = true
    timer = setTimeout(() => {
      visible.value = false
      timer = null
    }, durationMs)
  }

  function hide(): void {
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
    visible.value = false
  }

  return { visible, message, show, hide }
})
