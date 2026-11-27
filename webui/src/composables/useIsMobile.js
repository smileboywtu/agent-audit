import { onBeforeUnmount, onMounted, ref } from 'vue'

// 全站唯一移动端断点：与 styles/layout.css 的 768px 保持一致。
export function useIsMobile(maxWidth = 768) {
  const query = `(max-width: ${maxWidth}px)`
  const media = window.matchMedia(query)
  const isMobile = ref(media.matches)

  function onChange(event) {
    isMobile.value = event.matches
  }

  onMounted(() => media.addEventListener('change', onChange))
  onBeforeUnmount(() => media.removeEventListener('change', onChange))

  return isMobile
}
