import { ref } from 'vue'

// 标准页码分页状态机：页码、每页条数与总数，供多个列表页复用。
// fetchPage(page, pageSize) 负责真正的数据加载：成功时返回含 total 的页对象，
// 失败时返回空值。加载失败不改写分页状态；并发翻页时仅应用最新一次请求，
// 防止慢响应覆盖新页码的数据。
export function usePagination(fetchPage, { pageSize = 25 } = {}) {
  const currentPage = ref(1)
  const currentPageSize = ref(pageSize)
  const total = ref(0)
  let requestSeq = 0

  async function loadPage(page, size) {
    const targetPage = Math.max(1, Number(page) || 1)
    const targetSize = Math.max(1, Number(size) || currentPageSize.value)
    const seq = ++requestSeq
    const result = await fetchPage(targetPage, targetSize)
    if (seq !== requestSeq || !result) return
    currentPage.value = targetPage
    currentPageSize.value = targetSize
    total.value = result.total || 0
  }

  // 首屏与筛选条件变化：回到第一页
  async function reload() {
    await loadPage(1, currentPageSize.value)
  }

  return { currentPage, currentPageSize, total, loadPage, reload }
}
