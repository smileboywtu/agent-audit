<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import FilterBar from './components/FilterBar.vue'
import TraceTable from './components/TraceTable.vue'
import ReviewTable from './components/ReviewTable.vue'
import AppPagination from './components/AppPagination.vue'
import { usePagination } from './composables/usePagination.js'
import { t } from './i18n/index.js'

const props = defineProps({
  navigate: { type: Function, required: true },
  view: { type: String, default: '' }
})

const query = new URLSearchParams(window.location.search)
const initialView = props.view || query.get('view')
const activeTab = ref(initialView === 'risk' ? 'risk' : initialView === 'teacher' ? 'teacher' : 'all')
const period = ref(query.get('period') || '24h')
const ingress = ref(query.get('ingress') || '')
const decisionFilter = ref(query.get('view') === 'risk' ? 'block' : '')
const verdictFilter = ref('')
const traceIdFilter = ref('')
const ingressOptions = ref([])

const pageCopy = computed(() => {
  if (activeTab.value === 'risk') return { title: t('traces.riskTitle'), description: t('traces.riskDescription') }
  if (activeTab.value === 'teacher') return { title: t('traces.teacherTitle'), description: t('traces.teacherDescription') }
  return { title: t('traces.allTitle'), description: t('traces.allDescription') }
})

const data = ref({ items: [] })
const loading = ref(true)
const error = ref('')

const spans = {
  '1h': 3600e3,
  '3h': 3 * 3600e3,
  '24h': 24 * 3600e3,
  '7d': 7 * 86400e3,
  '30d': 30 * 86400e3
}

const from = computed(() => {
  const duration = spans[period.value] || spans['24h']
  return new Date(Date.now() - duration).toISOString()
})

// trace_id 模糊搜索时不带时间窗（后端自动放宽到 366 天），避免旧记录被默认 24h 挡住。
function applyWindowAndTrace(q) {
  if (traceIdFilter.value.trim()) {
    q.set('trace_id', traceIdFilter.value.trim())
  } else {
    q.set('from', from.value)
    q.set('until', new Date().toISOString())
  }
}

async function loadIngressOptions() {
  try {
    const res = await fetch('/v2/ingress-points', { cache: 'no-store' })
    if (!res.ok) return
    const body = await res.json()
    ingressOptions.value = (body.ingress_points || []).map(item => ({ agent: item.agent_type, app: item.app_key }))
  } catch {
    // 选项拉取失败时退化为手输文本框，不阻塞列表
  }
}

// 教师复核列表：'miss' 映射为 allow + confirmed_risk 组合过滤，其余直接传 verdict。
function applyTeacherVerdict(q) {
  if (verdictFilter.value === 'miss') {
    q.set('verdict', 'confirmed_risk')
    q.set('decision', 'allow')
  } else if (verdictFilter.value) {
    q.set('verdict', verdictFilter.value)
  }
}

function applyIngress(q) {
  if (ingress.value.trim()) {
    const parts = ingress.value.trim().split('/')
    if (parts.length === 2) {
      q.set('agent', parts[0].trim())
      q.set('app', parts[1].trim())
    } else {
      q.set('agent', ingress.value.trim())
    }
  }
}

async function loadTeacherReview(page, pageSize) {
  loading.value = true
  error.value = ''
  const q = new URLSearchParams({
    page: String(Math.max(1, page || 1)),
    limit: String(Math.max(1, pageSize || 25))
  })
  applyWindowAndTrace(q)
  applyTeacherVerdict(q)
  applyIngress(q)
  try {
    const res = await fetch(`/v2/reviews/reviewed?${q}`, { cache: 'no-store' })
    if (!res.ok) throw new Error(t('traces.loadTeacherFailed'))
    data.value = await res.json()
    return data.value
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('traces.loadTeacherFailed')
    return null
  } finally {
    loading.value = false
  }
}

async function loadTraces(page, pageSize) {
  loading.value = true
  error.value = ''
  const q = new URLSearchParams({
    page: String(Math.max(1, page || 1)),
    limit: String(Math.max(1, pageSize || 25))
  })

  applyWindowAndTrace(q)

  // 如果处于“机器高风险”Tab，强制 decision=block
  if (activeTab.value === 'risk') {
    q.set('decision', 'block')
  } else if (decisionFilter.value) {
    q.set('decision', decisionFilter.value)
  }

  applyIngress(q)

  try {
    const res = await fetch(`/v2/traces?${q}`, { cache: 'no-store' })
    if (!res.ok) throw new Error(t('traces.loadTracesFailed'))
    data.value = await res.json()
    return data.value
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('traces.loadTracesFailed')
    return null
  } finally {
    loading.value = false
  }
}

function loadData(page, pageSize) {
  return activeTab.value === 'teacher'
    ? loadTeacherReview(page, pageSize)
    : loadTraces(page, pageSize)
}

const { currentPage, currentPageSize, total, loadPage, reload } = usePagination(loadData)

// 二级视图切换由侧边栏菜单驱动：URL view 参数变化时同步内部状态并重载。
watch(() => props.view, (newView) => {
  const targetTab = newView === 'risk' ? 'risk' : newView === 'teacher' ? 'teacher' : 'all'
  if (activeTab.value !== targetTab) {
    activeTab.value = targetTab
    decisionFilter.value = targetTab === 'risk' ? 'block' : ''
    reload()
  }
})

function handleSearch() {
  reload()
}

function handleReset() {
  period.value = '24h'
  ingress.value = ''
  verdictFilter.value = ''
  traceIdFilter.value = ''
  decisionFilter.value = activeTab.value === 'risk' ? 'block' : ''
  reload()
}

function handleRefresh() {
  loadPage(currentPage.value, currentPageSize.value)
}

watch([period], () => {
  reload()
})

onMounted(() => {
  loadIngressOptions()
  reload()
})
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h1>{{ pageCopy.title }}</h1>
        <p>{{ pageCopy.description }}</p>
      </div>
    </div>
    <!-- 抽离后的通用条件筛选栏组件 -->
    <FilterBar
      v-model:period="period"
      v-model:ingress="ingress"
      v-model:decision="decisionFilter"
      v-model:verdict="verdictFilter"
      v-model:trace-id="traceIdFilter"
      :show-decision="activeTab === 'all'"
      :show-verdict="activeTab === 'teacher'"
      :show-trace-id="true"
      collapsible
      :ingress-options="ingressOptions"
      :loading="loading"
      @search="handleSearch"
      @reset="handleReset"
      @refresh="handleRefresh"
    />

    <!-- 错误警告提示 -->
    <el-alert
      v-if="error"
      type="error"
      :title="error"
      show-icon
      :closable="false"
      class="u-mb-4"
    />

    <!-- 教师复核表格：二审结论 + 引擎判定对照，漏报行高亮 -->
    <ReviewTable
      v-if="activeTab === 'teacher'"
      :items="data.items"
      :loading="loading"
      :empty-text="t('table.emptyReviews')"
      @view-detail="id => navigate(`/traces/${id}`)"
    />

    <!-- 审核明细表格与标准页码分页组件 -->
    <TraceTable
      v-else
      :items="data.items"
      :loading="loading"
      :empty-text="activeTab === 'risk' ? t('traces.emptyRisk') : t('table.emptyTraces')"
      @view-detail="id => navigate(`/traces/${id}`)"
    />

    <AppPagination
      v-model:page="currentPage"
      v-model:page-size="currentPageSize"
      :total="total"
      :loading="loading"
      @change="loadPage"
    />
  </div>
</template>
