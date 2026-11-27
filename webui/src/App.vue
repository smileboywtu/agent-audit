<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import AppLayout from './components/AppLayout.vue'
import FilterBar from './components/FilterBar.vue'
import DashboardStats from './components/DashboardStats.vue'
import DashboardTrend from './DashboardTrend.vue'
import TraceList from './TraceList.vue'
import TraceDetail from './TraceDetail.vue'
import PolicyManager from './PolicyManager.vue'
import PolicyMonitor from './PolicyMonitor.vue'
import IngressBindings from './IngressBindings.vue'
import AuthGate from './AuthGate.vue'
import SystemSettings from './SystemSettings.vue'
import { elementLocale, formatNumber, t } from './i18n/index.js'
import { formatCategory } from './utils/category.js'

const presets = {
  '1h': 3600e3,
  '3h': 3 * 3600e3,
  '24h': 24 * 3600e3,
  '7d': 7 * 86400e3,
  '30d': 30 * 86400e3
}

const initialQuery = new URLSearchParams(window.location.search)
const initialPreset = initialQuery.get('period')
const selectedPreset = ref(Object.prototype.hasOwnProperty.call(presets, initialPreset) ? initialPreset : '24h')
const selectedIngress = ref(initialQuery.get('ingress') || '')
const loading = ref(true)
const error = ref('')
const data = ref(null)
const path = ref(window.location.pathname)
const search = ref(window.location.search)
const authMode = ref('loading')

const currentTraceView = computed(() => {
  const q = new URLSearchParams(search.value)
  return q.get('view') || 'all'
})

const range = computed(() => {
  const duration = presets[selectedPreset.value] || presets['24h']
  const until = new Date()
  return { from: new Date(until.getTime() - duration), until }
})

const ingressLabel = item => `${item.agent} / ${item.app}`

const rateNumber = (block, total) => {
  if (!total) return 0
  return Number(((block / total) * 100).toFixed(1))
}

async function load({ silent = false } = {}) {
  // 静默刷新（自动轮询）：已有数据时不拨 loading，避免筛选栏转圈闪烁。
  if (!silent || !data.value) loading.value = true
  error.value = ''
  const query = new URLSearchParams({
    from: range.value.from.toISOString(),
    until: range.value.until.toISOString(),
    bucket: ['1h', '3h', '24h'].includes(selectedPreset.value) ? 'hour' : 'day'
  })
  if (selectedIngress.value) {
    const parts = selectedIngress.value.split('/')
    if (parts.length === 2) {
      query.set('agent', parts[0].trim())
      query.set('app', parts[1].trim())
    }
  }
  try {
    const response = await fetch(`/v2/dashboard?${query}`, { cache: 'no-store' })
    if (!response.ok) throw new Error(t('dashboard.loadFailed'))
    data.value = await response.json()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : t('dashboard.loadFailed')
  } finally {
    loading.value = false
  }
}

// 审核概况页 15 秒自动刷新：离开页面、会话失效或标签页不可见时跳过/停止。
const REFRESH_INTERVAL_MS = 15000
let refreshTimer = null

function stopAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer)
    refreshTimer = null
  }
}

function syncAutoRefresh() {
  if (authMode.value === 'ready' && path.value === '/') {
    if (!refreshTimer) {
      refreshTimer = setInterval(() => {
        if (document.hidden || loading.value) return
        load({ silent: true })
      }, REFRESH_INTERVAL_MS)
    }
  } else {
    stopAutoRefresh()
  }
}

function navigate(to) {
  const url = new URL(to, window.location.origin)
  window.history.pushState({}, '', `${url.pathname}${url.search}`)
  path.value = url.pathname
  search.value = url.search
  if (url.pathname === '/') {
    const period = url.searchParams.get('period')
    if (Object.prototype.hasOwnProperty.call(presets, period)) selectedPreset.value = period
    selectedIngress.value = url.searchParams.get('ingress') || ''
  }
  window.scrollTo({ top: 0, behavior: 'smooth' })
}

function openRiskList() {
  navigate(`/traces?view=risk&period=${selectedPreset.value}&ingress=${encodeURIComponent(selectedIngress.value)}`)
}

function selectIngress(item) {
  const label = ingressLabel(item)
  if (selectedIngress.value === label) {
    selectedIngress.value = ''
  } else {
    selectedIngress.value = label
  }
}

window.addEventListener('popstate', () => {
  path.value = window.location.pathname
  search.value = window.location.search
})

async function enterApp() {
  authMode.value = 'ready'
  await load()
}

async function checkAuth() {
  try {
    const response = await fetch('/v2/auth/state', { cache: 'no-store' })
    if (!response.ok) {
      authMode.value = 'login'
      return
    }
    const state = await response.json()
    if (!state.auth_enabled) {
      authMode.value = 'ready'
      return
    }
    if (!state.password_set) {
      authMode.value = 'setup'
      return
    }
    authMode.value = state.authenticated ? 'ready' : 'login'
  } catch {
    authMode.value = 'login'
  }
}

watch([selectedPreset, selectedIngress], () => {
  if (authMode.value === 'ready') load()
})

watch([authMode, path], syncAutoRefresh)

window.addEventListener('audit-unauthorized', () => {
  if (authMode.value === 'ready') checkAuth()
})

onMounted(async () => {
  await checkAuth()
  if (authMode.value === 'ready') load()
  syncAutoRefresh()
})

onBeforeUnmount(stopAutoRefresh)
</script>

<template>
  <el-config-provider :locale="elementLocale">
    <AuthGate v-if="authMode === 'setup' || authMode === 'login'" :mode="authMode" @ready="enterApp" />
    <div v-else-if="authMode === 'loading'" class="auth-screen">
      <el-skeleton :rows="4" animated class="auth-card" />
    </div>
    <AppLayout v-else :active-path="path" :active-search="search" :navigate="navigate">
    <!-- 审核概况 Dashboard 视图 -->
    <div v-if="path === '/'" class="page-container">
      <div class="page-header">
        <div>
          <h1>{{ t('dashboard.title') }}</h1>
          <p>{{ t('dashboard.subtitle') }}</p>
        </div>
      </div>
      <!-- 抽离后的时间与接入点筛选栏组件 -->
      <FilterBar
        v-model:period="selectedPreset"
        v-model:ingress="selectedIngress"
        :loading="loading"
        :ingress-options="data?.ingresses || []"
        @search="load"
        @refresh="load"
      />

      <!-- 错误提示 -->
      <el-alert
        v-if="error"
        type="error"
        :title="error"
        show-icon
        :closable="false"
        class="u-mb-5"
      />

      <!-- 加载中骨架屏 -->
      <div v-if="loading && !data" class="page-skeleton">
        <el-skeleton :rows="6" animated />
      </div>

      <template v-else-if="data">
        <!-- 待复核高风险在前，其余指标随后 -->
        <DashboardStats
          :summary="data.summary"
          @click-risk="openRiskList"
          @click-total="navigate('/traces')"
        />

        <!-- 接入点概览与下钻卡片网格 -->
        <el-card shadow="never" class="section-card">
          <template #header>
            <div class="section-head">
              <div class="u-flex u-gap-2">
                <span class="section-title">{{ t('dashboard.ingressOverview') }}</span>
                <span class="section-meta">{{ t('dashboard.clickToDrill') }}</span>
              </div>
              <span
                v-if="selectedIngress"
                class="link-action"
                @click="selectedIngress = ''"
              >
                {{ t('dashboard.clearDrill') }}
              </span>
            </div>
          </template>

          <div v-if="data.ingresses && data.ingresses.length > 0" class="ingress-grid-container">
            <div
              v-for="item in data.ingresses"
              :key="ingressLabel(item)"
              class="ingress-item-card"
              :class="{ active: selectedIngress === ingressLabel(item) }"
              @click="selectIngress(item)"
            >
              <div class="ingress-top">
                <span class="ingress-badge">{{ item.agent }}</span>
                <span class="ingress-app">{{ item.app }}</span>
              </div>
              <div class="ingress-count">{{ formatNumber(item.total) }}</div>
              <div class="ingress-bottom">
                <span v-if="item.block > 0" class="ingress-risk-text">
                  {{ t('dashboard.highRiskCount', { block: formatNumber(item.block), rate: rateNumber(item.block, item.total) }) }}
                </span>
                <span v-else class="ingress-safe-text">{{ t('dashboard.noHighRisk') }}</span>
              </div>
            </div>
          </div>
          <el-empty v-else :description="t('dashboard.noIngressActivity')" :image-size="60" />
        </el-card>

        <!-- 趋势图表卡片 -->
        <el-card shadow="never" class="section-card">
          <template #header>
            <div class="section-head">
              <span class="section-title">
                {{ t('dashboard.trendTitle') }}
              </span>
              <span class="section-meta">
                {{ t('dashboard.granularity', { bucket: data.bucket === 'hour' ? t('dashboard.byHour') : t('dashboard.byDay') }) }}
              </span>
            </div>
          </template>

          <DashboardTrend :points="data.trend" :bucket="data.bucket" />
        </el-card>

        <!-- 底部：敏感类别排行榜 -->
        <el-row :gutter="16">
          <el-col :xs="24" :md="24">
            <el-card shadow="never" class="section-card is-fill">
              <template #header>
                <div class="section-head">
                  <span class="section-title">{{ t('dashboard.categoryRank') }}</span>
                  <span class="section-meta">{{ t('dashboard.dedupNote') }}</span>
                </div>
              </template>

              <div v-if="data.categories && data.categories.length > 0">
                <div
                  v-for="(cat, idx) in data.categories"
                  :key="cat.category"
                  class="rank-row"
                >
                  <div class="u-flex u-gap-3">
                    <span
                      class="rank-index"
                      :class="{ 'is-top': idx < 3 }"
                    >
                      {{ idx + 1 }}
                    </span>
                    <el-tag type="danger" effect="plain" size="small">
                      {{ formatCategory(cat.category) }}
                    </el-tag>
                    <span class="muted mono">
                      {{ cat.category }}
                    </span>
                  </div>
                  <span class="mono fw-semibold fs-body text-strong">
                    {{ t('dashboard.categoryHits', { count: formatNumber(cat.total) }) }}
                  </span>
                </div>
              </div>
              <el-empty v-else :description="t('dashboard.noCategoryHits')" :image-size="60" />
            </el-card>
          </el-col>
        </el-row>
      </template>
    </div>

    <!-- 策略监控 -->
    <PolicyMonitor v-else-if="path === '/policy-monitor'" />

    <!-- 接入点策略与管理 -->
    <IngressBindings
      v-else-if="path.startsWith('/ingress')"
      :sub-view="path === '/ingress/manage' ? 'manage' : 'bindings'"
      :navigate="navigate"
    />

    <!-- 系统设置与策略管理 -->
    <SystemSettings v-else-if="path === '/system/settings'" />
    <div v-else-if="path.startsWith('/system')" class="page-container">
      <PolicyManager />
    </div>

    <!-- 审核明细 TraceList 视图 -->
    <TraceList
      v-else-if="path.startsWith('/traces') && !path.match(/^\/traces\/[0-9a-f]{32}/)"
      :view="currentTraceView"
      :navigate="navigate"
    />

    <!-- 审核详情 TraceDetail 视图 -->
    <TraceDetail
      v-else-if="path.startsWith('/traces/')"
      :trace-id="path.split('/')[2]"
      :navigate="navigate"
    />
    </AppLayout>
  </el-config-provider>
</template>
