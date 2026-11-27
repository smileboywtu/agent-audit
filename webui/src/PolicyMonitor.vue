<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import FilterBar from './components/FilterBar.vue'
import PolicyStatsTrend from './PolicyStatsTrend.vue'
import { formatNumber, t } from './i18n/index.js'

const spans = {
  '1h': 3600e3,
  '3h': 3 * 3600e3,
  '24h': 24 * 3600e3,
  '7d': 7 * 86400e3,
  '30d': 30 * 86400e3
}

const period = ref('24h')
const ingress = ref('')
const ingressOptions = ref([])
const kindFilter = ref('all')
const data = ref(null)
const loading = ref(true)
const error = ref('')

// 名单策略显示黑白名单标签，条件策略显示「条件策略」，内置策略回退到目录种类。
const kindMap = {
  allowlist: { key: 'policyKind.allowlist', type: 'success' },
  denylist: { key: 'policyKind.denylist', type: 'danger' },
  expression_group: { key: 'policyKind.expression_group', type: 'primary' },
  detector: { key: 'policyKind.detector', type: 'primary' },
  model_pipeline: { key: 'policyKind.model_pipeline', type: 'warning' }
}

function kindOf(row) {
  const kind = kindMap[row.policy_kind]
  // 条件策略行以 list_effect 区分黑白：命中效果在拦截/放行列已有体现，
  // 类型标签保持「条件策略」不随黑白变色。
  if (!kind) return { text: t('policyKind.fallback'), type: 'info' }
  return { text: t(kind.key), type: kind.type }
}

const filteredRows = computed(() => {
  const rows = data.value?.policies || []
  if (kindFilter.value === 'list') {
    return rows.filter(row => row.policy_kind === 'allowlist' || row.policy_kind === 'denylist')
  }
  if (kindFilter.value === 'expression') {
    return rows.filter(row => row.policy_kind === 'expression_group')
  }
  if (kindFilter.value === 'detect') {
    return rows.filter(row => row.policy_kind === 'detector' || row.policy_kind === 'model_pipeline')
  }
  return rows
})

async function loadIngressOptions() {
  try {
    const res = await fetch('/v2/ingress-points', { cache: 'no-store' })
    if (!res.ok) return
    const body = await res.json()
    ingressOptions.value = (body.ingress_points || []).map(item => ({ agent: item.agent_type, app: item.app_key }))
  } catch {
    // 选项拉取失败时退化为手输文本框，不阻塞页面
  }
}

async function load() {
  loading.value = true
  error.value = ''
  const query = new URLSearchParams({
    from: new Date(Date.now() - (spans[period.value] || spans['24h'])).toISOString(),
    until: new Date().toISOString(),
    bucket: ['1h', '3h', '24h'].includes(period.value) ? 'hour' : 'day'
  })
  if (ingress.value.trim()) {
    const parts = ingress.value.trim().split('/')
    if (parts.length === 2) {
      query.set('agent', parts[0].trim())
      query.set('app', parts[1].trim())
    }
  }
  try {
    const response = await fetch(`/v2/policy-stats?${query}`, { cache: 'no-store' })
    if (!response.ok) throw new Error(t('monitor.loadFailed'))
    data.value = await response.json()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : t('monitor.loadFailed')
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  load()
  loadIngressOptions()
})

watch([period, ingress], load)
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h1>{{ t('monitor.title') }}</h1>
        <p>{{ t('monitor.subtitle') }}</p>
      </div>
    </div>

    <FilterBar
      v-model:period="period"
      v-model:ingress="ingress"
      :loading="loading"
      :ingress-options="ingressOptions"
      @search="load"
      @refresh="load"
    />

    <el-alert
      v-if="error"
      type="error"
      :title="error"
      show-icon
      :closable="false"
      class="u-mb-5"
    />

    <div v-if="loading && !data" class="page-skeleton">
      <el-skeleton :rows="6" animated />
    </div>

    <template v-else-if="data">
      <!-- 命中趋势曲线 -->
      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <span class="section-title">{{ t('monitor.trendTitle') }}</span>
            <span class="section-meta">
              {{ t('monitor.granularity', { bucket: data.bucket === 'hour' ? t('dashboard.byHour') : t('dashboard.byDay') }) }}
            </span>
          </div>
        </template>

        <PolicyStatsTrend :points="data.trend" :bucket="data.bucket" />
      </el-card>

      <!-- 逐策略命中统计表 -->
      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <span class="section-title">{{ t('monitor.statsTitle') }}</span>
            <el-radio-group v-model="kindFilter" size="small">
              <el-radio-button value="all">{{ t('monitor.filterAll') }}</el-radio-button>
              <el-radio-button value="list">{{ t('monitor.filterList') }}</el-radio-button>
              <el-radio-button value="expression">{{ t('monitor.filterExpression') }}</el-radio-button>
              <el-radio-button value="detect">{{ t('monitor.filterDetect') }}</el-radio-button>
            </el-radio-group>
          </div>
        </template>

        <el-table
          :data="filteredRows"
          class="data-table"
          :empty-text="t('monitor.empty')"
        >
          <el-table-column :label="t('monitor.policy')" min-width="240" show-overflow-tooltip>
            <template #default="{ row }">
              <div class="u-flex u-gap-2">
                <span class="fw-medium">{{ row.display_name || row.policy_key }}</span>
                <span class="muted mono cell-mono">{{ row.policy_key }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="t('monitor.type')" width="130" align="center">
            <template #default="{ row }">
              <el-tag :type="kindOf(row).type" effect="plain" size="small">
                {{ kindOf(row).text }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('monitor.evaluated')" prop="evaluated" width="100" align="right" />
          <el-table-column :label="t('monitor.matched')" prop="matched" width="100" align="right" />
          <el-table-column :label="t('monitor.hitRate')" width="100" align="right">
            <template #default="{ row }">{{ row.hit_rate }}%</template>
          </el-table-column>
          <el-table-column :label="t('monitor.blocked')" width="90" align="right">
            <template #default="{ row }">
              <span :class="row.block > 0 ? 'text-danger fw-semibold' : 'muted'">
                {{ formatNumber(row.block) }}
              </span>
            </template>
          </el-table-column>
          <el-table-column :label="t('monitor.allowlisted')" width="110" align="right">
            <template #default="{ row }">
              <span :class="row.bypass > 0 ? 'text-success fw-semibold' : 'muted'">
                {{ formatNumber(row.bypass) }}
              </span>
            </template>
          </el-table-column>
          <el-table-column :label="t('monitor.watched')" width="90" align="right">
            <template #default="{ row }">
              <span :class="row.watch > 0 ? 'text-warning fw-semibold' : 'muted'">
                {{ formatNumber(row.watch) }}
              </span>
            </template>
          </el-table-column>
          <el-table-column :label="t('monitor.failed')" width="90" align="right">
            <template #default="{ row }">
              <span :class="row.failed > 0 ? 'text-warning' : 'muted'">
                {{ formatNumber(row.failed) }}
              </span>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </template>
  </div>
</template>
