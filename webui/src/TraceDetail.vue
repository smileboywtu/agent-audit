<script setup>
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import {
  ArrowLeft,
  Avatar,
  CopyDocument,
  Document,
  Lock,
  Operation,
  Warning,
  CircleCheck,
  CircleClose,
  Clock
} from '@element-plus/icons-vue'
import { formatCategory } from './utils/category.js'
import {
  coverageLabel,
  decisionDetailMeta,
  decisionSourceLabel,
  evaluationStatusLabel,
  modeMeta,
  modeTableLabel,
  resolutionMeta,
  reviewKindLabel,
  stageMatchMeta,
  stageName,
  stageStatusMeta,
  statusMeta,
  verdictMeta
} from './utils/labels.js'
import { formatDateTime, t } from './i18n/index.js'
import { useIsMobile } from './composables/useIsMobile.js'

const isMobile = useIsMobile()
const isNarrow = useIsMobile(1200)
const descColumns = computed(() => (isMobile.value ? 1 : isNarrow.value ? 2 : 3))

const props = defineProps({
  traceId: { type: String, required: true },
  navigate: { type: Function, required: true }
})

const data = ref(null)
const error = ref('')
const loading = ref(true)
const allowing = ref(false)
const activeTab = ref('arguments')

// 教师复核当前结论（如有）。读取失败静默降级，不影响引擎详情主视图。
const review = ref(null)

const reviewVerdictInfo = computed(() => review.value?.verdict
  ? verdictMeta(review.value.verdict, data.value?.decision)
  : { text: '', type: 'info', effect: 'plain' })

// 按策略归组命中明细 / 子阶段 / 决策归因，供评估表展开行直接取用。
const findingsByPolicy = computed(() => groupBy(data.value?.findings, 'policy_key'))
const stageRunsByPolicy = computed(() => groupBy(data.value?.stage_runs, 'policy_key'))

// 策略展示名：详情响应附带 policy_names（定义表 + 内置目录），查不到
// （策略已删等）回退 key，保证列永远有值。
function policyName(key) {
  return data.value?.policy_names?.[key] || key
}
const candidateByPolicy = computed(() => {
  const map = {}
  for (const item of data.value?.candidates || []) {
    map[item.policy_key] = item
  }
  return map
})

function groupBy(items, key) {
  const map = {}
  for (const item of items || []) {
    ;(map[item[key]] = map[item[key]] || []).push(item)
  }
  return map
}

function formatDetail(detail) {
  if (!detail || Object.keys(detail).length === 0) return t('detail.noStageDetail')
  try {
    return JSON.stringify(detail, null, 2)
  } catch {
    return String(detail)
  }
}

const formattedArguments = computed(() => {
  if (!data.value?.arguments) return t('detail.emptyArguments')
  try {
    const obj = JSON.parse(data.value.arguments)
    return JSON.stringify(obj, null, 2)
  } catch {
    return data.value.arguments
  }
})

const formattedResult = computed(() => {
  if (!data.value?.result_preview) return t('detail.emptyResult')
  try {
    const obj = JSON.parse(data.value.result_preview)
    return JSON.stringify(obj, null, 2)
  } catch {
    return data.value.result_preview
  }
})

async function copyText(text, label = t('detail.labelContent')) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('detail.copySuccess', { label }))
  } catch {
    ElMessage.error(t('detail.copyFailed'))
  }
}

async function allowOnce() {
  allowing.value = true
  try {
    const response = await fetch(`/v2/traces/${encodeURIComponent(props.traceId)}/allow`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl_seconds: 300, uses: 1 })
    })
    if (!response.ok) {
      ElMessage.error(t('detail.allowOnceFailed'))
      return
    }
    ElMessage.success(t('detail.allowOnceSuccess'))
  } catch {
    ElMessage.error(t('detail.allowOnceFailed'))
  } finally {
    allowing.value = false
  }
}

onMounted(async () => {
  loadReview()
  try {
    const response = await fetch(`/v2/traces/${props.traceId}?detail=1`, { cache: 'no-store' })
    if (!response.ok) {
      throw new Error(response.status === 404 ? t('detail.loadNotFound') : t('detail.loadFailed'))
    }
    data.value = await response.json()
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('detail.loadFailed')
  } finally {
    loading.value = false
  }
})

async function loadReview() {
  try {
    const response = await fetch(`/v2/reviews/${props.traceId}`, { cache: 'no-store' })
    if (!response.ok) return
    const history = await response.json()
    if (!history?.current_verdict || !history.feedback?.length) return
    const latest = history.feedback[history.feedback.length - 1]
    review.value = { verdict: history.current_verdict, ...latest }
  } catch {
    // 静默：复核横幅缺失不影响引擎详情
  }
}
</script>

<template>
  <div class="page-container">
    <!-- 顶部页头 -->
    <div class="page-header detail-page-header">
      <div class="u-flex-between detail-page-head-inner">
        <div class="u-flex u-gap-3">
          <el-button :icon="ArrowLeft" circle @click="navigate('/traces')" />
          <div>
            <div class="u-flex u-gap-2">
              <h2 class="detail-title">
                {{ t('detail.title') }}
              </h2>
              <el-tag
                v-if="data"
                :type="decisionDetailMeta(data.decision).type"
                effect="dark"
                size="small"
              >
                {{ decisionDetailMeta(data.decision).text }}
              </el-tag>
            </div>
            <p class="detail-id">
              Trace ID: {{ traceId }}
            </p>
          </div>
        </div>
        <div v-if="data" class="u-flex u-gap-2">
          <el-button
            v-if="data.decision === 'block'"
            type="success"
            plain
            :loading="allowing"
            @click="allowOnce"
          >
            {{ t('detail.allowOnce') }}
          </el-button>
          <el-button :icon="CopyDocument" @click="copyText(traceId, t('detail.traceId'))">{{ t('detail.copyId') }}</el-button>
          <el-button type="primary" plain @click="copyText(JSON.stringify(data, null, 2), t('detail.labelRaw'))">
            {{ t('detail.exportJson') }}
          </el-button>
        </div>
      </div>
    </div>

    <!-- 教师复核是详情结论的一部分，放在页头之后而不是页面之前。 -->
    <el-card
      v-if="review"
      shadow="never"
      class="section-card review-summary"
      :class="`is-${reviewVerdictInfo.type}`"
    >
      <div class="review-summary-main">
        <div class="review-summary-icon">
          <el-icon :size="18" :class="`text-${reviewVerdictInfo.type}`"><Avatar /></el-icon>
        </div>
        <div class="u-flex-1">
          <div class="u-flex u-flex-wrap u-gap-2">
            <span class="review-title">{{ t('detail.teacherReview') }}</span>
            <el-tag :type="reviewVerdictInfo.type" :effect="reviewVerdictInfo.effect" size="small" class="tag-strong">
              {{ reviewVerdictInfo.text }}
            </el-tag>
            <el-tag v-for="cat in review.review_categories || []" :key="cat" type="danger" size="small" effect="plain">
              {{ formatCategory(cat) }}
            </el-tag>
          </div>
          <p class="review-reason">{{ review.rationale }}</p>
        </div>
      </div>
      <p class="review-meta">
        {{ review.reviewer }} · {{ reviewKindLabel(review.review_kind) }} · {{ formatDateTime(review.created_at, { withSeconds: true }) }}
      </p>
    </el-card>

    <div v-if="loading" class="page-skeleton is-center">
      <el-skeleton :rows="8" animated />
    </div>

    <el-alert
      v-else-if="error"
      type="error"
      :title="error"
      show-icon
      :closable="false"
      class="u-mb-5"
    />

    <template v-else-if="data">
      <!-- 基础信息与判定概况 -->
      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <div class="section-title">
              <el-icon><Document /></el-icon>
              <span>{{ t('detail.overviewSection') }}</span>
            </div>
            <el-tag :type="statusMeta(data.status).type" size="small">
              {{ statusMeta(data.status).text }}
            </el-tag>
          </div>
        </template>

        <el-descriptions :column="descColumns" border size="default">
          <el-descriptions-item :label="t('detail.traceId')">
            <span class="cell-mono">
              {{ data.trace_id }}
            </span>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.ingress')">
            <el-tag size="small" type="primary" effect="plain" class="tag-mono">
              {{ data.agent }} / {{ data.app }}
            </el-tag>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.tool')">
            <el-tag size="small" type="info" effect="plain" class="tag-mono">
              {{ data.tool }}
            </el-tag>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.receivedAt')">
            {{ formatDateTime(data.received_at, { withSeconds: true }) }}
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.runtimeModel')">
            <span class="cell-mono-muted">
              {{ data.model || t('detail.notReported') }}
            </span>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.toolExecution')">
            <el-tag :type="data.is_error ? 'danger' : 'success'" size="small">
              {{ data.is_error ? t('detail.executionError') : t('detail.executionOk') }}
            </el-tag>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.machineDecision')">
            <el-tag
              :type="decisionDetailMeta(data.decision).type"
              effect="dark"
              class="tag-strong"
            >
              {{ decisionDetailMeta(data.decision).text }}
            </el-tag>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.decisionSource')">
            {{ data.decision_source ? decisionSourceLabel(data.decision_source) : '—' }}
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.coverage')">
            <el-tag size="small" type="info">{{ data.coverage ? coverageLabel(data.coverage) : '—' }}</el-tag>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.categories')" :span="3">
            <div v-if="data.categories && data.categories.length > 0" class="tag-row-6">
              <el-tag
                v-for="cat in data.categories"
                :key="cat.category || cat.code"
                type="danger"
                size="small"
                effect="plain"
              >
                {{ formatCategory(cat.category || cat.code) }}
              </el-tag>
            </div>
            <span v-else class="text-muted fs-label">{{ t('detail.noCategoryHit') }}</span>
          </el-descriptions-item>

          <el-descriptions-item :label="t('detail.callIdentity')" :span="3">
            <div class="credential-block">
              <div>Session ID: {{ data.session_id || '—' }}</div>
              <div>Call ID: {{ data.call_id || '—' }}</div>
            </div>
          </el-descriptions-item>
        </el-descriptions>
      </el-card>

      <!-- 策略执行评估流程 -->
      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <div class="section-title">
              <el-icon><Operation /></el-icon>
              <span>{{ t('detail.policyEvaluation') }}</span>
            </div>
            <span class="section-meta">{{ t('detail.policyCount', { count: data.evaluations?.length || 0 }) }}</span>
          </div>
        </template>

        <div v-if="data.evaluations && data.evaluations.length > 0" class="trace-table-wrapper">
        <el-table
          :data="data.evaluations"
          border
          stripe
          size="default"
          class="detail-eval-table"
        >
          <el-table-column type="expand" width="44">
            <template #default="{ row }">
              <div class="expand-panel">
                <div>
                  <div class="expand-label">{{ t('detail.decisionAttribution') }}</div>
                  <el-tag
                    v-if="candidateByPolicy[row.policy_key]"
                    :type="resolutionMeta(candidateByPolicy[row.policy_key].resolution).type"
                    :effect="resolutionMeta(candidateByPolicy[row.policy_key].resolution).effect"
                    size="small"
                  >
                    {{ resolutionMeta(candidateByPolicy[row.policy_key].resolution).text }}
                  </el-tag>
                  <span v-else class="muted">{{ t('detail.noAttribution') }}</span>
                </div>

                <div>
                  <div class="expand-label">{{ t('detail.findings') }}</div>
                  <template v-if="(findingsByPolicy[row.policy_key] || []).length > 0">
                    <div
                      v-for="finding in findingsByPolicy[row.policy_key]"
                      :key="finding.category_code"
                      class="finding-row"
                    >
                      <el-tag type="danger" size="small" effect="plain">
                        {{ finding.category_type }} / {{ formatCategory(finding.category_code) }} ({{ finding.category_code }})
                      </el-tag>
                      <el-tag
                        v-for="code in finding.evidence || []"
                        :key="code"
                        size="small"
                        type="warning"
                        effect="plain"
                        class="tag-mono"
                      >
                        {{ code }}
                      </el-tag>
                    </div>
                  </template>
                  <span v-else class="muted">
                    {{ t('detail.noFindings') }}
                  </span>
                </div>

                <div v-if="(stageRunsByPolicy[row.policy_key] || []).length > 0">
                  <div class="expand-label">{{ t('detail.stageDetails') }}</div>
                  <div
                    v-for="stage in stageRunsByPolicy[row.policy_key]"
                    :key="stage.stage_key"
                    class="stage-block"
                  >
                    <div class="u-flex u-gap-2 u-mb-1">
                      <span class="fs-label fw-semibold text-strong">
                        {{ stageName(stage.stage_key) }}
                      </span>
                      <el-tag :type="stageStatusMeta(stage.status).type" size="small">
                        {{ stageStatusMeta(stage.status).text }}
                      </el-tag>
                      <el-tag
                        v-if="stageMatchMeta(stage)"
                        :type="stageMatchMeta(stage).type"
                        size="small"
                        effect="plain"
                      >
                        {{ stageMatchMeta(stage).text }}
                      </el-tag>
                    </div>
                    <div class="code-viewer-container is-compact">{{ formatDetail(stage.detail) }}</div>
                  </div>
                </div>
              </div>
            </template>
          </el-table-column>

          <el-table-column prop="policy_key" :label="t('detail.policy')" min-width="100">
            <template #default="{ row }">
              {{ policyName(row.policy_key) }}
            </template>
          </el-table-column>

          <el-table-column prop="policy_kind" :label="t('detail.kind')" width="70" align="center" class-name="detail-optional-col" label-class-name="detail-optional-col">
            <template #default="{ row }">
              <el-tag v-if="row.policy_kind === 'expression_group'" type="primary" size="small" effect="plain">{{ t('policyKind.expression_group') }}</el-tag>
              <span v-else-if="row.policy_kind" class="muted">{{ row.policy_kind }}</span>
              <span v-else class="muted">—</span>
            </template>
          </el-table-column>

          <el-table-column prop="policy_version" :label="t('detail.version')" width="140" show-overflow-tooltip align="center" class-name="detail-optional-col" label-class-name="detail-optional-col">
            <template #default="{ row }">
              <span class="muted mono detail-version">
                v{{ row.policy_version }}
              </span>
            </template>
          </el-table-column>

          <el-table-column prop="mode" :label="t('detail.mode')" width="80" class-name="detail-optional-col" label-class-name="detail-optional-col">
            <template #default="{ row }">
              <el-tag :type="modeMeta(row.mode).type" size="small" effect="plain">
                {{ modeTableLabel(row.mode) }}
              </el-tag>
            </template>
          </el-table-column>

          <el-table-column prop="status" :label="t('detail.executionStatus')" width="90" align="center">
            <template #default="{ row }">
              <el-tag :type="row.status === 'success' ? 'success' : 'danger'" size="small">
                {{ evaluationStatusLabel(row.status) }}
              </el-tag>
            </template>
          </el-table-column>

          <el-table-column prop="matched" :label="t('detail.matched')" width="90" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.matched === true && row.effect === 'allow'" type="success" size="small" effect="plain">
                {{ t('detail.matchedAllow') }}
              </el-tag>
              <el-tag v-else-if="row.matched === true" type="danger" size="small" effect="dark">
                {{ t('detail.matchedRisk') }}
              </el-tag>
              <el-tag v-else-if="row.matched === false" type="success" size="small" effect="plain">
                {{ t('detail.notMatched') }}
              </el-tag>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>

          <el-table-column prop="effect" :label="t('detail.effect')" width="90" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.effect === 'block'" type="danger" size="small">Block</el-tag>
              <el-tag v-else-if="row.effect === 'allow'" type="success" size="small">Allow</el-tag>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>

          <el-table-column :label="t('detail.decisionContribution')" width="90" align="center" class-name="detail-optional-col" label-class-name="detail-optional-col">
            <template #default="{ row }">
              <el-tag
                v-if="candidateByPolicy[row.policy_key]"
                :type="resolutionMeta(candidateByPolicy[row.policy_key].resolution).type"
                :effect="resolutionMeta(candidateByPolicy[row.policy_key].resolution).effect"
                size="small"
              >
                {{ resolutionMeta(candidateByPolicy[row.policy_key].resolution).text }}
              </el-tag>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>

          <el-table-column prop="coverage" :label="t('detail.coverage')" width="90" align="center" class-name="detail-optional-col" label-class-name="detail-optional-col">
            <template #default="{ row }">
              <span class="fs-caption text-secondary">
                {{ row.coverage ? coverageLabel(row.coverage) : '—' }}
              </span>
            </template>
          </el-table-column>

          <el-table-column prop="attempts" :label="t('detail.attempts')" width="90" align="center" class-name="detail-optional-col" label-class-name="detail-optional-col" />

          <el-table-column prop="latency_ms" :label="t('detail.latency')" width="80" align="right" class-name="detail-optional-col" label-class-name="detail-optional-col">
            <template #default="{ row }">
              <span class="cell-mono-muted">
                {{ row.latency_ms }} ms
              </span>
            </template>
          </el-table-column>
        </el-table>
        </div>

        <el-empty v-else :description="t('detail.noEvaluations')" :image-size="60" />
      </el-card>

      <!-- 审核正文证据展示 -->
      <el-card shadow="never">
        <template #header>
          <div class="section-head">
            <div class="section-title">
              <el-icon><Lock /></el-icon>
              <span>{{ t('detail.evidenceSection') }}</span>
            </div>
            <el-tag type="info" size="small" effect="plain">
              {{ t('detail.sensitiveTag') }}
            </el-tag>
          </div>
        </template>

        <el-tabs v-model="activeTab" type="border-card">
          <el-tab-pane :label="t('detail.argumentsTab')" name="arguments">
            <div class="toolbar-end">
              <el-button
                size="small"
                :icon="CopyDocument"
                @click="copyText(formattedArguments, t('detail.labelArguments'))"
              >
                {{ t('detail.copyArguments') }}
              </el-button>
            </div>
            <div class="code-viewer-container">{{ formattedArguments }}</div>
          </el-tab-pane>

          <el-tab-pane :label="t('detail.resultTab')" name="result">
            <div class="toolbar-end">
              <el-button
                size="small"
                :icon="CopyDocument"
                @click="copyText(formattedResult, t('detail.labelResult'))"
              >
                {{ t('detail.copyResult') }}
              </el-button>
            </div>
            <div class="code-viewer-container">{{ formattedResult }}</div>
          </el-tab-pane>

          <el-tab-pane :label="t('detail.rawTab')" name="raw">
            <div class="toolbar-end">
              <el-button
                size="small"
                :icon="CopyDocument"
                @click="copyText(JSON.stringify(data, null, 2), t('detail.labelRaw'))"
              >
                {{ t('detail.copyRaw') }}
              </el-button>
            </div>
            <div class="code-viewer-container">{{ JSON.stringify(data, null, 2) }}</div>
          </el-tab-pane>
        </el-tabs>
      </el-card>
    </template>
  </div>
</template>

<style scoped>
.detail-page-head-inner { flex-wrap: wrap; }
.detail-page-head-inner > .u-flex { flex-wrap: wrap; }
.detail-version { white-space: nowrap; }
.detail-eval-table :deep(.cell) { padding-left: var(--app-space-1); padding-right: var(--app-space-1); }
</style>
