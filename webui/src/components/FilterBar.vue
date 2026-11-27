<script setup>
import { computed, ref } from 'vue'
import { Filter, Refresh, Search } from '@element-plus/icons-vue'
import { t } from '../i18n/index.js'

const props = defineProps({
  period: {
    type: String,
    default: '24h'
  },
  ingress: {
    type: String,
    default: ''
  },
  ingressOptions: {
    type: Array,
    default: () => []
  },
  decision: {
    type: String,
    default: ''
  },
  showDecision: {
    type: Boolean,
    default: false
  },
  verdict: {
    type: String,
    default: ''
  },
  showVerdict: {
    type: Boolean,
    default: false
  },
  traceId: {
    type: String,
    default: ''
  },
  showTraceId: {
    type: Boolean,
    default: false
  },
  loading: {
    type: Boolean,
    default: false
  },
  collapsible: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits([
  'update:period',
  'update:ingress',
  'update:decision',
  'update:verdict',
  'update:traceId',
  'refresh',
  'search',
  'reset'
])

const periodPresets = computed(() => [
  { value: '1h', label: t('period.1h') },
  { value: '3h', label: t('period.3h') },
  { value: '24h', label: t('period.24h') },
  { value: '7d', label: t('period.7d') },
  { value: '30d', label: t('period.30d') }
])

function onPeriodChange(val) {
  emit('update:period', val)
  emit('search')
}

function onIngressChange(val) {
  emit('update:ingress', val)
}

function onDecisionChange(val) {
  emit('update:decision', val)
  emit('search')
}

const verdictPresets = computed(() => [
  { value: '', label: t('filter.verdictAll') },
  { value: 'miss', label: t('filter.verdictMiss') },
  { value: 'false_positive', label: t('filter.verdictFalsePositive') },
  { value: 'confirmed_risk', label: t('filter.verdictConfirmedRisk') },
  { value: 'confirmed_clean', label: t('filter.verdictConfirmedClean') }
])

function onVerdictChange(val) {
  emit('update:verdict', val)
  emit('search')
}

function onTraceIdInput(val) {
  emit('update:traceId', val)
}

// trace_id 搜索在回车、清空或点击查询时才触发，不随输入逐字请求。
function onTraceIdEnter() {
  emit('search')
}

function onTraceIdClear() {
  emit('update:traceId', '')
  emit('search')
}

const expanded = ref(false)
const hasExtra = computed(() => Boolean(props.ingress) || (props.showDecision && Boolean(props.decision)) || (props.showVerdict && Boolean(props.verdict)))

function toggleExpanded() {
  expanded.value = !expanded.value
}
</script>

<template>
  <el-card shadow="never" class="section-card">
    <div class="filter-bar">
      <div class="filter-primary">
        <div class="filter-fields">
          <div class="filter-field">
            <span class="filter-label">{{ t('filter.time') }}</span>
            <el-radio-group :model-value="period" size="default" @change="onPeriodChange">
              <el-radio-button v-for="item in periodPresets" :key="item.value" :value="item.value">
                {{ item.label }}
              </el-radio-button>
            </el-radio-group>
          </div>

          <div v-if="showTraceId" class="filter-field">
            <el-input
              :model-value="traceId"
              :placeholder="t('filter.tracePlaceholder')"
              clearable
              class="filter-input-trace"
              :prefix-icon="Search"
              @update:model-value="onTraceIdInput"
              @keyup.enter="onTraceIdEnter"
              @clear="onTraceIdClear"
            />
          </div>

          <template v-if="!collapsible">
        <div class="filter-field">
          <span class="filter-label">{{ t('filter.ingress') }}</span>
          <el-select
            v-if="ingressOptions && ingressOptions.length > 0"
            :model-value="ingress"
            :placeholder="t('filter.allIngress')"
            clearable
            filterable
            class="filter-input-ingress"
            @update:model-value="onIngressChange"
            @change="emit('search')"
          >
            <el-option :label="t('filter.allIngress')" value="" />
            <el-option
              v-for="opt in ingressOptions"
              :key="typeof opt === 'string' ? opt : `${opt.agent}/${opt.app}`"
              :label="typeof opt === 'string' ? opt : `${opt.agent} / ${opt.app}`"
              :value="typeof opt === 'string' ? opt : `${opt.agent}/${opt.app}`"
            />
          </el-select>
          <el-input
            v-else
            :model-value="ingress"
            :placeholder="t('filter.ingressPlaceholder')"
            clearable
            class="filter-input-ingress-text"
            @update:model-value="onIngressChange"
            @keyup.enter="emit('search')"
          />
        </div>

        <!-- 可选的机器判定下拉 -->
        <div v-if="showDecision" class="filter-field">
          <span class="filter-label">{{ t('filter.machineDecision') }}</span>
          <el-select
            :model-value="decision"
            :placeholder="t('filter.allDecisionResults')"
            clearable
            class="filter-input-decision"
            @update:model-value="onDecisionChange"
          >
            <el-option :label="t('filter.allResults')" value="" />
            <el-option :label="t('filter.decisionBlock')" value="block" />
            <el-option :label="t('filter.decisionAllow')" value="allow" />
            <el-option :label="t('filter.decisionUnknown')" value="unknown" />
          </el-select>
        </div>
        <!-- 可选的二审结论下拉（教师复核 Tab） -->
        <div v-if="showVerdict" class="filter-field">
          <span class="filter-label">{{ t('filter.verdict') }}</span>
          <el-select
            :model-value="verdict"
            :placeholder="t('filter.allVerdicts')"
            clearable
            class="filter-input-verdict"
            @update:model-value="onVerdictChange"
          >
            <el-option
              v-for="item in verdictPresets"
              :key="item.value"
              :label="item.label"
              :value="item.value"
            />
          </el-select>
        </div>
          </template>
        </div>
        <div class="filter-actions">
        <slot name="extra" />
        <el-button v-if="showDecision || showVerdict || showTraceId" type="primary" :icon="Search" @click="emit('search')">
          {{ t('filter.query') }}
        </el-button>
        <el-button :icon="Refresh" :loading="loading" @click="emit('refresh')">{{ t('filter.refresh') }}</el-button>
        <button
          v-if="collapsible"
          type="button"
          class="filter-more"
          :class="{ 'is-open': expanded, 'is-active': hasExtra }"
          :title="expanded ? t('filter.less') : t('filter.more')"
          @click="toggleExpanded"
        >
          <el-icon :size="16"><Filter /></el-icon>
        </button>
        </div>
      </div>
      <div v-if="collapsible && expanded" class="filter-extra">
        <div class="filter-field">
          <span class="filter-label">{{ t('filter.ingress') }}</span>
          <el-select
            v-if="ingressOptions && ingressOptions.length > 0"
            :model-value="ingress"
            :placeholder="t('filter.allIngress')"
            clearable
            filterable
            class="filter-input-ingress"
            @update:model-value="onIngressChange"
            @change="emit('search')"
          >
            <el-option :label="t('filter.allIngress')" value="" />
            <el-option
              v-for="opt in ingressOptions"
              :key="typeof opt === 'string' ? opt : `${opt.agent}/${opt.app}`"
              :label="typeof opt === 'string' ? opt : `${opt.agent} / ${opt.app}`"
              :value="typeof opt === 'string' ? opt : `${opt.agent}/${opt.app}`"
            />
          </el-select>
          <el-input
            v-else
            :model-value="ingress"
            :placeholder="t('filter.ingressPlaceholder')"
            clearable
            class="filter-input-ingress-text"
            @update:model-value="onIngressChange"
            @keyup.enter="emit('search')"
          />
        </div>
        <div v-if="showDecision" class="filter-field">
          <span class="filter-label">{{ t('filter.machineDecision') }}</span>
          <el-select
            :model-value="decision"
            :placeholder="t('filter.allDecisionResults')"
            clearable
            class="filter-input-decision"
            @update:model-value="onDecisionChange"
          >
            <el-option :label="t('filter.allResults')" value="" />
            <el-option :label="t('filter.decisionBlock')" value="block" />
            <el-option :label="t('filter.decisionAllow')" value="allow" />
            <el-option :label="t('filter.decisionUnknown')" value="unknown" />
          </el-select>
        </div>
        <div v-if="showVerdict" class="filter-field">
          <span class="filter-label">{{ t('filter.verdict') }}</span>
          <el-select
            :model-value="verdict"
            :placeholder="t('filter.allVerdicts')"
            clearable
            class="filter-input-verdict"
            @update:model-value="onVerdictChange"
          >
            <el-option
              v-for="item in verdictPresets"
              :key="item.value"
              :label="item.label"
              :value="item.value"
            />
          </el-select>
        </div>
      </div>
    </div>
  </el-card>
</template>
