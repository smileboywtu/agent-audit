<script setup>
import { View } from '@element-plus/icons-vue'
import { formatCategory } from '../utils/category.js'
import { decisionMeta, reviewKindLabel, verdictMeta } from '../utils/labels.js'
import { formatDateTime, t } from '../i18n/index.js'
import { useIsMobile } from '../composables/useIsMobile.js'

const isMobile = useIsMobile()

const props = defineProps({
  items: {
    type: Array,
    default: () => []
  },
  loading: {
    type: Boolean,
    default: false
  },
  emptyText: {
    type: String,
    default: ''
  }
})

const emit = defineEmits(['view-detail'])

const kindMap = {
  high_risk: 'reviewKind.high_risk',
  no_risk_sample: 'reviewKind.no_risk_sample',
  training: 'reviewKind.training',
  manual: 'reviewKind.manual'
}

function verdictInfo(row) {
  return verdictMeta(row.verdict, row.decision)
}

function isMiss(row) {
  return row.decision === 'allow' && row.verdict === 'confirmed_risk'
}

function rowClassName({ row }) {
  return isMiss(row) ? 'reviewed-miss-row' : ''
}
</script>

<template>
  <div class="trace-table-wrapper">
    <!-- 移动端卡片列表：对照引擎判定与二审结论，漏报左侧红条 -->
    <div v-if="isMobile" v-loading="loading" class="mobile-card-list">
      <div
        v-for="row in items"
        :key="row.trace_id"
        class="mobile-card"
        :class="{ 'is-miss': isMiss(row) }"
        @click="emit('view-detail', row.trace_id)"
      >
        <div class="mobile-card-head">
          <span class="cell-time">{{ formatDateTime(row.reviewed_at, { withYear: false, withSeconds: true }) }}</span>
          <el-tag
            :type="verdictInfo(row).type"
            :effect="verdictInfo(row).effect"
            size="small"
            class="tag-strong"
          >
            {{ verdictInfo(row).text }}
          </el-tag>
        </div>
        <div class="mobile-card-tool">{{ row.tool }}</div>
        <div class="tag-row">
          <el-tag size="small" type="primary" effect="plain" class="tag-mono">
            {{ row.agent }} / {{ row.app }}
          </el-tag>
          <el-tag
            :type="decisionMeta(row.decision).type"
            size="small"
            effect="plain"
          >
            {{ t('table.enginePrefix', { decision: decisionMeta(row.decision).text }) }}
          </el-tag>
          <el-tag
            v-for="cat in row.review_categories || []"
            :key="cat"
            type="danger"
            size="small"
            effect="plain"
          >
            {{ formatCategory(cat) }}
          </el-tag>
        </div>
        <p v-if="row.rationale" class="mobile-card-note">{{ row.rationale }}</p>
        <div class="mobile-card-foot">
          <span class="link-action">
            {{ t('table.viewDetail') }}
            <el-icon class="icon-gap"><View /></el-icon>
          </span>
        </div>
      </div>
      <el-empty v-if="!loading && items.length === 0" :description="emptyText || t('table.emptyReviews')" :image-size="80" />
    </div>

    <el-table
      v-else
      v-loading="loading"
      :data="items"
      border
      stripe
      class="data-table"
      highlight-current-row
      :row-class-name="rowClassName"
      @row-click="row => emit('view-detail', row.trace_id)"
    >
      <el-table-column :label="t('table.reviewedAt')" width="180">
        <template #default="{ row }">
          <span class="cell-time">
            {{ formatDateTime(row.reviewed_at, { withYear: false, withSeconds: true }) }}
          </span>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.toolShort')" width="160" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="cell-tool">
            {{ row.tool }}
          </span>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.ingress')" width="180">
        <template #default="{ row }">
          <el-tag size="small" type="primary" effect="plain" class="tag-mono">
            {{ row.agent }} / {{ row.app }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.engineDecision')" width="150" align="center">
        <template #default="{ row }">
          <el-tooltip
            v-if="row.decision_source"
            :content="t('table.decisionSource', { source: row.decision_source })"
            placement="top"
          >
            <el-tag
              :type="decisionMeta(row.decision).type"
              :effect="row.decision === 'block' ? 'dark' : 'plain'"
              size="small"
              class="tag-strong"
            >
              {{ decisionMeta(row.decision).text }}
            </el-tag>
          </el-tooltip>
          <el-tag
            v-else
            :type="decisionMeta(row.decision).type"
            :effect="row.decision === 'block' ? 'dark' : 'plain'"
            size="small"
            class="tag-strong"
          >
            {{ decisionMeta(row.decision).text }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.verdict')" width="130" align="center">
        <template #default="{ row }">
          <el-tag
            :type="verdictInfo(row).type"
            :effect="verdictInfo(row).effect"
            size="small"
            class="tag-strong"
          >
            {{ verdictInfo(row).text }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.reason')" min-width="320">
        <template #default="{ row }">
          <div class="rationale-cell">
            <span class="rationale-text">{{ row.rationale }}</span>
            <div
              v-if="(row.review_categories && row.review_categories.length > 0) || kindMap[row.review_kind]"
              class="tag-row u-mt-1"
            >
              <el-tag
                v-for="cat in row.review_categories || []"
                :key="cat"
                type="danger"
                size="small"
                effect="plain"
              >
                {{ formatCategory(cat) }}
              </el-tag>
              <el-tag size="small" type="info" effect="plain">
                {{ reviewKindLabel(row.review_kind) }}
              </el-tag>
            </div>
          </div>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.reviewer')" width="160" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="cell-mono">
            {{ row.reviewer }}
          </span>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.actions')" width="170" fixed="right" align="center">
        <template #default="{ row }">
          <el-button
            type="primary"
            link
            size="small"
            :icon="View"
            @click.stop="emit('view-detail', row.trace_id)"
          >
            {{ t('table.viewEngineDecision') }}
          </el-button>
        </template>
      </el-table-column>

      <template #empty>
        <el-empty :description="emptyText || t('table.emptyReviews')" :image-size="80" />
      </template>
    </el-table>
  </div>
</template>

<style scoped>
:deep(.el-table .reviewed-miss-row) {
  --el-table-tr-bg-color: var(--el-color-danger-light-9);
}
:deep(.el-table .reviewed-miss-row:hover > td) {
  background-color: var(--el-color-danger-light-8) !important;
}
.rationale-cell {
  max-width: 420px;
}
.rationale-text {
  font-size: var(--app-fs-label);
  color: var(--app-text);
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  overflow-wrap: anywhere;
}
</style>
