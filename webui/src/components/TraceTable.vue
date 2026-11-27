<script setup>
import { View } from '@element-plus/icons-vue'
import { categoryTagList } from '../utils/category.js'
import { decisionMeta, statusMeta } from '../utils/labels.js'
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

</script>

<template>
  <div class="trace-table-wrapper">
    <!-- 移动端卡片列表：只读展示，点击进详情 -->
    <div v-if="isMobile" v-loading="loading" class="mobile-card-list">
      <div
        v-for="row in items"
        :key="row.trace_id"
        class="mobile-card"
        @click="emit('view-detail', row.trace_id)"
      >
        <div class="mobile-card-head">
          <span class="cell-time">{{ formatDateTime(row.received_at, { withYear: false, withSeconds: true }) }}</span>
          <el-tag
            :type="decisionMeta(row.decision).type"
            :effect="row.decision === 'block' ? 'dark' : 'plain'"
            size="small"
            class="tag-strong"
          >
            {{ decisionMeta(row.decision).text }}
          </el-tag>
        </div>
        <div class="mobile-card-tool">{{ row.tool }}</div>
        <div class="tag-row">
          <el-tag size="small" type="primary" effect="plain" class="tag-mono">
            {{ row.agent }} / {{ row.app }}
          </el-tag>
          <el-tag
            v-for="cat in categoryTagList(row.categories)"
            :key="cat.code"
            type="danger"
            size="small"
            effect="plain"
          >
            {{ cat.name }}
          </el-tag>
        </div>
        <div class="mobile-card-foot">
          <span class="link-action">
            {{ t('table.viewDetail') }}
            <el-icon class="icon-gap"><View /></el-icon>
          </span>
        </div>
      </div>
      <el-empty v-if="!loading && items.length === 0" :description="emptyText || t('table.emptyTraces')" :image-size="80" />
    </div>

    <el-table
      v-else
      v-loading="loading"
      :data="items"
      border
      stripe
      class="data-table"
      highlight-current-row
    >
      <el-table-column :label="t('table.receivedAt')" width="170">
        <template #default="{ row }">
          <span class="cell-time">
            {{ formatDateTime(row.received_at, { withYear: false, withSeconds: true }) }}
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

      <el-table-column :label="t('table.tool')" width="170" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="cell-tool">
            {{ row.tool }}
          </span>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.status')" width="110" align="center">
        <template #default="{ row }">
          <el-tag :type="statusMeta(row.status).type" size="small">
            {{ statusMeta(row.status).text }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.decision')" width="150" align="center">
        <template #default="{ row }">
          <el-tag
            :type="decisionMeta(row.decision).type"
            :effect="row.decision === 'block' ? 'dark' : 'plain'"
            size="small"
            class="tag-strong"
          >
            {{ decisionMeta(row.decision).text }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.categories')" min-width="180">
        <template #default="{ row }">
          <div v-if="row.categories && row.categories.length > 0" class="tag-row">
            <el-tag
              v-for="cat in categoryTagList(row.categories)"
              :key="cat.code"
              type="danger"
              size="small"
              effect="plain"
            >
              {{ cat.name }}
            </el-tag>
          </div>
          <span v-else class="cell-empty">—</span>
        </template>
      </el-table-column>

      <el-table-column :label="t('table.actions')" width="130" fixed="right" align="center">
        <template #default="{ row }">
          <el-button
            type="primary"
            link
            size="small"
            :icon="View"
            @click="emit('view-detail', row.trace_id)"
          >
            {{ t('table.viewDetail') }}
          </el-button>
        </template>
      </el-table-column>

      <template #empty>
        <el-empty :description="emptyText || t('table.emptyTraces')" :image-size="80" />
      </template>
    </el-table>
  </div>
</template>
