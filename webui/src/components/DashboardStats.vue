<script setup>
import {
  DataAnalysis,
  DocumentChecked,
  Warning,
  Clock
} from '@element-plus/icons-vue'
import { formatNumber, t } from '../i18n/index.js'

const props = defineProps({
  summary: {
    type: Object,
    default: () => ({
      total: 0,
      block: 0,
      allow: 0,
      unknown: 0,
      queued: 0,
      failed: 0
    })
  }
})

const emit = defineEmits(['click-risk', 'click-total'])

function calculateRate(block, total) {
  if (!total) return 0
  return Number(((block / total) * 100).toFixed(1))
}
</script>

<template>
  <div class="section-card">
    <!-- 4 张核心统计指标卡片 -->
    <el-row :gutter="16" class="stat-grid">
      <el-col :xs="24" :sm="12" :lg="8">
        <el-card
          shadow="never"
          class="stat-card clickable is-lead"
          :class="{ 'has-risk': (summary.block || 0) > 0 }"
          @click="emit('click-risk')"
        >
          <div class="stat-header">
            <span class="stat-title">{{ t('stats.pendingHighRisk') }}</span>
            <el-icon class="text-danger"><Warning /></el-icon>
          </div>
          <div class="stat-value text-danger">{{ formatNumber(summary.block || 0) }}</div>
          <div class="stat-footer">{{ t('stats.pendingHighRiskHint') }}</div>
        </el-card>
      </el-col>

      <el-col :xs="12" :sm="6" :lg="5">
        <el-card shadow="never" class="stat-card clickable" @click="emit('click-total')">
          <div class="stat-header">
            <span class="stat-title">{{ t('stats.totalRequests') }}</span>
            <el-icon class="text-primary"><DocumentChecked /></el-icon>
          </div>
          <div class="stat-value text-primary">{{ formatNumber(summary.total || 0) }}</div>
          <div class="stat-footer">{{ t('stats.totalRequestsHint') }}</div>
        </el-card>
      </el-col>

      <el-col :xs="12" :sm="6" :lg="5">
        <el-card shadow="never" class="stat-card">
          <div class="stat-header">
            <span class="stat-title">{{ t('stats.riskRatio') }}</span>
            <el-icon class="text-warning"><DataAnalysis /></el-icon>
          </div>
          <div class="stat-value text-warning">
            {{ calculateRate(summary.block, summary.total) }}%
          </div>
          <div class="stat-footer">{{ t('stats.riskRatioHint') }}</div>
        </el-card>
      </el-col>

      <el-col :xs="24" :sm="12" :lg="6">
        <el-card shadow="never" class="stat-card">
          <div class="stat-header">
            <span class="stat-title">{{ t('stats.processingFailed') }}</span>
            <el-icon class="text-muted"><Clock /></el-icon>
          </div>
          <div class="stat-value text-secondary">
            {{ formatNumber((summary.queued || 0) + (summary.failed || 0)) }}
          </div>
          <div class="stat-footer">
            {{ t('stats.processingHint', { queued: formatNumber(summary.queued || 0), failed: formatNumber(summary.failed || 0) }) }}
          </div>
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>
