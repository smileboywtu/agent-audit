<script setup>
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import * as echarts from 'echarts/core'
import { chart as chartColors } from './styles/chart.js'
import { formatMonthDayTime, locale, t } from './i18n/index.js'

const prefersReducedMotion = typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches

const props = defineProps({
  points: { type: Array, required: true },
  bucket: { type: String, required: true }
})
const element = ref(null)
let chart = null
let observer = null

function formatTime(value) {
  return formatMonthDayTime(value, { withHour: props.bucket === 'hour' })
}

async function render() {
  await nextTick()
  if (!element.value) return
  if (!props.points || props.points.length === 0) {
    if (chart) {
      chart.dispose()
      chart = null
    }
    return
  }

  if (!chart) {
    chart = echarts.init(element.value, null, { renderer: 'canvas' })
  }

  const times = props.points.map(p => formatTime(p.at))
  const totals = props.points.map(p => p.total)
  const blocks = props.points.map(p => p.block)
  const rates = props.points.map(p => p.total > 0 ? Number(((p.block / p.total) * 100).toFixed(1)) : 0)

  const option = {
    animationDuration: prefersReducedMotion ? 0 : 400,
    tooltip: {
      trigger: 'axis',
      backgroundColor: 'rgba(255, 255, 255, 0.96)',
      borderColor: chartColors.cardBorder,
      borderWidth: 1,
      padding: [12, 16],
      textStyle: { color: chartColors.text, fontSize: 13 },
      extraCssText: 'box-shadow: 0 4px 16px rgba(0, 0, 0, 0.08); border-radius: 8px;'
    },
    legend: {
      top: 0,
      left: 'center',
      icon: 'circle',
      itemWidth: 8,
      itemHeight: 8,
      textStyle: { color: chartColors.secondary, fontSize: 13 }
    },
    grid: {
      left: '1%',
      right: '2%',
      top: 40,
      bottom: 10,
      containLabel: true
    },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: times,
      axisLine: { lineStyle: { color: chartColors.border } },
      axisTick: { show: false },
      axisLabel: {
        color: chartColors.muted,
        fontSize: 12,
        hideOverlap: true
      }
    },
    yAxis: [
      {
        type: 'value',
        name: t('chart.auditRequestsY'),
        nameTextStyle: { color: chartColors.muted, fontSize: 12, align: 'left' },
        minInterval: 1,
        axisLabel: { color: chartColors.muted, fontSize: 12 },
        splitLine: { lineStyle: { color: chartColors.divider, type: 'dashed' } }
      },
      {
        type: 'value',
        name: t('chart.riskRatioY'),
        nameTextStyle: { color: chartColors.muted, fontSize: 12, align: 'right' },
        min: 0,
        max: 100,
        axisLabel: {
          color: chartColors.warning,
          fontSize: 12,
          formatter: '{value}%'
        },
        splitLine: { show: false }
      }
    ],
    series: [
      {
        name: t('chart.auditRequests'),
        type: 'line',
        smooth: 0.35,
        showSymbol: false,
        symbolSize: 6,
        itemStyle: { color: chartColors.primary },
        lineStyle: { width: 2.5, color: chartColors.primary },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: 'rgba(64, 158, 255, 0.22)' },
              { offset: 1, color: 'rgba(64, 158, 255, 0.01)' }
            ]
          }
        },
        data: totals
      },
      {
        name: t('chart.machineHighRisk'),
        type: 'line',
        smooth: 0.35,
        showSymbol: false,
        symbolSize: 6,
        itemStyle: { color: chartColors.danger },
        lineStyle: { width: 2.5, color: chartColors.danger },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: 'rgba(245, 108, 108, 0.22)' },
              { offset: 1, color: 'rgba(245, 108, 108, 0.01)' }
            ]
          }
        },
        data: blocks
      },
      {
        name: t('chart.riskRatio'),
        type: 'line',
        yAxisIndex: 1,
        smooth: 0.35,
        showSymbol: false,
        symbolSize: 6,
        itemStyle: { color: chartColors.warning },
        lineStyle: { width: 2, type: 'dashed', color: chartColors.warning },
        tooltip: {
          valueFormatter: value => `${value}%`
        },
        data: rates
      }
    ]
  }

  chart.setOption(option, true)

  if (!observer && element.value) {
    observer = new ResizeObserver(() => chart?.resize())
    observer.observe(element.value)
  }
}

watch(() => [props.points, props.bucket, locale.value], render, { immediate: true })

onBeforeUnmount(() => {
  observer?.disconnect()
  observer = null
  chart?.dispose()
  chart = null
})
</script>

<template>
  <div v-if="points && points.length > 0" ref="element" class="trend-chart-container" :aria-label="t('chart.ariaOverview')"></div>
  <el-empty v-else :description="t('chart.noTrendData')" :image-size="80" />
</template>
