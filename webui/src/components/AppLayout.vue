<script setup>
import { computed, ref } from 'vue'
import {
  Connection,
  DataAnalysis,
  DocumentChecked,
  Expand,
  Fold,
  FolderOpened,
  List,
  Odometer,
  Operation,
  Setting,
  Tools,
  TrendCharts,
  Warning
} from '@element-plus/icons-vue'
import BrandMark from './BrandMark.vue'
import LocaleSwitch from './LocaleSwitch.vue'
import { t } from '../i18n/index.js'

const props = defineProps({
  activePath: {
    type: String,
    default: '/'
  },
  activeSearch: {
    type: String,
    default: ''
  },
  navigate: {
    type: Function,
    required: true
  }
})

const isCollapsed = ref(false)
const isMobileOpen = ref(false)

const activeMenuIndex = computed(() => {
  const p = props.activePath
  const s = props.activeSearch || ''
  const q = new URLSearchParams(s)
  const view = q.get('view')

  if (p === '/ingress/manage') return '/ingress/manage'
  if (p.startsWith('/ingress')) return '/ingress'
  if (p === '/') return '/'
  if (p === '/policy-monitor') return '/policy-monitor'
  if (p.startsWith('/traces')) {
    if (!p.match(/^\/traces\/[0-9a-f]{32}/)) {
      if (view === 'risk') return '/traces?view=risk'
      if (view === 'teacher') return '/traces?view=teacher'
      return '/traces'
    }
    return '/traces'
  }
  if (p === '/system/policies') return '/system/policies'
  if (p === '/system/settings') return '/system/settings'
  if (p.startsWith('/system')) return '/system/policies'
  return '/'
})

const breadcrumbItems = computed(() => {
  const p = props.activePath
  const s = props.activeSearch || ''
  const q = new URLSearchParams(s)
  const view = q.get('view')

  if (p === '/ingress/manage') {
    return [
      { label: t('nav.ingress'), path: '/ingress' },
      { label: t('nav.ingressManage') }
    ]
  }
  if (p.startsWith('/ingress')) {
    return [
      { label: t('nav.ingress'), path: '/ingress' },
      { label: t('nav.ingressPolicies') }
    ]
  }
  if (p === '/') {
    return [
      { label: t('nav.overview'), path: '/' },
      { label: t('nav.overviewSummary') }
    ]
  }
  if (p === '/policy-monitor') {
    return [
      { label: t('nav.overview'), path: '/' },
      { label: t('nav.policyMonitor') }
    ]
  }
  if (p.startsWith('/traces')) {
    const isDetail = p.match(/^\/traces\/([0-9a-f]{32})/)
    if (isDetail) {
      const traceId = isDetail[1]
      return [
        { label: t('nav.auditRecords'), path: '/traces' },
        { label: t('nav.recordDetail'), path: p },
        { label: `${traceId.slice(0, 8)}...` }
      ]
    }
    let sub = t('nav.allRequests')
    let subPath = '/traces'
    if (view === 'risk') {
      sub = t('nav.machineHighRisk')
      subPath = '/traces?view=risk'
    } else if (view === 'teacher') {
      sub = t('nav.teacherReview')
      subPath = '/traces?view=teacher'
    }
    return [
      { label: t('nav.auditRecords'), path: '/traces' },
      { label: sub, path: subPath }
    ]
  }
  if (p === '/system/policies') {
    return [
      { label: t('nav.system'), path: '/system/policies' },
      { label: t('nav.policyManagement') }
    ]
  }
  if (p === '/system/settings') {
    return [
      { label: t('nav.system'), path: '/system/policies' },
      { label: t('nav.systemSettings') }
    ]
  }
  if (p.startsWith('/system')) {
    return [
      { label: t('nav.system'), path: '/system/policies' },
      { label: t('nav.policyManagement') }
    ]
  }
  return [{ label: t('nav.overview'), path: '/' }]
})

function handleMenuSelect(index) {
  props.navigate(index)
  isMobileOpen.value = false
}

function handleBrandClick() {
  props.navigate('/')
  isMobileOpen.value = false
}

function toggleMobileSidebar() {
  isMobileOpen.value = !isMobileOpen.value
}
</script>

<template>
  <div class="app-layout">
    <!-- 移动端遮罩层 -->
    <div
      v-if="isMobileOpen"
      class="mobile-backdrop"
      @click="isMobileOpen = false"
    ></div>

    <!-- 左侧一二级菜单侧边栏 -->
    <aside
      class="app-sidebar"
      :class="{
        'is-collapsed': isCollapsed,
        'mobile-open': isMobileOpen
      }"
    >
      <!-- 品牌标识 -->
      <div class="sidebar-brand" @click="handleBrandClick">
        <div class="brand-icon">
          <BrandMark />
        </div>
        <div v-show="!isCollapsed" class="brand-text">
          <span class="brand-title">{{ t('app.brand') }}</span>
          <span class="brand-sub">Agent Audit · OSS Lite</span>
        </div>
      </div>

      <!-- 侧边栏菜单：接入点(1) -> 审核概况(2) -> 审核明细(3) -> 系统(4) -->
      <div class="sidebar-menu-wrapper">
        <el-menu
          :default-active="activeMenuIndex"
          :default-openeds="['ingress', 'overview', 'traces', 'system']"
          :collapse="isCollapsed"
          :collapse-transition="false"
          class="sidebar-menu"
          @select="handleMenuSelect"
        >
          <!-- 1. 接入点 (第一个菜单) -->
          <el-sub-menu index="ingress">
            <template #title>
              <el-icon><Connection /></el-icon>
              <span class="sub-menu-label" @click.stop="props.navigate('/ingress')">{{ t('nav.ingress') }}</span>
            </template>
            <el-menu-item index="/ingress">
              <el-icon><Operation /></el-icon>
              <template #title>{{ t('nav.ingressPolicies') }}</template>
            </el-menu-item>
            <el-menu-item index="/ingress/manage">
              <el-icon><Setting /></el-icon>
              <template #title>{{ t('nav.ingressManage') }}</template>
            </el-menu-item>
          </el-sub-menu>

          <!-- 2. 审核概况 (第二个菜单) -->
          <el-sub-menu index="overview">
            <template #title>
              <el-icon><DataAnalysis /></el-icon>
              <span class="sub-menu-label" @click.stop="props.navigate('/')">{{ t('nav.overview') }}</span>
            </template>
            <el-menu-item index="/">
              <el-icon><Odometer /></el-icon>
              <template #title>{{ t('nav.overviewSummary') }}</template>
            </el-menu-item>
            <el-menu-item index="/policy-monitor">
              <el-icon><TrendCharts /></el-icon>
              <template #title>{{ t('nav.policyMonitor') }}</template>
            </el-menu-item>
          </el-sub-menu>

          <!-- 3. 审核明细 (第三个菜单) -->
          <el-sub-menu index="traces">
            <template #title>
              <el-icon><FolderOpened /></el-icon>
              <span class="sub-menu-label" @click.stop="props.navigate('/traces')">{{ t('nav.auditRecords') }}</span>
            </template>
            <el-menu-item index="/traces">
              <el-icon><List /></el-icon>
              <template #title>{{ t('nav.allRequests') }}</template>
            </el-menu-item>
            <el-menu-item index="/traces?view=risk">
              <el-icon><Warning /></el-icon>
              <template #title>{{ t('nav.machineHighRisk') }}</template>
            </el-menu-item>
          </el-sub-menu>

          <!-- 4. 系统 (最后一个菜单) -->
          <el-sub-menu index="system">
            <template #title>
              <el-icon><Tools /></el-icon>
              <span class="sub-menu-label" @click.stop="props.navigate('/system/policies')">{{ t('nav.system') }}</span>
            </template>
            <el-menu-item index="/system/policies">
              <el-icon><DocumentChecked /></el-icon>
              <template #title>{{ t('nav.policyManagement') }}</template>
            </el-menu-item>
            <el-menu-item index="/system/settings">
              <el-icon><Setting /></el-icon>
              <template #title>{{ t('nav.systemSettings') }}</template>
            </el-menu-item>
          </el-sub-menu>
        </el-menu>
      </div>

      <!-- 侧边栏底部折叠栏与运行状态 -->
      <div class="sidebar-footer">
        <div v-show="!isCollapsed" class="sidebar-status">
          <span class="status-dot"></span>
          <span class="status-text">{{ t('shell.engineRunning') }}</span>
        </div>
        <button
          type="button"
          class="collapse-toggle-btn"
          :title="isCollapsed ? t('shell.expandMenu') : t('shell.collapseMenu')"
          @click="isCollapsed = !isCollapsed"
        >
          <el-icon :size="16">
            <Expand v-if="isCollapsed" />
            <Fold v-else />
          </el-icon>
        </button>
      </div>
    </aside>

    <!-- 右侧主体内容区域 -->
    <div class="app-main-wrapper">
      <!-- 顶部工作台面包屑栏 -->
      <header class="app-topbar">
        <div class="topbar-left">
          <!-- 移动端侧边栏切换按钮 -->
          <button
            type="button"
            class="mobile-menu-btn"
            @click="toggleMobileSidebar"
          >
            <el-icon :size="18"><Fold /></el-icon>
          </button>

          <el-breadcrumb separator="/">
            <el-breadcrumb-item
              v-for="(item, idx) in breadcrumbItems"
              :key="idx"
            >
              <a
                v-if="item.path && idx < breadcrumbItems.length - 1"
                href="#"
                @click.prevent="navigate(item.path)"
              >
                {{ item.label }}
              </a>
              <span v-else>{{ item.label }}</span>
            </el-breadcrumb-item>
          </el-breadcrumb>
        </div>

        <div class="topbar-right">
          <LocaleSwitch />
          <el-tag size="small" type="success" effect="light" round>
            <span class="topbar-dot"></span>
            {{ t('shell.engineOk') }}
          </el-tag>
          <el-tag size="small" type="info" effect="plain" round>
            UTC+8
          </el-tag>
        </div>
      </header>

      <!-- 页面内容插槽 -->
      <main class="main-content">
        <slot />
      </main>
    </div>
  </div>
</template>
