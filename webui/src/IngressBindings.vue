<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Setting } from '@element-plus/icons-vue'
import { useIsMobile } from './composables/useIsMobile.js'
import { t } from './i18n/index.js'
import { modeShortLabel } from './utils/labels.js'

const isMobile = useIsMobile()
const props = defineProps({
  navigate: { type: Function, required: true },
  subView: { type: String, default: 'bindings' }
})

const modes = computed(() => [
  { value: 'off', label: t('policy.modeOff') },
  { value: 'shadow', label: t('policy.modeShadow') },
  { value: 'enforce', label: t('policy.modeEnforce') }
])
const modeHint = computed(() => ({
  off: t('ingress.modeHintOff'),
  shadow: t('ingress.modeHintShadow'),
  enforce: t('ingress.modeHintEnforce')
}))
const statusLabel = computed(() => ({
  discovered: t('ingress.statusDiscovered'),
  active: t('ingress.statusActive'),
  disabled: t('ingress.statusDisabled'),
  archived: t('ingress.statusArchived')
}))

const loading = ref(true)
const error = ref('')
const policies = ref([])
const ingresses = ref([])
const selected = ref('')
const drafts = ref({})
const saving = ref('')

// 名单策略（接入点视角）：生效模式 = 本接入点覆盖 ?? 全局绑定 ?? 关闭。
// 保存 = PUT 覆盖绑定；恢复继承 = DELETE 覆盖绑定。全局模式变更入口在策略管理页。
const listPolicies = ref([])
const listDrafts = ref({})
const listSaving = ref('')

function listEffectiveOf(row) {
  return row.override_mode || row.global_mode || 'off'
}

function listDirty(row) {
  const current = listDrafts.value[row.policy_key]
  return current !== undefined && current !== listEffectiveOf(row)
}

function overrideHint(row) {
  if (row.override_mode) return t('ingress.overrideHint', { mode: row.global_mode ? modeShortLabel(row.global_mode) : t('ingress.notMounted') })
  if (row.global_mode) return t('ingress.inheritHint', { mode: modeShortLabel(row.global_mode) })
  return t('ingress.localOnlyHint')
}

const listHint = overrideHint

async function loadListPolicies() {
  if (!current.value) {
    listPolicies.value = []
    return
  }
  try {
    const response = await fetch(
      `/v2/ingress-points/${encodeURIComponent(current.value.agent_type)}/${encodeURIComponent(current.value.app_key)}/list-policies`,
      { cache: 'no-store' })
    if (!response.ok) throw new Error(t('ingress.listReadFailed'))
    const body = await response.json()
    listPolicies.value = body.items || []
    const next = {}
    for (const row of listPolicies.value) next[row.policy_key] = listEffectiveOf(row)
    listDrafts.value = next
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.listReadFailed'))
  }
}

async function saveListMode(row) {
  const mode = listDrafts.value[row.policy_key]
  if (!mode) return
  listSaving.value = row.policy_key
  try {
    const response = await fetch(
      `/v2/ingress-points/${encodeURIComponent(current.value.agent_type)}/${encodeURIComponent(current.value.app_key)}/list-bindings/${encodeURIComponent(row.policy_key)}`,
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, expected_revision: row.override_revision || 0 })
      })
    if (response.status === 409) {
      ElMessage.warning(t('policy.bindingConflict'))
      await loadListPolicies()
      return
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('ingress.modeSaveFailed'))
    }
    ElMessage.success(t('policy.bindingSaved'))
    await loadListPolicies()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.modeSaveFailed'))
  } finally {
    listSaving.value = ''
  }
}

async function inheritListMode(row) {
  listSaving.value = row.policy_key
  try {
    const response = await fetch(
      `/v2/ingress-points/${encodeURIComponent(current.value.agent_type)}/${encodeURIComponent(current.value.app_key)}/list-bindings/${encodeURIComponent(row.policy_key)}`,
      { method: 'DELETE' })
    if (response.status === 409) {
      ElMessage.warning(t('policy.bindingConflict'))
      await loadListPolicies()
      return
    }
    if (!response.ok && response.status !== 404) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('ingress.inheritFailed'))
    }
    ElMessage.success(t('ingress.restored'))
    await loadListPolicies()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.inheritFailed'))
  } finally {
    listSaving.value = ''
  }
}

// 条件策略（接入点视角）：与名单策略同构，只改模式不改规则。
const exprPolicies = ref([])
const exprDrafts = ref({})
const exprSaving = ref('')

function exprEffectiveOf(row) {
  return row.override_mode || row.global_mode || 'off'
}

function exprDirty(row) {
  const current = exprDrafts.value[row.policy_key]
  return current !== undefined && current !== exprEffectiveOf(row)
}

const exprHint = overrideHint

async function loadExprPolicies() {
  if (!current.value) {
    exprPolicies.value = []
    return
  }
  try {
    const response = await fetch(
      `/v2/ingress-points/${encodeURIComponent(current.value.agent_type)}/${encodeURIComponent(current.value.app_key)}/expression-policies`,
      { cache: 'no-store' })
    if (!response.ok) throw new Error(t('ingress.exprReadFailed'))
    const body = await response.json()
    exprPolicies.value = body.items || []
    const next = {}
    for (const row of exprPolicies.value) next[row.policy_key] = exprEffectiveOf(row)
    exprDrafts.value = next
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.exprReadFailed'))
  }
}

async function saveExprMode(row) {
  const mode = exprDrafts.value[row.policy_key]
  if (!mode) return
  exprSaving.value = row.policy_key
  try {
    const response = await fetch(
      `/v2/ingress-points/${encodeURIComponent(current.value.agent_type)}/${encodeURIComponent(current.value.app_key)}/expression-bindings/${encodeURIComponent(row.policy_key)}`,
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, expected_revision: row.override_revision || 0 })
      })
    if (response.status === 409) {
      ElMessage.warning(t('policy.bindingConflict'))
      await loadExprPolicies()
      return
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('ingress.modeSaveFailed'))
    }
    ElMessage.success(t('policy.bindingSaved'))
    await loadExprPolicies()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.modeSaveFailed'))
  } finally {
    exprSaving.value = ''
  }
}

async function inheritExprMode(row) {
  exprSaving.value = row.policy_key
  try {
    const response = await fetch(
      `/v2/ingress-points/${encodeURIComponent(current.value.agent_type)}/${encodeURIComponent(current.value.app_key)}/expression-bindings/${encodeURIComponent(row.policy_key)}`,
      { method: 'DELETE' })
    if (response.status === 409) {
      ElMessage.warning(t('policy.bindingConflict'))
      await loadExprPolicies()
      return
    }
    if (!response.ok && response.status !== 404) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('ingress.inheritFailed'))
    }
    ElMessage.success(t('ingress.restored'))
    await loadExprPolicies()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.inheritFailed'))
  } finally {
    exprSaving.value = ''
  }
}

// 接入点管理对话框：include_disabled=1 拉全量，switch 只影响展示口径
// （默认列表与首页卡片隐藏，采集与审核不受影响）。
const manageVisible = ref(false)
const manageLoading = ref(false)
const manageItems = ref([])
const switching = ref('')

const policyByKey = computed(() => Object.fromEntries(policies.value.map(item => [item.policy_key, item])))
const current = computed(() => ingresses.value.find(item => keyOf(item) === selected.value) || null)

const TARGET_KEYS = {
  skill: 'policy.targetSkill',
  tool: 'policy.targetTool',
  content: 'policy.targetContent',
  llm_model: 'policy.targetLlmModel',
  file_operation: 'policy.targetFileOperation'
}

function targetLabel(value) {
  const key = TARGET_KEYS[value]
  return key ? t(key) : value
}

function modeLabel(value) {
  return modes.value.find(item => item.value === value)?.label || t('ingress.modeInherit')
}

function modeTag(value) {
  if (value === 'enforce') return 'success'
  if (value === 'shadow') return 'warning'
  return 'info'
}

function keyOf(item) {
  return `${item.agent_type}/${item.app_key}`
}

function summary(item) {
  const counts = {}
  for (const binding of item.bindings || []) counts[binding.mode] = (counts[binding.mode] || 0) + 1
  const parts = modes.value.filter(mode => counts[mode.value]).map(mode => `${counts[mode.value]} ${mode.label}`)
  return t('ingress.bindingCountSummary', { count: (item.bindings || []).length, parts: parts.join(' · ') || t('ingress.noBindings') })
}

function allowedModes(policyKey) {
  const allowed = new Set(policyByKey.value[policyKey]?.allowed_modes || modes.value.map(item => item.value))
  return modes.value.filter(item => allowed.has(item.value))
}

function draftOf(binding) {
  return drafts.value[binding.policy_key] || binding.mode
}

function dirty(binding) {
  return draftOf(binding) !== binding.mode
}

async function load(keepSelection = true) {
  loading.value = true
  error.value = ''
  try {
    const [policyRes, ingressRes] = await Promise.all([
      fetch('/v2/policies', { cache: 'no-store' }),
      fetch('/v2/ingress-points', { cache: 'no-store' })
    ])
    if (!policyRes.ok || !ingressRes.ok) throw new Error(t('ingress.catalogReadFailed'))
    const policyBody = await policyRes.json()
    const ingressBody = await ingressRes.json()
    policies.value = policyBody.policies || []
    ingresses.value = ingressBody.ingress_points || []
    if (!keepSelection || !ingresses.value.some(item => keyOf(item) === selected.value)) {
      selected.value = ingresses.value.length ? keyOf(ingresses.value[0]) : ''
    }
    drafts.value = {}
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : t('ingress.ingressReadFailed')
  } finally {
    loading.value = false
  }
}

async function save(binding) {
  saving.value = binding.policy_key
  try {
    const response = await fetch(`/v2/ingress-points/${encodeURIComponent(binding.agent_type)}/${encodeURIComponent(binding.app_key)}/bindings/${encodeURIComponent(binding.policy_key)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: draftOf(binding), expected_revision: binding.revision })
    })
    if (response.status === 409) {
      ElMessage.warning(t('policy.bindingConflict'))
      await load()
      return
    }
    if (!response.ok) throw new Error(t('ingress.modeSaveFailed'))
    ElMessage.success(t('policy.bindingSaved'))
    await load()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.modeSaveFailed'))
  } finally {
    saving.value = ''
  }
}

function openDashboard() {
  if (!current.value) return
  props.navigate(`/?ingress=${encodeURIComponent(`${current.value.agent_type} / ${current.value.app_key}`)}`)
}

async function loadManage() {
  manageLoading.value = true
  try {
    const response = await fetch('/v2/ingress-points?include_disabled=1', { cache: 'no-store' })
    if (!response.ok) throw new Error(t('ingress.ingressReadFailed'))
    const body = await response.json()
    manageItems.value = body.ingress_points || []
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.ingressReadFailed'))
  } finally {
    manageLoading.value = false
  }
}

async function openManage() {
  props.navigate('/ingress/manage')
}

function goToPolicy(item) {
  selected.value = keyOf(item)
  props.navigate('/ingress')
}

function goToTraces(item) {
  props.navigate(`/traces?ingress=${encodeURIComponent(`${item.agent_type}/${item.app_key}`)}`)
}

function isEnabled(item) {
  return item.status !== 'disabled'
}

async function handleSwitch(item, value) {
  const id = keyOf(item)
  const target = value ? 'active' : 'disabled'
  switching.value = id
  try {
    const response = await fetch(`/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/status`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: target, expected_revision: item.revision })
    })
    if (response.status === 409) {
      ElMessage.warning(t('ingress.statusConflict'))
      await loadManage()
      await load()
      return
    }
    if (!response.ok) throw new Error(t('ingress.statusSaveFailed'))
    ElMessage.success(value ? t('ingress.enabled') : t('ingress.disabled'))
    await Promise.all([loadManage(), load()])
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('ingress.statusSaveFailed'))
  } finally {
    switching.value = ''
  }
}

function openTraces() {
  if (!current.value) return
  props.navigate(`/traces?ingress=${encodeURIComponent(`${current.value.agent_type}/${current.value.app_key}`)}`)
}

onMounted(() => {
  if (props.subView === 'manage') {
    loadManage()
  } else {
    load(false)
    loadListPolicies()
    loadExprPolicies()
  }
})

watch(current, () => {
  if (props.subView !== 'manage') {
    loadListPolicies()
    loadExprPolicies()
  }
})

watch(() => props.subView, (newVal) => {
  if (newVal === 'manage') {
    loadManage()
  } else {
    load(true)
    loadListPolicies()
    loadExprPolicies()
  }
})
</script>

<template>
  <div class="page-container">
    <!-- 接入点管理视图 (第二级菜单) -->
    <div v-if="subView === 'manage'">
      <div class="page-header">
        <div>
          <h1>{{ t('ingress.manageTitle') }}</h1>
          <p>{{ t('ingress.manageSubtitle') }}</p>
        </div>
        <div class="page-header-actions">
          <el-button :icon="Refresh" :loading="manageLoading" @click="loadManage">{{ t('common.refresh') }}</el-button>
          <el-button type="primary" plain @click="navigate('/ingress')">{{ t('ingress.goToPolicies') }}</el-button>
        </div>
      </div>

      <el-card shadow="never">
        <el-alert
          type="info"
          :closable="false"
          show-icon
          :title="t('ingress.toggleNoticeTitle')"
          :description="t('ingress.toggleNoticeDescription')"
          class="u-mb-4"
        />
        <el-table v-loading="manageLoading" :data="manageItems" border size="default" class="data-table">
          <el-table-column :label="t('detail.ingress')" min-width="240">
            <template #default="{ row }">
              <div class="manage-ingress-name">
                <strong class="cell-mono">{{ row.agent_type }} / {{ row.app_key }}</strong>
                <span>{{ row.auto_discovered ? t('ingress.autoDiscovered') : t('ingress.configured') }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="t('ingress.status')" width="120" align="center">
            <template #default="{ row }">
              <el-tag
                :type="row.status === 'disabled' ? 'info' : 'success'"
                size="small"
                effect="plain"
              >
                {{ statusLabel[row.status] || row.status }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('ingress.listVisibility')" width="140" align="center">
            <template #default="{ row }">
              <el-switch
                :model-value="isEnabled(row)"
                :loading="switching === keyOf(row)"
                @change="value => handleSwitch(row, value)"
              />
            </template>
          </el-table-column>
          <el-table-column :label="t('ingress.actions')" width="200" align="right">
            <template #default="{ row }">
              <el-button
                link
                type="primary"
                size="small"
                @click="goToPolicy(row)"
              >
                {{ t('ingress.policyConfig') }}
              </el-button>
              <el-button
                link
                type="primary"
                size="small"
                @click="goToTraces(row)"
              >
                {{ t('nav.auditRecords') }}
              </el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>

    <!-- 接入点策略配置视图 (第一级子菜单) -->
    <div v-else>
      <div class="page-header">
        <div>
          <h1>{{ t('ingress.title') }}</h1>
          <p>{{ t('ingress.subtitle') }}</p>
        </div>
        <div class="page-header-actions">
          <el-button type="primary" plain :icon="Setting" @click="openManage">{{ t('ingress.manageButton') }}</el-button>
        </div>
      </div>

      <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" class="u-mb-4" />

      <el-alert
        v-if="isMobile"
        type="info"
        :closable="false"
        show-icon
        :title="t('ingress.mobileTitle')"
        :description="t('ingress.mobileDescription')"
        class="u-mb-4"
      />
      <el-skeleton v-if="loading && !ingresses.length" :rows="6" animated />

      <div v-else class="ingress-layout">
        <el-card shadow="never" class="ingress-list-card">
          <template #header>
            <div class="section-head">
              <span class="section-title">{{ t('ingress.selectIngress') }}</span>
              <span class="section-meta">{{ t('ingress.count', { count: ingresses.length }) }}</span>
            </div>
          </template>
          <button
            v-for="item in ingresses"
            :key="keyOf(item)"
            class="ingress-select"
            :class="{ active: keyOf(item) === selected }"
            @click="selected = keyOf(item)"
          >
            <strong>{{ item.agent_type }} / {{ item.app_key }}</strong>
            <span>{{ summary(item) }}</span>
          </button>
          <el-empty v-if="!ingresses.length" :description="t('ingress.empty')" :image-size="60" />
        </el-card>

        <div v-if="current" class="policy-workspace">
          <div class="ingress-context">
            <div>
              <div class="ingress-context-title">
                <strong>{{ current.agent_type }} / {{ current.app_key }}</strong>
                <el-tag size="small" :type="current.status === 'disabled' ? 'info' : 'success'" effect="plain">
                  {{ statusLabel[current.status] || current.status }}
                </el-tag>
              </div>
              <p>{{ t('ingress.contextSummary', { detectors: current.bindings.length, lists: listPolicies.length }) }}</p>
            </div>
            <div class="ingress-context-actions">
              <el-button @click="openDashboard">{{ t('ingress.viewOverview') }}</el-button>
              <el-button @click="openTraces">{{ t('nav.auditRecords') }}</el-button>
            </div>
          </div>

          <section class="policy-group">
            <div class="policy-group-head">
              <div>
                <h2>{{ t('ingress.detectors') }}</h2>
                <p>{{ t('ingress.detectorsHint') }}</p>
              </div>
              <span>{{ t('ingress.entriesCount', { count: current.bindings.length }) }}</span>
            </div>

          <article v-for="binding in current.bindings" :key="binding.policy_key" class="policy-row">
            <div class="binding-title">
              <div class="policy-name-line">
                <strong>{{ policyByKey[binding.policy_key]?.display_name || binding.policy_key }}</strong>
                <el-tag :type="modeTag(draftOf(binding))" size="small" effect="plain">{{ modeLabel(draftOf(binding)) }}</el-tag>
              </div>
              <span>{{ t('ingress.versionMeta', { version: policyByKey[binding.policy_key]?.version || '—', revision: binding.revision }) }}</span>
            </div>
            <p>{{ policyByKey[binding.policy_key]?.description || t('ingress.publishedReadonly') }}</p>
            <div class="binding-controls">
              <span class="control-label">{{ t('ingress.modeLabel') }}</span>
              <el-radio-group :model-value="draftOf(binding)" @change="drafts[binding.policy_key] = $event">
                <el-radio-button v-for="mode in allowedModes(binding.policy_key)" :key="mode.value" :value="mode.value">
                  {{ mode.label }}
                </el-radio-button>
              </el-radio-group>
              <span class="mode-hint">{{ modeHint[draftOf(binding)] }}</span>
              <div class="binding-actions">
                <el-button type="primary" :disabled="!dirty(binding)" :loading="saving === binding.policy_key" @click="save(binding)">{{ t('common.save') }}</el-button>
              </div>
            </div>
          </article>
          <el-empty v-if="!current.bindings.length" :description="t('ingress.noDetectors')" :image-size="48" />
          </section>

          <section class="policy-group">
            <div class="policy-group-head">
              <div>
                <h2>{{ t('ingress.listPolicies') }}</h2>
                <p>{{ t('ingress.listHint') }}</p>
              </div>
              <span>{{ t('ingress.entriesCount', { count: listPolicies.length }) }}</span>
            </div>
            <article v-for="row in listPolicies" :key="row.policy_key" class="policy-row">
              <div class="binding-title">
                <div class="policy-name-line">
                  <strong>{{ row.display_name }}</strong>
                  <el-tag size="small" :type="row.effect === 'allowlist' ? 'success' : 'danger'" effect="plain">
                    {{ row.effect === 'allowlist' ? t('ingress.effectAllowlist') : t('ingress.effectDenylist') }}
                  </el-tag>
                  <el-tag size="small" type="info" effect="plain">{{ targetLabel(row.target_type) }}</el-tag>
                  <el-tag :type="modeTag(listDrafts[row.policy_key])" size="small" effect="plain">{{ modeLabel(listDrafts[row.policy_key]) }}</el-tag>
                </div>
                <span>{{ row.override_mode ? t('ingress.overrideNow') : row.global_mode ? t('ingress.inheritGlobal') : t('ingress.notMounted') }}</span>
              </div>
              <p>{{ row.description || t('ingress.listFallback') }}</p>
              <div class="binding-controls">
                <span class="control-label">{{ t('ingress.modeLabel') }}</span>
                <el-radio-group v-model="listDrafts[row.policy_key]">
                  <el-radio-button v-for="mode in modes" :key="mode.value" :value="mode.value">{{ mode.label }}</el-radio-button>
                </el-radio-group>
                <span class="mode-hint">{{ listHint(row) }}</span>
                <div class="binding-actions">
                  <el-button
                    v-if="row.override_mode"
                    @click="inheritListMode(row)"
                    :disabled="listSaving === row.policy_key"
                  >{{ t('ingress.restoreInherit') }}</el-button>
                  <el-button
                    type="primary"
                    :disabled="!listDirty(row)"
                    :loading="listSaving === row.policy_key"
                    @click="saveListMode(row)"
                  >{{ t('common.save') }}</el-button>
                </div>
              </div>
            </article>
            <el-empty v-if="!listPolicies.length" :description="t('ingress.noListPolicies')" :image-size="48" />
          </section>

          <section class="policy-group">
            <div class="policy-group-head">
              <div>
                <h2>{{ t('ingress.exprPolicies') }}</h2>
                <p>{{ t('ingress.exprHint') }}</p>
              </div>
              <span>{{ t('ingress.entriesCount', { count: exprPolicies.length }) }}</span>
            </div>
            <article v-for="row in exprPolicies" :key="row.policy_key" class="policy-row">
              <div class="binding-title">
                <div class="policy-name-line">
                  <strong>{{ row.display_name }}</strong>
                  <el-tag size="small" :type="row.effect === 'allowlist' ? 'success' : 'danger'" effect="plain">
                    {{ row.effect === 'allowlist' ? t('ingress.effectAllowlist') : t('ingress.effectDenylist') }}
                  </el-tag>
                  <el-tag size="small" type="info" effect="plain">{{ t('ingress.combinerTag', { combiner: row.combiner === 'all' ? t('ingress.combinerAll') : t('ingress.combinerAny'), count: row.rule_count }) }}</el-tag>
                  <el-tag :type="modeTag(exprDrafts[row.policy_key])" size="small" effect="plain">{{ modeLabel(exprDrafts[row.policy_key]) }}</el-tag>
                </div>
                <span>{{ row.override_mode ? t('ingress.overrideNow') : row.global_mode ? t('ingress.inheritGlobal') : t('ingress.notMounted') }}</span>
              </div>
              <p>{{ row.description || t('ingress.exprFallback') }}</p>
              <div class="binding-controls">
                <span class="control-label">{{ t('ingress.modeLabel') }}</span>
                <el-radio-group v-model="exprDrafts[row.policy_key]">
                  <el-radio-button v-for="mode in modes" :key="mode.value" :value="mode.value">{{ mode.label }}</el-radio-button>
                </el-radio-group>
                <span class="mode-hint">{{ exprHint(row) }}</span>
                <div class="binding-actions">
                  <el-button
                    v-if="row.override_mode"
                    @click="inheritExprMode(row)"
                    :disabled="exprSaving === row.policy_key"
                  >{{ t('ingress.restoreInherit') }}</el-button>
                  <el-button
                    type="primary"
                    :disabled="!exprDirty(row)"
                    :loading="exprSaving === row.policy_key"
                    @click="saveExprMode(row)"
                  >{{ t('common.save') }}</el-button>
                </div>
              </div>
            </article>
            <el-empty v-if="!exprPolicies.length" :description="t('ingress.noExprPolicies')" :image-size="48" />
          </section>
          <p class="conflict-note">{{ t('ingress.conflictNote') }}</p>
        </div>
      </div>
    </div>

    <!-- 接入点管理对话框：开关只影响默认列表与首页卡片展示，不影响采集与审核 -->
    <el-dialog v-model="manageVisible" :title="t('ingress.manageTitle')" width="640px" class="app-dialog">
      <el-alert
        type="info"
        :closable="false"
        show-icon
        :title="t('ingress.toggleNoticeTitle')"
        :description="t('ingress.toggleNoticeDescription')"
        class="u-mb-4"
      />
      <el-table v-loading="manageLoading" :data="manageItems" border size="default">
        <el-table-column :label="t('detail.ingress')" min-width="200">
          <template #default="{ row }">
            <el-tag size="small" type="primary" effect="plain" class="tag-mono">
              {{ row.agent_type }} / {{ row.app_key }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('ingress.status')" width="120" align="center">
          <template #default="{ row }">
            <el-tag
              :type="row.status === 'disabled' ? 'info' : 'success'"
              size="small"
              effect="plain"
            >
              {{ statusLabel[row.status] || row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('ingress.enable')" width="90" align="center">
          <template #default="{ row }">
            <el-switch
              :model-value="isEnabled(row)"
              :loading="switching === keyOf(row)"
              @change="value => handleSwitch(row, value)"
            />
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="manageVisible = false">{{ t('common.close') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.binding-head, .binding-title, .binding-controls {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--app-space-3);
}
.binding-head p, .binding-row p, .conflict-note { margin: var(--app-space-1) 0 0; color: var(--app-text-muted); font-size: var(--app-fs-label); }
.ingress-layout { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: var(--app-space-5); align-items: start; }
.ingress-list-card { position: sticky; top: calc(var(--app-topbar-height) + var(--app-space-5)); }
.ingress-select { display: flex; width: 100%; flex-direction: column; gap: var(--app-space-1); margin-bottom: var(--app-space-2); padding: var(--app-space-3); border: 1px solid transparent; border-radius: var(--app-radius); background: transparent; text-align: left; cursor: pointer; }
.ingress-select:hover { background: var(--app-surface-muted); }
.ingress-select.active { border-color: var(--app-card-border); background: var(--app-primary-soft); box-shadow: inset 3px 0 var(--app-primary); }
.ingress-select span, .binding-title span, .mode-hint { color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.policy-workspace { display: flex; flex-direction: column; gap: var(--app-space-5); min-width: 0; }
.ingress-context { display: flex; align-items: center; justify-content: space-between; gap: var(--app-space-4); padding: var(--app-space-4) var(--app-space-5); border: 1px solid var(--app-card-border); border-radius: var(--app-radius-md); background: var(--app-surface); }
.ingress-context-title { display: flex; align-items: center; gap: var(--app-space-2); }
.ingress-context-title strong { color: var(--app-text-strong); font-size: var(--app-fs-detail-title); }
.ingress-context p { margin: var(--app-space-1) 0 0; color: var(--app-text-muted); font-size: var(--app-fs-label); }
.ingress-context-actions { display: flex; gap: var(--app-space-2); flex-shrink: 0; }
.policy-group { overflow: hidden; border: 1px solid var(--app-card-border); border-radius: var(--app-radius-md); background: var(--app-surface); }
.policy-group-head { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--app-space-4); padding: var(--app-space-4) var(--app-space-5); border-bottom: 1px solid var(--app-divider); background: var(--app-surface-muted); }
.policy-group-head h2 { margin: 0; color: var(--app-text-strong); font-size: var(--app-fs-card-title); }
.policy-group-head p { margin: var(--app-space-1) 0 0; color: var(--app-text-muted); font-size: var(--app-fs-label); }
.policy-group-head > span { color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.policy-row { padding: var(--app-space-5); border-bottom: 1px solid var(--app-divider); }
.policy-row:last-of-type { border-bottom: none; }
.policy-row > p { margin: var(--app-space-2) 0 0; color: var(--app-text-secondary); font-size: var(--app-fs-label); }
.binding-head { align-items: flex-start; }
.binding-head strong { margin-right: var(--app-space-2); }
.binding-row { padding: var(--app-space-5) 0; border-bottom: 1px solid var(--app-divider); }
.binding-row:first-of-type { padding-top: 0; }
.binding-row:last-child { padding-bottom: 0; border-bottom: none; }
.binding-title { align-items: flex-start; }
.binding-title strong { margin-right: var(--app-space-2); }
.binding-controls { margin-top: var(--app-space-4); justify-content: flex-start; }
.control-label { color: var(--app-text-secondary); font-size: var(--app-fs-label); font-weight: var(--app-fw-medium); }
.binding-actions { display: flex; align-items: center; gap: var(--app-space-2); margin-left: auto; }
.mode-hint { flex: 1; }
.binding-stack { display: flex; flex-direction: column; gap: var(--app-space-4); }
.policy-name-line { display: flex; align-items: center; gap: var(--app-space-2); flex-wrap: wrap; }
.manage-ingress-name { display: flex; flex-direction: column; gap: var(--app-space-1); }
.manage-ingress-name span { color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.conflict-note { margin-top: var(--app-space-4); }
@media (max-width: 768px) {
  .ingress-layout, .binding-controls { display: flex; flex-direction: column; align-items: stretch; }
  .ingress-list-card { position: static; }
  .binding-actions { margin-left: 0; }
  .ingress-context { align-items: stretch; flex-direction: column; }
  .ingress-context-actions { width: 100%; }
  .ingress-context-actions .el-button { flex: 1; }
}
</style>
