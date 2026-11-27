<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, MoreFilled, Plus, QuestionFilled, VideoPlay } from '@element-plus/icons-vue'
import { useIsMobile } from './composables/useIsMobile.js'
import { formatDateTime, locale, t } from './i18n/index.js'
import { modeShortLabel } from './utils/labels.js'

// 条件表达式策略（expr-v1）管理：规则源码编辑、发布即不可变版本、
// 试跑与全局/接入点挂载。页面结构、弹窗与交互对齐名单策略页：
// 模式切换 draft → 保存（带 expected_revision），409 提示冲突并重拉；
// 接入点覆盖可恢复继承（删除覆盖绑定）；效果创建后不可改。

const isMobile = useIsMobile()

const loading = ref(true)
const error = ref('')
const policies = ref([])
const ingresses = ref([])

const EFFECTS = computed(() => [
  { value: 'denylist', label: t('policy.effectDenylist'), tag: 'danger' },
  { value: 'allowlist', label: t('policy.effectAllowlist'), tag: 'success' }
])
const COMBINERS = computed(() => [
  { value: 'any', label: t('expr.combinerAnyOption') },
  { value: 'all', label: t('expr.combinerAllOption') }
])
// 运行模式用语与名单策略页、接入点策略页保持一致。
const MODES = computed(() => [
  { value: 'off', label: t('policy.modeOff') },
  { value: 'shadow', label: t('policy.modeShadow') },
  { value: 'enforce', label: t('policy.modeEnforce') }
])
const MODE_TAG = { enforce: 'danger', shadow: 'warning', off: 'info' }
const modeHint = computed(() => ({
  off: t('policy.modeHintOff'),
  shadow: t('policy.modeHintShadow'),
  enforce: t('policy.modeHintEnforce')
}))
const statusLabel = computed(() => ({ active: t('policy.statusActive'), archived: t('policy.statusArchived') }))

const effectLabel = value => EFFECTS.value.find(item => item.value === value)?.label || value
const effectTag = value => EFFECTS.value.find(item => item.value === value)?.tag || 'info'
const combinerShort = value => (value === 'all' ? t('ingress.combinerAll') : t('ingress.combinerAny'))

function emptyRule() {
  return { key: '', description: '', source: '' }
}

function emptyEditor() {
  return {
    policy_key: '',
    display_name: '',
    description: '',
    effect: 'denylist',
    combiner: 'any',
    rules: [emptyRule()],
    revision: 0,
    current_version: 0,
    isSystem: false,
    isNew: true
  }
}

// ---------- 列表 ----------

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [policiesResponse, ingressResponse] = await Promise.all([
      fetch('/v2/admin/expression-policies?include_archived=1', { cache: 'no-store' }),
      fetch('/v2/ingress-points', { cache: 'no-store' })
    ])
    if (!policiesResponse.ok) throw new Error(t('expr.listReadFailed'))
    const body = await policiesResponse.json()
    policies.value = body.policies || []
    if (ingressResponse.ok) {
      const ingressBody = await ingressResponse.json()
      ingresses.value = ingressBody.ingress_points || []
    }
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : t('expr.listReadFailed')
  } finally {
    loading.value = false
  }
}

// ---------- 新增 / 编辑 ----------

const editorFormRef = ref()
const editorVisible = ref(false)
const editorSaving = ref(false)
const editorTab = ref('meta')
const editor = ref(emptyEditor())

const editorRules = {
  display_name: [{ required: true, message: () => t('policy.nameRequired'), trigger: 'blur' }]
}

const RULE_KEY_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/

function validateRules() {
  const seen = new Set()
  for (const rule of editor.value.rules) {
    if (!RULE_KEY_PATTERN.test(rule.key || '')) return t('expr.ruleKeyInvalid', { key: rule.key || t('expr.ruleKeyEmpty') })
    if (seen.has(rule.key)) return t('expr.ruleKeyDuplicate', { key: rule.key })
    seen.add(rule.key)
    if (!rule.source || !rule.source.trim()) return t('expr.ruleSourceEmpty', { key: rule.key })
    if (rule.source.length > 8192) return t('expr.ruleSourceTooLong', { key: rule.key })
  }
  if (!editor.value.rules.length) return t('expr.rulesRequired')
  if (editor.value.rules.length > 50) return t('expr.rulesTooMany')
  return ''
}

function resetEditorView() {
  editorTab.value = 'meta'
}

function openCreate() {
  editor.value = emptyEditor()
  resetEditorView()
  editorVisible.value = true
}

async function openEdit(row) {
  const key = row.policy.policy_key
  try {
    const response = await fetch(`/v2/admin/expression-policies/${encodeURIComponent(key)}`, { cache: 'no-store' })
    if (!response.ok) throw new Error(t('expr.detailReadFailed'))
    const body = await response.json()
    editor.value = {
      policy_key: body.policy.policy_key,
      display_name: body.policy.display_name,
      description: body.policy.description || '',
      effect: body.policy.effect,
      combiner: body.policy.combiner || 'any',
      rules: (body.rules || []).map(rule => ({ key: rule.key, description: rule.description || '', source: rule.source })),
      revision: body.policy.revision,
      current_version: body.policy.current_version,
      isSystem: body.policy.owner_type === 'system',
      isNew: false
    }
    resetEditorView()
    editorVisible.value = true
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('expr.detailReadFailed'))
  }
}

async function saveEditor() {
  const problem = validateRules()
  if (problem) {
    editorTab.value = 'rules'
    ElMessage.warning(problem)
    return
  }
  try { await editorFormRef.value.validate() } catch {
    editorTab.value = 'meta'
    return
  }
  editorSaving.value = true
  try {
    const draft = editor.value
    const rules = draft.rules.map(rule => ({
      key: rule.key.trim(),
      description: rule.description.trim(),
      source: rule.source.trim()
    }))
    let response
    if (draft.isNew) {
      response = await fetch('/v2/admin/expression-policies', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          display_name: draft.display_name.trim(),
          description: draft.description.trim(),
          effect: draft.effect,
          combiner: draft.combiner,
          rules
        })
      })
    } else {
      response = await fetch(`/v2/admin/expression-policies/${encodeURIComponent(draft.policy_key)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          display_name: draft.display_name.trim(),
          description: draft.description.trim(),
          combiner: draft.combiner,
          rules,
          expected_revision: draft.revision
        })
      })
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      if (body.error === 'policy_name_conflict') throw new Error(t('expr.nameConflict'))
      if (body.error === 'expression_invalid') throw new Error(t('expr.expressionInvalid', { message: body.message || t('expr.expressionInvalidFallback') }))
      if (body.error === 'expression_limit_exceeded') throw new Error(t('expr.limitExceeded'))
      if (response.status === 409) {
        ElMessage.warning(t('policy.saveConflict'))
        editorVisible.value = false
        await load()
        return
      }
      throw new Error(body.error || t('policy.saveFailed'))
    }
    ElMessage.success(draft.isNew ? t('policy.created') : t('policy.saved'))
    editorVisible.value = false
    await load()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.saveFailed'))
  } finally {
    editorSaving.value = false
  }
}

// ---------- 语法参考（expr-v1） ----------
// 内容与 MCP audit_expression_help 同源（/v2/admin/expression-language），
// 首次打开拉取并缓存；语言版本不变，会话内无需重拉。

const helpVisible = ref(false)
const helpLoading = ref(false)
const help = ref(null)
let helpRequest = 0

watch(locale, () => {
  help.value = null
  if (helpVisible.value) openHelp({ force: true })
})

async function openHelp({ force = false } = {}) {
  helpVisible.value = true
  if (!force && (help.value || helpLoading.value)) return
  const request = ++helpRequest
  helpLoading.value = true
  try {
    const response = await fetch(`/v2/admin/expression-language?lang=${encodeURIComponent(locale.value)}`, { cache: 'no-store' })
    if (!response.ok) throw new Error(t('expr.helpReadFailed'))
    const body = await response.json()
    if (request === helpRequest) help.value = body
  } catch (reason) {
    if (request === helpRequest) {
      helpVisible.value = false
      ElMessage.error(reason instanceof Error ? reason.message : t('expr.helpReadFailed'))
    }
  } finally {
    if (request === helpRequest) helpLoading.value = false
  }
}

// ---------- 试跑 ----------

const tryoutVisible = ref(false)
const tryoutLoading = ref(false)
const tryoutTraceID = ref('')
const tryoutRules = ref([])

function openTryout() {
  const problem = validateRules()
  if (problem) {
    ElMessage.warning(problem)
    return
  }
  tryoutRules.value = []
  tryoutTraceID.value = ''
  tryoutVisible.value = true
}

async function runTryout() {
  tryoutLoading.value = true
  tryoutRules.value = []
  try {
    const draft = editor.value
    const response = await fetch('/v2/admin/expression-policies/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        combiner: draft.combiner,
        rules: draft.rules.map(rule => ({
          key: rule.key.trim(),
          description: rule.description.trim(),
          source: rule.source.trim()
        })),
        sample_trace_id: tryoutTraceID.value.trim() || undefined
      })
    })
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('expr.validateFailed'))
    }
    const body = await response.json()
    tryoutRules.value = body.rules || []
    ElMessage.success(tryoutTraceID.value.trim() ? t('expr.tryoutDone') : t('expr.compilePassed'))
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('expr.validateFailed'))
  } finally {
    tryoutLoading.value = false
  }
}

// ---------- 挂载（draft → 保存，对齐名单策略页） ----------

const bindingVisible = ref(false)
const bindingPolicy = ref(null)
const bindingDrafts = reactive({})
const bindingServer = reactive({})
const bindingBusy = ref('')

function scopeKey(scope, item) {
  return scope === 'global' ? 'global' : `${item.agent_type}/${item.app_key}`
}

async function openBindings(policy) {
  bindingPolicy.value = policy
  selectedOverrideCount.value = 0
  bindingVisible.value = true
  await refreshBindings(policy.policy.policy_key)
}

async function refreshBindings(policyKey) {
  const responses = await Promise.all([
    fetch('/v2/admin/expression-bindings/global', { cache: 'no-store' }),
    ...ingresses.value.map(item =>
      fetch(`/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/expression-bindings`, { cache: 'no-store' })
        .then(response => response.ok ? response.json() : { bindings: [] }))
  ])
  const globalBody = await responses[0].json().catch(() => ({ bindings: [] }))
  bindingServer.global = (globalBody.bindings || []).find(binding => binding.policy_key === policyKey) || null
  bindingDrafts.global = bindingServer.global ? bindingServer.global.mode : ''
  ingressResponsesIntoServer(responses.slice(1), policyKey)
}

function ingressResponsesIntoServer(responses, policyKey) {
  responses.forEach((response, index) => {
    const item = ingresses.value[index]
    if (!item) return
    const key = scopeKey('ingress', item)
    const body = response && response.bindings ? response : { bindings: [] }
    bindingServer[key] = (body.bindings || []).find(binding => binding.policy_key === policyKey) || null
    bindingDrafts[key] = bindingServer[key] ? bindingServer[key].mode : ''
  })
}

function bindingDirty(scope, item) {
  const key = scopeKey(scope, item)
  const server = bindingServer[key]
  return (bindingDrafts[key] || '') !== (server ? server.mode : '')
}

async function saveBinding(scope, item) {
  const policyKey = bindingPolicy.value.policy.policy_key
  const key = scopeKey(scope, item)
  const server = bindingServer[key]
  const mode = bindingDrafts[key] || ''
  bindingBusy.value = key
  try {
    let response
    if (mode === '') {
      // 未挂载/恢复继承 = 删除绑定。
      const url = scope === 'global'
        ? `/v2/admin/expression-bindings/global/${encodeURIComponent(policyKey)}`
        : `/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/expression-bindings/${encodeURIComponent(policyKey)}`
      response = await fetch(url, { method: 'DELETE' })
      if (response.status === 404) response = { ok: true }
    } else {
      const url = scope === 'global'
        ? `/v2/admin/expression-bindings/global/${encodeURIComponent(policyKey)}`
        : `/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/expression-bindings/${encodeURIComponent(policyKey)}`
      response = await fetch(url, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, expected_revision: server ? server.revision : 0 })
      })
    }
    if (response.status === 409) {
      ElMessage.warning(t('policy.bindingConflict'))
      await refreshBindings(policyKey)
      return
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('policy.saveFailed'))
    }
    ElMessage.success(t('policy.bindingSaved'))
    await refreshBindings(policyKey)
    await load()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.saveFailed'))
  } finally {
    bindingBusy.value = ''
  }
}

// ---------- 批量操作（策略视角：一个策略 × 多个接入点的覆盖） ----------

const overrideTableRef = ref()
const batchMode = ref('enforce')
const batchApplying = ref(false)
const selectedOverrideCount = ref(0)

function onOverrideSelection(rows) {
  selectedOverrideCount.value = rows.length
}

// applyOne 单点写入的静默核心：mode='inherit' 删除覆盖，否则 PUT 覆盖模式。
// 批量逐点调用现有 API，才能精确报告每个接入点的结果（不整批回滚）。
async function applyOne(item, mode) {
  const policyKey = bindingPolicy.value.policy.policy_key
  const key = scopeKey('ingress', item)
  const existing = bindingServer[key]
  const url = `/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/expression-bindings/${encodeURIComponent(policyKey)}`
  try {
    let response
    if (mode === 'inherit') {
      response = await fetch(url, { method: 'DELETE' })
      if (response.status === 404) return { ok: true }
    } else {
      response = await fetch(url, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, expected_revision: existing ? existing.revision : 0 })
      })
    }
    if (response.status === 409) return { ok: false, conflict: true }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      return { ok: false, error: body.error || t('policy.failed') }
    }
    return { ok: true }
  } catch (reason) {
    return { ok: false, error: reason instanceof Error ? reason.message : t('policy.requestFailed') }
  }
}

async function applyBatch() {
  const rows = overrideTableRef.value?.getSelectionRows() || []
  if (!rows.length) {
    ElMessage.warning(t('policy.selectIngressFirst'))
    return
  }
  const action = batchMode.value
  const actionLabel = action === 'inherit' ? t('policy.batchActionInherit') : t('policy.batchActionSet', { mode: modeShortLabel(action) })
  batchApplying.value = true
  try {
    const conflicts = []
    const failures = []
    let succeeded = 0
    for (const item of rows) {
      bindingBusy.value = scopeKey('ingress', item)
      const result = await applyOne(item, action)
      bindingBusy.value = ''
      if (result.ok) {
        succeeded++
      } else if (result.conflict) {
        conflicts.push(`${item.agent_type}/${item.app_key}`)
      } else {
        failures.push(`${item.agent_type}/${item.app_key}: ${result.error || t('policy.failed')}`)
      }
    }
    await refreshBindings(bindingPolicy.value.policy.policy_key)
    await load()
    overrideTableRef.value?.clearSelection()
    if (succeeded) ElMessage.success(t('policy.batchDone', { action: actionLabel, done: succeeded, total: rows.length }))
    if (conflicts.length) ElMessage.warning(t('policy.batchConflicts', { list: conflicts.join(', ') }))
    if (failures.length) ElMessage.error(failures.join('; '))
  } finally {
    bindingBusy.value = ''
    batchApplying.value = false
  }
}

// ---------- 版本历史 ----------

const versionsVisible = ref(false)
const versionsLoading = ref(false)
const versionsPolicyKey = ref('')
const versionsPolicyName = ref('')
const versionsCurrentVersion = ref(0)
const versions = ref([])
const versionDetail = ref(null)
const versionDetailLoading = ref(false)

async function openVersions(policy) {
  versionsPolicyKey.value = policy.policy.policy_key
  versionsPolicyName.value = policy.policy.display_name
  versionsCurrentVersion.value = policy.policy.current_version
  versionDetail.value = null
  versionsVisible.value = true
  versionsLoading.value = true
  try {
    const response = await fetch(`/v2/admin/expression-policies/${encodeURIComponent(policy.policy.policy_key)}/versions`, { cache: 'no-store' })
    if (!response.ok) throw new Error(t('policy.versionLoadFailed'))
    const body = await response.json()
    versions.value = body.versions || []
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.versionLoadFailed'))
  } finally {
    versionsLoading.value = false
  }
}

async function showVersion(version) {
  versionDetailLoading.value = true
  versionDetail.value = null
  try {
    const response = await fetch(
      `/v2/admin/expression-policies/${encodeURIComponent(versionsPolicyKey.value)}/versions/${version}`,
      { cache: 'no-store' })
    if (!response.ok) throw new Error(t('policy.versionDetailFailed'))
    versionDetail.value = await response.json()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.versionDetailFailed'))
  } finally {
    versionDetailLoading.value = false
  }
}

// ---------- 归档 / 删除 ----------

const archiveBusy = ref('')
const deleteBusy = ref('')

async function archivePolicy(policy, archived) {
  archiveBusy.value = policy.policy.policy_key
  try {
    const response = await fetch(`/v2/admin/expression-policies/${encodeURIComponent(policy.policy.policy_key)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: archived ? 'archived' : 'active', expected_revision: policy.policy.revision })
    })
    if (response.status === 409) {
      ElMessage.warning(t('policy.saveConflict'))
      await load()
      return
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('policy.operationFailed'))
    }
    ElMessage.success(archived ? t('policy.archived') : t('policy.restored'))
    await load()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.operationFailed'))
  } finally {
    archiveBusy.value = ''
  }
}

async function deletePolicy(policy) {
  const key = policy.policy.policy_key
  try {
    await ElMessageBox.confirm(
      t('expr.deleteConfirm', { key }),
      t('policy.deleteTitle'),
      { type: 'warning', confirmButtonText: t('common.delete'), cancelButtonText: t('common.cancel') }
    )
  } catch {
    return
  }
  deleteBusy.value = key
  try {
    const response = await fetch(`/v2/admin/expression-policies/${encodeURIComponent(key)}`, { method: 'DELETE' })
    if (response.status === 409) {
      ElMessage.warning(t('expr.deleteReferenced'))
      return
    }
    if (response.status === 403) {
      ElMessage.error(t('policy.systemDeleteForbidden'))
      return
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      throw new Error(body.error || t('policy.deleteFailed'))
    }
    ElMessage.success(t('policy.deleted'))
    await load()
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.deleteFailed'))
  } finally {
    deleteBusy.value = ''
  }
}

function handlePolicyCommand(command) {
  const { action, row } = command
  if (action === 'versions') return openVersions(row)
  if (action === 'archive') return archivePolicy(row, row.policy.status === 'active')
  if (action === 'delete') return deletePolicy(row)
}

onMounted(load)

// 页头操作在父页面（策略管理）：刷新与新建按 tab 分发到这里。
defineExpose({ load, openCreate, loading })
</script>

<template>
  <div>
    <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" class="u-mb-4" />

    <el-alert
      v-if="isMobile"
      type="info"
      :closable="false"
      show-icon
      :title="t('expr.mobileTitle')"
      :description="t('expr.mobileDescription')"
      class="u-mb-4"
    />

    <el-card shadow="never">
      <el-table v-loading="loading" :data="policies" border class="data-table">
        <el-table-column :label="t('policy.name')" min-width="186">
          <template #default="{ row }">
            <div class="policy-list-name">
              <strong>{{ row.policy.display_name }}</strong>
              <span>{{ row.policy.description || t('policy.noDescription') }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.owner')" width="85" align="center">
          <template #default="{ row }">
            <el-tag :type="row.policy.owner_type === 'system' ? 'warning' : 'info'" size="small" effect="plain">
              {{ row.policy.owner_type === 'system' ? t('policy.ownerSystem') : t('policy.ownerUser') }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.effect')" width="100" align="center">
          <template #default="{ row }">
            <el-tag :type="effectTag(row.policy.effect)" size="small" effect="plain">{{ effectLabel(row.policy.effect) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('expr.combiner')" width="110" align="center">
          <template #default="{ row }">{{ combinerShort(row.policy.combiner) }}</template>
        </el-table-column>
        <el-table-column :label="t('policy.version')" width="120" align="center">
          <template #default="{ row }">
            <span class="mono">{{ t('expr.versionSummary', { n: row.policy.current_version, count: row.policy.rule_count }) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.global')" width="90" align="center">
          <template #default="{ row }">
            <el-tag v-if="row.global_mode" :type="MODE_TAG[row.global_mode]" size="small" effect="plain">{{ modeShortLabel(row.global_mode) }}</el-tag>
            <span v-else class="muted">{{ t('policy.notMounted') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.overrides')" width="96" align="center">
          <template #default="{ row }">
            <span>{{ row.ingress_overrides > 0 ? `${row.ingress_overrides}` : '—' }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.status')" width="85" align="center">
          <template #default="{ row }">
            <el-tag :type="row.policy.status === 'active' ? 'success' : 'info'" size="small" effect="plain">
              {{ statusLabel[row.policy.status] || row.policy.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.actions')" width="180" fixed="right" align="right">
          <template #default="{ row }">
            <el-button v-if="row.policy.editable" link type="primary" size="small" @click="openEdit(row)">{{ t('policy.edit') }}</el-button>
            <el-button v-else link type="info" size="small" disabled>{{ t('policy.readonly') }}</el-button>
            <el-button link type="primary" size="small" @click="openBindings(row)">{{ t('policy.mount') }}</el-button>
            <el-dropdown trigger="click" @command="handlePolicyCommand">
              <el-button link type="primary" size="small" :icon="MoreFilled">{{ t('policy.more') }}</el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item :command="{ action: 'versions', row }">{{ t('policy.versionHistory') }}</el-dropdown-item>
                  <el-dropdown-item
                    v-if="row.policy.owner_type === 'user'"
                    :command="{ action: 'archive', row }"
                    :disabled="archiveBusy === row.policy.policy_key"
                  >{{ row.policy.status === 'active' ? t('policy.archive') : t('policy.restore') }}</el-dropdown-item>
                  <el-dropdown-item
                    v-if="row.policy.owner_type === 'user'"
                    divided
                    :command="{ action: 'delete', row }"
                    :disabled="deleteBusy === row.policy.policy_key"
                  >{{ t('policy.deletePermanent') }}</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty :description="t('expr.empty')" :image-size="60" />
        </template>
      </el-table>
      <p class="conflict-note">{{ t('expr.footnote') }}</p>
    </el-card>

    <!-- 新增 / 编辑对话框 -->
    <el-dialog
      v-model="editorVisible"
      :title="editor.isNew ? t('expr.editorCreateTitle') : t('expr.editorEditTitle', { name: editor.display_name })"
      width="860px"
      destroy-on-close
      class="app-dialog"
    >
      <div class="dialog-intro">
        <div>
          <strong>{{ editor.isNew ? t('expr.editorCreateIntro') : t('expr.editorEditIntro') }}</strong>
          <p>{{ editor.isNew ? t('expr.editorCreateHint') : t('expr.editorEditHint') }}</p>
        </div>
        <el-tag v-if="!editor.isNew" type="info" effect="plain" size="small">{{ t('policy.currentVersion', { n: editor.current_version }) }}</el-tag>
      </div>
      <el-alert
        v-if="!editor.isNew"
        type="info"
        :closable="false"
        show-icon
        :title="t('policy.publishNoticeTitle')"
        :description="t('expr.publishNoticeDescription')"
        class="u-mb-4"
      />
      <el-tabs v-model="editorTab" class="policy-editor-tabs">
        <el-tab-pane name="meta">
          <template #label><span class="tab-label"><span>1</span>{{ t('policy.tabMeta') }}</span></template>
          <el-form ref="editorFormRef" :model="editor" :rules="editorRules" label-width="100px" label-position="left" class="policy-form">
            <el-form-item :label="t('policy.nameLabel')" prop="display_name">
              <el-input v-model="editor.display_name" :placeholder="t('policy.namePlaceholder')" />
            </el-form-item>
            <el-form-item :label="t('policy.descriptionLabel')">
              <el-input v-model="editor.description" type="textarea" :rows="2" :placeholder="t('policy.descriptionPlaceholder')" />
            </el-form-item>
            <el-form-item :label="t('expr.combiner')">
              <el-radio-group v-model="editor.effect" :disabled="!editor.isNew">
                <el-radio v-for="item in EFFECTS" :key="item.value" :value="item.value">{{ item.label }}</el-radio>
              </el-radio-group>
            </el-form-item>
            <el-form-item :label="t('expr.combinerLabel')">
              <el-radio-group v-model="editor.combiner">
                <el-radio v-for="item in COMBINERS" :key="item.value" :value="item.value">{{ item.label }}</el-radio>
              </el-radio-group>
              <div class="hint">{{ t('expr.combinerHint') }}</div>
            </el-form-item>
          </el-form>
        </el-tab-pane>
        <el-tab-pane name="rules">
          <template #label><span class="tab-label"><span>2</span>{{ t('expr.tabRules') }} <b>{{ editor.rules.length }}</b></span></template>
          <div class="rules-head">
            <p class="hint rules-hint">{{ t('expr.rulesHint') }}</p>
            <div class="rules-actions">
              <el-button :icon="QuestionFilled" @click="openHelp">{{ t('expr.syntaxHelp') }}</el-button>
              <el-button :icon="VideoPlay" @click="openTryout">{{ t('expr.validateTryout') }}</el-button>
              <el-button :icon="Plus" @click="editor.rules.push(emptyRule())" :disabled="editor.rules.length >= 50">{{ t('expr.addRule') }}</el-button>
            </div>
          </div>
          <el-table :data="editor.rules" size="small" border>
            <el-table-column label="key" width="180">
              <template #default="{ row }">
                <el-input v-model="row.key" size="small" placeholder="bash-secret" />
              </template>
            </el-table-column>
            <el-table-column :label="t('expr.ruleDescription')" width="180">
              <template #default="{ row }">
                <el-input v-model="row.description" size="small" :placeholder="t('policy.optional')" />
              </template>
            </el-table-column>
            <el-table-column :label="t('expr.ruleExpression')" min-width="320">
              <template #default="{ row }">
                <el-input
                  v-model="row.source"
                  type="textarea"
                  :rows="2"
                  size="small"
                  class="mono-input"
                  placeholder='tool == "bash" && file_op("write") && files[0].path.startsWith("/secrets/")'
                />
              </template>
            </el-table-column>
            <el-table-column label="" width="60" align="center">
              <template #default="{ $index }">
                <el-button link type="danger" size="small" :icon="Delete" :disabled="editor.rules.length <= 1" @click="editor.rules.splice($index, 1)" />
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
      </el-tabs>

      <template #footer>
        <el-button @click="editorVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button v-if="editorTab === 'meta'" @click="editorTab = 'rules'">{{ t('expr.nextStep') }}</el-button>
        <el-button type="primary" :loading="editorSaving" @click="saveEditor">
          {{ editor.isNew ? t('policy.createPolicy') : t('policy.savePublish') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 语法参考对话框：内容与 MCP audit_expression_help 同源 -->
    <el-dialog v-model="helpVisible" :title="t('expr.syntaxTitle')" width="720px" class="app-dialog">
      <div v-loading="helpLoading">
        <template v-if="help">
          <div class="dialog-intro compact">
            <div>
              <strong>{{ t('expr.syntaxIntroTitle') }}</strong>
              <p>{{ help.summary }}</p>
            </div>
          </div>

          <section class="help-section">
            <h3>{{ t('expr.fields') }}</h3>
            <el-table :data="help.fields" size="small" border>
              <el-table-column :label="t('expr.field')" width="90">
                <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.type')" width="180">
                <template #default="{ row }"><span class="mono">{{ row.type }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.meaning')" min-width="190" prop="note" />
              <el-table-column :label="t('expr.example')" min-width="180">
                <template #default="{ row }"><span class="mono">{{ row.usage }}</span></template>
              </el-table-column>
            </el-table>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.fileFields') }}</h3>
            <el-table :data="help.file_fields" size="small" border>
              <el-table-column :label="t('expr.field')" width="90">
                <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.type')" width="120">
                <template #default="{ row }"><span class="mono">{{ row.type }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.meaning')" min-width="230" prop="note" />
              <el-table-column :label="t('expr.example')" min-width="180">
                <template #default="{ row }"><span class="mono">{{ row.usage || '—' }}</span></template>
              </el-table-column>
            </el-table>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.operators') }}</h3>
            <el-table :data="help.operators" size="small" border>
              <el-table-column :label="t('expr.operator')" width="110">
                <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.kind')" width="70" align="center" prop="kind" />
              <el-table-column :label="t('expr.note')" min-width="200" prop="note" />
              <el-table-column :label="t('expr.example')" min-width="190">
                <template #default="{ row }"><span class="mono">{{ row.usage }}</span></template>
              </el-table-column>
            </el-table>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.stringMethods') }}</h3>
            <el-table :data="help.string_methods" size="small" border>
              <el-table-column :label="t('expr.method')" width="110">
                <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.note')" min-width="240" prop="note" />
              <el-table-column :label="t('expr.example')" min-width="220">
                <template #default="{ row }"><span class="mono">{{ row.usage }}</span></template>
              </el-table-column>
            </el-table>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.functions') }}</h3>
            <el-table :data="help.functions" size="small" border>
              <el-table-column :label="t('expr.function')" width="130">
                <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.signature')" width="200">
                <template #default="{ row }"><span class="mono">{{ row.type }}</span></template>
              </el-table-column>
              <el-table-column :label="t('expr.semantics')" min-width="240" prop="note" />
            </el-table>
            <p class="hint">{{ t('expr.functionExample', { list: help.functions.map(item => item.usage).join(t('expr.functionExampleSeparator')) }) }}</p>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.bans') }}</h3>
            <ul class="help-list">
              <li v-for="item in help.bans" :key="item">{{ item }}</li>
            </ul>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.limits') }}</h3>
            <ul class="help-list">
              <li v-for="item in help.limits" :key="item">{{ item }}</li>
            </ul>
          </section>

          <section class="help-section">
            <h3>{{ t('expr.examples') }}</h3>
            <div v-for="example in help.examples" :key="example.source" class="example-item">
              <div class="example-head">
                <el-tag :type="example.ok ? 'success' : 'danger'" size="small" effect="plain">
                  {{ example.ok ? t('expr.publishable') : t('expr.rejected') }}
                </el-tag>
                <span class="muted">{{ example.note }}</span>
              </div>
              <pre class="code-block">{{ example.source }}</pre>
            </div>
          </section>
        </template>
      </div>
      <template #footer>
        <el-button @click="helpVisible = false">{{ t('common.close') }}</el-button>
      </template>
    </el-dialog>

    <!-- 校验 / 试跑对话框 -->
    <el-dialog v-model="tryoutVisible" :title="t('expr.tryoutTitle')" width="560px" destroy-on-close class="app-dialog">
      <p class="hint">{{ t('expr.tryoutHint') }}</p>
      <el-input v-model="tryoutTraceID" class="mono u-mt-4" :placeholder="t('expr.tracePlaceholder')" clearable />
      <el-table v-if="tryoutRules.length" :data="tryoutRules" size="small" border class="u-mt-4">
        <el-table-column :label="t('expr.rule')" prop="key" min-width="140" />
        <el-table-column :label="t('expr.result')" width="100" align="center">
          <template #default="{ row }">
            <el-tag v-if="!row.error" :type="row.matched ? 'danger' : 'info'" size="small" effect="plain">
              {{ row.matched ? t('expr.hit') : t('expr.miss') }}
            </el-tag>
            <el-tag v-else type="warning" size="small" effect="plain">{{ t('expr.failed') }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('expr.note')" min-width="140">
          <template #default="{ row }">
            <span class="mono">{{ row.error || '—' }}</span>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="tryoutVisible = false">{{ t('common.close') }}</el-button>
        <el-button type="primary" :loading="tryoutLoading" @click="runTryout">{{ t('expr.run') }}</el-button>
      </template>
    </el-dialog>

    <!-- 挂载对话框：draft → 保存 -->
    <el-dialog v-model="bindingVisible" :title="t('policy.bindTitle', { name: bindingPolicy?.policy?.display_name || '' })" width="860px" class="app-dialog">
      <template v-if="bindingPolicy">
        <div class="dialog-intro">
          <div>
            <strong>{{ t('policy.bindIntroTitle') }}</strong>
            <p>{{ t('policy.bindIntroHint') }}</p>
          </div>
          <div class="policy-tags">
            <el-tag :type="effectTag(bindingPolicy.policy.effect)" size="small" effect="plain">{{ effectLabel(bindingPolicy.policy.effect) }}</el-tag>
            <el-tag type="info" size="small" effect="plain">{{ t('ingress.combinerTag', { combiner: combinerShort(bindingPolicy.policy.combiner), count: bindingPolicy.policy.rule_count }) }}</el-tag>
          </div>
        </div>
        <section class="binding-section binding-default">
          <div class="binding-title">
            <div>
              <span class="section-index">1</span><strong>{{ t('policy.globalDefault') }}</strong>
              <p class="mode-hint">{{ t('policy.globalHint') }}</p>
            </div>
          </div>
          <div class="binding-controls">
            <el-radio-group v-model="bindingDrafts.global" :disabled="bindingPolicy.policy.status !== 'active'">
              <el-radio-button value="">{{ t('policy.notMounted') }}</el-radio-button>
              <el-radio-button v-for="mode in MODES" :key="mode.value" :value="mode.value">{{ mode.label }}</el-radio-button>
            </el-radio-group>
            <span class="mode-hint">{{ modeHint[bindingDrafts.global] || t('policy.globalHintUnmounted') }}</span>
            <el-button
              class="binding-save"
              type="primary"
              size="small"
              :disabled="!bindingDirty('global')"
              :loading="bindingBusy === 'global'"
              @click="saveBinding('global')"
            >{{ t('common.save') }}</el-button>
          </div>
        </section>

        <section class="binding-section">
          <div class="binding-title">
            <div>
              <span class="section-index">2</span><strong>{{ t('policy.ingressOverrides') }}</strong>
              <p class="mode-hint">{{ t('policy.overrideHint') }}</p>
            </div>
          </div>
          <div class="batch-bar">
            <div class="batch-action">
              <span>{{ t('policy.batchAdjust') }}</span>
              <el-radio-group v-model="batchMode" size="small">
                <el-radio-button value="off">{{ t('policy.modeOff') }}</el-radio-button>
                <el-radio-button value="shadow">{{ t('policy.modeShadow') }}</el-radio-button>
                <el-radio-button value="enforce">{{ t('policy.modeEnforce') }}</el-radio-button>
                <el-radio-button value="inherit">{{ t('policy.restoreInherit') }}</el-radio-button>
              </el-radio-group>
            </div>
            <el-button
              class="binding-save"
              type="primary"
              size="small"
              :loading="batchApplying"
              @click="applyBatch"
              :disabled="selectedOverrideCount === 0"
            >{{ t('policy.applySelected', { count: selectedOverrideCount }) }}</el-button>
          </div>
          <el-table ref="overrideTableRef" :data="ingresses" size="small" border @selection-change="onOverrideSelection">
            <el-table-column type="selection" width="44" />
            <el-table-column :label="t('detail.ingress')" min-width="170">
              <template #default="{ row }">
                <span class="mono">{{ row.agent_type }}/{{ row.app_key }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="t('policy.current')" width="90" align="center">
              <template #default="{ row }">
                <el-tag
                  v-if="bindingServer[scopeKey('ingress', row)]"
                  :type="MODE_TAG[bindingServer[scopeKey('ingress', row)].mode]"
                  size="small"
                  effect="plain"
                >{{ modeShortLabel(bindingServer[scopeKey('ingress', row)].mode) }}</el-tag>
                <span v-else class="muted">{{ t('policy.inherit') }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="t('policy.adjustTo')" min-width="260">
              <template #default="{ row }">
                <el-radio-group v-model="bindingDrafts[scopeKey('ingress', row)]" size="small">
                  <el-radio-button value="">{{ t('policy.inherit') }}</el-radio-button>
                  <el-radio-button v-for="mode in MODES" :key="mode.value" :value="mode.value">{{ mode.label }}</el-radio-button>
                </el-radio-group>
              </template>
            </el-table-column>
            <el-table-column :label="t('policy.actions')" width="80" align="right">
              <template #default="{ row }">
                <el-button
                  link
                  type="primary"
                  size="small"
                  :disabled="!bindingDirty('ingress', row)"
                  :loading="bindingBusy === scopeKey('ingress', row)"
                  @click="saveBinding('ingress', row)"
                >{{ t('common.save') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </section>
      </template>
      <template #footer>
        <el-button @click="bindingVisible = false">{{ t('common.close') }}</el-button>
      </template>
    </el-dialog>

    <!-- 版本历史对话框 -->
    <el-dialog v-model="versionsVisible" :title="t('policy.versionTitle', { name: versionsPolicyName })" width="860px" class="app-dialog">
      <div class="dialog-intro compact">
        <div>
          <strong>{{ t('policy.versionIntroTitle') }}</strong>
          <p>{{ t('expr.versionIntroHint') }}</p>
        </div>
      </div>
      <el-table v-loading="versionsLoading" :data="versions" size="small" border class="version-table">
        <el-table-column :label="t('policy.versionLabel')" width="80" align="center">
          <template #default="{ row }">
            <el-tag :type="row.version === versionsCurrentVersion ? 'success' : 'info'" size="small" effect="plain">
              v{{ row.version }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('expr.ruleDigest')" min-width="160">
          <template #default="{ row }">
            <span class="mono">{{ (row.source_sha256 || '').slice(0, 16) }}…</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('expr.combiner')" width="100" align="center">
          <template #default="{ row }">{{ combinerShort(row.combiner) }}</template>
        </el-table-column>
        <el-table-column :label="t('expr.ruleCount')" prop="rule_count" width="80" align="center" />
        <el-table-column :label="t('policy.publishedBy')" width="110" align="center" prop="created_by" />
        <el-table-column :label="t('policy.publishedAt')" width="180">
          <template #default="{ row }">
            <span class="mono">{{ formatDateTime(row.published_at) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.actions')" width="100" align="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="showVersion(row.version)">{{ t('expr.viewRules') }}</el-button>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty :description="t('policy.noVersions')" :image-size="48" />
        </template>
      </el-table>

      <template v-if="versionDetail">
        <div class="entries-head">
          <strong>{{ t('expr.versionRules', { n: versionDetail.version.version }) }}</strong>
        </div>
        <div v-for="rule in versionDetail.version.rules" :key="rule.key" class="version-rule">
          <div class="version-rule-head">
            <span class="mono">{{ rule.key }}</span>
            <span v-if="rule.description" class="muted">{{ rule.description }}</span>
          </div>
          <pre class="code-block">{{ rule.source }}</pre>
        </div>
      </template>
      <template #footer>
        <el-button @click="versionsVisible = false">{{ t('common.close') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.policy-list-name { display: flex; flex-direction: column; gap: var(--app-space-1); }
.policy-list-name span { max-width: 420px; overflow: hidden; color: var(--app-text-muted); font-size: var(--app-fs-caption); text-overflow: ellipsis; white-space: nowrap; }
.dialog-intro { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--app-space-4); margin: calc(var(--app-space-1) * -1) 0 var(--app-space-4); padding: var(--app-space-4); border-radius: var(--app-radius-md); background: var(--app-surface-muted); }
.dialog-intro.compact { margin-bottom: var(--app-space-5); }
.dialog-intro strong { color: var(--app-text-strong); font-size: var(--app-fs-card-title); }
.dialog-intro p { margin: var(--app-space-1) 0 0; color: var(--app-text-muted); font-size: var(--app-fs-label); }
.policy-tags { display: flex; gap: var(--app-space-2); flex-shrink: 0; }
.policy-editor-tabs :deep(.el-tabs__header) { margin-bottom: var(--app-space-5); }
.tab-label { display: inline-flex; align-items: center; gap: var(--app-space-2); }
.tab-label > span { display: inline-flex; align-items: center; justify-content: center; width: 20px; height: 20px; border-radius: 50%; background: var(--app-info-soft); color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.tab-label b { min-width: 20px; padding: 0 var(--app-space-1); border-radius: 10px; background: var(--app-info-soft); color: var(--app-text-muted); font-size: var(--app-fs-caption); text-align: center; }
.policy-editor-tabs :deep(.el-tabs__item.is-active) .tab-label > span { background: var(--app-primary); color: var(--app-surface); }
.policy-form { max-width: 700px; }
.hint { margin: var(--app-space-1) 0 0; color: var(--app-text-muted); font-size: var(--app-fs-caption); line-height: 1.7; }
.rules-head { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--app-space-3); margin: 0 0 var(--app-space-4); }
.rules-hint { margin: 0; flex: 1; }
.rules-actions { display: flex; gap: var(--app-space-2); flex-shrink: 0; }
.mono-input :deep(textarea) { font-family: var(--app-mono-family); font-size: var(--app-fs-caption); }
.entries-head { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--app-space-3); margin: 0 0 var(--app-space-4); }
.batch-bar { display: flex; align-items: center; justify-content: space-between; gap: var(--app-space-3); margin-bottom: var(--app-space-3); }
.batch-action { display: flex; align-items: center; gap: var(--app-space-3); color: var(--app-text-secondary); font-size: var(--app-fs-label); }
.binding-save { margin-left: auto; }
.binding-section { margin-bottom: var(--app-space-5); padding-bottom: var(--app-space-5); border-bottom: 1px solid var(--app-divider); }
.binding-section:last-child { border-bottom: none; margin-bottom: 0; }
.binding-title { margin-bottom: var(--app-space-3); }
.binding-title > div { display: flex; align-items: center; flex-wrap: wrap; gap: var(--app-space-2); }
.binding-title p { margin: var(--app-space-1) 0 0; flex-basis: 100%; }
.section-index { display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 22px; border-radius: 50%; background: var(--app-primary-soft); color: var(--app-primary); font-size: var(--app-fs-caption); font-weight: var(--app-fw-semibold); }
.binding-controls { display: flex; align-items: center; gap: var(--app-space-3); }
.mode-hint { color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.version-table { margin-bottom: var(--app-space-5); }
.version-rule { margin-top: var(--app-space-3); }
.version-rule-head { display: flex; gap: var(--app-space-3); align-items: baseline; margin-bottom: var(--app-space-1); }
.version-rule-head .muted { color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.code-block { margin: 0; padding: var(--app-space-3); border: 1px solid var(--app-card-border); border-radius: var(--app-radius); background: var(--app-surface-muted); font-family: var(--app-mono-family); font-size: var(--app-fs-caption); line-height: 1.7; white-space: pre-wrap; word-break: break-all; }
.help-section { margin-bottom: var(--app-space-5); }
.help-section:last-child { margin-bottom: 0; }
.help-section h3 { margin: 0 0 var(--app-space-3); color: var(--app-text-strong); font-size: var(--app-fs-card-title); font-weight: var(--app-fw-semibold); }
.help-section .hint { margin: var(--app-space-2) 0 0; }
.help-list { margin: 0; padding-left: var(--app-space-5); color: var(--app-text-secondary); font-size: var(--app-fs-label); line-height: 1.7; }
.example-item { margin-bottom: var(--app-space-4); }
.example-item:last-child { margin-bottom: 0; }
.example-head { display: flex; align-items: center; gap: var(--app-space-2); margin-bottom: var(--app-space-2); }
@media (max-width: 768px) {
  .dialog-intro, .rules-head, .batch-bar, .binding-controls { display: flex; flex-direction: column; align-items: stretch; }
  .binding-save, .rules-actions { margin-left: 0; }
}
</style>
