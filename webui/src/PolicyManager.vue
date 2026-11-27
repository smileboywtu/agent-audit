<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, MoreFilled, Plus, Refresh } from '@element-plus/icons-vue'
import { useIsMobile } from './composables/useIsMobile.js'
import { formatDateTime, t } from './i18n/index.js'
import { modeShortLabel } from './utils/labels.js'
import ExpressionPolicyManager from './ExpressionPolicyManager.vue'

const isMobile = useIsMobile()
const activeTab = ref('list')

// 策略管理：名单策略（黑白名单）的列表、新增、条目编辑、版本历史、
// 全局/接入点挂载与受限删除。交互对齐接入点策略页：
// 模式切换一律 draft → 保存（带 expected_revision），409 提示冲突并重拉；
// 系统策略只读且无删除入口。

const loading = ref(true)
const error = ref('')
const policies = ref([])
const ingresses = ref([])

// 页头操作按当前 tab 分发：条件策略的加载与新建由子组件暴露。
const exprManagerRef = ref()
const headerLoading = computed(() => (activeTab.value === 'expression' ? Boolean(exprManagerRef.value?.loading) : loading.value))

function refreshActive() {
  if (activeTab.value === 'expression') {
    exprManagerRef.value?.load()
    return
  }
  load()
}

function createActive() {
  if (activeTab.value === 'expression') {
    exprManagerRef.value?.openCreate()
    return
  }
  openCreate()
}

const EFFECTS = computed(() => [
  { value: 'denylist', label: t('policy.effectDenylist'), tag: 'danger' },
  { value: 'allowlist', label: t('policy.effectAllowlist'), tag: 'success' }
])
const TARGETS = computed(() => [
  { value: 'tool', label: t('policy.targetTool') },
  { value: 'skill', label: t('policy.targetSkill') },
  { value: 'content', label: t('policy.targetContent') },
  { value: 'llm_model', label: t('policy.targetLlmModel') },
  { value: 'file_operation', label: t('policy.targetFileOperation') }
])
const TARGET_MATCHERS = {
  tool: ['exact', 'glob'],
  skill: ['exact', 'glob'],
  llm_model: ['exact', 'glob'],
  file_operation: ['exact', 'glob'],
  content: ['contains', 'regex']
}
const OPERATIONS = ['read', 'create', 'write', 'modify', 'delete', 'move', 'copy', 'list', 'search', 'permission']
// 运行模式用语与接入点策略页保持一致。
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
const CONTENT_SOURCES = computed(() => [
  { value: 'arguments', label: t('policy.sourceArguments') },
  { value: 'body', label: t('policy.sourceBody') }
])
const ENTRY_PAGE_SIZE = 10
const statusLabel = computed(() => ({ active: t('policy.statusActive'), archived: t('policy.statusArchived') }))

const effectLabel = value => EFFECTS.value.find(item => item.value === value)?.label || value
const effectTag = value => EFFECTS.value.find(item => item.value === value)?.tag || 'info'
const targetLabel = value => TARGETS.value.find(item => item.value === value)?.label || value

function emptyEntry(target) {
  return {
    value: '',
    operations: target === 'file_operation' ? [] : [],
    match_type: target === 'content' ? 'contains' : 'exact',
    ignore_case: false,
    description: ''
  }
}

function emptyEditor() {
  return {
    policy_key: '',
    display_name: '',
    description: '',
    effect: 'denylist',
    target_type: 'tool',
    source: 'arguments',
    entries: [],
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
      fetch('/v2/admin/policies?include_archived=1', { cache: 'no-store' }),
      fetch('/v2/ingress-points', { cache: 'no-store' })
    ])
    if (!policiesResponse.ok) throw new Error(t('policy.listReadFailed'))
    const body = await policiesResponse.json()
    policies.value = body.policies || []
    if (ingressResponse.ok) {
      const ingressBody = await ingressResponse.json()
      ingresses.value = ingressBody.ingress_points || []
    }
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : t('policy.listReadFailed')
  } finally {
    loading.value = false
  }
}

// ---------- 新增 / 编辑 ----------

const editorFormRef = ref()
const editorVisible = ref(false)
const editorSaving = ref(false)
const editorTab = ref('meta')
const entryQuery = ref('')
const entryPage = ref(1)
const editor = ref(emptyEditor())

const editorRules = {
  display_name: [{ required: true, message: () => t('policy.nameRequired'), trigger: 'blur' }]
}

function policyKeyFromName(name) {
  const slug = name.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '')
  const base = (slug || 'policy').slice(0, 96)
  return `${base}-${Date.now().toString(36)}`
}

const contentSources = computed({
  get() {
    if (editor.value.source === 'both') return ['arguments', 'body']
    return editor.value.source ? [editor.value.source] : []
  },
  set(values) {
    if (values.includes('arguments') && values.includes('body')) editor.value.source = 'both'
    else editor.value.source = values[0] || ''
  }
})

const filteredEntries = computed(() => {
  const query = entryQuery.value.trim().toLowerCase()
  if (!query) return editor.value.entries
  return editor.value.entries.filter(entry =>
    entry.value.toLowerCase().includes(query) ||
    (entry.description || '').toLowerCase().includes(query) ||
    (entry.operations || []).some(op => op.includes(query))
  )
})

const pagedEntries = computed(() => {
  const start = (entryPage.value - 1) * ENTRY_PAGE_SIZE
  return filteredEntries.value.slice(start, start + ENTRY_PAGE_SIZE)
})

watch(entryQuery, () => { entryPage.value = 1 })

function resetEntryView() {
  editorTab.value = 'meta'
  entryQuery.value = ''
  entryPage.value = 1
}

function openCreate() {
  editor.value = emptyEditor()
  editor.value.entries = [emptyEntry('tool')]
  resetEntryView()
  editorVisible.value = true
}

async function openEdit(policy) {
  try {
    const response = await fetch(`/v2/admin/policies/${encodeURIComponent(policy.policy.policy_key)}`, { cache: 'no-store' })
    if (!response.ok) throw new Error(t('policy.detailReadFailed'))
    const body = await response.json()
    editor.value = {
      policy_key: body.policy.policy_key,
      display_name: body.policy.display_name,
      description: body.policy.description,
      effect: body.policy.effect,
      target_type: body.policy.target_type,
      source: body.policy.configuration?.source || 'arguments',
      entries: (body.entries || []).map(entry => ({
        value: entry.value,
        operations: [...(entry.operations || [])],
        match_type: entry.match_type,
        ignore_case: Boolean(entry.ignore_case),
        description: entry.description || ''
      })),
      revision: body.policy.revision,
      current_version: body.policy.current_version,
      isSystem: body.policy.owner_type === 'system',
      isNew: false
    }
    if (editor.value.entries.length === 0) editor.value.entries = [emptyEntry(editor.value.target_type)]
    resetEntryView()
    editorVisible.value = true
  } catch (reason) {
    ElMessage.error(reason instanceof Error ? reason.message : t('policy.detailReadFailed'))
  }
}

function onTargetChange() {
  const target = editor.value.target_type
  editor.value.entries = editor.value.entries.map(entry => ({
    ...entry,
    match_type: (TARGET_MATCHERS[target] || []).includes(entry.match_type) ? entry.match_type : TARGET_MATCHERS[target][0],
    operations: target === 'file_operation' ? (entry.operations.length ? entry.operations : []) : []
  }))
}

function addEntry() {
  editor.value.entries.unshift(emptyEntry(editor.value.target_type))
  entryQuery.value = ''
  entryPage.value = 1
}

function removeEntry(row) {
  const index = editor.value.entries.indexOf(row)
  if (index >= 0) editor.value.entries.splice(index, 1)
}

function validateEntries() {
  const draft = editor.value
  if (draft.target_type === 'content' && !draft.source) return t('policy.validationSource')
  if (draft.entries.length === 0) return t('policy.validationEntries')
  for (const [index, entry] of draft.entries.entries()) {
    const indexLabel = index + 1
    if (!entry.value.trim()) return t('policy.validationEntryValue', { index: indexLabel })
    if (draft.target_type === 'file_operation' && entry.operations.length === 0) {
      return t('policy.validationEntryOperations', { index: indexLabel })
    }
    if (entry.match_type === 'regex') {
      try { new RegExp(entry.value) } catch { return t('policy.validationEntryRegex', { index: indexLabel }) }
    }
  }
  return ''
}

async function saveEditor() {
  const entryProblem = validateEntries()
  if (entryProblem) {
    editorTab.value = entryProblem === t('policy.validationSource') ? 'meta' : 'entries'
    ElMessage.warning(entryProblem)
    return
  }
  try { await editorFormRef.value.validate() } catch { return }
  editorSaving.value = true
  try {
    const draft = editor.value
    const entries = draft.entries.map(entry => ({
      value: entry.value.trim(),
      operations: draft.target_type === 'file_operation' ? entry.operations : undefined,
      match_type: entry.match_type,
      ignore_case: Boolean(entry.ignore_case),
      description: entry.description.trim() || undefined
    }))
    let response
    if (draft.isNew) {
      response = await fetch('/v2/admin/policies', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          policy_key: policyKeyFromName(draft.display_name),
          display_name: draft.display_name.trim(),
          description: draft.description.trim(),
          effect: draft.effect,
          target_type: draft.target_type,
          configuration: draft.target_type === 'content' ? { source: draft.source } : {},
          entries
        })
      })
    } else {
      response = await fetch(`/v2/admin/policies/${encodeURIComponent(draft.policy_key)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          display_name: draft.display_name.trim(),
          description: draft.description.trim(),
          entries,
          expected_revision: draft.revision
        })
      })
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      if (body.error === 'policy_name_conflict') throw new Error(t('policy.nameConflict'))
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

// ---------- 挂载（draft → 保存，对齐接入点策略页） ----------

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
    fetch('/v2/admin/policy-bindings/global', { cache: 'no-store' }),
    ...ingresses.value.map(item =>
      fetch(`/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/list-bindings`, { cache: 'no-store' })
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
        ? `/v2/admin/policy-bindings/global/${encodeURIComponent(policyKey)}`
        : `/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/list-bindings/${encodeURIComponent(policyKey)}`
      response = await fetch(url, { method: 'DELETE' })
      if (response.status === 404) response = { ok: true }
    } else {
      const url = scope === 'global'
        ? `/v2/admin/policy-bindings/global/${encodeURIComponent(policyKey)}`
        : `/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/list-bindings/${encodeURIComponent(policyKey)}`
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
  const url = `/v2/ingress-points/${encodeURIComponent(item.agent_type)}/${encodeURIComponent(item.app_key)}/list-bindings/${encodeURIComponent(policyKey)}`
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
const versionsTarget = ref('')
const versions = ref([])
const versionDetail = ref(null)
const versionDetailLoading = ref(false)
const versionQuery = ref('')
const versionPage = ref(1)

const filteredVersionEntries = computed(() => {
  const entries = versionDetail.value?.version?.entries || []
  const query = versionQuery.value.trim().toLowerCase()
  if (!query) return entries
  return entries.filter(entry =>
    (entry.value || '').toLowerCase().includes(query) ||
    (entry.description || '').toLowerCase().includes(query)
  )
})

const pagedVersionEntries = computed(() => {
  const start = (versionPage.value - 1) * ENTRY_PAGE_SIZE
  return filteredVersionEntries.value.slice(start, start + ENTRY_PAGE_SIZE)
})

async function openVersions(policy) {
  versionsPolicyKey.value = policy.policy.policy_key
  versionsPolicyName.value = policy.policy.display_name
  versionsTarget.value = policy.policy.target_type
  versionDetail.value = null
  versionQuery.value = ''
  versionPage.value = 1
  versionsVisible.value = true
  versionsLoading.value = true
  try {
    const response = await fetch(`/v2/admin/policies/${encodeURIComponent(policy.policy.policy_key)}/versions`, { cache: 'no-store' })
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
      `/v2/admin/policies/${encodeURIComponent(versionsPolicyKey.value)}/versions/${version}`,
      { cache: 'no-store' })
    if (!response.ok) throw new Error(t('policy.versionDetailFailed'))
    versionDetail.value = await response.json()
    versionQuery.value = ''
    versionPage.value = 1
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
    const response = await fetch(`/v2/admin/policies/${encodeURIComponent(policy.policy.policy_key)}`, {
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
      t('policy.deleteConfirm', { key }),
      t('policy.deleteTitle'),
      { type: 'warning', confirmButtonText: t('common.delete'), cancelButtonText: t('common.cancel') }
    )
  } catch {
    return
  }
  deleteBusy.value = key
  try {
    const response = await fetch(`/v2/admin/policies/${encodeURIComponent(key)}`, { method: 'DELETE' })
    if (response.status === 409) {
      ElMessage.warning(t('policy.deleteReferenced'))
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
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1>{{ t('policy.title') }}</h1>
        <p>{{ t('policy.subtitle') }}</p>
      </div>
      <div class="page-header-actions">
        <el-button :icon="Refresh" :loading="headerLoading" @click="refreshActive">{{ t('common.refresh') }}</el-button>
        <el-button type="primary" :icon="Plus" @click="createActive">{{ t('policy.create') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="u-mb-4">
      <el-tab-pane :label="t('policy.tabList')" name="list" />
      <el-tab-pane :label="t('policy.tabExpression')" name="expression" />
    </el-tabs>

    <ExpressionPolicyManager v-if="activeTab === 'expression'" ref="exprManagerRef" />
    <template v-else>
    <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" class="u-mb-4" />

    <el-alert
      v-if="isMobile"
      type="info"
      :closable="false"
      show-icon
      :title="t('policy.mobileTitle')"
      :description="t('policy.mobileDescription')"
      class="u-mb-4"
    />

    <el-card shadow="never">
      <el-table v-loading="loading" :data="policies" border class="data-table">
        <el-table-column :label="t('policy.name')" min-width="164">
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
        <el-table-column :label="t('policy.effect')" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="effectTag(row.policy.effect)" size="small" effect="plain">{{ effectLabel(row.policy.effect) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.target')" width="114" align="center">
          <template #default="{ row }">{{ targetLabel(row.policy.target_type) }}</template>
        </el-table-column>
        <el-table-column :label="t('policy.version')" width="150" align="center">
          <template #default="{ row }">
            <span class="mono">{{ t('policy.versionSummary', { n: row.policy.current_version, count: row.policy.entry_count }) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.global')" width="90" align="center">
          <template #default="{ row }">
            <el-tag v-if="row.global_mode" :type="MODE_TAG[row.global_mode]" size="small" effect="plain">{{ modeShortLabel(row.global_mode) }}</el-tag>
            <span v-else class="muted">{{ t('policy.notMounted') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.overrides')" width="94" align="center">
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
          <el-empty :description="t('policy.empty')" :image-size="60" />
        </template>
      </el-table>
      <p class="conflict-note">{{ t('policy.footnote') }}</p>
    </el-card>

    <!-- 新增 / 编辑对话框 -->
    <el-dialog
      v-model="editorVisible"
      :title="editor.isNew ? t('policy.editorCreateTitle') : t('policy.editorEditTitle', { name: editor.display_name })"
      width="860px"
      destroy-on-close
      class="app-dialog"
    >
      <div class="dialog-intro">
        <div>
          <strong>{{ editor.isNew ? t('policy.editorCreateIntro') : t('policy.editorEditIntro') }}</strong>
          <p>{{ editor.isNew ? t('policy.editorCreateHint') : t('policy.editorEditHint') }}</p>
        </div>
        <el-tag v-if="!editor.isNew" type="info" effect="plain" size="small">{{ t('policy.currentVersion', { n: editor.current_version }) }}</el-tag>
      </div>
      <el-alert
        v-if="!editor.isNew"
        type="info"
        :closable="false"
        show-icon
        :title="t('policy.publishNoticeTitle')"
        :description="t('policy.publishNoticeDescription')"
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
        <el-form-item :label="t('policy.effectLabel')">
          <el-radio-group v-model="editor.effect" :disabled="!editor.isNew">
            <el-radio v-for="item in EFFECTS" :key="item.value" :value="item.value">{{ item.label }}</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item :label="t('policy.targetLabel')">
          <el-radio-group v-model="editor.target_type" :disabled="!editor.isNew" @change="onTargetChange">
            <el-radio v-for="item in TARGETS" :key="item.value" :value="item.value">{{ item.label }}</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="editor.target_type === 'content'" :label="t('policy.matchSource')">
          <el-checkbox-group v-model="contentSources">
            <el-checkbox v-for="item in CONTENT_SOURCES" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
          </el-checkbox-group>
          <div class="hint">{{ t('policy.matchSourceHint') }}</div>
        </el-form-item>
      </el-form>
        </el-tab-pane>
        <el-tab-pane name="entries">
          <template #label><span class="tab-label"><span>2</span>{{ t('policy.tabEntries') }} <b>{{ editor.entries.length }}</b></span></template>
      <div class="entries-head">
        <div>
          <el-input v-model="entryQuery" clearable :placeholder="t('policy.entriesSearch')" class="entry-search" />
          <p class="entry-summary">{{ t('policy.entriesSummary', { filtered: filteredEntries.length, total: editor.entries.length }) }}</p>
        </div>
        <el-button class="entry-add" :icon="Plus" @click="addEntry">{{ t('policy.addEntry') }}</el-button>
      </div>
      <el-table :data="pagedEntries" size="small" border>
        <el-table-column v-if="editor.target_type === 'file_operation'" :label="t('policy.entryOperation')" width="180">
          <template #default="{ row }">
            <el-select v-model="row.operations" multiple collapse-tags size="small" :placeholder="t('policy.selectOperations')">
              <el-option v-for="op in OPERATIONS" :key="op" :value="op" :label="op" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.entryContent')" min-width="220">
          <template #default="{ row }">
            <el-input v-model="row.value" size="small" :placeholder="editor.target_type === 'file_operation' ? '**/.env' : 'bash'" />
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.entryMatch')" width="120">
          <template #default="{ row }">
            <el-select v-model="row.match_type" size="small">
              <el-option v-for="match in TARGET_MATCHERS[editor.target_type]" :key="match" :value="match" :label="match" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.entryIgnoreCase')" width="100" align="center">
          <template #default="{ row }">
            <el-switch v-model="row.ignore_case" size="small" />
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.entryDescription')" min-width="130">
          <template #default="{ row }">
            <el-input v-model="row.description" size="small" :placeholder="t('policy.optional')" />
          </template>
        </el-table-column>
        <el-table-column width="60" align="center">
          <template #default="{ row }">
            <el-button size="small" type="danger" link :icon="Delete" @click="removeEntry(row)" />
          </template>
        </el-table-column>
        <template #empty>
          <el-empty :description="t('policy.noEntries')" :image-size="48" />
        </template>
      </el-table>
      <div v-if="editor.target_type === 'file_operation'" class="hint">
        {{ t('policy.fileOperationHint') }}
      </div>
      <div class="pagination-bar">
        <el-pagination
          v-model:current-page="entryPage"
          :page-size="ENTRY_PAGE_SIZE"
          :total="filteredEntries.length"
          layout="total, prev, pager, next"
          small
          background
        />
      </div>
        </el-tab-pane>
      </el-tabs>

      <template #footer>
        <el-button @click="editorVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button v-if="editorTab === 'meta'" @click="editorTab = 'entries'">{{ t('policy.nextStep') }}</el-button>
        <el-button type="primary" :loading="editorSaving" @click="saveEditor">
          {{ editor.isNew ? t('policy.createPolicy') : t('policy.savePublish') }}
        </el-button>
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
            <el-tag type="info" size="small" effect="plain">{{ targetLabel(bindingPolicy.policy.target_type) }}</el-tag>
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
          <p>{{ t('policy.versionIntroHint') }}</p>
        </div>
      </div>
      <el-table v-loading="versionsLoading" :data="versions" size="small" border class="version-table">
        <el-table-column :label="t('policy.versionLabel')" width="80" align="center">
          <template #default="{ row }">
            <el-tag :type="row.version === bindingPolicy?.policy?.current_version ? 'success' : 'info'" size="small" effect="plain">
              v{{ row.version }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.entryDigest')" min-width="200">
          <template #default="{ row }">
            <span class="mono">{{ (row.entries_sha256 || '').slice(0, 16) }}…</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.publishedBy')" width="110" align="center" prop="created_by" />
        <el-table-column :label="t('policy.publishedAt')" width="180">
          <template #default="{ row }">
            <span class="mono">{{ formatDateTime(row.published_at) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('policy.actions')" width="100" align="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="showVersion(row.version)">{{ t('policy.viewEntries') }}</el-button>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty :description="t('policy.noVersions')" :image-size="48" />
        </template>
      </el-table>

      <template v-if="versionDetail">
        <div class="entries-head">
          <strong>{{ t('policy.versionEntries', { n: versionDetail.version.version }) }}</strong>
          <el-input v-model="versionQuery" clearable :placeholder="t('policy.searchVersionEntries')" class="entry-search" />
        </div>
        <el-table v-loading="versionDetailLoading" :data="pagedVersionEntries" size="small" border>
          <el-table-column v-if="versionsTarget === 'file_operation'" :label="t('policy.operation')" min-width="140">
            <template #default="{ row }">
              <span class="mono">{{ (row.operations || []).join(', ') }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('policy.entryContent')" min-width="200">
            <template #default="{ row }">
              <span class="mono">{{ row.value }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('policy.entryMatch')" width="100" align="center" prop="match_type" />
          <el-table-column :label="t('policy.entryIgnoreCase')" width="100" align="center">
            <template #default="{ row }">{{ row.ignore_case ? t('policy.yes') : t('policy.no') }}</template>
          </el-table-column>
          <el-table-column :label="t('policy.entryDescription')" min-width="120" prop="description" />
        </el-table>
        <div class="pagination-bar">
          <el-pagination
            v-model:current-page="versionPage"
            :page-size="ENTRY_PAGE_SIZE"
            :total="filteredVersionEntries.length"
            layout="total, prev, pager, next"
            small
            background
          />
        </div>
      </template>
      <template #footer>
        <el-button @click="versionsVisible = false">{{ t('common.close') }}</el-button>
      </template>
    </el-dialog>
    </template>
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
.entries-head { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--app-space-3); margin: 0 0 var(--app-space-4); }
.entry-search { width: 280px; }
.entry-summary { margin: var(--app-space-1) 0 0; color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.entry-add { margin-left: auto; }
.batch-bar { display: flex; align-items: center; justify-content: space-between; gap: var(--app-space-3); margin-bottom: var(--app-space-3); }
.batch-action { display: flex; align-items: center; gap: var(--app-space-3); color: var(--app-text-secondary); font-size: var(--app-fs-label); }
.binding-save { margin-left: auto; }
.binding-section { margin-bottom: var(--app-space-5); padding-bottom: var(--app-space-5); border-bottom: 1px solid var(--app-divider); }
.binding-section:last-child { border-bottom: none; margin-bottom: 0; }
.binding-title { margin-bottom: var(--app-space-3); }
.binding-title > div { display: flex; align-items: center; flex-wrap: wrap; gap: var(--app-space-2); }
.binding-title p { margin: var(--app-space-1) 0 0; }
.binding-title p { flex-basis: 100%; }
.section-index { display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 22px; border-radius: 50%; background: var(--app-primary-soft); color: var(--app-primary); font-size: var(--app-fs-caption); font-weight: var(--app-fw-semibold); }
.binding-controls { display: flex; align-items: center; gap: var(--app-space-3); }
.mode-hint { color: var(--app-text-muted); font-size: var(--app-fs-caption); }
.version-table { margin-bottom: var(--app-space-5); }
@media (max-width: 768px) {
  .dialog-intro, .entries-head, .batch-bar, .binding-controls { display: flex; flex-direction: column; align-items: stretch; }
  .entry-search { width: 100%; }
  .binding-save, .entry-add { margin-left: 0; }
}
</style>
