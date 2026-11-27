<script setup>
import { onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { formatDateTime, t } from './i18n/index.js'

const loading = ref(true)
const saving = ref(false)
const error = ref('')
const settings = ref(null)
const password = reactive({ old_password: '', new_password: '', confirm: '' })
const tokens = reactive({ http_token: '', mcp_token: '' })

function formatTime(value) {
  return value ? formatDateTime(value) : t('common.notSet')
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const response = await fetch('/v2/settings', { cache: 'no-store' })
    if (!response.ok) throw new Error(t('settings.loadFailed'))
    const body = await response.json()
    settings.value = body
    tokens.http_token = body.http_token || ''
    tokens.mcp_token = body.mcp_token || ''
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : t('settings.loadFailed')
  } finally {
    loading.value = false
  }
}

async function savePassword() {
  if (password.new_password !== password.confirm) {
    ElMessage.warning(t('settings.passwordMismatch'))
    return
  }
  saving.value = true
  try {
    const response = await fetch('/v2/settings/password', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ old_password: password.old_password, new_password: password.new_password })
    })
    if (!response.ok) {
      ElMessage.error(response.status === 401 ? t('settings.wrongOldPassword') : t('settings.passwordTooShort'))
      return
    }
    password.old_password = ''
    password.new_password = ''
    password.confirm = ''
    ElMessage.success(t('settings.passwordUpdated'))
  } finally {
    saving.value = false
  }
}

async function saveToken(kind) {
  const path = kind === 'http' ? '/v2/settings/http-token' : '/v2/settings/mcp-token'
  const token = kind === 'http' ? tokens.http_token.trim() : tokens.mcp_token.trim()
  saving.value = true
  try {
    const response = await fetch(path, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) {
      ElMessage.error(t('settings.tokenInvalid'))
      return
    }
    if (kind === 'http') tokens.http_token = body.token
    else tokens.mcp_token = body.token
    ElMessage.success(token ? t('settings.tokenSaved') : t('settings.tokenGenerated'))
    await load()
  } finally {
    saving.value = false
  }
}

async function rotate(kind) {
  if (kind === 'http') tokens.http_token = ''
  else tokens.mcp_token = ''
  await saveToken(kind)
}

async function logout() {
  await fetch('/v2/auth/logout', { method: 'POST' })
  window.location.assign('/')
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('common.copied'))
  } catch {
    ElMessage.warning(t('common.copyFailed'))
  }
}

onMounted(load)
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h1>{{ t('settings.title') }}</h1>
        <p>{{ t('settings.subtitle') }}</p>
      </div>
      <div class="page-header-actions">
        <el-button @click="logout">{{ t('settings.logout') }}</el-button>
      </div>
    </div>
    <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" class="u-mb-5" />
    <div v-if="loading && !settings" class="page-skeleton">
      <el-skeleton :rows="6" animated />
    </div>
    <div v-else class="settings-stack">
      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <span class="section-title">{{ t('settings.loginPassword') }}</span>
            <span class="section-meta">{{ t('settings.account', { name: 'admin' }) }}</span>
          </div>
        </template>
        <el-form label-position="top" class="settings-form">
          <el-form-item :label="t('settings.oldPassword')">
            <el-input v-model="password.old_password" type="password" show-password autocomplete="current-password" />
          </el-form-item>
          <el-form-item :label="t('settings.newPassword')">
            <el-input v-model="password.new_password" type="password" show-password autocomplete="new-password" />
          </el-form-item>
          <el-form-item :label="t('settings.confirmPassword')">
            <el-input v-model="password.confirm" type="password" show-password autocomplete="new-password" />
          </el-form-item>
          <el-button type="primary" :loading="saving" @click="savePassword">{{ t('settings.updatePassword') }}</el-button>
        </el-form>
      </el-card>

      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <div>
              <span class="section-title">HTTP token</span>
              <p class="settings-desc">{{ t('settings.httpTokenDesc') }}</p>
            </div>
            <span class="section-meta">{{ t('settings.updatedAt', { time: formatTime(settings?.http_token_updated_at) }) }}</span>
          </div>
        </template>
        <div class="token-row">
          <el-input v-model="tokens.http_token" show-password autocomplete="off" class="settings-token" />
          <div class="token-actions">
            <el-button @click="copy(tokens.http_token)">{{ t('settings.copy') }}</el-button>
            <el-button :loading="saving" @click="saveToken('http')">{{ t('settings.save') }}</el-button>
            <el-button type="primary" :loading="saving" @click="rotate('http')">{{ t('settings.regenerate') }}</el-button>
          </div>
        </div>
      </el-card>

      <el-card shadow="never" class="section-card">
        <template #header>
          <div class="section-head">
            <div>
              <span class="section-title">MCP token</span>
              <p class="settings-desc">{{ t('settings.mcpTokenDesc') }}</p>
            </div>
            <span class="section-meta">{{ t('settings.updatedAt', { time: formatTime(settings?.mcp_token_updated_at) }) }}</span>
          </div>
        </template>
        <div class="token-row">
          <el-input v-model="tokens.mcp_token" show-password autocomplete="off" class="settings-token" />
          <div class="token-actions">
            <el-button @click="copy(tokens.mcp_token)">{{ t('settings.copy') }}</el-button>
            <el-button :loading="saving" @click="saveToken('mcp')">{{ t('settings.save') }}</el-button>
            <el-button type="primary" :loading="saving" @click="rotate('mcp')">{{ t('settings.regenerate') }}</el-button>
          </div>
        </div>
      </el-card>
    </div>
  </div>
</template>
