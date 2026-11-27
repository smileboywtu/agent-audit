<script setup>
import { reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import BrandMark from './components/BrandMark.vue'
import LocaleSwitch from './components/LocaleSwitch.vue'
import { t } from './i18n/index.js'

const props = defineProps({
  mode: { type: String, required: true }
})
const emit = defineEmits(['ready'])

const loading = ref(false)
const error = ref('')
const loginForm = reactive({ password: '' })
const setupForm = reactive({
  password: '',
  confirm: '',
  http_token: '',
  mcp_token: '',
  high_risk_rate: 100,
  no_risk_rate: 5
})
const created = ref(null)

async function login() {
  loading.value = true
  error.value = ''
  try {
    const response = await fetch('/v2/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: loginForm.password })
    })
    if (!response.ok) {
      error.value = t('auth.wrongPassword')
      return
    }
    emit('ready')
  } catch {
    error.value = t('auth.loginFailed')
  } finally {
    loading.value = false
  }
}

async function setup() {
  if (setupForm.password !== setupForm.confirm) {
    error.value = t('auth.passwordMismatch')
    return
  }
  loading.value = true
  error.value = ''
  try {
    const response = await fetch('/v2/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        password: setupForm.password,
        http_token: setupForm.http_token.trim(),
        mcp_token: setupForm.mcp_token.trim(),
        high_risk_rate: setupForm.high_risk_rate / 100,
        no_risk_rate: setupForm.no_risk_rate / 100
      })
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) {
      error.value = body.error === 'invalid_request' ? t('auth.setupInvalid') : t('auth.setupFailed')
      return
    }
    created.value = body
    ElMessage.success(t('auth.setupDone'))
  } catch {
    error.value = t('auth.setupRequestFailed')
  } finally {
    loading.value = false
  }
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('common.copied'))
  } catch {
    ElMessage.warning(t('common.copyFailed'))
  }
}
</script>

<template>
  <div class="auth-screen">
    <div class="auth-locale"><LocaleSwitch /></div>
    <div class="auth-panel" :class="{ 'is-wide': mode !== 'login' }">
      <div class="auth-brand">
        <div class="brand-icon">
          <BrandMark />
        </div>
        <div>
          <strong>{{ t('app.brand') }}</strong>
          <span>Agent Audit</span>
        </div>
      </div>

      <el-card v-if="mode === 'login'" shadow="never" class="auth-card">
        <div class="auth-head">
          <h1>{{ t('auth.login') }}</h1>
          <p>{{ t('auth.loginSubtitle') }}</p>
        </div>
        <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" class="u-mb-4" />
        <el-form label-position="top" @submit.prevent="login">
          <el-form-item :label="t('auth.password')">
            <el-input v-model="loginForm.password" type="password" show-password autocomplete="current-password" />
          </el-form-item>
          <el-button type="primary" class="auth-submit" :loading="loading" native-type="submit">{{ t('auth.login') }}</el-button>
        </el-form>
      </el-card>

      <el-card v-else shadow="never" class="auth-card">
        <div class="auth-head">
          <h1>{{ t('auth.setupTitle') }}</h1>
          <p>{{ t('auth.setupIntro') }}</p>
        </div>
        <template v-if="created">
          <el-alert type="success" :title="t('auth.setupDoneTitle')" show-icon :closable="false" class="u-mb-4" />
          <div class="token-block">
            <div class="token-label">HTTP token</div>
            <p class="muted">{{ t('auth.httpTokenFile') }}</p>
            <div class="token-row">
              <el-input :model-value="created.http_token" show-password readonly autocomplete="off" class="settings-token" />
              <el-button @click="copy(created.http_token)">{{ t('common.copy') }}</el-button>
            </div>
          </div>
          <div class="token-block">
            <div class="token-label">MCP token</div>
            <p class="muted">{{ t('auth.mcpTokenFile') }}</p>
            <div class="token-row">
              <el-input :model-value="created.mcp_token" show-password readonly autocomplete="off" class="settings-token" />
              <el-button @click="copy(created.mcp_token)">{{ t('common.copy') }}</el-button>
            </div>
          </div>
          <el-button type="primary" class="auth-submit u-mt-4" @click="emit('ready')">{{ t('auth.enterConsole') }}</el-button>
        </template>
        <el-form v-else label-position="top" @submit.prevent="setup">
          <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" class="u-mb-4" />
          <section class="auth-section">
            <h2>{{ t('auth.password') }}</h2>
            <el-form-item :label="t('auth.adminPassword')">
              <el-input v-model="setupForm.password" type="password" show-password autocomplete="new-password" />
            </el-form-item>
            <el-form-item :label="t('auth.confirmPassword')">
              <el-input v-model="setupForm.confirm" type="password" show-password autocomplete="new-password" />
            </el-form-item>
          </section>
          <section class="auth-section">
            <h2>{{ t('auth.accessTokens') }}</h2>
            <p>{{ t('auth.tokensHelp') }}</p>
            <el-form-item label="HTTP token">
              <el-input v-model="setupForm.http_token" :placeholder="t('auth.leaveEmpty')" class="settings-token" />
            </el-form-item>
            <el-form-item label="MCP token">
              <el-input v-model="setupForm.mcp_token" :placeholder="t('auth.leaveEmpty')" class="settings-token" />
            </el-form-item>
          </section>
          <el-button type="primary" class="auth-submit" :loading="loading" native-type="submit">{{ t('auth.finishSetup') }}</el-button>
        </el-form>
      </el-card>
    </div>
  </div>
</template>
