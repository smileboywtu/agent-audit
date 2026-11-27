import { computed, ref } from 'vue'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import en from 'element-plus/es/locale/lang/en'
import zhCNMessages from './messages/zh-CN.js'
import enMessages from './messages/en.js'

export const availableLocales = [
  { value: 'zh-CN', label: '中文', short: '中' },
  { value: 'en', label: 'English', short: 'EN' }
]

const MESSAGES = {
  'zh-CN': zhCNMessages,
  en: enMessages
}

const STORAGE_KEY = 'agent-audit:locale'
const DEFAULT_LOCALE = 'zh-CN'

function normalizeLocale(value) {
  if (!value) return ''
  const lower = String(value).toLowerCase()
  if (lower.startsWith('zh')) return 'zh-CN'
  if (lower.startsWith('en')) return 'en'
  return ''
}

function readStoredLocale() {
  try {
    return normalizeLocale(window.localStorage.getItem(STORAGE_KEY))
  } catch {
    return ''
  }
}

function detectLocale() {
  const stored = readStoredLocale()
  if (stored) return stored
  const candidates = Array.isArray(navigator.languages) && navigator.languages.length
    ? navigator.languages
    : [navigator.language]
  for (const candidate of candidates) {
    const normalized = normalizeLocale(candidate)
    if (normalized) return normalized
  }
  return DEFAULT_LOCALE
}

export const locale = ref(detectLocale())

export const elementLocale = computed(() => (locale.value === 'en' ? en : zhCn))

export function t(key, params) {
  let value = MESSAGES[locale.value]?.[key]
  if (value === undefined) value = MESSAGES[DEFAULT_LOCALE][key]
  if (value === undefined) {
    if (import.meta.env?.DEV) console.warn(`[i18n] missing key: ${key}`)
    return key
  }
  if (value && typeof value === 'object') {
    const count = Number(params?.count ?? 0)
    value = count === 1 ? (value.one ?? value.other) : (value.other ?? value.one)
  }
  if (params) {
    value = String(value).replace(/\{(\w+)\}/g, (match, name) => (
      Object.prototype.hasOwnProperty.call(params, name) ? params[name] : match
    ))
  }
  return value
}

export function hasMessage(key) {
  return MESSAGES[locale.value]?.[key] !== undefined || MESSAGES[DEFAULT_LOCALE][key] !== undefined
}

export function syncDocument() {
  if (typeof document === 'undefined') return
  document.documentElement.lang = locale.value
  document.title = t('app.title')
}

export function setLocale(next, { persist = true } = {}) {
  const normalized = normalizeLocale(next)
  if (!normalized) return
  locale.value = normalized
  if (persist) {
    try {
      window.localStorage.setItem(STORAGE_KEY, normalized)
    } catch {
      // 隐私模式或存储被禁用时仅本次会话生效。
    }
  }
  syncDocument()
}

export function formatNumber(value, options) {
  const number = Number(value ?? 0)
  if (!Number.isFinite(number)) return '0'
  return number.toLocaleString(locale.value, options)
}

export function formatDateTime(value, options = {}) {
  if (!value) return '—'
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const { withYear = true, withSeconds = false, ...rest } = options
  return new Intl.DateTimeFormat(locale.value, {
    timeZone: 'Asia/Shanghai',
    ...(withYear ? { year: 'numeric' } : {}),
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    ...(withSeconds ? { second: '2-digit' } : {}),
    hourCycle: 'h23',
    ...rest
  }).format(date)
}

export function formatClock(value) {
  if (!value) return ''
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return ''
  return new Intl.DateTimeFormat(locale.value, {
    timeZone: 'Asia/Shanghai',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  }).format(date)
}

export function formatMonthDayTime(value, { withHour = false } = {}) {
  if (!value) return ''
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return ''
  return new Intl.DateTimeFormat(locale.value, {
    timeZone: 'Asia/Shanghai',
    month: '2-digit',
    day: '2-digit',
    ...(withHour ? { hour: '2-digit', hourCycle: 'h23' } : {})
  }).format(date)
}
