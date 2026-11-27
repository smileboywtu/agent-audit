import { hasMessage, t } from '../i18n/index.js'

// 风险类别代码固定为后端契约值；展示名由语言包提供，未知代码回退到原代码。
const CATEGORY_CODES = [
  'credentials',
  'identity_documents',
  'private_financial',
  'private_health',
  'destructive',
  'remote_code_execution',
  'command_credential',
  'list_tool',
  'list_skill',
  'list_content',
  'list_llm_model',
  'list_file_operation',
  'data_exfiltration',
  'privilege_escalation',
  'network_scan',
  'file_tampering'
]

export function formatCategory(code) {
  if (!code) return '—'
  const key = `category.${code}`
  return hasMessage(key) ? t(key) : code
}

export function formatCategories(categories) {
  if (!categories || !categories.length) return '—'
  return categories
    .map(c => formatCategory(c.category || c.code))
    .filter(Boolean)
    .join(t('common.listSeparator')) || '—'
}

export function categoryTagList(categories) {
  if (!categories || !categories.length) return []
  return categories
    .map(c => {
      const code = c.category || c.code || ''
      return { code, name: formatCategory(code) }
    })
    .filter(c => c.code)
}

export { CATEGORY_CODES }
