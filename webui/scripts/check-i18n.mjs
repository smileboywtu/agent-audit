import { readFileSync, readdirSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { join, relative } from 'node:path'

const i18nExports = ['t', 'locale', 'availableLocales', 'elementLocale', 'setLocale', 'syncDocument', 'formatNumber', 'formatDateTime', 'formatMonthDayTime', 'formatClock', 'hasMessage']

const webuiRoot = fileURLToPath(new URL('../', import.meta.url))
const srcRoot = join(webuiRoot, 'src')
const messagesDir = join(srcRoot, 'i18n', 'messages')

const zh = (await import(pathToFileURL(join(messagesDir, 'zh-CN.js')).href)).default
const en = (await import(pathToFileURL(join(messagesDir, 'en.js')).href)).default

const problems = []

const zhKeys = new Set(Object.keys(zh))
const enKeys = new Set(Object.keys(en))
for (const key of zhKeys) {
  if (!enKeys.has(key)) problems.push(`en 缺少 key: ${key}`)
}
for (const key of enKeys) {
  if (!zhKeys.has(key)) problems.push(`zh-CN 缺少 key: ${key}`)
}
for (const [key, value] of Object.entries(zh)) {
  if (typeof value === 'string' && !value.trim()) problems.push(`zh-CN 空文案: ${key}`)
}
for (const [key, value] of Object.entries(en)) {
  if (typeof value === 'string' && !value.trim()) problems.push(`en 空文案: ${key}`)
}

const hanPattern = /[\u3400-\u9fff]/
const tCallPattern = /\bt\(\s*['"]([^'"]+)['"]/g

function stripJSComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/[^\n]*/g, '$1')
}

function checkLines(file, kind, source) {
  source.split('\n').forEach((line, index) => {
    if (hanPattern.test(line)) {
      problems.push(`${file}:${index + 1} ${kind} 残留中文: ${line.trim().slice(0, 120)}`)
    }
  })
}

function walk(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = join(dir, entry.name)
    return entry.isDirectory() ? walk(full) : [full]
  })
}

for (const file of walk(srcRoot)) {
  if (!file.endsWith('.vue') && !file.endsWith('.js')) continue
  if (file.startsWith(messagesDir)) continue
  if (file === join(srcRoot, 'i18n', 'index.js')) continue

  const source = readFileSync(file, 'utf8')
  const display = relative(webuiRoot, file)

  for (const match of source.matchAll(/<template>([\s\S]*?)<\/template>/g)) {
    checkLines(display, 'template', match[1].replace(/<!--[\s\S]*?-->/g, ''))
  }
  for (const match of source.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) {
    checkLines(display, 'script', stripJSComments(match[1]))
  }
  if (file.endsWith('.js')) {
    checkLines(display, 'script', stripJSComments(source))
  }

  for (const match of stripJSComments(source).matchAll(tCallPattern)) {
    const key = match[1]
    if (!zhKeys.has(key)) problems.push(`${display} 使用未定义 key: ${key}`)
  }

  const code = stripJSComments(source)
  const imported = new Set()
  for (const match of code.matchAll(/import\s*\{([^}]+)\}\s*from\s*['"][^'"]*i18n\/index\.js['"]/g)) {
    for (const name of match[1].split(',')) {
      const clean = name.trim().split(/\s+as\s+/)[0].trim()
      if (clean) imported.add(clean)
    }
  }
  for (const name of ['t', 'locale', 'availableLocales', 'elementLocale', 'setLocale', 'syncDocument', 'formatNumber', 'formatDateTime', 'formatMonthDayTime', 'formatClock', 'hasMessage']) {
    if (!i18nExports.includes(name)) continue
    const pattern = name === 'locale' ? /\blocale\.value\b/ : name === 'availableLocales' ? /\bavailableLocales\b/ : new RegExp(`\\b${name}\\s*\\(`)
    if (pattern.test(code) && !imported.has(name)) {
      problems.push(`${display} 使用 ${name} 但未从 i18n 导入`)
    }
  }
  for (const name of imported) {
    if (!i18nExports.includes(name)) problems.push(`${display} 从 i18n 导入了不存在的 ${name}`)
  }
}

if (problems.length) {
  console.error(`i18n check failed with ${problems.length} problem(s):`)
  for (const problem of problems) console.error(`  ${problem}`)
  process.exit(1)
}

console.log(`i18n check passed: ${zhKeys.size} keys, zh-CN/en parity, no hardcoded Chinese.`)
