import { t } from '../i18n/index.js'

const STATUS_META = {
  complete: { key: 'status.complete', type: 'success' },
  partial: { key: 'status.partial', type: 'warning' },
  failed: { key: 'status.failed', type: 'danger' },
  queued: { key: 'status.queued', type: 'info' },
  running: { key: 'status.running', type: 'primary' },
  accepted: { key: 'status.accepted', type: 'info' }
}

const DECISION_META = {
  block: { key: 'decision.block', type: 'danger' },
  allow: { key: 'decision.allow', type: 'success' },
  unknown: { key: 'decision.unknown', type: 'info' }
}

const DECISION_DETAIL_META = {
  block: { key: 'decision.blockDetail', type: 'danger' },
  allow: { key: 'decision.allowDetail', type: 'success' },
  unknown: { key: 'decision.unknownDetail', type: 'info' }
}

const VERDICT_META = {
  confirmed_risk: { key: 'verdict.confirmed_risk', type: 'danger', effect: 'plain' },
  false_positive: { key: 'verdict.false_positive', type: 'warning', effect: 'plain' },
  confirmed_clean: { key: 'verdict.confirmed_clean', type: 'success', effect: 'plain' },
  uncertain: { key: 'verdict.uncertain', type: 'info', effect: 'plain' }
}

const REVIEW_KIND_KEYS = {
  high_risk: 'reviewKind.high_risk',
  no_risk_sample: 'reviewKind.no_risk_sample',
  training: 'reviewKind.training',
  manual: 'reviewKind.manual'
}

const DECISION_SOURCE_KEYS = {
  override: 'source.override',
  policy_aggregation: 'source.policy_aggregation',
  no_risk_match: 'source.no_risk_match',
  incomplete: 'source.incomplete'
}

const MODE_TABLE_KEYS = {
  enforce: 'modeTable.enforce',
  shadow: 'modeTable.shadow',
  off: 'modeTable.off'
}

const MODE_SHORT_KEYS = {
  enforce: 'modeShort.enforce',
  shadow: 'modeShort.shadow',
  off: 'modeShort.off'
}

const MODE_META = {
  enforce: { key: 'mode.enforce', type: 'danger' },
  shadow: { key: 'mode.shadow', type: 'warning' },
  off: { key: 'mode.off', type: 'info' }
}

const COVERAGE_KEYS = {
  full: 'coverage.full',
  partial: 'coverage.partial',
  none: 'coverage.none'
}

const RESOLUTION_META = {
  selected: { key: 'resolution.selected', type: 'danger', effect: 'dark' },
  supporting: { key: 'resolution.supporting', type: 'warning', effect: 'plain' },
  overridden: { key: 'resolution.overridden', type: 'info', effect: 'plain' },
  shadow: { key: 'resolution.shadow', type: 'info', effect: 'plain' },
  ineligible: { key: 'resolution.ineligible', type: 'info', effect: 'plain' }
}

const STAGE_STATUS_META = {
  succeeded: { key: 'stageStatus.succeeded', type: 'success' },
  failed: { key: 'stageStatus.failed', type: 'danger' },
  skipped: { key: 'stageStatus.skipped', type: 'info' },
  not_applicable: { key: 'stageStatus.not_applicable', type: 'info' }
}

const STAGE_NAME_KEYS = {
  'jev-score': 'stageName.jevScore',
  'content-whitelist': 'stageName.contentWhitelist',
  'jev-role': 'stageName.jevRole'
}

function meta(map, code, fallback = '') {
  const item = map[code]
  if (!item) return { text: fallback || code || t('common.unknown'), type: 'info' }
  return { text: t(item.key), type: item.type, effect: item.effect }
}

export function statusMeta(code) {
  return meta(STATUS_META, code, code)
}

export function decisionMeta(code) {
  return meta(DECISION_META, code)
}

export function decisionDetailMeta(code) {
  return meta(DECISION_DETAIL_META, code)
}

export function verdictMeta(verdict, decision) {
  if (verdict === 'confirmed_risk' && decision === 'allow') {
    return { text: t('verdict.miss'), type: 'danger', effect: 'dark' }
  }
  return meta(VERDICT_META, verdict, verdict)
}

export function reviewKindLabel(kind) {
  const key = REVIEW_KIND_KEYS[kind]
  return key ? t(key) : (kind || '')
}

export function decisionSourceLabel(source) {
  const key = DECISION_SOURCE_KEYS[source]
  return key ? t(key) : (source || '')
}

export function modeMeta(code) {
  return meta(MODE_META, code, code)
}

export function modeTableLabel(code) {
  const key = MODE_TABLE_KEYS[code]
  return key ? t(key) : (code || '')
}

export function modeShortLabel(code) {
  const key = MODE_SHORT_KEYS[code]
  return key ? t(key) : (code || '')
}

export function coverageLabel(code) {
  const key = COVERAGE_KEYS[code]
  return key ? t(key) : (code || '')
}

export function resolutionMeta(code) {
  return meta(RESOLUTION_META, code, code)
}

export function stageStatusMeta(code) {
  return meta(STAGE_STATUS_META, code, code)
}

export function stageName(key) {
  const nameKey = STAGE_NAME_KEYS[key]
  return nameKey ? t(nameKey) : key
}

export function evaluationStatusLabel(code) {
  if (code === 'success') return t('detail.statusSuccess')
  if (code === 'not_applicable') return t('detail.statusNotApplicable')
  return code
}

export function stageMatchMeta(stage) {
  if (!stage || stage.matched === null || stage.matched === undefined) return null
  const isContentStage = stage.stage_key === 'content-whitelist' || stage.stage_key === 'jev-role'
  if (stage.matched === true) {
    if (stage.stage_key === 'jev-score') return { text: t('stageMatch.riskBlock'), type: 'danger' }
    if (isContentStage) return { text: t('stageMatch.shadowAllow'), type: 'warning' }
    return { text: t('stageMatch.hit'), type: 'info' }
  }
  if (stage.stage_key === 'jev-score') return { text: t('stageMatch.miss'), type: 'success' }
  if (isContentStage) return { text: t('stageMatch.keepBlock'), type: 'info' }
  return { text: t('stageMatch.miss'), type: 'info' }
}
