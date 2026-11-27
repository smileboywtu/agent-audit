<script setup>
import { computed } from 'vue'
import { ArrowDown } from '@element-plus/icons-vue'
import { availableLocales, locale, setLocale, t } from '../i18n/index.js'

const current = computed(() => availableLocales.find(item => item.value === locale.value) || availableLocales[0])

function choose(value) {
  setLocale(value)
}
</script>

<template>
  <el-dropdown trigger="click" @command="choose">
    <button type="button" class="locale-switch" :aria-label="t('common.switchLanguage')" :title="t('common.switchLanguage')">
      <span>{{ current.short }}</span>
      <el-icon :size="12"><ArrowDown /></el-icon>
    </button>
    <template #dropdown>
      <el-dropdown-menu>
        <el-dropdown-item
          v-for="item in availableLocales"
          :key="item.value"
          :command="item.value"
          :class="{ 'is-active': item.value === locale }"
        >
          {{ item.label }}
        </el-dropdown-item>
      </el-dropdown-menu>
    </template>
  </el-dropdown>
</template>

<style scoped>
.locale-switch {
  display: inline-flex;
  align-items: center;
  gap: var(--app-space-1);
  height: 24px;
  padding: 0;
  border: none;
  border-radius: 0;
  background: transparent;
  color: var(--app-text-secondary);
  font: inherit;
  font-size: var(--app-fs-caption);
  line-height: 1;
  cursor: pointer;
}

.locale-switch:hover {
  color: var(--app-primary);
}

.locale-switch:focus-visible {
  outline: 2px solid var(--app-primary);
  outline-offset: 2px;
}

@media (max-width: 768px) {
  .locale-switch {
    height: 36px;
    padding: 0 var(--app-space-2);
  }
}

.is-active {
  color: var(--app-primary);
  font-weight: var(--app-fw-semibold);
}
</style>
