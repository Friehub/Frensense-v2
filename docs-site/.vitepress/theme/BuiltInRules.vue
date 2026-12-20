<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub -->
<script setup lang="ts">
import { computed, ref } from 'vue'
import data from '../data/builtin-rules.json'

interface LanguageRow {
  id: string
  sinks: number
  sources: number
  sanitizers: number
  taint_rule_count: number
}

interface TaintRule {
  id: string
  title: string
  cwe: string[]
  role?: string
  sinks_by_language: Record<string, number>
}

interface CheckRule {
  id: string
  title: string
  cwe: string[]
}

const languages = data.languages as LanguageRow[]
const taintRules = data.taint_rules as TaintRule[]
const checkRules = data.check_rules as CheckRule[]

const labels: Record<string, string> = {
  typescript: 'TypeScript',
  javascript: 'JavaScript',
  python: 'Python',
  go: 'Go',
  rust: 'Rust',
  c: 'C'
}

function label(id: string): string {
  return labels[id] ?? id
}

const active = ref(languages[0]?.id ?? 'typescript')

const activeLanguage = computed(
  () => languages.find((lang) => lang.id === active.value) ?? languages[0]
)

const activeTaintRules = computed(() => {
  const lang = active.value
  return taintRules.filter((rule) => (rule.sinks_by_language[lang] ?? 0) > 0)
})

const activeRuleTotal = computed(
  () => activeTaintRules.value.length + checkRules.length
)

const languageTotal = (lang: LanguageRow) => lang.taint_rule_count + checkRules.length

const packFacts = data.default_pack.facts
</script>

<template>
  <section class="rules-card" aria-label="Built-in rules">
    <header class="rules-card__head">
      <div>
        <p class="rules-card__eyebrow">Built-in rules</p>
        <h3 class="rules-card__title">What ships in the binary</h3>
      </div>
      <p class="rules-card__summary">
        {{ data.total_rules }} rule cards on engine v{{ data.engine_version }},
        backed by {{ packFacts.toLocaleString() }} default-pack facts.
      </p>
    </header>

    <div class="rules-card__tabs" role="tablist" aria-label="Language">
      <button
        v-for="lang in languages"
        :key="lang.id"
        type="button"
        role="tab"
        class="rules-card__tab"
        :class="{ 'is-active': lang.id === active }"
        :aria-selected="lang.id === active"
        @click="active = lang.id"
      >
        <span>{{ label(lang.id) }}</span>
        <span class="rules-card__tab-count">{{ languageTotal(lang) }}</span>
      </button>
    </div>

    <div v-if="activeLanguage" class="rules-card__panel" role="tabpanel">
      <div class="rules-card__stats">
        <div class="rules-card__stat">
          <strong>{{ activeRuleTotal }}</strong>
          <span>rules</span>
        </div>
        <div class="rules-card__stat">
          <strong>{{ activeTaintRules.length }}</strong>
          <span>taint rules</span>
        </div>
        <div class="rules-card__stat">
          <strong>{{ activeLanguage.sinks }}</strong>
          <span>sinks</span>
        </div>
        <div class="rules-card__stat">
          <strong>{{ activeLanguage.sources }}</strong>
          <span>sources</span>
        </div>
        <div class="rules-card__stat">
          <strong>{{ activeLanguage.sanitizers }}</strong>
          <span>sanitizers</span>
        </div>
      </div>

      <div class="rules-card__group">
        <h4>Taint rules for {{ label(activeLanguage.id) }}</h4>
        <ul class="rules-card__list">
          <li v-for="rule in activeTaintRules" :key="rule.id" class="rules-card__item">
            <div class="rules-card__item-main">
              <span class="rules-card__item-title">{{ rule.title }}</span>
              <code class="rules-card__id">{{ rule.id }}</code>
            </div>
            <div class="rules-card__item-meta">
              <span class="rules-card__cwe">{{ rule.cwe.join(', ') }}</span>
              <span class="rules-card__count">
                {{ rule.sinks_by_language[activeLanguage.id] }} sinks
              </span>
            </div>
          </li>
        </ul>
      </div>

      <div class="rules-card__group">
        <h4>Check rules (cross-language)</h4>
        <p class="rules-card__note">
          Non-dataflow checks run across supported languages. Some are gated by
          language or framework, such as the memory-safety checks on C.
        </p>
        <ul class="rules-card__list rules-card__list--checks">
          <li v-for="rule in checkRules" :key="rule.id" class="rules-card__item">
            <div class="rules-card__item-main">
              <span class="rules-card__item-title">{{ rule.title }}</span>
              <code class="rules-card__id">{{ rule.id }}</code>
            </div>
            <div class="rules-card__item-meta">
              <span class="rules-card__cwe">{{ rule.cwe.join(', ') }}</span>
            </div>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>

<style scoped>
.rules-card {
  margin: 28px 0 32px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 14px;
  background: var(--vp-c-bg);
  overflow: hidden;
}

.rules-card__head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px 24px;
  padding: 22px 24px 18px;
  border-bottom: 1px solid var(--vp-c-divider);
}

.rules-card__eyebrow {
  margin: 0 0 6px;
  font-family: var(--fs-font-display);
  font-size: 11.5px;
  font-weight: 700;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: var(--vp-c-brand-1);
}

.rules-card__title {
  margin: 0;
  font-family: var(--fs-font-display);
  font-size: 1.25rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--vp-c-text-1);
}

.rules-card__summary {
  max-width: 360px;
  margin: 0;
  font-size: 13.5px;
  line-height: 1.55;
  color: var(--vp-c-text-3);
  text-align: right;
}

.rules-card__tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 12px 24px;
  border-bottom: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
}

.rules-card__tab {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 7px 12px;
  border: 1px solid transparent;
  border-radius: 8px;
  font-family: var(--fs-font-display);
  font-size: 13.5px;
  font-weight: 600;
  color: var(--vp-c-text-2);
  cursor: pointer;
  transition: background-color 0.15s, color 0.15s, border-color 0.15s;
}

.rules-card__tab:hover {
  color: var(--vp-c-text-1);
  background: var(--vp-c-bg);
}

.rules-card__tab.is-active {
  border-color: var(--vp-c-divider);
  background: var(--vp-c-bg);
  color: var(--vp-c-brand-1);
}

.rules-card__tab-count {
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--vp-c-bg-soft);
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  color: var(--vp-c-text-3);
}

.rules-card__tab.is-active .rules-card__tab-count {
  background: var(--vp-c-brand-soft);
  color: var(--vp-c-brand-1);
}

.rules-card__panel {
  padding: 20px 24px 24px;
}

.rules-card__stats {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
}

.rules-card__stat {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 12px 14px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  background: var(--vp-c-bg-soft);
}

.rules-card__stat strong {
  font-family: var(--fs-font-display);
  font-size: 1.2rem;
  line-height: 1.1;
  color: var(--vp-c-text-1);
}

.rules-card__stat span {
  font-size: 12px;
  color: var(--vp-c-text-3);
}

.rules-card__group {
  margin-top: 24px;
}

.rules-card__group h4 {
  margin: 0 0 8px;
  font-family: var(--fs-font-display);
  font-size: 14px;
  font-weight: 700;
  color: var(--vp-c-text-1);
}

.rules-card__note {
  margin: 0 0 12px;
  font-size: 13px;
  line-height: 1.55;
  color: var(--vp-c-text-3);
}

.rules-card__list {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.rules-card__list--checks {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.rules-card__item {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 10px 12px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 9px;
}

.rules-card__item-main {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}

.rules-card__item-title {
  font-size: 13.5px;
  font-weight: 600;
  line-height: 1.35;
  color: var(--vp-c-text-1);
}

.rules-card__id {
  overflow-wrap: anywhere;
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  color: var(--vp-c-text-3);
  background: transparent;
}

.rules-card__item-meta {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 4px 10px;
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  color: var(--vp-c-text-3);
}

.rules-card__cwe {
  color: var(--vp-c-brand-1);
}

@media (max-width: 720px) {
  .rules-card__head {
    padding: 18px 16px 14px;
  }
  .rules-card__summary {
    max-width: none;
    text-align: left;
  }
  .rules-card__tabs {
    padding: 10px 16px;
  }
  .rules-card__panel {
    padding: 16px;
  }
  .rules-card__stats {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .rules-card__list,
  .rules-card__list--checks {
    grid-template-columns: 1fr;
  }
}
</style>
