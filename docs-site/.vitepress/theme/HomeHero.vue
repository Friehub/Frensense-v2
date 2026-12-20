<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub -->
<script setup lang="ts">
import { computed } from 'vue'
import { useData, withBase } from 'vitepress'

const { theme } = useData()
const version = computed(() => (theme.value as { version?: string }).version ?? '')
</script>

<template>
  <section class="home-hero">
    <div class="home-hero__inner">
      <div class="home-hero__copy">
        <p class="home-hero__eyebrow">
          <span class="home-hero__dot" aria-hidden="true" />
          Deterministic static analysis<span v-if="version"> · v{{ version }}</span>
        </p>

        <h1 class="home-hero__title">
          Code scanning that
          <span class="home-hero__accent">shows its work.</span>
        </h1>

        <p class="home-hero__lede">
          Frensense follows untrusted input through your code and reports the exact
          path to a dangerous call — every file, every line, every step. Built for
          TypeScript, JavaScript, Python, Go, Rust and C. One binary, no network,
          no model.
        </p>

        <div class="home-hero__actions">
          <a class="home-hero__btn home-hero__btn--primary" :href="withBase('/guide/installation')">
            Get started
          </a>
          <a class="home-hero__btn home-hero__btn--ghost" :href="withBase('/architecture/')">
            See how it works
          </a>
        </div>

        <ul class="home-hero__meta">
          <li>Open source · GPL-3.0</li>
          <li>MCP + LSP built in</li>
          <li>57 built-in rules</li>
        </ul>
      </div>

      <div class="home-hero__panel">
        <div class="trace">
          <div class="trace__bar">
            <span class="trace__lights" aria-hidden="true"><i /><i /><i /></span>
            <span class="trace__label">example finding</span>
          </div>
          <div class="trace__body">
            <p class="trace__cmd">$ frensense .</p>
            <p class="trace__loc">src/api/users.ts:42</p>
            <p class="trace__rule">
              taint.sql-injection
              <span class="trace__sev">high</span>
            </p>

            <ol class="trace__path">
              <li>
                <code>req.query.id</code>
                <span>source</span>
              </li>
              <li>
                <code>getUser(req.query.id)</code>
                <span>step</span>
              </li>
              <li>
                <code>buildQuery(id)</code>
                <span>step</span>
              </li>
              <li>
                <code>db.query(`… ${id}`)</code>
                <span class="trace__sink">sink</span>
              </li>
            </ol>

            <dl class="trace__verdict">
              <div>
                <dt>sanitizer</dt>
                <dd>none found</dd>
              </div>
              <div>
                <dt>verdict</dt>
                <dd class="trace__sink">vulnerable</dd>
              </div>
            </dl>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.home-hero {
  padding: 76px 0 64px;
  border-bottom: 1px solid var(--vp-c-divider);
}

.home-hero__inner {
  display: grid;
  grid-template-columns: minmax(0, 1.1fr) minmax(0, 0.9fr);
  align-items: center;
  gap: 64px;
}

.home-hero__eyebrow {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0 0 20px;
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--vp-c-text-2);
}

.home-hero__dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--vp-c-brand-1);
  box-shadow: 0 0 0 3px var(--vp-c-brand-soft);
}

.home-hero__title {
  margin: 0;
  font-family: var(--fs-font-display);
  font-size: clamp(2.5rem, 4.6vw, 3.9rem);
  font-weight: 700;
  line-height: 1.04;
  letter-spacing: -0.035em;
  color: var(--vp-c-text-1);
}

.home-hero__accent {
  color: var(--vp-c-brand-1);
}

.home-hero__lede {
  max-width: 560px;
  margin: 24px 0 0;
  font-size: 1.1rem;
  line-height: 1.65;
  color: var(--vp-c-text-2);
}

.home-hero__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-top: 32px;
}

.home-hero__btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 44px;
  padding: 0 22px;
  border: 1px solid transparent;
  border-radius: 8px;
  font-size: 15px;
  font-weight: 600;
  text-decoration: none;
  transition: background-color 0.2s, border-color 0.2s, color 0.2s;
}

.home-hero__btn--primary {
  background: var(--vp-button-brand-bg);
  color: var(--vp-button-brand-text);
}

.home-hero__btn--primary:hover {
  background: var(--vp-button-brand-hover-bg);
  color: var(--vp-button-brand-text);
}

.home-hero__btn--ghost {
  border-color: var(--vp-c-border);
  background: var(--vp-c-bg);
  color: var(--vp-c-text-1);
}

.home-hero__btn--ghost:hover {
  border-color: var(--vp-c-brand-1);
  color: var(--vp-c-brand-1);
}

.home-hero__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  margin: 30px 0 0;
  padding: 0;
  list-style: none;
  font-size: 13px;
  font-weight: 500;
  color: var(--vp-c-text-3);
}

.home-hero__meta li {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0;
}

.home-hero__meta li + li::before {
  content: '';
  width: 3px;
  height: 3px;
  border-radius: 50%;
  background: var(--vp-c-divider);
}

/* A rendered finding, not a screenshot: it keeps the page text-crisp and
   shows the product's central claim — the path is the evidence. */
.trace {
  overflow: hidden;
  border: 1px solid var(--vp-c-divider);
  border-radius: 12px;
  background: var(--vp-c-bg);
  box-shadow: 0 18px 50px rgba(16, 40, 24, 0.08);
}

.trace__bar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 11px 14px;
  border-bottom: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
}

.trace__lights {
  display: inline-flex;
  gap: 5px;
}

.trace__lights i {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--vp-c-divider);
}

.trace__label {
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--vp-c-text-3);
}

.trace__body {
  padding: 18px 20px 20px;
  font-family: var(--vp-font-family-mono);
  font-size: 12.5px;
  line-height: 1.6;
}

.trace__cmd {
  margin: 0 0 14px;
  color: var(--vp-c-text-3);
}

.trace__loc {
  margin: 0;
  font-weight: 600;
  color: var(--vp-c-text-1);
}

.trace__rule {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 2px 0 14px;
  color: var(--vp-c-brand-1);
}

.trace__sev {
  padding: 1px 6px;
  border-radius: 4px;
  background: rgba(220, 38, 38, 0.1);
  color: #b42318;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}

.trace__path {
  display: grid;
  gap: 7px;
  margin: 0 0 16px;
  padding: 0 0 0 12px;
  border-left: 1px solid var(--vp-c-divider);
  list-style: none;
}

.trace__path li {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 16px;
  margin: 0;
}

.trace__path code {
  padding: 0;
  background: transparent;
  color: var(--vp-c-text-1);
  font-family: inherit;
  font-size: inherit;
}

.trace__path li:first-child code {
  color: var(--vp-c-brand-1);
}

.trace__path li:last-child code {
  color: #b42318;
  font-weight: 600;
}

.trace__path span {
  color: var(--vp-c-text-3);
  font-size: 10.5px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
}

.trace__sink {
  color: #b42318 !important;
}

.trace__verdict {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
  margin: 0;
  padding-top: 14px;
  border-top: 1px solid var(--vp-c-divider);
}

.trace__verdict div {
  display: grid;
  gap: 2px;
}

.trace__verdict dt {
  font-family: var(--fs-font-display);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--vp-c-text-3);
}

.trace__verdict dd {
  margin: 0;
  color: var(--vp-c-text-1);
}

:global(.dark) .trace__sev {
  background: rgba(248, 113, 113, 0.14);
  color: #fca5a5;
}

:global(.dark) .trace__path li:last-child code,
:global(.dark) .trace__sink {
  color: #fca5a5 !important;
}

@media (max-width: 959px) {
  .home-hero {
    padding: 52px 0 48px;
  }
  .home-hero__inner {
    grid-template-columns: 1fr;
    gap: 40px;
  }
  .home-hero__panel {
    max-width: 520px;
  }
}

@media (max-width: 639px) {
  .home-hero__title {
    font-size: 2.35rem;
  }
  .home-hero__lede {
    font-size: 1rem;
  }
  .home-hero__actions {
    flex-direction: column;
    align-items: stretch;
  }
  .home-hero__meta {
    gap: 6px 16px;
  }
  .home-hero__meta li + li::before {
    display: none;
  }
}
</style>
