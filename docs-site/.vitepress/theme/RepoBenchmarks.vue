<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub -->
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

interface RepoRow {
  name: string
  lang: string
  commit: string
  files: number
  wall_s: number
  peak_rss_mb: number | null
  advisories: number
  by_rule?: Record<string, number>
  status: string
}

interface Payload {
  meta?: {
    generated_at?: string
    frensense_commit?: string
  }
  totals?: {
    repos: number
    files: number
    findings: number
    wall_s: number
    timeouts: number
  }
  repos?: RepoRow[]
}

// CI publishes the summary to /benchmarks/repos.json next to the OWASP
// scorecard. There is no committed fallback here: a number without the run
// that produced it would be a claim, and the note below says so.
const LIVE = '/benchmarks/repos.json'

const data = ref<Payload | null>(null)
const source = ref<'loading' | 'live' | 'missing'>('loading')

onMounted(async () => {
  try {
    const res = await fetch(`${LIVE}?t=${Date.now()}`, { cache: 'no-store' })
    if (res.ok) {
      data.value = (await res.json()) as Payload
      source.value = 'live'
      return
    }
  } catch {
    /* fall through to the note */
  }
  source.value = 'missing'
})

const rows = computed(() =>
  [...(data.value?.repos ?? [])].sort((a, b) => a.name.localeCompare(b.name))
)

const totals = computed(() => data.value?.totals)

const measuredOn = computed(() => {
  const raw = data.value?.meta?.generated_at
  if (!raw) return ''
  const d = new Date(raw)
  return Number.isNaN(d.getTime()) ? raw : d.toISOString().slice(0, 10)
})

function num(v: number): string {
  return v.toLocaleString('en-US')
}

function secs(v: number): string {
  return v >= 60 ? `${(v / 60).toFixed(1)} min` : `${v.toFixed(1)} s`
}

function rss(v: number | null): string {
  return v == null ? '—' : `${Math.round(v)} MB`
}

function topRules(row: RepoRow): string {
  const entries = Object.entries(row.by_rule ?? {}).slice(0, 3)
  return entries.map(([rule, count]) => `${rule} ×${count}`).join(', ')
}
</script>

<template>
  <section class="repo-bench">
    <div v-if="source === 'loading'" class="repo-bench__note">
      Loading the published repository results…
    </div>

    <div v-else-if="source === 'missing'" class="repo-bench__note">
      The published repository results are not available here. They are
      written by the benchmark workflow on every push to
      <code>main</code>; run
      <code>python3 frensense-bench/real_repos.py --prepare --run</code> to
      produce them locally, or
      <a href="https://github.com/Friehub/frensense-v2/actions/workflows/benchmark.yml"
        >view the latest CI run</a
      >.
    </div>

    <template v-else>
      <p class="repo-bench__meta">
        Measured at <code>{{ data?.meta?.frensense_commit ?? 'unknown' }}</code>
        <template v-if="measuredOn"> · {{ measuredOn }}</template>
        <template v-if="totals">
          · {{ num(totals.repos) }} pinned repositories,
          {{ num(totals.files) }} files
        </template>
      </p>

      <div class="repo-bench__cards">
        <div class="repo-card">
          <span class="repo-card__v">{{ totals ? num(totals.findings) : '—' }}</span>
          <span class="repo-card__k">findings</span>
        </div>
        <div class="repo-card">
          <span class="repo-card__v">{{ totals ? secs(totals.wall_s) : '—' }}</span>
          <span class="repo-card__k">total scan time</span>
        </div>
        <div class="repo-card">
          <span class="repo-card__v">{{ totals ? num(totals.timeouts) : '—' }}</span>
          <span class="repo-card__k">repositories that timed out</span>
        </div>
      </div>

      <div class="repo-bench__tablewrap">
        <table class="repo-table">
          <thead>
            <tr>
              <th>repository</th>
              <th>lang</th>
              <th>pin</th>
              <th class="num">files</th>
              <th class="num">findings</th>
              <th>top rules</th>
              <th class="num">scan time</th>
              <th class="num">peak RSS</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.name">
              <td>{{ row.name }}</td>
              <td>{{ row.lang }}</td>
              <td><code>{{ row.commit.slice(0, 12) }}</code></td>
              <td class="num">{{ num(row.files) }}</td>
              <td class="num">{{ num(row.advisories) }}</td>
              <td class="repo-table__rules">{{ topRules(row) || '—' }}</td>
              <td class="num">{{ secs(row.wall_s) }}</td>
              <td class="num">{{ rss(row.peak_rss_mb) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </section>
</template>

<style scoped>
.repo-bench {
  margin: 1.5rem 0;
}

.repo-bench__note {
  padding: 0.75rem 1rem;
  border: 1px solid var(--vp-c-divider);
  border-radius: 8px;
  background: var(--vp-c-bg-soft);
  color: var(--vp-c-text-2);
}

.repo-bench__meta {
  margin: 0 0 1rem;
  color: var(--vp-c-text-2);
  font-size: 0.9rem;
}

.repo-bench__cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 0.75rem;
  margin-bottom: 1.25rem;
}

.repo-card {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  padding: 0.9rem 1rem;
  border: 1px solid var(--vp-c-divider);
  border-radius: 8px;
  background: var(--vp-c-bg-soft);
}

.repo-card__v {
  font-size: 1.45rem;
  font-weight: 700;
  color: var(--vp-c-text-1);
}

.repo-card__k {
  font-size: 0.8rem;
  color: var(--vp-c-text-2);
}

.repo-bench__tablewrap {
  overflow-x: auto;
}

.repo-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.875rem;
}

.repo-table th,
.repo-table td {
  padding: 0.5rem 0.65rem;
  border-bottom: 1px solid var(--vp-c-divider);
  text-align: left;
  white-space: nowrap;
}

.repo-table th {
  font-weight: 600;
  color: var(--vp-c-text-2);
}

.repo-table .num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.repo-table__rules {
  white-space: normal;
  color: var(--vp-c-text-2);
  font-size: 0.8rem;
}
</style>
