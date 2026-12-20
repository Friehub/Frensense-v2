<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub -->
<script setup lang="ts">
import { useData } from 'vitepress'
import { computed, onMounted, ref } from 'vue'
// Real brand marks, inlined so they take the card's text colour.
import linuxIcon from './icons/linux.svg?raw'
import appleIcon from './icons/apple.svg?raw'
import npmIcon from './icons/npm.svg?raw'
import rustIcon from './icons/rust.svg?raw'

interface Day {
  day: string
  npm: number
  crates: number
}

interface Stats {
  npmWeekly?: number
  cratesWeekly?: number
  series?: Day[]
}

const { theme } = useData()

// Build-time counts (config.mts getDownloadStats) render immediately on
// SSR; onMounted re-fetches so the weekly numbers stay fresh between deploys.
const buildStats = ref<Stats>({ ...((theme.value as { downloadStats?: Stats }).downloadStats ?? {}) })
const liveNpm = ref<number | null>(null)
const liveCrates = ref<number | null>(null)

const npmWeekly = computed(() => liveNpm.value ?? buildStats.value.npmWeekly ?? null)
const cratesWeekly = computed(() => liveCrates.value ?? buildStats.value.cratesWeekly ?? null)

const series = computed<Day[]>(() => buildStats.value.series ?? [])

function fmt(n: number): string {
  return n.toLocaleString('en-US')
}

async function refresh() {
  try {
    const res = await fetch(
      'https://api.npmjs.org/downloads/point/last-week/@friehub/frensense'
    )
    if (res.ok) {
      const data = (await res.json()) as { downloads?: number }
      if (typeof data?.downloads === 'number') liveNpm.value = data.downloads
    }
  } catch {}

  try {
    const res = await fetch('https://crates.io/api/v1/crates/frensense/downloads', {
      headers: { Accept: 'application/json' }
    })
    if (res.ok) {
      const data = (await res.json()) as {
        version_downloads?: Array<{ date: string; downloads: number }>
      }
      const byDate = new Map<string, number>()
      for (const d of data?.version_downloads ?? []) {
        byDate.set(d.date, (byDate.get(d.date) ?? 0) + (d.downloads || 0))
      }
      liveCrates.value = [...byDate.entries()]
        .sort((a, b) => (a[0] < b[0] ? 1 : -1))
        .slice(0, 7)
        .reduce((sum, [, n]) => sum + n, 0)
    }
  } catch {}
}

onMounted(refresh)

const copied = ref<string | null>(null)
let resetTimer: ReturnType<typeof setTimeout> | undefined

async function copy(id: string, text: string) {
  let ok = false
  try {
    await navigator.clipboard.writeText(text)
    ok = true
  } catch {
    // Clipboard API is unavailable on insecure origins and in some embedded
    // browsers; fall back to a selection copy.
    try {
      const area = document.createElement('textarea')
      area.value = text
      area.setAttribute('readonly', '')
      area.style.position = 'fixed'
      area.style.opacity = '0'
      document.body.appendChild(area)
      area.select()
      ok = document.execCommand('copy')
      document.body.removeChild(area)
    } catch {}
  }
  if (!ok) return
  copied.value = id
  clearTimeout(resetTimer)
  resetTimer = setTimeout(() => (copied.value = null), 1800)
}

// One release asset per platform, named after its Rust target. A single
// "releases" card hid the fact that the download differs by device, so each
// platform gets its own card, its own file and its own device icon.
interface Platform {
  id: string
  name: string
  detail: string
  asset: string
  icon: string
}

const RELEASES = 'https://github.com/Friehub/frensense-v2/releases'

// Windows is not in the icon set we use (the mark is trademarked), so the four
// panes are drawn here: the same shape as the Windows logo.
const WINDOWS_ICON =
  '<svg role="img" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path fill="currentColor" d="M3.2 5.62 10.4 4.6v7.06H3.2zM11.6 4.44 20.8 3.1v8.56h-9.2zM3.2 12.72h7.2v7.06L3.2 18.75zM11.6 12.72h9.2V21l-9.2-1.34z"/></svg>'

const platforms: Platform[] = [
  {
    id: 'linux-x64',
    name: 'Linux',
    detail: 'x64 · glibc 2.39+',
    asset: 'frensense-x86_64-unknown-linux-gnu',
    icon: linuxIcon
  },
  {
    id: 'macos-arm64',
    name: 'macOS',
    detail: 'Apple Silicon · arm64',
    asset: 'frensense-aarch64-apple-darwin',
    icon: appleIcon
  },
  {
    id: 'macos-x64',
    name: 'macOS',
    detail: 'Intel · x64',
    asset: 'frensense-x86_64-apple-darwin',
    icon: appleIcon
  },
  {
    id: 'windows-x64',
    name: 'Windows',
    detail: 'x64 · .exe',
    asset: 'frensense-x86_64-pc-windows-msvc.exe',
    icon: WINDOWS_ICON
  }
]

function assetUrl(asset: string): string {
  return `${RELEASES}/latest/download/${asset}`
}

const CARGO_CMD = 'cargo install frensense'
const NPM_CMD = 'npm i -g @friehub/frensense'

// One small line chart for both registries. The svg is drawn from the daily
// counts the build fetched, so the page ships the picture instead of drawing
// it after load.
const CHART_W = 600
const CHART_H = 130
const CHART_PAD = 6

const peak = computed(() =>
  Math.max(1, ...series.value.map((d) => Math.max(d.npm, d.crates)))
)

function linePoints(key: 'npm' | 'crates'): string {
  const rows = series.value
  if (rows.length < 2) return ''
  const step = (CHART_W - CHART_PAD * 2) / (rows.length - 1)
  return rows
    .map((d, i) => {
      const x = CHART_PAD + i * step
      const y = CHART_H - CHART_PAD - (d[key] / peak.value) * (CHART_H - CHART_PAD * 2)
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
}
</script>

<template>
  <div class="download-strip">
    <p class="download-strip__eyebrow">Install</p>
    <h2 class="download-strip__title">One binary. Pick your path.</h2>
    <p class="download-strip__lede">
      Install with Cargo or npm, or download a prebuilt binary. No runtime
      dependencies and no network access during a scan.
    </p>

    <div class="download-strip__grid">
      <div class="dl-card dl-card--registry">
        <div class="dl-card__top">
          <span class="dl-card__os">
            <span class="dl-card__icon" v-html="rustIcon" />
            <span class="dl-card__name">crates.io</span>
          </span>
        </div>
        <div class="dl-card__cmdrow">
          <code class="dl-card__cmd">{{ CARGO_CMD }}</code>
          <button
            type="button"
            class="dl-card__copy"
            :class="{ 'dl-card__copy--done': copied === 'cargo' }"
            :aria-label="`Copy command: ${CARGO_CMD}`"
            @click="copy('cargo', CARGO_CMD)"
          >
            {{ copied === 'cargo' ? 'Copied' : 'Copy' }}
          </button>
        </div>
        <a
          class="dl-card__cta"
          href="https://crates.io/crates/frensense"
          target="_blank"
          rel="noopener"
          >View on crates.io &rarr;</a
        >
      </div>

      <div class="dl-card dl-card--registry">
        <div class="dl-card__top">
          <span class="dl-card__os">
            <span class="dl-card__icon" v-html="npmIcon" />
            <span class="dl-card__name">npm</span>
          </span>
        </div>
        <div class="dl-card__cmdrow">
          <code class="dl-card__cmd">{{ NPM_CMD }}</code>
          <button
            type="button"
            class="dl-card__copy"
            :class="{ 'dl-card__copy--done': copied === 'npm' }"
            :aria-label="`Copy command: ${NPM_CMD}`"
            @click="copy('npm', NPM_CMD)"
          >
            {{ copied === 'npm' ? 'Copied' : 'Copy' }}
          </button>
        </div>
        <a
          class="dl-card__cta"
          href="https://www.npmjs.com/package/@friehub/frensense"
          target="_blank"
          rel="noopener"
          >View on npm &rarr;</a
        >
      </div>
    </div>

    <div v-if="series.length > 1" class="dl-card dl-card--chart">
      <div class="dl-card__top">
        <span class="dl-card__registry">Downloads per day</span>
        <span class="dl-card__range">last {{ series.length }} days</span>
      </div>
      <div class="dl-card__legend">
        <span class="dl-card__legend-item">
          <i class="dl-card__dot dl-card__dot--npm" />npm
          <b v-if="npmWeekly !== null">{{ fmt(npmWeekly) }}</b> a week
        </span>
        <span class="dl-card__legend-item">
          <i class="dl-card__dot dl-card__dot--crates" />crates.io
          <b v-if="cratesWeekly !== null">{{ fmt(cratesWeekly) }}</b> a week
        </span>
      </div>
      <svg
        class="dl-card__chart"
        :viewBox="`0 0 ${CHART_W} ${CHART_H}`"
        preserveAspectRatio="none"
        role="img"
        :aria-label="`Daily downloads for npm and crates.io over the last ${series.length} days`"
      >
        <line
          class="dl-card__chart-grid"
          :x1="CHART_PAD"
          :x2="CHART_W - CHART_PAD"
          :y1="CHART_H - CHART_PAD"
          :y2="CHART_H - CHART_PAD"
        />
        <polyline class="dl-card__series dl-card__series--crates" :points="linePoints('crates')" />
        <polyline class="dl-card__series dl-card__series--npm" :points="linePoints('npm')" />
      </svg>
    </div>

    <h3 class="download-strip__subhead">Prebuilt binaries</h3>

    <div class="download-strip__grid download-strip__grid--binaries">
      <a
        v-for="p in platforms"
        :key="p.id"
        class="dl-card dl-card--binary"
        :href="assetUrl(p.asset)"
        target="_blank"
        rel="noopener"
      >
        <span class="dl-card__os">
          <span class="dl-card__icon" v-html="p.icon" />
          <span class="dl-card__name">{{ p.name }}</span>
        </span>
        <span class="dl-card__platform-detail">{{ p.detail }}</span>
        <span class="dl-card__cta">Download &rarr;</span>
      </a>
    </div>

    <span class="visually-hidden" role="status" aria-live="polite">{{
      copied ? 'Command copied to clipboard' : ''
    }}</span>
  </div>
</template>
