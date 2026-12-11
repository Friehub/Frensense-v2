<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub -->
<script setup lang="ts">
import DefaultTheme from 'vitepress/theme'
import AnnouncementBanner from './AnnouncementBanner.vue'
import LanguagePicker from './LanguagePicker.vue'
const { Layout } = DefaultTheme
</script>

<template>
  <Layout>
    <template #layout-top>
      <AnnouncementBanner />
    </template>
    <!-- Desktop navbar, and the hamburger menu on narrow screens: the default
         theme has no shared slot, so the picker is mounted in both. -->
    <template #nav-bar-content-after>
      <LanguagePicker />
    </template>
    <template #nav-screen-content-after>
      <LanguagePicker screen />
    </template>
  </Layout>
</template>
