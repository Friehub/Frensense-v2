import DefaultTheme from 'vitepress/theme'
import Layout from './Layout.vue'
import { onRouteChanged } from './translate'
import BlogIndex from './BlogIndex.vue'
import DownloadStrip from './DownloadStrip.vue'
import HomeHero from './HomeHero.vue'
import HomeSections from './HomeSections.vue'
import BuiltInRules from './BuiltInRules.vue'
import BenchmarkScorecard from './BenchmarkScorecard.vue'
import RepoBenchmarks from './RepoBenchmarks.vue'
import './custom.css'

export default {
  extends: DefaultTheme,
  // Layout.vue carries the announcement banner (`layout-top`) and the language
  // picker (`nav-bar-content-after`, `nav-screen-content-after`). The picker
  // renders nothing unless `FRENSENSE_TRANSLATE_HOST` was set at build time.
  Layout,
  enhanceApp({ app, router }) {
    app.component('BlogIndex', BlogIndex)
    app.component('DownloadStrip', DownloadStrip)
    app.component('HomeHero', HomeHero)
    app.component('HomeSections', HomeSections)
    app.component('BuiltInRules', BuiltInRules)
    app.component('BenchmarkScorecard', BenchmarkScorecard)
    app.component('RepoBenchmarks', RepoBenchmarks)

    if (typeof window !== 'undefined') {
      const ensureMainLandmark = () => {
        setTimeout(() => {
          if (!document.querySelector('main, [role="main"]')) {
            const content = document.getElementById('VPContent')
            if (content) content.setAttribute('role', 'main')
          }
        }, 0)
      }
      window.addEventListener('DOMContentLoaded', ensureMainLandmark)
      if (router) {
        router.onAfterRouteChanged = () => {
          ensureMainLandmark()
          // VitePress replaces the page subtree on navigation, and the
          // translator's MutationObserver does not always see that swap.
          onRouteChanged()
        }
      }
    }
  }
}
