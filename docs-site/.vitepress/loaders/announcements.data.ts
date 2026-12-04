import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import type { Announcement } from '../theme/announcements'

/**
 * The announcement feed, read from the copy the site serves.
 *
 * `public/announcements.json` stays the single source: `sync_announcements.py`
 * writes it, `check_announcements.py` verifies it, and the embeddable
 * `public/announce.js` fetches it from `/announcements.json` on other Friehub
 * sites. Importing a file that lives under `public/` from JavaScript is not
 * allowed (Vite serves that directory as-is and refuses to bundle it), so this
 * loader reads it from disk in Node instead of importing it as a module. The
 * banner is still rendered in the prerendered HTML.
 */
export default {
  watch: ['../../public/announcements.json'],
  load(): { announcements: Announcement[] } {
    const file = fileURLToPath(
      new URL('../../public/announcements.json', import.meta.url)
    )
    return JSON.parse(readFileSync(file, 'utf8')) as { announcements: Announcement[] }
  }
}
