import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

const require = createRequire(import.meta.url)

// Vite collects JavaScript licenses. The fonts enter the bundle through CSS.
const distributionNotices = {
  name: 'aria-distribution-notices',
  apply: 'build',
  generateBundle() {
    const files = {
      'ARIA.txt': new URL('../LICENSE', import.meta.url),
      'Feather.txt': new URL('../licenses/Feather.txt', import.meta.url),
      'MITRE-ATTACK.txt': new URL('../licenses/MITRE-ATTACK.txt', import.meta.url),
      'Inter.txt': require.resolve('@fontsource/inter/LICENSE'),
      'JetBrains-Mono.txt': require.resolve('@fontsource/jetbrains-mono/LICENSE'),
    }
    for (const [name, path] of Object.entries(files)) {
      this.emitFile({ type: 'asset', fileName: `assets/licenses/${name}`, source: readFileSync(path) })
    }
  },
}

// Dev server proxies /api -> ARIA FastAPI bridge (frontend_api.py) so the browser
// talks same-origin and CORS never comes into play during local development.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const apiTarget = env.ARIA_API_TARGET || 'http://127.0.0.1:8000'
  return {
    plugins: [react(), distributionNotices],
    base: env.VITE_BASE || '/',
    build: {
      license: { fileName: 'assets/licenses/dependencies.md' },
    },
    server: {
      host: '127.0.0.1',
      port: 5173,
      strictPort: true,
      proxy: { '/api': { target: apiTarget, changeOrigin: true } },
    },
    preview: {
      port: 4173,
      strictPort: true,
      proxy: { '/api': { target: apiTarget, changeOrigin: true } },
    },
  }
})
