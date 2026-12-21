import { defineConfig } from 'cf/config'

export default defineConfig({
  worker: {
    name: 'ian-mattas-portfolio',
    compatibilityDate: '2026-12-21',
    domains: ['ianmattas.com'],
  },
})
