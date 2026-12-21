import { bindings, defineConfig, defineWorker } from 'cf/config'

export default defineConfig({
  worker: defineWorker({
    name: 'ian-mattas-portfolio',
    entrypoint: 'vinext/server/fetch-handler',
    compatibilityDate: '2026-12-21',
    domains: ['ianmattas.com'],
    assets: {
      notFoundHandling: 'none',
    },
    env: {
      ASSETS: bindings.assets(),
    },
  }),
})
