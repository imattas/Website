import { existsSync } from 'node:fs'
import { spawnSync } from 'node:child_process'

const run = (args) =>
  spawnSync('npx', args, {
    stdio: 'inherit',
    shell: process.platform === 'win32',
  })

const contentlayer = run(['contentlayer', 'build'])
if (contentlayer.error) throw contentlayer.error

// Contentlayer 0.3 writes the generated modules before its success callback
// hits an import-assertion incompatibility on newer Node releases.
if (!existsSync('.contentlayer/generated/index.mjs')) {
  process.exit(contentlayer.status ?? 1)
}

const deploy = run(['vinext-cloudflare', 'deploy'])
if (deploy.error) throw deploy.error
process.exit(deploy.status ?? 1)
