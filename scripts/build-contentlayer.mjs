import { readdirSync, readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'

const result = spawnSync('npx', ['contentlayer', 'build'], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
})

if (result.error) throw result.error

const indexPath = '.contentlayer/generated/Blog/_index.mjs'
const generatedIndex = readFileSync(indexPath, 'utf8')
const expectedPosts = readdirSync('data/blog').filter((file) => file.endsWith('.mdx'))
const generatedPostCount = (generatedIndex.match(/^import blog__/gm) || []).length

if (generatedPostCount !== expectedPosts.length) {
  process.exit(result.status ?? 1)
}

if (result.status !== 0) {
  console.warn(
    `Contentlayer generated all ${generatedPostCount} posts. Continuing despite its Windows callback error.`
  )
}
