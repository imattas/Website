import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { rename } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'

// Next static export cannot include server route handlers. Keep the Worker API
// source in place and hide it only while generating the Pages artifact.
const apiDirectory = 'app/api'
const hiddenApiDirectory = '.github-pages-api'

if (existsSync(hiddenApiDirectory)) {
  throw new Error(`${hiddenApiDirectory} already exists; refusing to overwrite it.`)
}

await rename(apiDirectory, hiddenApiDirectory)

const updateJsonImportSyntax = (directory) => {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`
    if (entry.isDirectory()) {
      updateJsonImportSyntax(path)
    } else if (entry.name.endsWith('.mjs')) {
      const source = readFileSync(path, 'utf8')
      const compatibleSource = source.replace(
        /assert\s+\{\s*type:\s*(['"])json\1\s*\}/g,
        'with { type: \'json\' }'
      )
      if (compatibleSource !== source) writeFileSync(path, compatibleSource)
    }
  }
}

try {
  const contentlayer = spawnSync('node', ['scripts/build-contentlayer.mjs'], {
    stdio: 'inherit',
    shell: process.platform === 'win32',
  })
  if (contentlayer.error) throw contentlayer.error
  if (contentlayer.status !== 0) {
    process.exitCode = contentlayer.status ?? 1
  }
  if (!process.exitCode) updateJsonImportSyntax('.contentlayer/generated')

  if (!process.exitCode) {
    const result = spawnSync('npx', ['next', 'build', '--webpack'], {
      stdio: 'inherit',
      shell: process.platform === 'win32',
      env: {
        ...process.env,
        GITHUB_PAGES: 'true',
        NEXT_PUBLIC_GITHUB_PAGES: 'true',
      },
    })

    if (result.error) throw result.error
    if (result.status !== 0) process.exitCode = result.status ?? 1
  }
} finally {
  await rename(hiddenApiDirectory, apiDirectory)
}

if (process.exitCode) process.exit(process.exitCode)

const postbuild = spawnSync('node', ['scripts/postbuild.mjs'], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
})

if (postbuild.error) throw postbuild.error
if (postbuild.status !== 0) process.exit(postbuild.status ?? 1)

// Prefix direct public-file references for project sites such as
// username.github.io/repository. Next Link and its generated chunks handle
// basePath themselves; public files do not.
const basePath = process.env.NEXT_BASE_PATH ?? ''
if (basePath) {
  const prefixHtml = (directory) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = `${directory}/${entry.name}`
      if (entry.isDirectory()) {
        prefixHtml(path)
      } else if (entry.name.endsWith('.html')) {
        const html = readFileSync(path, 'utf8').replace(
          /(\b(?:href|src|content)=["'])(\/[^"']*)/g,
          (reference, attribute, url) =>
            url.startsWith(`${basePath}/`)
              ? reference
              : `${attribute}${basePath}${url}`
        )
        writeFileSync(path, html)
      }
    }
  }
  prefixHtml('out')
}
