import rss from './rss.mjs'
import { cp, copyFile } from 'node:fs/promises'

async function postbuild() {
  await rss()
  await copyFile('./public/feed.xml', './out/feed.xml')
  await cp('./public/tags', './out/tags', { recursive: true })
}

postbuild()
