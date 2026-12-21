import { allCoreContent, sortPosts } from 'pliny/utils/contentlayer'
import { allBlogs } from 'contentlayer/generated'

export const runtime = 'edge'

export async function GET() {
  const documents = allCoreContent(sortPosts(allBlogs))
    .filter((post) => post.draft !== true)
    .map(({ path, title, summary, date }) => ({
      path,
      title,
      summary: summary || '',
      date,
    }))

  return Response.json(documents, {
    headers: {
      'cache-control': 'public, max-age=0, s-maxage=3600, stale-while-revalidate=86400',
    },
  })
}
