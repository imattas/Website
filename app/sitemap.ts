import { MetadataRoute } from 'next'
import { allBlogs } from 'contentlayer/generated'
import siteMetadata from '@/data/siteMetadata'

export const dynamic = 'force-static'

export default function sitemap(): MetadataRoute.Sitemap {
  const siteUrl = siteMetadata.siteUrl
  const blogRoutes = allBlogs
    .filter((post) => !post.draft)
    .map((post) => ({
      url: `${siteUrl}/blog/${post.slug}/`,
      lastModified: new Date(post.lastmod || post.date),
      changeFrequency: 'monthly' as const,
      priority: 0.7,
    }))

  const routes = [
    { route: '', priority: 1 },
    { route: 'projects', priority: 0.8 },
    { route: 'contests', priority: 0.7 },
    { route: 'about', priority: 0.6 },
    { route: 'blog', priority: 0.8 },
  ].map(({ route, priority }) => ({
    url: `${siteUrl}/${route ? `${route}/` : ''}`,
    changeFrequency: 'weekly' as const,
    priority,
  }))

  return [...routes, ...blogRoutes]
}
