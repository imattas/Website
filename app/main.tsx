import Link from '@/components/Link'
import Tag from '@/components/Tag'
import { formatDate } from 'pliny/utils/formatDate'
import siteMetadata from '@/data/siteMetadata'
import LiveProjects from '@/components/LiveProjects'

interface HomeProps {
  posts: Array<{
    slug: string
    date: string
    title: string
    tags: string[]
  }>
}

export default function Home({ posts }: HomeProps) {
  return (
    <div className="pb-12 pt-10 md:pt-20">
      <header className="mb-12 flex justify-center text-center md:mb-16">
        <h1 className="font-mono text-4xl font-bold tracking-tight text-foreground sm:text-5xl md:text-6xl">
          Ian Mattas<span className="text-primary">.</span>
        </h1>
      </header>
      <section className="space-y-6">
        <div className="flex items-end justify-between border-b border-border pb-4">
          <h2 className="text-2xl font-bold tracking-tight text-foreground sm:text-3xl">
            Writing
          </h2>
          <Link href="/blog" className="text-sm font-medium text-primary hover:underline">
            View all →
          </Link>
        </div>
        <div className="divide-y divide-border">
          {posts.slice(0, 6).map((post) => (
            <article
              key={post.slug}
              className="group py-5 sm:flex sm:items-baseline sm:gap-8"
            >
              <time
                dateTime={post.date}
                className="shrink-0 font-mono text-xs text-muted-foreground"
              >
                {formatDate(post.date, siteMetadata.locale)}
              </time>
              <div className="mt-2 sm:mt-0">
                <h2 className="text-lg font-semibold text-foreground group-hover:text-primary">
                  <Link href={`/blog/${post.slug}`}>{post.title}</Link>
                </h2>
                <div className="mt-2 flex flex-wrap">
                  {post.tags.map((tag) => (
                    <Tag key={tag} text={tag} />
                  ))}
                </div>
              </div>
            </article>
          ))}
        </div>
      </section>
      <section className="mt-16 space-y-6">
        <div className="flex items-end justify-between border-b border-border pb-4">
          <h2 className="text-2xl font-bold tracking-tight text-foreground sm:text-3xl">
            Projects
          </h2>
          <Link href="/projects" className="text-sm font-medium text-primary hover:underline">
            View all →
          </Link>
        </div>
        <LiveProjects limit={4} />
      </section>
    </div>
  )
}
