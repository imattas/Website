import { genPageMetadata } from 'app/seo'
import Link from '@/components/Link'
import LiveProjects from '@/components/LiveProjects'

export const metadata = genPageMetadata({
  title: 'Projects',
  canonical: '/projects/',
  description: 'Open source projects and tools by Ian Mattas.',
})

export default function Projects() {
  return (
    <div className="divide-y divide-border">
      <div className="space-y-2 pb-8 pt-6 md:space-y-5">
        <h1 className="text-3xl font-semibold leading-9 tracking-tight text-foreground sm:text-4xl sm:leading-10 md:text-6xl md:leading-14">
          Projects
        </h1>
        <p className="text-lg leading-7 text-muted-foreground">
          Open source work, tools, and experiments from GitHub.
        </p>
        <Link
          href="https://github.com/imattas"
          className="inline-block text-sm font-medium text-primary hover:underline"
        >
          View GitHub profile →
        </Link>
      </div>
      <LiveProjects />
    </div>
  )
}
