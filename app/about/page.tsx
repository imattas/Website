import { genPageMetadata } from 'app/seo'
import Link from '@/components/Link'

export const metadata = genPageMetadata({
  title: 'About Ian Mattas',
  description:
    'Learn about Ian Mattas, a CTF player, security researcher, and developer.',
})

export default function AboutPage() {
  return (
    <article className="mx-auto max-w-3xl space-y-12 py-12 md:py-20">
      <header className="space-y-5">
        <p className="font-mono text-sm uppercase tracking-[0.2em] text-primary">
          About me
        </p>
        <h1 className="text-5xl font-bold tracking-tight text-foreground sm:text-6xl">
          Hi, I’m Ian.
        </h1>
        <p className="max-w-2xl text-xl leading-8 text-muted-foreground">
          I’m a CTF player, security researcher, and developer interested in how
          software behaves at its boundaries—and what happens when its
          assumptions break.
        </p>
      </header>

      <div className="space-y-10 text-base leading-8 text-muted-foreground">
        <section className="space-y-3">
          <h2 className="text-2xl font-semibold tracking-tight text-foreground">
            Security research and CTFs
          </h2>
          <p>
            CTFs give me a hands-on way to learn across areas of security, from
            cryptography to web and binary challenges. My research work follows
            the same curiosity: understand how a system works, test where its
            trust boundaries are, and document the behavior clearly.
          </p>
          <p>
            I write about issues I’ve investigated, including memory-safety
            behavior in Redis and trust boundaries in software updaters. The
            writeups focus on what I could reproduce and substantiate.
          </p>
        </section>

        <section className="space-y-3">
          <h2 className="text-2xl font-semibold tracking-tight text-foreground">
            Building and writing
          </h2>
          <p>
            I also build software and experiments across security, reverse
            engineering, and developer tooling. This site brings those projects
            together with my technical articles and CTF contest history.
          </p>
        </section>
      </div>

      <nav aria-label="Explore the site" className="grid gap-3 sm:grid-cols-3">
        <Link
          href="/projects"
          className="rounded-lg border border-border p-5 transition hover:border-primary/60"
        >
          <span className="block font-semibold text-foreground">Projects</span>
          <span className="mt-1 block text-sm text-muted-foreground">Tools and experiments →</span>
        </Link>
        <Link
          href="/blog"
          className="rounded-lg border border-border p-5 transition hover:border-primary/60"
        >
          <span className="block font-semibold text-foreground">Writing</span>
          <span className="mt-1 block text-sm text-muted-foreground">Research notes →</span>
        </Link>
        <Link
          href="/contests"
          className="rounded-lg border border-border p-5 transition hover:border-primary/60"
        >
          <span className="block font-semibold text-foreground">Contests</span>
          <span className="mt-1 block text-sm text-muted-foreground">CTF results →</span>
        </Link>
      </nav>

      <div className="flex flex-wrap gap-x-6 gap-y-3 border-t border-border pt-6 text-sm font-medium">
        <Link href="https://github.com/imattas" className="text-primary hover:underline">
          GitHub ↗
        </Link>
        <Link href="https://www.linkedin.com/in/ian-mattas/" className="text-primary hover:underline">
          LinkedIn ↗
        </Link>
        <Link href="mailto:ian@mattas.net" className="text-primary hover:underline">
          Email ↗
        </Link>
      </div>
    </article>
  )
}
