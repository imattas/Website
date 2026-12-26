'use client'

import { useEffect, useState } from 'react'
import { ArrowUpRight, GitFork, Star } from 'lucide-react'
import Link from '@/components/Link'

interface Project {
  id: number
  name: string
  url: string
  description: string | null
  language: string | null
  stars: number
  forks: number
  updatedAt: string
  pushedAt?: string | null
}

interface GitHubRepo {
  id: number
  name: string
  html_url: string
  description: string | null
  language: string | null
  stargazers_count: number
  forks_count: number
  updated_at: string
  pushed_at: string | null
  fork: boolean
}

const isGitHubPages = process.env.NEXT_PUBLIC_GITHUB_PAGES === 'true'

async function loadProjects(signal: AbortSignal): Promise<Project[]> {
  if (!isGitHubPages) {
    const response = await fetch('/api/projects', { signal })
    if (!response.ok) throw new Error(`Projects API returned ${response.status}`)
    const data = (await response.json()) as { projects: Project[] }
    return data.projects
  }

  const repositories: GitHubRepo[] = []
  for (let page = 1; page <= 5; page += 1) {
    const response = await fetch(
      `https://api.github.com/users/imattas/repos?type=owner&sort=updated&direction=desc&per_page=100&page=${page}`,
      {
        signal,
        headers: {
          accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28',
        },
      }
    )
    if (!response.ok) throw new Error(`GitHub API returned ${response.status}`)

    const batch = (await response.json()) as GitHubRepo[]
    repositories.push(...batch)
    if (batch.length < 100) break
  }

  return repositories
    .filter((repository) => !repository.fork)
    .map((repository) => ({
      id: repository.id,
      name: repository.name,
      url: repository.html_url,
      description: repository.description,
      language: repository.language,
      stars: repository.stargazers_count,
      forks: repository.forks_count,
      updatedAt: repository.updated_at,
      pushedAt: repository.pushed_at,
    }))
    .sort(
      (left, right) =>
        Date.parse(right.pushedAt || right.updatedAt) -
        Date.parse(left.pushedAt || left.updatedAt)
    )
}

const languageColors: Record<string, string> = {
  Astro: '#ff5a03',
  C: '#555555',
  'C++': '#f34b7d',
  Go: '#00ADD8',
  JavaScript: '#f1e05a',
  Python: '#3572A5',
  Rust: '#dea584',
  TypeScript: '#3178c6',
}

export default function LiveProjects({ limit }: { limit?: number } = {}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    loadProjects(controller.signal)
      .then(setProjects)
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === 'AbortError') return
        setError(true)
      })
      .finally(() => setLoading(false))
    return () => controller.abort()
  }, [])

  const displayedProjects = limit ? projects.slice(0, limit) : projects

  if (loading) {
    return (
      <div className="divide-y divide-border border-y border-border">
        {[0, 1, 2, 3].map((item) => (
          <div key={item} className="h-[5.5rem] animate-pulse bg-card/30" />
        ))}
      </div>
    )
  }

  if (error) {
    return <p className="border-y border-border py-8 text-muted-foreground">GitHub repositories could not be loaded right now. Try refreshing the page.</p>
  }

  return (
    <div className="divide-y divide-border border-y border-border">
      {displayedProjects.map((project) => (
        <article key={project.id} className="grid min-h-[5.5rem] grid-cols-[6.5rem_minmax(0,1fr)_auto] items-stretch sm:grid-cols-[10rem_minmax(0,1fr)_auto]">
          <div
            className="flex min-h-[5.5rem] items-center justify-center [clip-path:polygon(0%_0%,_100%_0%,_calc(100%_-_20px)_50%,_100%_100%,_0%_100%)]"
            style={{
              backgroundColor: languageColors[project.language || ''] || '#64748b',
              color: project.language === 'JavaScript' ? '#172033' : '#ffffff',
            }}
            title={`${project.language || 'Project'} repository`}
          >
            <span className="-ml-2 max-w-[5.25rem] truncate px-1 text-center text-xs font-bold leading-tight sm:max-w-[8.5rem] sm:text-sm">
              {project.language || 'Project'}
            </span>
          </div>

          <div className="flex min-w-0 flex-col justify-center gap-1 px-3 py-4 sm:px-4">
            <Link href={project.url} className="flex w-fit max-w-full items-center gap-1 font-medium text-foreground hover:text-primary">
              <span className="truncate">{project.name}</span>
              <ArrowUpRight size={14} className="shrink-0" />
            </Link>
            {project.description && (
              <p className="hidden max-w-2xl truncate text-xs text-muted-foreground lg:block">
                {project.description}
              </p>
            )}
          </div>

          <div className="flex flex-col items-end justify-center gap-1 px-3 text-xs text-muted-foreground sm:px-4">
            <span className="inline-flex items-center gap-1 font-semibold text-foreground"><Star size={13} />{project.stars}</span>
            <span className="inline-flex items-center gap-1"><GitFork size={13} />{project.forks}</span>
          </div>
        </article>
      ))}
      {displayedProjects.length === 0 && <p className="py-8 text-center text-muted-foreground">No public repositories found.</p>}
    </div>
  )
}
