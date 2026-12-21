export const runtime = 'edge'

interface GitHubRepo {
  id: number
  name: string
  full_name: string
  html_url: string
  description: string | null
  language: string | null
  stargazers_count: number
  forks_count: number
  updated_at: string
  pushed_at: string | null
  fork: boolean
  archived: boolean
  topics: string[]
}

const USERNAME = 'imattas'
const CACHE_SECONDS = 60 * 60

function jsonResponse(body: unknown, status = 200, cache = true) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': cache
        ? `public, max-age=0, s-maxage=${CACHE_SECONDS}, stale-while-revalidate=86400`
        : 'no-store',
    },
  })
}

async function getCached(key: Request) {
  if (typeof caches === 'undefined') return null
  return caches.default.match(key)
}

export async function GET(request: Request) {
  const cacheKey = new Request(new URL('/api/projects?version=2', request.url))

  try {
    const cached = await getCached(cacheKey)
    if (cached) return cached

    const repositories: GitHubRepo[] = []
    for (let page = 1; page <= 5; page += 1) {
      const response = await fetch(
        `https://api.github.com/users/${USERNAME}/repos?type=owner&sort=updated&direction=desc&per_page=100&page=${page}`,
        {
          headers: {
            accept: 'application/vnd.github+json',
            'x-github-api-version': '2022-11-28',
            'user-agent': 'IanMattasPortfolio/1.0 (+https://ianmattas.com)',
          },
          cf: { cacheTtl: CACHE_SECONDS, cacheEverything: true },
        }
      )

      if (!response.ok) {
        throw new Error(`GitHub API returned ${response.status}`)
      }

      const batch = (await response.json()) as GitHubRepo[]
      repositories.push(...batch)
      if (batch.length < 100) break
    }

    const projects = repositories
      .filter((repo) => !repo.fork)
      .map(({ id, name, full_name, html_url, description, language, stargazers_count, forks_count, updated_at, pushed_at, archived, topics }) => ({
        id,
        name,
        fullName: full_name,
        url: html_url,
        description,
        language,
        stars: stargazers_count,
        forks: forks_count,
        updatedAt: updated_at,
        pushedAt: pushed_at,
        archived,
        topics: topics ?? [],
      }))
      .sort(
        (left, right) =>
          Date.parse(right.pushedAt || right.updatedAt) -
          Date.parse(left.pushedAt || left.updatedAt)
      )

    const result = jsonResponse({ projects, refreshedAt: new Date().toISOString() })
    if (typeof caches !== 'undefined') await caches.default.put(cacheKey, result.clone())
    return result
  } catch (error) {
    console.error('Unable to load GitHub repositories', error)
    return jsonResponse({ error: 'Unable to load projects from GitHub.' }, 502, false)
  }
}
