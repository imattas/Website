import fallbackContests from '../../../data/contestsData'
import type { ContestData } from '../../../data/contestsData'

interface CTFtimeScore {
  team_id?: number | string
  place?: number | string
  points?: number | string
}
interface CTFtimeEventResult {
  title?: string
  time?: string | number
  scores?: CTFtimeScore[]
}

const TEAM_ID = 419270
const API_CACHE_SECONDS = 60 * 60

function jsonResponse(
  body: unknown,
  headers: HeadersInit = {},
  status = 200
) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': `public, max-age=0, s-maxage=${API_CACHE_SECONDS}, stale-while-revalidate=86400`,
      ...headers,
    },
  })
}

async function loadCurrentYearResults(request: Request) {
  const cacheKey = new Request(new URL('/api/contests', request.url))
  const cache = caches.default
  const cached = await cache.match(cacheKey)
  if (cached) return cached

  const year = new Date().getUTCFullYear()
  const upstream = await fetch(`https://ctftime.org/api/v1/results/${year}/`, {
    headers: {
      accept: 'application/json',
      'user-agent': 'IanMattasPortfolio/1.0 (+https://ianmattas.com)',
    },
    cf: { cacheTtl: API_CACHE_SECONDS, cacheEverything: true },
  })

  if (!upstream.ok) throw new Error(`CTFtime returned ${upstream.status}`)

  const results = (await upstream.json()) as Record<string, CTFtimeEventResult>
  const currentYearResults: ContestData[] = []

  for (const [eventId, event] of Object.entries(results)) {
    const teamResult = event.scores?.find(
      (score) => Number(score.team_id) === TEAM_ID
    )
    const place = Number(teamResult?.place)
    const points = Number(teamResult?.points)
    const ctftimeId = Number(eventId)

    if (
      !teamResult ||
      !Number.isFinite(place) ||
      !Number.isFinite(points) ||
      !Number.isFinite(ctftimeId)
    ) {
      continue
    }

    const eventTime =
      typeof event.time === 'number'
        ? event.time < 1_000_000_000_000
          ? event.time * 1000
          : event.time
        : event.time
          ? Date.parse(event.time)
          : Number.NaN
    const startDate = Number.isFinite(eventTime)
      ? new Date(eventTime).toISOString()
      : `${year}-01-01T00:00:00.000Z`

    currentYearResults.push({
      place,
      ctftimeId,
      name: event.title || `CTFtime event ${ctftimeId}`,
      ctfPoints: points,
      year,
      startDate,
      writeupTag: fallbackContests.find(
        (contest) => contest.ctftimeId === ctftimeId
      )?.writeupTag,
    })
  }

  const historical = fallbackContests.filter((contest) => contest.year !== year)
  const currentYearFallback = fallbackContests.filter(
    (contest) => contest.year === year
  )
  const latestByEvent = new Map<number, ContestData>()

  for (const contest of [...currentYearFallback, ...currentYearResults]) {
    latestByEvent.set(contest.ctftimeId, contest)
  }

  const contests = [...historical, ...latestByEvent.values()].sort(
    (left, right) => left.place - right.place || right.year - left.year
  )
  const response = jsonResponse({
    contests,
    refreshedAt: new Date().toISOString(),
    source: currentYearResults.length > 0 ? 'ctftime' : 'snapshot',
  })

  await cache.put(cacheKey, response.clone())
  return response
}

export async function GET(request: Request) {
  try {
    return await loadCurrentYearResults(request)
  } catch (error) {
    console.error('Unable to refresh contest results from CTFtime', error)
    return jsonResponse({
      contests: fallbackContests,
      refreshedAt: null,
      source: 'snapshot',
    }, { 'cache-control': 'no-store' })
  }
}

export async function POST() {
  return jsonResponse(
    { error: 'Method not allowed' },
    { 'cache-control': 'no-store', allow: 'GET' },
    405
  )
}
