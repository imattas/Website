'use client'

import { useEffect, useState } from 'react'
import { groupBy } from 'lodash'
import { DataTable } from '@/components/ui/data-table'
import ContestCard from '@/components/ContestCard'
import { columns } from '@/layouts/ContestsColumns'
import type { ContestData } from '@/data/contestsData'

interface ContestsResponse {
  contests: ContestData[]
}

export default function LiveContests({ initialData }: { initialData: ContestData[] }) {
  const [contests, setContests] = useState(initialData)

  useEffect(() => {
    const controller = new AbortController()

    fetch('/api/contests', { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error(`Contest API returned ${response.status}`)
        return response.json() as Promise<ContestsResponse>
      })
      .then((data) => {
        if (Array.isArray(data.contests) && data.contests.length > 0) {
          setContests(data.contests)
        }
      })
      .catch((error: unknown) => {
        if (error instanceof DOMException && error.name === 'AbortError') return
        console.error('Unable to load live contest results', error)
      })

    return () => controller.abort()
  }, [])

  return (
    <>
      <div className="container hidden py-12 md:block">
        <DataTable
          data={contests}
          columns={columns}
          defaultSortState={[{ id: 'place', desc: false }]}
        />
      </div>
      <div className="container block py-12 md:hidden">
        {Object.entries(groupBy(contests, 'year'))
          .sort((left, right) => right[0].localeCompare(left[0]))
          .map(([year, yearContests]) => (
            <section key={year}>
              <h2 className="mb-6 mt-12 text-2xl font-bold first:mt-0 sm:text-3xl md:text-4xl">
                {year}
              </h2>
              <div className="-m-4 flex flex-wrap place-items-stretch">
                {[...yearContests]
                  .sort((left, right) => left.place - right.place)
                  .map((contest) => (
                    <ContestCard {...contest} key={contest.name} />
                  ))}
              </div>
            </section>
          ))}
      </div>
    </>
  )
}
