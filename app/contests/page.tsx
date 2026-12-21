import contestsData from '@/data/contestsData'
import { genPageMetadata } from 'app/seo'
import Link from '@/components/Link'
import LiveContests from '@/components/LiveContests'

export const metadata = genPageMetadata({
  title: 'CTF contests',
  canonical: '/contests/',
  description:
    'CTF competition placements and scores for Ian Mattas and the idktheflag team.',
})

export default function Contests() {
  return (
    <>
      <div className="divide-y divide-border">
        <div className="space-y-2 pb-8 pt-6 md:space-y-5">
          <h1 className="text-3xl font-semibold leading-9 tracking-tight text-foreground sm:text-4xl sm:leading-10 md:text-6xl md:leading-14">
            Contests
          </h1>
          <p className="text-lg leading-7 text-muted-foreground">
            CTF competition placements and scores for idktheflag.
          </p>
          <Link
            href="https://ctftime.org/team/419270"
            className="inline-block text-sm font-medium text-primary hover:underline"
          >
            View idktheflag on CTFtime →
          </Link>
        </div>
        <LiveContests initialData={contestsData} />
      </div>
    </>
  )
}
