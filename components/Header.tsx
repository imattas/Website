'use client'

import headerNavLinks from '@/data/headerNavLinks'
import MobileNav from './MobileNav'
import ThemeSwitch from './ThemeSwitch'
import SearchButton from './SearchButton'
import Link from './Link'
import { Button } from './ui/button'
import siteMetadata from '@/data/siteMetadata'

const Header = () => {
  return (
    <header className="flex items-center justify-between py-10">
      <div>
        <Link href="/" aria-label="Visit home page">
          <span
            className="font-mono text-lg font-bold tracking-tight text-foreground"
            title={siteMetadata.title}
          >
            {siteMetadata.headerTitle}
            <span className="text-primary">.</span>
          </span>
        </Link>
      </div>
      <div className="flex items-center text-base leading-5">
        <div className="mr-1 hidden sm:flex sm:gap-1">
          {headerNavLinks.map((link) => (
            <Link key={link.title} href={link.href}>
              <Button variant="ghost">{link.title}</Button>
            </Link>
          ))}
        </div>
        <div className="flex gap-1">
          <ThemeSwitch />
          <SearchButton />
          <MobileNav />
        </div>
      </div>
    </header>
  )
}

export default Header
