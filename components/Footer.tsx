import Link from './Link'
import siteMetadata from '@/data/siteMetadata'
import SocialBar from '@/components/SocialBar'

export default function Footer() {
  return (
    <footer className="border-t border-border">
      <div className="flex flex-col items-center py-8">
        <SocialBar
          size={5}
          email={siteMetadata.email}
          github={siteMetadata.github}
          linkedin={siteMetadata.linkedin}
          ctftime={siteMetadata.ctftime}
          discord={siteMetadata.discord}
        />
        <div className="mt-3 flex items-center gap-2 text-sm text-muted-foreground">
          <Link href="/">{siteMetadata.title}</Link>
          <span aria-hidden="true">·</span>
          <span>© {new Date().getFullYear()}</span>
        </div>
      </div>
    </footer>
  )
}
