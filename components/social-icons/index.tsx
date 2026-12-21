import Mail from './mail.svg'
import Github from './github.svg'
import Facebook from './facebook.svg'
import Youtube from './youtube.svg'
import Linkedin from './linkedin.svg'
import Twitter from './twitter.svg'
import CTFTime from './ctftime.svg'
import Discord from './discord.svg'
import Web from './web.svg'
import HackerEarth from './hackerearth.svg'
import Codeforces from './codeforces.svg'

// Icons taken from: https://simpleicons.org/

const components = {
  mail: Mail,
  github: Github,
  facebook: Facebook,
  youtube: Youtube,
  linkedin: Linkedin,
  twitter: Twitter,
  ctftime: CTFTime,
  discord: Discord,
  hackerearth: HackerEarth,
  codeforces: Codeforces,
  web: Web,
}

const SocialIcon = ({ kind, href, size = 8 }) => {
  if (
    !href ||
    (kind === 'mail' &&
      !/^mailto:\w+([.-]?\w+)@\w+([.-]?\w+)(.\w{2,3})+$/.test(href))
  )
    return null

  const SocialSvg = components[kind]
  const iconSize = kind === 'mail' || kind === 'ctftime' ? 6 : size

  return (
    <a
      aria-label={kind}
      className="text-sm text-foreground transition"
      target={kind === 'mail' ? undefined : '_blank'}
      rel={kind === 'mail' ? undefined : 'noopener noreferrer'}
      href={href}
    >
      <span className="sr-only">
        <span className="w-6">{kind}</span>
      </span>
      <SocialSvg
        className="block fill-current text-foreground hover:text-primary"
        style={{ width: `${iconSize * 4}px`, height: `${iconSize * 4}px` }}
      />
    </a>
  )
}

export default SocialIcon
