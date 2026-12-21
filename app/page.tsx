import { sortPosts, allCoreContent } from 'pliny/utils/contentlayer'
import { allBlogs } from 'contentlayer/generated'
import Main from './main'

export default function Page() {
  const posts = allCoreContent(sortPosts(allBlogs))
  return <Main posts={posts} />
}
