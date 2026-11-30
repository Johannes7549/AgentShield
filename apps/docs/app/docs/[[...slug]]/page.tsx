import { source } from '@/lib/source';
import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
  EditOnGitHub,
  MarkdownCopyButton,
  ViewOptionsPopover,
} from 'fumadocs-ui/layouts/docs/page';
import { notFound } from 'next/navigation';
import { getMDXComponents } from '@/components/mdx';
import type { Metadata } from 'next';
import { createRelativeLink } from 'fumadocs-ui/mdx';
import { Feedback } from '@/components/feedback';
import { ReadingProgress } from '@/components/reading-progress';
import { appName, getPageImageUrl, repoPath, repoUrl, siteOrigin } from '@/lib/shared';

/** Path of a page's source file inside the repository. */
function contentPath(pagePath: string): string {
  return `apps/docs/content/docs/${pagePath}`;
}

export default async function Page(props: PageProps<'/docs/[[...slug]]'>) {
  const params = await props.params;
  const page = source.getPage(params.slug);
  if (!page) notFound();

  const MDX = page.data.body;
  const markdownUrl = `${page.url}.md`;
  const editUrl = repoPath(contentPath(page.path));

  return (
    <DocsPage
      toc={page.data.toc}
      full={page.data.full}
      tableOfContent={{ style: 'clerk' }}
      breadcrumb={{ includePage: false, includeRoot: true }}
    >
      <ReadingProgress />
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription className="mb-0">{page.data.description}</DocsDescription>
      <div className="flex flex-row flex-wrap items-center gap-2 border-b pb-6">
        <MarkdownCopyButton markdownUrl={markdownUrl} />
        <ViewOptionsPopover markdownUrl={markdownUrl} githubUrl={editUrl} />
      </div>
      <DocsBody>
        <MDX
          components={getMDXComponents({
            a: createRelativeLink(source, page),
          })}
        />
        <Feedback title={page.data.title} url={page.url} repoUrl={repoUrl} />
      </DocsBody>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <EditOnGitHub href={editUrl} />
      </div>
    </DocsPage>
  );
}

export async function generateStaticParams() {
  return source.generateParams();
}

export async function generateMetadata(props: PageProps<'/docs/[[...slug]]'>): Promise<Metadata> {
  const params = await props.params;
  const page = source.getPage(params.slug);
  if (!page) notFound();

  const image = getPageImageUrl(page).url;
  const origin = siteOrigin();
  return {
    title: page.data.title,
    description: page.data.description,
    ...(origin ? { alternates: { canonical: page.url } } : {}),
    openGraph: {
      type: 'article',
      title: `${page.data.title} | ${appName}`,
      description: page.data.description,
      url: page.url,
      images: image,
    },
    twitter: {
      card: 'summary_large_image',
      title: `${page.data.title} | ${appName}`,
      description: page.data.description,
      images: image,
    },
  };
}
