import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';
import { Logo } from '@/components/logo';
import { headerLinks } from './navigation';
import { repoUrl } from './shared';

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: <Logo />,
      url: '/',
    },
    githubUrl: repoUrl,
    links: headerLinks.map((link) => ({
      text: link.text,
      url: link.url,
      // "Documentation" is the parent of every section, so it is active only on its own page.
      active: link.url === '/docs' ? ('url' as const) : ('nested-url' as const),
    })),
  };
}
