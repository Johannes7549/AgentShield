import type { MetadataRoute } from 'next';
import { source } from '@/lib/source';
import { siteOrigin } from '@/lib/shared';

export default function sitemap(): MetadataRoute.Sitemap {
  const origin = siteOrigin();
  // Without a known public origin there is no correct absolute URL to list.
  if (!origin) return [];
  return [
    { url: `${origin}/`, changeFrequency: 'weekly', priority: 1 },
    ...source.getPages().map((page) => ({
      url: `${origin}${page.url}`,
      changeFrequency: 'weekly' as const,
      priority: page.url === '/docs' ? 0.9 : 0.7,
    })),
  ];
}
