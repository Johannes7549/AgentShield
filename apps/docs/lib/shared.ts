import { createGetUrl } from 'fumadocs-core/source';

export const appName = 'AgentShield';
export const appDescription =
  'Open-source security and authorization gateway for autonomous AI agents. Signed requests, deterministic policy, human approvals, controlled tool execution, and a tamper-evident audit trail.';
export const docsRoute = '/docs';
export const docsImageRoute = '/og/docs';

export const gitConfig = {
  user: 'Johannes7549',
  repo: 'AgentShield',
  branch: 'main',
};

export const repoUrl = `https://github.com/${gitConfig.user}/${gitConfig.repo}`;

/** Link to a file or directory in the repository. */
export function repoPath(path: string, kind: 'blob' | 'tree' = 'blob'): string {
  return `${repoUrl}/${kind}/${gitConfig.branch}/${path.replace(/^\//, '')}`;
}

/**
 * The public origin of this site.
 *
 * No domain is assumed. Set NEXT_PUBLIC_SITE_URL to the deployed origin.
 * On Vercel the production hostname is used when the variable is absent.
 * Canonical URLs and the sitemap are emitted only when an origin is known.
 */
export function siteOrigin(): string | undefined {
  const explicit = process.env.NEXT_PUBLIC_SITE_URL?.trim();
  if (explicit) return explicit.replace(/\/$/, '');
  const vercel = process.env.VERCEL_PROJECT_PRODUCTION_URL?.trim();
  if (vercel) return `https://${vercel}`;
  return undefined;
}

const getImageUrl = createGetUrl(docsImageRoute);

export function getPageImageUrl(page: { slugs: string[]; locale?: string }) {
  const segments = [...page.slugs, 'image.png'];

  return { segments, url: getImageUrl(segments, page.locale) };
}
