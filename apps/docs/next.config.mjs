import { createMDX } from 'fumadocs-mdx/next';

const withMDX = createMDX();

// Canonical URLs and the sitemap need the public origin. Warn rather than
// guess one, so a production build without it is never silent.
if (
  process.env.NODE_ENV === 'production' &&
  !process.env.NEXT_PUBLIC_SITE_URL &&
  !process.env.VERCEL_PROJECT_PRODUCTION_URL
) {
  console.warn(
    '[docs] NEXT_PUBLIC_SITE_URL is not set: canonical URLs are omitted and the sitemap is empty. See apps/docs/.env.example.',
  );
}

/** @type {import('next').NextConfig} */
const config = {
  reactStrictMode: true,
  async rewrites() {
    return [
      {
        source: '/docs/:path*.md',
        destination: '/llms.mdx/docs/:path*.md',
      },
      {
        source: '/docs/:path*.txt',
        destination: '/llms.mdx/docs/:path*.txt',
      },
    ];
  },
};

export default withMDX(config);
