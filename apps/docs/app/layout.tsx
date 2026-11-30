import { RootProvider } from 'fumadocs-ui/provider/next';
import type { Metadata, Viewport } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import { appDescription, appName, siteOrigin } from '@/lib/shared';
import './global.css';

const sans = Geist({ subsets: ['latin'], variable: '--font-geist-sans' });
const mono = Geist_Mono({ subsets: ['latin'], variable: '--font-geist-mono' });

const origin = siteOrigin();

export const metadata: Metadata = {
  // Without a configured origin, image URLs resolve against the local server.
  // Canonical URLs and the sitemap are emitted only when the origin is known.
  metadataBase: new URL(origin ?? `http://localhost:${process.env.PORT ?? 3002}`),
  title: {
    default: `${appName} — Security and authorization for AI agents`,
    template: `%s | ${appName}`,
  },
  description: appDescription,
  applicationName: appName,
  keywords: [
    'AI agent security',
    'agent authorization',
    'tool execution gateway',
    'Ed25519 request signing',
    'policy engine',
    'human approval',
    'LangGraph',
    'LangChain',
    'CrewAI',
    'Model Context Protocol',
  ],
  openGraph: {
    type: 'website',
    siteName: appName,
    title: `${appName} documentation`,
    description: appDescription,
  },
  twitter: {
    card: 'summary_large_image',
    title: `${appName} documentation`,
    description: appDescription,
  },
  icons: { icon: '/icon.svg' },
};

export const viewport: Viewport = {
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#fbfcfd' },
    { media: '(prefers-color-scheme: dark)', color: '#0a0c0f' },
  ],
};

export default function Layout({ children }: LayoutProps<'/'>) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <body className="flex min-h-screen flex-col font-sans">
        <RootProvider>{children}</RootProvider>
      </body>
    </html>
  );
}
