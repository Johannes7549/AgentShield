/**
 * Navigation shared by the header, the home page, and the footer.
 * Every URL here must exist in content/docs. scripts/check-links.mjs verifies it.
 */
import { repoPath, repoUrl } from './shared';

export interface NavLink {
  text: string;
  url: string;
  description?: string;
  external?: boolean;
}

/** Top navigation, after the logo. */
export const headerLinks: NavLink[] = [
  { text: 'Documentation', url: '/docs' },
  { text: 'Architecture', url: '/docs/architecture' },
  { text: 'Security', url: '/docs/security' },
  { text: 'API Reference', url: '/docs/api-reference' },
];

/** Section entry points, used by the home page cards. */
export const sections = {
  quickstart: {
    text: 'Quickstart',
    url: '/docs/quickstart',
    description: 'Run the stack, register an agent, and send a signed tool call in minutes.',
  },
  architecture: {
    text: 'Architecture',
    url: '/docs/architecture',
    description: 'How the gateway, control plane, policy engine, and event pipeline fit together.',
  },
  integrations: {
    text: 'Integrations',
    url: '/docs/integrations',
    description: 'Python and TypeScript SDKs, LangGraph, LangChain, CrewAI, and MCP.',
  },
  security: {
    text: 'Security',
    url: '/docs/security',
    description: 'Threat model, request integrity, replay protection, SSRF controls, and audit.',
  },
  api: {
    text: 'API Reference',
    url: '/docs/api-reference',
    description: 'Gateway and control plane endpoints rendered from the OpenAPI contracts.',
  },
  selfHosting: {
    text: 'Self-hosting',
    url: '/docs/self-hosting',
    description: 'Docker Compose, Kubernetes, configuration, and production hardening.',
  },
} satisfies Record<string, NavLink>;

export const footerGroups: { title: string; links: NavLink[] }[] = [
  {
    title: 'Documentation',
    links: [
      { text: 'Introduction', url: '/docs' },
      { text: 'Quickstart', url: '/docs/quickstart' },
      { text: 'Core concepts', url: '/docs/core-concepts' },
      { text: 'Integrations', url: '/docs/integrations' },
      { text: 'Self-hosting', url: '/docs/self-hosting' },
    ],
  },
  {
    title: 'Reference',
    links: [
      { text: 'Architecture', url: '/docs/architecture' },
      { text: 'Security model', url: '/docs/security' },
      { text: 'Gateway API', url: '/docs/api-reference/gateway-api' },
      { text: 'Control plane API', url: '/docs/api-reference/control-plane-api' },
      { text: 'Environment variables', url: '/docs/self-hosting/environment-variables' },
    ],
  },
  {
    title: 'Project',
    links: [
      { text: 'GitHub', url: repoUrl, external: true },
      { text: 'Contributing', url: '/docs/contributing/guidelines' },
      { text: 'Report a vulnerability', url: '/docs/security/disclosure-policy' },
      { text: 'Architecture decisions', url: repoPath('docs/adr', 'tree'), external: true },
      { text: 'License (Apache 2.0)', url: repoPath('LICENSE'), external: true },
    ],
  },
];
