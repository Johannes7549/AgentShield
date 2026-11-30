import Link from 'next/link';
import {
  Activity,
  ArrowRight,
  BookOpen,
  Boxes,
  FileSearch,
  Fingerprint,
  Gauge,
  GitBranch,
  Network,
  Plug,
  Rocket,
  Scale,
  ScanSearch,
  Server,
  ShieldCheck,
  Terminal,
  UserCheck,
  Workflow,
} from 'lucide-react';
import type { Metadata } from 'next';
import { HeroVisual } from '@/components/home/hero-visual';
import { CodeSamples } from '@/components/home/code-samples';
import { SiteFooter } from '@/components/home/site-footer';
import { SystemDiagram } from '@/components/diagrams/system-diagram';
import { sections } from '@/lib/navigation';
import { appDescription, repoUrl, siteOrigin } from '@/lib/shared';

export const metadata: Metadata = {
  description: appDescription,
  ...(siteOrigin() ? { alternates: { canonical: '/' } } : {}),
};

const QUICK_LINKS = [
  { ...sections.quickstart, icon: Rocket },
  { ...sections.architecture, icon: Network },
  { ...sections.integrations, icon: Plug },
  { ...sections.security, icon: ShieldCheck },
  { ...sections.api, icon: Terminal },
  { ...sections.selfHosting, icon: Server },
];

const CAPABILITIES = [
  {
    icon: Fingerprint,
    title: 'Agent identity',
    body: 'Each agent holds an Ed25519 key. Every request is signed over its raw body, timestamp, and a single-use nonce. AgentShield stores only the public key.',
    href: '/docs/fundamentals/agent-identity',
  },
  {
    icon: Scale,
    title: 'Deterministic authorization',
    body: 'An in-process evaluator returns allow, deny, or require_approval. Deny beats approval beats allow, and anything unmatched is denied.',
    href: '/docs/fundamentals/policy-evaluation',
  },
  {
    icon: Workflow,
    title: 'Controlled execution',
    body: 'Tools run only through registered gateway adapters, at most once per decision, with arguments bound to the hash that policy saw.',
    href: '/docs/fundamentals/tool-execution-lifecycle',
  },
  {
    icon: UserCheck,
    title: 'Human approvals',
    body: 'Sensitive actions wait for an owner, admin, or approver. Approvals bind to the exact request body, expire after 15 minutes, and are consumed once.',
    href: '/docs/fundamentals/human-approvals',
  },
  {
    icon: Gauge,
    title: 'Budgets and limits',
    body: 'Per-agent request, tool-call, and token budgets, adapter deadlines, and circuit breakers stop runaway loops before they reach a tool.',
    href: '/docs/fundamentals/budgets-and-limits',
  },
  {
    icon: ScanSearch,
    title: 'Security intelligence',
    body: 'Deterministic rules flag prompt injection in tool results and secrets in tool arguments. Findings are advice and never change a decision.',
    href: '/docs/security/prompt-injection-analysis',
  },
  {
    icon: FileSearch,
    title: 'Audit events',
    body: 'Every decision, execution, and approval is appended to a per-organization SHA-256 hash chain enforced by PostgreSQL triggers.',
    href: '/docs/security/auditability',
  },
  {
    icon: Activity,
    title: 'Operational visibility',
    body: 'A transactional outbox streams committed events to NATS JetStream. Prometheus metrics and a Grafana dashboard ship with the stack.',
    href: '/docs/operations/monitoring',
  },
];

const PRINCIPLES = [
  ['Errors are never an allow', 'A database, Redis, or policy failure denies or returns an error. No path defaults to permit.'],
  ['The agent is untrusted', 'Organization ids, permissions, and approval claims in a request body are claims, not authority.'],
  ['Advice is not authority', 'Content analysis can raise an alert. It cannot allow, deny, or hold a call.'],
  ['Side effects happen at most once', 'Executions are claimed before dispatch. An interrupted run is refused on retry, never repeated.'],
];

export default function HomePage() {
  return (
    <main className="flex flex-1 flex-col">
      {/* Hero */}
      <section className="relative overflow-hidden border-b">
        <div className="pointer-events-none absolute inset-0 bg-grid opacity-40 [mask-image:linear-gradient(to_bottom,black,transparent_85%)]" />
        <div className="relative mx-auto grid w-full max-w-6xl items-center gap-12 px-6 py-16 md:py-24 lg:grid-cols-[1.1fr_1fr]">
          <div>
            <Link
              href="/docs/architecture-overview"
              className="inline-flex items-center gap-2 rounded-full border bg-fd-card px-3 py-1 text-xs text-fd-muted-foreground hover:text-fd-foreground"
            >
              <span className="size-1.5 rounded-full bg-fd-primary" />
              Open source · Apache 2.0 · Go, TypeScript, Python
            </Link>
            <h1 className="mt-6 text-4xl font-semibold tracking-tight text-balance sm:text-5xl">
              Secure your agents.
              <br />
              <span className="text-fd-primary">Control their actions.</span>
            </h1>
            <p className="mt-5 max-w-xl text-base leading-relaxed text-fd-muted-foreground sm:text-lg">
              AgentShield is an open-source security and authorization gateway for autonomous AI agents. Enforce policies, control
              tool execution, manage approvals, and establish trust boundaries across your agent infrastructure.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link
                href="/docs/quickstart"
                className="inline-flex items-center gap-2 rounded-lg bg-fd-primary px-4 py-2.5 text-sm font-medium text-fd-primary-foreground transition-opacity hover:opacity-90"
              >
                Get started <ArrowRight className="size-4" />
              </Link>
              <Link
                href="/docs/architecture"
                className="inline-flex items-center gap-2 rounded-lg border bg-fd-card px-4 py-2.5 text-sm font-medium hover:bg-fd-accent"
              >
                <Boxes className="size-4" /> Explore architecture
              </Link>
              <a
                href={repoUrl}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium text-fd-muted-foreground hover:text-fd-foreground"
              >
                <GitBranch className="size-4" /> GitHub
              </a>
            </div>
          </div>
          <HeroVisual />
        </div>
      </section>

      {/* Quick navigation */}
      <section className="mx-auto w-full max-w-6xl px-6 py-16">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {QUICK_LINKS.map(({ icon: Icon, text, url, description }) => (
            <Link key={url} href={url} className="group rounded-xl border bg-fd-card p-5 transition-colors hover:border-fd-primary/50 hover:bg-fd-accent/40">
              <div className="flex items-center gap-2.5">
                <span className="grid size-8 place-items-center rounded-lg border bg-fd-background">
                  <Icon className="size-4 text-fd-primary" />
                </span>
                <h2 className="font-semibold">{text}</h2>
                <ArrowRight className="ml-auto size-4 text-fd-muted-foreground transition-transform group-hover:translate-x-0.5 group-hover:text-fd-primary" />
              </div>
              <p className="mt-3 text-sm leading-relaxed text-fd-muted-foreground">{description}</p>
            </Link>
          ))}
        </div>
      </section>

      {/* Architecture preview */}
      <section className="border-y bg-fd-card/30">
        <div className="mx-auto w-full max-w-6xl px-6 py-16">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-wider text-fd-primary">Architecture</p>
            <h2 className="mt-2 text-3xl font-semibold tracking-tight">A gateway outside the agent decides what runs.</h2>
            <p className="mt-3 text-fd-muted-foreground">
              Agents never execute tools directly. Every call is signed, authenticated, checked against budgets and policy, and
              recorded before a registered adapter runs it. Committed events then flow asynchronously to streaming and evidence
              storage.
            </p>
          </div>
          <SystemDiagram />
          <div className="flex flex-wrap gap-4 text-sm">
            <Link href="/docs/architecture" className="inline-flex items-center gap-1 font-medium text-fd-primary hover:underline">
              System architecture <ArrowRight className="size-3.5" />
            </Link>
            <Link href="/docs/fundamentals/trust-boundaries" className="inline-flex items-center gap-1 font-medium text-fd-primary hover:underline">
              Trust boundaries <ArrowRight className="size-3.5" />
            </Link>
          </div>
        </div>
      </section>

      {/* Capabilities */}
      <section className="mx-auto w-full max-w-6xl px-6 py-16">
        <div className="max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-wider text-fd-primary">Core capabilities</p>
          <h2 className="mt-2 text-3xl font-semibold tracking-tight">Security controls that hold when the model does not.</h2>
        </div>
        <div className="mt-10 grid gap-px overflow-hidden rounded-xl border bg-fd-border sm:grid-cols-2 lg:grid-cols-4">
          {CAPABILITIES.map(({ icon: Icon, title, body, href }) => (
            <Link key={title} href={href} className="group bg-fd-background p-5 transition-colors hover:bg-fd-card">
              <Icon className="size-5 text-fd-primary" />
              <h3 className="mt-3 font-semibold">{title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">{body}</p>
            </Link>
          ))}
        </div>
      </section>

      {/* Developer experience */}
      <section className="border-y bg-fd-card/30">
        <div className="mx-auto grid w-full max-w-6xl gap-10 px-6 py-16 lg:grid-cols-[0.85fr_1.15fr]">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-fd-primary">Developer experience</p>
            <h2 className="mt-2 text-3xl font-semibold tracking-tight">Route every tool call through one client.</h2>
            <p className="mt-3 text-fd-muted-foreground">
              The Python and TypeScript SDKs sign the exact bytes they send. Framework integrations for LangGraph, LangChain,
              CrewAI, and MCP forward through those clients and refuse local tool functions, so there is no path around the
              gateway.
            </p>
            <ul className="mt-6 space-y-3 text-sm">
              {PRINCIPLES.map(([title, body]) => (
                <li key={title} className="flex gap-3">
                  <ShieldCheck className="mt-0.5 size-4 shrink-0 text-fd-primary" />
                  <span>
                    <span className="font-medium">{title}.</span> <span className="text-fd-muted-foreground">{body}</span>
                  </span>
                </li>
              ))}
            </ul>
            <Link href="/docs/integrations" className="mt-6 inline-flex items-center gap-1 text-sm font-medium text-fd-primary hover:underline">
              Browse integrations <ArrowRight className="size-3.5" />
            </Link>
          </div>
          <div className="min-w-0">
            <CodeSamples />
          </div>
        </div>
      </section>

      {/* Closing call to action */}
      <section className="mx-auto w-full max-w-6xl px-6 py-16">
        <div className="flex flex-col items-start justify-between gap-6 rounded-2xl border bg-fd-card p-8 md:flex-row md:items-center">
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">Run the full stack locally.</h2>
            <p className="mt-2 max-w-xl text-fd-muted-foreground">
              One Compose command starts the gateway, control plane, dashboard, intelligence engine, event relay, and their data
              services on loopback ports.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <Link
              href="/docs/quickstart"
              className="inline-flex items-center gap-2 rounded-lg bg-fd-primary px-4 py-2.5 text-sm font-medium text-fd-primary-foreground hover:opacity-90"
            >
              <Rocket className="size-4" /> Quickstart
            </Link>
            <Link href="/docs" className="inline-flex items-center gap-2 rounded-lg border px-4 py-2.5 text-sm font-medium hover:bg-fd-accent">
              <BookOpen className="size-4" /> Read the docs
            </Link>
          </div>
        </div>
      </section>

      <SiteFooter />
    </main>
  );
}
