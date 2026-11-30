import type { ReactNode } from 'react';
import { FileCode2 } from 'lucide-react';
import { repoPath } from '@/lib/shared';
import { cn } from '@/lib/cn';

/** Link to a file or folder in the AgentShield repository. */
export function Source({ path, children }: { path: string; children?: ReactNode }) {
  const kind = /\.[a-z0-9]+$/i.test(path) ? 'blob' : 'tree';
  return (
    <a
      href={repoPath(path, kind)}
      target="_blank"
      rel="noreferrer noopener"
      className="not-external inline-flex items-baseline gap-1 font-mono text-[0.85em] text-fd-muted-foreground no-underline hover:text-fd-primary"
    >
      <FileCode2 className="size-3.5 translate-y-0.5" aria-hidden />
      {children ?? path}
    </a>
  );
}

/** "Source of truth" footer that lists the files a page was written from. */
export function Sources({ paths }: { paths: string[] }) {
  return (
    <div className="not-prose mt-8 rounded-xl border border-dashed p-4">
      <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Implementation references</p>
      <ul className="grid gap-1.5 sm:grid-cols-2">
        {paths.map((path) => (
          <li key={path}>
            <Source path={path} />
          </li>
        ))}
      </ul>
    </div>
  );
}

const BADGE_TONES = {
  allow: 'border-signal-allow/35 bg-signal-allow/10 text-signal-allow',
  deny: 'border-signal-deny/35 bg-signal-deny/10 text-signal-deny',
  approval: 'border-signal-warn/35 bg-signal-warn/10 text-signal-warn',
  info: 'border-signal-info/35 bg-signal-info/10 text-signal-info',
  neutral: 'border-fd-border bg-fd-muted text-fd-muted-foreground',
};

export function Badge({ tone = 'neutral', children }: { tone?: keyof typeof BADGE_TONES; children: ReactNode }) {
  return (
    <span className={cn('inline-flex items-center rounded-md border px-1.5 py-px align-middle font-mono text-[0.75em] font-semibold', BADGE_TONES[tone])}>
      {children}
    </span>
  );
}

/** Two-column comparison used for "guaranteed" versus "not guaranteed" lists. */
export function Guarantees({ provides, excludes }: { provides: string[]; excludes: string[] }) {
  return (
    <div className="not-prose my-6 grid gap-3 md:grid-cols-2">
      <div className="rounded-xl border border-signal-allow/30 bg-signal-allow/5 p-4">
        <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-signal-allow">Enforced</p>
        <ul className="space-y-1.5 text-sm leading-relaxed">
          {provides.map((item) => (
            <li key={item} className="flex gap-2">
              <span className="mt-2 size-1.5 shrink-0 rounded-full bg-signal-allow" aria-hidden />
              {item}
            </li>
          ))}
        </ul>
      </div>
      <div className="rounded-xl border border-fd-border bg-fd-muted/40 p-4">
        <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Outside this control</p>
        <ul className="space-y-1.5 text-sm leading-relaxed text-fd-muted-foreground">
          {excludes.map((item) => (
            <li key={item} className="flex gap-2">
              <span className="mt-2 size-1.5 shrink-0 rounded-full bg-fd-muted-foreground/60" aria-hidden />
              {item}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
