import Link from 'next/link';
import { footerGroups } from '@/lib/navigation';
import { Logo } from '@/components/logo';

export function SiteFooter() {
  return (
    <footer className="border-t bg-fd-card/40">
      <div className="mx-auto grid w-full max-w-6xl gap-10 px-6 py-12 md:grid-cols-[1.4fr_repeat(3,1fr)]">
        <div className="space-y-3">
          <Logo />
          <p className="max-w-xs text-sm leading-relaxed text-fd-muted-foreground">
            Open-source security and authorization gateway for autonomous AI agents.
          </p>
          <p className="text-xs text-fd-muted-foreground">Licensed under Apache 2.0.</p>
        </div>
        {footerGroups.map((group) => (
          <nav key={group.title} aria-label={group.title}>
            <p className="mb-3 text-xs font-semibold uppercase tracking-wider text-fd-muted-foreground">{group.title}</p>
            <ul className="space-y-2">
              {group.links.map((link) => (
                <li key={link.url}>
                  {link.external ? (
                    <a href={link.url} target="_blank" rel="noreferrer noopener" className="text-sm text-fd-foreground/80 hover:text-fd-primary">
                      {link.text} <span aria-hidden className="text-xs opacity-60">↗</span>
                    </a>
                  ) : (
                    <Link href={link.url} className="text-sm text-fd-foreground/80 hover:text-fd-primary">
                      {link.text}
                    </Link>
                  )}
                </li>
              ))}
            </ul>
          </nav>
        ))}
      </div>
    </footer>
  );
}
