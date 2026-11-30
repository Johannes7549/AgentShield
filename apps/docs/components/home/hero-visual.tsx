import { Bot, Check, Clock, Globe, ShieldCheck, X } from 'lucide-react';

const CHECKS = [
  { label: 'Ed25519 signature', value: 'verified' },
  { label: 'Nonce', value: 'reserved · 130 s' },
  { label: 'Budgets', value: '12 / 60 req · min' },
  { label: 'Policy', value: 'org + agent' },
];

const DECISIONS = [
  { op: 'tickets.read', outcome: 'allow', icon: Check, tone: 'text-signal-allow border-signal-allow/30 bg-signal-allow/10' },
  { op: 'payment.refund', outcome: 'require_approval', icon: Clock, tone: 'text-signal-warn border-signal-warn/30 bg-signal-warn/10' },
  { op: 'database.export', outcome: 'deny', icon: X, tone: 'text-signal-deny border-signal-deny/30 bg-signal-deny/10' },
];

/**
 * A static illustration of one request path. It shows real check names and
 * real defaults; it is not connected to a running gateway.
 */
export function HeroVisual() {
  return (
    <div className="relative" aria-hidden>
      <div className="absolute -inset-6 rounded-3xl bg-grid opacity-60 [mask-image:radial-gradient(closest-side,black,transparent)]" />
      <div className="relative grid gap-3 rounded-2xl border bg-fd-card/80 p-4 shadow-xl shadow-black/5 backdrop-blur-sm dark:shadow-black/40">
        <div className="flex items-center gap-3 rounded-xl border bg-fd-background p-3">
          <span className="grid size-9 place-items-center rounded-lg bg-fd-muted">
            <Bot className="size-4.5 text-fd-muted-foreground" />
          </span>
          <div className="min-w-0">
            <p className="text-xs font-semibold">Agent · support-bot</p>
            <p className="truncate font-mono text-[11px] text-fd-muted-foreground">POST /api/v1/runtime/authorize · signed body</p>
          </div>
        </div>

        <div className="mx-auto h-5 w-px bg-gradient-to-b from-fd-border to-fd-primary" />

        <div className="rounded-xl border border-fd-primary/40 bg-fd-background p-3">
          <div className="mb-2.5 flex items-center gap-2">
            <ShieldCheck className="size-4 text-fd-primary" />
            <p className="text-xs font-semibold">AgentShield gateway</p>
            <span className="ml-auto rounded-full bg-fd-primary/10 px-2 py-0.5 font-mono text-[10px] text-fd-primary">fail closed</span>
          </div>
          <ul className="grid grid-cols-2 gap-1.5">
            {CHECKS.map((check) => (
              <li key={check.label} className="rounded-lg border bg-fd-card px-2.5 py-1.5">
                <p className="text-[10px] text-fd-muted-foreground">{check.label}</p>
                <p className="flex items-center gap-1 font-mono text-[11px]">
                  <Check className="size-3 text-signal-allow" /> {check.value}
                </p>
              </li>
            ))}
          </ul>
        </div>

        <div className="mx-auto h-5 w-px bg-gradient-to-b from-fd-primary to-fd-border" />

        <ul className="grid gap-1.5">
          {DECISIONS.map(({ op, outcome, icon: Icon, tone }) => (
            <li key={op} className="flex items-center gap-2 rounded-lg border bg-fd-background px-3 py-2">
              <code className="font-mono text-[11.5px]">{op}</code>
              <span className={`ml-auto inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10.5px] font-semibold ${tone}`}>
                <Icon className="size-3" /> {outcome}
              </span>
            </li>
          ))}
        </ul>

        <div className="flex items-center gap-2 rounded-lg border border-dashed px-3 py-2 text-[11px] text-fd-muted-foreground">
          <Globe className="size-3.5" />
          Allowed calls run once through a registered adapter. Everything is audited.
        </div>
      </div>
    </div>
  );
}
