/**
 * System architecture diagram. Every box is a process or store that exists
 * in the repository. Solid lines are synchronous calls on a request path.
 * Dashed lines are asynchronous delivery after commit.
 */

interface BoxProps {
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  sub?: string;
  tone?: 'default' | 'accent' | 'store' | 'muted';
}

function Box({ x, y, w, h, title, sub, tone = 'default' }: BoxProps) {
  const fill =
    tone === 'accent'
      ? 'fill-[color-mix(in_oklab,var(--color-fd-primary)_10%,var(--color-fd-card))]'
      : tone === 'store'
        ? 'fill-fd-muted'
        : 'fill-fd-card';
  const stroke = tone === 'accent' ? 'stroke-fd-primary' : 'stroke-fd-border';
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx={tone === 'store' ? 14 : 10} className={`${fill} ${stroke}`} strokeWidth={1.25} />
      <text x={x + w / 2} y={y + (sub ? h / 2 - 3 : h / 2 + 4)} textAnchor="middle" className="fill-fd-foreground text-[12.5px] font-semibold">
        {title}
      </text>
      {sub ? (
        <text x={x + w / 2} y={y + h / 2 + 13} textAnchor="middle" className="fill-fd-muted-foreground font-mono text-[10px]">
          {sub}
        </text>
      ) : null}
    </g>
  );
}

function Label({ x, y, children, anchor = 'middle' }: { x: number; y: number; children: string; anchor?: 'start' | 'middle' | 'end' }) {
  return (
    <text x={x} y={y} textAnchor={anchor} className="fill-fd-muted-foreground text-[10px]">
      {children}
    </text>
  );
}

export function SystemDiagram({ compact = false }: { compact?: boolean }) {
  return (
    <figure className="not-prose my-6">
      <div className="overflow-x-auto rounded-xl border bg-fd-card/40 p-3">
        <svg
          viewBox="0 0 880 470"
          role="img"
          aria-labelledby="sysdiag-title sysdiag-desc"
          className="mx-auto h-auto w-full min-w-[640px] max-w-[880px]"
        >
          <title id="sysdiag-title">AgentShield system architecture</title>
          <desc id="sysdiag-desc">
            Agents call the gateway through an SDK. The gateway verifies the signature, evaluates policy, and runs registered
            adapters against external tools. Operators use the dashboard, which calls the control plane. Committed events
            reach NATS JetStream and MinIO through the event relay.
          </desc>
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0 0 10 5 0 10z" className="fill-fd-muted-foreground" />
            </marker>
            <marker id="arrow-accent" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0 0 10 5 0 10z" className="fill-fd-primary" />
            </marker>
          </defs>

          {/* Zones */}
          <rect x={10} y={10} width={190} height={450} rx={14} className="fill-transparent stroke-fd-border" strokeDasharray="5 5" />
          <text x={22} y={32} className="fill-fd-muted-foreground text-[10.5px] font-semibold uppercase tracking-wider">
            Untrusted: agent runtime
          </text>
          <rect x={220} y={10} width={460} height={450} rx={14} className="fill-transparent stroke-fd-primary/40" strokeDasharray="5 5" />
          <text x={232} y={32} className="fill-fd-primary text-[10.5px] font-semibold uppercase tracking-wider">
            AgentShield trust boundary
          </text>
          <rect x={700} y={10} width={170} height={450} rx={14} className="fill-transparent stroke-fd-border" strokeDasharray="5 5" />
          <text x={712} y={32} className="fill-fd-muted-foreground text-[10.5px] font-semibold uppercase tracking-wider">
            External
          </text>

          {/* Agent side */}
          <Box x={30} y={56} w={150} h={50} title="Agent process" sub="LLM + framework" />
          <Box x={30} y={128} w={150} h={50} title="Integration" sub="LangGraph · LangChain" />
          <Box x={30} y={200} w={150} h={50} title="SDK client" sub="Python · TypeScript" tone="accent" />
          <line x1={105} y1={106} x2={105} y2={126} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />
          <line x1={105} y1={178} x2={105} y2={198} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />
          <text x={105} y={268} textAnchor="middle" className="fill-fd-muted-foreground text-[10px]">
            Ed25519 seed stays here
          </text>

          {/* Operator side */}
          <Box x={30} y={330} w={150} h={50} title="Operator" sub="browser" tone="muted" />

          {/* Gateway */}
          <Box x={240} y={56} w={200} h={122} title="" tone="accent" />
          <text x={340} y={78} textAnchor="middle" className="fill-fd-foreground text-[13px] font-semibold">
            Runtime gateway (Go)
          </text>
          {['identity · verify', 'nonce · budgets', 'policy · evaluate', 'adapters · execute'].map((item, i) => (
            <g key={item}>
              <rect x={254} y={88 + i * 21} width={172} height={17} rx={4} className="fill-fd-background stroke-fd-border" strokeWidth={1} />
              <text x={340} y={100 + i * 21} textAnchor="middle" className="fill-fd-muted-foreground font-mono text-[9.5px]">
                {item}
              </text>
            </g>
          ))}
          <line x1={180} y1={225} x2={250} y2={160} className="stroke-fd-primary" strokeWidth={1.6} markerEnd="url(#arrow-accent)" />
          <Label x={105} y={284}>signs every request</Label>

          {/* Intelligence */}
          <Box x={470} y={56} w={190} h={50} title="Intelligence engine" sub="advisory content analysis" />
          <line x1={440} y1={81} x2={468} y2={81} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />

          {/* Data stores */}
          <Box x={240} y={214} w={95} h={48} title="Redis" sub="nonces · limits" tone="store" />
          <Box x={345} y={214} w={95} h={48} title="PostgreSQL" sub="source of truth" tone="store" />
          <line x1={300} y1={178} x2={290} y2={212} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />
          <line x1={385} y1={178} x2={390} y2={212} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />

          {/* Control plane + dashboard */}
          <Box x={240} y={330} w={200} h={50} title="Control plane (NestJS)" sub="agents · policies · approvals" />
          <Box x={240} y={400} w={200} h={44} title="Dashboard (Next.js)" sub="operations console" />
          <line x1={180} y1={420} x2={238} y2={420} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />
          <line x1={340} y1={400} x2={340} y2={382} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />
          <line x1={392} y1={330} x2={392} y2={264} className="stroke-fd-muted-foreground" strokeWidth={1.25} markerEnd="url(#arrow)" />

          {/* Event pipeline */}
          <Box x={470} y={214} w={190} h={48} title="Event relay (Go)" sub="outbox → stream" />
          <line x1={440} y1={238} x2={468} y2={238} className="stroke-fd-muted-foreground flow-dash" strokeWidth={1.25} strokeDasharray="4 6" markerEnd="url(#arrow)" />
          <Label x={454} y={230}>outbox</Label>
          <Box x={470} y={300} w={90} h={48} title="NATS" sub="JetStream" tone="store" />
          <Box x={570} y={300} w={90} h={48} title="MinIO" sub="evidence" tone="store" />
          <line x1={530} y1={262} x2={518} y2={298} className="stroke-fd-muted-foreground flow-dash" strokeWidth={1.25} strokeDasharray="4 6" markerEnd="url(#arrow)" />
          <line x1={600} y1={262} x2={612} y2={298} className="stroke-fd-muted-foreground flow-dash" strokeWidth={1.25} strokeDasharray="4 6" markerEnd="url(#arrow)" />
          <line x1={570} y1={340} x2={442} y2={350} className="stroke-fd-muted-foreground" strokeWidth={1.1} markerEnd="url(#arrow)" />
          <Label x={515} y={372}>verified evidence reads</Label>

          {/* Tools */}
          <Box x={715} y={56} w={140} h={50} title="HTTP APIs" sub="allow-listed hosts" />
          <Box x={715} y={128} w={140} h={50} title="Subscribers" sub="your consumers" tone="muted" />
          <path d="M440 160 C 690 160, 680 81, 713 81" fill="none" className="stroke-fd-primary" strokeWidth={1.6} markerEnd="url(#arrow-accent)" />
          <Label x={560} y={175}>http.request adapter</Label>
          <path d="M560 324 C 690 324, 640 153, 713 153" fill="none" className="stroke-fd-muted-foreground flow-dash" strokeWidth={1.25} strokeDasharray="4 6" markerEnd="url(#arrow)" />

          {/* Legend */}
          {!compact ? (
            <g transform="translate(470 410)">
              <line x1={0} y1={6} x2={26} y2={6} className="stroke-fd-primary" strokeWidth={1.6} />
              <text x={32} y={10} className="fill-fd-muted-foreground text-[10px]">synchronous request path</text>
              <line x1={0} y1={26} x2={26} y2={26} className="stroke-fd-muted-foreground" strokeWidth={1.25} strokeDasharray="4 6" />
              <text x={32} y={30} className="fill-fd-muted-foreground text-[10px]">asynchronous, after commit</text>
            </g>
          ) : null}
        </svg>
      </div>
      {!compact ? (
        <figcaption className="mt-2 text-center text-xs text-fd-muted-foreground">
          Every component shown runs in the repository today. The agent runtime is outside the trust boundary.
        </figcaption>
      ) : null}
    </figure>
  );
}
