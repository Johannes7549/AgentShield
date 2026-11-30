'use client';

import { useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { cn } from '@/lib/cn';

interface Stage {
  id: string;
  label: string;
  lane: 'agent' | 'authorize' | 'execute' | 'async';
  title: string;
  body: string;
  facts: string[];
  source: string;
}

const STAGES: Stage[] = [
  {
    id: 'sign',
    label: 'Sign',
    lane: 'agent',
    title: 'The SDK serializes and signs the request',
    body: 'The client builds the authorize body, serializes it once, and signs those exact bytes. The private seed never leaves the agent process.',
    facts: [
      'Signing input: <unix-seconds>.<nonce>.<hex sha256(body)>',
      'Nonce: 16–128 characters of [A-Za-z0-9_-]',
      'Headers: X-AgentShield-Agent-Id, -Timestamp, -Nonce, -Signature',
    ],
    source: 'sdk/python/agentshield_sdk/client.py',
  },
  {
    id: 'receive',
    label: 'Receive',
    lane: 'authorize',
    title: 'The gateway reads a bounded body',
    body: 'POST /api/v1/runtime/authorize. The body is read through a 1 MiB limit and parsed with duplicate-key rejection. A human bearer token on this route is refused.',
    facts: ['Body limit: 1 MiB, cannot be raised', 'Unknown JSON fields are rejected', 'Authorization header present → 401'],
    source: 'runtime/gateway/internal/httpserver/server.go',
  },
  {
    id: 'authenticate',
    label: 'Authenticate',
    lane: 'authorize',
    title: 'Signature, clock, and nonce',
    body: 'The gateway loads the agent by id, verifies the Ed25519 signature over the raw body, checks the timestamp is within 60 seconds, and reserves the nonce in Redis.',
    facts: ['Unknown agent or bad signature → 401 authentication failed', 'Nonce kept for 130 s; reuse → 401 nonce already used', 'Redis error → 500, never an allow'],
    source: 'runtime/gateway/internal/authz/service.go',
  },
  {
    id: 'budget',
    label: 'Budgets',
    lane: 'authorize',
    title: 'Request, tool-call, and token budgets',
    body: 'Three Redis counters are charged atomically for a 60-second window. Crossing one returns 429 before policy runs, and no decision is stored.',
    facts: ['60 requests per agent', '30 calls per agent and tool', '100,000 tokens per agent (4 bytes = 1 token)'],
    source: 'runtime/gateway/internal/limits/limits.go',
  },
  {
    id: 'policy',
    label: 'Decide',
    lane: 'authorize',
    title: 'Identity checks and deterministic policy',
    body: 'The body agent id and organization claim must match the authenticated agent, which must be active. The active organization and agent policies are evaluated in-process.',
    facts: ['Deny beats approval beats allow', 'No matching rule → default deny', 'Load or evaluation error → deny'],
    source: 'runtime/policy-engine/evaluate.go',
  },
  {
    id: 'record',
    label: 'Record',
    lane: 'authorize',
    title: 'One transaction for the decision and its evidence',
    body: 'The invocation, decision, redacted event, and audit-chain link are written together. require_approval also inserts a pending approval bound to the raw-body hash.',
    facts: ['Arguments stored redacted plus SHA-256 hash', 'Behavioral incidents written in the same transaction', 'deny → HTTP 403, others → 200'],
    source: 'runtime/gateway/internal/store/postgres.go',
  },
  {
    id: 'claim',
    label: 'Claim',
    lane: 'execute',
    title: 'Execute claims the decision before dispatch',
    body: 'POST /api/v1/runtime/execute is signed like authorize. The gateway checks the idempotency key, the arguments hash, and the circuit, consumes an approval if presented, and records dispatched_at.',
    facts: ['Arguments must hash to the authorized value, else 409', 'Open circuit → 503 circuit_open', 'Unknown tool → 501, nothing claimed'],
    source: 'runtime/gateway/internal/authz/service.go',
  },
  {
    id: 'run',
    label: 'Run',
    lane: 'execute',
    title: 'The adapter runs outside any transaction',
    body: 'The registered adapter runs once with its deadline. A second transaction records completed with the redacted result, or failed with the failure kind, and appends tool.executed or tool.failed.',
    facts: ['sample.echo: no side effect', 'http.request: allow-listed hosts, SSRF checks after DNS', 'A failed or interrupted run is never retried'],
    source: 'runtime/gateway/internal/adapter',
  },
  {
    id: 'analyze',
    label: 'Analyze',
    lane: 'execute',
    title: 'Optional advisory content analysis',
    body: 'When INTELLIGENCE_URL is set, the arguments and result are checked for secrets and prompt injection. Findings ride beside the result as analysis and open alerts. They never change the decision.',
    facts: ['clean · flagged · unavailable', 'Slow analyzer → unavailable within 500 ms', 'One alert per flagged rule'],
    source: 'runtime/gateway/internal/analysis/client.go',
  },
  {
    id: 'publish',
    label: 'Publish',
    lane: 'async',
    title: 'Committed events leave through the outbox',
    body: 'A trigger queues every committed security event in event_outbox. The event relay publishes it to NATS JetStream, stores evidence bundles in MinIO, and computes reliability metrics.',
    facts: ['Subject: agentshield.events.<org>.<event type>', 'Nats-Msg-Id = event id; 10 min duplicate window', 'Rolled-back changes are never published'],
    source: 'runtime/gateway/internal/relay/publisher.go',
  },
];

const LANES: Record<Stage['lane'], { label: string; className: string }> = {
  agent: { label: 'Agent process', className: 'text-fd-muted-foreground' },
  authorize: { label: 'Authorize · synchronous', className: 'text-fd-primary' },
  execute: { label: 'Execute · synchronous', className: 'text-signal-info' },
  async: { label: 'After commit · asynchronous', className: 'text-signal-warn' },
};

export function RequestLifecycle() {
  const [index, setIndex] = useState(0);
  const stage = STAGES[index];

  return (
    <section className="not-prose my-6 rounded-xl border bg-fd-card" aria-label="Request lifecycle explorer">
      <div className="overflow-x-auto border-b">
        <ol className="flex min-w-max gap-1 p-2" role="tablist" aria-label="Lifecycle stages">
          {STAGES.map((item, i) => (
            <li key={item.id} role="presentation">
              <button
                type="button"
                role="tab"
                aria-selected={i === index}
                aria-controls="lifecycle-panel"
                onClick={() => setIndex(i)}
                className={cn(
                  'flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
                  i === index ? 'bg-fd-primary text-fd-primary-foreground' : 'text-fd-muted-foreground hover:bg-fd-accent hover:text-fd-foreground',
                )}
              >
                <span className="font-mono text-[10px] opacity-70">{String(i + 1).padStart(2, '0')}</span>
                {item.label}
              </button>
            </li>
          ))}
        </ol>
      </div>
      <div id="lifecycle-panel" role="tabpanel" className="grid gap-4 p-5 md:grid-cols-[1fr_15rem]">
        <div>
          <p className={cn('text-[11px] font-semibold uppercase tracking-wider', LANES[stage.lane].className)}>{LANES[stage.lane].label}</p>
          <h4 className="mt-1 text-base font-semibold">{stage.title}</h4>
          <p className="mt-2 text-sm leading-relaxed text-fd-muted-foreground">{stage.body}</p>
          <p className="mt-3 font-mono text-[11px] text-fd-muted-foreground">{stage.source}</p>
        </div>
        <ul className="space-y-2 rounded-lg border bg-fd-background p-3">
          {stage.facts.map((fact) => (
            <li key={fact} className="flex gap-2 text-xs leading-relaxed">
              <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-fd-primary" aria-hidden />
              {fact}
            </li>
          ))}
        </ul>
      </div>
      <div className="flex items-center justify-between border-t px-3 py-2">
        <button
          type="button"
          onClick={() => setIndex((i) => Math.max(0, i - 1))}
          disabled={index === 0}
          className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-fd-muted-foreground hover:bg-fd-accent disabled:opacity-40"
        >
          <ChevronLeft className="size-3.5" aria-hidden /> Previous
        </button>
        <span className="text-xs text-fd-muted-foreground">
          {index + 1} / {STAGES.length}
        </span>
        <button
          type="button"
          onClick={() => setIndex((i) => Math.min(STAGES.length - 1, i + 1))}
          disabled={index === STAGES.length - 1}
          className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-fd-muted-foreground hover:bg-fd-accent disabled:opacity-40"
        >
          Next <ChevronRight className="size-3.5" aria-hidden />
        </button>
      </div>
    </section>
  );
}
