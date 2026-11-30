'use client';

import { useMemo, useState } from 'react';
import { CheckCircle2, CircleSlash, FlaskConical, MinusCircle, RotateCcw } from 'lucide-react';
import {
  simulateAuthorize,
  type AgentStatus,
  type BudgetState,
  type NonceState,
  type SignatureState,
  type SimulationInput,
  type Step,
} from '@/lib/policy-sim';
import { cn } from '@/lib/cn';

const ORG_POLICY = `{
  "permissions": {
    "allowed": ["tickets.read", "knowledge.search", "http.get"],
    "denied": ["database.export", "customer.delete"],
    "approval_required": ["payment.refund"]
  },
  "resource_rules": [
    { "effect": "allow", "action": "http.get", "resource": "https://api.github.com/repos/octo/hello" }
  ]
}`;

const AGENT_POLICY = `{
  "agent": { "id": "customer-support-agent" },
  "permissions": {
    "allowed": ["customer.profile.read"],
    "denied": [],
    "approval_required": ["email.send"]
  }
}`;

interface Preset {
  label: string;
  operation: string;
  resource: string;
}

const PRESETS: Preset[] = [
  { label: 'Read a ticket', operation: 'tickets.read', resource: 'ticket:4821' },
  { label: 'Refund a payment', operation: 'payment.refund', resource: 'charge:ch_123' },
  { label: 'Export the database', operation: 'database.export', resource: 'db:primary' },
  { label: 'Unknown action', operation: 'files.delete', resource: '/var/data' },
  { label: 'Allowed URL', operation: 'http.get', resource: 'https://api.github.com/repos/octo/hello' },
  { label: 'Other URL', operation: 'http.get', resource: 'https://api.github.com/repos/octo/secret' },
];

const DEFAULTS: SimulationInput = {
  signature: 'valid',
  nonce: 'fresh',
  budget: 'within',
  agentStatus: 'active',
  organizationClaimMatches: true,
  organizationPolicy: ORG_POLICY,
  agentPolicy: AGENT_POLICY,
  operation: 'tickets.read',
  resource: 'ticket:4821',
};

function Select<T extends string>({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: { value: T; label: string }[];
}) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-fd-muted-foreground">
      {label}
      <select
        value={value}
        onChange={(event) => onChange(event.target.value as T)}
        className="rounded-md border bg-fd-background px-2 py-1.5 text-sm text-fd-foreground focus-visible:outline-2 focus-visible:outline-fd-ring"
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function StepRow({ step, index }: { step: Step; index: number }) {
  const Icon = step.state === 'pass' ? CheckCircle2 : step.state === 'fail' ? CircleSlash : MinusCircle;
  return (
    <li className="flex gap-3">
      <Icon
        className={cn(
          'mt-0.5 size-4 shrink-0',
          step.state === 'pass' && 'text-signal-allow',
          step.state === 'fail' && 'text-signal-deny',
          step.state === 'skip' && 'text-fd-muted-foreground',
        )}
        aria-hidden
      />
      <div>
        <p className="text-sm font-medium">
          <span className="mr-1.5 font-mono text-xs text-fd-muted-foreground">{index + 1}.</span>
          {step.title}
        </p>
        <p className="text-xs leading-relaxed text-fd-muted-foreground">{step.detail}</p>
      </div>
    </li>
  );
}

const OUTCOME_STYLE: Record<string, string> = {
  allow: 'border-signal-allow/40 bg-signal-allow/10 text-signal-allow',
  deny: 'border-signal-deny/40 bg-signal-deny/10 text-signal-deny',
  require_approval: 'border-signal-warn/40 bg-signal-warn/10 text-signal-warn',
  error: 'border-signal-deny/40 bg-signal-deny/10 text-signal-deny',
};

function nextStep(outcome: string | undefined): string {
  switch (outcome) {
    case 'allow':
      return 'Execute may now run this decision once through its registered adapter.';
    case 'require_approval':
      return 'A pending approval bound to the raw-body hash is stored for 15 minutes. Execute returns 409 approval_required until an owner, admin, or approver approves it.';
    case 'deny':
      return 'Execute refuses this decision with 403. The agent should not retry the same action another way.';
    default:
      return 'Nothing was recorded. Fix the request and send it again with a new nonce.';
  }
}

export function PolicyPlayground() {
  const [input, setInput] = useState<SimulationInput>(DEFAULTS);
  const result = useMemo(() => simulateAuthorize(input), [input]);
  const update = <K extends keyof SimulationInput>(key: K, value: SimulationInput[K]) =>
    setInput((current) => ({ ...current, [key]: value }));

  const outcome = result.decision?.outcome ?? 'error';
  const response = result.decision
    ? {
        decision_id: '7f1c…',
        outcome: result.decision.outcome,
        explanation: {
          ...(result.decision.explanation.matched_rule ? { matched_rule: result.decision.explanation.matched_rule } : {}),
          reason: result.decision.explanation.reason,
        },
        ...(result.decision.outcome === 'require_approval' ? { approval_id: '3b9e…', approval_expires_at: '+15 min' } : {}),
      }
    : { error: { ...result.error, request_id: '…' } };

  return (
    <section className="not-prose my-6 overflow-hidden rounded-xl border bg-fd-card" aria-labelledby="playground-title">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b bg-fd-muted/50 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <FlaskConical className="size-4 text-fd-primary" aria-hidden />
          <h3 id="playground-title" className="text-sm font-semibold">
            Policy evaluation playground
          </h3>
          <span className="rounded-full border border-signal-warn/40 bg-signal-warn/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-signal-warn">
            Simulation
          </span>
        </div>
        <button
          type="button"
          onClick={() => setInput(DEFAULTS)}
          className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-fd-muted-foreground hover:bg-fd-accent hover:text-fd-foreground"
        >
          <RotateCcw className="size-3" aria-hidden /> Reset
        </button>
      </header>
      <p className="border-b px-4 py-2 text-xs text-fd-muted-foreground">
        Runs in your browser with a port of the gateway&apos;s evaluator. It does not contact an AgentShield gateway, and
        its output is illustrative. The gateway you deploy is the only source of real decisions.
      </p>

      <div className="grid gap-0 lg:grid-cols-2">
        <div className="space-y-4 border-b p-4 lg:border-r lg:border-b-0">
          <fieldset className="space-y-2">
            <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Request</legend>
            <div className="flex flex-wrap gap-1.5">
              {PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => setInput((current) => ({ ...current, operation: preset.operation, resource: preset.resource }))}
                  className={cn(
                    'rounded-full border px-2.5 py-0.5 text-xs transition-colors hover:border-fd-primary/50',
                    input.operation === preset.operation && input.resource === preset.resource && 'border-fd-primary bg-fd-primary/10 text-fd-primary',
                  )}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className="flex flex-col gap-1 text-xs font-medium text-fd-muted-foreground">
                operation (policy action)
                <input
                  value={input.operation}
                  onChange={(event) => update('operation', event.target.value)}
                  spellCheck={false}
                  className="rounded-md border bg-fd-background px-2 py-1.5 font-mono text-sm text-fd-foreground"
                />
              </label>
              <label className="flex flex-col gap-1 text-xs font-medium text-fd-muted-foreground">
                resource
                <input
                  value={input.resource}
                  onChange={(event) => update('resource', event.target.value)}
                  spellCheck={false}
                  className="rounded-md border bg-fd-background px-2 py-1.5 font-mono text-sm text-fd-foreground"
                />
              </label>
            </div>
          </fieldset>

          <fieldset>
            <legend className="mb-2 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Identity and limits</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              <Select<SignatureState>
                label="Signature"
                value={input.signature}
                onChange={(value) => update('signature', value)}
                options={[
                  { value: 'valid', label: 'Valid' },
                  { value: 'invalid', label: 'Does not verify' },
                  { value: 'skewed', label: 'Timestamp > 60 s old' },
                ]}
              />
              <Select<NonceState>
                label="Nonce"
                value={input.nonce}
                onChange={(value) => update('nonce', value)}
                options={[
                  { value: 'fresh', label: 'Fresh' },
                  { value: 'replayed', label: 'Replayed' },
                ]}
              />
              <Select<AgentStatus>
                label="Agent status"
                value={input.agentStatus}
                onChange={(value) => update('agentStatus', value)}
                options={[
                  { value: 'active', label: 'Active' },
                  { value: 'suspended', label: 'Suspended' },
                  { value: 'revoked', label: 'Revoked' },
                ]}
              />
              <Select<BudgetState>
                label="Budgets"
                value={input.budget}
                onChange={(value) => update('budget', value)}
                options={[
                  { value: 'within', label: 'Within limits' },
                  { value: 'requests', label: 'Over 60 requests / min' },
                  { value: 'tool', label: 'Over 30 calls / tool / min' },
                  { value: 'tokens', label: 'Over 100,000 tokens / min' },
                ]}
              />
              <label className="flex items-center gap-2 text-xs font-medium text-fd-muted-foreground sm:col-span-2">
                <input
                  type="checkbox"
                  checked={input.organizationClaimMatches}
                  onChange={(event) => update('organizationClaimMatches', event.target.checked)}
                  className="accent-fd-primary"
                />
                organization_id in the body matches the agent&apos;s organization
              </label>
            </div>
          </fieldset>

          <fieldset className="grid gap-2">
            <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Active policies</legend>
            <label className="flex flex-col gap-1 text-xs font-medium text-fd-muted-foreground">
              Organization policy (empty means none)
              <textarea
                value={input.organizationPolicy}
                onChange={(event) => update('organizationPolicy', event.target.value)}
                rows={9}
                spellCheck={false}
                className="rounded-md border bg-fd-background px-2 py-1.5 font-mono text-[11.5px] leading-relaxed text-fd-foreground"
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-fd-muted-foreground">
              Agent policy (empty means none)
              <textarea
                value={input.agentPolicy}
                onChange={(event) => update('agentPolicy', event.target.value)}
                rows={7}
                spellCheck={false}
                className="rounded-md border bg-fd-background px-2 py-1.5 font-mono text-[11.5px] leading-relaxed text-fd-foreground"
              />
            </label>
          </fieldset>
        </div>

        <div className="flex flex-col gap-4 p-4" aria-live="polite">
          <div className={cn('rounded-lg border px-3 py-2.5', OUTCOME_STYLE[outcome])}>
            <p className="text-[11px] font-semibold uppercase tracking-wide opacity-80">
              HTTP {result.status} · {result.recorded ? 'decision recorded and audited' : 'no decision recorded'}
            </p>
            <p className="font-mono text-lg font-semibold">{result.decision?.outcome ?? result.error?.code}</p>
          </div>
          <ol className="space-y-3">
            {result.steps.map((step, index) => (
              <StepRow key={step.id} step={step} index={index} />
            ))}
          </ol>
          <div>
            <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Response body (shape)</p>
            <pre className="overflow-x-auto rounded-lg border bg-fd-background p-3 font-mono text-[11.5px] leading-relaxed">
              {JSON.stringify(response, null, 2)}
            </pre>
          </div>
          <p className="rounded-lg bg-fd-muted/60 p-3 text-xs leading-relaxed text-fd-muted-foreground">
            <span className="font-semibold text-fd-foreground">Next: </span>
            {nextStep(result.decision?.outcome)}
          </p>
        </div>
      </div>
    </section>
  );
}
