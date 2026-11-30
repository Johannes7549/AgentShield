/**
 * Browser-side simulation of the gateway's authorize path.
 *
 * evaluate() and validate() mirror runtime/policy-engine/evaluate.go and
 * document.go. simulateAuthorize() mirrors the order of checks in
 * runtime/gateway/internal/authz/service.go. This is an educational model.
 * It never contacts a gateway, and the real gateway is the only authority.
 */

export type Outcome = 'allow' | 'deny' | 'require_approval';

export interface PolicyDocument {
  agent?: { id: string };
  permissions: { allowed: string[]; denied: string[]; approval_required: string[] };
  resource_rules?: { effect: Outcome; action: string; resource: string }[];
}

export interface Source {
  label: 'organization' | 'agent';
  document: PolicyDocument;
}

export interface Explanation {
  matched_rule?: string;
  reason: string;
  source?: Source['label'];
}

export interface Decision {
  outcome: Outcome;
  explanation: Explanation;
}

export const ACTION_PATTERN = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;

/** document.go Validate. Throws with the evaluator's message. */
export function validate(document: PolicyDocument): void {
  if (document.agent !== undefined) {
    if (!document.agent.id || document.agent.id.length > 128) throw new Error('policy agent id is invalid');
  }
  const p = document.permissions;
  if (!p || !Array.isArray(p.allowed) || !Array.isArray(p.denied) || !Array.isArray(p.approval_required)) {
    throw new Error('policy permission lists are required');
  }
  const seen = new Map<string, string>();
  for (const [name, actions] of [
    ['allowed', p.allowed],
    ['denied', p.denied],
    ['approval_required', p.approval_required],
  ] as const) {
    for (const action of actions) {
      if (typeof action !== 'string' || !ACTION_PATTERN.test(action) || action.length > 128) {
        throw new Error(`policy action "${String(action)}" is invalid`);
      }
      const previous = seen.get(action);
      if (previous) throw new Error(`action "${action}" is in both ${previous} and ${name}`);
      seen.set(action, name);
    }
  }
  for (const rule of document.resource_rules ?? []) {
    if (rule.effect !== 'allow' && rule.effect !== 'deny' && rule.effect !== 'require_approval') {
      throw new Error('resource rule effect is invalid');
    }
    if (!ACTION_PATTERN.test(rule.action)) throw new Error('resource rule action is invalid');
    if (seen.get(rule.action) !== 'allowed') {
      throw new Error(`resource rule for "${rule.action}" does not narrow an allow`);
    }
    if (!rule.resource || rule.resource.length > 512) throw new Error('resource rule resource is invalid');
  }
}

function deny(reason: string): Decision {
  return { outcome: 'deny', explanation: { reason } };
}

function from(outcome: Outcome, source: Source, matched: string, reason: string): Decision {
  return { outcome, explanation: { matched_rule: matched, reason, source: source.label } };
}

/** evaluate.go Evaluate. Either source may be null. */
export function evaluate(organization: Source | null, agent: Source | null, action: string, resource: string): Decision {
  const sources = [organization, agent];
  for (const source of sources) if (source) validate(source.document);
  if (!ACTION_PATTERN.test(action)) return deny('operation is not a policy action');

  for (const source of sources) {
    if (source?.document.permissions.denied.includes(action)) {
      return from('deny', source, `denied:${action}`, 'explicit deny');
    }
  }
  for (const source of sources) {
    if (source?.document.permissions.approval_required.includes(action)) {
      return from('require_approval', source, `approval_required:${action}`, 'approval required');
    }
  }
  const allowSource = sources.find((source) => source?.document.permissions.allowed.includes(action)) ?? null;
  if (!allowSource) {
    if (!organization && !agent) return deny('no active policy');
    return deny('default deny');
  }

  const matched: { source: Source; effect: Outcome }[] = [];
  let allowRules = 0;
  for (const source of sources) {
    if (!source) continue;
    for (const rule of source.document.resource_rules ?? []) {
      if (rule.action !== action) continue;
      if (rule.effect === 'allow') allowRules += 1;
      if (rule.resource === resource) matched.push({ source, effect: rule.effect });
    }
  }
  const denied = matched.find((rule) => rule.effect === 'deny');
  if (denied) return from('deny', denied.source, `resource:deny:${resource}`, 'resource denied');
  const held = matched.find((rule) => rule.effect === 'require_approval');
  if (held) return from('require_approval', held.source, `resource:require_approval:${resource}`, 'resource requires approval');
  if (allowRules === 0) return from('allow', allowSource, `allowed:${action}`, 'allowed');
  const allowed = matched.find((rule) => rule.effect === 'allow');
  if (allowed) return from('allow', allowed.source, `resource:allow:${resource}`, 'resource allowed');
  return deny('resource not permitted');
}

export type SignatureState = 'valid' | 'invalid' | 'skewed';
export type NonceState = 'fresh' | 'replayed';
export type BudgetState = 'within' | 'requests' | 'tool' | 'tokens';
export type AgentStatus = 'active' | 'suspended' | 'revoked';

export interface SimulationInput {
  signature: SignatureState;
  nonce: NonceState;
  budget: BudgetState;
  agentStatus: AgentStatus;
  organizationClaimMatches: boolean;
  organizationPolicy: string;
  agentPolicy: string;
  operation: string;
  resource: string;
}

export type StepState = 'pass' | 'fail' | 'skip';

export interface Step {
  id: string;
  title: string;
  state: StepState;
  detail: string;
}

export interface SimulationResult {
  steps: Step[];
  /** HTTP status the gateway would return from authorize. */
  status: number;
  /** Present when a decision is recorded. */
  decision?: Decision;
  /** Present when the request stops before a decision. */
  error?: { code: string; message: string };
  recorded: boolean;
}

const BUDGET_MESSAGES: Record<Exclude<BudgetState, 'within'>, string> = {
  requests: 'request rate limit exceeded',
  tool: 'tool call limit exceeded',
  tokens: 'token budget exceeded',
};

function parsePolicy(raw: string): { source: PolicyDocument | null; error?: string } {
  const trimmed = raw.trim();
  if (trimmed === '') return { source: null };
  try {
    return { source: JSON.parse(trimmed) as PolicyDocument };
  } catch {
    return { source: null, error: 'not valid JSON' };
  }
}

export function simulateAuthorize(input: SimulationInput): SimulationResult {
  const steps: Step[] = [];
  const stop = (status: number, code: string, message: string): SimulationResult => ({
    steps,
    status,
    error: { code, message },
    recorded: false,
  });

  if (input.signature === 'invalid') {
    steps.push({ id: 'signature', title: 'Verify Ed25519 signature', state: 'fail', detail: 'The signature does not verify against the registered public key.' });
    return stop(401, 'unauthenticated', 'authentication failed');
  }
  if (input.signature === 'skewed') {
    steps.push({ id: 'signature', title: 'Verify Ed25519 signature', state: 'fail', detail: 'X-AgentShield-Timestamp is more than 60 seconds from the gateway clock.' });
    return stop(401, 'unauthenticated', 'authentication failed');
  }
  steps.push({ id: 'signature', title: 'Verify Ed25519 signature', state: 'pass', detail: 'Signature over timestamp.nonce.sha256(body) verifies. Timestamp is inside the 60 s window.' });

  if (input.nonce === 'replayed') {
    steps.push({ id: 'nonce', title: 'Reserve nonce in Redis', state: 'fail', detail: 'SET NX failed: this agent already used the nonce in the last 130 seconds.' });
    return stop(401, 'unauthenticated', 'nonce already used');
  }
  steps.push({ id: 'nonce', title: 'Reserve nonce in Redis', state: 'pass', detail: 'Nonce reserved for 130 seconds.' });

  if (input.budget !== 'within') {
    steps.push({ id: 'budget', title: 'Charge request, tool, and token budgets', state: 'fail', detail: `${BUDGET_MESSAGES[input.budget]}. No decision is stored.` });
    return stop(429, 'rate_limited', BUDGET_MESSAGES[input.budget]);
  }
  steps.push({ id: 'budget', title: 'Charge request, tool, and token budgets', state: 'pass', detail: 'Within 60 requests, 30 calls per tool, and 100,000 tokens per minute.' });

  const record = (decision: Decision, step: Step): SimulationResult => {
    steps.push(step);
    return { steps, status: decision.outcome === 'deny' ? 403 : 200, decision, recorded: true };
  };

  if (input.agentStatus !== 'active') {
    return record(deny(`agent is ${input.agentStatus}`), {
      id: 'identity',
      title: 'Check agent and credential status',
      state: 'fail',
      detail: `The agent is ${input.agentStatus}. A deny is recorded and audited.`,
    });
  }
  if (!input.organizationClaimMatches) {
    return record(deny('organization claim does not match the authenticated agent'), {
      id: 'identity',
      title: 'Check agent and credential status',
      state: 'fail',
      detail: 'organization_id in the body is a claim. It differs from the agent record, so the request is denied.',
    });
  }
  steps.push({ id: 'identity', title: 'Check agent and credential status', state: 'pass', detail: 'Agent and credential are active. The organization claim matches the agent record.' });

  const organization = parsePolicy(input.organizationPolicy);
  const agent = parsePolicy(input.agentPolicy);
  if (organization.error || agent.error) {
    return record(deny('policy evaluation failed'), {
      id: 'policy',
      title: 'Evaluate policy',
      state: 'fail',
      detail: `The ${organization.error ? 'organization' : 'agent'} policy is ${organization.error ?? agent.error}. Errors fail closed.`,
    });
  }
  let decision: Decision;
  try {
    decision = evaluate(
      organization.source ? { label: 'organization', document: organization.source } : null,
      agent.source ? { label: 'agent', document: agent.source } : null,
      input.operation,
      input.resource,
    );
  } catch (error) {
    return record(deny('policy evaluation failed'), {
      id: 'policy',
      title: 'Evaluate policy',
      state: 'fail',
      detail: `${(error as Error).message}. Errors fail closed.`,
    });
  }
  return record(decision, {
    id: 'policy',
    title: 'Evaluate policy',
    state: decision.outcome === 'deny' ? 'fail' : 'pass',
    detail: decision.explanation.matched_rule
      ? `Matched ${decision.explanation.matched_rule} in the ${decision.explanation.source} policy.`
      : `No rule granted the action: ${decision.explanation.reason}.`,
  });
}
