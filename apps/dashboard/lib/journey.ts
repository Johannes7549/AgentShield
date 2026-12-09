// Plain-language names for what the gateway records, and the checkpoint list
// the console draws for one request. Pure functions, so they are unit tested.

export type CheckStatus = "passed" | "failed" | "held" | "not_reached";

export interface Check {
  step: string;
  status: CheckStatus;
  detail?: string;
}

const EVENT_LABELS: Record<string, string> = {
  "authorization.decided": "Policy decision made",
  "tool.executed": "Tool ran",
  "tool.failed": "Tool failed",
  "content.flagged": "Suspicious content flagged",
  "request.rejected": "Request refused before any decision",
  "execute.refused": "Execution refused before the tool ran",
  "approval.decided": "A person decided an approval",
  "agent.registered": "Agent registered",
  "agent.suspended": "Agent suspended",
  "agent.resumed": "Agent resumed",
  "agent.revoked": "Agent revoked",
  "credential.rotated": "Agent key rotated",
  "member.added": "Member added",
  "member.invited": "Member invited",
  "member.invitation_accepted": "Invitation accepted",
  "member.password_changed": "Password changed",
  "member.role_changed": "Member role changed",
};

export function eventLabel(type: string): string {
  if (EVENT_LABELS[type]) {
    return EVENT_LABELS[type];
  }
  if (type.startsWith("alert.")) {
    return `Alert ${type.slice("alert.".length).replace(/_/g, " ")}`;
  }
  return type;
}

/** Event types that mean the gateway turned a request away. */
export const REFUSAL_TYPES = ["request.rejected", "execute.refused"] as const;

const STEP_LABELS: Record<string, string> = {
  headers: "Signature headers present",
  agent: "Agent is known",
  freshness: "Request is recent",
  signature: "Signature matches the agent's key",
  replay: "Request was not seen before",
  request_format: "Request is well formed",
  rate_limit: "Within the rate limit",
  identity_match: "Body matches the signing agent",
  agent_status: "Agent is active",
  policy_load: "Policy loaded",
  policy: "Policy check",
  decision: "Decision exists",
  idempotency: "Idempotency key matches",
  approval: "Approval in place",
  adapter: "Tool is connected",
  arguments: "Arguments match what was approved",
  validation: "Tool accepts the call",
  at_most_once: "Not already run",
  circuit: "Tool is healthy",
  tool: "Tool ran",
  content_scan: "Result scanned for injection",
};

export function stepLabel(step: string): string {
  return STEP_LABELS[step] ?? step.replace(/_/g, " ");
}

const REASON_LABELS: Record<string, string> = {
  human_session: "A person's session token was used on an agent route.",
  empty_body: "The request had no body.",
  invalid_body: "The body was not valid JSON.",
  missing_headers: "Signature headers were missing.",
  malformed_agent_id: "The agent id header was not a valid id.",
  malformed_timestamp: "The timestamp header was not a number.",
  malformed_nonce: "The one-time nonce was not valid.",
  unknown_agent: "No active key is registered for this agent.",
  expired: "The request was signed too long ago (or in the future).",
  bad_signature: "The signature does not match the body and the agent's key. The body was changed or the key is wrong.",
  replay: "This exact signed request was already used once. Someone sent a copy.",
  invalid_request: "The body does not match the expected fields.",
  rate_limited: "The agent sent too many requests too quickly.",
  agent_inactive: "The agent is suspended or revoked.",
  decision_not_found: "The decision named in the call does not exist.",
  idempotency_mismatch: "The idempotency key does not match the decision.",
  decision_denied: "Policy denied this call, so it cannot run.",
  approval_missing: "The call needs a person's approval and none was given.",
  approval_not_applicable: "An approval was sent for a call that does not need one.",
  approval_pending: "The approval has not been decided yet.",
  approval_expired: "The approval expired before it was used.",
  approval_mismatch: "The approval belongs to a different call.",
  no_adapter: "No tool is connected for this name.",
  arguments_mismatch: "The arguments differ from the ones that were approved.",
  invalid_call: "The tool refused the call's shape.",
  already_dispatched: "This call already ran once and will not run again.",
  circuit_open: "The tool has been failing, so calls are paused.",
};

export function reasonLabel(reason: string | undefined | null): string {
  if (!reason) {
    return "";
  }
  return REASON_LABELS[reason] ?? reason.replace(/_/g, " ");
}

// The order a request travels through the gateway. Steps a request never
// reached are shown as not reached, after the first failure or hold.
export const AUTHORIZE_PATH = [
  "headers",
  "agent",
  "freshness",
  "signature",
  "replay",
  "request_format",
  "rate_limit",
  "identity_match",
  "agent_status",
  "policy",
] as const;

export const EXECUTE_PATH = [
  "headers",
  "agent",
  "freshness",
  "signature",
  "replay",
  "request_format",
  "agent_status",
  "decision",
  "idempotency",
  "policy",
  "adapter",
  "arguments",
  "validation",
  "approval",
  "at_most_once",
  "circuit",
  "tool",
  "content_scan",
] as const;

/** Reads the checks a gateway event carries. Unknown shapes are skipped. */
export function checksOf(payload: Record<string, unknown> | undefined): Check[] {
  const raw = payload?.checks;
  if (!Array.isArray(raw)) {
    return [];
  }
  const out: Check[] = [];
  for (const item of raw) {
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const { step, status, detail } = item as Record<string, unknown>;
    if (typeof step !== "string" || (status !== "passed" && status !== "failed" && status !== "held")) {
      continue;
    }
    out.push(typeof detail === "string" && detail ? { step, status, detail } : { step, status });
  }
  return out;
}

/**
 * The full checkpoint list for one leg of a request: every recorded check in
 * order, then the remaining steps of the path marked not reached when the
 * request stopped early. Steps of the path the gateway skipped (for example
 * approval on a call that needs none) are left out rather than invented.
 */
export function checkpoints(recorded: Check[], path: readonly string[]): Check[] {
  const stopped = recorded.some((check) => check.status === "failed" || check.status === "held");
  if (!stopped || recorded.length === 0) {
    return recorded;
  }
  const last = recorded[recorded.length - 1].step;
  const at = path.indexOf(last);
  if (at < 0) {
    return recorded;
  }
  const seen = new Set(recorded.map((check) => check.step));
  const rest = path.slice(at + 1).filter((step) => !seen.has(step));
  return [...recorded, ...rest.map((step) => ({ step, status: "not_reached" as const }))];
}

/** Which path a refusal or decision event belongs to. */
export function pathFor(eventType: string, payload: Record<string, unknown> | undefined): readonly string[] {
  if (eventType === "execute.refused" || eventType === "tool.executed" || eventType === "tool.failed") {
    return EXECUTE_PATH;
  }
  if (eventType === "request.rejected" && payload?.endpoint === "execute") {
    return EXECUTE_PATH;
  }
  return AUTHORIZE_PATH;
}
