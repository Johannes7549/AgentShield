// What the Test lab scene draws at each moment of its replay. Pure, so the
// replay can be unit tested without a browser.

import type { Check } from "./journey";

export type GateState = "idle" | "scanning" | "passed" | "failed" | "held" | "not_reached";

/** Index of the check that stopped the request, or -1 if none did. */
export function stopIndex(checks: readonly Check[]): number {
  return checks.findIndex((check) => check.status === "failed" || check.status === "held");
}

/** The last gate the request reaches: the one that stopped it, or the last check. */
export function lastReached(checks: readonly Check[]): number {
  const stop = stopIndex(checks);
  return stop >= 0 ? stop : checks.length - 1;
}

/**
 * The state of gate `index` while the request is at gate `at` (-1 before it
 * enters). Gates ahead are idle, the current one is being scanned, and gates
 * behind show what the gateway recorded. Once the replay is done, every gate
 * shows its recorded result.
 */
export function gateState(checks: readonly Check[], index: number, at: number, done: boolean): GateState {
  const recorded = checks[index]?.status ?? "not_reached";
  if (done) {
    return recorded;
  }
  if (index < at) {
    return recorded;
  }
  if (index === at) {
    return "scanning";
  }
  return "idle";
}

/** Horizontal position of a gate, in percent of the stage, with margins. */
export function gateX(index: number, count: number): number {
  if (count <= 1) {
    return 50;
  }
  return 8 + (index * 84) / (count - 1);
}

/**
 * Whether a lab run was stopped: any step the gateway refused (4xx or 5xx)
 * or a policy decision of deny, which comes back as 200 with outcome deny.
 */
export function runWasBlocked(steps: readonly { http_status: number; outcome: string }[]): boolean {
  return steps.some((step) => step.http_status >= 400 || step.outcome === "deny");
}

export type Outcome = "blocked" | "held" | "allowed";

export function outcomeOf(checks: readonly Check[]): Outcome {
  const stop = stopIndex(checks);
  if (stop < 0) {
    return "allowed";
  }
  return checks[stop].status === "held" ? "held" : "blocked";
}
