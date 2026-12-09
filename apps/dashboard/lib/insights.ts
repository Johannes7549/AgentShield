// Small summaries the console draws from events it already has: trend lines,
// reason counts, the verdict of a request, and a check of the audit chain's
// links. Pure functions, so they are unit tested.

import { REFUSAL_TYPES } from "./journey";

export interface TimedEvent {
  event_type: string;
  occurred_at: string;
  payload_redacted?: Record<string, unknown>;
}

export type Verdict = "allowed" | "refused" | "held" | "info";

/** What one event means for the request it belongs to. */
export function verdictOf(event: TimedEvent): Verdict {
  if ((REFUSAL_TYPES as readonly string[]).includes(event.event_type) || event.event_type === "tool.failed") {
    return "refused";
  }
  if (event.event_type === "authorization.decided") {
    const outcome = event.payload_redacted?.outcome;
    if (outcome === "deny") {
      return "refused";
    }
    if (outcome === "require_approval") {
      return "held";
    }
    return "allowed";
  }
  if (event.event_type === "tool.executed") {
    return "allowed";
  }
  if (event.event_type.startsWith("alert.") || event.event_type === "content.flagged") {
    return "held";
  }
  return "info";
}

/**
 * The overall outcome of one request from all of its events: any refusal
 * wins, then a tool that ran, then a hold, then an allow decision.
 */
export function journeyVerdict(events: readonly TimedEvent[]): Verdict {
  const verdicts = events.map(verdictOf);
  if (verdicts.includes("refused")) {
    return "refused";
  }
  if (events.some((event) => event.event_type === "tool.executed")) {
    return "allowed";
  }
  if (verdicts.includes("held")) {
    return "held";
  }
  return verdicts.includes("allowed") ? "allowed" : "info";
}

/**
 * Counts events into equal buckets that end at `now`, oldest first. Events
 * outside the window or with a bad time are skipped.
 */
export function buckets(
  events: readonly TimedEvent[],
  now: number,
  count: number,
  spanMs: number,
  keep: (event: TimedEvent) => boolean = () => true,
): number[] {
  const out = new Array<number>(count).fill(0);
  const size = spanMs / count;
  const start = now - spanMs;
  for (const event of events) {
    if (!keep(event)) {
      continue;
    }
    const at = Date.parse(event.occurred_at);
    if (Number.isNaN(at) || at < start || at > now) {
      continue;
    }
    const index = Math.min(count - 1, Math.floor((at - start) / size));
    out[index] += 1;
  }
  return out;
}

export interface ReasonCount {
  reason: string;
  count: number;
}

/** How often each refusal reason appears, most common first, ties by name. */
export function reasonCounts(events: readonly TimedEvent[]): ReasonCount[] {
  const counts = new Map<string, number>();
  for (const event of events) {
    const reason = event.payload_redacted?.reason;
    const key = typeof reason === "string" && reason ? reason : event.event_type;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([reason, count]) => ({ reason, count }))
    .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
}

export interface Link {
  /** Postgres bigint, so the API may send it as a string. */
  sequence: number | string;
  prev_hash: string;
  event_hash: string;
}

/**
 * Checks that each listed link names the link before it. Returns the
 * sequences whose prev_hash does not match. Only neighbours that are both in
 * the list are compared, so a page of the chain can be checked on its own.
 */
export function brokenLinks(links: readonly Link[]): number[] {
  const bySequence = new Map(links.map((link) => [Number(link.sequence), link]));
  const broken: number[] = [];
  for (const [sequence, link] of bySequence) {
    const before = bySequence.get(sequence - 1);
    if (before && before.event_hash !== link.prev_hash) {
      broken.push(sequence);
    }
  }
  return broken.sort((a, b) => a - b);
}

/** "just now", "5 min ago", "3 h ago", "2 d ago". */
export function ago(value: string | null | undefined, now: number): string {
  if (!value) {
    return "—";
  }
  const at = Date.parse(value);
  if (Number.isNaN(at)) {
    return value;
  }
  const seconds = Math.max(0, Math.round((now - at) / 1000));
  if (seconds < 45) {
    return "just now";
  }
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) {
    return `${minutes} min ago`;
  }
  const hours = Math.round(minutes / 60);
  if (hours < 24) {
    return `${hours} h ago`;
  }
  return `${Math.round(hours / 24)} d ago`;
}
