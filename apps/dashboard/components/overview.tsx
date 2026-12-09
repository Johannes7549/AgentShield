"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import { brokenLinks, buckets, reasonCounts, verdictOf, type TimedEvent } from "../lib/insights";
import { REFUSAL_TYPES, eventLabel, reasonLabel } from "../lib/journey";
import { can } from "../lib/permissions";
import type { Agent, AuditLink, Incident, Page, Role, SecurityEvent } from "../lib/types";
import { cn } from "../lib/utils";
import { Icon, type IconName } from "./icons";
import { Reliability } from "./reliability";
import { Ago, Badge, Button, Empty, Mono, Notice, Panel, Skeleton, Sparkline, StatusDot, shortId, useNow } from "./ui";

/**
 * Keeps ["events"] current from the control plane's event stream. If the
 * stream cannot be opened or drops, it reports false and callers poll.
 */
export function useLiveEvents(enabled: boolean): boolean {
  const queryClient = useQueryClient();
  const [live, setLive] = useState(false);
  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") {
      return;
    }
    const source = new EventSource("/api/control/v1/events/stream");
    source.onopen = () => setLive(true);
    source.onmessage = (message) => {
      try {
        const page = JSON.parse(message.data) as Page<SecurityEvent>;
        if (Array.isArray(page.items)) {
          queryClient.setQueryData(["events"], page);
        }
      } catch {
        // A malformed frame is ignored. Polling covers the gap.
      }
    };
    source.onerror = () => {
      setLive(false);
      source.close();
    };
    return () => {
      source.close();
      setLive(false);
    };
  }, [enabled, queryClient]);
  return live;
}

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

const isRefusal = (event: TimedEvent) => verdictOf(event) === "refused";
// One allow decision per request, so a request that also ran is not counted twice.
const isAllowed = (event: TimedEvent) => event.event_type === "authorization.decided" && event.payload_redacted?.outcome === "allow";

function linkFor(event: SecurityEvent): string | undefined {
  if (event.execution_id) {
    return `#requests/${event.execution_id}`;
  }
  if ((REFUSAL_TYPES as readonly string[]).includes(event.event_type)) {
    return `#rejected/${event.id}`;
  }
  return undefined;
}

export function Overview({ agents, pendingApprovals, role }: { agents: Agent[]; pendingApprovals: number; role?: Role }) {
  const readsEvents = can(role, "events.read");
  const readsIncidents = can(role, "incidents.read");
  const decides = can(role, "approvals.decide");
  const live = useLiveEvents(readsEvents);
  const now = useNow(15_000);
  const events = useQuery({
    queryKey: ["events"],
    queryFn: () => getJson<Page<SecurityEvent>>("/events?limit=20"),
    enabled: readsEvents,
    refetchInterval: live ? false : 5000,
  });
  // A wider window for the trend lines and the blocked-reason counts.
  const history = useQuery({
    queryKey: ["events", "history"],
    queryFn: () => getJson<Page<SecurityEvent>>("/events?limit=200"),
    enabled: readsEvents,
    refetchInterval: 10000,
  });
  const incidents = useQuery({
    queryKey: ["incidents"],
    queryFn: () => getJson<Page<Incident>>("/incidents"),
    enabled: readsIncidents,
    refetchInterval: 10000,
  });
  const open = (incidents.data?.items ?? []).filter((item) => item.status === "open" || item.status === "investigating");
  const activeAgents = agents.filter((agent) => agent.status === "active").length;

  const stats = useMemo(() => {
    const items = history.data?.items ?? [];
    const inDay = (event: TimedEvent) => now - Date.parse(event.occurred_at) <= DAY;
    const inHour = (event: TimedEvent) => now - Date.parse(event.occurred_at) <= HOUR;
    return {
      blocked: items.filter((event) => isRefusal(event) && inDay(event)).length,
      blockedHour: items.filter((event) => isRefusal(event) && inHour(event)).length,
      blockedTrend: buckets(items, now, 24, DAY, isRefusal),
      allowed: items.filter((event) => isAllowed(event) && inDay(event)).length,
      allowedHour: items.filter((event) => isAllowed(event) && inHour(event)).length,
      allowedTrend: buckets(items, now, 24, DAY, isAllowed),
      reasons: reasonCounts(items.filter((event) => (REFUSAL_TYPES as readonly string[]).includes(event.event_type))).slice(0, 6),
    };
  }, [history.data, now]);

  return (
    <div className="space-y-6">
      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat
          icon="rejected"
          tone="bad"
          label="Blocked, last 24 h"
          value={readsEvents ? stats.blocked : "—"}
          delta={readsEvents && stats.blockedHour > 0 ? `+${stats.blockedHour} in the last hour` : "none in the last hour"}
          trend={readsEvents ? stats.blockedTrend : undefined}
          href="#rejected"
        />
        <Stat
          icon="check"
          tone="ok"
          label="Allowed, last 24 h"
          value={readsEvents ? stats.allowed : "—"}
          delta={`across ${activeAgents} active agent${activeAgents === 1 ? "" : "s"}`}
          trend={readsEvents ? stats.allowedTrend : undefined}
          href="#requests"
        />
        <Stat
          icon="approvals"
          tone="warn"
          label="Waiting for approval"
          value={decides ? pendingApprovals : "—"}
          delta={pendingApprovals > 0 ? "a person needs to decide" : "nothing waiting"}
          highlight={pendingApprovals > 0}
          href={decides ? "#approvals" : undefined}
        />
        <Stat
          icon="alerts"
          tone={open.length > 0 ? "bad" : "ok"}
          label="Open incidents"
          value={readsIncidents && !incidents.isError ? open.length : "—"}
          delta={open.length > 0 ? `${open.filter((item) => item.severity === "high" || item.severity === "critical").length} high or critical` : "all clear"}
          highlight={open.length > 0}
        />
      </section>

      {!readsEvents && !readsIncidents ? (
        <Empty icon="account">Your role does not read events or incidents. Use the sections on the left.</Empty>
      ) : null}

      <div className={readsEvents || readsIncidents ? "grid gap-6 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]" : "hidden"}>
        <Panel
          className={readsEvents ? undefined : "hidden"}
          title="Live activity"
          icon="zap"
          action={
            <span className={cn("inline-flex items-center gap-1.5 text-[11px] font-medium", live ? "text-accent" : "text-muted")}>
              <span className="relative flex h-1.5 w-1.5">
                {live ? <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-60" /> : null}
                <span className={cn("relative inline-flex h-1.5 w-1.5 rounded-full", live ? "bg-accent" : "bg-muted")} />
              </span>
              {live ? "Streaming" : "Polling every 5 s"}
            </span>
          }
        >
          {events.isError ? <Notice>{describeError(events.error)}</Notice> : null}
          {events.isPending ? <Skeleton rows={6} /> : null}
          {events.isSuccess && events.data.items.length === 0 ? <Empty icon="zap">No activity yet. Run an attack from the Test lab and watch it land here.</Empty> : null}
          <ul className="space-y-1.5">
            {(events.data?.items ?? []).slice(0, 12).map((event) => {
              const verdict = verdictOf(event);
              const href = linkFor(event);
              const reason = typeof event.payload_redacted?.reason === "string" ? event.payload_redacted.reason : undefined;
              const tool = typeof event.payload_redacted?.tool_name === "string" ? event.payload_redacted.tool_name : undefined;
              const agent = agents.find((item) => item.id === event.agent_id)?.name;
              const body = (
                <>
                  <StatusDot verdict={verdict} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm text-slate-100">
                      {eventLabel(event.event_type)}
                      {tool ? <span className="ml-2 font-mono text-xs text-slate-400">{tool}</span> : null}
                    </span>
                    <span className="block truncate text-xs text-muted">
                      {agent ?? (event.agent_id ? shortId(event.agent_id) : "console")}
                      {reason && verdict === "refused" ? <span className="text-rose-300/90"> · {reasonLabel(reason)}</span> : null}
                    </span>
                  </span>
                  <Ago value={event.occurred_at} />
                </>
              );
              return (
                <li key={event.id} className="animate-slide-in">
                  {href ? (
                    <a
                      href={href}
                      className={cn(
                        "flex items-center gap-3 rounded-lg border border-transparent px-3 py-2 transition-colors hover:border-line hover:bg-raised",
                        verdict === "refused" && "bg-bad/[0.04]",
                      )}
                    >
                      {body}
                    </a>
                  ) : (
                    <div className="flex items-center gap-3 px-3 py-2">{body}</div>
                  )}
                </li>
              );
            })}
          </ul>
        </Panel>

        <div className="space-y-6">
          <Panel title="Open incidents" icon="alerts" className={readsIncidents ? undefined : "hidden"}>
            {incidents.isError ? <Notice>{describeError(incidents.error)}</Notice> : null}
            {incidents.isPending ? <Skeleton rows={3} /> : null}
            {incidents.isSuccess && open.length === 0 ? <Empty icon="shield">No open incidents. All clear.</Empty> : null}
            <ul className="space-y-2">
              {open.slice(0, 6).map((incident) => (
                <li
                  key={incident.id}
                  className={cn(
                    "flex items-start justify-between gap-3 rounded-lg border border-line border-l-4 bg-ink/40 p-3",
                    incident.severity === "critical" || incident.severity === "high"
                      ? "border-l-bad"
                      : incident.severity === "medium"
                        ? "border-l-warn"
                        : "border-l-info",
                  )}
                >
                  <div className="min-w-0">
                    <p className="text-sm text-slate-100">{incident.title}</p>
                    <p className="mt-0.5 text-xs text-muted">
                      <Mono>{incident.detection_reason}</Mono>
                    </p>
                  </div>
                  <Badge value={incident.severity} />
                </li>
              ))}
            </ul>
          </Panel>

          <Panel title="Why requests were blocked" icon="rejected" className={readsEvents ? undefined : "hidden"}>
            {history.isSuccess && stats.reasons.length === 0 ? <Empty icon="shield">Nothing blocked yet.</Empty> : null}
            <ul className="space-y-3">
              {stats.reasons.map((item) => (
                <li key={item.reason}>
                  <div className="mb-1 flex justify-between gap-3 text-xs">
                    <span className="truncate text-slate-300" title={item.reason}>
                      {reasonLabel(item.reason).replace(/\..*$/, "") || eventLabel(item.reason)}
                    </span>
                    <span className="font-mono text-rose-200">{item.count}</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-ink">
                    <div
                      className="h-1.5 rounded-full bg-gradient-to-r from-bad/60 to-bad transition-[width] duration-500"
                      style={{ width: `${Math.round((item.count / stats.reasons[0].count) * 100)}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      </div>

      {can(role, "metrics.read") ? <Reliability /> : null}
    </div>
  );
}

export function Audit() {
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [checked, setChecked] = useState<{ at: number; broken: number[]; count: number } | null>(null);
  const audit = useQuery({ queryKey: ["audit"], queryFn: () => getJson<Page<AuditLink>>("/audit"), refetchInterval: 10000 });
  const exportHead = useMutation({
    mutationFn: () => sendJson<{ id?: string }>("POST", "/audit/exports", { destination: "dashboard-local-copy" }),
    onSuccess: () => {
      setMessage({ tone: "ok", text: "Head exported. The copy is stored outside the live head row." });
      void queryClient.invalidateQueries({ queryKey: ["audit"] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });
  const links = (audit.data?.items ?? []).slice(0, 25);
  const broken = new Set(checked?.broken ?? []);

  function verify(): void {
    setChecked({ at: Date.now(), broken: brokenLinks(links), count: links.length });
  }

  return (
    <div className="space-y-6">
      <section className="grid gap-4 md:grid-cols-[minmax(0,1fr)_auto] md:items-center">
        <p className="max-w-3xl text-sm text-muted">
          Every decision, approval, and execution appends a link whose hash covers the previous link. Rows cannot be
          updated or deleted, so editing any record would break every link after it.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button tone="accent" disabled={links.length === 0} onClick={verify}>
            <Icon name="shield" /> Check the links
          </Button>
          <Button disabled={exportHead.isPending} onClick={() => exportHead.mutate()}>
            <Icon name="copy" /> Export head copy
          </Button>
        </div>
      </section>

      {checked ? (
        <div
          role="status"
          className={cn(
            "flex animate-step-in items-center gap-3 rounded-xl border px-4 py-3 text-sm",
            checked.broken.length === 0 ? "border-ok/40 bg-ok/10 text-emerald-100" : "border-bad/50 bg-bad/10 text-rose-100",
          )}
        >
          <Icon name={checked.broken.length === 0 ? "check" : "cross"} className="h-5 w-5" strokeWidth={2.4} />
          {checked.broken.length === 0 ? (
            <span>
              <strong className="font-semibold">Intact.</strong> Each of the {checked.count} newest links names the hash of the
              one before it.
            </span>
          ) : (
            <span>
              <strong className="font-semibold">Broken at #{checked.broken.join(", #")}.</strong> These links do not name the
              hash of the link before them.
            </span>
          )}
        </div>
      ) : null}
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      <Panel title="Audit chain" icon="audit" action={<span className="text-xs text-muted">newest first</span>}>
        {audit.isError ? <Notice>{describeError(audit.error)}</Notice> : null}
        {audit.isPending ? <Skeleton rows={5} /> : null}
        {audit.isSuccess && links.length === 0 ? <Empty icon="audit">No audit links yet.</Empty> : null}
        <ol>
          {links.map((item, index) => {
            const bad = broken.has(Number(item.sequence));
            return (
              <li key={`${item.sequence}-${item.event_hash}`} className="animate-fade-in" style={{ animationDelay: `${Math.min(index, 12) * 30}ms` }}>
                {index > 0 ? (
                  <div aria-hidden className="ml-6 flex h-5 items-center">
                    <span className={cn("h-full w-0.5", bad || broken.has(Number(links[index - 1].sequence)) ? "bg-bad/60" : "bg-accent/30")} />
                  </div>
                ) : null}
                <div
                  className={cn(
                    "grid grid-cols-[auto_1fr] items-center gap-4 rounded-lg border bg-ink/40 px-4 py-3",
                    bad ? "border-bad/60" : "border-line",
                  )}
                >
                  <span
                    className={cn(
                      "grid h-10 w-10 place-items-center rounded-lg border font-mono text-xs",
                      bad ? "border-bad/60 text-rose-200" : "border-accent/30 bg-accent/10 text-accent",
                    )}
                  >
                    #{String(item.sequence)}
                  </span>
                  <span className="min-w-0 space-y-1 font-mono text-xs">
                    <span className="flex gap-2">
                      <span className="w-12 shrink-0 text-muted">hash</span>
                      <span className="truncate text-slate-200" title={item.event_hash}>
                        {item.event_hash}
                      </span>
                    </span>
                    <span className="flex gap-2">
                      <span className="w-12 shrink-0 text-muted">prev</span>
                      <span className={cn("truncate", bad ? "text-rose-300" : "text-slate-500")} title={item.prev_hash}>
                        {item.prev_hash}
                      </span>
                    </span>
                  </span>
                </div>
              </li>
            );
          })}
        </ol>
      </Panel>
    </div>
  );
}

const statTone = {
  bad: { icon: "bg-bad/15 text-rose-300", spark: "bad" as const },
  ok: { icon: "bg-ok/15 text-emerald-300", spark: "ok" as const },
  warn: { icon: "bg-warn/15 text-amber-300", spark: "warn" as const },
};

function Stat({
  icon,
  tone,
  label,
  value,
  delta,
  trend,
  highlight,
  href,
}: {
  icon: IconName;
  tone: keyof typeof statTone;
  label: string;
  value: number | string;
  delta: string;
  trend?: number[];
  highlight?: boolean;
  href?: string;
}) {
  const body = (
    <>
      <div className="flex items-start justify-between gap-3">
        <p className="text-xs font-medium text-muted">{label}</p>
        <span className={cn("grid h-8 w-8 place-items-center rounded-lg", statTone[tone].icon)}>
          <Icon name={icon} />
        </span>
      </div>
      <p className="mt-1 text-3xl font-semibold tracking-tight text-slate-50 tabular-nums">{value}</p>
      <p className="mt-1 text-xs text-muted">{delta}</p>
      <div className="mt-2 h-8">{trend ? <Sparkline values={trend} tone={statTone[tone].spark} /> : null}</div>
    </>
  );
  const className = cn(
    "block rounded-xl border bg-panel/90 p-4 shadow-card transition-colors",
    highlight ? (tone === "warn" ? "border-warn/50" : "border-bad/50") : "border-line",
    href && "hover:border-slate-500/60",
  );
  return href ? (
    <a href={href} className={className}>
      {body}
    </a>
  ) : (
    <article className={className}>{body}</article>
  );
}
