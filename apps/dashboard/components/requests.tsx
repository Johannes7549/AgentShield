"use client";

import { useQuery } from "@tanstack/react-query";
import { useMemo, useState, type ReactNode } from "react";
import { describeError, getJson } from "../lib/api";
import { journeyVerdict, reasonCounts, verdictOf, type Verdict } from "../lib/insights";
import { EXECUTE_PATH, REFUSAL_TYPES, checkpoints, checksOf, eventLabel, pathFor, reasonLabel } from "../lib/journey";
import type { Agent, ChainLink, Journey, Page, SecurityEvent, SecurityEventDetail } from "../lib/types";
import { cn } from "../lib/utils";
import { Icon } from "./icons";
import { Pipeline, PipelineVerdict } from "./pipeline";
import { Ago, Badge, Empty, Mono, Notice, Panel, Skeleton, StatusDot, shortId, when } from "./ui";

function agentName(agents: Agent[], id: string | null | undefined): string {
  if (!id) {
    return "unknown agent";
  }
  return agents.find((agent) => agent.id === id)?.name ?? shortId(id);
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

const isRefusal = (type: string) => (REFUSAL_TYPES as readonly string[]).includes(type);

const VERDICT_WORDS: Record<Verdict, string> = {
  allowed: "Allowed",
  refused: "Refused",
  held: "Waiting for approval",
  info: "Recorded",
};

const VERDICT_BADGE: Record<Verdict, string> = {
  allowed: "allowed",
  refused: "refused",
  held: "held",
  info: "recorded",
};

function Live() {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-accent/30 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium text-accent">
      <span className="relative flex h-1.5 w-1.5">
        <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-60" />
        <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-accent" />
      </span>
      Live
    </span>
  );
}

function Chip({
  active,
  onClick,
  tone = "default",
  children,
}: {
  active: boolean;
  onClick: () => void;
  tone?: "default" | "bad" | "ok" | "warn";
  children: ReactNode;
}) {
  const on = {
    default: "border-accent/60 bg-accent/15 text-accent",
    bad: "border-bad/60 bg-bad/15 text-rose-200",
    ok: "border-ok/60 bg-ok/15 text-emerald-200",
    warn: "border-warn/60 bg-warn/15 text-amber-200",
  }[tone];
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent",
        active ? on : "border-line bg-raised text-slate-300 hover:border-slate-500/60",
      )}
    >
      {children}
    </button>
  );
}

function Count({ value }: { value: number }) {
  return <span className="rounded-full bg-black/30 px-1.5 font-mono text-[10px]">{value}</span>;
}

// ---------------------------------------------------------------------------
// Requests: one row per execution, newest first.

export function Requests({ agents, executionId }: { agents: Agent[]; executionId?: string }) {
  if (executionId) {
    return <JourneyView agents={agents} executionId={executionId} />;
  }
  return <RequestList agents={agents} />;
}

interface RequestRow {
  id: string;
  agent: string | null | undefined;
  tool?: string;
  latest: SecurityEvent;
  events: SecurityEvent[];
  reason?: string;
  verdict: Verdict;
}

function RequestList({ agents }: { agents: Agent[] }) {
  const [filter, setFilter] = useState<Verdict | "all">("all");
  const events = useQuery({
    queryKey: ["events", "requests"],
    queryFn: () => getJson<Page<SecurityEvent>>("/events?limit=200"),
    refetchInterval: 5000,
  });
  const rows = useMemo(() => {
    const byExecution = new Map<string, RequestRow>();
    // Events arrive newest first, so the first one seen is the latest.
    for (const event of events.data?.items ?? []) {
      if (!event.execution_id) {
        continue;
      }
      const row = byExecution.get(event.execution_id) ?? {
        id: event.execution_id,
        agent: event.agent_id,
        latest: event,
        events: [],
        verdict: "info" as Verdict,
      };
      const payload = event.payload_redacted ?? {};
      row.tool = row.tool ?? text(payload.tool_name);
      row.events.push(event);
      if (isRefusal(event.event_type)) {
        row.reason = row.reason ?? text(payload.reason);
      } else if (event.event_type === "authorization.decided" && payload.outcome === "deny") {
        row.reason = row.reason ?? "decision_denied";
      }
      byExecution.set(event.execution_id, row);
    }
    return [...byExecution.values()].map((row) => ({ ...row, verdict: journeyVerdict(row.events) }));
  }, [events.data]);
  const count = (verdict: Verdict) => rows.filter((row) => row.verdict === verdict).length;
  const shown = filter === "all" ? rows : rows.filter((row) => row.verdict === filter);

  return (
    <Panel title="Requests" icon="requests" action={<Live />}>
      <p className="mb-4 max-w-3xl text-sm text-muted">
        Each row is one agent request. Open it to watch it travel through every checkpoint, with the call, the decision,
        and the result as stored.
      </p>
      {rows.length > 0 ? (
        <div className="mb-4 flex flex-wrap gap-2">
          <Chip active={filter === "all"} onClick={() => setFilter("all")}>
            All <Count value={rows.length} />
          </Chip>
          <Chip tone="ok" active={filter === "allowed"} onClick={() => setFilter("allowed")}>
            <StatusDot verdict="allowed" /> Allowed <Count value={count("allowed")} />
          </Chip>
          <Chip tone="bad" active={filter === "refused"} onClick={() => setFilter("refused")}>
            <StatusDot verdict="refused" /> Refused <Count value={count("refused")} />
          </Chip>
          <Chip tone="warn" active={filter === "held"} onClick={() => setFilter("held")}>
            <StatusDot verdict="held" /> Waiting <Count value={count("held")} />
          </Chip>
        </div>
      ) : null}
      {events.isError ? <Notice>{describeError(events.error)}</Notice> : null}
      {events.isPending ? <Skeleton rows={5} /> : null}
      {events.isSuccess && rows.length === 0 ? <Empty icon="requests">No requests yet. Run one from the Test lab to see it here.</Empty> : null}
      {rows.length > 0 && shown.length === 0 ? <Empty icon="check">Nothing matches this filter.</Empty> : null}
      <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line">
        {shown.map((row) => (
          <li key={row.id} className="animate-fade-in">
            <a
              href={`#requests/${row.id}`}
              className="grid grid-cols-[auto_1fr_auto] items-center gap-x-4 gap-y-1 bg-ink/40 px-4 py-3 transition-colors hover:bg-raised sm:grid-cols-[auto_minmax(0,1.2fr)_minmax(0,1fr)_auto_auto]"
            >
              <StatusDot verdict={row.verdict} />
              <span className="min-w-0">
                <span className="block truncate font-mono text-sm text-slate-100">{row.tool ?? "unknown tool"}</span>
                <span className="block truncate text-xs text-muted">{agentName(agents, row.agent)}</span>
              </span>
              <span className="hidden min-w-0 truncate text-xs text-slate-400 sm:block">
                {row.reason ? reasonLabel(row.reason) : eventLabel(row.latest.event_type)}
              </span>
              <span className="hidden sm:block">
                <Badge value={VERDICT_BADGE[row.verdict]} />
              </span>
              <span className="flex items-center gap-2">
                <Ago value={row.latest.occurred_at} />
                <Icon name="arrow-right" className="h-3.5 w-3.5 text-slate-500" />
              </span>
            </a>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function JourneyView({ agents, executionId }: { agents: Agent[]; executionId: string }) {
  const journey = useQuery({
    queryKey: ["journey", executionId],
    queryFn: () => getJson<Journey>(`/journeys/${executionId}`),
    refetchInterval: 5000,
  });
  const data = journey.data;
  const legs = (data?.events ?? [])
    .map((event) => ({ event, checks: checkpoints(checksOf(event.payload_redacted), pathFor(event.event_type, event.payload_redacted)) }))
    .filter((leg) => leg.checks.length > 0);
  const verdict = data ? journeyVerdict(data.events) : "info";
  const toolFailed = data?.events.some((event) => event.event_type === "tool.failed") && verdict === "refused" && !data?.events.some((event) => isRefusal(event.event_type));
  const call = data?.invocations[0];

  return (
    <div className="space-y-6">
      <BackLink href="#requests">All requests</BackLink>
      {journey.isError ? <Notice>{describeError(journey.error)}</Notice> : null}
      {journey.isPending ? <Skeleton rows={6} /> : null}
      {data ? (
        <>
          <Hero
            verdict={verdict}
            title={toolFailed ? "Tool failed" : VERDICT_WORDS[verdict]}
            subtitle={
              <>
                <span className="font-mono text-slate-200">{call?.tool_name ?? "request"}</span>
                {" by "}
                <span className="text-slate-200">{data.execution.agent_name ?? agentName(agents, data.execution.agent_id)}</span>
              </>
            }
            facts={[
              ["Started", <Ago key="s" value={data.execution.started_at} />],
              ["Status", <Badge key="st" value={data.execution.status} />],
              ["Request", <Mono key="id" title={data.execution.id}>{shortId(data.execution.id)}</Mono>],
            ]}
          />

          <Panel title="The journey" icon="shield">
            <p className="mb-4 max-w-3xl text-sm text-muted">
              Every check the gateway ran, in order. A request has to pass each one to move on. Hover a step for detail.
            </p>
            {legs.length === 0 ? <Empty icon="requests">No checkpoints were recorded for this request.</Empty> : null}
            <div className="space-y-6">
              {legs.map(({ event, checks }) => {
                const execute = pathFor(event.event_type, event.payload_redacted) === EXECUTE_PATH;
                return (
                  <div key={event.id} className="rounded-lg border border-line bg-ink/40 p-4">
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                      <p className="flex items-center gap-2 text-sm font-semibold">
                        <span className="grid h-6 w-6 place-items-center rounded-md bg-raised text-[11px] text-accent">{execute ? "2" : "1"}</span>
                        {execute ? "Run the tool" : "Decide whether it may run"}
                      </p>
                      <Ago value={event.occurred_at} />
                    </div>
                    <PipelineVerdict checks={checks} reason={isRefusal(event.event_type) ? text(event.payload_redacted.reason) : undefined} />
                    <Pipeline checks={checks} />
                  </div>
                );
              })}
            </div>
          </Panel>

          {data.invocations.map((invocation) => (
            <Panel key={invocation.id} title={`The call: ${invocation.tool_name}`} icon="requests">
              <Facts
                items={[
                  ["Operation", <Mono key="op">{invocation.operation}</Mono>],
                  ["Resource", <Mono key="res">{invocation.resource}</Mono>],
                  ["Requested", when(invocation.requested_at)],
                  ["Arguments hash", <Mono key="hash">{invocation.arguments_hash}</Mono>],
                ]}
              />
              <p className="mt-5 text-xs uppercase tracking-[0.12em] text-muted">Arguments, as stored</p>
              <Json value={invocation.arguments_redacted} />
              <p className="mt-2 flex max-w-3xl gap-2 text-xs text-muted">
                <Icon name="lock" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                <span>
                  Before anything is written, the gateway masks the value of every argument whose name looks secret
                  (password, token, secret, api_key, private_key, authorization and similar). Masked values are never
                  stored, so nobody can reveal them later. The hash above is of the original arguments, so you can still
                  prove which exact call was made.
                </span>
              </p>
              <div className="mt-4 grid gap-3 md:grid-cols-2">
                {invocation.decision ? (
                  <div className="rounded-lg border border-line bg-ink/40 p-4">
                    <p className="text-xs uppercase tracking-[0.12em] text-muted">Policy decision</p>
                    <p className="mt-2 flex flex-wrap items-center gap-2 text-sm">
                      <Badge value={invocation.decision.outcome} />
                      <Badge value={invocation.decision.risk_level} />
                      <span className="text-xs text-muted">risk</span>
                    </p>
                    <p className="mt-2 text-sm text-slate-300">
                      {text(invocation.decision.explanation.matched_rule) ? (
                        <>
                          Rule <Mono>{String(invocation.decision.explanation.matched_rule)}</Mono>.{" "}
                        </>
                      ) : null}
                      {text(invocation.decision.explanation.reason) ?? ""}
                    </p>
                  </div>
                ) : null}
                {invocation.approval ? (
                  <div className="rounded-lg border border-line bg-ink/40 p-4 text-sm">
                    <p className="text-xs uppercase tracking-[0.12em] text-muted">Human approval</p>
                    <p className="mt-2">
                      <Badge value={invocation.approval.status} />
                    </p>
                    <p className="mt-2 text-xs text-muted">
                      {invocation.approval.decided_by
                        ? `By ${invocation.approval.decided_by} at ${when(invocation.approval.decided_at)}`
                        : `Expires ${when(invocation.approval.expires_at)}`}
                      {invocation.approval.consumed_at ? `, used once at ${when(invocation.approval.consumed_at)}` : ""}
                    </p>
                    {invocation.approval.decision_reason ? (
                      <p className="mt-2 border-l-2 border-line pl-3 text-xs italic text-slate-300">{invocation.approval.decision_reason}</p>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </Panel>
          ))}

          <Panel title="Timeline" icon="clock">
            {data.events.length === 0 ? <Empty icon="clock">No events recorded for this request.</Empty> : null}
            <ol className="relative space-y-4 border-l border-line pl-6">
              {data.events.map((event) => (
                <li key={event.id} className="relative">
                  <StatusDot verdict={verdictOf(event)} className="absolute -left-[29px] top-1.5 h-2.5 w-2.5 ring-4 ring-panel" />
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <p className="text-sm font-medium">{eventLabel(event.event_type)}</p>
                    <Ago value={event.occurred_at} />
                  </div>
                  {text(event.payload_redacted.reason) && isRefusal(event.event_type) ? (
                    <p className="mt-1 text-sm text-rose-300">{reasonLabel(String(event.payload_redacted.reason))}</p>
                  ) : null}
                  <Raw payload={event.payload_redacted} audit={event.audit} type={event.event_type} />
                </li>
              ))}
            </ol>
          </Panel>

          {Object.keys(data.execution.metadata).length > 0 ? (
            <Panel title="Result and scan, as stored" icon="policies">
              <Json value={data.execution.metadata} />
            </Panel>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Rejected: refusals the caller only saw as a generic error.

export function Rejected({ agents, eventId }: { agents: Agent[]; eventId?: string }) {
  if (eventId) {
    return <RejectionView agents={agents} eventId={eventId} />;
  }
  return <RejectedList agents={agents} />;
}

function reasonOf(event: SecurityEvent): string {
  return text(event.payload_redacted?.reason) ?? event.event_type;
}

function RejectedList({ agents }: { agents: Agent[] }) {
  const [reason, setReason] = useState<string | null>(null);
  const events = useQuery({
    queryKey: ["events", "rejected"],
    queryFn: () => getJson<Page<SecurityEvent>>(`/events?limit=200&type=${REFUSAL_TYPES.join(",")}`),
    refetchInterval: 5000,
  });
  const items = events.data?.items ?? [];
  const reasons = useMemo(() => reasonCounts(items), [items]);
  const shown = reason ? items.filter((event) => reasonOf(event) === reason) : items;
  return (
    <div className="space-y-6">
      {reasons.length > 0 ? (
        <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {reasons.slice(0, 4).map((item) => (
            <button
              key={item.reason}
              type="button"
              onClick={() => setReason(reason === item.reason ? null : item.reason)}
              aria-pressed={reason === item.reason}
              className={cn(
                "rounded-xl border bg-panel/90 p-4 text-left shadow-card transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent",
                reason === item.reason ? "border-bad/60 bg-bad/10" : "border-line hover:border-bad/40",
              )}
            >
              <p className="font-mono text-3xl font-semibold text-rose-200">{item.count}</p>
              <p className="mt-1 line-clamp-2 text-sm text-slate-300" title={reasonLabel(item.reason)}>
                {reasonLabel(item.reason).replace(/\..*$/, "") || eventLabel(item.reason)}
              </p>
              <p className="mt-2 font-mono text-[10px] uppercase tracking-[0.12em] text-slate-500">{item.reason}</p>
            </button>
          ))}
        </section>
      ) : null}
      <Panel title="Rejected requests" icon="rejected" action={<Live />}>
        <p className="mb-4 max-w-3xl text-sm text-muted">
          The caller gets a generic error so an attacker learns nothing. The exact reason is recorded here, in the audit
          chain. Requests from an agent id AgentShield does not know cannot be filed under your organization, so they are
          only in the gateway log.
        </p>
        {reasons.length > 0 ? (
          <div className="mb-4 flex flex-wrap gap-2">
            <Chip active={reason === null} onClick={() => setReason(null)}>
              All <Count value={items.length} />
            </Chip>
            {reasons.map((item) => (
              <Chip key={item.reason} tone="bad" active={reason === item.reason} onClick={() => setReason(reason === item.reason ? null : item.reason)}>
                {item.reason.replace(/[._]/g, " ")} <Count value={item.count} />
              </Chip>
            ))}
          </div>
        ) : null}
        {events.isError ? <Notice>{describeError(events.error)}</Notice> : null}
        {events.isPending ? <Skeleton rows={5} /> : null}
        {events.isSuccess && items.length === 0 ? <Empty icon="shield">Nothing has been refused. Try an attack in the Test lab.</Empty> : null}
        <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line">
          {shown.map((event) => {
            const payload = event.payload_redacted ?? {};
            return (
              <li key={event.id} className="animate-fade-in">
                <a
                  href={`#rejected/${event.id}`}
                  className="grid grid-cols-[auto_1fr_auto] items-start gap-x-4 border-l-2 border-bad/60 bg-ink/40 px-4 py-3 transition-colors hover:bg-raised"
                >
                  <Icon name="ban" className="mt-0.5 h-4 w-4 text-bad" />
                  <span className="min-w-0">
                    <span className="block text-sm text-slate-100">{reasonLabel(text(payload.reason)) || eventLabel(event.event_type)}</span>
                    <span className="mt-0.5 block truncate text-xs text-muted">
                      {agentName(agents, event.agent_id)} · <span className="font-mono">{text(payload.endpoint) ?? "—"}</span> · from{" "}
                      <span className="font-mono">{text(payload.remote_addr) ?? "—"}</span>
                    </span>
                  </span>
                  <Ago value={event.occurred_at} />
                </a>
              </li>
            );
          })}
        </ul>
      </Panel>
    </div>
  );
}

function RejectionView({ agents, eventId }: { agents: Agent[]; eventId: string }) {
  const event = useQuery({
    queryKey: ["event", eventId],
    queryFn: () => getJson<SecurityEventDetail>(`/events/${eventId}`),
  });
  const data = event.data;
  const payload = data?.payload_redacted ?? {};
  const checks = data ? checkpoints(checksOf(payload), pathFor(data.event_type, payload)) : [];
  return (
    <div className="space-y-6">
      <BackLink href="#rejected">All rejected requests</BackLink>
      {event.isError ? <Notice>{describeError(event.error)}</Notice> : null}
      {event.isPending ? <Skeleton rows={5} /> : null}
      {data ? (
        <>
          <Hero
            verdict="refused"
            title="Refused"
            subtitle={<span className="text-slate-200">{reasonLabel(text(payload.reason)) || eventLabel(data.event_type)}</span>}
            facts={[
              ["When", <Ago key="w" value={data.occurred_at} />],
              ["Agent", agentName(agents, data.agent_id)],
              ["Caller saw", <Mono key="code">{`${text(payload.status) ?? "?"} ${text(payload.code) ?? ""}`}</Mono>],
            ]}
          />
          <Panel title="Where it was stopped" icon="shield">
            <PipelineVerdict checks={checks} reason={text(payload.reason)} />
            <Pipeline checks={checks} />
          </Panel>
          <Panel title="What was recorded" icon="audit">
            <Facts
              items={[
                ["When", when(data.occurred_at)],
                ["Agent", agentName(agents, data.agent_id)],
                ["Endpoint", <Mono key="ep">{text(payload.endpoint) ?? "—"}</Mono>],
                ["Recorded reason", <Mono key="reason">{text(payload.reason) ?? "—"}</Mono>],
                ["What the caller saw", <Mono key="code">{`${text(payload.status) ?? "?"} ${text(payload.code) ?? ""}`}</Mono>],
                ["Sent from", <Mono key="ip">{text(payload.remote_addr) ?? "—"}</Mono>],
                ["Body SHA-256", <Mono key="sha">{text(payload.body_sha256) ?? "—"}</Mono>],
              ]}
            />
            <p className="mt-3 flex max-w-3xl gap-2 text-xs text-muted">
              <Icon name="lock" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              The refused body is not stored, only its hash, so a refused request cannot plant data in your records.
            </p>
            {data.execution_id ? (
              <p className="mt-4 text-sm">
                Part of request{" "}
                <a className="text-accent hover:underline" href={`#requests/${data.execution_id}`}>
                  {shortId(data.execution_id)}
                </a>
                .
              </p>
            ) : null}
            <Raw payload={payload} audit={data.audit} type={data.event_type} />
          </Panel>
        </>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Shared pieces.

const heroTone: Record<Verdict, string> = {
  allowed: "border-ok/30 from-ok/15",
  refused: "border-bad/40 from-bad/20",
  held: "border-warn/40 from-warn/15",
  info: "border-line from-info/10",
};

const heroIcon = { allowed: "check", refused: "ban", held: "pause", info: "dot" } as const;
const heroIconTone: Record<Verdict, string> = {
  allowed: "bg-ok/20 text-emerald-200",
  refused: "bg-bad/20 text-rose-200",
  held: "bg-warn/20 text-amber-200",
  info: "bg-info/20 text-sky-200",
};

function Hero({
  verdict,
  title,
  subtitle,
  facts,
}: {
  verdict: Verdict;
  title: string;
  subtitle: ReactNode;
  facts: [string, ReactNode][];
}) {
  return (
    <section className={cn("animate-fade-in rounded-xl border bg-gradient-to-br to-panel p-6 shadow-card", heroTone[verdict])}>
      <div className="flex flex-wrap items-center gap-5">
        <span className={cn("grid h-14 w-14 shrink-0 place-items-center rounded-2xl", heroIconTone[verdict])}>
          <Icon name={heroIcon[verdict]} className="h-7 w-7" strokeWidth={2.4} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-2xl font-semibold tracking-tight">{title}</p>
          <p className="mt-1 text-sm text-muted">{subtitle}</p>
        </div>
        <dl className="flex flex-wrap gap-6">
          {facts.map(([label, value]) => (
            <div key={label}>
              <dt className="text-[10px] uppercase tracking-[0.14em] text-muted">{label}</dt>
              <dd className="mt-1 text-sm">{value}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

function BackLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} className="inline-flex items-center gap-1.5 text-sm text-muted transition-colors hover:text-accent">
      <Icon name="arrow-left" className="h-3.5 w-3.5" />
      {children}
    </a>
  );
}

function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-6 gap-y-2.5 text-sm sm:grid-cols-[180px_1fr]">
      {items.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-xs uppercase tracking-[0.12em] text-muted">{label}</dt>
          <dd className="break-all">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Json({ value }: { value: unknown }) {
  return (
    <pre className="mt-2 max-h-80 overflow-auto rounded-lg border border-line bg-ink/80 p-4 font-mono text-xs leading-relaxed text-slate-200">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

function Raw({ payload, audit, type }: { payload: Record<string, unknown>; audit: ChainLink | null; type: string }) {
  return (
    <details className="group mt-3 text-xs">
      <summary className="cursor-pointer select-none text-muted hover:text-slate-300">
        Recorded data <Mono>{type}</Mono>
        {audit ? (
          <>
            {" "}· <Icon name="link" className="inline h-3 w-3 text-accent" /> audit link #{audit.sequence}{" "}
            <Mono title={audit.event_hash}>{audit.event_hash.slice(0, 16)}…</Mono>
          </>
        ) : null}
      </summary>
      <Json value={payload} />
      {audit ? (
        <p className="mt-2 text-muted">
          Chained to the previous link <Mono title={audit.prev_hash}>{audit.prev_hash.slice(0, 16)}…</Mono>. Changing this
          record would break every hash after it.
        </p>
      ) : null}
    </details>
  );
}
