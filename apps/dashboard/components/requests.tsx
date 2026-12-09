"use client";

import { useQuery } from "@tanstack/react-query";
import { useMemo, type ReactNode } from "react";
import { describeError, getJson } from "../lib/api";
import {
  REFUSAL_TYPES,
  checkpoints,
  checksOf,
  eventLabel,
  pathFor,
  reasonLabel,
  stepLabel,
  type Check,
} from "../lib/journey";
import type { Agent, ChainLink, Journey, Page, SecurityEvent, SecurityEventDetail } from "../lib/types";
import { cn } from "../lib/utils";
import { Badge, Empty, Mono, Notice, Panel, shortId, when } from "./ui";

function agentName(agents: Agent[], id: string | null | undefined): string {
  if (!id) {
    return "unknown agent";
  }
  return agents.find((agent) => agent.id === id)?.name ?? shortId(id);
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

// ---------------------------------------------------------------------------
// Requests: one row per execution, newest first.

export function Requests({ agents, executionId }: { agents: Agent[]; executionId?: string }) {
  if (executionId) {
    return <JourneyView agents={agents} executionId={executionId} />;
  }
  return <RequestList agents={agents} />;
}

function RequestList({ agents }: { agents: Agent[] }) {
  const events = useQuery({
    queryKey: ["events", "requests"],
    queryFn: () => getJson<Page<SecurityEvent>>("/events?limit=200"),
    refetchInterval: 5000,
  });
  const rows = useMemo(() => {
    const byExecution = new Map<string, { id: string; agent: string | null | undefined; tool?: string; latest: SecurityEvent; outcome?: string; refused?: string }>();
    // Events arrive newest first, so the first one seen is the latest.
    for (const event of events.data?.items ?? []) {
      if (!event.execution_id) {
        continue;
      }
      const row = byExecution.get(event.execution_id) ?? { id: event.execution_id, agent: event.agent_id, latest: event };
      const payload = event.payload_redacted ?? {};
      row.tool = row.tool ?? text(payload.tool_name);
      if (event.event_type === "authorization.decided") {
        row.outcome = row.outcome ?? text(payload.outcome);
      }
      if ((REFUSAL_TYPES as readonly string[]).includes(event.event_type)) {
        row.refused = row.refused ?? text(payload.reason);
      }
      byExecution.set(event.execution_id, row);
    }
    return [...byExecution.values()];
  }, [events.data]);

  return (
    <Panel title="Requests" action={<span className="font-mono text-xs text-accent">refreshes every 5s</span>}>
      <p className="mb-4 max-w-3xl text-sm text-muted">
        Each row is one agent request. Open it to see every checkpoint it went through, the call as it was stored, the
        decision, and the result.
      </p>
      {events.isError ? <Notice>{describeError(events.error)}</Notice> : null}
      {events.isSuccess && rows.length === 0 ? <Empty>No requests yet.</Empty> : null}
      <table className={cn("w-full text-left text-sm", rows.length === 0 && "hidden")}>
        <thead className="text-xs uppercase tracking-[0.12em] text-muted">
          <tr>
            <th className="py-2 pr-3 font-normal">When</th>
            <th className="py-2 pr-3 font-normal">Agent</th>
            <th className="py-2 pr-3 font-normal">Tool</th>
            <th className="py-2 pr-3 font-normal">Latest step</th>
            <th className="py-2 font-normal">Outcome</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id} className="border-t border-line align-top">
              <td className="py-2 pr-3 text-xs text-muted">{when(row.latest.occurred_at)}</td>
              <td className="py-2 pr-3">{agentName(agents, row.agent)}</td>
              <td className="py-2 pr-3">
                <Mono>{row.tool ?? "—"}</Mono>
              </td>
              <td className="py-2 pr-3">
                <a className="text-accent hover:underline" href={`#requests/${row.id}`}>
                  {eventLabel(row.latest.event_type)}
                </a>
              </td>
              <td className="py-2">{row.refused ? <Badge value="refused" /> : row.outcome ? <Badge value={row.outcome} /> : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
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
  return (
    <div className="space-y-6">
      <a href="#requests" className="text-sm text-accent hover:underline">
        ← All requests
      </a>
      {journey.isError ? <Notice>{describeError(journey.error)}</Notice> : null}
      {journey.isPending ? <p className="text-sm text-muted">Loading…</p> : null}
      {data ? (
        <>
          <Panel title={`Request ${shortId(data.execution.id)}`} action={<Badge value={data.execution.status} />}>
            <Facts
              items={[
                ["Agent", data.execution.agent_name ?? agentName(agents, data.execution.agent_id)],
                ["Started", when(data.execution.started_at)],
                ["Ended", when(data.execution.ended_at)],
                ["Execution id", <Mono key="id">{data.execution.id}</Mono>],
              ]}
            />
          </Panel>

          {data.invocations.map((call) => (
            <Panel key={call.id} title={`The call: ${call.tool_name}`}>
              <Facts
                items={[
                  ["Operation", <Mono key="op">{call.operation}</Mono>],
                  ["Resource", <Mono key="res">{call.resource}</Mono>],
                  ["Requested", when(call.requested_at)],
                  ["Arguments hash", <Mono key="hash">{call.arguments_hash}</Mono>],
                ]}
              />
              <p className="mt-4 text-xs uppercase tracking-[0.12em] text-muted">Arguments, as stored</p>
              <Json value={call.arguments_redacted} />
              <p className="mt-2 max-w-3xl text-xs text-muted">
                Before anything is written, the gateway masks the value of every argument whose name looks secret
                (password, token, secret, api_key, private_key, authorization and similar). Masked values are never
                stored, so nobody can reveal them later. The hash above is of the
                original arguments, so you can still prove which exact call was made.
              </p>
              {call.decision ? (
                <div className="mt-4 rounded border border-line bg-ink p-3">
                  <p className="text-sm">
                    Decision <Badge value={call.decision.outcome} /> <span className="text-xs text-muted">risk {call.decision.risk_level}</span>
                  </p>
                  <p className="mt-1 text-sm text-muted">
                    {text(call.decision.explanation.matched_rule) ? (
                      <>
                        Rule: <Mono>{String(call.decision.explanation.matched_rule)}</Mono>.{" "}
                      </>
                    ) : null}
                    {text(call.decision.explanation.reason) ?? ""}
                  </p>
                </div>
              ) : null}
              {call.approval ? (
                <div className="mt-3 rounded border border-line bg-ink p-3 text-sm">
                  Approval <Badge value={call.approval.status} />
                  <span className="ml-2 text-xs text-muted">
                    {call.approval.decided_by ? `by ${call.approval.decided_by} at ${when(call.approval.decided_at)}` : `expires ${when(call.approval.expires_at)}`}
                    {call.approval.consumed_at ? `, used once at ${when(call.approval.consumed_at)}` : ""}
                  </span>
                  {call.approval.decision_reason ? <p className="mt-1 text-xs text-muted">“{call.approval.decision_reason}”</p> : null}
                </div>
              ) : null}
            </Panel>
          ))}

          <Panel title="What happened, step by step">
            {data.events.length === 0 ? <Empty>No events recorded for this request.</Empty> : null}
            <ol className="space-y-4">
              {data.events.map((event) => (
                <li key={event.id} className="rounded border border-line bg-ink p-3">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <p className="text-sm font-medium">{eventLabel(event.event_type)}</p>
                    <span className="text-xs text-muted">{when(event.occurred_at)}</span>
                  </div>
                  {text(event.payload_redacted.reason) && (REFUSAL_TYPES as readonly string[]).includes(event.event_type) ? (
                    <p className="mt-1 text-sm text-rose-300">{reasonLabel(String(event.payload_redacted.reason))}</p>
                  ) : null}
                  <Checkpoints checks={checkpoints(checksOf(event.payload_redacted), pathFor(event.event_type, event.payload_redacted))} />
                  <Raw payload={event.payload_redacted} audit={event.audit} type={event.event_type} />
                </li>
              ))}
            </ol>
          </Panel>

          {Object.keys(data.execution.metadata).length > 0 ? (
            <Panel title="Result and scan, as stored">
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

function RejectedList({ agents }: { agents: Agent[] }) {
  const events = useQuery({
    queryKey: ["events", "rejected"],
    queryFn: () => getJson<Page<SecurityEvent>>(`/events?limit=200&type=${REFUSAL_TYPES.join(",")}`),
    refetchInterval: 5000,
  });
  const items = events.data?.items ?? [];
  return (
    <Panel title="Rejected requests" action={<span className="font-mono text-xs text-accent">refreshes every 5s</span>}>
      <p className="mb-4 max-w-3xl text-sm text-muted">
        The caller gets a generic error so an attacker learns nothing. The exact reason is recorded here, in the audit
        chain. Requests from an agent id AgentShield does not know cannot be filed under your organization, so they are
        only in the gateway log.
      </p>
      {events.isError ? <Notice>{describeError(events.error)}</Notice> : null}
      {events.isSuccess && items.length === 0 ? <Empty>No rejected requests.</Empty> : null}
      <table className={cn("w-full text-left text-sm", items.length === 0 && "hidden")}>
        <thead className="text-xs uppercase tracking-[0.12em] text-muted">
          <tr>
            <th className="py-2 pr-3 font-normal">When</th>
            <th className="py-2 pr-3 font-normal">Agent</th>
            <th className="py-2 pr-3 font-normal">Where</th>
            <th className="py-2 pr-3 font-normal">Why it was refused</th>
            <th className="py-2 font-normal">Sent from</th>
          </tr>
        </thead>
        <tbody>
          {items.map((event) => {
            const payload = event.payload_redacted ?? {};
            return (
              <tr key={event.id} className="border-t border-line align-top">
                <td className="py-2 pr-3 text-xs text-muted">{when(event.occurred_at)}</td>
                <td className="py-2 pr-3">{agentName(agents, event.agent_id)}</td>
                <td className="py-2 pr-3">
                  <Mono>{text(payload.endpoint) ?? "—"}</Mono>
                </td>
                <td className="py-2 pr-3">
                  <a className="text-accent hover:underline" href={`#rejected/${event.id}`}>
                    {reasonLabel(text(payload.reason)) || eventLabel(event.event_type)}
                  </a>
                </td>
                <td className="py-2">
                  <Mono>{text(payload.remote_addr) ?? "—"}</Mono>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </Panel>
  );
}

function RejectionView({ agents, eventId }: { agents: Agent[]; eventId: string }) {
  const event = useQuery({
    queryKey: ["event", eventId],
    queryFn: () => getJson<SecurityEventDetail>(`/events/${eventId}`),
  });
  const data = event.data;
  const payload = data?.payload_redacted ?? {};
  return (
    <div className="space-y-6">
      <a href="#rejected" className="text-sm text-accent hover:underline">
        ← All rejected requests
      </a>
      {event.isError ? <Notice>{describeError(event.error)}</Notice> : null}
      {event.isPending ? <p className="text-sm text-muted">Loading…</p> : null}
      {data ? (
        <Panel title={eventLabel(data.event_type)} action={<Badge value="refused" />}>
          <p className="text-sm text-rose-300">{reasonLabel(text(payload.reason))}</p>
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
          <p className="mt-2 max-w-3xl text-xs text-muted">
            The refused body is not stored, only its hash, so a refused request cannot plant data in your records.
          </p>
          <p className="mt-4 text-xs uppercase tracking-[0.12em] text-muted">Checkpoints</p>
          <Checkpoints checks={checkpoints(checksOf(payload), pathFor(data.event_type, payload))} />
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
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Shared pieces.

const checkTones: Record<Check["status"], string> = {
  passed: "border-emerald-400/50 text-emerald-200",
  failed: "border-rose-400/70 bg-rose-400/10 text-rose-200",
  held: "border-amber-400/60 bg-amber-400/10 text-amber-200",
  not_reached: "border-dashed border-line text-muted",
};

const checkMarks: Record<Check["status"], string> = {
  passed: "✓",
  failed: "✕",
  held: "⏸",
  not_reached: "·",
};

export function Checkpoints({ checks }: { checks: Check[] }) {
  if (checks.length === 0) {
    return null;
  }
  return (
    <ol aria-label="Checkpoints" className="mt-3 flex flex-wrap gap-2">
      {checks.map((check, index) => (
        <li
          key={`${check.step}-${index}`}
          title={check.detail ? `${stepLabel(check.step)}: ${check.detail}` : stepLabel(check.step)}
          className={cn("rounded border px-2 py-1 text-xs", checkTones[check.status])}
        >
          <span aria-hidden className="mr-1 font-mono">
            {checkMarks[check.status]}
          </span>
          {stepLabel(check.step)}
          <span className="sr-only"> ({check.status.replace("_", " ")})</span>
          {check.detail && check.status !== "not_reached" ? <span className="block text-[11px] opacity-75">{check.detail}</span> : null}
        </li>
      ))}
    </ol>
  );
}

function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[180px_1fr]">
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
    <pre className="mt-2 max-h-80 overflow-auto rounded border border-line bg-ink p-3 font-mono text-xs text-slate-200">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

function Raw({ payload, audit, type }: { payload: Record<string, unknown>; audit: ChainLink | null; type: string }) {
  return (
    <details className="mt-3 text-xs">
      <summary className="cursor-pointer text-muted">
        Recorded data <Mono>{type}</Mono>
        {audit ? (
          <>
            {" "}· audit link #{audit.sequence} <Mono title={audit.event_hash}>{audit.event_hash.slice(0, 16)}…</Mono>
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
