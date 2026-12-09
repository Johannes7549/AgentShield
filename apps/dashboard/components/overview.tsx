"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import { eventLabel } from "../lib/journey";
import { can } from "../lib/permissions";
import type { Agent, AuditLink, Incident, Page, Role, SecurityEvent } from "../lib/types";
import { Reliability } from "./reliability";
import { Badge, Button, Empty, Mono, Notice, Panel, when } from "./ui";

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

export function Overview({ agents, pendingApprovals, role }: { agents: Agent[]; pendingApprovals: number; role?: Role }) {
  const readsEvents = can(role, "events.read");
  const readsIncidents = can(role, "incidents.read");
  const live = useLiveEvents(readsEvents);
  const events = useQuery({
    queryKey: ["events"],
    queryFn: () => getJson<Page<SecurityEvent>>("/events?limit=20"),
    enabled: readsEvents,
    refetchInterval: live ? false : 5000,
  });
  const incidents = useQuery({
    queryKey: ["incidents"],
    queryFn: () => getJson<Page<Incident>>("/incidents"),
    enabled: readsIncidents,
    refetchInterval: 10000,
  });
  const open = (incidents.data?.items ?? []).filter((item) => item.status === "open" || item.status === "investigating");

  const bars = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of events.data?.items ?? []) {
      counts.set(item.event_type, (counts.get(item.event_type) ?? 0) + 1);
    }
    const max = Math.max(1, ...counts.values());
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([name, value]) => ({ name, value, width: `${Math.round((value / max) * 100)}%` }));
  }, [events.data]);

  return (
    <div className="space-y-6">
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Active agents" value={agents.filter((agent) => agent.status === "active").length} />
        <Stat
          label="Waiting for approval"
          value={can(role, "approvals.decide") ? pendingApprovals : "—"}
          highlight={pendingApprovals > 0}
        />
        <Stat label="Open incidents" value={readsIncidents && !incidents.isError ? open.length : "—"} highlight={open.length > 0} />
        <Stat label="Recent events" value={readsEvents ? (events.data?.items.length ?? 0) : "—"} />
      </section>

      {!readsEvents && !readsIncidents ? (
        <p className="text-sm text-muted">Your role does not read events or incidents. Use the sections on the left.</p>
      ) : null}

      <div className={readsEvents || readsIncidents ? "grid gap-6 lg:grid-cols-2" : "hidden"}>
        <Panel
          className={readsEvents ? undefined : "hidden"}
          title="Event mix"
          action={<span className="font-mono text-xs text-accent">{live ? "streaming" : "polling every 5s"}</span>}
        >
          {events.isError ? <Notice>{describeError(events.error)}</Notice> : null}
          {events.isSuccess && bars.length === 0 ? <Empty>No events yet.</Empty> : null}
          <div className="space-y-3">
            {bars.map((bar) => (
              <div key={bar.name}>
                <div className="mb-1 flex justify-between text-xs text-muted">
                  <span title={bar.name}>{eventLabel(bar.name)}</span>
                  <span>{bar.value}</span>
                </div>
                <div className="h-2 rounded bg-ink">
                  <div className="h-2 rounded bg-accent" style={{ width: bar.width }} />
                </div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Open incidents" className={readsIncidents ? undefined : "hidden"}>
          {incidents.isError ? <Notice>{describeError(incidents.error)}</Notice> : null}
          {incidents.isSuccess && open.length === 0 ? <Empty>No open incidents.</Empty> : null}
          <ul className="space-y-2">
            {open.slice(0, 8).map((incident) => (
              <li key={incident.id} className="flex items-start justify-between gap-3 rounded border border-line bg-ink p-3">
                <div>
                  <p className="text-sm">{incident.title}</p>
                  <p className="text-xs text-muted">
                    <Mono>{incident.detection_reason}</Mono>
                  </p>
                </div>
                <Badge value={incident.severity} />
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      {can(role, "metrics.read") ? <Reliability /> : null}

      <Panel title="Latest events" className={readsEvents ? undefined : "hidden"}>
        {events.isSuccess && events.data.items.length === 0 ? <Empty>No events yet.</Empty> : null}
        <ul className="divide-y divide-line">
          {(events.data?.items ?? []).slice(0, 10).map((event) => (
            <li key={event.id} className="flex justify-between gap-3 py-2 text-sm">
              {event.execution_id ? (
                <a className="text-accent hover:underline" href={`#requests/${event.execution_id}`}>
                  {eventLabel(event.event_type)}
                </a>
              ) : event.event_type === "request.rejected" || event.event_type === "execute.refused" ? (
                <a className="text-accent hover:underline" href={`#rejected/${event.id}`}>
                  {eventLabel(event.event_type)}
                </a>
              ) : (
                <span title={event.event_type}>{eventLabel(event.event_type)}</span>
              )}
              <span className="text-xs text-muted">{when(event.occurred_at)}</span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}

export function Audit() {
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const audit = useQuery({ queryKey: ["audit"], queryFn: () => getJson<Page<AuditLink>>("/audit"), refetchInterval: 10000 });
  const exportHead = useMutation({
    mutationFn: () => sendJson<{ id?: string }>("POST", "/audit/exports", { destination: "dashboard-local-copy" }),
    onSuccess: () => {
      setMessage({ tone: "ok", text: "Head exported. The copy is stored outside the live head row." });
      void queryClient.invalidateQueries({ queryKey: ["audit"] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });
  return (
    <Panel
      title="Audit chain"
      action={
        <Button disabled={exportHead.isPending} onClick={() => exportHead.mutate()}>
          Export head copy
        </Button>
      }
    >
      <p className="mb-4 max-w-3xl text-sm text-muted">
        Every decision, approval, and execution appends a link whose hash covers the previous link. Rows cannot be
        updated or deleted.
      </p>
      {audit.isError ? <Notice>{describeError(audit.error)}</Notice> : null}
      {audit.isSuccess && audit.data.items.length === 0 ? <Empty>No audit links yet.</Empty> : null}
      <ol className="space-y-1 font-mono text-xs text-slate-300">
        {(audit.data?.items ?? []).slice(0, 25).map((item) => (
          <li key={`${item.sequence}-${item.event_hash}`}>
            <span className="text-muted">#{item.sequence}</span> {item.event_hash}
          </li>
        ))}
      </ol>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
    </Panel>
  );
}

function Stat({ label, value, highlight }: { label: string; value: number | string; highlight?: boolean }) {
  return (
    <article className={`rounded border bg-panel p-4 ${highlight ? "border-amber-400/50" : "border-line"}`}>
      <p className="text-xs uppercase tracking-[0.14em] text-muted">{label}</p>
      <p className="mt-2 font-mono text-2xl text-slate-100">{value}</p>
    </article>
  );
}
