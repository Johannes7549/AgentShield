"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import { can } from "../lib/permissions";
import type { Agent, Alert, Page, Role } from "../lib/types";
import { EvidenceList } from "./evidence";
import { Badge, Button, Empty, Mono, Notice, Panel, shortId, when } from "./ui";

const FILTERS = ["open", "acknowledged", "resolved", "all"] as const;
type Filter = (typeof FILTERS)[number];

export function Alerts({ agents, role }: { agents: Agent[]; role?: Role }) {
  const queryClient = useQueryClient();
  const [filter, setFilter] = useState<Filter>("open");
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [evidenceFor, setEvidenceFor] = useState<string | null>(null);
  const manage = can(role, "alerts.manage");
  const readsEvidence = can(role, "evidence.read");
  const alerts = useQuery({
    queryKey: ["alerts", filter],
    queryFn: () => getJson<Page<Alert>>(filter === "all" ? "/alerts" : `/alerts?status=${filter}`),
    refetchInterval: 10000,
  });
  const change = useMutation({
    mutationFn: ({ id, status }: { id: string; status: "acknowledged" | "resolved" }) => sendJson<Alert>("PATCH", `/alerts/${id}`, { status }),
    onSuccess: (alert) => {
      setMessage({ tone: "ok", text: `${alert.rule_id} alert is now ${alert.status}.` });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });
  const names = new Map(agents.map((agent) => [agent.id, agent.name]));
  const items = alerts.data?.items ?? [];

  return (
    <Panel
      title="Content alerts"
      action={
        <div role="group" aria-label="Filter alerts" className="flex gap-1">
          {FILTERS.map((value) => (
            <Button key={value} tone={filter === value ? "accent" : "default"} aria-pressed={filter === value} onClick={() => setFilter(value)}>
              {value}
            </Button>
          ))}
        </div>
      }
    >
      <p className="mb-4 max-w-3xl text-sm text-muted">
        The intelligence engine checks what tools return and what agents send. An alert is advice: the call already ran
        under its policy decision, and the agent was told the content is suspect. Excerpts never include secrets.
      </p>
      {alerts.isError ? <Notice>{describeError(alerts.error)}</Notice> : null}
      {alerts.isSuccess && items.length === 0 ? <Empty>No {filter === "all" ? "" : filter} alerts.</Empty> : null}
      <ul className="space-y-3">
        {items.map((alert) => {
          const evidence = alert.evidence as {
            tool_name?: string;
            operation?: string;
            resource?: string;
            paths?: string[];
            excerpt?: string;
            ruleset?: string;
            execution_id?: string;
          };
          return (
            <li key={alert.id} className="rounded border border-line bg-ink p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <p className="font-medium">
                    <Mono>{alert.rule_id}</Mono> {alert.summary} <Badge value={alert.severity} /> <Badge value={alert.status} />
                  </p>
                  <p className="text-xs text-muted">
                    {alert.agent_id ? `Agent ${names.get(alert.agent_id) ?? shortId(alert.agent_id)} · ` : ""}
                    {evidence.operation ? (
                      <>
                        <Mono>{evidence.operation}</Mono> on <span className="break-all font-mono">{evidence.resource}</span> ·{" "}
                      </>
                    ) : null}
                    {when(alert.created_at)}
                    {evidence.ruleset ? ` · ruleset ${evidence.ruleset}` : ""}
                  </p>
                  {evidence.paths?.length ? (
                    <p className="text-xs text-muted">
                      Found at <Mono>{evidence.paths.join(", ")}</Mono>
                    </p>
                  ) : null}
                  {evidence.excerpt ? (
                    <blockquote className="mt-2 border-l-2 border-amber-400/50 pl-3 font-mono text-xs text-slate-300">
                      {evidence.excerpt}
                    </blockquote>
                  ) : null}
                </div>
                <div className="flex flex-wrap gap-2">
                  {readsEvidence && evidence.execution_id ? (
                    <Button onClick={() => setEvidenceFor(evidenceFor === alert.id ? null : alert.id)}>
                      {evidenceFor === alert.id ? "Hide evidence" : "Evidence"}
                    </Button>
                  ) : null}
                {manage && alert.status !== "resolved" ? (
                  <>
                    {alert.status === "open" ? (
                      <Button disabled={change.isPending} onClick={() => change.mutate({ id: alert.id, status: "acknowledged" })}>
                        Acknowledge
                      </Button>
                    ) : null}
                    <Button tone="accent" disabled={change.isPending} onClick={() => change.mutate({ id: alert.id, status: "resolved" })}>
                      Resolve
                    </Button>
                  </>
                ) : null}
                </div>
              </div>
              {evidenceFor === alert.id && evidence.execution_id ? (
                <div className="mt-3">
                  <EvidenceList executionId={evidence.execution_id} />
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
    </Panel>
  );
}
