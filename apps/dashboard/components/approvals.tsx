"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import type { Agent, Approval, Page } from "../lib/types";
import { Badge, Button, ConfirmButton, Empty, Mono, Notice, Panel, shortId, when } from "./ui";

export function Approvals({ agents }: { agents: Agent[] }) {
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const approvals = useQuery({
    queryKey: ["approvals"],
    queryFn: () => getJson<Page<Approval>>("/approvals"),
    refetchInterval: 5000,
  });
  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approve" | "reject" }) =>
      sendJson<Approval>("POST", `/approvals/${id}/${decision}`),
    onSuccess: (approval) => {
      setMessage({ tone: "ok", text: `Request ${shortId(approval.id)} ${approval.status}.` });
      void queryClient.invalidateQueries({ queryKey: ["approvals"] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });

  const names = new Map(agents.map((agent) => [agent.id, agent.name]));
  const items = approvals.data?.items ?? [];
  const pending = items.filter((item) => item.status === "pending");
  const decided = items.filter((item) => item.status !== "pending").slice(0, 20);

  return (
    <div className="space-y-6">
      <Panel title={`Waiting for a decision (${pending.length})`}>
        <p className="mb-4 max-w-3xl text-sm text-muted">
          Policy held these tool calls for a human. Approving lets the agent run that exact call once before it expires.
          Arguments are shown as stored, with credential-like fields redacted.
        </p>
        {approvals.isError ? <Notice>{describeError(approvals.error)}</Notice> : null}
        {approvals.isSuccess && pending.length === 0 ? <Empty>No requests are waiting.</Empty> : null}
        <ul className="space-y-3">
          {pending.map((approval) => (
            <li key={approval.id} className="rounded border border-line bg-ink p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <p className="font-medium">
                    {approval.request ? (
                      <>
                        <span className="font-mono text-accent">{approval.request.operation}</span> on{" "}
                        <span className="break-all font-mono">{approval.request.resource}</span>
                      </>
                    ) : (
                      "Request details unavailable"
                    )}
                  </p>
                  <p className="text-xs text-muted">
                    Agent {names.get(approval.agent_id) ?? shortId(approval.agent_id)} · tool{" "}
                    <Mono>{approval.request?.tool_name ?? "unknown"}</Mono> · reason {approval.reason ?? "—"} · expires{" "}
                    {when(approval.expires_at)}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <ConfirmButton
                    label="Approve"
                    confirmLabel="Yes, approve"
                    question="Let the agent run this once?"
                    tone="accent"
                    disabled={decide.isPending}
                    onConfirm={() => decide.mutate({ id: approval.id, decision: "approve" })}
                  />
                  <Button
                    tone="danger"
                    disabled={decide.isPending}
                    onClick={() => decide.mutate({ id: approval.id, decision: "reject" })}
                  >
                    Reject
                  </Button>
                </div>
              </div>
              {approval.request ? (
                <details className="mt-3">
                  <summary className="cursor-pointer text-xs text-muted">Arguments</summary>
                  <pre className="mt-2 max-h-64 overflow-auto rounded border border-line bg-panel p-3 font-mono text-xs text-slate-300">
                    {JSON.stringify(approval.request.arguments, null, 2)}
                  </pre>
                </details>
              ) : null}
            </li>
          ))}
        </ul>
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      </Panel>

      <Panel title="Recent decisions">
        {decided.length === 0 ? <Empty>No decided requests yet.</Empty> : null}
        {decided.length > 0 ? (
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted">
              <tr>
                <th className="py-2 font-medium">Request</th>
                <th className="py-2 font-medium">Agent</th>
                <th className="py-2 font-medium">Status</th>
                <th className="py-2 font-medium">Created</th>
              </tr>
            </thead>
            <tbody>
              {decided.map((approval) => (
                <tr key={approval.id} className="border-t border-line">
                  <td className="py-2">
                    <Mono>
                      {approval.request ? `${approval.request.operation} ${approval.request.resource}` : shortId(approval.id)}
                    </Mono>
                  </td>
                  <td className="py-2">{names.get(approval.agent_id) ?? shortId(approval.agent_id)}</td>
                  <td className="py-2">
                    <Badge value={approval.status} />
                  </td>
                  <td className="py-2 text-xs text-muted">{when(approval.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </Panel>
    </div>
  );
}
