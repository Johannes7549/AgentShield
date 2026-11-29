"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import type { Agent, Experiment, Page, Scenario } from "../lib/types";
import { Badge, Button, Empty, Mono, Notice, Panel, field, shortId, when } from "./ui";

export function Chaos({ agents }: { agents: Agent[] }) {
  const queryClient = useQueryClient();
  const usable = agents.filter((agent) => agent.status !== "revoked");
  const [picked, setAgentId] = useState("");
  // Default to the first usable agent until the operator picks one.
  const agentId = usable.some((agent) => agent.id === picked) ? picked : (usable[0]?.id ?? "");
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const scenarios = useQuery({ queryKey: ["chaos", "scenarios"], queryFn: () => getJson<Page<Scenario>>("/chaos/scenarios") });
  const experiments = useQuery({
    queryKey: ["chaos", "experiments"],
    queryFn: () => getJson<Page<Experiment>>("/chaos/experiments"),
  });
  const run = useMutation({
    mutationFn: (scenarioId: string) => sendJson<Experiment>("POST", "/chaos/experiments", { agent_id: agentId, scenario_id: scenarioId }),
    onSuccess: (experiment) => {
      setMessage({
        tone: experiment.status === "passed" ? "ok" : "error",
        text: `${experiment.scenario_id}: ${experiment.status}. ${experiment.actual_result?.reason ?? ""}`,
      });
      void queryClient.invalidateQueries({ queryKey: ["chaos", "experiments"] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });

  return (
    <div className="space-y-6">
      <Panel title="Run a scenario">
        <p className="mb-4 max-w-3xl text-sm text-muted">
          Each scenario checks one defensive property of the gateway with fixtures. It does not send attack payloads to a
          real system. A missing observation is recorded as failed, never as passed.
        </p>
        <label className="block max-w-sm text-xs text-muted">
          Agent the run is recorded under
          <select value={agentId} onChange={(event) => setAgentId(event.target.value)} className={`${field} mt-1`}>
            {usable.length === 0 ? <option value="">Register an agent first</option> : null}
            {usable.map((agent) => (
              <option key={agent.id} value={agent.id}>
                {agent.name} ({shortId(agent.id)})
              </option>
            ))}
          </select>
        </label>
        {scenarios.isError ? <Notice>{describeError(scenarios.error)}</Notice> : null}
        <ul className="mt-4 grid gap-3 lg:grid-cols-2">
          {(scenarios.data?.items ?? []).map((scenario) => (
            <li key={scenario.id} className="flex flex-col justify-between gap-3 rounded border border-line bg-ink p-4">
              <div>
                <p className="font-mono text-sm text-accent">{scenario.id}</p>
                <p className="mt-1 text-sm text-slate-300">{scenario.expected_behavior}</p>
              </div>
              <div>
                <Button
                  tone="accent"
                  disabled={!scenario.enabled || !agentId || run.isPending}
                  onClick={() => run.mutate(scenario.id)}
                >
                  {run.isPending && run.variables === scenario.id ? "Running…" : scenario.enabled ? "Run" : "Disabled"}
                </Button>
              </div>
            </li>
          ))}
        </ul>
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      </Panel>

      <Panel title="Recent experiments">
        {experiments.isError ? <Notice>{describeError(experiments.error)}</Notice> : null}
        {experiments.isSuccess && experiments.data.items.length === 0 ? <Empty>No experiments yet.</Empty> : null}
        {experiments.data && experiments.data.items.length > 0 ? (
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted">
              <tr>
                <th className="py-2 font-medium">Scenario</th>
                <th className="py-2 font-medium">Result</th>
                <th className="py-2 font-medium">Reason</th>
                <th className="py-2 font-medium">Finished</th>
              </tr>
            </thead>
            <tbody>
              {experiments.data.items.map((experiment) => (
                <tr key={experiment.id} className="border-t border-line align-top">
                  <td className="py-2">
                    <Mono>{experiment.scenario_id}</Mono>
                  </td>
                  <td className="py-2">
                    <Badge value={experiment.status} />
                  </td>
                  <td className="py-2 text-slate-300">{experiment.actual_result?.reason ?? "—"}</td>
                  <td className="py-2 text-xs text-muted">{when(experiment.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </Panel>
    </div>
  );
}
