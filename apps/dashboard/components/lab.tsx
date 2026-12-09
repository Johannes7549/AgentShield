"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, describeError, getJson, sendJson } from "../lib/api";
import { eventLabel, reasonLabel } from "../lib/journey";
import type { LabRun, LabScenario } from "../lib/types";
import { Badge, Button, Empty, Mono, Notice, Panel } from "./ui";

/** Shared with the console shell, which hides the section when the lab is off. */
export function useLab(enabled: boolean) {
  return useQuery({
    queryKey: ["lab"],
    queryFn: () => getJson<{ enabled: boolean; scenarios: LabScenario[] }>("/lab"),
    enabled,
    retry: false,
    staleTime: 60_000,
  });
}

export function labIsOff(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

export function Lab() {
  const lab = useLab(true);
  const queryClient = useQueryClient();
  const [runs, setRuns] = useState<Record<string, LabRun>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const run = useMutation({
    mutationFn: (scenario: string) => sendJson<LabRun>("POST", "/lab/runs", { scenario }),
    onSuccess: (result) => {
      setRuns((current) => ({ ...current, [result.scenario.id]: result }));
      setErrors((current) => ({ ...current, [result.scenario.id]: "" }));
      void queryClient.invalidateQueries({ queryKey: ["events"] });
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
    },
    onError: (error, scenario) => setErrors((current) => ({ ...current, [scenario]: describeError(error) })),
  });

  if (lab.isError) {
    return labIsOff(lab.error) ? (
      <Notice>The test lab is off. It runs only when AGENTSHIELD_ENV is not production and GATEWAY_URL is set.</Notice>
    ) : (
      <Notice>{describeError(lab.error)}</Notice>
    );
  }
  if (lab.isPending) {
    return <p className="text-sm text-muted">Loading…</p>;
  }
  return (
    <div className="space-y-6">
      <p className="max-w-3xl text-sm text-muted">
        Each button sends real, signed requests to the gateway as <Mono>test-lab-agent</Mono>. Its private key lives
        only in the control plane's memory. Nothing here touches your real agents. Each result links to the record the
        gateway wrote, so you can follow the request through every checkpoint.
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        {lab.data.scenarios.map((scenario) => {
          const result = runs[scenario.id];
          return (
            <Panel
              key={scenario.id}
              title={scenario.title}
              action={
                <Button tone="accent" disabled={run.isPending} onClick={() => run.mutate(scenario.id)}>
                  {run.isPending && run.variables === scenario.id ? "Running…" : "Run"}
                </Button>
              }
            >
              <p className="text-sm">
                <span className="text-muted">Sends: </span>
                {scenario.sends}
              </p>
              <p className="mt-1 text-sm">
                <span className="text-muted">Expect: </span>
                {scenario.expect}
              </p>
              {errors[scenario.id] ? <Notice>{errors[scenario.id]}</Notice> : null}
              {result ? <LabResult result={result} /> : null}
            </Panel>
          );
        })}
      </div>
    </div>
  );
}

function LabResult({ result }: { result: LabRun }) {
  return (
    <div className="mt-4 space-y-3 border-t border-line pt-3">
      <p className="text-xs uppercase tracking-[0.12em] text-muted">What the caller saw</p>
      <ul className="space-y-1 text-sm">
        {result.steps.map((step, index) => (
          <li key={`${step.label}-${index}`} className="flex flex-wrap items-baseline gap-2">
            <Badge value={step.http_status < 300 ? "passed" : "rejected"} />
            <span>{step.label}</span>
            <Mono>
              {step.http_status} {step.outcome}
            </Mono>
          </li>
        ))}
      </ul>
      <p className="text-xs uppercase tracking-[0.12em] text-muted">What AgentShield recorded</p>
      {result.events.length === 0 ? <Empty>Nothing was recorded for the lab agent in this run.</Empty> : null}
      <ul className="space-y-1 text-sm">
        {result.events.map((event) => (
          <li key={event.id}>
            <a
              className="text-accent hover:underline"
              href={
                (event.event_type === "request.rejected" || event.event_type === "execute.refused") && !event.execution_id
                  ? `#rejected/${event.id}`
                  : event.execution_id
                    ? `#requests/${event.execution_id}`
                    : `#rejected/${event.id}`
              }
            >
              {eventLabel(event.event_type)}
            </a>
            {event.reason ? <span className="text-muted"> — {reasonLabel(event.reason)}</span> : null}
          </li>
        ))}
      </ul>
      {result.execution_id ? (
        <p className="text-sm">
          <a className="text-accent hover:underline" href={`#requests/${result.execution_id}`}>
            Open the full journey of this request →
          </a>
        </p>
      ) : null}
    </div>
  );
}
