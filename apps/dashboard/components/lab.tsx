"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, describeError, getJson, sendJson } from "../lib/api";
import { REFUSAL_TYPES, checkpoints, checksOf, eventLabel, pathFor, reasonLabel } from "../lib/journey";
import type { LabRun, LabScenario, SecurityEventDetail } from "../lib/types";
import { cn } from "../lib/utils";
import { Icon, type IconName } from "./icons";
import { Pipeline, PipelineVerdict } from "./pipeline";
import { Button, Empty, Mono, Notice, Skeleton } from "./ui";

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

const scenarioIcons: Record<string, IconName> = {
  "normal-call": "check",
  replay: "repeat",
  tamper: "edit",
  expired: "clock",
  forged: "key",
  "denied-tool": "ban",
  "unknown-decision": "policies",
  burst: "bolt",
};

const isRefusal = (type: string) => (REFUSAL_TYPES as readonly string[]).includes(type);

export function Lab() {
  const lab = useLab(true);
  const queryClient = useQueryClient();
  const [runs, setRuns] = useState<Record<string, LabRun>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [runningAll, setRunningAll] = useState(false);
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

  async function runAll(scenarios: LabScenario[]): Promise<void> {
    setRunningAll(true);
    try {
      for (const scenario of scenarios) {
        // One at a time, so each result lands in order and the burst runs last.
        await run.mutateAsync(scenario.id).catch(() => undefined);
      }
    } finally {
      setRunningAll(false);
    }
  }

  if (lab.isError) {
    return labIsOff(lab.error) ? (
      <Notice>The test lab is off. It runs only when AGENTSHIELD_ENV is not production and GATEWAY_URL is set.</Notice>
    ) : (
      <Notice>{describeError(lab.error)}</Notice>
    );
  }
  if (lab.isPending) {
    return <Skeleton rows={6} />;
  }
  const scenarios = lab.data.scenarios;
  const done = Object.keys(runs).length;
  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-accent/20 bg-gradient-to-br from-accent/10 to-panel p-5 shadow-card">
        <div className="max-w-3xl">
          <p className="text-[15px] font-semibold">Attack your own gateway</p>
          <p className="mt-1 text-sm text-muted">
            Each card sends real, signed requests as <Mono>test-lab-agent</Mono>. Its private key lives only in the control
            plane&apos;s memory, and nothing here touches your real agents. Every result shows exactly where the gateway
            stopped the request.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {done > 0 ? (
            <span className="text-xs text-muted">
              {done} of {scenarios.length} run
            </span>
          ) : null}
          <Button tone="accent" disabled={run.isPending || runningAll} onClick={() => void runAll(scenarios)}>
            <Icon name="zap" /> {runningAll ? "Running all…" : "Run all attacks"}
          </Button>
        </div>
      </section>
      <div className="grid items-start gap-4 xl:grid-cols-2">
        {scenarios.map((scenario) => {
          const result = runs[scenario.id];
          const busy = run.isPending && run.variables === scenario.id;
          const normal = scenario.id === "normal-call";
          return (
            <article
              key={scenario.id}
              className={cn(
                "flex flex-col rounded-xl border bg-panel/90 p-5 shadow-card transition-colors",
                busy ? "border-accent/60" : "border-line",
              )}
            >
              <div className="flex items-start gap-4">
                <span
                  className={cn(
                    "grid h-11 w-11 shrink-0 place-items-center rounded-xl",
                    normal ? "bg-ok/15 text-emerald-300" : "bg-bad/15 text-rose-300",
                  )}
                >
                  <Icon name={scenarioIcons[scenario.id] ?? "lab"} className="h-5 w-5" />
                </span>
                <div className="min-w-0 flex-1">
                  <h3 className="text-[15px] font-semibold">{scenario.title}</h3>
                  <p className="mt-1 text-sm text-slate-300">{scenario.sends}</p>
                  <p className="mt-1 text-xs text-muted">
                    <span className="font-medium text-slate-400">Expect:</span> {scenario.expect}
                  </p>
                </div>
                <Button tone={normal ? "accent" : "danger"} disabled={run.isPending} onClick={() => run.mutate(scenario.id)}>
                  {busy ? "Sending…" : result ? "Again" : "Launch"}
                </Button>
              </div>
              {errors[scenario.id] ? <Notice>{errors[scenario.id]}</Notice> : null}
              {result ? <LabResult key={result.events.map((event) => event.id).join()} result={result} /> : null}
            </article>
          );
        })}
      </div>
    </div>
  );
}

function LabResult({ result }: { result: LabRun }) {
  // The record to draw: the last refusal, or else the last decision or run.
  const focus =
    [...result.events].reverse().find((event) => isRefusal(event.event_type)) ??
    [...result.events].reverse().find((event) => event.event_type === "tool.executed" || event.event_type === "authorization.decided");
  const detail = useQuery({
    queryKey: ["event", focus?.id],
    queryFn: () => getJson<SecurityEventDetail>(`/events/${focus?.id}`),
    enabled: Boolean(focus),
  });
  const payload = detail.data?.payload_redacted ?? {};
  const checks = detail.data ? checkpoints(checksOf(payload), pathFor(detail.data.event_type, payload)) : [];
  const reason = focus && isRefusal(focus.event_type) ? focus.reason ?? undefined : undefined;

  return (
    <div className="mt-4 animate-fade-in space-y-4 border-t border-line pt-4">
      <div>
        <p className="mb-2 text-[11px] uppercase tracking-[0.12em] text-muted">What the caller saw</p>
        <ul className="flex flex-wrap gap-2">
          {result.steps.map((step, index) => (
            <li
              key={`${step.label}-${index}`}
              className={cn(
                "inline-flex items-center gap-2 rounded-lg border px-2.5 py-1 text-xs",
                step.http_status < 300 ? "border-ok/40 bg-ok/10 text-emerald-200" : "border-bad/40 bg-bad/10 text-rose-200",
              )}
            >
              <span className="font-mono font-semibold">{step.http_status}</span>
              <span>{step.label}</span>
            </li>
          ))}
        </ul>
      </div>

      {focus ? (
        <div>
          <p className="mb-2 text-[11px] uppercase tracking-[0.12em] text-muted">What AgentShield recorded</p>
          {detail.isPending ? <Skeleton rows={1} /> : null}
          {detail.data ? (
            <>
              <PipelineVerdict checks={checks} reason={reason} />
              <Pipeline checks={checks} compact />
            </>
          ) : null}
        </div>
      ) : (
        <Empty icon="lab">Nothing was recorded for the lab agent in this run.</Empty>
      )}

      <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {result.events
          .filter((event) => isRefusal(event.event_type))
          .slice(0, 3)
          .map((event) => (
            <a key={event.id} className="inline-flex items-center gap-1 text-accent hover:underline" href={`#rejected/${event.id}`}>
              {eventLabel(event.event_type)}
              {event.reason ? <span className="text-muted">({reasonLabel(event.reason).replace(/\..*$/, "")})</span> : null}
            </a>
          ))}
        {result.execution_id ? (
          <a className="inline-flex items-center gap-1 text-accent hover:underline" href={`#requests/${result.execution_id}`}>
            Open the full journey <Icon name="arrow-right" className="h-3.5 w-3.5" />
          </a>
        ) : null}
      </div>
    </div>
  );
}
