"use client";

import { reasonLabel, stepLabel, type Check } from "../lib/journey";
import { cn } from "../lib/utils";
import { Icon } from "./icons";

const node: Record<Check["status"], string> = {
  passed: "border-ok/60 bg-ok/15 text-emerald-300",
  failed: "border-bad bg-bad/20 text-rose-200 ring-4 ring-bad/15 shadow-[0_0_24px_-4px_rgba(251,113,133,0.7)]",
  held: "border-warn bg-warn/20 text-amber-200 ring-4 ring-warn/15 shadow-[0_0_24px_-4px_rgba(251,191,36,0.6)]",
  not_reached: "border-dashed border-slate-600 bg-transparent text-slate-600",
};

const wire: Record<Check["status"], string> = {
  passed: "bg-ok/50",
  failed: "bg-bad/60",
  held: "bg-warn/60",
  not_reached: "bg-slate-700/60",
};

const mark = { passed: "check", failed: "cross", held: "pause", not_reached: "dot" } as const;

/**
 * One request's checkpoints drawn as a line of steps: green passed, red the
 * step that stopped it, amber a hold, faded the steps it never reached.
 */
export function Pipeline({ checks, compact = false }: { checks: Check[]; compact?: boolean }) {
  if (checks.length === 0) {
    return null;
  }
  return (
    <ol aria-label="Checkpoints" className={cn("flex flex-wrap items-start gap-y-5", compact ? "mt-2" : "mt-4")}>
      {checks.map((check, index) => (
        <li
          key={`${check.step}-${index}`}
          className="flex animate-step-in items-start"
          style={{ animationDelay: `${Math.min(index, 20) * 45}ms` }}
          title={check.detail ? `${stepLabel(check.step)}: ${check.detail}` : stepLabel(check.step)}
        >
          {index > 0 ? (
            <span aria-hidden className={cn("mt-[15px] h-0.5 w-4 sm:w-6", wire[checks[index - 1].status === "passed" ? check.status : "not_reached"])} />
          ) : null}
          <span className={cn("flex flex-col items-center gap-1.5 text-center", compact ? "w-[72px]" : "w-[88px]")}>
            <span className={cn("grid h-8 w-8 place-items-center rounded-full border-2 transition", node[check.status])}>
              <Icon name={mark[check.status]} className="h-4 w-4" strokeWidth={2.4} />
            </span>
            <span
              className={cn(
                "text-[11px] leading-tight",
                check.status === "failed" && "font-semibold text-rose-200",
                check.status === "held" && "font-semibold text-amber-200",
                check.status === "passed" && "text-slate-300",
                check.status === "not_reached" && "text-slate-600",
              )}
            >
              {stepLabel(check.step)}
            </span>
            <span className="sr-only">({check.status.replace("_", " ")})</span>
          </span>
        </li>
      ))}
    </ol>
  );
}

/** The one-line outcome above a pipeline: where it stopped and why. */
export function PipelineVerdict({ checks, reason }: { checks: Check[]; reason?: string }) {
  const stop = checks.find((check) => check.status === "failed" || check.status === "held");
  const passed = checks.filter((check) => check.status === "passed").length;
  if (checks.length === 0 && !reason) {
    return null;
  }
  if (!stop && !reason) {
    return (
      <div className="flex items-center gap-3 rounded-lg border border-ok/30 bg-ok/10 px-4 py-3 text-sm text-emerald-200">
        <Icon name="check" className="h-5 w-5 shrink-0" strokeWidth={2.4} />
        <span>
          <strong className="font-semibold">Passed all {passed} checks.</strong>
        </span>
      </div>
    );
  }
  const held = stop?.status === "held";
  const reached = checks.findIndex((check) => check === stop);
  return (
    <div
      className={cn(
        "flex items-start gap-3 rounded-lg border px-4 py-3 text-sm",
        held ? "border-warn/40 bg-warn/10 text-amber-100" : "border-bad/40 bg-bad/10 text-rose-100",
      )}
    >
      <Icon name={held ? "pause" : "ban"} className="mt-0.5 h-5 w-5 shrink-0" strokeWidth={2.2} />
      <span>
        <strong className="font-semibold">
          {held ? "Held" : "Stopped"}
          {stop ? ` at step ${reached + 1}: ${stepLabel(stop.step)}` : ""}.
        </strong>{" "}
        {reason ? reasonLabel(reason) : stop?.detail ?? ""}
        {!held && passed > 0 ? <span className="block text-xs opacity-75">It passed {passed} checks before that. Nothing after it ran.</span> : null}
      </span>
    </div>
  );
}
