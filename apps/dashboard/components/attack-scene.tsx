"use client";

import { useEffect, useState } from "react";
import { reasonLabel, stepLabel, type Check } from "../lib/journey";
import { gateState, gateX, lastReached, outcomeOf, stopIndex, type GateState } from "../lib/scene";
import type { ChainLink } from "../lib/types";
import { cn } from "../lib/utils";

const STEP_MS = 170;

function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true;
}

/**
 * Walks a request through its gates, one every STEP_MS. Returns the gate it
 * is at and whether the replay has finished. With reduced motion it starts
 * finished.
 */
export function useReplay(checks: Check[], replayKey: string | number): { at: number; done: boolean } {
  const last = lastReached(checks);
  const [state, setState] = useState({ at: -1, done: false });
  useEffect(() => {
    if (prefersReducedMotion() || last < 0) {
      setState({ at: last, done: true });
      return;
    }
    setState({ at: -1, done: false });
    let at = -1;
    const timer = window.setInterval(() => {
      at += 1;
      if (at > last) {
        window.clearInterval(timer);
        setState({ at: last, done: true });
        return;
      }
      setState({ at, done: false });
    }, STEP_MS);
    return () => window.clearInterval(timer);
  }, [last, replayKey]);
  return state;
}

const ringTone: Record<GateState, string> = {
  idle: "border-slate-600/70",
  scanning: "border-accent shadow-[0_0_18px_4px_rgba(94,234,212,0.55)]",
  passed: "border-ok shadow-[0_0_14px_2px_rgba(52,211,153,0.45)]",
  failed: "border-bad border-[3px] shadow-[0_0_28px_8px_rgba(251,113,133,0.7)]",
  held: "border-warn border-[3px] shadow-[0_0_24px_6px_rgba(251,191,36,0.6)]",
  not_reached: "border-dashed border-slate-500 opacity-50",
};

const baseTone: Record<GateState, string> = {
  idle: "bg-slate-500/10",
  scanning: "bg-accent/40",
  passed: "bg-ok/40",
  failed: "bg-bad/60",
  held: "bg-warn/50",
  not_reached: "bg-transparent",
};

const SPARKS = [
  [-38, -30],
  [-46, 4],
  [-30, 34],
  [-10, -44],
  [-12, 42],
  [-52, -14],
  [-24, -8],
  [-40, 22],
];

/**
 * The request as a glowing packet travelling through one ring per check,
 * on a moving floor. It stops at the ring that refused it.
 */
export function AttackScene({ checks, endpoint, at, done }: { checks: Check[]; endpoint: string; at: number; done: boolean }) {
  const stop = stopIndex(checks);
  const outcome = outcomeOf(checks);
  const count = checks.length;
  const current = checks[Math.max(0, at)];
  const stopX = stop >= 0 ? gateX(stop, count) : 50;
  // The packet waits at the entrance, rides to each gate, bounces off the
  // stopping gate, or leaves through the far side when everything passed.
  const packetX = at < 0 ? 1 : done && stop < 0 ? 99 : done ? stopX - 3.2 : gateX(at, count);
  const shown = done ? (stop >= 0 ? checks[stop] : checks[count - 1]) : current;

  return (
    <div
      className={cn(
        "relative h-52 select-none overflow-hidden rounded-xl border bg-[radial-gradient(ellipse_at_50%_0%,#0f1d22_0%,#06080c_65%)]",
        done && outcome === "blocked" ? "shake border-bad/50" : done && outcome === "held" ? "border-warn/50" : done ? "border-ok/40" : "border-line",
      )}
      role="img"
      aria-label={
        outcome === "allowed"
          ? `The request passed all ${count} checks.`
          : `The request was ${outcome === "held" ? "held" : "stopped"} at check ${stop + 1}: ${stepLabel(checks[stop].step)}.`
      }
    >
      <div aria-hidden className="scene-floor absolute inset-x-[-40%] bottom-0 h-[150%]" />
      <div aria-hidden className="absolute inset-x-0 top-[58%] h-px bg-gradient-to-r from-transparent via-accent/30 to-transparent" />

      {/* Heads-up readout */}
      <div className="absolute inset-x-0 top-0 flex items-center justify-between px-4 py-2.5 font-mono text-[10px] uppercase tracking-[0.18em]">
        <span className="text-accent/80">
          gateway <span className="text-slate-500">·</span> POST /api/v1/runtime/{endpoint}
        </span>
        <span className={cn(done ? (outcome === "allowed" ? "text-emerald-300" : outcome === "held" ? "text-amber-300" : "text-rose-300") : "text-slate-400")}>
          {at < 0 ? "incoming" : `check ${Math.min(at, lastReached(checks)) + 1}/${count}`}
        </span>
      </div>

      {/* Gates */}
      {checks.map((check, index) => {
        const state = gateState(checks, index, at, done);
        const x = gateX(index, count);
        return (
          <div key={`${check.step}-${index}`} aria-hidden className="absolute top-[58%]" style={{ left: `${x}%` }}>
            <span className={cn("absolute left-1/2 top-[30px] h-1.5 w-8 -translate-x-1/2 rounded-[50%] blur-[3px] transition-colors", baseTone[state])} />
            <span className={cn("gate-ring absolute left-1/2 top-1/2 block h-14 w-14 -translate-x-1/2 -translate-y-1/2 rounded-full border-2", ringTone[state])} />
          </div>
        );
      })}

      {/* Impact at the stopping gate */}
      {done && stop >= 0 ? (
        <div aria-hidden className="absolute top-[58%]" style={{ left: `${stopX}%` }}>
          <span
            className={cn(
              "shockwave absolute left-0 top-0 block h-14 w-14 rounded-full border-2",
              outcome === "held" ? "border-warn" : "border-bad",
            )}
          />
          {outcome === "blocked"
            ? SPARKS.map(([dx, dy], index) => (
                <span
                  key={index}
                  className="spark absolute left-0 top-0 block h-1 w-1 rounded-full bg-rose-300 shadow-[0_0_6px_2px_rgba(251,113,133,0.8)]"
                  style={{ ["--dx" as string]: `${dx}px`, ["--dy" as string]: `${dy}px`, animationDelay: `${index * 12}ms` }}
                />
              ))
            : null}
        </div>
      ) : null}

      {/* The request */}
      <span
        aria-hidden
        className={cn(
          "packet absolute top-[58%] h-3 w-3 -translate-x-1/2 -translate-y-1/2 rounded-full",
          done && outcome === "blocked" ? "bg-rose-200 opacity-0 transition-opacity duration-500" : done && outcome === "held" ? "bg-amber-200" : "bg-accent",
        )}
        style={{ left: `${packetX}%` }}
      />

      {/* Result stamp */}
      {done ? (
        <span
          className={cn(
            "stamp absolute right-5 top-9 rounded-md border-2 px-3 py-1 font-mono text-sm font-bold tracking-[0.25em]",
            outcome === "blocked" && "border-bad text-rose-300 shadow-[0_0_20px_-4px_rgba(251,113,133,0.8)]",
            outcome === "held" && "border-warn text-amber-300",
            outcome === "allowed" && "border-ok text-emerald-300 shadow-[0_0_20px_-4px_rgba(52,211,153,0.8)]",
          )}
        >
          {outcome === "blocked" ? "BLOCKED" : outcome === "held" ? "HELD" : "ALLOWED"}
        </span>
      ) : null}

      {/* What is being checked now */}
      <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-black/80 to-transparent px-4 pb-3 pt-8">
        {shown ? (
          <p className="text-sm">
            <span className="mr-2 font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">
              {done ? (outcome === "allowed" ? "cleared" : outcome === "held" ? "held at" : "stopped at") : "checking"}
            </span>
            <span
              className={cn(
                "font-medium",
                done && outcome === "blocked" && "text-rose-200",
                done && outcome === "held" && "text-amber-200",
                done && outcome === "allowed" && "text-emerald-200",
              )}
            >
              {done && outcome === "allowed" ? `all ${count} checks` : stepLabel(shown.step)}
            </span>
          </p>
        ) : null}
      </div>
    </div>
  );
}

const MARK: Record<string, string> = { passed: "✓", failed: "✕", held: "‖", not_reached: "·" };

/**
 * The gateway's record of this request as a terminal log, printed in step
 * with the scene. Every line comes from what was recorded; nothing is made up.
 */
export function WireLog({
  checks,
  at,
  done,
  occurredAt,
  payload,
  audit,
}: {
  checks: Check[];
  at: number;
  done: boolean;
  occurredAt: string;
  payload: Record<string, unknown>;
  audit: ChainLink | null;
}) {
  const text = (key: string) => (typeof payload[key] === "string" && payload[key] ? String(payload[key]) : undefined);
  const stop = stopIndex(checks);
  const reached = done ? lastReached(checks) : at;
  const skipped = checks.filter((check) => check.status === "not_reached").length;
  const time = new Date(occurredAt);
  const stampText = Number.isNaN(time.getTime()) ? occurredAt : time.toLocaleTimeString([], { hour12: false });
  const endpoint = text("endpoint") ?? (text("outcome") ? "authorize" : "execute");
  const status = text("status");
  const outcome = text("outcome");

  return (
    <div className="overflow-hidden rounded-xl border border-line bg-[#05070a] font-mono text-[11.5px] leading-[1.7] shadow-inner">
      <div className="flex items-center gap-1.5 border-b border-line bg-white/[0.02] px-3 py-1.5">
        <span className="h-2 w-2 rounded-full bg-bad/70" />
        <span className="h-2 w-2 rounded-full bg-warn/70" />
        <span className="h-2 w-2 rounded-full bg-ok/70" />
        <span className="ml-2 text-[10px] uppercase tracking-[0.16em] text-slate-500">gateway record</span>
      </div>
      <div className="max-h-64 overflow-y-auto px-3 py-2.5">
        <p className="text-slate-400">
          <span className="text-slate-600">{stampText}</span> <span className="text-accent">POST</span> /api/v1/runtime/{endpoint}
          {text("remote_addr") ? <span className="text-slate-500"> from {text("remote_addr")}</span> : null}
        </p>
        {text("tool_name") ? (
          <p className="text-slate-500">
            {"  "}call <span className="text-slate-200">{text("tool_name")}</span>
            {text("operation") ? ` op=${text("operation")}` : ""}
            {text("resource") ? ` resource=${text("resource")}` : ""}
          </p>
        ) : null}
        {text("body_sha256") ? (
          <p className="text-slate-500">
            {"  "}body sha256 <span className="text-slate-300">{text("body_sha256")?.slice(0, 24)}…</span> (the body itself is not kept)
          </p>
        ) : null}
        {text("arguments_hash") ? (
          <p className="text-slate-500">
            {"  "}args sha256 <span className="text-slate-300">{text("arguments_hash")?.slice(0, 24)}…</span>
          </p>
        ) : null}

        {checks.map((check, index) =>
          index <= reached && check.status !== "not_reached" ? (
            <p
              key={`${check.step}-${index}`}
              className={cn(
                "type-in whitespace-pre-wrap",
                check.status === "passed" && "text-emerald-300/90",
                check.status === "failed" && "font-semibold text-rose-300",
                check.status === "held" && "font-semibold text-amber-300",
              )}
            >
              {`  ${MARK[check.status]} ${check.step.padEnd(15, " ")}`}
              <span className={check.status === "passed" ? "text-slate-500" : undefined}>
                {check.status === "passed" ? stepLabel(check.step).toLowerCase() : check.detail ?? check.status}
              </span>
            </p>
          ) : null,
        )}

        {done ? (
          <>
            {skipped > 0 ? <p className="type-in text-slate-600">{`  · ${skipped} later check${skipped === 1 ? "" : "s"} never ran`}</p> : null}
            {stop >= 0 && text("reason") ? <p className="type-in text-rose-200/90">{`  reason: ${reasonLabel(text("reason"))}`}</p> : null}
            <p className={cn("type-in", stop >= 0 ? "text-rose-300" : "text-emerald-300")}>
              {"← "}
              {status ? `${status} ${text("code") ?? ""}` : outcome ? `200 ${outcome}` : "200"}
              <span className="text-slate-500">{stop >= 0 ? "  the caller saw only this" : text("matched_rule") ? `  rule ${text("matched_rule")}` : ""}</span>
            </p>
            {audit ? (
              <p className="type-in text-accent/90">
                {`⛓ sealed into audit link #${audit.sequence}  `}
                <span className="text-slate-400">{audit.event_hash.slice(0, 16)}…</span>
                <span className="text-slate-600">{`  prev ${audit.prev_hash.slice(0, 10)}…`}</span>
              </p>
            ) : null}
            <p className="caret text-slate-600" />
          </>
        ) : (
          <p className="caret text-slate-600" />
        )}
      </div>
    </div>
  );
}
