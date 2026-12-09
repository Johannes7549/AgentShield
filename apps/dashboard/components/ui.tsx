"use client";

import { useEffect, useState, type InputHTMLAttributes, type ReactNode } from "react";
import { ago } from "../lib/insights";
import { cn } from "../lib/utils";
import { Icon, type IconName } from "./icons";

export function Panel({
  title,
  icon,
  action,
  children,
  className,
}: {
  title: string;
  icon?: IconName;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("rounded-xl border border-line bg-panel/90 p-5 shadow-card backdrop-blur", className)}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-[15px] font-semibold tracking-tight">
          {icon ? <Icon name={icon} className="h-4 w-4 text-accent" /> : null}
          {title}
        </h2>
        {action}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

type Tone = "default" | "accent" | "danger";

const tones: Record<Tone, string> = {
  default: "border-line bg-raised text-slate-200 hover:border-slate-500/60 hover:bg-raised/70",
  accent: "border-accent/60 bg-accent/10 text-accent hover:bg-accent/20",
  danger: "border-bad/50 bg-bad/10 text-rose-200 hover:bg-bad/20",
};

export function Button({
  tone = "default",
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { tone?: Tone }) {
  return (
    <button
      type="button"
      {...props}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm font-medium transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-50",
        "focus:outline-none focus-visible:ring-2 focus-visible:ring-accent",
        tones[tone],
        className,
      )}
    />
  );
}

/**
 * A button that asks once more before it acts. Used for actions that cannot
 * be undone or that change what an agent can do.
 */
export function ConfirmButton({
  label,
  confirmLabel,
  question,
  tone = "danger",
  disabled,
  onConfirm,
}: {
  label: string;
  confirmLabel: string;
  question: string;
  tone?: Tone;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <Button tone={tone} disabled={disabled} onClick={() => setAsking(true)}>
        {label}
      </Button>
    );
  }
  return (
    <span role="group" aria-label={question} className="inline-flex flex-wrap items-center gap-2">
      <span className="text-xs text-muted">{question}</span>
      <Button
        tone={tone}
        disabled={disabled}
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
      >
        {confirmLabel}
      </Button>
      <Button onClick={() => setAsking(false)}>Cancel</Button>
    </span>
  );
}

// Green allowed or healthy, amber waiting, red refused or failing, blue
// informational, grey finished or not applicable.
const OK = "border-ok/40 bg-ok/10 text-emerald-200";
const WARN = "border-warn/40 bg-warn/10 text-amber-200";
const BAD = "border-bad/40 bg-bad/10 text-rose-200";
const INFO = "border-info/40 bg-info/10 text-sky-200";
const DIM = "border-line bg-raised text-muted";

const badgeTones: Record<string, string> = {
  active: OK,
  passed: OK,
  approved: OK,
  allow: OK,
  allowed: OK,
  completed: OK,
  succeeded: OK,
  verified: OK,
  resolved: OK,
  low: INFO,
  consumed: DIM,
  expired: DIM,
  false_positive: DIM,
  pending: WARN,
  running: WARN,
  suspended: WARN,
  open: WARN,
  investigating: WARN,
  require_approval: WARN,
  held: WARN,
  medium: WARN,
  temporary_password: WARN,
  rejected: BAD,
  refused: BAD,
  deny: BAD,
  denied: BAD,
  revoked: BAD,
  failed: BAD,
  error: BAD,
  high: BAD,
  critical: "border-bad bg-bad/25 text-rose-100",
  invited: INFO,
};

const badgeWords: Record<string, string> = {
  allow: "allowed",
  deny: "denied",
  require_approval: "needs approval",
};

export function Badge({ value }: { value: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium",
        badgeTones[value] ?? DIM,
      )}
    >
      <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-current opacity-80" />
      {badgeWords[value] ?? value.replace(/_/g, " ")}
    </span>
  );
}

const dotTones = {
  allowed: "bg-ok shadow-[0_0_8px_rgba(52,211,153,0.7)]",
  refused: "bg-bad shadow-[0_0_8px_rgba(251,113,133,0.7)]",
  held: "bg-warn shadow-[0_0_8px_rgba(251,191,36,0.7)]",
  info: "bg-info/80",
} as const;

export function StatusDot({ verdict, className }: { verdict: keyof typeof dotTones; className?: string }) {
  return <span aria-hidden className={cn("inline-block h-2 w-2 shrink-0 rounded-full", dotTones[verdict], className)} />;
}

export function Notice({ tone = "error", children }: { tone?: "error" | "ok"; children: ReactNode }) {
  if (!children) {
    return null;
  }
  return (
    <p
      role={tone === "error" ? "alert" : "status"}
      className={cn(
        "mt-3 rounded-lg border px-3 py-2 text-sm",
        tone === "error" ? "border-bad/40 bg-bad/10 text-rose-200" : "border-ok/40 bg-ok/10 text-emerald-200",
      )}
    >
      {children}
    </p>
  );
}

export function Empty({ children, icon = "check" }: { children: ReactNode; icon?: IconName }) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-line px-4 py-8 text-center text-sm text-muted">
      <span className="grid h-9 w-9 place-items-center rounded-full bg-raised text-accent">
        <Icon name={icon} />
      </span>
      {children}
    </div>
  );
}

export function Skeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div role="status" aria-label="Loading" className="space-y-2">
      {Array.from({ length: rows }, (_, index) => (
        <div
          key={index}
          className="h-9 animate-shimmer rounded-lg bg-[linear-gradient(90deg,#141922_0%,#1c2330_50%,#141922_100%)] bg-[length:200%_100%]"
        />
      ))}
    </div>
  );
}

export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span title={title} className="font-mono text-xs text-slate-300">
      {children}
    </span>
  );
}

/** A tiny trend line. Values are drawn oldest to newest. */
export function Sparkline({ values, tone = "accent" }: { values: number[]; tone?: "accent" | "ok" | "bad" | "warn" }) {
  const stroke = { accent: "#5eead4", ok: "#34d399", bad: "#fb7185", warn: "#fbbf24" }[tone];
  if (values.length < 2) {
    return null;
  }
  const max = Math.max(1, ...values);
  const width = 100;
  const height = 28;
  const step = width / (values.length - 1);
  const points = values.map((value, index) => `${(index * step).toFixed(1)},${(height - 2 - (value / max) * (height - 4)).toFixed(1)}`);
  const id = `spark-${tone}`;
  return (
    <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden className="h-8 w-full">
      <defs>
        <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.35" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={`0,${height} ${points.join(" ")} ${width},${height}`} fill={`url(#${id})`} />
      <polyline points={points.join(" ")} fill="none" stroke={stroke} strokeWidth="1.6" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

/** The current time, refreshed every 30 seconds, for relative times. */
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

/** "5 min ago", with the exact time on hover. */
export function Ago({ value }: { value: string | null | undefined }) {
  const now = useNow();
  return (
    <time dateTime={value ?? undefined} title={when(value)} className="whitespace-nowrap text-xs text-muted">
      {ago(value, now)}
    </time>
  );
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function when(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export const field =
  "w-full rounded-lg border border-line bg-ink/80 px-3 py-2 text-sm text-slate-100 placeholder:text-muted focus:border-accent/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/60";

/**
 * A password field with a button that shows or hides what was typed. The text
 * goes back to hidden whenever the field is cleared, e.g. after a sign-in.
 */
export function PasswordInput({ className, value, ...props }: Omit<InputHTMLAttributes<HTMLInputElement>, "type">) {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    if (value === "") setShown(false);
  }, [value]);
  return (
    <div className="relative mt-1">
      <input {...props} value={value} type={shown ? "text" : "password"} className={cn(field, "pr-10", className)} />
      <button
        type="button"
        onClick={() => setShown((now) => !now)}
        aria-label={shown ? "Hide password" : "Show password"}
        aria-pressed={shown}
        title={shown ? "Hide password" : "Show password"}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-muted transition hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60"
      >
        <Icon name={shown ? "eye-off" : "eye"} />
      </button>
    </div>
  );
}
