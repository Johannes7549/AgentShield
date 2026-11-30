"use client";

import { useState, type ReactNode } from "react";
import { cn } from "../lib/utils";

export function Panel({
  title,
  action,
  children,
  className,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("rounded border border-line bg-panel p-4", className)}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base font-semibold">{title}</h2>
        {action}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

type Tone = "default" | "accent" | "danger";

const tones: Record<Tone, string> = {
  default: "border-line text-slate-200 hover:bg-ink",
  accent: "border-accent text-accent hover:bg-accent/10",
  danger: "border-rose-400/60 text-rose-300 hover:bg-rose-400/10",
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
        "rounded border px-3 py-1.5 text-sm transition-colors disabled:cursor-not-allowed disabled:opacity-50",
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

const badgeTones: Record<string, string> = {
  active: "border-emerald-400/50 text-emerald-300",
  passed: "border-emerald-400/50 text-emerald-300",
  approved: "border-emerald-400/50 text-emerald-300",
  consumed: "border-line text-muted",
  pending: "border-amber-400/50 text-amber-300",
  running: "border-amber-400/50 text-amber-300",
  suspended: "border-amber-400/50 text-amber-300",
  open: "border-amber-400/50 text-amber-300",
  rejected: "border-rose-400/50 text-rose-300",
  revoked: "border-rose-400/50 text-rose-300",
  failed: "border-rose-400/50 text-rose-300",
  error: "border-rose-400/50 text-rose-300",
  expired: "border-line text-muted",
  invited: "border-sky-400/50 text-sky-300",
  verified: "border-emerald-400/50 text-emerald-300",
  temporary_password: "border-amber-400/50 text-amber-300",
};

export function Badge({ value }: { value: string }) {
  return (
    <span className={cn("inline-block rounded border px-1.5 py-0.5 font-mono text-[11px]", badgeTones[value] ?? "border-line text-muted")}>
      {value.replace(/_/g, " ")}
    </span>
  );
}

export function Notice({ tone = "error", children }: { tone?: "error" | "ok"; children: ReactNode }) {
  if (!children) {
    return null;
  }
  return (
    <p role={tone === "error" ? "alert" : "status"} className={cn("mt-3 text-sm", tone === "error" ? "text-rose-300" : "text-emerald-300")}>
      {children}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="text-sm text-muted">{children}</p>;
}

export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span title={title} className="font-mono text-xs text-slate-300">
      {children}
    </span>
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
  "w-full rounded border border-line bg-ink px-3 py-2 text-sm text-slate-100 placeholder:text-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-accent";
