"use client";

import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, getJson } from "../lib/api";
import { groups, sections, services, type SectionId } from "../lib/inventory";
import { can } from "../lib/permissions";
import type { Agent, Alert, Approval, CurrentSession, Page } from "../lib/types";
import { cn } from "../lib/utils";
import { Agents } from "./agents";
import { Approvals } from "./approvals";
import { Alerts } from "./alerts";
import { Chaos } from "./chaos";
import { Lab, labIsOff, useLab } from "./lab";
import { Account, ChangePassword, Members } from "./members";
import { Audit, Overview } from "./overview";
import { Policies } from "./policies";
import { Rejected, Requests } from "./requests";
import { Icon } from "./icons";
import { Button, Notice, Skeleton, field } from "./ui";

const client = new QueryClient({
  defaultOptions: {
    queries: {
      // A 401 or 403 will not fix itself by retrying.
      retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
    },
  },
});

export function LiveConsole() {
  return (
    <QueryClientProvider client={client}>
      <ConsoleShell />
    </QueryClientProvider>
  );
}

// #requests/<execution id> and #rejected/<event id> open one record.
function routeFromHash(): { section: SectionId; detail?: string } {
  if (typeof window === "undefined") {
    return { section: "overview" };
  }
  const [id, detail] = window.location.hash.slice(1).split("/", 2);
  const section = sections.some((item) => item.id === id) ? (id as SectionId) : "overview";
  return { section, detail: detail && /^[0-9a-f-]{36}$/i.test(detail) ? detail : undefined };
}

function ConsoleShell() {
  const queryClient = useQueryClient();
  const [route, setRoute] = useState<{ section: SectionId; detail?: string }>({ section: "overview" });
  const section = route.section;
  useEffect(() => {
    setRoute(routeFromHash());
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // The current session is the sign-in check: 401 means signed out.
  const session = useQuery({
    queryKey: ["session"],
    queryFn: () => getJson<CurrentSession>("/sessions/current"),
    refetchInterval: 30000,
  });
  const signedOut = session.error instanceof ApiError && session.error.status === 401;
  // A temporary password must be replaced before anything else. The control
  // plane refuses every other route until then, so nothing else is loaded.
  const pendingChange = session.data?.must_change_password === true;
  const signedIn = session.isSuccess && !pendingChange;
  const role = session.data?.role;
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => getJson<Page<Agent>>("/agents?limit=200"),
    enabled: signedIn,
    refetchInterval: 10000,
  });
  const approvals = useQuery({
    queryKey: ["approvals"],
    queryFn: () => getJson<Page<Approval>>("/approvals"),
    enabled: signedIn && can(role, "approvals.decide"),
    refetchInterval: 5000,
  });
  // The lab section appears only when the control plane says it is on.
  const lab = useLab(signedIn && can(role, "lab.run"));
  const labOn = lab.isSuccess || (lab.isError && !labIsOff(lab.error));
  const visible = pendingChange
    ? []
    : sections.filter((item) => (!item.requires || can(role, item.requires)) && (item.id !== "lab" || labOn));
  const shown: SectionId = visible.some((item) => item.id === section) ? section : "overview";
  const pending = (approvals.data?.items ?? []).filter((item) => item.status === "pending").length;
  const openAlerts = useQuery({
    queryKey: ["alerts", "open"],
    queryFn: () => getJson<Page<Alert>>("/alerts?status=open"),
    enabled: signedIn && can(role, "alerts.read"),
    refetchInterval: 10000,
  });
  const alertCount = openAlerts.data?.items.length ?? 0;
  const agentList = agents.data?.items ?? [];

  async function signOut(): Promise<void> {
    await fetch("/api/session", { method: "DELETE" });
    queryClient.clear();
    await session.refetch();
  }

  const current = sections.find((item) => item.id === shown);

  if (signedOut) {
    return <SignIn onSignedIn={() => void queryClient.invalidateQueries()} />;
  }

  return (
    <div className="min-h-screen md:grid md:grid-cols-[248px_1fr]">
      <aside className="border-b border-line bg-panel/80 backdrop-blur md:sticky md:top-0 md:h-screen md:overflow-y-auto md:border-b-0 md:border-r">
        <div className="flex items-center gap-3 px-5 py-5">
          <Logo />
          <div>
            <p className="text-[15px] font-semibold tracking-tight">AgentShield</p>
            <p className="text-[11px] text-muted">Security operations</p>
          </div>
        </div>
        <nav aria-label="Console sections" className="px-3 pb-6">
          <div className="flex gap-1 overflow-x-auto md:block md:space-y-5">
            {groups.map((group) => {
              const items = visible.filter((item) => item.group === group);
              if (items.length === 0) {
                return null;
              }
              return (
                <div key={group} className="flex gap-1 md:block">
                  <p className="hidden px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500 md:block">
                    {group}
                  </p>
                  <ul className="flex gap-1 md:block md:space-y-0.5">
                    {items.map((item) => (
                      <li key={item.id}>
                        <a
                          href={`#${item.id}`}
                          aria-current={shown === item.id ? "page" : undefined}
                          className={cn(
                            "group relative flex items-center gap-2.5 whitespace-nowrap rounded-lg px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-raised hover:text-slate-100",
                            shown === item.id && "bg-accent/10 text-accent hover:bg-accent/10 hover:text-accent",
                          )}
                        >
                          {shown === item.id ? (
                            <span aria-hidden className="absolute inset-y-1.5 left-0 hidden w-0.5 rounded-full bg-accent md:block" />
                          ) : null}
                          <Icon name={item.icon} className="h-4 w-4 opacity-80" />
                          <span className="flex-1">{item.name}</span>
                          {item.id === "approvals" && pending > 0 ? (
                            <span className="rounded-full bg-warn/20 px-2 text-[11px] font-semibold text-amber-200">{pending}</span>
                          ) : null}
                          {item.id === "alerts" && alertCount > 0 ? (
                            <span className="rounded-full bg-bad/20 px-2 text-[11px] font-semibold text-rose-200">{alertCount}</span>
                          ) : null}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-line bg-ink/75 px-6 py-4 backdrop-blur md:px-8">
          <div className="flex items-center gap-3">
            {current && !pendingChange ? (
              <span className="hidden h-9 w-9 place-items-center rounded-lg border border-line bg-raised text-accent sm:grid">
                <Icon name={current.icon} />
              </span>
            ) : null}
            <div>
              <h1 className="text-lg font-semibold tracking-tight">{pendingChange ? "Password change required" : current?.name}</h1>
              <p className="max-w-3xl text-sm text-muted">
                {pendingChange ? "One step before you can use the console." : current?.summary}
              </p>
            </div>
          </div>
          {session.data ? (
            <div className="flex items-center gap-3">
              <span className="flex items-center gap-2.5 rounded-full border border-line bg-raised py-1 pl-1 pr-3">
                <span className="grid h-7 w-7 place-items-center rounded-full bg-accent/15 text-xs font-semibold text-accent">
                  {initials(session.data.display_name)}
                </span>
                <span className="text-xs leading-tight">
                  <span className="block text-slate-200">{session.data.display_name}</span>
                  <span className="block capitalize text-muted">{session.data.role}</span>
                </span>
              </span>
              <Button onClick={signOut} aria-label="Sign out">
                <Icon name="signout" />
                <span className="hidden sm:inline">Sign out</span>
              </Button>
            </div>
          ) : null}
        </header>
        <main className="animate-fade-in px-6 py-8 md:px-8" key={`${shown}/${route.detail ?? ""}`}>
          {session.isPending || (signedIn && agents.isPending) ? (
            <Skeleton rows={6} />
          ) : session.isError ? (
            <Notice>Could not reach the control plane: {session.error.message}</Notice>
          ) : session.data && pendingChange ? (
            <div className="mx-auto max-w-md">
              <ChangePassword
                title="Choose your own password"
                intro="You signed in with a temporary password someone else chose. Replace it to continue."
                onChanged={() => void queryClient.invalidateQueries()}
              />
            </div>
          ) : session.data ? (
            <>
              {shown === "overview" ? <Overview agents={agentList} pendingApprovals={pending} role={role} /> : null}
              {shown === "requests" ? <Requests agents={agentList} executionId={route.detail} /> : null}
              {shown === "rejected" ? <Rejected agents={agentList} eventId={route.detail} /> : null}
              {shown === "approvals" ? <Approvals agents={agentList} /> : null}
              {shown === "alerts" ? <Alerts agents={agentList} role={role} /> : null}
              {shown === "agents" ? <Agents agents={agentList} loaded={agents.isSuccess} role={role} /> : null}
              {shown === "policies" ? <Policies agents={agentList} role={role} /> : null}
              {shown === "chaos" ? <Chaos agents={agentList} /> : null}
              {shown === "lab" ? <Lab /> : null}
              {shown === "audit" ? <Audit /> : null}
              {shown === "members" ? <Members session={session.data} /> : null}
              {shown === "account" ? <Account session={session.data} /> : null}
            </>
          ) : null}
        </main>
      </div>
    </div>
  );
}

function SignIn({ onSignedIn }: { onSignedIn: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent): Promise<void> {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const response = await fetch("/api/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!response.ok) {
        setError(response.status === 401 ? "Email or password is wrong." : "Sign-in failed.");
        return;
      }
      setPassword("");
      onSignedIn();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-screen place-items-center px-6 py-12">
    <div className="w-full max-w-md animate-fade-in space-y-8">
      <div className="flex flex-col items-center gap-3 text-center">
        <Logo size="lg" />
        <div>
          <p className="text-2xl font-semibold tracking-tight">AgentShield</p>
          <p className="mt-1 text-sm text-muted">Every agent action signed, checked, and on the record.</p>
        </div>
      </div>
      <form onSubmit={submit} className="space-y-4 rounded-xl border border-line bg-panel/90 p-6 shadow-card backdrop-blur">
        <div>
          <h2 className="text-lg font-semibold">Sign in</h2>
          <p className="mt-1 text-sm text-muted">
            The console calls the control plane for you. It never holds agent keys.
          </p>
        </div>
        <label className="block text-xs text-muted">
          Email
          <input
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            className={`${field} mt-1`}
            required
          />
        </label>
        <label className="block text-xs text-muted">
          Password
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className={`${field} mt-1`}
            required
          />
        </label>
        <Button type="submit" tone="accent" disabled={busy} className="w-full py-2">
          {busy ? "Signing in…" : "Sign in"}
        </Button>
        <Notice>{error}</Notice>
      </form>
      <details className="rounded-xl border border-line bg-panel/60 px-4 py-3 text-sm">
        <summary className="cursor-pointer text-xs uppercase tracking-[0.14em] text-muted">Services</summary>
        <table className="mt-2 w-full text-left text-sm">
          <tbody>
            {services.map((service) => (
              <tr key={service.name} className="border-t border-line align-top">
                <th scope="row" className="py-2 pr-3 font-medium">
                  {service.name}
                  <span className="block font-mono text-xs font-normal text-muted">{service.address}</span>
                </th>
                <td className="py-2 text-xs text-muted">{service.readiness}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
    </div>
  );
}

function Logo({ size = "md" }: { size?: "md" | "lg" }) {
  return (
    <span
      className={cn(
        "grid place-items-center rounded-xl border border-accent/30 bg-gradient-to-br from-accent/25 to-info/10 text-accent shadow-[0_0_24px_-6px_rgba(94,234,212,0.5)]",
        size === "lg" ? "h-14 w-14" : "h-9 w-9",
      )}
    >
      <Icon name="shield" className={size === "lg" ? "h-7 w-7" : "h-5 w-5"} />
    </span>
  );
}

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  return (parts.length > 1 ? parts[0][0] + parts[parts.length - 1][0] : (parts[0] ?? "?").slice(0, 2)).toUpperCase();
}
