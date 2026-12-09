"use client";

import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, getJson } from "../lib/api";
import { sections, services, type SectionId } from "../lib/inventory";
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
import { Button, Notice, field } from "./ui";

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

  return (
    <div className="min-h-screen md:grid md:grid-cols-[232px_1fr]">
      <aside className="border-b border-line bg-panel md:border-b-0 md:border-r">
        <div className="px-5 py-6">
          <p className="text-xs uppercase tracking-[0.16em] text-muted">AgentShield</p>
          <p className="mt-2 text-lg font-semibold">Security operations</p>
        </div>
        <nav aria-label="Console sections" className="px-3 pb-6">
          <ul className="flex gap-1 overflow-x-auto md:block md:space-y-1">
            {visible.map((item) => (
              <li key={item.id}>
                <a
                  href={`#${item.id}`}
                  aria-current={shown === item.id ? "page" : undefined}
                  className={cn(
                    "flex items-center justify-between gap-2 whitespace-nowrap rounded px-3 py-2 text-sm text-slate-200 hover:bg-ink",
                    shown === item.id && "bg-ink text-accent",
                  )}
                >
                  {item.name}
                  {item.id === "approvals" && pending > 0 ? (
                    <span className="rounded bg-amber-400/20 px-1.5 font-mono text-xs text-amber-200">{pending}</span>
                  ) : null}
                  {item.id === "alerts" && alertCount > 0 ? (
                    <span className="rounded bg-rose-400/20 px-1.5 font-mono text-xs text-rose-200">{alertCount}</span>
                  ) : null}
                </a>
              </li>
            ))}
          </ul>
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-6 py-4">
          <div>
            <h1 className="text-base font-semibold">
              {pendingChange ? "Password change required" : sections.find((item) => item.id === shown)?.name}
            </h1>
            <p className="text-sm text-muted">
              {pendingChange ? "One step before you can use the console." : sections.find((item) => item.id === shown)?.summary}
            </p>
          </div>
          {session.data ? (
            <div className="flex items-center gap-3">
              <span className="text-right text-xs text-muted">
                {session.data.display_name}
                <span className="block font-mono text-accent">{session.data.role}</span>
              </span>
              <Button onClick={signOut}>Sign out</Button>
            </div>
          ) : null}
        </header>
        <main className="px-6 py-8">
          {signedOut ? (
            <SignIn onSignedIn={() => void queryClient.invalidateQueries()} />
          ) : session.isPending || (signedIn && agents.isPending) ? (
            <p className="text-sm text-muted">Loading…</p>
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
    <div className="mx-auto max-w-md space-y-8">
      <form onSubmit={submit} className="space-y-4 rounded border border-line bg-panel p-6">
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
      <table className="w-full text-left text-sm">
        <caption className="mb-2 text-left text-xs uppercase tracking-[0.14em] text-muted">Services</caption>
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
    </div>
  );
}
