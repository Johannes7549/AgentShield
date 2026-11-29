"use client";

import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, getJson } from "../lib/api";
import { sections, services, type SectionId } from "../lib/inventory";
import type { Agent, Approval, Page } from "../lib/types";
import { cn } from "../lib/utils";
import { Agents } from "./agents";
import { Approvals } from "./approvals";
import { Chaos } from "./chaos";
import { Audit, Overview } from "./overview";
import { Policies } from "./policies";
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

function sectionFromHash(): SectionId {
  if (typeof window === "undefined") {
    return "overview";
  }
  const id = window.location.hash.slice(1);
  return sections.some((section) => section.id === id) ? (id as SectionId) : "overview";
}

function ConsoleShell() {
  const queryClient = useQueryClient();
  const [section, setSection] = useState<SectionId>("overview");
  useEffect(() => {
    setSection(sectionFromHash());
    const onHash = () => setSection(sectionFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // The agent list doubles as the session check: 401 means signed out.
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => getJson<Page<Agent>>("/agents?limit=200"),
    refetchInterval: 10000,
  });
  const signedOut = agents.error instanceof ApiError && agents.error.status === 401;
  const signedIn = agents.isSuccess;
  const approvals = useQuery({
    queryKey: ["approvals"],
    queryFn: () => getJson<Page<Approval>>("/approvals"),
    enabled: signedIn,
    refetchInterval: 5000,
  });
  const pending = (approvals.data?.items ?? []).filter((item) => item.status === "pending").length;
  const agentList = agents.data?.items ?? [];

  async function signOut(): Promise<void> {
    await fetch("/api/session", { method: "DELETE" });
    queryClient.clear();
    await agents.refetch();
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
            {sections.map((item) => (
              <li key={item.id}>
                <a
                  href={`#${item.id}`}
                  aria-current={section === item.id ? "page" : undefined}
                  className={cn(
                    "flex items-center justify-between gap-2 whitespace-nowrap rounded px-3 py-2 text-sm text-slate-200 hover:bg-ink",
                    section === item.id && "bg-ink text-accent",
                  )}
                >
                  {item.name}
                  {item.id === "approvals" && pending > 0 ? (
                    <span className="rounded bg-amber-400/20 px-1.5 font-mono text-xs text-amber-200">{pending}</span>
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
            <h1 className="text-base font-semibold">{sections.find((item) => item.id === section)?.name}</h1>
            <p className="text-sm text-muted">{sections.find((item) => item.id === section)?.summary}</p>
          </div>
          {signedIn ? (
            <Button onClick={signOut}>Sign out</Button>
          ) : null}
        </header>
        <main className="px-6 py-8">
          {signedOut ? (
            <SignIn onSignedIn={() => void queryClient.invalidateQueries()} />
          ) : agents.isPending ? (
            <p className="text-sm text-muted">Loading…</p>
          ) : agents.isError ? (
            <Notice>Could not reach the control plane: {agents.error.message}</Notice>
          ) : (
            <>
              {section === "overview" ? <Overview agents={agentList} pendingApprovals={pending} /> : null}
              {section === "approvals" ? <Approvals agents={agentList} /> : null}
              {section === "agents" ? <Agents agents={agentList} loaded={agents.isSuccess} /> : null}
              {section === "policies" ? <Policies agents={agentList} /> : null}
              {section === "chaos" ? <Chaos agents={agentList} /> : null}
              {section === "audit" ? <Audit /> : null}
            </>
          )}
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
