"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { tokenFromHash } from "../lib/invite-token";
import { Button, Notice, field, when } from "./ui";

interface Invitation {
  email: string;
  display_name: string;
  organization_name: string;
  expires_at: string;
}

type State =
  | { step: "loading" }
  | { step: "invalid"; message: string }
  | { step: "ready"; token: string; invitation: Invitation }
  | { step: "done"; email: string };

async function call(action: "lookup" | "accept", body: unknown): Promise<Response> {
  return fetch(`/api/invitation/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export function AcceptInvitation() {
  const [state, setState] = useState<State>({ step: "loading" });
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const started = useRef(false);

  useEffect(() => {
    // Read the fragment once. React runs effects twice in development, and the
    // second run would find the token already removed from the address bar.
    if (started.current) {
      return;
    }
    started.current = true;
    const token = tokenFromHash(window.location.hash);
    // Drop the token from the address bar and history once it is read.
    window.history.replaceState(null, "", window.location.pathname);
    if (!token) {
      setState({ step: "invalid", message: "This link is incomplete. Open the link from your invitation email again." });
      return;
    }
    void call("lookup", { token }).then(async (response) => {
      if (!response.ok) {
        setState({ step: "invalid", message: "This invitation is not valid. It may have expired or been used. Ask for a new one." });
        return;
      }
      setState({ step: "ready", token, invitation: (await response.json()) as Invitation });
    });
  }, []);

  const problem =
    password.length > 0 && password.length < 12
      ? "Use at least 12 characters."
      : repeat.length > 0 && repeat !== password
        ? "The two passwords differ."
        : "";

  async function submit(event: FormEvent): Promise<void> {
    event.preventDefault();
    if (state.step !== "ready" || problem || password !== repeat) {
      return;
    }
    setBusy(true);
    setError("");
    try {
      const response = await call("accept", { token: state.token, password });
      if (response.status === 204) {
        setState({ step: "done", email: state.invitation.email });
        return;
      }
      const body = (await response.json().catch(() => ({}))) as { error?: { message?: string } };
      setError(body.error?.message ?? "The invitation could not be accepted.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto max-w-md px-6 py-16">
      <p className="text-xs uppercase tracking-[0.16em] text-muted">AgentShield</p>
      <div className="mt-4 rounded border border-line bg-panel p-6">
        {state.step === "loading" ? <p className="text-sm text-muted">Checking your invitation…</p> : null}
        {state.step === "invalid" ? (
          <>
            <h1 className="text-lg font-semibold">Invitation not valid</h1>
            <Notice>{state.message}</Notice>
          </>
        ) : null}
        {state.step === "ready" ? (
          <form onSubmit={submit} className="space-y-4">
            <div>
              <h1 className="text-lg font-semibold">Join {state.invitation.organization_name}</h1>
              <p className="mt-1 text-sm text-muted">
                Welcome, {state.invitation.display_name}. Choose a password for{" "}
                <span className="font-mono text-slate-200">{state.invitation.email}</span>. This link expires{" "}
                {when(state.invitation.expires_at)} and works once.
              </p>
            </div>
            <input type="email" autoComplete="username" value={state.invitation.email} readOnly hidden />
            <label className="block text-xs text-muted">
              Password
              <input
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className={`${field} mt-1`}
                minLength={12}
                maxLength={128}
                required
              />
            </label>
            <label className="block text-xs text-muted">
              Password again
              <input
                type="password"
                autoComplete="new-password"
                value={repeat}
                onChange={(event) => setRepeat(event.target.value)}
                className={`${field} mt-1`}
                required
              />
            </label>
            <Button type="submit" tone="accent" className="w-full py-2" disabled={busy || !password || password !== repeat || Boolean(problem)}>
              {busy ? "Saving…" : "Set password"}
            </Button>
            <Notice>{problem || error}</Notice>
          </form>
        ) : null}
        {state.step === "done" ? (
          <>
            <h1 className="text-lg font-semibold">You are set up</h1>
            <p className="mt-2 text-sm text-muted">
              Sign in as <span className="font-mono text-slate-200">{state.email}</span> with the password you chose.
            </p>
            <a href="/" className="mt-4 inline-block rounded border border-accent px-3 py-2 text-sm text-accent">
              Go to sign in
            </a>
          </>
        ) : null}
      </div>
    </main>
  );
}
