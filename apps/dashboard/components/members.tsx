"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import { assignableRoles } from "../lib/permissions";
import type { CurrentSession, Member, NewMember, Page, Role } from "../lib/types";
import { Badge, Button, ConfirmButton, Empty, Mono, Notice, Panel, field, when } from "./ui";

export function Members({ session }: { session: CurrentSession }) {
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [issued, setIssued] = useState<{ email: string; password: string } | null>(null);
  const resend = useMutation({
    mutationFn: (userId: string) => sendJson<Member>("POST", `/members/${userId}/invitation`),
    onSuccess: (member) => setMessage({ tone: "ok", text: `A new invitation was emailed to ${member.email}. The old link no longer works.` }),
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });
  const members = useQuery({ queryKey: ["members"], queryFn: () => getJson<Page<Member>>("/members") });
  const roles = assignableRoles(session.role);

  const change = useMutation({
    mutationFn: ({ userId, body }: { userId: string; body: { role?: Role; status?: "active" | "disabled" } }) =>
      sendJson<Member>("PATCH", `/members/${userId}`, body),
    onSuccess: (member) => {
      setMessage({ tone: "ok", text: `${member.email} is now ${member.role}, ${member.status}.` });
      void queryClient.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });

  const items = members.data?.items ?? [];
  return (
    <div className="space-y-6">
      <AddMember
        roles={roles}
        onAdded={(member) => {
          if (member.delivery === "temporary_password") {
            setIssued({ email: member.email, password: member.temporary_password });
            setMessage(null);
          } else {
            setIssued(null);
            setMessage({ tone: "ok", text: `Invitation emailed to ${member.email}. The link works once and expires in 72 hours.` });
          }
          void queryClient.invalidateQueries({ queryKey: ["members"] });
        }}
        onError={(error) => setMessage({ tone: "error", text: describeError(error) })}
      />
      {issued ? (
        <section role="status" className="rounded border border-amber-400/50 bg-amber-400/5 p-4">
          <p className="text-sm font-medium text-amber-200">Temporary password for {issued.email}</p>
          <p className="mt-2 break-all font-mono text-sm text-slate-100">{issued.password}</p>
          <p className="mt-2 text-xs text-muted">
            It is shown once and cannot be recovered. Give it to them privately. They must replace it the first time
            they sign in.
          </p>
          <Button className="mt-3" onClick={() => setIssued(null)}>
            I have saved it
          </Button>
        </section>
      ) : null}
      <Panel title={`Members (${items.length})`}>
        {members.isError ? <Notice>{describeError(members.error)}</Notice> : null}
        {members.isSuccess && items.length === 0 ? <Empty>No members.</Empty> : null}
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-muted">
            <tr>
              <th className="py-2 font-medium">Person</th>
              <th className="py-2 font-medium">Role</th>
              <th className="py-2 font-medium">Status</th>
              <th className="py-2 font-medium">Joined</th>
              <th className="py-2 font-medium">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {items.map((member) => {
              const self = member.user_id === session.user_id;
              const locked = self || (member.role === "owner" && session.role !== "owner");
              return (
                <tr key={member.user_id} className="border-t border-line align-middle">
                  <td className="py-2">
                    {member.display_name} {self ? <span className="text-xs text-muted">(you)</span> : null}
                    <span className="block">
                      <Mono>{member.email}</Mono>
                    </span>
                  </td>
                  <td className="py-2">
                    {locked ? (
                      <Badge value={member.role} />
                    ) : (
                      <select
                        aria-label={`Role for ${member.email}`}
                        value={member.role}
                        disabled={change.isPending}
                        onChange={(event) =>
                          change.mutate({ userId: member.user_id, body: { role: event.target.value as Role } })
                        }
                        className={`${field} w-36 py-1`}
                      >
                        {roles.map((role) => (
                          <option key={role} value={role}>
                            {role}
                          </option>
                        ))}
                      </select>
                    )}
                  </td>
                  <td className="py-2">
                    <span className="inline-flex flex-wrap gap-1">
                      <Badge value={member.status} />
                      {member.invitation_pending ? <Badge value="invited" /> : null}
                      {member.must_change_password ? <Badge value="temporary_password" /> : null}
                    </span>
                  </td>
                  <td className="py-2 text-xs text-muted">{when(member.joined_at)}</td>
                  <td className="space-x-2 py-2 text-right">
                    {!locked && member.invitation_pending && member.status === "active" ? (
                      <Button disabled={resend.isPending} onClick={() => resend.mutate(member.user_id)}>
                        Resend invitation
                      </Button>
                    ) : null}
                    {locked ? null : member.status === "active" ? (
                      <ConfirmButton
                        label="Disable"
                        confirmLabel="Yes, disable"
                        question="Sign them out and block sign-in?"
                        disabled={change.isPending}
                        onConfirm={() => change.mutate({ userId: member.user_id, body: { status: "disabled" } })}
                      />
                    ) : (
                      <Button
                        disabled={change.isPending}
                        onClick={() => change.mutate({ userId: member.user_id, body: { status: "active" } })}
                      >
                        Enable
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      </Panel>
    </div>
  );
}

function AddMember({
  roles,
  onAdded,
  onError,
}: {
  roles: Role[];
  onAdded: (member: NewMember) => void;
  onError: (error: unknown) => void;
}) {
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("operator");
  const add = useMutation({
    mutationFn: () =>
      sendJson<NewMember>("POST", "/members", {
        email: email.trim(),
        display_name: name.trim(),
        role,
      }),
    onSuccess: (member) => {
      setEmail("");
      setName("");
      onAdded(member);
    },
    onError,
  });
  function submit(event: FormEvent): void {
    event.preventDefault();
    add.mutate();
  }
  return (
    <Panel title="Add a member">
      <p className="mb-4 max-w-3xl text-sm text-muted">
        If mail is configured, they get an emailed link to choose their own password. Otherwise AgentShield shows a
        temporary password once, and they must replace it when they first sign in. Roles: owners and admins manage everything,
        operators register agents, approvers decide held calls, and auditors read events, incidents, and the audit log.
      </p>
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-[2fr_1.5fr_10rem_auto] md:items-end">
        <label className="text-xs text-muted">
          Email
          <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} className={`${field} mt-1`} required />
        </label>
        <label className="text-xs text-muted">
          Name
          <input value={name} onChange={(event) => setName(event.target.value)} className={`${field} mt-1`} maxLength={128} required />
        </label>
        <label className="text-xs text-muted">
          Role
          <select value={role} onChange={(event) => setRole(event.target.value as Role)} className={`${field} mt-1`}>
            {roles.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <Button type="submit" tone="accent" disabled={add.isPending || !email.trim() || !name.trim()}>
          Add member
        </Button>
      </form>
    </Panel>
  );
}

export function Account({ session }: { session: CurrentSession }) {
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Panel title="You">
        <dl className="grid grid-cols-[8rem_1fr] gap-y-2 text-sm">
          <dt className="text-muted">Name</dt>
          <dd>{session.display_name}</dd>
          <dt className="text-muted">Email</dt>
          <dd>
            <Mono>{session.email}</Mono>
          </dd>
          <dt className="text-muted">Role</dt>
          <dd>
            <Badge value={session.role} />
          </dd>
          <dt className="text-muted">Session ends</dt>
          <dd>{when(session.expires_at)}</dd>
        </dl>
      </Panel>
      <ChangePassword title="Change password" />
    </div>
  );
}

export function ChangePassword({
  title,
  intro,
  onChanged,
}: {
  title: string;
  intro?: string;
  onChanged?: () => void;
}) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const change = useMutation({
    mutationFn: () => sendJson<void>("POST", "/sessions/current/password", { current_password: current, new_password: next }),
    onSuccess: () => {
      setCurrent("");
      setNext("");
      setRepeat("");
      setMessage({ tone: "ok", text: "Password changed. Your other sessions were signed out." });
      onChanged?.();
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });
  const problem =
    next.length > 0 && next.length < 12
      ? "Use at least 12 characters."
      : repeat.length > 0 && repeat !== next
        ? "The two new passwords differ."
        : next.length > 0 && next === current
          ? "Choose a password different from the current one."
          : "";

  return (
    <Panel title={title}>
      {intro ? <p className="mb-4 text-sm text-muted">{intro}</p> : null}
      <form
        className="space-y-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (!problem) {
            change.mutate();
          }
        }}
      >
        <label className="block text-xs text-muted">
          Current password
          <input
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
            className={`${field} mt-1`}
            required
          />
        </label>
        <label className="block text-xs text-muted">
          New password
          <input
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(event) => setNext(event.target.value)}
            className={`${field} mt-1`}
            minLength={12}
            maxLength={128}
            required
          />
        </label>
        <label className="block text-xs text-muted">
          New password again
          <input
            type="password"
            autoComplete="new-password"
            value={repeat}
            onChange={(event) => setRepeat(event.target.value)}
            className={`${field} mt-1`}
            required
          />
        </label>
        <Button type="submit" tone="accent" disabled={change.isPending || !current || !next || repeat !== next || Boolean(problem)}>
          Change password
        </Button>
        {problem ? <Notice>{problem}</Notice> : null}
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      </form>
    </Panel>
  );
}
