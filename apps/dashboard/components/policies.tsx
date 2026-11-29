"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { describeError, getJson, sendJson } from "../lib/api";
import { POLICY_TEMPLATE, parsePolicyDraft } from "../lib/policy-draft";
import { can } from "../lib/permissions";
import type { Agent, Page, Policy, PolicyWithDocument, Role } from "../lib/types";
import { Badge, Button, Empty, Mono, Notice, Panel, field, shortId } from "./ui";

export function Policies({ agents, role }: { agents: Agent[]; role?: Role }) {
  const editable = can(role, "policies.edit");
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState<string | "new" | null>(null);
  const policies = useQuery({ queryKey: ["policies"], queryFn: () => getJson<Page<Policy>>("/policies") });
  const names = new Map(agents.map((agent) => [agent.id, agent.name]));
  const items = policies.data?.items ?? [];

  return (
    <div className="grid gap-6 xl:grid-cols-[22rem_1fr]">
      <Panel
        title="Policies"
        action={
          editable ? (
            <Button tone="accent" onClick={() => setSelected("new")}>
              New policy
            </Button>
          ) : undefined
        }
      >
        {policies.isError ? <Notice>{describeError(policies.error)}</Notice> : null}
        {policies.isSuccess && items.length === 0 ? <Empty>No policies yet. Without one, every call is denied.</Empty> : null}
        <ul className="space-y-2">
          {items.map((policy) => (
            <li key={policy.id}>
              <button
                type="button"
                onClick={() => setSelected(policy.id)}
                aria-current={selected === policy.id}
                className="w-full rounded border border-line bg-ink p-3 text-left hover:border-accent aria-[current=true]:border-accent"
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="font-medium">{policy.name}</span>
                  <Badge value={policy.status} />
                </span>
                <span className="mt-1 block text-xs text-muted">
                  {policy.scope === "organization"
                    ? "Whole organization"
                    : `Agent ${names.get(policy.agent_id ?? "") ?? shortId(policy.agent_id ?? "")}`}{" "}
                  · version {policy.current_version}
                </span>
              </button>
            </li>
          ))}
        </ul>
      </Panel>
      {selected === "new" && editable ? (
        <NewPolicy
          agents={agents}
          onCreated={(policy) => {
            void queryClient.invalidateQueries({ queryKey: ["policies"] });
            setSelected(policy.id);
          }}
        />
      ) : selected ? (
        <EditPolicy key={selected} policyId={selected} editable={editable} />
      ) : (
        <Panel title="Policy document">
          <Empty>Select a policy to read or change it.</Empty>
        </Panel>
      )}
    </div>
  );
}

function EditPolicy({ policyId, editable }: { policyId: string; editable: boolean }) {
  const queryClient = useQueryClient();
  const policy = useQuery({
    queryKey: ["policy", policyId],
    queryFn: () => getJson<PolicyWithDocument>(`/policies/${policyId}`),
  });
  const [text, setText] = useState("");
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  useEffect(() => {
    if (policy.data) {
      setText(JSON.stringify(policy.data.document, null, 2));
    }
  }, [policy.data]);
  const original = policy.data ? JSON.stringify(policy.data.document, null, 2) : "";
  const draft = parsePolicyDraft(text);
  const save = useMutation({
    mutationFn: (document: unknown) => sendJson<Policy>("PUT", `/policies/${policyId}`, { document }),
    onSuccess: (saved) => {
      setMessage({ tone: "ok", text: `Saved as version ${saved.current_version}. The gateway uses it for the next call.` });
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
      void queryClient.invalidateQueries({ queryKey: ["policy", policyId] });
    },
    onError: (error) => setMessage({ tone: "error", text: describeError(error) }),
  });

  return (
    <Panel title={policy.data ? `${policy.data.name} · version ${policy.data.current_version}` : "Policy document"}>
      {policy.isError ? <Notice>{describeError(policy.error)}</Notice> : null}
      <p className="mb-3 text-sm text-muted">
        Saving appends a new version. Earlier versions are kept and cannot be edited. Deny wins over approval, and approval
        wins over allow.
      </p>
      <PolicyEditor value={text} onChange={setText} readOnly={!editable} />
      {!draft.ok && text ? <Notice>{draft.message}</Notice> : null}
      <div className={editable ? "mt-3 flex flex-wrap gap-2" : "hidden"}>
        <Button
          tone="accent"
          disabled={!draft.ok || text === original || save.isPending}
          onClick={() => draft.ok && save.mutate(draft.document)}
        >
          Save new version
        </Button>
        <Button disabled={text === original} onClick={() => setText(original)}>
          Discard changes
        </Button>
      </div>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
    </Panel>
  );
}

function NewPolicy({ agents, onCreated }: { agents: Agent[]; onCreated: (policy: Policy) => void }) {
  const [name, setName] = useState("");
  const [scope, setScope] = useState<"organization" | "agent">("organization");
  const [agentId, setAgentId] = useState("");
  const [text, setText] = useState(POLICY_TEMPLATE);
  const [error, setError] = useState("");
  const draft = parsePolicyDraft(text);
  const create = useMutation({
    mutationFn: (document: unknown) =>
      sendJson<Policy>("POST", "/policies", {
        name: name.trim(),
        scope,
        ...(scope === "agent" ? { agent_id: agentId } : {}),
        document,
      }),
    onSuccess: onCreated,
    onError: (failure) => setError(describeError(failure)),
  });
  const ready = draft.ok && name.trim().length > 0 && (scope === "organization" || agentId !== "");
  const usable = agents.filter((agent) => agent.status !== "revoked");

  return (
    <Panel title="New policy">
      <div className="grid gap-3 md:grid-cols-3">
        <label className="text-xs text-muted">
          Name
          <input value={name} onChange={(event) => setName(event.target.value)} className={`${field} mt-1`} maxLength={128} />
        </label>
        <label className="text-xs text-muted">
          Applies to
          <select
            value={scope}
            onChange={(event) => setScope(event.target.value as "organization" | "agent")}
            className={`${field} mt-1`}
          >
            <option value="organization">Whole organization</option>
            <option value="agent">One agent</option>
          </select>
        </label>
        {scope === "agent" ? (
          <label className="text-xs text-muted">
            Agent
            <select value={agentId} onChange={(event) => setAgentId(event.target.value)} className={`${field} mt-1`}>
              <option value="">Choose an agent</option>
              {usable.map((agent) => (
                <option key={agent.id} value={agent.id}>
                  {agent.name} ({shortId(agent.id)})
                </option>
              ))}
            </select>
          </label>
        ) : null}
      </div>
      <div className="mt-3">
        <PolicyEditor value={text} onChange={setText} />
      </div>
      {!draft.ok ? <Notice>{draft.message}</Notice> : null}
      <div className="mt-3">
        <Button tone="accent" disabled={!ready || create.isPending} onClick={() => draft.ok && create.mutate(draft.document)}>
          Create policy
        </Button>
      </div>
      {error ? <Notice>{error}</Notice> : null}
    </Panel>
  );
}

function PolicyEditor({
  value,
  onChange,
  readOnly,
}: {
  value: string;
  onChange: (value: string) => void;
  readOnly?: boolean;
}) {
  return (
    <label className="block text-xs text-muted">
      Document (JSON). Actions look like <Mono>tickets.read</Mono>.
      <textarea
        value={value}
        onChange={(event) => onChange(event.target.value)}
        readOnly={readOnly}
        spellCheck={false}
        rows={18}
        className={`${field} mt-1 font-mono text-xs leading-5`}
      />
    </label>
  );
}
