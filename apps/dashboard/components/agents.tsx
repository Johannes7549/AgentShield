"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { describeError, sendJson } from "../lib/api";
import { can } from "../lib/permissions";
import { FRAMEWORKS, type Agent, type Role } from "../lib/types";
import { Badge, Button, ConfirmButton, Empty, Mono, Notice, Panel, field, shortId, when } from "./ui";

const PUBLIC_KEY = /^[A-Za-z0-9_-]{43}$/;

export function Agents({ agents, loaded, role }: { agents: Agent[]; loaded: boolean; role?: Role }) {
  const manage = can(role, "agents.manage");
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [rotating, setRotating] = useState<string | null>(null);
  const [rotateKey, setRotateKey] = useState("");

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["agents"] });
  const fail = (error: unknown) => setMessage({ tone: "error", text: describeError(error) });

  const lifecycle = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "suspend" | "resume" | "revoke" }) =>
      sendJson<Agent>("POST", `/agents/${id}/${action}`),
    onSuccess: (agent) => {
      setMessage({ tone: "ok", text: `${agent.name} is now ${agent.status}.` });
      void refresh();
    },
    onError: fail,
  });
  const rotate = useMutation({
    mutationFn: ({ id, key }: { id: string; key: string }) =>
      sendJson<{ fingerprint: string }>("POST", `/agents/${id}/credentials/rotate`, { public_key: key }),
    onSuccess: (credential) => {
      setMessage({ tone: "ok", text: `Key rotated. New fingerprint ${credential.fingerprint}.` });
      setRotating(null);
      setRotateKey("");
      void refresh();
    },
    onError: fail,
  });

  return (
    <div className="space-y-6">
      {can(role, "agents.register") ? (
        <Register
          onDone={(agent) => {
            setMessage({ tone: "ok", text: `Registered ${agent.name}. Its id is ${agent.id}.` });
            void refresh();
          }}
          onError={fail}
        />
      ) : null}
      <Panel title={`Registered agents (${agents.length})`}>
        {loaded && agents.length === 0 ? <Empty>No agents are registered yet.</Empty> : null}
        <ul className="space-y-3">
          {agents.map((agent) => (
            <li key={agent.id} className="rounded border border-line bg-ink p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <p className="font-medium">
                    {agent.name} <Badge value={agent.status} />
                  </p>
                  <p className="text-xs text-muted">
                    <Mono title={agent.id}>{agent.id}</Mono> · {agent.framework} · key {agent.credential_status} · registered{" "}
                    {when(agent.registered_at)} · last activity {when(agent.last_activity_at)}
                  </p>
                </div>
                {manage && agent.status !== "revoked" ? (
                  <div className="flex flex-wrap gap-2">
                    <Button onClick={() => setRotating(rotating === agent.id ? null : agent.id)}>Rotate key</Button>
                    {agent.status === "active" ? (
                      <ConfirmButton
                        label="Suspend"
                        confirmLabel="Yes, suspend"
                        question="Block every call from this agent?"
                        disabled={lifecycle.isPending}
                        onConfirm={() => lifecycle.mutate({ id: agent.id, action: "suspend" })}
                      />
                    ) : (
                      <ConfirmButton
                        label="Resume"
                        confirmLabel="Yes, resume"
                        question="Let this agent call again?"
                        tone="accent"
                        disabled={lifecycle.isPending}
                        onConfirm={() => lifecycle.mutate({ id: agent.id, action: "resume" })}
                      />
                    )}
                    <ConfirmButton
                      label="Revoke"
                      confirmLabel="Yes, revoke permanently"
                      question="Revoking cannot be undone."
                      disabled={lifecycle.isPending}
                      onConfirm={() => lifecycle.mutate({ id: agent.id, action: "revoke" })}
                    />
                  </div>
                ) : null}
              </div>
              {rotating === agent.id ? (
                <form
                  className="mt-3 flex flex-wrap items-end gap-2"
                  onSubmit={(event) => {
                    event.preventDefault();
                    rotate.mutate({ id: agent.id, key: rotateKey.trim() });
                  }}
                >
                  <label className="min-w-[20rem] flex-1 text-xs text-muted">
                    New public key for {shortId(agent.id)}
                    <input
                      value={rotateKey}
                      onChange={(event) => setRotateKey(event.target.value)}
                      className={`${field} mt-1 font-mono`}
                      placeholder="43-character base64url Ed25519 public key"
                      spellCheck={false}
                    />
                  </label>
                  <Button type="submit" tone="accent" disabled={!PUBLIC_KEY.test(rotateKey.trim()) || rotate.isPending}>
                    Replace key
                  </Button>
                </form>
              ) : null}
            </li>
          ))}
        </ul>
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      </Panel>
    </div>
  );
}

function Register({ onDone, onError }: { onDone: (agent: Agent) => void; onError: (error: unknown) => void }) {
  const [name, setName] = useState("");
  const [framework, setFramework] = useState<string>("python");
  const [publicKey, setPublicKey] = useState("");
  const create = useMutation({
    mutationFn: () => sendJson<Agent>("POST", "/agents", { name: name.trim(), framework, public_key: publicKey.trim() }),
    onSuccess: (agent) => {
      setName("");
      setPublicKey("");
      onDone(agent);
    },
    onError,
  });
  const valid = name.trim().length > 0 && PUBLIC_KEY.test(publicKey.trim());

  function submit(event: FormEvent): void {
    event.preventDefault();
    if (valid) {
      create.mutate();
    }
  }

  return (
    <Panel title="Register an agent">
      <p className="mb-4 max-w-3xl text-sm text-muted">
        The agent keeps its private key. Paste only its Ed25519 public key. Running{" "}
        <Mono>python examples/sample-agent/agent.py</Mono> prints one as <Mono>public_key</Mono>.
      </p>
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-[1fr_12rem_2fr_auto] md:items-end">
        <label className="text-xs text-muted">
          Name
          <input value={name} onChange={(event) => setName(event.target.value)} className={`${field} mt-1`} maxLength={128} />
        </label>
        <label className="text-xs text-muted">
          Framework
          <select value={framework} onChange={(event) => setFramework(event.target.value)} className={`${field} mt-1`}>
            {FRAMEWORKS.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-muted">
          Public key
          <input
            value={publicKey}
            onChange={(event) => setPublicKey(event.target.value)}
            className={`${field} mt-1 font-mono`}
            placeholder="43-character base64url"
            spellCheck={false}
          />
        </label>
        <Button type="submit" tone="accent" disabled={!valid || create.isPending}>
          Register
        </Button>
      </form>
    </Panel>
  );
}
