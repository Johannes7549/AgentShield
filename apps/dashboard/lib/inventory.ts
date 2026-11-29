// The console's sections and the services it talks about. Statuses describe
// what this revision does, not what is planned.

export type SectionId = "overview" | "approvals" | "agents" | "policies" | "chaos" | "audit";

export interface ConsoleSection {
  id: SectionId;
  name: string;
  summary: string;
}

export interface ServiceStatus {
  name: string;
  address: string;
  readiness: string;
}

export const sections: ConsoleSection[] = [
  {
    id: "overview",
    name: "Overview",
    summary: "Counts, open incidents, and the live event stream from the control plane.",
  },
  {
    id: "approvals",
    name: "Approvals",
    summary: "Tool calls that policy held for a human, with the request shown before you decide.",
  },
  {
    id: "agents",
    name: "Agents",
    summary: "Register an agent's public key, rotate it, suspend, or revoke.",
  },
  {
    id: "policies",
    name: "Policies",
    summary: "Read and change policy documents. Each save appends a version.",
  },
  {
    id: "chaos",
    name: "Chaos",
    summary: "Run catalog scenarios against the gateway's defenses and read the results.",
  },
  {
    id: "audit",
    name: "Audit",
    summary: "The hash-chained audit log, and an export of its head.",
  },
];

export const services: ServiceStatus[] = [
  {
    name: "Control plane",
    address: "127.0.0.1:8080",
    readiness: "This console reads it. Check GET /health/ready for its own readiness.",
  },
  {
    name: "Gateway",
    address: "127.0.0.1:8081",
    readiness: "Not reached by this console. Check GET /health/ready on the gateway.",
  },
  {
    name: "Intelligence",
    address: "127.0.0.1:8082",
    readiness: "Not ready. Content analysis is not implemented.",
  },
];
