import type { IconName } from "../components/icons";
import type { Capability } from "./permissions";

// The console's sections and the services it talks about. Statuses describe
// what this revision does, not what is planned.

export type SectionId =
  | "overview"
  | "requests"
  | "rejected"
  | "approvals"
  | "alerts"
  | "agents"
  | "policies"
  | "chaos"
  | "lab"
  | "audit"
  | "members"
  | "account";

/** Sidebar headings, in the order they are drawn. */
export type SectionGroup = "Monitor" | "Control" | "Prove" | "Test" | "Admin";

export const groups: readonly SectionGroup[] = ["Monitor", "Control", "Prove", "Test", "Admin"];

export interface ConsoleSection {
  id: SectionId;
  name: string;
  group: SectionGroup;
  icon: IconName;
  summary: string;
  /** The section is shown only to roles with this capability. */
  requires?: Capability;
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
    group: "Monitor",
    icon: "overview",
    summary: "Live traffic, what was blocked, and open incidents.",
  },
  {
    id: "requests",
    name: "Requests",
    group: "Monitor",
    icon: "requests",
    summary: "Every agent request and the checkpoints it passed or failed, with the call and result as stored.",
    requires: "events.read",
  },
  {
    id: "rejected",
    name: "Rejected",
    group: "Monitor",
    icon: "rejected",
    summary: "Requests the gateway turned away, with the exact reason. The caller only saw a generic error.",
    requires: "events.read",
  },
  {
    id: "alerts",
    name: "Alerts",
    group: "Monitor",
    icon: "alerts",
    summary: "Content the intelligence engine flagged: injection attempts in tool results and secrets in arguments.",
    requires: "alerts.read",
  },
  {
    id: "approvals",
    name: "Approvals",
    group: "Control",
    icon: "approvals",
    summary: "Tool calls that policy held for a human, with the request shown before you decide.",
    requires: "approvals.decide",
  },
  {
    id: "agents",
    name: "Agents",
    group: "Control",
    icon: "agents",
    summary: "Register an agent's public key, rotate it, suspend, or revoke.",
  },
  {
    id: "policies",
    name: "Policies",
    group: "Control",
    icon: "policies",
    summary: "Read and change policy documents. Each save appends a version.",
  },
  {
    id: "audit",
    name: "Audit",
    group: "Prove",
    icon: "audit",
    summary: "The hash-chained audit log, and an export of its head.",
    requires: "audit.read",
  },
  {
    id: "chaos",
    name: "Chaos",
    group: "Test",
    icon: "chaos",
    summary: "Run catalog scenarios against the gateway's defenses and read the results.",
    requires: "chaos.run",
  },
  {
    id: "lab",
    name: "Test lab",
    group: "Test",
    icon: "lab",
    summary: "Send real attacks as a throwaway lab agent and watch each one get refused and recorded. Development only.",
    requires: "lab.run",
  },
  {
    id: "members",
    name: "Members",
    group: "Admin",
    icon: "members",
    summary: "Add people, set their role, and disable access.",
    requires: "members.manage",
  },
  {
    id: "account",
    name: "Account",
    group: "Admin",
    icon: "account",
    summary: "Your role, your session, and your password.",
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
    readiness: "Not reached by this console. The gateway calls it when INTELLIGENCE_URL is set. Check GET /health/ready.",
  },
];
