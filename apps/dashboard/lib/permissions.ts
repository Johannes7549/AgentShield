// What each role may do, mirrored from the control plane's @Roles decorators.
// The control plane still enforces every rule. This map only decides what the
// console shows, so a role does not see buttons that would return 403.

export type Role = "owner" | "admin" | "operator" | "auditor" | "approver";

export type Capability =
  | "agents.register"
  | "agents.manage"
  | "approvals.decide"
  | "policies.edit"
  | "chaos.run"
  | "events.read"
  | "incidents.read"
  | "audit.read"
  | "members.manage"
  | "alerts.read"
  | "alerts.manage"
  | "evidence.read"
  | "metrics.read"
  | "lab.run";

const RULES: Record<Capability, readonly Role[]> = {
  "agents.register": ["owner", "admin", "operator"],
  "agents.manage": ["owner", "admin"],
  "approvals.decide": ["owner", "admin", "approver"],
  "policies.edit": ["owner", "admin"],
  "chaos.run": ["owner", "admin"],
  "events.read": ["owner", "admin", "auditor", "operator"],
  "incidents.read": ["owner", "admin", "auditor"],
  "audit.read": ["owner", "admin", "auditor"],
  "members.manage": ["owner", "admin"],
  "alerts.read": ["owner", "admin", "auditor"],
  "alerts.manage": ["owner", "admin"],
  "evidence.read": ["owner", "admin", "auditor"],
  "metrics.read": ["owner", "admin", "auditor", "operator"],
  "lab.run": ["owner", "admin"],
};

export function can(role: Role | undefined, capability: Capability): boolean {
  return role !== undefined && RULES[capability].includes(role);
}

/** Roles an actor may assign. Only an owner grants owner. */
export function assignableRoles(actor: Role | undefined): Role[] {
  if (actor === "owner") {
    return ["owner", "admin", "operator", "auditor", "approver"];
  }
  if (actor === "admin") {
    return ["admin", "operator", "auditor", "approver"];
  }
  return [];
}
