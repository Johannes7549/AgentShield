// Shapes returned by the control plane. See docs/api/control-plane.openapi.yaml.

import type { Role } from "./permissions";

export type { Role };

export interface Page<T> {
  items: T[];
  next_cursor?: string | null;
}

export interface Agent {
  id: string;
  name: string;
  framework: string;
  status: "active" | "suspended" | "revoked";
  credential_status: "active" | "rotated" | "revoked" | "none";
  registered_at: string;
  last_activity_at: string | null;
}

export interface Approval {
  id: string;
  agent_id: string;
  status: "pending" | "approved" | "rejected" | "expired" | "consumed";
  payload_hash: string;
  expires_at: string;
  created_at: string;
  reason: string | null;
  request: {
    tool_name: string;
    operation: string;
    resource: string;
    arguments: Record<string, unknown>;
    requested_at: string;
  } | null;
}

export interface Policy {
  id: string;
  name: string;
  scope: "organization" | "agent";
  agent_id: string | null;
  status: "draft" | "active" | "archived";
  current_version: number;
}

export interface PolicyWithDocument extends Policy {
  document: unknown;
}

export interface Incident {
  id: string;
  severity: "low" | "medium" | "high" | "critical";
  status: "open" | "investigating" | "resolved" | "false_positive";
  title: string;
  detection_reason: string;
}

export interface SecurityEvent {
  id: string;
  event_type: string;
  occurred_at: string;
  agent_id?: string | null;
  execution_id?: string | null;
  payload_redacted?: Record<string, unknown>;
}

export interface ChainLink {
  sequence: number;
  prev_hash: string;
  event_hash: string;
}

export interface SecurityEventDetail extends SecurityEvent {
  audit: ChainLink | null;
}

export interface Journey {
  execution: {
    id: string;
    agent_id: string;
    agent_name: string | null;
    status: string;
    started_at: string;
    ended_at: string | null;
    metadata: Record<string, unknown>;
  };
  invocations: {
    id: string;
    tool_name: string;
    operation: string;
    resource: string;
    arguments_redacted: Record<string, unknown>;
    arguments_hash: string;
    requested_at: string;
    decision: {
      id: string;
      outcome: string;
      risk_level: string;
      explanation: Record<string, unknown>;
      decided_at: string;
    } | null;
    approval: {
      id: string;
      status: string;
      expires_at: string;
      decided_by: string | null;
      decided_at: string | null;
      decision_reason: string | null;
      consumed_at: string | null;
    } | null;
  }[];
  events: (SecurityEvent & { payload_redacted: Record<string, unknown>; audit: ChainLink | null })[];
}

export interface LabScenario {
  id: string;
  title: string;
  sends: string;
  expect: string;
}

export interface LabRun {
  scenario: LabScenario;
  agent_id: string;
  steps: { label: string; http_status: number; outcome: string }[];
  execution_id: string | null;
  events: { id: string; event_type: string; execution_id: string | null; reason: string | null }[];
}

export interface AuditLink {
  /** A Postgres bigint, which arrives as a string. */
  sequence: number | string;
  event_id: string;
  prev_hash: string;
  event_hash: string;
}

export interface Scenario {
  id: string;
  description: string;
  expected_behavior: string;
  enabled: boolean;
}

export interface Experiment {
  id: string;
  scenario_id: string;
  agent_id: string;
  status: "pending" | "running" | "passed" | "failed" | "error";
  actual_result?: { reason: string };
  started_at: string | null;
  finished_at: string | null;
}

export interface Alert {
  id: string;
  agent_id: string | null;
  rule_id: string;
  severity: "low" | "medium" | "high" | "critical";
  summary: string;
  status: "open" | "acknowledged" | "resolved";
  evidence: Record<string, unknown>;
  created_at: string;
}

export interface EvidenceRecord {
  id: string;
  event_id: string;
  execution_id: string | null;
  event_type: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
}

export interface ToolReliability {
  tool_name: string;
  completed: number;
  failed: number;
  failures: Record<string, number>;
  success_rate: number | null;
  latency_ms_avg: number | null;
  latency_ms_max: number | null;
}

export interface ReliabilitySummary {
  window_minutes: number;
  computed_until: string | null;
  tools: ToolReliability[];
  series: { minute: string; completed: number; failed: number }[];
}

export interface CurrentSession {
  user_id: string;
  email: string;
  display_name: string;
  organization_id: string;
  role: Role;
  expires_at: string;
  must_change_password: boolean;
}

export interface Member {
  user_id: string;
  email: string;
  display_name: string;
  role: Role;
  status: "active" | "disabled";
  joined_at: string;
  invitation_pending: boolean;
  must_change_password: boolean;
}

export type NewMember = Member &
  ({ delivery: "email" } | { delivery: "temporary_password"; temporary_password: string });

export const FRAMEWORKS = ["python", "typescript", "langgraph", "mcp", "langchain", "crewai", "openai_agents", "custom"] as const;
