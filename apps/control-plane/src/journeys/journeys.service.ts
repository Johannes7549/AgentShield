import { Inject, Injectable } from "@nestjs/common";
import type { Pool } from "pg";
import { DATABASE_POOL } from "../db/database";
import { withOrganization } from "../db/organization";
import { apiError } from "../http/errors";

export interface JourneyInvocation {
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
}

export interface JourneyEvent {
  id: string;
  event_type: string;
  occurred_at: string;
  payload_redacted: Record<string, unknown>;
  audit: { sequence: number; prev_hash: string; event_hash: string } | null;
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
  invocations: JourneyInvocation[];
  events: JourneyEvent[];
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Everything AgentShield recorded about one execution, in order: the call as
 * it was stored (arguments redacted at write time, plus their hash), the
 * decision, the approval and every security event with its audit chain link.
 */
@Injectable()
export class JourneysService {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  async get(organizationId: string, executionId: string): Promise<Journey> {
    if (!UUID.test(executionId)) {
      throw apiError(400, "validation_failed", "execution id is invalid");
    }
    const pool = this.requirePool();
    return withOrganization(pool, organizationId, async (client) => {
      const execution = await client.query<ExecutionRow>(
        `SELECT e.id::text, e.agent_id::text, a.name AS agent_name, e.status, e.started_at, e.ended_at, e.metadata
         FROM executions e
         LEFT JOIN agents a ON a.id = e.agent_id AND a.organization_id = e.organization_id
         WHERE e.organization_id = $1 AND e.id = $2`,
        [organizationId, executionId],
      );
      if (execution.rowCount !== 1) {
        throw apiError(404, "not_found", "execution not found");
      }
      const invocations = await client.query<InvocationRow>(
        `SELECT t.id::text, t.tool_name, t.operation, t.resource, t.arguments_redacted, t.arguments_hash, t.requested_at,
                d.id::text AS decision_id, d.outcome, d.risk_level, d.explanation, d.decided_at,
                r.id::text AS approval_id, r.status AS approval_status, r.expires_at, u.email AS decided_by,
                r.decided_at AS approval_decided_at, r.decision_reason, r.consumed_at
         FROM tool_invocations t
         LEFT JOIN authorization_decisions d ON d.tool_invocation_id = t.id AND d.organization_id = t.organization_id
         LEFT JOIN approval_requests r ON r.authorization_decision_id = d.id AND r.organization_id = t.organization_id
         LEFT JOIN users u ON u.id = r.decided_by
         WHERE t.organization_id = $1 AND t.execution_id = $2
         ORDER BY t.requested_at, d.decided_at`,
        [organizationId, executionId],
      );
      const events = await client.query<EventRow>(
        `SELECT s.id::text, s.event_type, s.occurred_at, s.payload_redacted,
                c.sequence::text, c.prev_hash, c.event_hash
         FROM security_events s
         LEFT JOIN audit_chain c ON c.event_id = s.id AND c.organization_id = s.organization_id
         WHERE s.organization_id = $1 AND s.execution_id = $2
         ORDER BY s.occurred_at, c.sequence NULLS LAST, s.id
         LIMIT 500`,
        [organizationId, executionId],
      );
      const row = execution.rows[0];
      return {
        execution: {
          id: row.id,
          agent_id: row.agent_id,
          agent_name: row.agent_name,
          status: row.status,
          started_at: row.started_at.toISOString(),
          ended_at: row.ended_at ? row.ended_at.toISOString() : null,
          metadata: row.metadata ?? {},
        },
        invocations: invocations.rows.map(toInvocation),
        events: events.rows.map(toEvent),
      };
    });
  }

  private requirePool(): Pool {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    return this.pool;
  }
}

interface ExecutionRow {
  id: string;
  agent_id: string;
  agent_name: string | null;
  status: string;
  started_at: Date;
  ended_at: Date | null;
  metadata: Record<string, unknown>;
}

interface InvocationRow {
  id: string;
  tool_name: string;
  operation: string;
  resource: string;
  arguments_redacted: Record<string, unknown>;
  arguments_hash: string;
  requested_at: Date;
  decision_id: string | null;
  outcome: string | null;
  risk_level: string | null;
  explanation: Record<string, unknown> | null;
  decided_at: Date | null;
  approval_id: string | null;
  approval_status: string | null;
  expires_at: Date | null;
  decided_by: string | null;
  approval_decided_at: Date | null;
  decision_reason: string | null;
  consumed_at: Date | null;
}

interface EventRow {
  id: string;
  event_type: string;
  occurred_at: Date;
  payload_redacted: Record<string, unknown>;
  sequence: string | null;
  prev_hash: string | null;
  event_hash: string | null;
}

function iso(value: Date | null): string | null {
  return value ? value.toISOString() : null;
}

function toInvocation(row: InvocationRow): JourneyInvocation {
  return {
    id: row.id,
    tool_name: row.tool_name,
    operation: row.operation,
    resource: row.resource,
    arguments_redacted: row.arguments_redacted ?? {},
    arguments_hash: row.arguments_hash,
    requested_at: row.requested_at.toISOString(),
    decision:
      row.decision_id && row.outcome && row.risk_level && row.decided_at
        ? {
            id: row.decision_id,
            outcome: row.outcome,
            risk_level: row.risk_level,
            explanation: row.explanation ?? {},
            decided_at: row.decided_at.toISOString(),
          }
        : null,
    approval:
      row.approval_id && row.approval_status && row.expires_at
        ? {
            id: row.approval_id,
            status: row.approval_status,
            expires_at: row.expires_at.toISOString(),
            decided_by: row.decided_by,
            decided_at: iso(row.approval_decided_at),
            decision_reason: row.decision_reason,
            consumed_at: iso(row.consumed_at),
          }
        : null,
  };
}

function toEvent(row: EventRow): JourneyEvent {
  return {
    id: row.id,
    event_type: row.event_type,
    occurred_at: row.occurred_at.toISOString(),
    payload_redacted: row.payload_redacted ?? {},
    audit:
      row.sequence && row.prev_hash && row.event_hash
        ? { sequence: Number(row.sequence), prev_hash: row.prev_hash, event_hash: row.event_hash }
        : null,
  };
}
