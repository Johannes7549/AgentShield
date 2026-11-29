import { Inject, Injectable } from "@nestjs/common";
import type { Pool } from "pg";
import { appendAudit } from "../audit/append";
import type { Principal } from "../auth/guards";
import { DATABASE_POOL } from "../db/database";
import { withOrganization } from "../db/organization";
import { apiError } from "../http/errors";

export type AlertStatus = "open" | "acknowledged" | "resolved";

export interface AlertRecord {
  id: string;
  agent_id: string | null;
  rule_id: string;
  severity: "low" | "medium" | "high" | "critical";
  summary: string;
  status: AlertStatus;
  evidence: Record<string, unknown>;
  created_at: string;
}

interface AlertRow extends Omit<AlertRecord, "created_at"> {
  created_at: Date;
}

// An alert moves forward only. A resolved alert stays resolved; a new
// finding opens a new alert.
const NEXT: Record<AlertStatus, AlertStatus[]> = {
  open: ["acknowledged", "resolved"],
  acknowledged: ["resolved"],
  resolved: [],
};

const select = `
  SELECT id::text, agent_id::text, rule_id, severity, summary, status, evidence, created_at
  FROM anomaly_alerts`;

@Injectable()
export class AlertsService {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  async list(organizationId: string, status: AlertStatus | undefined): Promise<{ items: AlertRecord[] }> {
    return withOrganization(this.requirePool(), organizationId, async (client) => {
      const result = await client.query<AlertRow>(
        `${select}
         WHERE organization_id = $1 AND ($2::text IS NULL OR status = $2)
         ORDER BY created_at DESC, id DESC
         LIMIT 200`,
        [organizationId, status ?? null],
      );
      return { items: result.rows.map(toRecord) };
    });
  }

  async change(actor: Principal, alertId: string, next: AlertStatus): Promise<AlertRecord> {
    return withOrganization(this.requirePool(), actor.organizationId, async (client) => {
      const current = await client.query<AlertRow>(`${select} WHERE organization_id = $1 AND id = $2 FOR UPDATE`, [
        actor.organizationId,
        alertId,
      ]);
      const row = current.rows[0];
      if (!row) {
        throw apiError(404, "not_found", "alert not found");
      }
      if (row.status === next) {
        return toRecord(row);
      }
      if (!NEXT[row.status].includes(next)) {
        throw apiError(409, "conflict", `an ${row.status} alert cannot become ${next}`);
      }
      const updated = await client.query<AlertRow>(
        `UPDATE anomaly_alerts SET status = $3 WHERE organization_id = $1 AND id = $2
         RETURNING id::text, agent_id::text, rule_id, severity, summary, status, evidence, created_at`,
        [actor.organizationId, alertId, next],
      );
      await appendAudit(client, {
        organizationId: actor.organizationId,
        agentId: row.agent_id,
        executionId: null,
        eventType: `alert.${next}`,
        payload: { alert_id: alertId, rule_id: row.rule_id, by: actor.userId },
      });
      return toRecord(updated.rows[0]);
    });
  }

  private requirePool(): Pool {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    return this.pool;
  }
}

function toRecord(row: AlertRow): AlertRecord {
  return { ...row, created_at: row.created_at.toISOString() };
}
