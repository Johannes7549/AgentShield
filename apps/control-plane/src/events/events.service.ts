import { Inject, Injectable } from "@nestjs/common";
import type { Pool } from "pg";
import { DATABASE_POOL } from "../db/database";
import { withOrganization } from "../db/organization";
import { apiError } from "../http/errors";

export interface SecurityEventRecord {
  id: string;
  organization_id: string;
  agent_id: string | null;
  execution_id: string | null;
  event_type: string;
  occurred_at: string;
  payload_redacted: Record<string, unknown>;
}

export interface SecurityEventDetail extends SecurityEventRecord {
  audit: { sequence: number; prev_hash: string; event_hash: string } | null;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

@Injectable()
export class EventsService {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  async list(
    organizationId: string,
    limit: number,
    cursor: string | undefined,
    types: string[] = [],
  ): Promise<{ items: SecurityEventRecord[]; next_cursor: string | null }> {
    const pool = this.requirePool();
    const cursorParts = decodeCursor(cursor);
    return withOrganization(pool, organizationId, async (client) => {
      const result = await client.query<EventRow>(
        `SELECT id::text, organization_id::text, agent_id::text, execution_id::text,
                event_type, occurred_at, payload_redacted
         FROM security_events
         WHERE organization_id = $1
           AND ($2::timestamptz IS NULL OR (occurred_at, id) < ($2::timestamptz, $3::uuid))
           AND (cardinality($5::text[]) = 0 OR event_type = ANY($5::text[]))
         ORDER BY occurred_at DESC, id DESC
         LIMIT $4`,
        [organizationId, cursorParts?.at ?? null, cursorParts?.id ?? null, limit + 1, types],
      );
      const page = result.rows.slice(0, limit).map(toEvent);
      const next = result.rows.length > limit ? encodeCursor(page[page.length - 1]) : null;
      return { items: page, next_cursor: next };
    });
  }

  async get(organizationId: string, eventId: string): Promise<SecurityEventDetail> {
    if (!UUID.test(eventId)) {
      throw apiError(400, "validation_failed", "event id is invalid");
    }
    const pool = this.requirePool();
    return withOrganization(pool, organizationId, async (client) => {
      const result = await client.query<EventRow & { sequence: string | null; prev_hash: string | null; event_hash: string | null }>(
        `SELECT s.id::text, s.organization_id::text, s.agent_id::text, s.execution_id::text,
                s.event_type, s.occurred_at, s.payload_redacted,
                c.sequence::text, c.prev_hash, c.event_hash
         FROM security_events s
         LEFT JOIN audit_chain c ON c.event_id = s.id AND c.organization_id = s.organization_id
         WHERE s.organization_id = $1 AND s.id = $2`,
        [organizationId, eventId],
      );
      if (result.rowCount !== 1) {
        throw apiError(404, "not_found", "event not found");
      }
      const row = result.rows[0];
      return {
        ...toEvent(row),
        audit:
          row.sequence && row.prev_hash && row.event_hash
            ? { sequence: Number(row.sequence), prev_hash: row.prev_hash, event_hash: row.event_hash }
            : null,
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

interface EventRow {
  id: string;
  organization_id: string;
  agent_id: string | null;
  execution_id: string | null;
  event_type: string;
  occurred_at: Date;
  payload_redacted: Record<string, unknown>;
}

function toEvent(row: EventRow): SecurityEventRecord {
  return {
    id: row.id,
    organization_id: row.organization_id,
    agent_id: row.agent_id,
    execution_id: row.execution_id,
    event_type: row.event_type,
    occurred_at: row.occurred_at.toISOString(),
    payload_redacted: row.payload_redacted ?? {},
  };
}

function encodeCursor(event: SecurityEventRecord): string {
  return Buffer.from(JSON.stringify({ at: event.occurred_at, id: event.id }), "utf8").toString("base64url");
}

function decodeCursor(cursor: string | undefined): { at: string; id: string } | undefined {
  if (!cursor) {
    return undefined;
  }
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as { at?: string; id?: string };
    if (typeof parsed.at === "string" && typeof parsed.id === "string") {
      return { at: parsed.at, id: parsed.id };
    }
  } catch {
    throw apiError(400, "validation_failed", "cursor is invalid");
  }
  throw apiError(400, "validation_failed", "cursor is invalid");
}
