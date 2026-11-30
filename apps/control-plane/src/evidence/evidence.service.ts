import { Inject, Injectable } from "@nestjs/common";
import { createHash } from "crypto";
import type { Pool } from "pg";
import { appendAudit } from "../audit/append";
import type { Principal } from "../auth/guards";
import { DATABASE_POOL } from "../db/database";
import { withOrganization } from "../db/organization";
import { apiError } from "../http/errors";

export const OBJECT_READER = Symbol("OBJECT_READER");

/** Reads one object. Null in the container means storage is not configured. */
export interface ObjectReader {
  read(bucket: string, key: string): Promise<Buffer>;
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

interface EvidenceRow extends Omit<EvidenceRecord, "created_at"> {
  bucket: string;
  object_key: string;
  created_at: Date;
}

const MAX_BUNDLE_BYTES = 8 << 20;

@Injectable()
export class EvidenceService {
  constructor(
    @Inject(DATABASE_POOL) private readonly pool: Pool | null,
    @Inject(OBJECT_READER) private readonly objects: ObjectReader | null,
  ) {}

  async list(organizationId: string, executionId: string | undefined): Promise<{ items: EvidenceRecord[] }> {
    return withOrganization(this.requirePool(), organizationId, async (client) => {
      const result = await client.query<EvidenceRow>(
        `SELECT id::text, event_id::text, execution_id::text, event_type, sha256, size_bytes, bucket, object_key, created_at
         FROM evidence_objects
         WHERE organization_id = $1 AND ($2::uuid IS NULL OR execution_id = $2::uuid)
         ORDER BY created_at DESC, id DESC
         LIMIT 200`,
        [organizationId, executionId ?? null],
      );
      return { items: result.rows.map(toRecord) };
    });
  }

  /**
   * Returns the bundle after checking its SHA-256 against the record the
   * relay wrote. A mismatch is refused and audited: the object changed after
   * it was stored. Every successful read is audited too.
   */
  async read(actor: Principal, evidenceId: string): Promise<{ record: EvidenceRecord; bundle: unknown }> {
    if (!this.objects) {
      throw apiError(503, "evidence_unavailable", "evidence storage is not configured");
    }
    const pool = this.requirePool();
    const row = await withOrganization(pool, actor.organizationId, async (client) => {
      const result = await client.query<EvidenceRow>(
        `SELECT id::text, event_id::text, execution_id::text, event_type, sha256, size_bytes, bucket, object_key, created_at
         FROM evidence_objects WHERE organization_id = $1 AND id = $2`,
        [actor.organizationId, evidenceId],
      );
      return result.rows[0];
    });
    if (!row) {
      throw apiError(404, "not_found", "evidence not found");
    }
    if (row.size_bytes > MAX_BUNDLE_BYTES || !row.object_key.startsWith(`${actor.organizationId}/`)) {
      throw apiError(409, "evidence_integrity_failed", "evidence record is not valid");
    }
    let body: Buffer;
    try {
      body = await this.objects.read(row.bucket, row.object_key);
    } catch {
      throw apiError(502, "evidence_unavailable", "evidence object could not be read");
    }
    const actual = createHash("sha256").update(body).digest("hex");
    const intact = actual === row.sha256 && body.length === row.size_bytes;
    await withOrganization(pool, actor.organizationId, (client) =>
      appendAudit(client, {
        organizationId: actor.organizationId,
        agentId: null,
        executionId: null,
        eventType: intact ? "evidence.viewed" : "evidence.integrity_failed",
        payload: { evidence_id: row.id, event_id: row.event_id, by: actor.userId, sha256: actual },
      }),
    );
    if (!intact) {
      throw apiError(409, "evidence_integrity_failed", "the stored evidence does not match its recorded hash");
    }
    let bundle: unknown;
    try {
      bundle = JSON.parse(body.toString("utf8"));
    } catch {
      throw apiError(409, "evidence_integrity_failed", "evidence object is not JSON");
    }
    return { record: toRecord(row), bundle };
  }

  private requirePool(): Pool {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    return this.pool;
  }
}

function toRecord(row: EvidenceRow): EvidenceRecord {
  return {
    id: row.id,
    event_id: row.event_id,
    execution_id: row.execution_id,
    event_type: row.event_type,
    sha256: row.sha256,
    size_bytes: Number(row.size_bytes),
    created_at: row.created_at.toISOString(),
  };
}
