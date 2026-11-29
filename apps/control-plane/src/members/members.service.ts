import { Inject, Injectable } from "@nestjs/common";
import { randomBytes } from "crypto";
import type { Pool, PoolClient } from "pg";
import { appendAudit } from "../audit/append";
import type { Principal, Role } from "../auth/guards";
import { hashPassword } from "../auth/passwords";
import { DATABASE_POOL } from "../db/database";
import { setOrganization } from "../db/organization";
import { apiError } from "../http/errors";
import { refuseMemberChange, refuseNewMember, type MemberChange } from "./rules";

export interface MemberRecord {
  user_id: string;
  email: string;
  display_name: string;
  role: Role;
  status: "active" | "disabled";
  joined_at: string;
}

interface MemberRow {
  user_id: string;
  email: string;
  display_name: string;
  role: Role;
  status: "active" | "disabled";
  joined_at: Date;
}

const memberSelect = `
  SELECT u.id::text AS user_id, u.email::text AS email, u.display_name, m.role, u.status, m.created_at AS joined_at
  FROM memberships m
  JOIN users u ON u.id = m.user_id`;

@Injectable()
export class MembersService {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  async list(organizationId: string): Promise<{ items: MemberRecord[] }> {
    return this.transaction(organizationId, async (client) => {
      const result = await client.query<MemberRow>(
        `${memberSelect} WHERE m.organization_id = $1 ORDER BY m.created_at, u.email`,
        [organizationId],
      );
      return { items: result.rows.map(toMember) };
    });
  }

  /**
   * Adds a user to the organization with a generated temporary password.
   * The password is returned once and never stored in clear.
   */
  async add(
    actor: Principal,
    input: { email: string; displayName: string; role: Role },
  ): Promise<MemberRecord & { temporary_password: string }> {
    const refusal = refuseNewMember(actor.role, input.role);
    if (refusal) {
      throw apiError(403, "forbidden", refusal);
    }
    const temporaryPassword = randomBytes(18).toString("base64url");
    const passwordHash = await hashPassword(temporaryPassword);
    const member = await this.transaction(actor.organizationId, async (client) => {
      const existing = await client.query(`SELECT 1 FROM users WHERE email = $1`, [input.email]);
      if (existing.rowCount !== 0) {
        throw apiError(409, "conflict", "a user with this email already exists");
      }
      const user = await client.query<{ id: string }>(
        `INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3) RETURNING id::text`,
        [input.email, passwordHash, input.displayName],
      );
      await client.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [
        actor.organizationId,
        user.rows[0].id,
        input.role,
      ]);
      await appendAudit(client, {
        organizationId: actor.organizationId,
        agentId: null,
        executionId: null,
        eventType: "member.added",
        payload: { user_id: user.rows[0].id, role: input.role, by: actor.userId },
      });
      return this.one(client, actor.organizationId, user.rows[0].id);
    });
    return { ...member, temporary_password: temporaryPassword };
  }

  async change(actor: Principal, userId: string, change: MemberChange): Promise<MemberRecord> {
    return this.transaction(actor.organizationId, async (client) => {
      const target = await client.query<{ role: Role; status: "active" | "disabled" }>(
        `SELECT m.role, u.status
         FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1 AND m.user_id = $2
         FOR UPDATE OF m, u`,
        [actor.organizationId, userId],
      );
      if (!target.rows[0]) {
        throw apiError(404, "not_found", "member not found");
      }
      // Lock every owner row so two concurrent demotions cannot both pass the count.
      const owners = await client.query<{ status: string }>(
        `SELECT u.status
         FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1 AND m.role = 'owner'
         FOR UPDATE OF m, u`,
        [actor.organizationId],
      );
      const refusal = refuseMemberChange({
        actorRole: actor.role,
        actorUserId: actor.userId,
        targetUserId: userId,
        targetRole: target.rows[0].role,
        targetStatus: target.rows[0].status,
        activeOwners: owners.rows.filter((row) => row.status === "active").length,
        change,
      });
      if (refusal) {
        throw apiError(403, "forbidden", refusal);
      }
      if (change.role && change.role !== target.rows[0].role) {
        await client.query(`UPDATE memberships SET role = $3 WHERE organization_id = $1 AND user_id = $2`, [
          actor.organizationId,
          userId,
          change.role,
        ]);
        await appendAudit(client, {
          organizationId: actor.organizationId,
          agentId: null,
          executionId: null,
          eventType: "member.role_changed",
          payload: { user_id: userId, from: target.rows[0].role, to: change.role, by: actor.userId },
        });
      }
      if (change.status && change.status !== target.rows[0].status) {
        await client.query(`UPDATE users SET status = $2, updated_at = now() WHERE id = $1`, [userId, change.status]);
        if (change.status === "disabled") {
          // A disabled user is refused on the next request anyway. Revoking
          // the sessions makes that visible in the table too.
          await client.query(
            `UPDATE user_sessions SET revoked_at = now()
             WHERE user_id = $1 AND organization_id = $2 AND revoked_at IS NULL`,
            [userId, actor.organizationId],
          );
        }
        await appendAudit(client, {
          organizationId: actor.organizationId,
          agentId: null,
          executionId: null,
          eventType: change.status === "disabled" ? "member.disabled" : "member.enabled",
          payload: { user_id: userId, by: actor.userId },
        });
      }
      return this.one(client, actor.organizationId, userId);
    });
  }

  private async one(client: PoolClient, organizationId: string, userId: string): Promise<MemberRecord> {
    const result = await client.query<MemberRow>(`${memberSelect} WHERE m.organization_id = $1 AND m.user_id = $2`, [
      organizationId,
      userId,
    ]);
    if (!result.rows[0]) {
      throw apiError(404, "not_found", "member not found");
    }
    return toMember(result.rows[0]);
  }

  private async transaction<T>(organizationId: string, work: (client: PoolClient) => Promise<T>): Promise<T> {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await setOrganization(client, organizationId);
      const result = await work(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK");
      if (typeof error === "object" && error !== null && "getStatus" in error) {
        throw error;
      }
      if (typeof error === "object" && error !== null && (error as { code?: string }).code === "23505") {
        throw apiError(409, "conflict", "a user with this email already exists");
      }
      throw apiError(500, "internal_error", "internal error");
    } finally {
      client.release();
    }
  }
}

function toMember(row: MemberRow): MemberRecord {
  return {
    user_id: row.user_id,
    email: row.email,
    display_name: row.display_name,
    role: row.role,
    status: row.status,
    joined_at: row.joined_at.toISOString(),
  };
}
