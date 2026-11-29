import { Inject, Injectable } from "@nestjs/common";
import { randomBytes } from "crypto";
import type { Pool, PoolClient } from "pg";
import { appendAudit } from "../audit/append";
import type { Principal, Role } from "../auth/guards";
import { hashPassword, hashSessionToken, verifyPassword } from "../auth/passwords";
import { DATABASE_POOL } from "../db/database";
import { setOrganization } from "../db/organization";
import { apiError } from "../http/errors";

export interface CurrentSession {
  user_id: string;
  email: string;
  display_name: string;
  organization_id: string;
  role: Role;
  expires_at: string;
  must_change_password: boolean;
}

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

@Injectable()
export class SessionsService {
  private dummyHash: Promise<string> | undefined;

  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  async create(email: string, password: string): Promise<{
    token: string;
    token_type: "bearer";
    expires_at: string;
    organization_id: string;
    password_change_required: boolean;
  }> {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    const result = await this.loginCandidates(email);
    const memberships = result.filter((row) => row.organization_id);
    const uniqueUsers = new Set(result.map((row) => row.id));
    if (uniqueUsers.size !== 1 || result[0]?.status !== "active" || memberships.length !== 1) {
      await verifyPassword(await this.dummy(), password);
      if (uniqueUsers.size === 1 && result[0]?.status === "active" && memberships.length !== 1) {
        throw apiError(403, "forbidden", "user does not have one active organization");
      }
      throw apiError(401, "unauthenticated", "invalid email or password");
    }
    const user = memberships[0];
    const matches = await verifyPassword(user.password_hash, password);
    if (!matches) {
      throw apiError(401, "unauthenticated", "invalid email or password");
    }
    const token = randomBytes(32).toString("base64url");
    const expires = new Date(Date.now() + SESSION_TTL_MS);
    await this.createSession(user.id, user.organization_id ?? "", hashSessionToken(token), expires);
    return {
      token,
      token_type: "bearer",
      expires_at: expires.toISOString(),
      organization_id: user.organization_id ?? "",
      password_change_required: await this.mustChange(user.id),
    };
  }

  private async mustChange(userId: string): Promise<boolean> {
    try {
      const result = await this.pool!.query<{ must_change_password: boolean }>(
        `SELECT must_change_password FROM users WHERE id = $1`,
        [userId],
      );
      return result.rows[0]?.must_change_password === true;
    } catch {
      // A database without 0005 has no such column.
      return false;
    }
  }

  /** Who the current session belongs to, including the caller's role. */
  async current(principal: Principal): Promise<CurrentSession> {
    return this.inOrganization(principal.organizationId, async (client) => {
      const result = await client.query<{ email: string; display_name: string; expires_at: Date }>(
        `SELECT u.email::text AS email, u.display_name, s.expires_at
         FROM user_sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.organization_id = $2 AND s.user_id = $3`,
        [principal.sessionTokenHash, principal.organizationId, principal.userId],
      );
      const row = result.rows[0];
      if (!row) {
        throw apiError(401, "unauthenticated", "authentication failed");
      }
      return {
        user_id: principal.userId,
        email: row.email,
        display_name: row.display_name,
        organization_id: principal.organizationId,
        role: principal.role,
        expires_at: row.expires_at.toISOString(),
        must_change_password: principal.mustChangePassword === true,
      };
    });
  }

  /** Ends the session that made this request. */
  async revokeCurrent(principal: Principal): Promise<void> {
    await this.inOrganization(principal.organizationId, async (client) => {
      await client.query(
        `UPDATE user_sessions SET revoked_at = now()
         WHERE token_hash = $1 AND organization_id = $2 AND revoked_at IS NULL`,
        [principal.sessionTokenHash, principal.organizationId],
      );
    });
  }

  /**
   * Changes the caller's own password after checking the current one, and
   * ends every other session of that user. The calling session stays valid.
   */
  async changePassword(principal: Principal, currentPassword: string, newPassword: string): Promise<void> {
    if (currentPassword === newPassword) {
      throw apiError(400, "validation_failed", "the new password must differ from the current one");
    }
    const stored = await this.pool!.query<{ password_hash: string }>(`SELECT password_hash FROM users WHERE id = $1`, [
      principal.userId,
    ]);
    if (!stored.rows[0] || !(await verifyPassword(stored.rows[0].password_hash, currentPassword))) {
      throw apiError(403, "forbidden", "current password is wrong");
    }
    const passwordHash = await hashPassword(newPassword);
    await this.inOrganization(principal.organizationId, async (client) => {
      await client.query(`UPDATE users SET password_hash = $2, must_change_password = false, updated_at = now() WHERE id = $1`, [
        principal.userId,
        passwordHash,
      ]);
      await client.query(
        `UPDATE user_sessions SET revoked_at = now()
         WHERE user_id = $1 AND organization_id = $2 AND token_hash <> $3 AND revoked_at IS NULL`,
        [principal.userId, principal.organizationId, principal.sessionTokenHash],
      );
      await appendAudit(client, {
        organizationId: principal.organizationId,
        agentId: null,
        executionId: null,
        eventType: "member.password_changed",
        payload: { user_id: principal.userId },
      });
    });
  }

  private async inOrganization<T>(organizationId: string, work: (client: PoolClient) => Promise<T>): Promise<T> {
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
      throw apiError(500, "internal_error", "internal error");
    } finally {
      client.release();
    }
  }

  private async loginCandidates(email: string): Promise<
    { id: string; password_hash: string; status: string; organization_id: string | null }[]
  > {
    try {
      const result = await this.pool!.query<{
        user_id: string;
        password_hash: string;
        user_status: string;
        organization_id: string | null;
      }>(`SELECT user_id::text, password_hash, user_status, organization_id::text FROM agentshield_login_candidates($1)`, [
        email,
      ]);
      return result.rows.map((row) => ({
        id: row.user_id,
        password_hash: row.password_hash,
        status: row.user_status,
        organization_id: row.organization_id,
      }));
    } catch {
      const result = await this.pool!.query<{
        id: string;
        password_hash: string;
        status: string;
        organization_id: string | null;
      }>(
        `SELECT u.id::text, u.password_hash, u.status, o.id::text AS organization_id
         FROM users u
         LEFT JOIN memberships m ON m.user_id = u.id
         LEFT JOIN organizations o ON o.id = m.organization_id AND o.status = 'active'
         WHERE u.email = $1`,
        [email],
      );
      return result.rows;
    }
  }

  private async createSession(
    userId: string,
    organizationId: string,
    tokenHash: Buffer,
    expires: Date,
  ): Promise<void> {
    try {
      await this.pool!.query(`SELECT agentshield_create_session($1, $2, $3, $4)`, [
        userId,
        organizationId,
        tokenHash,
        expires,
      ]);
    } catch {
      await this.pool!.query(
        `INSERT INTO user_sessions (user_id, organization_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4)`,
        [userId, organizationId, tokenHash, expires],
      );
    }
  }

  private dummy(): Promise<string> {
    this.dummyHash ??= hashPassword("agentshield-dummy-password");
    return this.dummyHash;
  }
}
