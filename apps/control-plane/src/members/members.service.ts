import { Inject, Injectable } from "@nestjs/common";
import { randomBytes } from "crypto";
import type { Pool, PoolClient } from "pg";
import { appendAudit } from "../audit/append";
import type { Principal, Role } from "../auth/guards";
import { hashPassword } from "../auth/passwords";
import { APP_CONFIG, type AppConfig } from "../config/configuration";
import { DATABASE_POOL } from "../db/database";
import { INVITATION_TTL_MS, invitationEmail, invitationLink, newInvitationToken } from "../invitations/tokens";
import { MAILER, type Mailer } from "../mail/mailer";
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
  /** An emailed invitation is open and has not been accepted. */
  invitation_pending: boolean;
  /** The user signed in with a temporary password and must replace it. */
  must_change_password: boolean;
}

/** How the new member gets their first password. */
export type Delivery = { delivery: "email" } | { delivery: "temporary_password"; temporary_password: string };

interface MemberRow {
  user_id: string;
  email: string;
  display_name: string;
  role: Role;
  status: "active" | "disabled";
  joined_at: Date;
  invitation_pending: boolean;
  must_change_password: boolean;
}

const memberSelect = `
  SELECT u.id::text AS user_id, u.email::text AS email, u.display_name, m.role, u.status, m.created_at AS joined_at,
         u.must_change_password,
         EXISTS (
           SELECT 1 FROM member_invitations i
           WHERE i.organization_id = m.organization_id AND i.user_id = m.user_id
             AND i.accepted_at IS NULL AND i.revoked_at IS NULL
         ) AS invitation_pending
  FROM memberships m
  JOIN users u ON u.id = m.user_id`;

@Injectable()
export class MembersService {
  constructor(
    @Inject(DATABASE_POOL) private readonly pool: Pool | null,
    @Inject(MAILER) private readonly mailer: Mailer | null,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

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
   * Adds a user to the organization.
   *
   * With mail configured, the user gets an emailed single-use link and picks
   * their own password. Their password hash is of random bytes nobody holds.
   * The email is sent inside the transaction, so a mail failure adds nobody.
   *
   * Without mail, a temporary password is returned once and the user must
   * replace it at first sign-in.
   */
  async add(actor: Principal, input: { email: string; displayName: string; role: Role }): Promise<MemberRecord & Delivery> {
    const refusal = refuseNewMember(actor.role, input.role);
    if (refusal) {
      throw apiError(403, "forbidden", refusal);
    }
    const byEmail = this.mailer !== null;
    const temporaryPassword = randomBytes(18).toString("base64url");
    // An invited user's first hash is of 32 random bytes that are discarded.
    const passwordHash = await hashPassword(byEmail ? randomBytes(32).toString("base64url") : temporaryPassword);
    const member = await this.transaction(actor.organizationId, async (client) => {
      const existing = await client.query(`SELECT 1 FROM users WHERE email = $1`, [input.email]);
      if (existing.rowCount !== 0) {
        throw apiError(409, "conflict", "a user with this email already exists");
      }
      const user = await client.query<{ id: string }>(
        `INSERT INTO users (email, password_hash, display_name, must_change_password)
         VALUES ($1, $2, $3, $4) RETURNING id::text`,
        [input.email, passwordHash, input.displayName, !byEmail],
      );
      const userId = user.rows[0].id;
      await client.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [
        actor.organizationId,
        userId,
        input.role,
      ]);
      await appendAudit(client, {
        organizationId: actor.organizationId,
        agentId: null,
        executionId: null,
        eventType: "member.added",
        payload: { user_id: userId, role: input.role, by: actor.userId, delivery: byEmail ? "email" : "temporary_password" },
      });
      if (byEmail) {
        await this.issueInvitation(client, actor, userId, input.email, input.role);
      }
      return this.one(client, actor.organizationId, userId);
    });
    return byEmail ? { ...member, delivery: "email" } : { ...member, delivery: "temporary_password", temporary_password: temporaryPassword };
  }

  /** Emails a new invitation and closes any earlier open one. */
  async resendInvitation(actor: Principal, userId: string): Promise<MemberRecord> {
    if (!this.mailer) {
      throw apiError(409, "mail_not_configured", "mail is not configured, so invitations cannot be sent");
    }
    return this.transaction(actor.organizationId, async (client) => {
      const target = await client.query<{ role: Role; email: string; status: string }>(
        `SELECT m.role, u.email::text AS email, u.status
         FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1 AND m.user_id = $2
         FOR UPDATE OF m`,
        [actor.organizationId, userId],
      );
      const row = target.rows[0];
      if (!row) {
        throw apiError(404, "not_found", "member not found");
      }
      const refusal = refuseNewMember(actor.role, row.role);
      if (refusal) {
        throw apiError(403, "forbidden", refusal);
      }
      if (row.status !== "active") {
        throw apiError(409, "conflict", "enable the member before inviting them again");
      }
      const accepted = await client.query(
        `SELECT 1 FROM member_invitations WHERE organization_id = $1 AND user_id = $2 AND accepted_at IS NOT NULL`,
        [actor.organizationId, userId],
      );
      const pending = await client.query(
        `SELECT 1 FROM member_invitations WHERE organization_id = $1 AND user_id = $2`,
        [actor.organizationId, userId],
      );
      if (accepted.rowCount !== 0 || pending.rowCount === 0) {
        throw apiError(409, "conflict", "this member has no open invitation");
      }
      await this.issueInvitation(client, actor, userId, row.email, row.role);
      return this.one(client, actor.organizationId, userId);
    });
  }

  private async issueInvitation(client: PoolClient, actor: Principal, userId: string, email: string, role: Role): Promise<void> {
    await client.query(
      `UPDATE member_invitations SET revoked_at = now()
       WHERE organization_id = $1 AND user_id = $2 AND accepted_at IS NULL AND revoked_at IS NULL`,
      [actor.organizationId, userId],
    );
    const { token, hash } = newInvitationToken();
    await client.query(
      `INSERT INTO member_invitations (organization_id, user_id, token_hash, created_by, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [actor.organizationId, userId, hash, actor.userId, new Date(Date.now() + INVITATION_TTL_MS)],
    );
    const context = await client.query<{ organization_name: string; invited_by: string }>(
      `SELECT o.name AS organization_name, u.display_name AS invited_by
       FROM organizations o, users u WHERE o.id = $1 AND u.id = $2`,
      [actor.organizationId, actor.userId],
    );
    await appendAudit(client, {
      organizationId: actor.organizationId,
      agentId: null,
      executionId: null,
      eventType: "member.invited",
      payload: { user_id: userId, by: actor.userId },
    });
    const mail = invitationEmail({
      organizationName: context.rows[0]?.organization_name ?? "your organization",
      invitedBy: context.rows[0]?.invited_by ?? "An administrator",
      role,
      link: invitationLink(this.config.dashboardUrl, token),
    });
    try {
      await this.mailer!.send({ to: email, ...mail });
    } catch {
      throw apiError(502, "mail_failed", "the invitation email could not be sent");
    }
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
    invitation_pending: row.invitation_pending,
    must_change_password: row.must_change_password,
  };
}
