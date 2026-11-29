import { Body, Controller, HttpCode, Inject, Post } from "@nestjs/common";
import type { Pool, PoolClient } from "pg";
import { z } from "zod";
import { appendAudit } from "../audit/append";
import { hashPassword } from "../auth/passwords";
import { DATABASE_POOL } from "../db/database";
import { setOrganization } from "../db/organization";
import { apiError } from "../http/errors";
import { INVITATION_TOKEN, hashInvitationToken } from "./tokens";

const lookupSchema = z.object({ token: z.string().regex(INVITATION_TOKEN) }).strict();
const acceptSchema = z
  .object({
    token: z.string().regex(INVITATION_TOKEN),
    password: z.string().min(12).max(128),
  })
  .strict();

interface OpenInvitation {
  invitation_id: string;
  organization_id: string;
  user_id: string;
  email: string;
  display_name: string;
  organization_name: string;
  expires_at: Date;
}

/**
 * Public routes for someone holding an invitation link. Every failure is the
 * same 404, so a caller cannot tell an unknown token from a used or expired
 * one. The token is 256 bits, so guessing one is not practical.
 */
@Controller("v1/invitations")
export class InvitationsController {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool | null) {}

  @Post("lookup")
  @HttpCode(200)
  async lookup(@Body() body: unknown): Promise<{ email: string; display_name: string; organization_name: string; expires_at: string }> {
    const parsed = lookupSchema.safeParse(body);
    if (!parsed.success) {
      throw notValid();
    }
    const invitation = await this.open(this.requirePool(), parsed.data.token);
    return {
      email: invitation.email,
      display_name: invitation.display_name,
      organization_name: invitation.organization_name,
      expires_at: invitation.expires_at.toISOString(),
    };
  }

  @Post("accept")
  @HttpCode(204)
  async accept(@Body() body: unknown): Promise<void> {
    const parsed = acceptSchema.safeParse(body);
    if (!parsed.success) {
      if (parsed.error.issues.some((issue) => issue.path[0] === "password")) {
        throw apiError(400, "validation_failed", "password must be 12 to 128 characters");
      }
      throw notValid();
    }
    const pool = this.requirePool();
    const invitation = await this.open(pool, parsed.data.token);
    const passwordHash = await hashPassword(parsed.data.password);
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await setOrganization(client, invitation.organization_id);
      // Lock and re-check, so two uses of one link cannot both succeed.
      const claimed = await client.query(
        `UPDATE member_invitations SET accepted_at = now()
         WHERE id = $1 AND organization_id = $2 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()`,
        [invitation.invitation_id, invitation.organization_id],
      );
      if (claimed.rowCount !== 1) {
        throw notValid();
      }
      await client.query(
        `UPDATE member_invitations SET revoked_at = now()
         WHERE organization_id = $1 AND user_id = $2 AND id <> $3 AND accepted_at IS NULL AND revoked_at IS NULL`,
        [invitation.organization_id, invitation.user_id, invitation.invitation_id],
      );
      await client.query(
        `UPDATE users SET password_hash = $2, must_change_password = false, updated_at = now() WHERE id = $1`,
        [invitation.user_id, passwordHash],
      );
      await appendAudit(client, {
        organizationId: invitation.organization_id,
        agentId: null,
        executionId: null,
        eventType: "member.invitation_accepted",
        payload: { user_id: invitation.user_id },
      });
      await client.query("COMMIT");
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

  private async open(pool: Pool | PoolClient, token: string): Promise<OpenInvitation> {
    let rows: OpenInvitation[];
    try {
      const result = await pool.query<OpenInvitation>(
        `SELECT invitation_id::text, organization_id::text, user_id::text, email, display_name, organization_name, expires_at
         FROM agentshield_open_invitation($1)`,
        [hashInvitationToken(token)],
      );
      rows = result.rows;
    } catch {
      throw apiError(500, "internal_error", "internal error");
    }
    if (rows.length !== 1) {
      throw notValid();
    }
    return rows[0];
  }

  private requirePool(): Pool {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    return this.pool;
  }
}

function notValid(): Error {
  return apiError(404, "invitation_not_valid", "this invitation link is not valid. It may have expired or been used");
}
