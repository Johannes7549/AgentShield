import { CanActivate, ExecutionContext, Inject, Injectable, SetMetadata } from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import { createHash } from "crypto";
import type { Request } from "express";
import type { Pool } from "pg";
import { DATABASE_POOL } from "../db/database";
import { apiError } from "../http/errors";

export const ROLES = "roles";
export const ALLOW_PENDING_PASSWORD = "allow_pending_password";

export type Role = "owner" | "admin" | "operator" | "auditor" | "approver";

export interface Principal {
  userId: string;
  organizationId: string;
  role: Role;
  /** SHA-256 of the bearer token that authenticated this request. */
  sessionTokenHash?: Buffer;
  /** The user signed in with a password someone else chose. */
  mustChangePassword?: boolean;
}

export interface RequestWithPrincipal extends Request {
  principal?: Principal;
}

export const Roles = (...roles: Role[]): ReturnType<typeof SetMetadata> => SetMetadata(ROLES, roles);

/**
 * Marks a route a session may use before its user has replaced a temporary
 * password. Every other route refuses such a session with 403
 * password_change_required.
 */
export const AllowPendingPasswordChange = (): ReturnType<typeof SetMetadata> =>
  SetMetadata(ALLOW_PENDING_PASSWORD, true);

type SessionRow = { user_id: string; organization_id: string; role: Role; must_change_password?: boolean };

@Injectable()
export class HumanSessionGuard implements CanActivate {
  constructor(
    @Inject(DATABASE_POOL) private readonly pool: Pool | null,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    const request = context.switchToHttp().getRequest<RequestWithPrincipal>();
    const header = request.header("authorization") ?? "";
    const match = /^Bearer ([A-Za-z0-9_-]{20,200})$/.exec(header);
    if (!match) {
      throw apiError(401, "unauthenticated", "authentication failed");
    }
    const tokenHash = createHash("sha256").update(match[1], "utf8").digest();
    let rows: SessionRow[];
    try {
      // From 0005 the function also returns must_change_password. Before it,
      // the column is absent and the flag is false.
      const result = await this.pool.query<SessionRow>(`SELECT * FROM agentshield_resolve_session($1)`, [tokenHash]);
      rows = result.rows;
    } catch {
      // Existing databases without 0004 still resolve sessions with a direct join.
      try {
        const result = await this.pool.query<SessionRow>(
          `SELECT s.user_id::text, s.organization_id::text, m.role
           FROM user_sessions s
           JOIN memberships m ON m.user_id = s.user_id AND m.organization_id = s.organization_id
           JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = $1
             AND s.revoked_at IS NULL
             AND s.expires_at > now()
             AND u.status = 'active'`,
          [tokenHash],
        );
        rows = result.rows;
      } catch {
        throw apiError(500, "internal_error", "internal error");
      }
    }
    if (rows.length !== 1) {
      throw apiError(401, "unauthenticated", "authentication failed");
    }
    request.principal = {
      userId: rows[0].user_id,
      organizationId: rows[0].organization_id,
      role: rows[0].role,
      sessionTokenHash: tokenHash,
      mustChangePassword: rows[0].must_change_password === true,
    };
    const allowPending =
      this.reflector.get<boolean | undefined>(ALLOW_PENDING_PASSWORD, context.getHandler()) === true;
    if (request.principal.mustChangePassword && !allowPending) {
      throw apiError(403, "password_change_required", "change your temporary password before continuing");
    }
    return true;
  }
}

@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const roles = this.reflector.get<Role[] | undefined>(ROLES, context.getHandler());
    if (!roles || roles.length === 0) {
      return true;
    }
    const request = context.switchToHttp().getRequest<RequestWithPrincipal>();
    if (!request.principal || !roles.includes(request.principal.role)) {
      throw apiError(403, "forbidden", "insufficient role");
    }
    return true;
  }
}
