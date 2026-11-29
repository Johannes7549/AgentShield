import type { Role } from "../auth/guards";

export const ROLES: readonly Role[] = ["owner", "admin", "operator", "auditor", "approver"];

export interface MemberChange {
  role?: Role;
  status?: "active" | "disabled";
}

/**
 * Decides whether an actor may make a change to a member of the same
 * organization. Returns the reason for a refusal, or null when allowed.
 *
 * - Only owners and admins manage members.
 * - Nobody changes their own role or status, so an actor cannot lock
 *   themselves out or raise their own access.
 * - Only an owner grants the owner role or changes an owner.
 * - The organization keeps at least one active owner.
 */
export function refuseMemberChange(input: {
  actorRole: Role;
  actorUserId: string;
  targetUserId: string;
  targetRole: Role;
  targetStatus: "active" | "disabled";
  activeOwners: number;
  change: MemberChange;
}): string | null {
  const { actorRole, actorUserId, targetUserId, targetRole, targetStatus, activeOwners, change } = input;
  if (actorRole !== "owner" && actorRole !== "admin") {
    return "insufficient role";
  }
  if (actorUserId === targetUserId) {
    return "you cannot change your own role or status";
  }
  const touchesOwner = targetRole === "owner" || change.role === "owner";
  if (touchesOwner && actorRole !== "owner") {
    return "only an owner can grant or change the owner role";
  }
  const losesOwner =
    targetRole === "owner" &&
    targetStatus === "active" &&
    ((change.role !== undefined && change.role !== "owner") || change.status === "disabled");
  if (losesOwner && activeOwners <= 1) {
    return "the organization must keep an active owner";
  }
  return null;
}

/** Whether an actor may add a member with this role. */
export function refuseNewMember(actorRole: Role, role: Role): string | null {
  if (actorRole !== "owner" && actorRole !== "admin") {
    return "insufficient role";
  }
  if (role === "owner" && actorRole !== "owner") {
    return "only an owner can grant the owner role";
  }
  return null;
}
