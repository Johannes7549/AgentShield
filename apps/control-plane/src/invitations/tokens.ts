import { createHash, randomBytes } from "crypto";

export const INVITATION_TTL_MS = 72 * 60 * 60 * 1000;

/** A 256-bit token for an invitation link. Only its SHA-256 is stored. */
export function newInvitationToken(): { token: string; hash: Buffer } {
  const token = randomBytes(32).toString("base64url");
  return { token, hash: hashInvitationToken(token) };
}

export function hashInvitationToken(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

export const INVITATION_TOKEN = /^[A-Za-z0-9_-]{43}$/;

/**
 * The link carries the token in the fragment. Browsers do not send the
 * fragment to servers, so it does not land in proxy or access logs.
 */
export function invitationLink(dashboardUrl: string, token: string): string {
  return `${dashboardUrl}/invite#token=${token}`;
}

export function invitationEmail(input: {
  organizationName: string;
  role: string;
  invitedBy: string;
  link: string;
}): { subject: string; text: string } {
  return {
    subject: `You are invited to ${input.organizationName} on AgentShield`,
    text: [
      `${input.invitedBy} added you to ${input.organizationName} on AgentShield as ${input.role}.`,
      "",
      "Choose your password here. The link works once and expires in 72 hours:",
      input.link,
      "",
      "If you did not expect this, ignore this email. Nobody can sign in as you until the link is used.",
    ].join("\n"),
  };
}
