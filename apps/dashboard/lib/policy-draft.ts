// Client-side checks for a policy document typed into the editor. The control
// plane validates again. These checks only give a faster, clearer message.

const ACTION = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const LISTS = ["allowed", "denied", "approval_required"] as const;

export type DraftResult = { ok: true; document: Record<string, unknown> } | { ok: false; message: string };

export function parsePolicyDraft(text: string): DraftResult {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    return { ok: false, message: `Not valid JSON: ${(error as Error).message}` };
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { ok: false, message: "The document must be a JSON object." };
  }
  const document = value as Record<string, unknown>;
  const permissions = document.permissions as Record<string, unknown> | undefined;
  if (!permissions || typeof permissions !== "object" || Array.isArray(permissions)) {
    return { ok: false, message: "permissions is required." };
  }
  const seen = new Map<string, string>();
  for (const list of LISTS) {
    const actions = permissions[list];
    if (!Array.isArray(actions)) {
      return { ok: false, message: `permissions.${list} must be a list, even if empty.` };
    }
    for (const action of actions) {
      if (typeof action !== "string" || !ACTION.test(action)) {
        return { ok: false, message: `"${String(action)}" in ${list} is not an action like tickets.read.` };
      }
      const other = seen.get(action);
      if (other) {
        return { ok: false, message: `"${action}" is in both ${other} and ${list}.` };
      }
      seen.set(action, list);
    }
  }
  return { ok: true, document };
}

export const POLICY_TEMPLATE = JSON.stringify(
  {
    permissions: {
      allowed: ["sample.echo"],
      denied: [],
      approval_required: [],
    },
  },
  null,
  2,
);
