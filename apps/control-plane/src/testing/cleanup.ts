import type { Pool } from "pg";

// Triggers that make audit and decision tables append-only. Test cleanup
// turns them off inside its own transaction, then on again before commit.
const APPEND_ONLY: [table: string, trigger: string][] = [
  ["audit_chain", "audit_chain_append_only"],
  ["audit_chain_heads", "audit_chain_heads_no_delete"],
  ["security_events", "security_events_append_only"],
  ["authorization_decisions", "authorization_decisions_append_only"],
  ["policy_versions", "policy_versions_append_only"],
];

// Children before parents.
const ORGANIZATION_TABLES = [
  "evidence_objects",
  "audit_head_exports",
  "reliability_metrics",
  "audit_chain",
  "audit_chain_heads",
  "security_events",
  "approval_requests",
  "authorization_decisions",
  "tool_invocations",
  "anomaly_alerts",
  "security_incidents",
  "chaos_executions",
  "executions",
  "member_invitations",
  "user_sessions",
  "agent_permissions",
];

/**
 * Deletes a test organization and everything in it, then the users created
 * for it whose email starts with emailPrefix and that have no membership left.
 * For local integration tests only.
 */
export async function removeTestOrganization(pool: Pool, organizationId: string, emailPrefix: string): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const [table, trigger] of APPEND_ONLY) {
      await client.query(`ALTER TABLE ${table} DISABLE TRIGGER ${trigger}`);
    }
    for (const table of ORGANIZATION_TABLES) {
      const exists = await client.query<{ present: boolean }>(`SELECT to_regclass($1) IS NOT NULL AS present`, [table]);
      if (exists.rows[0].present) {
        await client.query(`DELETE FROM ${table} WHERE organization_id = $1`, [organizationId]);
      }
    }
    await client.query(`UPDATE security_policies SET current_version_id = NULL WHERE organization_id = $1`, [organizationId]);
    await client.query(`DELETE FROM policy_versions WHERE organization_id = $1`, [organizationId]);
    await client.query(`DELETE FROM security_policies WHERE organization_id = $1`, [organizationId]);
    await client.query(`DELETE FROM agent_credentials WHERE organization_id = $1`, [organizationId]);
    await client.query(`DELETE FROM agents WHERE organization_id = $1`, [organizationId]);
    await client.query(`DELETE FROM memberships WHERE organization_id = $1`, [organizationId]);
    await client.query(
      `DELETE FROM users u WHERE u.email LIKE $1 AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id)`,
      [`${emailPrefix}%`],
    );
    await client.query(`DELETE FROM organizations WHERE id = $1`, [organizationId]);
    for (const [table, trigger] of APPEND_ONLY) {
      await client.query(`ALTER TABLE ${table} ENABLE TRIGGER ${trigger}`);
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}
