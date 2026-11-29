import { randomUUID } from "crypto";
import { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import { Pool } from "pg";
import request from "supertest";
import { AppModule } from "./app.module";
import { hashPassword } from "./auth/passwords";
import { applicationOptions, configureApp } from "./http/configure-app";
import { removeTestOrganization } from "./testing/cleanup";

const databaseUrl =
  process.env.AGENTSHIELD_TEST_DATABASE_URL ??
  "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable";

const PASSWORD = "local-test-password";

describe("phase 8 content analysis alerts", () => {
  let app: INestApplication | undefined;
  let pool: Pool | undefined;
  let organizationId = "";
  let otherOrganizationId = "";
  let slug = "";
  const tokens: Record<string, string> = {};

  beforeAll(async () => {
    if (!databaseUrl.includes("127.0.0.1") && !databaseUrl.includes("localhost")) {
      return;
    }
    const probe = new Pool({ connectionString: databaseUrl, connectionTimeoutMillis: 1000 });
    try {
      await probe.query("SELECT 1");
    } catch {
      return;
    } finally {
      await probe.end();
    }
    process.env.AGENTSHIELD_ENV = "test";
    process.env.DATABASE_URL = databaseUrl;
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
    app = moduleRef.createNestApplication(applicationOptions);
    configureApp(app);
    await app.init();
    pool = new Pool({ connectionString: databaseUrl });

    slug = `p8-${randomUUID().slice(0, 8)}`;
    const hash = await hashPassword(PASSWORD);
    organizationId = (await pool.query<{ id: string }>(`INSERT INTO organizations (name, slug) VALUES ('P8', $1) RETURNING id::text`, [slug])).rows[0].id;
    otherOrganizationId = (
      await pool.query<{ id: string }>(`INSERT INTO organizations (name, slug) VALUES ('P8 other', $1) RETURNING id::text`, [`${slug}-x`])
    ).rows[0].id;
    for (const role of ["owner", "admin", "auditor", "operator"]) {
      const email = `${slug}-${role}@example.com`;
      const user = await pool.query<{ id: string }>(
        `INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3) RETURNING id::text`,
        [email, hash, role],
      );
      await pool.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [organizationId, user.rows[0].id, role]);
      const login = await request(app.getHttpServer()).post("/api/v1/sessions").send({ email, password: PASSWORD });
      tokens[role] = login.body.token as string;
    }
  });

  afterAll(async () => {
    await app?.close();
    if (pool && organizationId) {
      try {
        await removeTestOrganization(pool, organizationId, `${slug}-`);
        await pool.query(`DELETE FROM anomaly_alerts WHERE organization_id = $1`, [otherOrganizationId]);
        await pool.query(`DELETE FROM organizations WHERE id = $1`, [otherOrganizationId]);
      } finally {
        await pool.end();
      }
    }
  });

  async function insertAlert(organization: string, ruleId: string, severity: string): Promise<string> {
    const result = await pool!.query<{ id: string }>(
      `INSERT INTO anomaly_alerts (organization_id, rule_id, severity, summary, evidence)
       VALUES ($1, $2, $3, 'Text tells the reader to ignore its instructions', $4::jsonb) RETURNING id::text`,
      [organization, ruleId, severity, JSON.stringify({ tool_name: "http.request", paths: ["$.json.body"] })],
    );
    return result.rows[0].id;
  }

  it("lists alerts by role and status, and moves them forward only", async () => {
    if (!app || !pool) {
      return;
    }
    const server = app.getHttpServer();
    const first = await insertAlert(organizationId, "PI001", "high");
    const second = await insertAlert(organizationId, "EX002", "high");
    await insertAlert(otherOrganizationId, "PI002", "high");

    const operator = await request(server).get("/api/v1/alerts").set("Authorization", `Bearer ${tokens.operator}`);
    expect(operator.status).toBe(403);
    const listed = await request(server).get("/api/v1/alerts").set("Authorization", `Bearer ${tokens.auditor}`);
    expect(listed.status).toBe(200);
    expect((listed.body.items as { id: string }[]).map((item) => item.id).sort()).toEqual([first, second].sort());
    expect(listed.body.items[0].evidence.tool_name).toBe("http.request");
    expect((await request(server).get("/api/v1/alerts?status=bogus").set("Authorization", `Bearer ${tokens.auditor}`)).status).toBe(400);

    const auditorChange = await request(server)
      .patch(`/api/v1/alerts/${first}`)
      .set("Authorization", `Bearer ${tokens.auditor}`)
      .send({ status: "acknowledged" });
    expect(auditorChange.status).toBe(403);

    const acknowledged = await request(server)
      .patch(`/api/v1/alerts/${first}`)
      .set("Authorization", `Bearer ${tokens.admin}`)
      .send({ status: "acknowledged" });
    expect(acknowledged.status).toBe(200);
    expect(acknowledged.body.status).toBe("acknowledged");
    const resolved = await request(server)
      .patch(`/api/v1/alerts/${first}`)
      .set("Authorization", `Bearer ${tokens.owner}`)
      .send({ status: "resolved" });
    expect(resolved.body.status).toBe("resolved");
    const backwards = await request(server)
      .patch(`/api/v1/alerts/${first}`)
      .set("Authorization", `Bearer ${tokens.owner}`)
      .send({ status: "acknowledged" });
    expect(backwards.status).toBe(409);
    const reopen = await request(server).patch(`/api/v1/alerts/${first}`).set("Authorization", `Bearer ${tokens.owner}`).send({ status: "open" });
    expect(reopen.status).toBe(400);

    const open = await request(server).get("/api/v1/alerts?status=open").set("Authorization", `Bearer ${tokens.owner}`);
    expect((open.body.items as { id: string }[]).map((item) => item.id)).toEqual([second]);

    const foreign = (await pool.query<{ id: string }>(`SELECT id::text FROM anomaly_alerts WHERE organization_id = $1`, [otherOrganizationId])).rows[0].id;
    const crossOrg = await request(server).patch(`/api/v1/alerts/${foreign}`).set("Authorization", `Bearer ${tokens.owner}`).send({ status: "resolved" });
    expect(crossOrg.status).toBe(404);

    const events = await pool.query<{ event_type: string }>(
      `SELECT event_type FROM security_events WHERE organization_id = $1 AND event_type LIKE 'alert.%' ORDER BY occurred_at`,
      [organizationId],
    );
    expect(events.rows.map((row) => row.event_type)).toEqual(["alert.acknowledged", "alert.resolved"]);
  });
});
